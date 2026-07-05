# One-command development setup for native Windows PowerShell.
#
#   .\scripts\setup.ps1           # install/verify everything (idempotent)
#   .\scripts\setup.ps1 doctor    # check only, install nothing
#
# Native Windows cannot build the Substrate node (upstream limitation) — the
# chain runs in Docker Desktop instead, and this script sets up everything the
# Python experiment layer needs:
#   1. Verifies Docker Desktop and a Python >= 3.11
#   2. Creates .venv with the FL package + substrate/torch extras
#   3. Installs the flchain_privacy wheel:
#        a) from dist\ if a matching wheel is present
#        b) built locally via maturin, if a Rust toolchain is installed
#        c) downloaded from the latest GitHub release (wheels are published
#           by .github/workflows/wheels.yml for tagged releases)
#
# After setup, the full experiment flow is:
#   docker compose --env-file docker/compose.env.example -f docker/docker-compose.yml up -d node
#   python scripts\run_experiment.py --rounds 5 --allow-dev-keys
#   python scripts\dashboard.py     # then open http://127.0.0.1:8090/

$ErrorActionPreference = "Stop"
$Mode = if ($args.Count -gt 0) { $args[0] } else { "setup" }

$RootDir = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$VenvDir = Join-Path $RootDir ".venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
$Repo = "PatrickEleeve/FLChain"
$script:Failures = 0

function Say($msg)  { Write-Host "==> $msg" -ForegroundColor White }
function Ok($msg)   { Write-Host "  [ok] $msg" -ForegroundColor Green }
function Warn($msg) { Write-Host "  [!]  $msg" -ForegroundColor Yellow }
function Bad($msg)  { Write-Host "  [x]  $msg" -ForegroundColor Red; $script:Failures++ }

function Find-Python {
    foreach ($candidate in @("py -3.12", "py -3.11", "py -3.13", "python")) {
        $parts = $candidate.Split(" ")
        $exe = $parts[0]
        $extra = if ($parts.Count -gt 1) { $parts[1..($parts.Count - 1)] } else { @() }
        if (Get-Command $exe -ErrorAction SilentlyContinue) {
            & $exe @extra -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" 2>$null
            if ($LASTEXITCODE -eq 0) { return $candidate }
        }
    }
    return $null
}

function Get-VenvPyTag {
    $ver = & $VenvPython -c "import sysconfig; print('cp' + sysconfig.get_config_var('py_version_nodot'))"
    return $ver.Trim()
}

function Doctor {
    Say "flchain doctor — native Windows"

    if (Get-Command docker -ErrorAction SilentlyContinue) {
        try {
            docker info *> $null
            if ($LASTEXITCODE -eq 0) { Ok "Docker Desktop running (the chain node runs in Docker on Windows)" }
            else { Bad "docker present but the daemon is not running — start Docker Desktop" }
        } catch { Bad "docker present but not responding — start Docker Desktop" }
    } else {
        Bad "Docker Desktop not found — required to run the chain node on Windows (https://docs.docker.com/desktop/)"
    }

    $py = Find-Python
    if ($py) { Ok "python: $py" } else { Bad "no Python >= 3.11 found (install from https://python.org or the Microsoft Store)" }

    if (Test-Path $VenvPython) {
        Ok "venv: $VenvDir"
        foreach ($module in @("flchain_fl", "substrateinterface", "torch", "grpc", "flchain_privacy")) {
            & $VenvPython -c "import $module" 2>$null
            if ($LASTEXITCODE -eq 0) { Ok "venv module: $module" } else { Bad "venv module missing: $module" }
        }
    } else {
        Bad "venv not created yet — run: .\scripts\setup.ps1"
    }

    if ($script:Failures -gt 0) {
        Write-Host ""
        Write-Host "$($script:Failures) problem(s) found. Run: .\scripts\setup.ps1" -ForegroundColor Red
        exit 1
    }
    Write-Host ""
    Write-Host "All checks passed. Next:" -ForegroundColor Green
    Write-Host "  docker compose --env-file docker/compose.env.example -f docker/docker-compose.yml up -d node"
    Write-Host "  python scripts\run_experiment.py --rounds 5 --allow-dev-keys"
    Write-Host "  python scripts\dashboard.py     # http://127.0.0.1:8090/"
}

function Setup-Venv {
    $py = Find-Python
    if (-not $py) {
        Bad "no Python >= 3.11 on PATH — install one, then re-run"
        exit 1
    }
    if (-not (Test-Path $VenvPython)) {
        Say "creating virtualenv at .venv with '$py'"
        $parts = $py.Split(" ")
        & $parts[0] @($parts[1..($parts.Count - 1)] + @("-m", "venv", $VenvDir))
    } else {
        Ok "virtualenv exists (.venv)"
    }
    Say "installing Python dependencies into .venv"
    & $VenvPython -m pip install --quiet --upgrade pip
    & $VenvPython -m pip install --quiet -e "$RootDir\fl[dev,substrate,torch]" maturin
    if ($LASTEXITCODE -ne 0) { Bad "pip install failed"; exit 1 }
    Ok "FL package + substrate/torch extras + maturin installed"
}

function Install-PrivacyWheel {
    & $VenvPython -c "import flchain_privacy" 2>$null
    if ($LASTEXITCODE -eq 0) { Ok "flchain_privacy wheel already installed"; return }

    $tag = Get-VenvPyTag

    # a) a matching wheel already in dist\
    $local = Get-ChildItem -Path (Join-Path $RootDir "dist") -Filter "flchain_privacy*-$tag-*win_amd64.whl" -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($local) {
        Say "installing wheel from dist\: $($local.Name)"
        & $VenvPython -m pip install --quiet $local.FullName
        Ok "flchain_privacy installed ($($local.Name))"
        return
    }

    # b) build locally if a Rust toolchain is available
    if (Get-Command cargo -ErrorAction SilentlyContinue) {
        Say "building flchain_privacy wheel with maturin (first build takes a few minutes)"
        Push-Location $RootDir
        try {
            & (Join-Path $VenvDir "Scripts\maturin.exe") build -m privacy/python/Cargo.toml --release -o dist -i $VenvPython
            if ($LASTEXITCODE -ne 0) { throw "maturin build failed" }
        } finally { Pop-Location }
        Install-PrivacyWheel
        return
    }

    # c) download from the latest GitHub release (wheels.yml publishes them)
    Say "no local wheel and no Rust toolchain — trying the latest GitHub release"
    try {
        $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest"
        $asset = $release.assets | Where-Object { $_.name -match "flchain_privacy.*-$tag-.*win_amd64\.whl" } | Select-Object -First 1
        if ($asset) {
            $dest = Join-Path $env:TEMP $asset.name
            Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $dest
            & $VenvPython -m pip install --quiet $dest
            Ok "flchain_privacy installed from release $($release.tag_name) ($($asset.name))"
            return
        }
        Warn "latest release ($($release.tag_name)) has no $tag win_amd64 wheel yet"
    } catch {
        Warn "could not query GitHub releases: $_"
    }

    Bad "flchain_privacy could not be installed. Options:"
    Warn "  - install Rust (https://rustup.rs) and re-run this script, or"
    Warn "  - wait for a release with Windows wheels (built by .github/workflows/wheels.yml)"
    exit 1
}

switch ($Mode) {
    "doctor" { Doctor }
    "setup" {
        Say "step 1/3: python virtualenv"
        Setup-Venv
        Say "step 2/3: privacy wheel"
        Install-PrivacyWheel
        Say "step 3/3: verify"
        Doctor
    }
    default {
        Write-Host "usage: .\scripts\setup.ps1 [setup|doctor]"
        exit 2
    }
}
