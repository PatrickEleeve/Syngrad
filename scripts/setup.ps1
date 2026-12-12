# One-command user setup for native Windows PowerShell.
#
#   .\scripts\setup.ps1                         # lightweight node-only setup
#   .\scripts\setup.ps1 --role aggregator       # control plane, no PyTorch
#   .\scripts\setup.ps1 --role worker           # worker runtime, includes PyTorch
#   .\scripts\setup.ps1 doctor --role worker    # check only, install nothing
#
# Native Windows runs the node through an existing Docker installation. The
# default role pulls only the manifest-pinned node image by SHA-256 digest; it
# does not create a virtualenv or install PyTorch. Aggregator and worker roles
# install the fixed release wheels, with PyTorch limited to the worker role.
# Native Python installation is an explicitly acknowledged convenience path;
# production uses the role image by manifest digest. Ordinary setup never
# invokes cargo or maturin. FLCHAIN_BUILD_FROM_SOURCE=1 only builds the
# Python components here. For an unpublished node, use the WSL2 or local
# Docker build in README.md. The Python quick start needs no Docker.
# Keep this file ASCII: Windows PowerShell 5.1 misreads UTF-8 without a BOM.

$ErrorActionPreference = "Stop"
$Mode = "setup"
$Role = "node"

$argIndex = 0
while ($argIndex -lt $args.Count) {
    $argument = [string]$args[$argIndex]
    if ($argument -in @("setup", "doctor", "self-test")) {
        $Mode = $argument
    } elseif ($argument -eq "--role") {
        $argIndex++
        if ($argIndex -ge $args.Count) { throw "--role requires node, aggregator, or worker" }
        $Role = [string]$args[$argIndex]
    } elseif ($argument -like "--role=*") {
        $Role = $argument.Substring("--role=".Length)
    } elseif ($argument -in @("-h", "--help")) {
        Write-Host "usage: .\scripts\setup.ps1 [setup|doctor] [--role node|aggregator|worker]"
        Write-Host "native aggregator/worker setup requires FLCHAIN_NATIVE_PYTHON_CONVENIENCE=1"
        Write-Host "production uses manifest digest-pinned OCI role images"
        exit 0
    } else {
        throw "unknown setup argument: $argument"
    }
    $argIndex++
}

$RootDir = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$VenvDir = Join-Path $RootDir ".venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
$InstallReceipt = Join-Path $VenvDir ".flchain-install-receipt.json"
$Version = if ($env:FLCHAIN_VERSION) { $env:FLCHAIN_VERSION } else { "v0.5.0" }
$BuildFromSource = if ($env:FLCHAIN_BUILD_FROM_SOURCE) { $env:FLCHAIN_BUILD_FROM_SOURCE } else { "0" }
$NativePythonConvenience = if ($env:FLCHAIN_NATIVE_PYTHON_CONVENIENCE) { $env:FLCHAIN_NATIVE_PYTHON_CONVENIENCE } else { "0" }
$NativeTorchVersion = "2.13.0"
$TorchCpuIndex = "https://download.pytorch.org/whl/cpu"
$ReleaseBaseUrl = if ($env:FLCHAIN_RELEASE_BASE_URL) {
    $env:FLCHAIN_RELEASE_BASE_URL.TrimEnd("/")
} else {
    "https://github.com/PatrickEleeve/Syngrad/releases/download"
}
$script:Failures = 0

if ($Version -cnotmatch '^v[0-9]+\.[0-9]+\.[0-9]+$') {
    throw "FLCHAIN_VERSION must be an explicit stable tag such as v0.5.0 (got: $Version)"
}
if ($BuildFromSource -notin @("0", "1")) {
    throw "FLCHAIN_BUILD_FROM_SOURCE must be 0 or 1"
}
if ($NativePythonConvenience -notin @("0", "1")) {
    throw "FLCHAIN_NATIVE_PYTHON_CONVENIENCE must be 0 or 1"
}
if ($Role -notin @("node", "aggregator", "worker")) {
    throw "--role must be node, aggregator, or worker (got: $Role)"
}

# Windows PowerShell 5.1 otherwise negotiates legacy TLS on some hosts. Keep
# release downloads on TLS 1.2 and use parameters supported by both 5.1 and 7.
if ($PSVersionTable.PSEdition -eq "Desktop") {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

function Say($msg)  { Write-Host "==> $msg" -ForegroundColor White }
function Ok($msg)   { Write-Host "  [ok] $msg" -ForegroundColor Green }
function Warn($msg) { Write-Host "  [!]  $msg" -ForegroundColor Yellow }
function Bad($msg)  { Write-Host "  [x]  $msg" -ForegroundColor Red; $script:Failures++ }

function Assert-NativePythonConvenience {
    if ($NativePythonConvenience -ne "1") {
        throw "native $Role installation is a convenience path, not the production reproducibility contract. Use ghcr.io/patrickeleeve/flchain-$Role@sha256:<digest>, or explicitly set FLCHAIN_NATIVE_PYTHON_CONVENIENCE=1"
    }
    Warn "native $Role convenience mode accepted; release assets and locked PyPI dependencies are hash-verified"
    if ($Role -eq "worker") {
        Warn "the fixed CPU-only Torch wheel is version-pinned but is not covered by release-manifest.json"
    }
}

function Find-Python {
    foreach ($candidate in @("py -3.12", "py -3.11", "py -3.13", "python")) {
        $parts = $candidate.Split(" ")
        $exe = $parts[0]
        $extra = if ($parts.Count -gt 1) { $parts[1..($parts.Count - 1)] } else { @() }
        if (Get-Command $exe -ErrorAction SilentlyContinue) {
            & $exe @extra -c "import platform, sys; raise SystemExit(0 if sys.version_info >= (3, 11) and platform.python_implementation() == 'CPython' else 1)" 2>$null
            if ($LASTEXITCODE -eq 0) { return $candidate }
        }
    }
    return $null
}

function Get-VenvPyTag {
    $ver = & $VenvPython -c "import sysconfig; print('cp' + sysconfig.get_config_var('py_version_nodot'))"
    if ($LASTEXITCODE -ne 0 -or $ver -notmatch '^cp[0-9]{3}$') {
        throw "could not determine the virtualenv CPython ABI tag"
    }
    return $ver.Trim()
}

function Get-PythonReleaseArch {
    $machine = & $VenvPython -c "import platform; print(platform.machine().lower())"
    if ($LASTEXITCODE -ne 0) { throw "could not determine the virtualenv architecture" }
    $arch = ([string]$machine).Trim()
    switch ($arch) {
        { $_ -in @("x86_64", "amd64") } { return "x86_64" }
        { $_ -in @("arm64", "aarch64") } { return "aarch64" }
        default { throw "Unsupported Python release architecture: $arch" }
    }
}

function Get-ReleaseCacheDir {
    if ($env:FLCHAIN_RELEASE_CACHE_ROOT) {
        $cacheRoot = $env:FLCHAIN_RELEASE_CACHE_ROOT
    } elseif ($env:LOCALAPPDATA) {
        $cacheRoot = Join-Path $env:LOCALAPPDATA "FLChain\releases"
    } else {
        $cacheRoot = Join-Path $env:TEMP "FLChain\releases"
    }
    return Join-Path $cacheRoot $Version
}

function Assert-ReleaseUrl([string]$Uri) {
    try { $parsed = [System.Uri]$Uri } catch { throw "invalid release URL: $Uri" }
    if ($parsed.Scheme -ne "https" -and $env:FLCHAIN_ALLOW_INSECURE_RELEASE_URL -ne "1") {
        throw "Release downloads require HTTPS; set FLCHAIN_ALLOW_INSECURE_RELEASE_URL=1 only for a trusted local test mirror"
    }
}

function Invoke-ReleaseDownload([string]$Uri, [string]$Destination) {
    Assert-ReleaseUrl $Uri
    try {
        Invoke-WebRequest -Uri $Uri -OutFile $Destination -UseBasicParsing -TimeoutSec 60 | Out-Null
    } catch {
        if ($_.Exception.Response.StatusCode -eq 404) {
            throw "Syngrad $Version release asset unavailable (HTTP 404). See README.md for the Python quick start or build the node locally with WSL2 or Docker. No fallback version was selected."
        }
        throw
    }
    if (-not (Test-Path -LiteralPath $Destination) -or (Get-Item -LiteralPath $Destination).Length -eq 0) {
        throw "release download was empty: $Uri"
    }
}

function Require-JsonProperty($Object, [string]$Name, [string]$Context) {
    if ($null -eq $Object -or $null -eq $Object.PSObject.Properties[$Name]) {
        throw "$Context is missing required property '$Name'"
    }
}

function Assert-ExactJsonProperties($Object, [string[]]$Expected, [string]$Context) {
    $actual = @($Object.PSObject.Properties.Name | Sort-Object)
    $wanted = @($Expected | Sort-Object)
    $differences = @(Compare-Object -ReferenceObject $wanted -DifferenceObject $actual)
    if ($differences.Count -ne 0) { throw "$Context fields differ from schema" }
}

function Read-ReleaseManifest([string]$ManifestPath) {
    $capabilitiesPath = Join-Path $RootDir "protocol\current-capabilities.json"
    try {
        $capabilities = Get-Content -LiteralPath $capabilitiesPath -Raw | ConvertFrom-Json
    } catch {
        throw "cannot read current protocol capabilities: $_"
    }
    try {
        $manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
    } catch {
        throw "invalid release-manifest.json: $_"
    }

    foreach ($field in @("schema_version", "release_version", "runtime_spec_version", "fl_protocol_version", "git_sha", "assets", "oci_images")) {
        Require-JsonProperty $manifest $field "release manifest"
    }
    Assert-ExactJsonProperties $manifest @("schema_version", "release_version", "git_sha", "runtime_spec_version", "fl_protocol_version", "assets", "oci_images") "release manifest"
    if ($manifest.schema_version -isnot [int] -and $manifest.schema_version -isnot [long]) {
        throw "release manifest schema_version must be an integer"
    }
    if ([int64]$manifest.schema_version -ne 1) { throw "release manifest schema_version must be 1" }
    if ($manifest.release_version -cne $Version) {
        throw "release manifest version mismatch: expected $Version, got '$($manifest.release_version)'"
    }

    foreach ($field in @("runtime_spec_version", "fl_protocol_version")) {
        Require-JsonProperty $capabilities $field "current protocol capabilities"
        $expected = $capabilities.$field
        $actual = $manifest.$field
        if (($expected -isnot [int] -and $expected -isnot [long]) -or
            ($actual -isnot [int] -and $actual -isnot [long]) -or
            [int64]$actual -ne [int64]$expected) {
            throw "release manifest $field mismatch: expected $expected, got $actual"
        }
    }
    if ($manifest.git_sha -isnot [string] -or $manifest.git_sha -cnotmatch '^[0-9a-f]{40}$') {
        throw "release manifest git_sha must be 40 lowercase hexadecimal characters"
    }

    $assets = @($manifest.assets)
    if ($assets.Count -eq 0) { throw "release manifest assets must be a non-empty array" }
    $seenNames = @{}
    $platformKeys = @{}
    foreach ($asset in $assets) {
        Assert-ExactJsonProperties $asset @("kind", "os", "arch", "python_abi", "name", "sha256") "release manifest asset"
        foreach ($field in @("kind", "os", "arch", "python_abi", "name", "sha256")) {
            Require-JsonProperty $asset $field "release manifest asset"
        }
        if ($asset.name -isnot [string] -or $asset.name -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._+\-]*$') {
            throw "release manifest asset name is unsafe or missing"
        }
        if ($seenNames.ContainsKey($asset.name)) { throw "duplicate release asset name: $($asset.name)" }
        $seenNames[$asset.name] = $true
        $abiKey = if ($null -eq $asset.python_abi) { "null" } else { [string]$asset.python_abi }
        $platformKey = "$($asset.kind)|$($asset.os)|$($asset.arch)|$abiKey"
        if ($platformKeys.ContainsKey($platformKey)) { throw "duplicate release asset selector: $platformKey" }
        $platformKeys[$platformKey] = $true
        if ($asset.sha256 -isnot [string] -or $asset.sha256 -cnotmatch '^[0-9a-f]{64}$') {
            throw "release manifest asset $($asset.name) has no valid SHA-256"
        }
        if ($asset.kind -cnotin @("node", "privacy-wheel", "fl-wheel", "python-lock", "chain-spec")) {
            throw "release manifest asset $($asset.name) has an unknown kind"
        }
        if ($asset.os -cnotin @("linux", "macos", "windows", "any")) {
            throw "release manifest asset $($asset.name) has an unknown OS"
        }
        if ($asset.arch -cnotin @("x86_64", "aarch64", "any")) {
            throw "release manifest asset $($asset.name) has an unknown architecture"
        }
        if ($asset.kind -ceq "privacy-wheel") {
            if ($asset.python_abi -isnot [string] -or $asset.python_abi -cnotmatch '^cp[0-9]{3}$') {
                throw "release manifest wheel $($asset.name) has no valid python_abi"
            }
        } elseif ($null -ne $asset.python_abi) {
            throw "release manifest non-wheel $($asset.name) must have null python_abi"
        }
        if ($asset.kind -ceq "node") {
            if ($asset.os -cnotin @("linux", "macos") -or $asset.arch -ceq "any") {
                throw "release manifest node $($asset.name) has an unsupported target"
            }
            if ($asset.os -ceq "linux" -and $asset.arch -ceq "x86_64") {
                $expectedNodeName = "flchain-node-linux-gnu-glibc2.35-x86_64"
            } elseif ($asset.os -ceq "linux" -and $asset.arch -ceq "aarch64") {
                $expectedNodeName = "flchain-node-linux-gnu-glibc2.39-aarch64"
            } else {
                $expectedNodeName = "flchain-node-$($asset.os)-$($asset.arch)"
            }
            if ($asset.name -cne $expectedNodeName) {
                throw "release manifest node name mismatch: expected $expectedNodeName, got $($asset.name)"
            }
        }
        if ($asset.kind -ceq "privacy-wheel" -and ($asset.os -ceq "any" -or $asset.arch -ceq "any")) {
            throw "release manifest wheel $($asset.name) has an unsupported target"
        }
        if ($asset.kind -ceq "privacy-wheel" -and $asset.name -cnotmatch '^flchain_privacy_python-.*\.whl$') {
            throw "release manifest wheel $($asset.name) has an unexpected filename"
        }
        if ($asset.kind -ceq "fl-wheel") {
            $packageVersion = $Version.Substring(1)
            $expectedFlWheel = "flchain_fl-$packageVersion-py3-none-any.whl"
            if ($asset.os -cne "any" -or $asset.arch -cne "any" -or
                $null -ne $asset.python_abi -or $asset.name -cne $expectedFlWheel) {
                throw "release manifest FL package wheel must use selector any/any/null and filename $expectedFlWheel"
            }
        }
        if ($asset.kind -ceq "python-lock") {
            $expectedPythonLock = "flchain-native-python-lock-$Version.toml"
            if ($asset.os -cne "any" -or $asset.arch -cne "any" -or
                $null -ne $asset.python_abi -or $asset.name -cne $expectedPythonLock) {
                throw "release manifest native Python lock must use selector any/any/null and filename $expectedPythonLock"
            }
        }
    }

    $chainSpecs = @($assets | Where-Object {
        $_.kind -ceq "chain-spec" -and $_.os -ceq "any" -and $_.arch -ceq "any" -and
        $null -eq $_.python_abi -and $_.name -ceq "flchain-public-testnet-raw-$Version.json"
    })
    if ($chainSpecs.Count -ne 1) {
        throw "release manifest must contain exactly one canonical public testnet chain spec"
    }

    foreach ($nodeOs in @("linux", "macos")) {
        foreach ($nodeArch in @("x86_64", "aarch64")) {
            $key = "node|$nodeOs|$nodeArch|null"
            if (-not $platformKeys.ContainsKey($key)) { throw "release manifest is missing node target: $nodeOs/$nodeArch" }
        }
    }
    foreach ($wheelAbi in @("cp311", "cp312", "cp313")) {
        foreach ($target in @("linux|x86_64", "linux|aarch64", "macos|x86_64", "macos|aarch64", "windows|x86_64")) {
            $key = "privacy-wheel|$target|$wheelAbi"
            if (-not $platformKeys.ContainsKey($key)) { throw "release manifest is missing privacy wheel target: $target/$wheelAbi" }
        }
    }
    if (-not $platformKeys.ContainsKey("fl-wheel|any|any|null")) {
        throw "release manifest is missing the pure-Python FL package wheel"
    }
    if (-not $platformKeys.ContainsKey("python-lock|any|any|null")) {
        throw "release manifest is missing the native Python dependency lock"
    }

    $expectedComponents = @("node", "worker", "aggregator", "monitor")
    $images = @($manifest.oci_images)
    $foundComponents = @{}
    foreach ($image in $images) {
        Assert-ExactJsonProperties $image @("component", "repository", "tags", "digest") "release manifest OCI image"
        foreach ($field in @("component", "repository", "tags", "digest")) {
            Require-JsonProperty $image $field "release manifest OCI image"
        }
        if ($image.component -cnotin $expectedComponents -or $foundComponents.ContainsKey($image.component)) {
            throw "release manifest has an unknown or duplicate OCI component"
        }
        $foundComponents[$image.component] = $true
        $expectedRepository = "ghcr.io/patrickeleeve/flchain-$($image.component)"
        if ($image.repository -cne $expectedRepository) {
            throw "release manifest OCI repository for $($image.component) is invalid"
        }
        $tags = @($image.tags)
        if ($tags.Count -ne 2 -or $tags[0] -cne $Version -or $tags[1] -cne "sha-$($manifest.git_sha)") {
            throw "release manifest OCI tags for $($image.component) are incomplete"
        }
        if ($image.digest -isnot [string] -or $image.digest -cnotmatch '^sha256:[0-9a-f]{64}$') {
            throw "release manifest OCI digest for $($image.component) is invalid"
        }
    }
    foreach ($component in $expectedComponents) {
        if (-not $foundComponents.ContainsKey($component)) {
            throw "release manifest is missing OCI component: $component"
        }
    }
    return $manifest
}

function Find-ReleaseAsset($Manifest, [string]$Kind, [string]$OperatingSystem, [string]$Architecture, $PythonAbi) {
    $matches = @($Manifest.assets | Where-Object {
        $_.kind -ceq $Kind -and $_.os -ceq $OperatingSystem -and $_.arch -ceq $Architecture -and
        (($null -eq $PythonAbi -and $null -eq $_.python_abi) -or $_.python_abi -ceq $PythonAbi)
    })
    if ($matches.Count -ne 1) {
        $abiLabel = if ($null -eq $PythonAbi) { "null" } else { $PythonAbi }
        throw "release manifest must contain exactly one matching asset for kind=$Kind, os=$OperatingSystem, arch=$Architecture, python_abi=$abiLabel; found $($matches.Count)"
    }
    return $matches[0]
}

function Assert-Sha256([string]$Path, [string]$Expected) {
    $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -cne $Expected) {
        throw "SHA-256 mismatch for $Path (expected $Expected, got $actual)"
    }
}

function Get-VerifiedReleaseAsset([string]$Kind, [string]$OperatingSystem, [string]$Architecture, $PythonAbi) {
    $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("flchain-release-" + [System.Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tempDir | Out-Null
    try {
        $manifestPath = Join-Path $tempDir "release-manifest.json"
        $manifestUrl = "$ReleaseBaseUrl/$Version/release-manifest.json"
        Say "downloading release manifest: $Version"
        Invoke-ReleaseDownload $manifestUrl $manifestPath
        $manifest = Read-ReleaseManifest $manifestPath
        $asset = Find-ReleaseAsset $manifest $Kind $OperatingSystem $Architecture $PythonAbi

        $cacheDir = Get-ReleaseCacheDir
        New-Item -ItemType Directory -Path $cacheDir -Force | Out-Null
        $cachedPath = Join-Path $cacheDir $asset.name
        if (Test-Path -LiteralPath $cachedPath) {
            Assert-Sha256 $cachedPath $asset.sha256
            Ok "using verified cached asset: $cachedPath"
        } else {
            $partialPath = Join-Path $tempDir $asset.name
            Say "downloading release asset: $($asset.name)"
            Invoke-ReleaseDownload "$ReleaseBaseUrl/$Version/$($asset.name)" $partialPath
            Assert-Sha256 $partialPath $asset.sha256
            Move-Item -LiteralPath $partialPath -Destination $cachedPath
            Ok "verified SHA-256: $($asset.name)"
        }
        return $cachedPath
    } finally {
        if (Test-Path -LiteralPath $tempDir) {
            Remove-Item -LiteralPath $tempDir -Recurse -Force
        }
    }
}

function Get-VerifiedNodeImage {
    $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("flchain-release-" + [System.Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tempDir | Out-Null
    try {
        $manifestPath = Join-Path $tempDir "release-manifest.json"
        Say "downloading release manifest: $Version"
        Invoke-ReleaseDownload "$ReleaseBaseUrl/$Version/release-manifest.json" $manifestPath
        $manifest = Read-ReleaseManifest $manifestPath
        $matches = @($manifest.oci_images | Where-Object { $_.component -ceq "node" })
        if ($matches.Count -ne 1) { throw "release manifest must contain exactly one node image" }
        $image = $matches[0]
        $script:ResolvedNodeImage = "$($image.repository)@$($image.digest)"
        return $script:ResolvedNodeImage
    } finally {
        if (Test-Path -LiteralPath $tempDir) {
            Remove-Item -LiteralPath $tempDir -Recurse -Force
        }
    }
}

function Assert-DockerReady {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        throw "Docker is not installed. The lightweight native-Windows node path requires an existing Docker installation; use WSL2 if you do not want Docker Desktop."
    }
    docker info *> $null
    if ($LASTEXITCODE -ne 0) { throw "Docker is installed but its daemon is not running" }
}

function Install-VerifiedNodeImage([string]$ImageReference) {
    Assert-DockerReady
    Say "pulling manifest-pinned node image: $ImageReference"
    docker pull $ImageReference
    if ($LASTEXITCODE -ne 0) { throw "node image pull failed" }
    docker image inspect $ImageReference *> $null
    if ($LASTEXITCODE -ne 0) { throw "pulled node image does not resolve by its manifest SHA-256 digest" }

    $repository = $ImageReference.Split("@")[0]
    $versionedImage = "${repository}:$Version"
    docker tag $ImageReference $versionedImage
    if ($LASTEXITCODE -ne 0) { throw "could not tag the verified node image as $versionedImage" }
    $env:FLCHAIN_NODE_IMAGE = $ImageReference
    Ok "verified node image ready: $ImageReference"
    Ok "FLCHAIN_NODE_IMAGE is pinned for Compose in this PowerShell session"
}

function Doctor {
    Say "flchain doctor - role=$Role, native Windows"

    $dockerReady = $false
    try {
        Assert-DockerReady
        $dockerReady = $true
        Ok "Docker is running (the native-Windows node uses a container image)"
    } catch { Bad $_.Exception.Message }

    if ($dockerReady -and $script:ResolvedNodeImage) {
        docker image inspect $script:ResolvedNodeImage *> $null
        if ($LASTEXITCODE -eq 0) { Ok "manifest-pinned node image present: $script:ResolvedNodeImage" }
        else { Bad "manifest-pinned node image is missing: $script:ResolvedNodeImage" }
    } elseif ($dockerReady) {
        $versionedNode = "ghcr.io/patrickeleeve/flchain-node:$Version"
        docker image inspect $versionedNode *> $null
        if ($LASTEXITCODE -eq 0) {
            Ok "cached node image present: $versionedNode"
            Warn "run setup again to revalidate it against the release manifest digest"
        } else {
            Bad "verified node image missing - run: .\scripts\setup.ps1 --role $Role"
        }
    }

    if ($BuildFromSource -eq "1" -and $Role -ne "node") {
        if (Get-Command cargo -ErrorAction SilentlyContinue) { Ok "cargo available for explicit source build" }
        else { Bad "cargo not found (required because FLCHAIN_BUILD_FROM_SOURCE=1)" }
    } elseif ($BuildFromSource -eq "1") {
        Warn "native Windows still uses the prebuilt node image; source node builds require WSL2"
    } else {
        Ok "prebuilt release mode: $Version (Rust toolchain not required)"
    }

    if ($Role -ne "node") {
        $py = Find-Python
        if ($py) { Ok "python: $py" } else { Bad "no Python >= 3.11 found (install from https://python.org or the Microsoft Store)" }

        if (Test-Path $VenvPython) {
            Ok "venv: $VenvDir"
            $modules = @("flchain_fl", "flchain_fl._substrate", "grpc", "flchain_privacy", "numpy")
            if ($Role -eq "worker") { $modules += "torch" }
            foreach ($module in $modules) {
                & $VenvPython -I -c "import $module" 2>$null
                if ($LASTEXITCODE -eq 0) { Ok "venv module: $module" }
                else { Bad "venv module missing for $Role role: $module" }
            }
            if ($Role -eq "aggregator") {
                & $VenvPython -I -c "import torch" 2>$null
                if ($LASTEXITCODE -eq 0) { Bad "aggregator environment contains Torch; use a clean aggregator-only .venv" }
            }
            if (-not (Test-Path -LiteralPath $InstallReceipt)) {
                Bad "native install receipt is missing; remove .venv and rerun release setup"
            } else {
                $cachedLock = Join-Path (Get-ReleaseCacheDir) "flchain-native-python-lock-$Version.toml"
                & $VenvPython (Join-Path $RootDir "scripts\check_python_runtime.py") `
                    --role $Role `
                    --expected-version $Version `
                    --source-mode 0 `
                    --expected-prefix $VenvDir `
                    --receipt $InstallReceipt `
                    --lock $cachedLock
                if ($LASTEXITCODE -eq 0) { Ok "verified native runtime: $Version/$Role" }
                else { Bad "native runtime or install receipt is invalid" }
            }
        } else {
            Bad "venv not created yet - run: .\scripts\setup.ps1 --role $Role"
        }
    }

    if ($script:Failures -gt 0) {
        Write-Host ""
        Write-Host "$($script:Failures) problem(s) found. Run: .\scripts\setup.ps1 --role $Role" -ForegroundColor Red
        exit 1
    }
    Write-Host ""
    Write-Host "All checks passed for role=$Role." -ForegroundColor Green
    Write-Host "  docker compose --env-file docker/compose.env.example -f docker/docker-compose.yml up -d --no-build node"
    if ($Role -eq "node") {
        Write-Host "Node-only setup is complete; aggregator and worker images were not pulled."
    } elseif ($Role -eq "aggregator") {
        Write-Host "The local control-plane scripts can now use the aggregator environment."
    } else {
        Write-Host "The local experiment scripts can now use the worker environment."
    }
}

function Setup-Venv {
    $py = Find-Python
    if (-not $py) {
        Bad "no Python >= 3.11 on PATH - install one, then re-run"
        exit 1
    }
    $created = $false
    if (-not (Test-Path $VenvPython)) {
        Say "creating virtualenv at .venv with '$py'"
        $parts = $py.Split(" ")
        $pythonArgs = @()
        if ($parts.Count -gt 1) { $pythonArgs += $parts[1..($parts.Count - 1)] }
        $pythonArgs += @("-m", "venv", $VenvDir)
        & $parts[0] @pythonArgs
        if ($LASTEXITCODE -ne 0) { throw "virtualenv creation failed" }
        $created = $true
    } else {
        Ok "virtualenv exists (.venv)"
    }
    if ($BuildFromSource -eq "0" -and -not $created) {
        if (-not (Test-Path -LiteralPath $InstallReceipt)) {
            throw "existing .venv has no trusted FLChain install receipt; remove it before native role setup"
        }
        try { $receipt = Get-Content -LiteralPath $InstallReceipt -Raw | ConvertFrom-Json }
        catch { throw "existing .venv has an invalid FLChain install receipt; remove it before native role setup" }
        if ($receipt.role -cne $Role) {
            throw "existing .venv belongs to role=$($receipt.role); remove it before installing role=$Role"
        }
    }
    $pipVersion = & $VenvPython -m pip --version
    if ($LASTEXITCODE -ne 0) { throw "virtualenv has no bundled pip" }
    Ok "using bundled pip: $pipVersion"
}

function Install-SourcePythonDependencies {
    $extras = "dev,substrate"
    if ($Role -eq "worker") { $extras += ",torch" }
    Say "installing editable Python source dependencies for role=$Role"
    & $VenvPython -m pip install --quiet -e "$RootDir\fl[$extras]" maturin
    if ($LASTEXITCODE -ne 0) { throw "source-build dependency installation failed" }
    Ok "editable FL source + $Role dependencies installed (developer mode)"
}

function Install-PrivacyWheelFromSource {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw "cargo is required because FLCHAIN_BUILD_FROM_SOURCE=1"
    }
    $maturin = Join-Path $VenvDir "Scripts\maturin.exe"
    if (-not (Test-Path -LiteralPath $maturin)) { throw "maturin is not installed in the virtualenv" }
    Say "building flchain_privacy from source (explicit developer mode)"
    Push-Location $RootDir
    try {
        & $maturin build -m privacy/python/Cargo.toml --release -o dist -i $VenvPython
        if ($LASTEXITCODE -ne 0) { throw "maturin build failed" }
    } finally { Pop-Location }

    $tag = Get-VenvPyTag
    $wheel = Get-ChildItem -Path (Join-Path $RootDir "dist") -Filter "flchain_privacy_python-*-$tag-*win_amd64.whl" -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $wheel) { throw "maturin did not produce a $tag win_amd64 wheel in dist\" }
    & $VenvPython -m pip install --quiet --force-reinstall --no-deps $wheel.FullName
    if ($LASTEXITCODE -ne 0) { throw "privacy wheel installation failed" }
    Ok "flchain_privacy installed from source ($($wheel.Name))"
}

function Resolve-PrebuiltPrivacyWheel {
    $tag = Get-VenvPyTag
    $arch = Get-PythonReleaseArch
    try {
        $wheel = Get-VerifiedReleaseAsset "privacy-wheel" "windows" $arch $tag
    } catch {
        throw "no compatible, verified $Version privacy wheel is available for windows/$arch/$tag. Use the prebuilt Docker images for unsupported host/Python combinations. Details: $_"
    }
    if ([System.IO.Path]::GetFileName($wheel) -cnotmatch '^flchain_privacy_python-.*\.whl$') {
        throw "release manifest selected an unexpected privacy wheel: $wheel"
    }
    Ok "verified $Version privacy wheel: $([System.IO.Path]::GetFileName($wheel))"
    return $wheel
}

function Resolve-PrebuiltFlWheel {
    try {
        $wheel = Get-VerifiedReleaseAsset "fl-wheel" "any" "any" $null
    } catch {
        throw "the verified $Version FL Python package wheel is unavailable. Details: $_"
    }
    $expectedName = "flchain_fl-$($Version.Substring(1))-py3-none-any.whl"
    if ([System.IO.Path]::GetFileName($wheel) -cne $expectedName) {
        throw "release manifest selected an unexpected FL package wheel: $wheel"
    }
    Ok "verified $Version FL package: $expectedName"
    return $wheel
}

function Resolve-PrebuiltPythonLock {
    try {
        $lock = Get-VerifiedReleaseAsset "python-lock" "any" "any" $null
    } catch {
        throw "the verified $Version native Python dependency lock is unavailable. Details: $_"
    }
    $expectedName = "flchain-native-python-lock-$Version.toml"
    if ([System.IO.Path]::GetFileName($lock) -cne $expectedName) {
        throw "release manifest selected an unexpected native Python lock: $lock"
    }
    & $VenvPython (Join-Path $RootDir "scripts\native_python_lock.py") check --lock $lock --release-version $Version
    if ($LASTEXITCODE -ne 0) { throw "native Python dependency lock validation failed" }
    Ok "verified $Version native Python lock: $expectedName"
    return $lock
}

function Install-ReleasePythonDependencies([string]$FlWheel, [string]$PythonLock) {
    $requirements = Join-Path ([System.IO.Path]::GetTempPath()) ("flchain-native-requirements-" + [System.Guid]::NewGuid().ToString("N") + ".txt")
    try {
        & $VenvPython (Join-Path $RootDir "scripts\native_python_lock.py") requirements `
            --lock $PythonLock --release-version $Version --role $Role --output $requirements
        if ($LASTEXITCODE -ne 0) { throw "native Python requirements generation failed" }
        Say "installing hash-locked $Role third-party wheels"
        & $VenvPython -m pip install --quiet --no-cache-dir --force-reinstall `
            --only-binary=:all: --require-hashes --requirement $requirements
        if ($LASTEXITCODE -ne 0) { throw "hash-locked Python dependency installation failed" }
        Say "installing manifest-verified FL package without dependency re-resolution"
        & $VenvPython -m pip install --quiet --no-cache-dir --force-reinstall --no-deps $FlWheel
        if ($LASTEXITCODE -ne 0) { throw "release FL package installation failed" }
    } finally {
        if (Test-Path -LiteralPath $requirements) { Remove-Item -LiteralPath $requirements -Force }
    }
    Ok "FL package installed from $Version; third-party versions came from its release lock"
}

function Install-CpuOnlyTorch {
    if ($Role -ne "worker") { return }
    $arch = Get-PythonReleaseArch
    if ($arch -cne "x86_64") {
        throw "no fixed CPU-only native Torch contract for windows/$arch; use the digest-pinned worker OCI image"
    }
    Say "installing fixed CPU-only Torch $NativeTorchVersion (native convenience path)"
    & $VenvPython -m pip install --quiet --no-cache-dir --force-reinstall `
        --only-binary=:all: --no-deps --index-url $TorchCpuIndex "torch==$NativeTorchVersion"
    if ($LASTEXITCODE -ne 0) { throw "CPU-only Torch installation failed" }
    & $VenvPython -c "import torch; expected='$NativeTorchVersion'; actual=str(torch.__version__).split('+',1)[0]; raise SystemExit(0 if actual == expected and torch.version.cuda is None else 'worker requires CPU-only torch '+expected+', got '+str(torch.__version__)+' cuda='+str(torch.version.cuda))"
    if ($LASTEXITCODE -ne 0) { throw "CPU-only Torch verification failed" }
    Ok "CPU-only Torch $NativeTorchVersion verified (CUDA unavailable)"
}

function Install-PrebuiltPrivacyWheel([string]$Wheel) {
    Say "installing verified prebuilt privacy wheel"
    & $VenvPython -m pip install --quiet --no-cache-dir --force-reinstall --no-deps $Wheel
    if ($LASTEXITCODE -ne 0) { throw "privacy wheel installation failed" }
    & $VenvPython -c "import flchain_privacy" 2>$null
    if ($LASTEXITCODE -ne 0) { throw "flchain_privacy import failed after installation" }
    Ok "flchain_privacy installed from $Version ($([System.IO.Path]::GetFileName($Wheel)))"
}

function Write-NativeInstallReceipt([string]$FlWheel, [string]$PrivacyWheel, [string]$PythonLock) {
    $torch = $null
    if ($Role -eq "worker") {
        $torch = [ordered]@{
            version = $NativeTorchVersion
            cpu_only = $true
            hash_verified = $false
        }
    }
    $receipt = [ordered]@{
        schema_version = 1
        release_version = $Version
        role = $Role
        assets = [ordered]@{
            fl_wheel = [ordered]@{
                name = [System.IO.Path]::GetFileName($FlWheel)
                sha256 = (Get-FileHash -LiteralPath $FlWheel -Algorithm SHA256).Hash.ToLowerInvariant()
            }
            privacy_wheel = [ordered]@{
                name = [System.IO.Path]::GetFileName($PrivacyWheel)
                sha256 = (Get-FileHash -LiteralPath $PrivacyWheel -Algorithm SHA256).Hash.ToLowerInvariant()
            }
            python_lock = [ordered]@{
                name = [System.IO.Path]::GetFileName($PythonLock)
                sha256 = (Get-FileHash -LiteralPath $PythonLock -Algorithm SHA256).Hash.ToLowerInvariant()
            }
        }
        torch = $torch
    }
    $temporary = "$InstallReceipt.tmp"
    $json = $receipt | ConvertTo-Json -Depth 6
    [System.IO.File]::WriteAllText($temporary, $json + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding($false)))
    Move-Item -LiteralPath $temporary -Destination $InstallReceipt -Force
    Ok "wrote verified native install receipt: $InstallReceipt"
}

function Invoke-ResolverSelfTest {
    $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("flchain-setup-fixture-" + [System.Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tempDir | Out-Null
    try {
        $candidateName = "flchain_fl-$($Version.Substring(1))-py3-none-any.whl"
        $candidatePath = Join-Path $tempDir $candidateName
        [System.IO.File]::WriteAllText($candidatePath, "offline resolver fixture", (New-Object System.Text.UTF8Encoding($false)))
        $candidateHash = (Get-FileHash -LiteralPath $candidatePath -Algorithm SHA256).Hash.ToLowerInvariant()
        $placeholderHash = (("0" * 64) -join "")

        $assets = @(
            [pscustomobject]@{ kind = "chain-spec"; os = "any"; arch = "any"; python_abi = $null; name = "flchain-public-testnet-raw-$Version.json"; sha256 = $placeholderHash },
            [pscustomobject]@{ kind = "fl-wheel"; os = "any"; arch = "any"; python_abi = $null; name = $candidateName; sha256 = $candidateHash },
            [pscustomobject]@{ kind = "python-lock"; os = "any"; arch = "any"; python_abi = $null; name = "flchain-native-python-lock-$Version.toml"; sha256 = $placeholderHash }
        )
        foreach ($nodeOs in @("linux", "macos")) {
            foreach ($nodeArch in @("x86_64", "aarch64")) {
                if ($nodeOs -eq "linux" -and $nodeArch -eq "x86_64") {
                    $nodeName = "flchain-node-linux-gnu-glibc2.35-x86_64"
                } elseif ($nodeOs -eq "linux" -and $nodeArch -eq "aarch64") {
                    $nodeName = "flchain-node-linux-gnu-glibc2.39-aarch64"
                } else {
                    $nodeName = "flchain-node-$nodeOs-$nodeArch"
                }
                $assets += [pscustomobject]@{
                    kind = "node"; os = $nodeOs; arch = $nodeArch; python_abi = $null
                    name = $nodeName; sha256 = $placeholderHash
                }
            }
        }
        $privacyTargets = @(
            [pscustomobject]@{ os = "linux"; arch = "x86_64" },
            [pscustomobject]@{ os = "linux"; arch = "aarch64" },
            [pscustomobject]@{ os = "macos"; arch = "x86_64" },
            [pscustomobject]@{ os = "macos"; arch = "aarch64" },
            [pscustomobject]@{ os = "windows"; arch = "x86_64" }
        )
        foreach ($abi in @("cp311", "cp312", "cp313")) {
            foreach ($target in $privacyTargets) {
                $targetOs = $target.os
                $targetArch = $target.arch
                $assets += [pscustomobject]@{
                    kind = "privacy-wheel"; os = $targetOs; arch = $targetArch; python_abi = $abi
                    name = "flchain_privacy_python-$($Version.Substring(1))-$abi-$targetOs-$targetArch.whl"
                    sha256 = $placeholderHash
                }
            }
        }

        $capabilities = Get-Content -LiteralPath (Join-Path $RootDir "protocol\current-capabilities.json") -Raw | ConvertFrom-Json
        $gitSha = (("a" * 40) -join "")
        $ociHash = (("b" * 64) -join "")
        $ociDigest = "sha256:$ociHash"
        $images = @()
        foreach ($component in @("node", "worker", "aggregator", "monitor")) {
            $images += [pscustomobject]@{
                component = $component
                repository = "ghcr.io/patrickeleeve/flchain-$component"
                tags = @($Version, "sha-$gitSha")
                digest = $ociDigest
            }
        }
        $manifest = [pscustomobject]@{
            schema_version = 1
            release_version = $Version
            git_sha = $gitSha
            runtime_spec_version = [int64]$capabilities.runtime_spec_version
            fl_protocol_version = [int64]$capabilities.fl_protocol_version
            assets = $assets
            oci_images = $images
        }
        $manifestPath = Join-Path $tempDir "release-manifest.json"
        $manifest | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $manifestPath -Encoding UTF8

        $parsed = Read-ReleaseManifest $manifestPath
        $asset = Find-ReleaseAsset $parsed "fl-wheel" "any" "any" $null
        if ($asset.name -cne $candidateName) { throw "offline positive fixture selected the wrong asset" }
        Assert-Sha256 $candidatePath $asset.sha256

        [System.IO.File]::AppendAllText($candidatePath, "tampered")
        $hashRejected = $false
        try { Assert-Sha256 $candidatePath $asset.sha256 } catch { $hashRejected = $true }
        if (-not $hashRejected) { throw "offline negative fixture accepted a SHA-256 mismatch" }

        $selectorRejected = $false
        try { Find-ReleaseAsset $parsed "fl-wheel" "windows" "x86_64" $null | Out-Null }
        catch { $selectorRejected = $true }
        if (-not $selectorRejected) { throw "offline negative fixture accepted the wrong selector" }
        Ok "offline release resolver positive and negative fixtures passed"
    } finally {
        if (Test-Path -LiteralPath $tempDir) {
            Remove-Item -LiteralPath $tempDir -Recurse -Force
        }
    }
}

switch ($Mode) {
    "doctor" { Doctor }
    "self-test" { Invoke-ResolverSelfTest }
    "setup" {
        Assert-DockerReady
        Say "step 1: download and verify the $Version node image"
        $nodeImage = Get-VerifiedNodeImage
        Install-VerifiedNodeImage $nodeImage

        if ($BuildFromSource -eq "1") {
            if ($Role -eq "node") {
                Warn "native Windows uses the prebuilt node image; source node builds require WSL2"
            } else {
                Say "step 2: Python virtualenv"
                Setup-Venv
                Say "step 3: Python source-build dependencies (explicit developer mode)"
                Install-SourcePythonDependencies
                Say "step 4: source-build privacy wheel"
                Install-PrivacyWheelFromSource
            }
        } else {
            if ($Role -ne "node") {
                Assert-NativePythonConvenience
                Say "step 2: Python virtualenv"
                Setup-Venv
                Say "step 3: download and verify release wheels"
                $flWheel = Resolve-PrebuiltFlWheel
                $privacyWheel = Resolve-PrebuiltPrivacyWheel
                $pythonLock = Resolve-PrebuiltPythonLock
                Say "step 4: install the $Role runtime (binary wheels only)"
                Install-ReleasePythonDependencies $flWheel $pythonLock
                Install-CpuOnlyTorch
                Install-PrebuiltPrivacyWheel $privacyWheel
                Write-NativeInstallReceipt $flWheel $privacyWheel $pythonLock
            }
        }
        Doctor
    }
    default {
        Write-Host "usage: .\scripts\setup.ps1 [setup|doctor] [--role node|aggregator|worker]"
        exit 2
    }
}
