#!/usr/bin/env bash
# Shared, fail-closed release asset resolver for the Unix setup helpers.
# Node-only setup uses curl + the release SHA256SUMS and has no Python
# dependency. Python roles additionally use Python >= 3.11 (standard library
# only) for the richer compatibility manifest.

FLCHAIN_DEFAULT_VERSION="v0.5.0"
FLCHAIN_DEFAULT_RELEASE_BASE_URL="https://github.com/PatrickEleeve/Syngrad/releases/download"
# Native Linux node binaries are built on these exact GNU libc baselines.
# Keep the asset-name contract, release matrix, manifest validator, and docs in
# sync when either baseline changes.
FLCHAIN_LINUX_X86_64_MIN_GLIBC="2.35"
FLCHAIN_LINUX_AARCH64_MIN_GLIBC="2.39"
# Exit status the fetch helpers use when the pinned GitHub Release (or one of
# its assets) does not exist, so callers can say so instead of blaming the
# host platform.
FLCHAIN_RELEASE_MISSING_RC=3

flchain_report_missing_release() {
  local url="$1"
  {
    echo "FLChain release ${FLCHAIN_VERSION:-$FLCHAIN_DEFAULT_VERSION} is not published: $url returned HTTP 404."
    echo "This checkout pins a release that has no GitHub Release yet (see docs/RELEASE.md)."
    echo "Use the developer source build instead (docs/DEPLOYMENT.md, \"Building from source\")."
  } >&2
}

flchain_release_version() {
  local version="${FLCHAIN_VERSION:-$FLCHAIN_DEFAULT_VERSION}"
  if [[ ! "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "FLCHAIN_VERSION must be an explicit stable tag such as v0.5.0 (got: $version)" >&2
    return 1
  fi
  printf '%s\n' "$version"
}

flchain_linux_min_glibc() {
  case "$1" in
    x86_64) printf '%s\n' "$FLCHAIN_LINUX_X86_64_MIN_GLIBC" ;;
    aarch64) printf '%s\n' "$FLCHAIN_LINUX_AARCH64_MIN_GLIBC" ;;
    *)
      echo "Unsupported Linux release architecture: $1" >&2
      return 1
      ;;
  esac
}

flchain_detect_glibc() {
  local value
  command -v getconf >/dev/null 2>&1 || return 1
  value="$(LC_ALL=C getconf GNU_LIBC_VERSION 2>/dev/null)" || return 1
  if [[ ! "$value" =~ ^glibc[[:space:]]+([0-9]+)\.([0-9]+)$ ]]; then
    return 1
  fi
  printf '%s.%s\n' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}"
}

flchain_require_linux_glibc() {
  local arch="$1" minimum detected
  minimum="$(flchain_linux_min_glibc "$arch")"
  if ! detected="$(flchain_detect_glibc)"; then
    echo "The prebuilt Linux/$arch node requires GNU glibc >= $minimum; musl or an unrecognized libc must use the digest-pinned Docker image or an explicit source build" >&2
    return 1
  fi

  local minimum_major="${minimum%%.*}" minimum_minor="${minimum#*.}"
  local detected_major="${detected%%.*}" detected_minor="${detected#*.}"
  if (( 10#$detected_major < 10#$minimum_major )) ||
    (( 10#$detected_major == 10#$minimum_major && 10#$detected_minor < 10#$minimum_minor )); then
    echo "The prebuilt Linux/$arch node requires GNU glibc >= $minimum, but this host has glibc $detected; use the digest-pinned Docker image or an explicit source build" >&2
    return 1
  fi
}

flchain_node_asset_name() {
  local os="$1" arch="$2"
  case "$os/$arch" in
    linux/x86_64)
      printf 'flchain-node-linux-gnu-glibc%s-x86_64\n' "$FLCHAIN_LINUX_X86_64_MIN_GLIBC"
      ;;
    linux/aarch64)
      printf 'flchain-node-linux-gnu-glibc%s-aarch64\n' "$FLCHAIN_LINUX_AARCH64_MIN_GLIBC"
      ;;
    macos/x86_64|macos/aarch64)
      printf 'flchain-node-%s-%s\n' "$os" "$arch"
      ;;
    *)
      echo "Unsupported node release target: $os/$arch" >&2
      return 1
      ;;
  esac
}

flchain_release_platform() {
  local os arch
  case "$(uname -s)" in
    Linux) os="linux" ;;
    Darwin) os="macos" ;;
    *)
      echo "Unsupported release platform: $(uname -s)" >&2
      return 1
      ;;
  esac

  case "$(uname -m)" in
    x86_64|amd64) arch="x86_64" ;;
    arm64|aarch64) arch="aarch64" ;;
    *)
      echo "Unsupported release architecture: $(uname -m)" >&2
      return 1
      ;;
  esac
  if [[ "$os" == "linux" ]]; then
    flchain_require_linux_glibc "$arch"
  fi
  printf '%s\t%s\n' "$os" "$arch"
}

# Wheel compatibility follows the selected Python interpreter, which may have
# a different architecture from the host kernel (for example under Rosetta).
flchain_python_release_platform() {
  local python_bin="$1"
  "$python_bin" - <<'PY'
import platform
import sys

if sys.platform.startswith("linux"):
    operating_system = "linux"
elif sys.platform == "darwin":
    operating_system = "macos"
else:
    raise SystemExit(f"unsupported Python release platform: {sys.platform}")

machine = platform.machine().lower()
if machine in {"x86_64", "amd64"}:
    architecture = "x86_64"
elif machine in {"arm64", "aarch64"}:
    architecture = "aarch64"
else:
    raise SystemExit(f"unsupported Python release architecture: {machine}")
print(f"{operating_system}\t{architecture}")
PY
}

flchain_release_cache_dir() {
  local version="$1"
  local cache_root="${FLCHAIN_RELEASE_CACHE_ROOT:-${XDG_CACHE_HOME:-${HOME:?HOME is required}/.cache}/flchain/releases}"
  printf '%s/%s\n' "${cache_root%/}" "$version"
}

FLCHAIN_RELEASE_MAX_BYTES="${FLCHAIN_RELEASE_MAX_BYTES:-536870912}"

flchain_require_release_url() {
  local url="$1"
  case "$url" in
    https://*) ;;
    http://*)
      if [[ "${FLCHAIN_ALLOW_INSECURE_RELEASE_URL:-0}" != "1" ]]; then
        echo "Release downloads require HTTPS; set FLCHAIN_ALLOW_INSECURE_RELEASE_URL=1 only for a trusted local test mirror" >&2
        return 1
      fi
      ;;
    *)
      echo "Release downloads require an HTTPS URL (got: $url)" >&2
      return 1
      ;;
  esac
}

flchain_release_max_bytes() {
  local max_bytes="${FLCHAIN_RELEASE_MAX_BYTES:-536870912}"
  if [[ ! "$max_bytes" =~ ^[1-9][0-9]*$ ]]; then
    echo "FLCHAIN_RELEASE_MAX_BYTES must be a positive integer (got: $max_bytes)" >&2
    return 1
  fi
  printf '%s\n' "$max_bytes"
}

flchain_download_file() {
  local python_bin="$1" url="$2" destination="$3"
  local allow_insecure="${FLCHAIN_ALLOW_INSECURE_RELEASE_URL:-0}"
  local max_bytes
  flchain_require_release_url "$url" || return $?
  max_bytes="$(flchain_release_max_bytes)" || return $?
  "$python_bin" - "$url" "$destination" "$allow_insecure" "$max_bytes" <<'PY'
import pathlib
import sys
import urllib.error
import urllib.parse
import urllib.request

url, destination, allow_insecure_raw, max_bytes_raw = sys.argv[1:]
allow_insecure = allow_insecure_raw == "1"
max_bytes = int(max_bytes_raw)
allowed_schemes = {"https", "http"} if allow_insecure else {"https"}


def check_scheme(target: str, *, context: str) -> None:
    scheme = urllib.parse.urlsplit(target).scheme.lower()
    if scheme not in allowed_schemes:
        raise SystemExit(
            f"release download refused non-HTTPS {context}: {target}"
        )


class StrictRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        scheme = urllib.parse.urlsplit(resolved).scheme.lower()
        if scheme not in allowed_schemes:
            raise urllib.error.URLError(
                f"refusing non-HTTPS redirect to {resolved}"
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


check_scheme(url, context="URL")
opener = urllib.request.build_opener(StrictRedirectHandler())
request = urllib.request.Request(
    url, headers={"User-Agent": "FLChain-release-installer/1"}
)
dest_path = pathlib.Path(destination)
total = 0
try:
    with opener.open(request, timeout=60) as response:
        check_scheme(response.geturl(), context="final URL")
        raw_length = response.headers.get("Content-Length")
        if raw_length is not None:
            try:
                content_length = int(raw_length)
            except ValueError:
                content_length = None
            if content_length is not None and content_length > max_bytes:
                raise SystemExit(
                    f"release download exceeds size limit ({content_length} > {max_bytes} bytes): {url}"
                )
        with dest_path.open("wb") as handle:
            while True:
                chunk = response.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise SystemExit(
                        f"release download exceeds size limit ({max_bytes} bytes): {url}"
                    )
                handle.write(chunk)
except urllib.error.HTTPError as exc:
    dest_path.unlink(missing_ok=True)
    if exc.code == 404:
        sys.exit(3)
    raise SystemExit(f"release download failed (HTTP {exc.code}): {url}")
except BaseException:
    dest_path.unlink(missing_ok=True)
    raise
if total == 0:
    dest_path.unlink(missing_ok=True)
    raise SystemExit(f"release download was empty: {url}")
PY
  local rc=$?
  if [[ "$rc" == "$FLCHAIN_RELEASE_MISSING_RC" ]]; then
    flchain_report_missing_release "$url"
  fi
  return "$rc"
}

flchain_download_file_curl() {
  local url="$1" destination="$2"
  local allow_insecure="${FLCHAIN_ALLOW_INSECURE_RELEASE_URL:-0}"
  local max_bytes proto_args=()
  flchain_require_release_url "$url" || return $?
  max_bytes="$(flchain_release_max_bytes)" || return $?
  if ! command -v curl >/dev/null 2>&1; then
    echo "curl is required for the Python-free node installer; use the digest-pinned Docker image if curl is unavailable" >&2
    return 1
  fi
  if [[ "$allow_insecure" == "1" ]]; then
    proto_args=(--proto '=http,https' --proto-redir '=http,https')
  else
    proto_args=(--proto '=https' --proto-redir '=https' --tlsv1.2)
  fi
  local status
  if ! status="$(curl --location --silent --show-error \
    "${proto_args[@]}" \
    --max-filesize "$max_bytes" \
    --connect-timeout 15 --max-time 120 \
    --user-agent 'FLChain-release-installer/1' \
    --write-out '%{http_code}' \
    --output "$destination" "$url")"; then
    rm -f "$destination"
    echo "release download failed: $url" >&2
    return 1
  fi
  if [[ "$status" == "404" ]]; then
    rm -f "$destination"
    flchain_report_missing_release "$url"
    return "$FLCHAIN_RELEASE_MISSING_RC"
  fi
  if [[ "$status" != "200" ]]; then
    rm -f "$destination"
    echo "release download failed (HTTP $status): $url" >&2
    return 1
  fi
  if [[ ! -s "$destination" ]]; then
    rm -f "$destination"
    echo "release download was empty: $url" >&2
    return 1
  fi
  local actual_size
  actual_size="$(wc -c < "$destination" | tr -d '[:space:]')"
  if (( actual_size > max_bytes )); then
    rm -f "$destination"
    echo "release download exceeds size limit ($actual_size > $max_bytes bytes): $url" >&2
    return 1
  fi
}

flchain_sha256() {
  local path="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$path" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$path" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 -r "$path" | awk '{print $1}'
  else
    echo "No SHA-256 implementation found (sha256sum, shasum, or openssl is required)" >&2
    return 1
  fi
}

flchain_verify_sha256() {
  local path="$1" expected="$2" actual
  actual="$(flchain_sha256 "$path")"
  if [[ "$actual" != "$expected" ]]; then
    echo "SHA-256 mismatch for $path" >&2
    echo "  expected: $expected" >&2
    echo "  actual:   $actual" >&2
    return 1
  fi
}

flchain_manifest_asset() {
  local python_bin="$1" root_dir="$2" manifest_path="$3" version="$4"
  local kind="$5" os="$6" arch="$7" python_abi="$8"
  "$python_bin" - "$root_dir/protocol/current-capabilities.json" "$manifest_path" \
    "$version" "$kind" "$os" "$arch" "$python_abi" <<'PY'
import json
import pathlib
import re
import sys

(
    capabilities_path,
    manifest_path,
    version,
    kind,
    operating_system,
    architecture,
    python_abi,
) = sys.argv[1:]

try:
    capabilities = json.loads(pathlib.Path(capabilities_path).read_text(encoding="utf-8"))
except (OSError, ValueError) as exc:
    raise SystemExit(f"cannot read current protocol capabilities: {exc}")
try:
    manifest = json.loads(pathlib.Path(manifest_path).read_text(encoding="utf-8"))
except (OSError, ValueError) as exc:
    raise SystemExit(f"invalid release-manifest.json: {exc}")

if (
    not isinstance(manifest, dict)
    or type(manifest.get("schema_version")) is not int
    or manifest.get("schema_version") != 1
):
    raise SystemExit("release manifest schema_version must be 1")
required_manifest_fields = {
    "schema_version",
    "release_version",
    "git_sha",
    "runtime_spec_version",
    "fl_protocol_version",
    "assets",
    "oci_images",
}
if set(manifest) != required_manifest_fields:
    raise SystemExit("release manifest fields differ from schema")
if manifest.get("release_version") != version:
    raise SystemExit(
        f"release manifest version mismatch: expected {version}, "
        f"got {manifest.get('release_version')!r}"
    )

for field in ("runtime_spec_version", "fl_protocol_version"):
    expected = capabilities.get(field)
    actual = manifest.get(field)
    if not isinstance(expected, int) or isinstance(expected, bool):
        raise SystemExit(f"current protocol capabilities has no valid {field}")
    if type(actual) is not int or actual != expected:
        raise SystemExit(
            f"release manifest {field} mismatch: expected {expected}, got {actual!r}"
        )

git_sha = manifest.get("git_sha")
if not isinstance(git_sha, str) or re.fullmatch(r"[0-9a-f]{40}", git_sha) is None:
    raise SystemExit("release manifest git_sha must be 40 lowercase hexadecimal characters")

safe_name = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+\-]*")
hash_re = re.compile(r"[0-9a-f]{64}")
assets = manifest.get("assets")
if not isinstance(assets, list) or not assets:
    raise SystemExit("release manifest assets must be a non-empty array")

seen_names = set()
platform_keys = set()
for index, asset in enumerate(assets):
    if not isinstance(asset, dict):
        raise SystemExit(f"release manifest assets[{index}] must be an object")
    if set(asset) != {"kind", "os", "arch", "python_abi", "name", "sha256"}:
        raise SystemExit(f"release manifest assets[{index}] fields differ from schema")
    name = asset.get("name")
    digest = asset.get("sha256")
    if not isinstance(name, str) or safe_name.fullmatch(name) is None:
        raise SystemExit(f"release manifest assets[{index}].name is unsafe or missing")
    if name in seen_names:
        raise SystemExit(f"release manifest contains duplicate asset name: {name}")
    seen_names.add(name)
    platform_key = (
        asset.get("kind"),
        asset.get("os"),
        asset.get("arch"),
        asset.get("python_abi"),
    )
    if platform_key in platform_keys:
        raise SystemExit(f"release manifest contains duplicate asset selector: {platform_key}")
    platform_keys.add(platform_key)
    if not isinstance(digest, str) or hash_re.fullmatch(digest) is None:
        raise SystemExit(f"release manifest asset {name} has no valid SHA-256")
    if asset.get("kind") not in {
        "node",
        "privacy-wheel",
        "fl-wheel",
        "python-lock",
        "chain-spec",
    }:
        raise SystemExit(f"release manifest asset {name} has an unknown kind")
    if asset.get("os") not in {"linux", "macos", "windows", "any"}:
        raise SystemExit(f"release manifest asset {name} has an unknown OS")
    if asset.get("arch") not in {"x86_64", "aarch64", "any"}:
        raise SystemExit(f"release manifest asset {name} has an unknown architecture")
    abi = asset.get("python_abi")
    if asset.get("kind") in {"node", "chain-spec"} and abi is not None:
        raise SystemExit(f"release manifest non-wheel asset {name} must have null python_abi")
    if asset.get("kind") == "privacy-wheel" and (
        not isinstance(abi, str) or re.fullmatch(r"cp[0-9]{3}", abi) is None
    ):
        raise SystemExit(f"release manifest wheel asset {name} has no valid python_abi")
    if asset.get("kind") == "node":
        if asset.get("os") not in {"linux", "macos"} or asset.get("arch") == "any":
            raise SystemExit(f"release manifest node asset {name} has an unsupported target")
        expected_names = {
            ("linux", "x86_64"): "flchain-node-linux-gnu-glibc2.35-x86_64",
            ("linux", "aarch64"): "flchain-node-linux-gnu-glibc2.39-aarch64",
            ("macos", "x86_64"): "flchain-node-macos-x86_64",
            ("macos", "aarch64"): "flchain-node-macos-aarch64",
        }
        expected_name = expected_names.get((asset.get("os"), asset.get("arch")))
        if name != expected_name:
            raise SystemExit(
                f"release manifest node asset name mismatch: expected {expected_name}, got {name}"
            )
    if asset.get("kind") == "privacy-wheel" and (
        asset.get("os") == "any" or asset.get("arch") == "any"
    ):
        raise SystemExit(f"release manifest wheel asset {name} has an unsupported target")
    if asset.get("kind") == "privacy-wheel" and not (
        name.startswith("flchain_privacy_python-") and name.endswith(".whl")
    ):
        raise SystemExit(f"release manifest wheel asset {name} has an unexpected filename")
    if asset.get("kind") == "fl-wheel":
        expected_fl_wheel = f"flchain_fl-{version.removeprefix('v')}-py3-none-any.whl"
        if (
            asset.get("os") != "any"
            or asset.get("arch") != "any"
            or abi is not None
            or name != expected_fl_wheel
        ):
            raise SystemExit(
                "release manifest FL package wheel must use selector any/any/null "
                f"and filename {expected_fl_wheel}"
            )
    if asset.get("kind") == "python-lock":
        expected_lock = f"flchain-native-python-lock-{version}.toml"
        if (
            asset.get("os") != "any"
            or asset.get("arch") != "any"
            or abi is not None
            or name != expected_lock
        ):
            raise SystemExit(
                "release manifest native Python lock must use selector any/any/null "
                f"and filename {expected_lock}"
            )

chain_specs = [
    asset
    for asset in assets
    if asset.get("kind") == "chain-spec"
    and asset.get("os") == "any"
    and asset.get("arch") == "any"
    and asset.get("python_abi") is None
    and asset.get("name") == f"flchain-public-testnet-raw-{version}.json"
]
if len(chain_specs) != 1:
    raise SystemExit("release manifest must contain exactly one canonical public testnet chain spec")

required_nodes = {
    ("node", os_name, architecture, None)
    for os_name in ("linux", "macos")
    for architecture in ("x86_64", "aarch64")
}
missing_nodes = required_nodes - platform_keys
if missing_nodes:
    raise SystemExit(f"release manifest is missing node targets: {sorted(missing_nodes)}")
required_wheels = {
    ("privacy-wheel", os_name, architecture, abi)
    for abi in ("cp311", "cp312", "cp313")
    for os_name, architecture in (
        ("linux", "x86_64"),
        ("linux", "aarch64"),
        ("macos", "x86_64"),
        ("macos", "aarch64"),
        ("windows", "x86_64"),
    )
}
missing_wheels = required_wheels - platform_keys
if missing_wheels:
    raise SystemExit(f"release manifest is missing privacy wheel targets: {sorted(missing_wheels)}")
required_fl_wheel = ("fl-wheel", "any", "any", None)
if required_fl_wheel not in platform_keys:
    raise SystemExit("release manifest is missing the pure-Python FL package wheel")
required_python_lock = ("python-lock", "any", "any", None)
if required_python_lock not in platform_keys:
    raise SystemExit("release manifest is missing the native Python dependency lock")

images = manifest.get("oci_images")
if not isinstance(images, list):
    raise SystemExit("release manifest oci_images must be an array")
expected_components = {"node", "worker", "aggregator", "monitor"}
expected_repositories = {
    component: f"ghcr.io/patrickeleeve/flchain-{component}"
    for component in expected_components
}
found_components = set()
for index, image in enumerate(images):
    if not isinstance(image, dict):
        raise SystemExit(f"release manifest oci_images[{index}] must be an object")
    if set(image) != {"component", "repository", "tags", "digest"}:
        raise SystemExit(f"release manifest oci_images[{index}] fields differ from schema")
    component = image.get("component")
    repository = image.get("repository")
    tags = image.get("tags")
    digest = image.get("digest")
    if component not in expected_components or component in found_components:
        raise SystemExit("release manifest has an unknown or duplicate OCI component")
    found_components.add(component)
    if repository != expected_repositories.get(component):
        raise SystemExit(f"release manifest OCI repository for {component} is invalid")
    if tags != [version, f"sha-{git_sha}"]:
        raise SystemExit(f"release manifest OCI tags for {component} are incomplete")
    if not isinstance(digest, str) or re.fullmatch(r"sha256:[0-9a-f]{64}", digest) is None:
        raise SystemExit(f"release manifest OCI digest for {component} is invalid")
if found_components != expected_components:
    missing = ", ".join(sorted(expected_components - found_components))
    raise SystemExit(f"release manifest is missing OCI components: {missing}")

wanted_abi = None if python_abi == "-" else python_abi
matches = [
    asset
    for asset in assets
    if asset.get("kind") == kind
    and asset.get("os") == operating_system
    and asset.get("arch") == architecture
    and asset.get("python_abi") == wanted_abi
]
if len(matches) != 1:
    raise SystemExit(
        "release manifest must contain exactly one matching asset for "
        f"kind={kind}, os={operating_system}, arch={architecture}, "
        f"python_abi={wanted_abi!r}; found {len(matches)}"
    )

asset = matches[0]
print(f"{asset['name']}\t{asset['sha256']}")
PY
}

# Downloads and verifies exactly one release asset. The verified cache path is
# printed on stdout; status is printed on stderr so callers can capture it.
flchain_fetch_release_asset() {
  local python_bin="$1" root_dir="$2" kind="$3" os="$4" arch="$5" python_abi="$6"
  local version release_base cache_dir
  version="$(flchain_release_version)"
  release_base="${FLCHAIN_RELEASE_BASE_URL:-$FLCHAIN_DEFAULT_RELEASE_BASE_URL}"
  release_base="${release_base%/}"
  cache_dir="$(flchain_release_cache_dir "$version")"

  (
    set -euo pipefail
    # temp_dir is deliberately not local: errexit unwinds function locals
    # before the subshell's EXIT trap runs. The subshell keeps it private.
    local manifest_url manifest_path asset_fields asset_name expected_hash
    local asset_url cached_path partial_path
    temp_dir="$(mktemp -d "${TMPDIR:-/tmp}/flchain-release.XXXXXX")"
    trap 'rm -rf "$temp_dir"' EXIT
    manifest_path="$temp_dir/release-manifest.json"
    manifest_url="$release_base/$version/release-manifest.json"
    echo "  downloading release manifest: $version" >&2
    flchain_download_file "$python_bin" "$manifest_url" "$manifest_path" || exit $?
    asset_fields="$(flchain_manifest_asset "$python_bin" "$root_dir" "$manifest_path" \
      "$version" "$kind" "$os" "$arch" "$python_abi")"
    IFS=$'\t' read -r asset_name expected_hash <<<"$asset_fields"
    if [[ -z "$asset_name" || -z "$expected_hash" ]]; then
      echo "release manifest returned an incomplete asset record" >&2
      return 1
    fi

    mkdir -p "$cache_dir"
    cached_path="$cache_dir/$asset_name"
    if [[ -f "$cached_path" ]]; then
      flchain_verify_sha256 "$cached_path" "$expected_hash"
      echo "  using verified cached asset: $cached_path" >&2
    else
      asset_url="$release_base/$version/$asset_name"
      partial_path="$temp_dir/$asset_name"
      echo "  downloading release asset: $asset_name" >&2
      flchain_download_file "$python_bin" "$asset_url" "$partial_path" || exit $?
      flchain_verify_sha256 "$partial_path" "$expected_hash"
      mv "$partial_path" "$cached_path"
      echo "  verified SHA-256: $asset_name" >&2
    fi
    printf '%s\n' "$cached_path"
  )
}

# Python-free node asset resolver. SHA256SUMS is produced only after the sole
# release owner has validated the full compatibility manifest, and the exact
# versioned Release URL is used (never releases/latest). Python roles continue
# to parse release-manifest.json because they need ABI and role selectors.
flchain_fetch_release_checksum_asset() {
  local asset_name="$1"
  if [[ ! "$asset_name" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]*$ ]]; then
    echo "unsafe release asset name: $asset_name" >&2
    return 1
  fi

  local version release_base cache_dir
  version="$(flchain_release_version)"
  release_base="${FLCHAIN_RELEASE_BASE_URL:-$FLCHAIN_DEFAULT_RELEASE_BASE_URL}"
  release_base="${release_base%/}"
  cache_dir="$(flchain_release_cache_dir "$version")"

  (
    set -euo pipefail
    # temp_dir is deliberately not local (see flchain_fetch_release_asset).
    local checksums expected_hash cached_path partial_path
    temp_dir="$(mktemp -d "${TMPDIR:-/tmp}/flchain-node-release.XXXXXX")"
    trap 'rm -rf "$temp_dir"' EXIT
    checksums="$temp_dir/SHA256SUMS"
    echo "  downloading release checksums: $version" >&2
    flchain_download_file_curl "$release_base/$version/SHA256SUMS" "$checksums" || exit $?
    expected_hash="$(awk -v target="./$asset_name" '
      $2 == target { count += 1; value = $1 }
      END { if (count == 1) print value; else exit 1 }
    ' "$checksums")" || {
      echo "SHA256SUMS must contain exactly one record for $asset_name" >&2
      return 1
    }
    if [[ ! "$expected_hash" =~ ^[0-9a-f]{64}$ ]]; then
      echo "SHA256SUMS contains an invalid digest for $asset_name" >&2
      return 1
    fi

    mkdir -p "$cache_dir"
    cached_path="$cache_dir/$asset_name"
    if [[ -f "$cached_path" ]]; then
      flchain_verify_sha256 "$cached_path" "$expected_hash"
      echo "  using release-checksummed cached asset: $cached_path" >&2
    else
      partial_path="$temp_dir/$asset_name"
      echo "  downloading release asset: $asset_name" >&2
      flchain_download_file_curl "$release_base/$version/$asset_name" "$partial_path" || exit $?
      flchain_verify_sha256 "$partial_path" "$expected_hash"
      mv "$partial_path" "$cached_path"
      echo "  verified SHA-256: $asset_name" >&2
    fi
    printf '%s\n' "$cached_path"
  )
}
