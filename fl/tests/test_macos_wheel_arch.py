from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from zipfile import ZipFile

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.check_macos_wheel_arch import verify_wheel  # noqa: E402


def _write_wheel(path: Path, arch: str, metadata_arch: str | None = None) -> None:
    tag_arch = metadata_arch or arch
    tag = f"cp311-cp311-macosx_11_0_{tag_arch}"
    metadata_path = "flchain_privacy_python-0.1.0.dist-info/WHEEL"
    with ZipFile(path, "w") as wheel:
        wheel.writestr(metadata_path, f"Wheel-Version: 1.0\nTag: {tag}\n")
        wheel.writestr("flchain_privacy.abi3.so", b"native extension")


@pytest.mark.parametrize(
    ("platform", "arch"),
    [("macos-aarch64", "arm64"), ("macos-x86_64", "x86_64")],
)
def test_wheel_architecture_accepts_matching_tags_and_binary(tmp_path, platform, arch):
    wheel = tmp_path / f"flchain_privacy_python-0.1.0-cp311-cp311-macosx_11_0_{arch}.whl"
    _write_wheel(wheel, arch)

    def lipo_runner(command, **kwargs):
        return subprocess.CompletedProcess(command, 0, f"{arch}\n", "")

    verify_wheel(wheel, platform, lipo_runner=lipo_runner)


def test_wheel_architecture_rejects_wrong_wheel_tag(tmp_path):
    wheel = tmp_path / "flchain_privacy_python-0.1.0-cp311-cp311-macosx_11_0_x86_64.whl"
    _write_wheel(wheel, "x86_64")

    with pytest.raises(ValueError, match="requires arm64, got x86_64"):
        verify_wheel(wheel, "macos-aarch64")


def test_wheel_architecture_rejects_wrong_extension_architecture(tmp_path):
    wheel = tmp_path / "flchain_privacy_python-0.1.0-cp311-cp311-macosx_11_0_arm64.whl"
    _write_wheel(wheel, "arm64")

    def lipo_runner(command, **kwargs):
        return subprocess.CompletedProcess(command, 0, "x86_64\n", "")

    with pytest.raises(ValueError, match="requires arm64 binary slices, got x86_64"):
        verify_wheel(wheel, "macos-aarch64", lipo_runner=lipo_runner)


def test_wheel_architecture_rejects_contradictory_metadata(tmp_path):
    wheel = tmp_path / "flchain_privacy_python-0.1.0-cp311-cp311-macosx_11_0_arm64.whl"
    _write_wheel(wheel, "arm64", metadata_arch="x86_64")

    def lipo_runner(command, **kwargs):
        return subprocess.CompletedProcess(command, 0, "arm64\n", "")

    with pytest.raises(ValueError, match="requires arm64 wheel metadata, got x86_64"):
        verify_wheel(wheel, "macos-aarch64", lipo_runner=lipo_runner)


def test_wheel_architecture_rejects_lipo_failure(tmp_path):
    wheel = tmp_path / "flchain_privacy_python-0.1.0-cp311-cp311-macosx_11_0_arm64.whl"
    _write_wheel(wheel, "arm64")

    def lipo_runner(command, **kwargs):
        return subprocess.CompletedProcess(command, 1, "", "not a Mach-O file")

    with pytest.raises(ValueError, match="lipo could not inspect.*not a Mach-O file"):
        verify_wheel(wheel, "macos-aarch64", lipo_runner=lipo_runner)


def test_wheel_architecture_rejects_empty_lipo_output(tmp_path):
    wheel = tmp_path / "flchain_privacy_python-0.1.0-cp311-cp311-macosx_11_0_arm64.whl"
    _write_wheel(wheel, "arm64")

    def lipo_runner(command, **kwargs):
        return subprocess.CompletedProcess(command, 0, "", "")

    with pytest.raises(ValueError, match="requires arm64 binary slices, got none"):
        verify_wheel(wheel, "macos-aarch64", lipo_runner=lipo_runner)


def test_wheel_architecture_rejects_missing_extension_binary(tmp_path):
    wheel = tmp_path / "flchain_privacy_python-0.1.0-cp311-cp311-macosx_11_0_arm64.whl"
    with ZipFile(wheel, "w") as archive:
        archive.writestr(
            "flchain_privacy_python-0.1.0.dist-info/WHEEL",
            "Wheel-Version: 1.0\nTag: cp311-cp311-macosx_11_0_arm64\n",
        )

    with pytest.raises(ValueError, match="no native extension binaries"):
        verify_wheel(wheel, "macos-aarch64")


def test_wheel_architecture_fails_closed_when_lipo_cannot_run(tmp_path):
    wheel = tmp_path / "flchain_privacy_python-0.1.0-cp311-cp311-macosx_11_0_arm64.whl"
    _write_wheel(wheel, "arm64")

    def lipo_runner(command, **kwargs):
        raise FileNotFoundError("lipo")

    with pytest.raises(FileNotFoundError, match="lipo"):
        verify_wheel(wheel, "macos-aarch64", lipo_runner=lipo_runner)
