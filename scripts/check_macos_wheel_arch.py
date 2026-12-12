"""Verify wheel tags and Mach-O slices match the requested macOS architecture."""

from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
from pathlib import Path
from zipfile import BadZipFile, ZipFile


EXPECTED_ARCH = {
    "macos-aarch64": "arm64",
    "macos-x86_64": "x86_64",
}


def _platform_architecture(platform_tag: str) -> str:
    if platform_tag.startswith("macosx_") and platform_tag.endswith("_arm64"):
        return "arm64"
    if platform_tag.startswith("macosx_") and platform_tag.endswith("_x86_64"):
        return "x86_64"
    raise ValueError(f"wheel has an unsupported macOS platform tag: {platform_tag}")


def _wheel_architecture(filename: str) -> str:
    if not filename.endswith(".whl"):
        raise ValueError(f"not a wheel file: {filename}")
    platform_tag = filename[:-4].rsplit("-", 1)[-1]
    return _platform_architecture(platform_tag)


def verify_wheel(
    wheel_path: Path,
    matrix_platform: str,
    *,
    lipo_runner=subprocess.run,
) -> None:
    try:
        expected_arch = EXPECTED_ARCH[matrix_platform]
    except KeyError as exc:
        raise ValueError(f"unsupported macOS matrix platform: {matrix_platform}") from exc

    filename_arch = _wheel_architecture(wheel_path.name)
    if filename_arch != expected_arch:
        raise ValueError(
            f"{matrix_platform} requires {expected_arch}, got {filename_arch}"
        )
    print(f"Wheel filename architecture: {filename_arch}")

    try:
        with ZipFile(wheel_path) as wheel:
            metadata_paths = [
                name for name in wheel.namelist() if name.endswith(".dist-info/WHEEL")
            ]
            if len(metadata_paths) != 1:
                raise ValueError(
                    f"expected one wheel metadata file, found {len(metadata_paths)}"
                )
            metadata = wheel.read(metadata_paths[0]).decode("utf-8")
            tags = [
                line.partition(":")[2].strip()
                for line in metadata.splitlines()
                if line.startswith("Tag:")
            ]
            if not tags:
                raise ValueError("wheel metadata contains no platform tags")
            for tag in tags:
                tag_arch = _platform_architecture(tag.rsplit("-", 1)[-1])
                if tag_arch != expected_arch:
                    raise ValueError(
                        f"{matrix_platform} requires {expected_arch} wheel metadata, "
                        f"got {tag_arch}"
                    )
                print(f"Wheel metadata tag: {tag}")

            binaries = [
                name
                for name in wheel.namelist()
                if name.endswith((".so", ".dylib")) and not name.endswith("/")
            ]
            if not binaries:
                raise ValueError("wheel contains no native extension binaries")

            with tempfile.TemporaryDirectory() as temp_dir:
                temp_root = Path(temp_dir)
                for index, binary in enumerate(binaries):
                    binary_path = temp_root / f"{index}-{Path(binary).name}"
                    binary_path.write_bytes(wheel.read(binary))
                    result = lipo_runner(
                        ["lipo", "-archs", str(binary_path)],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    if result.returncode != 0:
                        detail = result.stderr.strip() or result.stdout.strip()
                        raise ValueError(f"lipo could not inspect {binary}: {detail}")
                    binary_arches = result.stdout.split()
                    if binary_arches != [expected_arch]:
                        raise ValueError(
                            f"{matrix_platform} requires {expected_arch} binary slices, "
                            f"got {' '.join(binary_arches) or 'none'} in {binary}"
                        )
                    print(f"{binary}: {', '.join(binary_arches)}")
    except BadZipFile as exc:
        raise ValueError(f"invalid wheel archive: {wheel_path}") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("platform", choices=EXPECTED_ARCH)
    parser.add_argument("dist", type=Path)
    args = parser.parse_args(argv)

    wheels = sorted(args.dist.glob("flchain_privacy*.whl"))
    if len(wheels) != 1:
        parser.error(f"expected one flchain_privacy wheel in {args.dist}, found {len(wheels)}")

    try:
        verify_wheel(wheels[0], args.platform)
    except (OSError, ValueError) as exc:
        print(f"macOS wheel architecture check failed: {exc}", file=sys.stderr)
        return 1

    print(f"{wheels[0].name} contains only {EXPECTED_ARCH[args.platform]} binaries")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
