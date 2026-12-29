"""Fail before publishing a wheel missing its license payload."""
import sys
import zipfile
from pathlib import Path


def check(path):
    root = Path(__file__).resolve().parents[1]
    with zipfile.ZipFile(path) as wheel:
        expected = (root / "LICENSE").read_text().strip()
        if not any(".dist-info/" in name and name.endswith("/LICENSE")
                   and wheel.read(name).decode().strip() == expected for name in wheel.namelist()):
            raise SystemExit(f"Missing project license in {path}")
        if Path(path).name.startswith("flchain_fl-"):
            key = "flchain_fl/_substrate/LICENSE"
            if wheel.read(key) != (root / "fl" / key).read_bytes():
                raise SystemExit("Substrate client license mismatch")


if __name__ == "__main__":
    _, wheel_path = sys.argv
    check(wheel_path)
