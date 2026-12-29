"""Check the actual project and vendored license texts in a built wheel."""
import sys
import zipfile
from pathlib import Path


def normalized(payload):
    # Windows checkout may use CRLF. Never ignore other text changes.
    return payload.replace(b"\r\n", b"\n")


def check(path):
    root = Path(__file__).resolve().parents[1]
    with zipfile.ZipFile(path) as wheel:
        expected = normalized((root / "LICENSE").read_bytes())
        candidates = [name for name in wheel.namelist()
                      if ".dist-info/" in name and name.endswith("/LICENSE")]
        if not any(normalized(wheel.read(name)) == expected for name in candidates):
            raise SystemExit(f"Missing or incorrect project license in {path}: {candidates}")
        if Path(path).name.startswith("flchain_fl-"):
            key = "flchain_fl/_substrate/LICENSE"
            if normalized(wheel.read(key)) != normalized((root / "fl" / key).read_bytes()):
                raise SystemExit("Substrate client license mismatch")


if __name__ == "__main__":
    _, wheel_path = sys.argv
    check(wheel_path)
