"""The installed and source profiles bind the same files, including the sidecar."""

import hashlib
import shutil
from pathlib import Path

import pytest
from flchain_fl import runtime_profile

ROOT = Path(__file__).resolve().parents[2]

VERIFIER = "scripts/verifier_loop.py"


def _stage(package: Path, monkeypatch):
    for name in runtime_profile.RUNTIME_SOURCE_FILES:
        dest = (
            package / "_profile_sources" / "verifier_loop.py"
            if name == VERIFIER
            else package / name.removeprefix("fl/flchain_fl/")
        )
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, dest)
    monkeypatch.setattr(
        runtime_profile, "__file__", str(package / "runtime_profile.py")
    )
    return package / "_profile_sources" / "verifier_loop.py"


def test_installed_profile_binds_raw_bytes_under_imported_package(
    tmp_path, monkeypatch
):
    expected = {
        name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
        for name in runtime_profile.RUNTIME_SOURCE_FILES
    }
    assert runtime_profile.source_digests() == expected
    package = tmp_path / "site-packages" / "flchain_fl"
    sidecar = _stage(package, monkeypatch)
    assert runtime_profile.source_digests() == expected
    for key, member in [
        (VERIFIER, sidecar),
        ("fl/flchain_fl/worker.py", package / "worker.py"),
    ]:
        member.write_bytes(member.read_bytes().replace(b"\n", b"\r\n"))
        expected[key] = hashlib.sha256(member.read_bytes()).hexdigest()
        assert runtime_profile.source_digests() == expected


@pytest.mark.parametrize("name", [VERIFIER, "fl/flchain_fl/worker.py"])
def test_missing_install_input_never_uses_nearby_source(tmp_path, monkeypatch, name):
    package = tmp_path / "site-packages" / "flchain_fl"
    sidecar = _stage(package, monkeypatch)
    (sidecar if name == VERIFIER else package / "worker.py").unlink()
    # Place a byte-identical decoy where the old checkout-relative code looked.
    (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ROOT / name, tmp_path / name)
    monkeypatch.chdir(ROOT)
    with pytest.raises(RuntimeError, match="cannot fingerprint required PoTT"):
        runtime_profile.source_digests()


def test_checkout_with_an_extra_staged_sidecar_is_ambiguous(tmp_path, monkeypatch):
    package = tmp_path / "fl" / "flchain_fl"
    _stage(package, monkeypatch)
    (package.parent / "pyproject.toml").touch()
    with pytest.raises(RuntimeError, match="ambiguous PoTT verifier"):
        runtime_profile.source_digests()


def test_running_verifier_must_match_profile(tmp_path, monkeypatch):
    pytest.importorskip("torch")
    monkeypatch.syspath_prepend(str(ROOT))
    from scripts import verifier_loop

    other = tmp_path / "verifier_loop.py"
    other.write_bytes((ROOT / VERIFIER).read_bytes() + b"\n# different checkout\n")
    monkeypatch.setattr(verifier_loop, "__file__", str(other))
    derive = verifier_loop._derive_local_runtime_fingerprint
    derive.cache_clear()
    try:
        with pytest.raises(RuntimeError, match="running verifier does not match"):
            derive("demo", 8, 10.0, 16)
    finally:
        derive.cache_clear()
