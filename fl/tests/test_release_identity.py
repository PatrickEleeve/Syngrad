"""Keep package metadata, release guards and installers on the same repository."""

import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PROJECT = tomllib.loads((ROOT / "fl/pyproject.toml").read_text(encoding="utf-8"))["project"]
REPOSITORY = PROJECT["urls"]["Repository"]


@pytest.mark.parametrize("workflow", ["release.yml", "images.yml"])
def test_release_guard_matches_repository(workflow):
    owner_repo = REPOSITORY.removeprefix("https://github.com/").lower()
    source = (ROOT / ".github/workflows" / workflow).read_text(encoding="utf-8")
    assert f'[[ "${{GITHUB_REPOSITORY,,}}" == "{owner_repo}" ]] ||' in source


@pytest.mark.parametrize("installer", ["scripts/lib/release-assets.sh", "scripts/setup.ps1"])
def test_installer_downloads_from_canonical_repository(installer):
    source = (ROOT / installer).read_text(encoding="utf-8")
    assert f'"{REPOSITORY}/releases/download"' in source
