"""Ship the canonical verifier loop alongside PoTT's other fingerprint inputs."""

from pathlib import Path

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class ProfileSourcesHook(BuildHookInterface):
    def initialize(self, version, build_data):
        # Editable installs execute the checkout. A wheel built from an sdist
        # must use the file inside that sdist, never a sibling of the unpack dir.
        if version == "editable":
            return
        project = Path(self.root)
        member = "flchain_fl/_profile_sources/verifier_loop.py"
        if (project / "PKG-INFO").is_file():
            if not (project / member).is_file():
                raise FileNotFoundError(
                    f"missing verifier in source distribution: {member}"
                )
            return
        if (project / member).exists():
            raise ValueError(f"unexpected staged verifier in checkout: {member}")
        verifier = project.parent / "scripts" / "verifier_loop.py"
        if not verifier.is_file():
            raise FileNotFoundError(f"missing verifier source: {verifier}")
        build_data["force_include"][str(verifier)] = member
