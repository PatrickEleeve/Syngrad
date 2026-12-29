"""Regression checks, run with python3 scripts/test_license_inventory.py."""
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import license_inventory as audit
import check_wheel_license as wheel


class LicenseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def test_compound_declarations(self):
        self.assertEqual(audit.classify("Apache-2.0 OR MIT"), "standard")
        for v in ("LGPL-3.0-only", "MIT AND GPL-2.0-only", "LicenseRef-NVIDIA-Proprietary",
                  "GPL-3.0-or-later WITH Classpath-exception-2.0", "MPL-2.0", "UNKNOWN"):
            self.assertNotEqual(audit.classify(v), "standard")

    def test_unrecorded_exception(self):
        (self.tmp / "review.tsv").write_text("")
        with patch.object(audit, "DB", self.tmp), self.assertRaises(ValueError):
            audit.check_review({("pypi", "example", "1"): "UNKNOWN"})

    def test_source_header_removed(self):
        p = self.tmp / "a.rs"
        p.write_text("// Copyright Example\nfn main() {}\n")
        old = audit.inputs([p])
        p.write_text("fn main() {}\n")
        with self.assertRaises(ValueError):
            audit.compare(old, audit.inputs([p]))

    def test_lock_change(self):
        p = self.tmp / "deps.lock"
        p.write_text("Example_pkg==1.0\n")
        self.assertIn(("pypi", "example-pkg", "1.0"), audit.packages([p])[0])
        old = audit.inputs([p])
        p.write_text("Example_pkg==2.0\n")
        with self.assertRaises(ValueError):
            audit.compare(old, audit.inputs([p]))
        p.write_text("other @ https://example.org/archive\n")
        with self.assertRaises(ValueError):
            audit.packages([p])

    def test_unrecognized_source(self):
        p = self.tmp / "Cargo.lock"
        p.write_text('[[package]]\nname="other"\nversion="1"\nsource="git+https://example.org"')
        with self.assertRaises(ValueError):
            audit.packages([p])

    def test_evidence_is_required_and_bound_to_lock(self):
        key = ("cargo", "example", "1.0")
        decisions = {key: "reviewed:docs/DEPENDENCY_DECISIONS.md#retain"}
        with patch.object(audit, "DB", self.tmp):
            path = self.tmp / "evidence.tsv"
            path.write_text("")
            with self.assertRaises(ValueError):
                audit.check_evidence(decisions, {})
            path.write_text("\t".join((*key, "a" * 64,
                "https://static.crates.io/crates/example/example-1.0.crate",
                "Cargo.toml", "LICENSE", "MIT", "retain")) + "\n")
            with self.assertRaises(ValueError):
                audit.check_evidence(decisions, {key: "b" * 64})
            audit.check_evidence(decisions, {key: "a" * 64})

    def test_windows_wheel_and_modified_text(self):
        p = self.tmp / "flchain_fl-test.whl"
        key = "flchain_fl/_substrate/LICENSE"
        for extra in (b"", b"amended"):
            with zipfile.ZipFile(p, "w") as z:
                z.writestr("p.dist-info/licenses/LICENSE",
                           Path("LICENSE").read_text().replace("\n", "\r\n").encode() + extra)
                z.writestr(key, (Path("fl") / key).read_text().replace("\n", "\r\n"))
            if extra:
                with self.assertRaises(SystemExit):
                    wheel.check(p)
            else:
                wheel.check(p)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux release images")
    def test_cpu_image(self):
        command = ["sh", "docker/check-cpu-release.sh", str(self.tmp)]
        (self.tmp / "torch/cuda").mkdir(parents=True)
        subprocess.run(command, check=True)
        for file in ("usr/local/cuda/nvcc", "opt/lib/libcudnn.so.9",
                     "lib/python/site-packages/nvidia_cuda_runtime-13.dist-info/METADATA",
                     "lib/python/site-packages/cuda_toolkit-13.dist-info/METADATA"):
            path = self.tmp / file
            path.parent.mkdir(parents=True)
            path.touch()
            result = subprocess.run(command, capture_output=True)
            self.assertEqual(result.returncode, 1)
            self.assertIn(b"Unexpected NVIDIA", result.stderr)
            path.unlink()
            path.parent.rmdir()

    def test_gpu_payload_with_valid_license(self):
        p = self.tmp / "privacy.whl"
        for item in ("lib/libcudart.so.13", "bin/cudnn64_9.dll", "nvidia/cuda/a",
                     "cuda_toolkit-13.0.dist-info/METADATA"):
            with zipfile.ZipFile(p, "w") as z:
                z.write("LICENSE", "p.dist-info/licenses/LICENSE")
                z.writestr(item, "")
            with self.assertRaisesRegex(SystemExit, "GPU payload"):
                wheel.check(p)

    def test_missing_wheel_license(self):
        p = self.tmp / "privacy.whl"
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("p.dist-info/licenses/LICENSE", "wrong")
        with self.assertRaises(SystemExit):
            wheel.check(p)


if __name__ == "__main__":
    unittest.main()
