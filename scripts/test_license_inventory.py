"""Regression checks, run with python3 scripts/test_license_inventory.py."""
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

    def test_missing_wheel_license(self):
        p = self.tmp / "privacy.whl"
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("p.dist-info/licenses/LICENSE", "wrong")
        with self.assertRaises(SystemExit):
            wheel.check(p)


if __name__ == "__main__":
    unittest.main()
