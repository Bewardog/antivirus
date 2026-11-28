"""Issue #14 (0.5.1): only Sentinel's own UNMODIFIED files are skipped, checked by hash."""
import shutil
import subprocess
import sys
import unittest
from unittest import mock

from helpers import Base, ROOT
from sentinel import scanner as S


class SelfExclusion(Base):
    def test_manifest_is_up_to_date(self):
        r = subprocess.run([sys.executable, str(ROOT / "tools" / "make_manifest.py"), "--check"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, "run: python tools/make_manifest.py")

    def test_unmodified_rule_file_is_skipped(self):
        v = self.scanner().scan_path(ROOT / "sentinel" / "rules" / "core.yar")
        self.assertEqual(v.verdict, "SKIPPED")

    def test_modified_own_file_is_scanned(self):
        target = ROOT / "sentinel" / "rules" / "core.yar"
        with mock.patch.dict(S._manifest(), {"sentinel/rules/core.yar": "0" * 64}):
            v = self.scanner().scan_path(target)
        self.assertNotEqual(v.verdict, "SKIPPED")

    def test_unexpected_file_inside_package_is_scanned(self):
        stray = ROOT / "sentinel" / "rules" / "zz_unexpected_test_file.bin"
        try:
            shutil.copy(ROOT / "tests" / "helpers.py", stray)
            v = self.scanner().scan_path(stray)
            self.assertNotEqual(v.verdict, "SKIPPED")
        finally:
            stray.unlink(missing_ok=True)

    def test_crlf_checkout_still_matches(self):
        p = ROOT / "sentinel" / "rules" / "core.yar"
        lf = p.read_bytes().replace(b"\r\n", b"\n")          # the checkout may already be CRLF (Windows CI)
        crlf = self.write("core.yar", lf.replace(b"\n", b"\r\n"))
        self.assertEqual(S._normalised_sha(crlf), S._manifest()["sentinel/rules/core.yar"])


if __name__ == "__main__":
    unittest.main()
