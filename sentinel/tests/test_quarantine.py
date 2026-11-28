"""Quarantine. Uses a harmless file on a TEST blocklist, never EICAR on disk (issue #11)."""
import os
import unittest
from unittest import mock

from helpers import Base
from sentinel import quarantine as Q

HARMLESS = b"harmless quarantine test fixture\n"


class Quarantine(Base):
    def blocked_file(self, name="sample.bin", data=HARMLESS):
        self.block(data)
        p = self.write(name, data)
        return p, self.scanner().scan_path(p)

    def test_roundtrip(self):
        p, v = self.blocked_file()
        self.assertEqual(v.verdict, "USER_BLOCKED")
        q = Q.quarantine(p, v, self.home / "q")
        self.assertFalse(p.exists())
        self.assertNotIn(HARMLESS, q.read_bytes())
        self.assertEqual(Q.restore(v.sha256, self.home / "q"), p)
        self.assertEqual(p.read_bytes(), HARMLESS)

    def test_refuses_weak_verdict(self):
        p = self.write("t.txt", b"hello")
        with self.assertRaises(Q.QuarantineError):
            Q.quarantine(p, self.scanner().scan_path(p), self.home / "q")

    def test_refuses_changed_file(self):
        p, v = self.blocked_file()
        p.write_bytes(HARMLESS + b" ")
        with self.assertRaises(Q.QuarantineError):
            Q.quarantine(p, v, self.home / "q")
        self.assertTrue(p.exists())

    def test_refuses_windows_folder(self):
        win = self.dir / "Windows"; win.mkdir()
        self.block(HARMLESS)
        p = win / "sample.bin"; p.write_bytes(HARMLESS)
        v = self.scanner().scan_path(p)
        with mock.patch.dict(os.environ, {"SystemRoot": str(win)}):
            with self.assertRaises(Q.QuarantineError):
                Q.quarantine(p, v, self.home / "q", force=True)


if __name__ == "__main__":
    unittest.main()
