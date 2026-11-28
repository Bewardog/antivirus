"""File identity (#2) and quarantine (#3).

Uses a harmless file put on a TEST blocklist, never EICAR on disk (#11).
"""
import json
import os
import pathlib
import time
import unittest
from unittest import mock

from helpers import Base, WEAK
from sentinel import quarantine as Q, trust
from sentinel.identity import StaleVerdict, verify

HARMLESS = b"harmless quarantine test fixture\n"


class Identity(Base):
    def test_verify_passes_for_unchanged_file(self):
        p = self.write("a.bin", WEAK)
        verify(self.scanner().scan_path(p))

    def test_verify_fails_after_modification_or_removal(self):
        p = self.write("a.bin", WEAK)
        v = self.scanner().scan_path(p)
        p.write_bytes(WEAK + b"!")
        with self.assertRaises(StaleVerdict):
            verify(v)
        p.unlink()
        with self.assertRaises(StaleVerdict):
            verify(v)

    def test_cloud_answer_for_other_version_is_ignored(self):
        v = self.scanner().scan_bytes(WEAK, cloud={"sha256": "0" * 64, "malicious": 50, "total": 70})
        self.assertNotIn("reputation", v.layers)
        self.assertIn("different version", v.coverage["virustotal"])

    def test_file_replaced_during_signature_check(self):
        p = self.write("a.bin", WEAK)

        def swap(*a, **k):
            p.write_bytes(WEAK + b"replaced")
            return trust.TrustResult(trust.TRUSTED_SIGNER, "valid", "Microsoft Corporation")
        with mock.patch.object(trust, "evaluate", side_effect=swap):
            v = self.scanner().scan_path(p)
        self.assertEqual(v.trust, trust.UNAVAILABLE)                 # trust not credited
        self.assertEqual(v.verdict, "INCONCLUSIVE")                  # not POSSIBLE_FALSE_POSITIVE

    def test_verdict_records_identity(self):
        p = self.write("a.bin", WEAK)
        v = self.scanner().scan_path(p)
        self.assertEqual(v.identity["sha256"], v.sha256)
        self.assertEqual(len(v.identity["stat"]), 4)


class Quarantine(Base):
    def blocked_file(self, name="sample.bin", data=HARMLESS):
        self.block(data)
        p = self.write(name, data)
        return p, self.scanner().scan_path(p)

    @property
    def q(self):
        return self.home / "q"

    def test_roundtrip_by_operation_id(self):
        p, v = self.blocked_file()
        self.assertEqual(v.verdict, "USER_BLOCKED")
        op = Q.quarantine(p, v, self.q)
        self.assertFalse(p.exists())
        self.assertNotIn(HARMLESS, (op / "payload.qbin").read_bytes())
        rec = json.loads((op / "record.json").read_text())
        self.assertEqual(rec["status"], "complete")
        self.assertIn("not encryption", rec["storage"])
        self.assertEqual(Q.restore(op.name, self.q), p)
        self.assertEqual(p.read_bytes(), HARMLESS)
        self.assertEqual(Q.list_items(self.q), [])

    def test_same_content_in_two_places_does_not_collide(self):
        p1, v1 = self.blocked_file("one.bin")
        (self.dir / "sub").mkdir()
        p2 = self.dir / "sub" / "one.bin"; p2.write_bytes(HARMLESS)
        v2 = self.scanner().scan_path(p2)
        op1, op2 = Q.quarantine(p1, v1, self.q), Q.quarantine(p2, v2, self.q)
        self.assertNotEqual(op1, op2)
        paths = {i["original_path"] for i in Q.list_items(self.q)}
        self.assertEqual(paths, {str(p1.absolute()), str(p2.absolute())})
        with self.assertRaises(Q.QuarantineError) as cm:     # ambiguous by hash -> asks for op id
            Q.restore(v1.sha256, self.q)
        self.assertIn("operation id", str(cm.exception))
        Q.restore(op1.name, self.q); Q.restore(op2.name, self.q)
        self.assertTrue(p1.exists() and p2.exists())

    def test_refuses_weak_verdict(self):
        p = self.write("t.txt", b"hello")
        with self.assertRaises(Q.QuarantineError):
            Q.quarantine(p, self.scanner().scan_path(p), self.q)

    def test_stale_identity_refused_original_kept(self):
        p, v = self.blocked_file()
        p.write_bytes(HARMLESS + b" ")
        with self.assertRaises(StaleVerdict):
            Q.quarantine(p, v, self.q)
        self.assertTrue(p.exists())

    def test_locked_file_rolls_back(self):
        p, v = self.blocked_file()
        with mock.patch.object(pathlib.Path, "unlink", side_effect=PermissionError("in use")):
            with self.assertRaises(Q.QuarantineError) as cm:
                Q.quarantine(p, v, self.q)
        self.assertIn("in use or locked", str(cm.exception))
        self.assertTrue(p.exists())
        self.assertEqual(Q.list_items(self.q), [])

    def test_failed_write_leaves_original(self):
        p, v = self.blocked_file()
        with mock.patch.object(Q, "_write_exclusive", side_effect=OSError("disk full")):
            with self.assertRaises(Q.QuarantineError):
                Q.quarantine(p, v, self.q)
        self.assertEqual(p.read_bytes(), HARMLESS)
        self.assertEqual(list(self.q.iterdir()), [])

    def test_refuses_windows_folder(self):
        win = self.dir / "Windows"; win.mkdir()
        self.block(HARMLESS)
        p = win / "sample.bin"; p.write_bytes(HARMLESS)
        v = self.scanner().scan_path(p)
        with mock.patch.dict(os.environ, {"SystemRoot": str(win)}):
            with self.assertRaises(Q.QuarantineError):
                Q.quarantine(p, v, self.q, force=True)

    @unittest.skipUnless(hasattr(os, "symlink") and os.name != "nt", "symlinks need privileges on Windows")
    def test_refuses_symlink(self):
        p, v = self.blocked_file()
        link = self.dir / "link.bin"; link.symlink_to(p)
        with self.assertRaises(Q.QuarantineError):
            Q.quarantine(link, v, self.q)
        self.assertTrue(p.exists())

    def test_restore_never_overwrites(self):
        p, v = self.blocked_file()
        op = Q.quarantine(p, v, self.q)
        p.write_bytes(b"new file here")
        with self.assertRaises(Q.QuarantineError):
            Q.restore(op.name, self.q)
        self.assertEqual(p.read_bytes(), b"new file here")

    def test_corrupted_payload_not_restored_and_record_listed(self):
        p, v = self.blocked_file()
        op = Q.quarantine(p, v, self.q)
        (op / "payload.qbin").write_bytes(b"garbage")
        with self.assertRaises(Q.QuarantineError):
            Q.restore(op.name, self.q)
        (op / "record.json").write_text("{not json")
        items = Q.list_items(self.q)
        self.assertEqual(items[0]["status"], "corrupted")

    def test_interrupted_operation_is_recovered(self):
        p, v = self.blocked_file()
        op = Q.quarantine(p, v, self.q)
        rec = json.loads((op / "record.json").read_text()); rec["status"] = "pending"
        (op / "record.json").write_text(json.dumps(rec))
        p.write_bytes(HARMLESS)                      # original "still there" -> roll back
        Q.recover(self.q)
        self.assertFalse(op.exists())

    def test_xor_is_fast(self):
        data = os.urandom(20 * 1024 * 1024)
        t = time.time()
        self.assertEqual(Q._xor(Q._xor(data)), data)
        self.assertLess(time.time() - t, 3.0)


if __name__ == "__main__":
    unittest.main()
