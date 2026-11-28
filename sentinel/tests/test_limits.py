"""Resource limits and malformed input (#13). Harmless synthetic fixtures only."""
import os
import pathlib
import struct
import time
import unittest
from unittest import mock

from helpers import Base, make_pe
from sentinel import scanner as S, features


def malformed_fixtures():
    good = bytearray(make_pe())
    lfanew = struct.unpack_from("<I", good, 60)[0]
    many_sections = bytearray(good); struct.pack_into("<H", many_sections, lfanew + 6, 0xFFFF)
    huge_opt = bytearray(good); struct.pack_into("<H", huge_opt, lfanew + 20, 0xFFFF)
    bad_lfanew = bytearray(good); struct.pack_into("<I", bad_lfanew, 60, 0x7FFFFFF0)
    raw_ptr_past_eof = bytearray(good)
    struct.pack_into("<I", raw_ptr_past_eof, lfanew + 24 + 240 + 20, 0x7FFF0000)   # first section's PointerToRawData
    return {
        "MZ only": b"MZ",
        "MZ + garbage": b"MZ" + os.urandom(5000),
        "e_lfanew beyond end of file": bytes(bad_lfanew),
        "65535 sections declared": bytes(many_sections),
        "optional header size 65535": bytes(huge_opt),
        "section data pointer past EOF": bytes(raw_ptr_past_eof),
        "truncated header": bytes(good[:lfanew + 30]),
        "empty file": b"",
    }


class MalformedInput(Base):
    def test_malformed_executables_never_crash_or_look_clean_without_saying_so(self):
        s = self.scanner()
        for name, data in malformed_fixtures().items():
            with self.subTest(case=name):
                t = time.time()
                v = s.scan_bytes(data, name)
                self.assertLess(time.time() - t, 10, "parser took too long")
                self.assertNotIn(v.verdict, ("ERROR",))
                if data.startswith(b"MZ") and len(data) > 2:
                    self.assertIn(v.coverage["pe_parser"], ("completed", "malformed executable; partly analysed"))
                if v.verdict == "NO_THREATS_DETECTED":
                    self.assertEqual(v.completeness, "partial")       # never an unqualified clean

    def test_feature_vector_length_is_stable_for_bad_input(self):
        n = len(features.extract(b"x")[0])
        for name, data in malformed_fixtures().items():
            with self.subTest(case=name):
                self.assertEqual(len(features.extract(data)[0]), n)


class ReadLimits(Base):
    def test_file_growing_past_limit_during_read_is_skipped(self):
        p = self.write("growing.bin", b"A" * 5000)
        real_stat = pathlib.Path.stat

        def small_stat(self_, *a, **k):            # stat says small, but the read finds more
            st = real_stat(self_, *a, **k)
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, st.st_uid, st.st_gid,
                                   100, st.st_atime, st.st_mtime, st.st_ctime))
        with mock.patch.object(S, "MAX_SIZE", 1000), mock.patch.object(pathlib.Path, "stat", small_stat):
            v = self.scanner().scan_path(p)
        self.assertEqual(v.verdict, "SKIPPED")
        self.assertIn("limit", v.reasons[0])

    def test_file_changing_during_read_is_skipped(self):
        p = self.write("changing.bin", b"A" * 5000)
        real = os.fstat
        calls = {"n": 0}

        def fstat(fd):
            st = real(fd)
            calls["n"] += 1
            if calls["n"] == 2:   # second look: different size
                return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, st.st_uid, st.st_gid,
                                       st.st_size + 1, st.st_atime, st.st_mtime, st.st_ctime))
            return st
        with mock.patch.object(S.os, "fstat", fstat):
            v = self.scanner().scan_path(p)
        self.assertEqual(v.verdict, "SKIPPED")
        self.assertIn("changed", v.reasons[0])

    def test_over_limit_file_is_skipped_up_front(self):
        p = self.write("big.bin", b"a" * 2048)
        with mock.patch.object(S, "MAX_SIZE", 1024):
            v = self.scanner().scan_path(p)
        self.assertEqual((v.verdict, v.completeness), ("SKIPPED", "not analysed"))


class EntropyEquivalence(unittest.TestCase):
    def test_section_entropy_matches_pefile(self):
        import pefile
        data = make_pe([(".a", os.urandom(4096), 0x60000020), (".b", b"\x00" * 3000 + b"xyz" * 100, 0x40000040)])
        for sec in pefile.PE(data=data).sections:
            self.assertAlmostEqual(sec.get_entropy(), features._entropy(sec.get_data()), places=9)


if __name__ == "__main__":
    unittest.main()
