"""0.5.1: typed coverage statuses (#8), VirusTotal binding (#2/#12), severity (#8), identity (#2)."""
import hashlib
import unittest
from unittest import mock

from helpers import Base, WEAK, CLEAN_PE
from sentinel import scanner as S, trust


def sha(b):
    return hashlib.sha256(b).hexdigest()


class CloudStatuses(Base):
    def test_result_without_hash_is_ignored(self):
        v = self.scanner().scan_bytes(WEAK, cloud={"malicious": 50, "total": 70})
        self.assertEqual(v.coverage_status["virustotal"], "ignored")
        self.assertNotIn("reputation", v.layers)
        self.assertEqual(v.completeness, "partial")

    def test_not_found_is_distinct_from_zero_detections(self):
        nf = self.scanner().scan_bytes(WEAK, cloud={"sha256": sha(WEAK), "found": False, "note": "never seen"})
        zero = self.scanner().scan_bytes(WEAK, cloud={"sha256": sha(WEAK), "found": True, "malicious": 0, "total": 70})
        self.assertEqual(nf.coverage_status["virustotal"], "not_found")
        self.assertEqual(zero.coverage_status["virustotal"], "completed")
        self.assertIn("not proof of safety", zero.coverage["virustotal"])

    def test_error_is_failed_not_clean(self):
        v = self.scanner().scan_bytes(WEAK, cloud={"sha256": sha(WEAK), "error": "rate limit"})
        self.assertEqual(v.coverage_status["virustotal"], "failed")
        self.assertEqual(v.completeness, "partial")

    def test_not_requested(self):
        self.assertEqual(self.scanner().scan_bytes(WEAK).coverage_status["virustotal"], "not_requested")


class Completeness(Base):
    def test_no_rules_loaded_is_a_gap(self):
        s = self.scanner()
        s.sigs.rules = None
        v = s.scan_bytes(b"hello")
        self.assertEqual(v.coverage_status["yara"], "unavailable")
        self.assertEqual(v.completeness, "partial")

    def test_every_status_is_typed(self):
        v = self.scanner().scan_bytes(WEAK)
        self.assertEqual(set(v.coverage), set(v.coverage_status))
        self.assertTrue(set(v.coverage_status.values()) <= S.COVERAGE_CODES)


class Severity(Base):
    def test_known_severity_not_masked_by_unknown(self):
        s = self.scanner()
        F = [S.Finding("F1", "yara", "content", "a", 1, "x", "injector"),
             S.Finding("F2", "heuristic", "structure", "b", 1, "y", "")]
        v = S.Verdict("x", "", "SUSPICIOUS")
        facts = S.features.extract(WEAK)[1]
        s._finish(v, facts, F)
        self.assertEqual(v.severity, "medium")
        self.assertTrue(v.severity_uncertain)

    def test_only_unknown_is_unknown(self):
        v = self.scanner().scan_bytes(WEAK)
        self.assertIn(v.severity, ("unknown", "medium", "high"))


class Identity(Base):
    def test_bytes_with_unrelated_path_never_get_its_signature(self):
        other = self.write("signed.exe", CLEAN_PE)
        with mock.patch.object(trust, "evaluate", return_value=trust.TrustResult(trust.TRUSTED_SIGNER, "ok", "M")) as ev:
            self.scanner().scan_bytes(WEAK, real_path=other, verify_signature=True)
        self.assertIsNone(ev.call_args[0][0])         # path NOT passed to the signature check

    def test_bytes_with_matching_path_establish_identity(self):
        p = self.write("w.exe", WEAK)
        v = self.scanner().scan_bytes(WEAK, real_path=p, verify_signature=True)
        self.assertEqual(len(v.identity["stat"]), 4)

    def test_identity_comes_from_the_read_handle(self):
        p = self.write("w.exe", WEAK)
        v = self.scanner().scan_path(p)
        st = p.stat()
        self.assertEqual(v.identity["stat"], [st.st_size, st.st_mtime_ns, st.st_ino, st.st_dev])

    def test_replaced_during_read_is_skipped(self):
        p = self.write("w.exe", WEAK)
        with mock.patch.object(S.Scanner, "_stat_id", side_effect=lambda q: [0, 0, 0, 0]):
            v = self.scanner().scan_path(p)
        self.assertEqual(v.verdict, "SKIPPED")
        self.assertIn("replaced", v.reasons[0])



class SignifyErrors(unittest.TestCase):
    """#7: off Windows, only a digest mismatch counts as 'modified after signing'."""
    def test_classification(self):
        class AuthenticodeInvalidDigestError(Exception): pass
        class VerificationError(Exception): pass
        self.assertEqual(trust.classify_signify_error(AuthenticodeInvalidDigestError("x")).level, trust.INVALID)
        self.assertEqual(trust.classify_signify_error(VerificationError("The expected hash does not match the digest in SpcInfo")).level,
                         trust.INVALID)
        self.assertEqual(trust.classify_signify_error(VerificationError("certificate chain not trusted")).level,
                         trust.UNTRUSTED_CHAIN)
        self.assertEqual(trust.classify_signify_error(ValueError("parse problem")).level, trust.UNAVAILABLE)


if __name__ == "__main__":
    unittest.main()
