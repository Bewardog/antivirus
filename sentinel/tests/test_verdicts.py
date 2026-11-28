"""Evidence correlation (#1), trust policy and allowlist (#4), signature states (#7)."""
import hashlib
import unittest
from unittest import mock

from helpers import (Base, EICAR, EICAR_SHA, STEALER, WEAK, CLEAN_PE, RWX, TEXT, make_pe,
                     pe_with_strings)
from sentinel import scanner as S, trust, allowlist


def signed_by(level, publisher="Microsoft Corporation"):
    return mock.patch.object(trust, "evaluate", return_value=trust.TrustResult(level, f"mock {level}", publisher))


def vt(data, malicious, total=70):
    """A VirusTotal answer about exactly these bytes."""
    return {"sha256": hashlib.sha256(data).hexdigest(), "found": True, "malicious": malicious, "total": total}


class Basics(Base):
    def test_eicar_is_a_test_file_not_malware(self):
        self.assertEqual(hashlib.sha256(EICAR).hexdigest(), EICAR_SHA)
        v = self.scanner().scan_bytes(EICAR)
        self.assertEqual(v.verdict, "TEST_FILE")
        self.assertIn("TEST_FILE", S.QUARANTINABLE)        # so quarantine can be tried safely

    def test_nothing_found_is_not_clean_and_reports_gaps(self):
        v = self.scanner().scan_bytes(b"hello world")
        self.assertEqual(v.verdict, "NO_THREATS_DETECTED")
        self.assertEqual(v.completeness, "partial")           # no ML model
        self.assertTrue(any("limited coverage" in r for r in v.reasons))

    def test_user_blocklist_is_distinct_from_detection(self):
        self.block(b"x")
        v = self.scanner().scan_bytes(b"x")
        self.assertEqual(v.verdict, "USER_BLOCKED")
        self.assertIn("your own decision", v.reasons[0])

    def test_large_file_is_skipped_not_clean(self):
        p = self.write("big.bin", b"a" * 2048)
        with mock.patch.object(S, "MAX_SIZE", 1024):
            v = self.scanner().scan_path(p)
        self.assertEqual(v.verdict, "SKIPPED")
        self.assertEqual(v.completeness, "not analysed")


class Correlation(Base):
    """Issue #1: the same underlying evidence must not count as independent corroboration."""

    def test_rules_and_heuristic_on_same_strings_count_once(self):
        v = self.scanner().scan_bytes(STEALER)
        groups = [f for f in v.findings if f["group"] == "infostealer"]
        self.assertGreaterEqual(len(groups), 3)               # 2 rules + heuristic all fired
        self.assertEqual(sum(f["counted"] for f in groups), 1)  # but only one counts
        self.assertEqual(v.layers, ["content"])
        self.assertEqual(v.verdict, "SUSPICIOUS")             # was LIKELY_MALICIOUS in 0.4

    def test_duplicates_alone_cannot_reach_likely_malicious(self):
        many = pe_with_strings(*__import__("helpers").STEALER_STRINGS, b"Google\\Chrome\\User Data",
                               b"Microsoft\\Edge\\User Data", b"BraveSoftware\\Brave-Browser\\User Data",
                               b"Opera Software\\Opera Stable", b"Network\\Cookies", b"app_bound_encrypted_key",
                               b"--remote-debugging-port=9222", b"Telegram Desktop\\tdata",
                               b"discord\\Local Storage\\leveldb")
        v = self.scanner().scan_bytes(many)
        self.assertGreaterEqual(sum(1 for f in v.findings if f["source"] == "yara"), 4)
        self.assertNotIn(v.verdict, ("LIKELY_MALICIOUS", "CONFIRMED_MALWARE"))
        self.assertLessEqual(v.score, S.CLASS_CAP)

    def test_distinct_corroboration_still_counts(self):
        v = self.scanner().scan_bytes(STEALER, cloud=vt(STEALER, 30))
        self.assertEqual(v.layers, ["content", "reputation"])
        self.assertEqual(v.verdict, "LIKELY_MALICIOUS")

    def test_structural_evidence_is_independent_of_content(self):
        rwx_stealer = make_pe([(".text", b"\xc3" * 512, RWX),
                               (".rdata", b"\x00".join(__import__("helpers").STEALER_STRINGS), 0x40000040)])
        v = self.scanner().scan_bytes(rwx_stealer)
        self.assertEqual(set(v.layers), {"content", "structure"})
        self.assertEqual(v.verdict, "LIKELY_MALICIOUS")

    def test_context_counts_as_its_own_kind(self):
        v = self.scanner().scan_bytes(WEAK, context=["starts automatically from temp folder"])
        self.assertIn("context", v.layers)

    def test_single_weak_signal_is_inconclusive(self):
        self.assertEqual(self.scanner().scan_bytes(WEAK).verdict, "INCONCLUSIVE")


class TrustPolicy(Base):
    """Issue #4: trust explains weak evidence; it never overrides strong or confirmed evidence."""

    def test_trusted_weak_is_possible_false_positive(self):
        with signed_by(trust.TRUSTED_SIGNER):
            self.assertEqual(self.scanner().scan_bytes(WEAK).verdict, "POSSIBLE_FALSE_POSITIVE")

    def test_trusted_moderate_stays_suspicious(self):
        with signed_by(trust.TRUSTED_SIGNER):
            self.assertEqual(self.scanner().scan_bytes(STEALER).verdict, "SUSPICIOUS")

    def test_trusted_strong_stays_likely_malicious(self):
        with signed_by(trust.TRUSTED_SIGNER):
            v = self.scanner().scan_bytes(STEALER, cloud=vt(STEALER, 30))
        self.assertEqual(v.verdict, "LIKELY_MALICIOUS")
        self.assertTrue(any("signature proves who signed" in r for r in v.reasons))

    def test_trusted_confirmed_stays_confirmed(self):
        from sentinel.signatures import ScanResult, SigHit
        hit = SigHit("bundled_high", "high", "high", "ransomware", "x", "bundled", "g", "core.yar", True, "bundled:x")
        s = self.scanner()
        with signed_by(trust.TRUSTED_SIGNER), mock.patch.object(s.sigs, "scan_ex", return_value=ScanResult([hit])):
            v = s.scan_bytes(b"..zzqq-marker..")
        self.assertEqual(v.verdict, "CONFIRMED_MALWARE")

    def test_trusted_clean_is_likely_legitimate(self):
        with signed_by(trust.TRUSTED_SIGNER):
            v = self.scanner().scan_bytes(CLEAN_PE, verify_signature=True)
        self.assertEqual(v.verdict, "LIKELY_LEGITIMATE")


class Allowlist(Base):
    def test_allow_records_evidence_and_suppresses_only_that(self):
        s = self.scanner()
        v = s.scan_bytes(WEAK, path="tool.exe")
        allowlist.add(self.home, v)
        v2 = self.scanner().scan_bytes(WEAK, path="tool.exe")
        self.assertEqual(v2.verdict, "ALLOWED_BY_USER")
        # new, different evidence appears later -> no longer suppressed
        v3 = self.scanner().scan_bytes(WEAK, path="tool.exe", cloud=vt(WEAK, 30))
        self.assertNotEqual(v3.verdict, "ALLOWED_BY_USER")
        self.assertTrue(any("changed" in r or "strong" in r for r in v3.reasons))

    def test_allow_is_exact_hash_and_reversible(self):
        v = self.scanner().scan_bytes(WEAK, path="tool.exe")
        allowlist.add(self.home, v)
        self.assertNotEqual(self.scanner().scan_bytes(WEAK + b"x").verdict, "ALLOWED_BY_USER")
        self.assertTrue(allowlist.remove(self.home, v.sha256))
        self.assertEqual(self.scanner().scan_bytes(WEAK).verdict, "INCONCLUSIVE")

    def test_cannot_allowlist_confirmed_or_blocked(self):
        self.block(b"x")
        with self.assertRaises(ValueError):
            allowlist.add(self.home, self.scanner().scan_bytes(b"x"))

    def test_legacy_txt_entries_only_cover_weak(self):
        (self.home / "allowlist.txt").write_text(hashlib.sha256(WEAK).hexdigest() + "\n"
                                                 + hashlib.sha256(STEALER).hexdigest() + "\n")
        self.assertEqual(self.scanner().scan_bytes(WEAK).verdict, "ALLOWED_BY_USER")
        self.assertEqual(self.scanner().scan_bytes(STEALER).verdict, "SUSPICIOUS")       # moderate: shown
        v = self.scanner().scan_bytes(STEALER, cloud=vt(STEALER, 30))
        self.assertEqual(v.verdict, "LIKELY_MALICIOUS")

    # ---- 0.5.1 (#4) -------------------------------------------------------------
    def test_cannot_allowlist_likely_malicious(self):
        v = self.scanner().scan_bytes(STEALER, cloud=vt(STEALER, 30))
        self.assertEqual(v.verdict, "LIKELY_MALICIOUS")
        with self.assertRaises(ValueError):
            allowlist.add(self.home, v)

    def test_same_group_escalation_is_not_hidden(self):
        v = self.scanner().scan_bytes(WEAK, cloud=vt(WEAK, 2))           # VirusTotal: 1 point
        allowlist.add(self.home, v)
        self.assertEqual(self.scanner().scan_bytes(WEAK, cloud=vt(WEAK, 2)).verdict, "ALLOWED_BY_USER")
        v2 = self.scanner().scan_bytes(WEAK, cloud=vt(WEAK, 40))         # same group, now 2 points
        self.assertNotEqual(v2.verdict, "ALLOWED_BY_USER")
        self.assertTrue(any("changed" in r or "now" in r for r in v2.reasons))

    def test_allowlisted_result_keeps_findings_visible(self):
        v = self.scanner().scan_bytes(WEAK)
        allowlist.add(self.home, v)
        v2 = self.scanner().scan_bytes(WEAK)
        self.assertEqual(v2.verdict, "ALLOWED_BY_USER")
        self.assertTrue(v2.findings)
        self.assertEqual(v2.allowlist["verdict_without_it"], "INCONCLUSIVE")

    def test_removal_also_revokes_legacy_copy(self):
        h = hashlib.sha256(WEAK).hexdigest()
        (self.home / "allowlist.txt").write_text(h + "  # old\n")
        allowlist.add(self.home, self.scanner().scan_bytes(WEAK))          # JSON shadows legacy
        self.assertTrue(allowlist.remove(self.home, h))
        self.assertNotIn(h, allowlist.load(self.home))                     # not resurrected
        self.assertEqual(self.scanner().scan_bytes(WEAK).verdict, "INCONCLUSIVE")

    def test_writes_are_atomic(self):
        v = self.scanner().scan_bytes(WEAK)
        with mock.patch("os.replace", side_effect=OSError("crash")):
            with self.assertRaises(OSError):
                allowlist.add(self.home, v)
        self.assertFalse((self.home / "allowlist.json").exists())          # no half-written file
        allowlist.add(self.home, v)
        self.assertEqual(len(allowlist.load(self.home)), 1)

    def test_eicar_message_is_test_specific(self):
        from helpers import EICAR
        with self.assertRaises(ValueError) as cm:
            allowlist.add(self.home, self.scanner().scan_bytes(EICAR))
        self.assertIn("test file", str(cm.exception))


class SignatureStates(Base):
    """Issue #7: only a modified-after-signing signature is evidence."""
    T = trust.DEFAULT_TRUSTED_PUBLISHERS

    def test_status_mapping(self):
        m = trust.map_windows_status
        self.assertEqual(m("NotSupportedFileFormat", "", self.T).level, trust.UNSUPPORTED)
        self.assertEqual(m("Incompatible", "", self.T).level, trust.UNSUPPORTED)
        self.assertEqual(m("NotSigned", "", self.T).level, trust.NOT_SIGNED)
        self.assertEqual(m("HashMismatch", "", self.T).level, trust.INVALID)
        self.assertEqual(m("NotTrusted", "", self.T).level, trust.UNTRUSTED_CHAIN)
        self.assertEqual(m("UnknownError", "", self.T).level, trust.UNAVAILABLE)
        # what real Windows returns for a .txt (found by CI)
        self.assertEqual(m("UnknownError", "", self.T, message="The form specified for the subject is not one "
                           "supported or known by the specified trust provider.").level, trust.UNSUPPORTED)
        self.assertEqual(m("UnknownError", "", self.T, suffix=".txt").level, trust.UNSUPPORTED)
        self.assertEqual(m("UnknownError", "", self.T, suffix=".exe").level, trust.UNAVAILABLE)
        self.assertEqual(m("SomethingNew", "", self.T).level, trust.UNAVAILABLE)
        self.assertEqual(m("Valid", "CN=Microsoft Corporation, O=Microsoft Corporation", self.T).level,
                         trust.TRUSTED_SIGNER)
        self.assertEqual(m("Valid", "CN=Someone, O=Someone Else", self.T).level, trust.SIGNED_UNTRUSTED)

    def test_unsupported_format_plus_medium_rule_does_not_escalate(self):
        """The case Gemini found: a .lnk matching a medium rule must not become LIKELY_MALICIOUS."""
        from helpers import RULE_SAMPLES_LNK
        with signed_by(trust.UNSUPPORTED, ""):
            v = self.scanner().scan_bytes(RULE_SAMPLES_LNK, "shortcut.lnk")
        self.assertEqual(v.verdict, "SUSPICIOUS")
        self.assertEqual(v.layers, ["content"])

    def test_unavailable_verification_is_not_evidence(self):
        with signed_by(trust.UNAVAILABLE, ""):
            self.assertEqual(self.scanner().scan_bytes(WEAK).score, 1)

    def test_invalid_signature_is_evidence(self):
        with signed_by(trust.INVALID, ""):
            v = self.scanner().scan_bytes(WEAK)
        self.assertIn("integrity", v.layers)
        self.assertEqual(v.verdict, "SUSPICIOUS")


class PublisherMatching(unittest.TestCase):
    T = trust.DEFAULT_TRUSTED_PUBLISHERS

    def test_exact(self):
        self.assertEqual(trust.publisher_matches("CN=Microsoft Corporation, O=Microsoft Corporation, C=US", self.T),
                         "Microsoft Corporation")

    def test_substring_rejected(self):
        self.assertIsNone(trust.publisher_matches('CN=Not Microsoft Corporation Ltd, O="Not Microsoft Corporation Ltd"', self.T))

    def test_quoted_comma(self):
        self.assertEqual(trust.publisher_matches('CN=Java, O="Oracle America, Inc.", C=US', self.T), "Oracle America, Inc.")


class ChromiumSizeGuard(Base):
    """Small, fast version of the 0.4 test (issue #15): patch the size constant instead of 51 MiB of data."""

    def test_big_engine_not_flagged_but_inflated_is(self):
        from helpers import STEALER_STRINGS
        engine = make_pe([(".text", __import__("os").urandom(4096), TEXT),
                          (".rdata", b"\x00".join(STEALER_STRINGS), 0x40000040)])
        with mock.patch.object(S, "BROWSER_ENGINE_SIZE", 2048):
            v = self.scanner().scan_bytes(engine)
            self.assertFalse(any(f["group"] == "infostealer" and f["source"] == "heuristic" for f in v.findings))
            from sentinel import features
            facts = features.extract(engine)[1]
            facts.padding_section_bytes = facts.size          # mostly near-empty section data
            items = S.Scanner._heuristic_items(facts)
        self.assertTrue(any(g == "infostealer" for _, g, _ in items))
        self.assertTrue(any(g == "structure:inflated" for _, g, _ in items))

    def test_inflated_section_is_measured_from_real_pe(self):
        from sentinel import features
        pe = make_pe([(".text", b"\xc3" * 512, TEXT), (".pad", b"\x00" * (2 * 1024 * 1024), 0x40000040)])
        self.assertGreaterEqual(features.extract(pe)[1].padding_section_bytes, 2 * 1024 * 1024)


if __name__ == "__main__":
    unittest.main()
