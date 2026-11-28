"""Bundled rule precision (#14), fixtures for every rule (#15), imported-rule provenance (#5)."""
import re
import unittest

from helpers import Base, RULE_SAMPLES, LEGIT_LOOKALIKES, ROOT
from sentinel import scanner as S
from sentinel.signatures import validate_rule_file

BUNDLED = ROOT / "sentinel" / "rules"


def bundled_rule_names():
    names = []
    for f in BUNDLED.glob("*.yar"):
        names += re.findall(r"^rule\s+(\w+)", f.read_text(), re.M)
    return names


class BundledRules(Base):
    def test_every_bundled_rule_has_a_fixture(self):
        self.assertEqual(sorted(bundled_rule_names()), sorted(RULE_SAMPLES))

    def test_each_rule_fires_on_its_fixture(self):
        eng = self.scanner().sigs
        for rule, data in RULE_SAMPLES.items():
            with self.subTest(rule=rule):
                self.assertIn(rule, [h.rule for h in eng.scan(data)])

    def test_legitimate_lookalikes_match_nothing(self):
        eng = self.scanner().sigs
        for name, data in LEGIT_LOOKALIKES.items():
            with self.subTest(case=name):
                self.assertEqual([h.rule for h in eng.scan(data)], [])

    def test_bundled_rules_declare_group_and_static_wording(self):
        for f in BUNDLED.glob("*.yar"):
            for block in re.split(r"^rule\s+", f.read_text(), flags=re.M)[1:]:
                name = block.split()[0]
                with self.subTest(rule=name):
                    self.assertIn("group =", block)
                    desc = re.search(r'description = "([^"]+)"', block).group(1)
                    # describe what the bytes contain, not behaviour nobody observed (#9)
                    self.assertFalse(re.match(r"(Reads|Enumerates|Collects|Targets|Deletes)\b", desc), desc)

    def test_one_command_cannot_satisfy_two_ransomware_patterns(self):
        """Gemini's intra-rule overlap case (#1, #14)."""
        eng = self.scanner().sigs
        for line in (b"Get-CimInstance Win32_ShadowCopy | Remove-CimInstance",
                     b"Get-WmiObject Win32_ShadowCopy | Remove-WmiObject",
                     b"(Get-WmiObject Win32_ShadowCopy).Delete()"):
            with self.subTest(line=line):
                self.assertEqual([h.rule for h in eng.scan(line)], [])

    def test_test_artifact_is_distinguished_from_malware(self):
        v = self.scanner().scan_bytes(RULE_SAMPLES["EICAR_Test_File"])
        self.assertEqual(v.verdict, "TEST_FILE")
        self.assertEqual(v.severity, "none")


class OwnFiles(Base):
    def test_sentinels_own_rules_and_tests_are_skipped_with_reason(self):
        """Gemini (#14): scanning Sentinel's folder flagged its own rules/tests."""
        s = self.scanner()
        for f in (BUNDLED / "core.yar", ROOT / "tests" / "helpers.py"):
            with self.subTest(file=f.name):
                v = s.scan_path(f)
                self.assertEqual(v.verdict, "SKIPPED")
                self.assertIn("Sentinel's own", v.reasons[0])

    def test_other_files_with_same_content_are_still_scanned(self):
        copy = self.write("helpers_copy.py", (ROOT / "tests" / "helpers.py").read_bytes())
        self.assertIn(self.scanner().scan_path(copy).verdict, ("SUSPICIOUS", "INCONCLUSIVE", "LIKELY_MALICIOUS"))


class ImportedRuleProvenance(Base):
    """Issue #5: an imported rule's own confidence claim isn't trusted."""

    def add_rule(self, text, name="community.yar"):
        (self.home / "rules").mkdir(exist_ok=True)
        p = self.home / "rules" / name
        p.write_text(text)
        return p

    HIGH = 'rule claims_high { meta: confidence = "high" description = "x" strings: $a = "zzqq-marker" condition: $a }'

    def test_unvalidated_high_rule_is_capped_and_cannot_confirm(self):
        self.add_rule(self.HIGH)
        v = self.scanner().scan_bytes(b"..zzqq-marker..")
        self.assertEqual(v.findings[0]["points"], 1)
        self.assertIn("unvalidated", v.findings[0]["description"])
        self.assertNotIn(v.verdict, S.QUARANTINABLE)
        self.assertEqual(v.verdict, "INCONCLUSIVE")

    def report(self, text="Matched 12 known samples of family X; 0 hits on 18,000 clean files."):
        r = self.home / "report.txt"; r.write_text(text)
        return r

    def test_validated_rule_keeps_its_confidence_until_edited_but_never_confirms(self):
        p = self.add_rule(self.HIGH)
        validate_rule_file(self.home, p, "high", self.report())
        v = self.scanner().scan_bytes(b"..zzqq-marker..")
        self.assertEqual(v.findings[0]["points"], 3)
        self.assertNotEqual(v.verdict, "CONFIRMED_MALWARE")              # 0.5.1: imported rules never confirm
        self.assertNotIn(v.verdict, S.QUARANTINABLE)
        p.write_text(self.HIGH + "\n// edited")            # changes the hash
        self.assertEqual(self.scanner().scan_bytes(b"..zzqq-marker..").verdict, "INCONCLUSIVE")

    def test_promotion_needs_a_test_report(self):
        p = self.add_rule(self.HIGH)
        with self.assertRaises(ValueError):
            validate_rule_file(self.home, p, "high")
        with self.assertRaises(ValueError):
            validate_rule_file(self.home, p, "high", self.report("ok"))     # empty-ish report
        validate_rule_file(self.home, p, "low")                             # low needs none

    def test_changed_or_missing_report_drops_back_to_low(self):
        p = self.add_rule(self.HIGH)
        r = self.report()
        validate_rule_file(self.home, p, "high", r)
        r.write_text("rewritten later")
        s = self.scanner()
        self.assertEqual(s.scan_bytes(b"..zzqq-marker..").findings[0]["points"], 1)
        self.assertTrue(s.sigs.problems)
        self.assertEqual(s.sigs.status_code(), "partial")

    def test_malformed_registry_fails_closed(self):
        p = self.add_rule(self.HIGH)
        import hashlib, json
        (self.home / "validated_rules.json").write_text(json.dumps(
            {hashlib.sha256(p.read_bytes()).hexdigest(): {"file": "community.yar", "max_confidence": "HIGHEST"}}))
        s = self.scanner()
        v = s.scan_bytes(b"..zzqq-marker..")
        self.assertEqual(v.findings[0]["points"], 1)
        self.assertTrue(any("malformed" in x for x in s.sigs.problems))
        (self.home / "validated_rules.json").write_text("[1, 2")
        self.assertEqual(self.scanner().scan_bytes(b"..zzqq-marker..").findings[0]["points"], 1)

    def test_many_imported_rules_count_once(self):
        rules = "\n".join(f'rule r{i} {{ strings: $a = "zzqq-marker" condition: $a }}' for i in range(6))
        self.add_rule(rules)
        v = self.scanner().scan_bytes(b"..zzqq-marker..")
        self.assertEqual(sum(1 for f in v.findings if f["counted"]), 1)
        self.assertEqual(v.verdict, "INCONCLUSIVE")                       # not SUSPICIOUS

    def test_validation_cap_limits_claims(self):
        p = self.add_rule(self.HIGH)
        validate_rule_file(self.home, p, "medium", self.report())
        v = self.scanner().scan_bytes(b"..zzqq-marker..")
        self.assertEqual(v.findings[0]["points"], 2)
        self.assertNotEqual(v.verdict, "CONFIRMED_MALWARE")

    def test_imported_rules_dont_join_bundled_groups(self):
        self.add_rule('rule fake { meta: group = "infostealer" strings: $a = "zzqq-marker" condition: $a }')
        v = self.scanner().scan_bytes(b"..zzqq-marker..")
        self.assertEqual(v.findings[0]["group"], "imported-rules")

    def test_broken_rule_file_is_skipped_and_reported(self):
        self.add_rule("rule broken { condition: ", "bad.yar")
        self.add_rule('rule ok { strings: $a = "zzqq" condition: $a }', "good.yar")
        s = self.scanner()
        self.assertEqual(len(s.sigs.skipped), 1)
        v = s.scan_bytes(b"hello")
        self.assertIn("NOT used", v.coverage["yara"])
        self.assertEqual(v.completeness, "partial")

    def test_rule_without_confidence_counts_low(self):
        self.add_rule('rule nometa { strings: $a = "zzqq" condition: $a }')
        self.assertEqual(self.scanner().sigs.scan(b"zzqq")[0].confidence, "low")


if __name__ == "__main__":
    unittest.main()
