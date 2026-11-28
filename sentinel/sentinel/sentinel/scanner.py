"""Verdict engine.

Verdicts (most to least severe):
  CONFIRMED_MALWARE       hash on your blocklist, or a high-confidence rule on an untrusted file
  LIKELY_MALICIOUS        score >= 3 from at least two independent layers
  SUSPICIOUS              score >= 2; or a trusted file with strong/high-confidence evidence
  POSSIBLE_FALSE_POSITIVE trusted (validly signed by a trusted publisher, or allowlisted)
                          file that has some weak evidence against it
  INCONCLUSIVE            score 1, or a malformed executable
  NO_THREATS_DETECTED     nothing found. NOT proof of safety; reasons say what coverage was missing
  LIKELY_LEGITIMATE       nothing found AND independent evidence of legitimacy
  SKIPPED                 not analysed (e.g. over the size limit). Never reported as clean
  ERROR                   analysis failed

Evidence points:
  ML score >= block threshold +2, >= warn threshold +1
  YARA medium +2, low +1 (high-confidence handled separately)
  heuristics +1 each, max +2
  VirusTotal (opt-in): >= 5 engines +2, 1-4 engines +1
  invalid / tampered signature +1
  sweep context (autostarts from Temp/Downloads/AppData root) +1
Independent layers: ml, sig, heur, cloud, context.
"""
from __future__ import annotations

import os
import pathlib
from dataclasses import dataclass, field, asdict

from . import features, trust
from .model import MalwareModel
from .signatures import SignatureEngine, load_hashes

MAX_SIZE = 200 * 1024 * 1024

SEVERITY = ["CONFIRMED_MALWARE", "LIKELY_MALICIOUS", "SUSPICIOUS", "POSSIBLE_FALSE_POSITIVE",
            "INCONCLUSIVE", "ERROR", "SKIPPED", "NO_THREATS_DETECTED", "LIKELY_LEGITIMATE"]
FLAGGED = {"CONFIRMED_MALWARE", "LIKELY_MALICIOUS", "SUSPICIOUS", "POSSIBLE_FALSE_POSITIVE", "INCONCLUSIVE"}
QUARANTINABLE = {"CONFIRMED_MALWARE", "LIKELY_MALICIOUS"}


@dataclass
class Verdict:
    path: str
    sha256: str
    verdict: str
    score: int = 0
    ml_score: float | None = None
    reasons: list[str] = field(default_factory=list)
    trust: str = "unchecked"
    layers: list[str] = field(default_factory=list)
    # Structured, sanitized evidence for the AI explainer: only numbers, booleans and
    # names/descriptions WE wrote, never text taken from inside the scanned file.
    evidence: dict = field(default_factory=dict)

    def to_dict(self):
        return asdict(self)


class Scanner:
    def __init__(self, home: pathlib.Path, model_dir: pathlib.Path | None = None,
                 trusted_publishers: set[str] | None = None, quiet_rules: bool = False):
        self.home = home
        self.model = MalwareModel.load(model_dir or home / "model")
        self.model_problem = None
        if self.model and self.model.feature_version != features.FEATURE_VERSION:
            self.model_problem = (f"model was trained on feature format v{self.model.feature_version}, "
                                  f"scanner uses v{features.FEATURE_VERSION}; retrain it")
            self.model = None
        self.sigs = SignatureEngine(home, quiet=quiet_rules)
        self.allow = load_hashes(home / "allowlist.txt")
        self.block = load_hashes(home / "blocklist.txt")
        self.publishers = trusted_publishers or trust.DEFAULT_TRUSTED_PUBLISHERS

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _heuristics(f: features.FileFacts) -> list[str]:
        out = []
        if f.wx_sections:
            names = ", ".join(repr(n.encode("ascii", "replace").decode()[:8]) for n in f.wx_sections[:4])
            out.append(f"writable+executable section(s): {names}")
        if f.is_pe and f.max_section_entropy > 7.2 and f.import_count < 10 and not f.is_dotnet:
            out.append(f"packed-looking: section entropy {f.max_section_entropy:.2f} with "
                       f"{f.import_count} imports")
        # Needs credential DECRYPTION (DPAPI or App-Bound bypass) plus two other stealer families. Generic words like
        # "Cookies" or "multipart/form-data" appear in lots of normal software, so they never
        # trigger this on their own (a large legit program did, in testing).
        others = {"browser_creds", "crypto_wallets", "messaging_tokens", "exfil"} & set(f.string_hits)
        # Modern stealers may skip DPAPI and attack Chrome's App-Bound Encryption instead.
        decrypt = {"dpapi", "abe_bypass"} & set(f.string_hits)
        fams = others | decrypt
        # Full browser engines (Chrome, Edge, Electron apps such as Discord/VS Code) legitimately contain
        # cookie-store and DPAPI code and are 100+ MB. Stealers are usually far smaller, unless padded to
        # dodge AV upload limits, so padded files (mostly overlay) are still checked.
        padded = f.size > 0 and f.overlay_size > 0.5 * f.size
        small = f.size < 50 * 1024 * 1024
        if decrypt and len(others) >= 2 and (small or padded):
            out.append(f"info-stealer indicator families present: {', '.join(sorted(fams))}")
        return out

    @staticmethod
    def _read_stable(p: pathlib.Path) -> bytes:
        """Read a file and make sure it didn't change while we read it (from ThreatLens)."""
        with p.open("rb") as fh:
            before = os.fstat(fh.fileno())
            data = fh.read()
            after = os.fstat(fh.fileno())
        if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns) \
                or len(data) != before.st_size:
            raise RuntimeError("file changed while being scanned; scan it again")
        return data

    # ------------------------------------------------------------------ main
    def scan_bytes(self, data: bytes, path: str = "<bytes>", real_path: pathlib.Path | None = None,
                   cloud: dict | None = None, context: list[str] | None = None) -> Verdict:
        vec, facts = features.extract(data)
        v = Verdict(path=path, sha256=facts.sha256, verdict="NO_THREATS_DETECTED")
        hits = self.sigs.scan(data)
        v.evidence = {
            "file_type": "dll" if facts.is_dll else ("exe/pe" if facts.is_pe else "non-PE"),
            "extension": pathlib.Path(path).suffix.lower()[:8],
            "size_bytes": facts.size,
            "dotnet": facts.is_dotnet,
            "has_signature_blob": facts.has_signature,
            "overlay_bytes": facts.overlay_size,
            "max_section_entropy": round(facts.max_section_entropy, 2),
            "writable_executable_sections": len(facts.wx_sections),
            "import_count": facts.import_count,
            "malformed_pe": facts.parse_error is not None,
            "indicator_families": {k: len(vs) for k, vs in facts.string_hits.items()},
            "yara_rules": [{"rule": h.rule, "confidence": h.confidence, "family": h.family,
                            "description": h.description if h.source == "bundled" else ""}
                           for h in hits],
            "ml": "available" if self.model else "unavailable",
        }

        if facts.sha256 in self.block:
            v.verdict, v.score = "CONFIRMED_MALWARE", 99
            v.reasons.append("hash is on your blocklist")
            return v

        score, layers = 0, set()

        # ML
        if self.model is not None:
            p = self.model.score(vec)
            v.ml_score = round(p, 4)
            th = self.model.thresholds
            v.evidence["ml_score"] = v.ml_score
            v.evidence["ml_thresholds"] = {"warn": round(th.warn, 4), "block": round(th.block, 4)}
            if p >= th.block:
                score += 2; layers.add("ml")
                v.reasons.append(f"ML score {p:.3f} >= block threshold {th.block:.3f}")
            elif p >= th.warn:
                score += 1; layers.add("ml")
                v.reasons.append(f"ML score {p:.3f} >= warn threshold {th.warn:.3f}")

        # YARA
        high = [h for h in hits if h.confidence == "high"]
        for h in hits:
            if h.confidence == "high":
                continue
            score += 2 if h.confidence == "medium" else 1; layers.add("sig")
            v.reasons.append(f"rule {h.rule} ({h.confidence}): {h.description}")

        # heuristics
        heur = self._heuristics(facts)
        if heur:
            score += min(len(heur), 2); layers.add("heur")
            v.reasons += heur

        # cloud reputation (opt-in)
        if cloud and "malicious" in cloud:
            m = int(cloud.get("malicious", 0)); total = int(cloud.get("total", 0))
            v.evidence["virustotal"] = {"malicious_engines": m, "total_engines": total}
            if m >= 5:
                score += 2; layers.add("cloud")
                v.reasons.append(f"VirusTotal: {m}/{total} engines detect it")
            elif m >= 1:
                score += 1; layers.add("cloud")
                v.reasons.append(f"VirusTotal: {m}/{total} engines detect it (few; could be their false positive)")
            else:
                v.reasons.append(f"VirusTotal: 0/{total} engines detect it (not proof of safety)")

        # context from the sweep (e.g. autostarts from a user-writable folder)
        if context:
            score += 1; layers.add("context")
            v.reasons += context

        # trust: checked whenever there is any evidence, or on request for executables
        t = trust.TrustResult("unchecked")
        # (any file type: Windows can sign scripts and installers too)
        if score > 0 or high or (facts.is_pe and self.check_all_signatures):
            t = trust.evaluate(facts.sha256, real_path, data, facts.has_signature, self.allow, self.publishers)
        elif facts.sha256 in self.allow:
            t = trust.TrustResult("allowlisted", "you marked this file as safe (allowlist)")
        v.trust = t.level
        if t.detail and t.level != "unchecked":
            v.reasons.append(f"trust: {t.detail}")
        if t.level == "invalid_signature":
            score += 1; layers.add("heur")
        trusted = t.level in ("allowlisted", "trusted_signer")

        v.score, v.layers = score, sorted(layers)
        strong = score >= 3 and len(layers) >= 2

        if trusted:
            if high or strong:
                v.verdict = "SUSPICIOUS"
                v.reasons += [f"high-confidence rule {h.rule}: {h.description}" for h in high]
                v.reasons.append("trusted file but strong malicious evidence: possible compromised "
                                 "or tampered software, review manually")
            elif score > 0:
                v.verdict = "POSSIBLE_FALSE_POSITIVE"
            else:
                v.verdict = "LIKELY_LEGITIMATE"
        elif high:
            v.verdict, v.score = "CONFIRMED_MALWARE", max(score, 10)
            v.reasons += [f"rule {h.rule} (high): {h.description}" for h in high]
        elif strong:
            v.verdict = "LIKELY_MALICIOUS"
        elif score >= 2:
            v.verdict = "SUSPICIOUS"
        elif score == 1 or facts.parse_error:
            v.verdict = "INCONCLUSIVE"
            if facts.parse_error:
                v.reasons.append("executable header is malformed; couldn't fully analyse it")

        if v.verdict == "NO_THREATS_DETECTED":
            gaps = []
            if self.model is None:
                gaps.append("ML classifier unavailable" + (f" ({self.model_problem})" if self.model_problem else ""))
            if gaps:
                v.reasons.append("limited coverage: " + "; ".join(gaps))
        return v

    check_all_signatures = False

    def scan_path(self, p: pathlib.Path, cloud: dict | None = None,
                  context: list[str] | None = None) -> Verdict:
        try:
            size = p.stat().st_size
            if size > MAX_SIZE:
                return Verdict(str(p), "", "SKIPPED",
                               reasons=[f"not analysed: {size / 2**20:.0f} MiB is over the "
                                        f"{MAX_SIZE // 2**20} MiB limit"])
            return self.scan_bytes(self._read_stable(p), str(p), real_path=p, cloud=cloud, context=context)
        except PermissionError:
            return Verdict(str(p), "", "SKIPPED", reasons=["not analysed: access denied (file in use or protected)"])
        except Exception as e:
            return Verdict(str(p), "", "ERROR", reasons=[f"{type(e).__name__}: {str(e)[:200]}"])
