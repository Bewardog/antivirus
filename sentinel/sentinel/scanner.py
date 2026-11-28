"""Verdict engine (0.5).

EVIDENCE MODEL (issue #1)
  Every observation becomes a Finding with:
    group  - what underlying evidence it is. Findings in the same group are the SAME
             evidence (e.g. the info-stealer YARA rules and the info-stealer string
             heuristic all look at the same strings), so only the strongest one counts.
    class  - which independent kind of evidence it belongs to:
               content    YARA rules + string heuristics (what the bytes say)
               structure  how the executable is built (W+X sections, packing, bloat)
               integrity  signature present but the file was modified afterwards
               model      the ML classifier (trained on all features, so NOT fully
                          independent of content; treated as its own class but documented)
               reputation VirusTotal (opt-in)
               context    where the file is (e.g. auto-starts from the Temp folder)
  Scoring: within a group take the max; within a class add groups but cap at 2, so many
  overlapping rules can't inflate a score; total = sum over classes.

STRENGTH
  confirmed  validated high-confidence rule (bundled or explicitly validated by you)
  strong     total >= 3 from at least 2 independent classes
  moderate   total >= 2
  weak       total == 1
  none       nothing

VERDICTS (trust policy agreed in issue #4)
  evidence    untrusted file            trusted-signed file
  none        NO_THREATS_DETECTED       LIKELY_LEGITIMATE
  weak        INCONCLUSIVE              POSSIBLE_FALSE_POSITIVE
  moderate    SUSPICIOUS                SUSPICIOUS
  strong      LIKELY_MALICIOUS          LIKELY_MALICIOUS  (signature noted, never an override)
  confirmed   CONFIRMED_MALWARE         CONFIRMED_MALWARE
  plus: TEST_FILE (EICAR), USER_BLOCKED (your blocklist), ALLOWED_BY_USER (your allowlist,
  only while no new evidence has appeared), SKIPPED, ERROR.

"No threats detected" is never evidence of safety; every result carries a coverage report
(issue #8) saying which engines ran and what was missing. 0.5.1: each coverage entry also
has a typed status code (`coverage_status`), and completeness is decided from those codes,
never by searching the text.

0.5.1 also:
  - imported (non-bundled) YARA rules can never make a result CONFIRMED; they all share one group
  - the allowlist compares the exact accepted findings and strength (allowlist.evaluate)
  - severity is the highest KNOWN severity; findings of unknown type set `severity_uncertain`
  - VirusTotal results count only when they carry this file's exact SHA-256
  - scan_path takes the identity from the same open handle the bytes were read from
"""
from __future__ import annotations

import os
import pathlib
from dataclasses import dataclass, field, asdict

from . import allowlist as allowlist_mod
from . import features, trust
from .model import MalwareModel
from .signatures import SignatureEngine, load_hashes

MAX_SIZE = 200 * 1024 * 1024
PACKAGE_DIR = pathlib.Path(__file__).resolve().parent
PROJECT_DIR = PACKAGE_DIR.parent


MANIFEST = PACKAGE_DIR / "self_manifest.json"
_manifest_cache: dict | None = None


def _normalised_sha(p: pathlib.Path) -> str:
    """SHA-256 with CRLF -> LF, so a Windows git checkout of the same file still matches."""
    import hashlib
    return hashlib.sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def _manifest() -> dict:
    global _manifest_cache
    if _manifest_cache is None:
        try:
            import json
            data = json.loads(MANIFEST.read_text(encoding="utf-8"))
            _manifest_cache = data.get("files", {}) if isinstance(data, dict) else {}
        except (OSError, ValueError):
            _manifest_cache = {}
    return _manifest_cache


def own_file(p: pathlib.Path) -> bool:
    """True only for Sentinel's OWN rule, code and test-fixture files whose content exactly
    matches the shipped manifest (issue #14, narrowed in 0.5.1). These contain the very
    patterns Sentinel detects, so they're reported as SKIPPED with that reason.
    Anything else inside Sentinel's folders (a modified file, or a file that doesn't belong
    there) is scanned normally."""
    try:
        rp = p.resolve()
    except OSError:
        return False
    rel = None
    for root in (PROJECT_DIR,):
        try:
            rel = rp.relative_to(root.resolve()).as_posix()
        except ValueError:
            continue
    files = _manifest()
    if rel is None or rel not in files:
        return False
    try:
        return _normalised_sha(rp) == files[rel]
    except OSError:
        return False


CLASS_CAP = 2
BROWSER_ENGINE_SIZE = 50 * 1024 * 1024

SEVERITY = ["CONFIRMED_MALWARE", "USER_BLOCKED", "LIKELY_MALICIOUS", "SUSPICIOUS", "TEST_FILE",
            "POSSIBLE_FALSE_POSITIVE", "INCONCLUSIVE", "ERROR", "SKIPPED", "ALLOWED_BY_USER",
            "NO_THREATS_DETECTED", "LIKELY_LEGITIMATE"]
FLAGGED = {"CONFIRMED_MALWARE", "USER_BLOCKED", "LIKELY_MALICIOUS", "SUSPICIOUS", "TEST_FILE",
           "POSSIBLE_FALSE_POSITIVE", "INCONCLUSIVE"}
QUARANTINABLE = {"CONFIRMED_MALWARE", "USER_BLOCKED", "LIKELY_MALICIOUS", "TEST_FILE"}
CLEAN_LOOKING = {"NO_THREATS_DETECTED", "LIKELY_LEGITIMATE", "ALLOWED_BY_USER"}

FAMILY_SEVERITY = {"infostealer": "high", "ransomware": "high", "dropper": "high",
                   "defense-evasion": "high", "injector": "medium", "test": "none"}
SEVERITY_ORDER = ["none", "low", "medium", "high"]

# Typed coverage statuses (issue #8). Completeness is decided from these, never from text.
COVERAGE_CODES = {"completed", "partial", "not_requested", "not_applicable", "unavailable",
                  "failed", "skipped", "timeout", "unknown", "ignored", "not_found"}
COVERAGE_GAPS = {"partial", "unavailable", "failed", "skipped", "timeout", "unknown", "ignored"}


@dataclass
class Finding:
    id: str
    source: str            # yara | heuristic | ml | cloud | context | signature
    evidence_class: str    # content | structure | integrity | model | reputation | context
    group: str
    points: int
    description: str
    family: str = ""
    confirmed: bool = False
    counted: bool = True
    note: str = ""
    ref: str = ""          # Sentinel-generated reference: rule id, heuristic group (safe for the AI)


@dataclass
class Verdict:
    path: str
    sha256: str
    verdict: str
    score: int = 0
    ml_score: float | None = None
    reasons: list[str] = field(default_factory=list)
    trust: str = "unchecked"
    layers: list[str] = field(default_factory=list)          # independent evidence classes that counted
    findings: list[dict] = field(default_factory=list)
    strength: str = "none"                                    # none | weak | moderate | strong | confirmed
    severity: str = "none"                                    # potential impact if real: none|low|medium|high|unknown
    severity_uncertain: bool = False                          # some counted findings have no known family
    completeness: str = "complete"                            # complete | partial | not analysed
    coverage: dict = field(default_factory=dict)              # engine -> human-readable detail
    coverage_status: dict = field(default_factory=dict)       # engine -> typed code (COVERAGE_CODES)
    identity: dict = field(default_factory=dict)
    allowlist: dict = field(default_factory=dict)             # {"applied", "reason", "verdict_without_it"}
    # Structured, sanitized evidence for the AI explainer: only numbers, booleans and
    # names/descriptions WE wrote, never text taken from inside the scanned file.
    evidence: dict = field(default_factory=dict)

    def to_dict(self):
        return asdict(self)


def _has_signify() -> bool:
    try:
        import importlib
        importlib.import_module("signify.authenticode")
        return True
    except Exception:
        return False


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
        self.allow = allowlist_mod.load(home)
        self.block = load_hashes(home / "blocklist.txt")
        self.publishers = trusted_publishers or trust.DEFAULT_TRUSTED_PUBLISHERS

    check_all_signatures = False

    def engine_health(self) -> dict[str, str]:
        """Which detection engines are available right now (issue #8)."""
        import sys
        sig = ("Windows Authenticode (Get-AuthenticodeSignature)" if sys.platform == "win32" else
               "embedded signatures only (signify)" if _has_signify() else
               "unavailable on this system (signatures are not verified)")
        return {"yara": self.sigs.status(),
                "ml": "available" if self.model else f"unavailable: {self.model_problem or 'no trained model yet'}",
                "heuristics": "available", "signature check": sig,
                "virustotal": "only when requested (hash lookup)",
                "behaviour / memory analysis": "not performed by Sentinel"}

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _heuristics(f: features.FileFacts) -> list[str]:
        """Human-readable heuristic hits (kept for compatibility; see _heuristic_findings)."""
        return [d for _, _, d in Scanner._heuristic_items(f)]

    @staticmethod
    def _heuristic_items(f: features.FileFacts) -> list[tuple[str, str, str]]:
        """(class, group, description) for each heuristic that fired."""
        out = []
        if f.wx_sections:
            names = ", ".join(repr(n.encode("ascii", "replace").decode()[:8]) for n in f.wx_sections[:4])
            out.append(("structure", "structure:wx-sections", f"writable+executable section(s): {names}"))
        if f.is_pe and f.max_section_entropy > 7.2 and f.import_count < 10 and not f.is_dotnet:
            out.append(("structure", "structure:packed",
                        f"packed-looking: section entropy {f.max_section_entropy:.2f} with {f.import_count} imports"))
        # Info-stealer string families. Needs credential DECRYPTION (DPAPI or App-Bound bypass) plus two
        # other stealer families; generic words like "Cookies" appear in lots of normal software.
        others = {"browser_creds", "crypto_wallets", "messaging_tokens", "exfil"} & set(f.string_hits)
        decrypt = {"dpapi", "abe_bypass"} & set(f.string_hits)
        # Full browser engines (Chrome, Edge, Electron apps) legitimately contain cookie and DPAPI code
        # and are 100+ MB. Stealers are smaller unless inflated, so inflated files are still checked:
        # padding at the end (overlay) or near-empty sections inside the file (issue #14).
        inflated = f.size > 0 and (f.overlay_size + f.padding_section_bytes) > 0.5 * f.size
        if decrypt and len(others) >= 2 and (f.size < BROWSER_ENGINE_SIZE or inflated):
            out.append(("content", "infostealer",
                        f"contains info-stealer indicator families: {', '.join(sorted(others | decrypt))}"))
        if f.is_pe and f.padding_section_bytes > 0.5 * f.size and f.size >= BROWSER_ENGINE_SIZE:
            out.append(("structure", "structure:inflated",
                        f"inflated executable: {f.padding_section_bytes / 2**20:.0f} MiB of near-empty "
                        f"section data (a trick to exceed antivirus size limits)"))
        return out

    class Unstable(Exception):
        pass

    @staticmethod
    def _read_stable(p: pathlib.Path) -> bytes:   # kept for callers/tests; scan_path uses _read_with_identity
        """Read at most MAX_SIZE bytes (the limit is enforced DURING the read, issue #13) and make sure
        the file didn't change while we read it (from ThreatLens)."""
        with p.open("rb") as fh:
            before = os.fstat(fh.fileno())
            data = fh.read(MAX_SIZE + 1)
            after = os.fstat(fh.fileno())
        if len(data) > MAX_SIZE:
            raise Scanner.Unstable(f"file is (or grew) over the {MAX_SIZE // 2**20} MiB limit")
        if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns) \
                or len(data) != before.st_size:
            raise Scanner.Unstable("file changed while being scanned; scan it again")
        return data

    @staticmethod
    def _correlate(findings: list[Finding]) -> tuple[int, dict[str, int]]:
        """Count each group once (its strongest finding) and cap each class. Returns (total, per-class)."""
        best: dict[str, Finding] = {}
        for f in findings:
            if f.group not in best or f.points > best[f.group].points:
                best[f.group] = f
        for f in findings:
            if best[f.group] is not f:
                f.counted = False
                f.note = f"same evidence as {best[f.group].id}; not counted again"
        per_class: dict[str, int] = {}
        for f in best.values():
            per_class[f.evidence_class] = per_class.get(f.evidence_class, 0) + f.points
        per_class = {c: min(p, CLASS_CAP) for c, p in per_class.items() if p > 0}
        return sum(per_class.values()), per_class

    # ------------------------------------------------------------------ main
    @staticmethod
    def _cov(v: Verdict, name: str, code: str, text: str | None = None) -> None:
        assert code in COVERAGE_CODES, code
        v.coverage_status[name] = code
        v.coverage[name] = text if text is not None else code.replace("_", " ")

    def scan_bytes(self, data: bytes, path: str = "<bytes>", real_path: pathlib.Path | None = None,
                   cloud: dict | None = None, context: list[str] | None = None,
                   verify_signature: bool | None = None, identity: dict | None = None) -> Verdict:
        vec, facts = features.extract(data)
        v = Verdict(path=path, sha256=facts.sha256, verdict="NO_THREATS_DETECTED")
        v.identity = dict(identity or {}, sha256=facts.sha256)
        cov = self._cov
        cov(v, "file_read", "completed", "complete")
        if not data.startswith(b"MZ"):
            cov(v, "pe_parser", "not_applicable")
        elif facts.parse_error:
            cov(v, "pe_parser", "partial", "malformed executable; partly analysed")
        else:
            cov(v, "pe_parser", "completed")
        cov(v, "heuristics", "completed")
        sres = self.sigs.scan_ex(data)
        if sres.error:
            cov(v, "yara", sres.code, sres.error)
        else:
            cov(v, "yara", self.sigs.status_code(), self.sigs.status())
        if self.model:
            cov(v, "ml", "completed")
        else:
            cov(v, "ml", "unavailable", f"unavailable: {self.model_problem or 'no trained model yet'}")

        # bytes handed in with a path but no identity: only check that file's signature if it
        # provably holds these exact bytes (issue #2); never attach an unrelated signature
        if real_path is not None and not (identity or {}).get("stat"):
            try:
                from .identity import sha256_file
                if sha256_file(pathlib.Path(real_path)) == facts.sha256:
                    v.identity.update(path=str(real_path), stat=self._stat_id(pathlib.Path(real_path)))
                else:
                    real_path = None
            except OSError:
                real_path = None

        if facts.sha256 in self.block:
            v.verdict, v.strength, v.severity, v.score = "USER_BLOCKED", "confirmed", "unknown", 99
            v.reasons.append("this exact file is on your blocklist (your own decision, not an independent detection)")
            cov(v, "virustotal", "not_requested")
            cov(v, "signature", "not_requested", "not checked (on your blocklist)")
            self._finish(v, facts, [])
            return v

        F: list[Finding] = []

        def add(source, cls, group, pts, desc, family="", confirmed=False, ref=""):
            F.append(Finding(f"F{len(F) + 1}", source, cls, group, pts, desc, family, confirmed, ref=ref))

        # YARA
        test_file = False
        for h in sres.hits:
            if h.family == "test" and h.source == "bundled":
                test_file = True
                add("yara", "content", h.group, 0, f"rule {h.rule}: {h.description}", h.family, ref=h.ref)
                continue
            pts = {"high": 3, "medium": 2}.get(h.confidence, 1)
            if h.imported:
                tag = " [your rule, validated]" if h.validated else " [unvalidated imported rule]"
                # imported rules never confirm on their own (0.5.1, issue #5)
                add("yara", "content", h.group, pts,
                    f"imported rule {h.rule} ({h.confidence}){tag} in {h.rule_file}"
                    + (f" (declares {h.declared}, capped)" if h.declared != h.confidence else ""),
                    h.family, False, ref=h.ref)
            elif h.confidence == "high":
                add("yara", "content", h.group, 3, f"rule {h.rule} (high): {h.description}", h.family, True, ref=h.ref)
            else:
                add("yara", "content", h.group, pts, f"rule {h.rule} ({h.confidence}): {h.description}",
                    h.family, ref=h.ref)

        # heuristics
        for cls, group, desc in self._heuristic_items(facts):
            add("heuristic", cls, group, 1, desc, "infostealer" if group == "infostealer" else "", ref=group)

        # ML (correlated with content features; see module docstring and issue #1, deferred to 0.6)
        if self.model is not None:
            p = self.model.score(vec)
            v.ml_score = round(p, 4)
            th = self.model.thresholds
            if p >= th.block:
                add("ml", "model", "model", 2, f"ML score {p:.3f} >= block threshold {th.block:.3f}", ref="model")
            elif p >= th.warn:
                add("ml", "model", "model", 1, f"ML score {p:.3f} >= warn threshold {th.warn:.3f}", ref="model")

        # VirusTotal (opt-in); only used if it describes THIS exact file (issue #2)
        if cloud is None:
            cov(v, "virustotal", "not_requested")
        elif cloud.get("error"):
            cov(v, "virustotal", "failed", str(cloud["error"])[:120])
        elif cloud.get("sha256") != facts.sha256:
            cov(v, "virustotal", "ignored",
                "result was for a different version of the file; ignored" if cloud.get("sha256") else
                "result didn't say which file it describes; ignored")
        elif cloud.get("found") is False:
            cov(v, "virustotal", "not_found", "VirusTotal has never seen this file (unknown to it; not evidence either way)")
        elif "malicious" in cloud:
            m, total = int(cloud.get("malicious", 0)), int(cloud.get("total", 0))
            if m == 0:
                cov(v, "virustotal", "completed", f"completed: 0/{total} engines detect it (not proof of safety)")
            else:
                cov(v, "virustotal", "completed", f"completed ({m}/{total} engines)")
            if m >= 5:
                add("cloud", "reputation", "reputation:virustotal", 2,
                    f"VirusTotal: {m}/{total} engines detect it", ref="virustotal")
            elif m >= 1:
                add("cloud", "reputation", "reputation:virustotal", 1,
                    f"VirusTotal: {m}/{total} engines detect it (few; could be their false positive)", ref="virustotal")
        else:
            cov(v, "virustotal", "unknown", cloud.get("note") or "no usable result")

        # sweep context (where the file auto-starts from)
        for c in (context or []):
            add("context", "context", "context:autostart-location", 1, c, ref="autostart-location")

        # signature: checked whenever there's any evidence, or when asked (single-file scans)
        want_sig = bool(F) or test_file or (verify_signature if verify_signature is not None
                                            else self.check_all_signatures)
        t = trust.TrustResult(trust.UNCHECKED, "")
        if want_sig:
            t = trust.evaluate(real_path, data, facts.has_signature, facts.is_pe, self.publishers)
            if real_path is not None and t.level not in (trust.UNCHECKED,):
                # the signature check reads the file again; make sure it's still the same file (issue #2)
                try:
                    if self._stat_id(real_path) != v.identity.get("stat"):
                        t = trust.TrustResult(trust.UNAVAILABLE, "file changed during the signature check")
                except OSError:
                    t = trust.TrustResult(trust.UNAVAILABLE, "file disappeared during the signature check")
            if t.level == trust.INVALID:
                add("signature", "integrity", "integrity:signature", 1, f"signature: {t.detail}", ref="signature")
        v.trust = t.level
        sig_text = f"{t.level}" + (f": {t.detail}" if t.detail else "")
        if not want_sig:
            cov(v, "signature", "not_requested", "not checked (no evidence found)")
        elif t.level == trust.UNAVAILABLE:
            cov(v, "signature", "unavailable", sig_text)
        elif t.level == trust.UNSUPPORTED:
            cov(v, "signature", "not_applicable", sig_text)
        else:
            cov(v, "signature", "completed", sig_text)

        total, per_class = self._correlate(F)
        confirmed = any(f.confirmed and f.counted for f in F)
        v.score = 10 if confirmed else total
        v.layers = sorted(per_class)
        v.strength = ("confirmed" if confirmed else "strong" if total >= 3 and len(per_class) >= 2 else
                      "moderate" if total >= 2 else "weak" if total == 1 else "none")
        trusted = t.level in trust.TRUSTED

        if test_file and not confirmed and total < 3:
            v.verdict = "TEST_FILE"
            v.reasons.append("this is the EICAR antivirus TEST file: harmless, used to check that scanners work")
        elif v.strength == "confirmed":
            v.verdict = "CONFIRMED_MALWARE"
        elif v.strength == "strong":
            v.verdict = "LIKELY_MALICIOUS"
            if trusted:
                v.reasons.append(f"note: validly signed by {t.publisher}, but a signature proves who signed the "
                                 "file, not that it's harmless (stolen certificates are common)")
        elif v.strength == "moderate":
            v.verdict = "SUSPICIOUS"
        elif v.strength == "weak":
            v.verdict = "POSSIBLE_FALSE_POSITIVE" if trusted else "INCONCLUSIVE"
        else:
            v.verdict = "LIKELY_LEGITIMATE" if trusted else "NO_THREATS_DETECTED"
            if facts.parse_error:
                v.verdict = "INCONCLUSIVE"
                v.reasons.append("executable header is malformed; couldn't fully analyse it")

        self._apply_allowlist(v, F)
        self._finish(v, facts, F, t)
        return v

    def _apply_allowlist(self, v: Verdict, F: list[Finding]) -> None:
        e = self.allow.get(v.sha256)
        if not e:
            return
        if v.verdict == "TEST_FILE":
            v.reasons.append("this is the EICAR test file, so your allowlist entry doesn't change anything")
            return
        if v.strength == "confirmed":
            v.allowlist = {"applied": False, "reason": "confirmed findings are never hidden by the allowlist"}
            v.reasons.append("you allowlisted this file, but confirmed findings are never hidden")
            return
        ok, why = allowlist_mod.evaluate(e, v.strength, [asdict(f) for f in F])
        v.allowlist = {"applied": ok, "reason": why, "verdict_without_it": v.verdict}
        v.reasons.append(why)
        if ok and v.strength != "none":
            v.verdict = "ALLOWED_BY_USER"     # findings stay listed; only the label changes

    @staticmethod
    def _stat_id(p: pathlib.Path):
        st = p.stat()
        return [st.st_size, st.st_mtime_ns, st.st_ino, st.st_dev]

    def _finish(self, v: Verdict, facts: features.FileFacts, F: list[Finding], t=None) -> None:
        v.findings = [asdict(f) for f in F]
        v.reasons = [f"{f.id} {f.description}" + (f"  ({f.note})" if f.note else "") for f in F] + v.reasons
        if t is not None and t.detail and t.level not in (trust.UNCHECKED, trust.INVALID):
            v.reasons.append(f"trust: {t.detail}")
        fams = [FAMILY_SEVERITY.get(f.family) for f in F if f.counted and f.points > 0]
        known = [x for x in fams if x is not None]
        v.severity_uncertain = any(x is None for x in fams)
        if known:
            v.severity = max(known, key=SEVERITY_ORDER.index)
        elif fams or v.verdict == "USER_BLOCKED":
            v.severity = "unknown"
        else:
            v.severity = "none"
        gaps = [k for k, c in v.coverage_status.items() if c in COVERAGE_GAPS]
        v.completeness = "partial" if gaps else "complete"
        if gaps and v.verdict in ("NO_THREATS_DETECTED", "LIKELY_LEGITIMATE"):
            v.reasons.append("limited coverage: " + "; ".join(f"{k} {v.coverage[k]}" for k in gaps))
        v.evidence = {
            "file_type": "dll" if facts.is_dll else ("exe/pe" if facts.is_pe else "non-PE"),
            "size_bytes": facts.size,
            "dotnet": facts.is_dotnet,
            "has_signature_blob": facts.has_signature,
            "overlay_bytes": facts.overlay_size,
            "max_section_entropy": round(facts.max_section_entropy, 2),
            "writable_executable_sections": len(facts.wx_sections),
            "import_count": facts.import_count,
            "malformed_pe": facts.parse_error is not None,
            "indicator_families": {k: len(vs) for k, vs in facts.string_hits.items()},
            "ml": "available" if self.model else "unavailable",
        }

    @staticmethod
    def _read_with_identity(p: pathlib.Path) -> tuple[bytes, list[int]]:
        """Read at most MAX_SIZE bytes and take the identity from the SAME open handle (issue #2).
        Also refuses if the path no longer names that handle's file by the end of the read."""
        with p.open("rb") as fh:
            before = os.fstat(fh.fileno())
            data = fh.read(MAX_SIZE + 1)
            after = os.fstat(fh.fileno())
        if len(data) > MAX_SIZE:
            raise Scanner.Unstable(f"file is (or grew) over the {MAX_SIZE // 2**20} MiB limit")
        if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns) \
                or len(data) != before.st_size:
            raise Scanner.Unstable("file changed while being scanned; scan it again")
        ident = [after.st_size, after.st_mtime_ns, after.st_ino, after.st_dev]
        try:
            if Scanner._stat_id(p) != ident:
                raise Scanner.Unstable("the file was replaced while being scanned; scan it again")
        except FileNotFoundError:
            raise Scanner.Unstable("the file disappeared while being scanned") from None
        return data, ident

    def scan_path(self, p: pathlib.Path, cloud: dict | None = None,
                  context: list[str] | None = None, verify_signature: bool | None = None) -> Verdict:
        try:
            if own_file(p):
                return Verdict(str(p), "", "SKIPPED", completeness="not analysed",
                               reasons=["not analysed: this is one of Sentinel's own, unmodified files (its rules "
                                        "and tests contain the patterns it detects; checked against its manifest)"])
            size = p.stat().st_size
            if size > MAX_SIZE:
                return Verdict(str(p), "", "SKIPPED", completeness="not analysed",
                               reasons=[f"not analysed: {size / 2**20:.0f} MiB is over the "
                                        f"{MAX_SIZE // 2**20} MiB limit"])
            data, ident = self._read_with_identity(p)
            return self.scan_bytes(data, str(p), real_path=p, cloud=cloud, context=context,
                                   verify_signature=verify_signature,
                                   identity={"path": str(p), "stat": ident})
        except Scanner.Unstable as e:
            return Verdict(str(p), "", "SKIPPED", completeness="not analysed", reasons=[f"not analysed: {e}"])
        except PermissionError:
            return Verdict(str(p), "", "SKIPPED", completeness="not analysed",
                           reasons=["not analysed: access denied (file in use or protected)"])
        except Exception as e:
            return Verdict(str(p), "", "ERROR", completeness="not analysed",
                           reasons=[f"{type(e).__name__}: {str(e)[:200]}"])
