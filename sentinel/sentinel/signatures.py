"""Deterministic layers: hash lists and YARA rules (via YARA-X).

YARA-X is VirusTotal's Rust rewrite of YARA. Unlike yara-python, it ships
Windows wheels for Python 3.14.

Rule sources (all *.yar / *.yara files, recursively):
  1. bundled rules:          sentinel/rules/           (reviewed and tested with Sentinel)
  2. your rules:             ~/.sentinel/rules/        (or $SENTINEL_HOME/rules)
  3. extra folders:          $SENTINEL_RULES           (separate several with ;)

Provenance and confidence (issue #5, tightened in 0.5.1)
  A rule's own `meta: confidence` is only trusted for bundled rules. For any
  other ("imported") rule file, confidence is capped at "low" unless that exact
  file (by SHA-256) has been validated with
      sentinel rules validate FILE --max medium|high --evidence REPORT
  where REPORT is your written record of how you tested it (which known-bad
  samples it matched, and that it flagged nothing on clean files). A note alone
  is not enough. Editing either file changes its hash and drops the rules back
  to "low". Malformed registry entries fail closed to "low" and are reported.

  Imported rules can NEVER produce CONFIRMED MALWARE on their own, even when
  validated "high" (that's reserved for bundled, tested rules). All imported
  rules share ONE correlation group, so several imported rules matching the same
  file count once, not once each.

Correlation (issue #1)
  Bundled rules declare `meta: group`. Findings in the same group are the same
  underlying evidence and are only counted once (see scanner.py). All imported
  rules are in the single group "imported-rules".
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import pathlib
import sys
from dataclasses import dataclass, field

import yara_x

RULES_DIR = pathlib.Path(__file__).parent / "rules"
CONF_ORDER = {"low": 1, "medium": 2, "high": 3}


@dataclass
class SigHit:
    rule: str
    confidence: str      # effective confidence after the provenance cap
    declared: str        # what the rule itself claims
    family: str
    description: str
    source: str          # "bundled" or "user"
    group: str           # correlation group
    rule_file: str
    validated: bool
    ref: str = ""        # Sentinel-generated reference (safe to show the AI; rule names may not be)

    @property
    def imported(self) -> bool:
        return self.source != "bundled"


IMPORTED_GROUP = "imported-rules"


@dataclass
class RuleFile:
    path: str
    origin: str          # bundled | user
    sha256: str
    validated: bool
    max_confidence: str  # cap applied to this file's rules
    namespace: str = ""


@dataclass
class ScanResult:
    hits: list[SigHit] = field(default_factory=list)
    error: str | None = None
    code: str = "completed"     # completed | unavailable | failed | timeout


def load_hashes(path: pathlib.Path | None) -> set[str]:
    if not path or not path.exists():
        return set()
    out = set()
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.split("#", 1)[0].strip().lower()
        if len(line) == 64 and all(c in "0123456789abcdef" for c in line):
            out.add(line)
    return out


def rule_dirs(home: pathlib.Path | None = None) -> list[tuple[str, pathlib.Path]]:
    dirs = [("bundled", RULES_DIR)]
    if home is not None:
        dirs.append(("user", home / "rules"))
    for d in filter(None, os.environ.get("SENTINEL_RULES", "").split(";")):
        dirs.append(("user", pathlib.Path(d)))
    return dirs


# ---------------------------------------------------------------- validation registry
def _registry_path(home: pathlib.Path) -> pathlib.Path:
    return home / "validated_rules.json"


def load_registry(home: pathlib.Path | None, problems: list[str] | None = None) -> dict:
    """Validated-rule registry. Malformed entries are dropped (fail closed to "low") and reported."""
    if home is None or not _registry_path(home).exists():
        return {}
    try:
        data = json.loads(_registry_path(home).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        if problems is not None:
            problems.append(f"validated_rules.json is unreadable ({type(e).__name__}); all imported rules capped at low")
        return {}
    if not isinstance(data, dict):
        if problems is not None:
            problems.append("validated_rules.json is malformed; all imported rules capped at low")
        return {}
    good = {}
    for sha, e in data.items():
        ok = (isinstance(e, dict) and isinstance(sha, str) and len(sha) == 64
              and e.get("max_confidence") in CONF_ORDER
              and (e["max_confidence"] == "low" or (isinstance(e.get("evidence_sha256"), str)
                                                    and len(e["evidence_sha256"]) == 64)))
        if ok:
            good[sha] = e
        elif problems is not None:
            name = e.get("file", sha[:12]) if isinstance(e, dict) else str(sha)[:12]
            problems.append(f"validation entry for {name} is malformed or has no test evidence; treated as low")
    return good


def _atomic_write(p: pathlib.Path, text: str) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + f".{os.getpid()}.tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, p)


def validate_rule_file(home: pathlib.Path, rule_file: pathlib.Path, max_confidence: str,
                       evidence: pathlib.Path | None = None, note: str = "") -> dict:
    """Record that YOU tested this exact rule file. medium/high need a written test report."""
    if max_confidence not in CONF_ORDER:
        raise ValueError("max_confidence must be low, medium or high")
    src = rule_file.read_bytes()
    yara_x.compile(src.decode("utf-8", errors="ignore"))  # must compile
    entry = {"file": rule_file.name, "max_confidence": max_confidence,
             "validated_at": dt.datetime.now().isoformat(timespec="seconds"), "note": note}
    if max_confidence != "low":
        if evidence is None:
            raise ValueError("raising an imported rule above 'low' needs --evidence REPORT: a file describing which "
                             "known-bad samples it matched and that it flagged nothing on clean files")
        ev = pathlib.Path(evidence).read_bytes()
        if len(ev.strip()) < 20:
            raise ValueError("the evidence report is empty; describe how the rule was tested")
        entry.update(evidence_file=str(pathlib.Path(evidence).absolute()),
                     evidence_sha256=hashlib.sha256(ev).hexdigest(),
                     evidence_summary=ev.decode("utf-8", "replace").strip().splitlines()[0][:200])
    reg = load_registry(home)
    reg[hashlib.sha256(src).hexdigest()] = entry
    _atomic_write(_registry_path(home), json.dumps(reg, indent=2))
    return entry


class SignatureEngine:
    def __init__(self, home: pathlib.Path | None = None, quiet: bool = False):
        self.files: list[RuleFile] = []
        self.skipped: list[str] = []
        self.by_ns: dict[str, RuleFile] = {}
        self.problems: list[str] = []
        registry = load_registry(home, self.problems)
        compiler = yara_x.Compiler()
        n = 0
        for origin, d in rule_dirs(home):
            if not d.is_dir():
                continue
            for f in sorted(list(d.rglob("*.yar")) + list(d.rglob("*.yara"))):
                raw = f.read_bytes()
                src = raw.decode("utf-8", errors="ignore")
                try:  # test-compile alone first so one bad file can't break the rest
                    yara_x.compile(src)
                except Exception as e:
                    self.skipped.append(f"{f.name}: {str(e).splitlines()[0][:120]}")
                    continue
                sha = hashlib.sha256(raw).hexdigest()
                if origin == "bundled":
                    rf = RuleFile(str(f), origin, sha, True, "high")
                else:
                    entry = registry.get(sha)
                    if entry and entry["max_confidence"] != "low":
                        try:   # the test report must still exist unchanged
                            ev = pathlib.Path(entry.get("evidence_file", "")).read_bytes()
                            if hashlib.sha256(ev).hexdigest() != entry["evidence_sha256"]:
                                raise ValueError("changed")
                        except (OSError, ValueError):
                            self.problems.append(f"test report for {f.name} is missing or changed; treated as low")
                            entry = None
                    rf = RuleFile(str(f), origin, sha, entry is not None,
                                  entry["max_confidence"] if entry else "low")
                rf.namespace = f"{origin}_{n}"; n += 1
                compiler.new_namespace(rf.namespace)
                compiler.add_source(src)
                self.by_ns[rf.namespace] = rf
                self.files.append(rf)
        self.rules = compiler.build() if self.files else None
        if self.skipped and not quiet:
            print(f"[warn] skipped {len(self.skipped)} rule file(s) that failed to compile",
                  file=sys.stderr)

    @property
    def loaded(self) -> list[str]:
        return [f.path for f in self.files]

    def status_code(self) -> str:
        if self.rules is None:
            return "unavailable"
        return "partial" if (self.skipped or self.problems) else "completed"

    def status(self) -> str:
        if self.rules is None:
            return "unavailable: no rule files loaded"
        s = f"completed ({len(self.files)} rule files)"
        if self.skipped:
            s += f"; {len(self.skipped)} rule file(s) failed to compile and were NOT used"
        if self.problems:
            s += "; " + "; ".join(self.problems[:3])
        return s

    def scan(self, data: bytes) -> list[SigHit]:
        return self.scan_ex(data).hits

    def scan_ex(self, data: bytes) -> ScanResult:
        if self.rules is None:
            return ScanResult(error="unavailable: no rule files loaded", code="unavailable")
        sc = yara_x.Scanner(self.rules)
        sc.set_timeout(30)
        out = ScanResult()
        try:
            matches = sc.scan(data).matching_rules
        except Exception as e:  # timeout or engine error: report, never treat as clean
            out.code = "timeout" if "timeout" in type(e).__name__.lower() or "timed out" in str(e).lower() else "failed"
            out.error = f"rule scan failed ({type(e).__name__}: {str(e)[:80]})"
            return out
        for m in matches:
            meta = {k: v for k, v in m.metadata}
            rf = self.by_ns.get(m.namespace)
            declared = str(meta.get("confidence", "low")).lower()
            if declared not in CONF_ORDER:
                declared = "low"
            cap = rf.max_confidence if rf else "low"
            eff = declared if CONF_ORDER[declared] <= CONF_ORDER[cap] else cap
            bundled = rf is not None and rf.origin == "bundled"
            group = (str(meta.get("group", "")) or f"rule:{m.namespace}:{m.identifier}") if bundled else IMPORTED_GROUP
            out.hits.append(SigHit(
                rule=m.identifier, confidence=eff, declared=declared,
                family=str(meta.get("family", "generic"))[:60],
                description=str(meta.get("description", ""))[:200],
                source=rf.origin if rf else "user", group=group,
                rule_file=pathlib.Path(rf.path).name if rf else "?",
                validated=bool(rf and rf.validated),
                ref=(f"bundled:{m.identifier}" if bundled else f"imported-rule-{len(out.hits) + 1}")))
        return out
