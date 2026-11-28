"""Deterministic layers: hash lists and YARA rules (via YARA-X).

YARA-X is VirusTotal's Rust rewrite of YARA. Unlike yara-python, it ships
Windows wheels for Python 3.14.

Rule sources (all *.yar / *.yara files, recursively):
  1. bundled rules:          sentinel/rules/           (reviewed and tested with Sentinel)
  2. your rules:             ~/.sentinel/rules/        (or $SENTINEL_HOME/rules)
  3. extra folders:          $SENTINEL_RULES           (separate several with ;)

Provenance and confidence (issue #5)
  A rule's own `meta: confidence` is only trusted for bundled rules. For any
  other rule file, confidence is capped at "low" unless that exact file (by
  SHA-256) has been validated with `sentinel rules validate FILE --max medium|high`.
  Editing a validated file changes its hash and drops it back to "low".
  So an imported community pack can add evidence, but it can never by itself
  produce CONFIRMED MALWARE or make quarantine available.

Correlation (issue #1)
  Bundled rules declare `meta: group`. Findings in the same group are the same
  underlying evidence and are only counted once (see scanner.py). Rules from
  other sources get their own group per rule.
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


def load_registry(home: pathlib.Path | None) -> dict:
    if home is None or not _registry_path(home).exists():
        return {}
    try:
        data = json.loads(_registry_path(home).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def validate_rule_file(home: pathlib.Path, rule_file: pathlib.Path, max_confidence: str, note: str = "") -> dict:
    """Record that YOU reviewed and tested this exact rule file."""
    if max_confidence not in CONF_ORDER:
        raise ValueError("max_confidence must be low, medium or high")
    src = rule_file.read_bytes()
    yara_x.compile(src.decode("utf-8", errors="ignore"))  # must compile
    reg = load_registry(home)
    sha = hashlib.sha256(src).hexdigest()
    reg[sha] = {"file": rule_file.name, "max_confidence": max_confidence,
                "validated_at": dt.datetime.now().isoformat(timespec="seconds"), "note": note}
    home.mkdir(parents=True, exist_ok=True)
    _registry_path(home).write_text(json.dumps(reg, indent=2), encoding="utf-8")
    return reg[sha]


class SignatureEngine:
    def __init__(self, home: pathlib.Path | None = None, quiet: bool = False):
        self.files: list[RuleFile] = []
        self.skipped: list[str] = []
        self.by_ns: dict[str, RuleFile] = {}
        registry = load_registry(home)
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

    def status(self) -> str:
        if self.rules is None:
            return "unavailable: no rule files loaded"
        s = f"completed ({len(self.files)} rule files)"
        if self.skipped:
            s += f"; {len(self.skipped)} rule file(s) failed to compile and were NOT used"
        return s

    def scan(self, data: bytes) -> list[SigHit]:
        return self.scan_ex(data).hits

    def scan_ex(self, data: bytes) -> ScanResult:
        if self.rules is None:
            return ScanResult(error="no rules loaded")
        sc = yara_x.Scanner(self.rules)
        sc.set_timeout(30)
        out = ScanResult()
        try:
            matches = sc.scan(data).matching_rules
        except Exception as e:  # timeout or engine error: report, never treat as clean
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
            group = str(meta.get("group", "")) if bundled else ""
            if not group:
                group = f"rule:{m.namespace}:{m.identifier}"
            out.hits.append(SigHit(
                rule=m.identifier, confidence=eff, declared=declared,
                family=str(meta.get("family", "generic"))[:60],
                description=str(meta.get("description", ""))[:200],
                source=rf.origin if rf else "user", group=group,
                rule_file=pathlib.Path(rf.path).name if rf else "?",
                validated=bool(rf and rf.validated)))
        return out
