"""Deterministic layers: hash lists and YARA rules (via YARA-X).

YARA-X is VirusTotal's Rust rewrite of YARA. Unlike yara-python, it ships
Windows wheels for Python 3.14.

Rule sources (all *.yar / *.yara files, recursively):
  1. bundled rules:          sentinel/rules/
  2. your rules:             ~/.sentinel/rules/    (or $SENTINEL_HOME/rules)
  3. extra folders:          $SENTINEL_RULES  (separate several with ;)
Drop community rule packs (e.g. YARA Forge, Elastic protections-artifacts) into
(2). A file that fails to compile is skipped with a warning instead of breaking
the scanner.

Every rule should carry meta: confidence = "high" | "medium" | "low".
Rules without it count as "low", so unknown third-party rules can't condemn a
file on their own.
"""
from __future__ import annotations

import os
import pathlib
import sys
from dataclasses import dataclass

import yara_x

RULES_DIR = pathlib.Path(__file__).parent / "rules"


@dataclass
class SigHit:
    rule: str
    confidence: str  # high | medium | low
    family: str
    description: str
    source: str      # "bundled" or "user"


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


class SignatureEngine:
    def __init__(self, home: pathlib.Path | None = None, quiet: bool = False):
        self.loaded: list[str] = []
        self.skipped: list[str] = []
        self.sources: dict[str, str] = {}
        compiler = yara_x.Compiler()
        n = 0
        for origin, d in rule_dirs(home):
            if not d.is_dir():
                continue
            for f in sorted(list(d.rglob("*.yar")) + list(d.rglob("*.yara"))):
                src = f.read_text(encoding="utf-8", errors="ignore")
                try:  # test-compile alone first so one bad file can't break the rest
                    yara_x.compile(src)
                except Exception as e:
                    self.skipped.append(f"{f.name}: {str(e).splitlines()[0][:120]}")
                    continue
                ns = f"{origin}_{n}"; n += 1
                compiler.new_namespace(ns)
                compiler.add_source(src)
                self.sources[ns] = origin
                self.loaded.append(str(f))
        self.rules = compiler.build() if self.loaded else None
        if self.skipped and not quiet:
            print(f"[warn] skipped {len(self.skipped)} rule file(s) that failed to compile",
                  file=sys.stderr)

    def scan(self, data: bytes) -> list[SigHit]:
        if self.rules is None:
            return []
        sc = yara_x.Scanner(self.rules)
        sc.set_timeout(30)
        hits = []
        for m in sc.scan(data).matching_rules:
            meta = {k: v for k, v in m.metadata}
            conf = str(meta.get("confidence", "low")).lower()
            if conf not in ("high", "medium", "low"):
                conf = "low"
            origin = self.sources.get(m.namespace, "user")
            hits.append(SigHit(m.identifier, conf, str(meta.get("family", "generic"))[:60],
                               str(meta.get("description", ""))[:200], origin))
        return hits
