"""User allowlist ("mark as false positive"), issues #4 (0.5) and 0.5.1 follow-up.

Every entry is scoped to one exact SHA-256 and records exactly WHICH evidence
the user accepted: each finding's group, its points, and the rule or heuristic
that produced it, plus the overall evidence strength at the time.

When the file is scanned again the allowlist only applies if the evidence is
the same or weaker. Any new group, a finding in an accepted group that got
stronger, a different rule, or a higher overall strength means the entry no
longer applies and the full result is shown. The allowlist never hides strong
or confirmed evidence, and only weak or moderate results can be allowlisted.

Legacy 0.3/0.4 `allowlist.txt` hash lines are still honoured, but with no
recorded evidence they only cover weak findings. Removing a hash removes it
from both files. All writes are atomic (temporary file + rename).
"""
from __future__ import annotations

import datetime as dt
import json
import os
import pathlib

from .signatures import load_hashes

ALLOWABLE = {"INCONCLUSIVE", "POSSIBLE_FALSE_POSITIVE", "SUSPICIOUS"}
STRENGTH_ORDER = {"none": 0, "weak": 1, "moderate": 2, "strong": 3, "confirmed": 4}


def _path(home: pathlib.Path) -> pathlib.Path:
    return home / "allowlist.json"


def _atomic_write(p: pathlib.Path, text: str) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + f".{os.getpid()}.tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, p)


def _valid(e) -> bool:
    return (isinstance(e, dict) and isinstance(e.get("sha256"), str) and len(e["sha256"]) == 64
            and all(c in "0123456789abcdef" for c in e["sha256"].lower())
            and isinstance(e.get("accepted_findings", []), list))


def load(home: pathlib.Path) -> dict[str, dict]:
    entries: dict[str, dict] = {}
    for h in load_hashes(home / "allowlist.txt"):
        entries[h] = {"sha256": h, "name": "", "added": "", "accepted_findings": None, "legacy": True}
    p = _path(home)
    if p.exists():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = []
        for e in data if isinstance(data, list) else []:
            if _valid(e):
                e = dict(e, sha256=e["sha256"].lower(), legacy=False)
                entries[e["sha256"]] = e
    return entries


def _save(home: pathlib.Path, entries: dict[str, dict]) -> None:
    keep = [e for e in entries.values() if not e.get("legacy")]
    _atomic_write(_path(home), json.dumps(keep, indent=2))


def finding_key(f: dict) -> str:
    """What produced a finding (rule/heuristic identity), independent of its F-number."""
    return f"{f.get('source', '')}|{f.get('group', '')}|{f.get('description', '')[:120]}"


def add(home: pathlib.Path, verdict, note: str = "") -> dict:
    """Allow exactly the file that was scanned, with the evidence it had at that time."""
    if not verdict.sha256:
        raise ValueError("this result has no file hash (it wasn't fully scanned)")
    if verdict.verdict == "TEST_FILE":
        raise ValueError("this is the EICAR test file; it's harmless and doesn't need allowlisting")
    label = verdict.verdict
    if label == "ALLOWED_BY_USER":          # re-allowing (e.g. upgrading an old entry): judge the real result
        label = (getattr(verdict, "allowlist", None) or {}).get("verdict_without_it", label)
    if label not in ALLOWABLE:
        raise ValueError(f"refusing to allowlist a {label} result: only weak or moderate evidence "
                         "(INCONCLUSIVE, POSSIBLE FALSE POSITIVE, SUSPICIOUS) can be marked safe")
    entries = load(home)
    counted = [f for f in verdict.findings if f.get("counted", True)]
    entry = {"sha256": verdict.sha256, "name": pathlib.Path(verdict.path).name,
             "added": dt.datetime.now().isoformat(timespec="seconds"),
             "verdict_at_time": label, "strength_at_time": verdict.strength,
             "accepted_findings": [{"group": f["group"], "points": int(f.get("points", 0)),
                                    "key": finding_key(f)} for f in counted],
             "accepted_groups": sorted({f["group"] for f in counted}),   # kept for older readers
             "note": note, "legacy": False}
    entries[verdict.sha256] = entry
    _save(home, entries)
    return entry


def evaluate(entry: dict, strength: str, findings: list[dict]) -> tuple[bool, str]:
    """(applies?, reason) for an allowlist entry against a fresh result."""
    if strength in ("strong", "confirmed"):
        return False, "its evidence is now strong; the allowlist never hides strong evidence"
    when = (entry.get("added") or "")[:10] or "earlier"
    if entry.get("legacy"):
        if strength in ("none", "weak"):
            return True, "you marked this file as safe (older allowlist entry; covers weak findings only)"
        return False, "you allowlisted this file with an older entry, but its evidence is now moderate; not hidden"
    if STRENGTH_ORDER.get(strength, 9) > STRENGTH_ORDER.get(entry.get("strength_at_time", "weak"), 1):
        return False, (f"you allowlisted this file on {when} when its evidence was {entry.get('strength_at_time')}; "
                       f"it is now {strength}, so it's shown again")
    accepted = entry.get("accepted_findings")
    if accepted is None:      # 0.5 entry: groups only, no strength recorded -> weak only
        if strength != "weak" and strength != "none":
            return False, "older 0.5 allowlist entry without recorded evidence strength; moderate evidence shown"
        new = {f["group"] for f in findings if f.get("counted", True)} - set(entry.get("accepted_groups") or [])
        if new:
            return False, f"NEW evidence has appeared since {when} ({', '.join(sorted(new))}); not hidden"
        return True, f"you marked this exact file as safe on {when}; same evidence as then"
    by_key = {a["key"]: a for a in accepted if isinstance(a, dict) and "key" in a}
    changed = []
    for f in findings:
        if not f.get("counted", True):
            continue
        a = by_key.get(finding_key(f))
        if a is None:
            changed.append(f"new: {f.get('id')} {f.get('description', '')[:60]}")
        elif int(f.get("points", 0)) > int(a.get("points", 0)):
            changed.append(f"stronger: {f.get('id')} {f.get('description', '')[:60]}")
    if changed:
        return False, (f"you allowlisted this file on {when}, but its evidence has changed since "
                       f"({'; '.join(changed[:3])}); not hidden")
    return True, f"you marked this exact file as safe on {when}; same evidence as then"


def remove(home: pathlib.Path, sha256: str) -> bool:
    """Remove from BOTH the JSON allowlist and the legacy allowlist.txt."""
    sha = sha256.lower().strip()
    found = False
    entries = load(home)
    p = _path(home)
    if p.exists():
        keep = {k: e for k, e in entries.items() if not e.get("legacy") and k != sha}
        found |= len(keep) != sum(1 for e in entries.values() if not e.get("legacy"))
        _save(home, keep)
    txt = home / "allowlist.txt"
    if txt.exists():
        lines = txt.read_text(encoding="utf-8", errors="ignore").splitlines()
        rest = [ln for ln in lines if ln.split("#", 1)[0].strip().lower() != sha]
        if len(rest) != len(lines):
            found = True
            _atomic_write(txt, "\n".join(rest) + ("\n" if rest else ""))
    return found
