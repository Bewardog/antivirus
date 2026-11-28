"""User allowlist ("mark as false positive"), issue #4.

Every entry is scoped to one exact SHA-256 and records WHICH evidence the user
accepted at the time (the correlation groups that fired). If later scans find
evidence that wasn't there when the user allowed the file (for example after a
rule update), the allowlist no longer suppresses it. Confirmed malware is never
suppressed. Entries can be listed and removed (`sentinel unallow`).

Legacy 0.3/0.4 `allowlist.txt` hash lines are still honoured, but with no
recorded evidence they only cover weak/moderate findings.
"""
from __future__ import annotations

import datetime as dt
import json
import pathlib

from .signatures import load_hashes


def _path(home: pathlib.Path) -> pathlib.Path:
    return home / "allowlist.json"


def load(home: pathlib.Path) -> dict[str, dict]:
    entries: dict[str, dict] = {}
    for h in load_hashes(home / "allowlist.txt"):
        entries[h] = {"sha256": h, "name": "", "added": "", "accepted_groups": None, "legacy": True}
    p = _path(home)
    if p.exists():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            for e in data if isinstance(data, list) else []:
                if isinstance(e, dict) and isinstance(e.get("sha256"), str) and len(e["sha256"]) == 64:
                    e.setdefault("legacy", False)
                    entries[e["sha256"].lower()] = e
        except (OSError, ValueError):
            pass
    return entries


def _save(home: pathlib.Path, entries: dict[str, dict]) -> None:
    home.mkdir(parents=True, exist_ok=True)
    keep = [e for e in entries.values() if not e.get("legacy")]
    _path(home).write_text(json.dumps(keep, indent=2), encoding="utf-8")


def add(home: pathlib.Path, verdict, note: str = "") -> dict:
    """Allow exactly the file that was scanned, with the evidence it had at that time."""
    if not verdict.sha256:
        raise ValueError("this result has no file hash (it wasn't fully scanned)")
    if verdict.verdict in ("CONFIRMED_MALWARE", "USER_BLOCKED"):
        raise ValueError(f"refusing to allowlist a {verdict.verdict} result")
    entries = load(home)
    groups = sorted({f["group"] for f in verdict.findings if f.get("counted", True)})
    entry = {"sha256": verdict.sha256, "name": pathlib.Path(verdict.path).name,
             "added": dt.datetime.now().isoformat(timespec="seconds"),
             "verdict_at_time": verdict.verdict, "accepted_groups": groups, "note": note, "legacy": False}
    entries[verdict.sha256] = entry
    _save(home, entries)
    return entry


def remove(home: pathlib.Path, sha256: str) -> bool:
    entries = load(home)
    e = entries.pop(sha256.lower(), None)
    if e is None:
        return False
    if e.get("legacy"):
        txt = home / "allowlist.txt"
        lines = [ln for ln in txt.read_text(encoding="utf-8").splitlines() if sha256.lower() not in ln.lower()]
        txt.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    _save(home, entries)
    return True
