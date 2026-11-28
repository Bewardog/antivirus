"""Quarantine with safeguards (v0.3).

  * only CONFIRMED_MALWARE / LIKELY_MALICIOUS files, and only after you confirm
  * refuses anything under the Windows folder (C:\\Windows); Program Files needs force=True
  * re-hashes the file right before moving it; if it changed since the scan, it refuses
  * stores the file XOR-encoded (<sha256>.qbin) so it can't be run by accident, plus a
    JSON record with the original path, time, verdict and reasons
  * verifies the stored copy decodes to the same hash BEFORE deleting the original
  * `restore` puts it back (never overwriting an existing file) and re-checks the hash
Nothing is ever permanently deleted by Sentinel.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import pathlib

KEY = bytes(range(37, 37 + 64))  # simple XOR obfuscation; not encryption, just "not runnable"


def _xor(data: bytes) -> bytes:
    k = (KEY * (len(data) // len(KEY) + 1))[:len(data)]
    return bytes(a ^ b for a, b in zip(data, k))


def _protected_roots() -> list[tuple[pathlib.Path, bool]]:
    """(root, hard_block). hard_block=True means never; False means needs force."""
    roots = []
    sysroot = os.environ.get("SystemRoot") or os.environ.get("WINDIR")
    if sysroot:
        roots.append((pathlib.Path(sysroot), True))
    for var in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
        if os.environ.get(var):
            roots.append((pathlib.Path(os.environ[var]), False))
    return roots


def _is_under(p: pathlib.Path, root: pathlib.Path) -> bool:
    try:
        p.resolve().relative_to(root.resolve())
        return True
    except (ValueError, OSError):
        return False


class QuarantineError(Exception):
    pass


def quarantine(path: pathlib.Path, verdict, qdir: pathlib.Path, force: bool = False) -> pathlib.Path:
    from .scanner import QUARANTINABLE
    if verdict.verdict not in QUARANTINABLE:
        raise QuarantineError(f"refusing: verdict {verdict.verdict} isn't strong enough to quarantine")
    for root, hard in _protected_roots():
        if _is_under(path, root) and (hard or not force):
            raise QuarantineError(f"refusing: {path} is inside {root}"
                                  + ("" if hard else " (use force to override)"))
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != verdict.sha256:
        raise QuarantineError("refusing: file changed since it was scanned; scan it again")
    qdir.mkdir(parents=True, exist_ok=True)
    qfile = qdir / f"{verdict.sha256}.qbin"
    qfile.write_bytes(_xor(data))
    if hashlib.sha256(_xor(qfile.read_bytes())).hexdigest() != verdict.sha256:
        qfile.unlink(missing_ok=True)
        raise QuarantineError("stored copy failed verification; original left in place")
    record = {"sha256": verdict.sha256, "original_path": str(path.resolve()),
              "quarantined_at": dt.datetime.now().isoformat(timespec="seconds"),
              "verdict": verdict.verdict, "reasons": verdict.reasons}
    (qdir / f"{verdict.sha256}.json").write_text(json.dumps(record, indent=2))
    path.unlink()
    return qfile


def list_items(qdir: pathlib.Path) -> list[dict]:
    if not qdir.is_dir():
        return []
    return [json.loads(f.read_text()) for f in sorted(qdir.glob("*.json"))]


def restore(sha256: str, qdir: pathlib.Path, to: pathlib.Path | None = None) -> pathlib.Path:
    rec_f, qfile = qdir / f"{sha256}.json", qdir / f"{sha256}.qbin"
    if not rec_f.exists() or not qfile.exists():
        raise QuarantineError(f"no quarantined item {sha256}")
    rec = json.loads(rec_f.read_text())
    dest = to or pathlib.Path(rec["original_path"])
    if dest.exists():
        raise QuarantineError(f"refusing to overwrite existing file {dest}")
    data = _xor(qfile.read_bytes())
    if hashlib.sha256(data).hexdigest() != sha256:
        raise QuarantineError("quarantined copy is corrupted")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with open(dest, "xb") as fh:
        fh.write(data)
    qfile.unlink(); rec_f.unlink()
    return dest
