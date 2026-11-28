"""Quarantine (0.5, issue #3). Opt-in only; nothing is ever deleted automatically.

Each quarantine is a separate OPERATION with its own folder, so two identical
files from different places never collide:

    <quarantine>/<operation-id>/payload.qbin   the file, XOR-obfuscated
    <quarantine>/<operation-id>/record.json    original path, hash, verdict, status

Steps (any failure leaves the original untouched and cleans up):
  1. verdict must be quarantinable; refuse C:\\Windows always, Program Files without force
  2. refuse links / reparse points (a junction could redirect the deletion)
  3. read the file, re-hash it: must equal the scanned hash (issue #2), else STALE
  4. write payload + record (status "pending") with exclusive creation, owner-only permissions
  5. read the payload back and verify it decodes to the same hash
  6. re-check the file's stat fingerprint, then remove the original
     - if removal fails (file in use, locked, read-only): roll back, report "nothing changed"
  7. mark the record "complete"
If Sentinel is interrupted mid-way, `recover()` (run by list_items) resolves
"pending" operations: original still present -> roll back; original gone -> complete.

XOR obfuscation is NOT encryption. It only stops the stored copy from being
run or re-detected by accident.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import pathlib
import shutil
import stat
import uuid

import numpy as np

from .identity import StaleVerdict, stat_id

KEY = np.frombuffer(bytes(range(37, 37 + 64)), dtype=np.uint8)
REPARSE_POINT = 0x400  # FILE_ATTRIBUTE_REPARSE_POINT


def _xor(data: bytes) -> bytes:
    """Vectorised: ~50 ms for 200 MB instead of ~20 s in pure Python."""
    a = np.frombuffer(data, dtype=np.uint8)
    return (a ^ np.resize(KEY, a.size)).tobytes()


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


def _check_not_link(path: pathlib.Path) -> None:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or (getattr(st, "st_file_attributes", 0) & REPARSE_POINT):
        raise QuarantineError("refusing: path is a link/reparse point")
    if not stat.S_ISREG(st.st_mode):
        raise QuarantineError("refusing: not a regular file")
    for parent in path.absolute().parents:     # a junction anywhere in the path could redirect us
        try:
            pst = os.lstat(parent)
        except OSError:
            continue
        if stat.S_ISLNK(pst.st_mode) or (getattr(pst, "st_file_attributes", 0) & REPARSE_POINT):
            raise QuarantineError(f"refusing: {parent} is a link/junction")


def _write_exclusive(p: pathlib.Path, data: bytes) -> None:
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())


def _write_record(op: pathlib.Path, rec: dict, exclusive: bool = False) -> None:
    data = json.dumps(rec, indent=2).encode()
    if exclusive:
        _write_exclusive(op / "record.json", data)
    else:
        tmp = op / "record.json.tmp"
        tmp.write_bytes(data)
        os.replace(tmp, op / "record.json")


def quarantine(path: pathlib.Path, verdict, qdir: pathlib.Path, force: bool = False) -> pathlib.Path:
    """Returns the operation folder. Raises QuarantineError (nothing changed) or StaleVerdict."""
    from .scanner import QUARANTINABLE
    path = pathlib.Path(path)
    if verdict.verdict not in QUARANTINABLE:
        raise QuarantineError(f"refusing: verdict {verdict.verdict} isn't strong enough to quarantine")
    for root, hard in _protected_roots():
        if _is_under(path, root) and (hard or not force):
            raise QuarantineError(f"refusing: {path} is inside {root}" + ("" if hard else " (use force to override)"))
    _check_not_link(path)
    try:
        before = stat_id(path)
        data = path.read_bytes()
    except OSError as e:
        raise QuarantineError(f"couldn't read the file ({type(e).__name__}); nothing changed") from None
    if hashlib.sha256(data).hexdigest() != verdict.sha256:
        raise StaleVerdict("file changed since it was scanned; scan it again before quarantining")

    qdir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(qdir, 0o700)
    except OSError:
        pass
    op_id = dt.datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:8]
    op = qdir / op_id
    op.mkdir(mode=0o700)
    rec = {"operation": op_id, "sha256": verdict.sha256, "original_path": str(path.absolute()),
           "size": len(data), "quarantined_at": dt.datetime.now().isoformat(timespec="seconds"),
           "verdict": verdict.verdict, "reasons": verdict.reasons, "status": "pending",
           "storage": "xor-obfuscated (not encryption)"}
    try:
        _write_exclusive(op / "payload.qbin", _xor(data))
        if hashlib.sha256(_xor((op / "payload.qbin").read_bytes())).hexdigest() != verdict.sha256:
            raise QuarantineError("stored copy failed verification")
        _write_record(op, rec, exclusive=True)
        if stat_id(path) != before:
            raise QuarantineError("file changed during quarantine")
        path.unlink()
    except (OSError, QuarantineError) as e:
        shutil.rmtree(op, ignore_errors=True)
        reason = "the file is in use or locked" if isinstance(e, PermissionError) else str(e) or type(e).__name__
        raise QuarantineError(f"not quarantined: {reason}; the original was left untouched") from None
    rec["status"] = "complete"
    _write_record(op, rec)
    return op


def recover(qdir: pathlib.Path) -> list[str]:
    """Resolve operations interrupted half-way. Returns notes."""
    notes = []
    if not qdir.is_dir():
        return notes
    for op in sorted(p for p in qdir.iterdir() if p.is_dir()):
        try:
            rec = json.loads((op / "record.json").read_text())
        except (OSError, ValueError):
            continue
        if rec.get("status") != "pending":
            continue
        orig = pathlib.Path(rec.get("original_path", ""))
        if orig.exists():
            shutil.rmtree(op, ignore_errors=True)
            notes.append(f"rolled back interrupted quarantine of {orig} (original still in place)")
        elif (op / "payload.qbin").exists():
            rec["status"] = "complete"
            _write_record(op, rec)
            notes.append(f"completed interrupted quarantine of {orig}")
    return notes


def list_items(qdir: pathlib.Path) -> list[dict]:
    """All operations, oldest first. Corrupted records are listed with an error, never crash."""
    recover(qdir)
    out = []
    if not qdir.is_dir():
        return out
    for op in sorted(p for p in qdir.iterdir() if p.is_dir()):
        try:
            rec = json.loads((op / "record.json").read_text())
            if not isinstance(rec, dict) or "sha256" not in rec:
                raise ValueError("bad record")
            rec.setdefault("operation", op.name)
            if not (op / "payload.qbin").exists():
                rec["error"] = "payload missing"
            out.append(rec)
        except (OSError, ValueError):
            out.append({"operation": op.name, "sha256": "?", "original_path": "?", "quarantined_at": "?",
                        "verdict": "?", "status": "corrupted", "error": "record unreadable"})
    return out


def _find(qdir: pathlib.Path, key: str) -> pathlib.Path:
    """Look up by operation id, or by SHA-256 if it's unambiguous."""
    if (qdir / key / "record.json").exists():
        return qdir / key
    hits = [qdir / r["operation"] for r in list_items(qdir) if r.get("sha256") == key.lower()]
    if not hits:
        raise QuarantineError(f"no quarantined item {key}")
    if len(hits) > 1:
        raise QuarantineError(f"{len(hits)} quarantined copies have that hash (from different places); "
                              f"restore by operation id: " + ", ".join(h.name for h in hits))
    return hits[0]


def restore(key: str, qdir: pathlib.Path, to: pathlib.Path | None = None) -> pathlib.Path:
    op = _find(qdir, key)
    try:
        rec = json.loads((op / "record.json").read_text())
        data = _xor((op / "payload.qbin").read_bytes())
    except (OSError, ValueError):
        raise QuarantineError("quarantine record or payload is unreadable") from None
    if hashlib.sha256(data).hexdigest() != rec.get("sha256"):
        raise QuarantineError("quarantined copy is corrupted (hash mismatch); not restored")
    dest = pathlib.Path(to or rec["original_path"])
    if dest.exists() or dest.is_symlink():
        raise QuarantineError(f"refusing to overwrite existing file {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(dest, "xb") as fh:
            fh.write(data)
    except OSError as e:
        raise QuarantineError(f"couldn't write {dest} ({type(e).__name__})") from None
    if hashlib.sha256(dest.read_bytes()).hexdigest() != rec["sha256"]:
        raise QuarantineError("restored file failed verification; quarantine copy kept")
    shutil.rmtree(op, ignore_errors=True)
    return dest
