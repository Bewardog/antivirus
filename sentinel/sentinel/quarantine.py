"""Quarantine (0.5.1, issue #3). Opt-in only; nothing is ever deleted automatically.

Each quarantine is a separate OPERATION with its own folder, so two identical
files from different places never collide:

    <quarantine>/<operation-id>/payload.qbin   the file, XOR-obfuscated
    <quarantine>/<operation-id>/record.json    original path, hash, verdict, status

Quarantine (any failure before step 6 leaves the original untouched and cleans up):
  1. verdict must be quarantinable; refuse C:\\Windows always, Program Files without force
  2. refuse links and redirecting reparse points on the file and every parent folder
     (see `_reparse_problem`; OneDrive / compressed / deduplicated folders are fine)
  3. read the file, re-hash it: must equal the scanned hash (issue #2), else STALE
  4. write payload + record (status "pending") with exclusive creation and fsync
  5. read the payload back and verify it decodes to the same hash
  6. re-check the file's stat fingerprint, then remove the original
     - if removal fails (file in use, locked, read-only): roll back, report "nothing changed"
  7. mark the record "complete" (if this last write fails the payload is safe and
     `recover()` completes it later)

Restore never overwrites anything:
  - the record is marked "restoring" first, naming a temporary file next to the destination
  - the payload is decoded into that temporary file (exclusive create, fsync) and verified
  - the temporary file is published under the final name WITHOUT clobbering
    (Windows: rename fails if the name exists; elsewhere: hard link fails if it exists)
  - the published file is re-hashed; only then is the quarantine copy deleted

Recovery (`recover()`, run before listing/restoring) is conservative: a quarantined
copy is only ever discarded when the SAME bytes are provably still at the original
path. Anything ambiguous is kept and marked "needs_review" with a note.

All operations on one quarantine folder are serialised with an OS file lock that
the OS releases if Sentinel crashes.

Windows storage protection: the quarantine folder's permissions are restricted
with icacls to the current user and SYSTEM (inheritance removed). `storage_protection()`
reports whether that worked; Unix permission bits are NOT relied on for Windows.
XOR obfuscation is NOT encryption. It only stops the stored copy from being run
or re-detected by accident.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import time
import uuid

import numpy as np

from .identity import StaleVerdict, sha256_file, stat_id

KEY = np.frombuffer(bytes(range(37, 37 + 64)), dtype=np.uint8)
REPARSE_POINT = 0x400            # FILE_ATTRIBUTE_REPARSE_POINT
NAME_SURROGATE = 0x20000000      # reparse tag bit: the tag redirects to another name (links, junctions, mounts)
# Non-redirecting reparse tags known to be safe: the data really lives at this path.
SAFE_TAGS = {
    0x80000013: "deduplicated file",          # IO_REPARSE_TAG_DEDUP
    0x80000017: "compressed (WOF) file",      # IO_REPARSE_TAG_WOF
    0x80000021: "OneDrive file",              # IO_REPARSE_TAG_ONEDRIVE (legacy)
}
CLOUD_MASK, CLOUD_TAG = 0xFFFF0FFF, 0x9000001A   # IO_REPARSE_TAG_CLOUD .. CLOUD_F (OneDrive Files On-Demand)
OP_ID = re.compile(r"^\d{8}-\d{6}-[0-9a-f]{8}$")
LOCK_NAME = ".lock"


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


# ------------------------------------------------------------------ links / reparse points
def _reparse_problem(st) -> str | None:
    """None if this lstat result is safe to act on, else a reason.

    Fail closed: links, junctions, mount points and anything else with the Windows
    name-surrogate bit are refused; only known non-redirecting tags are allowed;
    unknown or unreadable tags are refused."""
    if stat.S_ISLNK(st.st_mode):
        return "is a symbolic link"
    if not (getattr(st, "st_file_attributes", 0) & REPARSE_POINT):
        return None
    tag = getattr(st, "st_reparse_tag", None)
    if not tag:
        return "is a reparse point whose type couldn't be read"
    if tag & NAME_SURROGATE:
        return f"is a link, junction or mount point (reparse tag 0x{tag:08X})"
    if tag in SAFE_TAGS or (tag & CLOUD_MASK) == CLOUD_TAG:
        return None
    return f"is an unrecognised reparse point (tag 0x{tag:08X}); refusing to be safe"


def _check_parents(path: pathlib.Path) -> None:
    for parent in path.absolute().parents:     # a junction anywhere in the path could redirect us
        try:
            pst = os.lstat(parent)
        except OSError as e:
            raise QuarantineError(f"refusing: couldn't inspect folder {parent} ({type(e).__name__})") from None
        problem = _reparse_problem(pst)
        if problem:
            raise QuarantineError(f"refusing: folder {parent} {problem}")


def _check_not_link(path: pathlib.Path) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        raise QuarantineError(f"refusing: {path} no longer exists; nothing changed") from None
    except OSError as e:
        raise QuarantineError(f"refusing: couldn't inspect {path} ({type(e).__name__}); nothing changed") from None
    problem = _reparse_problem(st)
    if problem:
        raise QuarantineError(f"refusing: {path.name} {problem}")
    if not stat.S_ISREG(st.st_mode):
        raise QuarantineError("refusing: not a regular file")
    _check_parents(path)


# ------------------------------------------------------------------ locking
@contextlib.contextmanager
def _locked(qdir: pathlib.Path, timeout: float = 30.0):
    """Exclusive lock on <qdir>/.lock. Released by the OS if the process dies."""
    qdir.mkdir(parents=True, exist_ok=True)
    fh = open(qdir / LOCK_NAME, "a+b")
    deadline = time.monotonic() + timeout
    try:
        while True:
            try:
                if os.name == "nt":
                    import msvcrt
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise QuarantineError("another quarantine operation is still running; try again") from None
                time.sleep(0.1)
        yield
    finally:
        try:
            if os.name == "nt":
                import msvcrt
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        fh.close()


# ------------------------------------------------------------------ storage
def _fsync_dir(d: pathlib.Path) -> None:
    if os.name == "nt":                        # Windows can't open directories for fsync
        return
    try:
        fd = os.open(d, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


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
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, op / "record.json")   # replacing our OWN record is intended
    _fsync_dir(op)


def _system_tool(name: str) -> str:
    root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
    return str(pathlib.Path(root) / "System32" / name)


def _current_user_sid() -> str | None:
    try:
        out = subprocess.run([_system_tool("whoami.exe"), "/user", "/fo", "csv", "/nh"], capture_output=True,
                             text=True, timeout=15, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"(S-1-[0-9-]+)", out.stdout or "")
    return m.group(1) if m else None


def protect_storage(qdir: pathlib.Path) -> str:
    """Restrict the quarantine folder. Returns a plain-language status (never raises)."""
    if os.name != "nt":
        try:
            os.chmod(qdir, 0o700)
            return "restricted to your account (folder permissions 700)"
        except OSError as e:
            return f"NOT restricted ({type(e).__name__})"
    sid = _current_user_sid()
    if not sid:
        return "NOT restricted (couldn't determine your Windows account)"
    try:
        r = subprocess.run([_system_tool("icacls.exe"), str(qdir), "/inheritance:r",
                            "/grant:r", f"*{sid}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F"],
                           capture_output=True, text=True, timeout=30,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError) as e:
        return f"NOT restricted (icacls failed: {type(e).__name__})"
    if r.returncode != 0:
        return f"NOT restricted (icacls exit code {r.returncode})"
    return storage_protection(qdir)


def storage_protection(qdir: pathlib.Path) -> str:
    """Check (not assume) who can access the quarantine folder."""
    if os.name != "nt":
        try:
            mode = stat.S_IMODE(os.stat(qdir).st_mode)
        except OSError:
            return "unknown (folder missing)"
        return "restricted to your account" if not mode & 0o077 else f"NOT restricted (permissions {mode:o})"
    try:
        r = subprocess.run([_system_tool("icacls.exe"), str(qdir)], capture_output=True, text=True, timeout=30,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        return "unknown (icacls unavailable)"
    text = r.stdout or ""
    broad = [w for w in ("Everyone", "BUILTIN\\Users", "Authenticated Users", "S-1-1-0", "S-1-5-11", "S-1-5-32-545")
             if w.lower() in text.lower()]
    if r.returncode != 0:
        return "unknown (couldn't read permissions)"
    if broad:
        return "NOT restricted (accessible to " + ", ".join(broad) + ")"
    if "(I)" in text:
        return "NOT restricted (still inherits permissions from the parent folder)"
    return "restricted to your account and SYSTEM"


def _prepare_qdir(qdir: pathlib.Path) -> None:
    created = not qdir.exists()
    qdir.mkdir(parents=True, exist_ok=True)
    marker = qdir / ".protection"
    if created or not marker.exists():
        status = protect_storage(qdir)
        try:
            marker.write_text(status, encoding="utf-8")
        except OSError:
            pass


# ------------------------------------------------------------------ quarantine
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

    _prepare_qdir(qdir)
    with _locked(qdir):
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
        # The original is gone and the verified payload + "pending" record are on disk.
        # If marking it complete fails, recover() finishes it next time; never raise here.
        rec["status"] = "complete"
        try:
            _write_record(op, rec)
        except OSError:
            pass
        return op


# ------------------------------------------------------------------ recovery
def _read_record(op: pathlib.Path) -> dict:
    rec = json.loads((op / "record.json").read_text(encoding="utf-8"))
    if not isinstance(rec, dict) or not isinstance(rec.get("sha256"), str) \
            or not isinstance(rec.get("original_path"), str) or not isinstance(rec.get("status"), str):
        raise ValueError("bad record")
    return rec


def _payload_ok(op: pathlib.Path, sha: str) -> bool:
    try:
        return hashlib.sha256(_xor((op / "payload.qbin").read_bytes())).hexdigest() == sha
    except OSError:
        return False


def _same_file_at(p: pathlib.Path, sha: str) -> bool | None:
    """True if p holds exactly these bytes; None if nothing is there; False otherwise
    (different, a link, or unreadable: all of which mean 'keep the quarantined copy')."""
    if not os.path.lexists(p):
        return None
    if os.path.islink(p):
        return False
    try:
        return sha256_file(p) == sha
    except OSError:
        return False


def _review(op: pathlib.Path, rec: dict, note: str) -> None:
    rec["status"], rec["note"] = "needs_review", note
    try:
        _write_record(op, rec)
    except OSError:
        pass


def _recover_unlocked(qdir: pathlib.Path) -> list[str]:
    notes = []
    for op in sorted(p for p in qdir.iterdir() if p.is_dir()):
        try:
            rec = _read_record(op)
        except (OSError, ValueError):
            continue
        status, sha = rec["status"], rec["sha256"]
        orig = pathlib.Path(rec["original_path"])
        if status == "pending":
            here = _same_file_at(orig, sha)
            if here is True:
                shutil.rmtree(op, ignore_errors=True)
                notes.append(f"rolled back interrupted quarantine of {orig} (the same file is still in place)")
            elif here is None and _payload_ok(op, sha):
                rec["status"] = "complete"
                _write_record(op, rec)
                notes.append(f"completed interrupted quarantine of {orig}")
            elif here is None:
                _review(op, rec, "interrupted quarantine: the original is gone and the stored copy doesn't verify")
                notes.append(f"interrupted quarantine of {orig}: stored copy damaged; kept for review")
            else:
                _review(op, rec, "interrupted quarantine: a DIFFERENT file (or an unreadable one) is now at the "
                                 "original path; the quarantined copy was kept")
                notes.append(f"interrupted quarantine of {orig}: a different file is there now; both kept")
        elif status == "restoring":
            dest = pathlib.Path(rec.get("restore_dest") or orig)
            tmp = rec.get("restore_tmp")
            if _same_file_at(dest, sha) is True and _payload_ok(op, sha):
                if tmp and pathlib.Path(tmp).exists():
                    with contextlib.suppress(OSError):
                        if sha256_file(pathlib.Path(tmp)) == sha:
                            pathlib.Path(tmp).unlink()
                shutil.rmtree(op, ignore_errors=True)
                notes.append(f"finished interrupted restore to {dest}")
            else:
                if tmp and pathlib.Path(tmp).exists():
                    with contextlib.suppress(OSError):
                        if sha256_file(pathlib.Path(tmp)) == sha:     # only ever delete OUR temp file
                            pathlib.Path(tmp).unlink()
                for k in ("restore_tmp", "restore_dest"):
                    rec.pop(k, None)
                rec["status"] = "complete"
                _write_record(op, rec)
                notes.append(f"interrupted restore to {dest} undone; the file is still quarantined")
    return notes


def recover(qdir: pathlib.Path) -> list[str]:
    """Resolve operations interrupted half-way. Returns notes. Never discards a copy unless
    the identical bytes are confirmed elsewhere."""
    if not qdir.is_dir():
        return []
    with _locked(qdir):
        return _recover_unlocked(qdir)


def list_items(qdir: pathlib.Path) -> list[dict]:
    """All operations, oldest first. Corrupted records are listed with an error, never crash."""
    recover(qdir)
    out = []
    if not qdir.is_dir():
        return out
    for op in sorted(p for p in qdir.iterdir() if p.is_dir()):
        try:
            rec = _read_record(op)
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
    key = key.strip()
    if OP_ID.match(key) and (qdir / key / "record.json").exists():
        return qdir / key
    if not re.fullmatch(r"[0-9a-fA-F]{64}", key):
        raise QuarantineError(f"no quarantined item {key!r} (use an operation id or a SHA-256)")
    hits = [qdir / r["operation"] for r in list_items(qdir) if r.get("sha256") == key.lower()]
    if not hits:
        raise QuarantineError(f"no quarantined item {key}")
    if len(hits) > 1:
        raise QuarantineError(f"{len(hits)} quarantined copies have that hash (from different places); "
                              f"restore by operation id: " + ", ".join(h.name for h in hits))
    return hits[0]


# ------------------------------------------------------------------ restore
def _publish_no_clobber(tmp: pathlib.Path, dest: pathlib.Path) -> None:
    """Give tmp the name dest, failing (FileExistsError) if dest exists. Never os.replace."""
    if os.name == "nt":
        os.rename(tmp, dest)                   # Windows rename refuses an existing target
        return
    try:
        os.link(tmp, dest)                     # POSIX: link refuses an existing target
    except FileExistsError:
        raise
    except OSError:                            # filesystem without hard links
        if os.path.lexists(dest):
            raise FileExistsError(str(dest)) from None
        os.rename(tmp, dest)                   # small residual race, documented
        return
    tmp.unlink()


def restore(key: str, qdir: pathlib.Path, to: pathlib.Path | None = None) -> pathlib.Path:
    recover(qdir)
    op = _find(qdir, key)
    with _locked(qdir):
        try:
            rec = _read_record(op)
            data = _xor((op / "payload.qbin").read_bytes())
        except (OSError, ValueError):
            raise QuarantineError("quarantine record or payload is unreadable") from None
        sha = rec["sha256"]
        if hashlib.sha256(data).hexdigest() != sha:
            raise QuarantineError("quarantined copy is corrupted (hash mismatch); not restored")
        dest = pathlib.Path(to or rec["original_path"]).absolute()
        if os.path.lexists(dest):
            raise QuarantineError(f"refusing to overwrite existing file {dest}")
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
        except OSError as e:
            raise QuarantineError(f"couldn't create {dest.parent} ({type(e).__name__})") from None
        _check_parents(dest)

        tmp = dest.parent / f".{dest.name}.sentinel-restore-{uuid.uuid4().hex[:8]}"
        prior = dict(rec)
        rec.update(status="restoring", restore_tmp=str(tmp), restore_dest=str(dest))
        try:
            _write_record(op, rec)
        except OSError as e:
            raise QuarantineError(f"couldn't update the quarantine record ({type(e).__name__}); nothing changed") from None

        def undo(msg: str):
            with contextlib.suppress(OSError):
                if tmp.exists():
                    tmp.unlink()
            with contextlib.suppress(OSError):
                _write_record(op, prior)
            raise QuarantineError(msg + "; the file is still quarantined")

        try:
            _write_exclusive(tmp, data)
            if sha256_file(tmp) != sha:
                undo("the restored copy failed verification")
            _publish_no_clobber(tmp, dest)
        except FileExistsError:
            undo(f"refusing to overwrite {dest}: a file appeared there during restore")
        except OSError as e:
            undo(f"couldn't write {dest} ({type(e).__name__})")
        try:
            ok = sha256_file(dest) == sha
        except OSError:
            ok = False
        if not ok:
            with contextlib.suppress(OSError):
                _write_record(op, prior)
            raise QuarantineError(f"{dest} didn't verify after restore; the quarantined copy was kept")
        shutil.rmtree(op, ignore_errors=True)
        return dest
