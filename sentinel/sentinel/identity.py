"""File identity (issue #2).

Every verdict records the identity of the exact bytes it analysed: the SHA-256
plus a stat fingerprint (size, mtime, inode/file-ID, device). Any later action
that depends on that verdict (VirusTotal re-scoring, allowlisting, quarantine)
must first prove the file on disk is still that file. If not, the verdict is
STALE and the user is asked to scan again.

Residual limits (documented, not hidden): between the final check and the
action itself the file could in principle change again. Quarantine narrows
this further by re-checking the stat fingerprint immediately before removal,
but true atomic protection would need OS-level file locking, which Python
doesn't offer portably.
"""
from __future__ import annotations

import hashlib
import pathlib


class StaleVerdict(Exception):
    """The file on disk is no longer the file that was scanned."""


def stat_id(p: pathlib.Path) -> list[int]:
    st = p.stat()
    return [st.st_size, st.st_mtime_ns, st.st_ino, st.st_dev]


def sha256_file(p: pathlib.Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        while b := fh.read(chunk):
            h.update(b)
    return h.hexdigest()


def verify(verdict, path: pathlib.Path | None = None) -> None:
    """Raise StaleVerdict unless `path` (default: the verdict's path) still holds the scanned bytes."""
    if not verdict.sha256:
        raise StaleVerdict("this result has no file hash (the file wasn't fully analysed)")
    p = pathlib.Path(path or verdict.path)
    try:
        current = sha256_file(p)
    except FileNotFoundError:
        raise StaleVerdict(f"{p} no longer exists; scan again") from None
    except OSError as e:
        raise StaleVerdict(f"couldn't re-read {p} to confirm it's unchanged ({type(e).__name__})") from None
    if current != verdict.sha256:
        raise StaleVerdict(f"{p.name} has changed since it was scanned; scan it again before acting on it")
