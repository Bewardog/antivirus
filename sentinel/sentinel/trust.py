"""Trust / reputation layer.

Trust is EVIDENCE OF LEGITIMACY, not an override (v0.3 change). A trusted file
with strong malicious evidence is reported as SUSPICIOUS (possible compromised
or supply-chain software); see scanner.py.

Signature verification:
  * Windows: PowerShell Get-AuthenticodeSignature -> WinVerifyTrust. This also
    covers catalog-signed Windows system files, which have no embedded signature.
  * elsewhere: the optional `signify` package for embedded signatures.

Publisher policy: the signer certificate's Organization (O) or Common Name (CN)
must EQUAL a trusted name (case-insensitive). v0.2 used substring matching, so
"Not Microsoft Corporation Ltd" would have passed. That is fixed here.
"""
from __future__ import annotations

import io
import json
import os
import pathlib
import subprocess
import sys
from dataclasses import dataclass

DEFAULT_TRUSTED_PUBLISHERS = {
    "Microsoft Corporation", "Microsoft Windows", "Microsoft Windows Publisher",
    "Google LLC", "Mozilla Corporation", "Apple Inc.", "Adobe Inc.",
    "Oracle America, Inc.", "Python Software Foundation", "Valve Corp.",
    "NVIDIA Corporation", "Intel Corporation", "Advanced Micro Devices, Inc.",
}


@dataclass
class TrustResult:
    level: str          # allowlisted | trusted_signer | signed_untrusted | invalid_signature | none | unchecked
    detail: str = ""
    publisher: str = ""


def parse_dn(dn: str) -> dict[str, str]:
    """Parse an X.500 distinguished name ('CN=Foo, O="Bar, Inc.", C=US').
    Handles quoted values and backslash escapes. Keeps the first value per key."""
    out, key, val, i, quoted = {}, "", "", 0, False
    reading_key = True
    while i < len(dn):
        c = dn[i]
        if reading_key:
            if c == "=":
                reading_key = False
            elif c not in ", " or key:
                key += c
        else:
            if c == "\\" and i + 1 < len(dn):
                val += dn[i + 1]; i += 1
            elif c == '"':
                quoted = not quoted
            elif c in ",+" and not quoted:
                out.setdefault(key.strip().upper(), val.strip())
                key, val, reading_key = "", "", True
            else:
                val += c
        i += 1
    if key:
        out.setdefault(key.strip().upper(), val.strip())
    return out


def publisher_matches(subject_dn: str, trusted: set[str]) -> str | None:
    parts = parse_dn(subject_dn)
    wanted = {t.casefold(): t for t in trusted}
    for field in ("O", "CN"):
        v = parts.get(field, "")
        if v and v.casefold() in wanted:
            return wanted[v.casefold()]
    return None


# ---------------------------------------------------------------- Windows
_PS = ("$s = Get-AuthenticodeSignature -LiteralPath $env:SENTINEL_TARGET; "
       "[pscustomobject]@{Status=[string]$s.Status; "
       "Subject=[string]$s.SignerCertificate.Subject; IsOS=[bool]$s.IsOSBinary} "
       "| ConvertTo-Json -Compress")


def _check_windows(path: pathlib.Path, trusted: set[str]) -> TrustResult:
    env = dict(os.environ, SENTINEL_TARGET=str(path))  # path via env var, never spliced into the command
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", _PS],
                           capture_output=True, text=True, timeout=30, env=env,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        info = json.loads(r.stdout)
    except Exception as e:
        return TrustResult("unchecked", f"signature check failed ({type(e).__name__})")
    status, subject = info.get("Status", ""), info.get("Subject", "") or ""
    if status == "NotSigned":
        return TrustResult("none", "not signed")
    if status != "Valid":
        return TrustResult("invalid_signature", f"signature status: {status}")
    pub = publisher_matches(subject, trusted)
    name = parse_dn(subject).get("O") or parse_dn(subject).get("CN", "")
    if pub:
        return TrustResult("trusted_signer", f"valid signature by {pub}"
                           + (" (Windows OS file)" if info.get("IsOS") else ""), pub)
    return TrustResult("signed_untrusted", f"valid signature by {name!r} (not on trusted list)", name)


# ---------------------------------------------------------------- signify fallback
def _check_signify(data: bytes, trusted: set[str]) -> TrustResult:
    try:
        from signify.authenticode import SignedPEFile  # type: ignore
    except Exception:
        return TrustResult("unchecked", "signature not verified (signify unavailable on this system)")
    try:
        spe = SignedPEFile(io.BytesIO(data))
        _, err = spe.explain_verify()
        if err is not None:
            return TrustResult("invalid_signature", f"signature invalid: {str(err)[:100]}")
        for sd in spe.signed_datas:
            for cert in sd.certificates:
                pub = publisher_matches(cert.subject.dn, trusted)
                if pub and cert.serial_number == sd.signer_info.serial_number:
                    return TrustResult("trusted_signer", f"valid signature by {pub}", pub)
        return TrustResult("signed_untrusted", "valid signature, publisher not on trusted list")
    except Exception as e:
        return TrustResult("none", f"no verifiable embedded signature ({type(e).__name__})")


def evaluate(sha256: str, path: pathlib.Path | None, data: bytes, has_sig_blob: bool,
             allowlist: set[str], trusted: set[str] = DEFAULT_TRUSTED_PUBLISHERS) -> TrustResult:
    if sha256 in allowlist:
        return TrustResult("allowlisted", "you marked this file as safe (allowlist)")
    if sys.platform == "win32" and path is not None:
        return _check_windows(path, trusted)   # also catches catalog signatures
    if has_sig_blob:
        return _check_signify(data, trusted)
    return TrustResult("none", "not signed")
