"""Trust / reputation layer.

Trust is CONTEXT, not an override. It can explain away weak evidence, but strong
or confirmed evidence keeps its verdict regardless of who signed the file
(issue #4); see scanner.py.

Signature states are kept distinct (issue #7): only a signature that is present
but no longer matches the file (HashMismatch) counts as evidence. Unsigned,
unsupported file types and failed verifications do not.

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
import pathlib
import sys
from dataclasses import dataclass

DEFAULT_TRUSTED_PUBLISHERS = {
    "Microsoft Corporation", "Microsoft Windows", "Microsoft Windows Publisher",
    "Google LLC", "Mozilla Corporation", "Apple Inc.", "Adobe Inc.",
    "Oracle America, Inc.", "Python Software Foundation", "Valve Corp.",
    "NVIDIA Corporation", "Intel Corporation", "Advanced Micro Devices, Inc.",
}


# Signature states (0.5, issue #7). Only INVALID counts as evidence against a file.
TRUSTED_SIGNER = "trusted_signer"          # valid signature, publisher on the trusted list
SIGNED_UNTRUSTED = "signed_untrusted"      # valid signature, publisher not on the list
UNTRUSTED_CHAIN = "untrusted_chain"        # signed, but chains to a root Windows doesn't trust
INVALID = "invalid_signature"              # signature present but file was modified (HashMismatch)
NOT_SIGNED = "not_signed"
UNSUPPORTED = "unsupported_format"         # file type can't carry Authenticode (.bat, .py, .lnk, .txt ...)
UNAVAILABLE = "unavailable"                # verification couldn't run or errored
UNCHECKED = "unchecked"                    # not attempted (e.g. no evidence, to save time)

COUNTS_AS_EVIDENCE = {INVALID}
TRUSTED = {TRUSTED_SIGNER}


@dataclass
class TrustResult:
    level: str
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
# File types Windows Authenticode can sign (embedded or via catalog). Others report errors instead.
SIGNABLE = {".exe", ".dll", ".sys", ".ocx", ".cpl", ".scr", ".drv", ".efi", ".mui", ".com", ".msi", ".msp",
            ".msix", ".appx", ".cab", ".cat", ".ps1", ".psm1", ".psd1", ".ps1xml", ".js", ".vbs", ".wsf"}


def map_windows_status(status: str, subject: str, trusted: set[str], is_os: bool = False,
                       message: str = "", suffix: str | None = None) -> TrustResult:
    """Map Get-AuthenticodeSignature's Status to a TrustResult. Pure function, so it's unit-tested."""
    if status == "NotSigned":
        return TrustResult(NOT_SIGNED, "not signed")
    if status in ("NotSupportedFileFormat", "Incompatible"):
        return TrustResult(UNSUPPORTED, "file type can't carry a digital signature")
    # Found by CI on real Windows: for e.g. a .txt file Windows reports UnknownError with
    # "The form specified for the subject is not one supported or known by the specified trust
    # provider". The message is localised, so the file type decides as well.
    if status == "UnknownError" and ("not one supported" in message or
                                     (suffix is not None and suffix.lower() not in SIGNABLE)):
        return TrustResult(UNSUPPORTED, "file type can't carry a digital signature")
    if status == "HashMismatch":
        return TrustResult(INVALID, "signature present but the file was modified after signing")
    if status == "NotTrusted":
        return TrustResult(UNTRUSTED_CHAIN, "signed, but the certificate chain isn't trusted by Windows")
    if status != "Valid":
        # UnknownError and anything new: verification failed, which is not evidence of tampering
        return TrustResult(UNAVAILABLE, f"signature couldn't be verified ({status or 'no status'}"
                           + (f": {message[:80]}" if message else "") + ")")
    pub = publisher_matches(subject, trusted)
    parts = parse_dn(subject)
    name = parts.get("O") or parts.get("CN", "")
    if pub:
        return TrustResult(TRUSTED_SIGNER, f"valid signature by {pub}" + (" (Windows OS file)" if is_os else ""), pub)
    return TrustResult(SIGNED_UNTRUSTED, f"valid signature by {name!r} (not on trusted list)", name)


_PS = ("$s = Get-AuthenticodeSignature -LiteralPath $env:SENTINEL_TARGET; "
       "[pscustomobject]@{Status=[string]$s.Status; Message=[string]$s.StatusMessage; "
       "Subject=[string]$s.SignerCertificate.Subject; IsOS=[bool]$s.IsOSBinary} "
       "| ConvertTo-Json -Compress")


def _check_windows(path: pathlib.Path, trusted: set[str]) -> TrustResult:
    from .winutil import run_powershell, first_error_line
    try:
        r = run_powershell(_PS, {"SENTINEL_TARGET": str(path)}, timeout=30)
        info = json.loads(r.stdout) if r.stdout.strip() else {}
    except Exception as e:
        return TrustResult(UNAVAILABLE, f"signature check failed to run ({type(e).__name__})")
    if not info.get("Status"):
        why = first_error_line(r.stderr) or f"PowerShell exit code {r.returncode}"
        return TrustResult(UNAVAILABLE, f"signature check returned no status ({why})")
    return map_windows_status(info.get("Status", ""), info.get("Subject", "") or "", trusted,
                              bool(info.get("IsOS")), info.get("Message", "") or "", path.suffix)


# ---------------------------------------------------------------- signify fallback
def classify_signify_error(err) -> TrustResult:
    """Off Windows (0.5.1, #7): only a digest/hash mismatch means 'modified after signing'.
    Untrusted chains and everything else are NOT evidence against the file."""
    name, msg = type(err).__name__.lower(), str(err).lower()
    if "digest" in name or "hash" in name or any(w in msg for w in (
            "digest does not match", "hash does not match", "invalid digest", "does not match the digest",
            "hash mismatch", "digest mismatch")):
        return TrustResult(INVALID, "signature present but the file was modified after signing")
    if any(w in name + " " + msg for w in ("trust", "chain", "root", "issuer", "expired", "revoked", "certificate")):
        return TrustResult(UNTRUSTED_CHAIN, "signed, but the certificate chain couldn't be trusted")
    return TrustResult(UNAVAILABLE, f"signature couldn't be verified ({type(err).__name__})")


def _check_signify(data: bytes, trusted: set[str]) -> TrustResult:
    try:
        from signify.authenticode import SignedPEFile  # type: ignore
    except Exception:
        return TrustResult(UNAVAILABLE, "signature not verified (signify unavailable on this system)")
    try:
        spe = SignedPEFile(io.BytesIO(data))
        _, err = spe.explain_verify()
        if err is not None:
            return classify_signify_error(err)
        for sd in spe.signed_datas:
            for cert in sd.certificates:
                pub = publisher_matches(cert.subject.dn, trusted)
                if pub and cert.serial_number == sd.signer_info.serial_number:
                    return TrustResult(TRUSTED_SIGNER, f"valid signature by {pub}", pub)
        return TrustResult(SIGNED_UNTRUSTED, "valid signature, publisher not on trusted list")
    except Exception as e:
        return TrustResult(UNAVAILABLE, f"embedded signature couldn't be parsed ({type(e).__name__})")


def evaluate(path: pathlib.Path | None, data: bytes, has_sig_blob: bool, is_pe: bool,
             trusted: set[str] = DEFAULT_TRUSTED_PUBLISHERS) -> TrustResult:
    """Signature verification only. The user's allowlist is handled separately (scanner.py)."""
    if sys.platform == "win32" and path is not None:
        return _check_windows(path, trusted)   # also catches catalog signatures and scripts
    if has_sig_blob:
        return _check_signify(data, trusted)
    if not is_pe:
        return TrustResult(UNSUPPORTED, "not an executable; embedded signatures can't be checked on this system")
    return TrustResult(NOT_SIGNED, "no embedded signature")
