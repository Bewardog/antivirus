"""Static feature extraction for Windows PE files (and a generic fallback).

Features are deliberately static: nothing is executed. The vector is a fixed
length so it can be fed straight into a gradient-boosted tree model.

Groups:
  * byte histogram (256) + byte-entropy histogram (256: 16 entropy bins x 16 nibble values)
  * general file info
  * PE header fields
  * section statistics (entropy, size ratios, permission anomalies)
  * hashed imports (DLL:function) and hashed section names
  * string statistics + counts of behaviour-indicative string families
"""
from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass, field

import numpy as np
import pefile

IMPORT_HASH_BINS = 256
SECTION_HASH_BINS = 32

# String families that, in combination, are typical of info stealers,
# loaders and ransomware. Each one alone is common in benign software,
# which is exactly why they are model features and not hard rules.
STRING_FAMILIES = {
    "browser_creds": [rb"Login Data", rb"Web Data", rb"Cookies", rb"Local State",
                      rb"logins\.json", rb"key4\.db", rb"signons\.sqlite"],
    "crypto_wallets": [rb"wallet\.dat", rb"Exodus", rb"Electrum", rb"MetaMask",
                       rb"nkbihfbeogaeaoehlefnkodbefgpgknn"],
    "messaging_tokens": [rb"discord", rb"Local Storage\\leveldb", rb"[\\/]tdata[\\/]", rb"Telegram Desktop"],
    "exfil": [rb"api\.telegram\.org/bot", rb"discord(app)?\.com/api/webhooks", rb"pastebin\.com/raw",
              rb"multipart/form-data"],
    "anti_analysis": [rb"IsDebuggerPresent", rb"CheckRemoteDebuggerPresent", rb"VBoxService",
                      rb"vmtoolsd", rb"SbieDll", rb"wine_get_unix_file_name"],
    "persistence": [rb"CurrentVersion\\Run", rb"schtasks", rb"Startup", rb"Winlogon"],
    "ransom": [rb"vssadmin.{0,20}delete", rb"shadowcopy", rb"bcdedit", rb"\.onion", rb"bitcoin"],
    "injection": [rb"VirtualAllocEx", rb"WriteProcessMemory", rb"CreateRemoteThread",
                  rb"NtUnmapViewOfSection", rb"QueueUserAPC", rb"SetThreadContext"],
    "dpapi": [rb"CryptUnprotectData", rb"BCryptDecrypt"],
    # Chrome 127+ App-Bound Encryption bypass (only distinctive strings; legit Chromium also
    # contains "remote-debugging-port" and "headless", so those are not used here)
    "abe_bypass": [rb"app_bound_encrypted_key", rb"GoogleChromeElevationService", rb"IElevator",
                   rb"v20_master_key"],  # not Network.getAllCookies: Chromium's own DevTools has it
}

_PRINTABLE = re.compile(rb"[\x20-\x7e]{5,}")
_WIDE = re.compile(rb"(?:[\x20-\x7e]\x00){5,}")  # UTF-16LE strings (common in Windows binaries)
FEATURE_VERSION = 4  # bump whenever the vector layout changes; models record it


def wide_strings(data: bytes) -> list[bytes]:
    return [m.replace(b"\x00", b"") for m in _WIDE.findall(data)]
_URL = re.compile(rb"https?://", re.I)
_PATH = re.compile(rb"[a-zA-Z]:\\")
_REG = re.compile(rb"HKEY_|SOFTWARE\\", re.I)
_MZ = re.compile(rb"MZ")


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    p = counts[counts > 0] / len(data)
    return float(-(p * np.log2(p)).sum())


def _hash_bin(s: str, bins: int) -> int:
    return int(hashlib.md5(s.encode("utf-8", "ignore")).hexdigest(), 16) % bins


def byte_histogram(data: bytes) -> np.ndarray:
    h = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256).astype(np.float32)
    return h / max(len(data), 1)


def byte_entropy_histogram(data: bytes, window: int = 2048, step: int = 1024) -> np.ndarray:
    """2D histogram of (window entropy bin x high nibble), all 256 bins (EMBER-style)."""
    out = np.zeros((16, 16), dtype=np.float32)
    arr = np.frombuffer(data, dtype=np.uint8)
    if len(arr) < window:
        blocks = [arr] if len(arr) else []
    else:
        blocks = [arr[i:i + window] for i in range(0, len(arr) - window + 1, step)]
    for b in blocks:
        nib = b >> 4
        c = np.bincount(nib, minlength=16)
        p = c[c > 0] / len(b)
        ent = -(p * np.log2(p)).sum() * 2  # 0..8
        e_bin = min(int(ent * 2), 15)
        out[e_bin] += c
    s = out.sum()
    if s:
        out /= s
    return out.reshape(-1)  # 256 values; v0.2 wrongly kept only the first 64


@dataclass
class FileFacts:
    """Human-readable facts used by the trust layer and for explanations."""
    sha256: str
    size: int
    is_pe: bool = False
    is_dll: bool = False
    is_dotnet: bool = False
    has_signature: bool = False
    overlay_size: int = 0
    padding_section_bytes: int = 0   # raw bytes in near-empty (entropy < 1) sections: inflation trick
    max_section_entropy: float = 0.0
    wx_sections: list[str] = field(default_factory=list)
    import_count: int = 0
    string_hits: dict[str, list[str]] = field(default_factory=dict)
    parse_error: str | None = None


# Patterns are lower-cased once and searched in a lower-cased copy: measured ~13x faster than re.IGNORECASE
# on a 60 MiB file (2 s vs 26 s), because case-insensitive search loses the fast literal path (issue #13).
_FAMILY_RX = {fam: [(p.decode(errors="ignore"), re.compile(p.lower())) for p in pats]
              for fam, pats in STRING_FAMILIES.items()}


def _string_features(data: bytes, facts: FileFacts) -> list[float]:
    strings = _PRINTABLE.findall(data)
    wide = wide_strings(data)
    n = len(strings)
    avg_len = (sum(map(len, strings)) / n) if n else 0.0
    del strings
    wide_blob = b"\n".join(wide)
    feats = [math.log1p(n), avg_len, math.log1p(len(wide)),
             math.log1p(len(_URL.findall(data)) + len(_URL.findall(wide_blob))),
             math.log1p(len(_PATH.findall(data)) + len(_PATH.findall(wide_blob))),
             math.log1p(len(_REG.findall(data)) + len(_REG.findall(wide_blob))),
             math.log1p(len(_MZ.findall(data)))]
    # search ASCII and UTF-16LE text, each lower-cased once (no concatenated third copy)
    low, wide_low = data.lower(), wide_blob.lower()
    for fam, pats in _FAMILY_RX.items():
        hits = [name for name, rx in pats if rx.search(low) or rx.search(wide_low)]
        feats.append(len(hits) / len(pats))
        if hits:
            facts.string_hits[fam] = hits
    return feats


def _pe_features(data: bytes, facts: FileFacts) -> list[float]:
    """Header, section, import features. Returns zeros if not a PE."""
    n_header = 22
    sect = 12
    zeros = [0.0] * (n_header + sect + IMPORT_HASH_BINS + SECTION_HASH_BINS)
    if not data.startswith(b"MZ"):
        return zeros
    try:
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
        ])
    except Exception as e:  # malformed PE is itself a weak signal
        facts.parse_error = str(e)[:120]
        zeros[0] = 1.0
        return zeros

    facts.is_pe = True
    fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
    facts.is_dll = bool(fh.Characteristics & 0x2000)
    dirs = oh.DATA_DIRECTORY
    sec_dir = dirs[4] if len(dirs) > 4 else None
    clr_dir = dirs[14] if len(dirs) > 14 else None
    facts.has_signature = bool(sec_dir and sec_dir.Size > 0)
    facts.is_dotnet = bool(clr_dir and clr_dir.Size > 0)
    overlay_off = pe.get_overlay_data_start_offset()
    facts.overlay_size = len(data) - overlay_off if overlay_off else 0

    header = [
        0.0,  # parse error flag
        float(fh.Machine == 0x8664), float(fh.NumberOfSections),
        math.log1p(fh.TimeDateStamp), float(fh.Characteristics),
        float(facts.is_dll), float(oh.Subsystem), float(oh.DllCharacteristics),
        math.log1p(oh.SizeOfCode), math.log1p(oh.SizeOfInitializedData),
        math.log1p(oh.SizeOfUninitializedData), math.log1p(oh.AddressOfEntryPoint),
        math.log1p(oh.SizeOfImage), math.log1p(oh.SizeOfHeaders),
        float(oh.CheckSum == 0), float(oh.MajorLinkerVersion),
        float(oh.MajorOperatingSystemVersion), float(facts.has_signature),
        float(facts.is_dotnet), math.log1p(facts.overlay_size),
        float(hasattr(pe, "DIRECTORY_ENTRY_EXPORT")),
        float(len(dirs)),
    ]

    # Sections
    ents, raw_virt, names_vec = [], [], np.zeros(SECTION_HASH_BINS, dtype=np.float32)
    ep = oh.AddressOfEntryPoint
    ep_in_last, ep_in_nonexec, zero_raw = 0.0, 0.0, 0
    for i, s in enumerate(pe.sections):
        name = s.Name.rstrip(b"\x00").decode(errors="ignore")
        names_vec[_hash_bin(name, SECTION_HASH_BINS)] += 1
        # pefile's get_entropy() counts bytes with a Python Counter: ~0.5 s per MiB (31 s for a 60 MiB
        # section). Same Shannon formula with NumPy (issue #13).
        e = _entropy(s.get_data())
        ents.append(e)
        if e < 1.0 and s.SizeOfRawData > 1024 * 1024:
            facts.padding_section_bytes += s.SizeOfRawData
        raw_virt.append(s.SizeOfRawData / max(s.Misc_VirtualSize, 1))
        if s.SizeOfRawData == 0:
            zero_raw += 1
        ch = s.Characteristics
        if (ch & 0x20000000) and (ch & 0x80000000):
            facts.wx_sections.append(name)
        if s.contains_rva(ep):
            if i == len(pe.sections) - 1:
                ep_in_last = 1.0
            if not (ch & 0x20000000):
                ep_in_nonexec = 1.0
    facts.max_section_entropy = max(ents) if ents else 0.0
    sections = [
        float(len(ents)), float(np.mean(ents)) if ents else 0.0,
        facts.max_section_entropy, float(min(ents)) if ents else 0.0,
        float(sum(e > 7.2 for e in ents)), float(len(facts.wx_sections)),
        float(max(raw_virt)) if raw_virt else 0.0, float(min(raw_virt)) if raw_virt else 0.0,
        ep_in_last, ep_in_nonexec, float(zero_raw),
        float(any(n.lower().startswith((".upx", "upx")) for n in
                  (s.Name.rstrip(b"\x00").decode(errors="ignore") for s in pe.sections))),
    ]

    imports = np.zeros(IMPORT_HASH_BINS, dtype=np.float32)
    count = 0
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        dll = entry.dll.decode(errors="ignore").lower()
        for imp in entry.imports:
            fn = imp.name.decode(errors="ignore") if imp.name else f"ord{imp.ordinal}"
            imports[_hash_bin(f"{dll}:{fn}", IMPORT_HASH_BINS)] = 1.0
            count += 1
    facts.import_count = count
    pe.close()
    return header + sections + imports.tolist() + names_vec.tolist()


def extract(data: bytes) -> tuple[np.ndarray, FileFacts]:
    facts = FileFacts(sha256=hashlib.sha256(data).hexdigest(), size=len(data))
    general = [math.log1p(len(data)), _entropy(data)]
    vec = np.concatenate([
        byte_histogram(data),
        byte_entropy_histogram(data),
        np.array(general, dtype=np.float32),
        np.array(_pe_features(data, facts), dtype=np.float32),
        np.array(_string_features(data, facts), dtype=np.float32),
    ]).astype(np.float32)
    facts_import = facts.import_count
    vec = np.append(vec, np.float32(math.log1p(facts_import)))
    return vec, facts


def feature_dim() -> int:
    return len(extract(b"\x00" * 16)[0])
