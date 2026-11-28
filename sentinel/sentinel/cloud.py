"""Optional VirusTotal hash lookup (idea from ThreatLens).

Sends ONLY the SHA-256, never the file or its path, and only when you ask.
The API key comes from the GUI field or the VT_API_KEY environment variable
and is never written to disk. Free keys are rate-limited (a few lookups per
minute), so this is meant for flagged files, not whole-drive scans.
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request

_last_call = [0.0]
MAX_RESPONSE = 4 * 1024 * 1024


def lookup(sha256: str, api_key: str | None = None, min_interval: float = 15.0,
           base: str = "https://www.virustotal.com/api/v3/files/") -> dict:
    key = api_key or os.environ.get("VT_API_KEY", "")
    if not key:
        return {"sha256": sha256, "status": "error", "error": "no VirusTotal API key (set VT_API_KEY or enter it in the app)"}
    wait = _last_call[0] + min_interval - time.time()
    if wait > 0:
        time.sleep(wait)   # stay under the free-tier rate limit
    _last_call[0] = time.time()
    req = urllib.request.Request(base + sha256, headers={"x-apikey": key, "accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            body = r.read(MAX_RESPONSE + 1)
        if len(body) > MAX_RESPONSE:
            return {"sha256": sha256, "status": "error", "error": "VirusTotal response was unexpectedly large; ignored"}
        d = json.loads(body)["data"]
        a = d["attributes"]
        ids = {str(d.get("id", "")).lower(), str(a.get("sha256", "")).lower()} - {""}
        if ids and sha256.lower() not in ids:
            return {"sha256": sha256, "status": "error", "error": "VirusTotal answered about a different file; ignored"}
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"sha256": sha256, "found": False, "status": "not_found",
                    "note": "VirusTotal has never seen this file; safety unknown"}
        if e.code in (401, 403):
            return {"sha256": sha256, "status": "error", "error": "VirusTotal rejected the API key"}
        if e.code == 429:
            return {"sha256": sha256, "status": "error", "error": "VirusTotal rate limit reached; try again in a minute"}
        return {"sha256": sha256, "status": "error", "error": f"VirusTotal HTTP {e.code}"}
    except Exception as e:
        return {"sha256": sha256, "status": "error", "error": f"VirusTotal lookup failed ({type(e).__name__})"}
    st = a.get("last_analysis_stats", {})
    m = int(st.get("malicious", 0))
    return {"sha256": sha256, "found": True, "status": "detections" if m else "no_detections", "malicious": m,
            "suspicious": int(st.get("suspicious", 0)),
            "total": int(sum(v for v in st.values() if isinstance(v, int))),
            "first_seen": a.get("first_submission_date"),
            "popular_threat_label": (a.get("popular_threat_classification") or {}).get("suggested_threat_label")}
