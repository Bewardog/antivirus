"""AI explainer using a local model served by Ollama (0.5, issue #9).

Role: ANALYST ASSISTANT, NOT JUDGE.
  * It explains Sentinel's findings and flags possible false positives for YOUR review.
    It can never change a verdict, clear a file or trigger quarantine.
  * Grounding: it receives Sentinel's numbered findings (F1, F2, ...) and must cite them.
    Its reply separates OBSERVED facts (from findings) from POSSIBLE explanations
    (inference) and MISSING evidence. Citations of findings that don't exist are removed.
  * Validation: replies are checked locally (types, required fields, allowed values,
    sizes). A malformed reply is reported as an error with likelihood "unknown";
    nothing is guessed or defaulted to look confident.
  * Isolation: no bytes, strings, file names, extensions, paths, section names or certificate
    names from the scanned file are sent, so a file can't talk to the model (prompt injection
    is already seen in real malware). Imported (third-party) YARA rules are sent only as a
    Sentinel-generated reference ("imported-rule-1") with their confidence; their names,
    descriptions and families are text Sentinel didn't write, so they're never sent.
    Finding descriptions are rebuilt from fixed templates (`controlled_description`).
  * Presentation (0.5.1): Sentinel's own findings are always shown first, word for word as
    the scanner wrote them. Everything the model writes is shown afterwards and labelled as
    AI interpretation, not verified.
  * Actions (0.5.1): the model may only suggest actions allowed for the scanner's verdict
    (ALLOWED_ACTIONS). It can't suggest quarantine for a weak/clean result, or "no action"
    for a strong one; the schema enforces this and replies are re-checked locally.
  * "unknown" false-positive likelihood is a valid answer when the evidence is insufficient;
    a failed reply is reported as an error, separately.
  * Staleness: each explanation stores a fingerprint of the evidence it explained; if the
    result changes (VirusTotal, rescan, allowlist), the old explanation is marked out of date.

Retry policy (bounded, never repeats an identical request):
  1. the requested mode (think on/off)
  2. if Ollama rejects the think option (HTTP 400)   -> once without it (model default)
     if the reply is invalid and thinking was ON     -> once with thinking OFF
     if the reply is invalid and thinking was OFF    -> once without the option (some
        Ollama builds mishandle think=false together with a schema)
  The requested and effective modes are recorded in the result.

Config (environment variables):
  OLLAMA_HOST            default http://localhost:11434
  SENTINEL_LLM_MODEL     default gemma4:12b
  SENTINEL_LLM_NUM_CTX   optional context size; unset = Ollama's default (independent tests
                         on an RTX 5060 Ti suggest 8192; see issue #9)
  SENTINEL_LLM_TEMPERATURE  default 0.1 (0, 0.1 and 0.2 tested equally well in issue #9)
  SENTINEL_LLM_SEED      optional fixed seed for repeatable runs (helps, doesn't guarantee)
  SENTINEL_LLM_NUM_PREDICT  max tokens generated, default 1024
Budgets: the request is capped at MAX_INPUT characters of evidence, the HTTP reply at
MAX_RESPONSE bytes, and a reply cut off by the token limit is rejected as incomplete.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field

DEFAULT_MODEL = "gemma4:12b"
ACTIONS = {"keep_blocked", "quarantine", "review_manually", "check_hash_on_virustotal", "no_action"}
LIKELIHOODS = {"low", "medium", "high", "unknown"}
MAX_ITEMS, MAX_TEXT = 8, 600
MAX_FINDINGS = 30
MAX_INPUT = 24_000          # characters of evidence JSON sent
MAX_RESPONSE = 1_000_000    # bytes of HTTP reply read

_STRONG = {"keep_blocked", "quarantine", "review_manually", "check_hash_on_virustotal"}
_REVIEW = {"review_manually", "check_hash_on_virustotal"}
ALLOWED_ACTIONS = {
    "CONFIRMED_MALWARE": _STRONG, "USER_BLOCKED": _STRONG, "LIKELY_MALICIOUS": _STRONG,
    "SUSPICIOUS": _REVIEW | {"keep_blocked"},
    "INCONCLUSIVE": _REVIEW | {"no_action"}, "POSSIBLE_FALSE_POSITIVE": _REVIEW | {"no_action"},
    "NO_THREATS_DETECTED": _REVIEW | {"no_action"}, "LIKELY_LEGITIMATE": _REVIEW | {"no_action"},
    "ALLOWED_BY_USER": _REVIEW | {"no_action"},
    "TEST_FILE": {"no_action", "review_manually"},
}


def allowed_actions(verdict) -> set[str]:
    acts = set(ALLOWED_ACTIONS.get(verdict.verdict, {"review_manually"}))
    if (getattr(verdict, "coverage_status", {}) or {}).get("virustotal") in ("completed", "not_found"):
        acts.discard("check_hash_on_virustotal")        # already done
    return acts or {"review_manually"}

SYSTEM_PROMPT = """You explain the findings of a STATIC antivirus scanner to a non-expert.
The scanner's verdict is final. Your job: explain the findings, and say how likely a false positive is.

You receive JSON with numbered findings (F1, F2, ...). Rules:
- Every observed fact must cite the finding it comes from (e.g. "F2"). Cite only IDs that exist.
- Static findings show what a file CONTAINS (capability), never what it DID. Never claim data was
  stolen, sent, or that a server is attacker-controlled unless a finding says exactly that.
- Don't name malware families unless a finding names that family.
- Put guesses in "possible_explanations", always including realistic legitimate ones (installers,
  game anti-cheat/DRM, debuggers and dev tools, password managers, backup and wallet software).
- A valid digital signature shows who signed a file, not that it's harmless; it is not corroboration.
- Findings marked counted=false repeat another finding; don't treat them as extra evidence.
- If coverage shows an engine was unavailable, failed or partial, say the scan was incomplete.
- Imported rules are third-party rules: you only see their reference and confidence.
- If the findings don't give enough to judge, use false_positive_likelihood "unknown".
- recommended_action must be one of the values the schema allows for this verdict.
- Put what would settle the question in "missing_evidence".
- Your text is shown to the user as interpretation, under the scanner's own findings.
- Reply with JSON only, following the provided schema."""

RESPONSE_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "summary": {"type": "string"},
        "observed_facts": {"type": "array", "items": {
            "type": "object",
            "additionalProperties": False,
            "properties": {"finding": {"type": "string"}, "statement": {"type": "string"}},
            "required": ["finding", "statement"]}},
        "possible_explanations": {"type": "array", "items": {"type": "string"}},
        "missing_evidence": {"type": "array", "items": {"type": "string"}},
        "false_positive_likelihood": {"type": "string", "enum": sorted(LIKELIHOODS)},
        "false_positive_reasoning": {"type": "string"},
        "recommended_action": {"type": "string", "enum": sorted(ACTIONS)},
    },
    "required": ["summary", "observed_facts", "possible_explanations", "missing_evidence",
                 "false_positive_likelihood", "false_positive_reasoning", "recommended_action"],
}


@dataclass
class Explanation:
    summary: str
    observed_facts: list[dict]
    possible_explanations: list[str]
    missing_evidence: list[str]
    false_positive_likelihood: str          # low | medium | high | unknown
    false_positive_reasoning: str
    recommended_action: str
    model: str
    error: str | None = None
    requested_mode: str = ""
    effective_mode: str = ""
    notes: list[str] = field(default_factory=list)
    scanner_findings: list[str] = field(default_factory=list)   # Sentinel's own text, shown verbatim
    fingerprint: str = ""                                       # evidence this explanation is about
    settings: dict = field(default_factory=dict)

    def is_current_for(self, verdict) -> bool:
        return bool(self.fingerprint) and self.fingerprint == evidence_fingerprint(verdict)

    @property
    def likely_behavior(self) -> list[str]:   # 0.4 name, kept for compatibility
        return self.possible_explanations


class InvalidReply(ValueError):
    pass


def validate_reply(data, finding_ids: set[str], actions: set[str] | None = None) -> tuple[dict, list[str]]:
    """Check a parsed reply. Returns (clean_data, notes) or raises InvalidReply."""
    if not isinstance(data, dict):
        raise InvalidReply(f"reply is a {type(data).__name__}, not an object")
    missing = [k for k in RESPONSE_SCHEMA["required"] if k not in data]
    if missing:
        raise InvalidReply(f"missing fields: {', '.join(missing)}")
    extra = set(data) - set(RESPONSE_SCHEMA["properties"])
    if extra:
        raise InvalidReply(f"unexpected fields: {', '.join(sorted(extra))[:80]}")
    notes = []
    for k in ("summary", "false_positive_reasoning"):
        if not isinstance(data[k], str):
            raise InvalidReply(f"{k} is not text")
    for k in ("possible_explanations", "missing_evidence", "observed_facts"):
        if not isinstance(data[k], list):
            raise InvalidReply(f"{k} is not a list")
    if data["false_positive_likelihood"] not in LIKELIHOODS:
        raise InvalidReply(f"false_positive_likelihood {data['false_positive_likelihood']!r} not allowed")
    if data["recommended_action"] not in (actions or ACTIONS):
        raise InvalidReply(f"recommended_action {data['recommended_action']!r} not allowed for this verdict")
    facts = []
    for f in data["observed_facts"]:
        if not isinstance(f, dict) or not isinstance(f.get("finding"), str) or not isinstance(f.get("statement"), str) \
                or set(f) - {"finding", "statement"}:
            raise InvalidReply("observed_facts entries must have exactly finding and statement")
        ids = set(re.findall(r"F\d+", f["finding"]))
        if not ids or not ids <= finding_ids:
            notes.append(f"removed a 'fact' citing {f['finding'][:20]!r}, which isn't one of the findings")
            continue
        facts.append({"finding": ",".join(sorted(ids)), "statement": f["statement"][:MAX_TEXT]})
    for k in ("possible_explanations", "missing_evidence"):
        if not all(isinstance(x, str) for x in data[k]):
            raise InvalidReply(f"{k} must contain only text")
    if len(data["summary"]) > 2000:
        notes.append("summary was truncated")
    clean = {
        "summary": data["summary"][:2000],
        "observed_facts": facts[:MAX_ITEMS],
        "possible_explanations": [x[:MAX_TEXT] for x in data["possible_explanations"][:MAX_ITEMS]],
        "missing_evidence": [x[:MAX_TEXT] for x in data["missing_evidence"][:MAX_ITEMS]],
        "false_positive_likelihood": data["false_positive_likelihood"],
        "false_positive_reasoning": data["false_positive_reasoning"][:1200],
        "recommended_action": data["recommended_action"],
    }
    return clean, notes


_HEURISTIC_TEXT = {
    "structure:wx-sections": "executable has writable+executable section(s)",
    "structure:packed": "executable looks packed (high section entropy, few imports)",
    "structure:inflated": "executable is inflated with near-empty data (a trick to exceed antivirus size limits)",
}


def controlled_description(f: dict) -> str:
    """A finding described ONLY with text Sentinel wrote (issue #9). Numbers stay numbers."""
    src, ref, desc = f.get("source"), f.get("ref", ""), str(f.get("description", ""))
    if src == "yara":
        if ref.startswith("imported-rule"):
            conf = re.search(r"\((low|medium|high)\)", desc)
            validated = "validated" if "validated]" in desc and "unvalidated" not in desc else "unvalidated"
            return f"third-party rule {ref} matched ({conf.group(1) if conf else 'low'} confidence, {validated})"
        return desc                                   # bundled rule: name + description are Sentinel's
    if src == "heuristic":
        if ref in _HEURISTIC_TEXT:
            n = re.search(r"entropy (\d+\.\d+) with (\d+) imports", desc)
            return _HEURISTIC_TEXT[ref] + (f" (entropy {n.group(1)}, {n.group(2)} imports)" if n else "")
        return desc if ref == "infostealer" else "heuristic matched"
    if src == "signature":
        return "digital signature present but the file was modified after signing"
    if src in ("ml", "cloud", "context"):
        return desc                                   # numbers and fixed wording only
    return "finding"


def evidence_fingerprint(verdict) -> str:
    key = json.dumps([verdict.sha256, verdict.verdict, verdict.strength,
                      [(f.get("source"), f.get("group"), f.get("points"), f.get("counted")) for f in verdict.findings],
                      sorted((getattr(verdict, "coverage_status", {}) or {}).items())], sort_keys=True)
    return hashlib.sha256(key.encode()).hexdigest()[:16]


def build_evidence(verdict) -> dict:
    """Only Sentinel's own wording and numbers. Nothing taken from inside the file, and nothing
    from third-party rule files."""
    codes = getattr(verdict, "coverage_status", {}) or {}
    findings = []
    for f in verdict.findings[:MAX_FINDINGS]:
        imported = str(f.get("ref", "")).startswith("imported-rule")
        findings.append({"id": f["id"], "kind": f["evidence_class"], "source": f["source"],
                         "counted": f["counted"], "points": f["points"],
                         "family": "" if imported else f.get("family", ""),
                         "description": _sanitize(controlled_description(f))})
    ev = {
        "verdict": verdict.verdict,
        "evidence_strength": verdict.strength,
        "potential_severity": verdict.severity,
        "severity_uncertain": getattr(verdict, "severity_uncertain", False),
        "scan_completeness": verdict.completeness,
        "independent_evidence_kinds": verdict.layers,
        "ml_score": verdict.ml_score,
        "signature_status": verdict.trust,          # level only; signer names are file-controlled text
        "findings": findings,
        "findings_not_shown": max(0, len(verdict.findings) - MAX_FINDINGS),
        "coverage": {k: c for k, c in codes.items()},
        "allowed_actions": sorted(allowed_actions(verdict)),
        "file_facts": {k: verdict.evidence.get(k) for k in
                       ("file_type", "size_bytes", "dotnet", "has_signature_blob", "overlay_bytes",
                        "max_section_entropy", "writable_executable_sections", "import_count", "malformed_pe",
                        "indicator_families")},
    }
    while len(json.dumps(ev)) > MAX_INPUT and ev["findings"]:
        ev["findings"].pop()
        ev["findings_not_shown"] += 1
    return ev


def _sanitize(desc: str) -> str:
    return re.sub(r"[^\x20-\x7e]", "?", desc)[:300]


def _post(host: str, payload: dict, timeout: float) -> dict:
    req = urllib.request.Request(f"{host.rstrip('/')}/api/chat", data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        body = r.read(MAX_RESPONSE + 1)
    if len(body) > MAX_RESPONSE:
        raise ValueError("Ollama's reply was unexpectedly large")
    return json.loads(body)


def _mode(payload: dict) -> str:
    return {True: "thinking on", False: "thinking off"}.get(payload.get("think"), "model default")


def explain(verdict, model: str | None = None, host: str | None = None,
            timeout: float = 180, think: bool = False) -> Explanation:
    model = model or os.environ.get("SENTINEL_LLM_MODEL", DEFAULT_MODEL)
    host = host or os.environ.get("OLLAMA_HOST", "http://localhost:11434")
    if not host.startswith("http"):
        host = "http://" + host
    ev = build_evidence(verdict)
    ids = {f["id"] for f in ev["findings"]}
    actions = allowed_actions(verdict)
    schema = json.loads(json.dumps(RESPONSE_SCHEMA))
    schema["properties"]["recommended_action"]["enum"] = sorted(actions)
    options = settings()
    payload = {"model": model, "stream": False, "format": schema, "think": think, "options": options,
               "messages": [{"role": "system", "content": SYSTEM_PROMPT},
                            {"role": "user", "content": "Scanner findings:\n" + json.dumps(ev, indent=2)}]}
    requested = _mode(payload)
    facts = [f"{f['id']} {f['description']}" for f in verdict.findings]
    fp = evidence_fingerprint(verdict)
    notes: list[str] = []
    tried: list[str] = []
    last_problem = ""

    for attempt in range(2):
        mode = _mode(payload)
        tried.append(mode)
        try:
            resp = _post(host, payload, timeout)
        except urllib.error.HTTPError as e:      # subclass of URLError: must come first
            if e.code == 400 and "think" in payload and attempt == 0:
                notes.append("model rejected the thinking option; retried with model default")
                payload.pop("think")
                continue
            if e.code == 404:
                return _err(model, f"model '{model}' isn't installed. Run: ollama pull {model}", requested, mode)
            return _err(model, f"Ollama returned HTTP {e.code}", requested, mode)
        except urllib.error.URLError as e:
            return _err(model, f"can't reach Ollama at {host} ({e.reason}). Is the Ollama app running?", requested, mode)
        except TimeoutError:
            return _err(model, f"Ollama didn't answer within {timeout:.0f}s (first use loads the model; try again)",
                        requested, mode)
        except ValueError as e:
            return _err(model, str(e), requested, mode)
        try:
            if resp.get("done_reason") not in (None, "stop"):
                raise InvalidReply(f"reply was cut off ({resp.get('done_reason')})")
            content = resp["message"]["content"]
            data = json.loads(content)
            clean, vnotes = validate_reply(data, ids, actions)
        except (KeyError, TypeError, ValueError) as e:
            last_problem = str(e) if isinstance(e, InvalidReply) else f"not valid JSON ({type(e).__name__})"
            if attempt == 0:
                if payload.get("think") is True:
                    payload["think"] = False
                    notes.append(f"reply invalid with thinking on ({last_problem}); retried with thinking off")
                elif "think" in payload:
                    payload.pop("think")
                    notes.append(f"reply invalid with thinking off ({last_problem}); retried with model default")
                else:
                    break
                continue
            break
        return Explanation(clean["summary"], clean["observed_facts"], clean["possible_explanations"],
                           clean["missing_evidence"], clean["false_positive_likelihood"],
                           clean["false_positive_reasoning"], clean["recommended_action"], model, None,
                           requested, mode, notes + vnotes, facts, fp, dict(options))
    return _err(model, f"AI reply failed validation ({last_problem})", requested, tried[-1], notes)


def settings() -> dict:
    """Ollama options from the environment, with tested defaults (issue #9)."""
    def num(name, cast, default=None):
        raw = os.environ.get(name, "").strip()
        try:
            return cast(raw) if raw else default
        except ValueError:
            return default
    opts = {"temperature": num("SENTINEL_LLM_TEMPERATURE", float, 0.1),
            "num_predict": num("SENTINEL_LLM_NUM_PREDICT", int, 1024)}
    ctx = num("SENTINEL_LLM_NUM_CTX", int)
    seed = num("SENTINEL_LLM_SEED", int)
    if ctx:
        opts["num_ctx"] = ctx
    if seed is not None:
        opts["seed"] = seed
    return opts


def _err(model: str, msg: str, requested: str = "", effective: str = "", notes=None) -> Explanation:
    return Explanation("", [], [], [], "unknown", "", "review_manually", model, msg, requested, effective, notes or [])


def format_explanation(e: Explanation, indent: str = "           ", gui: bool = False, verdict=None) -> str:
    if e.error:
        return f"{indent}[AI] unavailable: {e.error}"
    lines = []
    if verdict is not None and not e.is_current_for(verdict):
        lines.append(f"{indent}[AI] OUT OF DATE: the scan result changed after this explanation was written; "
                     "ask again for a current one.")
    if e.scanner_findings:
        lines.append(f"{indent}Scanner findings (Sentinel's own, exactly as detected):")
        lines += [f"{indent}    {x}" for x in e.scanner_findings]
    lines.append(f"{indent}AI interpretation ({e.model}, {e.effective_mode}; not verified, may be wrong):")
    lines.append(f"{indent}  {e.summary}")
    if e.observed_facts:
        lines.append(f"{indent}  How the AI reads the findings:")
        lines += [f"{indent}    [{f['finding']}] {f['statement']}" for f in e.observed_facts]
    if e.possible_explanations:
        lines.append(f"{indent}  Possible explanations (guesses, not proven):")
        lines += [f"{indent}    * {x}" for x in e.possible_explanations]
    if e.missing_evidence:
        lines.append(f"{indent}  Would help decide:")
        lines += [f"{indent}    * {x}" for x in e.missing_evidence]
    lines.append(f"{indent}  false-positive likelihood (AI's opinion): {e.false_positive_likelihood}"
                 + (f" - {e.false_positive_reasoning}" if e.false_positive_reasoning else ""))
    lines.append(f"{indent}  suggested action: {e.recommended_action}")
    for n in e.notes:
        lines.append(f"{indent}  note: {n}")
    if e.false_positive_likelihood == "high":
        lines.append(f"{indent}  -> worth reviewing; if it's legitimate, "
                     + ("use 'Mark as false positive'" if gui else "run `sentinel allow <file>`"))
    return "\n".join(lines)
