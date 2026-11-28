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
  * Isolation: no bytes, strings, file names, paths or certificate names from the scanned
    file are sent, so a file can't talk to the model (prompt injection is already seen
    in real malware). Only Sentinel's own wording, numbers and statuses are sent.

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
  SENTINEL_LLM_NUM_CTX   optional context size; unset = Ollama's default. Deliberately no
                         built-in default until it's benchmarked on real hardware.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field

DEFAULT_MODEL = "gemma4:12b"
ACTIONS = {"keep_blocked", "quarantine", "review_manually", "check_hash_on_virustotal", "no_action"}
LIKELIHOODS = {"low", "medium", "high"}
MAX_ITEMS, MAX_TEXT = 8, 600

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
- If coverage shows an engine was unavailable, mention that the scan was incomplete.
- Put what would settle the question in "missing_evidence".
- Reply with JSON only, following the provided schema."""

RESPONSE_SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "observed_facts": {"type": "array", "items": {
            "type": "object",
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

    @property
    def likely_behavior(self) -> list[str]:   # 0.4 name, kept for compatibility
        return self.possible_explanations


class InvalidReply(ValueError):
    pass


def validate_reply(data, finding_ids: set[str]) -> tuple[dict, list[str]]:
    """Check a parsed reply. Returns (clean_data, notes) or raises InvalidReply."""
    if not isinstance(data, dict):
        raise InvalidReply(f"reply is a {type(data).__name__}, not an object")
    missing = [k for k in RESPONSE_SCHEMA["required"] if k not in data]
    if missing:
        raise InvalidReply(f"missing fields: {', '.join(missing)}")
    notes = []
    for k in ("summary", "false_positive_reasoning"):
        if not isinstance(data[k], str):
            raise InvalidReply(f"{k} is not text")
    for k in ("possible_explanations", "missing_evidence", "observed_facts"):
        if not isinstance(data[k], list):
            raise InvalidReply(f"{k} is not a list")
    if data["false_positive_likelihood"] not in LIKELIHOODS:
        raise InvalidReply(f"false_positive_likelihood {data['false_positive_likelihood']!r} not allowed")
    if data["recommended_action"] not in ACTIONS:
        raise InvalidReply(f"recommended_action {data['recommended_action']!r} not allowed")
    facts = []
    for f in data["observed_facts"]:
        if not isinstance(f, dict) or not isinstance(f.get("finding"), str) or not isinstance(f.get("statement"), str):
            raise InvalidReply("observed_facts entries must have finding and statement")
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


def build_evidence(verdict) -> dict:
    """Only Sentinel's own wording and numbers. Nothing taken from inside the file."""
    def status_word(s):
        s = str(s)
        for w in ("completed", "complete", "unavailable", "failed", "not requested", "not checked", "not applicable",
                  "malformed", "ignored", "NOT used"):
            if w in s:
                return w
        return "other"
    return {
        "verdict": verdict.verdict,
        "evidence_strength": verdict.strength,
        "potential_severity": verdict.severity,
        "scan_completeness": verdict.completeness,
        "independent_evidence_kinds": verdict.layers,
        "ml_score": verdict.ml_score,
        "signature_status": verdict.trust,          # level only; signer names are file-controlled text
        "findings": [{"id": f["id"], "kind": f["evidence_class"], "source": f["source"],
                      "counted": f["counted"], "points": f["points"], "family": f.get("family", ""),
                      "description": _sanitize(f["description"])} for f in verdict.findings],
        "coverage": {k: status_word(v) for k, v in verdict.coverage.items() if k != "signature"},
        "file_facts": {k: verdict.evidence.get(k) for k in
                       ("file_type", "extension", "size_bytes", "dotnet", "has_signature_blob", "overlay_bytes",
                        "max_section_entropy", "writable_executable_sections", "import_count", "malformed_pe",
                        "indicator_families")},
    }


def _sanitize(desc: str) -> str:
    # section names (8 chars, already sanitised in scanner.py) are the only file-derived text in findings
    return re.sub(r"[^\x20-\x7e]", "?", desc)[:300]


def _post(host: str, payload: dict, timeout: float) -> dict:
    req = urllib.request.Request(f"{host.rstrip('/')}/api/chat", data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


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
    options = {"temperature": 0.2}
    if os.environ.get("SENTINEL_LLM_NUM_CTX", "").isdigit():
        options["num_ctx"] = int(os.environ["SENTINEL_LLM_NUM_CTX"])
    payload = {"model": model, "stream": False, "format": RESPONSE_SCHEMA, "think": think, "options": options,
               "messages": [{"role": "system", "content": SYSTEM_PROMPT},
                            {"role": "user", "content": "Scanner findings:\n" + json.dumps(ev, indent=2)}]}
    requested = _mode(payload)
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
        try:
            content = resp["message"]["content"]
            data = json.loads(content)
            clean, vnotes = validate_reply(data, ids)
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
        action = clean["recommended_action"]
        if verdict.verdict in ("CONFIRMED_MALWARE", "USER_BLOCKED", "LIKELY_MALICIOUS", "SUSPICIOUS") \
                and action == "no_action":
            action = "review_manually"
            vnotes.append("'no action' isn't allowed for this verdict; changed to review_manually")
        return Explanation(clean["summary"], clean["observed_facts"], clean["possible_explanations"],
                           clean["missing_evidence"], clean["false_positive_likelihood"],
                           clean["false_positive_reasoning"], action, model, None, requested, mode, notes + vnotes)
    return _err(model, f"AI reply failed validation ({last_problem})", requested, tried[-1], notes)


def _err(model: str, msg: str, requested: str = "", effective: str = "", notes=None) -> Explanation:
    return Explanation("", [], [], [], "unknown", "", "review_manually", model, msg, requested, effective, notes or [])


def format_explanation(e: Explanation, indent: str = "           ", gui: bool = False) -> str:
    if e.error:
        return f"{indent}[AI] unavailable: {e.error}"
    lines = [f"{indent}[AI:{e.model}, {e.effective_mode}] {e.summary}"]
    if e.observed_facts:
        lines.append(f"{indent}  Observed (from the scan):")
        lines += [f"{indent}    [{f['finding']}] {f['statement']}" for f in e.observed_facts]
    if e.possible_explanations:
        lines.append(f"{indent}  Possible explanations (inference, not proven):")
        lines += [f"{indent}    * {x}" for x in e.possible_explanations]
    if e.missing_evidence:
        lines.append(f"{indent}  Would help decide:")
        lines += [f"{indent}    * {x}" for x in e.missing_evidence]
    lines.append(f"{indent}  false-positive likelihood: {e.false_positive_likelihood}"
                 + (f" - {e.false_positive_reasoning}" if e.false_positive_reasoning else ""))
    lines.append(f"{indent}  suggested action: {e.recommended_action}")
    for n in e.notes:
        lines.append(f"{indent}  note: {n}")
    if e.false_positive_likelihood == "high":
        lines.append(f"{indent}  -> worth reviewing; if it's legitimate, "
                     + ("use 'Mark as false positive'" if gui else "run `sentinel allow <file>`"))
    return "\n".join(lines)
