"""AI explainer using a local model served by Ollama.

Role: ANALYST ASSISTANT, NOT JUDGE.
  * It explains Sentinel's verdict in plain English and suggests what to do.
  * It may say "this looks like a possible false positive", which flags the file
    for human review. It can NEVER change the verdict.
  * It only receives Sentinel's structured evidence (numbers, flags, and rule
    names/descriptions we wrote). No raw strings, file names or bytes from the
    scanned file are sent, so a file can't talk to the model
    (prompt injection, as already seen in real malware).

Config (environment variables):
  OLLAMA_HOST          default http://localhost:11434
  SENTINEL_LLM_MODEL   default gemma4:12b
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass

DEFAULT_MODEL = "gemma4:12b"
ACTIONS = {"keep_blocked", "quarantine", "review_manually", "check_hash_on_virustotal", "no_action"}

SYSTEM_PROMPT = """You are a malware triage assistant inside a static antivirus scanner.
You receive JSON evidence that the scanner produced. The scanner's verdict is final; your job is to
explain it to a non-expert and point out anything that looks like a false positive.
Verdict meanings: CONFIRMED_MALWARE, LIKELY_MALICIOUS, SUSPICIOUS, POSSIBLE_FALSE_POSITIVE (trusted file
with weak evidence), INCONCLUSIVE, NO_THREATS_DETECTED (not proof of safety), LIKELY_LEGITIMATE.
If ml is "unavailable", say the scan had reduced coverage.

Rules:
- Use only the evidence given. Don't invent behaviours the evidence doesn't support.
- Static evidence shows capability, not proven intent. Say so when it matters.
- Common false-positive sources: installers and self-extractors (large overlay, high entropy),
  game anti-cheat and DRM, debuggers and dev tools (injection APIs), password managers and browser
  backup tools (browser credential paths), crypto wallet software (wallet strings), packed
  commercial software.
- Reply with JSON only, matching this schema:
  {"summary": str (2-3 sentences),
   "likely_behavior": [str, ...] (short bullet phrases),
   "false_positive_likelihood": "low" | "medium" | "high",
   "false_positive_reasoning": str,
   "recommended_action": one of %s}
""" % sorted(ACTIONS)


# Enforced by Ollama via constrained decoding ("format" accepts a JSON schema).
RESPONSE_SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "likely_behavior": {"type": "array", "items": {"type": "string"}},
        "false_positive_likelihood": {"type": "string", "enum": ["low", "medium", "high"]},
        "false_positive_reasoning": {"type": "string"},
        "recommended_action": {"type": "string", "enum": sorted(ACTIONS)},
    },
    "required": ["summary", "likely_behavior", "false_positive_likelihood",
                 "false_positive_reasoning", "recommended_action"],
}


@dataclass
class Explanation:
    summary: str
    likely_behavior: list[str]
    false_positive_likelihood: str
    false_positive_reasoning: str
    recommended_action: str
    model: str
    error: str | None = None


def _post(host: str, payload: dict, timeout: float) -> dict:
    req = urllib.request.Request(f"{host.rstrip('/')}/api/chat", data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def explain(verdict, model: str | None = None, host: str | None = None,
            timeout: float = 180, think: bool = False) -> Explanation:
    """think=False (default) is fast for routine checks; think=True lets models like
    gemma4 reason first ("deep reasoning"), slower but better for borderline files."""
    model = model or os.environ.get("SENTINEL_LLM_MODEL", DEFAULT_MODEL)
    host = host or os.environ.get("OLLAMA_HOST", "http://localhost:11434")
    if not host.startswith("http"):
        host = "http://" + host
    evidence = {
        "verdict": verdict.verdict,
        "evidence_score": verdict.score,
        "ml_score": verdict.ml_score,
        "trust_level": verdict.trust,
        "independent_layers": verdict.layers,
        **verdict.evidence,
    }
    payload = {
        "model": model,
        "stream": False,
        "format": RESPONSE_SCHEMA,
        "think": think,
        "options": {"temperature": 0.2},
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": "Scanner evidence:\n" + json.dumps(evidence, indent=2)},
        ],
    }
    try:
        try:
            try:
                resp = _post(host, payload, timeout)
            except urllib.error.HTTPError as e:
                if e.code != 400:
                    raise
                payload.pop("think", None)  # model doesn't support the think option
                resp = _post(host, payload, timeout)
            data = json.loads(resp["message"]["content"])
        except (KeyError, ValueError, TypeError):
            # Some Ollama versions mishandle think=false together with a format schema
            # (empty or broken content). Retry once letting the model use its default.
            payload.pop("think", None)
            resp = _post(host, payload, timeout)
            data = json.loads(resp["message"]["content"])
    # HTTPError is a subclass of URLError, so it MUST be caught first (bug in 0.2/0.3).
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return _err(model, f"model '{model}' isn't installed. Run: ollama pull {model}")
        return _err(model, f"Ollama returned HTTP {e.code}")
    except urllib.error.URLError as e:
        return _err(model, f"can't reach Ollama at {host} ({e.reason}). Is the Ollama app running?")
    except TimeoutError:
        return _err(model, f"Ollama didn't answer within {timeout:.0f}s (first use loads the model; try again)")
    except (KeyError, ValueError, TypeError) as e:
        return _err(model, f"model reply wasn't valid JSON ({type(e).__name__})")

    action = str(data.get("recommended_action", "review_manually"))
    if action not in ACTIONS:
        action = "review_manually"
    # The AI can't downgrade a MALICIOUS verdict to "no_action".
    if verdict.verdict in ("CONFIRMED_MALWARE", "LIKELY_MALICIOUS", "SUSPICIOUS") and action == "no_action":
        action = "review_manually"
    fpl = str(data.get("false_positive_likelihood", "medium")).lower()
    if fpl not in {"low", "medium", "high"}:
        fpl = "medium"
    beh = data.get("likely_behavior", [])
    return Explanation(
        summary=str(data.get("summary", ""))[:1200],
        likely_behavior=[str(b)[:200] for b in beh][:8] if isinstance(beh, list) else [],
        false_positive_likelihood=fpl,
        false_positive_reasoning=str(data.get("false_positive_reasoning", ""))[:800],
        recommended_action=action,
        model=model,
    )


def _err(model: str, msg: str) -> Explanation:
    return Explanation("", [], "unknown", "", "review_manually", model, error=msg)


def format_explanation(e: Explanation, indent: str = "           ") -> str:
    if e.error:
        return f"{indent}[AI] unavailable: {e.error}"
    lines = [f"{indent}[AI:{e.model}] {e.summary}"]
    for b in e.likely_behavior:
        lines.append(f"{indent}  * {b}")
    lines.append(f"{indent}  false-positive likelihood: {e.false_positive_likelihood}"
                 + (f" - {e.false_positive_reasoning}" if e.false_positive_reasoning else ""))
    lines.append(f"{indent}  suggested action: {e.recommended_action}")
    if e.false_positive_likelihood == "high":
        lines.append(f"{indent}  -> flagged for your review; if it's legit, run `sentinel allow <file>`")
    return "\n".join(lines)
