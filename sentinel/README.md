# Sentinel 0.5.1: layered static malware scanner

Sentinel reads files without ever running them and combines several independent kinds of evidence.
Its goal is to **tell real malware (especially info stealers) apart from false positives**: one
weak signal, or the same evidence counted twice, can never make a file "malicious". Keep
Microsoft Defender on. Sentinel is a transparent second opinion, not a replacement.

## Quick start (Windows 11)
1. Install Python 3.12 or newer from python.org (keep "py launcher" and "tcl/tk" ticked).
2. Put the `sentinel` folder somewhere, e.g. `Documents\Sentinel`.
3. Double-click **Start.bat**. The first run installs pinned dependencies into a private `.venv`;
   every later run checks the install and repairs it if needed.
4. Optional local AI: install Ollama, then run `ollama pull gemma4:12b`.
5. Optional VirusTotal: paste a free API key into the app. Only file hashes are sent, and only when you click.

Command line: `.venv\Scripts\activate`, then `sentinel --help`. First real run? Follow **TESTING.md**.

## How a verdict is reached
Every observation is a numbered **finding** (F1, F2, ...) with a *group* (what underlying evidence
it is) and a *kind*:

| Kind | Examples |
|---|---|
| content | YARA rules, info-stealer string heuristic |
| structure | writable+executable sections, packing, inflated (padded) executables |
| integrity | signature present but the file was modified after signing |
| model | the ML classifier (once trained; correlated with content, documented) |
| reputation | VirusTotal (opt-in) |
| context | where the file auto-starts from (e.g. the Temp folder) |

Findings in the same group are **the same evidence** and count once; each kind is capped. Evidence
strength is then: **confirmed** (a bundled, tested high-confidence rule), **strong** (3+ points from
2+ kinds), **moderate**, **weak** or **none**.

| Evidence | Unsigned / unknown file | Validly signed by a trusted publisher |
|---|---|---|
| none | NO THREATS DETECTED (*not* proof of safety) | LIKELY LEGITIMATE |
| weak | INCONCLUSIVE | POSSIBLE FALSE POSITIVE |
| moderate | SUSPICIOUS | SUSPICIOUS |
| strong | LIKELY MALICIOUS | LIKELY MALICIOUS (a signature isn't proof of harmlessness) |
| confirmed | CONFIRMED MALWARE | CONFIRMED MALWARE |

Also: **TEST FILE** (EICAR), **USER BLOCKED** (your blocklist), **ALLOWED BY USER** (your allowlist,
only while the evidence is exactly the same or weaker), **SKIPPED**/**ERROR** (never reported as clean).
Every result also shows potential **severity** (the highest *known* severity, marked when some findings
are of unknown type), and **coverage**: each engine's status (completed, partial, unavailable, failed,
not requested...), which decides whether the scan was complete.

## Features
- **Scan** a file, a folder, or a **Quick scan**: running programs (their files; memory isn't inspected),
  Run keys, Startup shortcuts (target and arguments), scheduled tasks, services and drivers (including
  svchost ServiceDlls), plus Downloads, Desktop and Temp. Scripts and DLLs started by PowerShell,
  wscript, mshta, rundll32, regsvr32 or cmd are resolved and scanned. Commands are only parsed, never run.
- **Explain with AI** (local Ollama): Sentinel's own findings are shown first, word for word; the AI's
  text follows, labelled as unverified interpretation. It may say "unknown", can only suggest actions
  that fit the verdict, can never change a verdict, never sees text from inside the file or from
  third-party rules, and is marked **out of date** if the result changes afterwards.
- **VirusTotal lookup**: hash only, asks first, the key is never saved; only an answer about this
  exact file counts, and "never seen", "0 detections" and "lookup failed" are reported differently.
- **Mark as false positive**: exact file, exactly the evidence it had (each finding and its strength);
  anything new or stronger is shown again. Only weak/moderate results can be allowlisted. Reversible.
- **Quarantine** (opt-in): one folder per operation, verified before the original is removed, rolled
  back if the file is in use. Restore goes through a verified temporary file and never overwrites,
  even if a file appears there mid-restore. Interrupted operations are recovered without ever
  discarding the only copy. Works in OneDrive folders; refuses links and junctions. On Windows the
  quarantine folder is restricted to your account and SYSTEM. XOR-obfuscated, not encrypted.
- **Reports**: JSON with scan status, engine health and coverage; never overwrites.

## Rules
Bundled rules are in `sentinel/rules/`; each has positive and negative test fixtures. Add your own or
community rules to `%USERPROFILE%\.sentinel\rules\`. **Imported rules are capped at "low" confidence**
and all of them together count as one piece of evidence. To raise a rule file, record how you tested it:
`sentinel rules validate FILE --max medium --evidence REPORT.txt` (which known-bad samples it matched,
and that it flagged nothing on clean files). Editing the rule file or the report removes the validation.
Imported rules can never produce CONFIRMED MALWARE on their own. `sentinel rules` lists every file
and its status.

Sentinel skips its own rule, code and test files (they contain the patterns it detects), but only
when they match the shipped `self_manifest.json` exactly; anything modified or unexpected in its
folders is scanned.

## ML model (needed for full coverage)
```
sentinel extract --benign D:\data\benign --malicious D:\data\malware -o data.npz --times first_seen.csv
sentinel train data.npz --split time --families families.csv
sentinel benchmark --benign D:\data\benign_holdout --malicious D:\data\malware_holdout
```
Training removes duplicates, uses separate train / early-stopping / calibration / test sets, a common
date cutoff for both classes (and refuses data that can't support it), family-aware splitting, and
reports measured rates with 95% intervals plus leakage checks. **Handle malware only in an isolated VM
with networking off, and never run it.** `extract` only reads bytes.

## Documentation
- **TESTING.md**: running the tests and the Windows 11 first-run checklist.
- **BENCHMARK.md**: what has been measured, how, and what hasn't.
- **CHANGELOG.md**: what changed in each version and why.

## Known limits
Static analysis only: no behavioural sandbox, no real-time protection, no unpacking or archive
scanning, no process-memory inspection. Fileless malware, browser extensions, WMI persistence and
rootkits are not covered; the sweep says so in its coverage report. Detection accuracy on real
malware has **not** been measured yet (see BENCHMARK.md).

## Open items
- Broader stealer rules suggested in review (either-technique App-Bound bypass, reversed `curl -o`
  order, NCrypt CNG indicators) need validation on real labelled samples in an isolated lab first (#14).
- Train and benchmark the ML model on representative benign and malicious data (#10).
- Choose a default AI context size after benchmarking Gemma locally; test Sentinel's actual prompt and
  schema on Gemma, not only the standalone rubric (#9).
- Benign Windows corpus of the software that most often causes false positives (#10).
- Deferred to 0.6: ML training, ML-vs-heuristic evidence independence (#1), grouped dataset balancing,
  EMBER2024 compatibility, a fuller imported-rule validation framework (#5).
