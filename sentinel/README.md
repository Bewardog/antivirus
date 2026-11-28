# Sentinel 0.5: layered static malware scanner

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
strength is then: **confirmed** (validated high-confidence rule), **strong** (3+ points from 2+
kinds), **moderate**, **weak** or **none**.

| Evidence | Unsigned / unknown file | Validly signed by a trusted publisher |
|---|---|---|
| none | NO THREATS DETECTED (*not* proof of safety) | LIKELY LEGITIMATE |
| weak | INCONCLUSIVE | POSSIBLE FALSE POSITIVE |
| moderate | SUSPICIOUS | SUSPICIOUS |
| strong | LIKELY MALICIOUS | LIKELY MALICIOUS (a signature isn't proof of harmlessness) |
| confirmed | CONFIRMED MALWARE | CONFIRMED MALWARE |

Also: **TEST FILE** (EICAR), **USER BLOCKED** (your blocklist), **ALLOWED BY USER** (your allowlist,
only while no new evidence appears), **SKIPPED**/**ERROR** (never reported as clean).
Every result also shows potential **severity**, and **coverage** (which engines ran, which didn't).

## Features
- **Scan** a file, a folder, or a **Quick scan**: running programs (their files; memory isn't inspected),
  Run keys, Startup shortcuts (target and arguments), scheduled tasks, services and drivers (including
  svchost ServiceDlls), plus Downloads, Desktop and Temp. Scripts and DLLs started by PowerShell,
  wscript, mshta, rundll32, regsvr32 or cmd are resolved and scanned. Commands are only parsed, never run.
- **Explain with AI** (local Ollama): cites findings, separates observed facts from possibilities and
  missing evidence, is validated locally, and can never change a verdict or see text from inside the file.
- **VirusTotal lookup**: hash only, asks first, the key is never saved, and the answer is ignored if the file changed.
- **Mark as false positive**: exact file, with its evidence at the time; new evidence is flagged again; reversible.
- **Quarantine** (opt-in): one folder per operation, verified before the original is removed, rolled
  back if the file is in use, restorable, never overwrites. XOR-obfuscated, not encrypted.
- **Reports**: JSON with scan status, engine health and coverage; never overwrites.

## Rules
Bundled rules are in `sentinel/rules/`; each has positive and negative test fixtures. Add your own or
community rules to `%USERPROFILE%\.sentinel\rules\`. **Imported rules are capped at "low" confidence**
until you validate that exact file: `sentinel rules validate FILE --max medium`. Editing it removes the
validation. `sentinel rules` lists every file and its status.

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
- Choose a default AI context size after benchmarking Gemma locally (#9).
