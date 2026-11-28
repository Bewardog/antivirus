# Benchmarks

What has been measured, how, and what hasn't. Numbers come from `sentinel benchmark` (whole
scanner) or timing scripts. Section 1 was re-run on the 0.5.1 code on 2026-11-28 with freshly
downloaded copies of the same corpora. Reproduce with the commands shown.

## 1. False positives on legitimate files (measured)
`sentinel benchmark --benign DIR` (rules + heuristics; **no ML model**, no VirusTotal). 0.5.1 reports
three things separately, as the reviewers asked:
- **flagged** = SUSPICIOUS or worse (what would normally make you act),
- **weak alerts** = INCONCLUSIVE or POSSIBLE FALSE POSITIVE (shown to you, and still worth counting),
- **not analysed** = SKIPPED or ERROR (never counted as clean).

| Corpus (0.5.1 run) | Files | Flagged | Weak alerts | Not analysed | 95% upper bound (flagged) |
|---|---:|---:|---:|---:|---:|
| Windows binaries (.pyd/.dll/.exe) from Python wheels (numpy, pillow, lxml, psutil, pywin32, setuptools, pyzmq, cryptography) | 109 | 0 | 0 | 0 | 3.4% |
| ...all files in those wheels | 2,433 | 0 | 0 | 0 | 0.16% |
| PowerShell/batch repos: Scoop (incl. its `iwr \| iex` installer), ScoopInstaller/Install, dotnet-install, Chocolatey, PowerShellGet, vcpkg-tool (all files) | 3,815 | 0 | 0 | 0 | 0.10% |
| npm packages (typescript, webpack, eslint, lodash, jquery, puppeteer-core, playwright-core, selenium-webdriver, electron-builder + dependencies) | 14,326 | 0 | 0 | 0 | 0.027% |
| Electron 33.2.0 for Windows (Chromium-based, 188 MB exe + DLLs) | 73 | 0 | 0 | 0 | 5.0% |
| **Total (binaries-only wheel row)** | **18,323** | **0** | **0** | **0** | **≈0.02%** |

Every file got NO THREATS DETECTED with **partial** coverage, because no ML model is trained yet.

**How to read this.** Intervals are Wilson 95% and assume every file is an independent sample.
Files from the same package are not independent, so the bounds are optimistic: this is not a
general Windows false-positive rate. And a scanner that flags nothing would also score 0% here,
so these numbers mean nothing until detection is measured too (section 2).

**What's missing (agreed in review, #10).** These corpora are developer-leaning, with few real
Windows applications. They say little about the software that most often causes antivirus false
positives: game modding tools, trainers and anti-cheat; hardware monitoring, overclocking and RGB
utilities; password managers and crypto wallets; remote desktop and admin tools; commercial
installers, packed executables and drivers; legitimate unsigned apps. The Windows 11 checklist in
TESTING.md is the next step, then a benign Windows corpus built from those categories.

## 2. Detection of real malware (NOT measured)
No real malware has been run through 0.5. Rule positives are verified only on **inert synthetic
fixtures** (one per rule, in `tests/helpers.py`), which proves the rules fire as written, not that they
catch real samples. Measuring this needs labelled samples (e.g. MalwareBazaar) **inside an isolated VM**:
```
sentinel benchmark --benign D:\benign_holdout --malicious D:\malware_holdout --json results.json
```
Report false positives and detections separately, by malware family, and with the ML model off and on.

## 3. ML classifier (not trained)
No model is shipped. `sentinel train` reports, on an untouched test set: AUC, false-positive and
detection rates at both thresholds with 95% intervals, the smallest measurable FPR, class balance per
split and leakage checks. Classifier numbers are not scanner numbers; use section 2 for the scanner.

## 4. Speed and memory (measured)
One file scanned in a fresh process; wall time and peak RSS (Linux, same machine for both versions).

| File | 0.4 | 0.5 |
|---|---|---|
| 60 MiB random-content PE | 11.1 s, 761 MiB | 8.9 s, 823 MiB |
| 60 MiB zero-padded PE | 8.4 s, 821 MiB | 6.8 s, 822 MiB |
| Electron, 180 MiB | 31.1 s, 1.78 GiB | 26.1 s, 1.78 GiB |

Peak memory is about the file plus a lower-cased copy plus parsing overhead, and is bounded by the
200 MiB read limit (roughly 2 GiB worst case). Typical executables (< 10 MiB) take well under a second.

Measured and rejected during 0.5: case-insensitive regex instead of lower-casing (26 s vs 2 s per
60 MiB); vectorising the entropy histogram (identical output, no speed-up).

## 5. Tests
`python -m unittest discover -s tests`: 184 tests in 0.5.1 (the Windows-only and GUI ones skip elsewhere).
GitHub Actions runs them on Windows and Linux, Python 3.14 and 3.12.
