# Benchmarks

What has been measured, how, and what hasn't. Numbers come from `sentinel benchmark` (whole
scanner) or timing scripts, on the 0.5 code, 2026-11-28. Reproduce with the commands shown.

## 1. False positives on legitimate files (measured)
`sentinel benchmark --benign DIR` (rules + heuristics; **no ML model**, no VirusTotal).
"Flagged" = SUSPICIOUS or worse.

| Corpus | Files | Flagged | 95% upper bound |
|---|---:|---:|---:|
| Windows binaries from Python wheels (numpy, pillow, lxml, psutil, pywin32, setuptools, pyzmq, cryptography) | 104 | 0 | 3.6% |
| PowerShell/batch repos: Scoop (incl. its `iwr \| iex` installer), ScoopInstaller/Install, dotnet-install, Chocolatey, PowerShellGet, vcpkg-tool (all files) | 3,815 | 0 | 0.10% |
| npm packages (typescript, webpack, eslint, lodash, jquery, puppeteer-core, playwright-core, selenium-webdriver, electron-builder + deps) | 14,326 | 0 | 0.027% |
| Electron 33.2.0 for Windows (Chromium-based, 188 MB exe + DLLs) | 73 | 0 | 5.0% |
| **Total** | **18,318** | **0** | **≈0.02%** |

All 18,318 came back NO THREATS DETECTED. Intervals are Wilson 95%; zero observed is not a zero rate.

**Caveats.** These corpora are developer-leaning and small on real Windows executables (104 PE files
plus Electron). They say little about games, anti-cheat, installers, packed commercial software or
drivers: exactly the software most likely to cause false positives. The Windows 11 checklist in
TESTING.md is the next step; a much larger benign Windows corpus is needed before quoting a rate.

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
`python -m unittest discover -s tests`: 120 tests (the Windows-only and GUI ones skip elsewhere).
GitHub Actions runs them on Windows and Linux, Python 3.14 and 3.12.
