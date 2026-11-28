# Sentinel 0.4: layered static malware scanner (merged with ThreatLens)

Sentinel reads files without ever running them. It combines several independent checks, and
**one weak signal can never make a file "malicious"**. Keep Microsoft Defender on. This is a
transparent second opinion, not a replacement.

## Quick start (Windows 11)
1. Install Python from python.org (keep "py launcher" and "tcl/tk" ticked).
2. Unzip this folder somewhere, e.g. `Documents\Sentinel`.
3. Double-click **Start.bat**. The first run installs everything into a private `.venv` folder, then opens the app.
4. Optional local AI: install Ollama, then run `ollama pull gemma4:12b`. It fits fully on your 16 GB RTX 5060 Ti.
5. Optional VirusTotal: paste a free API key into the app. Only file hashes are sent, and only when you click.

Command line (from the folder, after the first run): `.venv\Scripts\activate`, then `sentinel --help`.

## Verdicts
| Verdict | Meaning |
|---|---|
| CONFIRMED MALWARE | On your blocklist, or a high-confidence rule matched an untrusted file |
| LIKELY MALICIOUS | Score of 3 or more from **two or more independent** checks |
| SUSPICIOUS | Score of 2, or a *trusted* file with strong evidence against it (possible compromised software) |
| POSSIBLE FALSE POSITIVE | Validly signed by a trusted publisher (or allowlisted by you) with only weak evidence |
| INCONCLUSIVE | A little evidence, or a malformed executable |
| NO THREATS DETECTED | Nothing found. **Not proof of safety**; the reasons list any missing coverage (e.g. no ML model) |
| LIKELY LEGITIMATE | Nothing found, plus independent evidence of legitimacy |
| SKIPPED / ERROR | Not analysed. Never reported as clean |

Evidence comes from independent **layers**: ML model, YARA rules, heuristics, VirusTotal (opt-in), and sweep
context (e.g. "starts automatically from the Temp folder").

## What's in it
- **Scan** a file, a folder, or a **Quick scan**: running programs, Run keys, Startup folders, scheduled tasks,
  services and drivers, plus Downloads, Desktop and Temp.
- **Explain with AI** (local Ollama). Advisory only; it can't change a verdict and never sees text from inside the file.
- **VirusTotal lookup**: hash only, asks first, the key is never saved.
- **Mark as false positive** → allowlist. **Quarantine**: encoded, re-hashed before moving, refuses `C:\Windows`,
  restorable from the Quarantine manager. Nothing is ever permanently deleted.
- **Save report** as JSON (never overwrites an existing file).

## Rules
Bundled rules are in `sentinel/rules/`. Add your own or community rules (e.g. YARA Forge) to
`%USERPROFILE%\.sentinel\rules\`. Rules without `meta: confidence` count as **low**, so untested
third-party rules can't condemn a file on their own. Files that fail to compile are skipped. `sentinel rules` lists them.

## Training the ML model (needed for full coverage)
```
sentinel extract --benign D:\data\benign --malicious D:\data\malware -o data.npz --times first_seen.csv
sentinel train data.npz --split time
```
- Duplicates (same SHA-256) are removed; a hash labelled both ways is dropped.
- Data is split three ways: **train / calibration / test**. Thresholds are set on calibration and the reported
  numbers are **measured on the untouched test set**.
- `--split time` holds out the *newest* samples, which shows how it does on new malware. It needs first-seen dates
  (`--times` CSV of `sha256,date`, e.g. from MalwareBazaar's export) or `--mtime-fallback`.
- To measure a 0.1% false-positive rate you need well over 1,000 benign *test* files (≈7,000+ benign total).
  Training warns you if you have fewer.
- **Handle malware only inside an isolated VM with networking off, and never run it.** `extract` only reads bytes,
  so copy out just the `.npz`.

## Tests
`python -m unittest discover -s tests -v` runs 39 tests using only harmless data (EICAR and inert strings).

## Changes in 0.4 (from Gemini's review, plus testing)
- **AI error bug fixed:** a missing model showed "can't reach Ollama"; now it says `ollama pull <model>`.
- **AI output is schema-enforced** (Ollama structured outputs), with a **Deep reasoning** toggle (`--think` / GUI
  checkbox), off by default for speed. It falls back automatically if a model or Ollama version rejects the option.
- **New rules for script droppers:** PowerShell download+execute with hiding/obfuscation, AMSI/Defender tampering,
  JScript/VBScript downloaders, batch files abusing certutil/bitsadmin/mshta, and malicious shortcut (.lnk) files.
- **New rules for modern stealers:** Chrome App-Bound Encryption bypass, multi-browser credential sweeps, and
  Discord/Telegram/Steam session theft. The heuristic also accepts App-Bound bypass in place of DPAPI.
- **Size caps** on rules, and modern shadow-copy wiping (wbadmin, PowerShell WMI) added to the ransomware rule.
- **Chromium false positive fixed:** Chromium-based apps (Electron, Discord, VS Code) contain cookie and DPAPI code
  and were flagged INCONCLUSIVE. The stealer heuristic now skips files over 50 MB unless they're mostly padding.
- False-positive testing: 0 rule hits and 0 flags on 18,245 legitimate files (npm JavaScript, ~600 PowerShell/batch
  scripts including Scoop's `iwr | iex` installer, Windows binaries, and Electron). Every new rule is verified to fire
  on inert test samples. Feature format is now v4 (retrain if you trained on v3).

## Changes in 0.3
From ChatGPT's review of 0.2:
1. Oversized files were "CLEAN" → now **SKIPPED**.
2. Trusted signatures overrode evidence → they're now evidence of legitimacy, and strong evidence still flags the file.
   Publisher matching is **exact** on the certificate's O/CN (substring matching would accept "Not Microsoft Corporation Ltd").
3. ML-unavailable is now reported in every "no threats" result; old models with a different feature format are refused.
4. Small rule set → support for user and community rule folders, with safe defaults for unrated rules.
5. Entropy histogram kept only 64 of 256 bins → fixed (feature format v3; retrain needed).
6. "Nothing found" ≠ "clean" → separate NO THREATS DETECTED / LIKELY LEGITIMATE / INCONCLUSIVE verdicts.
7. Quarantine safeguards → re-hash, protected folders, encoded storage, verify before delete, restore.
8. Training leakage (one validation set for early stopping and thresholds) → three-way split, dedupe, time split.
9. Existing infections → sweep of running processes and all common auto-start locations.

From ThreatLens: GUI, VirusTotal hash lookup with consent, file-changed-during-scan check, never-overwrite
report saving, UTF-16 string matching.

Found while merging:
- `yara-python` has no Windows build for Python 3.14 → switched to **YARA-X** (VirusTotal's newer engine), which does.
- Signature checks now use Windows' own `Get-AuthenticodeSignature`, which also recognises catalog-signed Windows
  system files (they have no embedded signature).
- Signatures are now checked for scripts and installers too, not just .exe/.dll.
- The info-stealer heuristic flagged a large legitimate program because of generic strings ("Cookies",
  "multipart/form-data", and "tdata" inside the word "metadata"). It now requires credential decryption (DPAPI) plus
  two other stealer families.

## Known limits
Static analysis only: no behavioural sandbox, no real-time protection, no unpacking or archive scanning.
Fileless/in-memory malware, browser extensions, WMI persistence and rootkits are not covered.
The Windows-specific parts (signature checks, registry/tasks/services sweep, the GUI on Windows) were written for
Windows 11 but tested here on Linux with simulated inputs. Expect to report a few Windows-only bugs on first run.
