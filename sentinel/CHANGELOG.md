# Changelog

## 0.5 (pull request "Sentinel 0.5"; issues #1-#15)
Addresses the 13 issues from ChatGPT's source audit of 0.4 and Gemini's findings filed as #14/#15.
Each change is a separate commit referencing its issue.

- **#1 Evidence correlation:** findings carry a group and a kind; the same evidence counts once and each
  kind is capped. The info-stealer rules and the string heuristic no longer double-count.
- **#4 Trust policy:** trust explains weak evidence only; strong and confirmed verdicts are kept for
  signed files. Allowlist entries are exact-hash, record the accepted evidence, flag new evidence, and are
  reversible. New verdicts TEST_FILE, USER_BLOCKED, ALLOWED_BY_USER.
- **#5 Rule provenance:** imported rules are capped at low until that exact file is validated.
- **#7 Signature states:** unsigned, unsupported, unavailable, untrusted chain, untrusted signer,
  trusted and invalid are distinct; only "modified after signing" counts as evidence.
- **#2 File identity:** verdicts record hash and stat fingerprint; VirusTotal, allowlisting, quarantine
  and the signature check refuse to act on a file that has changed.
- **#3 Quarantine:** per-operation folders, link/junction refusal, exclusive writes, verification,
  rollback on locked files, recovery of interrupted operations, safe restore. NumPy XOR.
- **#6 Startup targets:** scripts, DLLs, ServiceDlls and inline/encoded PowerShell behind trusted host
  programs are resolved by parsing and scanned; all sources are aggregated before scanning.
- **#8 Coverage:** collectors and engines report completed / failed / unavailable / not covered; results
  show strength, severity and completeness; not-scanned entries are listed.
- **#9 AI:** local validation, grounding in numbered findings, observed vs possible vs missing, tighter
  isolation, bounded retries with recorded modes, optional num_ctx.
- **#10 ML evaluation:** common time cutoff with refusal, separate early stopping, family splits,
  leakage checks, Wilson intervals, `sentinel benchmark` for the whole scanner.
- **#11 Install & tests:** self-repairing Start.bat, pinned versions, Defender-safe tests, Windows CI,
  TESTING.md.
- **#12 App:** persistent result records, filter round-trip, always-shown single result, scrollable
  details, button states, cancellation recorded, richer reports, allowlist manager.
- **#13 Resources:** read limit enforced during the read; pefile's slow entropy replaced; no third copy
  of the file for string search; feature vectors proven identical to 0.4.
- **#14/#15 (Gemini):** ransomware intra-rule overlap fixed, static wording for rule descriptions,
  inflated-section check, Sentinel's own files skipped with a reason, fixtures for every rule.
- **Found by the new Windows CI:** an inherited PowerShell 7 module path broke every Windows signature
  check (all "unavailable"); fixed with a clean PowerShell environment and a regression test.

## 0.4 (from Gemini's first review, plus testing)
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

## 0.3 (merge with ThreatLens, fixes from ChatGPT's review of 0.2)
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
