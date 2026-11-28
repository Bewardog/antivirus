# Testing Sentinel

## Automated tests (any OS)
```
cd sentinel
python -m unittest discover -s tests -v
```
- Everything uses harmless fixtures. EICAR is built in memory and never written to disk, so
  **Microsoft Defender can stay on** and needs no exclusions.
- `test_gui.py` runs when a display is available (always on Windows).
- `test_windows.py` runs only on Windows: real signature checks (catalog-signed `cmd.exe`),
  registry/task/service collectors, and a full sweep.
- GitHub Actions runs all of this on Windows and Linux, Python 3.14 and 3.12, for every push
  (`.github/workflows/tests.yml`).

## First run on Windows 11: smoke-test checklist
Do these in order and note anything that differs. **Use no real malware.**

1. **Install.** Double-click `Start.bat`. It should create `.venv`, install, print "Setup complete"
   and open the app. Close it and double-click again: it should open immediately.
2. **Install recovery.** Close the app, delete the folder `.venv\Lib\site-packages\yara_x`, run
   `Start.bat`: it should say the environment is damaged and repair it.
3. **Clean single file.** *Scan file*, choose `C:\Windows\System32\notepad.exe`. Expected: one row,
   **LIKELY LEGITIMATE**, details show `signature: trusted_signer ... (Windows OS file)`.
4. **Test file.** In Notepad, create a file containing the EICAR test string (search "EICAR test
   string"). Defender will probably remove it first; that's fine and proves Defender works. If
   Sentinel gets to it, the result should be **TEST FILE**, not malware.
5. **Folder scan + filter.** *Scan folder* on `C:\Program Files\Windows NT`. Most results are hidden;
   tick *show clean files*: they appear; untick: they hide again. Nothing should be flagged.
6. **Quick scan.** Run it and note: how long it took, any flagged rows (expected: none or a few
   SUSPICIOUS/INCONCLUSIVE on unusual tools), and the NOT SCANNED rows and their reasons.
   Then *Stop* a second quick scan part-way: the status should say "Canceled: PARTIAL results".
7. **AI.** With Ollama running, select a flagged or any row, *Explain with AI*, once with
   *Deep reasoning* off and once on. Expected: an explanation citing F-numbers, or a clear error.
   Note the time each took.
8. **Save report.** Save, then try saving to the same name again: it must refuse.
9. **Allowlist round-trip.** Mark any INCONCLUSIVE file as a false positive, re-scan it (ALLOWED BY
   USER), then remove it in *Allowlist* and re-scan (back to INCONCLUSIVE).
10. **Command line.** In the Sentinel folder: `.venv\Scripts\activate`, then `sentinel sweep` and
   `sentinel scan %USERPROFILE%\Downloads --exe-only`. Check the coverage lines at the end.

Send the results (screenshots are fine) and anything flagged that you believe is legitimate:
those are exactly the false positives Sentinel is meant to get rid of.
