"""Sentinel desktop app (tkinter). Layout and safety ideas from ThreatLens.

Scan a file, a folder, or run a Quick Scan (running programs + auto-start entries +
Downloads/Desktop/Temp). Click a result to see the evidence, then: explain it with the
local AI, look up its hash on VirusTotal (asks first), mark it as a false positive
(reversible), quarantine it (asks first, restorable) or save a report.
Nothing is ever executed or permanently deleted.

0.5 (issue #12): results are kept as an ordered list of records and the table is rebuilt
from it, so a single-file result is always shown, the "show clean files" filter can be
toggled back and forth without losing rows, and replacing a row (after a VirusTotal
lookup) keeps its source and context. Buttons follow busy/canceled/completed state, the
details pane scrolls, and exported reports include scan status, engine health and coverage.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import pathlib
import queue
import threading
import tkinter as tk
from dataclasses import asdict, dataclass, field
from tkinter import ttk, filedialog, messagebox

from . import allowlist, cloud, llm
from .cli import HOME, _iter_files
from .identity import StaleVerdict, verify as verify_identity
from .quarantine import quarantine, list_items, restore, storage_protection, QuarantineError
from .scanner import Scanner, SEVERITY, FLAGGED, QUARANTINABLE, CLEAN_LOOKING

TAG_COLORS = {"CONFIRMED_MALWARE": "#ffb3b3", "USER_BLOCKED": "#ffb3b3", "LIKELY_MALICIOUS": "#ffc9c9",
              "SUSPICIOUS": "#ffe7a8", "TEST_FILE": "#d9ecff", "POSSIBLE_FALSE_POSITIVE": "#cdeefd",
              "INCONCLUSIVE": "#fff3cc", "ERROR": "#e8d4f5", "SKIPPED": "#e8d4f5", "NOT_SCANNED": "#eeeeee",
              "NO_THREATS_DETECTED": "#ffffff", "LIKELY_LEGITIMATE": "#dff5df", "ALLOWED_BY_USER": "#e7f7e7",
              "QUARANTINED": "#dddddd"}
PLAIN = {
    "CONFIRMED_MALWARE": "Confirmed by a validated high-confidence rule. Quarantine recommended.",
    "USER_BLOCKED": "On YOUR blocklist (your decision, not an independent detection).",
    "LIKELY_MALICIOUS": "Strong evidence from at least two independent kinds of checks.",
    "SUSPICIOUS": "Concerning evidence; review before trusting this file.",
    "TEST_FILE": "The EICAR antivirus test file. Harmless; used to check that scanners work.",
    "POSSIBLE_FALSE_POSITIVE": "Signed by a trusted publisher, with only weak evidence against it. Probably fine; review.",
    "INCONCLUSIVE": "A small amount of evidence, or a damaged file; not enough to decide.",
    "NO_THREATS_DETECTED": "Nothing found. This is NOT proof the file is safe.",
    "LIKELY_LEGITIMATE": "Nothing found, and it's validly signed by a trusted publisher.",
    "ALLOWED_BY_USER": "You marked this exact file as safe, and no new evidence has appeared since.",
    "SKIPPED": "This file wasn't analysed.", "ERROR": "The scan failed for this file.",
    "NOT_SCANNED": "This entry couldn't be scanned (see details).",
}


@dataclass
class Record:
    """One row: a scan result or a 'not scanned' note. Survives filtering and replacement."""
    where: str
    verdict: object = None            # sentinel.scanner.Verdict
    note: str = ""
    target: str = ""
    always_show: bool = False         # e.g. the result of a single-file scan
    quarantined: bool = False
    extra: dict = field(default_factory=dict)   # "ai", "cloud"

    @property
    def status(self) -> str:
        if self.quarantined:
            return "QUARANTINED"
        return self.verdict.verdict if self.verdict is not None else "NOT_SCANNED"

    def visible(self, show_clean: bool) -> bool:
        return self.always_show or show_clean or self.status not in CLEAN_LOOKING


class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        root.title("Sentinel | static malware scanner"); root.geometry("1150x760"); root.minsize(900, 560)
        self.records: list[Record] = []
        self.row_of: dict[str, Record] = {}            # tree iid -> record
        self.q: queue.Queue = queue.Queue()
        self.busy = False
        self.cancel = threading.Event()
        self.scanner: Scanner | None = None
        self.contexts: dict[str, list] = {}
        self.sweep_coverage: dict[str, str] = {}
        self.scan_status = "no scan yet"
        self.scan_kind = ""

        top = ttk.Frame(root, padding=(14, 10)); top.pack(fill="x")
        ttk.Label(top, text="Sentinel", font=("Segoe UI", 22, "bold")).pack(side="left")
        ttk.Label(top, text="   Read-only scanner. Files are never run. Keep Microsoft Defender on.").pack(side="left")

        bar = ttk.Frame(root, padding=(14, 0)); bar.pack(fill="x")
        self.scan_buttons = []
        for text, cmd in (("Scan file", self.scan_file), ("Scan folder", self.scan_folder),
                          ("Quick scan", self.quick_scan)):
            b = ttk.Button(bar, text=text, command=cmd); b.pack(side="left", padx=(0, 6)); self.scan_buttons.append(b)
        self.stop_btn = ttk.Button(bar, text="Stop", command=self.cancel.set, state="disabled")
        self.stop_btn.pack(side="left", padx=(0, 18))
        ttk.Button(bar, text="Quarantine manager", command=self.quarantine_manager).pack(side="right")
        ttk.Button(bar, text="Allowlist", command=self.allowlist_manager).pack(side="right", padx=(0, 6))

        cfg = ttk.Frame(root, padding=(14, 8)); cfg.pack(fill="x")
        ttk.Label(cfg, text="AI model (Ollama):").pack(side="left")
        self.model = ttk.Entry(cfg, width=18); self.model.insert(0, os.environ.get("SENTINEL_LLM_MODEL", llm.DEFAULT_MODEL))
        self.model.pack(side="left", padx=(4, 6))
        self.think = tk.BooleanVar(value=False)
        ttk.Checkbutton(cfg, text="Deep reasoning (slower)", variable=self.think).pack(side="left", padx=(0, 16))
        ttk.Label(cfg, text="VirusTotal API key (optional, not saved):").pack(side="left")
        self.vtkey = ttk.Entry(cfg, width=22, show="*"); self.vtkey.pack(side="left", padx=4)
        if os.environ.get("VT_API_KEY"):
            self.vtkey.insert(0, os.environ["VT_API_KEY"])
        self.show_clean = tk.BooleanVar(value=False)
        ttk.Checkbutton(cfg, text="show clean files", variable=self.show_clean, command=self.rebuild).pack(side="right")

        self.status = tk.StringVar(value="Ready.")
        ttk.Label(root, textvariable=self.status, padding=(14, 0)).pack(fill="x")
        self.engines = tk.StringVar(value="")
        ttk.Label(root, textvariable=self.engines, padding=(14, 0), foreground="#555555").pack(fill="x")
        self.progress = ttk.Progressbar(root, mode="indeterminate"); self.progress.pack(fill="x", padx=14, pady=4)

        pane = ttk.PanedWindow(root, orient="vertical"); pane.pack(fill="both", expand=True, padx=14, pady=(0, 6))
        tf = ttk.Frame(pane); pane.add(tf, weight=3)
        cols = (("verdict", 190, "Verdict"), ("strength", 85, "Evidence"), ("coverage", 85, "Scan"),
                ("where", 200, "Found in"), ("path", 560, "File"))
        self.tree = ttk.Treeview(tf, columns=[c[0] for c in cols], show="headings", selectmode="browse")
        for col, w, txt in cols:
            self.tree.heading(col, text=txt); self.tree.column(col, width=w, stretch=(col == "path"))
        for v, c in TAG_COLORS.items():
            self.tree.tag_configure(v, background=c)
        sb = ttk.Scrollbar(tf, command=self.tree.yview); self.tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y"); self.tree.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", lambda e: self.show_detail())

        df = ttk.Frame(pane); pane.add(df, weight=2)
        acts = ttk.Frame(df); acts.pack(fill="x", pady=(4, 4))
        self.act_buttons = {}
        for key, text, cmd in (("ai", "Explain with AI", self.explain), ("vt", "VirusTotal lookup", self.vt_lookup),
                               ("allow", "Mark as false positive", self.mark_fp),
                               ("quar", "Quarantine", self.do_quarantine), ("save", "Save report", self.save_report)):
            b = ttk.Button(acts, text=text, command=cmd, state="disabled"); b.pack(side="left", padx=(0, 6))
            self.act_buttons[key] = b
        dwrap = ttk.Frame(df); dwrap.pack(fill="both", expand=True)
        self.detail = tk.Text(dwrap, wrap="word", font=("Consolas", 10), height=12, state="disabled")
        dsb = ttk.Scrollbar(dwrap, command=self.detail.yview); self.detail.configure(yscrollcommand=dsb.set)
        dsb.pack(side="right", fill="y"); self.detail.pack(side="left", fill="both", expand=True)
        self.root.after(100, self.poll)
        self.refresh_engines()

    # ------------------------------------------------------------ plumbing
    def get_scanner(self) -> Scanner:
        if self.scanner is None:
            self.scanner = Scanner(HOME, quiet_rules=True)
        return self.scanner

    def refresh_engines(self):
        try:
            h = self.get_scanner().engine_health()
            self.engines.set("Engines: " + " | ".join(f"{k}: {v.split(':')[0].split('(')[0].strip()}"
                                                       for k, v in h.items()))
        except Exception as e:                      # never block the window on this
            self.engines.set(f"Engines: couldn't load ({type(e).__name__})")

    def run_bg(self, label, fn, scan: str = "", done_msg: str = "Done."):
        """Scans report their own status (scan_status). Other tasks (AI, VirusTotal, quarantine)
        report into the status bar only and never touch the scan's completeness (#12)."""
        if self.busy:
            return
        self.busy = True; self.cancel.clear(); self.status.set(label)
        if scan:
            self.scan_kind, self.scan_status = scan, "running"
        self.progress.start(12); self.stop_btn.configure(state="normal" if scan else "disabled")
        self.update_buttons()

        def worker():
            try:
                fn()
                if scan:
                    self.q.put(("done", "canceled" if self.cancel.is_set() else "completed"))
                else:
                    self.q.put(("task_done", done_msg))
            except Exception as e:
                if scan:
                    self.q.put(("done", f"failed: {type(e).__name__}: {e}"))
                else:
                    self.q.put(("task_done", f"{label.rstrip('.')} failed: {type(e).__name__}: {str(e)[:120]}"))
        threading.Thread(target=worker, daemon=True).start()

    def poll(self):
        try:
            while True:
                kind, payload = self.q.get_nowait()
                if kind == "record":
                    self.add_record(payload)
                elif kind == "status":
                    self.status.set(payload)
                elif kind == "refresh":
                    self.show_detail()
                elif kind == "error":
                    messagebox.showerror(*payload)
                elif kind == "quarantined":
                    payload.quarantined = True
                    self.rebuild(keep=payload)
                    self.status.set("Quarantined. Restore it from the Quarantine manager if needed.")
                elif kind == "replace":
                    rec, new = payload
                    rec.verdict = new
                    self.rebuild(keep=rec)
                elif kind == "task_done":
                    self.busy = False; self.progress.stop(); self.stop_btn.configure(state="disabled")
                    if payload:
                        self.status.set(payload)
                    self.update_buttons()
                elif kind == "done":
                    self.busy = False; self.progress.stop(); self.stop_btn.configure(state="disabled")
                    if payload is not None:
                        self.scan_status = payload
                        prefix = {"completed": "Finished.", "canceled": "Canceled: PARTIAL results shown."}.get(
                            payload, f"Scan {payload}.")
                        self.status.set(prefix + "  " + self.summary())
                    self.update_buttons()
        except queue.Empty:
            pass
        self.root.after(100, self.poll)

    def update_buttons(self):
        for b in self.scan_buttons:
            b.configure(state="disabled" if self.busy else "normal")
        self.show_detail()

    def summary(self):
        counts = {}
        for r in self.records:
            counts[r.status] = counts.get(r.status, 0) + 1
        order = SEVERITY + ["NOT_SCANNED", "QUARANTINED"]
        return " | ".join(f"{k.replace('_', ' ').title()}: {counts[k]}" for k in order if k in counts)

    # ------------------------------------------------------------ table
    def _row_values(self, r: Record):
        v = r.verdict
        return (r.status.replace("_", " "), v.strength if v else "", v.completeness if v else "",
                r.where, v.path if v else r.target)

    def add_record(self, r: Record):
        self.records.append(r)
        if r.visible(self.show_clean.get()):
            iid = self.tree.insert("", "end", values=self._row_values(r), tags=(r.status,))
            self.row_of[iid] = r
            if (r.always_show or r.status in FLAGGED) and not self.tree.selection():
                self.tree.selection_set(iid)

    def rebuild(self, keep: Record | None = None):
        """Rebuild the table from the records (filter toggles, replacements)."""
        sel = self.selected_record()
        keep = keep or sel
        self.tree.delete(*self.tree.get_children()); self.row_of.clear()
        show = self.show_clean.get()
        for r in self.records:
            if r.visible(show) or r is keep:
                iid = self.tree.insert("", "end", values=self._row_values(r), tags=(r.status,))
                self.row_of[iid] = r
                if r is keep:
                    self.tree.selection_set(iid)
        self.show_detail()

    def clear(self):
        self.records.clear(); self.row_of.clear(); self.contexts = {}; self.sweep_coverage = {}
        self.tree.delete(*self.tree.get_children()); self.set_detail("")

    # ------------------------------------------------------------ scans
    def scan_file(self):
        p = filedialog.askopenfilename()
        if p:
            self.clear()
            self.run_bg("Scanning file...", lambda: self.q.put(("record", Record(
                "chosen file", self.get_scanner().scan_path(pathlib.Path(p), verify_signature=True),
                always_show=True))), scan="file")

    def scan_folder(self):
        d = filedialog.askdirectory()
        if not d:
            return
        self.clear()
        exe_only = messagebox.askyesno("Scan folder", "Only scan executables and scripts? (Much faster.)\n\n"
                                       "Choose No to scan every file.")

        def job():
            s = self.get_scanner()
            for n, f in enumerate(_iter_files([d], exe_only), 1):
                if self.cancel.is_set():
                    return
                if n % 20 == 0:
                    self.q.put(("status", f"Scanning... {n} files"))
                self.q.put(("record", Record("folder", s.scan_path(f))))
        self.run_bg("Scanning folder...", job, scan="folder")

    def quick_scan(self):
        self.clear()

        def job():
            from .sweep import sweep, context_for
            s = self.get_scanner()
            self.q.put(("status", "Checking running programs and auto-start entries..."))

            def on_entry(e):
                if e.verdict is not None:
                    self.contexts[e.verdict.path] = context_for(e)
                    self.q.put(("record", Record(e.label[:80], e.verdict)))
                else:
                    self.q.put(("record", Record(e.label[:80], None, e.note, str(e.target.path or e.target.text))))
            rep = sweep(s, log=lambda m: self.q.put(("status", m.strip())), on_entry=on_entry, cancel=self.cancel)
            self.sweep_coverage = rep.collectors
            if rep.canceled:
                return
            up = pathlib.Path(os.environ.get("USERPROFILE", pathlib.Path.home()))
            for d in (up / "Downloads", up / "Desktop", pathlib.Path(os.environ.get("TEMP", "/tmp"))):
                if d.is_dir():
                    self.q.put(("status", f"Scanning {d}..."))
                    for f in _iter_files([d], exe_only=True):
                        if self.cancel.is_set():
                            return
                        self.q.put(("record", Record(d.name, s.scan_path(f))))
        self.run_bg("Quick scan...", job, scan="quick")

    def context_for(self, v):
        return self.contexts.get(v.path)

    # ------------------------------------------------------------ detail + actions
    def selected_record(self) -> Record | None:
        sel = self.tree.selection()
        return self.row_of.get(sel[0]) if sel else None

    def selected(self):
        r = self.selected_record()
        return r.verdict if r else None

    def set_detail(self, text):
        self.detail.configure(state="normal"); self.detail.delete("1.0", "end")
        self.detail.insert("end", text); self.detail.configure(state="disabled")

    def show_detail(self):
        r = self.selected_record()
        v = r.verdict if r else None
        usable = v is not None and bool(v.sha256) and not r.quarantined and not self.busy
        for k, b in self.act_buttons.items():
            ok = usable and (k != "quar" or v.verdict in QUARANTINABLE)
            if k == "save":
                ok = bool(self.records) and not self.busy
            b.configure(state="normal" if ok else "disabled")
        if r is None:
            self.set_detail(""); return
        if v is None:
            self.set_detail(f"NOT SCANNED\n\nFound in: {r.where}\nTarget: {r.target}\n\n{r.note}"); return
        lines = [f"{r.status.replace('_', ' ')}: {PLAIN.get(r.status, '')}",
                 f"Evidence strength: {v.strength}   Potential severity if real: {v.severity}"
                 + (" (some findings of unknown type)" if v.severity_uncertain else "") + "   "
                 f"Scan coverage: {v.completeness}",
                 f"File:    {v.path}", f"SHA-256: {v.sha256}",
                 f"Score {v.score}; independent kinds of evidence: {', '.join(v.layers) or 'none'}"
                 + (f"   ML score: {v.ml_score}" if v.ml_score is not None else ""), "", "Evidence:"]
        lines += [f"  - {x}" for x in v.reasons] or ["  (none)"]
        if v.coverage:
            lines += ["", "Coverage:"] + [f"  {k}: {s}" for k, s in v.coverage.items()]
        if "cloud" in r.extra:
            lines += ["", "VirusTotal:", "  " + json.dumps(r.extra["cloud"])]
        if v.allowlist:
            lines += ["", "Allowlist: " + ("applied: " if v.allowlist.get("applied") else "NOT applied: ")
                      + v.allowlist.get("reason", "")]
        if "ai" in r.extra:
            lines += ["", llm.format_explanation(r.extra["ai"], indent="  ", gui=True, verdict=v),
                      "  (AI output is advisory and can be wrong. It never changes the verdict.)"]
        self.set_detail("\n".join(lines))

    def explain(self):
        r = self.selected_record()
        if not r or not r.verdict:
            return
        model = self.model.get().strip() or llm.DEFAULT_MODEL
        think = self.think.get()

        def job():
            self.q.put(("status", f"Asking {model}... (first run loads the model, can take a minute)"))
            r.extra["ai"] = llm.explain(r.verdict, model=model, think=think)
            self.q.put(("refresh", None))
        self.run_bg("Requesting AI explanation...", job, done_msg="AI explanation ready (advisory only).")

    def vt_lookup(self):
        r = self.selected_record()
        key = self.vtkey.get().strip()
        if not r or not r.verdict:
            return
        if not key:
            messagebox.showinfo("VirusTotal", "Enter a VirusTotal API key first (free account at virustotal.com)."); return
        if not messagebox.askyesno("VirusTotal lookup", "Send this file's SHA-256 hash to VirusTotal?\n\n"
                                   "The file itself and its path are NOT sent, but the hash can identify a known file."):
            return
        v = r.verdict

        def job():
            try:
                verify_identity(v)          # the answer must describe the file as it is now (#2)
            except StaleVerdict as e:
                self.q.put(("error", ("File changed", str(e)))); return
            res = cloud.lookup(v.sha256, key)
            r.extra["cloud"] = res
            # Re-score with EVERY outcome (detections, none, not found, error) so the result's coverage
            # says what happened; keep the original context and signature policy (#12)
            nv = self.get_scanner().scan_path(pathlib.Path(v.path), cloud=res, context=self.context_for(v),
                                              verify_signature=True if v.trust != "unchecked" else None)
            if nv.sha256 != v.sha256:
                self.q.put(("error", ("File changed", "The file changed during the lookup; scan it again.")))
                return
            self.q.put(("replace", (r, nv)))
            self.q.put(("refresh", None))
        self.run_bg("Looking up hash on VirusTotal...", job, done_msg="VirusTotal lookup finished.")

    def mark_fp(self):
        v = self.selected()
        if not v or not messagebox.askyesno(
                "Mark as false positive",
                f"Add this exact file to your allowlist?\n\n{v.path}\n\nOnly do this if you're sure it's "
                "legitimate. Exactly the evidence it has now will be accepted; if any finding is new or gets "
                "stronger later it will be flagged again. Only weak or moderate results can be allowlisted; "
                "strong and confirmed evidence is never hidden. You can undo this in 'Allowlist'."):
            return
        try:
            verify_identity(v)              # allow exactly what was scanned (#2)
            allowlist.add(HOME, v)
        except (StaleVerdict, ValueError) as e:
            messagebox.showerror("Not allowlisted", str(e)); return
        self.scanner = None
        self.status.set("Added to allowlist. Re-scan to see the updated verdict.")

    def do_quarantine(self):
        r = self.selected_record()
        if not r or not r.verdict or not messagebox.askyesno(
                "Quarantine", f"Move this file into quarantine?\n\n{r.verdict.path}\n\n"
                              "It can be restored later from the Quarantine manager."):
            return

        def job():                          # in the background so large files don't freeze the window
            try:
                quarantine(pathlib.Path(r.verdict.path), r.verdict, HOME / "quarantine")
                self.q.put(("quarantined", r))
            except (QuarantineError, StaleVerdict) as e:
                self.q.put(("error", ("Not quarantined", str(e))))
        self.run_bg("Quarantining...", job, done_msg="")

    def report(self) -> dict:
        rows = []
        for r in self.records:
            d = {"where": r.where, "status": r.status}
            if r.verdict is not None:
                d.update(r.verdict.to_dict())
            else:
                d.update({"note": r.note, "target": r.target})
            if "ai" in r.extra:
                d["ai"] = asdict(r.extra["ai"])
            if "cloud" in r.extra:
                d["virustotal"] = r.extra["cloud"]
            rows.append(d)
        return {"generated": dt.datetime.now().isoformat(timespec="seconds"), "scan": self.scan_kind,
                "scan_status": self.scan_status, "engines": self.get_scanner().engine_health(),
                "sweep_coverage": self.sweep_coverage, "results": rows,
                "note": "No threats detected is not proof of safety."}

    def save_report(self):
        p = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON report", "*.json")])
        if not p:
            return
        try:
            with open(p, "x", encoding="utf-8") as fh:   # never overwrite (from ThreatLens)
                json.dump(self.report(), fh, indent=2)
            self.status.set(f"Report saved: {p}")
        except FileExistsError:
            messagebox.showerror("Save failed", "That file already exists. Choose a new name.")
        except OSError as e:
            messagebox.showerror("Save failed", str(e))

    def quarantine_manager(self):
        win = tk.Toplevel(self.root); win.title("Quarantine manager"); win.geometry("980x400")
        prot = tk.StringVar()
        ttk.Label(win, textvariable=prot, foreground="#555").pack(anchor="w", padx=10, pady=(8, 0))
        tv = ttk.Treeview(win, columns=("when", "verdict", "status", "path"), show="headings")
        for c, w in (("when", 150), ("verdict", 180), ("status", 160), ("path", 460)):
            tv.heading(c, text=c.title()); tv.column(c, width=w)
        tv.pack(fill="both", expand=True, padx=10, pady=10)

        def refresh():
            tv.delete(*tv.get_children())
            q = HOME / "quarantine"
            try:
                prot.set("Quarantine folder: " + (storage_protection(q) if q.exists() else "not created yet")
                         + ".  Stored copies are scrambled so they can't run (not encrypted).")
                items = list_items(q)
            except QuarantineError as e:
                prot.set(str(e)); items = []
            for it in items:
                label = it["verdict"] if not it.get("error") else f"{it['verdict']} ({it['error']})"
                status = it.get("status", "")
                if status == "needs_review":
                    status = "NEEDS REVIEW: " + it.get("note", "")[:80]
                tv.insert("", "end", iid=it["operation"],
                          values=(it["quarantined_at"], label, status, it["original_path"]))

        def do_restore():
            sel = tv.selection()
            if not sel or not messagebox.askyesno("Restore", "Restore this file to its original location?\n"
                                                  "Only do this if you're sure it's a false positive.", parent=win):
                return
            try:
                dest = restore(sel[0], HOME / "quarantine")
                messagebox.showinfo("Restored", f"Restored to {dest}", parent=win)
            except QuarantineError as e:
                messagebox.showerror("Restore failed", str(e), parent=win)
            refresh()
        ttk.Button(win, text="Restore selected", command=do_restore).pack(pady=(0, 10))
        refresh()

    def allowlist_manager(self):
        win = tk.Toplevel(self.root); win.title("Allowlist (files you marked as false positives)"); win.geometry("900x360")
        tv = ttk.Treeview(win, columns=("added", "name", "accepted"), show="headings")
        for c, w, t in (("added", 150, "Added"), ("name", 220, "File"), ("accepted", 480, "Evidence accepted then")):
            tv.heading(c, text=t); tv.column(c, width=w)
        tv.pack(fill="both", expand=True, padx=10, pady=10)

        def refresh():
            tv.delete(*tv.get_children())
            for e in allowlist.load(HOME).values():
                tv.insert("", "end", iid=e["sha256"], values=(
                    "older entry" if e.get("legacy") else (e.get("added") or "")[:16], e.get("name") or e["sha256"][:16],
                    (f"{e.get('strength_at_time', '?')}: " if not e.get("legacy") else "weak only: ")
                    + (", ".join(e.get("accepted_groups") or []) or "-")))

        def remove():
            sel = tv.selection()
            if sel and messagebox.askyesno("Remove", "Remove this file from the allowlist?", parent=win):
                allowlist.remove(HOME, sel[0]); self.scanner = None; refresh()
        ttk.Button(win, text="Remove selected", command=remove).pack(pady=(0, 10))
        refresh()


def main():
    root = tk.Tk()
    try:
        ttk.Style().theme_use("vista")
    except tk.TclError:
        pass
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
