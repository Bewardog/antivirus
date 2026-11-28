"""Sentinel desktop app (tkinter). Layout and safety ideas from ThreatLens.

Scan a file, a folder, or run a Quick Scan (running programs + auto-start
entries + Downloads/Desktop/Temp). Click a result to see the evidence, then:
explain it with the local AI, look up its hash on VirusTotal (asks first),
mark it as a false positive, quarantine it (asks first, can be restored), or
save a report. Nothing is ever executed or permanently deleted.
"""
from __future__ import annotations

import json
import os
import pathlib
import queue
import threading
import tkinter as tk
from dataclasses import asdict
from tkinter import ttk, filedialog, messagebox

from . import llm, cloud
from .cli import HOME, _iter_files
from . import allowlist
from .identity import StaleVerdict, verify as verify_identity
from .quarantine import quarantine, list_items, restore, QuarantineError
from .scanner import Scanner, SEVERITY, FLAGGED, QUARANTINABLE

TAG_COLORS = {"CONFIRMED_MALWARE": "#ffb3b3", "LIKELY_MALICIOUS": "#ffc9c9", "SUSPICIOUS": "#ffe7a8",
              "POSSIBLE_FALSE_POSITIVE": "#cdeefd", "INCONCLUSIVE": "#fff3cc", "ERROR": "#e8d4f5",
              "SKIPPED": "#e8d4f5", "NO_THREATS_DETECTED": "#ffffff", "LIKELY_LEGITIMATE": "#dff5df"}
PLAIN = {
    "CONFIRMED_MALWARE": "Known malware. Quarantine recommended.",
    "LIKELY_MALICIOUS": "Strong evidence of malicious behaviour from several independent checks.",
    "SUSPICIOUS": "Concerning evidence; review before trusting this file.",
    "POSSIBLE_FALSE_POSITIVE": "Trusted/signed file with weak evidence against it; probably fine, but review.",
    "INCONCLUSIVE": "A small amount of evidence; not enough to decide.",
    "NO_THREATS_DETECTED": "Nothing found. This is not proof the file is safe.",
    "LIKELY_LEGITIMATE": "Nothing found, and there's independent evidence it's legitimate.",
    "SKIPPED": "This file wasn't analysed.", "ERROR": "The scan failed for this file.",
}


class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        root.title("Sentinel | static malware scanner"); root.geometry("1100x720"); root.minsize(900, 560)
        self.results: dict[str, object] = {}   # tree item id -> Verdict
        self.extra: dict[str, dict] = {}        # sha -> {"ai":..., "cloud":...}
        self.q: queue.Queue = queue.Queue()
        self.busy = False
        self.cancel = threading.Event()
        self.scanner: Scanner | None = None
        self.notes: dict[str, str] = {}
        self.contexts: dict[str, list] = {}
        self.sweep_coverage: dict[str, str] = {}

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

        cfg = ttk.Frame(root, padding=(14, 8)); cfg.pack(fill="x")
        ttk.Label(cfg, text="AI model (Ollama):").pack(side="left")
        self.model = ttk.Entry(cfg, width=18); self.model.insert(0, os.environ.get("SENTINEL_LLM_MODEL", llm.DEFAULT_MODEL))
        self.model.pack(side="left", padx=(4, 6))
        self.think = tk.BooleanVar(value=False)
        ttk.Checkbutton(cfg, text="Deep reasoning (slower)", variable=self.think).pack(side="left", padx=(0, 16))
        ttk.Label(cfg, text="VirusTotal API key (optional, not saved):").pack(side="left")
        self.vtkey = ttk.Entry(cfg, width=30, show="*"); self.vtkey.pack(side="left", padx=4)
        if os.environ.get("VT_API_KEY"):
            self.vtkey.insert(0, os.environ["VT_API_KEY"])
        self.show_clean = tk.BooleanVar(value=False)
        ttk.Checkbutton(cfg, text="show clean files", variable=self.show_clean).pack(side="right")

        self.status = tk.StringVar(value="Ready.")
        ttk.Label(root, textvariable=self.status, padding=(14, 0)).pack(fill="x")
        self.progress = ttk.Progressbar(root, mode="indeterminate"); self.progress.pack(fill="x", padx=14, pady=4)

        pane = ttk.PanedWindow(root, orient="vertical"); pane.pack(fill="both", expand=True, padx=14, pady=(0, 6))
        tf = ttk.Frame(pane); pane.add(tf, weight=3)
        self.tree = ttk.Treeview(tf, columns=("verdict", "score", "where", "path"), show="headings", selectmode="browse")
        for col, w, txt in (("verdict", 190, "Verdict"), ("score", 55, "Score"), ("where", 170, "Found in"), ("path", 600, "File")):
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
        self.detail = tk.Text(df, wrap="word", font=("Consolas", 10), height=12, state="disabled")
        self.detail.pack(fill="both", expand=True)
        self.root.after(100, self.poll)

    # ------------------------------------------------------------ plumbing
    def get_scanner(self) -> Scanner:
        if self.scanner is None:
            self.scanner = Scanner(HOME, quiet_rules=True)
        return self.scanner

    def run_bg(self, label, fn):
        if self.busy:
            return
        self.busy = True; self.cancel.clear(); self.status.set(label)
        self.progress.start(12); self.stop_btn.configure(state="normal")
        for b in self.scan_buttons:
            b.configure(state="disabled")

        def worker():
            try:
                fn()
                self.q.put(("done", "Finished."))
            except Exception as e:
                self.q.put(("done", f"Failed: {type(e).__name__}: {e}"))
        threading.Thread(target=worker, daemon=True).start()

    def poll(self):
        try:
            while True:
                kind, payload = self.q.get_nowait()
                if kind == "result":
                    self.add_result(*payload)
                elif kind == "status":
                    self.status.set(payload)
                elif kind == "refresh":
                    self.show_detail()
                elif kind == "note":
                    where, note, what = payload
                    iid = self.tree.insert("", "end", values=("NOT SCANNED", "", where, what), tags=("INCONCLUSIVE",))
                    self.notes[iid] = note
                elif kind == "error":
                    messagebox.showerror(*payload)
                elif kind == "quarantined":
                    if payload and self.tree.exists(payload):
                        vals = self.tree.item(payload)["values"]
                        self.tree.item(payload, values=("QUARANTINED", *vals[1:]))
                    self.status.set("Quarantined. Restore it from the Quarantine manager if needed.")
                elif kind == "replace":
                    old, new = payload
                    for iid, cur in list(self.results.items()):
                        if cur is old and self.tree.exists(iid):
                            self.results[iid] = new
                            where = self.tree.item(iid)["values"][2]
                            self.tree.item(iid, values=(new.verdict.replace("_", " "), new.score, where, new.path),
                                           tags=(new.verdict,))
                elif kind == "done":
                    self.busy = False; self.progress.stop(); self.stop_btn.configure(state="disabled")
                    for b in self.scan_buttons:
                        b.configure(state="normal")
                    self.status.set(payload + "  " + self.summary())
        except queue.Empty:
            pass
        self.root.after(100, self.poll)

    def summary(self):
        counts = {}
        for v in self.results.values():
            counts[v.verdict] = counts.get(v.verdict, 0) + 1
        return " | ".join(f"{k.replace('_', ' ').title()}: {counts[k]}" for k in SEVERITY if k in counts)

    def add_result(self, v, where):
        if v.verdict in ("NO_THREATS_DETECTED", "LIKELY_LEGITIMATE") and not self.show_clean.get():
            self.results[f"hidden{len(self.results)}"] = v
            return
        iid = self.tree.insert("", "end", values=(v.verdict.replace("_", " "), v.score, where, v.path), tags=(v.verdict,))
        self.results[iid] = v
        if v.verdict in FLAGGED and len(self.tree.selection()) == 0:
            self.tree.selection_set(iid)

    def clear(self):
        self.tree.delete(*self.tree.get_children()); self.results.clear(); self.set_detail("")

    # ------------------------------------------------------------ scans
    def scan_file(self):
        p = filedialog.askopenfilename()
        if p:
            self.clear()
            self.run_bg("Scanning file...", lambda: self.q.put(("result", (self.get_scanner().scan_path(pathlib.Path(p)), "chosen file"))))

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
                    self.q.put(("status", "Stopped.")); return
                if n % 20 == 0:
                    self.q.put(("status", f"Scanning... {n} files"))
                self.q.put(("result", (s.scan_path(f), "folder")))
        self.run_bg("Scanning folder...", job)

    def quick_scan(self):
        self.clear()
        self.contexts = {}

        def job():
            from .sweep import sweep, context_for
            s = self.get_scanner()
            self.q.put(("status", "Checking running programs and auto-start entries..."))

            def on_entry(e):
                if e.verdict is not None:
                    self.contexts[e.verdict.path] = context_for(e)
                    self.q.put(("result", (e.verdict, e.label[:60])))
                else:
                    self.q.put(("note", (e.label[:60], e.note, str(e.target.path or e.target.text))))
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
                        self.q.put(("result", (s.scan_path(f), d.name)))
        self.run_bg("Quick scan...", job)

    def context_for(self, v):
        return getattr(self, "contexts", {}).get(v.path)

    # ------------------------------------------------------------ detail + actions
    def selected(self):
        sel = self.tree.selection()
        return self.results.get(sel[0]) if sel else None

    def set_detail(self, text):
        self.detail.configure(state="normal"); self.detail.delete("1.0", "end")
        self.detail.insert("end", text); self.detail.configure(state="disabled")

    def show_detail(self):
        sel = self.tree.selection()
        if sel and sel[0] in self.notes:
            for b in self.act_buttons.values():
                b.configure(state="disabled")
            self.set_detail("NOT SCANNED\n\n" + self.notes[sel[0]]); return
        v = self.selected()
        for k, b in self.act_buttons.items():
            ok = v is not None and bool(v.sha256)
            if k == "quar":
                ok = ok and v.verdict in QUARANTINABLE
            b.configure(state="normal" if ok else "disabled")
        if v is None:
            self.set_detail(""); return
        lines = [f"{v.verdict.replace('_', ' ')}: {PLAIN.get(v.verdict, '')}", f"File:   {v.path}",
                 f"SHA-256: {v.sha256}", f"Score {v.score} from layers: {', '.join(v.layers) or 'none'}"
                 + (f"   ML score: {v.ml_score}" if v.ml_score is not None else ""), "", "Evidence:"]
        lines += [f"  - {r}" for r in v.reasons] or ["  (none)"]
        ex = self.extra.get(v.sha256, {})
        if "cloud" in ex:
            lines += ["", "VirusTotal:", "  " + json.dumps(ex["cloud"])]
        if "ai" in ex:
            lines += ["", llm.format_explanation(ex["ai"], indent="  ", gui=True),
                      "  (AI output is advisory and can be wrong. It never changes the verdict.)"]
        self.set_detail("\n".join(lines))

    def explain(self):
        v = self.selected()
        if not v:
            return
        model = self.model.get().strip() or llm.DEFAULT_MODEL
        think = self.think.get()

        def job():
            self.q.put(("status", f"Asking {model}... (first run loads the model, can take a minute)"))
            self.extra.setdefault(v.sha256, {})["ai"] = llm.explain(v, model=model, think=think)
            self.q.put(("refresh", None))
        self.run_bg("Requesting AI explanation...", job)

    def vt_lookup(self):
        v = self.selected()
        key = self.vtkey.get().strip()
        if not v:
            return
        if not key:
            messagebox.showinfo("VirusTotal", "Enter a VirusTotal API key first (free account at virustotal.com)."); return
        if not messagebox.askyesno("VirusTotal lookup", "Send this file's SHA-256 hash to VirusTotal?\n\n"
                                   "The file itself and its path are NOT sent, but the hash can identify a known file."):
            return

        def job():
            try:
                verify_identity(v)          # the answer must describe the file as it is now (#2)
            except StaleVerdict as e:
                self.q.put(("error", ("File changed", str(e)))); return
            res = cloud.lookup(v.sha256, key)
            self.extra.setdefault(v.sha256, {})["cloud"] = res
            if "malicious" in res:  # re-score; the scanner ignores it if the bytes no longer match
                nv = self.get_scanner().scan_path(pathlib.Path(v.path), cloud=res,
                                                  context=self.context_for(v))
                self.extra[nv.sha256] = self.extra[v.sha256]
                self.q.put(("replace", (v, nv)))
            self.q.put(("refresh", None))
        self.run_bg("Looking up hash on VirusTotal...", job)

    def mark_fp(self):
        v = self.selected()
        if not v or not messagebox.askyesno(
                "Mark as false positive",
                f"Add this exact file to your allowlist?\n\n{v.path}\n\nOnly do this if you're sure it's "
                "legitimate. The evidence it has now will be accepted; if NEW evidence appears later it will "
                "be flagged again. Confirmed malware is never suppressed. You can undo this any time."):
            return
        try:
            verify_identity(v)              # allow exactly what was scanned (#2)
            allowlist.add(HOME, v)
        except (StaleVerdict, ValueError) as e:
            messagebox.showerror("Not allowlisted", str(e)); return
        self.scanner = None
        self.status.set("Added to allowlist. Re-scan to see the updated verdict.")

    def do_quarantine(self):
        v = self.selected()
        if not v or not messagebox.askyesno("Quarantine", f"Move this file into quarantine?\n\n{v.path}\n\n"
                                            "It can be restored later from the Quarantine manager."):
            return
        sel = self.tree.selection()

        def job():                          # in the background so large files don't freeze the window
            try:
                quarantine(pathlib.Path(v.path), v, HOME / "quarantine")
                self.q.put(("quarantined", sel[0] if sel else None))
            except (QuarantineError, StaleVerdict) as e:
                self.q.put(("error", ("Not quarantined", str(e))))
        self.run_bg("Quarantining...", job)

    def save_report(self):
        p = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON report", "*.json")])
        if not p:
            return
        report = []
        for v in self.results.values():
            d = v.to_dict(); ex = self.extra.get(v.sha256, {})
            if "ai" in ex:
                d["ai"] = asdict(ex["ai"])
            if "cloud" in ex:
                d["virustotal"] = ex["cloud"]
            report.append(d)
        try:
            with open(p, "x", encoding="utf-8") as fh:   # never overwrite (from ThreatLens)
                json.dump(report, fh, indent=2)
            self.status.set(f"Report saved: {p}")
        except FileExistsError:
            messagebox.showerror("Save failed", "That file already exists. Choose a new name.")
        except OSError as e:
            messagebox.showerror("Save failed", str(e))

    def quarantine_manager(self):
        win = tk.Toplevel(self.root); win.title("Quarantine manager"); win.geometry("900x380")
        tv = ttk.Treeview(win, columns=("when", "verdict", "path"), show="headings")
        for c, w in (("when", 150), ("verdict", 160), ("path", 560)):
            tv.heading(c, text=c.title()); tv.column(c, width=w)
        tv.pack(fill="both", expand=True, padx=10, pady=10)

        def refresh():
            tv.delete(*tv.get_children())
            for it in list_items(HOME / "quarantine"):
                label = it["verdict"] if not it.get("error") else f"{it['verdict']} ({it['error']})"
                tv.insert("", "end", iid=it["operation"], values=(it["quarantined_at"], label, it["original_path"]))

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
