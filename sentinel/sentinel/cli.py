"""Sentinel command line.

  sentinel gui                                   desktop app
  sentinel scan PATH...  [--explain] [--cloud] [--quarantine] [--exe-only] [--json] [-v]
  sentinel sweep         [--explain]             running processes + everything set to auto-start
  sentinel quick         [--explain]             sweep + Downloads, Desktop, Temp
  sentinel explain FILE  [--cloud]               verdict + plain-English AI explanation
  sentinel allow FILE / unallow FILE|SHA256      record / undo a false positive (exact file, evidence recorded)
  sentinel allowlist                             list allowlisted files
  sentinel block FILE                            put a file's exact hash on your blocklist
  sentinel quarantine list | restore SHA256
  sentinel rules [validate FILE --max medium]    show rule files and their status / validate one
  sentinel extract --benign DIR --malicious DIR -o data.npz [--times first_seen.csv]
  sentinel train data.npz... [--split time|random]
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import os
import pathlib
import sys
from dataclasses import asdict

import numpy as np

from . import features
from .scanner import Scanner, SEVERITY, FLAGGED, QUARANTINABLE, MAX_SIZE

HOME = pathlib.Path(os.environ.get("SENTINEL_HOME", pathlib.Path.home() / ".sentinel"))
COLORS = {"CONFIRMED_MALWARE": "\033[91m", "USER_BLOCKED": "\033[91m", "LIKELY_MALICIOUS": "\033[91m",
          "SUSPICIOUS": "\033[93m", "TEST_FILE": "\033[96m", "POSSIBLE_FALSE_POSITIVE": "\033[96m",
          "INCONCLUSIVE": "\033[93m", "ERROR": "\033[95m", "SKIPPED": "\033[95m",
          "NO_THREATS_DETECTED": "\033[92m", "LIKELY_LEGITIMATE": "\033[92m", "ALLOWED_BY_USER": "\033[92m"}
SCRIPT_EXT = {".ps1", ".bat", ".cmd", ".vbs", ".js", ".jse", ".hta", ".wsf", ".com", ".scr"}


def _iter_files(paths, exe_only=False):
    for p in map(pathlib.Path, paths):
        files = (q for q in p.rglob("*") if q.is_file()) if p.is_dir() else ([p] if p.is_file() else [])
        for f in files:
            if exe_only and not _looks_executable(f):
                continue
            yield f


def _looks_executable(f: pathlib.Path) -> bool:
    if f.suffix.lower() in SCRIPT_EXT:
        return True
    try:
        with f.open("rb") as fh:
            return fh.read(2) == b"MZ"
    except OSError:
        return False


def _print_verdict(v, extra=""):
    tty = sys.stdout.isatty()
    c = COLORS.get(v.verdict, "") if tty else ""
    r = "\033[0m" if c else ""
    ml = f" ml={v.ml_score}" if v.ml_score is not None else ""
    print(f"{c}{v.verdict:<24}{r} {v.path}{extra}  (score={v.score}{ml})")
    if v.verdict not in ("SKIPPED", "ERROR"):
        sev = v.severity + (" (some findings of unknown type)" if getattr(v, "severity_uncertain", False) else "")
        print(f"{'':25}  evidence: {v.strength} | potential severity: {sev} | scan: {v.completeness}"
              + (f" | independent kinds: {', '.join(v.layers)}" if v.layers else ""))
    for reason in v.reasons:
        print(f"{'':25}- {reason}")


def _explain(v, model, think=False):
    from .llm import explain, format_explanation
    print(format_explanation(explain(v, model=model, think=think), indent=" " * 25, verdict=v))


def _cloud(v, a):
    if not getattr(a, "cloud", False) or not v.sha256:
        return None
    from .cloud import lookup
    return lookup(v.sha256)


def _maybe_quarantine(v, a):
    if not a.quarantine or v.verdict not in QUARANTINABLE:
        return
    from .quarantine import quarantine, QuarantineError
    from .identity import StaleVerdict
    if not a.yes:
        ans = input(f"{'':25}Quarantine this file? [y/N] ").strip().lower()
        if ans != "y":
            return
    try:
        q = quarantine(pathlib.Path(v.path), v, HOME / "quarantine", force=a.force)
        print(f"{'':25}-> quarantined (operation {q.name}); undo with: sentinel quarantine restore {q.name}")
    except (QuarantineError, StaleVerdict) as e:
        print(f"{'':25}-> not quarantined: {e}")


def _summary(counts):
    order = [k for k in SEVERITY if k in counts]
    print("summary: " + (", ".join(f"{k}={counts[k]}" for k in order) or "no files"))


def _scanner(a):
    s = Scanner(HOME, pathlib.Path(a.model_dir) if a.model_dir else None)
    if s.model is None:
        msg = s.model_problem or "no trained ML model yet"
        print(f"[note] {msg}: using rules + heuristics only (reduced coverage)", file=sys.stderr)
    return s


# ---------------------------------------------------------------- commands
def cmd_scan(a):
    s = _scanner(a)
    if a.cloud:
        print("[note] --cloud: SHA-256 hashes of FLAGGED files are sent to VirusTotal", file=sys.stderr)
    counts, results, partial = {}, [], 0
    for f in _iter_files(a.paths, a.exe_only):
        v = s.scan_path(f)
        if a.cloud and v.verdict in FLAGGED:
            c = _cloud(v, a)
            if c:      # every outcome (detections, none, not found, error) is recorded in coverage (#12)
                v = s.scan_path(f, cloud=c, verify_signature=True if v.trust != "unchecked" else None)
        counts[v.verdict] = counts.get(v.verdict, 0) + 1
        partial += v.completeness != "complete"
        if a.json:
            results.append(v.to_dict()); continue
        if v.verdict not in ("NO_THREATS_DETECTED", "LIKELY_LEGITIMATE") or a.verbose:
            _print_verdict(v)
            if a.explain and v.verdict in FLAGGED:
                _explain(v, a.llm_model, a.think)
            _maybe_quarantine(v, a)
    if a.json:
        print(json.dumps({"engines": s.engine_health(), "results": results}, indent=2))
    else:
        _summary(counts)
        if partial:
            print(f"{partial} file(s) were analysed with reduced coverage (an engine below was unavailable or failed).")
        print("engines: " + "; ".join(f"{k}: {v}" for k, v in s.engine_health().items()))
        print("No threats detected is not proof of safety.")


def cmd_sweep(a, extra_paths=()):
    from .sweep import sweep
    s = _scanner(a)
    print("checking running programs and auto-start locations (files on disk; memory is not inspected):")
    counts = {}

    def show(e):
        v = e.verdict
        if v is None:
            counts["NOT_SCANNED"] = counts.get("NOT_SCANNED", 0) + 1
            print(f"{'NOT SCANNED':<24} [{e.label}]\n{'':25}- {e.note}")
            return
        counts[v.verdict] = counts.get(v.verdict, 0) + 1
        if v.verdict in FLAGGED or v.verdict in ("SKIPPED", "ERROR") or a.verbose:
            _print_verdict(v, f"   [{e.label}]")
            if a.explain and v.verdict in FLAGGED:
                _explain(v, a.llm_model, a.think)

    rep = sweep(s, on_entry=show)
    for p in extra_paths:
        if p.is_dir():
            print(f"scanning {p} (executables and scripts)")
            for f in _iter_files([p], exe_only=True):
                v = s.scan_path(f)
                counts[v.verdict] = counts.get(v.verdict, 0) + 1
                if v.verdict in FLAGGED or v.verdict in ("SKIPPED", "ERROR") or a.verbose:
                    _print_verdict(v)
                    if a.explain and v.verdict in FLAGGED:
                        _explain(v, a.llm_model, a.think)
    print("coverage:")
    for k, st in rep.collectors.items():
        print(f"  {k}: {st}")
    order = [k for k in SEVERITY if k in counts] + (["NOT_SCANNED"] if "NOT_SCANNED" in counts else [])
    print("summary: " + ", ".join(f"{k}={counts[k]}" for k in order))
    print("No threats detected is not proof of safety; see coverage above.")


def cmd_quick(a):
    up = pathlib.Path(os.environ.get("USERPROFILE", pathlib.Path.home()))
    tmp = pathlib.Path(os.environ.get("TEMP", "/tmp"))
    cmd_sweep(a, [up / "Downloads", up / "Desktop", tmp])


def cmd_explain(a):
    s = _scanner(a)
    p = pathlib.Path(a.file)
    v = s.scan_path(p, verify_signature=True)      # same signature policy as a single-file GUI scan (#7)
    if a.cloud:
        c = _cloud(v, a)
        if c:
            v = s.scan_path(p, cloud=c, verify_signature=True)
    from .llm import explain, format_explanation
    ex = explain(v, model=a.llm_model, think=a.think)
    if a.json:
        print(json.dumps({"verdict": v.to_dict(), "ai": asdict(ex)}, indent=2)); return
    _print_verdict(v)
    print(format_explanation(ex, indent=" " * 25, verdict=v))


def _add_hash(listname, file):
    """Blocklist: exact hash of the file as it is now."""
    HOME.mkdir(parents=True, exist_ok=True)
    from .identity import sha256_file
    h = sha256_file(pathlib.Path(file))           # streamed: no size limit needed
    with open(HOME / listname, "a", encoding="utf-8") as fh:
        fh.write(f"{h}  # {pathlib.Path(file).name}  {dt.date.today()}\n")
    print(f"added {h} to {HOME / listname}")


def cmd_allow(a):
    """Allowlist exactly the scanned version, recording the evidence you accepted (issue #4)."""
    from . import allowlist
    s = Scanner(HOME, quiet_rules=True)
    v = s.scan_path(pathlib.Path(a.file), verify_signature=True)
    if v.verdict in ("SKIPPED", "ERROR"):
        sys.exit(f"can't allowlist: {v.verdict} ({'; '.join(v.reasons)})")
    try:
        from .identity import verify, StaleVerdict
        verify(v)
        e = allowlist.add(HOME, v, note=a.note or "")
    except (ValueError, StaleVerdict) as err:
        sys.exit(str(err))
    _print_verdict(v)
    print(f"allowlisted {e['sha256']} with its current evidence: {', '.join(e['accepted_groups']) or 'none'}")
    print("If NEW evidence appears later (e.g. after a rule update), it will be flagged again.")
    print(f"Undo with: sentinel unallow {e['sha256']}")


def cmd_unallow(a):
    from . import allowlist
    target = a.target
    if len(target) != 64 and pathlib.Path(target).is_file():
        target = hashlib.sha256(pathlib.Path(target).read_bytes()).hexdigest()
    print("removed" if allowlist.remove(HOME, target) else "not on the allowlist", target)


def cmd_allowlist(a):
    from . import allowlist
    for e in allowlist.load(HOME).values():
        tag = "legacy" if e.get("legacy") else (e.get("added") or "")[:10]
        print(f"{e['sha256']}  {tag:<10}  {e.get('name', '')}  accepted: {', '.join(e.get('accepted_groups') or []) or '-'}")


def cmd_quarantine(a):
    from .quarantine import list_items, restore, QuarantineError
    q = HOME / "quarantine"
    if a.action == "list":
        from .quarantine import storage_protection
        try:
            items = list_items(q)
        except QuarantineError as e:
            sys.exit(f"quarantine unavailable: {e}")
        for it in items:
            err = f"  [{it['error']}]" if it.get("error") else ""
            if it.get("status") == "needs_review":
                err += f"  [NEEDS REVIEW: {it.get('note', '')}]"
            print(f"{it['operation']}  {it['quarantined_at']}  {it['verdict']:<18} {it['original_path']}{err}")
        print(f"{len(items)} item(s) in {q}. Restore with: sentinel quarantine restore OPERATION")
        if q.exists():
            print(f"storage: {storage_protection(q)}; stored copies are scrambled so they can't run (not encrypted)")
    else:
        try:
            print(f"restored to {restore(a.sha256, q, pathlib.Path(a.to) if a.to else None)}")
        except QuarantineError as e:
            print(f"restore failed: {e}"); sys.exit(1)


def cmd_rules(a):
    from .signatures import SignatureEngine, validate_rule_file
    if getattr(a, "action", None) == "validate":
        if not a.file:
            print("usage: sentinel rules validate FILE --max low|medium|high --evidence REPORT", file=sys.stderr)
            return 2
        try:
            e = validate_rule_file(HOME, pathlib.Path(a.file), a.max,
                                   pathlib.Path(a.evidence) if a.evidence else None, a.note or "")
        except (OSError, ValueError) as err:
            print(f"not validated: {err}", file=sys.stderr)
            return 2
        except Exception as err:     # compile error from yara_x
            print(f"not validated: the rule file doesn't compile ({str(err).splitlines()[0][:150]})", file=sys.stderr)
            return 2
        print(f"validated {a.file}: its rules may now claim up to '{e['max_confidence']}' confidence.")
        print("Imported rules never produce CONFIRMED MALWARE on their own, and all imported rules")
        print("together count as one piece of evidence. Editing the rule file or the report removes the validation.")
        return
    e = SignatureEngine(HOME, quiet=True)
    print(f"loaded {len(e.files)} rule file(s):")
    for f in e.files:
        status = "bundled" if f.origin == "bundled" else (
            f"validated, max {f.max_confidence}" if f.validated else "NOT validated: capped at low")
        print(f"  [{status}] {f.path}")
    for s in e.skipped:
        print(f"  [FAILED TO COMPILE, NOT USED] {s}")
    for s in e.problems:
        print(f"  [PROBLEM] {s}")
    print(f"add your own or community rules to: {HOME / 'rules'}")
    print("validate a tested rule file with: sentinel rules validate FILE --max medium --evidence REPORT")


def cmd_extract(a):
    times_map = {}
    if a.times:
        with open(a.times, newline="", encoding="utf-8") as fh:
            for row in csv.reader(fh):
                if len(row) >= 2 and len(row[0].strip()) == 64:
                    try:
                        times_map[row[0].strip().lower()] = dt.datetime.fromisoformat(row[1].strip()).timestamp()
                    except ValueError:
                        pass
    X, y, H, T = [], [], [], []
    for label, d in ((0, a.benign), (1, a.malicious)):
        if not d:
            continue
        n = skipped = 0
        for f in _iter_files([d]):
            try:
                with f.open("rb") as fh:                  # bounded DURING the read (#13)
                    data = fh.read(MAX_SIZE + 1)
                if len(data) > MAX_SIZE:
                    raise ValueError(f"over the {MAX_SIZE // 2**20} MiB limit")
                vec, facts = features.extract(data)
            except Exception as e:
                skipped += 1
                print(f"skip {f}: {e}", file=sys.stderr); continue
            X.append(vec); y.append(label); H.append(facts.sha256)
            T.append(times_map.get(facts.sha256, f.stat().st_mtime if a.mtime_fallback else 0.0))
            n += 1
        print(f"{'benign' if label == 0 else 'malicious'}: {n} files"
              + (f" ({skipped} skipped: too large or unreadable; the dataset may be biased against them)"
                 if skipped else ""))
    np.savez_compressed(a.output, X=np.array(X), y=np.array(y), sha256=np.array(H), t=np.array(T),
                        feature_version=features.FEATURE_VERSION)
    print(f"wrote {a.output}")


def cmd_train(a):
    from .model import MalwareModel, DatasetError
    Xs, ys, hs, ts, prov = [], [], [], [], []
    for f in a.data:
        d = np.load(f)
        fv = int(d["feature_version"]) if "feature_version" in d else 0
        if fv != features.FEATURE_VERSION:
            sys.exit(f"{f} uses feature format v{fv}; re-run `sentinel extract` (now v{features.FEATURE_VERSION})")
        Xs.append(d["X"]); ys.append(d["y"]); hs.append(d["sha256"]); ts.append(d["t"])
        prov.append(f"{pathlib.Path(f).name}: {len(d['y'])} samples")
    X, y, H = np.vstack(Xs), np.concatenate(ys), np.concatenate(hs)
    fams = None
    if a.families:
        fmap = {}
        with open(a.families, newline="", encoding="utf-8") as fh:
            for row in csv.reader(fh):
                if len(row) >= 2 and len(row[0].strip()) == 64:
                    fmap[row[0].strip().lower()] = row[1].strip()
        fams = np.array([fmap.get(h, "") for h in H], dtype=object)
        prov.append(f"family labels: {sum(1 for f in fams if f)} samples from {a.families}")
    print(f"loaded {len(y)} samples ({int((y == 0).sum())} benign, {int(y.sum())} malicious)")
    try:
        m = MalwareModel.train(X, y, H, np.concatenate(ts), split=a.split, target_fpr_warn=a.fpr_warn,
                               target_fpr_block=a.fpr_block, families=fams, min_per_class=a.min_per_class,
                               provenance=prov)
    except DatasetError as e:
        sys.exit(f"refusing to train: {e}")
    out = pathlib.Path(a.model_dir) if a.model_dir else HOME / "model"
    m.save(out)
    r, th = m.report, m.thresholds
    ci = lambda c: f"95% CI {c[0]:.3%}-{c[1]:.3%}"  # noqa: E731
    print(f"split: {r.split}   " + "   ".join(f"{k}: {v['benign']} benign / {v['malicious']} malicious"
                                            for k, v in r.class_balance.items()))
    print(f"MEASURED on the untouched test set:  AUC {r.auc:.4f}")
    print(f"  warn  threshold: false positives {r.fpr_warn:.3%} ({ci(r.fpr_warn_ci)}), "
          f"detection {r.tpr_warn:.2%} ({ci(r.tpr_warn_ci)})")
    print(f"  block threshold: false positives {r.fpr_block:.3%} ({ci(r.fpr_block_ci)}), "
          f"detection {r.tpr_block:.2%} ({ci(r.tpr_block_ci)})")
    print(f"  smallest false-positive rate this test set can measure: {r.block_fpr_resolution:.3%}")
    print(f"  targets were {th.target_fpr_warn:.2%} / {th.target_fpr_block:.2%}; on calibration data the thresholds "
          f"gave {th.calibration_fpr_warn:.3%} / {th.calibration_fpr_block:.3%}")
    print(f"  leakage checks: {r.leakage}")
    print("These are classifier numbers only, not the whole scanner; see BENCHMARK.md for end-to-end testing.")
    print(f"saved to {out}")


def cmd_benchmark(a):
    """End-to-end scanner benchmark on labelled folders (issue #10). Reports false positives and misses
    separately, with 95% intervals. Run malware folders only inside an isolated VM."""
    from .model import wilson
    s = Scanner(HOME, pathlib.Path(a.model_dir) if a.model_dir else None, quiet_rules=True)
    flagged = {"CONFIRMED_MALWARE", "USER_BLOCKED", "LIKELY_MALICIOUS", "SUSPICIOUS"}
    weak = {"INCONCLUSIVE", "POSSIBLE_FALSE_POSITIVE"}          # alerts users may still have to look at
    not_analysed = {"SKIPPED", "ERROR"}
    out = {"engines": s.engine_health(), "classes": {},
           "note": "95% intervals assume independent files; files from the same package are not fully "
                   "independent, so treat the intervals as optimistic."}
    for label, d in (("benign", a.benign), ("malicious", a.malicious)):
        if not d:
            continue
        counts, rules, n, partial = {}, {}, 0, 0
        for f in _iter_files([d], a.exe_only):
            v = s.scan_path(f)
            n += 1
            counts[v.verdict] = counts.get(v.verdict, 0) + 1
            partial += v.completeness == "partial"
            for fd in v.findings:
                if fd["source"] == "yara":
                    name = fd.get("ref") or fd["description"].split()[1]
                    rules[name] = rules.get(name, 0) + 1
        k = sum(c for vv, c in counts.items() if vv in flagged)
        w = sum(c for vv, c in counts.items() if vv in weak)
        na = sum(c for vv, c in counts.items() if vv in not_analysed)
        analysed = n - na
        lo, hi = wilson(k, analysed)
        wlo, whi = wilson(w, analysed)
        key = "flagged (false positives)" if label == "benign" else "flagged (detections)"
        out["classes"][label] = {"files": n, "analysed": analysed, "not_analysed (skipped/error)": na,
                                 "partial_coverage": partial, "verdicts": counts,
                                 key: k, "rate": k / analysed if analysed else 0, "rate_95ci": [lo, hi],
                                 "weak alerts (inconclusive / possible FP)": w, "weak_rate_95ci": [wlo, whi],
                                 "rule_hits": rules}
        print(f"{label}: {n} files ({na} not analysed), {key} [SUSPICIOUS or worse]: {k} = "
              f"{k / max(analysed, 1):.3%} (95% CI {lo:.3%}-{hi:.3%})")
        print(f"  weak alerts [INCONCLUSIVE / POSSIBLE FALSE POSITIVE]: {w} = {w / max(analysed, 1):.3%} "
              f"(95% CI {wlo:.3%}-{whi:.3%});  partial coverage: {partial}")
        print(f"  verdicts: {counts}")
        if rules:
            print(f"  rule hits: {rules}")
    if a.json:
        pathlib.Path(a.json).write_text(json.dumps(out, indent=2))
        print(f"wrote {a.json}")


def cmd_gui(a):
    from .gui import main as gui_main
    gui_main()


def main(argv=None):
    p = argparse.ArgumentParser(prog="sentinel", description="Layered static malware scanner")
    p.add_argument("-m", "--model-dir", help=f"default {HOME / 'model'}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def ai_flags(sp):
        sp.add_argument("--explain", action="store_true", help="local AI explanation for flagged files")
        sp.add_argument("--llm-model", help="Ollama model (default $SENTINEL_LLM_MODEL or gemma4:12b)")
        sp.add_argument("--think", action="store_true", help="let the AI reason first (slower, deeper)")
        sp.add_argument("-v", "--verbose", action="store_true")

    sub.add_parser("gui", help="open the desktop app").set_defaults(fn=cmd_gui)

    s = sub.add_parser("scan", help="scan files or folders"); s.add_argument("paths", nargs="+"); ai_flags(s)
    s.add_argument("--json", action="store_true")
    s.add_argument("--exe-only", action="store_true", help="only executables and scripts (faster)")
    s.add_argument("--cloud", action="store_true", help="VirusTotal hash lookup for flagged files (VT_API_KEY)")
    s.add_argument("--quarantine", action="store_true", help="offer to quarantine confirmed/likely malware")
    s.add_argument("--yes", action="store_true", help="don't ask before each quarantine")
    s.add_argument("--force", action="store_true", help="allow quarantining inside Program Files")
    s.set_defaults(fn=cmd_scan)

    sw = sub.add_parser("sweep", help="check running processes and auto-start entries"); ai_flags(sw)
    sw.set_defaults(fn=cmd_sweep)
    qk = sub.add_parser("quick", help="sweep + Downloads, Desktop, Temp"); ai_flags(qk)
    qk.set_defaults(fn=cmd_quick)

    ex = sub.add_parser("explain", help="verdict + AI explanation for one file"); ex.add_argument("file")
    ex.add_argument("--json", action="store_true"); ex.add_argument("--cloud", action="store_true")
    ex.add_argument("--llm-model"); ex.add_argument("--think", action="store_true", help="deep reasoning (slower)")
    ex.set_defaults(fn=cmd_explain)

    al = sub.add_parser("allow", help="mark a file as a false positive (records its current evidence)")
    al.add_argument("file"); al.add_argument("--note"); al.set_defaults(fn=cmd_allow)
    ua = sub.add_parser("unallow", help="remove a file or SHA-256 from the allowlist")
    ua.add_argument("target"); ua.set_defaults(fn=cmd_unallow)
    sub.add_parser("allowlist", help="list allowlisted files").set_defaults(fn=cmd_allowlist)
    bl = sub.add_parser("block", help="mark a file as malware"); bl.add_argument("file")
    bl.set_defaults(fn=lambda a: _add_hash("blocklist.txt", a.file))

    q = sub.add_parser("quarantine", help="list or restore quarantined files")
    q.add_argument("action", choices=["list", "restore"]); q.add_argument("sha256", nargs="?")
    q.add_argument("--to", help="restore to a different path"); q.set_defaults(fn=cmd_quarantine)

    r = sub.add_parser("rules", help="show loaded YARA rules, or validate a reviewed rule file")
    r.add_argument("action", nargs="?", choices=["list", "validate"], default="list")
    r.add_argument("file", nargs="?")
    r.add_argument("--max", choices=["low", "medium", "high"], default="medium",
                   help="highest confidence the file's rules may claim")
    r.add_argument("--evidence", help="your written test report (required for medium/high)")
    r.add_argument("--note"); r.set_defaults(fn=cmd_rules)

    e = sub.add_parser("extract", help="extract training features from labelled folders")
    e.add_argument("--benign"); e.add_argument("--malicious"); e.add_argument("-o", "--output", required=True)
    e.add_argument("--times", help="CSV of sha256,first_seen_iso_date (e.g. from MalwareBazaar) for time split")
    e.add_argument("--mtime-fallback", action="store_true", help="use file modified time when no first-seen date")
    e.set_defaults(fn=cmd_extract)

    t = sub.add_parser("train", help="train the ML model"); t.add_argument("data", nargs="+")
    t.add_argument("--split", choices=["time", "random"], default="random",
                   help="'time' = newest samples held out for testing (recommended when dates exist)")
    t.add_argument("--fpr-warn", type=float, default=0.01)
    t.add_argument("--fpr-block", type=float, default=0.001)
    t.add_argument("--families", help="CSV of sha256,family (e.g. MalwareBazaar signature) for family-aware splits")
    t.add_argument("--min-per-class", type=int, default=20, help="minimum samples of each class in every split")
    t.set_defaults(fn=cmd_train)

    b = sub.add_parser("benchmark", help="measure the whole scanner on labelled folders")
    b.add_argument("--benign"); b.add_argument("--malicious")
    b.add_argument("--exe-only", action="store_true"); b.add_argument("--json", help="write results to this file")
    b.set_defaults(fn=cmd_benchmark)

    a = p.parse_args(argv)
    if a.cmd == "quarantine" and a.action == "restore" and not a.sha256:
        p.error("restore needs the operation id (or SHA-256) shown by `sentinel quarantine list`")
    if a.cmd == "rules" and a.action == "validate" and not a.file:
        p.error("usage: sentinel rules validate FILE --max low|medium|high --evidence REPORT")
    rc = a.fn(a)
    if isinstance(rc, int) and rc:
        sys.exit(rc)


if __name__ == "__main__":
    main()
