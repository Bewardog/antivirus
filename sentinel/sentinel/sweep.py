"""Existing-infection sweep: find what is RUNNING or set to START AUTOMATICALLY and
scan those files.

Sources (Windows):
  * running processes                       (psutil)
  * Run / RunOnce registry keys, HKCU+HKLM  (winreg, incl. 32-bit view)
  * Startup folders (user + all users), .lnk targets resolved
  * scheduled tasks                         (schtasks /query)
  * services and drivers                    (HKLM\\SYSTEM\\CurrentControlSet\\Services)
Running processes also work on Linux/macOS.

Extra signal: something that starts automatically from a user-writable folder
(Temp, AppData root, Downloads, Public) gets +1 from an independent "context"
layer, because legitimate software rarely persists from there.

Still not covered: fileless/in-memory-only malware, browser extensions,
WMI subscriptions and rootkits that hide from Windows APIs.
"""
from __future__ import annotations

import csv
import io
import json
import os
import pathlib
import re
import subprocess
import sys
from dataclasses import dataclass

_EXE_RE = re.compile(r'^\s*"?(.+?\.(?:exe|dll|sys|com|scr|bat|cmd|ps1|vbs|js))"?(?:\s|,|$)', re.I)


@dataclass
class Item:
    source: str        # e.g. "process", "run-key HKCU", "service", "scheduled task"
    name: str
    command: str
    path: pathlib.Path | None


def exe_from_command(cmd: str) -> str | None:
    """Pull the executable path out of a command line / ImagePath."""
    if not cmd:
        return None
    c = os.path.expandvars(cmd.strip())
    sysroot = os.environ.get("SystemRoot", r"C:\Windows")
    for pre, rep in (("\\??\\", ""), ("\\SystemRoot\\", sysroot + "\\")):
        if c.startswith(pre):
            c = rep + c[len(pre):]
    if re.match(r"(?i)^system32\\", c):
        c = sysroot + "\\" + c
    if c.startswith('"'):
        end = c.find('"', 1)
        return c[1:end] if end > 0 else c[1:]
    m = _EXE_RE.match(c)
    if m:
        return m.group(1)
    return c.split(" ")[0] or None


def user_writable_location(p: pathlib.Path) -> str | None:
    s = str(p).lower().replace("/", "\\")
    checks = [("temp folder", [os.environ.get("TEMP", ""), os.environ.get("TMP", "")]),
              ("Downloads", [os.path.join(os.environ.get("USERPROFILE", ""), "Downloads")]),
              ("Public folder", [os.environ.get("PUBLIC", "")])]
    for label, dirs in checks:
        for d in filter(None, dirs):
            if s.startswith(d.lower().rstrip("\\") + "\\"):
                return label
    for var, label in (("APPDATA", "AppData\\Roaming root"), ("LOCALAPPDATA", "AppData\\Local root"),
                       ("ProgramData", "ProgramData root")):
        d = os.environ.get(var, "")
        if d and str(pathlib.PureWindowsPath(s).parent).lower() == d.lower().rstrip("\\"):
            return label  # exe dropped straight into the root, not a vendor subfolder
    return None


# ------------------------------------------------------------------ collectors
def processes() -> list[Item]:
    import psutil
    out, seen = [], set()
    for pr in psutil.process_iter(["pid", "name", "exe"]):
        exe = pr.info.get("exe")
        if exe and exe not in seen:
            seen.add(exe)
            out.append(Item("process", f"{pr.info.get('name')} (pid {pr.info.get('pid')})", exe, pathlib.Path(exe)))
    return out


def _reg_values(hive, key, view=0):
    import winreg
    try:
        with winreg.OpenKey(hive, key, 0, winreg.KEY_READ | view) as k:
            i = 0
            while True:
                try:
                    yield winreg.EnumValue(k, i); i += 1
                except OSError:
                    break
    except OSError:
        return


def run_keys() -> list[Item]:
    import winreg
    out = []
    for hive, hname in ((winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
        for sub in ("Run", "RunOnce"):
            for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
                for name, val, _ in _reg_values(hive, rf"Software\Microsoft\Windows\CurrentVersion\{sub}", view):
                    exe = exe_from_command(str(val))
                    out.append(Item(f"{sub} key {hname}", name, str(val), pathlib.Path(exe) if exe else None))
    return out


def services() -> list[Item]:
    import winreg
    out, base = [], r"SYSTEM\CurrentControlSet\Services"
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base)
    except OSError:
        return out
    i = 0
    while True:
        try:
            name = winreg.EnumKey(root, i); i += 1
        except OSError:
            break
        try:
            with winreg.OpenKey(root, name) as k:
                img = winreg.QueryValueEx(k, "ImagePath")[0]
                start = winreg.QueryValueEx(k, "Start")[0]
        except OSError:
            continue
        if start in (0, 1, 2):  # boot, system, automatic
            exe = exe_from_command(str(img))
            out.append(Item("service/driver", name, str(img), pathlib.Path(exe) if exe else None))
    return out


def scheduled_tasks() -> list[Item]:
    try:
        r = subprocess.run(["schtasks", "/query", "/fo", "csv", "/v"], capture_output=True, text=True,
                           timeout=120, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except Exception:
        return []
    out, seen = [], set()
    for row in csv.DictReader(io.StringIO(r.stdout)):
        cmd = row.get("Task To Run", "")
        name = row.get("TaskName", "")
        if not cmd or cmd == "Task To Run" or cmd.startswith("COM handler") or (name, cmd) in seen:
            continue
        seen.add((name, cmd))
        exe = exe_from_command(cmd)
        out.append(Item("scheduled task", name, cmd, pathlib.Path(exe) if exe else None))
    return out


def startup_folders() -> list[Item]:
    dirs = [pathlib.Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup",
            pathlib.Path(os.environ.get("ProgramData", "")) / r"Microsoft\Windows\Start Menu\Programs\StartUp"]
    files = [f for d in dirs if d.is_dir() for f in d.iterdir() if f.is_file() and f.name.lower() != "desktop.ini"]
    lnks = [str(f) for f in files if f.suffix.lower() == ".lnk"]
    targets = {}
    if lnks:
        ps = ("$s=New-Object -ComObject WScript.Shell; $env:SENTINEL_LNKS -split '\\|' | "
              "ForEach-Object { [pscustomobject]@{l=$_; t=$s.CreateShortcut($_).TargetPath} } | ConvertTo-Json -Compress")
        try:
            r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                               capture_output=True, text=True, timeout=60,
                               env=dict(os.environ, SENTINEL_LNKS="|".join(lnks)),
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            res = json.loads(r.stdout or "[]")
            for e in ([res] if isinstance(res, dict) else res):
                targets[e["l"]] = e["t"]
        except Exception:
            pass
    out = []
    for f in files:
        t = targets.get(str(f)) if f.suffix.lower() == ".lnk" else str(f)
        out.append(Item("startup folder", f.name, t or str(f), pathlib.Path(t) if t else None))
    return out


def collect(log=print) -> list[Item]:
    items = []
    collectors = [("running processes", processes)]
    if sys.platform == "win32":
        collectors += [("Run/RunOnce keys", run_keys), ("startup folders", startup_folders),
                       ("scheduled tasks", scheduled_tasks), ("services & drivers", services)]
    else:
        log("[note] autorun sources (registry, tasks, services) are Windows-only; checking processes")
    for label, fn in collectors:
        try:
            got = fn(); items += got
            log(f"  {label}: {len(got)}")
        except Exception as e:
            log(f"  {label}: failed ({type(e).__name__}: {e})")
    return items


def sweep(scanner, log=print):
    """Yield (Item, Verdict-or-None, note) for every autostart/running entry."""
    items = collect(log)
    cache = {}
    for it in items:
        if it.path is None:
            yield it, None, "couldn't determine executable"; continue
        if not it.path.exists():
            yield it, None, "file referenced but missing (leftover entry, or hidden)"; continue
        key = str(it.path).lower()
        if key not in cache:
            loc = user_writable_location(it.path)
            context = [f"starts automatically from {loc}"] if loc and it.source != "process" else []
            cache[key] = scanner.scan_path(it.path, context=context)
        yield it, cache[key], ""
