"""Existing-infection sweep (0.5, issues #6 and #8).

Finds what is RUNNING or set to START AUTOMATICALLY and scans the files involved.

What it does NOT do: it does not inspect process memory or watch behaviour. For a
running process it scans the program file on disk. Fileless/in-memory malware,
browser extensions, WMI subscriptions and rootkits that hide from Windows APIs are
not covered, and the report says so.

Sources (Windows): running processes, Run/RunOnce keys (HKCU/HKLM, 32+64-bit views),
Startup folders (.lnk target AND arguments), scheduled tasks (Get-ScheduledTask:
not language-dependent; schtasks CSV fallback), services and drivers (including the
ServiceDll of svchost-hosted services). Running processes also work elsewhere.

Command lines are PARSED, never executed (issue #6). A host program such as
powershell.exe, wscript.exe, rundll32.exe or cmd.exe is genuine Microsoft software;
what matters is the script or DLL it's told to run, so those targets are resolved and
scanned too. Inline commands (powershell -Command / -EncodedCommand) are scanned as
text. Remote targets (mshta https://..., regsvr32 /i:http...) are reported, never fetched.

All sources are collected BEFORE scanning, and every source a file appears in is kept,
so a program that is both running and auto-starting from Temp keeps its context.
"""
from __future__ import annotations

import base64
import csv
import ntpath
import shutil
import io
import json
import os
import pathlib
import re
import subprocess
import sys
from dataclasses import dataclass, field

_EXE_RE = re.compile(r'^\s*"?(.+?\.(?:exe|dll|sys|com|scr|bat|cmd|ps1|vbs|js))"?(?:\s|,|$)', re.I)
_TOKEN = re.compile(r'"([^"]*)"|(\S+)')
SCRIPT_HOSTS = {"wscript", "cscript"}
# PowerShell options that take a value (so the value isn't mistaken for a script path)
PS_VALUE_FLAGS = {"-executionpolicy", "-ep", "-exec", "-ex", "-windowstyle", "-w", "-win", "-version", "-v",
                  "-configurationname", "-inputformat", "-if", "-outputformat", "-of", "-o",
                  "-workingdirectory", "-wd", "-psconsolefile", "-settingsfile", "-custompipename"}
INTERPRETERS = {"python", "pythonw", "py", "node", "perl", "ruby"}
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
# Bare program names Windows resolves from System32 (so "powershell -c ..." isn't reported as unresolved)
SYSTEM32_PROGRAMS = {"powershell": r"WindowsPowerShell\v1.0\powershell.exe", "cmd": "cmd.exe",
                     "wscript": "wscript.exe", "cscript": "cscript.exe", "mshta": "mshta.exe",
                     "rundll32": "rundll32.exe", "regsvr32": "regsvr32.exe", "conhost": "conhost.exe",
                     "schtasks": "schtasks.exe", "msiexec": "msiexec.exe", "certutil": "certutil.exe",
                     "bitsadmin": "bitsadmin.exe", "wmic": r"wbem\WMIC.exe", "reg": "reg.exe",
                     "explorer": r"..\explorer.exe", "svchost": "svchost.exe"}


@dataclass
class Target:
    kind: str                     # executable | script | library | inline-command | remote | unresolved
    path: pathlib.Path | None = None
    text: str = ""                # inline command text, URL, or the unresolved fragment
    via: str = ""                 # host program, e.g. "powershell -File"


@dataclass
class Item:
    source: str                   # e.g. "process", "Run key HKCU", "service/driver", "scheduled task"
    name: str
    command: str
    path: pathlib.Path | None     # primary executable (kept for compatibility)
    targets: list[Target] = field(default_factory=list)


@dataclass
class Entry:
    """One thing to scan, with EVERY source it was found in."""
    key: str
    target: Target
    sources: list[tuple[str, str]] = field(default_factory=list)   # (source, name)
    verdict: object = None
    note: str = ""

    @property
    def label(self) -> str:
        return "; ".join(f"{s}: {n}" for s, n in self.sources[:3]) + (" ..." if len(self.sources) > 3 else "")


@dataclass
class SweepReport:
    entries: list[Entry] = field(default_factory=list)
    collectors: dict[str, str] = field(default_factory=dict)
    collector_codes: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    canceled: bool = False


# ------------------------------------------------------------------ command parsing
def _expand(s: str) -> str:
    """%VAR% expansion with Windows semantics on every OS (os.path.expandvars only does it on Windows)."""
    return ntpath.expandvars(s)


def _fix_prefix(c: str) -> str:
    """Kernel-style prefixes found in service ImagePaths. Doesn't touch quotes."""
    sysroot = os.environ.get("SystemRoot", r"C:\Windows")
    for pre, rep in (("\\??\\", ""), ("\\SystemRoot\\", sysroot + "\\")):
        if c.startswith(pre):
            c = rep + c[len(pre):]
    if re.match(r"(?i)^system32\\", c):
        c = sysroot + "\\" + c
    return c


def _normalise(path: str) -> str:
    """A single PATH: expand variables, strip surrounding quotes, fix prefixes."""
    return _fix_prefix(_expand(path.strip().strip('"')))


def _bare(tok: str) -> bool:
    return bool(tok) and "\\" not in tok and "/" not in tok and ":" not in tok


def _resolve_bare(name: str) -> str:
    """Resolve a bare program name ("powershell", "cmd.exe") without running anything."""
    base = name.lower().removesuffix(".exe")
    if base in SYSTEM32_PROGRAMS:
        sysroot = os.environ.get("SystemRoot", r"C:\Windows")
        return ntpath.normpath(ntpath.join(sysroot, "System32", SYSTEM32_PROGRAMS[base]))
    if sys.platform == "win32":
        found = shutil.which(name)
        if found:
            return found
    return name


def exe_from_command(cmd: str) -> str | None:
    """Pull the executable path out of a command line / ImagePath."""
    if not cmd or not cmd.strip():
        return None
    c = _expand(cmd.strip())
    if c.startswith('"'):
        end = c.find('"', 1)
        return _normalise(c[1:end] if end > 0 else c[1:])
    c = _fix_prefix(c)
    first = c.split()[0]
    if _bare(first):
        return _resolve_bare(first)
    m = _EXE_RE.match(c)
    if m:
        return m.group(1)
    return first


def _tokens(s: str) -> list[str]:
    """Split a Windows command line: "quoted parts" stay together."""
    return [m.group(1) if m.group(1) is not None else m.group(2) for m in _TOKEN.finditer(s or "")]


def _args_after_exe(cmd: str) -> str:
    c = _expand(cmd.strip())
    if c.startswith('"'):
        end = c.find('"', 1)
        return c[end + 1:].strip() if end > 0 else ""
    c = _fix_prefix(c)
    if _bare(c.split()[0]):
        parts = c.split(None, 1)
        return parts[1].strip() if len(parts) > 1 else ""
    m = _EXE_RE.match(c)
    if m:
        return c[m.end(1):].lstrip('"').strip()
    parts = c.split(" ", 1)
    return parts[1].strip() if len(parts) > 1 else ""


def _host(exe: str) -> str:
    return pathlib.PureWindowsPath(exe).name.lower().removesuffix(".exe")


def _path_target(kind: str, raw: str, via: str) -> Target:
    p = _normalise(raw)
    if not p:
        return Target("unresolved", None, raw, via)
    if kind in ("executable", "library") and _bare(p) and re.search(r"(?i)\.(dll|exe|ocx|cpl)$", p):
        # Windows looks bare DLL/program names up in System32 (e.g. regsvr32 scrobj.dll)
        p = _resolve_bare(p) if kind == "executable" else ntpath.join(
            os.environ.get("SystemRoot", r"C:\Windows"), "System32", p)
    if not (re.match(r"^[A-Za-z]:\\", p) or p.startswith("\\\\") or p.startswith("/")):
        return Target("unresolved", None, p, via + " (relative path; working folder unknown)")
    return Target(kind, pathlib.Path(p), "", via)


def targets_from_command(cmd: str, _depth: int = 0) -> list[Target]:
    """Everything a command line would run, found by parsing only."""
    exe = exe_from_command(cmd)
    if not exe:
        return [Target("unresolved", None, cmd, "")]
    out = [_path_target("executable", exe, "")]
    if _depth > 3:
        return out
    args = _args_after_exe(cmd)
    toks = _tokens(args)
    host = _host(exe)
    low = [t.lower() for t in toks]

    if host in ("powershell", "pwsh"):
        # inline text keeps the host flags (e.g. -w hidden) so rules see the whole picture
        def flags(i):
            return "powershell " + " ".join(toks[:i]) + " "
        for i, t in enumerate(low):
            if t in ("-file", "-f", "/file") and i + 1 < len(toks):
                out.append(_path_target("script", toks[i + 1], "powershell -File"))
                return out
            if t in ("-encodedcommand", "-enc", "-ec", "-e", "-en", "-enco") and i + 1 < len(toks):
                try:
                    text = base64.b64decode(toks[i + 1] + "===").decode("utf-16le", "replace")
                    out.append(Target("inline-command", None, flags(i) + text, "powershell -EncodedCommand (decoded)"))
                except Exception:
                    out.append(Target("unresolved", None, toks[i + 1][:200], "powershell -EncodedCommand (undecodable)"))
                return out
            if t in ("-command", "-c", "/command"):
                out.append(Target("inline-command", None, flags(i) + "-c " + " ".join(toks[i + 1:]), "powershell -Command"))
                return out
        # no -File/-Command: the first non-option token is a script path (e.g.
        # `powershell -ExecutionPolicy Bypass C:\\x.ps1`) or else command text
        i = 0
        while i < len(toks):
            if low[i] in PS_VALUE_FLAGS:
                i += 2
                continue
            if low[i].startswith("-"):
                i += 1
                continue
            break
        if i < len(toks):
            first = toks[i]
            if re.search(r"(?i)\.ps1$", first.strip('"')):
                out.append(_path_target("script", first.strip('"'), "powershell (script path without -File)"))
            out.append(Target("inline-command", None, "powershell " + args, "powershell"))
    elif host in SCRIPT_HOSTS:
        for t in toks:
            if not t.startswith("/"):
                out.append(_path_target("script", t, host))
                break
    elif host == "mshta":
        for t in toks:
            if re.match(r"(?i)^(https?:|vbscript:|javascript:)", t):
                out.append(Target("remote" if t.lower().startswith("http") else "inline-command",
                                  None, args if not t.lower().startswith("http") else t, "mshta"))
                break
            if not t.startswith("/"):
                out.append(_path_target("script", t, "mshta"))
                break
    elif host == "rundll32" and toks:
        out.append(_path_target("library", toks[0].split(",")[0], "rundll32"))
    elif host == "regsvr32":
        for t in toks:
            m = re.match(r"(?i)^/i:(.+)$", t)
            if m and re.match(r"(?i)^https?:", m.group(1)):
                out.append(Target("remote", None, m.group(1), "regsvr32 /i"))
            elif not t.startswith("/"):
                out.append(_path_target("library", t, "regsvr32"))
    elif host == "cmd":
        for i, t in enumerate(low):
            if t in ("/c", "/k", "/r"):
                rest = " ".join(f'"{x}"' if " " in x else x for x in toks[i + 1:])
                rest = re.sub(r'(?i)^start\s+(""\s+)?(/b\s+|/min\s+|/wait\s+)*', "", rest)
                if rest:
                    out.append(Target("inline-command", None, rest, "cmd /c"))
                    out += [t2 for t2 in targets_from_command(rest, _depth + 1) if t2.kind != "unresolved"]
                break
    elif host == "conhost":
        rest = re.sub(r"(?i)^--headless\s+", "", args)
        if rest:
            out += targets_from_command(rest, _depth + 1)
    elif host in INTERPRETERS:
        for t in toks:
            if not t.startswith("-"):
                out.append(_path_target("script", t, host))
                break
    elif host == "java":
        for i, t in enumerate(low):
            if t == "-jar" and i + 1 < len(toks):
                out.append(_path_target("script", toks[i + 1], "java -jar"))
    return out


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
            return label  # dropped straight into the root, not a vendor subfolder
    return None


# ------------------------------------------------------------------ collectors
def _item(source, name, command, extra_targets=()) -> Item:
    t = targets_from_command(command) + list(extra_targets)
    exe = next((x.path for x in t if x.kind == "executable"), None)
    return Item(source, name, command, exe, t)


def processes(problems: list[str] | None = None) -> list[Item]:
    """EVERY process instance (issue #6, 0.5.1): two powershell.exe processes can run completely
    different scripts, so nothing is de-duplicated here. aggregate() merges identical targets later,
    keeping every PID as a source."""
    import psutil
    out, hidden = [], 0
    for pr in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
        exe = pr.info.get("exe")
        cmdline = pr.info.get("cmdline")
        if not exe:
            if pr.info.get("pid") not in (0, 4):          # System Idle / System have no file
                hidden += 1
            continue
        if cmdline is None:
            hidden += 1                                   # we know the file but not its arguments
        cmd = " ".join(f'"{c}"' if " " in c else c for c in (cmdline or [])) or f'"{exe}"'
        it = _item("process", f"{pr.info.get('name')} (pid {pr.info.get('pid')})", cmd)
        # the OS tells us the real program file; argv[0] may be a bare or fake name
        real = Target("executable", pathlib.Path(exe))
        if it.targets and it.targets[0].kind in ("executable", "unresolved"):
            it.targets[0] = real
        else:
            it.targets.insert(0, real)
        it.path = real.path
        out.append(it)
    if hidden and problems is not None:
        problems.append(f"{hidden} process(es) couldn't be fully inspected (protected or exited; "
                        "run as administrator to see more)")
    return out


def _reg_values(hive, key, view=0, problems: list[str] | None = None, label: str = ""):
    import winreg
    try:
        with winreg.OpenKey(hive, key, 0, winreg.KEY_READ | view) as k:
            i = 0
            while True:
                try:
                    yield winreg.EnumValue(k, i); i += 1
                except OSError:
                    break
    except FileNotFoundError:
        return                                            # key absent: nothing configured there
    except OSError as e:
        if problems is not None:
            problems.append(f"couldn't read {label or key} ({type(e).__name__})")
        return


def run_keys(problems: list[str] | None = None) -> list[Item]:
    import winreg
    out = []
    for hive, hname in ((winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
        for sub in ("Run", "RunOnce"):
            for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
                for name, val, _ in _reg_values(hive, rf"Software\Microsoft\Windows\CurrentVersion\{sub}", view,
                                                problems, f"{hname} {sub}"):
                    out.append(_item(f"{sub} key {hname}", name, str(val)))
    return out


def service_item(name: str, image_path: str, service_dll: str | None) -> Item:
    """Pure helper (unit-tested): a svchost-hosted service's real code is its ServiceDll."""
    extra = [_path_target("library", service_dll, "svchost ServiceDll")] if service_dll else []
    return _item("service/driver", name, image_path, extra)


def services(problems: list[str] | None = None) -> list[Item]:
    import winreg
    out, base, unreadable = [], r"SYSTEM\CurrentControlSet\Services", 0
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as root:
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
            except FileNotFoundError:
                continue                                  # no ImagePath/Start: not a runnable service
            except OSError:
                unreadable += 1
                continue
            if start not in (0, 1, 2):  # boot, system, automatic
                continue
            dll = None
            if "svchost" in str(img).lower():
                try:
                    with winreg.OpenKey(root, name + r"\Parameters") as pk:
                        dll = str(winreg.QueryValueEx(pk, "ServiceDll")[0])
                except FileNotFoundError:
                    pass
                except OSError:
                    unreadable += 1
            out.append(service_item(name, str(img), dll))
    if unreadable and problems is not None:
        problems.append(f"{unreadable} service entr(ies) couldn't be read (access denied)")
    return out


_PS_TASKS = ("Get-ScheduledTask | ForEach-Object { $t=$_; $t.Actions | Where-Object { $_.Execute } | "
             "ForEach-Object { [pscustomobject]@{Name=($t.TaskPath + $t.TaskName); Exe=$_.Execute; "
             "Args=$_.Arguments; State=[string]$t.State} } } | ConvertTo-Json -Compress")


def parse_task_json(text: str) -> list[Item]:
    data = json.loads(text or "[]")
    data = [data] if isinstance(data, dict) else data
    out = []
    for t in data:
        exe = (t.get("Exe") or "").strip()
        if not exe:
            continue
        cmd = (f'"{exe}"' if " " in exe and not exe.startswith('"') else exe) + (f" {t['Args']}" if t.get("Args") else "")
        out.append(_item("scheduled task", t.get("Name", "?"), cmd))
    return out


TASK_SOURCE = {"used": ""}


def parse_schtasks_csv(text: str, problems: list[str] | None = None) -> list[Item]:
    """English `schtasks /query /fo csv /v` output. Other languages have translated headers,
    which is reported instead of silently returning nothing."""
    rows = list(csv.DictReader(io.StringIO(text or "")))
    if rows and "Task To Run" not in rows[0]:
        if problems is not None:
            problems.append("schtasks output isn't in English, so scheduled tasks couldn't be read")
        return []
    out, seen = [], set()
    for row in rows:
        cmd, name = row.get("Task To Run", ""), row.get("TaskName", "")
        if not cmd or cmd == "Task To Run" or cmd.startswith("COM handler") or (name, cmd) in seen:
            continue
        seen.add((name, cmd))
        out.append(_item("scheduled task", name, cmd))
    return out


def scheduled_tasks(problems: list[str] | None = None) -> list[Item]:
    from .winutil import run_powershell, system_exe
    try:
        r = run_powershell(_PS_TASKS, timeout=180)
        if r.returncode == 0 and r.stdout.strip():
            TASK_SOURCE["used"] = "Get-ScheduledTask"
            return parse_task_json(r.stdout)
        if problems is not None:
            problems.append(f"Get-ScheduledTask failed (exit code {r.returncode}); used the schtasks fallback")
    except Exception as e:
        if problems is not None:
            problems.append(f"Get-ScheduledTask failed ({type(e).__name__}); used the schtasks fallback")
    TASK_SOURCE["used"] = "schtasks fallback (English Windows only)"
    r = subprocess.run([system_exe("schtasks.exe"), "/query", "/fo", "csv", "/v"], capture_output=True, text=True,
                       timeout=180, creationflags=CREATE_NO_WINDOW)
    if r.returncode != 0:
        raise RuntimeError(f"schtasks failed (exit code {r.returncode})")
    return parse_schtasks_csv(r.stdout, problems)


def startup_item(lnk_name: str, target: str, arguments: str) -> Item:
    """Pure helper (unit-tested): a shortcut's target AND its arguments decide what runs."""
    cmd = (f'"{target}"' if target else "") + (f" {arguments}" if arguments else "")
    return _item("startup folder", lnk_name, cmd.strip() or lnk_name)


def startup_dirs(problems: list[str] | None = None) -> list[pathlib.Path]:
    dirs = []
    for var, sub in (("APPDATA", r"Microsoft\Windows\Start Menu\Programs\Startup"),
                     ("ProgramData", r"Microsoft\Windows\Start Menu\Programs\StartUp")):
        base = os.environ.get(var, "").strip()
        if not base:
            if problems is not None:
                problems.append(f"%{var}% isn't set, so that startup folder couldn't be checked")
            continue
        dirs.append(pathlib.Path(base) / sub)
    return dirs


def resolve_shortcuts(lnks: list[str], problems: list[str] | None = None) -> dict[str, tuple[str, str]]:
    """Target + arguments of each .lnk. A failure here never stops the other entries."""
    if not lnks:
        return {}
    ps = ("$s=New-Object -ComObject WScript.Shell; $env:SENTINEL_LNKS -split '\\|' | ForEach-Object { "
          "try { $k=$s.CreateShortcut($_); [pscustomobject]@{l=$_; t=$k.TargetPath; a=$k.Arguments} } "
          "catch { [pscustomobject]@{l=$_; t=''; a=''; e=$_.Exception.Message} } } | ConvertTo-Json -Compress")
    resolved = {}
    try:
        from .winutil import run_powershell
        r = run_powershell(ps, {"SENTINEL_LNKS": "|".join(lnks)}, timeout=60)
        res = json.loads(r.stdout or "[]")
        for e in ([res] if isinstance(res, dict) else res):
            if isinstance(e, dict) and e.get("l") and not e.get("e"):
                resolved[e["l"]] = (e.get("t") or "", e.get("a") or "")
    except Exception as e:
        if problems is not None:
            problems.append(f"couldn't read startup shortcuts ({type(e).__name__}); the shortcut files "
                            "themselves are still scanned")
        return {}
    missing = [l for l in lnks if l not in resolved]
    if missing and problems is not None:
        problems.append(f"{len(missing)} startup shortcut(s) couldn't be resolved; the shortcut files are still scanned")
    return resolved


def startup_folders(problems: list[str] | None = None) -> list[Item]:
    files = []
    for d in startup_dirs(problems):
        try:
            if d.is_dir():
                files += [f for f in d.iterdir() if f.is_file() and f.name.lower() != "desktop.ini"]
        except OSError as e:
            if problems is not None:
                problems.append(f"couldn't list {d} ({type(e).__name__})")
    resolved = resolve_shortcuts([str(f) for f in files if f.suffix.lower() == ".lnk"], problems)
    out = []
    for f in files:
        if f.suffix.lower() == ".lnk":
            if str(f) in resolved:
                it = startup_item(f.name, *resolved[str(f)])
            else:
                it = Item("startup folder", f.name, "", None,
                          [Target("unresolved", None, f.name, "shortcut target couldn't be read")])
            it.targets.append(Target("script", f, "", "the shortcut file itself"))
        else:
            it = _item("startup folder", f.name, f'"{f}"')
        out.append(it)
    return out


def _is_admin() -> bool:
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def collect(log=print, codes: dict | None = None) -> tuple[list[Item], dict[str, str]]:
    """Run every collector. Status text per collector, plus typed codes in `codes`
    (completed | partial | failed | not_applicable | not_covered). A collector that hit
    problems keeps the entries it did find and is reported as partial (issue #8)."""
    items, status = [], {}
    codes = codes if codes is not None else {}
    collectors = [("running programs (files on disk; memory not inspected)", processes)]
    if sys.platform == "win32":
        collectors += [("Run/RunOnce keys", run_keys), ("startup folders", startup_folders),
                       ("scheduled tasks", scheduled_tasks), ("services & drivers", services)]
    for label, fn in collectors:
        problems: list[str] = []
        try:
            got = fn(problems); items += got
            via = f" via {TASK_SOURCE['used']}" if fn is scheduled_tasks and TASK_SOURCE["used"] else ""
            if problems:
                codes[label] = "partial"
                status[label] = f"partial ({len(got)} entries{via}): " + "; ".join(problems[:3])
            else:
                codes[label] = "completed"
                status[label] = f"completed ({len(got)} entries){via}"
        except Exception as e:
            codes[label] = "failed"
            status[label] = f"failed: {type(e).__name__}: {str(e)[:100]}"
        log(f"  {label}: {status[label]}")
    if sys.platform != "win32":
        for label in ("Run/RunOnce keys", "startup folders", "scheduled tasks", "services & drivers"):
            status[label] = "not available on this operating system"
            codes[label] = "not_applicable"
    elif not _is_admin():
        status["note"] = "not running as administrator: some system scheduled tasks and services may be hidden"
    for label in ("browser extensions", "WMI subscriptions", "process memory / fileless malware", "rootkits"):
        status[label] = "not covered by Sentinel"
        codes[label] = "not_covered"
    return items, status


def aggregate(items: list[Item]) -> list[Entry]:
    """Merge every source of the same target BEFORE scanning, so no context is lost."""
    by_key: dict[str, Entry] = {}
    for it in items:
        for t in it.targets:
            if t.kind in ("executable", "script", "library") and t.path is not None:
                key = "file:" + str(t.path).lower()
            elif t.kind == "inline-command":
                key = "inline:" + t.text.strip().lower()
            else:
                key = f"{t.kind}:" + (t.text or "").lower()
            e = by_key.setdefault(key, Entry(key, t))
            src = (it.source + (f" via {t.via}" if t.via else ""), it.name)
            if src not in e.sources:
                e.sources.append(src)
    return list(by_key.values())


def context_for(e: Entry) -> list[str]:
    if e.target.path is None:
        return []
    autostart = [s for s, _ in e.sources if not s.startswith("process")]
    loc = user_writable_location(e.target.path)
    return [f"starts automatically from {loc}"] if loc and autostart else []


def sweep(scanner, log=print, on_entry=None, cancel=None) -> SweepReport:
    codes: dict[str, str] = {}
    items, status = collect(log, codes)
    rep = SweepReport(entries=aggregate(items), collectors=status, collector_codes=codes)
    for e in rep.entries:
        if cancel is not None and cancel.is_set():
            rep.canceled = True
            break
        t = e.target
        if t.kind == "inline-command":
            e.verdict = scanner.scan_bytes(t.text.encode("utf-8", "replace"),
                                           f"<inline command, {e.sources[0][0]}: {e.sources[0][1]}>")
        elif t.kind == "remote":
            e.note = f"runs code from the internet ({t.text}); not fetched. Treat as suspicious unless you recognise it"
        elif t.kind == "unresolved" or t.path is None:
            e.note = f"couldn't resolve what this runs ({t.via or 'unknown'}): {t.text[:150]}"
        elif not t.path.exists():
            e.note = ("the program is running but its file is gone from disk (deleted after it started; worth a look)"
                      if any(src.startswith("process") for src, _ in e.sources)
                      else "file referenced but missing (leftover entry, or hidden)")
        else:
            e.verdict = scanner.scan_path(t.path, context=context_for(e))
        if on_entry:
            on_entry(e)
    return rep
