"""Run Windows PowerShell queries reliably.

Found by CI on real Windows (0.5): when Sentinel is started from PowerShell 7 (pwsh) - e.g. a
Windows Terminal tab or GitHub Actions - the inherited PSModulePath points at PowerShell 7's
modules, and Windows PowerShell 5.1 (powershell.exe) then fails to load its own built-in modules
(Microsoft.PowerShell.Security -> Get-AuthenticodeSignature, ScheduledTasks -> Get-ScheduledTask).
The query silently returned nothing, so every signature looked "unavailable".
Fix: drop PSModulePath from the child's environment so powershell.exe uses its defaults.
Values are passed via environment variables, never spliced into the command text.
"""
from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


@dataclass
class PSResult:
    stdout: str
    stderr: str
    returncode: int


def clean_env(extra: dict | None = None) -> dict:
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    env.update(extra or {})
    return env


def run_powershell(script: str, extra_env: dict | None = None, timeout: float = 60) -> PSResult:
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                        "-Command", script], capture_output=True, text=True, timeout=timeout,
                       env=clean_env(extra_env), creationflags=CREATE_NO_WINDOW)
    return PSResult(r.stdout or "", r.stderr or "", r.returncode)


def first_error_line(stderr: str) -> str:
    for line in stderr.splitlines():
        line = line.strip()
        if line and not line.startswith(("At line", "+", "CategoryInfo", "FullyQualifiedErrorId")):
            return line[:160]
    return ""
