"""Real Windows behaviour (#11). Skipped on other systems; run by CI on windows-latest and by
`python -m unittest discover -s tests` on your PC. Read-only: nothing is modified or executed
except PowerShell queries (Get-AuthenticodeSignature / Get-ScheduledTask).
"""
import os
import pathlib
import sys
import unittest

from helpers import Base, CLEAN_PE

WIN = sys.platform == "win32"
SYS32 = pathlib.Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"


@unittest.skipUnless(WIN, "Windows only")
class WindowsSignatures(Base):
    def test_catalog_signed_system_file_is_trusted(self):
        """notepad.exe/cmd.exe are catalog-signed (no embedded signature): the reason 0.3 moved to
        Get-AuthenticodeSignature."""
        from sentinel import trust
        for name in ("cmd.exe", "notepad.exe"):
            p = SYS32 / name
            if not p.exists():
                continue
            with self.subTest(file=name):
                r = trust.evaluate(p, p.read_bytes(), False, True)
                self.assertEqual(r.level, trust.TRUSTED_SIGNER, r.detail)

    def test_unsigned_file_and_unsupported_type(self):
        from sentinel import trust
        exe = self.write("unsigned.exe", CLEAN_PE)
        self.assertEqual(trust.evaluate(exe, CLEAN_PE, False, True).level, trust.NOT_SIGNED)
        txt = self.write("notes.txt", b"hello")
        self.assertIn(trust.evaluate(txt, b"hello", False, False).level, (trust.UNSUPPORTED, trust.NOT_SIGNED))

    def test_single_file_scan_of_system_file_is_likely_legitimate(self):
        v = self.scanner().scan_path(SYS32 / "cmd.exe", verify_signature=True)
        self.assertEqual(v.verdict, "LIKELY_LEGITIMATE", v.reasons)


@unittest.skipUnless(WIN, "Windows only")
class WindowsSweep(unittest.TestCase):
    def test_every_collector_runs(self):
        from sentinel import sweep
        items, status = sweep.collect(log=lambda *a: None)
        for name in ("Run/RunOnce keys", "startup folders", "scheduled tasks", "services & drivers"):
            with self.subTest(collector=name):
                # 'partial' is allowed (e.g. a few protected service keys) but entries must have been found
                self.assertTrue(status[name].startswith(("completed", "partial")), status[name])
        self.assertIn("Get-ScheduledTask", status["scheduled tasks"])   # not the English-only fallback
        self.assertTrue(any(i.source == "service/driver" for i in items))
        self.assertTrue(any(i.source == "scheduled task" for i in items))

    def test_powershell_works_even_with_a_pwsh_module_path(self):
        """Regression (found by CI): PowerShell 7's PSModulePath broke powershell.exe's own modules."""
        from unittest import mock
        from sentinel import trust
        bad = os.pathsep.join([r"C:\Program Files\PowerShell\7\Modules", os.environ.get("PSModulePath", "")])
        with mock.patch.dict(os.environ, {"PSModulePath": bad}):
            r = trust.evaluate(SYS32 / "cmd.exe", b"", False, True)
        self.assertEqual(r.level, trust.TRUSTED_SIGNER, r.detail)

    def test_svchost_services_resolve_their_dll(self):
        from sentinel import sweep
        svc = [i for i in sweep.services() if any(t.via == "svchost ServiceDll" for t in i.targets)]
        self.assertTrue(svc, "expected at least one svchost-hosted service with a ServiceDll")

    def test_sweep_end_to_end(self):
        import tempfile
        from sentinel import scanner as S, sweep
        with tempfile.TemporaryDirectory() as home:
            rep = sweep.sweep(S.Scanner(pathlib.Path(home), quiet_rules=True), log=lambda *a: None)
        self.assertGreater(len(rep.entries), 10)
        self.assertTrue(rep.collector_codes)

    def test_system_tools_resolve_to_system32(self):
        from sentinel.winutil import system_exe
        for name in ("powershell.exe", "icacls.exe", "schtasks.exe", "whoami.exe"):
            with self.subTest(tool=name):
                p = pathlib.Path(system_exe(name))
                self.assertTrue(p.is_file())
                self.assertIn("system32", str(p).lower())

    def test_quarantine_folder_is_restricted_with_acls(self):
        import tempfile
        from sentinel import quarantine as Q
        with tempfile.TemporaryDirectory() as d:
            q = pathlib.Path(d) / "q"; q.mkdir()
            status = Q.protect_storage(q)
            self.assertTrue(status.startswith("restricted"), status)


if __name__ == "__main__":
    unittest.main()
