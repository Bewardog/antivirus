"""Existing-infection sweep (Windows collectors are mocked or skipped off Windows)."""
import os
import unittest
from unittest import mock

from sentinel import sweep


class CommandParsing(unittest.TestCase):
    def test_exe_from_command(self):
        with mock.patch.dict(os.environ, {"SystemRoot": r"C:\Windows"}):
            self.assertEqual(sweep.exe_from_command(r'"C:\Program Files\App\app.exe" --bg'), r"C:\Program Files\App\app.exe")
            self.assertEqual(sweep.exe_from_command(r"C:\Tools\x.exe /silent"), r"C:\Tools\x.exe")
            self.assertEqual(sweep.exe_from_command(r"\SystemRoot\System32\drivers\x.sys"), r"C:\Windows\System32\drivers\x.sys")
            self.assertEqual(sweep.exe_from_command(r"\??\C:\drv\y.sys"), r"C:\drv\y.sys")
            self.assertEqual(sweep.exe_from_command(r"System32\svchost.exe -k netsvcs"), r"C:\Windows\System32\svchost.exe")

    def test_processes_collector_runs(self):
        self.assertTrue(len(sweep.processes()) > 0)


if __name__ == "__main__":
    unittest.main()
