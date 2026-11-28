"""Desktop app regression tests (#12). Skipped automatically where no display is available.

Runs on Windows (CI or locally) and on Linux with a display (e.g. Xvfb).
"""
import json
import time
import unittest
from unittest import mock

from helpers import Base, CLEAN_PE, WEAK

try:
    import tkinter as tk
    _root = tk.Tk(); _root.destroy()
    HAVE_DISPLAY = True
except Exception:
    HAVE_DISPLAY = False


@unittest.skipUnless(HAVE_DISPLAY, "no display / tkinter available")
class GuiTests(Base):
    def setUp(self):
        super().setUp()
        from sentinel import gui
        self.gui = gui
        self.env = mock.patch.object(gui, "HOME", self.home); self.env.start()
        self.root = tk.Tk(); self.root.withdraw()
        self.app = gui.App(self.root)

    def tearDown(self):
        self.env.stop()
        self.root.destroy()
        super().tearDown()

    def pump(self, until, timeout=30):
        t = time.time()
        while time.time() - t < timeout:
            self.root.update(); time.sleep(0.01)
            if until():
                return True
        self.fail("timed out")

    def rows(self):
        return [self.app.tree.item(i)["values"] for i in self.app.tree.get_children()]

    def test_single_clean_file_result_is_always_shown(self):
        p = self.write("clean.exe", CLEAN_PE)
        with mock.patch.object(self.gui.filedialog, "askopenfilename", return_value=str(p)):
            self.app.scan_file()
        self.pump(lambda: not self.app.busy and self.app.records)
        self.assertEqual(len(self.rows()), 1)                       # 0.4 showed an empty table
        self.assertEqual(str(self.app.act_buttons["ai"].cget("state")), "normal")

    def test_filter_toggle_restores_hidden_rows(self):
        (self.dir / "f").mkdir()
        (self.dir / "f" / "a.exe").write_bytes(CLEAN_PE)
        (self.dir / "f" / "b.exe").write_bytes(WEAK)
        with mock.patch.object(self.gui.filedialog, "askdirectory", return_value=str(self.dir / "f")), \
             mock.patch.object(self.gui.messagebox, "askyesno", return_value=False):
            self.app.scan_folder()
        self.pump(lambda: not self.app.busy and len(self.app.records) == 2)
        self.assertEqual(len(self.rows()), 1)                       # clean one hidden
        self.app.show_clean.set(True); self.app.rebuild()
        self.assertEqual(len(self.rows()), 2)
        self.app.show_clean.set(False); self.app.rebuild()
        self.assertEqual(len(self.rows()), 1)

    def test_details_scroll_and_report_has_status_engines(self):
        p = self.write("b.exe", WEAK)
        with mock.patch.object(self.gui.filedialog, "askopenfilename", return_value=str(p)):
            self.app.scan_file()
        self.pump(lambda: not self.app.busy and self.app.records)
        self.assertIsNotNone(self.app.detail.cget("yscrollcommand"))
        out = self.dir / "r.json"
        with mock.patch.object(self.gui.filedialog, "asksaveasfilename", return_value=str(out)):
            self.app.save_report()
            with mock.patch.object(self.gui.messagebox, "showerror") as err:
                self.app.save_report()                              # never overwrites
                self.assertTrue(err.called)
        rep = json.loads(out.read_text())
        self.assertEqual(rep["scan_status"], "completed")
        self.assertIn("yara", rep["engines"])
        self.assertEqual(rep["results"][0]["status"], "INCONCLUSIVE")

    def test_cancel_is_recorded_as_partial(self):
        """Deterministic (#15): the file list itself presses Stop after the first file."""
        (self.dir / "many").mkdir()
        files = []
        for i in range(5):
            f = self.dir / "many" / f"{i}.exe"; f.write_bytes(CLEAN_PE + bytes([i])); files.append(f)

        def files_then_cancel(*a, **k):
            yield files[0]
            self.app.cancel.set()
            yield from files[1:]
        with mock.patch.object(self.gui.filedialog, "askdirectory", return_value=str(self.dir / "many")), \
             mock.patch.object(self.gui.messagebox, "askyesno", return_value=False), \
             mock.patch.object(self.gui, "_iter_files", files_then_cancel):
            self.app.scan_folder()
        self.pump(lambda: not self.app.busy)
        self.assertEqual(self.app.scan_status, "canceled")
        self.assertIn("PARTIAL", self.app.status.get())

    def test_non_scan_task_finishes_status_and_keeps_scan_status(self):
        self.app.scan_status = "completed"
        self.app.run_bg("Requesting AI explanation...", lambda: None, done_msg="AI explanation ready.")
        self.pump(lambda: not self.app.busy)
        self.assertEqual(self.app.status.get(), "AI explanation ready.")
        self.app.run_bg("Looking up...", lambda: 1 / 0)
        self.pump(lambda: not self.app.busy)
        self.assertIn("failed", self.app.status.get())
        self.assertEqual(self.app.scan_status, "completed")          # a failed lookup isn't a failed scan

    def test_not_scanned_entries_are_shown(self):
        self.app.add_record(self.gui.Record("Run key HKCU: x", None, "file referenced but missing", r"C:\gone.exe"))
        self.assertEqual(self.rows()[0][0], "NOT SCANNED")


if __name__ == "__main__":
    unittest.main()
