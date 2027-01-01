"""Run the offline first-session exercise with actual Tk controls and temporary files."""

import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


class DesktopJourney(unittest.TestCase):
    def setUp(self):
        try:
            import tkinter as tk
        except ImportError:
            self.skipTest("Tk is unavailable")
        folder = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, HOME=folder, USERPROFILE=folder))
        source = Path(__file__).resolve().parents[1]
        self.enterContext(patch.object(sys, "path", [str(source / "standalone/native"), str(source / "src"), *sys.path]))
        import desktop

        class Offline(desktop.Desktop):
            def _initialized(self):
                return True

            def _schedule_refresh(self):
                pass

            def _queue_snapshot(self, delay=50):
                pass

        try:
            self.root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(f"Display unavailable: {exc}")
        self.addCleanup(self.root.destroy)
        self.errors = []
        self.root.report_callback_exception = lambda _, exc, tb: self.errors.append(exc)
        self.app = Offline(self.root, Path(folder) / "test")
        self.app._show_page("cases")
        self.addCleanup(self.app.cases.close)
        self.root.geometry("960x630")
        self.root.update()
        self.project = Path(folder) / "saved.json"
        self.enterContext(patch("tkinter.filedialog.asksaveasfilename", return_value=str(self.project)))
        self.enterContext(patch("tkinter.filedialog.askopenfilenames", return_value=(str(self.project),)))
        self.enterContext(patch("tkinter.messagebox.showerror", side_effect=AssertionError("Unexpected error dialog")))

    def tearDown(self):
        self.assertEqual(self.errors, [])

    def widgets(self, parent, kind):
        for child in parent.winfo_children():
            if isinstance(child, kind) and child.winfo_viewable():
                yield child
            yield from self.widgets(child, kind)

    def click(self, name):
        import tkinter as tk
        button, = (w for w in self.widgets(self.root, tk.Label) if w["text"] == name)
        self.assertGreaterEqual(button.winfo_width(), button.winfo_reqwidth() - 2, name)
        button.action()
        self.root.update()

    def test_compare_save_and_reopen(self):
        import tkinter as tk
        from tkinter import ttk
        cases = self.app.cases
        self.click("Try examples")
        self.click("Compare pending (3)")
        text = next(self.widgets(self.root, tk.Text)).get("1.0", "end")
        self.assertIn("You expected “30” for “retention_days” and recorded “45”.", text)
        self.assertLess(text.index("15 extra days"), text.index("What matched"))
        state = next(self.widgets(self.root, ttk.Combobox))
        state.set("Ready for review")
        state.event_generate("<<ComboboxSelected>>")
        self.root.update()
        self.assertEqual(next(self.widgets(self.root, tk.Listbox)).size(), 1)
        self.click("Save all cases")
        self.assertTrue(self.project.is_file())
        original = list(cases.book.ids)
        self.click("Open")
        self.assertEqual(len(cases.book.ids), 3)
        self.assertTrue(set(original).isdisjoint(cases.book.ids))
        self.assertEqual(cases.active, cases.book.ids[0])
        self.assertEqual(cases.book.db.get_case(cases.active).status, "Ready")
        self.click("History")
        history = next(self.widgets(next(self.widgets(self.root, tk.Toplevel)), tk.Text))
        self.assertIn("First recorded comparison", history.get("1.0", "end"))

    def test_import_keeps_unsaved_work_and_selects_import_even_with_filter(self):
        import tkinter as tk
        cases = self.app.cases
        self.click("Try examples")
        self.click("Save all cases")
        self.click("Compare pending (3)")
        previous = list(cases.book.ids)
        next(self.widgets(self.root, tk.Entry)).insert(0, "Backup")
        self.root.update()
        self.assertEqual(cases.active, previous[1])
        self.click("Open")
        self.assertEqual(cases.book.ids[:3], previous)
        self.assertEqual(len(cases.book.ids), 6)
        self.assertEqual(cases.active, cases.book.ids[3])
        self.assertTrue(cases.project_dirty)
        self.assertEqual(len(cases.book.entry(previous[0])["history"]), 1)


if __name__ == "__main__":
    unittest.main()
