import json
from pathlib import Path
import tempfile
import unittest
from scripts.ci_sast import main, run


class CISastTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "checkout"
        self.source.mkdir()
        self.output = self.root / "reports" / "sast.json"
        self.summary = self.root / "summary.md"

    def test_safe_source(self):
        (self.source / "app.py").write_text("print(1)\n")
        self.assertEqual(run(self.source, self.output, self.summary), 0)
        report = json.loads(self.output.read_text())
        self.assertEqual(report["mode"], "sast")
        self.assertEqual(report["summary"]["pass"], 1)
        self.assertIn("PASS — selected SAST", self.summary.read_text())

    def test_candidate_review_no_source_execution_or_log_leak(self):
        # If executed this code would raise. It must be parsed only.
        (self.source / "private-name.py").write_text(
            'raise RuntimeError("not-for-report")\neval(data)\n')
        self.assertEqual(run(self.source, self.output, self.summary), 0)
        report = json.loads(self.output.read_text())
        self.assertEqual(report["summary"]["warning"], 1)
        self.assertIn("private-name.py:2:", self.output.read_text())
        self.assertNotIn("not-for-report", self.output.read_text())
        self.assertNotIn("private-name.py", self.summary.read_text())
        self.assertIn("REVIEW", self.summary.read_text())

    def test_partial_review(self):
        (self.source / "app.ts").write_text("const x = 1;")
        self.assertEqual(run(self.source, self.output, self.summary), 0)
        report = json.loads(self.output.read_text())
        self.assertTrue(report["sast_summary"]["partial"])
        self.assertEqual(report["summary"]["unverified"], 1)
        self.assertIn("Coverage: partial", self.summary.read_text())

    def test_execution_error_fails(self):
        args = ["--source", str(self.root / "missing"),
                "--output", str(self.output), "--summary", str(self.summary)]
        self.assertEqual(main(args), 3)
        self.assertFalse(self.output.exists())

    def test_no_report_overwrite(self):
        (self.source / "app.py").write_text("print(1)\n")
        self.assertEqual(run(self.source, self.output, self.summary), 0)
        before = self.output.read_bytes()
        args = ["--source", str(self.source), "--output", str(self.output),
                "--summary", str(self.summary)]
        self.assertEqual(main(args), 3)
        self.assertEqual(self.output.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
