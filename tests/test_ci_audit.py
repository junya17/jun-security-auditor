import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from scripts.ci_audit import gate, run

def result(*pairs):
    counts = {status: 0 for status in ("pass", "warning", "danger", "unverified")}
    for _, status in pairs:
        counts[status] += 1
    return {"summary": counts, "findings": [{"check": c, "status": s} for c, s in pairs]}

class CIGateTests(unittest.TestCase):
    def test_danger_fails(self):
        self.assertEqual(gate(result(("dependencies", "danger"), ("kev", "pass")))[0], 1)

    def test_missing_or_stale_evidence_fails(self):
        self.assertEqual(gate(result(("dependencies", "pass")))[0], 2)
        self.assertEqual(gate(result(("dependencies", "pass"), ("kev", "unverified")))[0], 2)

    def test_warnings_and_web_unverified_are_review(self):
        code, message = gate(result(("dependencies", "pass"), ("kev", "pass"),
                                   ("secrets", "warning"), ("https", "unverified")))
        self.assertEqual(code, 0)
        self.assertIn("REVIEW", message)

    def test_bad_summary_fails(self):
        data = result(("dependencies", "pass"), ("kev", "pass"))
        data["summary"]["danger"] = 10
        with self.assertRaises(ValueError):
            gate(data)

    def test_duplicate_evidence_fails(self):
        with self.assertRaises(ValueError):
            gate(result(("dependencies", "pass"), ("dependencies", "pass"), ("kev", "pass")))

    def test_local_integration_no_network(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            src, evidence, output = (root / x for x in ("source", "evidence", "results"))
            src.mkdir()
            evidence.mkdir()
            (src / "requirements.txt").write_text("demo==1.0\n")
            (evidence / "dependencies.json").write_text(json.dumps({"dependencies": [
                {"name": "demo", "version": "1.0", "vulns": []}]}))
            (evidence / "kev.json").write_text(json.dumps({
                "dateReleased": datetime.now(timezone.utc).isoformat(),
                "count": 1, "vulnerabilities": [{"cveID": "CVE-2099-12345"}]
            }))
            summary = root / "summary.md"
            self.assertEqual(run(src, evidence, output, summary), 0)
            self.assertIn("REVIEW", summary.read_text())
            self.assertTrue((output / "audit.json").exists())
            self.assertEqual(json.loads((output / "sbom.json").read_text())["bomFormat"], "CycloneDX")
            self.assertEqual(sorted(p.name for p in output.iterdir()), ["audit.json", "sbom.json"])

if __name__ == "__main__":
    unittest.main()
