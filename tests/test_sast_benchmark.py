"""Validate benchmark accounting and fixture coverage without executing fixtures."""
from collections import Counter
import contextlib
import io
import json
import unittest

from scripts.sast_benchmark import CORPUS, evaluate, main, metrics, score


class BenchmarkTests(unittest.TestCase):
    def test_exact_rule_and_line_scoring(self):
        counts = score({("a", 1), ("b", 2)}, {("a", 1), ("b", 3), ("c", 5)})
        self.assertEqual(counts, Counter(tp=1, fp=2, fn=1))
        result = metrics(counts)
        self.assertAlmostEqual(result["precision"], 1 / 3)
        self.assertAlmostEqual(result["recall"], 1 / 2)
        self.assertAlmostEqual(result["f1"], 2 / 5)

    def test_undefined_metrics_are_null(self):
        result = metrics(Counter())
        self.assertIsNone(result["precision"])
        self.assertIsNone(result["recall"])
        self.assertIsNone(result["f1"])

    def test_fixed_corpus_is_balanced_and_deterministic(self):
        corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
        result = evaluate(corpus)
        self.assertEqual(result, evaluate(corpus))
        self.assertEqual(result["cases"], 40)
        self.assertEqual(result["negative_cases"], 16)
        self.assertEqual(len(result["per_rule"]), 8)
        self.assertEqual(result["partial_cases"], 0)
        totals = result["overall"]
        self.assertEqual(totals["tp"] + totals["fn"], 24)
        for key in ("tp", "fp", "fn"):
            self.assertEqual(totals[key], sum(rule[key] for rule in result["per_rule"].values()))
        self.assertEqual(result["exact_match_cases"], sum(c["exact_match"] for c in result["results"]))
        self.assertNotIn('"source"', json.dumps(result))

    def test_partial_coverage_is_not_silently_counted_as_exact(self):
        corpus = {"version": "test", "cases": [{
            "id": "partial", "language": "python", "source": "x = 1\n", "expected": [],
        }]}

        def incomplete(_case, _root):
            return {"findings": [], "sast_summary": {"partial": True, "checked": 0}}

        result = evaluate(corpus, scanner=incomplete)
        self.assertEqual(result["partial_cases"], 1)
        self.assertEqual(result["exact_match_cases"], 0)

    def test_duplicate_case_is_rejected(self):
        case = {"id": "duplicate", "language": "python", "source": "x = 1\n", "expected": []}
        with self.assertRaises(ValueError):
            evaluate({"version": "test", "cases": [case, case]})

    def test_json_output(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["--json"]), 0)
        result = json.loads(out.getvalue())
        self.assertEqual(result["schema_version"], 1)
        self.assertEqual(result["corpus_version"], "sast-v1")


if __name__ == "__main__":
    unittest.main()
