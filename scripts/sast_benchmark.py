"""Offline SAST pattern benchmark; only fixed repository fixtures are parsed."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from jun_security_auditor import __version__
from jun_security_auditor.sast import scan_source

CORPUS = Path(__file__).resolve().parents[1] / "benchmarks" / "sast-v1.json"
SUFFIX = {"python": ".py", "javascript": ".js"}


def score(expected, actual):
    """Exact (rule, line) match within a case; duplicates count only once."""
    expected, actual = set(expected), set(actual)
    return Counter(tp=len(expected & actual), fp=len(actual - expected), fn=len(expected - actual))


def metrics(counts):
    tp, fp, fn = (counts[key] for key in ("tp", "fp", "fn"))
    return {
        "tp": tp, "fp": fp, "fn": fn,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None,
    }


def evaluate(corpus, scanner=scan_source):
    totals = Counter()
    per_rule = {}
    cases = []
    ids = set()
    for case in corpus["cases"]:
        case_id = case["id"]
        if case_id in ids:
            raise ValueError("Duplicate benchmark case")
        ids.add(case_id)
        source = case["source"]
        expected = {(item["rule"], item["line"]) for item in case["expected"]}
        if len(expected) != len(case["expected"]) or any(
            not rule or not isinstance(line, int) or not 1 <= line <= len(source.splitlines())
            for rule, line in expected
        ):
            raise ValueError("Invalid benchmark label")

        filename = "case" + SUFFIX[case["language"]]
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / filename).write_text(source, encoding="utf-8")
            report = scanner(case_id, root)
        actual = set()
        for finding in report["findings"]:
            if finding["status"] == "warning":
                match = re.match(re.escape(filename) + r":([1-9][0-9]*):", finding["evidence"])
                check = finding["check"]
                if not match or not check.startswith("sast.") or check == "sast.coverage":
                    raise ValueError("Unexpected benchmark finding format")
                actual.add((check.removeprefix("sast."), int(match.group(1))))
            elif finding["status"] == "danger":
                raise ValueError("Unexpected danger classification in SAST")

        counts = score(expected, actual)
        totals.update(counts)
        for rule in {item[0] for item in expected | actual}:
            per_rule.setdefault(rule, Counter()).update(score(
                {item for item in expected if item[0] == rule},
                {item for item in actual if item[0] == rule},
            ))
        coverage = report["sast_summary"]
        partial = coverage["partial"] or coverage["checked"] != 1
        def labels(items):
            return [{"rule": rule, "line": line} for rule, line in sorted(items)]
        cases.append({
            "id": case_id, "language": case["language"],
            "expected": labels(expected), "actual": labels(actual),
            "false_positive": labels(actual - expected), "false_negative": labels(expected - actual),
            "partial": partial, "exact_match": expected == actual and not partial,
        })
    negative = [case for case in cases if not case["expected"]]
    return {
        "schema_version": 1, "corpus_version": corpus["version"],
        "scanner_version": __version__, "cases": len(cases),
        "exact_match_cases": sum(case["exact_match"] for case in cases),
        "partial_cases": sum(case["partial"] for case in cases),
        "negative_cases": len(negative),
        "negative_cases_with_findings": sum(bool(case["actual"]) for case in negative),
        "overall": metrics(totals),
        "per_rule": {rule: metrics(counts) for rule, counts in sorted(per_rule.items())},
        "results": cases,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Print structured results to stdout")
    args = parser.parse_args(argv)
    try:
        corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
        result = evaluate(corpus)
    except (OSError, ValueError, KeyError, TypeError):
        parser.exit(2, "Benchmark failed: corpus or scanner result invalid.\n")
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        def percent(value):
            return "n/a" if value is None else f"{value:.1%}"
        m = result["overall"]
        print(f"SAST benchmark {result['corpus_version']} ({result['cases']} synthetic cases)")
        print(f"TP={m['tp']} FP={m['fp']} FN={m['fn']}")
        print(f"Precision={percent(m['precision'])} Recall={percent(m['recall'])} F1={percent(m['f1'])}")
        print(f"Exact cases={result['exact_match_cases']}/{result['cases']} Partial={result['partial_cases']}")
        print("Rule                         TP  FP  FN  Precision  Recall")
        for rule, row in result["per_rule"].items():
            print(f"{rule:28} {row['tp']:3} {row['fp']:3} {row['fn']:3} "
                  f"{percent(row['precision']):>10} {percent(row['recall']):>7}")
        print("Synthetic rule candidates only; not real-world vulnerability detection accuracy.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
