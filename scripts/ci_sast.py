"""Review the explicitly authorized CI checkout without running its target code."""
import argparse
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from jun_security_auditor.sast import scan_source
from jun_security_auditor.scope import load_scope


def run(source: Path, output: Path, summary: Path) -> int:
    source = source.resolve(strict=True)
    if not source.is_dir():
        raise ValueError("Source must be a directory")
    # The workflow authorizes only its checkout; there is no URL or external lookup.
    with TemporaryDirectory() as temp:
        scope = Path(temp) / "scope.json"
        scope.write_text(json.dumps({"targets": {"checkout": {
            "authorized": True, "source": str(source)
        }}}), encoding="utf-8")
        target = load_scope(scope)["checkout"]
        report = scan_source("checkout", target.source)
    counts = report["summary"]
    coverage = report["sast_summary"]
    # Do not report untrusted filenames or source text in the job summary.
    # Candidates and incomplete coverage require review, not a vulnerability verdict.
    message = "REVIEW — SAST candidates or incomplete coverage" if (
        counts["warning"] or counts["unverified"] or coverage["partial"]
    ) else "PASS — selected SAST pattern coverage only"
    if counts["danger"]:
        message = "DANGER — review SAST findings"
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x", encoding="utf-8") as file:
        json.dump(report, file, ensure_ascii=False, indent=2)
    with summary.open("a", encoding="utf-8") as file:
        file.write(f"## Static application security testing (SAST)\n\n**{message}**\n\n")
        file.write("| Status | Count |\n|---|---:|\n")
        for status in ("pass", "warning", "danger", "unverified"):
            file.write(f"| {status.upper()} | {counts[status]} |\n")
        file.write(f"\nSupported files inspected: {coverage['checked']}. "
                   f"Coverage: {'partial' if coverage['partial'] else 'selected patterns only'}.\n")
        file.write("\nWarnings are candidates, not confirmed vulnerabilities. "
                   "Test fixtures and examples are included. See sast.json for locations.\n")
    print(message)
    return 1 if counts["danger"] else 0


def main(argv=None):
    parser = argparse.ArgumentParser()
    for arg in ("source", "output", "summary"):
        parser.add_argument("--" + arg, type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        return run(args.source, args.output, args.summary)
    except (OSError, ValueError, TypeError):
        print("CI SAST execution failed.", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
