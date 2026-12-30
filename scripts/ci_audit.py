"""Run authorized source-only audit for GitHub Actions and enforce an evidence gate."""
import argparse
import json
import subprocess
import sys
from pathlib import Path

STATUSES = ("pass", "warning", "danger", "unverified")
REQUIRED_EVIDENCE = ("dependencies", "kev")

def gate(report):
    """Danger or missing dependency/KEV evidence blocks CI; other warnings are visible."""
    if not isinstance(report, dict) or not isinstance(report.get("findings"), list):
        raise ValueError("Malformed audit report")
    findings = report["findings"]
    counts = dict.fromkeys(STATUSES, 0)
    required = {}
    for finding in findings:
        if not isinstance(finding, dict):
            raise ValueError("Malformed finding")
        status = finding.get("status")
        check = finding.get("check")
        if status not in STATUSES or not isinstance(check, str):
            raise ValueError("Unknown finding")
        counts[status] += 1
        if check in REQUIRED_EVIDENCE:
            if check in required:
                raise ValueError("Duplicate required check")
            required[check] = status
    if report.get("summary") != counts:
        raise ValueError("Mismatched audit summary")
    if counts["danger"]:
        return 1, "DANGER — review vulnerability findings"
    if any(required.get(check) != "pass" for check in REQUIRED_EVIDENCE):
        return 2, "INCOMPLETE — dependency/KEV evidence missing or unverified"
    if counts["warning"] or counts["unverified"]:
        return 0, "REVIEW — warnings or other unverified checks remain"
    return 0, "PASS — configured checks completed"

def run(source, evidence, output, summary):
    source = source.resolve(strict=True)
    if not source.is_dir():
        raise ValueError("Source must be a directory")
    output.mkdir(parents=True, exist_ok=True)
    target = {"authorized": True, "source": str(source)}
    # Missing data is intentionally left absent, never replaced with demo evidence.
    for field, filename in (("dependency_report", "dependencies.json"), ("kev_catalog", "kev.json")):
        path = evidence / filename
        if path.is_file() and not path.is_symlink():
            target[field] = str(path.resolve())
    scope = evidence / "ci-scope.json"
    with scope.open("x", encoding="utf-8") as file:
        json.dump({"targets": {"checkout": target}}, file)
    base = [sys.executable, "-m", "jun_security_auditor"]
    with (output / "audit.json").open("x", encoding="utf-8") as file:
        scan = subprocess.run(base + ["scan", "--scope", str(scope), "checkout", "--json"],
                              stdout=file, check=False, timeout=120)
    if scan.returncode not in (0, 1, 2):
        raise ValueError("Audit failed to execute")
    with (output / "audit.json").open(encoding="utf-8") as file:
        report = json.load(file)
    result, message = gate(report)
    expected = 1 if report["summary"]["danger"] else (2 if report["summary"]["warning"] or report["summary"]["unverified"] else 0)
    if scan.returncode != expected:
        raise ValueError("Audit exit code disagrees with findings")
    sbom = subprocess.run(base + ["sbom", "--scope", str(scope), "checkout", "--output", str(output / "sbom.json")],
                          check=False, timeout=120)
    if sbom.returncode not in (0, 2):
        raise ValueError("SBOM export failed")
    # Only controlled text/counts in job summary, never untrusted filenames or advisory descriptions.
    with summary.open("a", encoding="utf-8") as file:
        file.write("## jun-security-auditor\n\n")
        file.write(f"**{message}**\n\n")
        file.write("| Status | Count |\n|---|---:|\n")
        for status in STATUSES:
            file.write(f"| {status.upper()} | {report['summary'][status]} |\n")
        file.write("\nSource-only scan: live web/TLS checks are intentionally unverified. "
                   "See the redacted audit and SBOM artifacts; SBOM coverage is partial.\n")
    print(message)
    return result

def main(argv=None):
    parser = argparse.ArgumentParser()
    for arg in ("source", "evidence", "output", "summary"):
        parser.add_argument("--" + arg, type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        return run(args.source, args.evidence, args.output, args.summary)
    except (OSError, ValueError, TypeError, subprocess.TimeoutExpired):
        print("CI audit execution failed; see preceding steps.", file=sys.stderr)
        return 3

if __name__ == "__main__":
    raise SystemExit(main())
