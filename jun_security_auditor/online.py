"""Explicitly opted-in, read-only OSV package version lookup."""
import http.client
import json
import re
import ssl
from .model import Finding as F, report
from .supply_chain import inventory
from .venv_inventory import installed_packages
from .advisory import enrich
from .risk import risk_analysis

MAX_PACKAGES = 200
MAX_RESPONSE = 2 * 1024 * 1024
MAX_FINDINGS = 1000
ID = re.compile(r"[A-Za-z0-9_.-]{1,150}")
ECOSYSTEM = {"pypi": "PyPI", "npm": "npm"}


def query_osv(queries):
    # Fixed destination, certificate verification, no redirects or ambient proxy.
    connection = http.client.HTTPSConnection("api.osv.dev", timeout=15,
                                             context=ssl.create_default_context())
    try:
        connection.request("POST", "/v1/querybatch",
                           body=json.dumps({"queries": queries}).encode(),
                           headers={"Content-Type": "application/json",
                                    "Accept": "application/json"})
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError("OSV request failed")
        payload = response.read(MAX_RESPONSE + 1)
        if len(payload) > MAX_RESPONSE:
            raise ValueError("OSV response too large")
        return json.loads(payload)
    finally:
        connection.close()


def online_audit(target_id, target, *, include_details=False, include_kev=False):
    """Do not install, execute, resolve, or upload project files."""
    findings = []
    # Source inventory takes priority; imported snapshots are explicitly optional.
    components, issues = inventory(target.source, target.dependency_report, online=True)
    installed, install_issues = installed_packages(target.source)
    issues.extend(install_issues)
    for key, origins in installed.items():
        components.setdefault(key, set()).update(origins)
    # A manifest and installed snapshot can legitimately disagree. Keep both,
    # but do not claim the manifest represents the active runtime.
    versions = {}
    for ecosystem, name, version in components:
        if ecosystem == "pypi":
            versions.setdefault(name, set()).add(version)
    if any(len(v) > 1 for v in versions.values()):
        issues.append("Multiple Python versions for a package detected; active version not determined.")
    keys = sorted(components)
    if len(keys) > MAX_PACKAGES:
        issues.append(f"Limit: only the first {MAX_PACKAGES} of {len(keys)} identities queried.")
    selected = keys[:MAX_PACKAGES]
    if not selected:
        issues.append("No supported exact package versions available; no request sent.")
    if target.dependency_report is not None:
        issues.append("Imported versions may be stale or from a different environment.")
    rows = [{"ecosystem": ecosystem, "name": name, "version": version,
             "origins": sorted(components[(ecosystem, name, version)]),
             "status": "unverified", "fully_queried": False, "advisory_count": None}
            for ecosystem, name, version in selected]
    checked = matched = 0
    matches = {}
    match_rows = []
    partial = False
    if selected:
        queries = [{"package": {"name": name, "ecosystem": ECOSYSTEM[ecosystem]},
                    "version": version} for ecosystem, name, version in selected]
        try:
            data = query_osv(queries)
            results = data.get("results") if isinstance(data, dict) else None
            if not isinstance(results, list) or len(results) != len(selected):
                raise ValueError("Invalid OSV response count")
            # Validate all records before trusting any negative result.
            normalized = []
            for item in results:
                if not isinstance(item, dict) or set(item) - {"vulns", "next_page_token"}:
                    raise ValueError("Invalid OSV result")
                vulns = item.get("vulns", [])
                token = item.get("next_page_token", "")
                if not isinstance(vulns, list) or not isinstance(token, str):
                    raise ValueError("Invalid OSV result")
                ids = set()
                for vuln in vulns:
                    aid = vuln.get("id") if isinstance(vuln, dict) else None
                    if not isinstance(aid, str) or not ID.fullmatch(aid):
                        raise ValueError("Invalid OSV advisory ID")
                    ids.add(aid)
                normalized.append((sorted(ids), bool(token)))
            for row, (ecosystem, name, version), (ids, more) in zip(rows, selected, normalized):
                row.update(status="danger" if ids else ("unverified" if more else "pass"),
                           fully_queried=not more, advisory_count=len(ids))
                if more:
                    partial = True
                else:
                    checked += 1
                matched += len(ids)
                for aid in ids:
                    if len(match_rows) < MAX_FINDINGS:
                        match_rows.append([ecosystem, name, version, aid])
                    if include_details:
                        matches.setdefault(aid, set()).add((ecosystem, name, version))
                    if len(findings) < MAX_FINDINGS:
                        findings.append(F("dependency.online.match", "danger",
                            f"{ecosystem}: {name} {version}: {aid}",
                            f"Review https://osv.dev/vulnerability/{aid}; verify affected usage and patched versions. Severity not assessed."))
            if partial:
                issues.append("OSV returned paginated results; additional advisories were not queried.")
            if matched > MAX_FINDINGS:
                issues.append("Advisory display limit reached.")
        except (OSError, http.client.HTTPException, ValueError, TypeError, RecursionError):
            issues.append("OSV unavailable or invalid response; no negative result inferred.")
    status = "danger" if matched else ("unverified" if issues or checked != len(keys) or not checked else "pass")
    findings.append(F("dependency.online", status,
        f"OSV: {checked}/{len(keys)} exact identities fully queried; {matched} advisory matches.",
        "Review the actual deployed environment and vendor advisories; a non-match does not prove safety."))
    if issues:
        findings.append(F("dependency.online.coverage", "unverified", " ".join(sorted(set(issues))),
                          "Provide supported exact version evidence; investigate omitted dependencies separately."))
    details, detail_summary = ([], None)
    if include_details:
        details, detail_summary = enrich(matches)
        if detail_summary["unverified"]:
            findings.append(F("dependency.online.details", "unverified",
                f'{detail_summary["unverified"]} matched advisory IDs lack verified detail.',
                "Review the original OSV IDs separately. Match results are unchanged."))
    groups, risk_summary = ([], None)
    if include_details:
        groups, risk_summary = risk_analysis(matches, details, include_kev)
        if risk_summary["kev"]["status"] == "unverified":
            findings.append(F("dependency.online.kev", "unverified", "No current valid CISA KEV catalog retrieved.",
                              "Review KEV separately; original OSV matches are unchanged."))
        if risk_summary["displayed_groups"] < risk_summary["total_groups"]:
            findings.append(F("dependency.online.risk", "unverified", "Risk group display limit reached.",
                              "Review omitted matches separately."))
    result = report(target_id, findings)
    if include_details:
        result["advisory_details"] = details
        result["advisory_detail_summary"] = detail_summary
        result["risk_groups"] = groups
        result["risk_summary"] = risk_summary
    result["mode"] = "dependency-online"
    result["advisory_matches"] = match_rows
    result["advisory_matches_complete"] = checked == len(selected) and matched == len(match_rows) and bool(selected)
    result["components"] = rows
    result["component_inventory"] = {"detected": len(keys), "listed": len(rows),
                                     "fully_queried": checked, "installed_identities": len(installed)}
    result["limitations"] = [
        "Only exact identities in root requirements.txt, npm package-lock v2/v3, supplied pip-audit JSON or conventional local virtual-environment metadata.",
        "OSV receives package ecosystem, name and version, including potentially private package names.",
        "No project execution, dependency resolution or installation. Virtual-environment metadata does not prove actual usage, authenticity or deployment; global, custom, legacy and editable packages may be absent.",
        "Optional detail lookup shows published description, aliases, CWE, severity labels/vectors and matching-package fixed events if supplied. Optional risk view calculates CVSS base scores, groups explicit aliases per package identity and optionally checks a current public KEV catalog. Priorities are provisional triage, not exploitability or a safe-upgrade recommendation; original advisory counts remain unchanged.",
        "No matches means no matches in the queried database at this time, not proof of safety."
    ]
    return result
