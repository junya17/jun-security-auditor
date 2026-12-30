"""Offline inventory, CycloneDX component export, and CISA KEV matching."""
import json
import re
import uuid
from datetime import date, datetime, timezone
from pathlib import Path
from urllib.parse import quote
from .local import read_regular, parse_dependency_report
from .model import Finding as F

CVE = re.compile(r"CVE-\d{4}-\d{4,}")
NAME = re.compile(r"[A-Za-z0-9_.-]{1,150}")
NPM = re.compile(r"(?:@[a-zA-Z0-9_.-]+/)?[a-zA-Z0-9_.-]{1,150}")
VERSION = re.compile(r"[A-Za-z0-9_.+!\-]{1,150}")
MAX_JSON = 16 * 1024 * 1024

def read_json(path):
    if path is None:
        raise ValueError("No evidence configured")
    return json.loads(read_regular(path, MAX_JSON))

def python_name(name):
    return re.sub(r"[-_.]+", "-", name).lower()

def advisory_cves(v):
    aliases = v.get("aliases", [])
    if not isinstance(aliases, list) or len(aliases) > 100 or any(
        not isinstance(a, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,150}", a)
        for a in aliases
    ):
        raise ValueError("Malformed advisory aliases")
    return sorted({s for s in [v["id"], *aliases] if CVE.fullmatch(s)})

def dependency_evidence(path):
    data = read_json(path)
    # Validate using the existing importer before interpreting individual records.
    parse_dependency_report(data)
    for item in data["dependencies"]:
        for v in item.get("vulns", []):
            advisory_cves(v)
    return data

def inventory(source: Path | None, dependency_report: Path | None, *, online=False):
    """Return versioned component identities and coverage notes; never resolve/install."""
    components = {}
    issues = []
    def add(ecosystem, name, version, origin):
        key = (ecosystem, name, version)
        components.setdefault(key, set()).add(origin)
    audited = set()
    if dependency_report is not None:
        try:
            for item in dependency_evidence(dependency_report)["dependencies"]:
                if "skip_reason" in item:
                    issues.append("A Python package was skipped in the imported report.")
                    continue
                name, version = python_name(item["name"]), item["version"]
                add("pypi", name, version, "pip-audit")
                audited.add((name, version))
        except (OSError, ValueError, TypeError, RecursionError):
            issues.append("Dependency report invalid or unreadable.")
    declared = set()
    if source is not None:
        path = source / "requirements.txt"
        if path.exists() or path.is_symlink():
            try:
                for line in read_regular(path, 512 * 1024).decode("utf-8").splitlines():
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    match = re.fullmatch(r"([A-Za-z0-9_.-]{1,150})\s*==\s*([A-Za-z0-9_.+!\-]{1,150})(?:\s+#.*)?", line)
                    if not match:
                        issues.append("Non-simple requirement skipped (range, marker, URL, hash or include).")
                        continue
                    name, version = python_name(match[1]), match[2]
                    add("pypi", name, version, "requirements.txt")
                    declared.add((name, version))
            except (OSError, ValueError, UnicodeError):
                issues.append("requirements.txt unreadable.")
        lock = source / "package-lock.json"
        if lock.exists() or lock.is_symlink():
            try:
                data = read_json(lock)
                packages = data.get("packages") if isinstance(data, dict) else None
                if not isinstance(packages, dict) or data.get("lockfileVersion") not in (2, 3) or len(packages)>50000:
                    raise ValueError("Unsupported npm lock")
                for location, item in packages.items():
                    if not location:
                        continue
                    if not isinstance(item, dict) or item.get("link") or "node_modules/" not in location:
                        issues.append("npm workspace/link or unsupported entry skipped.")
                        continue
                    if online and item.get("resolved") and (not isinstance(item["resolved"], str)
                            or not item["resolved"].startswith("https://registry.npmjs.org/")):
                        issues.append("Non-public-registry npm entry skipped.")
                        continue
                    name = item.get("name") or location.rsplit("node_modules/", 1)[-1]
                    version = item.get("version")
                    if not isinstance(name, str) or not NPM.fullmatch(name) or not isinstance(version, str) or not VERSION.fullmatch(version):
                        issues.append("npm entry without a supported name/version skipped.")
                        continue
                    add("npm", name, version, "package-lock.json")
            except (OSError, ValueError, TypeError, RecursionError):
                issues.append("package-lock.json invalid or unsupported.")
        if (source / "package.json").exists() and not lock.exists():
            issues.append("package.json without lock: exact npm versions unavailable.")
        if (source / "pyproject.toml").exists() and (online or not path.exists()):
            issues.append("pyproject dependencies not resolved; supply pip-audit report.")
        if online and any((source / name).exists() for name in
                          ("uv.lock", "poetry.lock", "Pipfile.lock", "yarn.lock",
                           "pnpm-lock.yaml", "Cargo.lock", "Gemfile.lock", "go.sum", "Package.resolved")):
            issues.append("Other lockfile formats are not checked by this online scanner.")
    missing = declared - audited
    if missing and not online:
        issues.append(f"{len(missing)} pinned Python identities have no exact version in the supplied audit report.")
    if not online and any(k[0] == "npm" for k in components):
        issues.append("npm inventory only: no npm vulnerability database check.")
    return components, sorted(set(issues))

def inventory_findings(source, dependency_report):
    components, issues = inventory(source, dependency_report)
    status = "unverified" if issues or not components else "pass"
    return [F("dependency.inventory", status,
              f"{len(components)} unique versioned identities. " + " ".join(issues),
              "Inventory is not proof of vulnerability coverage; audit the actual deployed environment.")]

def sbom(source, dependency_report):
    components, issues = inventory(source, dependency_report)
    entries = []
    for (ecosystem, name, version), origins in sorted(components.items()):
        purl = f"pkg:{ecosystem}/{quote(name, safe='/')}@{quote(version, safe='')}"
        entries.append({"type": "library", "name": name, "version": version,
                        "bom-ref": purl, "purl": purl,
                        "properties": [{"name": "jun:inventory:source", "value": x} for x in sorted(origins)]})
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": "urn:uuid:" + str(uuid.uuid4()), "version": 1,
        "metadata": {"timestamp": datetime.now(timezone.utc).isoformat(),
                     "properties": [{"name": "jun:inventory:coverage", "value": "Partial component inventory; dependency graph not resolved."},
                                    *[{"name": "jun:inventory:limitation", "value": x} for x in issues]]},
        "components": entries,
    }

def kev_findings(dependency_report, kev_catalog):
    """Match only validated CVE identifiers/aliases; no fuzzy product or version inference."""
    try:
        data = dependency_evidence(dependency_report)
        catalog = read_json(kev_catalog)
        if not isinstance(catalog, dict) or not isinstance(catalog.get("vulnerabilities"), list):
            raise ValueError("Invalid KEV catalog")
        released = catalog.get("dateReleased")
        if not isinstance(released, str):
            raise ValueError("Missing catalog date")
        timestamp = datetime.fromisoformat(released.replace("Z", "+00:00"))
        if timestamp.tzinfo is None:
            raise ValueError("Catalog timestamp needs timezone")
        entries = catalog["vulnerabilities"]
        if not entries or type(catalog.get("count")) is not int or catalog["count"] != len(entries):
            raise ValueError("Catalog count mismatch")
        ids = set()
        for entry in entries:
            cve = entry.get("cveID") if isinstance(entry, dict) else None
            if not isinstance(cve, str) or not CVE.fullmatch(cve):
                raise ValueError("Invalid KEV CVE")
            ids.add(cve)
        if len(ids) != len(entries):
            raise ValueError("Duplicate KEV CVE")
    except (OSError, ValueError, TypeError, RecursionError):
        return [F("kev", "unverified", "No valid local KEV catalog and dependency evidence pair.",
                  "Import a current official CISA KEV JSON catalog and pip-audit report.")]
    matches = set()
    unknown = skipped = advisory_count = checked = 0
    for item in data["dependencies"]:
        if "skip_reason" in item:
            skipped += 1
            continue
        checked += 1
        for v in item["vulns"]:
            advisory_count += 1
            cves = advisory_cves(v)
            if not cves:
                unknown += 1
            for cve in set(cves) & ids:
                matches.add((item["name"], item["version"], cve))
    age = (datetime.now(timezone.utc).date() - timestamp.astimezone(timezone.utc).date()).days
    stale = age < 0 or age > 7
    results = [F("kev.match", "danger", f"{name} {version}: {cve} (CISA KEV catalog match)",
                 "Prioritize remediation; confirm deployment impact and vendor guidance.")
               for name, version, cve in sorted(matches)[:1000]]
    status = "danger" if matches else ("unverified" if stale or unknown or skipped or not checked else "pass")
    results.append(F("kev", status,
                     f"{len(matches)} matches, {advisory_count} imported advisories, {unknown} without CVE, {skipped} skipped; catalog date {timestamp.date().isoformat()}. "
                     + ("Catalog outside 0–7 day freshness window. " if stale else "")
                     + "Catalog authenticity and dependency report freshness not independently verified.",
                     "KEV is not an exhaustive vulnerability list; a non-match is not evidence of safety."))
    return results
