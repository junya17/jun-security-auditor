"""Bounded, opt-in enrichment of already-matched OSV advisory IDs."""
import http.client
import json
import re
import ssl
import time
from urllib.parse import quote
from .supply_chain import python_name, VERSION

MAX_DETAILS = 20
MAX_BYTES = 512 * 1024
DETAIL_BUDGET = 15
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,149}")
CVE = re.compile(r"CVE-\d{4}-\d{4,}")
CWE = re.compile(r"CWE-\d{1,8}")
ECOSYSTEM = {"pypi": "PyPI", "npm": "npm"}


def get_detail(advisory_id, timeout=3):
    if not isinstance(advisory_id, str) or not ID.fullmatch(advisory_id):
        raise ValueError("Invalid advisory identifier")
    conn = http.client.HTTPSConnection("api.osv.dev", timeout=timeout, context=ssl.create_default_context())
    try:
        conn.request("GET", "/v1/vulns/" + quote(advisory_id, safe=""), headers={"Accept": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError("OSV detail unavailable")
        payload = response.read(MAX_BYTES + 1)
        if len(payload) > MAX_BYTES:
            raise ValueError("OSV detail too large")
        return json.loads(payload)
    finally:
        conn.close()


def safe_text(value, limit):
    # Plain text only, bounded; never interpreted as HTML or instructions.
    if not isinstance(value, str):
        return ""
    return "".join(c for c in value if c in "\n\t" or (c.isprintable() and c != "\u202e"))[:limit]


def valid_list(value, pattern, limit=100):
    if not isinstance(value, list):
        return []
    return sorted({v for v in value[:limit] if isinstance(v, str) and pattern.fullmatch(v)})


def specific_fields(data):
    field = data.get("database_specific")
    return field if isinstance(field, dict) else {}


def severity_fields(data):
    vectors = set()
    entries = data.get("severity")
    if isinstance(entries, list):
        for entry in entries[:20]:
            if not isinstance(entry, dict):
                continue
            kind, score = entry.get("type"), entry.get("score")
            if kind in ("CVSS_V2", "CVSS_V3", "CVSS_V4") and isinstance(score, str) and re.fullmatch(r"[A-Za-z0-9:/()._+\-]{1,250}", score):
                vectors.add((kind, score))
    label = specific_fields(data).get("severity")
    return vectors, {label} if isinstance(label, str) and label in ("CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW", "UNKNOWN") else set()


def parse_detail(advisory_id, data, identities):
    if not isinstance(data, dict) or data.get("id") != advisory_id:
        raise ValueError("OSV detail ID mismatch")
    if data.get("withdrawn"):
        raise ValueError("Advisory withdrawn; verify current status separately")
    aliases = valid_list(data.get("aliases"), ID)
    cves = sorted({a for a in [advisory_id, *aliases] if CVE.fullmatch(a)})
    cwes = set(valid_list(specific_fields(data).get("cwe_ids"), CWE))
    global_vectors, global_labels = severity_fields(data)
    vectors, labels = set(global_vectors), set(global_labels)
    affected = data.get("affected")
    if not isinstance(affected, list):
        affected = []
    packages = []
    for ecosystem, name, version in sorted(identities):
        fixed = set()
        package_vectors = set(global_vectors)
        for entry in affected[:500]:
            if not isinstance(entry, dict) or not isinstance(entry.get("package"), dict):
                continue
            package = entry["package"]
            package_name = package.get("name")
            if not isinstance(package_name, str) or package.get("ecosystem") != ECOSYSTEM[ecosystem]:
                continue
            if ecosystem == "pypi":
                package_name = python_name(package_name)
            if name != package_name:
                continue
            v, severity_labels = severity_fields(entry)
            vectors.update(v)
            package_vectors.update(v)
            labels.update(severity_labels)
            cwes.update(valid_list(specific_fields(entry).get("cwe_ids"), CWE))
            ranges = entry.get("ranges")
            if not isinstance(ranges, list):
                continue
            for affected_range in ranges[:100]:
                if not isinstance(affected_range, dict) or affected_range.get("type") not in ("ECOSYSTEM", "SEMVER"):
                    continue
                events = affected_range.get("events")
                if not isinstance(events, list):
                    continue
                for event in events[:100]:
                    candidate = event.get("fixed") if isinstance(event, dict) else None
                    if isinstance(candidate, str) and VERSION.fullmatch(candidate):
                        fixed.add(candidate)
        packages.append({"ecosystem": ecosystem, "name": name, "version": version,
                         "fixed_events": sorted(fixed)[:30],
                         "cvss_vectors": [{"type": t, "vector": v} for t, v in sorted(package_vectors)[:20]]})
    return {"id": advisory_id, "status": "retrieved", "aliases": aliases,
            "cves": cves, "cwes": sorted(cwes)[:100],
            "summary": safe_text(data.get("summary"), 600),
            "description": safe_text(data.get("details"), 2400),
            "severity_labels": sorted(labels),
            "cvss_vectors": [{"type": t, "vector": v} for t, v in sorted(vectors)[:20]],
            "packages": packages,
            "source": "https://osv.dev/vulnerability/" + advisory_id}


def enrich(matches):
    """Fetch only IDs seen in verified batch results; no arbitrary user URL."""
    details = []
    deadline = time.monotonic() + DETAIL_BUDGET
    for advisory_id in sorted(matches)[:MAX_DETAILS]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            data = get_detail(advisory_id, timeout=min(3, remaining))
            details.append(parse_detail(advisory_id, data, matches[advisory_id]))
        except (OSError, http.client.HTTPException, ValueError, TypeError, RecursionError):
            details.append({"id": advisory_id, "status": "unverified"})
    retrieved = sum(row["status"] == "retrieved" for row in details)
    return details, {"matched_ids": len(matches), "retrieved": retrieved,
                     "unverified": len(matches) - retrieved}
