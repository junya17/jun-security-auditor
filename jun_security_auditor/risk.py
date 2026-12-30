"""Conservative CVSS base scoring, alias grouping and optional CISA KEV lookup."""
import http.client
import json
import math
import re
import ssl
from datetime import datetime, timezone

CVE = re.compile(r"CVE-\d{4}-\d{4,19}")
ADVISORY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,149}")
KEV_SOURCES = (
    ("www.cisa.gov", "/sites/default/files/feeds/known_exploited_vulnerabilities.json"),
    ("raw.githubusercontent.com", "/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"),
)
MAX_KEV_BYTES = 16 * 1024 * 1024
MAX_GROUPS = 1000

BASE_METRICS = {
    "CVSS_V2": {"AV", "AC", "Au", "C", "I", "A"},
    "CVSS_V3": {"AV", "AC", "PR", "UI", "S", "C", "I", "A"},
    "CVSS_V4": {"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"},
}


def base_score(kind, vector):
    """Use the published cvss library; never estimate absent or invalid scores."""
    if kind not in BASE_METRICS or not isinstance(vector, str) or len(vector) > 250:
        return None
    try:
        from cvss import CVSS2, CVSS3, CVSS4
        classes = {"CVSS_V2": CVSS2, "CVSS_V3": CVSS3, "CVSS_V4": CVSS4}
        raw = vector.strip()
        if kind == "CVSS_V2":
            raw = raw.removeprefix("CVSS:2.0/").removeprefix("(").removesuffix(")")
            prefix, metrics = "", raw
        else:
            prefix, metrics = raw.split("/", 1)
            if prefix not in (("CVSS:3.0", "CVSS:3.1") if kind == "CVSS_V3" else ("CVSS:4.0",)):
                return None
        pairs = [part.split(":", 1) for part in metrics.split("/")]
        if any(len(pair) != 2 for pair in pairs):
            return None
        if len({pair[0] for pair in pairs}) != len(pairs):
            return None
        chosen = [pair for pair in pairs if pair[0] in BASE_METRICS[kind]]
        if {pair[0] for pair in chosen} != BASE_METRICS[kind]:
            return None
        classes[kind](raw)  # Validate original optional metrics too.
        base = (prefix + "/" if prefix else "") + "/".join(":".join(pair) for pair in chosen)
        score = float(classes[kind](base).scores()[0])
        if not math.isfinite(score) or not 0 <= score <= 10:
            return None
        return score
    except Exception:
        # Third-party parser errors, missing optional runtime, malformed vector.
        # No fallback score or fabricated value.
        return None


def parse_catalog(data, now=None):
    if not isinstance(data, dict):
        raise ValueError("Invalid KEV catalog")
    released = data.get("dateReleased")
    entries = data.get("vulnerabilities")
    if not isinstance(released, str) or not isinstance(entries, list) or not entries \
            or type(data.get("count")) is not int or data["count"] != len(entries):
        raise ValueError("Invalid KEV catalog")
    stamp = datetime.fromisoformat(released.replace("Z", "+00:00"))
    if stamp.tzinfo is None:
        raise ValueError("Invalid KEV timestamp")
    now = now or datetime.now(timezone.utc)
    age = (now.date() - stamp.astimezone(timezone.utc).date()).days
    if age < 0 or age > 7:
        raise ValueError("KEV catalog stale")
    ids = set()
    for item in entries:
        cve = item.get("cveID") if isinstance(item, dict) else None
        if not isinstance(cve, str) or not CVE.fullmatch(cve) or cve in ids:
            raise ValueError("Invalid KEV ID")
        ids.add(cve)
    return ids, stamp.astimezone(timezone.utc).date().isoformat()


def fetch_catalog():
    """Two fixed HTTPS endpoints; no package names, no redirects."""
    for host, path in KEV_SOURCES:
        conn = None
        try:
            conn = http.client.HTTPSConnection(host, timeout=5, context=ssl.create_default_context())
            conn.request("GET", path, headers={"Accept": "application/json", "User-Agent": "jun-security-auditor/0.4.0"})
            response = conn.getresponse()
            if response.status != 200:
                raise ValueError("KEV unavailable")
            body = response.read(MAX_KEV_BYTES + 1)
            if len(body) > MAX_KEV_BYTES:
                raise ValueError("KEV too large")
            ids, date = parse_catalog(json.loads(body))
            return ids, {"status": "retrieved", "date": date, "source": "https://" + host + path}
        except (OSError, http.client.HTTPException, ValueError, TypeError, RecursionError, OverflowError):
            pass
        finally:
            if conn is not None:
                conn.close()
    return set(), {"status": "unverified"}


def risk_analysis(matches, details, include_kev=False):
    """Group explicit alias connections within each exact package identity."""
    detail_by_id = {row["id"]: row for row in details if row.get("status") == "retrieved"}
    if not include_kev:
        kev_ids, catalog = set(), {"status": "not_requested"}
    elif not matches:
        kev_ids, catalog = set(), {"status": "not_needed"}
    else:
        kev_ids, catalog = fetch_catalog()

    by_package = {}
    for aid, identities in matches.items():
        for identity in identities:
            by_package.setdefault(identity, set()).add(aid)
    groups = []
    for identity, aids in sorted(by_package.items()):
        parent = {aid: aid for aid in aids}
        def root(aid):
            while parent[aid] != aid:
                parent[aid] = parent[parent[aid]]
                aid = parent[aid]
            return aid
        owner = {}
        for aid in sorted(aids):
            detail = detail_by_id.get(aid, {})
            aliases = {aid, *detail.get("aliases", [])}
            for alias in aliases:
                other = owner.setdefault(alias, aid)
                parent[root(aid)] = root(other)
        clusters = {}
        for aid in sorted(aids):
            clusters.setdefault(root(aid), []).append(aid)
        for cluster in clusters.values():
            known = [detail_by_id[aid] for aid in cluster if aid in detail_by_id]
            aliases = sorted({alias for aid in cluster for alias in [aid, *detail_by_id.get(aid, {}).get("aliases", [])] if ADVISORY_ID.fullmatch(alias)})
            cves = [alias for alias in aliases if CVE.fullmatch(alias)]
            vectors = {(v["type"], v["vector"]) for row in known
                       for package in row.get("packages", [])
                       if (package["ecosystem"], package["name"], package["version"]) == identity
                       for v in package.get("cvss_vectors", [])}
            scores = [{"type": kind, "vector": vector, "base_score": base_score(kind, vector)} for kind, vector in sorted(vectors)]
            nums = [s["base_score"] for s in scores if s["base_score"] is not None]
            score = max(nums, default=None)
            listed = sorted(set(cves) & kev_ids)
            if listed:
                kev_status = "listed"
            elif catalog["status"] == "retrieved" and cves and len(known) == len(cluster):
                kev_status = "not_listed"
            elif catalog["status"] == "not_requested":
                kev_status = "not_requested"
            else:
                kev_status = "unverified"
            if listed:
                priority, reason = "P1", "CISA KEV match"
            elif score is None:
                priority, reason = "REVIEW", "No valid CVSS base score"
            elif score >= 7:
                priority, reason = "P2", "CVSS base score >= 7"
            elif score >= 4:
                priority, reason = "P3", "CVSS base score >= 4"
            else:
                priority, reason = "P4", "CVSS base score < 4"
            ecosystem, name, version = identity
            groups.append({"ecosystem": ecosystem, "name": name, "version": version,
                           "advisory_ids": cluster, "cves": cves, "aliases": aliases,
                           "cvss_base_max": score, "cvss_scores": scores,
                           "kev_status": kev_status, "kev_cves": listed, "priority": priority,
                           "reason": reason, "detail_complete": len(known) == len(cluster) and bool(known),
                           "provisional": (len(known) != len(cluster) or score is None
                                           or kev_status in ("unverified", "not_requested")
                                           or any(s["base_score"] is None for s in scores))})
    order = {"P1":0,"P2":1,"REVIEW":2,"P3":3,"P4":4}
    groups.sort(key=lambda row: (order[row["priority"]], -(row["cvss_base_max"] or 0), row["name"], row["version"], row["advisory_ids"]))
    return groups[:MAX_GROUPS], {"total_groups":len(groups),"displayed_groups":min(len(groups),MAX_GROUPS),
                                  "matched_package_advisory_pairs":sum(len(x) for x in by_package.values()),
                                  "kev":catalog}
