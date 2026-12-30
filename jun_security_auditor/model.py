from dataclasses import dataclass, asdict
from collections import Counter
from datetime import datetime, timezone
from typing import Literal

Status = Literal["pass", "warning", "danger", "unverified"]

@dataclass(frozen=True)
class Finding:
    check: str
    status: Status
    evidence: str
    recommendation: str

def report(target: str, findings: list[Finding]) -> dict:
    counts = Counter(f.status for f in findings)
    return {"schema_version": 1, "target": target,
            "observed_at": datetime.now(timezone.utc).isoformat(),
            "summary": {s: counts[s] for s in ("pass", "warning", "danger", "unverified")},
            "findings": [asdict(f) for f in findings],
            "limitations": [
                "Point-in-time evidence, not a security guarantee.",
                "No exploit attempts, crawling, authenticated sessions, XSS/CSRF/BOLA proof, or active CORS tests.",
                "TLS checks one negotiated connection, not all protocol/cipher configurations.",
                "Secret matching is heuristic; dependency and KEV evidence may be stale or incomplete.",
                "SBOM inventory does not resolve dependency graphs; permissions checks are static indicators, not effective ACL or runtime analysis."
            ]}
