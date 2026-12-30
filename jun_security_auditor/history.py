"""Private, bounded, metadata-only scan history for an explicitly enabled store."""
import hashlib
import json
import os
import sqlite3
import stat
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path

MAX_SNAPSHOTS = 200
MAX_MATCHES = 1000
MAX_BYTES = 1024 * 1024
STATUSES = ("pass", "warning", "danger", "unverified")


def scope_key(registry, target_id):
    # No raw local paths or URL are stored; changing configuration starts a new baseline.
    payload = [str(registry.path), str(registry.root), target_id, asdict(registry.targets[target_id])]
    return hashlib.sha256(json.dumps(payload, default=str, sort_keys=True).encode()).hexdigest()


def snapshot(report):
    mode = report.get("mode", "standard")
    rows = []
    for row in report.get("components", []):
        rows.append({k: row[k] for k in ("ecosystem", "name", "version", "fully_queried", "advisory_count")})
    return {
        "mode": mode,
        "observed_at": report["observed_at"],
        "summary": {s: report["summary"][s] for s in STATUSES},
        "components": rows[:200],
        "matches": report.get("advisory_matches", [])[:MAX_MATCHES],
        "matches_complete": report.get("advisory_matches_complete") is True,
        "inventory_complete": mode == "dependency-online" and all(r["fully_queried"] for r in rows)
        and not any(f["check"] == "dependency.online.coverage" for f in report["findings"])
        and bool(rows),
    }


def compare(previous, current):
    """Exact package/version/advisory IDs; never infer remediation from missing evidence."""
    delta = {s: current["summary"][s]-previous["summary"][s] for s in STATUSES} if previous else None
    out = {"baseline": previous is None, "summary_delta": delta, "new_matches": [],
           "no_longer_matched": [], "uncertain_missing": [], "uncertain_new": [], "version_observed": [], "version_missing": [], "comparison_complete": False}
    if previous is None or current["mode"] != "dependency-online":
        return out
    def matches(s):
        return {tuple(m) for m in s["matches"]}
    def complete(s):
        return s["matches_complete"] and s["inventory_complete"]
    old, new = matches(previous), matches(current)
    # Additions are newly *observed*, not necessarily newly published or unique CVEs.
    previous_queried = {(r["ecosystem"], r["name"], r["version"]) for r in previous["components"] if r["fully_queried"]}
    previous_known = {(r["ecosystem"], r["name"], r["version"]) for r in previous["components"]}
    current_known = {(r["ecosystem"], r["name"], r["version"]) for r in current["components"]}
    out["version_observed"] = sorted(current_known-previous_known)
    out["version_missing"] = sorted(previous_known-current_known)
    for match in sorted(new-old):
        comparable = previous["matches_complete"] and (match[:3] in previous_queried
                     or (previous["inventory_complete"] and match[:3] not in previous_known))
        out["new_matches" if comparable else "uncertain_new"].append(match)
    queried = {(r["ecosystem"], r["name"], r["version"]) for r in current["components"] if r["fully_queried"]}
    for match in sorted(old-new):
        key = "no_longer_matched" if current["matches_complete"] and match[:3] in queried else "uncertain_missing"
        out[key].append(match)
    out["comparison_complete"] = complete(previous) and complete(current)
    for key in ("new_matches", "no_longer_matched", "uncertain_missing", "uncertain_new", "version_observed", "version_missing"):
        out[key+"_count"] = len(out[key])
        out[key] = out[key][:50]
    return out


class HistoryStore:
    def __init__(self, directory: Path):
        self.directory = directory.absolute()
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = self.directory / "history.sqlite3"
        self._check(self.directory, directory=True)
        if not self.path.exists() and not self.path.is_symlink():
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
                os.close(fd)
            except FileExistsError:
                pass
        with self._connect() as db:
            db.execute("CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY AUTOINCREMENT, scope TEXT NOT NULL, mode TEXT NOT NULL, payload TEXT NOT NULL)")
            db.commit()

    @staticmethod
    def _check(path, directory=False):
        info = path.lstat()
        if (not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
            or info.st_uid != os.getuid() or info.st_mode & 0o077
            or (not directory and info.st_nlink != 1)):
            raise ValueError("History requires a private owner-only directory and database")

    @contextmanager
    def _connect(self):
        self._check(self.directory, directory=True)
        self._check(self.path)
        db = sqlite3.connect(self.path, timeout=5)
        try:
            yield db
        finally:
            db.close()

    def record(self, key, report):
        data = snapshot(report)
        payload = json.dumps(data, ensure_ascii=True, allow_nan=False)
        if len(payload.encode()) > MAX_BYTES:
            raise ValueError("History snapshot too large")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            prev = db.execute("SELECT payload FROM scans WHERE scope=? AND mode=? ORDER BY id DESC LIMIT 1", (key, data["mode"])).fetchone()
            changes = compare(json.loads(prev[0]) if prev else None, data)
            db.execute("INSERT INTO scans(scope,mode,payload) VALUES(?,?,?)", (key, data["mode"], payload))
            db.execute("DELETE FROM scans WHERE id IN (SELECT id FROM scans ORDER BY id DESC LIMIT -1 OFFSET ?)", (MAX_SNAPSHOTS,))
            db.commit()
        return changes

    def list(self, key):
        with self._connect() as db:
            db.execute("BEGIN")
            rows = db.execute("SELECT id,payload FROM scans WHERE scope=? ORDER BY id DESC LIMIT 30", (key,)).fetchall()
            earlier = {}
            if rows:
                for mode in ("standard","dependency-online","sast"):
                    prev = db.execute("SELECT payload FROM scans WHERE scope=? AND mode=? AND id<? ORDER BY id DESC LIMIT 1", (key,mode,rows[-1][0])).fetchone()
                    if prev:
                        earlier[mode] = json.loads(prev[0])
        records = [{"id": row[0], **json.loads(row[1])} for row in rows]
        result = []
        previous = earlier
        for item in reversed(records):
            mode = item["mode"]
            changes = compare(previous.get(mode), item)
            previous[mode] = item
            result.append({k:item[k] for k in ("id","mode","observed_at","summary")} | {"changes": changes})
        return list(reversed(result))[:30]
