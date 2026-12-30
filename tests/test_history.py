import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient
from jun_security_auditor.api import create_app
from jun_security_auditor.cli import main
from jun_security_auditor.history import HistoryStore, compare, snapshot, scope_key
from jun_security_auditor.registration import ScopeRegistry
from jun_security_auditor.online import online_audit
from jun_security_auditor.scope import Target

TOKEN = "x" * 40
AUTH = {"Authorization": "Bearer " + TOKEN}
ORIGIN = {**AUTH, "Origin": "http://localhost"}


def report(ids=(), complete=True, version="1.0", mode="dependency-online"):
    return {"mode": mode, "observed_at": "2026-12-30T00:00:00+00:00",
            "target": "demo", "summary": {"pass": int(not ids), "warning": 0, "danger": len(ids), "unverified": int(not complete)},
            "components": [{"ecosystem": "pypi", "name": "example", "version": version,
                            "fully_queried": complete, "advisory_count": len(ids)}],
            "advisory_matches": [["pypi", "example", version, i] for i in ids],
            "advisory_matches_complete": complete,
            "findings": [{"check": "dependency.online.coverage" if not complete else "dependency.online",
                          "evidence": "private source path /tmp/example"}]}


class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.project = self.root / "project"
        self.project.mkdir()
        self.scope = self.root / "scope.json"
        self.scope.write_text(json.dumps({"targets":{"demo":{"authorized":True,"source":"project"}}}))
        self.registry = ScopeRegistry(self.scope,self.root)
        self.store = HistoryStore(self.root / "private")
        self.key = scope_key(self.registry, "demo")

    def tearDown(self):
        self.temp.cleanup()

    def test_baseline_and_deltas(self):
        self.assertTrue(self.store.record(self.key, report(["A"]))["baseline"])
        delta = self.store.record(self.key, report(["B"]))
        self.assertEqual(delta["new_matches_count"], 1)
        self.assertEqual(delta["no_longer_matched_count"], 1)
        self.assertTrue(delta["comparison_complete"])
        self.assertEqual(len(self.store.list(self.key)), 2)
        self.assertEqual(self.store.list("other"), [])
        self.assertNotIn("private source path", self.store.path.read_bytes().decode(errors="ignore"))

    def test_unknown_and_version_changed_not_resolved(self):
        old = snapshot(report(["A"]))
        for new in (snapshot(report(complete=False)), snapshot(report(version="2.0"))):
            delta = compare(old,new)
            self.assertEqual(delta["no_longer_matched_count"], 0)
            self.assertEqual(delta["uncertain_missing_count"], 1)
        changed = compare(old,snapshot(report(version="2.0")))
        self.assertEqual(changed["version_observed"],[("pypi","example","2.0")])
        self.assertEqual(changed["version_missing"],[("pypi","example","1.0")])
        delta = compare(snapshot(report(complete=False)),old)
        self.assertEqual(delta["new_matches_count"], 0)
        self.assertEqual(delta["uncertain_new_count"], 1)

    def test_mode_separation_and_retention(self):
        self.store.record(self.key, report(["A"]))
        self.assertTrue(self.store.record(self.key, report(mode="standard"))["baseline"])
        with patch("jun_security_auditor.history.MAX_SNAPSHOTS", 2):
            self.store.record(self.key, report(["B"]))
        rows = self.store.list(self.key)
        self.assertEqual(len(rows), 2)
        self.assertTrue(rows[0]["changes"]["baseline"])

    def test_private_permissions(self):
        self.assertEqual(self.store.path.stat().st_mode & 0o777, 0o600)
        self.store.path.chmod(0o644)
        with self.assertRaises(ValueError):
            self.store.list(self.key)
        self.store.path.chmod(0o600)
        link = self.root / "link"
        link.symlink_to(self.store.directory, target_is_directory=True)
        with self.assertRaises(ValueError):
            HistoryStore(link)

    def test_api_auth_scope_and_opt_in(self):
        client = TestClient(create_app(token=TOKEN, registry=self.registry, history=self.store),base_url="http://localhost")
        route = "/v1/dashboard/history/demo"
        self.assertEqual(client.get(route).status_code,401)
        self.assertEqual(client.get(route,headers={**AUTH,"Origin":"http://bad"}).status_code,403)
        self.assertEqual(client.get(route.replace("demo","unknown"),headers=AUTH).status_code,404)
        with patch("jun_security_auditor.api.online_audit",return_value=report(["A"])):
            response=client.post("/v1/dashboard/dependencies/demo",headers=ORIGIN,json={"allow_network":True})
        self.assertEqual(response.status_code,200)
        self.assertTrue(response.json()["history_changes"]["baseline"])
        self.assertEqual(len(client.get(route,headers=AUTH).json()["records"]),1)
        disabled = TestClient(create_app(token=TOKEN,registry=self.registry),base_url="http://localhost")
        self.assertEqual(disabled.get(route,headers=AUTH).status_code,403)
        self.scope.write_text('{"targets":{}}')
        self.assertEqual(client.get(route,headers=AUTH).status_code,403)

    def test_history_failure_keeps_scan_result(self):
        client = TestClient(create_app(token=TOKEN,registry=self.registry,history=self.store),base_url="http://localhost")
        with patch("jun_security_auditor.api.online_audit",return_value=report(["A"])), patch.object(self.store,"record",side_effect=OSError):
            response=client.post("/v1/dashboard/dependencies/demo",headers=ORIGIN,json={"allow_network":True})
        self.assertEqual(response.status_code,200)
        self.assertTrue(response.json()["history_error"])
        self.assertEqual(response.json()["summary"]["danger"],1)

    def test_monitor_once_and_scope(self):
        args = ["monitor","--root",str(self.root),"--scope",str(self.scope),"--history",str(self.store.directory),"--allow-network","--once","demo"]
        with patch("jun_security_auditor.online.online_audit",return_value=report(["A"])) as run:
            self.assertEqual(main(args),1)
            run.assert_called_once()
            self.assertEqual(main(args[:-1]+["unknown"]),3)
            run.assert_called_once()
        self.assertEqual(len(self.store.list(self.key)),1)

    def test_monitor_stops_after_scope_change(self):
        args = ["monitor","--root",str(self.root),"--scope",str(self.scope),"--history",str(self.store.directory),"--allow-network","--interval-minutes","15","demo"]
        def revoke(_):
            self.scope.write_text('{"targets":{}}')
        with patch("jun_security_auditor.online.online_audit",return_value=report(["A"])) as run, patch("jun_security_auditor.cli.time.sleep",side_effect=revoke) as sleep:
            self.assertEqual(main(args),3)
            run.assert_called_once()
            sleep.assert_called_once_with(900)

    def test_standard_mode_does_not_mix_with_online(self):
        client = TestClient(create_app(token=TOKEN,registry=self.registry,history=self.store),base_url="http://localhost")
        self.store.record(self.key,report(["A"]))
        response=client.post("/v1/audit/demo",headers=AUTH)
        self.assertEqual(response.status_code,200)
        self.assertTrue(response.json()["history_changes"]["baseline"])
        self.assertEqual(len(self.store.list(self.key)),2)

    def test_online_match_metadata_without_details(self):
        (self.project/"requirements.txt").write_text("example==1.0\n")
        with patch("jun_security_auditor.online.query_osv",return_value={"results":[{"vulns":[{"id":"TEST-ONE"}]}]}):
            result=online_audit("demo",Target(source=self.project))
        self.assertEqual(result["advisory_matches"],[["pypi","example","1.0","TEST-ONE"]])
        self.assertTrue(result["advisory_matches_complete"])
        with patch("jun_security_auditor.online.query_osv",side_effect=OSError):
            result=online_audit("demo",Target(source=self.project))
        self.assertFalse(result["advisory_matches_complete"])


if __name__ == "__main__":
    unittest.main()
