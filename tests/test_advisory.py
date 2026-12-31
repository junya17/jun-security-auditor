import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from jun_security_auditor.advisory import parse_detail, enrich, get_detail, MAX_DETAILS
from jun_security_auditor.online import online_audit
from jun_security_auditor.scope import Target
from jun_security_auditor.api import create_app
from jun_security_auditor.registration import ScopeRegistry, initialize_scope
from fastapi.testclient import TestClient

AID = "GHSA-demo"
IDENTITY = ("pypi", "demo-pkg", "1.0")
ADVISORY = {
    "id": AID, "aliases": ["CVE-2099-12345", "PYSEC-2099-9"],
    "summary": "Example advisory",
    "details": "Synthetic example only.",
    "database_specific": {"cwe_ids": ["CWE-20", "not-valid"], "severity": "HIGH"},
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"}],
    "affected": [
        {"package": {"ecosystem": "PyPI", "name": "Demo_Pkg"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2"}]}]},
        {"package": {"ecosystem": "npm", "name": "demo-pkg"},
         "ranges": [{"type": "SEMVER", "events": [{"fixed": "99.0"}]}]},
        {"package": {"ecosystem": "PyPI", "name": "other"},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "100.0"}]}]}
    ]
}


class AdvisoryTests(unittest.TestCase):
    def test_details_matching_package_only(self):
        d = parse_detail(AID, ADVISORY, {IDENTITY})
        self.assertEqual(d["cves"], ["CVE-2099-12345"])
        self.assertEqual(d["cwes"], ["CWE-20"])
        self.assertEqual(d["severity_labels"], ["HIGH"])
        self.assertEqual(d["packages"][0]["fixed_events"], ["1.2"])
        self.assertEqual(len(d["cvss_vectors"]), 1)
        self.assertNotIn("99.0", str(d))
        self.assertNotIn("100.0", str(d))

    def test_missing_fields_not_invented(self):
        d = parse_detail(AID, {"id": AID}, {IDENTITY})
        self.assertEqual(d["description"], "")
        self.assertEqual(d["cves"], [])
        self.assertEqual(d["packages"][0]["fixed_events"], [])
        for bad in [{"id": "other"}, {"id": AID, "withdrawn": "2099-01-01"}]:
            with self.assertRaises(ValueError):
                parse_detail(AID, bad, {IDENTITY})

    @patch("jun_security_auditor.advisory.get_detail")
    def test_bounded_and_no_duplicate_requests(self, get):
        get.side_effect = lambda aid, **_: {"id": aid}
        matches = {f"GHSA-{i}": {IDENTITY} for i in range(MAX_DETAILS + 3)}
        matches["GHSA-0"].add(("npm", "another", "2.0"))
        rows, summary = enrich(matches)
        self.assertEqual(get.call_count, MAX_DETAILS)
        self.assertEqual(summary["unverified"], 3)
        self.assertEqual(len(rows), MAX_DETAILS)

    @patch("jun_security_auditor.advisory.get_detail")
    @patch("jun_security_auditor.online.query_osv")
    def test_opt_in_and_failure_retains_match(self, batch, get):
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            (root/"requirements.txt").write_text("demo-pkg==1.0\n")
            batch.return_value = {"results":[{"vulns":[{"id": AID}]}]}
            target = Target(source=root)
            plain = online_audit("demo", target)
            self.assertNotIn("advisory_details", plain)
            get.assert_not_called()
            get.side_effect = TimeoutError()
            detail = online_audit("demo", target, include_details=True)
            self.assertEqual(detail["summary"]["danger"], plain["summary"]["danger"])
            self.assertGreater(detail["summary"]["unverified"], 0)
            self.assertEqual(detail["advisory_detail_summary"]["unverified"], 1)

    @patch("jun_security_auditor.advisory.get_detail")
    @patch("jun_security_auditor.online.query_osv")
    def test_no_match_no_details(self, batch, get):
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            (root/"requirements.txt").write_text("demo-pkg==1.0\n")
            batch.return_value = {"results":[{}]}
            result = online_audit("demo", Target(source=root), include_details=True)
            self.assertEqual(result["summary"]["pass"], 1)
            self.assertEqual(result["advisory_detail_summary"]["matched_ids"], 0)
            get.assert_not_called()

    @patch("jun_security_auditor.advisory.http.client.HTTPSConnection")
    def test_fixed_host_and_no_redirect(self, connection):
        conn = connection.return_value
        conn.getresponse.return_value.status = 302
        with self.assertRaises(ValueError):
            get_detail(AID)
        self.assertEqual(connection.call_args.args, ("api.osv.dev",))
        self.assertEqual(conn.request.call_args.args, ("GET", "/v1/vulns/" + AID))
        for bad in ["../other", ".", "https://example.com"]:
            with self.assertRaises(ValueError):
                get_detail(bad)
        self.assertEqual(connection.call_count, 1)

    @patch("jun_security_auditor.advisory.get_detail")
    @patch("jun_security_auditor.online.query_osv")
    def test_api_consent_and_detail_json(self, batch, get):
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)/"projects"
            root.mkdir()
            project = root/"demo"
            project.mkdir()
            (project/"requirements.txt").write_text("demo-pkg==1.0\n")
            scope = Path(path)/"scope.json"
            initialize_scope(scope)
            token = "x"*40
            client = TestClient(create_app(token=token, registry=ScopeRegistry(scope, root)), base_url="http://localhost")
            headers = {"Authorization":"Bearer "+token,"Origin":"http://localhost"}
            self.assertEqual(client.post("/v1/dashboard/targets",headers=headers,json={
                "target_id":"demo","authorized":True,"source":"demo"}).status_code,201)
            endpoint="/v1/dashboard/dependencies/demo"
            self.assertEqual(client.post(endpoint,headers=headers,json={
                "allow_network":False,"include_details":True}).status_code,403)
            self.assertEqual(client.post(endpoint,headers=headers,json={
                "allow_network":True,"include_details":"true"}).status_code,422)
            self.assertEqual(client.post(endpoint,headers=headers,json={"allow_network":True,"include_kev":True}).status_code,422)
            get.assert_not_called()
            batch.return_value={"results":[{"vulns":[{"id":AID}]}]}
            get.return_value=ADVISORY
            response=client.post(endpoint,headers=headers,json={"allow_network":True,"include_details":True})
            self.assertEqual(response.status_code,200)
            self.assertEqual(response.json()["advisory_details"][0]["cves"],["CVE-2099-12345"])
            get.assert_called_once()
