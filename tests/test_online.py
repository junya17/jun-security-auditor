import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient
from jun_security_auditor.api import create_app
from jun_security_auditor.online import online_audit, query_osv, MAX_PACKAGES
from jun_security_auditor.registration import ScopeRegistry, initialize_scope
from jun_security_auditor.scope import Target

TOKEN = "x" * 40
AUTH = {"Authorization": "Bearer " + TOKEN}
HEADERS = {**AUTH, "Origin": "http://localhost"}


class OnlineTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "projects"
        self.root.mkdir()
        self.project = self.root / "demo"
        self.project.mkdir()
        self.target = Target(source=self.project)
        scope = Path(tmp.name) / "scope.json"
        initialize_scope(scope)
        self.registry = ScopeRegistry(scope, self.root)
        self.client = TestClient(create_app(token=TOKEN, registry=self.registry),
                                 base_url="http://localhost")
        r = self.client.post("/v1/dashboard/targets", headers=HEADERS,
                             json={"target_id": "demo", "authorized": True, "source": "demo"})
        self.assertEqual(r.status_code, 201)
        self.path = "/v1/dashboard/dependencies/demo"

    @patch("jun_security_auditor.online.query_osv")
    def test_exact_versions_and_no_source_upload(self, query):
        (self.project / "requirements.txt").write_text("Demo_Pkg==1.2.3\n")
        (self.project / "private.py").write_text("secret = 'private-value'")
        (self.project / "package-lock.json").write_text(json.dumps({
            "lockfileVersion": 3, "packages": {"": {}, "node_modules/example": {
                "version": "2.0.0", "resolved": "https://registry.npmjs.org/example/-/example-2.0.0.tgz"}}}))
        query.return_value = {"results": [{"vulns": [{"id": "GHSA-abcd-1234-5678"}]}, {}]}
        r = self.client.post(self.path, headers=HEADERS, json={"allow_network": True})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["mode"], "dependency-online")
        self.assertGreater(r.json()["summary"]["danger"], 0)
        query.assert_called_once_with([
            {"package": {"name": "example", "ecosystem": "npm"}, "version": "2.0.0"},
            {"package": {"name": "demo-pkg", "ecosystem": "PyPI"}, "version": "1.2.3"}])
        self.assertNotIn("private-value", str(query.call_args))

    @patch("jun_security_auditor.online.query_osv")
    def test_no_network_without_consent_auth_and_origin(self, query):
        for headers, body, expected in [
            ({"Origin": "http://localhost"}, {"allow_network": True}, 401),
            (AUTH, {"allow_network": True}, 403),
            ({**AUTH, "Origin": "https://evil.example"}, {"allow_network": True}, 403),
            (HEADERS, {"allow_network": False}, 403),
            (HEADERS, {"allow_network": "true"}, 422),
            (HEADERS, {"allow_network": True, "source": "/etc"}, 422),
        ]:
            self.assertEqual(self.client.post(self.path, headers=headers, json=body).status_code, expected)
        self.assertEqual(self.client.post("/v1/dashboard/dependencies/unknown", headers=HEADERS,
                                          json={"allow_network": True}).status_code, 404)
        read_only = TestClient(create_app({"demo": self.target}, TOKEN), base_url="http://localhost")
        self.assertEqual(read_only.post(self.path, headers=HEADERS, json={"allow_network": True}).status_code, 403)
        self.assertEqual(self.client.post("/v1/audit/demo", headers=HEADERS).status_code, 200)
        query.assert_not_called()

    @patch("jun_security_auditor.online.query_osv")
    def test_recheck_path(self, query):
        outside = self.root.parent / "outside"
        outside.mkdir()
        self.project.rename(self.root / "old")
        self.project.symlink_to(outside, target_is_directory=True)
        self.assertEqual(self.client.post(self.path, headers=HEADERS,
                                          json={"allow_network": True}).status_code, 403)
        query.assert_not_called()

    @patch("jun_security_auditor.online.query_osv")
    def test_no_exact_versions(self, query):
        (self.project / "requirements.txt").write_text("example>=2\n")
        (self.project / "package.json").write_text("{}")
        result = online_audit("demo", self.target)
        self.assertGreater(result["summary"]["unverified"], 0)
        self.assertEqual(result["summary"]["pass"], 0)
        query.assert_not_called()

    @patch("jun_security_auditor.online.query_osv")
    def test_success_no_match(self, query):
        (self.project / "requirements.txt").write_text("example==2.0\n")
        query.return_value = {"results": [{}]}
        self.assertEqual(online_audit("demo", self.target)["summary"]["pass"], 1)

    @patch("jun_security_auditor.online.query_osv")
    def test_partial_and_malformed(self, query):
        (self.project / "requirements.txt").write_text("example==2.0\n")
        for payload in [{}, {"results": []}, {"results": [None]},
                        {"results": [{"vulns": [{"id": "<script>"}]}]},
                        {"results": [{"next_page_token": "more"}]}]:
            query.return_value = payload
            summary = online_audit("demo", self.target)["summary"]
            self.assertEqual(summary["pass"], 0)
            self.assertGreater(summary["unverified"], 0)
        query.side_effect = TimeoutError("private exception")
        result = online_audit("demo", self.target)
        self.assertEqual(result["summary"]["pass"], 0)
        self.assertNotIn("private exception", str(result))

    @patch("jun_security_auditor.online.query_osv")
    def test_limit_and_skipped_ranges(self, query):
        (self.project / "requirements.txt").write_text(
            "\n".join(f"demo{i}==1.0" for i in range(MAX_PACKAGES + 1)) + "\nother>=2")
        query.return_value = {"results": [{}] * MAX_PACKAGES}
        result = online_audit("demo", self.target)
        self.assertEqual(len(query.call_args.args[0]), MAX_PACKAGES)
        self.assertEqual(result["summary"]["pass"], 0)
        self.assertGreater(result["summary"]["unverified"], 0)

    @patch("jun_security_auditor.online.http.client.HTTPSConnection")
    def test_transport_fixed_destination_and_no_redirect(self, connect):
        conn = connect.return_value
        conn.getresponse.return_value.status = 200
        conn.getresponse.return_value.read.return_value = b'{"results":[{}]}'
        queries = [{"package": {"name": "example", "ecosystem": "PyPI"}, "version": "1.0"}]
        self.assertEqual(query_osv(queries), {"results": [{}]})
        self.assertEqual(connect.call_args.args, ("api.osv.dev",))
        self.assertEqual(conn.request.call_args.args, ("POST", "/v1/querybatch"))
        self.assertEqual(json.loads(conn.request.call_args.kwargs["body"]), {"queries": queries})
        conn.getresponse.return_value.status = 302
        with self.assertRaises(ValueError):
            query_osv(queries)
        self.assertEqual(conn.request.call_count, 2)
        self.assertEqual(conn.close.call_count, 2)


if __name__ == "__main__":
    unittest.main()
