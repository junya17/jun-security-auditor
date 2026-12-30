"""Offline tests: no actual model, network requests, or project execution."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from jun_security_auditor.api import create_app
from jun_security_auditor.local_ai import explain, LocalAIError, MAX_RESPONSE, MODELS, TOPICS
from jun_security_auditor.registration import ScopeRegistry

MODEL = MODELS[0]
CHECK = "sast.dom-html"
TOKEN = "t" * 40
AUTH = {"Authorization": "Bearer " + TOKEN}
HEADERS = {**AUTH, "Origin": "http://localhost"}
REQUEST = {"check": CHECK, "allow_local_ai": True}
ANSWER = {"model": MODEL, "check": CHECK, "explanation": "安全な例: textContent",
          "reference_ja": TOPICS[CHECK], "truncated": False, "kind": "generic-ai-guidance"}


class TransportTests(unittest.TestCase):
    def mock_response(self, conn, data=None, status=200, raw=None):
        response = conn.return_value.getresponse.return_value
        response.status = status
        response.getheader.return_value = "application/json"
        if data is None:
            data = {"model": MODEL, "done": True, "done_reason": "stop",
                    "message": {"role": "assistant", "content": ANSWER["explanation"]}}
        response.read.return_value = json.dumps(data).encode() if raw is None else raw
        return response

    @patch("jun_security_auditor.local_ai.http.client.HTTPConnection")
    def test_fixed_endpoint_and_minimal_prompt(self, conn):
        self.mock_response(conn)
        self.assertEqual(explain(MODEL, CHECK), ANSWER)
        conn.assert_called_once_with("127.0.0.1", 11434, timeout=120)
        args, kwargs = conn.return_value.request.call_args
        self.assertEqual(args, ("POST", "/api/chat"))
        body = json.loads(kwargs["body"])
        self.assertEqual(body["messages"][1]["content"], TOPICS[CHECK])
        self.assertEqual(body["model"], MODEL)
        self.assertIn("日本語のみ", body["messages"][0]["content"])
        self.assertIs(body["stream"], False)
        self.assertNotIn("tools", body)
        conn.return_value.close.assert_called_once()

    @patch("jun_security_auditor.local_ai.http.client.HTTPConnection")
    def test_fixed_guide_is_separate_from_mixed_language_output(self, conn):
        self.mock_response(conn, {"model":MODEL,"done":True,"message":{"role":"assistant","content":"Mixed language 中文"}})
        data = explain(MODEL, CHECK)
        self.assertEqual(data["explanation"], "Mixed language 中文")
        self.assertEqual(data["reference_ja"], TOPICS[CHECK])
        self.assertIn("信頼できない入力", data["reference_ja"])
        from jun_security_auditor.sast import RULES
        self.assertEqual(set(TOPICS), {"sast." + rule for rule in RULES} |
                         {"dependency.vulnerability", "dependency.online.match", "kev.match"})

    @patch("jun_security_auditor.local_ai.http.client.HTTPConnection")
    def test_invalid_model_unknown_rule_no_call(self, conn):
        for model, check in [("remote-cloud", CHECK), (MODEL, "private filename")]:
            with self.assertRaises(ValueError):
                explain(model, check)
        conn.assert_not_called()

    @patch("jun_security_auditor.local_ai.http.client.HTTPConnection")
    def test_error_redirect_and_no_raw_error(self, conn):
        for status in (302, 404, 500):
            self.mock_response(conn, status=status, raw=b"secret error")
            with self.assertRaises(LocalAIError) as ctx:
                explain(MODEL, CHECK)
            self.assertNotIn("secret", str(ctx.exception))
        self.assertEqual(conn.return_value.request.call_count, 3)

    @patch("jun_security_auditor.local_ai.http.client.HTTPConnection")
    def test_malformed_oversized_and_tool_call(self, conn):
        for data in [
            {"model": MODEL, "done": False},
            {"model": "untrusted", "done": True, "message": {"role":"assistant", "content":"x"}},
            {"model": MODEL, "done": True, "message": {"role":"assistant", "content":"x", "tool_calls":[{}]}},
        ]:
            self.mock_response(conn, data)
            with self.assertRaises(LocalAIError):
                explain(MODEL, CHECK)
        for raw in (b"not json", b"x" * (MAX_RESPONSE + 1)):
            self.mock_response(conn, raw=raw)
            with self.assertRaises(LocalAIError):
                explain(MODEL, CHECK)

    @patch("jun_security_auditor.local_ai.http.client.HTTPConnection")
    def test_timeout_and_truncation(self, conn):
        conn.return_value.getresponse.side_effect = TimeoutError("private")
        with self.assertRaises(LocalAIError) as ctx:
            explain(MODEL, CHECK)
        self.assertNotIn("private", str(ctx.exception))
        conn.return_value.getresponse.side_effect = None
        self.mock_response(conn, {"model": MODEL, "done": True, "done_reason":"length",
                                "message":{"role":"assistant","content":"partial"}})
        self.assertTrue(explain(MODEL, CHECK)["truncated"])


class EndpointTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.source = root / "project"
        self.source.mkdir()
        (self.source / "private-name.js").write_text(
            'const value = "private-literal"; document.body.innerHTML = value;')
        self.scope = root / "scope.json"
        self.scope.write_text(json.dumps({"targets": {
            "demo":{"authorized":True,"source":"project"}
        }}))
        self.registry = ScopeRegistry(self.scope, root)
        self.client = TestClient(create_app(token=TOKEN, registry=self.registry,
                                            ai_model=MODEL), base_url="http://localhost")
        self.path = "/v1/dashboard/ai/demo"

    def scan(self):
        result = self.client.post("/v1/dashboard/sast/demo", headers=HEADERS)
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.json()["summary"]["warning"], 1)

    @patch("jun_security_auditor.api.explain", return_value=ANSWER)
    def test_requires_fresh_observed_rule_and_explicit_consent(self, ai):
        self.assertEqual(self.client.post(self.path, headers=HEADERS, json=REQUEST).status_code,409)
        self.scan()
        for invalid in ({"check":CHECK,"allow_local_ai":False}, {"check":CHECK,"allow_local_ai":"true"},
                        {**REQUEST,"source":"private"}, {"check":"sast.sql-dynamic","allow_local_ai":True}):
            self.assertNotEqual(self.client.post(self.path, headers=HEADERS,json=invalid).status_code,200)
        ai.assert_not_called()
        r = self.client.post(self.path, headers=HEADERS, json=REQUEST)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json(), ANSWER)
        ai.assert_called_once_with(MODEL, CHECK)
        self.assertIn("no-store", r.headers["cache-control"])

    @patch("jun_security_auditor.api.explain")
    def test_auth_origin_body_and_scope(self, ai):
        self.scan()
        for headers in ({"Origin":"http://localhost"}, AUTH, {**AUTH,"Origin":"https://example.org"}):
            self.assertNotEqual(self.client.post(self.path, headers=headers,json=REQUEST).status_code, 200)
        self.assertEqual(self.client.post(self.path, headers={**HEADERS,"Content-Type":"application/json"},content="x"*25000).status_code,413)
        self.assertEqual(self.client.post("/v1/dashboard/ai/other", headers=HEADERS, json=REQUEST).status_code,404)
        self.scope.write_text(self.scope.read_text()+"\n")
        self.assertEqual(self.client.post(self.path,headers=HEADERS,json=REQUEST).status_code,403)
        ai.assert_not_called()

    @patch("jun_security_auditor.api.explain", side_effect=LocalAIError("private error"))
    def test_daemon_failure_not_exposed_and_scan_unchanged(self, ai):
        self.scan()
        r = self.client.post(self.path,headers=HEADERS,json=REQUEST)
        self.assertEqual(r.status_code,502)
        self.assertNotIn("private", r.text)
        self.scan()

    @patch("jun_security_auditor.api.explain", return_value=ANSWER)
    def test_dependency_topic_does_not_forward_evidence(self, ai):
        from jun_security_auditor.model import Finding, report
        check = "dependency.vulnerability"
        expected = report("demo", [Finding(check, "danger", "private-package 1.0: CVE-2099-12345", "private-evidence")])
        with patch("jun_security_auditor.api.audit", return_value=expected):
            result = self.client.post("/v1/audit/demo", headers=HEADERS)
        self.assertEqual(result.json(), expected)
        r = self.client.post(self.path, headers=HEADERS, json={"check":check,"allow_local_ai":True})
        self.assertEqual(r.status_code, 200)
        ai.assert_called_once_with(MODEL, check)

    @patch("jun_security_auditor.api.explain")
    def test_disabled_by_default(self, ai):
        client = TestClient(create_app(token=TOKEN,registry=self.registry),base_url="http://localhost")
        self.assertIsNone(client.get("/v1/dashboard/config",headers=AUTH).json()["ai_model"])
        self.assertEqual(client.post(self.path,headers=HEADERS,json=REQUEST).status_code,403)
        ai.assert_not_called()

    @patch("jun_security_auditor.api.explain")
    def test_new_scan_invalidates_old_rule(self, ai):
        self.scan()
        (self.source / "private-name.js").write_text('document.body.textContent = "safe";')
        r = self.client.post("/v1/dashboard/sast/demo",headers=HEADERS)
        self.assertEqual(r.json()["summary"]["warning"],0)
        self.assertEqual(self.client.post(self.path,headers=HEADERS,json=REQUEST).status_code,409)
        ai.assert_not_called()


if __name__ == "__main__":
    unittest.main()
