import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient
from jun_security_auditor.api import create_app
from jun_security_auditor.registration import ScopeRegistry, initialize_scope
from jun_security_auditor.scope import Target, load_scope
from jun_security_auditor.cli import main

TOKEN = "local-admin-"+"x"*40
AUTH = {"Authorization":"Bearer "+TOKEN}
HEADERS = {**AUTH,"Origin":"http://localhost"}
class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)/"projects"
        self.root.mkdir()
        self.project=self.root/"demo"
        self.project.mkdir()
        (self.project/"normal.py").write_text("print('hello')")
        self.scope=Path(self.tmp.name)/"scope.json"
        initialize_scope(self.scope)
        self.registry=ScopeRegistry(self.scope,self.root)
        self.client=TestClient(create_app(token=TOKEN,registry=self.registry),base_url="http://localhost")

    def register(self, **changes):
        payload={"target_id":"demo","authorized":True,"source":"demo",**changes}
        return self.client.post("/v1/dashboard/targets",headers=HEADERS,json=payload)

    def test_assets_and_security_headers(self):
        for path in ["/dashboard","/dashboard/style.css","/dashboard/app.js"]:
            r=self.client.get(path)
            self.assertEqual(r.status_code,200)
            self.assertIn("frame-ancestors 'none'",r.headers["content-security-policy"])
            self.assertEqual(r.headers["cache-control"],"no-store")
        self.assertNotIn(TOKEN,self.client.get("/dashboard").text)
        self.assertEqual(TestClient(create_app({},TOKEN)).get("/dashboard").status_code,400)

    def test_auth_and_origin_and_opt_in(self):
        payload={"target_id":"demo","authorized":True,"source":"demo"}
        self.assertEqual(self.client.post("/v1/dashboard/targets",headers={"Origin":"http://localhost"},json=payload).status_code,401)
        self.assertEqual(self.client.post("/v1/dashboard/targets",headers=AUTH,json=payload).status_code,403)
        self.assertEqual(self.client.post("/v1/dashboard/targets",headers={**AUTH,"Origin":"https://evil.example"},json=payload).status_code,403)
        read_only=TestClient(create_app({},TOKEN),base_url="http://localhost")
        self.assertFalse(read_only.get("/v1/dashboard/config",headers=AUTH).json()["registration_enabled"])
        self.assertEqual(read_only.post("/v1/dashboard/targets",headers=HEADERS,json=payload).status_code,403)
        self.assertEqual(load_scope(self.scope),{})

    def test_persist_and_scan_and_sbom(self):
        self.assertEqual(self.register().status_code,201)
        self.assertEqual(load_scope(self.scope)["demo"].source,self.project)
        self.assertEqual(self.client.get("/v1/targets",headers=AUTH).json(),{"targets":["demo"]})
        result=self.client.post("/v1/audit/demo",headers=HEADERS,json={"source":"/etc"}).json()
        self.assertEqual(result["target"],"demo")
        self.assertIn("unverified",result["summary"])
        self.assertEqual(self.client.get("/v1/sbom/demo").status_code,401)
        self.assertEqual(self.client.get("/v1/sbom/demo",headers=AUTH).json()["bomFormat"],"CycloneDX")
        self.assertEqual(self.client.get("/v1/sbom/unknown",headers=AUTH).status_code,404)
        restarted=ScopeRegistry(self.scope,self.root)
        self.assertIn("demo",restarted.targets)
        self.assertEqual(self.scope.stat().st_mode & 0o777,0o600)

    def test_reject_traversal_symlink_and_unapproved(self):
        outside=self.root.parent/"outside"
        outside.mkdir()
        (self.root/"link").symlink_to(outside,target_is_directory=True)
        for value in ["../outside",str(outside),"link","does-not-exist"]:
            self.assertEqual(self.register(source=value).status_code,400)
        self.assertEqual(self.register(authorized=False).status_code,400)
        self.assertEqual(self.register(url="file:///etc/passwd").status_code,400)
        self.assertEqual(self.register(url="https://user:secret@example.com").status_code,400)
        self.assertEqual(self.register(source=None,url=None).status_code,400)
        self.assertEqual(load_scope(self.scope),{})

    def test_no_overwrite_duplicate_and_external_edit(self):
        self.assertEqual(self.register().status_code,201)
        self.assertEqual(self.register().status_code,409)
        before=self.scope.read_text()
        self.scope.write_text(before+"\n")
        self.assertEqual(self.register(target_id="other").status_code,409)
        self.assertEqual(self.scope.read_text(),before+"\n")

    def test_path_rechecked_before_audit(self):
        self.assertEqual(self.register().status_code,201)
        outside=self.root.parent/"outside";outside.mkdir()
        self.project.rename(self.root/"old")
        self.project.symlink_to(outside,target_is_directory=True)
        self.assertEqual(self.client.post("/v1/audit/demo",headers=HEADERS).status_code,403)
        self.assertEqual(self.client.get("/v1/sbom/demo",headers=AUTH).status_code,403)

    def test_url_scope_only_existing_resolution_rules(self):
        self.assertEqual(self.register(source=None,url="http://127.0.0.1:12345",loopback=True).status_code,201)
        self.assertTrue(load_scope(self.scope)["demo"].loopback)
        self.assertEqual(self.client.post("/v1/audit/demo",headers={**AUTH,"Origin":"https://evil.example"}).status_code,403)

    def test_large_and_wrong_content_type(self):
        self.assertEqual(self.client.post("/v1/dashboard/targets",headers={**HEADERS,"Content-Type":"application/json"},content="x"*25000).status_code,413)
        self.assertEqual(self.client.post("/v1/dashboard/targets",headers=HEADERS,content="not-json").status_code,415)

    def test_cli_launch_loopback(self):
        with patch("uvicorn.run") as run, patch("builtins.print"):
            self.assertEqual(main(["dashboard","--root",str(self.root),"--scope",str(self.scope)]),0)
            self.assertEqual(run.call_args.kwargs["host"],"127.0.0.1")
            self.assertFalse(run.call_args.kwargs["proxy_headers"])
            self.assertFalse(run.call_args.kwargs["access_log"])

if __name__=="__main__":
    unittest.main()
