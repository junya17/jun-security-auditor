"""Offline regression tests, runnable with unittest or pytest."""
import contextlib
import io
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from fastapi.testclient import TestClient
from jun_security_auditor.api import create_app
from jun_security_auditor.cli import main
from jun_security_auditor.local import scan_secrets, parse_dependency_report
from jun_security_auditor.permissions import scan_permissions
from jun_security_auditor.scope import Target, load_scope
from jun_security_auditor.supply_chain import inventory, sbom, kev_findings

def statuses(findings):
    return {f.check:f.status for f in findings}

class SupplyChainTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.dep = self.root/"report.json"
        self.catalog = self.root/"kev.json"
        self.data = {"dependencies":[{"name":"Demo_Package","version":"1.0",
            "vulns":[{"id":"GHSA-demo","aliases":["CVE-2099-12345"],"fix_versions":["2.0"]}]}]}
        self.dep.write_text(json.dumps(self.data))
        self.write_catalog()

    def write_catalog(self, age=0, cve="CVE-2099-12345"):
        self.catalog.write_text(json.dumps({
            "dateReleased":(datetime.now(timezone.utc)-timedelta(days=age)).isoformat(),
            "count":1, "vulnerabilities":[{"cveID":cve}]}))

    def test_aliases_in_original_report(self):
        self.assertIn("CVE-2099-12345", repr(parse_dependency_report(self.data)))
        self.data["dependencies"][0]["vulns"][0]["aliases"] = ["invalid\ntext"]
        with self.assertRaises(ValueError):
            parse_dependency_report(self.data)

    def test_kev_match_and_fix(self):
        f = kev_findings(self.dep,self.catalog)
        self.assertEqual(statuses(f)["kev.match"],"danger")
        self.assertEqual(statuses(f)["kev"],"danger")
        self.assertIn("CVE-2099-12345",repr(f))

    def test_kev_negative_stale_and_missing(self):
        self.write_catalog(cve="CVE-2099-55555")
        self.assertEqual(statuses(kev_findings(self.dep,self.catalog))["kev"],"pass")
        self.write_catalog(age=8,cve="CVE-2099-55555")
        self.assertEqual(statuses(kev_findings(self.dep,self.catalog))["kev"],"unverified")
        self.assertEqual(statuses(kev_findings(self.dep,None))["kev"],"unverified")

    def test_kev_malformed_and_unmapped(self):
        self.catalog.write_text('{"count":0,"vulnerabilities":[]}')
        self.assertEqual(statuses(kev_findings(self.dep,self.catalog))["kev"],"unverified")
        self.write_catalog()
        self.data["dependencies"][0]["vulns"][0]["aliases"]=[]
        self.dep.write_text(json.dumps(self.data))
        self.assertEqual(statuses(kev_findings(self.dep,self.catalog))["kev"],"unverified")

    def test_inventory_dedupe_and_coverage(self):
        (self.root/"requirements.txt").write_text("demo-package==1.0\nother==2.0\nrange>=3\n")
        (self.root/"package-lock.json").write_text(json.dumps({"lockfileVersion":3,"packages":{
            "": {"name":"root"}, "node_modules/@scope/demo":{"version":"3.0.0"},
            "node_modules/a/node_modules/@scope/demo":{"version":"3.0.0"}}}))
        components,issues=inventory(self.root,self.dep)
        self.assertEqual(len(components),3)
        self.assertEqual(components[("pypi","demo-package","1.0")],{"pip-audit","requirements.txt"})
        self.assertTrue(any("exact version" in i for i in issues))
        self.assertTrue(any("npm inventory only" in i for i in issues))
        bom=sbom(self.root,self.dep)
        self.assertEqual(bom["specVersion"],"1.6")
        self.assertEqual(len(bom["components"]),3)
        self.assertIn("pkg:npm/%40scope/demo@3.0.0",[c["purl"] for c in bom["components"]])
        self.assertNotIn("GHSA-demo",repr(bom))

    def test_malformed_inventory(self):
        (self.root/"package-lock.json").write_text('{"lockfileVersion":1}')
        self.assertTrue(inventory(self.root,None)[1])
        self.assertEqual(sbom(None,None)["components"],[])

    def test_secret_redaction_and_env(self):
        value = "example" * 5
        (self.root/".env.local").write_text("SERVICE_API_KEY="+value+"\n")
        (self.root/"notes.md").write_text("Authorization: Bearer "+value+"\n")
        findings=scan_secrets(self.root)
        self.assertEqual(statuses(findings)["secret.env-assignment"],"warning")
        self.assertEqual(statuses(findings)["secret.bearer-token"],"warning")
        self.assertNotIn(value,repr(findings))

    def test_permissions(self):
        p=self.root/".env"
        p.write_text("demo")
        p.chmod(0o644)
        q=self.root/"public.txt"
        q.write_text("demo")
        q.chmod(0o666)
        (self.root/"Dockerfile").write_text("FROM alpine\nUSER 1000\nFROM alpine\nUSER root\n")
        w=self.root/".github/workflows/test.yml"
        w.parent.mkdir(parents=True)
        w.write_text("permissions: read-all\njobs:\n  test:\n    permissions: write-all\n")
        findings=statuses(scan_permissions(self.root))
        for check in ("sensitive-mode","world-writable","docker-user","workflow-write-all"):
            self.assertEqual(findings["permission."+check],"warning")

    def test_permissions_unknown_and_symlink(self):
        (self.root/"Dockerfile").write_text("FROM alpine\n")
        (self.root/"link").symlink_to("/etc/passwd")
        f=scan_permissions(self.root)
        self.assertEqual(statuses(f)["permissions"],"unverified")
        self.assertEqual(statuses(f)["permission.docker-user"],"unverified")
        self.assertNotIn("/etc/passwd",repr(f))

    def test_cli_and_scope_no_overwrite(self):
        scope=self.root/"scope.json"
        scope.write_text(json.dumps({"targets":{"demo":{"authorized":True,"source":".",
            "dependency_report":"report.json","kev_catalog":"kev.json"}}}))
        target=load_scope(scope)["demo"]
        self.assertEqual(target.kev_catalog,self.catalog)
        output=self.root/"bom.json"
        with contextlib.redirect_stderr(io.StringIO()):
            args=["sbom","--scope",str(scope),"demo","--output",str(output)]
            self.assertEqual(main(args),0)
            before=output.read_bytes()
            self.assertEqual(main(args),3)
            self.assertEqual(output.read_bytes(),before)
        self.assertEqual(json.loads(before)["bomFormat"],"CycloneDX")

    def test_api_integration_and_scope(self):
        token="x"*40
        client=TestClient(create_app({"demo":Target(source=self.root,dependency_report=self.dep,
                                                    kev_catalog=self.catalog)},token),base_url="http://localhost")
        self.assertEqual(client.post("/v1/audit/demo").status_code,401)
        result=client.post("/v1/audit/demo",headers={"Authorization":"Bearer "+token}).json()
        self.assertEqual(result["target"],"demo")
        findings={x["check"]:x["status"] for x in result["findings"]}
        self.assertEqual(findings["kev.match"],"danger")
        self.assertIn("permissions",findings)
        self.assertIn("dependency.inventory",findings)

if __name__ == "__main__":
    unittest.main()
