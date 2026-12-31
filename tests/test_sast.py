"""Fixtures are inert strings parsed by the scanner, never imported/executed."""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient
from jun_security_auditor.api import create_app
from jun_security_auditor.cli import main
from jun_security_auditor.history import HistoryStore, scope_key
from jun_security_auditor.registration import ScopeRegistry
from jun_security_auditor.sast import scan_source

TOKEN = "t" * 40
AUTH = {"Authorization": "Bearer " + TOKEN}
ORIGIN = {**AUTH, "Origin": "http://localhost"}


class SastTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.source = self.root / "source"
        self.source.mkdir()
        self.scope = self.root / "scope.json"
        self.scope.write_text(json.dumps({"targets":{"demo":{"authorized":True,"source":"source"}}}))
        self.registry = ScopeRegistry(self.scope,self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def file(self, name, source):
        path = self.source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
        return path

    def scan(self):
        return scan_source("demo", self.source)

    def warnings(self):
        return [f for f in self.scan()["findings"] if f["status"] == "warning"]

    def test_repository_demo_remains_visible_to_sast(self):
        # Statically inspect the repository fixture, never import or execute it.
        source = Path(__file__).resolve().parents[1] / "examples" / "sast-demo"
        report = scan_source("fixture", source)
        checks = [f["check"] for f in report["findings"] if f["status"] == "warning"]
        self.assertCountEqual(checks, [
            "sast.sql-dynamic", "sast.shell-command",
            "sast.dynamic-code", "sast.dom-html",
        ])
        self.assertFalse(report["sast_summary"]["partial"])
        self.assertEqual(report["summary"]["danger"], 0)

    def test_python_sql_direct_and_simple_assignment(self):
        self.file("app.py", 'def run(cursor, value):\n    cursor.execute(f"SELECT {value}")\n    query = "SELECT " + value\n    cursor.execute(query)\n    cursor.execute("SELECT ?", (value,))\n')
        rows = self.warnings()
        self.assertEqual([f["check"] for f in rows], ["sast.sql-dynamic"]*2)
        self.assertIn(":2:", rows[0]["evidence"])
        self.assertIn(":4:", rows[1]["evidence"])
        self.assertNotIn("SELECT", str(rows))

    def test_python_rules_and_aliases(self):
        self.file("app.py", """import subprocess as sp
from os import system as launch
import pickle
import yaml
import requests
import hashlib
import ssl
sp.run(command, shell=True)
launch(command)
eval(expression)
exec(expression)
pickle.loads(data)
yaml.load(data)
requests.get(url, verify=False)
ssl._create_unverified_context()
archive.extractall(destination)
hashlib.md5(data)
""")
        kinds = [f["check"] for f in self.warnings()]
        self.assertCountEqual(kinds, ["sast.shell-command"]*2 + ["sast.dynamic-code"]*2 +
                              ["sast.deserialization"]*2 + ["sast.tls-verification"]*2 +
                              ["sast.archive-extraction","sast.weak-hash"])

    def test_safe_python_and_comments(self):
        self.file("app.py", '''import subprocess
import yaml
import requests
# eval(user)
message = "pickle.loads(data)"
cursor.execute("SELECT ?", (user,))
subprocess.run(["echo", "hello"], shell=False)
yaml.load(data, Loader=yaml.SafeLoader)
requests.get(url, verify=True)
archive.extractall(path, filter="data")
''')
        r = self.scan()
        self.assertEqual(r["summary"]["warning"],0)
        self.assertEqual(r["summary"]["danger"],0)
        self.assertFalse(r["sast_summary"]["partial"])

    def test_js_dom_and_dynamic_code(self):
        self.file("client.js", r"""view.innerHTML = input;
view.outerHTML += content;
view.insertAdjacentHTML("beforeend", data);
document.write(markup);
eval(value);
new Function(value);
view.innerHTML = "<p>constant</p>";
view.textContent = input;
// eval(value)
const sample = "view.innerHTML = input";
const pattern = /eval\(value\)/;
""")
        kinds = [f["check"] for f in self.warnings()]
        self.assertCountEqual(kinds, ["sast.dom-html"]*4 + ["sast.dynamic-code"]*2)

    def test_js_template_and_identifier_not_literal(self):
        self.file("client.js", 'view.innerHTML = literal;\nview.innerHTML = `<p>${value}</p>`;')
        r=self.scan()
        self.assertEqual(r["sast_summary"]["candidates"],2)
        self.assertTrue(r["sast_summary"]["partial"])

    def test_html_inline_and_omissions(self):
        self.file("index.html", '<html>\n<script>\nbox.innerHTML = value;\n</script>\n<script src="remote.js"></script>\n<div onclick="f()"></div>\n</html>')
        r = self.scan()
        self.assertTrue(r["sast_summary"]["partial"])
        self.assertEqual(r["sast_summary"]["inline_scripts"],1)
        self.assertEqual(r["sast_summary"]["candidates"],1)
        self.assertIn("index.html:3:",r["findings"][0]["evidence"])

    def test_unsupported_parse_failure_and_empty(self):
        self.assertTrue(self.scan()["sast_summary"]["partial"])
        self.file("broken.py", "def incomplete(")
        self.file("broken.js", "/* not closed")
        self.file("component.tsx", "ignored")
        r = self.scan()
        self.assertTrue(r["sast_summary"]["partial"])
        self.assertEqual(r["sast_summary"]["checked"],0)

    def test_no_source_execution_or_literal_leak(self):
        self.file("source.py", 'from pathlib import Path\nPath("MUST_NOT_EXIST").write_text("never")\neval("private-example-value")\n')
        result = self.scan()
        self.assertEqual(result["sast_summary"]["candidates"],1)
        self.assertNotIn("private-example-value", json.dumps(result))
        self.assertNotIn("MUST_NOT_EXIST", json.dumps(result))
        self.assertFalse(Path("MUST_NOT_EXIST").exists())

    def test_links_and_exclusions(self):
        outside = self.root / "outside.py"
        outside.write_text("eval(x)")
        (self.source / "symlink.py").symlink_to(outside)
        (self.source / "linked-dir").symlink_to(self.root,target_is_directory=True)
        import os
        os.link(outside,self.source / "hardlink.py")
        self.file("node_modules/bad.js","eval(x)")
        self.file("valid.py", "x = 1")
        r = self.scan()
        self.assertEqual(r["sast_summary"]["candidates"],0)
        self.assertEqual(r["sast_summary"]["checked"],1)
        self.assertTrue(r["sast_summary"]["partial"])

    def test_budgets(self):
        self.file("a.py","eval(x)\neval(y)\n")
        self.file("b.py","eval(z)")
        with patch("jun_security_auditor.sast.MAX_MATCHES",1):
            r=self.scan()
            self.assertEqual(r["sast_summary"]["candidates"],1)
            self.assertTrue(r["sast_summary"]["partial"])
        with patch("jun_security_auditor.sast.MAX_FILE",2):
            r=self.scan()
            self.assertEqual(r["sast_summary"]["checked"],0)
            self.assertTrue(r["sast_summary"]["partial"])

    def test_api_scope_origin_auth_and_history(self):
        self.file("app.py","eval(x)")
        store=HistoryStore(self.root / "history")
        client=TestClient(create_app(token=TOKEN,registry=self.registry,history=store),base_url="http://localhost")
        route="/v1/dashboard/sast/demo"
        self.assertEqual(client.post(route).status_code,401)
        self.assertEqual(client.post(route,headers=AUTH).status_code,403)
        self.assertEqual(client.post(route,headers={"Origin":"http://localhost"}).status_code,401)
        self.assertEqual(client.post(route,headers={**AUTH,"Origin":"http://bad"}).status_code,403)
        self.assertEqual(client.post(route.replace("demo","unknown"),headers=ORIGIN).status_code,404)
        readonly=TestClient(create_app({"demo":self.registry.targets["demo"]},token=TOKEN),base_url="http://localhost")
        self.assertEqual(readonly.post(route,headers=ORIGIN).status_code,403)
        with patch("jun_security_auditor.api.online_audit",side_effect=AssertionError("network not allowed")):
            result=client.post(route,headers=ORIGIN).json()
        self.assertEqual(result["mode"],"sast")
        self.assertEqual(result["sast_summary"]["candidates"],1)
        self.assertTrue(result["history_changes"]["baseline"])
        second=client.post(route,headers=ORIGIN).json()
        self.assertEqual(second["history_changes"]["summary_delta"]["warning"],0)
        self.assertEqual(store.list(scope_key(self.registry,"demo"))[0]["mode"],"sast")
        self.scope.write_text('{"targets":{}}')
        self.assertEqual(client.post(route,headers=ORIGIN).status_code,403)

    def test_cli_and_unknown_target(self):
        self.file("app.py","eval(x)")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            result=main(["sast","--scope",str(self.scope),"demo","--json"])
        self.assertEqual(result,2)
        self.assertEqual(json.loads(out.getvalue())["mode"],"sast")
        self.assertEqual(main(["sast","--scope",str(self.scope),"unknown"]),3)


if __name__ == "__main__":
    unittest.main()
