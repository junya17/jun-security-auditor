import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from jun_security_auditor.venv_inventory import installed_packages
from jun_security_auditor.online import online_audit
from jun_security_auditor.scope import Target


@unittest.skipUnless(hasattr(os, "O_NOFOLLOW") and os.scandir in os.supports_fd, "POSIX safe traversal required")
class VenvInventoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "source"
        self.root.mkdir()

    def environment(self, name="venv", global_packages=False):
        env = self.root / name
        site = env / "lib/python3.12/site-packages"
        site.mkdir(parents=True)
        (env / "pyvenv.cfg").write_text("include-system-site-packages = " + str(global_packages).lower() + "\n")
        return site

    def distribution(self, site, name="Demo_Pkg", version="1.2.3"):
        dist = site / (name + "-" + version + ".dist-info")
        dist.mkdir()
        (dist / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n\nDescription")
        return dist

    @patch("jun_security_auditor.online.query_osv")
    def test_empty_requirements_and_no_interpreter_execution(self, query):
        site = self.environment()
        self.distribution(site)
        (self.root / "requirements.txt").touch()
        binary = self.root / "venv/bin"
        binary.mkdir()
        (binary / "python").write_text("#!/bin/sh\nexit 99")
        (binary / "python").chmod(0o755)
        query.return_value = {"results": [{}]}
        with patch("subprocess.Popen", side_effect=AssertionError("No subprocess")):
            result = online_audit("demo", Target(source=self.root))
        query.assert_called_once_with([{"package":{"name":"demo-pkg","ecosystem":"PyPI"},"version":"1.2.3"}])
        self.assertEqual(result["summary"]["pass"], 1)
        self.assertEqual(result["components"], [{"ecosystem":"pypi","name":"demo-pkg","version":"1.2.3",
            "origins":["venv:venv"],"status":"pass","fully_queried":True,"advisory_count":0}])
        self.assertEqual(result["component_inventory"]["installed_identities"], 1)

    @patch("jun_security_auditor.online.query_osv")
    def test_merge_and_conflicting_versions(self, query):
        site = self.environment(".venv")
        self.distribution(site)
        (self.root / "requirements.txt").write_text("demo-pkg==1.2.3\nDemo-Pkg==3.0\n")
        query.return_value = {"results":[{},{"vulns":[{"id":"GHSA-demo"}]}]}
        result = online_audit("demo", Target(source=self.root))
        self.assertEqual(result["component_inventory"]["detected"], 2)
        self.assertEqual(result["components"][0]["origins"], ["requirements.txt","venv:.venv"])
        self.assertEqual(result["components"][1]["status"], "danger")
        self.assertGreater(result["summary"]["unverified"], 0)

    def test_symlink_environment_and_metadata(self):
        outside = Path(self.tmp.name)/"outside"
        outside_site = outside/"lib/python3.12/site-packages"
        outside_site.mkdir(parents=True)
        (outside/"pyvenv.cfg").write_text("include-system-site-packages = false")
        external = self.distribution(outside_site, "External")
        (self.root/".venv").symlink_to(outside, target_is_directory=True)
        site = self.environment()
        (site/"link.dist-info").symlink_to(external, target_is_directory=True)
        bad = self.distribution(site, "Mock")
        (bad/"METADATA").unlink()
        (bad/"METADATA").symlink_to(external/"METADATA")
        hard = self.distribution(site, "Hard")
        (hard/"METADATA").unlink()
        os.link(external/"METADATA", hard/"METADATA")
        packages, issues = installed_packages(self.root)
        self.assertEqual(packages, {})
        self.assertTrue(issues)

    def test_symlink_intermediate_directory(self):
        site = self.environment()
        self.distribution(site, "Outside")
        lib = self.root/"venv/lib"
        destination = Path(self.tmp.name)/"lib"
        lib.rename(destination)
        lib.symlink_to(destination, target_is_directory=True)
        self.assertEqual(installed_packages(self.root)[0], {})
        self.assertTrue(installed_packages(self.root)[1])

    def test_invalid_direct_url_and_global(self):
        site = self.environment(global_packages=True)
        good = self.distribution(site, "Good")
        direct = self.distribution(site, "Private")
        (direct/"direct_url.json").write_text('{"url":"https://example.invalid/private"}')
        broken = self.distribution(site, "Bad")
        (broken/"METADATA").write_text("Name: Bad\nName: Duplicate\nVersion: 1\n\n")
        packages, issues = installed_packages(self.root)
        self.assertEqual(set(packages), {("pypi","good","1.2.3")})
        self.assertTrue(any("global" in note for note in issues))
        self.assertNotIn("example.invalid", str(issues))

    @patch("jun_security_auditor.venv_inventory.MAX_DISTRIBUTIONS", 1)
    def test_bounded_inventory(self):
        site = self.environment()
        self.distribution(site,"A")
        self.distribution(site,"B")
        packages, issues = installed_packages(self.root)
        self.assertEqual(len(packages), 1)
        self.assertTrue(any("limit" in note for note in issues))

    @patch("jun_security_auditor.online.query_osv")
    def test_partial_and_failed_results_mark_rows(self, query):
        self.distribution(self.environment())
        query.return_value = {"results":[{"next_page_token":"more"}]}
        result = online_audit("demo", Target(source=self.root))
        self.assertEqual(result["components"][0]["status"],"unverified")
        self.assertFalse(result["components"][0]["fully_queried"])
        query.side_effect = TimeoutError()
        result = online_audit("demo", Target(source=self.root))
        self.assertIsNone(result["components"][0]["advisory_count"])

    def test_multiple_environments(self):
        self.distribution(self.environment("venv"),"A")
        self.distribution(self.environment(".venv"),"B")
        packages, issues = installed_packages(self.root)
        self.assertEqual(len(packages),2)
        self.assertTrue(any("Multiple virtual" in note for note in issues))


if __name__ == "__main__":
    unittest.main()
