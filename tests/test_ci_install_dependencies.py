import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.ci_install_dependencies import declared_requirements, main


class CIInstallTests(unittest.TestCase):
    def test_current_project_dependencies(self):
        requirements = declared_requirements(Path(__file__).resolve().parents[1] / "pyproject.toml")
        self.assertTrue(any(x.startswith("fastapi") for x in requirements))
        self.assertTrue(any(x.startswith("pip-audit") for x in requirements))
        self.assertFalse(any(x.startswith("jun-security-auditor") for x in requirements))

    def test_install_uses_manifest_without_self(self):
        with patch("scripts.ci_install_dependencies.declared_requirements", return_value=["demo==1", "pip-audit>=2"]), \
                patch("scripts.ci_install_dependencies.subprocess.run") as run:
            self.assertEqual(main(), 0)
            args, kwargs = run.call_args
            self.assertEqual(args[0][1:], ["-m", "pip", "install", "--", "demo==1", "pip-audit>=2"])
            self.assertEqual(kwargs, {"check": True})

    def test_reject_invalid_and_dynamic(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "project.toml"
            for core in ['dependencies = ["--no-index"]', 'dependencies = "demo"', 'dependencies = ["demo"]\ndynamic = ["optional-dependencies"]']:
                path.write_text('[project]\n' + core + '\n[project.optional-dependencies]\ndeps = ["pip-audit"]')
                with self.assertRaises(ValueError):
                    declared_requirements(path)
