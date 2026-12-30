"""Install declared third-party dependencies without installing the source project.

The source checkout itself is inspected by the static scanner, not passed off as
an externally published package. All installed distributions in the fresh
venv remain subject to pip-audit; no skip or advisory filters are applied.
"""
import subprocess
import sys
import tomllib
from pathlib import Path


def declared_requirements(path):
    with path.open("rb") as stream:
        project = tomllib.load(stream)["project"]
    if any(key in project.get("dynamic", []) for key in ("dependencies", "optional-dependencies")):
        raise ValueError("Dynamic dependencies require a different evidence procedure")
    core = project["dependencies"]
    extra = project["optional-dependencies"]["deps"]
    if not isinstance(core, list) or not isinstance(extra, list):
        raise ValueError("Invalid dependency declarations")
    requirements = core + extra
    if not requirements or any(not isinstance(x, str) or not x.strip()
                               or x.startswith("-") or any(ord(c) < 32 for c in x)
                               for x in requirements):
        raise ValueError("Invalid dependency requirements")
    return requirements


def main():
    requirements = declared_requirements(Path("pyproject.toml"))
    subprocess.run([sys.executable, "-m", "pip", "install", "--", *requirements], check=True)
    # Do not install the checkout itself. The CLI runs as a module from source.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
