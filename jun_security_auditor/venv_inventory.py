"""Read installed distribution headers without running an untrusted interpreter.

Only conventional virtual environments inside the authorized source are inspected.
Directory-descriptor traversal rejects symlinks at every level below the source.
"""
import os
import re
import stat
from contextlib import contextmanager
from email.parser import BytesHeaderParser

ENV_NAMES = (".venv", "venv", "env")
MAX_ENTRIES = 10000
MAX_DISTRIBUTIONS = 500
MAX_PYTHON_DIRS = 20
MAX_HEADER = 128 * 1024
NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,148}[A-Za-z0-9])?")
VERSION = re.compile(r"[vV]?[0-9][A-Za-z0-9_.+!\-]{0,148}")
PYTHON_DIR = re.compile(r"python3\.\d{1,3}")


@contextmanager
def directory(name, parent=None):
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def present(fd, name):
    try:
        return os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return None


def entries(fd, limit):
    with os.scandir(fd) as scan:
        names = []
        for entry in scan:
            if len(names) >= limit:
                raise ValueError("Directory listing limit exceeded")
            names.append(entry.name)
    return sorted(names)


def read_prefix(fd, name, limit):
    raw = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    with os.fdopen(raw, "rb") as stream:
        file_stat = os.fstat(stream.fileno())
        if not stat.S_ISREG(file_stat.st_mode) or file_stat.st_nlink != 1:
            raise ValueError("Metadata is not an independent regular file")
        return stream.read(limit + 1)


def metadata(fd):
    prefix = read_prefix(fd, "METADATA", MAX_HEADER)
    parts = re.split(rb"\r?\n\r?\n", prefix, maxsplit=1)
    if len(parts) != 2 or len(parts[0]) > MAX_HEADER:
        raise ValueError("Missing or oversized metadata header")
    message = BytesHeaderParser().parsebytes(parts[0] + b"\n\n")
    names, versions = message.get_all("Name", []), message.get_all("Version", [])
    if message.defects or len(names) != 1 or len(versions) != 1:
        raise ValueError("Invalid distribution headers")
    name, version = str(names[0]).strip(), str(versions[0]).strip()
    if not NAME.fullmatch(name) or not VERSION.fullmatch(version):
        raise ValueError("Unsupported distribution identity")
    return re.sub(r"[-_.]+", "-", name).lower(), version


def installed_packages(source):
    """Return {identity: {origin}} and limitations; never import or execute packages."""
    components, issues = {}, set()
    if source is None:
        return components, []
    if not (hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY")
            and os.open in os.supports_dir_fd and os.scandir in os.supports_fd
            and os.stat in os.supports_dir_fd and os.stat in os.supports_follow_symlinks):
        return components, ["Safe virtual-environment inspection unsupported on this platform."]
    distribution_count = 0
    env_count = 0

    def check_site(site_fd, label):
        nonlocal distribution_count
        for name in entries(site_fd, MAX_ENTRIES):
            if name.endswith(".egg-info") or name.endswith(".egg-link"):
                issues.add("Legacy or editable Python metadata skipped.")
            if not name.endswith(".dist-info"):
                continue
            if distribution_count >= MAX_DISTRIBUTIONS:
                issues.add("Virtual-environment distribution limit reached.")
                return
            distribution_count += 1
            try:
                with directory(name, site_fd) as dist:
                    if present(dist, "direct_url.json") is not None:
                        issues.add("Direct-URL or editable Python distribution skipped.")
                        continue
                    name_value, version = metadata(dist)
                    components.setdefault(("pypi", name_value, version), set()).add(label)
            except (OSError, ValueError, TypeError):
                issues.add("Unreadable, invalid or linked Python distribution metadata skipped.")

    try:
        with directory(source) as root:
            for env_name in ENV_NAMES:
                if present(root, env_name) is None:
                    continue
                try:
                    with directory(env_name, root) as env:
                        marker = present(env, "pyvenv.cfg")
                        if marker is None or not stat.S_ISREG(marker.st_mode):
                            issues.add("Conventional environment directory without regular pyvenv.cfg skipped.")
                            continue
                        config = read_prefix(env, "pyvenv.cfg", 32768)
                        if len(config) > 32768:
                            raise ValueError("Oversized virtual environment marker")
                        setting = re.findall(rb"(?im)^include-system-site-packages[ \t]*=[ \t]*([^\r\n]*)", config)
                        if len(setting) != 1 or setting[0].strip().lower() != b"false":
                            issues.add("System site-packages may be enabled; global packages are not inspected.")
                        env_count += 1
                        before = distribution_count
                        with directory("lib", env) as lib:
                            python_dirs = [name for name in entries(lib, MAX_ENTRIES) if PYTHON_DIR.fullmatch(name)]
                            if len(python_dirs) > MAX_PYTHON_DIRS:
                                issues.add("Python site-packages directory limit reached.")
                            for name in python_dirs[:MAX_PYTHON_DIRS]:
                                try:
                                    with directory(name, lib) as py:
                                        with directory("site-packages", py) as site:
                                            check_site(site, "venv:" + env_name)
                                except (OSError, ValueError):
                                    issues.add("Unreadable, linked or oversized Python site-packages skipped.")
                        if before == distribution_count:
                            issues.add("Detected virtual environment has no supported distribution metadata.")
                except (OSError, ValueError):
                    issues.add("Unreadable, linked or unsupported virtual environment skipped.")
    except (OSError, ValueError):
        issues.add("Source directory unavailable for safe virtual-environment inspection.")
    if env_count > 1:
        issues.add("Multiple virtual environments detected; identities combined, active environment not determined.")
    return components, sorted(issues)
