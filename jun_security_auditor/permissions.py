"""Read-only, bounded static permission checks; not effective permission analysis."""
import os
import re
import stat
from pathlib import Path
import yaml
from .local import read_regular, SKIP, LIMIT, SIZE
from .model import Finding as F

def scan_permissions(root: Path | None) -> list[F]:
    if root is None or not root.is_dir() or root.is_symlink():
        return [F("permissions", "unverified", "No readable source directory.",
                  "Configure an authorized source directory.")]
    out = []
    visited = checked = skipped = 0
    def onerror(_):
        nonlocal skipped
        skipped += 1
    def emit(check, path, why, advice, status="warning"):
        relative = str(path.relative_to(root)).encode("unicode_escape").decode("ascii")
        out.append(F("permission." + check, status, f"{relative}: {why}", advice))
    for base, dirs, files in os.walk(root, followlinks=False, onerror=onerror):
        dirs[:] = sorted(d for d in dirs if d not in SKIP and not (Path(base)/d).is_symlink())
        visited += 1
        if visited > LIMIT:
            skipped += 1
            break
        for name in sorted(files):
            if checked + skipped >= LIMIT:
                break
            p = Path(base) / name
            try:
                st = p.lstat()
                if not stat.S_ISREG(st.st_mode):
                    skipped += 1
                    continue
                checked += 1
                if st.st_mode & stat.S_IWOTH:
                    emit("world-writable", p, "World-writable file.", "Remove unnecessary write permission.")
                if st.st_mode & (stat.S_ISUID | stat.S_ISGID):
                    emit("setid", p, "Setuid/setgid mode bit present.", "Review necessity and ownership.")
                if (name.startswith(".env") or p.suffix.lower() in {".key", ".pem"} or name in {".netrc", ".npmrc", ".pypirc"}) and st.st_mode & 0o077:
                    emit("sensitive-mode", p, "Potential sensitive file accessible to group/others.", "Restrict access if the file contains credentials.")
                if name == "Dockerfile" or name.startswith("Dockerfile.") or name.endswith(".Dockerfile"):
                    text = read_regular(p, SIZE).decode("utf-8")
                    user = None
                    stage = False
                    for line in text.splitlines():
                        match = re.match(r"^\s*(FROM|USER)\s+(.+?)\s*$", line, re.I)
                        if not match:
                            continue
                        if match[1].upper() == "FROM":
                            stage, user = True, None
                        elif stage:
                            user = match[2].split()[0]
                    if not stage or user is None or user.startswith("$"):
                        emit("docker-user", p, "Final-stage USER not explicitly established.", "Check inherited or runtime user; use a non-root user where feasible.", "unverified")
                    elif user.split(":")[0] in {"root", "0"} or "\\" in user:
                        emit("docker-user", p, "Final-stage USER appears root or ambiguous.", "Use a verified non-root runtime user.")
                if p.parent.relative_to(root).as_posix() == ".github/workflows" and p.suffix in {".yml", ".yaml"}:
                    # Reject aliases/anchors to avoid ambiguous expansion and excessive resource use.
                    text = read_regular(p, SIZE).decode("utf-8")
                    if any(isinstance(t, (yaml.tokens.AnchorToken, yaml.tokens.AliasToken)) for t in yaml.scan(text)):
                        raise ValueError("YAML anchors unsupported")
                    workflow = yaml.safe_load(text)
                    if not isinstance(workflow, dict):
                        raise ValueError("Malformed workflow")
                    jobs = workflow.get("jobs", {})
                    if not isinstance(jobs, dict) or any(not isinstance(j, dict) for j in jobs.values()):
                        raise ValueError("Malformed jobs")
                    configs = [workflow] + list(jobs.values())
                    if any("permissions" not in j for j in configs) and "permissions" not in workflow:
                        emit("workflow-default", p, "Some jobs inherit repository default token permissions.", "Declare least-privilege permissions explicitly.", "unverified")
                    for config in configs:
                        if "permissions" not in config:
                            continue
                        permissions = config["permissions"]
                        if permissions == "write-all":
                            emit("workflow-write-all", p, "Workflow/job grants write-all.", "Limit GITHUB_TOKEN permissions to required scopes.")
                        elif isinstance(permissions, dict):
                            if any(v == "write" for v in permissions.values()):
                                emit("workflow-write", p, "Workflow/job requests one or more write scopes.", "Verify write privileges are required.")
                        elif permissions != "read-all":
                            emit("workflow-unknown", p, "Unrecognized permissions syntax.", "Review effective token permissions.", "unverified")
            except (OSError, ValueError, UnicodeError, yaml.YAMLError, RecursionError):
                skipped += 1
        if checked + skipped >= LIMIT:
            skipped += 1
            break
    status = "unverified" if skipped or not checked or any(f.status == "unverified" for f in out) else ("warning" if out else "pass")
    out.append(F("permissions", status, f"{checked} regular files inspected; {skipped} skipped/coverage limits.",
                 "Review ACLs, owners, inherited container user, runtime configuration and repository settings separately."))
    return out
