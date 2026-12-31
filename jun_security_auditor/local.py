"""Read-only source inspection and pip-audit evidence import."""
import json
import os
import re
import stat
from pathlib import Path
from .model import Finding as F

PATTERNS = {
    "private-key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"),
    "aws-access-key-id": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "github-token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b"),
    "openai-key": re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b"),
    "slack-token": re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    "bearer-token": re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{20,}"),
    "env-assignment": re.compile(r"(?im)^\s*(?:export\s+)?(?:[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|API_KEY))\s*=\s*[A-Za-z0-9_./+!@#$%^&*=-]{12,}\s*$"),
    "api-token": re.compile(r'(?i)\b(?:api[_-]?key|access[_-]?token|client[_-]?secret|password|secret[_-]?key)\s*[:=]\s*["\']([A-Za-z0-9_./+!@#$%^&*=-]{12,})["\']'),
}
SKIP={"node_modules",".git",".venv","venv","__pycache__","dist","build",".pytest_cache"}
EXT={".py",".js",".jsx",".ts",".tsx",".json",".yaml",".yml",".toml",".ini",".cfg",".conf",".env",".sh",".html",".txt",".properties",".pem",".key",".md",".sql",".tf",".rs",".go",".java",".rb",".php"}
LIMIT=500
SIZE=512*1024

def read_regular(path: Path, max_size: int) -> bytes:
    fd=os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os,"O_NOFOLLOW",0))
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size>max_size:
            raise ValueError("Not a bounded regular file")
        data=f.read(max_size+1)
        if len(data)>max_size:
            raise ValueError("File too large")
        return data

def scan_secrets(root: Path | None) -> list[F]:
    if root is None or not root.is_dir():
        return [F("secrets","unverified","No readable source directory configured.","Configure an authorized source directory.")]
    findings=[]
    scanned=skipped=visited=0
    def onerror(_):
        nonlocal_skip[0]+=1
    nonlocal_skip=[0]
    for base,dirs,files in os.walk(root,followlinks=False,onerror=onerror):
        dirs[:]=sorted(d for d in dirs if d not in SKIP and not (Path(base)/d).is_symlink())
        visited+=1
        if visited>LIMIT or scanned+skipped>=LIMIT:
            break
        for name in sorted(files):
            if scanned+skipped>=LIMIT:
                break
            p=Path(base)/name
            if p.suffix.lower() not in EXT and not name.startswith(".env") and name not in {"Dockerfile", ".npmrc", ".pypirc", ".netrc"}:
                continue
            try:
                if p.is_symlink():
                    raise ValueError("Symlink")
                data=read_regular(p,SIZE).decode("utf-8")
            except (OSError,ValueError,UnicodeError):
                skipped+=1
                continue
            if "\x00" in data:
                skipped+=1
                continue
            scanned+=1
            for line_no,line in enumerate(data.splitlines(),1):
                for kind,pat in PATTERNS.items():
                    if pat.search(line) and len(findings)<100:
                        # Do not return matching values or raw lines.
                        findings.append(F("secret."+kind,"warning",
                            f"{str(p.relative_to(root)).encode('unicode_escape').decode('ascii')}:{line_no}: candidate [REDACTED]",
                            "Verify manually; if real, revoke/rotate and remove from source/history."))
    partial=bool(skipped or nonlocal_skip[0] or scanned+skipped>=LIMIT or visited>LIMIT or len(findings)>=100)
    findings.append(F("secrets","unverified" if partial or not scanned else ("warning" if findings else "pass"),
        f"{scanned} text files checked; {skipped} unreadable/oversize/symlink candidates; {len(findings)} candidate(s)."+(" Coverage incomplete." if partial else ""),
        "Review excluded files, history, binary/encoded secrets and unsupported formats separately."))
    return findings

def parse_dependency_report(data: dict) -> list[F]:
    if not isinstance(data,dict) or not isinstance(data.get("dependencies"),list) or len(data["dependencies"])>5000:
        raise ValueError("Expected pip-audit JSON object")
    out=[]
    checked=skipped=vulnerable=0
    for item in data["dependencies"]:
        if not isinstance(item,dict) or not isinstance(item.get("name"),str):
            raise ValueError("Malformed dependency")
        name=item["name"]
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,150}",name):
            raise ValueError("Malformed package name")
        if "skip_reason" in item:
            skipped+=1
            continue
        ver=item.get("version")
        vulns=item.get("vulns")
        if not isinstance(ver,str) or not re.fullmatch(r"[A-Za-z0-9_.+!\-]{1,150}",ver) or not isinstance(vulns,list):
            raise ValueError("Malformed dependency")
        checked+=1
        for v in vulns:
            if not isinstance(v,dict) or not isinstance(v.get("id"),str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,150}",v["id"]):
                raise ValueError("Malformed vulnerability")
            aliases=v.get("aliases",[])
            if not isinstance(aliases,list) or len(aliases)>100 or any(not isinstance(a,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,150}",a) for a in aliases):
                raise ValueError("Malformed advisory aliases")
            cves=sorted({a for a in [v["id"], *aliases] if re.fullmatch(r"CVE-\d{4}-\d{4,}",a)})
            vulnerable+=1
            fixes=v.get("fix_versions",[])
            if not isinstance(fixes,list) or any(not isinstance(x,str) or not re.fullmatch(r"[A-Za-z0-9_.+!\-]{1,150}",x) for x in fixes):
                raise ValueError("Malformed fix versions")
            if len(out)<1000:
                out.append(F("dependency.vulnerability","danger",f"{name} {ver}: {v['id']}" + (" ("+", ".join(cves)+")" if cves else ""),"Review advisory; fixed versions: "+(", ".join(fixes) if fixes else "not supplied")+". Test upgrades."))
    out.append(F("dependencies","danger" if vulnerable else ("unverified" if skipped or not checked else "pass"),
        f"Imported pip-audit evidence: {checked} checked, {skipped} skipped, {vulnerable} advisory matches. Report freshness/scope not independently verified.",
        "Regenerate for the actual environment; inspect transitive, JS and OS dependencies separately."))
    return out

def audit_dependencies(path: Path | None) -> list[F]:
    if path is not None:
        try:
            return parse_dependency_report(json.loads(read_regular(path,4*1024*1024)))
        except (OSError,ValueError,UnicodeError):
            pass
    return [F("dependencies","unverified","No valid pip-audit report available.","Generate a report in the authorized environment and configure its path.")]
