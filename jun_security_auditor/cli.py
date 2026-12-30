import argparse
import json
import sys
import subprocess
from pathlib import Path
from .scope import load_scope
from .engine import audit
from .local import parse_dependency_report
from .supply_chain import sbom

def main(argv=None):
    p=argparse.ArgumentParser(prog="jun-audit")
    sub=p.add_subparsers(dest="command",required=True)
    scan=sub.add_parser("scan",help="Audit a locally authorized target")
    scan.add_argument("--scope",type=Path,required=True)
    scan.add_argument("target")
    scan.add_argument("--json",action="store_true")
    dep=sub.add_parser("dependency-audit",help="Run pip-audit on current Python environment")
    dep.add_argument("--allow-network",action="store_true",required=True)
    dep.add_argument("--output",type=Path,required=True)
    bom=sub.add_parser("sbom",help="Export offline CycloneDX component inventory")
    bom.add_argument("--scope",type=Path,required=True)
    bom.add_argument("target")
    bom.add_argument("--output",type=Path,required=True)
    dash=sub.add_parser("dashboard",help="Start local browser dashboard with authenticated registration")
    dash.add_argument("--root",type=Path,required=True,help="Approved project/evidence directory")
    dash.add_argument("--scope",type=Path,default=Path.home()/".config/jun-security-auditor/scope.json")
    dash.add_argument("--port",type=int,default=8767)
    a=p.parse_args(argv)
    try:
        if a.command=="dashboard":
            import secrets
            import uvicorn
            from .api import create_app
            from .registration import ScopeRegistry, initialize_scope
            if not 1024 <= a.port <= 65535 or not a.root.is_dir():
                raise ValueError("Invalid dashboard root or port")
            initialize_scope(a.scope)
            registry=ScopeRegistry(a.scope,a.root)
            token=secrets.token_urlsafe(32)
            print(f"Dashboard: http://127.0.0.1:{a.port}/dashboard",flush=True)
            print(f"Local session token (do not share): {token}",flush=True)
            uvicorn.run(create_app(token=token,registry=registry),host="127.0.0.1",port=a.port,proxy_headers=False,access_log=False)
            return 0
        if a.command=="dependency-audit":
            if a.output.exists() or a.output.is_symlink():
                raise ValueError("Output already exists")
            # No target-supplied arguments, requirements resolution, install or shell.
            run=subprocess.run([sys.executable,"-m","pip_audit","--local","--format","json","--aliases","on","--progress-spinner","off","--timeout","10"],capture_output=True,timeout=180,check=False)
            if run.returncode not in (0,1): raise ValueError("pip-audit failed")
            parsed=json.loads(run.stdout)
            findings=parse_dependency_report(parsed)
            # Exclusive create prevents replacing unrelated files.
            with a.output.open("x",encoding="utf-8") as f: json.dump(parsed,f,indent=2)
            print("Dependency evidence written. Review scope and findings.",file=sys.stderr)
            return 1 if any(f.status=="danger" for f in findings) else (2 if any(f.status=="unverified" for f in findings) else 0)
        targets=load_scope(a.scope)
        if a.target not in targets: raise ValueError("Target not authorized")
        if a.command=="sbom":
            target=targets[a.target]
            data=sbom(target.source,target.dependency_report)
            with a.output.open("x",encoding="utf-8") as f:
                json.dump(data,f,ensure_ascii=False,indent=2)
            print("SBOM written; partial inventory, review metadata limitations.",file=sys.stderr)
            return 0 if data["components"] else 2
        result=audit(a.target,targets[a.target])
        if a.json:
            print(json.dumps(result,ensure_ascii=False,indent=2))
        else:
            print(f"Audit: {result['target']} | {result['summary']}")
            for f in result["findings"]:
                print(f"[{f['status'].upper():10}] {f['check']}: {f['evidence']}\n  {f['recommendation']}")
            print("Limitations: "+" ".join(result["limitations"]))
        return 1 if result["summary"]["danger"] else (2 if result["summary"]["warning"] or result["summary"]["unverified"] else 0)
    except (OSError,ValueError,TypeError,subprocess.TimeoutExpired):
        print("Audit failed: check local scope, report, destination and optional pip-audit installation.",file=sys.stderr)
        return 3

if __name__=="__main__":
    raise SystemExit(main())
