from .model import report
from .local import audit_dependencies, scan_secrets
from .web import audit_web
from .scope import Target

def audit(name: str, target: Target) -> dict:
    return report(name,audit_web(target)+scan_secrets(target.source)+audit_dependencies(target.dependency_report))
