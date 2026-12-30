from .model import report
from .local import audit_dependencies, scan_secrets
from .supply_chain import inventory_findings, kev_findings
from .permissions import scan_permissions
from .web import audit_web
from .scope import Target

def audit(name: str, target: Target) -> dict:
    return report(name, audit_web(target) + scan_secrets(target.source)
                  + audit_dependencies(target.dependency_report)
                  + inventory_findings(target.source, target.dependency_report)
                  + kev_findings(target.dependency_report, target.kev_catalog)
                  + scan_permissions(target.source))
