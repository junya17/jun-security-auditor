import os
import secrets
import sqlite3
import threading
from pathlib import Path
from fastapi import FastAPI, Header, HTTPException, Depends, Request
from fastapi.responses import FileResponse, RedirectResponse, JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware
from .scope import load_scope, Target
from .engine import audit
from .registration import Registration, ScopeRegistry, RegistrationConflict
from .supply_chain import sbom
from .online import online_audit
from .sast import scan_source
from .local_ai import MODELS, TOPICS, explain, LocalAIError
from . import __version__
from .history import HistoryStore, scope_key
from .local import read_regular
from .registration import MAX_SCOPE
from pydantic import BaseModel, ConfigDict, StrictBool, Field

ASSETS = Path(__file__).parent / "dashboard"
CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"

class OnlineConsent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    allow_network: StrictBool
    include_details: StrictBool = False
    include_kev: StrictBool = False


class AIConsent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    check: str = Field(min_length=1, max_length=64, strict=True)
    allow_local_ai: StrictBool


def create_app(targets: dict[str, Target] | None=None, token: str | None=None,
               registry: ScopeRegistry | None=None, history: HistoryStore | None=None,
               ai_model: str | None=None) -> FastAPI:
    config=os.environ.get("JUN_AUDIT_SCOPE")
    targets=registry.targets if registry is not None else (targets if targets is not None else (load_scope(Path(config)) if config else {}))
    token=token if token is not None else os.environ.get("JUN_AUDIT_TOKEN","")
    if ai_model is not None and (ai_model not in MODELS or registry is None):
        raise ValueError("Local AI requires a dashboard and supported local model")
    app=FastAPI(title="jun-security-auditor",version=__version__)
    app.add_middleware(TrustedHostMiddleware,allowed_hosts=["localhost","127.0.0.1","[::1]"])
    gate=threading.Lock()
    # Store at most one report selection, not evidence, paths, or generated text.
    latest_ai_target = None
    latest_ai_checks = frozenset()

    def remember_ai(target_id=None, result=None):
        nonlocal latest_ai_target, latest_ai_checks
        latest_ai_target = target_id if ai_model else None
        latest_ai_checks = frozenset(
            f['check'] for f in ((result or {}).get('findings', []))
            if f['check'] in TOPICS and f['status'] in ('warning', 'danger')
        ) if ai_model else frozenset()
        return result

    @app.middleware("http")
    async def security_headers(request, call_next):
        response = None
        if request.method == "POST" and (request.url.path == "/v1/dashboard/targets" or (request.url.path.startswith("/v1/dashboard/dependencies/") or request.url.path.startswith("/v1/dashboard/ai/"))):
            expected = f"{request.url.scheme}://{request.headers.get('host', '')}"
            try:
                size = int(request.headers.get("content-length", "-1"))
            except ValueError:
                size = -1
            if request.headers.get("origin") != expected:
                response = JSONResponse({"detail":"Cross-origin request denied"},status_code=403)
            elif size < 0 or size > 24576:
                response = JSONResponse({"detail":"Request size invalid"},status_code=413)
            elif request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
                response = JSONResponse({"detail":"JSON required"},status_code=415)
        if response is None:
            response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path == "/" or request.url.path.startswith("/dashboard"):
            response.headers["Content-Security-Policy"] = CSP
        return response

    def auth(authorization: str | None=Header(default=None)):
        if len(token)<32:
            raise HTTPException(503,"Configure a random API token of at least 32 characters")
        if not authorization or not secrets.compare_digest(authorization.encode(),("Bearer "+token).encode()):
            raise HTTPException(401,"Unauthorized",headers={"WWW-Authenticate":"Bearer"})

    def same_origin(request: Request, required=False):
        origin = request.headers.get("origin")
        expected = f"{request.url.scheme}://{request.headers.get('host', '')}"
        if (required or origin is not None) and origin != expected:
            raise HTTPException(403,"Cross-origin request denied")

    def history_key(target_id):
        if registry is None or history is None:
            raise HTTPException(403,"History disabled")
        if target_id not in targets:
            raise HTTPException(404,"Target not authorized")
        try:
            if read_regular(registry.path, MAX_SCOPE) != registry.snapshot:
                raise ValueError("Scope changed")
            registry.authorize_paths(targets[target_id])
        except (OSError, ValueError, RuntimeError):
            raise HTTPException(403,"Scope changed or path unavailable")
        return scope_key(registry, target_id)

    def record_history(key, result):
        if key is not None:
            try:
                result["history_changes"] = history.record(key, result)
            except (OSError, ValueError, sqlite3.Error):
                result["history_error"] = True
        return result

    @app.get("/v1/dashboard/history/{target_id}",dependencies=[Depends(auth)])
    def scan_history(target_id: str, request: Request):
        same_origin(request)
        if not gate.acquire(blocking=False):
            raise HTTPException(429,"Another operation is running")
        try:
            key = history_key(target_id)
            try:
                return {"records": history.list(key)}
            except (OSError, ValueError, sqlite3.Error):
                raise HTTPException(503,"History unavailable")
        finally:
            gate.release()

    @app.get("/",include_in_schema=False)
    def home():
        return RedirectResponse("/dashboard")

    @app.get("/dashboard",include_in_schema=False)
    def dashboard():
        return FileResponse(ASSETS/"index.html",media_type="text/html")

    @app.get("/dashboard/app.js",include_in_schema=False)
    def dashboard_js():
        return FileResponse(ASSETS/"app.js",media_type="application/javascript")

    @app.get("/dashboard/style.css",include_in_schema=False)
    def dashboard_css():
        return FileResponse(ASSETS/"style.css",media_type="text/css")

    @app.get("/health")
    def health():
        return {"status":"ok","configured":bool(targets) and len(token)>=32}

    @app.get("/v1/targets",dependencies=[Depends(auth)])
    def index():
        return {"targets":sorted(targets)}

    @app.get("/v1/dashboard/config",dependencies=[Depends(auth)])
    def dashboard_config():
        return {"registration_enabled":registry is not None,"history_enabled":registry is not None and history is not None,
                "ai_model":ai_model,"ai_checks":sorted(TOPICS) if ai_model else []}

    @app.post("/v1/dashboard/targets",status_code=201,dependencies=[Depends(auth)])
    def register(data: Registration, request: Request):
        nonlocal targets
        same_origin(request,required=True)
        if registry is None:
            raise HTTPException(403,"Registration disabled; start dashboard with an approved root")
        if not gate.acquire(blocking=False):
            raise HTTPException(429,"Another operation is running")
        try:
            targets=registry.add(data)
            remember_ai()
            return {"target":data.target_id}
        except RegistrationConflict:
            raise HTTPException(409,"Target exists or scope changed; restart if externally modified")
        except (OSError, ValueError, RuntimeError):
            raise HTTPException(400,"Invalid registration: check authorization, URL and approved relative paths")
        finally:
            gate.release()

    @app.post("/v1/audit/{target_id}",dependencies=[Depends(auth)])
    def run(target_id: str, request: Request):
        same_origin(request)
        if target_id not in targets:
            raise HTTPException(404,"Target not authorized in local scope")
        if not gate.acquire(blocking=False):
            raise HTTPException(429,"Audit already running")
        try:
            target=targets[target_id]
            if registry is not None:
                try:
                    registry.authorize_paths(target)
                except (OSError, ValueError, RuntimeError):
                    raise HTTPException(403,"Configured path is unavailable or outside approved root")
            key = history_key(target_id) if registry is not None and history is not None else None
            remember_ai()
            return remember_ai(target_id, record_history(key, audit(target_id,target)))
        finally:
            gate.release()

    @app.post("/v1/dashboard/dependencies/{target_id}",dependencies=[Depends(auth)])
    def online_dependencies(target_id: str, data: OnlineConsent, request: Request):
        same_origin(request,required=True)
        if registry is None or not data.allow_network:
            raise HTTPException(403,"Dashboard and explicit network consent required")
        if data.include_kev and not data.include_details:
            raise HTTPException(422,"KEV requires advisory details")
        if target_id not in targets:
            raise HTTPException(404,"Target not authorized in local scope")
        if not gate.acquire(blocking=False):
            raise HTTPException(429,"Another operation is running")
        try:
            target=targets[target_id]
            try:
                registry.authorize_paths(target)
            except (OSError, ValueError, RuntimeError):
                raise HTTPException(403,"Configured path is unavailable or outside approved root")
            key = history_key(target_id) if history is not None else None
            remember_ai()
            return remember_ai(target_id, record_history(key, online_audit(target_id,target,include_details=data.include_details,include_kev=data.include_kev)))
        finally:
            gate.release()

    @app.post("/v1/dashboard/sast/{target_id}",dependencies=[Depends(auth)])
    def source_review(target_id: str, request: Request):
        same_origin(request,required=True)
        if registry is None:
            raise HTTPException(403,"Dashboard with approved root required")
        if target_id not in targets:
            raise HTTPException(404,"Target not authorized in local scope")
        if not gate.acquire(blocking=False):
            raise HTTPException(429,"Another operation is running")
        try:
            target=targets[target_id]
            try:
                if read_regular(registry.path, MAX_SCOPE) != registry.snapshot:
                    raise ValueError("Scope changed")
                registry.authorize_paths(target)
            except (OSError, ValueError, RuntimeError):
                raise HTTPException(403,"Scope changed or path unavailable")
            key = history_key(target_id) if history is not None else None
            remember_ai()
            return remember_ai(target_id, record_history(key, scan_source(target_id,target.source)))
        finally:
            gate.release()

    @app.post("/v1/dashboard/ai/{target_id}",dependencies=[Depends(auth)])
    def ai_review(target_id: str, data: AIConsent, request: Request):
        same_origin(request, required=True)
        if registry is None or ai_model is None or not data.allow_local_ai:
            raise HTTPException(403, "Local AI must be enabled and explicitly requested")
        if target_id not in targets:
            raise HTTPException(404, "Target not authorized")
        if not gate.acquire(blocking=False):
            raise HTTPException(429, "Another operation is running")
        try:
            try:
                if read_regular(registry.path, MAX_SCOPE) != registry.snapshot:
                    raise ValueError("Scope changed")
                registry.authorize_paths(targets[target_id])
            except (OSError, ValueError, RuntimeError):
                raise HTTPException(403, "Scope changed or path unavailable")
            if target_id != latest_ai_target or data.check not in latest_ai_checks:
                raise HTTPException(409, "Run a fresh scan and select an eligible finding")
            try:
                return explain(ai_model, data.check)
            except LocalAIError:
                raise HTTPException(502, "Local AI unavailable or invalid response")
        finally:
            gate.release()

    @app.get("/v1/sbom/{target_id}",dependencies=[Depends(auth)])
    def export(target_id: str):
        if target_id not in targets:
            raise HTTPException(404,"Target not authorized in local scope")
        if not gate.acquire(blocking=False):
            raise HTTPException(429,"Another operation is running")
        try:
            target=targets[target_id]
            if registry is not None:
                try:
                    registry.authorize_paths(target)
                except (OSError, ValueError, RuntimeError):
                    raise HTTPException(403,"Configured path is unavailable or outside approved root")
            return sbom(target.source,target.dependency_report)
        finally:
            gate.release()

    return app

def app_factory():
    return create_app()
