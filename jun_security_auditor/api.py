import os
import secrets
import threading
from pathlib import Path
from fastapi import FastAPI, Header, HTTPException, Depends
from starlette.middleware.trustedhost import TrustedHostMiddleware
from .scope import load_scope, Target
from .engine import audit

def create_app(targets: dict[str, Target] | None=None, token: str | None=None) -> FastAPI:
    config=os.environ.get("JUN_AUDIT_SCOPE")
    targets=targets if targets is not None else (load_scope(Path(config)) if config else {})
    token=token if token is not None else os.environ.get("JUN_AUDIT_TOKEN","")
    app=FastAPI(title="jun-security-auditor",version="0.1.0")
    app.add_middleware(TrustedHostMiddleware,allowed_hosts=["localhost","127.0.0.1","[::1]"])
    gate=threading.Lock()
    def auth(authorization: str | None=Header(default=None)):
        if len(token)<32:
            raise HTTPException(503,"Configure a random API token of at least 32 characters")
        if not authorization or not secrets.compare_digest(authorization.encode(),("Bearer "+token).encode()):
            raise HTTPException(401,"Unauthorized",headers={"WWW-Authenticate":"Bearer"})
    @app.get("/health")
    def health():
        return {"status":"ok","configured":bool(targets) and len(token)>=32}
    @app.get("/v1/targets",dependencies=[Depends(auth)])
    def index():
        return {"targets":sorted(targets)}
    @app.post("/v1/audit/{target_id}",dependencies=[Depends(auth)])
    def run(target_id: str):
        if target_id not in targets:
            raise HTTPException(404,"Target not authorized in local scope")
        if not gate.acquire(blocking=False):
            raise HTTPException(429,"Audit already running")
        try:
            return audit(target_id,targets[target_id])
        finally:
            gate.release()
    return app

def app_factory():
    return create_app()
