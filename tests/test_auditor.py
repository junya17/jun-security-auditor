import json
import socket
import ssl
import subprocess
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import pytest
from fastapi.testclient import TestClient
from jun_security_auditor.api import create_app
from jun_security_auditor.cli import main
from jun_security_auditor.local import scan_secrets, audit_dependencies, parse_dependency_report
from jun_security_auditor.scope import Target, load_scope, parse_url, resolve
from jun_security_auditor.web import audit_web, headers_check

def statuses(findings):
    return {x.check:x.status for x in findings}

@pytest.mark.parametrize("url",["file:///etc/passwd","ftp://example.com","http://user:pass@example.com","http://example.com/#x","http://example.com/?x=secret","http://example.com:0","http://example.com:70000","http://example.com/\n","http://evil\\example.com","http://[fe80::1%25eth0]/"])
def test_invalid_url(url):
    with pytest.raises(ValueError):
        parse_url(url)

# Static test inputs: resolver must reject non-public addresses; no bind occurs.
@pytest.mark.parametrize("ip",["127.0.0.1","10.0.0.1","169.254.169.254","192.168.1.2","100.64.0.1","224.0.0.1","0.0.0.0"])  # nosec B104
def test_deny_private(monkeypatch,ip):
    monkeypatch.setattr(socket,"getaddrinfo",lambda *a,**kw:[(socket.AF_INET,socket.SOCK_STREAM,6,"",(ip,80))])
    with pytest.raises(ValueError):
        resolve("example.invalid",80)

def test_mixed_dns_denied(monkeypatch):
    monkeypatch.setattr(socket,"getaddrinfo",lambda *a,**kw:[(socket.AF_INET,socket.SOCK_STREAM,6,"",(ip,80)) for ip in ["8.8.8.8","127.0.0.1"]])
    with pytest.raises(ValueError):
        resolve("example.invalid",80)

def test_scope(tmp_path):
    p=tmp_path/"scope.json"
    p.write_text(json.dumps({"targets":{"local":{"authorized":True,"source":"src"}}}))
    assert load_scope(p)["local"].source==tmp_path/"src"
    p.write_text(json.dumps({"targets":{"local":{"authorized":False,"url":"http://localhost/"}}}))
    with pytest.raises(ValueError):
        load_scope(p)

def test_headers_good():
    h=[("Content-Security-Policy","default-src 'none'; script-src 'self'; frame-ancestors 'none'"),
       ("Strict-Transport-Security","max-age=31536000"),("X-Content-Type-Options","nosniff"),
       ("Referrer-Policy","no-referrer"),("Permissions-Policy","camera=()"),
       ("Set-Cookie","session=SECRET; Secure; HttpOnly; SameSite=Lax")]
    f=headers_check(h,True)
    assert statuses(f)["csp"]=="pass"
    assert statuses(f)["hsts"]=="pass"
    assert statuses(f)["cookie.1"]=="pass"
    assert statuses(f)["cors"]=="unverified"
    assert "SECRET" not in repr(f)

def test_headers_weak():
    f=headers_check([("Content-Security-Policy","default-src *"),("Set-Cookie","x=SECRET; SameSite=None"),("Access-Control-Allow-Origin","*"),("Access-Control-Allow-Credentials","true")],True)
    assert statuses(f)["csp"]=="warning"
    assert statuses(f)["cookie.1"]=="danger"
    assert statuses(f)["cors"]=="warning"
    assert statuses(f)["hsts"]=="warning"

def test_report_only():
    f=headers_check([("Content-Security-Policy-Report-Only","default-src 'none'")],True)
    assert statuses(f)["csp"]=="warning"
    assert statuses(f)["cookies"]=="unverified"

def test_source_redaction(tmp_path):
    secret="A"*24
    (tmp_path/"app.py").write_text('api_key = "'+secret+'"\n')
    (tmp_path/"normal.py").write_text("print('hello')")
    f=scan_secrets(tmp_path)
    assert statuses(f)["secret.api-token"]=="warning"
    assert secret not in repr(f)
    assert "app.py:1" in repr(f)

def test_source_symlink(tmp_path):
    folder=tmp_path/"project"
    folder.mkdir()
    outside=tmp_path/"outside.py"
    outside.write_text('api_key = "'+"X"*24+'"')
    (folder/"outside.py").symlink_to(outside)
    f=scan_secrets(folder)
    assert statuses(f)["secrets"]=="unverified"
    assert "secret.api-token" not in statuses(f)

def test_dependencies(tmp_path):
    p=tmp_path/"audit.json"
    p.write_text(json.dumps({"dependencies":[{"name":"demo","version":"1.0","vulns":[{"id":"PYSEC-DEMO","fix_versions":["2.0"]}]},{"name":"private","skip_reason":"unavailable"}]}))
    f=audit_dependencies(p)
    assert statuses(f)["dependency.vulnerability"]=="danger"
    assert statuses(f)["dependencies"]=="danger"
    assert "2.0" in repr(f)
    p.write_text("{}")
    assert statuses(audit_dependencies(p))["dependencies"]=="unverified"

def test_dependency_clean_and_skipped():
    assert statuses(parse_dependency_report({"dependencies":[{"name":"demo","version":"1.0","vulns":[]}]}))["dependencies"]=="pass"
    assert statuses(parse_dependency_report({"dependencies":[{"name":"demo","skip_reason":"unknown"}]}))["dependencies"]=="unverified"

@contextmanager
def server(tls=None):
    calls=[]
    class Handler(BaseHTTPRequestHandler):
        def do_HEAD(self):
            calls.append((self.command,self.path))
            self.send_response(302 if self.path=="/redirect" else 200)
            self.send_header("Location","http://127.0.0.1:1/never")
            self.send_header("X-Content-Type-Options","nosniff")
            self.end_headers()
        def log_message(self,*a):
            pass
    s=HTTPServer(("127.0.0.1",0),Handler)
    if tls:
        s.socket=tls.wrap_socket(s.socket,server_side=True)
    thread=threading.Thread(target=s.serve_forever,daemon=True)
    thread.start()
    try:
        yield s.server_port,calls
    finally:
        s.shutdown()
        s.server_close()
        thread.join()

def test_live_http_and_no_redirect():
    with server() as (port,calls):
        url=f"http://127.0.0.1:{port}"
        f=audit_web(Target(url=url+"/",loopback=True))
        assert statuses(f)["https"]=="danger"
        assert statuses(f)["x-content-type-options"]=="pass"
        f=audit_web(Target(url=url+"/redirect",loopback=True))
        assert statuses(f)["http-response"]=="warning"
        assert statuses(f)["csp"]=="unverified"
        assert calls==[("HEAD","/"),("HEAD","/redirect")]
        audit_web(Target(url=url+"/"))
        assert len(calls)==2

def test_live_tls(tmp_path,monkeypatch):
    cert=tmp_path/"cert.pem"
    key=tmp_path/"key.pem"
    subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",str(key),"-out",str(cert),"-days","60","-subj","/CN=localhost","-addext","subjectAltName=IP:127.0.0.1"],check=True,capture_output=True)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert,key)
    with server(ctx) as (port,calls):
        target=Target(url=f"https://127.0.0.1:{port}/",loopback=True)
        monkeypatch.setenv("SSL_CERT_FILE",str(cert))
        f=audit_web(target)
        assert statuses(f)["tls"]=="pass"
        assert statuses(f)["https"]=="pass"
        assert len(calls)==1
        monkeypatch.delenv("SSL_CERT_FILE")
        f=audit_web(target)
        assert statuses(f)["tls"]=="danger"
        assert statuses(f)["https"]=="unverified"
        assert len(calls)==1

def test_api_scope_auth(tmp_path):
    token="test-"+"x"*40
    app=create_app({"demo":Target(source=tmp_path)},token)
    c=TestClient(app,base_url="http://localhost")
    assert c.get("/health").status_code==200
    assert c.get("/v1/targets").status_code==401
    auth={"Authorization":"Bearer "+token}
    assert c.get("/v1/targets",headers=auth).json()=={"targets":["demo"]}
    assert c.post("/v1/audit/unknown",headers=auth).status_code==404
    r=c.post("/v1/audit/demo",headers=auth,json={"url":"http://127.0.0.1:1","source":"/"})
    assert r.status_code==200
    assert r.json()["target"]=="demo"
    assert r.json()["summary"]["unverified"]>0
    assert TestClient(app).get("/health").status_code==400
    assert TestClient(create_app({}, ""),base_url="http://localhost").get("/v1/targets").status_code==503

def test_cli(tmp_path,capsys):
    p=tmp_path/"scope.json"
    p.write_text(json.dumps({"targets":{"demo":{"authorized":True,"source":"."}}}))
    assert main(["scan","--scope",str(p),"demo","--json"])==2
    assert json.loads(capsys.readouterr().out)["target"]=="demo"
    assert main(["scan","--scope",str(p),"missing"])==3

def test_dependency_cli_explicit_network(tmp_path, monkeypatch):
    out=tmp_path/"audit.json"
    called=[]
    def fake_run(args,**kwargs):
        called.append((args,kwargs))
        return subprocess.CompletedProcess(args,0,stdout=b'{"dependencies":[{"name":"demo","version":"1.0","vulns":[]}]}',stderr=b"")
    monkeypatch.setattr(subprocess,"run",fake_run)
    with pytest.raises(SystemExit):
        main(["dependency-audit","--output",str(out)])
    assert not called
    assert main(["dependency-audit","--allow-network","--output",str(out)])==0
    assert out.exists()
    assert "--fix" not in called[0][0]
    assert main(["dependency-audit","--allow-network","--output",str(out)])==3

def test_dependency_cli_failure(tmp_path,monkeypatch):
    monkeypatch.setattr(subprocess,"run",lambda *a,**k: subprocess.CompletedProcess(a,1,stdout=b"not JSON",stderr=b"private data"))
    out=tmp_path/"audit.json"
    assert main(["dependency-audit","--allow-network","--output",str(out)])==3
    assert not out.exists()
