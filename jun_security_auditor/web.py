"""One anonymous HEAD request, no redirects, no proxy, pinned socket."""
import http.client
import socket
import ssl
from datetime import datetime, timezone
from collections import defaultdict
from .model import Finding as F
from .scope import Target, parse_url, resolve

def headers_check(headers: list[tuple[str,str]], https: bool) -> list[F]:
    h = defaultdict(list)
    for k, v in headers:
        h[k.lower()].append(v.strip())
    out = []
    def add(k,s,e,r):
        out.append(F(k,s,e,r))
    csp = h["content-security-policy"]
    if not csp:
        add("csp","warning","No enforcing CSP header (report-only is not enforcement).","Configure an enforcing CSP appropriate to the app.")
    else:
        # Conservative heuristic: multiple policies are conjunctive; do not assert exploitability.
        weak = False
        for p in csp:
            directives = {}
            for d in p.lower().split(";"):
                parts = d.split()
                if parts:
                    directives.setdefault(parts[0], parts[1:])
            scripts = directives.get("script-src", directives.get("default-src", []))
            effective = directives.get("script-src-elem", scripts)
            attrs = directives.get("script-src-attr", scripts)
            def risky(values):
                return not values or any(x in values for x in ("*", "'unsafe-inline'", "'unsafe-eval'", "http:", "https:", "data:"))
            weak |= risky(scripts) or risky(effective) or risky(attrs)
        add("csp","warning" if weak else "pass",
            "Potentially broad/missing script restrictions." if weak else "Enforcing CSP with basic script restrictions observed.",
            "Review effective directives, hashes/nonces, and browser behavior; this is not an XSS test.")
    for name, valid, recommendation in [
        ("x-content-type-options", lambda v: v.lower()=="nosniff", "Set X-Content-Type-Options: nosniff."),
        ("referrer-policy", lambda v: v.lower() in ("no-referrer","same-origin","strict-origin","strict-origin-when-cross-origin"), "Choose a restrictive Referrer-Policy."),
        ("permissions-policy", lambda v: bool(v), "Review and restrict browser capabilities as needed."),
    ]:
        values=h[name]
        ok=len(values)==1 and valid(values[0])
        add(name,"pass" if ok else "warning","Expected header pattern observed." if ok else "Missing, duplicate or unexpected header.",recommendation)
    frame = any(v.lower() in ("deny","sameorigin") for v in h["x-frame-options"]) or any(any(d.strip().lower().startswith("frame-ancestors ") and d.strip().lower().split()[1:] != ["*"] for d in p.split(";")) for p in csp)
    add("clickjacking","pass" if frame else "warning","Frame restriction header/directive present." if frame else "No frame restriction observed.","Review effective frame-ancestors or X-Frame-Options.")
    import re
    sts = h["strict-transport-security"]
    age = re.search(r"(?:^|;)\s*max-age\s*=\s*(\d+)(?:\s*;|\s*$)",sts[0],re.I) if len(sts)==1 else None
    ok=bool(age and int(age.group(1))>=31536000) if age and len(age.group(1))<20 else False
    add("hsts","pass" if https and ok else ("warning" if https else "unverified"),"HSTS max-age >= 1 year observed." if https and ok else "No qualifying HSTS observed over HTTPS.","Review HSTS after validating HTTPS deployment.")
    cookies=h["set-cookie"]
    if not cookies:
        add("cookies","unverified","HEAD did not set any cookies.","Inspect actual authenticated and other responses separately.")
    for i,c in enumerate(cookies,1):
        parts=c.split(";")
        attrs={p.strip().partition("=")[0].lower():p.strip().partition("=")[2].lower() for p in parts[1:]}
        missing=[a for a in ("secure","httponly","samesite") if a not in attrs]
        invalid=attrs.get("samesite") not in ("strict","lax","none")
        status="danger" if attrs.get("samesite")=="none" and "secure" not in attrs else ("warning" if missing or invalid or not https else "pass")
        add("cookie."+str(i),status,
            "Cookie flags only; missing: "+(", ".join(missing) or "none")+("; SameSite missing/invalid." if invalid else "")+("; HTTP response." if not https else ""),
            "Review Secure, HttpOnly and SameSite for each cookie purpose. Values are never reported.")
    origins=h["access-control-allow-origin"]
    cred=h["access-control-allow-credentials"]
    if "*" in origins:
        add("cors","warning","Wildcard Access-Control-Allow-Origin observed"+(" with credentials header (browsers reject wildcard credentialed access)." if "true" in cred else "."),"Review whether this resource should be public; use explicit origins where needed.")
    elif origins:
        add("cors","unverified","Specific origin header observed; policy not exercised.","Review configured origins and preflight policy.")
    else:
        add("cors","unverified","No CORS header on anonymous HEAD without Origin.","Inspect server configuration; no origin reflection or preflight probes performed.")
    return out

def audit_web(target: Target) -> list[F]:
    if not target.url:
        return [F(k,"unverified","No URL configured.","Configure an authorized URL.") for k in ("https","tls","csp","cookies","http-headers","cors")]
    u=parse_url(target.url)
    https=u.scheme=="https"
    port=u.port or (443 if https else 80)
    out=[F("https","unverified" if https else "danger","HTTPS URL configured; connection not yet verified." if https else "Plain HTTP URL; no encryption.","Use HTTPS for sensitive traffic.")]
    sock=None
    conn=None
    phase="connection"
    try:
        family,typ,proto,addr=resolve(u.hostname,port,target.loopback)
        sock=socket.socket(family,typ,proto)
        sock.settimeout(5)
        sock.connect(addr)
        if https:
            phase="tls"
            ctx=ssl.create_default_context()
            ctx.minimum_version=ssl.TLSVersion.TLSv1_2
            sock=ctx.wrap_socket(sock,server_hostname=u.hostname)
            out[0]=F("https","pass","Verified HTTPS connection established.","Keep TLS certificate and deployment maintained.")
            cert=sock.getpeercert()
            end=datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]),timezone.utc)
            days=(end-datetime.now(timezone.utc)).total_seconds()/86400
            out.append(F("tls","warning" if days<30 else "pass",f"Verified chain/hostname; {sock.version()}; expiry in {days:.1f} days.","Renew before expiry; review full TLS configuration separately."))
        else:
            out.append(F("tls","unverified","HTTP has no TLS handshake.","Configure an HTTPS endpoint."))
        phase="http"
        conn=http.client.HTTPConnection(u.hostname,port,timeout=5)
        conn.sock=sock
        conn.request("HEAD",u.path or "/",headers={"User-Agent":"jun-security-auditor/0.1","Connection":"close","Accept":"*/*"})
        response=conn.getresponse()
        out.append(F("http-response","warning" if response.status>=300 else "pass",f"HEAD status {response.status}; redirects are not followed.","Inspect the intended endpoint separately if this response is not representative."))
        if 200 <= response.status < 300:
            out.extend(headers_check(response.getheaders(),https))
        else:
            out.extend(F(k,"unverified","Non-2xx HEAD; response may not represent the application.","Check the authorized final endpoint.") for k in ("csp","cookies","http-headers","cors"))
    except (OSError, ValueError, http.client.HTTPException):
        if phase=="tls":
            out.append(F("tls","danger","TLS handshake/verification failed; no insecure retry.","Inspect certificate, hostname, trust chain and protocol support."))
        elif phase=="connection":
            out.append(F("tls","unverified","Connection or destination validation failed.","Check authorized scope, DNS and connectivity."))
        out.append(F("http-response","unverified","Request could not be completed.","Check authorized scope/connectivity."))
        out.extend(F(k,"unverified","No representative HTTP response.","Check the authorized endpoint.") for k in ("csp","cookies","http-headers","cors"))
    finally:
        if conn is not None:
            conn.close()
        if sock is not None:
            sock.close()
    return out
