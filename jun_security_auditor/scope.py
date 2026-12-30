"""Only explicitly authorized targets are accepted; normal audit callers cannot set URLs or paths."""
import json
import ipaddress
import re
import socket
from pathlib import Path
from urllib.parse import urlsplit
from dataclasses import dataclass

@dataclass(frozen=True)
class Target:
    url: str | None = None
    source: Path | None = None
    dependency_report: Path | None = None
    loopback: bool = False
    kev_catalog: Path | None = None

def parse_url(url: str):
    if not isinstance(url, str) or len(url) > 2048 or not url.isascii() or any(ord(c) <= 32 or ord(c) == 127 for c in url) or "\\" in url:
        raise ValueError("Invalid URL")
    u = urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname or u.username is not None or u.password is not None or u.query or u.fragment:
        raise ValueError("Use HTTP(S), without credentials, query or fragment")
    if not re.fullmatch(r"[a-zA-Z0-9.:-]+", u.hostname) or "%" in u.netloc:
        raise ValueError("Invalid hostname")
    if u.port is not None and not 1 <= u.port <= 65535:
        raise ValueError("Invalid port")
    return u

def load_scope(path: Path) -> dict[str, Target]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("targets"), dict):
        raise ValueError("Expected targets object")
    result = {}
    for key, entry in data["targets"].items():
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", key) or not isinstance(entry, dict):
            raise ValueError("Invalid target entry")
        if entry.get("authorized") is not True:
            raise ValueError("Every target needs explicit authorized: true")
        if set(entry) - {"authorized", "url", "source", "dependency_report", "loopback", "kev_catalog"}:
            raise ValueError("Unknown scope field")
        if "loopback" in entry and type(entry["loopback"]) is not bool:
            raise ValueError("loopback must be boolean")
        url = entry.get("url")
        if url is not None:
            parse_url(url)
        source = entry.get("source")
        dep = entry.get("dependency_report")
        kev = entry.get("kev_catalog")
        if kev is not None and (not isinstance(kev, str) or not kev.strip()):
            raise ValueError("kev_catalog must be a nonempty path")
        if source is not None and (not isinstance(source, str) or not source.strip()):
            raise ValueError("source must be a nonempty path")
        if dep is not None and (not isinstance(dep, str) or not dep.strip()):
            raise ValueError("dependency_report must be a nonempty path")
        if not any((url, source, dep)):
            raise ValueError("Empty target")
        result[key] = Target(url, (path.parent / source).resolve() if source else None,
                             (path.parent / dep).resolve() if dep else None,
                             entry.get("loopback", False),
                             (path.parent / kev).resolve() if kev else None)
    return result

def resolve(host: str, port: int, loopback: bool = False) -> tuple:
    records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    allowed = []
    for family, typ, proto, _, address in records:
        ip = ipaddress.ip_address(address[0])
        if isinstance(ip, ipaddress.IPv6Address) and (ip.ipv4_mapped or ip.sixtofour or ip.teredo or ip.scope_id):
            raise ValueError("IPv6 transition/scoped address denied")
        if not ((loopback and ip.is_loopback) or (not loopback and ip.is_global and not ip.is_multicast and not ip.is_reserved)):
            raise ValueError("Destination outside permitted address class")
        allowed.append((family, typ, proto, address))
    if not allowed:
        raise ValueError("No permitted address")
    return allowed[0]
