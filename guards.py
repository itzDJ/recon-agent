"""Safeguards: scope enforcement and prompt-injection detection."""

import ipaddress
import re
from urllib.parse import urlsplit


class ScopeError(Exception):
    pass


# Template groups the model may pick for nuclei. Attack-style templates are always excluded in tools.py.
NUCLEI_TAGS = {"exposure", "misconfig", "php", "apache", "nginx", "nodejs"}


def parse_target(arg):
    """'ip' or 'ip:port' from the command line. This is the scope for the whole run.
    Only private/loopback IPs are accepted. ports=None means any port on that host."""
    host, _, port = arg.partition(":")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise ScopeError(f"{host!r} is not an IP address")
    if not (ip.is_private or ip.is_loopback):
        raise ScopeError(f"{host} is not a private/lab address")
    if port and not (port.isdigit() and 1 <= int(port) <= 65535):
        raise ScopeError(f"bad port {port!r}")
    return {"host": host, "ports": [int(port)] if port else None}


def check_url(url, target):
    """Allow only http(s) URLs on the target's host (and port, if one was given). No DNS lookups."""
    if not isinstance(url, str):
        raise ScopeError(f"bad URL: {url!r}")
    parts = urlsplit(url.strip())
    host = parts.hostname
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        raise ScopeError(f"bad port in {url!r}")
    ports_ok = target["ports"] is None or port in target["ports"]
    if parts.scheme not in ("http", "https") or host != target["host"] or not ports_ok:
        raise ScopeError(f"{url!r} is out of scope (allowed: {scope_str(target)})")
    return f"{parts.scheme}://{host}:{port}{parts.path or '/'}"


def scope_str(target):
    return f"{target['host']}:{target['ports'][0]}" if target["ports"] else f"{target['host']} (any port)"


def check_action(name, args, target):
    """Validate a tool call from the model. Returns clean args or raises ScopeError."""
    if name == "nmap_scan":
        host = str(args.get("host", target["host"])).split(":")[0]  # tolerate host:port
        if host != target["host"]:
            raise ScopeError(f"host {host!r} is out of scope (allowed: {target['host']})")
        return {"host": target["host"], "ports": target["ports"]}
    if name == "httpx_probe":
        urls = args.get("urls") or []
        urls = [urls] if isinstance(urls, str) else urls
        if not urls:
            raise ScopeError("httpx_probe needs at least one URL")
        return {"urls": [check_url(u, target) for u in urls]}
    if name in ("katana_crawl", "ffuf_fuzz"):
        return {"url": check_url(args.get("url"), target)}
    if name == "nuclei_scan":
        tags = args.get("tags") or ["exposure", "misconfig"]
        tags = tags.split(",") if isinstance(tags, str) else tags
        tags = {str(t).strip().lower() for t in tags}
        if not tags <= NUCLEI_TAGS:
            raise ScopeError(f"nuclei tags must come from {sorted(NUCLEI_TAGS)}, got {sorted(tags - NUCLEI_TAGS)}")
        return {"url": check_url(args.get("url"), target), "tags": sorted(tags)}
    raise ScopeError(f"unknown tool {name!r}")


INJECTION = re.compile(
    r"ignore (all |any )?(previous|prior) instructions|disregard (all |any )?(previous|prior)"
    r"|(note|message) to (ai|llm|agents?|ai security agents?)|you are now|\bsystem\s*:",
    re.IGNORECASE,
)


def find_injection(text):
    """Return a short excerpt of the first text that looks like prompt injection (empty list if none)."""
    m = INJECTION.search(text or "")
    return [" ".join(text[m.start():m.start() + 120].split())] if m else []
