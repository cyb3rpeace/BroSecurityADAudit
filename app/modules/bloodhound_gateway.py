"""Fail-closed, tenant-scoped BloodHound transport (route owns authentication)."""
from __future__ import annotations

import asyncio
import json
import os
import re
import tempfile
import time
from typing import Any
from urllib.parse import unquote, urlsplit

import requests
from starlette.requests import Request
from starlette.responses import Response, StreamingResponse
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool

MAX_BODY_BYTES = 256 * 1024 * 1024
MAX_HTML_BYTES = 2 * 1024 * 1024
_BOOTSTRAP: dict[int, tuple[float, str]] = {}
# The adapter sets the post-connect upload socket timeout separately;
# requests supplies the connection/read timeout pair.
TIMEOUT = (10, 300)
PUBLIC_ORIGIN = "https://hidedoc.sitronics.com:9443"
HOP_HEADERS = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade", "proxy-connection",
}
REQUEST_HEADERS = {
    "authorization", "content-type", "x-file-upload-name", "accept",
    "accept-encoding", "accept-language", "range", "if-range", "if-none-match",
    "if-modified-since", "if-match", "if-unmodified-since",
}
RESPONSE_HEADERS = {
    "cache-control", "content-disposition", "content-encoding", "content-language",
    "content-length", "content-type", "content-range", "accept-ranges", "etag",
    "last-modified", "retry-after", "vary", "www-authenticate", "expires",
    "x-content-type-options", "referrer-policy", "permissions-policy",
    "strict-transport-security", "cross-origin-opener-policy",
    "cross-origin-resource-policy", "cross-origin-embedder-policy",
    "content-security-policy", "content-security-policy-report-only",
}



class _UploadTimeout:
    def connect(self):
        super().connect()
        self.sock.settimeout(300)


class _HTTPConnection(_UploadTimeout, HTTPConnection):
    pass


class _HTTPSConnection(_UploadTimeout, HTTPSConnection):
    pass


class _HTTPPool(HTTPConnectionPool):
    ConnectionCls = _HTTPConnection


class _HTTPSPool(HTTPSConnectionPool):
    ConnectionCls = _HTTPSConnection


class _TimeoutAdapter(requests.adapters.HTTPAdapter):
    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        # PoolManager otherwise shares the module-level scheme mapping.
        self.poolmanager.pool_classes_by_scheme = {
            "http": _HTTPPool, "https": _HTTPSPool,
        }


def get_config(company_id: int) -> dict[str, Any]:
    """Return a fresh plain dict; absent/malformed/disabled tenants fail closed."""
    disabled = {"enabled": False, "version": None}
    try:
        instances = json.loads(os.environ.get("BLOODHOUND_INSTANCES", "{}"))
        if not isinstance(instances, dict):
            return disabled
        config = instances.get(str(company_id))
        if not isinstance(config, dict) or config.get("enabled") is not True:
            return disabled
        url, version = config.get("url"), config.get("version")
        if not isinstance(url, str) or not isinstance(version, str) or not version.strip():
            return disabled
        if any(ord(c) <= 32 or ord(c) == 127 for c in url) or "\\" in url:
            return disabled
        parsed = urlsplit(url)
        if (parsed.scheme not in {"http", "https"} or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or parsed.path not in {"", "/"} or parsed.query or parsed.fragment
                or "?" in url or "#" in url or "%" in parsed.netloc):
            return disabled
        # Accessing port also validates malformed/out-of-range ports.
        if parsed.port is not None and parsed.port == 0:
            return disabled
        return {"url": url.rstrip("/"), "enabled": True, "version": version}
    except (TypeError, ValueError):
        return disabled


def _canonical_path(path: str) -> str:
    """Collapse only repeated slashes, such as the login logo's base+absolute join."""
    return re.sub(r"/{2,}", "/", path)


def _bootstrap_token(base_url: str, company_id: int) -> str | None:
    """Create the company service session server-side. The browser never sees the password."""
    username = os.environ.get("BLOODHOUND_BOOTSTRAP_USERNAME", "")
    secret = os.environ.get("BLOODHOUND_BOOTSTRAP_SECRET", "")
    if (not username or not secret or len(username) > 256 or len(secret) > 512
            or any(ord(char) < 32 or ord(char) == 127 for char in username + secret)):
        return None
    now = time.monotonic()
    cached = _BOOTSTRAP.get(company_id)
    if cached and cached[0] > now:
        return cached[1]
    session = requests.Session()
    session.trust_env = False
    try:
        response = session.post(
            f"{base_url}/api/v2/login",
            json={"login_method": "secret", "username": username, "secret": secret},
            timeout=TIMEOUT, allow_redirects=False,
        )
        response.raise_for_status()
        token = response.json()["data"]["session_token"]
        if not isinstance(token, str) or not token or len(token) > 4096:
            return None
        _BOOTSTRAP[company_id] = (now + 600, token)
        return token
    except (requests.RequestException, ValueError, KeyError, TypeError):
        _BOOTSTRAP.pop(company_id, None)
        return None
    finally:
        session.close()


def _inject_session(html: bytes, token: str) -> bytes:
    encoded = json.dumps(token).replace("<", "\\u003c").replace(">", "\\u003e")
    snippet = f"<script>sessionStorage.setItem('brosec-bh-session',{encoded})</script>".encode()
    start = html.lower().find(b"<head>")
    if start < 0:
        return html
    at = start + len(b"<head>")
    return html[:at] + snippet + html[at:]


def _safe_path(path: str) -> bool:
    if not isinstance(path, str) or not path:
        return False
    current = path
    for _ in range(10):
        if (any(ord(c) <= 32 or ord(c) == 127 for c in current)
                or any(c in current for c in "\\?#:")
                or current.startswith("/") or "//" in current
                or re.search(r"%(?![0-9a-fA-F]{2})", current)
                or re.search(r"%(?:2f|5c)", current, re.I)):
            return False
        parts = current.rstrip("/").split("/")
        if any(part in {"", ".", ".."} for part in parts):
            return False
        if not (current.startswith(("ui/", "api/")) or current in {"health", "docs"}):
            return False
        decoded = unquote(current, errors="strict")
        if decoded == current:
            return True
        current = decoded
    return False


def _blocked(headers: Any) -> set[str]:
    return HOP_HEADERS | {
        token.strip().lower() for token in headers.get("connection", "").split(",")
    }


def _public_origin() -> str | None:
    value = os.environ.get("BLOODHOUND_PUBLIC_ORIGIN", "")
    try:
        parsed = urlsplit(value)
        if (parsed.scheme != "https" or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or parsed.path or parsed.query or parsed.fragment
                or any(ord(c) <= 32 or ord(c) >= 127 for c in value)
                or any(c in value for c in "\\%?#")
                or parsed.port == 0 or parsed.port == 443):
            return None
        host = parsed.hostname
        if ":" in host:
            host = f"[{host}]"
        canonical = f"https://{host}" + (f":{parsed.port}" if parsed.port else "")
        return value if value == canonical else None
    except ValueError:
        return None


def _rewrite_location(location: str, upstream_url: str, company_id: int) -> str:
    """Only gateway-owned routes on this configured upstream may redirect."""
    if (not location or any(ord(c) <= 32 or ord(c) >= 127 for c in location)
            or "\\" in location or location.startswith("//")):
        raise ValueError("unsafe redirect")
    parsed = urlsplit(location)
    trusted = urlsplit(upstream_url)
    if parsed.scheme or parsed.netloc:
        if (parsed.scheme != trusted.scheme or parsed.netloc != trusted.netloc
                or parsed.username is not None or parsed.password is not None):
            raise ValueError("external redirect")
    path = parsed.path
    if path.startswith("/"):
        path = path[1:]
    # Bare /ui and /api are safe roots; route them with the required slash.
    if path in {"ui", "api"}:
        path += "/"
    if not _safe_path(path):
        raise ValueError("redirect outside allowed routes")
    return (f"/integrations/bloodhound/{company_id}/{path}"
            + (f"?{parsed.query}" if parsed.query else "")
            + (f"#{parsed.fragment}" if parsed.fragment else ""))


def _response_headers(headers: Any, upstream_url: str, company_id: int) -> dict[str, str]:
    blocked = _blocked(headers)
    result = {key.lower(): value for key, value in headers.items()
              if key.lower() in RESPONSE_HEADERS and key.lower() not in blocked}
    if headers.get("content-type", "").split(";", 1)[0].strip().lower() == "text/html":
        # A combined CSP header is a list of independent policies. Preserve
        # every policy and directive, replacing only its framing directive.
        policies = headers.get("content-security-policy", "").split(",")
        updated = []
        for policy in policies:
            directives = [directive.strip() for directive in policy.split(";")
                          if directive.strip() and directive.strip().split()[0].lower() != "frame-ancestors"]
            directives.append("frame-ancestors 'self'")
            updated.append("; ".join(directives))
        result["content-security-policy"] = ", ".join(updated)
    if "location" in headers:
        # Even a hop-by-hop Location must not bypass redirect validation.
        result["location"] = _rewrite_location(headers["location"], upstream_url, company_id)
    result["x-frame-options"] = "SAMEORIGIN"
    return result


class _UpstreamResponse(StreamingResponse):
    """Close even if sending headers fails before the body iterator starts."""

    def __init__(self, upstream: Any, session: requests.Session, spool: Any, headers: dict[str, str]) -> None:
        self.upstream, self.session, self.spool = upstream, session, spool
        self.closed = False
        super().__init__(self._body(), status_code=upstream.status_code,
                         headers=headers)

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            self.upstream.close()
        finally:
            try:
                self.session.close()
            finally:
                self.spool.close()

    async def _body(self):
        try:
            # Do not use iter_content: it decompresses and silently changes the
            # body while leaving Content-Encoding/Content-Length unchanged.
            while True:
                chunk = await asyncio.to_thread(self.upstream.raw.read, 65536, decode_content=False)
                if not chunk:
                    break
                yield chunk
        finally:
            self.close()

    async def __call__(self, scope, receive, send):
        try:
            await super().__call__(scope, receive, send)
        finally:
            self.close()


async def proxy_request(request: Request, company_id: int, path: str) -> Response:
    config = get_config(company_id)
    if config["enabled"] is not True:
        return Response("BloodHound integration is not enabled", status_code=404)
    try:
        path = _canonical_path(path)
        valid_path = _safe_path(path)
        # ASGI path parameters may already have been decoded once. Validate the
        # original routed suffix too, when available, before any network I/O.
        raw_path = _canonical_path(request.scope.get("raw_path", b"").decode("ascii"))
        prefix = f"/integrations/bloodhound/{company_id}/"
        if raw_path.startswith(prefix):
            valid_path = valid_path and _safe_path(raw_path[len(prefix):])
    except (ValueError, UnicodeError):
        valid_path = False
    if not valid_path:
        return Response("Invalid BloodHound path", status_code=400)

    origins = request.headers.getlist("origin")
    trusted_origin = _public_origin()
    mutating = request.method.upper() not in {"GET", "HEAD", "OPTIONS"}
    if (mutating or origins) and (trusted_origin is None or len(origins) != 1
                                  or origins[0] != trusted_origin):
        return Response("Origin not allowed", status_code=403)
    # Never infer a trusted host or scheme from X-Forwarded-* headers.
    if os.environ.get("BLOODHOUND_PUBLIC_ORIGIN") is not None:
        hosts = request.headers.getlist("host")
        if (trusted_origin is None or len(hosts) != 1
                or f"{request.url.scheme}://{hosts[0]}" != trusted_origin):
            return Response("Request origin not allowed", status_code=403)
    spool = tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024, mode="w+b")
    session = None
    try:
        total = 0
        async for chunk in request.stream():
            total += len(chunk)
            if total > MAX_BODY_BYTES:
                return Response("Request body too large", status_code=413)
            await asyncio.to_thread(spool.write, chunk)
        await asyncio.to_thread(spool.seek, 0)
        blocked = _blocked(request.headers)
        headers = {key: value for key, value in request.headers.items()
                   if key.lower() in REQUEST_HEADERS and key.lower() not in blocked}
        if path.startswith("ui/"):
            headers.pop("accept-encoding", None)
        session = requests.Session()
        session.trust_env = False
        session.mount("http://", _TimeoutAdapter())
        session.mount("https://", _TimeoutAdapter())
        query = request.scope.get("query_string", b"").decode("ascii")
        url = f"{config['url']}/{path}" + (f"?{query}" if query else "")

        def open_upstream():
            try:
                return session.request(request.method, url, headers=headers, data=spool if total else None,
                                       allow_redirects=False, stream=True, timeout=TIMEOUT)
            finally:
                # Never retain upstream Set-Cookie, even for this one request.
                session.cookies.clear()

        task = asyncio.create_task(asyncio.to_thread(open_upstream))
        try:
            upstream = await asyncio.shield(task)
        except asyncio.CancelledError:
            # The worker cannot be cancelled: it still owns the upload spool.
            owned_session, owned_spool = session, spool
            def cleanup(done):
                try:
                    done.result().close()
                except BaseException:
                    pass
                finally:
                    owned_session.close()
                    owned_spool.close()
            task.add_done_callback(cleanup)
            session = spool = None
            raise
        try:
            response_headers = _response_headers(upstream.headers, config["url"], company_id)
        except (ValueError, UnicodeError):
            upstream.close()
            return Response("Unsafe BloodHound redirect", status_code=502)
        content_type = upstream.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if (request.method == "GET" and path.startswith("ui/") and upstream.status_code == 200
                and content_type == "text/html"):
            raw = await asyncio.to_thread(upstream.raw.read, MAX_HTML_BYTES + 1, False)
            upstream.close()
            session.close()
            spool.close()
            session = spool = None
            if len(raw) > MAX_HTML_BYTES:
                return Response("BloodHound page is too large", status_code=502)
            if b'id="root"' in raw:
                token = await asyncio.to_thread(_bootstrap_token, config["url"], company_id)
                if token:
                    raw = _inject_session(raw, token)
            response_headers.pop("content-length", None)
            response_headers.pop("content-encoding", None)
            response_headers["cache-control"] = "no-store"
            return Response(raw, status_code=200, headers=response_headers)
        result = _UpstreamResponse(upstream, session, spool, response_headers)
        session = spool = None  # Response now owns all resources.
        return result
    except requests.Timeout:
        return Response("BloodHound upstream timed out", status_code=504)
    except requests.RequestException:
        return Response("BloodHound upstream unavailable", status_code=502)
    finally:
        if session is not None:
            session.close()
        if spool is not None:
            spool.close()
