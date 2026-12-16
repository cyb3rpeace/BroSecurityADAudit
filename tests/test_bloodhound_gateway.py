import asyncio
import io
import json

import pytest
import requests
from starlette.requests import Request

from app.modules import bloodhound_gateway as gateway

PILOT = {"1": {"url": "http://brosec-bh-company-1-ui:8080", "enabled": True, "version": "v9.10.0"}}


@pytest.fixture(autouse=True)
def config(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_INSTANCES", json.dumps(PILOT))
    monkeypatch.setenv("BLOODHOUND_PUBLIC_ORIGIN", gateway.PUBLIC_ORIGIN)


def request(method="GET", headers=(), body=b"", raw_path=None, query=b""):
    headers = list(headers)
    if not any(k == b"host" for k, v in headers):
        headers.append((b"host", b"hidedoc.sitronics.com:9443"))
    scope = {"type": "http", "scheme": "https", "method": method, "path": "/", "headers": headers,
             "query_string": query, "asgi": {"spec_version": "2.4"}}
    if raw_path is not None:
        scope["raw_path"] = raw_path
    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}
    return Request(scope, receive)


def test_pilot_config():
    assert gateway.get_config(1) == PILOT["1"]
    assert gateway.get_config(2)["enabled"] is False
    assert isinstance(gateway.get_config(2), dict)


@pytest.mark.parametrize("value", ["", "null", "[]", "{", '{"1": true}',
    '{"1":{"enabled":"true"}}'])
def test_bad_config(monkeypatch, value):
    monkeypatch.setenv("BLOODHOUND_INSTANCES", value)
    assert gateway.get_config(1)["enabled"] is False


@pytest.mark.parametrize("url", ["http://", "http://host:bad", "http://host:70000", "http://[", "ftp://host", "http://user:pass@host", "http://host/a", "http://host?q=1", "http://host/#x", "http://ho\\st", "http://host\n"])
def test_bad_url(monkeypatch, url):
    monkeypatch.setenv("BLOODHOUND_INSTANCES", json.dumps({"1": {**PILOT["1"], "url": url}}))
    assert gateway.get_config(1)["enabled"] is False


@pytest.mark.parametrize("path", ["ui/", "ui/assets/main.js", "api/v2/file-upload", "health", "docs"])
def test_allowed_path(path):
    assert gateway._safe_path(path)


@pytest.mark.parametrize("path", ["", "ui", "api", "/api/v2", "//evil/api", "https://evil/api", "admin", "ui/../api", "api/./x", "api//x", "api/..", "api/%2e%2e/x", "api/%252e%252e/x", "api/a%2fb", "api/a%252fb", "ui/%255c..", "ui/\\evil", "api/x?y", "api/x#y", "api/%00", "api/%", "api/%ff", "api/%25252525252525252525252e%25252525252525252525252e"])
def test_rejected_path(path):
    try:
        result = gateway._safe_path(path)
    except UnicodeError:
        result = False
    assert not result


@pytest.mark.parametrize("origin,configured,expected", [
    (b"https://evil.test", gateway.PUBLIC_ORIGIN, 403),
    (gateway.PUBLIC_ORIGIN.encode(), None, 403),
    (b"null", gateway.PUBLIC_ORIGIN, 403),
    (b"https://evil.test", "https://evil.test", 403),
])
def test_origin_rejected(monkeypatch, origin, configured, expected):
    if configured:
        monkeypatch.setenv("BLOODHOUND_PUBLIC_ORIGIN", configured)
    else:
        monkeypatch.delenv("BLOODHOUND_PUBLIC_ORIGIN")
    response = asyncio.run(gateway.proxy_request(request("POST", [(b"origin", origin)]), 1, "api/v2"))
    assert response.status_code == expected


def test_raw_path_rejected():
    req = request(raw_path=b"/integrations/bloodhound/1/api/a%252fb")
    assert asyncio.run(gateway.proxy_request(req, 1, "api/a/b")).status_code == 400


class Upstream:
    status_code = 401
    headers = requests.structures.CaseInsensitiveDict({
        "Content-Type": "text/html", "Content-Encoding": "gzip", "Content-Length": "7",
        "Set-Cookie": "secret=x", "WWW-Authenticate": 'Bearer realm="BloodHound"',
        "Connection": "ETag", "ETag": "drop-me", "X-Unknown": "drop-me",
        "X-Frame-Options": "DENY", "Content-Security-Policy": "frame-ancestors *",
    })
    def __init__(self):
        self.closed = False
        self.raw = self
        self.stream = io.BytesIO(b"rawgzip")
    def read(self, size, decode_content=False):
        assert decode_content is False
        return self.stream.read(size)
    def close(self):
        self.closed = True


class Session:
    def __init__(self):
        self.cookies = requests.cookies.RequestsCookieJar()
        self.closed = False
        self.upstream = Upstream()
    def mount(self, prefix, adapter):
        pass
    def request(self, method, url, **kwargs):
        self.call = method, url, kwargs
        self.payload = kwargs["data"].read() if kwargs["data"] is not None else b""
        self.cookies.set("upstream", "cookie")
        return self.upstream
    def close(self):
        self.closed = True


@pytest.mark.parametrize("origin", [gateway.PUBLIC_ORIGIN])
def test_proxy_preserves_auth_body_query_and_safe_headers(monkeypatch, origin):
    session = Session()
    monkeypatch.setattr(gateway.requests, "Session", lambda: session)
    monkeypatch.setenv("BLOODHOUND_PUBLIC_ORIGIN", gateway.PUBLIC_ORIGIN)
    headers = [(b"authorization", b"Bearer native-bh-token"), (b"cookie", b"brosec=secret"),
               (b"content-type", b"application/zip"), (b"x-file-upload-name", b"payload.zip"),
               (b"connection", b"accept"), (b"accept", b"text/html"), (b"host", b"hidedoc.sitronics.com:9443"),
               (b"x-forwarded-host", b"evil")]
    if origin:
        headers.append((b"origin", origin.encode()))
    async def run():
        response = await gateway.proxy_request(request("POST", headers, b"\x00RAW\xff", query=b"a=%2f&a=+&z="), 1, "api/v2/upload")
        assert response.status_code == 401
        assert b"".join([chunk async for chunk in response.body_iterator]) == b"rawgzip"
        return response
    response = asyncio.run(run())
    method, url, kwargs = session.call
    assert method == "POST"
    assert url == PILOT["1"]["url"] + "/api/v2/upload?a=%2f&a=+&z="
    assert session.payload == b"\x00RAW\xff"
    assert kwargs["headers"] == {"authorization": "Bearer native-bh-token", "content-type": "application/zip", "x-file-upload-name": "payload.zip"}
    assert kwargs["allow_redirects"] is False and kwargs["stream"] is True
    assert kwargs["timeout"] == (10, 300) and session.trust_env is False
    assert session.closed and session.upstream.closed and kwargs["data"].closed
    assert not list(session.cookies)
    assert response.headers["www-authenticate"] == 'Bearer realm="BloodHound"'
    assert response.headers["content-encoding"] == "gzip"
    assert response.headers["content-security-policy"] == "frame-ancestors 'self'"
    assert response.headers["x-frame-options"] == "SAMEORIGIN"
    for header in ("set-cookie", "etag", "connection", "x-unknown"):
        assert header not in response.headers


def test_body_limit(monkeypatch):
    monkeypatch.setattr(gateway, "MAX_BODY_BYTES", 3)
    assert asyncio.run(gateway.proxy_request(request("POST", [(b"origin", gateway.PUBLIC_ORIGIN.encode())], body=b"1234"), 1, "api/upload")).status_code == 413


@pytest.mark.parametrize("error,code", [(requests.ConnectionError(), 502), (requests.Timeout(), 504)])
def test_network_failure_closes_resources(monkeypatch, error, code):
    session = Session()
    def fail(*args, **kwargs):
        session.spool = kwargs["data"]
        raise error
    session.request = fail
    monkeypatch.setattr(gateway.requests, "Session", lambda: session)
    assert asyncio.run(gateway.proxy_request(request("POST", [(b"origin", gateway.PUBLIC_ORIGIN.encode())], body=b"x"), 1, "health")).status_code == code
    assert session.closed and session.spool.closed


def test_send_failure_cleanup(monkeypatch):
    session = Session()
    monkeypatch.setattr(gateway.requests, "Session", lambda: session)
    async def run():
        req = request("POST", [(b"origin", gateway.PUBLIC_ORIGIN.encode())], body=b"x")
        response = await gateway.proxy_request(req, 1, "health")
        async def send(message):
            raise RuntimeError("client gone")
        with pytest.raises(BaseException):
            await response(req.scope, req.receive, send)
    asyncio.run(run())
    assert session.closed and session.upstream.closed and session.call[2]["data"].closed

@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "CUSTOM"])
def test_mutating_missing_origin_rejected(method):
    assert asyncio.run(gateway.proxy_request(request(method), 1, "api/v2")).status_code == 403


@pytest.mark.parametrize("configured", ["http://site.test", "https://site.test/", "https://site.test:443", "https://SITE.test", "https://user@site.test", "https://site.test?q=1", "https://site.test#x", "https://site.test:99999", "https://site.test\\evil"])
def test_invalid_public_origin(monkeypatch, configured):
    monkeypatch.setenv("BLOODHOUND_PUBLIC_ORIGIN", configured)
    assert gateway._public_origin() is None
    assert asyncio.run(gateway.proxy_request(request(), 1, "health")).status_code == 403


@pytest.mark.parametrize("scheme,host", [("http", b"hidedoc.sitronics.com:9443"), ("https", b"evil.test")])
def test_request_origin_poisoning_rejected(scheme, host):
    req = request("POST", [(b"origin", gateway.PUBLIC_ORIGIN.encode()), (b"host", host),
                           (b"x-forwarded-host", b"hidedoc.sitronics.com:9443"), (b"x-forwarded-proto", b"https")])
    req.scope["scheme"] = scheme
    assert asyncio.run(gateway.proxy_request(req, 1, "api/v2")).status_code == 403


def test_custom_canonical_origin_supported(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_PUBLIC_ORIGIN", "https://custom.test:9444")
    session = Session()
    monkeypatch.setattr(gateway.requests, "Session", lambda: session)
    async def run():
        response = await gateway.proxy_request(request("POST", [(b"origin", b"https://custom.test:9444"), (b"host", b"custom.test:9444")]), 1, "api/v2")
        assert response.status_code == 401
        response.close()
    asyncio.run(run())


@pytest.mark.parametrize("policy,expected", [
    ("default-src 'self'; script-src 'nonce-abc' https://scripts.test; frame-ancestors *; object-src 'none'", "default-src 'self'; script-src 'nonce-abc' https://scripts.test; object-src 'none'; frame-ancestors 'self'"),
    ("default-src 'none'; report-uri /api/report", "default-src 'none'; report-uri /api/report; frame-ancestors 'self'"),
    ("script-src 'self', object-src 'none'; frame-ancestors 'none'", "script-src 'self'; frame-ancestors 'self', object-src 'none'; frame-ancestors 'self'"),
])
def test_preserve_csp_and_security_headers(policy, expected):
    headers = requests.structures.CaseInsensitiveDict({"Content-Type": "text/html", "Content-Security-Policy": policy,
        "Referrer-Policy": "no-referrer", "Permissions-Policy": "camera=()", "Content-Security-Policy-Report-Only": "default-src 'none'"})
    result = gateway._response_headers(headers, PILOT["1"]["url"], 1)
    assert result["content-security-policy"] == expected
    assert result["referrer-policy"] == "no-referrer"
    assert result["permissions-policy"] == "camera=()"
    assert result["content-security-policy-report-only"] == "default-src 'none'"


@pytest.mark.parametrize("location,expected", [
    ("/ui", "ui/"), ("/ui/login?next=abc#anchor", "ui/login?next=abc#anchor"),
    ("ui/login", "ui/login"), ("/api/v2/auth", "api/v2/auth"), ("/docs", "docs"), ("/health", "health"),
    (PILOT["1"]["url"] + "/ui/login", "ui/login"),
])
def test_redirect_rewrite(location, expected):
    assert gateway._rewrite_location(location, PILOT["1"]["url"], 1) == "/integrations/bloodhound/1/" + expected


@pytest.mark.parametrize("location", ["https://evil.test/ui/", "//evil.test/ui/", "/integrations/bloodhound/2/ui/", "/integrations/bloodhound/1/ui/", "/ui/../api/x", "/ui/%252e%252e/x", "/ui/%252f%252fevil", "https://brosec-bh-company-1-ui:8080/ui/", "http://user@brosec-bh-company-1-ui:8080/ui/", "/login", "/ui/\r\nx: evil"])
def test_unsafe_redirect_returns_502_and_closes(monkeypatch, location):
    session = Session()
    session.upstream.headers = session.upstream.headers.copy()
    session.upstream.headers["Location"] = location
    session.upstream.status_code = 302
    monkeypatch.setattr(gateway.requests, "Session", lambda: session)
    response = asyncio.run(gateway.proxy_request(request(), 1, "ui/"))
    assert response.status_code == 502
    assert session.closed and session.upstream.closed


def test_login_logo_double_slash_is_normalized(monkeypatch):
    session = Session()
    monkeypatch.setattr(gateway.requests, "Session", lambda: session)
    response = asyncio.run(gateway.proxy_request(request(), 1, "ui//img/logo-transparent-full.svg"))
    assert response.status_code == 401
    assert session.call[1] == PILOT["1"]["url"] + "/ui/img/logo-transparent-full.svg"


def test_shell_receives_escaped_service_session(monkeypatch):
    session = Session()
    session.upstream.status_code = 200
    session.upstream.stream = io.BytesIO(b"<html><head></head><body><div id=\"root\"></div></body></html>")
    monkeypatch.setattr(gateway.requests, "Session", lambda: session)
    monkeypatch.setattr(gateway, "_bootstrap_token", lambda *_: "abc</script><script>alert(1)")
    async def run():
        response = await gateway.proxy_request(request(), 1, "ui/")
        body = response.body
        assert b"sessionStorage.setItem('brosec-bh-session'," in body
        assert b"</script><script>alert" not in body
        assert b"\\u003c/script\\u003e" in body
        assert response.headers["cache-control"] == "no-store"
    asyncio.run(run())


def test_missing_service_secret_leaves_shell_unchanged(monkeypatch):
    session = Session()
    session.upstream.status_code = 200
    page = b"<html><head></head><body><div id=\"root\"></div></body></html>"
    session.upstream.stream = io.BytesIO(page)
    monkeypatch.setattr(gateway.requests, "Session", lambda: session)
    async def run():
        response = await gateway.proxy_request(request(), 1, "ui/login")
        assert response.body == page
    asyncio.run(run())


def test_redirect_response_keeps_status_and_local_location(monkeypatch):
    session = Session()
    session.upstream.headers = session.upstream.headers.copy()
    session.upstream.headers["Location"] = "/ui/login"
    session.upstream.status_code = 307
    monkeypatch.setattr(gateway.requests, "Session", lambda: session)
    async def run():
        response = await gateway.proxy_request(request(), 1, "ui/")
        assert response.status_code == 307
        assert response.headers["location"] == "/integrations/bloodhound/1/ui/login"
        response.close()
    asyncio.run(run())
