"""Exercise production route/auth function ASTs without application startup or disk DBs."""
import ast
import sqlite3
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from starlette.middleware.sessions import SessionMiddleware


@pytest.fixture
def harness():
    source = Path(__file__).resolve().parents[1] / "app" / "main.py"
    tree = ast.parse(source.read_text(encoding="utf-8-sig"))
    names = {"get_user", "resolve_company", "_bloodhound_gateway", "_bloodhound_config",
             "_require_bloodhound", "bloodhound_status", "bloodhound_proxy"}
    functions = [node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                 and node.name in names]
    assert len(functions) == len(names)
    sql = sqlite3.connect(":memory:", check_same_thread=False)
    sql.executescript("""
        CREATE TABLE company (id INTEGER PRIMARY KEY);
        INSERT INTO company VALUES (7), (8);
        CREATE TABLE user (id INTEGER PRIMARY KEY, role TEXT, company_id INTEGER);
        INSERT INTO user VALUES (1, 'company_admin', 7), (2, 'superadmin', NULL), (3, 'viewer', 7);
        CREATE TABLE authsession (id INTEGER PRIMARY KEY, user_id INTEGER, revoked INTEGER);
        INSERT INTO authsession VALUES (1, 1, 0), (2, 2, 0), (3, 3, 0), (4, 1, 1);
    """)
    sql.row_factory = sqlite3.Row
    class User: pass
    class Company: pass
    class AuthSession: pass
    class DB:
        def get(self, model, key):
            row = sql.execute("SELECT * FROM " + model.__name__.lower() + " WHERE id=?", (key,)).fetchone()
            if row is None:
                return None
            values = dict(row)
            if model is AuthSession:
                values["seen_at"] = datetime.utcnow()
            return SimpleNamespace(**values)
    db = DB()
    def get_db():
        yield db
    app = FastAPI()
    app.add_middleware(SessionMiddleware, secret_key="isolated-test-key")
    ns = dict(Any=Any, Request=Request, User=User, Company=Company, AuthSession=AuthSession,
              Session=DB, Depends=Depends, HTTPException=HTTPException, app=app,
              datetime=datetime, get_db=get_db)
    exec(compile(ast.Module(body=functions, type_ignores=[]), str(source), "exec"), ns)
    class Gateway:
        config = {"enabled": True, "version": "v-test", "password": "never-public", "ui_url": "http://private"}
        def __init__(self):
            self.calls = []
        def get_config(self, company_id):
            self.calls.append(("config", company_id))
            return self.config
        async def proxy_request(self, request, company_id, path):
            self.calls.append(("proxy", company_id, path, request.headers.get("authorization"),
                               request.method, await request.body(), request.url.query))
            return JSONResponse({"upstream": True})
    gateway = Gateway()
    ns["_bloodhound_gateway"] = lambda: gateway
    @app.post("/__test_session/{uid}/{sid}")
    def session(request: Request, uid: int, sid: int):
        request.session.update(uid=uid, sid=sid)
        return {}
    with TestClient(app) as client:
        yield client, gateway
    sql.close()


def login(client, uid=1, sid=1):
    assert client.post(f"/__test_session/{uid}/{sid}").status_code == 200


def test_status_is_safe_configuration_not_readiness(harness):
    client, gateway = harness
    login(client)
    response = client.get("/api/attack-paths/bloodhound?company_id=7")
    assert response.status_code == 200
    assert response.json() == {"enabled": True, "company_id": 7, "version": "v-test",
                               "ui_url": "/integrations/bloodhound/7/ui/"}
    assert gateway.calls == [("config", 7)]


@pytest.mark.parametrize("method", ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
def test_every_proxy_method_requires_auth_and_company_access(harness, method):
    client, gateway = harness
    url = "/integrations/bloodhound/8/api/v2/self"
    assert client.request(method, url).status_code == 401
    login(client)
    assert client.request(method, url).status_code == 403
    assert gateway.calls == []
    login(client, 2, 2)
    response = client.request(method, url + "?native=1", content=b"native-body",
                              headers={"Authorization": "Bearer native-bh"})
    assert response.status_code == 200
    assert gateway.calls[-1] == ("proxy", 8, "api/v2/self", "Bearer native-bh", method,
                                b"native-body", "native=1")


@pytest.mark.parametrize("config", [None, {}, {"enabled": False}, {"enabled": "false"}, {"enabled": 1}])
def test_disabled_and_missing_configuration_fail_closed(harness, config):
    client, gateway = harness
    login(client)
    gateway.config = config
    status = client.get("/api/attack-paths/bloodhound?company_id=7")
    assert status.status_code == 200
    assert status.json()["enabled"] is False
    assert status.json()["ui_url"] is None
    assert client.get("/integrations/bloodhound/7/").status_code == 404
    assert not any(call[0] == "proxy" for call in gateway.calls)


def test_status_auth_and_required_company(harness):
    client, gateway = harness
    assert client.get("/api/attack-paths/bloodhound?company_id=7").status_code == 401
    login(client)
    assert client.get("/api/attack-paths/bloodhound?company_id=8").status_code == 403
    assert client.get("/api/attack-paths/bloodhound").status_code == 422
    login(client, 3, 3)
    assert client.get("/api/attack-paths/bloodhound?company_id=7").status_code == 403
    login(client, 1, 4)
    assert client.get("/integrations/bloodhound/7/").status_code == 401
    assert gateway.calls == []


def test_superadmin_missing_company_and_native_unauthenticated_header(harness):
    client, gateway = harness
    assert client.get("/integrations/bloodhound/7/", headers={"Authorization": "Bearer native"}).status_code == 401
    login(client, 2, 2)
    assert client.get("/api/attack-paths/bloodhound?company_id=999").status_code == 404
    assert gateway.calls == []


def test_unavailable_gateway_is_disabled(harness):
    client, gateway = harness
    login(client)
    def unavailable(company_id):
        raise ImportError("gateway not installed")
    gateway.get_config = unavailable
    assert client.get("/api/attack-paths/bloodhound?company_id=7").json() == {
        "enabled": False, "company_id": 7, "version": None, "ui_url": None}
    assert client.get("/integrations/bloodhound/7/").status_code == 404
