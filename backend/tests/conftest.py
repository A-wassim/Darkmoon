import os
import tempfile

os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="cti-test-")
# TEST_DATABASE_URL must point at a throwaway database: every table is dropped before each test.
os.environ["DATABASE_URL"] = os.environ.get("TEST_DATABASE_URL") or f"sqlite:///{os.environ['DATA_DIR']}/test.db"

import httpx
import pytest
from fastapi.testclient import TestClient

from app import security
from app.db import Base, SessionLocal, engine
from app.main import app
from app.models import User

PASSWORD = "correct horse battery"
_HASH = security.hash_password(PASSWORD)


@pytest.fixture(autouse=True)
def db():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    security._attempts.clear()
    with SessionLocal() as session:
        yield session


@pytest.fixture
def make_user(db):
    def make(email, role="analyst"):
        user = User(email=email, role=role, password_hash=_HASH)
        db.add(user)
        db.commit()
        return user
    return make


@pytest.fixture
def client_for():
    def make(user):
        c = TestClient(app, headers={"X-Requested-With": "cti"})
        assert c.post("/api/login", json={"email": user.email, "password": PASSWORD}).status_code == 200
        return c
    return make


def fake_api(monkeypatch, routes, seen=None):
    def handler(request):
        if seen is not None:
            seen.append(request)
        data = routes.get(request.url.path)
        return httpx.Response(404) if data is None else data if isinstance(data, httpx.Response) else httpx.Response(200, json=data)
    real = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: real(**{k: v for k, v in kw.items() if k != "proxy"}, transport=httpx.MockTransport(handler)))
