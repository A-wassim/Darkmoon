import smtplib
from datetime import timedelta

from fastapi.testclient import TestClient

from app.db import now
from app.main import app
from app.models import CVE, Alert, AuditLog, CpeRange, Finding, Indicator, JobRun, NotificationLog, Setting, User
from app.security import get_setting, set_setting
from app.services import notify
from app.worker import is_due
from tests.conftest import PASSWORD


def test_every_endpoint_needs_login():
    c = TestClient(app, headers={"X-Requested-With": "cti"})
    open_paths = {"/api/login", "/api/logout", "/api/healthz"}

    def walk(routes):
        for r in routes:
            if getattr(r, "path", "").startswith("/api/") and getattr(r, "methods", None):
                yield r
            sub = getattr(r, "routes", None) or getattr(getattr(r, "original_router", None), "routes", None)
            yield from walk(sub or [])
    checked = 0
    for r in walk(app.routes):
        if r.path in open_paths:
            continue
        for m in r.methods - {"HEAD"}:
            path = r.path.replace("{id_}", "1").replace("{name}", "cve")
            assert c.request(m, path, json={}).status_code == 401, (m, path)
            checked += 1
    assert checked > 35


def test_csrf_header_required(make_user):
    make_user("a@example.com")
    r = TestClient(app).post("/api/login", json={"email": "a@example.com", "password": PASSWORD})
    assert r.status_code == 403 and "frame-ancestors 'none'" in r.headers["content-security-policy"]


def test_login_throttle_and_logout(make_user, client_for):
    user = make_user("a@example.com")
    c = client_for(user)
    token = c.cookies.get("cti_session")
    assert c.get("/api/me").status_code == 200
    c.post("/api/logout")
    assert TestClient(app, cookies={"cti_session": token}).get("/api/me").status_code == 401
    codes = [c.post("/api/login", json={"email": "a@example.com", "password": "x"}).status_code for _ in range(11)]
    assert codes == [401] * 10 + [429]


def test_users_are_isolated(db, make_user, client_for):
    a, b = make_user("a@example.com"), make_user("b@example.com")
    ca, cb = client_for(a), client_for(b)
    i = ca.post("/api/indicators", json={"type": "domain", "value": "https://WWW.Acme.com/x"}).json()
    assert i["value"] == "acme.com"
    p = ca.post("/api/products", json={"name": "nginx"}).json()
    f = Finding(indicator_id=i["id"], source="s", content_hash="h", confidence=1, severity="low")
    alert = Alert(user_id=a.id, type="finding", title="t")
    db.add_all([f, alert])
    db.commit()
    for method, path in [("GET", f"/api/findings/{f.id}"), ("PATCH", f"/api/findings/{f.id}"), ("DELETE", f"/api/indicators/{i['id']}"),
                         ("POST", f"/api/indicators/{i['id']}/run"), ("DELETE", f"/api/products/{p['id']}"), ("POST", f"/api/alerts/{alert.id}/read")]:
        assert cb.request(method, path, json={} if method == "PATCH" else None).status_code == 404, path
    assert cb.get("/api/findings").json()["total"] == 0 and ca.get("/api/findings").json()["total"] == 1
    assert cb.get("/api/users").status_code == 403 and cb.get("/api/settings").status_code == 403
    assert ca.post("/api/indicators", json={"type": "domain", "value": "acme.com"}).status_code == 409
    assert ca.post("/api/indicators", json={"type": "email", "value": "nope"}).status_code == 422


def test_product_vuln_flow(db, make_user, client_for):
    c = client_for(make_user("a@example.com"))
    db.add(CVE(id="CVE-2026-1", summary="Bad <b>bug</b>", cvss=9.1, severity="critical", published=now(), modified=now(), references=[]))
    db.flush()
    db.add(CpeRange(cve_id="CVE-2026-1", vendor="f5", product="nginx", version="*", update="*", end_excl="1.25"))
    db.commit()
    assert c.get("/api/cpe-suggest?q=ngi").json() == [{"vendor": "f5", "product": "nginx", "cves": 1}]
    p = c.post("/api/products", json={"vendor": "f5", "name": "nginx", "version": "1.24"}).json()
    v = c.get("/api/vulns?q=BUG&sort=epss").json()
    assert v["total"] == 1 and v["items"][0]["matched_on"] == "name: f5/nginx < 1.25"
    assert c.get("/api/dashboard").json()["open_cves"] == 1
    assert c.patch(f"/api/vulns/{v['items'][0]['link_id']}", json={"status": "fixed"}).status_code == 200
    assert c.get("/api/vulns").json()["total"] == 0 and c.get("/api/vulns?status=fixed").json()["total"] == 1
    assert c.get("/api/cves/cve-2026-1").json()["links"][0]["status"] == "fixed"
    c.put(f"/api/products/{p['id']}", json={"vendor": "f5", "name": "nginx", "version": "1.26"})
    assert c.delete(f"/api/products/{p['id']}").status_code == 200


def test_settings_encrypt_and_hide_secrets(db, make_user, client_for):
    c = client_for(make_user("a@example.com", "admin"))
    r = c.put("/api/settings", json={"smtp_password": "hunter22", "smtp_host": "mail"})
    assert r.json()["smtp_password"] is True and "hunter22" not in r.text
    assert "hunter22" not in db.get(Setting, "smtp_password").value and get_setting(db, "smtp_password") == "hunter22"
    c.put("/api/settings", json={"smtp_host": "mail2"})
    db.expire_all()
    assert get_setting(db, "smtp_password") == "hunter22"
    c.put("/api/settings", json={"smtp_password": ""})
    db.expire_all()
    assert get_setting(db, "smtp_password") == ""


def test_user_admin_and_erasure(db, make_user, client_for):
    admin = make_user("admin@example.com", "admin")
    c = client_for(admin)
    u = c.post("/api/users", json={"email": "New@Example.com"}).json()
    other = TestClient(app, headers={"X-Requested-With": "cti"})
    assert other.post("/api/login", json={"email": "new@example.com", "password": u["password"]}).status_code == 200
    other.post("/api/indicators", json={"type": "keyword", "value": "acme"})
    c.patch(f"/api/users/{u['id']}", json={"is_active": False})
    assert other.get("/api/me").status_code == 401
    assert c.delete(f"/api/users/{admin.id}").status_code == 409
    assert c.delete(f"/api/users/{u['id']}").status_code == 200
    assert db.query(Indicator).count() == 0 and db.query(User).count() == 1
    assert not [x for x in db.query(AuditLog) if "new@example.com" in x.actor + x.detail]


def test_email_digest_retry_and_give_up(db, make_user, monkeypatch):
    user = make_user("a@example.com")
    set_setting(db, "smtp_host", "mail")
    set_setting(db, "smtp_from", "cti@example.com")
    set_setting(db, "smtp_tls", "none")
    db.add_all([Alert(user_id=user.id, type="cve", title="<script>x\ny", message="m", link="#/a") for _ in range(2)])
    db.commit()
    sent = []

    class Fake:
        fail = True

        def __init__(self, *a, **k):
            if Fake.fail:
                raise smtplib.SMTPServerDisconnected("down")

        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

        def send_message(self, m):
            sent.append(m)
    monkeypatch.setattr(smtplib, "SMTP", Fake)
    assert notify.send_pending(db) == "0 emails sent, 1 failed"
    assert notify.send_pending(db) is None  # waits for the retry time
    Fake.fail = False
    for a in db.query(Alert):
        a.email_next = now()
    db.commit()
    assert notify.send_pending(db) == "1 emails sent, 0 failed"
    html = sent[0].get_payload()[1].get_content()
    assert sent[0]["Subject"] == "[CTI] 2 new alerts" and "<script>" not in html and "&lt;script&gt;" in html
    assert {a.email_status for a in db.query(Alert)} == {"sent"} and db.query(NotificationLog).count() == 2
    Fake.fail = True
    a = Alert(user_id=user.id, type="cve", title="t", email_attempts=5)
    db.add(a)
    db.commit()
    notify.send_pending(db)
    assert a.email_status == "failed"


def test_job_schedule():
    h, t = timedelta(hours=1), now()
    ok = JobRun(name="x", requested=False, finished_at=t, ok_at=t)
    assert is_due(None, h) and not is_due(ok, h)
    failed = JobRun(name="x", requested=False, finished_at=t - timedelta(minutes=31), ok_at=t - timedelta(minutes=50))
    assert is_due(failed, h)
    failed.finished_at = t
    assert not is_due(failed, h)
    ok.requested = True
    assert is_due(ok, h)
