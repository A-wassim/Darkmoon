import smtplib
import socket
import ssl
from datetime import timedelta

import pytest

from app.db import now
from app.models import Alert, Indicator, NotificationLog, RansomVictim, User, VictimNotice, VictimRule
from app.security import set_setting
from app.services import darkweb, notify, ransomware
from app.services.alerts import Item, raise_alerts


def items(*severities):
    return [Item(f"{s}-{n}", "m", s, "#/x") for n, s in enumerate(severities)]


def got(db):
    return [(a.title.split("-")[0], a.in_app, a.email_status == "pending") for a in db.query(Alert).order_by(Alert.id)]


@pytest.mark.parametrize("prefs,expected", [
    ({}, [("low", True, True), ("high", True, True), ("critical", True, True)]),
    ({"app": "low", "email": "critical"}, [("low", True, False), ("high", True, False), ("critical", True, True)]),
    ({"app": "critical", "email": "high"}, [("high", False, True), ("critical", True, True)]),
    ({"app": "off", "email": "off"}, [])])
def test_choices_per_channel(db, make_user, prefs, expected):
    user = make_user("a@example.com")
    user.alert_prefs = {"cve": prefs}
    raise_alerts(db, user.id, "cve", items("low", "high", "critical"), "s", "#/s")
    db.commit()
    assert got(db) == expected


def test_summaries_count_only_what_each_channel_wants(db, make_user):
    user = make_user("a@example.com")
    user.alert_prefs = {"cve": {"app": "low", "email": "critical"}}
    raise_alerts(db, user.id, "cve", items(*["low"] * 12, "critical", "critical"), "CVE updates", "#/s")
    db.commit()
    assert got(db) == [("14 CVE updates", True, False), ("critical", False, True), ("critical", False, True)]


def test_reminders_ignore_limits_and_emails_can_be_off(db, make_user):
    user = make_user("a@example.com")
    user.alert_prefs, user.email_alerts = {"cve": {"app": "off", "email": "low"}}, False
    raise_alerts(db, user.id, "cve", items("low"), "", "", always=True)
    db.commit()
    assert got(db) == [("low", True, False)]


def victim(n, country="DE", industry="Healthcare", group="akira", **kw):
    return RansomVictim(ext_key=f"k{n}", victim=f"V{n}", group_name=group, country=country, industry=industry, discovered=now(), **kw)


def test_victim_rules(db, make_user):
    uid = make_user("a@example.com").id
    old = victim(0)
    db.add(old)
    db.flush()
    db.add_all([VictimRule(user_id=uid, country="DE", industry="Healthcare", after_id=old.id),
                VictimRule(user_id=uid, group_name="akira", country="DE", after_id=old.id)])
    late = victim(3, country="")
    db.add_all([victim(1), victim(2, country="US"), late])
    db.commit()
    assert ransomware.notify_rules(db) == 1  # not the old one, not US, and V1 only once for two rules
    assert ransomware.notify_rules(db) == 0
    late.country = "DE"
    db.commit()
    assert ransomware.notify_rules(db) == 1
    a = db.query(Alert).order_by(Alert.id.desc()).first()
    assert (a.type, a.title, a.link) == ("victim", "New ransomware victim: V3", f"#/victims/{late.id}")


def test_no_second_alert_for_a_victim_an_indicator_found(db, make_user):
    uid = make_user("a@example.com").id
    db.add_all([Indicator(user_id=uid, type="group", value="akira"), VictimRule(user_id=uid, country="DE"), victim(1)])
    db.commit()
    assert darkweb.scan_index_for_all(db) == 1 and ransomware.notify_rules(db) == 0
    assert db.query(Alert).count() == 1 and db.query(VictimNotice).count() == 1


def test_unknown_industry_is_empty():
    assert ransomware.parse_victim({"victim": "a", "group": "b", "activity": "Not Found"})["industry"] == ""


def test_alerts_wait_until_email_is_set_up(db, make_user, client_for, monkeypatch):
    admin = make_user("a@example.com", "admin")
    c = client_for(admin)
    raise_alerts(db, admin.id, "cve", items("high"), "", "")
    db.add(Alert(user_id=admin.id, type="cve", title="stale", created_at=now() - timedelta(days=8)))
    db.add(Alert(user_id=admin.id, type="cve", title="gave up", email_status="failed", email_attempts=6))
    db.commit()
    assert notify.send_pending(db) is None
    s = c.get("/api/alerts/unread").json()
    assert (s["email_ready"], s["email_waiting"], s["count"]) == (False, 1, 3)
    sent = []
    monkeypatch.setattr(notify, "send_mail", lambda db, to, subject, *a: sent.append((to, subject)))
    c.put("/api/settings", json={"smtp_host": "mail", "smtp_from": "x@example.com"})
    db.expire_all()
    notify.send_pending(db)
    assert sent == [("a@example.com", "[CTI] 2 new alerts")]
    assert c.get("/api/alerts/unread").json()["email_waiting"] == 0


def test_email_problem_is_shown(db, make_user, client_for):
    user = make_user("a@example.com")
    set_setting(db, "smtp_host", "mail")
    set_setting(db, "smtp_from", "x@example.com")
    db.add(NotificationLog(user_id=user.id, recipient="a", alerts=1, status="failed", error="refused"))
    db.commit()
    c = client_for(user)
    assert c.get("/api/alerts/unread").json()["email_error"] == "refused"
    db.add(NotificationLog(user_id=user.id, recipient="a", alerts=1, status="sent"))
    db.commit()
    assert c.get("/api/alerts/unread").json()["email_error"] == ""


@pytest.mark.parametrize("error,words", [
    (smtplib.SMTPAuthenticationError(535, b"no"), "app password"), (socket.gaierror(-2, "x"), "server name"),
    (ConnectionRefusedError(), "did not answer"), (ssl.SSLError("WRONG_VERSION_NUMBER"), "does not fit this port"), (ValueError("odd"), "ValueError: odd")])
def test_errors_in_plain_words(error, words):
    assert words in notify.explain(error)


def test_alert_api(db, make_user, client_for):
    user = make_user("a@example.com")
    c = client_for(user)
    db.add_all([Alert(user_id=user.id, type="cve", title="Nginx hole", severity="high"), Alert(user_id=user.id, type="victim", title="V"),
                Alert(user_id=user.id, type="cve", title="email only", in_app=False)])
    db.commit()
    assert c.get("/api/alerts").json()["total"] == 2
    row = c.get("/api/alerts?type=cve&severity=high&q=NGINX").json()["items"][0]
    for flag, left in ((True, 1), (False, 2)):
        c.patch(f"/api/alerts/{row['id']}", json={"is_read": flag})
        assert c.get("/api/alerts/unread").json()["count"] == left
    me = c.put("/api/me", json={"notify_email": "", "email_alerts": True, "alert_prefs": {"cve": {"email": "critical"}}}).json()
    assert me["alert_prefs"]["cve"] == {"app": "low", "email": "critical"} and me["alert_prefs"]["finding"]["email"] == "low"
    assert c.put("/api/me", json={"notify_email": "", "email_alerts": True, "alert_prefs": {"cve": {"email": "loud"}}}).status_code == 422
    assert db.get(User, user.id) is not None


def test_rule_api(db, make_user, client_for):
    c, other = client_for(make_user("a@example.com")), client_for(make_user("b@example.com"))
    db.add(victim(1))
    db.commit()
    assert c.get("/api/ransom/filters").json() == {"countries": ["DE"], "industries": ["Healthcare"]}
    assert c.post("/api/ransom/rules", json={}).status_code == 422
    rule = c.post("/api/ransom/rules", json={"country": "de"}).json()
    assert rule["country"] == "DE" and c.post("/api/ransom/rules", json={"country": "DE"}).status_code == 409
    assert db.query(VictimRule).one().after_id > 0
    assert other.get("/api/ransom/rules").json() == [] and other.delete(f"/api/ransom/rules/{rule['id']}").status_code == 404
    assert c.delete(f"/api/ransom/rules/{rule['id']}").status_code == 200


def test_password_never_sent_unencrypted(make_user, client_for):
    c = client_for(make_user("a@example.com", "admin"))
    body = {"smtp_host": "mail.example.com", "smtp_tls": "none", "smtp_user": "me"}
    assert c.put("/api/settings", json=body).status_code == 422
    assert c.put("/api/settings", json=body | {"smtp_host": "localhost"}).status_code == 200


@pytest.mark.parametrize("problem,words", [(smtplib.SMTPServerDisconnected("Connection unexpectedly closed"), "refused the username or password"),
                                           (UnicodeEncodeError("ascii", "s3cret\xa0", 6, 7, "x"), "special character")])
def test_login_problems_are_named_as_such(db, monkeypatch, problem, words):
    class Fake:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

        def starttls(self, context):
            pass

        def login(self, *a):
            raise problem
    monkeypatch.setattr(smtplib, "SMTP", Fake)
    for k, v in {"host": "smtp.gmail.com", "from": "x@gmail.com", "user": "x@gmail.com", "password": "s3cret\xa0"}.items():
        set_setting(db, f"smtp_{k}", v)
    db.commit()
    with pytest.raises(Exception) as e:
        notify.send_mail(db, "a@example.com", "s", "t", "h")
    assert words in notify.explain(e.value) and "s3cret" not in notify.explain(e.value)


def test_gmail_needs_the_full_address(make_user, client_for):
    c = client_for(make_user("a@example.com", "admin"))
    body = {"smtp_host": "smtp.gmail.com", "smtp_user": "Chat"}
    assert "full email address" in c.put("/api/settings", json=body).json()["detail"]
    assert c.put("/api/settings", json=body | {"smtp_user": "x@gmail.com"}).status_code == 200
