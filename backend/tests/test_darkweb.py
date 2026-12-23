from datetime import timedelta

import httpx
import pytest

from app.db import now
from app.models import Alert, Finding, Indicator, IoC, RansomGroup, RansomVictim, WatchedPage
from app.security import set_setting
from app.services import darkweb, ransomware


@pytest.fixture
def ind(db, make_user):
    row = Indicator(user_id=make_user("a@example.com").id, type="domain", value="acme.com")
    db.add(row)
    db.commit()
    return row


@pytest.mark.parametrize("kind,value,text,hit", [
    ("domain", "acme.com", "see mail.ACME.com now", True), ("domain", "acme.com", "bob@acme.com.", True),
    ("domain", "acme.com", "notacme.com", False), ("domain", "acme.com", "acme.com.evil.org", False),
    ("domain", "acme.com", "acme.community", False), ("email", "bob@acme.com", "x bob@acme.com;", True),
    ("email", "bob@acme.com", "jimbob@acme.com", False), ("keyword", "acme corp", "ACME Corp, leaked", True),
    ("keyword", "acme", "acmeville", False), ("keyword", "a.c+", "abc", False)])
def test_pattern(kind, value, text, hit):
    assert bool(darkweb.pattern(kind, value).search(text)) is hit


def test_masking_keeps_only_the_indicator():
    out = darkweb.mask_pii("bob@acme.com jane.doe@acme.com 123-45-6789", "bob@acme.com")
    assert out == "bob@acme.com j***@acme.com [number hidden]"


@pytest.mark.parametrize("url", ["http://127.0.0.1/", "http://[::1]/", "http://169.254.169.254/x", "http://10.0.0.1/", "http://[::ffff:127.0.0.1]/",
                                 "file:///etc/passwd", "http://localhost:8000/", "https://u:p@example.com/", "http://0/"])
def test_private_addresses_refused(url):
    with pytest.raises(darkweb.FetchError):
        darkweb.check_url(url)


def test_page_scan_dedupes_and_false_positives_stay_quiet(db, ind):
    page = WatchedPage(name="Blog", url="https://blog.example/")
    text = "Header\nacme.com leaked 1200 files\nother line"
    assert darkweb.record(db, ind, darkweb.scan_page(ind, page, "T", text)) == 1
    db.query(Finding).one().status = "false_positive"
    assert darkweb.record(db, ind, darkweb.scan_page(ind, page, "T", text.replace("1200", "1300"))) == 0
    assert darkweb.record(db, ind, darkweb.scan_page(ind, page, "T", text + "\nnew: acme.com again")) == 1
    db.commit()
    assert db.query(Alert).count() == 2


def victim(**kw):
    return {"victim": "Acme", "group": "Akira", "domain": "www.acme.com", "country": "US", "activity": "Tech",
            "description": "Contact jane@acme.com<br>now", "attackdate": "2026-12-01T00:00:00+00:00",
            "discovered": "2026-12-02T00:00:00+00:00", "claim_url": "http://x.onion/1",
            "url": "https://www.ransomware.live/id/abc"} | kw


def test_victims_stored_once_and_matched(db, ind):
    assert ransomware.store_victims(db, [victim(), victim()]) == 1
    assert ransomware.store_victims(db, [victim(country="FR")]) == 0
    v = db.query(RansomVictim).one()
    assert (v.country, v.group_name, v.description) == ("FR", "akira", "Contact j***@acme.com\nnow")
    db.add(Indicator(user_id=ind.user_id, type="group", value="akira"))
    db.commit()
    assert darkweb.scan_index_for_all(db) == 2 and darkweb.scan_index_for_all(db) == 0
    f = db.query(Finding).filter_by(indicator_id=ind.id).one()
    assert (f.severity, f.confidence) == ("critical", 90)


def test_pro_field_names():
    v = ransomware.parse_victim({"post_title": "Acme", "group_name": "x", "website": "acme.com", "published": "2026-01-01 10:00:00.1",
                                 "permalink": "javascript:alert(1)"})
    assert v["domain"] == "acme.com" and v["attack_date"].year == 2026 and v["permalink"] == ""


def fake_api(monkeypatch, routes, seen=None):
    def handler(request):
        if seen is not None:
            seen.append(request)
        data = routes.get(request.url.path)
        return httpx.Response(404) if data is None else data if isinstance(data, httpx.Response) else httpx.Response(200, json=data)
    real = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: real(**{k: v for k, v in kw.items() if k != "proxy"}, transport=httpx.MockTransport(handler)))


def test_group_detail_pro(db, monkeypatch):
    set_setting(db, "ransomware_live_key", "k")
    g = RansomGroup(name="akira", altname="", description="")
    db.add(g)
    db.commit()
    seen = []
    fake_api(monkeypatch, {
        "/yara/akira": {"rules": [{"filename": "a.yar", "content": "rule a {}"}]}, "/groups/akira": {"description": "About<br>it"},
        "/ransomnotes/akira": {"ransomnotes": ["note1"]}, "/ransomnotes/akira/note1": {"content": "Write to x@evil.example"},
        "/iocs/akira": {"group": "akira", "iocs": {"md5": ["d41d8cd98f00b204e9800998ecf8427e"]}}}, seen)
    ransomware.refresh_group(db, g)
    assert all(r.headers["x-api-key"] == "k" for r in seen)
    assert g.description == "About\nit" and g.notes[0]["name"] == "note1" and g.yara[0]["filename"] == "a.yar"
    assert {(i.type, i.source) for i in db.query(IoC)} == {("email", "Ransom note"), ("md5", "Ransomware.live")}


def test_group_detail_free(db, monkeypatch):
    g = RansomGroup(name="akira", altname="", description="")
    db.add(g)
    db.commit()
    fake_api(monkeypatch, {"/v2/yara/akira": httpx.Response(200, text="rule a {}")})
    ransomware.refresh_group(db, g)
    assert g.yara == [{"filename": "akira.yar", "content": "rule a {}"}]


def test_run_due_reports_source_errors_and_reschedules(db, ind, monkeypatch):
    fake_api(monkeypatch, {"/api/v3/breaches": httpx.Response(503)})
    assert darkweb.run_due(db) == "1 indicators checked, 0 new findings"
    assert "503" in ind.last_error and ind.next_run > now() + timedelta(hours=23)
    assert darkweb.run_due(db) is None


def test_hibp_domain(db, ind, monkeypatch):
    breach = {"Name": "Acme", "Title": "Acme", "BreachDate": "2025-01-01", "Description": "<b>x</b>", "DataClasses": ["Passwords"], "IsVerified": True}
    fake_api(monkeypatch, {"/api/v3/breaches": [breach]})
    darkweb.run_due(db)
    f = db.query(Finding).one()
    assert (f.severity, f.confidence, f.snippet) == ("critical", 95, "Exposed: Passwords. x")


def test_purge_wipes_text_but_never_realerts(db, ind):
    ransomware.store_victims(db, [victim()])
    darkweb.scan_index_for_all(db)
    f = db.query(Finding).one()
    f.seen_at = now() - timedelta(days=100)
    f.locked = True
    db.commit()
    assert darkweb.purge(db).startswith("0")
    f.locked = False
    db.commit()
    assert darkweb.purge(db).startswith("1") and darkweb.purge(db).startswith("0")
    assert (f.status, f.title, f.snippet, f.url) == ("expired", "", "", "")
    assert darkweb.scan_index_for_all(db) == 0
