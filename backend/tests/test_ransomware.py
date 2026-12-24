from datetime import timedelta

import httpx
import pytest

from app.db import now
from app.models import CVE, CVEProduct, IoC, Product, RansomFile, RansomGroup, RansomVictim, Setting
from app.security import set_setting
from app.services import groups, ransomware
from tests.helpers import fake_api


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch):
    monkeypatch.setattr(groups, "_next_collect", 0.0)


def group(db, name="akira", **kw):
    g = RansomGroup(name=name, altname="", description="", **kw)
    db.add(g)
    db.commit()
    return g


def victims(db, n, days=1, **kw):
    for i in range(n):
        db.add(RansomVictim(**({"ext_key": f"{days}-{i}-{kw}", "victim": f"V{i}", "group_name": "akira", "country": "DE", "industry": "Tech",
                                "discovered": now() - timedelta(days=days)} | kw)))
    db.commit()


HASH = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
RULE = f'rule a {{ meta: \n hash1 = "{HASH}"\n malpedia_hash = "42d0574f4405bd7d2b154d321d345acb18834a41"\n strings: $a = "{HASH[::-1]}" }}'


def test_details_with_a_key(db, monkeypatch):
    set_setting(db, "ransomware_live_key", "k")
    g = group(db)
    db.add(IoC(group_name="akira", type="url", value="https://tox.chat/", source="Ransom note", confidence=60))
    db.commit()
    seen = []
    fake_api(monkeypatch, {
        "/yara/akira": {"rules": [{"filename": "a.yar", "content": RULE}]},
        "/groups/akira": {"description": "About<br>it CVE-2019-6693", "vulnerabilities": [{"CVE": "cve-2023-20269", "CVSS": 9}], "tools": [{"CredentialTheft": ["Mimikatz"], "Empty": []}],
                          "ttps": [{"tactic_name": "Access", "techniques": [{"technique_id": "T1", "technique_name": "Phish", "technique_details": "[Akira](https://x.example/G1) via CVE-2020-3259(Citation: CISA 2024)"}]}],
                          "locations": [{"slug": "http://x.onion", "type": "DLS", "available": True}]},
        "/ransomnotes/akira": {"ransomnotes": ["note1"]}, "/ransomnotes/akira/note1": {"content": "Write to x@evil.example"},
        "/iocs/akira": {"group": "akira", "iocs": {"md5": ["d41d8cd98f00b204e9800998ecf8427e"]}}}, seen)
    with ransomware.Api("k") as api:
        assert groups.fetch_group(db, g, api) == "1 YARA files, 1 notes, 3 IoCs"
    assert all(r.headers["x-api-key"] == "k" for r in seen) and g.description == "About\nit CVE-2019-6693" and g.detail_pro
    assert g.profile["cves"] == ["CVE-2023-20269", "CVE-2020-3259", "CVE-2019-6693"] and g.profile["tools"] == {"Credential Theft": ["Mimikatz"]}
    assert g.profile["sites"][0]["up"] and g.profile["tactics"][0]["techniques"][0]["details"] == "Akira via CVE-2020-3259"
    assert {(i.type, i.source, i.value) for i in db.query(IoC)} == {
        ("email", "Ransom note", "x@evil.example"), ("md5", "Ransomware.live", "d41d8cd98f00b204e9800998ecf8427e"), ("sha256", "YARA rule", HASH)}


def test_harmless_links_in_notes_are_no_iocs():
    text = """Get https://www.torproject.org/download/ or https://tox.chat/download.html, see https://x.com/ and https://getsession.org https://simplex.chat/downloads/
    then http://evil.example/pay https://t.me/evilgang https://nottorproject.org/a https://x.com.evil.example/ http://[bad"""
    assert {v for k, v in groups.iocs_from_text(text) if k == "url"} == {
        "http://evil.example/pay", "https://t.me/evilgang", "https://nottorproject.org/a", "https://x.com.evil.example/"}


def test_details_without_a_key_and_removed_files(db, monkeypatch):
    g = group(db)
    db.add(RansomFile(group_name="akira", kind="yara", name="old.yar", content="x"))
    db.commit()
    fake_api(monkeypatch, {"/v2/yara/akira": httpx.Response(200, text=RULE)})
    with ransomware.Api("") as api:
        groups.fetch_group(db, g, api)
    assert [f.name for f in db.query(RansomFile)] == ["akira.yar"] and not g.detail_pro


@pytest.mark.parametrize("d", [{}, {"locations": None, "tools": "x", "ttps": [None, {"techniques": "y"}], "vulnerabilities": 5}])
def test_odd_profiles_do_not_break(d):
    assert "cves" not in ransomware.parse_profile(d)


def test_collection_order_and_pace(db, monkeypatch):
    for name in ("quiet", "busy", "wanted"):
        group(db, name)
    victims(db, 3, group_name="busy")
    db.get(RansomGroup, "wanted").wanted_at = now()
    for y, m in ransomware._months(now())[:-1]:
        db.add(Setting(key=ransomware._month_key(y, m), value="x"))
    db.commit()
    y, m = ransomware._months(now())[-1]
    seen = []
    fake_api(monkeypatch, {f"/v2/victims/{y}/{m:02}": [{"victim": "Old", "group": "x", "discovered": f"{y}-{m:02}-01T00:00:00+00:00"}]}, seen)
    assert "1 victims, 0 older months to go; wanted: 0 YARA files" in groups.collect(db)
    assert groups.collect(db) is None  # the free service allows one request a minute
    for expected in ("busy", "quiet"):
        monkeypatch.setattr(groups, "_next_collect", 0.0)
        assert groups.collect(db).startswith(f"{expected}: ")
    monkeypatch.setattr(groups, "_next_collect", 0.0)
    assert groups.collect(db) is None and len(seen) == 4
    set_setting(db, "ransomware_live_key", "k")
    db.commit()
    assert groups.next_group(db, True) is not None  # a new key means everything is fetched again


@pytest.mark.parametrize("status,text", [(400, "0 YARA files"), (500, "failed with HTTP 500")])
def test_one_bad_group_does_not_block_the_rest(db, monkeypatch, status, text):
    group(db, "2027 dataleaks", wanted_at=now())
    group(db, "good")
    for y, m in ransomware._months(now()):
        db.add(Setting(key=ransomware._month_key(y, m), value="x"))
    db.commit()
    fake_api(monkeypatch, {"/v2/yara/2027 dataleaks": httpx.Response(status)})
    for expected in (f"2027 dataleaks: {text}", "good: "):
        monkeypatch.setattr(groups, "_next_collect", 0.0)
        assert groups.collect(db).startswith(expected)
    assert groups.next_group(db, False) is None


def test_failure_backs_off(db, monkeypatch):
    group(db)
    fake_api(monkeypatch, {f"/v2/victims/{y}/{m:02}": httpx.Response(429) for y, m in ransomware._months(now())})
    with pytest.raises(RuntimeError, match="rate limit"):
        groups.collect(db)
    assert groups.collect(db) is None


def test_long_break_reloads_months(db, monkeypatch):
    months = ransomware._months(now())
    for y, m in months:
        db.add(Setting(key=ransomware._month_key(y, m), value="x"))
    db.add(Setting(key="ransom_last_ok", value=now().isoformat()))
    db.commit()
    fake_api(monkeypatch, {"/v2/recentvictims": [], "/v2/groups": []})
    ransomware.run(db)
    assert ransomware.missing_months(db) == []
    y, m = months[1]
    db.get(Setting, "ransom_last_ok").value = now().replace(year=y, month=m, day=1).isoformat()
    db.commit()
    ransomware.run(db)
    assert ransomware.missing_months(db) == months[:2]


def test_terms_of_use(db, make_user, client_for, monkeypatch):
    """Not more than every 30 minutes, and never because a visitor clicked something."""
    set_setting(db, "ransomware_live_key", "k")
    group(db)
    seen = []
    c = client_for(make_user("a@example.com", "admin"))
    fake_api(monkeypatch, {"/victims/": [], "/groups": []}, seen)
    assert "0 new victims" in ransomware.run(db)
    used = len(seen)
    assert used and "Already up to date" in ransomware.run(db)
    for path in ("groups/akira", "groups", "victims?q=x", "files", "iocs?q=x", "dashboard"):
        assert c.get(f"/api/ransom/{path}").status_code == 200
    assert c.post("/api/ransom/groups/akira/refresh").json()["outdated"]
    assert c.post("/api/jobs/ransomware/run").status_code == 200
    assert len(seen) == used
    db.get(Setting, "ransom_last_ok").value = (now() - timedelta(minutes=31)).isoformat()
    db.commit()
    ransomware.run(db)
    assert len(seen) > used


def test_activity_figures(db):
    victims(db, 3)
    victims(db, 1, country="", industry="")
    victims(db, 2, days=40, group_name="play", country="US")
    a = groups.activity(db, 30)
    assert (a["total"], a["before"], a["loading"], a["active_groups"]) == (4, None, True, 1)
    assert a["countries"] == {"items": [{"name": "DE", "count": 3}], "unknown": 1} and sum(x["count"] for x in a["series"]) == 4 and len(a["series"]) == 30
    for y, m in ransomware._months(now()):
        db.add(Setting(key=ransomware._month_key(y, m), value="x"))
    db.commit()
    assert groups.activity(db, 30)["before"] == 2 and not groups.activity(db, 30)["loading"]
    year = groups.activity(db, 365)
    assert year["total"] == 6 and year["before"] is None and sum(x["count"] for x in year["series"]) == 6 and year["step"] == 7
    assert groups.activity(db, 90, "play")["total"] == 2


def test_library_api(db, make_user, client_for):
    user = make_user("a@example.com")
    c, other = client_for(user), client_for(make_user("b@example.com"))
    group(db, profile={"cves": ["CVE-2023-20269", "CVE-1999-0001"]}, detail_at=now())
    db.add_all([RansomFile(group_name="akira", kind="yara", name="a b.yar", content="rule <x>"), RansomFile(group_name="akira", kind="note", name="n", content="pay"),
                IoC(group_name="akira", type="email", value="=cmd()", source="Ransom note", confidence=60),
                CVE(id="CVE-2023-20269", summary="s", published=now(), modified=now(), references=[]), Product(id=1, user_id=user.id, vendor="cisco", name="asa")])
    db.flush()
    db.add(CVEProduct(cve_id="CVE-2023-20269", product_id=1, matched_on="m"))
    db.commit()
    rows = c.get("/api/ransom/files?kind=yara&q=RULE").json()
    assert rows["total"] == 1 and "content" not in rows["items"][0] and rows["pro"] is False
    r = c.get(f"/api/ransom/files/{rows['items'][0]['id']}/download")
    assert r.text == "rule <x>" and r.headers["content-disposition"] == 'attachment; filename="akira-a_b.yar"' and r.headers["content-type"].startswith("text/plain")
    g = c.get("/api/ransom/groups/akira").json()
    assert g["cves"] == [{"id": "CVE-2023-20269", "stored": True, "products": ["cisco asa"]}, {"id": "CVE-1999-0001", "stored": False, "products": []}]
    assert other.get("/api/ransom/groups/akira").json()["cves"][0]["products"] == []
    assert not g["outdated"] and len(g["notes"]) == 1
    assert c.get("/api/cves/CVE-2023-20269").json()["groups"] == ["akira"]
    assert "'=cmd()" in c.get("/api/ransom/iocs.csv?type=email").text
    assert c.get("/api/ransom/iocs").json()["types"] == ["email"]
    assert c.get("/api/ransom/groups?files=note&sort=name").json()["total"] == 1
    assert [c.get(f"/api/ransom/dashboard?days={d}&group=akira").json()["days"] for d in (30, 90, 365)] == [30, 90, 365]
    assert c.get("/api/ransom/dashboard?days=31").status_code == 422
    db.get(RansomGroup, "akira").detail_at = None
    db.commit()
    assert c.post("/api/ransom/groups/akira/refresh").json()["outdated"]
    db.expire_all()
    assert db.get(RansomGroup, "akira").wanted_at is not None


def test_notes_with_nul_characters(db, monkeypatch):
    """Some real notes are UTF-16 read as UTF-8. PostgreSQL refuses the NUL characters in them."""
    set_setting(db, "ransomware_live_key", "k")
    group(db)
    for y, m in ransomware._months(now()):
        db.add(Setting(key=ransomware._month_key(y, m), value="x"))
    db.commit()
    note = "\0".join("Write to x@evil.example now")
    fake_api(monkeypatch, {"/yara/akira": httpx.Response(200, text="rule\0 a"), "/ransomnotes/akira": ["n"], "/ransomnotes/akira/n": {"content": note}})
    assert "1 YARA files, 1 notes, 1 IoCs" in groups.collect(db)
    assert {f.content for f in db.query(RansomFile)} == {"rule a", "Write to x@evil.example now"}


def test_unexpected_answer_skips_only_that_group(db, monkeypatch):
    group(db, "odd", wanted_at=now())
    group(db, "good")
    for y, m in ransomware._months(now()):
        db.add(Setting(key=ransomware._month_key(y, m), value="x"))
    db.commit()
    fake_api(monkeypatch, {"/v2/yara/odd": httpx.Response(200, text="<html>", headers={"content-type": "text/html"})})
    assert "odd: failed (JSONDecodeError), next try tomorrow" in groups.collect(db)
    monkeypatch.setattr(groups, "_next_collect", 0.0)
    assert groups.collect(db).startswith("good: ")
