import gzip
import io
import json

import httpx
import pytest

from app.db import now
from app.models import CVE, Alert, CpeRange, CVEDecision, CVEProduct, Product, Setting
from app.services import cve, matching
from app.services.versions import Version, affects, parse_user_version


def nvd(id_="CVE-2026-0001", score=7.5, sev="HIGH", modified="2026-01-02T00:00:00.000", matches=(), affected=(), status="Analyzed"):
    return {"cve": {
        "id": id_, "published": "2026-01-01T00:00:00.000", "lastModified": modified, "vulnStatus": status,
        "descriptions": [{"lang": "es", "value": "hola"}, {"lang": "en", "value": "A flaw."}],
        "metrics": {"cvssMetricV31": [
            {"type": "Secondary", "cvssData": {"baseScore": 1.0, "baseSeverity": "LOW", "vectorString": "x"}},
            {"type": "Primary", "cvssData": {"baseScore": score, "baseSeverity": sev, "vectorString": "CVSS:3.1/AV:N"}}]},
        "configurations": [{"nodes": [{"cpeMatch": list(matches)}]}] if matches else [],
        "affected": [{"affectedData": list(affected)}], "references": [{"url": "https://a"}, {"url": "https://a"}]}}


def cpe(product="nginx", vendor="f5", version="*", vulnerable=True, **bounds):
    return {"vulnerable": vulnerable, "criteria": f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*", **bounds}


def load(db, *items):
    return cve.load_feed(db, io.BytesIO(json.dumps({"vulnerabilities": items}).encode()))


@pytest.mark.parametrize("a,b", [
    ("1.2.3", "1.10"), ("1.0rc1", "1.0"), ("1.0-beta2", "1.0-rc1"), ("1.0.1", "1.0.1f"), ("1.0.1e", "1.0.1f"),
    ("9", "10"), ("v1.2", "1.3"), ("8.0.0", "8.0.1"), ("7.4p1", "7.4p2")])
def test_version_order(a, b):
    assert Version(a) < Version(b) and not Version(b) < Version(a)


def test_version_equal():
    assert Version("1.0") == Version("1.0.0") and Version("v2.1") == Version("2.1")


@pytest.mark.parametrize("user,row,expected", [
    ("1.5", {"start_incl": "1.0", "end_excl": "2.0"}, True), ("2.0", {"start_incl": "1.0", "end_excl": "2.0"}, False),
    ("2.0", {"end_incl": "2.0"}, True), ("1.0", {"start_excl": "1.0"}, False), ("0.5 - 1.2", {"start_incl": "1.0"}, True),
    ("0.5 - 0.9", {"start_incl": "1.0"}, False), ("1.0", {"version": "1.0"}, True), ("1.1", {"version": "1.0"}, False),
    ("1.0", {"version": "1.0", "update": "rc1"}, False), ("1.0rc1", {"version": "1.0", "update": "rc1"}, True),
    ("2012", {"version": "2012", "update": "r2"}, True), ("", {"version": "1.0"}, True)])
def test_affects(user, row, expected):
    r = CpeRange(**({"version": "*", "update": "*"} | row))
    assert affects(parse_user_version(user), r) is expected


def test_parse_prefers_primary_score_and_skips_safe_cpes():
    row, ranges = cve.parse_cve(nvd(matches=[cpe(), cpe(), cpe("linux_kernel", "linux", vulnerable=False)]))
    assert (row["cvss"], row["severity"], row["summary"], row["references"]) == (7.5, "high", "A flaw.", ["https://a"])
    assert [r["product"] for r in ranges] == ["nginx"]


def test_parse_escaped_cpe():
    assert cve.split_cpe(r"cpe:2.3:a:microsoft:visual_c\+\+:14\:1:*:*:*:*:*:*:*")["product"] == "visual_c++"
    assert cve.split_cpe("nonsense") is None


def test_affected_fallback_when_nvd_has_no_cpes():
    _, r = cve.parse_cve(nvd(affected=[
        {"vendor": "Acme", "product": "Big App", "versions": [
            {"version": "1.0", "lessThan": "1.4", "status": "affected"}, {"version": "1.4", "status": "unaffected"},
            {"version": ">= 2.0, < 2.3", "status": "affected"}]},
        {"vendor": "n/a", "product": "n/a", "versions": [{"version": "n/a", "status": "affected"}]}]))
    assert [(x["vendor"], x["product"], x["start_incl"], x["end_excl"]) for x in r] == [
        ("acme", "big_app", "1.0", "1.4"), ("acme", "big_app", "2.0", "2.3")]


def test_match_alert_update_and_status(db, make_user):
    user = make_user("a@example.com")
    hit = cpe(versionStartIncluding="1.0", versionEndExcluding="1.25")
    assert load(db, nvd(matches=[hit]), nvd("CVE-2026-0002", matches=[cpe(vendor="other_corp")])) == 2
    p = Product(user_id=user.id, vendor="F5", name="Nginx", version="1.24.0")
    db.add(p)
    db.commit()
    assert matching.sync_product(db, p) == 1
    db.commit()
    assert db.query(Alert).one().title == "CVE-2026-0001 affects F5 Nginx 1.24.0" and db.query(CVEProduct).one().confidence == "confirmed"
    # Same data again: nothing stored, nothing alerted.
    assert load(db, nvd(matches=[hit])) == 0
    matching.sync_product(db, p)
    db.commit()
    assert db.query(Alert).count() == 1
    # Severity change alerts once.
    load(db, nvd(score=9.8, sev="CRITICAL", modified="2026-02-01T00:00:00.000", matches=[hit]))
    for _ in range(2):
        matching.sync_product(db, p)
        db.commit()
    assert "severity high → critical" in db.query(Alert).order_by(Alert.id.desc()).first().title
    assert db.query(Alert).count() == 2
    # KEV alerts, unless the CVE was closed for this product.
    link = db.query(CVEProduct).one()
    link.status = "fixed"
    cve.apply_kev(db, {"CVE-2026-0001"})
    matching.sync_product(db, p)
    db.commit()
    assert db.query(Alert).count() == 2
    link.status = "open"
    matching.sync_product(db, p)
    db.commit()
    assert "known exploited" in db.query(Alert).order_by(Alert.id.desc()).first().title
    # Record no longer lists the product: open link goes away.
    load(db, nvd(modified="2026-03-01T00:00:00.000", matches=[cpe("other")]))
    matching.sync_product(db, p)
    db.commit()
    assert db.query(CVEProduct).count() == 0


def test_name_variants(db, make_user):
    load(db, nvd(matches=[cpe("word", "microsoft", "2016")]))
    uid = make_user("a@example.com").id
    for vendor, name, version, n in [("Microsoft", "Word 2016", "", 1), ("Microsoft Corporation", "Microsoft Word", "2016", 1),
                                     ("Microsoft", "Word 2019", "", 0), ("Microsoft", "Wordpad", "", 0), ("", "word", "", 1)]:
        assert len(matching.match_product(db, Product(user_id=uid, vendor=vendor, name=name, version=version, cpe="", purl="", platform=""))) == n, name
    by_cpe = Product(vendor="", name="x", version="", platform="", purl="", cpe="cpe:2.3:a:microsoft:word:2016:*:*:*:*:*:*:*")
    assert len(matching.match_product(db, by_cpe)) == 1


def test_many_matches_become_one_alert(db, make_user):
    load(db, *[nvd(f"CVE-2026-{i:04}", matches=[cpe()]) for i in range(1, 31)])
    p = Product(user_id=make_user("a@example.com").id, vendor="", name="nginx", version="1")
    db.add(p)
    db.commit()
    assert matching.sync_product(db, p) == 30
    db.commit()
    assert db.query(Alert).one().title.startswith("30 CVE updates")


def test_rejected_removed_and_epss(db):
    load(db, nvd(matches=[cpe()]), nvd("CVE-2026-0002"))
    load(db, nvd(status="Rejected"))
    assert [c.id for c in db.query(CVE)] == ["CVE-2026-0002"] and db.query(CpeRange).count() == 0
    text = io.StringIO("#model\ncve,epss,percentile\nCVE-2026-0002,0.5,0.9\nCVE-1999-0001,0.1,0.1\n")
    assert cve.apply_epss(db, text) == 1
    db.expire_all()
    assert db.get(CVE, "CVE-2026-0002").epss == 0.5


# --- confirmed or possible ---
def nvd_on(platforms, id_="CVE-2026-0001", **bounds):
    item = nvd(id_, matches=[cpe("chrome", "google", **(bounds or {"versionEndExcluding": "130"}))])
    conf = item["cve"]["configurations"][0]
    conf["operator"] = "AND"
    conf["nodes"].append({"cpeMatch": [{"vulnerable": False, "criteria": f"cpe:2.3:{x}:-:*:*:*:*:*:*:*"} for x in platforms]})
    return item


ALL_DESKTOP = ["o:apple:macos", "o:linux:linux_kernel", "o:microsoft:windows"]


@pytest.mark.parametrize("platforms,mine,expected", [
    (["o:google:android"], "windows", None), (["o:google:android"], "android", ""), (["o:google:android"], "", "Android"),
    (ALL_DESKTOP, "", ""), (ALL_DESKTOP, "android", None), (["o:microsoft:windows_10"], "windows", ""),
    (["h:cisco:router"], "", ""), (["a:acme:plugin"], "windows", "acme/plugin")])
def test_platform_limits(db, platforms, mine, expected):
    load(db, nvd_on(platforms))
    found = matching.match_product(db, Product(vendor="Google", name="Chrome", version="120", cpe="", purl="", platform=mine))
    if expected is None:
        assert found == {}
    else:
        doubt = found["CVE-2026-0001"].doubt
        assert (expected in doubt) if expected else doubt == ""


@pytest.mark.parametrize("vendor,version,bounds,doubt", [
    ("F5", "1.24", {"versionEndExcluding": "1.25"}, ""), ("F5 Inc", "1.24", {"versionEndExcluding": "1.25"}, ""),
    ("", "1.24", {"versionEndExcluding": "1.25"}, "vendor"), ("F5 Networks", "1.24", {"versionEndExcluding": "1.25"}, "vendor"),
    ("F5", "", {"versionEndExcluding": "1.25"}, "version is not set"), ("F5", "1.24", {}, "does not say which versions"),
    ("F5", "1.20 - 1.30", {"versionEndExcluding": "1.25"}, "part of your version range")])
def test_confidence(db, vendor, version, bounds, doubt):
    load(db, nvd(matches=[cpe(**bounds)]))
    m = matching.match_product(db, Product(vendor=vendor, name="nginx", version=version, cpe="", purl="", platform=""))["CVE-2026-0001"]
    assert (doubt in m.doubt) if doubt else m.doubt == ""


def test_certain_entry_wins(db):
    load(db, nvd(matches=[cpe(), cpe(versionEndExcluding="1.25"), cpe()]))
    m = matching.match_product(db, Product(vendor="f5", name="nginx", version="1.24", cpe="", purl="", platform=""))
    assert m["CVE-2026-0001"].doubt == "" and m["CVE-2026-0001"].why == "f5 nginx, versions before 1.25"


def test_source_commits_are_not_versions():
    _, r = cve.parse_cve(nvd(affected=[{"vendor": "Linux", "product": "Linux", "versions": [
        {"version": "1da177e4c3f41524e886b7f1b8a0c1fc7321cac2", "lessThan": "9f1b2c3d4e5f60718293a4b5c6d7e8f901234567", "status": "affected", "versionType": "git"},
        {"version": "0", "lessThan": "4.0.4", "status": "affected", "versionType": "git"}]}]))
    assert [x["end_excl"] for x in r] == ["4.0.4"]


def product(db, make_user, **kw):
    p = Product(**({"user_id": make_user("a@example.com").id, "vendor": "f5", "name": "nginx", "version": "1.24"} | kw))
    db.add(p)
    db.commit()
    return p


def sync(db, p, changed=""):
    n = matching.sync_product(db, p, changed)
    db.commit()
    return n


def test_analyst_decisions_survive_new_data(db, make_user):
    load(db, nvd(matches=[cpe()]), nvd("CVE-2026-0002", matches=[cpe()]))
    p = product(db, make_user)
    sync(db, p)
    a, b = db.query(CVEProduct).order_by(CVEProduct.cve_id)
    assert a.confidence == "possible"
    a.confidence, a.doubt, a.reviewed = "confirmed", "", True
    matching.decide(db, b, "rejected", "me")
    sync(db, p)
    assert (a.confidence, a.doubt, b.status) == ("confirmed", "", "rejected")


def test_upgrade_marks_fixed_and_downgrade_reopens(db, make_user):
    load(db, nvd(matches=[cpe(versionEndExcluding="1.25")]), nvd("CVE-2026-0002", matches=[cpe(versionEndExcluding="1.30")]))
    p = product(db, make_user)
    sync(db, p)
    a, b = db.query(CVEProduct).order_by(CVEProduct.cve_id)
    matching.decide(db, b, "rejected", "me")
    p.version = "1.26"
    sync(db, p, "version")
    assert (a.status, a.current, b.status) == ("fixed", False, "open")
    assert [d.action for d in db.query(CVEDecision).order_by(CVEDecision.id)] == ["rejected", "fixed", "reopened"]
    p.version = "1.24"
    sync(db, p, "version")
    assert (a.status, a.current) == ("open", True)


def test_fixed_cve_reopens_with_alert_when_nvd_widens_it(db, make_user):
    load(db, nvd(matches=[cpe(versionEndExcluding="1.25")]))
    p = product(db, make_user)
    sync(db, p)
    p.version = "1.26"
    sync(db, p, "version")
    before = db.query(Alert).count()
    load(db, nvd(modified="2026-02-02T00:00:00.000", matches=[cpe(versionEndExcluding="1.27")]))
    sync(db, p)
    sync(db, p)
    assert db.query(CVEProduct).one().status == "open" and db.query(Alert).count() == before + 1


def test_accepted_risk_warns_when_exploited_and_expires(db, make_user):
    load(db, nvd(matches=[cpe(versionEndExcluding="1.25")]))
    p = product(db, make_user)
    sync(db, p)
    link = db.query(CVEProduct).one()
    matching.decide(db, link, "accepted", "me", "behind a firewall")
    link.review_by = now()
    cve.apply_kev(db, {"CVE-2026-0001"})
    db.expire_all()
    sync(db, p)
    assert "You accepted this risk earlier" in db.query(Alert).order_by(Alert.id.desc()).first().title and link.status == "accepted"
    assert matching.reopen_expired(db) == 1 and matching.reopen_expired(db) == 0
    assert link.status == "open" and link.review_by is None
    assert db.query(Alert).order_by(Alert.id.desc()).first().message == "You accepted it because: behind a firewall"


def test_priority_order(db, make_user):
    load(db, nvd("CVE-2026-0001", 9.8, "CRITICAL", matches=[cpe(versionEndExcluding="2")]),
         nvd("CVE-2026-0002", 7.0, "HIGH", matches=[cpe(versionEndExcluding="2")]), nvd("CVE-2026-0003", 9.8, "CRITICAL", matches=[cpe()]))
    cve.apply_kev(db, {"CVE-2026-0002"})
    sync(db, product(db, make_user))
    rows = db.query(CVEProduct.cve_id, matching.priority()).join(CVE).join(Product).order_by(matching.priority().desc()).all()
    assert [(a, round(b, 1)) for a, b in rows] == [("CVE-2026-0002", 56.0), ("CVE-2026-0001", 42.2), ("CVE-2026-0003", 32.2)]


# --- PURL and older CVEs ---
@pytest.mark.parametrize("purl,expected", [
    ("pkg:pypi/django@4.2", ("pypi", "django", "4.2", "pkg:pypi/django")),
    ("pkg:npm/@angular/core@12.0.0", ("npm", "@angular/core", "12.0.0", "pkg:npm/%40angular/core")),
    ("pkg:deb/debian/openssl@3.0?arch=amd64#x", ("deb", "debian/openssl", "3.0", "pkg:deb/debian/openssl?arch=amd64"))])
def test_split_purl(purl, expected):
    assert tuple(cve.split_purl(purl).values()) == expected


def test_bad_purls():
    assert cve.split_purl("django") is None and cve.split_purl("pkg:pypi/") is None


def web(monkeypatch, handler):
    real = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: real(**kw, transport=httpx.MockTransport(handler)))


def test_purl_fetches_older_cves_then_alerts_once(db, make_user, monkeypatch):
    monkeypatch.setattr(matching.time, "sleep", lambda s: None)
    monkeypatch.setattr(matching, "_lookup_after", 0.0)
    asked = []

    def handler(request):
        if request.url.host == "api.osv.dev":
            asked.append(json.loads(request.content))
            if "page_token" not in asked[-1]:
                return httpx.Response(200, json={"next_page_token": "t", "vulns": [
                    {"id": "GHSA-1", "aliases": ["CVE-2019-0001"]}, {"id": "GHSA-2", "aliases": ["CVE-2019-0009"], "withdrawn": "2020"}]})
            return httpx.Response(200, json={"vulns": [{"id": "DEBIAN-CVE-2019-0002", "upstream": ["CVE-2019-0002"]}]})
        if request.url.host == "services.nvd.nist.gov":
            id_ = request.url.params["cveId"]
            if id_ == "CVE-2019-0002":
                return httpx.Response(404)
            return httpx.Response(200, json={"vulnerabilities": [{"cve": nvd(id_)["cve"] | {"cisaExploitAdd": "2020-01-01"}}]})
        return httpx.Response(200, json={"data": [{"cve": "CVE-2019-0001", "epss": "0.5"}]})
    web(monkeypatch, handler)
    p = product(db, make_user, name="django", vendor="", version="", purl="pkg:pypi/django@1.0")
    with httpx.Client() as http:
        cve.refresh_osv(p, http)
    db.commit()
    assert p.osv == {"CVE-2019-0001": "GHSA-1", "CVE-2019-0002": "DEBIAN-CVE-2019-0002"} and p.osv_error == ""
    assert asked[0] == {"package": {"purl": "pkg:pypi/django"}, "version": "1.0"}
    assert sync(db, p) == 0
    assert matching.lookup_missing(db) == "1 older CVEs fetched, 0 to go"
    c = db.get(CVE, "CVE-2019-0001")
    assert (c.kev, c.epss) == (True, 0.5)
    assert db.query(CVEProduct).one().confidence == "confirmed" and db.query(Alert).count() == 1
    monkeypatch.setattr(matching, "_lookup_after", 0.0)
    assert matching.lookup_missing(db) is None


def test_osv_outage_keeps_matches(db, make_user, monkeypatch):
    load(db, nvd())
    web(monkeypatch, lambda r: httpx.Response(503))
    p = product(db, make_user, purl="pkg:pypi/django@1.0", osv={"CVE-2026-0001": "GHSA-1"})
    sync(db, p)
    with httpx.Client() as http:
        cve.refresh_osv(p, http)
    sync(db, p)
    assert "503" in p.osv_error and db.query(CVEProduct).count() == 1


def test_new_parser_rereads_stored_cves(db, monkeypatch):
    feed = gzip.compress(json.dumps({"vulnerabilities": [nvd(matches=[cpe()])]}).encode())
    urls = []

    def handler(request):
        urls.append(str(request.url))
        return httpx.Response(200, stream=httpx.ByteStream(feed))
    web(monkeypatch, handler)
    monkeypatch.setattr(cve.config, "nvd_years", lambda: [2026])
    with httpx.Client() as http:
        cve.ingest_nvd(db, http)
        db.query(CpeRange).delete()
        db.commit()
        cve.ingest_nvd(db, http)
        assert len(urls) == 3 and db.query(CpeRange).count() == 0  # nothing changed, so nothing was read again
        for s in db.query(Setting):
            s.value = now().isoformat()  # the format used before parser versions
        db.commit()
        cve.ingest_nvd(db, http)
    assert len(urls) == 5 and db.query(CpeRange).count() == 1


def test_other_names(db, make_user):
    load(db, nvd(matches=[cpe("nginx_open_source", versionEndExcluding="1.25")]), nvd("CVE-2026-0002", matches=[cpe("nginx_plus", versionEndExcluding="30")]),
         nvd("CVE-2026-0003", matches=[cpe("nginx-ui", "someone")]))
    p = product(db, make_user)
    assert sync(db, p) == 0
    assert [x["name"] for x in matching.other_names(db, p)] == ["f5/nginx_open_source", "f5/nginx_plus"]
    assert len(matching.other_names(db, Product(vendor="", name="nginx", version="", cpe="", purl="", also=[]))) == 3
    p.also = ["f5/nginx_open_source"]
    assert sync(db, p) == 1
    link = db.query(CVEProduct).one()
    assert (link.cve_id, link.confidence) == ("CVE-2026-0001", "confirmed")
    assert [x["chosen"] for x in matching.other_names(db, p)] == [True, False]


def test_one_broken_record_does_not_stop_the_import(db):
    broken = nvd("CVE-2026-0009")
    del broken["cve"]["published"]
    assert load(db, broken, nvd("CVE-2026-0001"), {"nonsense": 1}) == 1
    assert [c.id for c in db.query(CVE)] == ["CVE-2026-0001"]


def test_a_changed_format_is_noticed(db):
    with pytest.raises(RuntimeError, match="format"):
        load(db, *[{"nonsense": i} for i in range(200)])
