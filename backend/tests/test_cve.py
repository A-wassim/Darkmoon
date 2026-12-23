import io
import json

import pytest

from app.models import CVE, Alert, CpeRange, CVEProduct, Product
from app.services import cve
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
    assert cve.sync_product(db, p) == 1
    db.commit()
    assert db.query(Alert).one().title == "CVE-2026-0001 affects F5 Nginx 1.24.0"
    # Same data again: nothing stored, nothing alerted.
    assert load(db, nvd(matches=[hit])) == 0
    cve.sync_product(db, p)
    db.commit()
    assert db.query(Alert).count() == 1
    # Severity change alerts once.
    load(db, nvd(score=9.8, sev="CRITICAL", modified="2026-02-01T00:00:00.000", matches=[hit]))
    for _ in range(2):
        cve.sync_product(db, p)
        db.commit()
    assert "severity high → critical" in db.query(Alert).order_by(Alert.id.desc()).first().title
    assert db.query(Alert).count() == 2
    # KEV alerts, unless the CVE was closed for this product.
    link = db.query(CVEProduct).one()
    link.status = "fixed"
    cve.apply_kev(db, {"CVE-2026-0001"})
    cve.sync_product(db, p)
    db.commit()
    assert db.query(Alert).count() == 2
    link.status = "open"
    cve.sync_product(db, p)
    db.commit()
    assert "known exploited" in db.query(Alert).order_by(Alert.id.desc()).first().title
    # Record no longer lists the product: open link goes away.
    load(db, nvd(modified="2026-03-01T00:00:00.000", matches=[cpe("other")]))
    cve.sync_product(db, p)
    db.commit()
    assert db.query(CVEProduct).count() == 0


def test_name_variants(db, make_user):
    load(db, nvd(matches=[cpe("word", "microsoft", "2016")]))
    uid = make_user("a@example.com").id
    for vendor, name, version, n in [("Microsoft", "Word 2016", "", 1), ("Microsoft Corporation", "Microsoft Word", "2016", 1),
                                     ("Microsoft", "Word 2019", "", 0), ("Microsoft", "Wordpad", "", 0), ("", "word", "", 1)]:
        assert len(cve.match_product(db, Product(user_id=uid, vendor=vendor, name=name, version=version, cpe=""))) == n, name
    by_cpe = Product(vendor="", name="x", version="", cpe="cpe:2.3:a:microsoft:word:2016:*:*:*:*:*:*:*")
    assert len(cve.match_product(db, by_cpe)) == 1


def test_many_matches_become_one_alert(db, make_user):
    load(db, *[nvd(f"CVE-2026-{i:04}", matches=[cpe()]) for i in range(1, 31)])
    p = Product(user_id=make_user("a@example.com").id, vendor="", name="nginx", version="1", cpe="")
    db.add(p)
    db.commit()
    assert cve.sync_product(db, p) == 30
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
