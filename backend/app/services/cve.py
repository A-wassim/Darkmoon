"""NVD / EPSS / KEV ingestion and matching CVEs to the product inventory."""
import csv
import gzip
import io
import logging
import re
import tempfile
from datetime import datetime, timedelta, timezone

import httpx
import ijson
from sqlalchemy import delete, insert, select, update
from sqlalchemy.orm import Session

from .. import config
from ..db import now
from ..models import CVE, CpeRange, CVEProduct, Product, Setting
from .alerts import RANK, Item, raise_alerts
from .versions import affects, parse_user_version

log = logging.getLogger("cti.cve")

NVD = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{}.json.gz"
EPSS = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
BATCH = 500


# --- parsing ---
def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9._+\-]+", "_", text.strip().lower()).strip("_")


def split_cpe(cpe: str) -> dict | None:
    parts = [re.sub(r"\\(.)", r"\1", p) for p in re.split(r"(?<!\\):", cpe.strip())]
    if len(parts) < 5 or parts[0] != "cpe" or parts[1] != "2.3":
        return None
    parts += ["*"] * (13 - len(parts))
    return {"vendor": parts[3].lower(), "product": parts[4].lower(), "version": parts[5], "update": parts[6].lower()}


def _time(text: str) -> datetime:
    dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _score(metrics: dict) -> tuple[float | None, str, str]:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        rows = metrics.get(key)
        if rows:
            m = next((r for r in rows if r.get("type") == "Primary"), rows[0])
            data = m["cvssData"]
            sev = data.get("baseSeverity") or m.get("baseSeverity") or ""
            return float(data["baseScore"]), sev.lower(), data.get("vectorString", "")
    return None, "", ""


def _row(vendor, product, version="*", update_="*", start_incl=None, start_excl=None, end_incl=None, end_excl=None):
    clip = lambda s: s[:200] if s else None  # noqa: E731
    return {"vendor": vendor[:200], "product": product[:300], "version": version[:200], "update": update_[:200],
            "start_incl": clip(start_incl), "start_excl": clip(start_excl),
            "end_incl": clip(end_incl), "end_excl": clip(end_excl)}


def _ranges_from_configurations(cve: dict) -> list[dict]:
    out = []
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                c = split_cpe(m["criteria"]) if m.get("vulnerable") else None
                if c:
                    out.append(_row(c["vendor"], c["product"], c["version"], c["update"],
                                    m.get("versionStartIncluding"), m.get("versionStartExcluding"),
                                    m.get("versionEndIncluding"), m.get("versionEndExcluding")))
    return out


_NO_VERSION = {"", "n/a", "unspecified", "unknown", "*", "all", "all versions", "-"}
_BOUND = re.compile(r"(<=|>=|<|>|=)\s*([^\s,]+)")


def _ranges_from_affected(cve: dict) -> list[dict]:
    """The reporter's own affected list. NVD leaves many recent CVEs without CPEs, so this fills the gap."""
    out = []
    for block in cve.get("affected", []):
        for a in block.get("affectedData", []):
            vendor, product = slug(a.get("vendor") or ""), slug(a.get("product") or "")
            if product in {"", "n_a"}:
                continue
            versions = a.get("versions") or []
            if not versions and a.get("defaultStatus") == "affected":
                out.append(_row(vendor, product))
            for v in versions:
                if v.get("status") != "affected":
                    continue
                text = str(v.get("version") or "").strip()
                bounds = _BOUND.findall(text)
                if bounds:  # GitHub style: ">= 1.0, < 1.2.3"
                    names = {"<": "end_excl", "<=": "end_incl", ">": "start_excl", ">=": "start_incl"}
                    kw = {names[op]: ver for op, ver in bounds if op in names}
                    exact = next((ver for op, ver in bounds if op == "="), "*")
                    out.append(_row(vendor, product, exact, **kw))
                    continue
                start = None if text.lower() in _NO_VERSION else text
                upper = {k: x for k, x in (("end_excl", v.get("lessThan")), ("end_incl", v.get("lessThanOrEqual")))
                         if x and x != "*"}
                if upper or v.get("lessThan") or v.get("lessThanOrEqual"):
                    out.append(_row(vendor, product, start_incl=start, **upper))
                else:
                    out.append(_row(vendor, product, start or "*"))
    return out


def parse_cve(item: dict) -> tuple[dict, list[dict]] | None:
    """One NVD 2.0 record -> (CVE columns, CPE rows). None for rejected CVEs."""
    c = item["cve"]
    if c.get("vulnStatus") == "Rejected":
        return None
    score, severity, vector = _score(c.get("metrics", {}))
    ranges = _ranges_from_configurations(c) or _ranges_from_affected(c)
    unique = list({tuple(r.values()): r for r in ranges}.values())
    row = {
        "id": c["id"],
        "summary": next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), ""),
        "cvss": score, "severity": severity, "vector": vector[:300],
        "published": _time(c["published"]), "modified": _time(c["lastModified"]),
        "references": list(dict.fromkeys(r["url"] for r in c.get("references", [])))[:30],
    }
    return row, unique


# --- ingestion ---
def _store(db: Session, batch: list[tuple[dict, list[dict]]]) -> int:
    known = dict(db.execute(select(CVE.id, CVE.modified).where(CVE.id.in_([r["id"] for r, _ in batch]))).all())
    fresh = [(r, c) for r, c in batch if known.get(r["id"]) != r["modified"]]
    new = [r for r, _ in fresh if r["id"] not in known]
    old = [r for r, _ in fresh if r["id"] in known]
    if old:
        db.execute(delete(CpeRange).where(CpeRange.cve_id.in_([r["id"] for r in old])))
        db.execute(update(CVE), old)
    if new:
        db.execute(insert(CVE), new)
    cpes = [{"cve_id": r["id"], **c} for r, cs in fresh for c in cs]
    if cpes:
        db.execute(insert(CpeRange), cpes)
    db.commit()
    return len(fresh)


def load_feed(db: Session, stream) -> int:
    """Stream a (gunzipped) NVD feed. A yearly file is far too big to json.load."""
    changed, batch, rejected = 0, {}, []
    for item in ijson.items(stream, "vulnerabilities.item", use_float=True):
        parsed = parse_cve(item)
        if parsed is None:
            rejected.append(item["cve"]["id"])
        else:
            batch[parsed[0]["id"]] = parsed
        if len(batch) >= BATCH:
            changed += _store(db, list(batch.values()))
            batch = {}
    if batch:
        changed += _store(db, list(batch.values()))
    for i in range(0, len(rejected), BATCH):
        db.execute(delete(CVE).where(CVE.id.in_(rejected[i:i + BATCH])))
    db.commit()
    return changed


def _download(http: httpx.Client, url: str):
    tmp = tempfile.TemporaryFile()
    with http.stream("GET", url) as r:
        r.raise_for_status()
        for chunk in r.iter_raw():
            tmp.write(chunk)
    tmp.seek(0)
    return tmp


def ingest_nvd(db: Session, http: httpx.Client) -> int:
    """Yearly feeds once, then the 'modified' feed, which covers the last 8 days."""
    mark = db.get(Setting, "nvd_modified_at")
    stale = mark is None or now() - datetime.fromisoformat(mark.value) > timedelta(days=7)
    changed = 0
    for year in config.nvd_years():
        key = f"nvd_year_{year}"
        if stale or db.get(Setting, key) is None:
            log.info("loading NVD %s", year)
            with _download(http, NVD.format(year)) as f, gzip.open(f) as feed:
                changed += load_feed(db, feed)
            db.merge(Setting(key=key, value=now().isoformat()))
            db.commit()
    started = now()
    with _download(http, NVD.format("modified")) as f, gzip.open(f) as feed:
        changed += load_feed(db, feed)
    db.merge(Setting(key="nvd_modified_at", value=started.isoformat()))
    db.commit()
    return changed


def _bulk_update(db: Session, rows: list[dict]) -> None:
    for i in range(0, len(rows), 5000):
        db.execute(update(CVE), rows[i:i + 5000])
        db.commit()


def apply_epss(db: Session, text: io.TextIOBase) -> int:
    current = dict(db.execute(select(CVE.id, CVE.epss)).all())
    rows = csv.DictReader(line for line in text if not line.startswith("#"))
    changed = [{"id": r["cve"], "epss": float(r["epss"])} for r in rows
               if r["cve"] in current and current[r["cve"]] != float(r["epss"])]
    _bulk_update(db, changed)
    return len(changed)


def apply_kev(db: Session, ids: set[str]) -> int:
    current = dict(db.execute(select(CVE.id, CVE.kev)).all())
    changed = [{"id": i, "kev": i in ids} for i, flag in current.items() if flag != (i in ids)]
    _bulk_update(db, changed)
    return len(changed)


# --- matching ---
def _targets(p: Product) -> tuple[str, dict[str, str]]:
    """(vendor, {cpe product name: version to compare})."""
    c = split_cpe(p.cpe) if p.cpe else None
    if c:
        return c["vendor"], {c["product"]: p.version or c["version"]}
    vendor, name = slug(p.vendor), slug(p.name)
    names = {name: p.version}
    brand = vendor.split("_")[0]  # "Microsoft Corporation" / "Microsoft Word" -> also try "word"
    if brand and name.startswith(brand + "_"):
        names[name[len(brand) + 1:]] = p.version
    for n in list(names):
        m = re.fullmatch(r"(.+?)_v?(\d[\w.]*)", n)  # "Word 2016" -> word, version 2016
        if m:
            names.setdefault(m[1], p.version or m[2])
    return vendor, names


def _vendor_ok(want: str, have: str) -> bool:
    return not want or not have or want == have or want.startswith(have + "_") or have.startswith(want + "_")


def _describe(r: CpeRange, by: str, unversioned: bool) -> str:
    if r.version not in ("*", "-", ""):
        span = r.version
    else:
        span = " ".join(f"{op} {v}" for op, v in ((">=", r.start_incl), (">", r.start_excl),
                                                  ("<=", r.end_incl), ("<", r.end_excl)) if v) or "all versions"
    extra = " (your version is not set)" if unversioned else ""
    return f"{by}: {r.vendor}/{r.product} {span}{extra}"[:300]


def match_product(db: Session, p: Product) -> dict[str, str]:
    """{cve_id: why it matched}"""
    vendor, names = _targets(p)
    found: dict[str, str] = {}
    for r in db.scalars(select(CpeRange).where(CpeRange.product.in_(list(names)))):
        if r.cve_id in found or not _vendor_ok(vendor, r.vendor):
            continue
        user = parse_user_version(names[r.product])
        if affects(user, r):
            found[r.cve_id] = _describe(r, "CPE" if p.cpe else "name", user is None)
    return found


def _alert_severity(c: CVE) -> str:
    return "critical" if c.kev else c.severity


def _item(c: CVE, p: Product, why: str = "") -> Item:
    bits = [f"CVSS {c.cvss}" if c.cvss is not None else "not scored yet"]
    if c.epss is not None:
        bits.append(f"EPSS {c.epss:.1%}")
    if c.kev:
        bits.append("known exploited (CISA KEV)")
    name = " ".join(x for x in (p.vendor, p.name, p.version) if x)
    return Item(f"{c.id} affects {name}{why}", f"{', '.join(bits)}\n{c.summary[:500]}", _alert_severity(c), f"#/cve/{c.id}")


def sync_product(db: Session, p: Product) -> int:
    """Bring a product's CVE links up to date and alert on what changed. Caller commits."""
    found = match_product(db, p)
    links = {link.cve_id: link for link in db.scalars(select(CVEProduct).where(CVEProduct.product_id == p.id))}
    for cve_id, link in links.items():
        if cve_id not in found and link.status == "open":
            db.delete(link)
    new_ids = [i for i in found if i not in links]
    items = []
    for i in range(0, len(new_ids), BATCH):
        for c in db.scalars(select(CVE).where(CVE.id.in_(new_ids[i:i + BATCH]))):
            db.add(CVEProduct(cve_id=c.id, product_id=p.id, matched_on=found[c.id],
                              seen_severity=c.severity, seen_kev=c.kev))
            items.append(_item(c, p))
    changed = select(CVEProduct, CVE).join(CVE).where(
        CVEProduct.product_id == p.id, CVEProduct.status == "open",
        (CVE.severity != CVEProduct.seen_severity) | (CVE.kev != CVEProduct.seen_kev))
    with db.no_autoflush:
        for link, c in db.execute(changed).all():
            if link.cve_id not in found or link.cve_id in new_ids:
                continue
            if c.kev and not link.seen_kev:
                items.append(_item(c, p, " and is now known exploited"))
            elif RANK.get(c.severity, 0) != RANK.get(link.seen_severity, 0):
                items.append(_item(c, p, f" (severity {link.seen_severity or 'unrated'} → {c.severity or 'unrated'})"))
            link.seen_severity, link.seen_kev, link.matched_on = c.severity, c.kev, found[c.id]
    raise_alerts(db, p.user_id, "cve", items, f"CVE updates for {p.name}", f"#/vulns?product={p.id}")
    return len(new_ids)


def run(db: Session) -> str:
    problems = []
    with httpx.Client(timeout=120, follow_redirects=True, headers={"User-Agent": config.USER_AGENT}) as http:
        changed = ingest_nvd(db, http)
        # Scores are enrichment: if either source is down, still match and alert on the CVEs.
        try:
            with _download(http, EPSS) as f, gzip.open(f, "rt") as text:
                apply_epss(db, text)
        except Exception as e:
            db.rollback()
            problems.append(f"EPSS: {e}")
        try:
            r = http.get(KEV)
            r.raise_for_status()
            apply_kev(db, {v["cveID"] for v in r.json()["vulnerabilities"]})
        except Exception as e:
            db.rollback()
            problems.append(f"KEV: {e}")
    links = 0
    for p in db.scalars(select(Product).where(Product.active)).all():
        links += sync_product(db, p)
        db.commit()
    message = f"{changed} CVEs added or updated, {links} new matches"
    return message + ("; skipped " + "; ".join(problems) if problems else "")
