"""Decides which CVEs affect which products, how sure that is, and what to alert about."""
import gzip
import re
import time
from dataclasses import dataclass

import httpx
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session

from .. import config
from ..db import now
from ..models import CVE, CpeRange, CVEDecision, CVEProduct, Product
from .alerts import RANK, Item, raise_alerts
from .cve import (BATCH, EPSS, EPSS_API, KEV, NVD_API, PLATFORMS, _download, apply_epss, apply_kev, ingest_nvd, parse_cve,
                  refresh_osv, slug, split_cpe, split_purl)
from .cve import _store as store
from .versions import affects, parse_user_version

MANUAL = "Added by hand"


@dataclass
class Match:
    why: str
    doubt: str = ""  # empty means confirmed


# --- one product against the CVE data ---
_LEGAL = re.compile(r"(_(inc|corp|corporation|ltd|limited|llc|gmbh|co|company|foundation|ag|sa|s\.a|inc\.|corp\.|ltd\.))+$")


def _targets(p: Product) -> tuple[str, dict[str, str]]:
    """(vendor, {cpe product name: version to compare})."""
    c = split_cpe(p.cpe) if p.cpe else None
    if c:
        return c["vendor"], {c["product"]: p.version or c["version"]}
    vendor, name = _LEGAL.sub("", slug(p.vendor)), slug(p.name)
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


def _limits(r: CpeRange) -> str:
    if r.version not in ("*", "-", ""):
        extra = "" if r.update in ("*", "-", "") else f" {r.update}"
        return f"version {r.version}{extra}"
    words = (("from", r.start_incl), ("after", r.start_excl), ("up to", r.end_incl), ("before", r.end_excl))
    span = " ".join(f"{word} {v}" for word, v in words if v)
    return f"versions {span}" if span else ""


def _platform_doubt(p: Product, needs: str) -> str | None:
    """None: this CVE is for another platform. '': no concern. Text: what to check."""
    if not needs:
        return ""
    names = needs.split(",")
    label = ", ".join(PLATFORMS.get(n, n) for n in names)
    if p.platform:
        if p.platform in names:
            return ""
        return None if all(n in PLATFORMS for n in names) else f"only together with {label}"
    if {"windows", "linux", "macos"} <= set(names):
        return ""
    return f"only on {label}, and Runs on is not set"


def match_product(db: Session, p: Product) -> dict[str, Match]:
    """{cve id: Match}. When several entries of a CVE fit, the most certain one counts."""
    found: dict[str, Match] = {}
    if p.purl:
        # OSV knows the exact package, so guessing by name would only add noise.
        purl = split_purl(p.purl)
        user = parse_user_version(p.version or purl["version"])
        doubt = "" if user and user[0] == user[1] else "your exact version is not set"
        for cve_id, advisory in p.osv.items():
            found[cve_id] = Match(f"Package {purl['type']}/{purl['name']}, reported by OSV as {advisory}"[:300], doubt)
        if not p.cpe:
            return found
    vendor, names = _targets(p)
    also, version = set(p.also or ()), next((v for v in names.values() if v), "")
    products = {*names, *(name.split("/", 1)[1] for name in also)}
    for r in db.scalars(select(CpeRange).where(CpeRange.product.in_(products))):
        known, chosen = found.get(r.cve_id), f"{r.vendor}/{r.product}" in also
        if (known and not known.doubt) or not (chosen or (r.product in names and _vendor_ok(vendor, r.vendor))):
            continue
        user = parse_user_version(names.get(r.product, version))
        if not affects(user, r):
            continue
        platform = _platform_doubt(p, r.needs)
        if platform is None:
            continue
        limits, doubts = _limits(r), []
        if vendor != r.vendor and not chosen:
            doubts.append(f"the vendor in the CVE is {r.vendor}" if r.vendor else "the CVE names no vendor")
        if user is None:
            doubts.append("your version is not set")
        elif not limits:
            doubts.append("the CVE does not say which versions are affected")
        elif user[0] != user[1]:
            doubts.append("only part of your version range may be affected")
        if platform:
            doubts.append(platform)
        match = Match(f"{r.vendor} {r.product}, {limits or 'no version limits given'}".strip()[:300], "; ".join(doubts)[:300])
        if known is None or not match.doubt:
            found[r.cve_id] = match
    return found


def other_names(db: Session, p: Product) -> list[dict]:
    """Names in CVE data that start like this product's. NVD files nginx under nginx_open_source, for example."""
    if p.cpe or p.purl:
        return []
    vendor, names = _targets(p)
    base = min(names, key=len)
    n = func.count(CpeRange.cve_id.distinct())
    rows = db.execute(select(CpeRange.vendor, CpeRange.product, n)
                      .where(or_(*(CpeRange.product.startswith(base + sep, autoescape=True) for sep in "_-")))
                      .group_by(CpeRange.vendor, CpeRange.product).order_by(n.desc(), CpeRange.product)).all()
    also = p.also or []
    out = [{"name": f"{v}/{x}", "cves": c, "chosen": f"{v}/{x}" in also} for v, x, c in rows
           if x not in names and (f"{v}/{x}" in also or _vendor_ok(vendor, v))]
    return out[:20]


# --- keeping links up to date ---
def product_name(p: Product) -> str:
    return " ".join(x for x in (p.vendor, p.name, p.version) if x)


def _item(c: CVE, p: Product, link: CVEProduct, why: str = "") -> Item:
    bits = [f"CVSS {c.cvss}" if c.cvss is not None else "not scored yet"]
    if c.epss is not None:
        bits.append(f"EPSS {c.epss:.1%}")
    if c.kev:
        bits.append("known exploited (CISA KEV)")
    sure = link.confidence == "confirmed"
    check = "" if sure else f"Possible match, to verify: {link.doubt}\n"
    return Item(f"{c.id} {'affects' if sure else 'may affect'} {product_name(p)}{why}",
                f"{', '.join(bits)}\n{check}{c.summary[:500]}", "critical" if c.kev else c.severity, f"#/cve/{c.id}")


def decide(db: Session, link: CVEProduct, status: str, actor: str, note: str = "", action: str = "") -> None:
    if status == "open" and link.status != "open":  # do not alert about changes made while it was closed
        link.seen_severity, link.seen_kev = link.cve.severity, link.cve.kev
    link.status, link.reason = status, note
    if status != "accepted":
        link.review_by = None
    db.add(CVEDecision(link_id=link.id, actor=actor, action=action or status, note=note))


def sync_product(db: Session, p: Product, changed: str = "") -> int:
    """Bring a product's CVE links up to date and alert on what changed. Caller commits.

    changed: "version" or "identity" right after someone edited the product. Earlier decisions were
    about the old details, so they are looked at again.
    """
    found = match_product(db, p)
    items: list[Item] = []
    links = {}
    for link in db.scalars(select(CVEProduct).where(CVEProduct.product_id == p.id)).all():
        links[link.cve_id] = link
        m = found.get(link.cve_id)
        if link.matched_on == MANUAL:
            continue
        if changed:
            link.reviewed = False
        if m is None:
            if link.status == "open" and changed == "version":
                decide(db, link, "fixed", "system", f"No longer affected after the version changed to {p.version or 'none'}")
            elif link.status == "open" and not link.reviewed:
                db.delete(link)
                continue
            link.current = False
            continue
        link.matched_on = m.why
        if not link.reviewed:
            link.confidence, link.doubt = ("possible" if m.doubt else "confirmed"), m.doubt
        if changed and link.status in ("fixed", "rejected"):
            decide(db, link, "open", "system", "Product details changed and this CVE still matches", "reopened")
        elif not link.current and link.status == "fixed":
            decide(db, link, "open", "system", "The CVE was updated and matches again", "reopened")
            items.append(_item(link.cve, p, link, " again"))
        link.current = True

    new_ids = [i for i in found if i not in links]
    added = 0
    for i in range(0, len(new_ids), BATCH):
        for c in db.scalars(select(CVE).where(CVE.id.in_(new_ids[i:i + BATCH]))):
            m = found[c.id]
            link = CVEProduct(cve_id=c.id, product_id=p.id, matched_on=m.why, doubt=m.doubt, seen_severity=c.severity,
                              seen_kev=c.kev, confidence="possible" if m.doubt else "confirmed")
            db.add(link)
            items.append(_item(c, p, link))
            added += 1
    db.flush()

    changes = select(CVEProduct, CVE).join(CVE).where(
        CVEProduct.product_id == p.id, CVEProduct.status.in_(("open", "accepted")), CVEProduct.current,
        (CVE.severity != CVEProduct.seen_severity) | (CVE.kev != CVEProduct.seen_kev))
    for link, c in db.execute(changes).all():
        risk = ". You accepted this risk earlier" if link.status == "accepted" else ""
        if c.kev and not link.seen_kev:
            items.append(_item(c, p, link, " and is now known exploited" + risk))
        elif RANK.get(c.severity, 0) != RANK.get(link.seen_severity, 0):
            items.append(_item(c, p, link, f" (severity {link.seen_severity or 'unrated'} → {c.severity or 'unrated'})" + risk))
        link.seen_severity, link.seen_kev = c.severity, c.kev
    if p.active:
        raise_alerts(db, p.user_id, "cve", items, f"CVE updates for {p.name}", f"#/vulns?product={p.id}")
    return added


def reopen_expired(db: Session) -> int:
    """Accepted risks whose review date has passed go back to open, with an alert."""
    due = db.scalars(select(CVEProduct).where(CVEProduct.status == "accepted", CVEProduct.review_by <= now())).all()
    for link in due:
        reason = link.reason
        decide(db, link, "open", "system", f"Review date reached. Accepted earlier because: {reason}", "reopened")
        p = link.product
        raise_alerts(db, p.user_id, "cve", [Item(f"Time to review the accepted risk of {link.cve_id} on {product_name(p)}",
                                                 f"You accepted it because: {reason}", "critical" if link.cve.kev else link.cve.severity,
                                                 f"#/cve/{link.cve_id}")], "", "", always=True)
    db.commit()
    return len(due)


def priority():
    """What to fix first, 0 to 100: severity (40), known exploited (25), EPSS (25), asset importance (10).

    A possible match ranks 10 lower than a confirmed one. An unrated CVE counts as CVSS 5.
    """
    asset = case({"critical": 10.0, "high": 7.0, "normal": 3.0}, value=Product.importance, else_=0.0)
    return (func.coalesce(CVE.cvss, 5.0) * 4 + func.coalesce(CVE.epss, 0.0) * 25 + case((CVE.kev, 25.0), else_=0.0) + asset
            - case((CVEProduct.confidence == "possible", 10.0), else_=0.0))


# --- jobs ---
def run(db: Session) -> str:
    reopen_expired(db)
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
            refresh_osv(p, http)
            if p.osv_error:
                problems.append(f"OSV for {p.name}")
            links += sync_product(db, p)
            db.commit()
    message = f"{changed} CVEs added or updated, {links} new matches"
    return message + ("; skipped " + "; ".join(problems) if problems else "")


# --- single CVEs that are older than the loaded years ---
_lookup_after = 0.0


def missing_cves(db: Session) -> dict[str, list[Product]]:
    wanted: dict[str, list[Product]] = {}
    for p in db.scalars(select(Product).where(Product.active, Product.purl != "")):
        for cve_id in p.osv:
            wanted.setdefault(cve_id, []).append(p)
    ids = list(wanted)
    for i in range(0, len(ids), BATCH):
        for known in db.scalars(select(CVE.id).where(CVE.id.in_(ids[i:i + BATCH]))):
            del wanted[known]
    return wanted


def lookup_missing(db: Session) -> str | None:
    """Fetches a few CVEs per call: NVD allows 5 requests in 30 seconds, and stopping should not take long."""
    global _lookup_after
    if time.monotonic() < _lookup_after:
        return None
    wanted = missing_cves(db)
    if not wanted:
        return None
    ids, got = sorted(wanted, reverse=True)[:3], []
    try:
        with httpx.Client(timeout=40, headers={"User-Agent": config.USER_AGENT}) as http:
            for i, cve_id in enumerate(ids):
                if i:
                    time.sleep(6.5)
                r = http.get(NVD_API, params={"cveId": cve_id})
                if r.status_code != 404:
                    r.raise_for_status()
                rows = r.json().get("vulnerabilities", []) if r.status_code == 200 else []
                try:
                    parsed = parse_cve(rows[0]) if rows else None
                except (KeyError, TypeError, ValueError, AttributeError):
                    parsed = None
                if parsed is None:  # rejected, unknown or unreadable: stop asking until OSV is asked again
                    for p in wanted[cve_id]:
                        p.osv = {k: v for k, v in p.osv.items() if k != cve_id}
                    db.commit()
                    continue
                store(db, [parsed])
                db.get(CVE, cve_id).kev = bool(rows[0]["cve"].get("cisaExploitAdd"))
                got.append(cve_id)
            db.commit()
            if got:
                r = http.get(EPSS_API, params={"cve": ",".join(got)})
                if r.status_code == 200:
                    for row in r.json().get("data", []):
                        db.get(CVE, row["cve"]).epss = float(row["epss"])
                    db.commit()
    except Exception:
        _lookup_after = time.monotonic() + 300
        raise
    _lookup_after = time.monotonic() + 6.5
    left = missing_cves(db)
    waiting = {p.id for products in left.values() for p in products}
    for p in {p.id: p for i in ids for p in wanted[i]}.values():
        if p.id not in waiting:  # one summary alert at the end instead of a stream of them
            sync_product(db, p)
            db.commit()
    return f"{len(got)} older CVEs fetched, {len(left)} to go"
