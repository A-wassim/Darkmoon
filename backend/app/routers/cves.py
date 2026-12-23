from datetime import date, datetime, time, timezone
from typing import Literal

import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import String, cast, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import config
from ..db import get_db, now
from ..models import CVE, CpeRange, CVEDecision, CVEProduct, Product, RansomGroup, User
from ..security import audit, current_user
from ..services.cve import PURL_TYPES, refresh_osv, slug, split_cpe, split_purl
from ..services.matching import MANUAL, decide, other_names, priority, product_name, sync_product
from .common import Page, dump, owned, paginate

router = APIRouter(prefix="/api")


class ProductIn(BaseModel):
    vendor: str = Field("", max_length=120)
    name: str = Field(min_length=1, max_length=200)
    version: str = Field("", max_length=80)
    cpe: str = Field("", max_length=300)
    purl: str = Field("", max_length=300)
    platform: Literal["", "windows", "linux", "macos", "android", "ios"] = ""
    importance: Literal["low", "normal", "high", "critical"] = "normal"
    context: str = Field("", max_length=200)
    active: bool = True


class Decision(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=500)
    # confirmed keeps the CVE open but settles that it really affects the product.
    decision: Literal["confirmed", "rejected", "fixed", "accepted", "ignored", "open"]
    note: str = Field("", max_length=2000)
    review_by: date | None = None


class ManualLink(BaseModel):
    product_id: int


def _product(p: Product) -> dict:
    return dump(p, "osv")


@router.get("/products")
def list_products(user: User = Depends(current_user), db: Session = Depends(get_db)):
    counts: dict[int, dict] = {}
    for pid, confidence, n in db.execute(select(CVEProduct.product_id, CVEProduct.confidence, func.count())
                                         .where(CVEProduct.status == "open").group_by(CVEProduct.product_id, CVEProduct.confidence)):
        counts.setdefault(pid, {})[confidence] = n
    rows = db.scalars(select(Product).where(Product.user_id == user.id).order_by(Product.id.desc()))
    return [_product(p) | {"confirmed": counts.get(p.id, {}).get("confirmed", 0),
                           "possible": counts.get(p.id, {}).get("possible", 0)} for p in rows]


def _save_product(db: Session, user: User, p: Product, body: ProductIn, action: str) -> dict:
    data = {k: v.strip() if isinstance(v, str) else v for k, v in body.model_dump().items()}
    if not data["name"]:
        raise HTTPException(422, "Product name is required")
    if data["cpe"] and not split_cpe(data["cpe"]):
        raise HTTPException(422, "CPE must look like cpe:2.3:a:vendor:product:version:…")
    if data["purl"]:
        purl = split_purl(data["purl"])
        if not purl:
            raise HTTPException(422, "PURL must look like pkg:pypi/django@4.2")
        if purl["type"] not in PURL_TYPES:
            raise HTTPException(422, f"PURL type {purl['type']} cannot be looked up. Supported: {', '.join(PURL_TYPES)}. "
                                     "Leave the PURL empty to match by name.")
    before = None if p.id is None else (p.version, (p.vendor, p.name, p.cpe, p.purl, p.platform))
    for k, v in data.items():
        setattr(p, k, v)
    after = (p.version, (p.vendor, p.name, p.cpe, p.purl, p.platform))
    changed = "" if before is None or before == after else "version" if before[1] == after[1] else "identity"
    if before and before[1][:2] != after[1][:2]:
        p.also = []  # they belonged to the old name
    db.add(p)
    audit(db, user.email, action, product_name(p))
    db.commit()
    if p.purl or p.osv:
        with httpx.Client(timeout=15, headers={"User-Agent": config.USER_AGENT}) as http:
            if changed == "identity":
                p.osv = {}
            refresh_osv(p, http)
        db.commit()
    try:
        # If OSV did not answer, old matches cannot be judged against the new details: only the daily job may.
        sync_product(db, p, "" if p.osv_error else changed)
        db.commit()
    except IntegrityError:  # the daily job linked the same CVE a moment ago
        db.rollback()
    return _product(p)


@router.post("/products", status_code=201)
def add_product(body: ProductIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return _save_product(db, user, Product(user_id=user.id), body, "product.add")


@router.put("/products/{id_}")
def edit_product(id_: int, body: ProductIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return _save_product(db, user, owned(db, Product, id_, user), body, "product.edit")


class Names(BaseModel):
    names: list[str] = Field(max_length=20)


@router.get("/products/{id_}/names")
def get_names(id_: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return other_names(db, owned(db, Product, id_, user))


@router.put("/products/{id_}/names")
def set_names(id_: int, body: Names, user: User = Depends(current_user), db: Session = Depends(get_db)):
    p = owned(db, Product, id_, user)
    if not set(body.names) <= {x["name"] for x in other_names(db, p)}:
        raise HTTPException(422, "Unknown product name")
    p.also = sorted(set(body.names))
    audit(db, user.email, "product.names", f"{product_name(p)}: {', '.join(p.also) or 'none'}")
    sync_product(db, p)
    db.commit()
    return _product(p)


@router.delete("/products/{id_}")
def delete_product(id_: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    p = owned(db, Product, id_, user)
    audit(db, user.email, "product.delete", product_name(p))
    db.delete(p)
    db.commit()
    return {"ok": True}


@router.get("/cpe-suggest")
def cpe_suggest(q: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Vendor/product pairs seen in CVE data, most used first: an exact but rare name is often the wrong one."""
    q = slug(q)
    if len(q) < 2:
        return []
    n = func.count().label("n")
    rows = db.execute(select(CpeRange.vendor, CpeRange.product, n)
                      .where(CpeRange.product.startswith(q, autoescape=True))
                      .group_by(CpeRange.vendor, CpeRange.product).order_by(n.desc(), CpeRange.product)
                      .limit(10)).all()
    return [{"vendor": v, "product": p, "cves": c} for v, p, c in rows]


@router.get("/vulns")
def list_vulns(page: int = Page, product: int | None = None,
               status: Literal["open", "fixed", "accepted", "ignored", "rejected", ""] = "open",
               confidence: Literal["confirmed", "possible", ""] = "",
               sort: Literal["priority", "cvss", "epss", "published"] = "priority", kev: bool = False, q: str = "",
               user: User = Depends(current_user), db: Session = Depends(get_db)):
    rank = priority().label("priority")
    stmt = (select(CVEProduct, CVE, Product, rank).join(CVE, CVE.id == CVEProduct.cve_id)
            .join(Product, Product.id == CVEProduct.product_id).where(Product.user_id == user.id))
    if product:
        stmt = stmt.where(Product.id == product)
    if status:
        stmt = stmt.where(CVEProduct.status == status)
    if confidence:
        stmt = stmt.where(CVEProduct.confidence == confidence)
    if kev:
        stmt = stmt.where(CVE.kev)
    if q:
        stmt = stmt.where(or_(func.lower(CVE.id).contains(q.lower(), autoescape=True),
                              func.lower(CVE.summary).contains(q.lower(), autoescape=True)))
    order = rank if sort == "priority" else getattr(CVE, sort)
    stmt = stmt.order_by(order.desc().nulls_last(), CVEProduct.id.desc())
    return paginate(db, stmt, page, lambda link, c, p, n: dump(c, "references") | {
        "link_id": link.id, "status": link.status, "confidence": link.confidence, "doubt": link.doubt,
        "reason": link.reason, "matched_on": link.matched_on, "priority": round(max(0, n)),
        "product_id": p.id, "product": product_name(p), "importance": p.importance})


@router.post("/vulns/decide")
def decide_vulns(body: Decision, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ids = set(body.ids)
    links = db.scalars(select(CVEProduct).join(Product).where(CVEProduct.id.in_(ids), Product.user_id == user.id)).all()
    if len(links) != len(ids):
        raise HTTPException(404, "Not found")
    note = body.note.strip()
    review = None
    if body.decision == "accepted":
        if not note:
            raise HTTPException(422, "Please write down why you accept this risk")
        if body.review_by:
            review = datetime.combine(body.review_by, time(), timezone.utc)
            if review <= now():
                raise HTTPException(422, "The review date must be in the future")
    for link in links:
        if body.decision == "confirmed":
            decide(db, link, "open", user.email, note, "confirmed")
            link.confidence, link.doubt, link.reviewed = "confirmed", "", True
        else:
            decide(db, link, body.decision, user.email, note, "reopened" if body.decision == "open" else "")
            link.review_by = review
    what = ", ".join(sorted(link.cve_id for link in links)[:5]) + (f" and {len(links) - 5} more" if len(links) > 5 else "")
    audit(db, user.email, f"cve.{body.decision}", what)
    db.commit()
    return {"changed": len(links)}


@router.get("/cves/{id_}")
def get_cve(id_: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    c = db.get(CVE, id_.strip().upper())
    if not c:
        raise HTTPException(404, "This CVE is not in the local database")
    affected = db.scalars(select(CpeRange).where(CpeRange.cve_id == c.id).order_by(CpeRange.id).limit(200))
    links = db.execute(select(CVEProduct, Product).join(Product).where(
        CVEProduct.cve_id == c.id, Product.user_id == user.id)).all()
    history = db.execute(select(CVEDecision, Product).join(CVEProduct, CVEProduct.id == CVEDecision.link_id).join(Product).where(
        CVEProduct.cve_id == c.id, Product.user_id == user.id).order_by(CVEDecision.id.desc()).limit(100)).all()
    # The profiles are JSON, so narrow down with a text search and then check properly.
    groups = [g.name for g in db.scalars(select(RansomGroup).where(cast(RansomGroup.profile, String).contains(c.id)))
              if c.id in g.profile.get("cves", [])]
    return dump(c) | {
        "groups": groups,
        "affected": [dump(a, "id", "cve_id") for a in affected],
        "links": [dump(x, "seen_severity", "seen_kev") | {"link_id": x.id, "product": product_name(p)} for x, p in links],
        "history": [dump(d) | {"product": product_name(p)} for d, p in history]}


@router.post("/cves/{id_}/link", status_code=201)
def link_cve(id_: str, body: ManualLink, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """For a CVE the automatic matching missed."""
    p = owned(db, Product, body.product_id, user)
    c = db.get(CVE, id_.strip().upper())
    if not c:
        raise HTTPException(404, "This CVE is not in the local database")
    link = CVEProduct(cve_id=c.id, product_id=p.id, matched_on=MANUAL, confidence="confirmed", reviewed=True,
                      seen_severity=c.severity, seen_kev=c.kev)
    db.add(link)
    try:
        db.flush()
    except IntegrityError as e:
        db.rollback()
        raise HTTPException(409, "This CVE is already listed for that product") from e
    db.add(CVEDecision(link_id=link.id, actor=user.email, action="added"))
    audit(db, user.email, "cve.added", f"{c.id} on {product_name(p)}")
    db.commit()
    return {"ok": True}
