from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import CVE, CpeRange, CVEProduct, Product, User
from ..security import audit, current_user
from ..services.cve import slug, split_cpe, sync_product
from .common import Page, dump, owned, paginate

router = APIRouter(prefix="/api")


class ProductIn(BaseModel):
    vendor: str = Field("", max_length=120)
    name: str = Field(min_length=1, max_length=200)
    version: str = Field("", max_length=80)
    cpe: str = Field("", max_length=300)
    context: str = Field("", max_length=200)
    active: bool = True


class LinkPatch(BaseModel):
    status: Literal["open", "fixed", "ignored"]


@router.get("/products")
def list_products(user: User = Depends(current_user), db: Session = Depends(get_db)):
    counts = dict(db.execute(select(CVEProduct.product_id, func.count()).where(CVEProduct.status == "open")
                             .group_by(CVEProduct.product_id)).all())
    rows = db.scalars(select(Product).where(Product.user_id == user.id).order_by(Product.id.desc()))
    return [dump(p) | {"open_cves": counts.get(p.id, 0)} for p in rows]


def _save_product(db: Session, user: User, p: Product, body: ProductIn, action: str) -> dict:
    data = {k: v.strip() if isinstance(v, str) else v for k, v in body.model_dump().items()}
    if not data["name"]:
        raise HTTPException(422, "Product name is required")
    if data["cpe"] and not split_cpe(data["cpe"]):
        raise HTTPException(422, "CPE must look like cpe:2.3:a:vendor:product:version:…")
    for k, v in data.items():
        setattr(p, k, v)
    db.add(p)
    audit(db, user.email, action, " ".join(x for x in (p.vendor, p.name, p.version) if x))
    db.commit()
    if p.active:
        try:
            sync_product(db, p)
            db.commit()
        except IntegrityError:  # the daily job linked the same CVE a moment ago
            db.rollback()
    return dump(p)


@router.post("/products", status_code=201)
def add_product(body: ProductIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return _save_product(db, user, Product(user_id=user.id), body, "product.add")


@router.put("/products/{id_}")
def edit_product(id_: int, body: ProductIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return _save_product(db, user, owned(db, Product, id_, user), body, "product.edit")


@router.delete("/products/{id_}")
def delete_product(id_: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    p = owned(db, Product, id_, user)
    audit(db, user.email, "product.delete", f"{p.vendor} {p.name} {p.version}".strip())
    db.delete(p)
    db.commit()
    return {"ok": True}


@router.get("/cpe-suggest")
def cpe_suggest(q: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Vendor/product pairs seen in CVE data, best match first."""
    q = slug(q)
    if len(q) < 2:
        return []
    n = func.count().label("n")
    rows = db.execute(select(CpeRange.vendor, CpeRange.product, n)
                      .where(CpeRange.product.startswith(q, autoescape=True))
                      .group_by(CpeRange.vendor, CpeRange.product).order_by((CpeRange.product == q).desc(), n.desc())
                      .limit(10)).all()
    return [{"vendor": v, "product": p, "cves": c} for v, p, c in rows]


@router.get("/vulns")
def list_vulns(page: int = Page, product: int | None = None, status: Literal["open", "fixed", "ignored", ""] = "open",
               sort: Literal["cvss", "epss", "published"] = "cvss", kev: bool = False, q: str = "",
               user: User = Depends(current_user), db: Session = Depends(get_db)):
    stmt = (select(CVEProduct, CVE, Product).join(CVE, CVE.id == CVEProduct.cve_id)
            .join(Product, Product.id == CVEProduct.product_id).where(Product.user_id == user.id))
    if product:
        stmt = stmt.where(Product.id == product)
    if status:
        stmt = stmt.where(CVEProduct.status == status)
    if kev:
        stmt = stmt.where(CVE.kev)
    if q:
        stmt = stmt.where(or_(func.lower(CVE.id).contains(q.lower(), autoescape=True),
                              func.lower(CVE.summary).contains(q.lower(), autoescape=True)))
    stmt = stmt.order_by(getattr(CVE, sort).desc().nulls_last(), CVEProduct.id.desc())
    return paginate(db, stmt, page, lambda link, c, p: dump(c, "references") | {
        "link_id": link.id, "status": link.status, "matched_on": link.matched_on,
        "product_id": p.id, "product": " ".join(x for x in (p.vendor, p.name, p.version) if x)})


@router.patch("/vulns/{id_}")
def update_vuln(id_: int, body: LinkPatch, user: User = Depends(current_user), db: Session = Depends(get_db)):
    link = db.get(CVEProduct, id_)
    if link is None or link.product.user_id != user.id:
        raise HTTPException(404, "Not found")
    link.status = body.status
    if body.status == "open":  # do not alert about changes made while it was closed
        link.seen_severity, link.seen_kev = link.cve.severity, link.cve.kev
    audit(db, user.email, "cve.status", f"{link.cve_id} on {link.product.name}: {body.status}")
    db.commit()
    return {"ok": True}


@router.get("/cves/{id_}")
def get_cve(id_: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    c = db.get(CVE, id_.upper())
    if not c:
        raise HTTPException(404, "This CVE is not in the local database")
    affected = db.scalars(select(CpeRange).where(CpeRange.cve_id == c.id).order_by(CpeRange.id).limit(200))
    links = db.execute(select(CVEProduct, Product).join(Product).where(
        CVEProduct.cve_id == c.id, Product.user_id == user.id)).all()
    return dump(c) | {
        "affected": [dump(a, "id", "cve_id") for a in affected],
        "links": [{"link_id": x.id, "status": x.status, "matched_on": x.matched_on,
                   "product": " ".join(s for s in (p.vendor, p.name, p.version) if s)} for x, p in links]}
