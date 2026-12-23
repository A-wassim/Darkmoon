import csv
import io
import re
from datetime import timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field
from sqlalchemy import case, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..db import get_db, now
from ..models import CVE, CVEProduct, IoC, Product, RansomFile, RansomGroup, RansomVictim, User, VictimRule
from ..security import audit, current_user, get_setting
from ..services.groups import activity, fetch_group
from ..services.ransomware import Api
from .common import Page, dump, owned, paginate

router = APIRouter(prefix="/api/ransom")


@router.get("/victims")
def victims(page: int = Page, group: str = "", country: str = "", industry: str = "", days: int = 0, q: str = "",
            user: User = Depends(current_user), db: Session = Depends(get_db)):
    stmt = select(RansomVictim)
    if group:
        stmt = stmt.where(RansomVictim.group_name == group.lower())
    if country:
        stmt = stmt.where(RansomVictim.country == country.upper())
    if industry:
        stmt = stmt.where(RansomVictim.industry == industry)
    if 0 < days <= 3650:
        stmt = stmt.where(RansomVictim.discovered >= now() - timedelta(days=days))
    if q:
        cols = (RansomVictim.victim, RansomVictim.domain, RansomVictim.industry, RansomVictim.group_name)
        stmt = stmt.where(or_(*(func.lower(c).contains(q.lower(), autoescape=True) for c in cols)))
    return paginate(db, stmt.order_by(RansomVictim.discovered.desc(), RansomVictim.id.desc()), page, dump)


@router.get("/victims/{id_}")
def victim(id_: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    v = db.get(RansomVictim, id_)
    if not v:
        raise HTTPException(404, "Not found")
    return dump(v)


@router.get("/filters")
def filters(user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Countries and industries that occur, most common first."""
    def values(col):
        return list(db.scalars(select(col).where(col != "").group_by(col).order_by(func.count().desc(), col)))
    return {"countries": values(RansomVictim.country), "industries": values(RansomVictim.industry)}


class RuleIn(BaseModel):
    country: str = Field("", max_length=10)
    industry: str = Field("", max_length=120)
    group_name: str = Field("", max_length=120)


@router.get("/rules")
def rules(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return [dump(r, "after_id") for r in db.scalars(select(VictimRule).where(VictimRule.user_id == user.id).order_by(VictimRule.id))]


@router.post("/rules", status_code=201)
def add_rule(body: RuleIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    rule = VictimRule(user_id=user.id, country=body.country.strip().upper(), industry=body.industry.strip(),
                      group_name=body.group_name.strip().lower(), after_id=db.scalar(select(func.max(RansomVictim.id))) or 0)
    if not (rule.country or rule.industry or rule.group_name):
        raise HTTPException(422, "Choose at least a country, an industry or a group. All victims together would be about 60 alerts a day.")
    db.add(rule)
    audit(db, user.email, "victim_alert.add", ", ".join(x for x in (rule.country, rule.industry, rule.group_name) if x))
    try:
        db.commit()
    except IntegrityError as e:
        db.rollback()
        raise HTTPException(409, "You already have this alert") from e
    return dump(rule, "after_id")


@router.delete("/rules/{id_}")
def delete_rule(id_: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    rule = owned(db, VictimRule, id_, user)
    audit(db, user.email, "victim_alert.delete", ", ".join(x for x in (rule.country, rule.industry, rule.group_name) if x))
    db.delete(rule)
    db.commit()
    return {"ok": True}


@router.get("/dashboard")
def dashboard(days: Literal["30", "90", "365"] = "30", group: str = "", user: User = Depends(current_user), db: Session = Depends(get_db)):
    return activity(db, int(days), group.lower())


@router.get("/groups")
def groups(page: int = Page, q: str = "", sort: Literal["active", "victims", "name"] = "active", files: Literal["", "yara", "note"] = "",
           user: User = Depends(current_user), db: Session = Depends(get_db)):
    recent = func.sum(case((RansomVictim.discovered >= now() - timedelta(days=30), 1), else_=0))
    counts = (select(RansomVictim.group_name, func.count().label("n"), recent.label("recent")).group_by(RansomVictim.group_name).subquery())
    stmt = select(RansomGroup, counts.c.n, counts.c.recent).outerjoin(counts, counts.c.group_name == RansomGroup.name)
    if q:
        stmt = stmt.where(func.lower(RansomGroup.name + " " + RansomGroup.altname).contains(q.lower(), autoescape=True))
    if files:
        stmt = stmt.where(RansomGroup.name.in_(select(RansomFile.group_name).where(RansomFile.kind == files)))
    order = {"active": [func.coalesce(counts.c.recent, 0).desc()], "victims": [func.coalesce(counts.c.n, 0).desc()], "name": []}[sort]
    return paginate(db, stmt.order_by(*order, RansomGroup.name), page,
                    lambda g, n, last30: dump(g, "profile", "description") | {"tracked_victims": n or 0, "recent_victims": last30 or 0})


def _group(db: Session, name: str) -> RansomGroup:
    g = db.get(RansomGroup, name.lower())
    if not g:
        raise HTTPException(404, "Not found")
    return g


def _detail(db: Session, g: RansomGroup, user: User) -> dict:
    n = db.scalar(select(func.count()).select_from(RansomVictim).where(RansomVictim.group_name == g.name))
    iocs = db.scalar(select(func.count()).select_from(IoC).where(IoC.group_name == g.name))
    files = db.scalars(select(RansomFile).where(RansomFile.group_name == g.name).order_by(RansomFile.name)).all()
    ids = (g.profile or {}).get("cves", [])
    stored = set(db.scalars(select(CVE.id).where(CVE.id.in_(ids))))
    mine: dict[str, list[str]] = {}
    for cve_id, vendor, name in db.execute(select(CVEProduct.cve_id, Product.vendor, Product.name).join(Product).where(
            CVEProduct.cve_id.in_(ids), CVEProduct.status == "open", Product.user_id == user.id)):
        mine.setdefault(cve_id, []).append(f"{vendor} {name}".strip())
    pro = bool(get_setting(db, "ransomware_live_key"))
    old = g.detail_at is None or g.detail_at < now() - timedelta(days=7) or (pro and not g.detail_pro)
    return dump(g) | {"tracked_victims": n, "ioc_count": iocs, "pro": pro, "outdated": old,
                      "cves": [{"id": i, "stored": i in stored, "products": mine.get(i, [])} for i in ids],
                      "yara": [dump(f) for f in files if f.kind == "yara"], "notes": [dump(f) for f in files if f.kind == "note"]}


@router.get("/groups/{name}")
def group(name: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return _detail(db, _group(db, name), user)


@router.post("/groups/{name}/refresh")
def refresh(name: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """With a key the details are fetched right away. The free API is too slow for that, so the worker does it next."""
    g = _group(db, name)
    key = get_setting(db, "ransomware_live_key")
    if _detail(db, g, user)["outdated"]:
        if key:
            try:
                with Api(key) as api:
                    fetch_group(db, g, api)
            except Exception as e:
                db.rollback()
                raise HTTPException(502, f"Could not fetch group details: {e}") from e
        elif g.wanted_at is None:
            g.wanted_at = now()
            db.commit()
    return _detail(db, g, user)


@router.get("/files")
def files(page: int = Page, kind: Literal["yara", "note"] = "yara", group: str = "", q: str = "",
          user: User = Depends(current_user), db: Session = Depends(get_db)):
    stmt = select(RansomFile).where(RansomFile.kind == kind)
    if group:
        stmt = stmt.where(RansomFile.group_name == group.lower())
    if q:
        stmt = stmt.where(or_(*(func.lower(c).contains(q.lower(), autoescape=True)
                                for c in (RansomFile.name, RansomFile.group_name, RansomFile.content))))
    out = paginate(db, stmt.order_by(RansomFile.group_name, RansomFile.name), page, lambda f: dump(f, "content") | {"length": len(f.content)})
    return out | {"pro": bool(get_setting(db, "ransomware_live_key"))}


def _file(db: Session, id_: int) -> RansomFile:
    f = db.get(RansomFile, id_)
    if not f:
        raise HTTPException(404, "Not found")
    return f


@router.get("/files/{id_}")
def file(id_: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return dump(_file(db, id_))


def _download(content: str, name: str, mime: str) -> Response:
    return Response(content, media_type=mime, headers={"Content-Disposition": f'attachment; filename="{re.sub(r"[^A-Za-z0-9._-]+", "_", name)}"'})


@router.get("/files/{id_}/download")
def download(id_: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    f = _file(db, id_)
    name = f.name if "." in f.name else f.name + (".yar" if f.kind == "yara" else ".txt")
    return _download(f.content, f"{f.group_name}-{name}", "text/plain; charset=utf-8")


def _iocs(type: str, group: str, q: str):
    stmt = select(IoC)
    if type:
        stmt = stmt.where(IoC.type == type)
    if group:
        stmt = stmt.where(IoC.group_name == group.lower())
    if q:
        stmt = stmt.where(func.lower(IoC.value).contains(q.lower(), autoescape=True))
    return stmt.order_by(IoC.id.desc())


@router.get("/iocs")
def iocs(page: int = Page, type: str = "", group: str = "", q: str = "",
         user: User = Depends(current_user), db: Session = Depends(get_db)):
    kinds = list(db.scalars(select(IoC.type).distinct().order_by(IoC.type)))
    return paginate(db, _iocs(type, group, q), page, dump) | {"types": kinds}


@router.get("/iocs.csv")
def iocs_csv(type: str = "", group: str = "", q: str = "", user: User = Depends(current_user), db: Session = Depends(get_db)):
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["type", "value", "group", "source", "confidence", "added"])
    for i in db.scalars(_iocs(type, group, q)):
        # A leading quote stops spreadsheets from running a value as a formula.
        cells = ["'" + x if x[:1] in ("=", "+", "-", "@", "\t", "\r") else x for x in (i.type, i.value, i.group_name, i.source)]
        w.writerow([*cells, i.confidence, i.created_at.date().isoformat()])
    return _download(out.getvalue(), "iocs.csv", "text/csv; charset=utf-8")


def victims_per_day(db: Session, days: int = 30) -> list[dict]:
    start = (now() - timedelta(days=days - 1)).replace(hour=0, minute=0, second=0, microsecond=0)
    counts = {(start + timedelta(days=i)).date(): 0 for i in range(days)}
    for d in db.scalars(select(RansomVictim.discovered).where(RansomVictim.discovered >= start)):
        if d.date() in counts:
            counts[d.date()] += 1
    return [{"day": d.isoformat(), "count": n} for d, n in counts.items()]
