from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..db import get_db, now
from ..models import IoC, RansomGroup, RansomVictim, User, VictimRule
from ..security import audit, current_user, get_setting
from ..services.ransomware import refresh_group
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


@router.get("/groups")
def groups(page: int = Page, q: str = "", user: User = Depends(current_user), db: Session = Depends(get_db)):
    counts = (select(RansomVictim.group_name, func.count().label("n")).group_by(RansomVictim.group_name).subquery())
    stmt = select(RansomGroup, counts.c.n).outerjoin(counts, counts.c.group_name == RansomGroup.name)
    if q:
        stmt = stmt.where(func.lower(RansomGroup.name + " " + RansomGroup.altname).contains(q.lower(), autoescape=True))
    stmt = stmt.order_by(func.coalesce(counts.c.n, 0).desc(), RansomGroup.name)
    return paginate(db, stmt, page, lambda g, n: dump(g, "yara", "notes", "description") | {"tracked_victims": n or 0})


def _group(db: Session, name: str) -> RansomGroup:
    g = db.get(RansomGroup, name.lower())
    if not g:
        raise HTTPException(404, "Not found")
    return g


def _detail(db: Session, g: RansomGroup) -> dict:
    n = db.scalar(select(func.count()).select_from(RansomVictim).where(RansomVictim.group_name == g.name))
    iocs = db.scalar(select(func.count()).select_from(IoC).where(IoC.group_name == g.name))
    return dump(g) | {"tracked_victims": n, "ioc_count": iocs, "pro": bool(get_setting(db, "ransomware_live_key"))}


@router.get("/groups/{name}")
def group(name: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return _detail(db, _group(db, name))


@router.post("/groups/{name}/refresh")
def refresh(name: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Notes, YARA rules and IoCs are fetched on demand and kept for a day."""
    g = _group(db, name)
    if g.detail_at is None or g.detail_at < now() - timedelta(days=1):
        try:
            refresh_group(db, g)
        except Exception as e:
            db.rollback()
            raise HTTPException(502, f"Could not fetch group details: {e}") from e
    return _detail(db, g)


@router.get("/iocs")
def iocs(page: int = Page, type: str = "", group: str = "", q: str = "",
         user: User = Depends(current_user), db: Session = Depends(get_db)):
    stmt = select(IoC)
    if type:
        stmt = stmt.where(IoC.type == type)
    if group:
        stmt = stmt.where(IoC.group_name == group.lower())
    if q:
        stmt = stmt.where(func.lower(IoC.value).contains(q.lower(), autoescape=True))
    return paginate(db, stmt.order_by(IoC.id.desc()), page, dump)


def victims_per_day(db: Session, days: int = 30) -> list[dict]:
    start = (now() - timedelta(days=days - 1)).replace(hour=0, minute=0, second=0, microsecond=0)
    counts = {(start + timedelta(days=i)).date(): 0 for i in range(days)}
    for d in db.scalars(select(RansomVictim.discovered).where(RansomVictim.discovered >= start)):
        if d.date() in counts:
            counts[d.date()] += 1
    return [{"day": d.isoformat(), "count": n} for d, n in counts.items()]
