from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..db import get_db, now
from ..models import Finding, Indicator, User, WatchedPage
from ..security import admin_user, audit, current_user, get_setting
from ..services.darkweb import FetchError, check_url
from ..validation import indicator_value
from .common import Page, dump, owned, paginate

router = APIRouter(prefix="/api")


class IndicatorIn(BaseModel):
    type: Literal["email", "username", "domain", "keyword", "group"]
    value: str = Field(max_length=500)
    schedule: Literal["hourly", "daily", "weekly"] = "daily"
    severity: Literal["auto", "low", "medium", "high", "critical"] = "auto"
    active: bool = True
    note: str = Field("", max_length=2000)


class FindingPatch(BaseModel):
    status: Literal["new", "reviewed", "false_positive", "ignored"] | None = None
    locked: bool | None = None


class PageIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    url: str = Field(max_length=1000)
    active: bool = True


@router.get("/indicators")
def list_indicators(user: User = Depends(current_user), db: Session = Depends(get_db)):
    counts = dict(db.execute(select(Finding.indicator_id, func.count()).where(Finding.status == "new")
                             .group_by(Finding.indicator_id)).all())
    rows = db.scalars(select(Indicator).where(Indicator.user_id == user.id).order_by(Indicator.id.desc()))
    return [dump(i) | {"new_findings": counts.get(i.id, 0)} for i in rows]


def _save_indicator(db: Session, user: User, ind: Indicator, body: IndicatorIn, action: str) -> dict:
    try:
        value = indicator_value(body.type, body.value)
    except ValueError as e:
        raise HTTPException(422, f"Value {e}") from e
    if ind.id is None or (ind.type, ind.value) != (body.type, value) or (body.active and not ind.active):
        ind.next_run = now()
    for k, v in (body.model_dump() | {"value": value}).items():
        setattr(ind, k, v)
    db.add(ind)
    audit(db, user.email, action, f"{ind.type}: {ind.value}")
    try:
        db.commit()
    except IntegrityError as e:
        db.rollback()
        raise HTTPException(409, "You already monitor this indicator") from e
    return dump(ind)


@router.post("/indicators", status_code=201)
def add_indicator(body: IndicatorIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return _save_indicator(db, user, Indicator(user_id=user.id), body, "indicator.add")


@router.put("/indicators/{id_}")
def edit_indicator(id_: int, body: IndicatorIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ind = owned(db, Indicator, id_, user)
    if ind.type != body.type:
        raise HTTPException(422, "The type cannot change. Add a new indicator instead.")
    return _save_indicator(db, user, ind, body, "indicator.edit")


@router.post("/indicators/{id_}/run")
def run_indicator(id_: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    owned(db, Indicator, id_, user).next_run = now()
    db.commit()
    return {"ok": True}


@router.delete("/indicators/{id_}")
def delete_indicator(id_: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ind = owned(db, Indicator, id_, user)
    audit(db, user.email, "indicator.delete", f"{ind.type}: {ind.value}")
    db.delete(ind)
    db.commit()
    return {"ok": True}


def _finding(f: Finding, i: Indicator) -> dict:
    return dump(f, "content_hash") | {"indicator": i.value, "indicator_type": i.type}


@router.get("/findings")
def list_findings(page: int = Page, indicator: int | None = None, status: str = "", source: str = "", q: str = "",
                  user: User = Depends(current_user), db: Session = Depends(get_db)):
    stmt = select(Finding, Indicator).join(Indicator).where(Indicator.user_id == user.id)
    stmt = stmt.where(Finding.status == status) if status else stmt.where(Finding.status != "expired")
    if indicator:
        stmt = stmt.where(Finding.indicator_id == indicator)
    if source:
        stmt = stmt.where(Finding.source == source)
    if q:
        stmt = stmt.where(func.lower(Finding.title + " " + Finding.snippet).contains(q.lower(), autoescape=True))
    return paginate(db, stmt.order_by(Finding.seen_at.desc(), Finding.id.desc()), page, _finding)


@router.get("/finding-sources")
def finding_sources(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return list(db.scalars(select(Finding.source).join(Indicator).where(Indicator.user_id == user.id)
                           .distinct().order_by(Finding.source)))


def _own_finding(db: Session, id_: int, user: User) -> Finding:
    f = db.get(Finding, id_)
    if f is None or f.indicator.user_id != user.id:
        raise HTTPException(404, "Not found")
    return f


@router.get("/findings/{id_}")
def get_finding(id_: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    f = _own_finding(db, id_, user)
    return _finding(f, f.indicator)


@router.patch("/findings/{id_}")
def update_finding(id_: int, body: FindingPatch, user: User = Depends(current_user), db: Session = Depends(get_db)):
    f = _own_finding(db, id_, user)
    if f.status == "expired":
        raise HTTPException(409, "This finding has expired")
    if body.status:
        f.status = body.status
    if body.locked is not None:
        f.locked = body.locked
    audit(db, user.email, "finding.update", f"#{f.id} {f.status}{' (kept)' if f.locked else ''}")
    db.commit()
    return _finding(f, f.indicator)


@router.get("/sources")
def sources(user: User = Depends(current_user), db: Session = Depends(get_db)):
    has_key = bool(get_setting(db, "hibp_key"))
    return {
        "builtin": [
            {"name": "Ransomware leak sites", "covers": "All indicator types", "ready": True,
             "note": "Posts on ransomware leak sites, collected by Ransomware.live"},
            {"name": "Have I Been Pwned: breached sites", "covers": "Domains", "ready": True,
             "note": "Tells you if the site itself was breached"},
            {"name": "Have I Been Pwned: accounts", "covers": "Emails", "ready": has_key,
             "note": "" if has_key else "Needs an API key (Admin → Settings)"},
        ],
        "pages": [dump(p) for p in db.scalars(select(WatchedPage).order_by(WatchedPage.id))],
    }


def _save_page(db: Session, user: User, page: WatchedPage, body: PageIn, action: str) -> dict:
    try:
        check_url(body.url)
    except (FetchError, ValueError) as e:
        raise HTTPException(422, str(e)) from e
    page.name, page.url, page.active = body.name, body.url, body.active
    db.add(page)
    audit(db, user.email, action, body.url)
    try:
        db.commit()
    except IntegrityError as e:
        db.rollback()
        raise HTTPException(409, "That page is already watched") from e
    return dump(page)


@router.post("/pages", status_code=201)
def add_page(body: PageIn, user: User = Depends(admin_user), db: Session = Depends(get_db)):
    return _save_page(db, user, WatchedPage(), body, "page.add")


@router.put("/pages/{id_}")
def edit_page(id_: int, body: PageIn, user: User = Depends(admin_user), db: Session = Depends(get_db)):
    page = db.get(WatchedPage, id_)
    if not page:
        raise HTTPException(404, "Not found")
    return _save_page(db, user, page, body, "page.edit")


@router.delete("/pages/{id_}")
def delete_page(id_: int, user: User = Depends(admin_user), db: Session = Depends(get_db)):
    page = db.get(WatchedPage, id_)
    if not page:
        raise HTTPException(404, "Not found")
    audit(db, user.email, "page.delete", page.url)
    db.delete(page)
    db.commit()
    return {"ok": True}
