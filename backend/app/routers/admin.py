import secrets
from datetime import timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import security
from ..db import get_db, now
from ..models import (CVE, Alert, AuditLog, CVEProduct, Finding, Indicator, JobRun, LoginSession, NotificationLog,
                      Product, RansomVictim, User)
from ..services.matching import priority
from ..services.notify import explain, is_configured, retry_failed, send_mail
from ..validation import Email, OptionalEmail
from .common import Page, dump, owned, paginate
from .ransom import victims_per_day

router = APIRouter(prefix="/api")
JOB_NAMES = ("cve", "older_cves", "ransomware", "groups", "indicators", "email", "retention")


# --- dashboard and inbox (every user) ---
@router.get("/dashboard")
def dashboard(user: User = Depends(security.current_user), db: Session = Depends(get_db)):
    def count(stmt):
        return db.scalar(select(func.count()).select_from(stmt.subquery()))
    vulns = (select(CVE.id).join(CVEProduct).join(Product)
             .where(Product.user_id == user.id, CVEProduct.status == "open").distinct())
    sure = CVEProduct.confidence == "confirmed"
    top = db.execute(select(CVE, Product).join(CVEProduct, CVEProduct.cve_id == CVE.id)
                     .join(Product, Product.id == CVEProduct.product_id)
                     .where(Product.user_id == user.id, CVEProduct.status == "open", sure)
                     .order_by(priority().desc(), CVEProduct.id.desc()).limit(6)).all()
    mine = select(Finding, Indicator).join(Indicator).where(Indicator.user_id == user.id, Finding.status == "new")
    return {
        "indicators": count(select(Indicator.id).where(Indicator.user_id == user.id, Indicator.active)),
        "new_findings": count(select(Finding.id).join(Indicator).where(Indicator.user_id == user.id, Finding.status == "new")),
        "products": count(select(Product.id).where(Product.user_id == user.id, Product.active)),
        "open_cves": count(vulns.where(sure)), "possible_cves": count(vulns.where(~sure)),
        "kev_cves": count(vulns.where(sure, CVE.kev)),
        "victims_week": count(select(RansomVictim.id).where(RansomVictim.discovered >= now() - timedelta(days=7))),
        "top_cves": [dump(c, "references") | {"product": p.name} for c, p in top],
        "recent_findings": [dump(f, "content_hash") | {"indicator": i.value}
                            for f, i in db.execute(mine.order_by(Finding.id.desc()).limit(6))],
        "victims_per_day": victims_per_day(db),
        "cve_loaded": bool(db.scalar(select(CVE.id).limit(1))),
    }


@router.get("/alerts")
def alerts(page: int = Page, unread: bool = False, type: Literal["", "finding", "cve", "victim"] = "",
           severity: Literal["", "low", "medium", "high", "critical"] = "", q: str = "",
           user: User = Depends(security.current_user), db: Session = Depends(get_db)):
    stmt = select(Alert).where(Alert.user_id == user.id, Alert.in_app)
    if unread:
        stmt = stmt.where(~Alert.is_read)
    if type:
        stmt = stmt.where(Alert.type == type)
    if severity:
        stmt = stmt.where(Alert.severity == severity)
    if q:
        stmt = stmt.where(func.lower(Alert.title + " " + Alert.message).contains(q.lower(), autoescape=True))
    return paginate(db, stmt.order_by(Alert.id.desc()), page, dump)


@router.get("/alerts/unread")
def unread_count(user: User = Depends(security.current_user), db: Session = Depends(get_db)):
    """The number on the menu, plus whether emails are getting through."""
    def count(*where):
        return db.scalar(select(func.count()).select_from(Alert).where(Alert.user_id == user.id, *where))
    last = db.scalar(select(NotificationLog).where(NotificationLog.user_id == user.id).order_by(NotificationLog.id.desc()).limit(1))
    ready = is_configured(db)
    return {"count": count(Alert.in_app, ~Alert.is_read), "email_wanted": user.email_alerts, "email_ready": ready,
            "email_waiting": count(Alert.email_status == "pending"),
            "email_error": last.error if ready and last and last.status == "failed" else ""}


class AlertPatch(BaseModel):
    is_read: bool


@router.post("/alerts/read-all")
def read_all(user: User = Depends(security.current_user), db: Session = Depends(get_db)):
    db.execute(update(Alert).where(Alert.user_id == user.id).values(is_read=True))
    db.commit()
    return {"ok": True}


@router.patch("/alerts/{id_}")
def mark(id_: int, body: AlertPatch, user: User = Depends(security.current_user), db: Session = Depends(get_db)):
    owned(db, Alert, id_, user).is_read = body.is_read
    db.commit()
    return {"ok": True}


@router.delete("/alerts")
def clear_alerts(user: User = Depends(security.current_user), db: Session = Depends(get_db)):
    """Clears read alerts only, so nothing disappears unseen."""
    db.execute(delete(Alert).where(Alert.user_id == user.id, Alert.in_app, Alert.is_read, Alert.email_status != "pending"))
    db.commit()
    return {"ok": True}


# --- settings ---
NEED_ADDRESS = {"smtp.gmail.com", "smtp-mail.outlook.com", "smtp.office365.com", "smtp.mail.yahoo.com", "smtp.mail.me.com"}


class SettingsIn(BaseModel):
    smtp_host: str = Field("", max_length=253)
    smtp_port: int = Field(587, ge=1, le=65535)
    smtp_tls: Literal["starttls", "ssl", "none"] = "starttls"
    smtp_user: str = Field("", max_length=254)
    smtp_from: OptionalEmail = ""
    public_url: str = Field("http://localhost:8000", max_length=300, pattern=r"^https?://\S+$")
    retention_days: int = Field(90, ge=1, le=3650)
    # Secrets: null keeps the stored value, "" removes it.
    smtp_password: str | None = Field(None, max_length=500)
    ransomware_live_key: str | None = Field(None, max_length=500)
    hibp_key: str | None = Field(None, max_length=500)


@router.get("/settings")
def get_settings(user: User = Depends(security.admin_user), db: Session = Depends(get_db)):
    out = {}
    for key in security.DEFAULTS:
        value = security.get_setting(db, key)
        out[key] = bool(value) if key in security.SECRET_KEYS else value
    return out


@router.put("/settings")
def put_settings(body: SettingsIn, user: User = Depends(security.admin_user), db: Session = Depends(get_db)):
    if body.smtp_tls == "none" and body.smtp_user and body.smtp_host not in ("localhost", "127.0.0.1"):
        raise HTTPException(422, "Without encryption the email password could be read on the way. Choose STARTTLS or TLS.")
    if body.smtp_user and "@" not in body.smtp_user and body.smtp_host.strip().lower() in NEED_ADDRESS:
        raise HTTPException(422, "The username for this mail server is your full email address, for example name@gmail.com.")
    changed = []
    for key, value in body.model_dump().items():
        if key in security.API_KEYS and value:
            value = value.strip()
            if not value.isascii() or not value.isprintable() or " " in value:
                raise HTTPException(422, "That does not look like an API key. Copy only the key itself, without spaces.")
        if value is not None and str(value) != security.get_setting(db, key):
            security.set_setting(db, key, str(value))
            changed.append(key)
    if changed:
        security.audit(db, user.email, "settings.update", ", ".join(changed))
    if any(k.startswith("smtp_") for k in changed):
        retry_failed(db)
    db.commit()
    return get_settings(user, db)


@router.post("/settings/test-email")
def test_email(user: User = Depends(security.admin_user), db: Session = Depends(get_db)):
    to = user.notify_email or user.email
    try:
        send_mail(db, to, "[CTI] Test email", "Email delivery works.", "<p>Email delivery works.</p>")
    except Exception as e:
        raise HTTPException(502, security.redact(db, explain(e))) from e
    return {"sent_to": to}


# --- users ---
class UserIn(BaseModel):
    email: Email
    role: Literal["admin", "analyst"] = "analyst"


class UserPatch(BaseModel):
    role: Literal["admin", "analyst"] | None = None
    is_active: bool | None = None
    reset_password: bool = False


def _user(u: User) -> dict:
    return dump(u, "password_hash")


@router.get("/users")
def users(user: User = Depends(security.admin_user), db: Session = Depends(get_db)):
    return [_user(u) for u in db.scalars(select(User).order_by(User.id))]


@router.post("/users", status_code=201)
def add_user(body: UserIn, user: User = Depends(security.admin_user), db: Session = Depends(get_db)):
    password = secrets.token_urlsafe(12)
    row = User(email=body.email, role=body.role, password_hash=security.hash_password(password))
    db.add(row)
    security.audit(db, user.email, "user.add", f"{body.email} ({body.role})")
    try:
        db.commit()
    except IntegrityError as e:
        db.rollback()
        raise HTTPException(409, "That email already has an account") from e
    return _user(row) | {"password": password}


def _other(db: Session, id_: int, user: User) -> User:
    row = db.get(User, id_)
    if not row:
        raise HTTPException(404, "Not found")
    if row.id == user.id:  # also guarantees that at least one admin remains
        raise HTTPException(409, "You cannot change your own account here")
    return row


@router.patch("/users/{id_}")
def edit_user(id_: int, body: UserPatch, user: User = Depends(security.admin_user), db: Session = Depends(get_db)):
    row, extra = _other(db, id_, user), {}
    if body.role:
        row.role = body.role
    if body.is_active is not None:
        row.is_active = body.is_active
    if body.reset_password:
        extra["password"] = secrets.token_urlsafe(12)
        row.password_hash = security.hash_password(extra["password"])
    if body.reset_password or not row.is_active:
        db.execute(delete(LoginSession).where(LoginSession.user_id == row.id))
    security.audit(db, user.email, "user.edit", f"{row.email}: {body.model_dump(exclude_defaults=True)}")
    db.commit()
    return _user(row) | extra


@router.delete("/users/{id_}")
def delete_user(id_: int, user: User = Depends(security.admin_user), db: Session = Depends(get_db)):
    """Erases the account and everything it owns."""
    row = _other(db, id_, user)
    db.execute(update(AuditLog).where(AuditLog.actor == row.email).values(actor=f"deleted user {row.id}", detail=""))
    db.execute(update(AuditLog).where(AuditLog.detail.contains(row.email, autoescape=True))
               .values(detail=f"deleted user {row.id}"))
    security.audit(db, user.email, "user.delete", f"deleted user {row.id}")
    db.delete(row)
    db.commit()
    return {"ok": True}


# --- operations ---
@router.get("/audit")
def audit_log(page: int = Page, user: User = Depends(security.admin_user), db: Session = Depends(get_db)):
    return paginate(db, select(AuditLog).order_by(AuditLog.id.desc()), page, dump)


@router.get("/email-log")
def email_log(page: int = Page, user: User = Depends(security.admin_user), db: Session = Depends(get_db)):
    return paginate(db, select(NotificationLog).order_by(NotificationLog.id.desc()), page, dump)


@router.get("/jobs")
def jobs(user: User = Depends(security.admin_user), db: Session = Depends(get_db)):
    return [dump(db.get(JobRun, n) or JobRun(name=n, requested=False, message="")) for n in JOB_NAMES]


@router.post("/jobs/{name}/run")
def run_job(name: Literal["cve", "ransomware", "retention"], user: User = Depends(security.admin_user),
            db: Session = Depends(get_db)):
    row = db.get(JobRun, name) or JobRun(name=name)
    row.requested = True
    db.add(row)
    security.audit(db, user.email, "job.run", name)
    db.commit()
    return {"ok": True}


@router.get("/healthz")
def healthz(db: Session = Depends(get_db)):
    db.execute(select(1))
    return {"ok": True}
