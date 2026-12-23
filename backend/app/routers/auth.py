from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from .. import config, security
from ..db import get_db, now
from ..models import LoginSession, User
from ..services.alerts import preferences
from ..validation import OptionalEmail

router = APIRouter(prefix="/api")


Level = Literal["off", "low", "medium", "high", "critical"]


class Login(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=1000)


class Profile(BaseModel):
    notify_email: OptionalEmail
    email_alerts: bool
    alert_prefs: dict[Literal["finding", "cve", "victim"], dict[Literal["app", "email"], Level]] | None = None


class PasswordChange(BaseModel):
    current: str = Field(max_length=1000)
    new: str = Field(min_length=12, max_length=1000)


def _me(u: User) -> dict:
    return {"id": u.id, "email": u.email, "role": u.role, "notify_email": u.notify_email, "email_alerts": u.email_alerts,
            "alert_prefs": preferences(u)}


def _set_cookie(response: Response, token: str) -> None:
    response.set_cookie(security.COOKIE, token, max_age=config.SESSION_HOURS * 3600, httponly=True,
                        secure=config.COOKIE_SECURE, samesite="strict")


@router.post("/login")
def login(body: Login, request: Request, response: Response, db: Session = Depends(get_db)):
    email = body.email.strip().lower()
    keys = (f"ip:{request.client.host if request.client else '?'}", f"email:{email}")
    security.throttle_login(*keys)
    user = db.scalar(select(User).where(User.email == email))
    ok = security.check_password(body.password, user.password_hash if user else None)
    if not ok or not user.is_active:
        security.audit(db, email, "login.failed")
        db.commit()
        raise HTTPException(401, "Wrong email or password")
    security.clear_throttle(*keys)
    db.execute(delete(LoginSession).where(LoginSession.expires_at < now()))
    token = security.start_session(db, user)
    security.audit(db, user.email, "login")
    db.commit()
    _set_cookie(response, token)
    return _me(user)


@router.post("/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    security.end_session(db, request.cookies.get(security.COOKIE, ""))
    db.commit()
    response.delete_cookie(security.COOKIE)
    return {"ok": True}


@router.get("/me")
def me(user: User = Depends(security.current_user)):
    return _me(user)


@router.put("/me")
def update_me(body: Profile, user: User = Depends(security.current_user), db: Session = Depends(get_db)):
    user.notify_email, user.email_alerts = body.notify_email, body.email_alerts
    if body.alert_prefs is not None:
        user.alert_prefs = {k: {**v, **body.alert_prefs.get(k, {})} for k, v in preferences(user).items()}
    db.commit()
    return _me(user)


@router.post("/me/password")
def change_password(body: PasswordChange, response: Response, user: User = Depends(security.current_user),
                    db: Session = Depends(get_db)):
    security.throttle_login(f"pw:{user.id}")
    if not security.check_password(body.current, user.password_hash):
        raise HTTPException(400, "Current password is wrong")
    user.password_hash = security.hash_password(body.new)
    db.execute(delete(LoginSession).where(LoginSession.user_id == user.id))  # sign out everywhere else
    token = security.start_session(db, user)
    security.audit(db, user.email, "password.change")
    db.commit()
    _set_cookie(response, token)
    return {"ok": True}
