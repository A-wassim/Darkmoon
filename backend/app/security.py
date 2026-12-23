import base64
import hashlib
import os
import secrets
import threading
import time
from datetime import timedelta

import bcrypt
from cryptography.fernet import Fernet
from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from . import config
from .db import get_db, now
from .models import AuditLog, LoginSession, Setting, User

COOKIE = "cti_session"


# --- passwords ---
def _prehash(password: str) -> bytes:
    # bcrypt only takes 72 bytes; hashing first keeps long passphrases fully significant.
    return base64.b64encode(hashlib.sha256(password.encode()).digest())


def hash_password(password: str) -> str:
    return bcrypt.hashpw(_prehash(password), bcrypt.gensalt()).decode()


_DUMMY = hash_password("no-such-user")


def check_password(password: str, stored: str | None) -> bool:
    ok = bcrypt.checkpw(_prehash(password), (stored or _DUMMY).encode())
    return ok and stored is not None


# --- encrypted settings ---
def _fernet() -> Fernet:
    path = config.DATA_DIR / "secret.key"
    if not path.exists():
        config.DATA_DIR.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f"secret.{secrets.token_hex(4)}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(Fernet.generate_key())
        try:
            os.link(tmp, path)  # atomic: API and worker may both start first
        except FileExistsError:
            pass
        os.unlink(tmp)
    return Fernet(path.read_bytes())


SECRET_KEYS = {"smtp_password", "ransomware_live_key", "hibp_key"}
DEFAULTS = {
    "smtp_host": "", "smtp_port": "587", "smtp_tls": "starttls", "smtp_user": "", "smtp_password": "",
    "smtp_from": "", "public_url": "http://localhost:8000", "retention_days": "90",
    "ransomware_live_key": "", "hibp_key": "",
}


def get_setting(db: Session, key: str) -> str:
    row = db.get(Setting, key)
    if row is None or not row.value:
        return DEFAULTS.get(key, "")
    return _fernet().decrypt(row.value.encode()).decode() if key in SECRET_KEYS else row.value


def set_setting(db: Session, key: str, value: str) -> None:
    if key in SECRET_KEYS and value:
        value = _fernet().encrypt(value.encode()).decode()
    db.merge(Setting(key=key, value=value))


# --- sessions ---
def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def start_session(db: Session, user: User) -> str:
    token = secrets.token_urlsafe(32)
    db.add(LoginSession(token_hash=_hash_token(token), user_id=user.id,
                        expires_at=now() + timedelta(hours=config.SESSION_HOURS)))
    return token


def end_session(db: Session, token: str) -> None:
    row = db.get(LoginSession, _hash_token(token))
    if row:
        db.delete(row)


def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    token = request.cookies.get(COOKIE)
    row = db.get(LoginSession, _hash_token(token)) if token else None
    user = db.get(User, row.user_id) if row and row.expires_at > now() else None
    if not user or not user.is_active:
        raise HTTPException(401, "Please sign in")
    return user


def admin_user(user: User = Depends(current_user)) -> User:
    if user.role != "admin":
        raise HTTPException(403, "Admins only")
    return user


# --- login throttling (one API process, so memory is enough) ---
_attempts: dict[str, list[float]] = {}
_lock = threading.Lock()
WINDOW, LIMIT = 900, 10


def throttle_login(*keys: str) -> None:
    t = time.monotonic()
    with _lock:
        if len(_attempts) > 10000:
            for k in [k for k, v in _attempts.items() if t - v[-1] > WINDOW]:
                del _attempts[k]
        for key in keys:
            recent = [x for x in _attempts.get(key, []) if t - x < WINDOW]
            if len(recent) >= LIMIT:
                raise HTTPException(429, "Too many attempts. Try again in 15 minutes.")
            _attempts[key] = recent + [t]


def clear_throttle(*keys: str) -> None:
    with _lock:
        for key in keys:
            _attempts.pop(key, None)


def audit(db: Session, actor: str, action: str, detail: str = "") -> None:
    db.add(AuditLog(actor=actor, action=action, detail=detail))
