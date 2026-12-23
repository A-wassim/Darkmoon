"""Maintenance commands: python -m app.manage <command>"""
import argparse
import secrets
import sqlite3
from datetime import datetime
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import select

from . import config
from .db import SessionLocal, engine
from .models import User
from .security import hash_password
from .validation import email as valid_email

BACKEND = Path(__file__).resolve().parents[1]


def migrate(_) -> None:
    cfg = Config()
    cfg.set_main_option("script_location", str(BACKEND / "migrations"))
    command.upgrade(cfg, "head")


def create_admin(args) -> None:
    """Creates an admin, or resets the password of an existing account and makes it an admin."""
    address, password = valid_email(args.email), secrets.token_urlsafe(12)
    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == address)) or User(email=address)
        user.role, user.is_active, user.password_hash = "admin", True, hash_password(password)
        db.add(user)
        db.commit()
    print(f"Admin account ready\n  email:    {address}\n  password: {password}\nChange the password under Settings.")


def has_users(_) -> None:
    with SessionLocal() as db:
        raise SystemExit(0 if db.scalar(select(User.id).limit(1)) else 1)


def backup(args) -> None:
    if engine.dialect.name != "sqlite":
        raise SystemExit("PostgreSQL: use pg_dump, see the README")
    out = Path(args.dir)
    out.mkdir(parents=True, exist_ok=True)
    target = out / f"cti-{datetime.now():%Y%m%d-%H%M%S}.db"
    src, dst = sqlite3.connect(engine.url.database), sqlite3.connect(target)
    src.backup(dst)
    dst.close()
    target.chmod(0o600)
    print(f"{target}\nKeep {config.DATA_DIR / 'secret.key'} with it: saved API keys cannot be read without it.")


def main() -> None:
    parser = argparse.ArgumentParser(prog="app.manage")
    sub = parser.add_subparsers(required=True)
    sub.add_parser("migrate").set_defaults(func=migrate)
    sub.add_parser("has-users").set_defaults(func=has_users)
    p = sub.add_parser("create-admin")
    p.add_argument("email")
    p.set_defaults(func=create_admin)
    p = sub.add_parser("backup")
    p.add_argument("--dir", default=str(config.ROOT / "backups"))
    p.set_defaults(func=backup)
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
