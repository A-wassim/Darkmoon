"""Maintenance commands: python -m app.manage <command>"""
import argparse
import os
import secrets
import shutil
import sqlite3
from datetime import datetime
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import delete, select

from . import config
from .db import SessionLocal, engine
from .models import LoginSession, User
from .security import hash_password
from .validation import email as valid_email
from .worker import lock_worker

BACKEND = Path(__file__).resolve().parents[1]
BACKUPS = Path(os.getenv("BACKUP_DIR", config.ROOT / "backups"))


def migrate(_) -> None:
    """Updates the database structure. An existing SQLite database is backed up first."""
    cfg = Config()
    cfg.set_main_option("script_location", str(BACKEND / "migrations"))
    if engine.dialect.name == "sqlite" and Path(engine.url.database).exists():
        with engine.connect() as c:
            current = MigrationContext.configure(c).get_current_revision()
        if current and current != ScriptDirectory.from_config(cfg).get_current_head():
            print(f"Updating the database. Backup saved to {_backup_to(BACKUPS)}")
    command.upgrade(cfg, "head")


def create_admin(args) -> None:
    """Creates an admin, or resets the password of an existing account and makes it an admin."""
    address, password = valid_email(args.email), secrets.token_urlsafe(12)
    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == address)) or User(email=address)
        user.role, user.is_active, user.password_hash = "admin", True, hash_password(password)
        db.add(user)
        db.flush()
        db.execute(delete(LoginSession).where(LoginSession.user_id == user.id))  # whoever is still signed in, is out
        db.commit()
    print(f"Admin account ready\n  email:    {address}\n  password: {password}\nChange the password under My account.")


def has_users(_) -> None:
    with SessionLocal() as db:
        raise SystemExit(0 if db.scalar(select(User.id).limit(1)) else 1)


def _need_sqlite() -> None:
    if engine.dialect.name != "sqlite":
        raise SystemExit("This command is for SQLite. For PostgreSQL see docs/USAGE.md, section Docker.")


def _copy_db(source: Path, target: Path) -> None:
    """SQLite's own backup, which is safe while the app is running."""
    src, dst = sqlite3.connect(f"{source.resolve().as_uri()}?mode=ro", uri=True, timeout=60), sqlite3.connect(target, timeout=60)
    try:
        src.backup(dst)
    finally:
        src.close()
        dst.close()


def _check_db(path: Path) -> None:
    try:
        db = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
        try:
            ok = db.execute("PRAGMA quick_check").fetchone()[0] == "ok"
            db.execute("SELECT version_num FROM alembic_version").fetchone()
            db.execute("SELECT count(*) FROM users").fetchone()
        finally:
            db.close()
    except sqlite3.Error as e:
        raise SystemExit(f"{path} is not a usable backup: {e}") from e
    if not ok:
        raise SystemExit(f"{path} is damaged")


def _backup_to(folder: Path) -> Path:
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = folder / f"cti-{datetime.now():%Y%m%d-%H%M%S-%f}"
    target.mkdir(mode=0o700)
    _copy_db(Path(engine.url.database), target / "cti.db")
    _check_db(target / "cti.db")
    key = config.DATA_DIR / "secret.key"
    if key.exists():
        shutil.copy2(key, target / "secret.key")
    return target


def backup(args) -> None:
    _need_sqlite()
    print(f"Backup saved and checked: {_backup_to(Path(args.dir))}\n"
          "Keep it private: it holds your data and the key to your saved passwords.")


def restore(args) -> None:
    """Replaces the current database. The current one is backed up first."""
    _need_sqlite()
    source = Path(args.backup)
    _check_db(source / "cti.db")
    lock = lock_worker()
    if lock is None:
        raise SystemExit("The platform is running. Stop it first (Ctrl+C where run.sh runs).")
    with lock:
        if not args.yes and input("Replace the current database with this backup? Type yes: ").strip() != "yes":
            raise SystemExit("Nothing changed")
        current = Path(engine.url.database)
        if current.exists():
            print(f"Current data saved to {_backup_to(Path(args.dir))}")
        _copy_db(source / "cti.db", current)
        if (source / "secret.key").exists():
            shutil.copy2(source / "secret.key", config.DATA_DIR / "secret.key")
        migrate(args)
    print("Restored. Start the platform again with ./run.sh")


def main() -> None:
    parser = argparse.ArgumentParser(prog="app.manage")
    sub = parser.add_subparsers(required=True)
    sub.add_parser("migrate").set_defaults(func=migrate)
    sub.add_parser("has-users").set_defaults(func=has_users)
    p = sub.add_parser("create-admin")
    p.add_argument("email")
    p.set_defaults(func=create_admin)
    p = sub.add_parser("backup")
    p.add_argument("--dir", default=str(BACKUPS))
    p.set_defaults(func=backup)
    p = sub.add_parser("restore")
    p.add_argument("backup", help="a folder made by the backup command")
    p.add_argument("--dir", default=str(BACKUPS), help="where to save the current data first")
    p.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    p.set_defaults(func=restore)
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
