import subprocess
import sys
from types import SimpleNamespace

import pytest

from app import config, manage
from app.db import engine
from app.models import User
from app.security import get_setting, set_setting
from app.worker import lock_worker

sqlite_only = pytest.mark.skipif(engine.dialect.name != "sqlite", reason="SQLite commands")


@pytest.fixture
def versioned(db):
    """The test tables are made without Alembic, so mark them as migrated."""
    with engine.begin() as c:
        c.exec_driver_sql("DROP TABLE IF EXISTS alembic_version")
        c.exec_driver_sql("CREATE TABLE alembic_version (version_num VARCHAR(32) PRIMARY KEY)")
        c.exec_driver_sql("INSERT INTO alembic_version VALUES ('0001')")
    yield db
    db.close()
    with engine.begin() as c:
        c.exec_driver_sql("DROP TABLE alembic_version")


def args(tmp_path, backup=None):
    return SimpleNamespace(dir=str(tmp_path / "b"), backup=str(backup), yes=True)


@sqlite_only
def test_backup_and_restore_round_trip(versioned, make_user, tmp_path):
    db = versioned
    make_user("a@example.com")
    set_setting(db, "smtp_password", "hunter22")
    db.commit()
    manage.backup(args(tmp_path))
    saved = next((tmp_path / "b").iterdir())
    assert saved.stat().st_mode & 0o077 == 0 and (saved / "secret.key").exists()
    make_user("b@example.com")
    (config.DATA_DIR / "secret.key").unlink()
    db.close()
    manage.restore(args(tmp_path, saved))
    assert [u.email for u in db.query(User)] == ["a@example.com"] and get_setting(db, "smtp_password") == "hunter22"
    assert len(list((tmp_path / "b").iterdir())) == 2  # the replaced data was kept


@sqlite_only
def test_restore_refuses_bad_files_and_a_running_platform(versioned, make_user, tmp_path):
    make_user("a@example.com")
    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / "cti.db").write_text("not a database, just some text that is long enough to be read as a header")
    with pytest.raises(SystemExit, match="not a usable backup"):
        manage.restore(args(tmp_path, bad))
    manage.backup(args(tmp_path))
    with lock_worker(), pytest.raises(SystemExit, match="running"):
        manage.restore(args(tmp_path, next((tmp_path / "b").iterdir())))
    assert versioned.query(User).count() == 1


def test_second_worker_refuses_to_start():
    with lock_worker():
        r = subprocess.run([sys.executable, "-m", "app.worker"], capture_output=True, text=True, timeout=30)
        assert r.returncode == 1 and "already running" in r.stderr
    again = lock_worker()
    assert again
    again.close()


def test_data_folder_is_private():
    config.DATA_DIR.chmod(0o755)
    config.ensure_data_dir()
    assert config.DATA_DIR.stat().st_mode & 0o777 == 0o700
