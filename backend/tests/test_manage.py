import os
import subprocess
import sys
from types import SimpleNamespace

import pytest

from app import config, manage
from app.db import Base, engine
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
        c.exec_driver_sql("INSERT INTO alembic_version VALUES ('0005')")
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


@pytest.mark.parametrize("url", ["sqlite", "server"])
def test_update_from_first_version_keeps_data(url, tmp_path):
    """A real 0001 database with data in it, upgraded by the command run.sh uses."""
    env = os.environ | {"DATA_DIR": str(tmp_path / "data"), "BACKUP_DIR": str(tmp_path / "b")}
    if url == "sqlite":
        env["DATABASE_URL"] = f"sqlite:///{tmp_path}/data/cti.db"
    elif engine.dialect.name == "sqlite":
        pytest.skip("no server database")
    else:
        Base.metadata.drop_all(engine)
    script = '''
import sys
from alembic import command
from alembic.config import Config
from sqlalchemy import text
from app.db import Base, engine
from app import manage
cfg = Config(); cfg.set_main_option("script_location", str(manage.BACKEND / "migrations"))
command.upgrade(cfg, "0001")
with engine.begin() as c:
    for q in ["INSERT INTO users (id,email,password_hash,role,is_active,notify_email,email_alerts,created_at) VALUES (1,'a','h','admin',true,'',true,'2026-01-01')",
              "INSERT INTO products (id,user_id,vendor,name,version,cpe,context,active,created_at) VALUES (1,1,'f5','nginx','1','','',true,'2026-01-01')",
              "INSERT INTO cves (id,summary,severity,vector,published,modified,kev,\\"references\\") VALUES ('CVE-1','s','high','','2026-01-01','2026-01-01',false,'[]')",
              "INSERT INTO cve_products (id,cve_id,product_id,matched_on,status,seen_severity,seen_kev,created_at) VALUES (1,'CVE-1',1,'m','ignored','high',false,'2026-01-01')",
              """INSERT INTO ransom_groups (name,altname,description,yara,notes) VALUES ('akira','','d','[{"filename":"a.yar","content":"rule a"}]','null')""",
              "INSERT INTO ransom_groups (name,altname,description) VALUES ('play','','')",
              "INSERT INTO job_runs (name,requested,message) VALUES ('cve',false,'')"]:
        c.execute(text(q))
manage.migrate(None); manage.migrate(None)
from app.db import SessionLocal
from app.models import CVEProduct, JobRun, Product, RansomFile, RansomGroup, User
from app.services.alerts import preferences
with SessionLocal() as db:
    x, p = db.query(CVEProduct).one(), db.query(Product).one()
    assert (x.status, x.confidence, x.current, x.reviewed) == ("ignored", "possible", True, False)
    f = db.query(RansomFile).one()
    assert (f.group_name, f.kind, f.name, f.content) == ("akira", "yara", "a.yar", "rule a") and db.get(RansomGroup, "akira").description == "d"
    assert preferences(db.query(User).one())["cve"] == {"app": "low", "email": "low"}
    assert (p.importance, p.osv, p.purl) == ("normal", {}, "") and db.query(JobRun).one().requested
'''
    r = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=60, env=env)
    assert r.returncode == 0, r.stderr[-1500:]
    if url == "sqlite":
        assert len(list((tmp_path / "b").iterdir())) == 1  # backed up once, before the update
    else:
        Base.metadata.drop_all(engine)
        with engine.begin() as c:
            c.exec_driver_sql("DROP TABLE alembic_version")
