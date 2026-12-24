"""Background worker: python -m app.worker. A lock makes sure only one runs."""
import fcntl
import logging
import signal
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

from . import config
from .db import SessionLocal, now
from .models import JobRun
from .security import redact
from .services import darkweb, groups, matching, notify, ransomware

log = logging.getLogger("cti.worker")
TICK_SECONDS = 10
RETRY = timedelta(minutes=30)
# name -> (function, interval). None means every tick; the function decides whether anything is due.
JOBS = {
    "cve": (matching.run, timedelta(hours=24)),
    "older_cves": (matching.lookup_missing, None),
    "ransomware": (ransomware.run, timedelta(hours=1)),
    "groups": (groups.collect, None),
    "indicators": (darkweb.run_due, None),
    "email": (notify.send_pending, None),
    "retention": (darkweb.purge, timedelta(hours=24)),
}


def lock_worker():
    """Hold the returned file for as long as the lock is needed. None if a worker already runs.

    The system drops the lock when the process ends, even after a crash, so it never goes stale.
    """
    config.ensure_data_dir()
    f = open(config.DATA_DIR / "worker.lock", "w")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        f.close()
        return None
    return f


def is_due(run: JobRun | None, interval: timedelta | None) -> bool:
    if interval is None or run is None or run.requested:
        return True
    if run.finished_at is None:
        return True
    if run.ok_at is None or run.ok_at < run.finished_at:  # last run failed
        return now() - run.finished_at > min(RETRY, interval)
    return now() - run.ok_at > interval


def execute(name: str) -> None:
    func, interval = JOBS[name]
    started = now()
    with SessionLocal() as db:
        run = db.get(JobRun, name) or JobRun(name=name)
        if interval is not None:
            run.started_at, run.requested = started, False
            db.add(run)
            db.commit()
        try:
            message, ok = func(db), True
        except Exception as e:
            db.rollback()
            log.error("job %s failed\n%s", name, redact(db, traceback.format_exc()))
            message, ok = redact(db, f"{type(e).__name__}: {e}")[:1000], False
        if message is None:  # nothing was due
            return
        log.info("job %s: %s", name, message)
        run = db.get(JobRun, name) or JobRun(name=name)
        run.started_at, run.finished_at, run.message = started, now(), message
        if ok:
            run.ok_at = run.finished_at
        db.add(run)
        db.commit()


def run_job(name: str) -> None:
    """execute() reports what goes wrong inside a job. This catches the rest, such as a locked database."""
    try:
        execute(name)
    except Exception:
        log.exception("could not run job %s", name)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # its URLs contain watched email addresses
    lock = lock_worker()
    if lock is None:
        raise SystemExit("The platform is already running with this data folder. Stop it first.")
    # A plain flag, not a threading.Event: a second signal during Event.set() would lock up for good.
    stop = []
    for s in (signal.SIGINT, signal.SIGTERM):
        signal.signal(s, lambda *_: stop.append(True))
    running = {}
    log.info("worker started")
    with ThreadPoolExecutor(len(JOBS)) as pool:
        while not stop:
            try:
                with SessionLocal() as db:
                    due = [n for n, (_, every) in JOBS.items() if is_due(db.get(JobRun, n), every)]
                for name in due:
                    if name not in running or running[name].done():
                        running[name] = pool.submit(run_job, name)
            except Exception:
                log.exception("scheduler tick failed")
            wake = time.monotonic() + TICK_SECONDS
            while not stop and time.monotonic() < wake:
                time.sleep(0.3)
        log.info("stopping after current jobs finish")
    lock.close()


if __name__ == "__main__":
    main()
