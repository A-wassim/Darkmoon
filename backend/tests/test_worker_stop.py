"""Ctrl+C reaches the worker twice: from the terminal and from run.sh. It must stop every time."""
import os
import signal
import subprocess
import sys

SCRIPT = """
from app import worker
from app.db import Base, engine
Base.metadata.create_all(engine)
worker.JOBS = {"x": (lambda db: None, None)}
print("ready", flush=True)
worker.main()
"""


def start(tmp_path, n):
    env = os.environ | {"DATA_DIR": str(tmp_path / str(n)), "DATABASE_URL": f"sqlite:///{tmp_path}/{n}/t.db"}
    return subprocess.Popen([sys.executable, "-c", SCRIPT], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def test_signals_in_quick_succession(tmp_path):
    workers = [start(tmp_path, n) for n in range(6)]
    hung = 0
    for w in workers:
        w.stdout.readline()
        while "worker started" not in w.stderr.readline():
            pass
        for _ in range(300):  # many more than in real life, to hit the bad moment
            for s in (signal.SIGINT, signal.SIGTERM):
                if w.poll() is None:
                    w.send_signal(s)
    for w in workers:
        try:
            w.wait(8)
        except subprocess.TimeoutExpired:
            hung += 1
            w.kill()
            w.wait()
    assert hung == 0, f"{hung} of {len(workers)} workers never stopped"
