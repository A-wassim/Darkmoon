#!/usr/bin/env bash
# Runs the platform without Docker: ./run.sh [admin-email]
set -euo pipefail
umask 077  # new files are readable by this account only
cd "$(dirname "$0")"
# Install on the first start and whenever the list changes. The hashes make pip refuse altered packages.
if ! cmp -s backend/requirements.txt .venv/installed.txt; then
  echo "Installing the required packages..."
  if ! .venv/bin/python -m pip --version >/dev/null 2>&1 && ! python3 -m venv .venv; then
    echo "Python's venv module is missing. On Ubuntu or Debian: sudo apt install python3-venv" >&2
    exit 1
  fi
  .venv/bin/python -m pip install -q --require-hashes -r backend/requirements.txt
  cp backend/requirements.txt .venv/installed.txt
fi
PY="$PWD/.venv/bin/python"
PORT="${PORT:-8000}"
cd backend
if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then
  echo "Port $PORT is already in use. Is the platform already running?" >&2
  exit 1
fi
"$PY" -m app.manage migrate
if ! "$PY" -m app.manage has-users; then
  email="${1:-}"
  [ -n "$email" ] || read -rp "Email for the first admin account: " email
  "$PY" -m app.manage create-admin "$email"
fi

"$PY" -m app.worker &
worker=$!
"$PY" -m uvicorn app.main:app --host 127.0.0.1 --port "$PORT" --log-level warning \
  --no-proxy-headers --no-server-header &
web=$!
stopping=
trap 'stopping=1' INT TERM HUP
echo "Open http://localhost:$PORT  (Ctrl+C to stop)"

# If either half stops, stop the other too: a website without its worker would look fine but monitor nothing.
code=0
wait -n "$worker" "$web" || code=$?
[ -n "$stopping" ] || echo "The worker or the web server stopped unexpectedly. Shutting down." >&2
kill "$worker" "$web" 2>/dev/null || true
echo "Stopping. A running job may need a moment to finish..."
for _ in $(seq 240); do
  kill -0 "$worker" 2>/dev/null || kill -0 "$web" 2>/dev/null || break
  sleep 0.5 || true
done
kill -9 "$worker" "$web" 2>/dev/null || true  # after two minutes; the database undoes anything half done
wait 2>/dev/null || true
[ -z "$stopping" ] || { echo "Stopped."; exit 0; }
[ "$code" -ne 0 ] || code=1
exit "$code"
