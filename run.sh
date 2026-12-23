#!/usr/bin/env bash
# Runs the platform without Docker: ./run.sh [admin-email]
set -euo pipefail
cd "$(dirname "$0")"
if [ ! -x .venv/bin/uvicorn ]; then
  python3 -m venv .venv
  .venv/bin/pip install -q -r backend/requirements.txt
fi
PY="$PWD/.venv/bin/python"
cd backend
"$PY" -m app.manage migrate
if ! "$PY" -m app.manage has-users; then
  email="${1:-}"
  [ -n "$email" ] || read -rp "Email for the first admin account: " email
  "$PY" -m app.manage create-admin "$email"
fi
"$PY" -m app.worker &
worker=$!
trap 'kill $worker 2>/dev/null; wait $worker 2>/dev/null || true' EXIT
echo "Open http://localhost:${PORT:-8000}  (Ctrl+C to stop)"
"$PY" -m uvicorn app.main:app --host 127.0.0.1 --port "${PORT:-8000}" --log-level warning
