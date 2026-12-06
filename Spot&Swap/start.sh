#!/usr/bin/env bash
# Spot&Swap: start the local app on Mac or Linux.
# First run: creates a private Python environment and installs 3 packages (needs internet once).
set -e
cd "$(dirname "$0")"
PORT="${PORT:-8000}"
URL="http://127.0.0.1:$PORT"

PY="$(command -v python3 || command -v python || true)"
if [ -z "$PY" ]; then
  echo "Python 3.9 or newer is needed: https://www.python.org/downloads/"
  exit 1
fi

if [ ! -d .venv ]; then
  echo "First run: setting up (about a minute)..."
  "$PY" -m venv .venv
fi
. .venv/bin/activate
python -m pip install -q --disable-pip-version-check -r api/requirements.txt

echo ""
echo "  Spot&Swap is running at  $URL"
echo "  API docs:                $URL/docs"
echo "  Press Ctrl+C to stop."
echo ""

# open the browser once the server is up
( sleep 2
  if command -v open >/dev/null 2>&1; then open "$URL"
  elif command -v xdg-open >/dev/null 2>&1; then xdg-open "$URL"
  fi ) >/dev/null 2>&1 &

cd api
exec python -m uvicorn main:app --host 127.0.0.1 --port "$PORT"
