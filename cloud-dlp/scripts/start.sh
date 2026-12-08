#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
PYTHON=${PYTHON:-python3}
if ! "$PYTHON" - <<'CHECK'
from importlib.metadata import version, PackageNotFoundError
from pathlib import Path
import sys
try:
    for line in Path("requirements.txt").read_text().splitlines():
        package, expected = line.split("==")
        if version(package) != expected:
            sys.exit(1)
except PackageNotFoundError:
    sys.exit(1)
CHECK
then
  "$PYTHON" -m venv .venv
  PYTHON=.venv/bin/python
  "$PYTHON" -m pip install -r requirements.txt
fi
if [ ! -s frontend/dist/index.html ]; then
  npm ci --prefix frontend
  npm run build --prefix frontend
fi
"$PYTHON" -m scripts.verify
"$PYTHON" -m backend.benchmark
if [ "${1:-}" = "--check" ]; then exit 0; fi
exec "$PYTHON" -m backend.app serve --port "${PORT:-8000}"
