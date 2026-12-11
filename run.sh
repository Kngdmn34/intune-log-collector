#!/usr/bin/env bash
# Intune Log Bot - Linux/macOS launcher
# Usage:
#   ./run.sh run -o /tmp/intune-bundle --zip
#   ./run.sh collect
#   ./run.sh diagnose -i /tmp/intune-bundle
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHONPATH="${SCRIPT_DIR}${PYTHONPATH:+:$PYTHONPATH}"

if command -v python3 >/dev/null 2>&1; then
  PY=python3
elif command -v python >/dev/null 2>&1; then
  PY=python
else
  echo "Python 3.9+ is required but was not found on PATH." >&2
  exit 1
fi

exec "$PY" -m intune_log_collector "$@"
