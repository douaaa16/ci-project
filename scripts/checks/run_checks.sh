#!/usr/bin/env bash
set -euo pipefail

PHASE="${1:-before}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PYTHON_BIN="${PYTHON:-$(command -v python3 || command -v python)}"

exec "${PYTHON_BIN}" -B "${ROOT_DIR}/scripts/checks/run_attacks.py" "${PHASE}"
