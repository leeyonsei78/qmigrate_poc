#!/usr/bin/env bash
# Install Q-Migrate PoC dependencies with ZERO network access (air-gapped host).
# Usage (from poc/):
#   bash offline/install_offline.sh            # runtime + test deps
#   bash offline/install_offline.sh --runtime  # runtime only
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WHEELHOUSE="${HERE}/wheelhouse"

if [ "${1:-}" = "--runtime" ]; then
  python3 -m pip install --no-index --find-links "${WHEELHOUSE}" -r "${HERE}/requirements-lock.txt"
else
  python3 -m pip install --no-index --find-links "${WHEELHOUSE}" -r "${HERE}/requirements-lock.txt" -r "${HERE}/requirements-dev-lock.txt"
fi

echo "Offline install complete (no network used)."
