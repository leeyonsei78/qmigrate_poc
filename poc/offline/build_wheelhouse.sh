#!/usr/bin/env bash
# Build an offline wheelhouse on an internet-connected staging workstation.
# The output folder (offline/wheelhouse) is copied to the air-gapped network
# through the approved import-media procedure (CD/USB/Data Diode).
#
# Usage:
#   bash offline/build_wheelhouse.sh
#   TARGET_PYTHON=3.12 TARGET_PLATFORM=manylinux_2_34_x86_64 bash offline/build_wheelhouse.sh
#
# NOTE: the wheelhouse shipped in this PoC was built for Linux x86_64 (manylinux)
# CPython 3.12. Rebuild it for the actual target OS / Python version used by the
# financial institution's air-gapped servers.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WHEELHOUSE="${HERE}/wheelhouse"
mkdir -p "${WHEELHOUSE}"

python3 -m pip download \
  --only-binary=:all: \
  --dest "${WHEELHOUSE}" \
  -r "${HERE}/requirements-lock.txt" \
  -r "${HERE}/requirements-dev-lock.txt"

echo "Wheelhouse written to ${WHEELHOUSE}"
ls -la "${WHEELHOUSE}"
