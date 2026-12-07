#!/usr/bin/env bash
# Builds the php2shell-lab clone image. Regenerates the php.ini overlay from the
# captured phpinfo first, so the image can never drift from the evidence.
set -euo pipefail

IMAGE="${IMAGE:-php2shell-lab:8.3.6-vuln}"
REFERENCE="${REFERENCE:-../phpinfo.html}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

if [[ ! -f "$REFERENCE" ]]; then
    echo "error: reference phpinfo not found at $REFERENCE" >&2
    exit 1
fi

echo "[1/2] regenerating php.ini overlay from $REFERENCE"
python3 -I tools/gen-ini.py "$REFERENCE" -o build/99-php2shell-lab.ini

echo "[2/2] building $IMAGE"
# PIN_BASE=1 downgrades base packages to the snapshot date so glibc's allocator
# matches the target's era. Pass PIN_BASE=0 if that resolution fails.
${SUDO:-sudo} docker build \
    --build-arg "BASE_IMAGE=${BASE_IMAGE:-ubuntu:noble-20241118.1}" \
    --build-arg "PIN_BASE=${PIN_BASE:-1}" \
    -t "$IMAGE" \
    -f Dockerfile \
    .

echo
echo "built $IMAGE - start it with ./run.sh"
