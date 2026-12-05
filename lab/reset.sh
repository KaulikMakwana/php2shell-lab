#!/usr/bin/env bash
# Returns the lab to a byte-identical starting state.
#
# Memory-corruption work needs a deterministic initial heap. Restarting a mutated
# container is not equivalent: accumulated allocator state shifts layout and makes
# a trigger that fired once stop firing for reasons unrelated to the exploit.
set -euo pipefail

NAME="${NAME:-php2shell-lab}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "destroying $NAME"
${SUDO:-sudo} docker rm -f "$NAME" >/dev/null 2>&1 || true

if [[ "${KEEP_CORES:-0}" != "1" ]]; then
    echo "clearing cores (KEEP_CORES=1 to preserve)"
    rm -f "$HERE"/cores/* 2>/dev/null || true
fi

exec "$HERE/run.sh"
