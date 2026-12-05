#!/usr/bin/env bash
# Starts the lab target with containment flags that are load-bearing, not cosmetic.
set -euo pipefail

IMAGE="${IMAGE:-php2shell-lab:8.3.6-vuln}"
NAME="${NAME:-php2shell-lab}"
PORT="${PORT:-8081}"
# [SEC] Bind address. Default is loopback (safe). For cross-host DoS testing,
#       override with your LAN IP:  BIND=<your-lan-ip> ./run.sh
#       This image is a known-unpatched RCE-class target: expose it on a TRUSTED
#       LAN only, and restore loopback when finished.
BIND="${BIND:-127.0.0.1}"
# [SEC] Container memory cap. The CVE-2026-109618 DoS exhausts RAM (each request
#       forces an allocation up to memory_limit); this cap makes the OOM-killer fire
#       INSIDE the container instead of freezing the host VM.
MEM="${MEM:-768m}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CORES="$HERE/cores"

mkdir -p "$CORES"

${SUDO:-sudo} docker rm -f "$NAME" >/dev/null 2>&1 || true

# [SEC] No --privileged and no docker socket mount, so code execution inside the
#       container cannot trivially become code execution on the host.
# [SEC] SYS_PTRACE only - the single capability gdb needs to attach to a worker.
# [SEC] Host networking deliberately NOT used; the container keeps its own netns.
${SUDO:-sudo} docker run -d \
    --name "$NAME" \
    --hostname localhost \
    -p "${BIND}:${PORT}:80" \
    --memory "$MEM" --memory-swap "$MEM" \
    --cap-add=SYS_PTRACE \
    --ulimit core=-1 \
    -v "$CORES:/var/cache/apache2/cores" \
    "$IMAGE"

echo "lab running: http://${BIND}:${PORT}/dashboard/phpinfo.php   (mem cap ${MEM})"
echo "cores land in: $CORES"
echo
echo "attack from another host:  python3 poc.py -u http://${BIND}:${PORT} --dos --authorized"
echo "expose on LAN:             BIND=<your-lan-ip> ./run.sh"
echo "shell in:                  ${SUDO:-sudo} docker exec -it $NAME bash"
echo "apache log:                ${SUDO:-sudo} docker exec $NAME tail -f /var/log/apache2/error.log"
