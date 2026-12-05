# php2shell-lab clone — PHP2Shell research target

Local, offline replica of `php2shell-lab` built from its `phpinfo()` output, for
research into **CVE-2026-109618 / CVE-2026-109619 (PHP2Shell)**.

> **This image is deliberately vulnerable.** It pins PHP to a pre-patch revision
> on purpose. Never publish it, never bind it to a routable interface, never run
> it outside this lab. `run.sh` binds `127.0.0.1` only — that is load-bearing.

## Why it is vulnerable

Ubuntu reuses the upstream version string `8.3.6` across every revision of its
`php8.3` package, so `PHP Version` tells you nothing about patch state. What
distinguishes them is the build:

| | Revision | Build Date |
|---|---|---|
| php2shell-lab (and this lab) | `8.3.6-0ubuntu0.24.04.3` | `Dec  2 2024 12:36:18` |
| Patched (USN-8948-1) | `8.3.6-0ubuntu0.24.04.13` | Oct 2026 |

The revision was identified by extracting `libphp8.3.so` from each candidate
`.deb` and reading the compiled-in `__DATE__ __TIME__` literal, not by guessing
from publication dates. `.2` was built Sep 30 2024 and `.4` Mar 19 2025; only
`.3` carries `Dec  2 2024 12:36:18`, matching the target exactly.

The image pins apt to `snapshot.ubuntu.com/ubuntu/20250115T000000Z` — an archive
snapshot from ~21 months before the fix existed — on an era-matched base image
(`ubuntu:noble-20241118.1`). The rolling `ubuntu:24.04` tag cannot be used: it
carries 2026 packages whose libs the snapshot's `libncurses6`/`perl` refuse. apt cannot resolve to the patched
build because, at that snapshot, it had not been written. Every PHP package is
additionally held with `apt-mark hold`.

## Conditions reproduced from the target

Each of these was read out of the target's `phpinfo()`, not guessed:

| Condition | Value | Relevance |
|---|---|---|
| SAPI | `Apache 2.0 Handler` (mod_php, prefork) | Highest-risk SAPI per the advisories |
| `session.upload_progress.enabled` | `On` | Trigger path for the upload-progress UAF |
| `memory_limit` | `128M` | Finite limit makes the OOM condition reachable |
| `MaxConnectionsPerChild` | `0` | Workers never recycle — maximises stale-state window |
| `post_max_size` / `upload_max_filesize` | `8M` / `2M` | Request-size envelope |
| `disable_functions` / `open_basedir` | empty / unset | Nothing blocked post-exploitation |

## Layout

```
Dockerfile                 pinned image; asserts revision + extension set at build
build.sh / run.sh / reset.sh
build/99-php2shell-lab.ini         GENERATED - 251 directives, appended to php.ini
                           (not conf.d: that would report 35 parsed files, not 34)
build/expected-confd.txt   the target's 34 conf.d files; build fails on mismatch
build/apache-php2shell-lab.conf    prefork, MaxConnectionsPerChild 0, timeouts, cores
build/entrypoint.sh        MariaDB on the target's socket path, then Apache
tools/gen-ini.py           phpinfo HTML -> php.ini overlay
tools/verify-fidelity.py   diffs the running lab against the target, classifies deltas
www/                       synthesized dashboard (lab-marked) + phpinfo.php
cores/                     core dumps, bind-mounted so they outlive the container
```

`99-php2shell-lab.ini` is generated, never hand-edited. Hand-transcribing 251 directives
is how a fidelity bug gets baked in and later blamed on the exploit.

## Use

```bash
./build.sh                 # PIN_BASE=0 ./build.sh  if the base downgrade fails
./run.sh                   # http://127.0.0.1:8081/
python3 -I tools/verify-fidelity.py
./reset.sh                 # destroy and recreate — pristine heap
```

`verify-fidelity.py` fetches the container's `phpinfo()`, diffs it against the
captured target page, and sorts every difference into **volatile** (request
counters), **environmental** (container-inherent), or **unexplained**. It exits
non-zero if a hard assertion fails or any unexplained delta remains, so fidelity
is demonstrated rather than asserted.

## Debugging

`run.sh` grants `SYS_PTRACE` and `--ulimit core=-1`; Apache's `CoreDumpDirectory`
points at the bind-mounted `cores/`. No host sysctl change is needed — vegeta's
`kernel.core_pattern` is already the plain filename `core` rather than a pipe
handler, so dumps are written inside the container.

```bash
sudo docker exec -it php2shell-lab bash
sudo docker exec php2shell-lab tail -f /var/log/apache2/error.log
gdb /usr/sbin/apache2 cores/core.<pid>
```

`gdb` / `strace` / `ltrace` are in the image. Debug symbols are **not** —
`php8.3-dbgsym` lives on `ddebs.ubuntu.com`, which the snapshot service does not
mirror, so symbol-level traces would need that sourced separately.

## Known fidelity gaps

Not closable, and stated so results are not over-read:

- **Kernel.** Containers share the host kernel, so `System` reports Kali's
  `7.1.5+kali-amd64`, not the target's `6.8.0-52-generic`.
- **Addresses.** `SERVER_ADDR` is a Docker bridge address, not the target's original.
- **MySQL server version.** `phpinfo()` discloses only the *client* library
  (`mysqlnd 8.3.6`), so the target's server version is unknown. MariaDB
  `10.11.8` is a stand-in, not a match.
- **HTTP/2 `Upgrade` header.** The target advertises `Upgrade: h2`; this build
  advertises `h2,h2c`. Tested: neither `Protocols http/1.1` nor `H2Upgrade off`
  changes it on apache2 2.4.58, so mod_http2 emits it unconditionally. The target
  masks its Apache version, so the difference cannot be pinned to a directive.
  No bearing on request parsing, where both CVEs live.

## Scope

Built for research against this container only. Nothing here is aimed at
`php2shell-lab`; findings transfer by inference, and any claim about the live host
still needs separate authorisation.
