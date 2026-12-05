#!/usr/bin/env python3
"""Prove the lab container matches php2shell-lab by diffing phpinfo() against phpinfo().

Compares the running container's phpinfo output to the captured target page and
classifies every difference. A clone that is merely asserted is worthless for
research; this reports which deltas exist and whether any of them matter.

Exit status is 0 only when all hard assertions pass and no unexplained delta remains.
"""

import argparse
import html
import re
import sys
import urllib.request

# Values that MUST match, or the lab is not the target. Build Date is the strongest
# single proof: Ubuntu reuses the version string "8.3.6" across every revision, so
# the compile timestamp is what distinguishes the vulnerable .2 from the patched .13.
HARD_ASSERTIONS = {
    "PHP Version": "8.3.6",
    "Build Date": "Dec  2 2024 12:36:18",
    "Server API": "Apache 2.0 Handler",
    "memory_limit": "128M",
    "post_max_size": "8M",
    "upload_max_filesize": "2M",
    "max_file_uploads": "20",
    "max_input_nesting_level": "64",
    "session.upload_progress.enabled": "On",
    "session.save_path": "/var/lib/php/sessions",
    "session.serialize_handler": "php",
    "session.use_strict_mode": "Off",
}

# Counters that advance on every request. Differences here carry no information.
VOLATILE = re.compile(
    r"Cache (hits|misses)|Used memory|Free memory|Wasted memory|Interned Strings|"
    r"Cached (scripts|keys)|Max keys|Start time|Last restart|Oldest script|"
    r"restarts|Strings count|Scripts count|hit rate|REQUEST_TIME|REMOTE_PORT|"
    r"User-Agent|USER_AGENT|HTTP_ACCEPT|HTTP_CONNECTION|^Connection$|^Host$|"
    r"^Hits$|^Misses$|mysqlnd statistics|_time$|Uptime",
    re.I,
)

# Differences inherent to running in a container on a different machine. Documented
# rather than fixed, because no amount of configuration closes them.
ENVIRONMENTAL = re.compile(
    r"^System$|SERVER_ADDR|REMOTE_ADDR|HTTP_HOST|SERVER_NAME|Hostname:Port|"
    r"^APACHE_|^USER$|^PWD$|^LANG$|^PATH$|SYSTEMD|JOURNAL|INVOCATION_ID|"
    r"MEMORY_PRESSURE|Loaded Modules|^Server Administrator$|SERVER_PORT|"
    r"\[.PATH.\]|^PATH$|"
    r"SCRIPT_FILENAME|DOCUMENT_ROOT|REQUEST_URI|SCRIPT_NAME|PHP_SELF|"
    r"CONTEXT_|Max Requests|Timeouts|Virtual Server|Server Root|"
    # mod_http2 emits Upgrade unconditionally on 2.4.58; not directive-reachable.
    r"^Upgrade$",
    re.I,
)


def strip_tags(fragment):
    """Flatten an HTML fragment to plain text with entities decoded."""
    return html.unescape(re.sub(r"<[^>]+>", "", fragment)).strip()


def parse_phpinfo(page):
    """Return {label: first_value} for every 2-or-more-column row in a phpinfo page."""
    table = {}
    for row in re.findall(r"<tr[^>]*>(.*?)</tr>", page, re.S):
        cells = [strip_tags(c) for c in re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", row, re.S)]
        if len(cells) >= 2 and cells[0]:
            table.setdefault(cells[0], cells[1])
    return table


def fetch(url, timeout):
    """Retrieve the container's live phpinfo page."""
    # [SEC] Lab target only. The page is fetched over loopback; nothing is sent to it.
    with urllib.request.urlopen(url, timeout=timeout) as response:  # noqa: S310
        return response.read().decode("utf-8", errors="replace")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", default="../phpinfo.php",
                        help="captured php2shell-lab phpinfo() HTML")
    parser.add_argument("--url", default="http://127.0.0.1:8081/dashboard/phpinfo.php",
                        help="running lab container's phpinfo endpoint")
    parser.add_argument("--timeout", type=int, default=15)
    args = parser.parse_args()

    try:
        lab = parse_phpinfo(fetch(args.url, args.timeout))
    except Exception as exc:  # noqa: BLE001 - any failure here means "lab unreachable"
        sys.exit("error: could not read {}: {}".format(args.url, exc))

    with open(args.reference, encoding="utf-8", errors="replace") as handle:
        target = parse_phpinfo(handle.read())

    print("=" * 68)
    print("HARD ASSERTIONS  (these define whether the lab IS the target)")
    print("=" * 68)
    failures = []
    for key, expected in HARD_ASSERTIONS.items():
        actual = lab.get(key, "<absent>")
        ok = actual == expected
        print("  [{}] {:<34} {}".format("PASS" if ok else "FAIL", key, actual))
        if not ok:
            failures.append((key, expected, actual))
            print("       {:<34} expected: {}".format("", expected))

    real, environmental, volatile = [], [], []
    for key in sorted(set(target) & set(lab)):
        if target[key] == lab[key]:
            continue
        if VOLATILE.search(key):
            volatile.append(key)
        elif ENVIRONMENTAL.search(key):
            environmental.append(key)
        else:
            real.append((key, target[key], lab[key]))

    print()
    print("=" * 68)
    print("DELTA CLASSIFICATION   shared keys compared: {}".format(len(set(target) & set(lab))))
    print("=" * 68)
    print("  volatile (ignore)        : {}".format(len(volatile)))
    print("  environmental (document) : {}".format(len(environmental)))
    print("  UNEXPLAINED              : {}".format(len(real)))

    if environmental:
        print("\n  environmental deltas - inherent to the container, not fixable:")
        for key in environmental[:12]:
            print("    {:<28} target={!r}".format(key, target[key][:40]))
            print("    {:<28} lab   ={!r}".format("", lab[key][:40]))

    if real:
        print("\n  UNEXPLAINED deltas - fix these in build/99-php2shell-lab.ini and rebuild:")
        for key, want, got in real:
            print("    {:<32} target={!r}  lab={!r}".format(key, want[:34], got[:34]))

    print()
    if failures or real:
        print("RESULT: NOT FAITHFUL - {} assertion failure(s), {} unexplained delta(s)".format(
            len(failures), len(real)))
        return 1
    print("RESULT: FAITHFUL - all assertions pass, no unexplained deltas")
    return 0


if __name__ == "__main__":
    sys.exit(main())
