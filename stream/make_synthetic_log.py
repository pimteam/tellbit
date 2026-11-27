#!/usr/bin/env python3
"""Deterministic synthetic nginx log for the public golden test. Standard library only.

  python3 stream/make_synthetic_log.py LOG NAMES

Writes LOG (format "extended", one line per request, time order) and NAMES (server names, one per
line). Everything is invented: hosts under example.org / example.com / example.net, client
addresses from the documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), fake user
agents and generic paths. Four kinds of sessions: browsing visitors, crawlers that declare
themselves, scanners that probe well-known paths, and brute-forcers that hammer a login page. The
output depends only on SEED (only random.random() is used, which is stable across Python 3
versions); its sha256 is recorded in testdata/synthetic-v1.expected.tsv.
"""

import random
import sys
import time

SEED = 20261127
N_SESSIONS = 1600
START = 1767225600  # 2026-01-01 00:00:00 UTC
SPAN = 3 * 86400
NETS = ("192.0.2.", "198.51.100.", "203.0.113.")
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
NAMES = ("example.org", "www.example.org", "example.com")
HOSTS = (("example.org", 0.45), ("www.example.org", 0.15), ("example.com", 0.30), ("other.example.net", 0.10))

SCAN_PATHS = ("/wp-login.php", "/xmlrpc.php", "/.env", "/.git/config", "/admin/", "/phpmyadmin/",
              "/wp-admin/", "/wp-config.php.bak", "/backup.zip", "/server-status", "/vendor/phpunit/",
              "/cgi-bin/test.cgi", "/actuator/health", "/config.json", "/id_rsa", "/.aws/credentials",
              "/wp-content/plugins/", "/administrator/", "/login", "/console/")
SITE_PATHS = ("/", "/about/", "/contact/", "/blog/", "/products/", "/search/", "/faq/", "/news/",
              "/blog/post-1/", "/blog/post-2/", "/blog/post-3/", "/blog/post-4/", "/products/item-7/",
              "/products/item-8/", "/assets/site.css", "/assets/app.js", "/images/logo.png")
CRAWL_PATHS = ("/robots.txt", "/sitemap.xml", "/", "/blog/", "/blog/post-1/", "/blog/post-2/",
               "/news/", "/about/")
BROWSERS = ("Mozilla/5.0 (X11; Linux x86_64; rv:1.0) Synthetic/{n}",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Synthetic/{n}",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15) Synthetic/{n}")


def pick(rnd, items):
    return items[int(rnd.random() * len(items))]


def pick_host(rnd):
    x, acc = rnd.random(), 0.0
    for host, p in HOSTS:
        acc += p
        if x < acc:
            return host
    return HOSTS[-1][0]


def stamp(epoch):
    t = time.gmtime(epoch)
    return (f"{t.tm_mday:02d}/{MONTHS[t.tm_mon - 1]}/{t.tm_year:04d}:{t.tm_hour:02d}:"
            f"{t.tm_min:02d}:{t.tm_sec:02d} +0000")


def session(rnd, n):
    """[(t, method, path, status, size, referer)] and the user agent of session n."""
    kind = rnd.random()
    t = START + int(rnd.random() * SPAN)
    reqs = []

    def add(method, path, status, size, ref="-"):
        nonlocal t
        reqs.append((t, method, path, status, size, ref))
        t += 1 + int(rnd.random() * 25)

    if kind < 0.55:  # visitor
        ua = pick(rnd, BROWSERS).format(n=n)
        prev = "-"
        for _ in range(3 + int(rnd.random() * 8)):
            path = pick(rnd, SITE_PATHS)
            add("GET", path, 200 if rnd.random() < 0.94 else 404, 800 + int(rnd.random() * 30000), prev)
            prev = "https://example.org" + path
    elif kind < 0.70:  # declared crawler
        ua = f"Synthetic-crawler/{1 + n % 3}.0 (+http://bot.example/info)"
        for i in range(5 + int(rnd.random() * 10)):
            path = CRAWL_PATHS[i] if i < 2 else pick(rnd, CRAWL_PATHS)
            add("GET", path, 200, 500 + int(rnd.random() * 9000))
    elif kind < 0.88:  # scanner
        ua = pick(rnd, ("Synthetic-scan/1.0", "python-synthetic/2.0", "-", BROWSERS[0].format(n=n)))
        for _ in range(4 + int(rnd.random() * 14)):
            add("GET" if rnd.random() < 0.85 else "HEAD", pick(rnd, SCAN_PATHS),
                404 if rnd.random() < 0.8 else 403, 150 + int(rnd.random() * 300))
    else:  # brute force
        ua = pick(rnd, ("Synthetic-brute/1.0", BROWSERS[1].format(n=n)))
        for _ in range(6 + int(rnd.random() * 20)):
            add("POST", "/wp-login.php" if rnd.random() < 0.8 else "/xmlrpc.php", 200, 3000 + int(rnd.random() * 100))
    return reqs, ua


def generate():
    rnd = random.Random(SEED)
    rows = []
    for n in range(N_SESSIONS):
        host = pick_host(rnd)
        ip = NETS[(n // 254) % 3] + str(n % 254 + 1)
        reqs, ua = session(rnd, n)
        for i, (t, method, path, status, size, ref) in enumerate(reqs):
            rt = f"{(1 + int(rnd.random() * 900)) / 1000:.3f}"
            line = (f'{host} {ip} - - [{stamp(t)}] "{method} {path} HTTP/1.1" {status:03d} {size} '
                    f'"{ref}" "{ua}" rt={rt} urt={rt if status == 200 else "-"}')
            rows.append((t, n, i, line))
    rows.sort()
    return [r[3] for r in rows]


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    log, names = sys.argv[1:]
    with open(log, "x", encoding="utf-8") as fh:
        fh.write("\n".join(generate()) + "\n")
    with open(names, "x", encoding="utf-8") as fh:
        fh.write("\n".join(NAMES) + "\n")


if __name__ == "__main__":
    main()
