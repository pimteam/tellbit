#!/usr/bin/env python3
"""Show the requests behind tinybotd decisions - RUN ON THE SERVER THAT HOLDS THE LOGS. Read-only,
standard library only. The output contains real IPs, user agents and paths: it is for the screen
of whoever runs it, never for files, reports or repositories.

  review_cases_v1.py DECISIONS [--logdir /var/log/nginx] (--sample N [--level L] [--between LO HI]
                     | --actor HEX8 [--limit N] | --time "YYYY-MM-DD HH:MM:SS") [--lines 12]
  review_cases_v1.py DECISIONS [--logdir DIR] --ua-summary LEVEL [LEVEL ...]

DECISIONS is a decisions.jsonl (use <(grep '"actor"' decisions.jsonl) to skip old lines without the
actor hash). For every picked decision the script reads the k-th request line from the log file named in
the decision at its byte offset (valid until that file is rotated again; it checks that the line has the
decision's time and otherwise says so), takes its IP and user agent and prints that session's requests
(same IP and user agent, within 30 minutes of the decision): time, method + path (cut to 85 characters),
status, bytes, referer yes/no. Selection: --sample (random, fixed seed, optional level / score range),
--actor (decisions of one source, newest first, up to --limit), --time (the decision of that second).

--ua-summary flag [watch] [none]: aggregate only, SAFE TO SHARE. For all decisions of the given levels the
k-th request line is read (one pass per log file) and counted by user-agent class (declared bot /
library or tool / browser / other / empty), by status class of the k-th request and by method, with the
median score per class. No IP, user agent or path is printed.
"""

import gzip
import json
import random
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

LINE = re.compile(r'^(\S+) (\S+) - (\S+) \[([^\]]+)\] "([^"]*)" (\d{3}) (\d+) "([^"]*)" "([^"]*)"')


def opened(path):
    return gzip.open(path, "rb") if str(path).endswith(".gz") else open(path, "rb")


def log_epoch(text):
    return int(datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z").timestamp())


def line_at(path, offset):
    with opened(path) as handle:
        handle.seek(offset)
        return handle.readline().decode("utf-8", "replace").rstrip("\n")


def parse(line):
    m = LINE.match(line)
    if not m:
        return None
    host, ip, _, tstr, request, status, size, referer, ua = m.groups()
    try:
        return {"host": host, "ip": ip, "t": log_epoch(tstr), "request": request, "status": status,
                "size": size, "referer": referer, "ua": ua}
    except ValueError:
        return None


def session_lines(path, ip, ua, t0, lo=1800, hi=1800):
    out = []
    needle = ip.encode()
    with opened(path) as handle:
        for raw in handle:
            if needle not in raw:
                continue
            r = parse(raw.decode("utf-8", "replace"))
            if r and r["ip"] == ip and r["ua"] == ua and t0 - lo <= r["t"] <= t0 + hi:
                out.append(r)
    return out


BOT = re.compile(r"bot|crawl|spider|slurp|search|preview|monitor|uptime|fetch|scan|check", re.I)
TOOL = re.compile(r"^(go-http-client|python|curl|wget|java|okhttp|libwww|scrapy|node|axios|php|ruby|httpx|aiohttp"
                  r"|microsoft office|apache|powershell|postman)", re.I)


def ua_class(ua):
    if ua in ("", "-"):
        return "empty"
    if BOT.search(ua):
        return "declared bot/crawler/monitor"
    if TOOL.search(ua):
        return "library / tool / mail client"
    if "mozilla/" in ua.lower() and re.search(r"chrome|firefox|safari|edg|opera", ua, re.I):
        return "browser-like"
    return "other"


def ua_summary(rows, levels, logdir):
    from collections import Counter, defaultdict
    for level in levels:
        picked = [r for r in rows if r["level"] == level]
        by_file = defaultdict(list)
        for r in picked:
            by_file[r["log"]].append(r)
        cls, status, method, scores, missing = Counter(), Counter(), Counter(), defaultdict(list), 0
        by_status = defaultdict(Counter)
        for name, items in by_file.items():
            path = Path(logdir) / name
            if not path.exists():
                missing += len(items)
                continue
            with opened(path) as handle:
                for d in sorted(items, key=lambda r: r["offset"]):
                    handle.seek(d["offset"])
                    r = parse(handle.readline().decode("utf-8", "replace").rstrip("\n"))
                    if not r or r["t"] != d["time"]:
                        missing += 1
                        continue
                    c = ua_class(r["ua"])
                    cls[c] += 1
                    scores[c].append(d["score"])
                    status[r["status"][0] + "xx"] += 1
                    by_status[c][r["status"]] += 1
                    method[r["request"].split(" ")[0][:7]] += 1
        total = sum(cls.values())
        print(f"\n{level}: {len(picked):,} decisions, {total:,} resolved in the log files"
              f"{f', {missing:,} not resolved (rotated away)' if missing else ''}")
        for c, n in cls.most_common():
            sc = sorted(scores[c])
            print(f"  {c:<30} {n:>6,} {n / max(total, 1):>6.1%}   median score {sc[len(sc) // 2]:.3f}"
                  f"   k-th status: " + ", ".join(f"{k} {v:,}" for k, v in by_status[c].most_common(5)))
        print("  status of the k-th request: " + ", ".join(f"{k} {v:,}" for k, v in status.most_common()))
        print("  method of the k-th request: " + ", ".join(f"{k} {v:,}" for k, v in method.most_common(5)))


def main(argv):
    if "--ua-summary" in argv:
        i = argv.index("--ua-summary")
        levels = [a for a in argv[i + 1:] if a in ("flag", "watch", "none")]
        rest = [a for a in argv[:i] + argv[i + 1 + len(levels):]]
        logdir, files, j = "/var/log/nginx", [], 0
        while j < len(rest):
            if rest[j] == "--logdir":
                logdir = rest[j + 1]
                j += 2
            else:
                files.append(rest[j])
                j += 1
        rows = []
        for f in files:
            with open(f, encoding="utf-8") as handle:
                for text in handle:
                    try:
                        rows.append(json.loads(text))
                    except ValueError:
                        pass
        ua_summary(rows, levels or ["flag"], logdir)
        return
    args = {"logdir": "/var/log/nginx", "lines": 12, "limit": 5, "level": None, "lo": 0.0, "hi": 1.0,
            "sample": 0, "actor": None, "time": None}
    files, i = [], 0
    while i < len(argv):
        a = argv[i]
        if a in ("--logdir", "--level", "--actor", "--time"):
            args[a[2:]] = argv[i + 1]
            i += 2
        elif a in ("--lines", "--limit", "--sample"):
            args[a[2:]] = int(argv[i + 1])
            i += 2
        elif a == "--between":
            args["lo"], args["hi"] = float(argv[i + 1]), float(argv[i + 2])
            i += 3
        else:
            files.append(a)
            i += 1
    if not files or not (args["sample"] or args["actor"] or args["time"]):
        sys.exit(__doc__)
    rows = []
    for f in files:
        with open(f, encoding="utf-8") as handle:
            for text in handle:
                try:
                    rows.append(json.loads(text))
                except ValueError:
                    pass
    if args["sample"]:
        pool = [r for r in rows if (args["level"] is None or r["level"] == args["level"])
                and args["lo"] <= r["score"] <= args["hi"]]
        picked = sorted(random.Random(20261125).sample(pool, min(args["sample"], len(pool))),
                        key=lambda r: r["time"])
    elif args["actor"]:
        picked = sorted([r for r in rows if r.get("actor", "").startswith(args["actor"])],
                        key=lambda r: -r["time"])[:args["limit"]]
    else:
        t = int(datetime.strptime(args["time"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp())
        picked = [r for r in rows if r["time"] == t]
    print(f"{len(picked)} decision(s)\n")
    for d in picked:
        when = datetime.fromtimestamp(d["time"], timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        print("=" * 100)
        print(f"{when} UTC  score {d['score']:.4f} {d['level']}  k={d['k']}  actor {d.get('actor', '-')[:8]}  "
              f"{d['log']} @ {d['offset']}")
        path = Path(args["logdir"]) / d["log"]
        if not path.exists():
            print(f"  log file {path} not found (rotated away)")
            continue
        r = parse(line_at(path, d["offset"]))
        if not r or r["t"] != d["time"]:
            print("  the line at this offset does not have the decision's time: the file was rotated since "
                  "(names shift every night). Use --time with the current files, or zgrep the minute.")
            continue
        print(f"  host {r['host']}  ip {r['ip']}  ua {r['ua'][:90]}")
        seq = session_lines(path, r["ip"], r["ua"], d["time"])
        for x in seq[:args["lines"]]:
            mark = "<- k-th" if x["t"] == d["time"] and x["request"] == r["request"] else ""
            method, _, rest = x["request"].partition(" ")
            target = rest.rsplit(" HTTP/", 1)[0]
            ts = datetime.fromtimestamp(x["t"], timezone.utc).strftime("%H:%M:%S")
            print(f"  {ts}  {method:<5} {target[:85]:<85} {x['status']} {x['size']:>7} "
                  f"{'ref' if x['referer'] not in ('-', '') else '   '} {mark}")
        if len(seq) > args["lines"]:
            print(f"  ... {len(seq) - args['lines']} more requests in this session window")
        print(f"  ({len(seq)} requests with this IP and user agent within 30 min)")


if __name__ == "__main__":
    main(sys.argv[1:])
