#!/usr/bin/env python3
"""Summary of tinybotd decision files (JSON lines). Standard library only; read-only.

  summarize_decisions_v1.py decisions.jsonl [more files ...] [--flagged N]
        [--sample N [--level flag|watch|none] [--between LO HI]]

Per UTC day: decisions, flag / watch counts and shares, score quantiles and, when the decisions
carry the salted IP hash ("actor"), the number of DIFFERENT sources behind the flag / watch
decisions (one scanner that rotates user agents makes many sessions but one actor), plus the
top flagged actors (first 8 hex digits). With --flagged N it
lists the N highest-scoring decisions as (time, host, log, offset, score) so a case can be
looked up in the raw log ON THE SERVER with `tail -c +<offset+1> <log> | head -1`.
`offset` is relative to the file as it was when the decision was made; log files are rotated,
so look a case up by its timestamp instead (`zgrep -h "<dd/Mon/yyyy:HH:MM:>" LOG*`).
--sample N prints N decisions picked at random (fixed seed), optionally of one level and/or
with LO <= score <= HI, for a review of borderline cases instead of the top of the list. The decision
files hold no IP, user agent or path; this script prints none either.
"""

import gzip
import json
import random
import sys
from collections import defaultdict
from datetime import datetime, timezone


def opened(path):
    return gzip.open(path, "rt", encoding="utf-8") if path.endswith(".gz") else open(path, encoding="utf-8")


def quantile(values, q):
    values = sorted(values)
    return values[min(len(values) - 1, int(q * len(values)))] if values else float("nan")


def main(argv):
    top, files = 0, []
    sample, level, lo, hi = 0, None, 0.0, 1.0
    i = 0
    while i < len(argv):
        if argv[i] == "--flagged":
            top = int(argv[i + 1])
            i += 2
        elif argv[i] == "--sample":
            sample = int(argv[i + 1])
            i += 2
        elif argv[i] == "--level":
            level = argv[i + 1]
            i += 2
        elif argv[i] == "--between":
            lo, hi = float(argv[i + 1]), float(argv[i + 2])
            i += 3
        else:
            files.append(argv[i])
            i += 1
    if not files:
        sys.exit(__doc__)
    days = defaultdict(list)
    rows = []
    bad = 0
    for path in files:
        with opened(path) as handle:
            for line in handle:
                try:
                    d = json.loads(line)
                    day = datetime.fromtimestamp(d["time"], timezone.utc).strftime("%Y-%m-%d")
                    days[day].append((d["score"], d["level"], d["host"], d.get("actor")))
                    rows.append(d)
                except (ValueError, KeyError):
                    bad += 1
    print(f"{'day (UTC)':<11} {'decisions':>9} {'flag':>6} {'flag%':>6} {'src':>5} {'watch':>6} {'watch%':>7} "
          f"{'src':>5}   {'p50':>7} {'p90':>7} {'p99':>7}")
    total = [0, 0, 0]
    for day in sorted(days):
        v = days[day]
        flag = sum(1 for _, lv, _, _ in v if lv == "flag")
        watch = sum(1 for _, lv, _, _ in v if lv == "watch")
        scores = [s for s, _, _, _ in v]
        src_f = len({a for _, lv, _, a in v if lv == "flag" and a})
        src_w = len({a for _, lv, _, a in v if lv == "watch" and a})
        fs = f"{src_f:>5,}" if any(a for *_, a in v) else f"{'-':>5}"
        ws = f"{src_w:>5,}" if any(a for *_, a in v) else f"{'-':>5}"
        print(f"{day:<11} {len(v):>9,} {flag:>6,} {flag / len(v):>6.1%} {fs} {watch:>6,} {watch / len(v):>7.1%} {ws}   "
              f"{quantile(scores, .5):>7.4f} {quantile(scores, .9):>7.4f} {quantile(scores, .99):>7.4f}")
        total[0] += len(v); total[1] += flag; total[2] += watch
    if total[0]:
        print(f"{'all':<11} {total[0]:>9,} {total[1]:>6,} {total[1] / total[0]:>6.1%} {'':>5} {total[2]:>6,} "
              f"{total[2] / total[0]:>7.1%}")
    with_label = [d for d in rows if "declared_bot" in d]
    if with_label:
        for lv in ("flag", "watch"):
            sel = [d for d in with_label if d["level"] == lv]
            if sel:
                n = sum(d["declared_bot"] for d in sel)
                print(f"declared bots among {lv}: {n:,} of {len(sel):,} ({n / len(sel):.1%}) "
                      f"[decisions carrying the label: {len(with_label):,} of {len(rows):,}]")
    actors = defaultdict(int)
    for d in rows:
        if d.get("actor") and d["level"] == "flag":
            actors[d["actor"][:8]] += 1
    if actors:
        print("top flagged actors (sessions): " +
              ", ".join(f"{a} {n:,}" for a, n in sorted(actors.items(), key=lambda x: -x[1])[:8]))
    hosts = defaultdict(int)
    for d in rows:
        hosts[d["host"]] += 1
    print("hosts:", ", ".join(f"{h} {n:,}" for h, n in sorted(hosts.items(), key=lambda x: -x[1])[:8]))
    if bad:
        print(f"unreadable lines skipped: {bad}")
    picked = sorted(rows, key=lambda r: -r["score"])[:top]
    if sample:
        pool = [r for r in rows if (level is None or r["level"] == level) and lo <= r["score"] <= hi]
        picked = sorted(random.Random(20261125).sample(pool, min(sample, len(pool))), key=lambda r: r["time"])
        print(f"sample of {len(picked)} from {len(pool):,} decisions"
              f"{' level ' + level if level else ''} with score in [{lo}, {hi}] (by time):")
    for d in picked:
        t = datetime.fromtimestamp(d["time"], timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        who = f"  actor {d['actor'][:8]}" if d.get("actor") else ""
        print(f"  {t}  {d['host']}  {d['log']} @ {d['offset']}  score {d['score']:.4f}  {d['level']}{who}")


if __name__ == "__main__":
    main(sys.argv[1:])
