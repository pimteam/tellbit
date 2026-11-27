#!/usr/bin/env python3
"""Unit tests of the bounded-memory behaviour of tinybot_stream.py (v3). No databases needed.

  python -I stream/test_stream_v3.py

Covers: known host groups, unknown host groups (own state, LRU eviction only of idle groups,
shared overflow group), release of empty groups, max_sessions, counters, state round trip,
skip_until. Synthetic lines: TEST-NET addresses and fake user agents only.
"""

import json
import random
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import tinybot_stream as ts  # noqa: E402

T0 = 1_795_000_000  # a fixed epoch (UTC day boundary is irrelevant unless stated)
T0 -= T0 % 86400    # start of a UTC day
PASSED = 0


def check(cond, name):
    global PASSED
    if not cond:
        raise AssertionError(name)
    PASSED += 1
    print(f"ok  {name}", flush=True)


def stamp(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")


def line(t, host="known.test", ip="192.0.2.1", path="/", ua="Fake/1.0"):
    return (f'{host} {ip} - - [{stamp(t)}] "GET {path} HTTP/1.1" 200 100 "-" "{ua}" '
            f'rt=0.010 urt=0.010')


def make(**kw):
    kw.setdefault("prefix_lengths", (2,))
    kw.setdefault("window_days", None)
    return ts.Extractor(["known.test", "www.other.test"], {}, 82, **kw)


def feed(ex, *lines):
    out = []
    for text in lines:
        out += ex.feed(text)
    return out


def main():
    # defaults
    ex = make()
    check((ex.max_paths, ex.max_unknown, ex.max_sessions) == (3000, 256, 200000),
          "defaults: 3000 paths per host, 256 unknown hosts, 200000 sessions")

    # known groups: never evicted, also under www./case/port variants
    ex = make(max_unknown_hosts=2)
    feed(ex, line(T0, host="Known.test:8080", path="/a"), line(T0, host="www.known.test", path="/a"))
    check(list(ex.hosts) == ["known.test"] and not ex.unknown,
          "known groups (server names, www./case/port stripped) have no LRU entry")
    check("other.test" in ex.known_groups, "known groups are the host groups of the server names")

    # unknown groups: own state up to the limit
    ex = make(max_unknown_hosts=2)
    feed(ex, line(T0, host="a.test"), line(T0 + 1, host="b.test"))
    check(list(ex.unknown) == ["a.test", "b.test"] and ex.overflow_lines == 0,
          "unknown groups get their own state up to max_unknown_hosts")

    # at the limit and both groups active (idle <= timeout): shared overflow group
    feed(ex, line(T0 + 2, host="c.test", path="/x", ip="192.0.2.5"),
         line(T0 + 3, host="d.test", path="/x", ip="192.0.2.6"))
    check(set(ex.hosts) == {"a.test", "b.test", ts.OVERFLOW_GROUP} and ex.overflow_lines == 2,
          "over the limit with active groups: one shared overflow group, nothing evicted")
    check(ex.hosts_evicted == 0 and len(ex.unknown) == 2, "no active unknown group is evicted")
    check(ex.hosts[ts.OVERFLOW_GROUP].paths["/x"].total == 2,
          "the overflow group is shared: two hosts, two sessions, one path state")
    check(" " in ts.OVERFLOW_GROUP, "the overflow key contains a space and cannot be a log host")

    # an existing unknown group keeps being served from its own state (and is refreshed)
    feed(ex, line(T0 + 4, host="a.test", path="/b"))
    check(list(ex.unknown) == ["b.test", "a.test"], "a request refreshes the LRU position")

    # idle > timeout: LRU group (b.test, last touch T0+1) is evicted for the new group
    feed(ex, line(T0 + 1 + 1800, host="e.test"))  # idle exactly 1800: not evicted (strict >)
    check("e.test" not in ex.hosts and ex.hosts_evicted == 0,
          "idle exactly session_timeout is not evictable (strictly greater)")
    feed(ex, line(T0 + 1 + 1801, host="e.test"))
    check("e.test" in ex.hosts and "b.test" not in ex.hosts and ex.hosts_evicted == 1
          and list(ex.unknown) == ["a.test", "e.test"],
          "an idle least-recently-used unknown group is evicted for a new one")

    # decisions of known hosts do not depend on a flood of random unknown hosts
    base = [line(T0 + i, ip=f"198.51.100.{i % 200 + 1}", path=f"/p{i % 7}", ua=f"U{i % 5}")
            for i in range(300)]
    quiet, flooded = make(), make()
    out_q, out_f = [], []
    for i, text in enumerate(base):
        out_q += quiet.feed(text)
        for j in range(20):
            flooded.feed(line(T0 + i, host=f"flood{i}-{j}.test", ip=f"203.0.113.{j + 1}",
                              path=f"/f{j}", ua=f"F{j}"))
        out_f += flooded.feed(text)
    same = [(a.k, a.start, a.time, a.features) for a in out_q] == \
           [(a.k, a.start, a.time, a.features) for a in out_f]
    check(out_q and same, f"flood of random hosts: {len(out_q)} decisions of the known host unchanged")
    check(len(flooded.unknown) == 256 and flooded.overflow_lines > 0,
          "flood: unknown groups capped at 256, the rest in the overflow group")

    # release of a group when all buckets left the window
    ex = make(window_days=2, max_unknown_hosts=5)
    feed(ex, line(T0, host="a.test", path="/a"), line(T0, host="known.test", path="/k"))
    check({"a.test", "known.test"} <= set(ex.hosts), "state exists before the window passes")
    feed(ex, line(T0 + 3 * 86400, host="known.test", path="/n"))
    check("a.test" not in ex.hosts and "a.test" not in ex.unknown and ex.hosts_released >= 1,
          "an unknown group with no bucket left in the window is released (and leaves the LRU)")
    check(set(ex.hosts) == {"known.test"} and list(ex.hosts["known.test"].paths) == ["/n"],
          "known group keeps only the paths inside the window")

    # max_sessions: least recently active session is evicted
    ex = make(max_sessions=3, prefix_lengths=(2,))
    feed(ex, *[line(T0 + i, ip=f"192.0.2.{i + 1}", path=f"/s{i}") for i in range(3)])
    feed(ex, line(T0 + 10, ip="192.0.2.1", path="/s0b"))  # refresh session 0
    feed(ex, line(T0 + 11, ip="192.0.2.9", path="/n"))  # evicts the least recently active: session 1
    ips = [s.rows[0][2] for s in ex.sessions.values()]
    check(ex.sessions_evicted == 1 and len(ex.sessions) == 3 and "/s1" not in ips and "/s0" in ips,
          "max_sessions evicts the least recently ACTIVE session and counts it")
    out = feed(ex, line(T0 + 12, ip="192.0.2.2", path="/s1b"))  # evicted session restarts (n = 1)
    check(not out, "an evicted session starts again from request 1")

    # state round trip including LRU orders and counters
    def build():
        return make(max_unknown_hosts=3, max_sessions=40, window_days=5, prefix_lengths=(2, 3))
    rnd = random.Random(5)
    stream = []
    for i in range(600):
        n = rnd.randrange(8) if rnd.random() < 0.7 else rnd.randrange(8, 90)  # hot and cold identities
        stream.append(line(T0 + i * 7, host=f"u{n % 5}.test", ip=f"192.0.2.{n % 90 + 1}",
                           path=f"/q{rnd.randrange(9)}", ua=f"A{n}"))
    a = build()
    out_a = [d for text in stream for d in a.feed(text)]
    b = build()
    out_b = [d for text in stream[:300] for d in b.feed(text)]
    blob = json.dumps(b.state())
    c = build()
    c.load(json.loads(blob))
    check(json.dumps(c.state()) == blob, "state round trip is exact (counters, LRU orders, hosts)")
    out_b += [d for text in stream[300:] for d in c.feed(text)]
    key = lambda ds: [(d.session, d.k, d.time, d.host_group, d.features) for d in ds]  # noqa: E731
    check(key(out_a) == key(out_b) and len(out_a) > 20 and a.overflow_lines > 0 and a.sessions_evicted > 0,
          f"resuming from a saved state gives identical decisions ({len(out_a)}; overflow "
          f"{a.overflow_lines}, evicted hosts {a.hosts_evicted}, sessions {a.sessions_evicted})")
    try:
        d = ts.Extractor(["known.test"], {}, 82, (2, 3), 5, max_unknown_hosts=4, max_sessions=40)
        d.load(json.loads(blob))
        check(False, "state with other limits is refused")
    except ValueError:
        check(True, "state with other limits is refused")

    # skip_until (replay after a state)
    ex = make()
    ex.skip_until = T0 + 5
    out = feed(ex, line(T0 + 4), line(T0 + 5), line(T0 + 6, path="/z"))
    check(ex.skipped_lines == 2 and len(ex.sessions) == 1,
          "skip_until ignores lines with time <= the floor (counted)")
    print(f"ALL {PASSED} V3 CHECKS PASSED")


if __name__ == "__main__":
    main()
