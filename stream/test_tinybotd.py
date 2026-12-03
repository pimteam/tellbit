#!/usr/bin/env python3
"""End-to-end test of tinybotd (shadow mode) with synthetic logs (TEST-NET IPs, fake UAs).

  1. one-shot run on extended lines == Python reference decisions (count, k=5 scores to 1e-6);
  2. the same lines in `timed` format give the same decisions;
  3. state: run on the first half with --state, second run on the second half (state loaded)
     == one-shot run on everything;
  4. --follow: lines appended in pieces (incl. a partial line), log rotation (rename + new
     file), SIGTERM -> state saved, all decisions written;
  5. nothing sensitive in the output (no IP / UA / path text);
  6. flag / watch levels and the byte offset of the k-th request line;
  7. --replay-rotated: LOG.2.gz + LOG.1 + LOG == one-shot; with a loaded state only lines
     from the last second of the state on are processed again;
  8. host names with quote / backslash / control characters give valid JSON;
  9. memory limits as options (--max-unknown-hosts, --max-sessions) and the stats line;
 10. "actor" = salted hash of the IP alone: same IP with other user agents -> same actor but other
     sessions; other IP -> other actor;
 11. --salt-file: created with mode 0600, same file -> same hashes, another file -> other hashes
     and a state written with another seed is moved aside (the daemon starts empty, exit 0).
"""

import gzip
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import make_synthetic_log as g  # noqa: E402  (g.stamp, g.generate)
import tinybot_stream as ts  # noqa: E402

DAEMON = Path(os.environ.get("TINYBOTD", HERE.parent / "c" / "build" / "tinybotd"))
TABLE = ROOT / "model" / "path-table-v2.tsv"
MODEL = ROOT / "model" / "tellbit-v1-k5.txt"
THRESHOLD = 0.9579
WATCH = 0.3754


def timed_line(rec):
    host, ip, ua, t, method, path, status, rt, size, _ = rec
    return (f'{ip} - - [{g.stamp(t)}] "{method} {path} HTTP/1.1" {status} {size} "-" "{ua}" host={host} '
            f'url="https://{host}/" rt={rt!r} urt=- uht=- uct=- upstream="-"')


def build_lines():
    cc = g.generate()
    timed = [timed_line(ts.parse_line(x)) for x in cc]
    return cc, timed, list(g.NAMES)


def run(args, logpath, out, state=None, extra=(), model=("--model", None)):
    model = [model[0], str(model[1] or MODEL)]
    cmd = [str(DAEMON), "--log", str(logpath), *model,
           "--path-table", str(TABLE), "--server-names", str(NAMES),
           "--k", "5", "--window-days", "30", "--flag-threshold", str(THRESHOLD),
           "--watch-threshold", str(WATCH), "--out", str(out)]
    if state:
        cmd += ["--state", str(state)]
    return subprocess.run(cmd + list(extra) + list(args), capture_output=True, text=True, timeout=600)


def read_out(path):
    return [json.loads(x) for x in Path(path).read_text().splitlines()]


def main():
    global NAMES
    tmp = Path(tempfile.mkdtemp(prefix="tinybotd-test-"))
    cc, timed, names = build_lines()
    NAMES = tmp / "names.txt"
    NAMES.write_text("\n".join(names) + "\n")
    table, n_groups = ts.load_path_table(TABLE)
    ref = ts.Extractor(names, table, n_groups, (5,), window_days=30,
                       scorers=ts.load_lightgbm_scorer_file(MODEL),
                       identity_salt=b"x")
    expected, exp_index = [], []
    for i, line in enumerate(cc):
        for d in ref.feed(line):
            expected.append(d)
            exp_index.append(i)
    print(f"reference decisions: {len(expected):,} (k=5, {len(cc):,} lines)")
    offsets, pos = [], 0
    for line in cc:
        offsets.append(pos)
        pos += len(line.encode()) + 1

    # 1. one-shot extended
    (tmp / "cc.log").write_text("\n".join(cc) + "\n")
    r = run([], tmp / "cc.log", tmp / "o1.jsonl")
    assert r.returncode == 0, r.stderr
    o1 = read_out(tmp / "o1.jsonl")
    assert len(o1) == len(expected), (len(o1), len(expected))
    worst = max(abs(a["score"] - b.score) for a, b in zip(o1, expected))
    assert worst < 6e-7, worst
    print(f"1. one-shot extended: {len(o1):,} decisions equal the reference (max |dscore| {worst:.1e}); "
          f"flag {sum(a['level'] == 'flag' for a in o1):,}, watch {sum(a['level'] == 'watch' for a in o1):,}")

    # 6 (checked on the same output). levels and offsets
    def level_of(x):
        return "flag" if x >= THRESHOLD else "watch" if x >= WATCH else "none"
    assert all(a["level"] == level_of(a["score"]) or abs(a["score"] - THRESHOLD) < 1e-6
               or abs(a["score"] - WATCH) < 1e-6 for a in o1)
    assert any(a["level"] == "watch" for a in o1) and any(a["level"] == "none" for a in o1)
    assert [a["offset"] for a in o1] == [offsets[i] for i in exp_index]
    assert all(a["log"] == "cc.log" and a["k"] == 5 and a["start"] <= a["time"] for a in o1)
    assert [a["time"] for a in o1] == [d.time for d in expected] and \
        [a["start"] for a in o1] == [d.start for d in expected]
    assert all(a["host"] == d.host_group for a, d in zip(o1, expected))
    print(f"6. levels (flag >= {THRESHOLD}, watch >= {WATCH}), time, start, host and the byte offset of "
          f"the k-th line equal the reference for all {len(o1):,} decisions")

    # 2. timed
    (tmp / "timed.log").write_text("\n".join(timed) + "\n")
    r = run(["--format", "timed"], tmp / "timed.log", tmp / "o2.jsonl")
    assert r.returncode == 0, r.stderr
    o2 = read_out(tmp / "o2.jsonl")
    assert [x["score"] for x in o2] == [x["score"] for x in o1] and \
        [x["time"] for x in o2] == [x["time"] for x in o1] and \
        [x["offset"] for x in o2] != []
    print(f"2. timed format: {len(o2):,} decisions identical to extended")

    # 13. --model-dir DIR (DIR/lgbm-E-k5.txt) equals --model FILE; invalid combinations are refused
    mdir = tmp / "mdir"
    mdir.mkdir()
    (mdir / "lgbm-E-k5.txt").symlink_to(MODEL)
    r = run([], tmp / "cc.log", tmp / "o13.jsonl", model=("--model-dir", mdir))
    assert r.returncode == 0, r.stderr
    o13 = read_out(tmp / "o13.jsonl")
    assert [(x["time"], x["score"], x["offset"]) for x in o13] == [(x["time"], x["score"], x["offset"]) for x in o1]
    r = run([], tmp / "cc.log", tmp / "o13b.jsonl", model=("--model-dir", mdir), extra=["--model", str(MODEL)])
    assert r.returncode == 2 and "usage" in r.stderr, (r.returncode, r.stderr)
    r = run(["--k", "3"], tmp / "cc.log", tmp / "o13c.jsonl")
    assert r.returncode == 2 and "k = 5 only" in r.stderr, (r.returncode, r.stderr)
    r = run([], tmp / "cc.log", tmp / "o13d.jsonl", model=("--model", tmp / "missing.txt"))
    assert r.returncode == 1 and "cannot load model" in r.stderr, (r.returncode, r.stderr)
    print(f"13. --model-dir: {len(o13):,} decisions identical to --model FILE; --model with --model-dir, "
          "with another k, and with a missing file are refused")

    # 3. state hand-over
    half = len(cc) // 2
    (tmp / "a.log").write_text("\n".join(cc[:half]) + "\n")
    (tmp / "b.log").write_text("\n".join(cc[half:]) + "\n")
    st = tmp / "state.bin"
    assert run([], tmp / "a.log", tmp / "o3a.jsonl", st).returncode == 0 and st.exists()
    r = run([], tmp / "b.log", tmp / "o3b.jsonl", st)
    assert r.returncode == 0 and "state loaded" in r.stderr, r.stderr
    o3 = read_out(tmp / "o3a.jsonl") + read_out(tmp / "o3b.jsonl")
    assert [(x["time"], x["score"]) for x in o3] == [(x["time"], x["score"]) for x in o1]
    print(f"3. state hand-over: first half + restored second half == one-shot ({len(o3):,} decisions, "
          f"state {st.stat().st_size:,} bytes)")

    # 4. follow + partial line + rotation + SIGTERM
    live = tmp / "live.log"
    live.write_text("")
    st2 = tmp / "state2.bin"
    out4 = tmp / "o4.jsonl"
    cmd = [str(DAEMON), "--log", str(live), "--model", str(MODEL),
           "--path-table", str(TABLE), "--server-names", str(NAMES),
           "--k", "5", "--window-days", "30", "--threshold", str(THRESHOLD), "--out", str(out4),
           "--state", str(st2), "--state-interval", "1", "--follow", "--from-start"]
    proc = subprocess.Popen(cmd, stderr=subprocess.PIPE, text=True)
    third = len(cc) // 3
    with live.open("a") as f:
        f.write("\n".join(cc[:third]) + "\n")
        f.write(cc[third][:40])  # partial line must wait
        f.flush()
        time.sleep(1.2)
        f.write(cc[third][40:] + "\n")
    time.sleep(1.5)
    live.rename(tmp / "live.log.1")
    (tmp / "live.log").write_text("\n".join(cc[third + 1:2 * third]) + "\n")
    time.sleep(2.5)
    proc.send_signal(signal.SIGTERM)
    err = proc.communicate(timeout=30)[1]
    assert proc.returncode == 0, err
    o4 = read_out(out4)
    want = [x for x in expected_upto(cc, names, table, n_groups, 2 * third)]
    assert [x["time"] for x in o4] == [x.time for x in want], (len(o4), len(want))
    assert st2.exists()
    print(f"4. follow: {len(o4):,} decisions across a partial line and a log rotation, SIGTERM saved "
          f"the state ({st2.stat().st_size:,} bytes)")

    # 5. nothing sensitive in the output
    text = (tmp / "o1.jsonl").read_text()
    assert "192.0.2." not in text and "198.51.100." not in text and "203.0.113." not in text
    assert "Synthetic" not in text and "/wp-" not in text and "GET" not in text
    assert set(read_out(tmp / "o1.jsonl")[0]) == {"time", "start", "k", "host", "log", "offset",
                                                  "session", "actor", "declared_bot", "score", "level"}
    print("5. output holds only time, start, k, host group, log name, offset, session hash, actor hash, "
          "declared_bot, score, level")

    # 7. replay of rotated logs
    rot = tmp / "rot"
    rot.mkdir()
    a_, b_ = len(cc) // 3, 2 * len(cc) // 3
    with gzip.open(rot / "access.log.2.gz", "wt") as f:
        f.write("\n".join(cc[:a_]) + "\n")
    (rot / "access.log.1").write_text("\n".join(cc[a_:b_]) + "\n")
    (rot / "access.log").write_text("\n".join(cc[b_:]) + "\n")
    r = run(["--replay-rotated"], rot / "access.log", tmp / "o7.jsonl")
    assert r.returncode == 0 and "replayed" in r.stderr, r.stderr
    o7 = read_out(tmp / "o7.jsonl")
    assert [(x["time"], x["score"], x["session"]) for x in o7] == \
        [(x["time"], x["score"], x["session"]) for x in o1]
    assert {x["log"] for x in o7} == {"access.log.2.gz", "access.log.1", "access.log"}
    first_main = next(x for x in o7 if x["log"] == "access.log")
    assert first_main["offset"] >= 0
    st7 = tmp / "state7.bin"
    r = run(["--replay-rotated"], rot / "access.log", tmp / "o7b.jsonl", st7)
    assert r.returncode == 0 and st7.exists()
    last_time = max(x["time"] for x in o7)
    r = run(["--replay-rotated"], rot / "access.log", tmp / "o7c.jsonl", st7)
    assert r.returncode == 0 and "state loaded" in r.stderr, r.stderr
    o7c = read_out(tmp / "o7c.jsonl")
    skipped = int(r.stderr.split("skipped ")[1].split()[0])
    assert all(x["time"] >= last_time - 1 for x in o7c) and len(o7c) < 30 and skipped > 0.9 * len(cc), \
        (len(o7c), skipped)
    print(f"7. --replay-rotated: .2.gz + .1 + main == one-shot ({len(o7):,} decisions, offsets per file); "
          f"restart with state: {skipped:,} replayed lines skipped, {len(o7c)} decisions from the last second")

    # 8. JSON escaping of odd host names
    odd = 'we"ird\\host\x01.test'
    lines8 = [f'{odd} 192.0.2.9 - - [{g.stamp(1_795_000_000 + i)}] "GET /p{i} HTTP/1.1" 200 10 "-" '
              f'"Synthetic/odd (test)" rt=0.001 urt=-' for i in range(6)]
    (tmp / "odd.log").write_text("\n".join(lines8) + "\n")
    r = run([], tmp / "odd.log", tmp / "o8.jsonl")
    assert r.returncode == 0, r.stderr
    o8 = read_out(tmp / "o8.jsonl")
    assert len(o8) == 1 and o8[0]["host"] == odd.lower(), o8
    print("8. host with quote, backslash and a control character: valid JSON, value round-trips")

    # 9. memory limits as options + the stats line
    r = run(["--max-unknown-hosts", "4", "--max-sessions", "50"], tmp / "cc.log", tmp / "o9.jsonl")
    assert r.returncode == 0, r.stderr
    final = [x for x in r.stderr.splitlines() if x.startswith("tinybotd: final")][0]
    assert "overflow lines" in final and "alloc failures 0" in final, final
    assert int(final.split("open sessions ")[1].split()[0]) <= 50, final
    print(f"9. limits as options: {final[len('tinybotd: final '):][:150]}...")

    # 10. actor = IP-only hash
    def burst(ip, ua, t0, host="actor.test"):
        return [f'{host} {ip} - - [{g.stamp(t0 + i)}] "GET /a{i} HTTP/1.1" 404 10 "-" "{ua}" rt=0.001 urt=-'
                for i in range(5)]
    lines10 = (burst("192.0.2.50", "Synthetic/ua-one", 1_795_100_000) +
               burst("192.0.2.50", "Synthetic/ua-two", 1_795_100_010) +
               burst("198.51.100.60", "Synthetic/ua-one", 1_795_100_020))
    (tmp / "actor.log").write_text("\n".join(lines10) + "\n")
    r = run([], tmp / "actor.log", tmp / "o10.jsonl")
    assert r.returncode == 0, r.stderr
    o10 = read_out(tmp / "o10.jsonl")
    assert len(o10) == 3 and len({x["session"] for x in o10}) == 3
    assert o10[0]["actor"] == o10[1]["actor"] != o10[2]["actor"], o10
    assert all(len(x["actor"]) == 32 for x in o10)
    assert "192.0.2" not in (tmp / "o10.jsonl").read_text() and "198.51.100" not in (tmp / "o10.jsonl").read_text()
    print("10. actor: same IP with two user agents -> 2 sessions, 1 actor; other IP -> other actor; no IP text")

    # 10b. declared_bot label (never changes the level)
    uas = [("Mozilla/5.0 (compatible; TestBot/1.0; +http://bot.example/info)", 1), ("Synthetic/Crawler 2", 1),
           ("Mozilla/5.0 (X11; Linux) Chrome/120.0 Safari/537.36", 0), ("Fetcher/SPIDER-x", 1),
           ("Mozilla/5.0 (compatible; Yahoo! Slurp)", 1), ("Microsoft Office Outlook 2014", 0),
           ("tool (+https://example.test/about)", 1), ("-", 0)]
    lines10b = []
    for n, (ua, _) in enumerate(uas[:-1]):
        lines10b += burst(f"192.0.2.{100 + n}", ua, 1_795_200_000 + n * 20, host="label.test")
    (tmp / "decl.log").write_text("\n".join(lines10b) + "\n")
    r = run([], tmp / "decl.log", tmp / "o10b.jsonl")
    assert r.returncode == 0, r.stderr
    o10b = read_out(tmp / "o10b.jsonl")
    assert [x["declared_bot"] for x in o10b] == [w for _, w in uas[:-1]], [x["declared_bot"] for x in o10b]
    assert all(x["level"] == level_of(x["score"]) or abs(x["score"] - THRESHOLD) < 1e-6 or
               abs(x["score"] - WATCH) < 1e-6 for x in o10b)
    print("10b. declared_bot: bot / crawl / spider / slurp / +http in the user agent (any case) -> 1, browsers "
          "and Outlook -> 0; the level is untouched")

    # 11. salt file
    salt1, salt2 = tmp / "salt1", tmp / "salt2"
    r = run(["--salt-file", str(salt1)], tmp / "actor.log", tmp / "o11a.jsonl")
    assert r.returncode == 0 and "created salt file" in r.stderr, r.stderr
    assert salt1.stat().st_size == 16 and (salt1.stat().st_mode & 0o777) == 0o600
    r = run(["--salt-file", str(salt1)], tmp / "actor.log", tmp / "o11b.jsonl")
    assert r.returncode == 0 and "created salt file" not in r.stderr
    r = run(["--salt-file", str(salt2)], tmp / "actor.log", tmp / "o11c.jsonl")
    a, b, c = (read_out(tmp / n) for n in ("o11a.jsonl", "o11b.jsonl", "o11c.jsonl"))
    assert a == b and [x["actor"] for x in a] != [x["actor"] for x in c]
    assert [x["actor"] for x in a] != [x["actor"] for x in o10]  # not the default seed
    st11 = tmp / "state11.bin"
    r = run(["--salt-file", str(salt1)], tmp / "actor.log", tmp / "o11d.jsonl", st11)
    assert r.returncode == 0 and st11.exists()
    r = run(["--salt-file", str(salt2)], tmp / "actor.log", tmp / "o11e.jsonl", st11)
    assert r.returncode == 0 and "moved to" in r.stderr and Path(str(st11) + ".bad").exists(), r.stderr
    assert read_out(tmp / "o11e.jsonl") == c  # started empty: same decisions as a fresh run with salt2
    (tmp / "state12.bin").write_bytes(b"not a state")
    r = run([], tmp / "actor.log", tmp / "o11f.jsonl", tmp / "state12.bin")
    assert r.returncode == 0 and "starting empty" in r.stderr
    print("11. salt file: 16 random bytes, mode 0600, same file -> same hashes, other file -> other hashes; "
          "a state written with another seed (or a damaged one) is moved aside and the daemon starts empty")

    # 12. restart without duplicates: the output file is appended to; nothing already in it is written again
    out12 = tmp / "o12.jsonl"
    st12 = tmp / "state12b.bin"
    r = run(["--replay-rotated"], rot / "access.log", out12, st12)
    assert r.returncode == 0, r.stderr
    full12 = [json.dumps(x, sort_keys=True) for x in read_out(out12)]
    n12 = len(full12)
    r = run(["--replay-rotated"], rot / "access.log", out12, st12)  # restart with the state
    assert r.returncode == 0, r.stderr
    assert len(read_out(out12)) == n12, (len(read_out(out12)), n12)
    st12.unlink()                                                    # state lost: the whole replay runs again
    r = run(["--replay-rotated"], rot / "access.log", out12, st12)
    assert r.returncode == 0 and "suppressed" in r.stderr, r.stderr
    assert len(read_out(out12)) == n12, (len(read_out(out12)), n12)
    lines12 = out12.read_text().splitlines(keepends=True)            # the last 7 decisions are missing from the file
    out12b = tmp / "o12b.jsonl"
    out12b.write_text("".join(lines12[:-7]))
    r = run(["--replay-rotated"], rot / "access.log", out12b)
    assert r.returncode == 0, r.stderr
    again = [json.dumps(x, sort_keys=True) for x in read_out(out12b)]
    assert sorted(again) == sorted(full12), (len(again), n12)      # the missing ones are written, no duplicates
    print(f"12. restart with the output file kept: no duplicates after a restart with state ({n12:,} decisions stay), "
          f"after a lost state, and a file missing its last 7 decisions is completed exactly")
    print("ALL TINYBOTD CHECKS PASSED")


def expected_upto(cc, names, table, n_groups, upto):
    ref = ts.Extractor(names, table, n_groups, (5,), window_days=30, identity_salt=b"y",
                       scorers=ts.load_lightgbm_scorer_file(MODEL))
    return [d for line in cc[:upto] for d in ref.feed(line)]


if __name__ == "__main__":
    main()
