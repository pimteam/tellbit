#!/usr/bin/env python3
"""Tests of the optional action log of tinybotd (--action-log, for fail2ban). Synthetic lines only
(TEST-NET addresses, fake user agents).

  TINYBOT_MODEL=<model file> TINYBOT_PATH_TABLE=<path table> python3 stream/test_action_log_v1.py
  (defaults: model/tellbit-v1-k5.txt and model/path-table-v2.tsv next to the repository root)

  1. option off: no action file anywhere, no IP in decisions.jsonl;
  2. option on: exactly the flag decisions, one line each, fixed format, the client IP of the k-th log
     line, declared_bot and score as in the decision; file mode 0600 (also when it existed with 0644);
  3. decisions older than --action-max-age (default 3600 s) are not written (a replay or a restart never
     bans old traffic); --action-max-age 0 writes them;
  4. a client field that is not an address is never written (counted as skipped);
  5. --follow: SIGHUP reopens the action log (logrotate), both files keep mode 0600;
  6. when fail2ban-regex is installed (or TINYBOT_FAIL2BAN_REGEX names the command), the example filter
     matches the lines it should (not declared bots, and the time zone does not matter).
"""

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
DAEMON = Path(os.environ.get("TINYBOTD", ROOT / "c" / "build" / "tinybotd"))
MODEL = Path(os.environ.get("TINYBOT_MODEL", ROOT / "model" / "tellbit-v1-k5.txt"))
TABLE = Path(os.environ.get("TINYBOT_PATH_TABLE", ROOT / "model" / "path-table-v2.tsv"))
FILTER = ROOT / "c" / "fail2ban" / "tellbit.conf"
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
LINE_RE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) \+0000 flag ip=(\S+) declared_bot=([01]) "
                     r"host=([A-Za-z0-9._-]+) score=(0\.\d{6}|1\.000000)$")


def stamp(t):
    g = time.gmtime(t)
    return f"{g.tm_mday:02d}/{MONTHS[g.tm_mon - 1]}/{g.tm_year:04d}:{g.tm_hour:02d}:{g.tm_min:02d}:{g.tm_sec:02d} +0000"


def brute(ip, t0, ua="Synthetic-brute/1.0"):
    return [f'example.org {ip} - - [{stamp(t0 + 3 * i)}] "POST /wp-login.php HTTP/1.1" 200 3100 "-" "{ua}" '
            f"rt=0.050 urt=0.050" for i in range(6)]


def visitor(ip, t0, n):
    """A browsing visitor: a page, its assets, then a second page (scores low, level none)."""
    ua = f"Mozilla/5.0 (X11; Linux x86_64) Synthetic/{n}"
    seq = (("/", "-"), ("/assets/site.css", "https://example.org/"), ("/assets/app.js", "https://example.org/"),
           ("/blog/post-1/", "https://example.org/"), ("/images/logo.png", "https://example.org/blog/post-1/"))
    return [f'example.org {ip} - - [{stamp(t0 + 7 * i)}] "GET {p} HTTP/1.1" 200 {900 + 3000 * i} "{ref}" "{ua}" '
            f"rt=0.020 urt=0.020" for i, (p, ref) in enumerate(seq)]


def build(t0):
    """Interleaved sessions in time order; returns the lines."""
    rows = []
    for n in range(6):
        rows += [(t0 + 100 * n + 3 * i, line) for i, line in enumerate(brute(f"192.0.2.{10 + n}", t0 + 100 * n))]
    for n in range(2):  # declared bots that behave like the brute forcers
        ua = "Synthetic-bot/1.0 (+http://bot.example/info)"
        rows += [(t0 + 1000 + 100 * n + 3 * i, line)
                 for i, line in enumerate(brute(f"198.51.100.{20 + n}", t0 + 1000 + 100 * n, ua))]
    for n in range(8):
        rows += [(t0 + 2000 + 100 * n + 7 * i, line)
                 for i, line in enumerate(visitor(f"203.0.113.{30 + n}", t0 + 2000 + 100 * n, n))]
    rows.sort(key=lambda r: r[0])
    return [line for _, line in rows]


def run(tmp, log, out, extra=()):
    cmd = [str(DAEMON), "--log", str(log), "--model", str(MODEL), "--path-table", str(TABLE),
           "--server-names", str(tmp / "names.txt"), "--k", "5", "--window-days", "30", "--out", str(out)]
    return subprocess.run(cmd + list(extra), capture_output=True, text=True, timeout=300)


def read_out(path):
    return [json.loads(x) for x in Path(path).read_text().splitlines()]


def mode(path):
    return os.stat(path).st_mode & 0o777


def client_ip_at(lines, offset):
    pos = 0
    for line in lines:
        if pos == offset:
            return line.split(" ")[1]
        pos += len(line.encode()) + 1
    raise AssertionError(offset)


def main():
    tmp = Path(tempfile.mkdtemp(prefix="tinybotd-action-"))
    (tmp / "names.txt").write_text("example.org\n")
    old = build(1_767_225_600)  # 2026-01-01: older than the default max age
    (tmp / "old.log").write_text("\n".join(old) + "\n")

    # 1. option off
    r = run(tmp, tmp / "old.log", tmp / "d1.jsonl")
    assert r.returncode == 0, r.stderr
    d1 = read_out(tmp / "d1.jsonl")
    flags = [d for d in d1 if d["level"] == "flag"]
    assert len(flags) >= 6 and len(flags) < len(d1), (len(flags), len(d1))
    assert any(d["declared_bot"] == 1 for d in flags), "the declared-bot brute forcers should be flagged"
    text = (tmp / "d1.jsonl").read_text()
    assert not re.search(r"\b(192\.0\.2|198\.51\.100|203\.0\.113)\.", text)
    assert sorted(p.name for p in tmp.iterdir()) == ["d1.jsonl", "names.txt", "old.log"], list(tmp.iterdir())
    assert "action log" not in r.stderr
    print(f"1. option off: no action file, no IP in decisions.jsonl ({len(d1)} decisions, {len(flags)} flag)")

    # 2. option on
    act = tmp / "action.log"
    act.write_text("")
    os.chmod(act, 0o644)
    r = run(tmp, tmp / "old.log", tmp / "d2.jsonl", ["--action-log", str(act), "--action-max-age", "0"])
    assert r.returncode == 0, r.stderr
    d2 = read_out(tmp / "d2.jsonl")
    assert d2 == d1, "decisions.jsonl must not change when the action log is on"
    lines = act.read_text().splitlines()
    assert len(lines) == len(flags), (len(lines), len(flags))
    for line, d in zip(lines, flags):
        m = LINE_RE.match(line)
        assert m, line
        assert m.group(2) == client_ip_at(old, d["offset"]), (line, d["offset"])
        assert int(m.group(3)) == d["declared_bot"] and m.group(4) == d["host"]
        assert time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(d["time"])) == m.group(1)
        assert abs(float(m.group(5)) - d["score"]) < 1e-9
    assert mode(act) == 0o600, oct(mode(act))
    assert f"action log: lines {len(flags)} skipped 0" in r.stderr, r.stderr
    print(f"2. option on: {len(lines)} lines = the flag decisions, fixed format, IP of the k-th line, "
          f"mode 0600 (file existed with 0644), decisions.jsonl unchanged")

    # 3. max age
    act3 = tmp / "action3.log"
    r = run(tmp, tmp / "old.log", tmp / "d3.jsonl", ["--action-log", str(act3)])
    assert r.returncode == 0 and act3.read_text() == "" and mode(act3) == 0o600, r.stderr
    assert f"action log: lines 0 skipped {len(flags)}" in r.stderr, r.stderr
    now = int(time.time()) - 4000
    new = build(now)
    (tmp / "new.log").write_text("\n".join(new) + "\n")
    act3b = tmp / "action3b.log"
    r = run(tmp, tmp / "new.log", tmp / "d3b.jsonl", ["--action-log", str(act3b), "--action-max-age", "100000"])
    assert r.returncode == 0 and len(act3b.read_text().splitlines()) == len(flags), r.stderr
    r = run(tmp, tmp / "new.log", tmp / "d3c.jsonl", ["--action-log", str(tmp / "action3c.log"), "--action-max-age", "60"])
    assert (tmp / "action3c.log").read_text() == "", "decisions older than 60 s must not be written"
    print(f"3. old decisions are not written by default (skipped {len(flags)}); --action-max-age limits / "
          "0 disables the limit")

    # 4. not an address
    bad = [line.replace(" 192.0.2.10 ", " zz!x ").replace(" 192.0.2.11 ", " 1.2.3.4;rm ") for line in old]
    (tmp / "bad.log").write_text("\n".join(bad) + "\n")
    act4 = tmp / "action4.log"
    r = run(tmp, tmp / "bad.log", tmp / "d4.jsonl", ["--action-log", str(act4), "--action-max-age", "0"])
    d4 = read_out(tmp / "d4.jsonl")
    assert r.returncode == 0 and len(d4) == len(d1), r.stderr
    got = act4.read_text().splitlines()
    assert len(got) == len(flags) - 2 and all(LINE_RE.match(x) for x in got), (len(got), len(flags))
    assert "zz!" not in act4.read_text() and "rm" not in act4.read_text()
    assert "skipped 2" in r.stderr, r.stderr
    print("4. a client field that is not an address is never written (2 skipped, counted)")

    # 5. SIGHUP reopen
    live = tmp / "live.log"
    act5 = tmp / "action5.log"
    live.write_text("")
    cmd = [str(DAEMON), "--log", str(live), "--model", str(MODEL), "--path-table", str(TABLE),
           "--server-names", str(tmp / "names.txt"), "--k", "5", "--out", str(tmp / "d5.jsonl"),
           "--action-log", str(act5), "--action-max-age", "0", "--follow", "--from-start"]
    proc = subprocess.Popen(cmd, stderr=subprocess.PIPE, text=True)
    time.sleep(0.8)
    with live.open("a") as f:
        f.write("\n".join(brute("192.0.2.70", 1_767_300_000)) + "\n")
    time.sleep(1.5)
    act5.rename(tmp / "action5.log.1")
    proc.send_signal(signal.SIGHUP)
    time.sleep(1.0)
    with live.open("a") as f:
        f.write("\n".join(brute("192.0.2.71", 1_767_300_100)) + "\n")
    time.sleep(1.5)
    proc.send_signal(signal.SIGTERM)
    err = proc.communicate(timeout=30)[1]
    assert proc.returncode == 0, err
    a1 = (tmp / "action5.log.1").read_text().splitlines()
    a2 = act5.read_text().splitlines()
    assert len(a1) == 1 and "ip=192.0.2.70 " in a1[0] and len(a2) == 1 and "ip=192.0.2.71 " in a2[0], (a1, a2)
    assert mode(act5) == 0o600 and mode(tmp / "action5.log.1") == 0o600
    print("5. follow: SIGHUP reopens the action log, the rotated and the new file hold one line each, mode 0600")

    # 6. fail2ban filter
    f2b = os.environ.get("TINYBOT_FAIL2BAN_REGEX") or shutil.which("fail2ban-regex")  # command, may be "python3 /path/fail2ban-regex"
    if f2b and FILTER.exists():
        r = subprocess.run(f2b.split() + [str(act), str(FILTER)], capture_output=True, text=True)
        n_human = sum(1 for x in lines if " declared_bot=0 " in x)
        m = re.search(r"Lines: (\d+) lines, \d+ ignored, (\d+) matched, (\d+) missed", r.stdout)
        assert m and int(m.group(2)) == n_human and int(m.group(1)) == len(lines), r.stdout[-600:]
        print(f"6. fail2ban-regex: {n_human} of {len(lines)} lines match (declared_bot=1 lines are skipped)")
    else:
        print("6. skipped: fail2ban-regex or c/fail2ban/tellbit.conf not available")

    shutil.rmtree(tmp)
    print("ALL ACTION LOG CHECKS PASSED")


if __name__ == "__main__":
    main()
