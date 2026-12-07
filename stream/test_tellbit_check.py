#!/usr/bin/env python3
"""Test of c/tellbit-check with synthetic logs (TEST-NET IPs, fake user agents, fake host names).

  1. extended log: exit 0, "OK", all lines accepted, sessions and host groups listed;
  2. the same lines in `timed` format: the other format is found automatically;
  3. nginx `combined` lines (no host, no rt): exit 1, the expected log_format is printed;
  4. garbage and an empty file: exit 1 / exit 2; a missing file: exit 2;
  5. --hosts and --lines work; nothing sensitive is printed (no IP, no path, no user agent) and the
     temporary directory is removed.
"""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import test_tinybotd as t  # noqa: E402

CHECK = ROOT / "c" / "tellbit-check"
DAEMON = t.DAEMON


def check(log, *args):
    return subprocess.run([str(CHECK), str(log), "--binary", str(DAEMON), "--model", str(t.MODEL),
                           "--path-table", str(t.TABLE), *args], capture_output=True, text=True, timeout=300)


def main():
    tmp = Path(tempfile.mkdtemp(prefix="tellbit-check-test-"))
    cc, timed, _ = t.build_lines()
    (tmp / "ext.log").write_text("\n".join(cc) + "\n")
    (tmp / "timed.log").write_text("\n".join(timed) + "\n")
    (tmp / "comb.log").write_text("\n".join(x.split(" ", 1)[1].rsplit(" rt=", 1)[0] for x in cc[:3000]) + "\n")
    (tmp / "garbage.log").write_text("hello world\nthis is not a log\n" * 50)
    (tmp / "empty.log").write_text("")

    before = set(os.listdir(tempfile.gettempdir()))
    r = check(tmp / "ext.log")
    assert r.returncode == 0 and "OK: the log format matches" in r.stdout, r.stdout + r.stderr
    assert "format tried: extended" in r.stdout and f"{len(cc)} of {len(cc)}" in r.stdout, r.stdout
    assert "sessions with 5 or more requests" in r.stdout and "example.org" in r.stdout, r.stdout
    for secret in ("192.0.2.", "198.51.100.", "203.0.113.", "wp-login", "Synthetic-"):
        assert secret not in r.stdout.split("first line (IPs masked):")[1].split("\n", 1)[1], secret
    print("1. extended log: exit 0, all lines accepted, host groups listed, no IP / path / user agent printed")

    r = check(tmp / "timed.log")
    assert r.returncode == 0 and "format tried: timed" in r.stdout, r.stdout + r.stderr
    print("2. timed log: the format is found automatically (extended was rejected)")

    r = check(tmp / "comb.log")
    assert r.returncode == 1 and "PROBLEM" in r.stdout and "combined" in r.stdout and "log_format tellbit" in r.stdout, r.stdout
    print("3. nginx combined format: exit 1, says what is missing and prints the log_format to add")

    r = check(tmp / "garbage.log")
    assert r.returncode == 1 and "does not look like an nginx access log" in r.stdout, r.stdout
    r = check(tmp / "empty.log")
    assert r.returncode == 2 and "empty" in r.stderr, (r.returncode, r.stderr)
    r = check(tmp / "missing.log")
    assert r.returncode == 2, r.returncode
    print("4. garbage: exit 1; empty and missing file: exit 2")

    r = check(tmp / "ext.log", "--lines", "5000", "--hosts", "example.org")
    assert r.returncode == 0 and "last 5000 lines" in r.stdout, r.stdout
    left = [x for x in set(os.listdir(tempfile.gettempdir())) - before if x.startswith("tellbit-check.")]
    assert not left, left
    print("5. --lines and --hosts work; the temporary directory is removed")
    print("ALL TELLBIT-CHECK TESTS PASSED")


if __name__ == "__main__":
    main()
