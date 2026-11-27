#!/usr/bin/env python3
"""Public golden test: libtinybot / tinybotd against the Python reference on a synthetic log.

  python3 stream/golden_public_v1.py            # check (needs c/build, i.e. `make` in c/)
  python3 stream/golden_public_v1.py --write-expected testdata/synthetic-v1.expected.tsv
                                                # (maintainers) rebuild the expected file; needs lightgbm

The log is generated from a fixed seed by stream/make_synthetic_log.py (invented hosts, documentation
IP ranges, fake user agents). Checks:
  1. the generated log has the sha256 recorded in testdata/synthetic-v1.expected.tsv;
  2. tinybotd (C, no Python) writes the decisions listed in the expected file: same time, start, k, host
     group, and |score - expected| < 1e-6 (the daemon prints scores with 6 decimals; the expected
     scores come from the Python reference, whose last bits may differ between CPU architectures);
  3. if `lightgbm` is installed: the Python reference extractor and the C library agree in lockstep
     on every decision: all 67 features exactly, the score to 1e-12, and both agree with the file.
Exit code 0 = PASS. The model and the path table are model/tellbit-v1-k5.txt and model/path-table-v2.tsv.
"""

import hashlib
import json
import math
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import make_synthetic_log as gen  # noqa: E402
import tb_ctypes as tbc  # noqa: E402
import tinybot_stream as ts  # noqa: E402

MODEL = ROOT / "model" / "tellbit-v1-k5.txt"
TABLE = ROOT / "model" / "path-table-v2.tsv"
EXPECTED = ROOT / "testdata" / "synthetic-v1.expected.tsv"
DAEMON = ROOT / "c" / "build" / "tinybotd"
FLAG, WATCH = 0.9579, 0.3754
WINDOW_DAYS, MAX_PATHS, MAX_UNKNOWN, MAX_SESSIONS = 30, 3000, 64, 100000


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def read_expected(path):
    header, rows = {}, []
    for line in Path(path).read_text().splitlines():
        if line.startswith("#"):
            key, _, value = line[1:].strip().partition(" ")
            header[key] = value.strip()
        elif line:
            t, start, k, host, score = line.split("\t")
            rows.append((int(t), int(start), int(k), host, float(score)))
    return header, rows


def python_reference(lines, names):
    table, n_groups = ts.load_path_table(TABLE)
    ex = ts.Extractor(names, table, n_groups, (5,), WINDOW_DAYS, ts.load_lightgbm_scorer_file(MODEL),
                      b"golden-public", max_paths_per_host=MAX_PATHS, max_unknown_hosts=MAX_UNKNOWN,
                      max_sessions=MAX_SESSIONS)
    return [d for line in lines for d in ex.feed(line)]


def lockstep(lines, names, ref_decisions):
    """C library vs Python reference, line by line; returns the number of decisions compared."""
    bot = tbc.TinyBot((5,), WINDOW_DAYS, MAX_PATHS, salt=(7, 9), max_unknown_hosts=MAX_UNKNOWN,
                      max_sessions=MAX_SESSIONS)
    bot.set_server_names(names)
    bot.load_path_table_file(TABLE)
    bot.load_model_file(5, MODEL)
    assert bot.feature_names() == list(ts.FEATURE_NAMES_E), "feature order differs"
    n = 0
    for line in lines:
        c = bot.observe(line)
        if c is None:
            continue
        p = ref_decisions[n]
        assert (c["k"], c["start"], c["time"], c["host_group"]) == (p.k, p.start, p.time, p.host_group), n
        for name, a, b in zip(ts.FEATURE_NAMES_E, c["features"], p.features):
            assert (a is None and b is None) or (a is not None and b is not None and a == b), (n, name, a, b)
        assert abs(c["score"] - p.score) < 1e-12, (n, c["score"], p.score)
        n += 1
    assert n == len(ref_decisions), (n, len(ref_decisions))
    return n


def run_daemon(log, names_file, out):
    cmd = [str(DAEMON), "--log", str(log), "--model", str(MODEL), "--path-table", str(TABLE),
           "--server-names", str(names_file), "--k", "5", "--window-days", str(WINDOW_DAYS),
           "--max-paths", str(MAX_PATHS), "--max-unknown-hosts", str(MAX_UNKNOWN),
           "--max-sessions", str(MAX_SESSIONS), "--flag-threshold", str(FLAG),
           "--watch-threshold", str(WATCH), "--out", str(out)]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    assert r.returncode == 0, r.stderr
    return [json.loads(x) for x in Path(out).read_text().splitlines()]


def main():
    args = sys.argv[1:]
    if args not in ([],) and not (len(args) == 2 and args[0] == "--write-expected"):
        sys.exit(__doc__)
    write = bool(args)
    tmp = Path(tempfile.mkdtemp(prefix="tellbit-golden-"))
    log, names_file = tmp / "synthetic.log", tmp / "names.txt"
    lines = gen.generate()
    log.write_text("\n".join(lines) + "\n")
    names_file.write_text("\n".join(gen.NAMES) + "\n")
    log_sha = sha(log)
    print(f"synthetic log: {len(lines):,} lines, sha256 {log_sha[:16]}...")

    if write:
        out = Path(args[1])
        if out.exists():
            sys.exit(f"output exists: {out}")
        ref = python_reference(lines, gen.NAMES)
        n = lockstep(lines, gen.NAMES, ref)
        tmp_out = out.with_name(out.name + ".building")
        with open(tmp_out, "x", encoding="utf-8") as fh:
            fh.write(f"# log_sha256 {log_sha}\n# model_sha256 {sha(MODEL)}\n# path_table_sha256 {sha(TABLE)}\n")
            fh.write(f"# seed {gen.SEED} sessions {gen.N_SESSIONS} lines {len(lines)} decisions {len(ref)}\n")
            fh.write("# time\tstart\tk\thost\tscore\n")
            for d in ref:
                fh.write(f"{d.time}\t{d.start}\t{d.k}\t{d.host_group}\t{d.score!r}\n")
        tmp_out.rename(out)
        print(f"wrote {out}: {len(ref):,} decisions (C == Python on {n:,})")
        return 0

    header, rows = read_expected(EXPECTED)
    assert header["log_sha256"] == log_sha, "generated log differs from the recorded one"
    assert header["model_sha256"] == sha(MODEL) and header["path_table_sha256"] == sha(TABLE), "model or table differs"
    print("1. log, model and path table have the recorded sha256")

    got = run_daemon(log, names_file, tmp / "decisions.jsonl")
    assert len(got) == len(rows), (len(got), len(rows))
    worst = 0.0
    for g, (t, start, k, host, score) in zip(got, rows):
        assert (g["time"], g["start"], g["k"], g["host"]) == (t, start, k, host), (g, t)
        worst = max(worst, abs(g["score"] - score))
        near = min(abs(score - FLAG), abs(score - WATCH)) < 1e-6  # the daemon prints 6 decimals
        assert near or g["level"] == ("flag" if score >= FLAG else "watch" if score >= WATCH else "none")
    assert worst < 1e-6, worst
    levels = {x: sum(1 for g in got if g["level"] == x) for x in ("flag", "watch", "none")}
    print(f"2. tinybotd: {len(got):,} decisions equal the expected file (max |dscore| {worst:.1e}); {levels}")

    try:
        import lightgbm  # noqa: F401
    except ImportError:
        print("3. skipped: lightgbm is not installed (the C-only checks above passed)")
        print("RESULT: PASS")
        return 0
    ref = python_reference(lines, gen.NAMES)
    n = lockstep(lines, gen.NAMES, ref)
    assert n == len(rows) and all(abs(d.score - r[4]) < 1e-9 for d, r in zip(ref, rows))
    print(f"3. C library == Python reference on {n:,} decisions (67 features exact, score < 1e-12), "
          "and both equal the expected file")
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
