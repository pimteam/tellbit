#!/usr/bin/env python3
"""Unit tests of the hashed path table (v2) in the Python reference and in libtinybot (C).

  python3 stream/test_hashed_table.py   (needs c/build/libtinybot.so and model/; lightgbm is not needed)

SHA-256 of the C code against hashlib (FIPS vectors, every length 0..300, random data), path_key
semantics (lower-case, 64-bit big-endian prefix), the v2 file (format, sorted, no path string, same
numbers as v1), loaders (Python v1 / v2, C v1 / v2, bad input and duplicate keys are rejected) and
identical global features for the same sessions from the v1 and the v2 table (Python and C).
The shipped model/path-table-v2.tsv is checked for format only (its v1 source is private); the v1 / v2
equivalence is checked on a synthetic v1 table built here from generic paths.
"""
import ctypes
import hashlib
import random
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
TABLE_V2 = ROOT / "model" / "path-table-v2.tsv"
MODEL = ROOT / "model" / "tellbit-v1-k5.txt"
sys.path.insert(0, str(HERE))
import make_synthetic_log as gen  # noqa: E402
import tb_ctypes as tbc  # noqa: E402
import tinybot_stream as ts  # noqa: E402

FAILED = 0


def check(cond, text):
    global FAILED
    print(("ok   " if cond else "FAIL ") + text, flush=True)
    FAILED += 0 if cond else 1


def main():
    lib = tbc.load_library()
    lib.tb_debug_sha256.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]

    def c_sha(data):
        buf = ctypes.create_string_buffer(32)
        lib.tb_debug_sha256(data, len(data), buf)
        return buf.raw

    # 1. SHA-256
    vectors = [(b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
               (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
               (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
               (b"a" * 1000000, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")]
    check(all(c_sha(m).hex() == h for m, h in vectors), "C SHA-256 equals the FIPS 180-4 / NIST vectors (empty, abc, 448-bit, 1e6 x 'a')")
    rnd = random.Random(20261126)
    bad = 0
    for n in list(range(0, 301)) + [511, 512, 513, 1000, 4095]:
        data = bytes(rnd.randrange(256) for _ in range(n))
        bad += c_sha(data) != hashlib.sha256(data).digest()
    check(bad == 0, "C SHA-256 equals hashlib for lengths 0..300 and block-boundary sizes (random data)")

    # 2. path_key
    check(ts.path_key("/Wp-Login.PHP") == ts.path_key("/wp-login.php"), "path_key lower-cases the path")
    d = hashlib.sha256(b"/wp-login.php").digest()
    check(ts.path_key("/wp-login.php") == int.from_bytes(d[:8], "big"), "path_key = first 8 bytes of SHA-256, big-endian u64")

    # 3. the shipped v2 file (format only) and a synthetic v1 table
    tmp = Path(tempfile.mkdtemp(prefix="tellbit-hashed-"))
    shipped, n2 = ts.load_path_table_hashed(TABLE_V2)
    text = TABLE_V2.read_text()
    lines = text.splitlines()
    check(lines[0] == "# n_groups=82 hash=sha256-64" and n2 == 82, "shipped v2 header '# n_groups=82 hash=sha256-64'")
    keys = [int(x.split("\t")[0], 16) for x in lines[1:]]
    check(keys == sorted(keys) and len(set(keys)) == len(keys) == len(shipped), f"shipped v2 rows sorted by key, unique ({len(keys):,})")
    check(all(len(x.split("\t")[0]) == 16 for x in lines[1:]), "every key is 16 hex digits, lower case")
    check(all(x.count("\t") == 2 and x.split("\t")[1].isdigit() and x.split("\t")[2].isdigit() for x in lines[1:]),
          "every row is <key> TAB <good_groups> TAB <bad_groups>")
    check("/" not in text and "." not in text.replace("hash=sha256-64", ""), "no path text (no slash, no dot) anywhere in the shipped v2 file")
    seen = [p for p in gen.SCAN_PATHS + gen.SITE_PATHS if ts.path_key(p) in shipped]
    check(len(seen) >= 10, f"the shipped table knows the common probe / site paths of the synthetic log ({len(seen)} of {len(gen.SCAN_PATHS + gen.SITE_PATHS)})")
    n1 = 82
    rnd_t = random.Random(4)
    v1 = {p: (rnd_t.randrange(0, 83), rnd_t.randrange(0, 83)) for p in gen.SCAN_PATHS + gen.SITE_PATHS + gen.CRAWL_PATHS}
    v1_file = tmp / "synthetic-v1.tsv"
    v1_file.write_text(f"# n_groups={n1}\n" + "".join(f"{p}\t{g}\t{b}\n" for p, (g, b) in sorted(v1.items())))
    v2 = ts.hash_table(v1)
    v2_file = tmp / "synthetic-v2.tsv"
    v2_file.write_text(f"# n_groups={n1} hash=sha256-64\n" + "".join(f"{k:016x}\t{g}\t{b}\n" for k, (g, b) in sorted(v2.items())))
    check(ts.load_path_table_hashed(v2_file) == (v2, n1) and ts.load_path_table_tsv(v1_file)[0] == v1, "synthetic v1 and v2 files load to the same content (Python)")

    # 4. Python Extractor features identical from v1 / v2 table
    paths = list(v1) + ["/never-seen-path", "/WP-LOGIN.php", "/"]
    rows_sets = [[rnd.choice(paths) for _ in range(5)] for _ in range(2000)]
    same = all(ts.global_features(r, ts.hash_table(v1), n1) == ts.global_features(r, v2, n1) for r in rows_sets)
    check(same, "global_features (Python) identical for the v1-derived and the v2 table on 2000 random prefixes")

    # 5. C loaders
    def load(data):
        bot = tbc.TinyBot((5,), 30, 3000, salt=(7, 9), lib=lib)
        rc = lib.tb_load_path_table(bot.h, data, len(data))
        return bot, rc
    b1, rc1 = load(v1_file.read_bytes())
    b2, rc2 = load(v2_file.read_bytes())
    b3, rc3 = load(TABLE_V2.read_bytes())
    check(rc1 == 0 and rc2 == 0 and rc3 == 0, "C loads the synthetic v1, the synthetic v2 and the shipped v2 file")
    good = v2_file.read_text().splitlines()
    first = good[1]
    cases = {
        "duplicate key": "\n".join(good[:2] + [first] + good[2:]) + "\n",
        "key too short": "\n".join(good[:1] + ["0123456789abcde\t1\t0"] + good[1:]) + "\n",
        "upper-case hex": "\n".join(good[:1] + ["0123456789ABCDEF\t1\t0"] + good[1:]) + "\n",
        "non-hex key": "\n".join(good[:1] + ["0123456789abcdeg\t1\t0"] + good[1:]) + "\n",
        "missing counts": "\n".join(good[:1] + ["0123456789abcdef"] + good[1:]) + "\n",
        "no n_groups": "\n".join(["# hash=sha256-64"] + good[1:]) + "\n",
    }
    for name, body in cases.items():
        _, rc = load(body.encode())
        check(rc != 0, f"C rejects v2 file with {name} (rc {rc})")
    _, rc = load(("# n_groups=82\n" + "/a\t1\t0\n/a\t2\t0\n").encode())
    check(rc != 0, "C rejects a v1 file with a duplicate path")
    for name, body in {"duplicate key": cases["duplicate key"], "bad hex": cases["non-hex key"]}.items():
        p = tmp / "tmp-hashed-test.tsv"
        p.write_text(body)
        try:
            ts.load_path_table_hashed(p)
            check(False, f"Python rejects v2 file with {name}")
        except ValueError:
            check(True, f"Python rejects v2 file with {name}")
        finally:
            p.unlink()

    # 6. same C features from v1 and v2 table: a session with 5 requests to table paths and unseen ones
    names = ["example.org"]
    results = []
    for tf in (v1_file, v2_file):
        bot = tbc.TinyBot((5,), 30, 3000, salt=(7, 9), lib=lib)
        bot.set_server_names(names)
        bot.load_path_table_file(tf)
        bot.load_model_file(5, MODEL)
        feats = []
        r2 = random.Random(5)
        for s in range(300):
            ua = f"Mozilla/5.0 (X11) fake-{s}"
            ip = f"192.0.2.{s % 250 + 1}"
            for i in range(5):
                p = r2.choice(paths)
                line = (f'example.org {ip} - - [26/Nov/2026:10:{s // 60:02d}:{s % 60:02d} +0000] "GET {p} HTTP/1.1" 200 100 "-" '
                        f'"{ua}" rt=0.010 urt=0.010')
                c = bot.observe(line, tbc.FMT_EXTENDED)
                if c:
                    feats.append((tuple(c["features"]), c["score"]))
        results.append(feats)
    check(len(results[0]) > 100 and results[0] == results[1], f"C: features and scores identical for the v1 and the v2 table ({len(results[0])} decisions, synthetic TEST-NET sessions)")
    print("\nRESULT:", "PASS" if not FAILED else f"FAIL ({FAILED})")
    sys.exit(1 if FAILED else 0)


if __name__ == "__main__":
    main()
