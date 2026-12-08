#!/bin/sh
# 10-second demo: build tinybotd if needed, run it on the synthetic log, print a compact summary.
# Needs a C compiler, make and python3 (standard library only). Writes only into a temporary directory.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=$ROOT/c/build/tinybotd
[ -x "$BIN" ] || make -s -C "$ROOT/c" build/tinybotd >/dev/null
TMP=$(mktemp -d "${TMPDIR:-/tmp}/tellbit-demo.XXXXXX")
trap 'rm -rf "$TMP"' EXIT INT TERM

python3 "$ROOT/stream/make_synthetic_log.py" "$TMP/synthetic.log" "$TMP/names.txt"
LINES=$(wc -l < "$TMP/synthetic.log")

START=$(date +%s%N)
"$BIN" --log "$TMP/synthetic.log" --model "$ROOT/model/tellbit-v1-k5.txt" \
       --path-table "$ROOT/model/path-table-v2.tsv" --server-names "$TMP/names.txt" \
       --k 5 --out "$TMP/decisions.jsonl" 2>"$TMP/stderr.txt"
END=$(date +%s%N)

MS=$(( (END - START) / 1000000 ))
[ "$MS" -ge 1 ] || MS=1
n() { grep -c "\"level\":\"$1\"" "$TMP/decisions.jsonl" || true; }
echo "Tellbit demo: tinybotd (C) on a synthetic nginx log, no Python in the scoring path"
echo "log lines:   $LINES"
echo "decisions:   $(wc -l < "$TMP/decisions.jsonl") sessions with 5+ requests   flag $(n flag)   watch $(n watch)   none $(n none)"
echo "elapsed:     $MS ms   ($(( LINES * 1000 / MS )) lines/sec)"
echo "(the synthetic log is made of about 30% bot sessions by construction: these shares are not real-world rates)"
echo "sample decisions (no IP, user agent or path is ever written):"
grep '"level":"flag"' "$TMP/decisions.jsonl" | head -1
grep '"level":"none"' "$TMP/decisions.jsonl" | head -1
