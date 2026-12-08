#!/bin/sh
# Builds space/dist/: the static Hugging Face Space (WebAssembly build of libtinybot + page + model files).
# Needs python3 and the pip package `ziglang` (a C compiler that targets WebAssembly; no root, no emscripten):
#   python3 -m venv /tmp/zigenv && /tmp/zigenv/bin/pip install ziglang && PYTHON=/tmp/zigenv/bin/python sh space/build.sh
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(dirname "$HERE")
PYTHON=${PYTHON:-python3}
DIST=$HERE/dist
rm -rf "$DIST" && mkdir -p "$DIST"

"$PYTHON" -m ziglang cc -target wasm32-wasi -O2 -std=c11 -I"$ROOT/c" -o "$DIST/tellbit.wasm" \
    -Dstrchr=tw_strchr -Dstrtok_r=tw_strtok_r "$ROOT/c/tinybot.c" "$HERE/wasm/tb_wasm.c" -mexec-model=reactor \
    -Wl,--export=tw_init -Wl,--export=tw_observe -Wl,--export=tw_score -Wl,--export=tw_declared_bot \
    -Wl,--export=tw_time -Wl,--export=tw_host -Wl,--export=tw_alloc -Wl,--export=tw_free
python3 "$ROOT/stream/make_synthetic_log.py" "$DIST/synthetic.log" "$DIST/.names"
rm "$DIST/.names"
cp "$ROOT/model/tellbit-v1-k5.txt" "$ROOT/model/path-table-v2.tsv" "$HERE/presets.json" "$HERE/index.html" "$HERE/README.md" "$DIST/"
chmod 644 "$DIST"/*
ls -la "$DIST"
