# Tellbit — Tiny Bot Behavior Detector

Tellbit predicts whether an HTTP session is a vulnerability scanner or brute-force bot from its **first five requests**. The model is a small LightGBM
ensemble (300 trees, about 1 MB, 67 numeric features). It runs without Python: a C library (`libtinybot`) and a daemon (`tinybotd`) read an nginx access
log, build the features and write one JSON line with a score per session. In shadow mode the daemon only writes decisions; it never touches traffic.

*tinybot is the original working name; internal identifiers (`libtinybot`, `tinybotd`, `tb_*`, `/opt/tinybot`) keep it.*

Read `MODEL_CARD.md` before using the scores: it states what the model was trained on, the numbers, and the limitations (in particular: it cannot tell a
scanner from a client that the site deliberately answers with 403).

## Quick start
```
cd c && make                      # build/libtinybot.so, build/tinybotd (C11, libm only)
cd .. && python3 stream/golden_public_v1.py   # builds a synthetic log, runs tinybotd, compares with testdata/synthetic-v1.expected.tsv
build=c/build
$build/tinybotd --log /var/log/nginx/access.log --format extended \
    --model model/tellbit-v1-k5.txt --path-table model/path-table-v2.tsv \
    --server-names names.txt --out decisions.jsonl
```
`names.txt` lists your own host names, one per line. Operator guide: `c/OPERATING.md`; library and daemon reference: `c/README.md`;
example systemd unit, installer and logrotate snippet are in `c/`.

## What is in the repository
| path | content |
|---|---|
| `c/` | `libtinybot` (feature extractor + LightGBM scorer, no I/O), `tinybotd` (log reader), installer, unit, tests of memory limits (`test_flood.c`) |
| `model/` | `tellbit-v1-k5.txt` (model), `thresholds.json` (flag 0.9579, watch 0.3754), `path-table-v2.tsv` (hashed path statistics, no path strings) |
| `stream/` | Python reference extractor (`tinybot_stream.py`, the specification of the C code), ctypes binding, tests, `make_synthetic_log.py`, `golden_public_v1.py` |
| `testdata/` | expected decisions for the synthetic log |
| `huggingface/` | the model card with YAML front matter for the Hugging Face repository (see `UPLOAD.txt`) |

## Tests
```
python3 stream/golden_public_v1.py        # C-only check; with lightgbm installed it also compares C and Python feature by feature
python3 stream/test_tinybotd.py           # daemon: follow, rotation, state, salt, limits (needs lightgbm)
python3 stream/test_hashed_table.py       # SHA-256 and the hashed path table
python3 stream/test_stream_v3.py          # bounded-memory behaviour of the reference
make -C c san                             # AddressSanitizer / UBSAN build into c/build-san
```
The evaluation scripts behind the numbers in the model card depend on private log-derived databases and are not published.

## Privacy
Raw IP addresses, User-Agents and paths are never written. `session` and `actor` are salted hashes; keep the salt file on the server. The path table stores only
64-bit SHA-256 prefixes of lower-cased paths with two counts each.

## Citation and license
Apache-2.0 (`LICENSE`). Cite with `CITATION.cff`. Author: Bob Handzhiev, Kiboko Labs / Cerebral Consulting. The code, evaluation and documentation were
developed with Claude (Anthropic) as an AI coding assistant, under the author's direction and review.
