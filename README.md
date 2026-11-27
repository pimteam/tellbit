# Tellbit: Tiny Bot Behavior Detector

Tellbit spots vulnerability scanners and brute-force bots from their **first five HTTP requests**. Under the hood, it is a compact LightGBM model (300 trees, ~1 MB, 67 numeric features). There is no Python in the runtime: a C library (`libtinybot`) and a daemon (`tinybotd`) tail your nginx access log, compute the features on the fly, and write one JSON line with a score per session. In shadow mode, the daemon only logs decisions and never touches live traffic.

*Note: `tinybot` was the project's original working name. Internal identifiers (`libtinybot`, `tinybotd`, `tb_*`, `/opt/tinybot`) keep it to avoid unnecessary churn.*

Read `MODEL_CARD.md` before wiring the scores into anything automated. It covers the training data, benchmarks, and known blind spots (notably, the model cannot tell a scanner apart from a legitimate client that your site intentionally answers with 403).

## Quick start

First make nginx write the log format the daemon reads (called `extended`; reload nginx afterwards):

```nginx
log_format tellbit '$host $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent '
                   '"$http_referer" "$http_user_agent" rt=$request_time urt=$upstream_response_time';
access_log /var/log/nginx/tellbit.log tellbit;   # in addition to your existing access_log
```

**Tellbit reads only the `extended` (or `timed`) format, not `combined`.** Do not replace the log format you already use: add a second `access_log` with this format and keep the old one, so that fail2ban filters, GoAccess, awstats and other tools that parse your existing log keep working. nginx allows several `access_log` directives in one block. One trap: a `server` block that has its own `access_log` does not inherit the one from `http`, so add the second line there too (and note that `access_log off;` in a location also switches this log off for it). Lines written before you add the format cannot be replayed, because older logs have no `$host`; the daemon starts cold and warms its host-local counters over the first days.

Then build, test and run:

```bash
cd c && make                                 # builds c/build/libtinybot.so and c/build/tinybotd (C11, libm only)
cd .. && python3 stream/golden_public_v1.py  # generates a synthetic log, runs tinybotd, checks testdata/synthetic-v1.expected.tsv

c/build/tinybotd --log /var/log/nginx/tellbit.log --format extended \
    --model model/tellbit-v1-k5.txt --path-table model/path-table-v2.tsv \
    --server-names names.txt --out decisions.jsonl
```

`names.txt` should list your hostnames, one per line. See `c/OPERATING.md` for deployment details and `c/README.md` for the library and daemon reference. A sample systemd unit, installer, and logrotate config are also in `c/`.

### Banning with fail2ban (experimental)
The model does not ban anything by itself. For people who want to act on the flags, `tinybotd --action-log` writes the client IP of every `flag` decision to a separate local file, and `c/fail2ban/` has an example filter and a disabled jail. Run in shadow mode first and read the flags before enabling a ban, because sites that deliberately answer some crawlers with 403 produce flags for them (the filter skips `declared_bot=1` by default). See `c/OPERATING.md`, section 8.

## Repository layout

| Path | Content |
|---|---|
| `c/` | `libtinybot` (feature extractor and LightGBM scorer, no I/O), `tinybotd` (log reader), installer, systemd unit, memory-limit tests (`test_flood.c`) |
| `model/` | `tellbit-v1-k5.txt` (model), `thresholds.json` (flag `0.9579`, watch `0.3754`), `path-table-v2.tsv` (hashed path stats, no raw path strings) |
| `stream/` | Python reference extractor (`tinybot_stream.py`, the spec for the C code), ctypes binding, tests, `make_synthetic_log.py`, `golden_public_v1.py` |
| `testdata/` | Expected decisions for the synthetic log |
| `huggingface/` | Hugging Face model card with YAML front matter (see `UPLOAD.txt`) |

## Tests

```bash
python3 stream/golden_public_v1.py        # C-only check; with lightgbm installed, also compares C and Python feature by feature
python3 stream/test_tinybotd.py           # daemon: follow, rotation, state, salt, limits (requires lightgbm)
python3 stream/test_hashed_table.py       # SHA-256 and the hashed path table
python3 stream/test_action_log.py         # optional action log for fail2ban (set TINYBOT_FAIL2BAN_REGEX to also test the filter)
python3 stream/test_stream_v3.py          # bounded-memory behavior of the Python reference
make -C c san                             # AddressSanitizer / UBSan build into c/build-san
```

The evaluation scripts behind the model card benchmarks are not included, as they rely on private log-derived datasets.

## Privacy

`decisions.jsonl` never contains IP addresses; IPs are written only to the optional action log (`--action-log`, off by default, file mode 0600, 7 days of retention in the example logrotate snippet). User-Agents and URL paths are never written. Both `session` and `actor` are salted hashes, so keep the salt file private on your server. The path table stores only 64-bit SHA-256 prefixes of lowercased paths along with two frequency counts.

## License and citation

Licensed under Apache-2.0 (`LICENSE`). If you use Tellbit in research or write-ups, please cite it via `CITATION.cff`.

Created by Bob Handzhiev (Kiboko Labs / Cerebral Consulting). The code, evaluation, and documentation were developed with Claude (Anthropic) as a coding assistant under the author's direction and review.