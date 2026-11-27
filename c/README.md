# libtinybot / tinybotd

C port of `stream/tinybot_stream.py` (the specification). Portable C11 (no architecture
flags), targets x86_64 and aarch64. Only the C standard library plus `libm`.

```
make            # build/libtinybot.so, build/libtinybot.a, build/tinybotd
make san        # same with -fsanitize=address,undefined into build-san/
```
Builds `libtinybot.so/.a`, `tinybotd` and the test program `test_flood`. Only a C compiler and `make`
are needed (and `gzip` at run time for `--replay-rotated`).

`tb_tables.h` is generated: `python stream/gen_c_tables.py > c/tb_tables.h` (feature order and
string lists come from the Python reference).

## Log formats

Both formats are nginx `combined`-style lines; the host comes first.

* `extended` (default): `$host $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" rt=$request_time urt=$upstream_response_time`
* `timed`: the combined format followed by `host=... url=... rt=... urt=... uht=... uct=... upstream=...` fields (see `TIMED_RE` in `stream/tinybot_stream.py`).

## Library (`tinybot.h`)

No I/O, no global state, no threads. One `tb` object = one stream.

| call | purpose |
|---|---|
| `tb_config_default(&cfg)` | window 30 days, 3000 paths per host, 256 unknown host groups, 200000 sessions, timeout 1800, k = 5 |
| `tb_new(cfg)` / `tb_free` | window (days, 0 = unlimited), `max_paths_per_host`, `max_unknown_hosts`, `max_sessions` (0 = unlimited each), session timeout, prefix lengths `k` (2..64, up to 8), identity seed |
| `tb_set_server_names`, `tb_load_path_table`, `tb_load_model` | start-up data as text buffers: server names (one per line), path table TSV (`# n_groups=N`), LightGBM text model per `k` |
| `tb_observe(t, fmt, line, len, &decision)` | feed one log line (`TB_FMT_EXTENDED`, `TB_FMT_TIMED`); returns 1 with a decision (67 features + score) at the k-th request of a session, 0 otherwise, `TB_E_PARSE` for an unparsable line |
| `tb_score(t, k, features)` | score a feature vector (NaN = missing) |
| `tb_save_state` / `tb_load_state` | canonical (deterministic) little-endian state; save with `buf == NULL` to size it (0 = out of memory); load requires the same configuration and the server names set first |
| `tb_set_floor`, `tb_last_time` | replay after a state: lines with time <= floor are parsed and ignored |
| `tb_get_stats` | line / reject / skipped counters, evictions (paths, sessions, unknown hosts), released hosts, overflow lines, allocation failures, state size indicators |
| `tb_debug_fail_allocs(t, n)` | test hook: every n-th allocation fails |

Model support: LightGBM text format, `objective=binary sigmoid:1`, numerical splits only
(`decision_type` bits for default-left and missing type None/Zero/NaN are honoured);
categorical splits are refused. Score = `1 / (1 + exp(-sigmoid * sum(leaf)))`.

Behaviour that matters (all pinned by the golden tests): session = host + IP + UA with a
1800 s gap rule; missing UA = singleton sessions that still feed the host counters; host-local
counters `dp` (other sessions' first touch of the path strictly before the k-th request, own
session subtracted) in daily buckets with a window and an optional per-host path limit (evict
single-session paths first, then the least recently touched); features equal the offline
features (`features-v3`, variant E) bit for bit.

### Bounded memory (v3)

* **Known host groups** (the host groups of the server names; `www.`, case and port stripped) are
  never evicted.
* **Unknown host groups** get their own state, at most `max_unknown_hosts` at a time. A new unknown
  group at the limit evicts the least recently used unknown group if that one has been idle for more
  than the session timeout (strictly greater); otherwise the request is counted in **one shared
  overflow group** (its key contains a space, so no log host can equal it). A group whose paths have
  all left the window is released (known or unknown).
* **Sessions**: at most `max_sessions` open sessions; a new session at the limit evicts the least
  recently active one (it restarts from request 1 if it comes back).
* **No abort**: a failed allocation creates no new object, is counted in `alloc_failures` and the
  stream continues (a half-built path, session or host is never left behind; a session whose row
  cannot be stored is dropped). `tb_load_state` returns `TB_E_NOMEM` and leaves the state empty;
  start-up loaders return `TB_E_NOMEM`. `test_flood` injects failures (every n-th allocation) under
  ASAN/UBSAN/LSAN and checks that the state stays consistent (save -> load -> save is identical).
* The bound is the **product of the limits**, not a byte budget: 3000 paths x (known + unknown +
  overflow groups) and 200000 sessions x their first k requests (the stored paths of a session are
  not truncated: features are defined on the full path). Measured worst cases (synthetic floods, one
  process each; internal evaluation report): 269 MB for 300 rotating hosts with
  unique paths at the defaults, 122 MB with 64 unknown hosts; 166 MB for 200000 sessions, 90 MB for
  100000; sessions with 2000-byte URLs cost ~3 KB each.

Known limits: lines containing NUL are rejected; host names longer than 1000 bytes and lines longer
than 1 MiB are rejected; `rt`/`urt` accept only the number grammar nginx writes (the
Python reference uses the same grammar); non-ASCII path bytes are treated bytewise (nginx
escapes them, all 86 852 distinct paths of both databases are ASCII).

## tinybotd (shadow mode)

```
tinybotd --log /var/log/nginx/tellbit.log --format extended|timed \
         (--model-dir models-v5 | --model model/tellbit-v1-k5.txt) --path-table path-table-v2.tsv --server-names names.txt \
         [--k 5] [--window-days 30] [--max-paths 3000] [--max-unknown-hosts 256] [--max-sessions 200000] \
         [--flag-threshold 0.9579] [--watch-threshold 0.3754] \
         [--state state.bin --state-interval 300] [--stats-interval 3600] [--out decisions.jsonl|-] \
         [--replay-rotated] [--follow] [--from-start] \
         [--action-log FILE [--action-max-age 3600]]
```

One JSON line per decision:
`{"time","start","k","host","log","offset","session","actor","declared_bot","score","level"}` -- `time`/`start` are the epochs of
the k-th and the first request, `log` the file name, `offset` the byte offset of the k-th request's
line in that file (uncompressed offset for `.gz`), `level` is `flag` (score >= 0.9579, FPR 0.1%),
`watch` (>= 0.3754, FPR 1%) or `none`. `session` is a salted hash of host+IP+UA, `actor` a salted hash of
the IP alone (`declared_bot` is 1 when the user agent contains bot, crawl, spider, slurp or +http: an unverified label, never a feature, no effect on `level`): one scanner that rotates user agents is many sessions but one actor. Never raw IP, UA or
path (host strings are JSON-escaped). **decisions.jsonl never contains IP addresses; IPs are written only to the optional action log** (below).
* **The hash seed must be secret.** With a known seed the actor hash of an IPv4 address can be reversed by
  trying all 2^32 addresses. `--salt-file FILE` keeps 16 random bytes (created from `/dev/urandom` with
  mode 0600 at the first start; keep it next to the state and never copy it off the server).
  `--salt-seed N` is for tests only. A state written with another seed, an older format or a damaged
  state is moved to `STATE.bad` and the daemon starts empty (replay refills the counters) instead of
  failing in a restart loop.

* `--replay-rotated` reads `LOG.99 ... LOG.1` (`.gz` through `gzip -dc`, no shell) oldest first and then
  `LOG` from its start, before following. With a loaded state, lines older than the state are skipped
  (`skipped` in the stats line; lines of the state's last second are processed again).
* `--follow` tails the file (partial lines wait for their newline; rotation by inode or truncation is
  detected and the old file is drained first), `SIGTERM`/`SIGINT` save the state atomically and exit,
  `SIGHUP` reopens `--out` (logrotate). A stats line goes to stderr every `--stats-interval` seconds.
* It never blocks or changes traffic. `tinybotd.service` is an example unit (own user in group `adm`,
  `MemoryMax=256M`, `Restart=on-failure`, `Nice=10`, no network, read-only system).

`--model FILE` loads one model file (k = 5 only); `--model-dir DIR` reads `DIR/lgbm-E-k<k>.txt` for each `--k`.

### Action log (experimental, off by default)
`--action-log FILE` writes one line per **flag** decision, for fail2ban or similar tools (file mode 0600, created or reset to 0600, reopened on SIGHUP):
```
2026-11-27 10:15:30 +0000 flag ip=192.0.2.5 declared_bot=0 host=example.org score=0.981234
```
The time is the UTC time of the k-th request; `ip` is the client address of that log line (only address characters are accepted, anything else is skipped and counted);
`host` is the host group with every character outside `[A-Za-z0-9._-]` replaced by `_`. Decisions older than `--action-max-age` seconds (default 3600, 0 = no limit) are not written, so
a restart, a replay of rotated logs or a discarded state never produces old bans. `decisions.jsonl` is unchanged. Example filter, jail and logrotate snippet: `fail2ban/`, `tinybotd-action.logrotate`
(7 days: the file holds IP addresses). Run in shadow mode first and read the flags before enabling any ban; see `OPERATING.md` section 8.

Operator guide: `OPERATING.md`; installer: `install-tinybotd.sh`; logrotate snippet: `tinybotd.logrotate`.
