# Tellbit: Tiny Bot Behavior Detector

Tellbit spots vulnerability scanners and brute-force bots from their **first five HTTP requests**. Under the hood, it is a compact LightGBM model (300 trees, ~1 MB, 67 numeric features). There is no Python in the runtime: a C library (`libtinybot`) and a daemon (`tinybotd`) tail your nginx access log, compute the features on the fly, and write one JSON line with a score per session. In shadow mode, the daemon only logs decisions and never touches live traffic.

*Note: `tinybot` was the project's original working name. Internal identifiers (`libtinybot`, `tinybotd`, `tb_*`, `/opt/tinybot`) keep it to avoid unnecessary churn.*

Read `MODEL_CARD.md` before wiring the scores into anything automated. It covers the training data, benchmarks, and known blind spots (notably, the model cannot tell a scanner apart from a legitimate client that your site intentionally answers with 403).

## Try it in 10 seconds

**In the browser:** the [live demo on Hugging Face](https://huggingface.co/spaces/kibokolabs/tellbit-demo) runs the real C library (`libtinybot`, compiled to WebAssembly) on log lines you paste, or on four ready examples: a WordPress scanner, a brute-force login, a normal visitor, and Bingbot blocked by site policy. It runs in your browser, so what you paste never leaves your machine.

**On your machine:** with a C compiler, `make` and `python3`, from the repository root:

```bash
make demo
```

It builds `tinybotd`, runs it on a deterministic synthetic log and prints a summary (the numbers depend on your CPU):

```text
Tellbit demo: tinybotd (C) on a synthetic nginx log, no Python in the scoring path
log lines:   14010
decisions:   1287 sessions with 5+ requests   flag 438   watch 215   none 634
elapsed:     101 ms   (138712 lines/sec)
(the synthetic log is made of about 30% bot sessions by construction: these shares are not real-world rates)
sample decisions (no IP, user agent or path is ever written):
{"time":1767225734,"start":1767225662,"k":5,"host":"example.org","log":"synthetic.log","offset":564,"session":"c12e6e197761344aadf5759bbe6629bc","actor":"f61b11ebfc1c16d05e97fde908ae629b","declared_bot":0,"score":0.981073,"level":"flag"}
{"time":1767225842,"start":1767225800,"k":5,"host":"example.org","log":"synthetic.log","offset":2836,"session":"0465edf6dbcec0574f96a544020430b2","actor":"1f39f4dc33e816a99cb59c44a2116d7b","declared_bot":0,"score":0.311048,"level":"none"}
```

## Quick start

### Debian / Ubuntu (amd64 or arm64): the package

Download the package for your architecture from the [latest release](https://github.com/pimteam/tellbit/releases/latest) and install it:

```bash
VERSION=1.1.0; ARCH=$(dpkg --print-architecture)       # amd64 or arm64
curl -LO https://github.com/pimteam/tellbit/releases/download/v$VERSION/tellbit_${VERSION}_$ARCH.deb
curl -LO https://github.com/pimteam/tellbit/releases/download/v$VERSION/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS               # must say OK
sudo apt install ./tellbit_${VERSION}_$ARCH.deb
```

Then, on the web server:

```bash
sudo tellbit-setup                         # shows the sites it finds in your nginx configuration; changes nothing
sudo tellbit-setup --write --write-nginx   # writes /etc/tellbit/ and the Tellbit log format + access_log (runs nginx -t)
sudo systemctl reload nginx                # the Tellbit log starts to fill
tellbit-check /var/log/nginx/tellbit.log   # after some traffic: is the format right, and what would it flag?
sudo systemctl enable --now tinybotd       # shadow mode: it only writes decisions to /var/log/tinybot/decisions.jsonl
```

`tellbit-check` also works on a log you already have, before you install anything else. Settings live in `/etc/tellbit/tellbit.conf`; the guide is `/usr/share/doc/tellbit/OPERATING.md` (also `c/OPERATING.md` here).
Tellbit never blocks anything: it writes one decision per session. Read the flags on your own server before you act on them.

**Tellbit reads only the `extended` (or `timed`) format, not `combined`.** Do not replace the log format you already use: add a second `access_log` with this format and keep the old one, so that fail2ban filters, GoAccess, awstats and other tools that parse your existing log keep working. nginx allows several `access_log` directives in one block. One trap: a `server` block that has its own `access_log` does not inherit the one from `http`, so add the second line there too (and note that `access_log off;` in a location also switches this log off for it). Lines written before you add the format cannot be replayed, because older logs have no `$host`; the daemon starts cold and warms its host-local counters over the first days.

### From source (any Linux)

```bash
cd c && make                                 # builds c/build/libtinybot.so and c/build/tinybotd (C11, libm only)
cd .. && python3 stream/golden_public_v1.py  # generates a synthetic log, runs tinybotd, checks testdata/synthetic-v1.expected.tsv

cd c && sudo ./install-tinybotd.sh --model ../model/tellbit-v1-k5.txt --path-table ../model/path-table-v2.tsv
sudo tellbit-setup --write --write-nginx && sudo systemctl reload nginx     # then tellbit-check and enable, as above
```

Or run the daemon by hand on a log in the `extended` format (the nginx lines `tellbit-setup` adds):

```nginx
log_format tellbit '$host $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent '
                   '"$http_referer" "$http_user_agent" rt=$request_time urt=$upstream_response_time';
access_log /var/log/nginx/tellbit.log tellbit;   # in addition to your existing access_log
```

```bash
c/build/tinybotd --log /var/log/nginx/tellbit.log --format extended \
    --model model/tellbit-v1-k5.txt --path-table model/path-table-v2.tsv \
    --server-names names.txt --out decisions.jsonl
```

`names.txt` lists your hostnames, one per line. See `c/OPERATING.md` for deployment details and `c/README.md` for the library and daemon reference.

### Banning with fail2ban (experimental, optional)
Tellbit never blocks anything by itself. If you want to act on the flags, fail2ban can ban the IP addresses of flagged sessions. Do it in two stages: **a dry run first** (fail2ban only logs the bans it would make), real bans after you have read them. Run the daemon in shadow mode for a few days before you start, so you know what the flags look like on your site.

The package does not ship the fail2ban files; take them from the same release. On the server (Debian / Ubuntu, after the steps above):

```bash
sudo apt install fail2ban
BASE=https://raw.githubusercontent.com/pimteam/tellbit/v1.1.0/c
sudo curl -fL $BASE/fail2ban/tellbit.conf        -o /etc/fail2ban/filter.d/tellbit.conf
sudo curl -fL $BASE/fail2ban/tellbit-jail.conf   -o /etc/fail2ban/jail.d/tellbit.local
sudo curl -fL $BASE/tinybotd-action.logrotate    -o /etc/logrotate.d/tinybotd-action
```

1. **Write the action log** (client IP of every `flag` decision, mode 0600, only the flags): add this line to `/etc/tellbit/tellbit.conf`, then restart:

   ```bash
   echo 'TELLBIT_EXTRA_ARGS=--action-log /var/log/tinybot/action.log' | sudo tee -a /etc/tellbit/tellbit.conf
   sudo systemctl restart tinybotd
   ```

2. **Check the filter** once the file has some lines (it appears at the first flag; give it some hours of traffic): `sudo fail2ban-regex /var/log/tinybot/action.log tellbit` must show matched lines.
3. **Edit `/etc/fail2ban/jail.d/tellbit.local`** for the dry run: set `enabled = true`, remove the `#` before `action = dummy`, and put your own addresses (office, monitoring, payment providers) in `ignoreip` (remove the `#` there too). Leave `port = http,https` as it is: without it fail2ban would also ban SSH. Then `sudo fail2ban-client restart tellbit`.
4. **Read the dry run**: `sudo grep '\[tellbit\]' /var/log/fail2ban.log` shows every ban that would have happened, nothing is blocked. Count them per day, look at the banned addresses in your access log, and ask yourself whether you would have banned them by hand. Sites that answer some crawlers with 403 on purpose produce flags for them; the filter skips clients that say they are bots (`declared_bot=1`).
5. **Go live**: delete the `action = dummy` line and run `sudo fail2ban-client restart tellbit` (`reload` is not enough, on fail2ban 1.0.2 it leaves the jail without an action). Check `sudo fail2ban-client get tellbit actions`, `sudo iptables -S INPUT` (the jump to `f2b-tellbit` must only be for ports 80 and 443) and `sudo fail2ban-client status tellbit`. A ban lasts one day (`bantime`); `sudo fail2ban-client set tellbit unbanip ADDRESS` lifts one.

`$remote_addr` in the nginx log must be the real client address: behind a CDN or a reverse proxy without the realip module every flag would ban the proxy. Details and background: `c/OPERATING.md`, section 8.

## Repository layout

| Path | Content |
|---|---|
| `c/` | `libtinybot` (feature extractor and LightGBM scorer, no I/O), `tinybotd` (log reader), installer, systemd unit, memory-limit tests (`test_flood.c`) |
| `model/` | `tellbit-v1-k5.txt` (model), `thresholds.json` (flag `0.9579`, watch `0.3754`), `path-table-v2.tsv` (hashed path stats, no raw path strings) |
| `stream/` | Python reference extractor (`tinybot_stream.py`, the spec for the C code), ctypes binding, tests, `make_synthetic_log.py`, `golden_public_v1.py` |
| `testdata/` | Expected decisions for the synthetic log |
| `huggingface/` | Hugging Face model card with YAML front matter (see `UPLOAD.txt`) |
| `scripts/`, `Makefile` | `make demo`: 10-second local demo on the synthetic log |
| `space/` | The static Hugging Face Space: `libtinybot` compiled to WebAssembly (`space/build.sh`) plus a one-page UI |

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