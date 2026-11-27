# Operating tinybotd (shadow mode)

For the person who runs the daemon on a web server. `tinybotd` reads an nginx access log, scores every session at its
5th request and writes one JSON line per decision. It never touches traffic, opens no network connection and writes no IP,
User-Agent or path.

## 1. Requirements
- Linux (x86_64 or aarch64), a C compiler and `make` to build (or copy a binary built for the same architecture), `gzip` for `--replay-rotated`.
- nginx access log with the fields `$host $remote_addr $time_local $request $status $body_bytes_sent $http_referer $http_user_agent`
  and, for the best match with the training data, `$request_time` and `$upstream_response_time` (format `extended`; see `README.md`). A ready nginx block:
  ```nginx
  log_format tellbit '$host $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent '
                     '"$http_referer" "$http_user_agent" rt=$request_time urt=$upstream_response_time';
  access_log /var/log/nginx/access.log tellbit;
  ```
  Check one line against the format before the first start: `tinybotd` counts unparsable lines (`unparsable` in the stats line; it should stay near 0).
- The files `model/tellbit-v1-k5.txt` and `model/path-table-v2.tsv` (hashed path table: no path strings, only SHA-256 prefixes with counts) from the project (in this repository, not part of the C sources). The older v1 path tables (path strings) are still accepted and give identical results.

## 2. Build and install
```
cd c && make                      # build/tinybotd (library + daemon)
./install-tinybotd.sh --model ../model/tellbit-v1-k5.txt --path-table ../model/path-table-v2.tsv \
                      --hosts "example.org www.example.org"      # as root; add --enable to start
```
The script creates the user `tinybot` (group `adm` reads the logs), installs everything under `/opt/tinybot`, the systemd unit and the logrotate
snippet, and never overwrites an existing state, salt or decisions file. Then edit `/etc/systemd/system/tinybotd.service`: `--log`, `--format`,
the limits (`--max-paths`, `--max-unknown-hosts`, `--max-sessions`) and `MemoryMax`. `--hosts` lists your own server names (one group per site;
`www.` is stripped); every other Host value is an "unknown host" with its own limited state.
A dry run into a scratch directory: `DESTDIR=/tmp/x ./install-tinybotd.sh ...`.

## 3. Files
| path | what | notes |
|---|---|---|
| `/var/lib/tinybot/state.bin` | counters and open sessions | written every 300 s and on SIGTERM; wrong seed / old format / damaged → moved to `state.bin.bad`, daemon starts empty |
| `/var/lib/tinybot/salt` | 16 random bytes, mode 0600 | **secret**: never copy it off the server; with a known salt the IP hashes can be reversed. A new salt = new `actor` / `session` values and an unusable old state |
| `/var/log/tinybot/decisions.jsonl` | decisions, rotated weekly by logrotate (SIGHUP) | counts and hashes only, still treat as server-private |

## 4. Daily checks
```
systemctl status tinybotd                      # running, memory
journalctl -u tinybotd -n 5 --no-pager         # the stats line: lines, unparsable, alloc failures, overflow, evicted, open sessions
python3 stream/summarize_decisions_v1.py /var/log/tinybot/decisions.jsonl     # per-day decisions, flag/watch share, distinct sources
```
Expect: no restarts, RSS far below `MemoryMax`, `unparsable` ≈ 0, `alloc failures 0`, no "overflow group" on a normal single-site server.

## 5. Reading the decisions
`level` is `flag` (score ≥ 0.9579, FPR 0.1 % on the calibration data), `watch` (≥ 0.3754, FPR 1 %) or `none`. A flag is evidence about
**behaviour of the first 5 requests**, not a verdict: a site that answers some clients 403 on purpose (blocked crawlers, anonymous download links) produces flags
for them (the model does not know the site policy; see the model card, limitation 1). Use `declared_bot` (User-Agent claims to be a bot, unverified) and `actor` (salted
hash of the IP) to separate and group. Review cases **on the server** with `stream/review_cases_v1.py` (prints raw IPs/UAs/paths on the screen: never to files, tickets or chats you do not own).
`offset` points into the log file as it was when the decision was made; after rotation look the case up by time (`zgrep` over the rotated files).

## 6. Restart, upgrade, rotation
- Upgrade: copy the new binary, `systemctl restart tinybotd`. A state of the same format and seed is loaded; with `--replay-rotated` the daemon reads the rotated logs from the
  state's time on. **Known behaviour:** lines of the state's last second are read again and a state that had to be discarded makes the replay **write the old decisions again**
  into the decisions file (duplicates). When a state was discarded, filter by time or start a fresh file.
- nginx log rotation: detected by inode / truncation; the old file is drained first.
- Stop: SIGTERM saves the state. `Restart=on-failure` restarts after a crash; a restart loop cannot be caused by a bad state file (it is moved aside).

## 7. Removing it
`systemctl disable --now tinybotd`, delete `/etc/systemd/system/tinybotd.service`, `/etc/logrotate.d/tinybotd`, `/opt/tinybot`, `/var/lib/tinybot`, `/var/log/tinybot`, `userdel tinybot`.
