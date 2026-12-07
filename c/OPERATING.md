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
  access_log /var/log/nginx/tellbit.log tellbit;   # a second log next to your existing one
  ```
  Keep your existing log format and add this as a second `access_log` (a `server` block with its own `access_log` needs the line too). Point `--log` in the unit to this file.
  Check one line against the format before the first start: `tinybotd` counts unparsable lines (`unparsable` in the stats line; it should stay near 0).
- The files `model/tellbit-v1-k5.txt` and `model/path-table-v2.tsv` (hashed path table: no path strings, only SHA-256 prefixes with counts) from the project (in this repository, not part of the C sources). The older v1 path tables (path strings) are still accepted and give identical results.

## 1a. Try it on your log first
Before installing anything, check that your nginx log has the fields Tellbit needs and see what it would flag (`cd c && make` first; needs only `sh`, `awk` and the built `tinybotd`):
```
./tellbit-check /var/log/nginx/tellbit.log          # the last 100,000 lines; --lines N, --hosts "a.org b.org", --format timed
```
It prints how many lines the parser accepts, how many sessions of 5 requests it saw, the flag / watch shares and a per-host table (counts only: no IP, user agent or path), and if the format
does not match it says what is missing and prints the `log_format` to add. Exit status 0 = fine, 1 = format problem, 2 = usage / installation problem.

## 2. Install: the Debian / Ubuntu package, or build from source
**Package** (amd64 and arm64, from the GitHub release page; see the Quick start in `README.md`): `sudo apt install ./tellbit_VERSION_ARCH.deb`. It installs the daemon (`/usr/bin/tinybotd`, linked statically,
so it does not depend on your glibc), `tellbit-check` and `tellbit-setup`, the model files (`/usr/share/tellbit/`), the systemd unit, the logrotate rule and `/etc/tellbit/tellbit.conf`, creates the user `tinybot`
(group `adm` reads the logs) and does **not** start anything: continue with the `tellbit-setup`, `tellbit-check` and `systemctl enable --now tinybotd` steps below. An upgrade restarts the service if it was running.
`apt remove tellbit` keeps `/etc/tellbit/` (your settings), `apt purge tellbit` also deletes the state and the decisions (`/var/lib/tinybot`, `/var/log/tinybot`).
**From source:**

```
cd c && make                                   # build/tinybotd (library + daemon)
sudo ./install-tinybotd.sh --model ../model/tellbit-v1-k5.txt --path-table ../model/path-table-v2.tsv
sudo tellbit-setup                             # shows the sites it finds in your nginx configuration and what it would write
sudo tellbit-setup --write --write-nginx       # writes /etc/tellbit/ and /etc/nginx/conf.d/tellbit.conf (log_format + access_log), runs nginx -t
sudo systemctl reload nginx                    # the Tellbit log starts to fill
tellbit-check /var/log/nginx/tellbit.log       # after some traffic: is the log format right?
sudo systemctl enable --now tinybotd && journalctl -u tinybotd -n 20 --no-pager
```
The installer creates the user `tinybot` (group `adm` reads the logs), installs the daemon, model and path table under `/opt/tinybot`, the systemd unit, the logrotate
snippet, `tellbit-check` and `tellbit-setup` (`/usr/local/bin`) and, if missing, `/etc/tellbit/tellbit.conf`; it never overwrites an existing state, salt, decisions file or `/etc/tellbit/` file.
`tellbit-setup` reads `nginx -T` (run it as root; or pass a saved dump with `--nginx-config FILE`, or your own list with `--hosts "a.org www.a.org"`) and lists the sites, the server blocks that
have their own `access_log` (nginx does not inherit a second log into them: add the printed `access_log` line there) and those with `access_log off`. It never reloads nginx.
**The settings live in `/etc/tellbit/tellbit.conf`** (log file, format, host-names file, `TELLBIT_MAX_PATHS`, `TELLBIT_MAX_UNKNOWN_HOSTS`, `TELLBIT_MAX_SESSIONS`, `TELLBIT_EXTRA_ARGS`); edit it and
`systemctl restart tinybotd`; the unit itself needs no change (only `MemoryMax` is set there). `/etc/tellbit/server-names.txt` lists your own server names (one group per site; `www.` is stripped);
every other Host value is an "unknown host" with its own limited state. Debian's logrotate rule for `/var/log/nginx/*.log` also covers `tellbit.log`.
A dry run into a scratch directory: `DESTDIR=/tmp/x ./install-tinybotd.sh ...` (the same variable works for `tellbit-setup`).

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
  state's time on. The daemon appends to the decisions file and reads its end at start: a decision that is already in the file (an older time, or the same second and session) is not
  written again, also when the state had to be discarded (`tinybotd: ... suppressed N decisions already in the output file` on stderr). If you want a fresh start, rotate or empty
  the decisions file before the restart; a file that contains decisions from a later time than your log (for example from another log) suppresses everything older.
- nginx log rotation: detected by inode / truncation; the old file is drained first.
- Stop: SIGTERM saves the state. `Restart=on-failure` restarts after a crash; a restart loop cannot be caused by a bad state file (it is moved aside).

## 7. Removing it
`systemctl disable --now tinybotd`, delete `/etc/systemd/system/tinybotd.service`, `/etc/logrotate.d/tinybotd`, `/etc/tellbit`, `/usr/local/bin/tellbit-check`, `/usr/local/bin/tellbit-setup`, `/opt/tinybot`, `/var/lib/tinybot`, `/var/log/tinybot`, `userdel tinybot`.

## 8. Optional (experimental): banning with fail2ban
`decisions.jsonl` never contains IP addresses; IPs are written only to the optional action log. Nothing here is enabled by default, and **shadow mode comes first**: run for at least a week, read the
flags (`summarize_decisions_v1.py`, `review_cases_v1.py` on the server), and check how many flags are bots that you block on purpose.
1. Add `TELLBIT_EXTRA_ARGS=--action-log /var/log/tinybot/action.log` to `/etc/tellbit/tellbit.conf` (flag decisions only, mode 0600; `--action-max-age 3600` by default so that restarts never re-ban old traffic) and restart.
2. `install -m 644 tinybotd-action.logrotate /etc/logrotate.d/tinybotd-action` (7 days of history).
3. Copy `fail2ban/tellbit.conf` to `/etc/fail2ban/filter.d/` and `fail2ban/tellbit-jail.conf` to `/etc/fail2ban/jail.d/tellbit.local`; check with
   `fail2ban-regex /var/log/tinybot/action.log tellbit`; set `enabled = true` only after the review. The filter **skips `declared_bot=1`** lines (sites that answer crawlers with 403 flag many of them);
   `maxretry = 1`, `bantime = 1d`; fill `ignoreip` with your own, monitoring and payment addresses.
3a. **Dry run first.** Add `action = dummy` to the jail: fail2ban then logs every ban and unban (`grep '\[tellbit\]' /var/log/fail2ban.log`) without touching the firewall, so you can count the bans and review the banned sources before anything is blocked. Always keep `port = http,https` in the jail: fail2ban's default port range is `0:65535`, which would also ban SSH. To go live, delete the `action = dummy` line and run `fail2ban-client restart tellbit` (fail2ban 1.0.2: `reload tellbit` removed the dummy action and left the jail without any action, so nothing was blocked); then check `fail2ban-client get tellbit actions` and that `iptables -S INPUT` jumps to `f2b-tellbit` only for ports 80,443.
4. `$remote_addr` must be the real client (behind a CDN or proxy use the realip module), otherwise a ban hits the proxy.
