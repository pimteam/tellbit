#!/bin/sh
# Install tinybotd on a server (run as root, from the c/ directory after `make`).
#
#   ./install-tinybotd.sh --model FILE --path-table FILE [--hosts "example.org www.example.org"] \
#                         [--binary build/tinybotd] [--unit tinybotd.service] [--prefix /opt/tinybot] \
#                         [--bin-dir /usr/local/bin] [--user tinybot] [--enable]
#
# What it does (idempotent, never touches an existing state, salt, decisions file or /etc/tellbit/ file):
#   - creates the system user (member of group adm: read access to the nginx logs on Debian)
#   - installs the binary, the model, the path table, the systemd unit, the logrotate snippet for the decisions
#     file, the helpers tellbit-check and tellbit-setup (into --bin-dir) and, if missing, /etc/tellbit/tellbit.conf
#   - with --hosts: writes /etc/tellbit/server-names.txt (one host per line); without it run `tellbit-setup --write`,
#     which finds the sites in your nginx configuration
#   - with --enable: daemon-reload + enable --now; otherwise it only prints what to run
# DESTDIR (environment) prefixes every path, for a dry run into a scratch directory
# (the user creation and systemctl calls are skipped when DESTDIR is set).
set -eu

PREFIX=/opt/tinybot; USER_NAME=tinybot; BIN=build/tinybotd; UNIT=tinybotd.service
MODEL=; TABLE=; HOSTS=; ENABLE=0; BINDIR=/usr/local/bin
HERE=$(cd "$(dirname "$0")" && pwd)
while [ $# -gt 0 ]; do
  case $1 in
    --model) MODEL=$2; shift 2;;
    --path-table) TABLE=$2; shift 2;;
    --hosts) HOSTS=$2; shift 2;;
    --binary) BIN=$2; shift 2;;
    --unit) UNIT=$2; shift 2;;
    --prefix) PREFIX=$2; shift 2;;
    --bin-dir) BINDIR=$2; shift 2;;
    --user) USER_NAME=$2; shift 2;;
    --enable) ENABLE=1; shift;;
    *) echo "unknown option $1" >&2; exit 2;;
  esac
done
[ -n "$MODEL" ] && [ -n "$TABLE" ] || { sed -n 2,16p "$0" >&2; exit 2; }
[ -f "$BIN" ] || { echo "binary $BIN not found (run make)" >&2; exit 1; }
[ -f "$MODEL" ] || { echo "model $MODEL not found" >&2; exit 1; }
[ -f "$TABLE" ] || { echo "path table $TABLE not found" >&2; exit 1; }
D=${DESTDIR:-}

if [ -z "$D" ]; then
  [ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
  id "$USER_NAME" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin \
      --groups adm "$USER_NAME"
fi

install -d "$D$PREFIX" "$D$PREFIX/bin" "$D$PREFIX/model"
install -m 755 "$BIN" "$D$PREFIX/bin/tinybotd"
install -m 644 "$MODEL" "$D$PREFIX/model/$(basename "$MODEL")"   # model/tellbit-v1-k5.txt; the unit must name it
install -m 644 "$TABLE" "$D$PREFIX/model/$(basename "$TABLE")"   # path-table-v2.tsv (hashed) or -v1.tsv; the unit must name it
install -d "$D/etc/tellbit" "$D$BINDIR"
install -m 755 "$HERE/tellbit-check" "$D$BINDIR/tellbit-check"
install -m 755 "$HERE/tellbit-setup" "$D$BINDIR/tellbit-setup"
[ -e "$D/etc/tellbit/tellbit.conf" ] || install -m 644 "$HERE/tellbit.conf" "$D/etc/tellbit/tellbit.conf"
if [ -n "$HOSTS" ]; then
  for h in $HOSTS; do echo "$h"; done > "$D/etc/tellbit/server-names.txt"
  chmod 644 "$D/etc/tellbit/server-names.txt"
fi
install -d "$D/etc/systemd/system" "$D/etc/logrotate.d"
install -m 644 "$UNIT" "$D/etc/systemd/system/tinybotd.service"
install -m 644 "$HERE/tinybotd.logrotate" "$D/etc/logrotate.d/tinybotd"

if [ -z "$D" ]; then
  systemctl daemon-reload
  if [ "$ENABLE" -eq 1 ]; then
    systemctl enable --now tinybotd
    echo "started; check: journalctl -u tinybotd -n 20 --no-pager"
  else
    echo "installed. Next:"
    [ -s /etc/tellbit/server-names.txt ] || echo "  tellbit-setup --write --write-nginx   # finds your sites, writes /etc/tellbit/, adds the nginx log; then: systemctl reload nginx"
    echo "  tellbit-check /var/log/nginx/tellbit.log   # after some traffic: is the log format right?"
    echo "  systemctl enable --now tinybotd && journalctl -u tinybotd -n 20 --no-pager"
    echo "  (settings: /etc/tellbit/tellbit.conf)"
  fi
else
  echo "dry run into $D: done"
fi
