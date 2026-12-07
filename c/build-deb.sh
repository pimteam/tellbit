#!/bin/sh
# Build the Debian package tellbit_<version>_<arch>.deb from this source tree.
#
#   c/build-deb.sh [--version 1.1.0] [--arch amd64|arm64] [--out DIR]
#
# The daemon is linked statically (no dependency on the glibc of the build machine), so the package installs on
# Debian 11/12/13 and Ubuntu 20.04+ of the same architecture. Needs: make, a C compiler with static libc
# (libc6-dev), dpkg-deb, fakeroot. Run it on the architecture you build for (amd64 on x86_64, arm64 on aarch64).
# Default version: the file VERSION in the repository root. Output: DIR/tellbit_<version>_<arch>.deb (default DIR = build-deb/).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(dirname "$HERE")
VERSION=; ARCH=; OUT=$ROOT/build-deb
while [ $# -gt 0 ]; do
  case $1 in
    --version) VERSION=$2; shift 2;;
    --arch) ARCH=$2; shift 2;;
    --out) OUT=$2; shift 2;;
    -h|--help) sed -n 2,10p "$0"; exit 0;;
    *) echo "unknown option $1" >&2; exit 2;;
  esac
done
[ -n "$VERSION" ] || VERSION=$(tr -d ' \n' < "$ROOT/VERSION")
[ -n "$ARCH" ] || ARCH=$(dpkg --print-architecture)
case $ARCH in amd64|arm64) ;; *) echo "unsupported architecture $ARCH (amd64 or arm64)" >&2; exit 2;; esac
case $VERSION in [0-9]*) ;; *) echo "bad version $VERSION" >&2; exit 2;; esac

W=$(mktemp -d "${TMPDIR:-/tmp}/tellbit-deb.XXXXXX")
trap 'rm -rf "$W"' EXIT INT TERM
P=$W/pkg
mkdir -p "$W/build" "$OUT"
make -C "$HERE" OUT="$W/build" LDFLAGS=-static CFLAGS="-O2" "$W/build/tinybotd" >/dev/null
# a static binary: no shared library may be needed
if ldd "$W/build/tinybotd" 2>&1 | grep -qv "not a dynamic executable"; then echo "tinybotd is not static" >&2; exit 1; fi

install -d "$P/DEBIAN" "$P/usr/bin" "$P/usr/share/tellbit" "$P/usr/lib/systemd/system" "$P/etc/tellbit" \
        "$P/etc/logrotate.d" "$P/usr/share/doc/tellbit"
install -m 755 "$W/build/tinybotd" "$P/usr/bin/tinybotd"
install -m 755 "$HERE/tellbit-check" "$HERE/tellbit-setup" "$P/usr/bin/"
install -m 644 "$ROOT/model/tellbit-v1-k5.txt" "$ROOT/model/path-table-v2.tsv" "$ROOT/model/thresholds.json" "$P/usr/share/tellbit/"
install -m 644 "$HERE/tellbit.conf" "$P/etc/tellbit/tellbit.conf"
install -m 644 "$HERE/tinybotd.logrotate" "$P/etc/logrotate.d/tinybotd"
for f in README.md MODEL_CARD.md; do [ -f "$ROOT/$f" ] && install -m 644 "$ROOT/$f" "$P/usr/share/doc/tellbit/$f"; done
install -m 644 "$HERE/OPERATING.md" "$P/usr/share/doc/tellbit/OPERATING.md"
cat > "$P/usr/share/doc/tellbit/copyright" <<'EOF'
Upstream-Name: Tellbit (Tiny Bot Behavior Detector)
Source: https://github.com/pimteam/tellbit

Files: *
Copyright: Bob Handzhiev, Kiboko Labs / Cerebral Consulting
License: Apache-2.0
 The full text is in /usr/share/common-licenses/Apache-2.0 on Debian systems and in the LICENSE file of the source repository.
EOF
chmod 644 "$P/usr/share/doc/tellbit/copyright"

# the unit of the package: paths of the package, same options as c/tinybotd.service
{
  cat <<'EOF'
# systemd unit of the tellbit package (shadow mode: logs decisions, never acts on traffic).
# Settings (log file, format, host names file, memory limits): /etc/tellbit/tellbit.conf; then systemctl restart tinybotd.
# First start: run `tellbit-setup --write --write-nginx`, reload nginx, then `systemctl enable --now tinybotd`.

EOF
  awk '/^\[Unit\]/ { on = 1 } on' "$HERE/tinybotd.service" |
    sed -e 's|/opt/tinybot/bin/tinybotd|/usr/bin/tinybotd|' -e 's|/opt/tinybot/model/|/usr/share/tellbit/|g' \
        -e 's|file:///opt/tinybot/README.md|file:///usr/share/doc/tellbit/README.md|'
} > "$P/usr/lib/systemd/system/tinybotd.service"
chmod 644 "$P/usr/lib/systemd/system/tinybotd.service"
grep -q /opt/tinybot "$P/usr/lib/systemd/system/tinybotd.service" && { echo "the unit still names /opt/tinybot" >&2; exit 1; }

printf '%s\n' /etc/tellbit/tellbit.conf /etc/logrotate.d/tinybotd > "$P/DEBIAN/conffiles"
SIZE=$(du -sk "$P" | cut -f1)
cat > "$P/DEBIAN/control" <<EOF
Package: tellbit
Version: $VERSION
Architecture: $ARCH
Maintainer: Bob Handzhiev <hi@kibokolabs.com>
Installed-Size: $SIZE
Depends: gzip, adduser
Recommends: nginx
Suggests: fail2ban
Section: net
Priority: optional
Homepage: https://github.com/pimteam/tellbit
Description: tiny bot behavior detector for nginx access logs (shadow mode)
 Tellbit scores a visitor from its first five requests in an nginx access
 log and flags vulnerability scanners and brute-force bots. The daemon
 (tinybotd) is a small C program (about 1 MB model, usually under 50 MB of
 memory) that only writes decisions; it never touches traffic. Includes
 tellbit-check (try it on your log) and tellbit-setup (find your sites).
EOF

cat > "$P/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
case "$1" in
configure)
    if ! getent passwd tinybot >/dev/null; then
        adduser --system --group --no-create-home --home /var/lib/tinybot --shell /usr/sbin/nologin tinybot >/dev/null
    fi
    if getent group adm >/dev/null; then adduser tinybot adm >/dev/null 2>&1 || true; fi
    if [ -d /run/systemd/system ]; then
        systemctl daemon-reload || true
        if systemctl is-active --quiet tinybotd; then systemctl restart tinybotd || true; fi
    fi
    if [ -z "$2" ]; then
        echo "tellbit installed. Next steps:"
        echo "  sudo tellbit-setup                      # shows the sites it finds in your nginx configuration"
        echo "  sudo tellbit-setup --write --write-nginx && sudo systemctl reload nginx"
        echo "  tellbit-check /var/log/nginx/tellbit.log   # after some traffic"
        echo "  sudo systemctl enable --now tinybotd"
        echo "Documentation: /usr/share/doc/tellbit/OPERATING.md"
    fi
    ;;
esac
exit 0
EOF
cat > "$P/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
case "$1" in
remove|deconfigure)
    if [ -d /run/systemd/system ]; then systemctl stop tinybotd >/dev/null 2>&1 || true; fi
    ;;
esac
exit 0
EOF
cat > "$P/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
case "$1" in
remove|purge)
    if [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi
    ;;
esac
if [ "$1" = purge ]; then
    rm -f /etc/tellbit/server-names.txt
    rmdir /etc/tellbit 2>/dev/null || true
    rm -rf /var/lib/tinybot /var/log/tinybot
fi
exit 0
EOF
chmod 755 "$P/DEBIAN/postinst" "$P/DEBIAN/prerm" "$P/DEBIAN/postrm"

export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git -C "$ROOT" log -1 --format=%ct 2>/dev/null || date +%s)}
find "$P" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
DEB=$OUT/tellbit_${VERSION}_${ARCH}.deb
fakeroot dpkg-deb --root-owner-group -Zxz --build "$P" "$DEB" >/dev/null
echo "$DEB"
