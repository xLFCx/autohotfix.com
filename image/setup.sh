#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
# Runs INSIDE the image's chroot as root (decision 0078 r8, r9): alpine-make-vm-image --script-chroot.
# Usage: setup.sh [STAGE]   STAGE (default /tmp/ahf-stage) holds rootfs/ (this overlay), app/autohotfix
#                           (the package), app/LICENSE and app/VERSION (the release version, one
#                           line), put there by build.sh.
# Never installs a key, a password, a shell login or an ssh server; nothing is downloaded here.
set -eu

STAGE=${1:-/tmp/ahf-stage}
UID_GID=901

[ -d "$STAGE/rootfs" ] && [ -d "$STAGE/app/autohotfix" ] && [ -f "$STAGE/app/LICENSE" ] && [ -f "$STAGE/app/VERSION" ] || {
	echo "setup.sh: $STAGE is missing rootfs/, app/autohotfix, app/LICENSE or app/VERSION" >&2
	exit 1
}

# --- the service account: fixed 901 so a data disk moves to a newer appliance (R19) ---
for what in "group:$UID_GID" "passwd:$UID_GID"; do
	if getent "${what%%:*}" "${what##*:}" >/dev/null 2>&1; then
		echo "setup.sh: ${what%%:*} id $UID_GID is already taken" >&2
		exit 1
	fi
done
addgroup -S -g 901 autohotfix
adduser -S -D -H -u 901 -s /sbin/nologin -G autohotfix autohotfix

# --- the application: only autohotfix/ and LICENSE, root-owned, read-only to the service ---
mkdir -p /opt/autohotfix
cp -R "$STAGE/app/autohotfix" /opt/autohotfix/autohotfix
cp "$STAGE/app/LICENSE" /opt/autohotfix/LICENSE
find /opt/autohotfix -name __pycache__ -prune -exec rm -rf {} +
# --- the version (R32): importlib.metadata reads it from this dist-info (the app is not pip-installed),
# so the console and the board show the release version; tools/release.py accepts exactly these lines
VERSION=$(cat "$STAGE/app/VERSION")
printf '%s\n' "$VERSION" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+' || {
	echo "setup.sh: app/VERSION is not MAJOR.MINOR.PATCH" >&2
	exit 1
}
mkdir -p "/opt/autohotfix/autohotfix-$VERSION.dist-info"
printf 'Metadata-Version: 2.1\nName: autohotfix\nVersion: %s\n' "$VERSION" >"/opt/autohotfix/autohotfix-$VERSION.dist-info/METADATA"
# --- end version ---
chown -R root:root /opt/autohotfix
find /opt/autohotfix -type d -exec chmod 755 {} +
find /opt/autohotfix -type f -exec chmod 644 {} +
# checked-hash .pyc files hold the source hash, not its mtime: two builds give the same bytes,
# so the manifest can list them (R24)
python3 -m compileall -q --invalidation-mode checked-hash /opt/autohotfix
# the host config validates windows.tz with ZoneInfo, which needs the tzdata apk (no wheel here):
# refuse an image on which no zone loads (launch review B2)
python3 -I -c 'import zoneinfo; zoneinfo.ZoneInfo("UTC"); zoneinfo.ZoneInfo("America/New_York"); assert len(zoneinfo.available_timezones()) > 300' \
	|| { echo "setup.sh: no time zones load in the image (is tzdata installed?)" >&2; exit 1; }
# python3 -I ignores PYTHONPATH, so the wrapper puts the app on sys.path itself; crond sets no PATH,
# so it names python3 by absolute path.
cat > /usr/bin/autohotfix <<'WRAP'
#!/bin/sh
exec /usr/bin/python3 -I -c 'import runpy, sys; sys.path.insert(0, "/opt/autohotfix"); runpy.run_module("autohotfix", run_name="__main__", alter_sys=True)' "$@"
WRAP
chmod 755 /usr/bin/autohotfix

# --- the overlay: file by file, owner and mode set here (git carries neither); / and /etc are
# never touched ---
O="$STAGE/rootfs"
install -D -o root -g root -m 755 "$O/etc/init.d/autohotfix-firstboot" /etc/init.d/autohotfix-firstboot
install -D -o root -g root -m 755 "$O/etc/init.d/autohotfix-board" /etc/init.d/autohotfix-board
install -D -o root -g root -m 755 "$O/etc/init.d/autohotfix-guest-agents" /etc/init.d/autohotfix-guest-agents
install -D -o root -g root -m 755 "$O/etc/udhcpc/post-bound/autohotfix" /etc/udhcpc/post-bound/autohotfix
install -D -o root -g root -m 755 "$O/etc/udhcpc/post-renew/autohotfix" /etc/udhcpc/post-renew/autohotfix
# busybox crond reads a crontab only when ROOT owns it (DAEMON_UID 0), whatever user it runs as
install -D -o root -g root -m 600 "$O/etc/crontabs/autohotfix" /etc/crontabs/autohotfix
install -D -o root -g root -m 600 "$O/etc/crontabs/root" /etc/crontabs/root
install -D -o root -g root -m 644 "$O/etc/inittab" /etc/inittab
install -D -o root -g root -m 644 "$O/etc/network/interfaces" /etc/network/interfaces
install -D -o root -g root -m 644 "$O/etc/hostname" /etc/hostname
install -D -o root -g root -m 644 "$O/etc/motd" /etc/motd
install -D -o root -g root -m 644 "$O/etc/sysctl.d/autohotfix.conf" /etc/sysctl.d/autohotfix.conf
# From here on paths are relative to /etc ON PURPOSE: the leak gate allowlists only the image's own
# /etc files, and this script also edits Alpine's (fstab, nginx, extlinux).
cd /etc
# the data disk line is appended (fstab already holds the root line the builder wrote)
grep -q 'LABEL=ahf-data' fstab || grep -v '^#' "$O/etc/fstab.autohotfix" >> fstab
# Alpine's nginx welcome site must not answer on 80/443 next to ours
rm -f nginx/http.d/default.conf
# no machine-id in the image: every clone would share it. The machine-id service below writes a
# random one at the first boot (the reboot self-guard reads it, decision 0049; launch review r3)
rm -f machine-id

# --- services ---
rc-update add networking boot
rc-update add syslog boot
# boot, not sysinit: the service `need`s root (the rw remount), which is a boot service
rc-update add machine-id boot
# applies the sysctl.d files (the link protections above) at boot; the builder may already have added it
rc-update show boot | grep -qw sysctl || rc-update add sysctl boot
rc-update add autohotfix-firstboot default
rc-update add nginx default
rc-update add autohotfix-board default
rc-update add crond default
rc-update add chronyd default
rc-update add autohotfix-guest-agents default
# no ssh server is installed; make sure none is enabled either
rc-update del sshd default 2>/dev/null || true
rc-update del sshd boot 2>/dev/null || true

# --- bootloader: a hidden menu that boots after 1 s, both consoles, and a master password so the
# kernel line cannot be edited (update-extlinux writes NOESCAPE 1 + MENU MASTER PASSWD). The hash
# is a fixed SHA-512 crypt of a random secret that was generated once and discarded: nobody can
# type it, and it is not a credential. a timeout of 0 would wait forever at the menu. ---
HASH='$6$QBqaqcvJaYVnKPov$K0t1TwwezJk3anHGbicCmxgsg9eEEqwLPmy8Vxh5igztakmSzRJc9zV.mljdtXUa8DdFPfI2Ekb3KPsXrpM011'
if [ -f update-extlinux.conf ]; then
	sed -i -e '/^timeout=/d' -e '/^hidden=/d' -e '/^password=/d' -e '/^default_kernel_opts=/d' update-extlinux.conf
fi
{
	echo 'timeout=1'
	echo 'hidden=1'
	echo 'default_kernel_opts="console=tty1 console=ttyS0,115200 quiet"'
	echo "password='$HASH'"
} >> update-extlinux.conf
chmod 600 update-extlinux.conf
update-extlinux

# --- no login at all: root has no password and the inittab has no getty ---
passwd -l root || true # already locked is fine
