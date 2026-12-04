#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
# Runs INSIDE the image's chroot as root (decision 0078 r8, r9): alpine-make-vm-image --script-chroot.
# Usage: setup.sh [STAGE]   STAGE (default /tmp/ahf-stage) holds rootfs/ (this overlay), app/autohotfix
#                           (the package) and app/LICENSE, put there by build.sh.
# Never installs a key, a password, a shell login or an ssh server; nothing is downloaded here.
set -eu

STAGE=${1:-/tmp/ahf-stage}
UID_GID=901

[ -d "$STAGE/rootfs" ] && [ -d "$STAGE/app/autohotfix" ] && [ -f "$STAGE/app/LICENSE" ] || {
	echo "setup.sh: $STAGE is missing rootfs/, app/autohotfix or app/LICENSE" >&2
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
chown -R root:root /opt/autohotfix
find /opt/autohotfix -type d -exec chmod 755 {} +
find /opt/autohotfix -type f -exec chmod 644 {} +
# python3 -I ignores PYTHONPATH, so the wrapper puts the app on sys.path itself.
cat > /usr/bin/autohotfix <<'WRAP'
#!/bin/sh
exec python3 -I -c 'import runpy, sys; sys.path.insert(0, "/opt/autohotfix"); runpy.run_module("autohotfix", run_name="__main__", alter_sys=True)' "$@"
WRAP
chmod 755 /usr/bin/autohotfix

# --- the overlay: init table, services, crontabs, network, hostname ---
cp -a "$STAGE/rootfs/." /
cd /etc
# the data disk line is appended (fstab already holds the root line the builder wrote)
grep -q 'LABEL=ahf-data' fstab || grep -v '^#' fstab.autohotfix >> fstab
rm -f fstab.autohotfix
chmod 755 init.d/autohotfix-firstboot init.d/autohotfix-board init.d/autohotfix-guest-agents
chmod 755 udhcpc/post-bound/autohotfix
# git carries no owner: crond refuses a crontab with the wrong owner or loose mode
chown root:root crontabs/root
chown autohotfix:autohotfix crontabs/autohotfix
chmod 600 crontabs/root crontabs/autohotfix
# Alpine's nginx welcome site must not answer on 80/443 next to ours
rm -f nginx/http.d/default.conf

# --- services ---
rc-update add networking boot
rc-update add syslog boot
rc-update add autohotfix-firstboot default
rc-update add nginx default
rc-update add autohotfix-board default
rc-update add crond default
rc-update add chronyd default
rc-update add autohotfix-guest-agents default
# no ssh server is installed; make sure none is enabled either
rc-update del sshd default 2>/dev/null || true
rc-update del sshd boot 2>/dev/null || true

# --- bootloader: no menu, both consoles ---
if [ -f update-extlinux.conf ]; then
	sed -i -e '/^timeout=/d' -e '/^default_kernel_opts=/d' update-extlinux.conf
fi
{
	echo 'timeout=0'
	echo 'default_kernel_opts="console=tty1 console=ttyS0,115200 quiet"'
} >> update-extlinux.conf
update-extlinux

# --- no login at all: root has no password and the inittab has no getty ---
passwd -l root
