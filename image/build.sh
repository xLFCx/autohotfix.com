#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 GIGDATA LLC
# Builds the appliance image (decision 0078 r9). Runs as root on the DISPOSABLE Alpine build VM
# only, never on a host you care about: it loads nbd, attaches images and mounts them.
#
# Usage: build.sh [--write-pins] [--patchtest] <version> <outdir> [<apk-cache-dir>]
#   <version>        MAJOR.MINOR.PATCH
#   <outdir>         gets autohotfix-<v>-system.qcow2, -data.qcow2, .ova, manifest.json, THIRD-PARTY.txt
#                    (and -system-patchtest.qcow2 with --patchtest: TEST-ONLY, never in SHA256SUMS)
#   <apk-cache-dir>  keeps every .apk the image installed and the pinned alpine-make-vm-image
#   --write-pins     first build only: write the resolved versions into image/packages.txt
#   --patchtest      also build the patch-job test image (a local repo with chrony at pkgrel+1)
#
# The source is the repo's committed HEAD (git archive), so a dirty tree is refused. Nothing in the
# repo is written except image/packages.txt under --write-pins. Signing is a separate step
# (tools/release.py sums, then sign, after the boot test); this script never signs.
set -eu
umask 022

usage() {
	echo "usage: build.sh [--write-pins] [--patchtest] <version> <outdir> [<apk-cache-dir>]" >&2
	exit 2
}
die() {
	echo "build.sh: $*" >&2
	exit 1
}

WRITE_PINS=0
PATCHTEST=0
while [ $# -gt 0 ]; do
	case $1 in
	--write-pins) WRITE_PINS=1 ;;
	--patchtest) PATCHTEST=1 ;;
	--) shift; break ;;
	-*) usage ;;
	*) break ;;
	esac
	shift
done
[ $# -ge 2 ] && [ $# -le 3 ] || usage
VERSION=$1
OUTDIR_ARG=$2
CACHE_ARG=${3:-}

case $VERSION in *[!0-9.]* | '') die "version must be MAJOR.MINOR.PATCH" ;; esac
printf '%s\n' "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || die "version must be MAJOR.MINOR.PATCH"

REPO=$(cd "$(dirname "$0")/.." && pwd)
IMAGE=$REPO/image

# --- the version is pyproject.toml's (R32): read as text, never by importing anything; the
# dirty-tree check below also covers pyproject.toml, so this is HEAD's version ---
PY_VERSION=$(sed -n 's/^version = "\([^"]*\)"[[:space:]]*$/\1/p' "$REPO/pyproject.toml" | head -n 1)
[ "$PY_VERSION" = "$VERSION" ] || die "version $VERSION does not match pyproject.toml's version '$PY_VERSION'"

if [ "$(id -u)" -ne 0 ]; then
	die "run as root, on the disposable build VM only"
fi
grep -q '^ID=alpine' /etc/os-release 2>/dev/null || die "run on an Alpine build VM"

# --- pins: read, never sourced; a PLACEHOLDER is refused (R24) ---
grep -v '^[[:space:]]*#' "$IMAGE/alpine.env" | grep -q PLACEHOLDER && die "image/alpine.env still holds PLACEHOLDER pins: pin the alpine-make-vm-image commit and sha256 first"
env_get() { sed -n "s/^$1=//p" "$IMAGE/alpine.env" | tail -n 1; }
ALPINE_BRANCH=$(env_get ALPINE_BRANCH)
ALPINE_MAKE_VM_IMAGE_COMMIT=$(env_get ALPINE_MAKE_VM_IMAGE_COMMIT)
ALPINE_MAKE_VM_IMAGE_SHA256=$(env_get ALPINE_MAKE_VM_IMAGE_SHA256)
printf '%s\n' "$ALPINE_BRANCH" | grep -Eqx 'v[0-9]+\.[0-9]+' || die "ALPINE_BRANCH is not vN.N"
printf '%s\n' "$ALPINE_MAKE_VM_IMAGE_COMMIT" | grep -Eqx '[0-9a-f]{40}' || die "ALPINE_MAKE_VM_IMAGE_COMMIT is not a 40-hex commit"
printf '%s\n' "$ALPINE_MAKE_VM_IMAGE_SHA256" | grep -Eqx '[0-9a-f]{64}' || die "ALPINE_MAKE_VM_IMAGE_SHA256 is not a 64-hex sha256"

# Host tools are installed by the operator beforehand (alpine-make-vm-image removes the ones it
# installs itself when it exits): apk add git qemu-img python3 e2fsprogs zerofree [alpine-sdk for --patchtest]
need="git qemu-img qemu-nbd python3 sha256sum wget tar mount umount modprobe mountpoint zerofree"
[ "$PATCHTEST" = 1 ] && need="$need abuild abuild-keygen"
for t in $need; do
	command -v "$t" >/dev/null 2>&1 || die "missing host tool: $t"
done

dirty=$(git -C "$REPO" status --porcelain --untracked-files=all -- autohotfix tools image LICENSE pyproject.toml)
[ -z "$dirty" ] || die "the repo has uncommitted changes under autohotfix/ tools/ image/ LICENSE pyproject.toml; the image is built from HEAD"

mkdir -p "$OUTDIR_ARG"
OUTDIR=$(cd "$OUTDIR_ARG" && pwd)
SYS_NAME=autohotfix-$VERSION-system.qcow2
DATA_NAME=autohotfix-$VERSION-data.qcow2
OVA_NAME=autohotfix-$VERSION.ova
PT_NAME=autohotfix-$VERSION-system-patchtest.qcow2
for f in "$SYS_NAME" "$DATA_NAME" "$OVA_NAME" "$PT_NAME" manifest.json THIRD-PARTY.txt SHA256SUMS SHA256SUMS.sig; do
	[ ! -e "$OUTDIR/$f" ] || die "$OUTDIR/$f already exists; use a new outdir"
done
WORK=$OUTDIR/.work-$VERSION
[ ! -e "$WORK" ] || die "$WORK exists (an earlier run?); remove it first"

# --- cleanup: always unmount, disconnect nbd and drop the host cache link we made ---
NBD=
MNT=
CACHE_LINKED=0
HOSTKEY=
cleanup() {
	rc=$?
	set +e
	[ -n "$MNT" ] && umount "$MNT"
	[ -n "$NBD" ] && qemu-nbd --disconnect "$NBD" >/dev/null
	[ "$CACHE_LINKED" = 1 ] && rm -f /etc/apk/cache
	[ -n "$HOSTKEY" ] && rm -f "$HOSTKEY"
	if [ -n "$MNT" ] && mountpoint -q "$MNT"; then
		echo "build.sh: $MNT is still mounted; the work dir $WORK was kept" >&2
	else
		rm -rf "$WORK"
	fi
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM
mkdir -p "$WORK/out" "$WORK/ova" "$WORK/mnt"

# --- the apk cache: alpine-make-vm-image links the HOST's /etc/apk/cache into the image when it
# is a symlink, so every .apk it installs lands in <apk-cache-dir> ---
CACHE=${CACHE_ARG:-$WORK/apk-cache}
mkdir -p "$CACHE"
CACHE=$(cd "$CACHE" && pwd)
if [ -e /etc/apk/cache ] || [ -L /etc/apk/cache ]; then
	[ -L /etc/apk/cache ] && [ "$(readlink -f /etc/apk/cache)" = "$CACHE" ] ||
		die "the build VM already has an apk cache that is not <apk-cache-dir>; remove it first"
else
	ln -s "$CACHE" /etc/apk/cache
	CACHE_LINKED=1
fi

# --- alpine-make-vm-image at the pinned commit; its sha256 is checked BEFORE it can run ---
DOWNLOAD=$WORK/alpine-make-vm-image.download
wget -q -O "$DOWNLOAD" "https://raw.githubusercontent.com/alpinelinux/alpine-make-vm-image/$ALPINE_MAKE_VM_IMAGE_COMMIT/alpine-make-vm-image" ||
	die "could not fetch alpine-make-vm-image at $ALPINE_MAKE_VM_IMAGE_COMMIT"
if ! echo "$ALPINE_MAKE_VM_IMAGE_SHA256  $DOWNLOAD" | sha256sum -c - >/dev/null 2>&1; then
	die "alpine-make-vm-image sha256 mismatch (want $ALPINE_MAKE_VM_IMAGE_SHA256); refusing to run it"
fi
TOOL=$WORK/alpine-make-vm-image
mv "$DOWNLOAD" "$TOOL"
chmod 700 "$TOOL"
[ -n "$CACHE_ARG" ] && cp "$TOOL" "$CACHE/alpine-make-vm-image-$ALPINE_MAKE_VM_IMAGE_COMMIT"

# --- the source: committed HEAD only ---
SRC=$WORK/src
mkdir -p "$SRC"
git -C "$REPO" archive --format=tar -o "$WORK/src.tar" HEAD autohotfix tools image LICENSE ||
	die "git archive of HEAD failed"
tar -x -C "$SRC" -f "$WORK/src.tar"
rm -f "$WORK/src.tar"
[ -f "$SRC/image/setup.sh" ] || die "the source archive has no image/setup.sh"

# --- packages: names to install; pins compared after the build ---
PKG_LINES=$(sed -e 's/#.*//' -e 's/[[:space:]]//g' -e '/^$/d' "$SRC/image/packages.txt")
[ -n "$PKG_LINES" ] || die "image/packages.txt lists no packages"
PKGS=$(printf '%s\n' "$PKG_LINES" | cut -d= -f1 | tr '\n' ' ')
if [ "$WRITE_PINS" = 0 ] && printf '%s\n' "$PKG_LINES" | grep -qv '='; then
	die "image/packages.txt has names without a version; the first build runs with --write-pins"
fi

# --- nbd helpers. The built image is inspected READ-ONLY. qemu-nbd, not guestmount: the build
# already needs it (alpine-make-vm-image uses it), and guestmount would pull in libguestfs and an appliance
# kernel. ext4 is mounted with noload so not even the journal is replayed. ---
free_nbd() {
	for d in /sys/class/block/nbd*; do
		n=${d##*/}
		case $n in *p*) continue ;; esac
		[ -e "$d/pid" ] && continue
		[ "$(cat "$d/size")" = 0 ] || continue
		echo "/dev/$n"
		return 0
	done
	return 1
}
connect() { # connect <image> <ro|rw>: sets NBD and dev (the root filesystem's device)
	modprobe nbd max_part=8 2>/dev/null || true
	NBD=$(free_nbd) || die "no free nbd device"
	if [ "$2" = ro ]; then
		qemu-nbd --read-only --format=qcow2 --connect="$NBD" "$1"
	else
		qemu-nbd --format=qcow2 --connect="$NBD" "$1"
	fi
	i=0
	while [ "$(cat "/sys/class/block/${NBD##*/}/size")" = 0 ]; do
		i=$((i + 1))
		[ "$i" -le 50 ] || die "$NBD did not come up"
		sleep 0.2
	done
	dev=$NBD
	[ -b "${NBD}p1" ] && dev=${NBD}p1
	return 0
}
attach() { # attach <image> <ro|rw>: connect, then mount the root filesystem at MNT
	connect "$1" "$2"
	MNT=$WORK/mnt
	if [ "$2" = ro ]; then
		mount -t ext4 -o ro,noload "$dev" "$MNT"
	else
		mount -t ext4 "$dev" "$MNT"
	fi
}
detach() {
	umount "$MNT"
	MNT=
	qemu-nbd --disconnect "$NBD" >/dev/null
	NBD=
}
# zero every free block: alpine-make-vm-image copies the BUILD MACHINE's resolver file into the
# image and later replaces it, and the old text would stay in the freed block
wipe_free() { # wipe_free <image>: unmounted, then rewritten so the zeroed blocks take no room
	connect "$1" rw
	zerofree "$dev" || die "zerofree failed on the system disk"
	qemu-nbd --disconnect "$NBD" >/dev/null
	NBD=
	qemu-img convert -f qcow2 -O qcow2 "$1" "$1.wiped" || die "could not rewrite the system disk"
	mv "$1.wiped" "$1"
}

# --- the denylist: a copy beside the repo on the build VM, or $AUTOHOTFIX_DENYLIST ---
DENY=${AUTOHOTFIX_DENYLIST:-$REPO/../autohotfix-private/denylist.txt}

# --- STAGE for setup.sh: --script-chroot bind-mounts the SCRIPT'S DIRECTORY at /mnt inside the
# image and runs ./setup.sh from there, so setup.sh, rootfs/ and app/ sit side by side and STAGE
# is passed as /mnt. No --fs-skel-dir: it would copy the checkout's owners onto / (R24).
# app/VERSION holds the release version, one line; setup.sh writes the dist-info from it (R32). ---
STAGE=$WORK/chroot
mkdir -p "$STAGE/app"
printf '%s\n' "$VERSION" >"$STAGE/app/VERSION"
cp "$SRC/image/setup.sh" "$STAGE/setup.sh"
cp -R "$SRC/image/rootfs" "$STAGE/rootfs"
cp -R "$SRC/autohotfix" "$STAGE/app/autohotfix"
cp "$SRC/LICENSE" "$STAGE/app/LICENSE"

SYS=$WORK/out/$SYS_NAME
DATA=$WORK/out/$DATA_NAME
# ata: the OVA puts both disks on a SATA (AHCI) controller, so the initramfs needs ahci
"$TOOL" --image-format qcow2 --image-size 2G --branch "$ALPINE_BRANCH" \
	--initfs-features "ata base ext4 kms scsi virtio" \
	--packages "$PKGS" --script-chroot -- "$SYS" "$STAGE/setup.sh" /mnt ||
	die "alpine-make-vm-image failed"
wipe_free "$SYS"
# the raw bytes, free blocks included; before the OVA and the test image are made from this disk
(cd "$SRC" && AUTOHOTFIX_DENYLIST="$DENY" python3 -m tools.release scan-disk "$SYS") ||
	die "the raw-disk leak scan refused the system disk or did not run; no outputs written"
qemu-img create -f qcow2 "$DATA" 8G >/dev/null

# --- OVA: both disks as streamOptimized VMDK, the OVF from the template, the .mf, the tar ---
vsize() { qemu-img info --output=json "$1" | python3 -c 'import json, sys; print(json.load(sys.stdin)["virtual-size"])'; }
qemu-img convert -O vmdk -o subformat=streamOptimized "$SYS" "$WORK/ova/autohotfix-$VERSION-system.vmdk"
qemu-img convert -O vmdk -o subformat=streamOptimized "$DATA" "$WORK/ova/autohotfix-$VERSION-data.vmdk"
(cd "$SRC" && python3 -m tools.release ova "$WORK/ova" --version "$VERSION" \
	--template "$SRC/image/ova/autohotfix.ovf.in" \
	--system-size "$(vsize "$SYS")" --data-size "$(vsize "$DATA")")
mv "$WORK/ova/$OVA_NAME" "$WORK/out/$OVA_NAME"
rm -rf "$WORK/ova"

# --- the denylist (the build VM gets a copy beside the repo, or $AUTOHOTFIX_DENYLIST): its
# lines are never printed, only the file they were found in. The same rule as tools/release.py
# (final review I3): an unreadable denylist stops the build unless AUTOHOTFIX_LEAK_NO_DENYLIST=1
# is set, which skips the check with a WARNING. A readable denylist is always checked. ---
deny_check() {
	if [ ! -r "$DENY" ]; then
		[ "${AUTOHOTFIX_LEAK_NO_DENYLIST:-}" = 1 ] ||
			die "the denylist is not readable: $DENY (set AUTOHOTFIX_LEAK_NO_DENYLIST=1 to build without the check)"
		echo "build.sh: WARNING: no readable denylist; the denylist check of the image was skipped (AUTOHOTFIX_LEAK_NO_DENYLIST=1)" >&2
		return 0
	fi
	pat=$WORK/deny.pat
	(umask 077 && sed -e '/^#/d' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e '/^$/d' "$DENY" >"$pat")
	[ -s "$pat" ] || die "the denylist has no entries"
	# POSITIVE CONTROL: the first pattern, written to a 0600 file in a 0700 dir, must be reported by
	# the very same grep, or the scan below proves nothing.
	ctl=$WORK/deny.ctl
	rm -rf "$ctl"
	if ! (umask 077 && mkdir "$ctl" && sed -n '1p' "$pat" >"$ctl/probe"); then
		rm -rf "$ctl" "$pat"
		die "the denylist check did not run (positive control setup failed)"
	fi
	set +e
	got=$(grep -lFi -f "$pat" "$ctl/probe" 2>"$WORK/deny.ctl.err")
	set -e
	if [ "$got" != "$ctl/probe" ]; then
		why=$(sed -n '1p' "$WORK/deny.ctl.err")
		rm -rf "$ctl" "$pat"
		die "the denylist check did not run (positive control failed${why:+: $why})"
	fi
	rm -rf "$ctl"
	dirs=
	for d in opt etc root; do [ -d "$MNT/$d" ] && dirs="$dirs $d"; done
	[ -n "$dirs" ] || die "the denylist check did not run (no opt, etc or root in the image)"
	# Regular files only: find does not follow symlinks, so a dangling link (etc/mtab in the unbooted
	# image) or a link out of the tree is never opened. Decision: a MATCH is a non-empty deny.found
	# (grep -l lists it); an ERROR is a non-empty deny.err (grep or find said something). find's own
	# exit status is not used: with -exec {} + it is non-zero whenever any grep batch found nothing,
	# which is the normal clean case, and busybox folds every grep status above 1 (a killed grep
	# too) into the same 1 with no stderr. So each batch runs under sh -c, which writes "grep exit N"
	# to stderr for any status above 1. Neither => pass; the positive control proved grep matches.
	: >"$WORK/deny.err"
	set +e
	# shellcheck disable=SC2086 # $dirs is a list of fixed names
	(cd "$MNT" && find $dirs -type f -exec sh -c 'grep -lFi -f "$0" "$@"; rc=$?; [ "$rc" -le 1 ] || echo "grep exit $rc" >&2' "$pat" {} +) >"$WORK/deny.found" 2>"$WORK/deny.err"
	set -e
	rm -f "$pat"
	if [ -s "$WORK/deny.err" ]; then
		die "the denylist check did not run ($(sed -n '1p' "$WORK/deny.err"))"
	fi
	if [ -s "$WORK/deny.found" ]; then
		while IFS= read -r f; do echo "build.sh: denylisted text found in /$f" >&2; done <"$WORK/deny.found"
		die "denylisted text in the image; no outputs written"
	fi
}

attach "$SYS" ro

# exact versions: what `apk info -v` reports, read from the image's apk database (read-only)
INSTALLED=$WORK/installed.txt
awk '/^P:/ { p = substr($0, 3) } /^V:/ { print p "=" substr($0, 3) }' "$MNT/lib/apk/db/installed" | sort >"$INSTALLED"
PINS=$WORK/packages.txt
: >"$PINS"
while IFS= read -r line; do
	spec=$(printf '%s' "$line" | sed -e 's/#.*//' -e 's/[[:space:]]//g')
	if [ -z "$spec" ]; then
		printf '%s\n' "$line" >>"$PINS"
		continue
	fi
	name=${spec%%=*}
	have=$(awk -F= -v n="$name" '$1 == n { print $2 }' "$INSTALLED")
	[ -n "$have" ] || die "package $name is not installed in the image"
	if [ "$WRITE_PINS" = 0 ] && [ "$spec" != "$name=$have" ]; then
		die "pin mismatch: packages.txt says $spec, the image has $name=$have"
	fi
	printf '%s=%s\n' "$name" "$have" >>"$PINS"
done <"$SRC/image/packages.txt"

# the first boot writes the id (setup.sh); one baked in here would be shared by every clone
[ -e "$MNT/etc/machine-id" ] && die "the image contains /etc/machine-id; no outputs written"
deny_check

(cd "$SRC" && python3 -m tools.release manifest "$WORK/out" --alpine-branch "$ALPINE_BRANCH" \
	--packages "$PINS" --overlay "$SRC/image/rootfs" --app "$SRC/autohotfix" \
	--image-root "$MNT" --apk-cache "$CACHE")
detach

# --- TEST-ONLY patch image: the same system disk plus a local repo holding chrony at pkgrel+1
# and a root @reboot line, so the boot test can watch the patch job upgrade something ---
make_patchtest() {
	# abuild's build dependencies must not land in the release apk cache
	if [ "$CACHE_LINKED" = 1 ]; then
		rm -f /etc/apk/cache
		CACHE_LINKED=0
	fi
	PT=$WORK/out/$PT_NAME
	cp "$SYS" "$PT"
	ab=$WORK/abuild
	mkdir -p "$ab"
	git clone -q --depth 1 --filter=blob:none --sparse --branch "${ALPINE_BRANCH#v}-stable" \
		https://gitlab.alpinelinux.org/alpine/aports.git "$ab/aports"
	git -C "$ab/aports" sparse-checkout set main/chrony
	apkbuild=$ab/aports/main/chrony/APKBUILD
	pkgver=$(sed -n 's/^pkgver=//p' "$apkbuild")
	pkgrel=$(sed -n 's/^pkgrel=//p' "$apkbuild")
	case $pkgrel in '' | *[!0-9]*) die "chrony APKBUILD: pkgrel '$pkgrel' is not a number" ;; esac
	grep -qx "chrony=$pkgver-r$pkgrel" "$INSTALLED" ||
		die "aports chrony $pkgver-r$pkgrel is not the image's chrony; the branch moved on"
	sed -i "s/^pkgrel=$pkgrel\$/pkgrel=$((pkgrel + 1))/" "$apkbuild"
	# R30: the test-only rebuild skips chrony's own system tests (they need a real system;
	# 8 of 17 fail in a VM)
	if grep -q '^options="' "$apkbuild"; then
		sed -i 's/^options="/options="!check /' "$apkbuild"
	else
		echo 'options="!check"' >>"$apkbuild"
	fi
	export ABUILD_USERDIR="$ab/conf"
	mkdir -p "$ABUILD_USERDIR"
	abuild-keygen -a -n >/dev/null
	set -- "$ABUILD_USERDIR"/*.rsa.pub
	[ -f "$1" ] || die "abuild-keygen wrote no public key"
	# R30: abuild indexes the repo with the HOST's apk, which must trust the throwaway key for the
	# run; it is removed right after, on failure too (and by cleanup if the script is killed)
	[ ! -e "/etc/apk/keys/${1##*/}" ] || die "/etc/apk/keys/${1##*/} already exists"
	HOSTKEY=/etc/apk/keys/${1##*/}
	cp "$1" "$HOSTKEY"
	(cd "$ab/aports/main/chrony" && REPODEST="$ab/repo" abuild -F -r) || { rm -f "$HOSTKEY"; HOSTKEY=; die "chrony rebuild failed"; }
	rm -f "$HOSTKEY"
	HOSTKEY=
	attach "$PT" rw
	mkdir -p "$MNT/srv/patchtest"
	cp -R "$ab/repo/main/." "$MNT/srv/patchtest/"
	cp "$1" "$MNT/etc/apk/keys/"
	# R28/R33: the lab boot has no egress, so the image's remote repositories would fail `apk update`
	# and the patch job; the test image keeps ONLY the local repo
	echo /srv/patchtest >"$MNT/etc/apk/repositories"
	echo '@reboot sleep 120; /usr/bin/autohotfix appliance patch' >>"$MNT/etc/crontabs/root"
	detach
}
[ "$PATCHTEST" = 1 ] && make_patchtest

# --- every check passed: the outputs move into <outdir> ---
for f in "$SYS_NAME" "$DATA_NAME" "$OVA_NAME" manifest.json THIRD-PARTY.txt; do
	mv "$WORK/out/$f" "$OUTDIR/$f"
done
[ "$PATCHTEST" = 1 ] && mv "$WORK/out/$PT_NAME" "$OUTDIR/$PT_NAME"
if [ "$WRITE_PINS" = 1 ]; then
	cat "$PINS" >"$IMAGE/packages.txt"
	echo "build.sh: wrote the resolved versions into image/packages.txt; review and commit them"
fi
echo "build.sh: done: $OUTDIR"
echo "build.sh: next: the boot test, then python3 -m tools.release sums $OUTDIR (with the denylist), then sign"
