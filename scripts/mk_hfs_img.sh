#!/bin/bash
set -euo pipefail

TAR="$1"
OUT="$2"
UUID="${3:-11111111-2222-3333-4444-555555555555}"
SIZE_MB="${4:-1536}"

QEMU="${QEMU:-$(command -v qemu-system-aarch64)}"
KERNEL="${KERNEL:?Set KERNEL=/path/to/linux/Image}"
MODS="${MODS:?Set MODS=/path/to/lib/modules/<ver>/kernel}"
BUSYBOX="${BUSYBOX:?Set BUSYBOX=/path/to/static/busybox}"
SGDISK="${SGDISK:-$(command -v sgdisk)}"
MKFS_HFS="${MKFS_HFS:-$(command -v mkfs.hfsplus)}"
CPIO="${CPIO:-$(command -v cpio)}"

# 1. Create raw GPT image on host (no root needed)
rm -f "$OUT"
truncate -s "${SIZE_MB}M" "$OUT"
"$SGDISK" -o -n 1:2048:0 -t 1:af00 -c 1:macOS -u 1:"$UUID" "$OUT" >/dev/null

# 2. Format partition 1 as journaled HFS+ and unpack tarball inside a fast KVM helper VM
WORK="/tmp/mkhfs-$$"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/root"/{bin,lib,proc,sys,dev,mnt}
cp "$BUSYBOX" "$WORK/root/bin/busybox"
chmod +x "$WORK/root/bin/busybox"
for c in sh insmod mount umount tar sync ls poweroff sleep mkdir echo dmesg tail chown chmod; do
	ln -s busybox "$WORK/root/bin/$c"
done

# Copy mkfs.hfsplus + its shared libs AND interpreter
cp "$MKFS_HFS" "$WORK/root/bin/mkfs.hfsplus"
for lib in $(ldd "$MKFS_HFS" | grep -o '/nix/store/[^ ]*'); do
	mkdir -p "$WORK/root$(dirname "$lib")"
	cp -L "$lib" "$WORK/root$lib"
done

xz -dc "$MODS/drivers/cdrom/cdrom.ko.xz" > "$WORK/root/lib/cdrom.ko"
xz -dc "$MODS/fs/nls/nls_utf8.ko.xz" > "$WORK/root/lib/nls_utf8.ko"
xz -dc "$MODS/fs/hfsplus/hfsplus.ko.xz" > "$WORK/root/lib/hfsplus.ko"

cat > "$WORK/root/init" << 'EOF'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
ls -la /dev/vd*
insmod /lib/cdrom.ko || true
insmod /lib/nls_utf8.ko || true
insmod /lib/hfsplus.ko || { dmesg | tail -n 20; poweroff -f; }
echo "=== Formatting /dev/vda1 as Journaled HFS+ ==="
/bin/mkfs.hfsplus -J -v macOS /dev/vda1 || { echo "mkfs failed"; poweroff -f; }
mount -t hfsplus -o rw,force /dev/vda1 /mnt || { echo "mount failed"; dmesg | tail -n 20; poweroff -f; }
echo "=== Unpacking macOS root tar from /dev/vdb ==="
tar -xf /dev/vdb -C /mnt || echo "tar rc=$?"
chown -R 0:0 /mnt
chmod 644 /mnt/System/Library/LaunchDaemons/*.plist 2>/dev/null || true
sync
ls -la /mnt /mnt/sbin/launchd /mnt/usr/local/bin/
umount /mnt
sync
echo "=== HFS+ IMAGE READY ==="
poweroff -f
EOF
chmod +x "$WORK/root/init"

(cd "$WORK/root" && find . | "$CPIO" -o -H newc --quiet | gzip -1 > "$WORK/initrd.cpio.gz")

LOG="${OUT}.mkhfs.log"
rm -f "$LOG"
timeout 120 "$QEMU" \
	-M virt,gic-version=host -accel kvm -cpu host -smp 4 -m 2048 \
	-display none -serial file:"$LOG" -monitor none \
	-kernel "$KERNEL" -initrd "$WORK/initrd.cpio.gz" \
	-drive file="$OUT",format=raw,if=virtio,cache=unsafe \
	-drive file="$TAR",format=raw,if=virtio,readonly=on \
	-append "console=ttyAMA0 rdinit=/init quiet loglevel=4"
cat "$LOG"
