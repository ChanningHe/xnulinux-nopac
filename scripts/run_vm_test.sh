#!/bin/bash
set -euo pipefail

QEMU="${QEMU:-$(command -v qemu-system-aarch64)}"
KERNEL="${KERNEL:?Set KERNEL=/path/to/linux/Image}"
BUSYBOX="${BUSYBOX:?Set BUSYBOX=/path/to/static/busybox}"

FKI="${FKI:?Set FKI=/path/to/fki.ko}"
XNU="${XNU:?Set XNU=/path/to/xnu.ko}"
KM="${KM:?Set KM=/path/to/kernel.macho}"
KC="${KC:?Set KC=/path/to/kc-free.bin}"

TEST_MODE="${1:-kvm}"      # kvm | tcg
XNU_MODE="${2:-both}"      # m1 | m3 | both

WORK="/tmp/xnulinux-vm-test-${TEST_MODE}"
rm -rf "$WORK"
mkdir -p "$WORK/root"/{bin,sbin,proc,sys,dev,lib/firmware/xnu,lib/modules}

cp "$BUSYBOX" "$WORK/root/bin/busybox"
chmod +x "$WORK/root/bin/busybox"
for cmd in sh insmod rmmod ls cat mount echo dmesg sleep poweroff grep date uname tail head; do
	ln -s busybox "$WORK/root/bin/$cmd"
done
cp "$FKI" "$WORK/root/lib/modules/fki.ko"
cp "$XNU" "$WORK/root/lib/modules/xnu.ko"
cp "$KM" "$WORK/root/lib/firmware/xnu/kernel.macho"
cp "$KC" "$WORK/root/lib/firmware/xnu/kc-free.bin"

cat > "$WORK/root/init" << 'EOF'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true

echo "=== GUEST CPU / KERNEL INFO ==="
uname -a
grep -m 3 -E 'Features|CPU part' /proc/cpuinfo
cat /proc/cmdline

echo "=== LOADING fki.ko ==="
insmod /lib/modules/fki.ko reserve_mb=1280 || { dmesg | tail -n 30; poweroff -f; }
dmesg | grep -E 'fki:' | tail -n 10

EOF

if [ "$XNU_MODE" = "m1" ] || [ "$XNU_MODE" = "both" ]; then
cat >> "$WORK/root/init" << 'EOF'
echo "=== TEST 1: mode=1 (kernel.macho smoke test: strlen + crc32 in XNU) ==="
T0=$(cat /proc/uptime)
insmod /lib/modules/xnu.ko image=xnu/kernel.macho mode=1
RC1=$?
T1=$(cat /proc/uptime)
echo "mode=1 exit=$RC1 uptime_before=$T0 uptime_after=$T1"
dmesg | grep -E 'xnu:|fki:' | tail -n 35
rmmod xnu 2>/dev/null || true
EOF
fi

if [ "$XNU_MODE" = "m3" ] || [ "$XNU_MODE" = "both" ]; then
cat >> "$WORK/root/init" << 'EOF'
echo "=== TEST 2: mode=3 (kc-free.bin FULL XNU BOOT, idle_max=5) ==="
T0=$(cat /proc/uptime)
insmod /lib/modules/xnu.ko image=xnu/kc-free.bin mode=3 ram_mb=1024 cpus=2 fb_width=0 fb_height=0 idle_max=5 quiet_console=0
RC3=$?
T1=$(cat /proc/uptime)
echo "mode=3 exit=$RC3 uptime_before=$T0 uptime_after=$T1"
dmesg | grep -E 'xnu:|xnu\]|fki:' | head -n 40
echo "--- XNU BOOT TAIL ---"
dmesg | grep -E 'xnu:|xnu\]|fki:' | tail -n 50
rmmod xnu 2>/dev/null || true
EOF
fi

cat >> "$WORK/root/init" << 'EOF'
echo "=== ALL DONE ==="
poweroff -f
EOF
chmod +x "$WORK/root/init"

(cd "$WORK/root" && find . | cpio -o -H newc --quiet | gzip -1 > "$WORK/initrd.cpio.gz")

if [ "$TEST_MODE" = "kvm" ]; then
	echo ">>> Booting KVM VM (native Neoverse N1 silicon, NO hardware PAC, EL1 guest)..."
	exec timeout 120 "$QEMU" \
		-M virt,gic-version=host \
		-accel kvm -cpu host \
		-smp 4 -m 4096 \
		-nographic -serial mon:stdio \
		-kernel "$KERNEL" \
		-initrd "$WORK/initrd.cpio.gz" \
		-append "console=ttyAMA0 cma=1536M rdinit=/init quiet loglevel=4"
else
	echo ">>> Booting QEMU TCG VM (neoverse-n2, software-emulated FEAT_PAuth, pauth-impdef=on)..."
	exec timeout 240 "$QEMU" \
		-M virt,gic-version=3 \
		-accel tcg,thread=multi -cpu neoverse-n2,pauth-impdef=on,sve=off,pmu=off \
		-smp 4 -m 4096 \
		-nographic -serial mon:stdio \
		-kernel "$KERNEL" \
		-initrd "$WORK/initrd.cpio.gz" \
		-append "console=ttyAMA0 cma=1536M rdinit=/init quiet loglevel=4"
fi
