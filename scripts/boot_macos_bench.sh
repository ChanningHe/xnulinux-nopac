#!/bin/bash
set -euo pipefail

MODE="${1:-kvm}"
DISK="${2:?Usage: $0 <kvm|tcg> <disk.img> [root-uuid] [timeout-sec]}"
UUID="${3:-11111111-2222-3333-4444-555555555555}"
TIMEOUT_SEC="${4:-120}"

QEMU="${QEMU:-$(command -v qemu-system-aarch64)}"
KERNEL="${KERNEL:?Set KERNEL=/path/to/linux/Image}"
BUSYBOX="${BUSYBOX:?Set BUSYBOX=/path/to/static/busybox}"
CPIO="${CPIO:-$(command -v cpio)}"

FKI="${FKI:?Set FKI=/path/to/fki.ko}"
XNU="${XNU:?Set XNU=/path/to/xnu.ko}"
KC="${KC:?Set KC=/path/to/kc-free.bin}"
BENCH_LINUX="${BENCH_LINUX:?Set BENCH_LINUX=/path/to/cpu-bench}"
ZLIB_LINUX="${ZLIB_LINUX:?Set ZLIB_LINUX=/path/to/zlib-bench}"

WORK="/tmp/macos-boot-${MODE}"
rm -rf "$WORK"
mkdir -p "$WORK/root"/{bin,lib/firmware/xnu,lib/modules,proc,sys,dev}

cp "$BUSYBOX" "$WORK/root/bin/busybox"
chmod +x "$WORK/root/bin/busybox"
for c in sh insmod rmmod ls cat mount echo dmesg sleep poweroff grep tail head uname; do
	ln -s busybox "$WORK/root/bin/$c"
done
cp "$BENCH_LINUX" "$WORK/root/bin/cpu_bench_linux"
cp "$ZLIB_LINUX" "$WORK/root/bin/zlib_bench_linux"
for lib in $(ldd "$BENCH_LINUX" "$ZLIB_LINUX" | grep -o '/nix/store/[^ ]*' | sort -u); do
	mkdir -p "$WORK/root$(dirname "$lib")"
	cp -L "$lib" "$WORK/root$lib"
done

cp "$FKI" "$WORK/root/lib/modules/fki.ko"
cp "$XNU" "$WORK/root/lib/modules/xnu.ko"
cp "$KC" "$WORK/root/lib/firmware/xnu/kc-apple.bin"

cat > "$WORK/root/init" << EOF
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true

echo "=== GUEST LINUX ENV ($MODE) ==="
grep -m 2 -E 'Features|CPU part' /proc/cpuinfo
if [ "$MODE" = "kvm" ]; then
	echo "=== RUNNING GUEST LINUX BENCHMARKS (clang-21 -O2, 3 rounds) ==="
	/bin/cpu_bench_linux
	/bin/zlib_bench_linux
else
	echo "=== RUNNING GUEST LINUX BENCHMARKS (TCG, 1 round) ==="
	/bin/cpu_bench_linux 1
	/bin/zlib_bench_linux 1
fi

echo "=== LOADING fki.ko ==="
insmod /lib/modules/fki.ko reserve_mb=1536 || { dmesg | tail -n 30; poweroff -f; }

echo "=== BOOTING MACOS 27.2 ARM64E USERSPACE (kc-apple.bin + /dev/vda) ==="
echo 7 > /proc/sys/kernel/printk
insmod /lib/modules/xnu.ko \\
	image=xnu/kc-apple.bin mode=3 ram_mb=1280 cpus=4 fb_width=0 fb_height=0 \\
	disk=/dev/vda root_uuid=$UUID boot_uuid=$UUID \\
	quiet_console=0 \\
	bootargs="\"amfi_get_out_of_my_way=1 cs_enforcement_disable=1 lp-sip0=2050\""
RC=\$?
echo "=== xnu.ko exited rc=\$RC ==="
dmesg | grep -E 'BENCH|MACOS|darwin console|xnu:|fault|panic|exception|launchd|dyld' | tail -n 120
poweroff -f
EOF
chmod +x "$WORK/root/init"

(cd "$WORK/root" && find . | "$CPIO" -o -H newc --quiet | gzip -1 > "$WORK/initrd.cpio.gz")

LOG="${LOG:-/tmp/boot-${MODE}.log}"
rm -f "$LOG"
touch "$LOG"
if [ "$MODE" = "kvm" ]; then
	echo ">>> Booting macOS 27.2 arm64e on Ampere Altra Q80-30 KVM (Neoverse N1, NO hardware PAC)..."
	"$QEMU" \
		-M virt,gic-version=host -accel kvm -cpu host -smp 6 -m 4096 \
		-display none -serial file:"$LOG" -monitor none \
		-kernel "$KERNEL" -initrd "$WORK/initrd.cpio.gz" \
		-drive file="$DISK",format=raw,if=virtio,cache=writeback \
		-append "console=ttyAMA0 cma=1792M rdinit=/init quiet loglevel=4" &
else
	echo ">>> Booting macOS 27.2 arm64e on QEMU TCG (neoverse-n2, pauth-impdef=on)..."
	"$QEMU" \
		-M virt,gic-version=3 -accel tcg,thread=multi -cpu neoverse-n2,pauth-impdef=on,sve=off,pmu=off -smp 6 -m 4096 \
		-display none -serial file:"$LOG" -monitor none \
		-kernel "$KERNEL" -initrd "$WORK/initrd.cpio.gz" \
		-drive file="$DISK",format=raw,if=virtio,cache=writeback \
		-append "console=ttyAMA0 cma=1792M rdinit=/init quiet loglevel=4" &
fi
QPID=$!
ELAPSED=0
while kill -0 "$QPID" 2>/dev/null && [ "$ELAPSED" -lt "$TIMEOUT_SEC" ]; do
	if grep -q "=== MACOS BENCHMARK COMPLETE ===" "$LOG" 2>/dev/null; then
		sleep 1
		break
	fi
	sleep 1
	ELAPSED=$((ELAPSED + 1))
done
kill "$QPID" 2>/dev/null || true
wait "$QPID" 2>/dev/null || true
echo ">>> Finished ($MODE) after ${ELAPSED}s"
grep -E '===|BENCH |MACOS 27|localhost|PID |Text page|undef insn|nopac' "$LOG" | tail -n 120
