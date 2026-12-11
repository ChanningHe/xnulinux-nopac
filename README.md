# xnulinux-nopac

Patches and tooling to run [AFK-surf/xnulinux](https://github.com/AFK-surf/xnulinux) and macOS `arm64e` binaries on ARMv8.2-A CPUs without hardware PAC (`FEAT_PAuth`), tested on an Ampere Altra Q80-30 (Neoverse N1).

## How it works

Non-HINT ARMv8.3+ instructions are rewritten 1:1 in-place (matching `SCTLR_EL1.En*=0` semantics) instead of trapping on `UNDEF`:

- `pacia`/`pacda`/`aut*`/`xpac*` → `nop`
- `braa*`/`blraa*`/`retaa`/`retab`/`ereta*` → `br`/`blr`/`ret`/`eret`
- `pacga Xd, Xn, Xm` → `eor Xd, Xn, Xm, ror #13`
- `ldraa`/`ldrab` → `ldr`/`ldur`
- `mrs`/`msr AP*Key*_EL1` → `movz Xt, #0` / `nop`
- `ldapur*`/`stlur*` (`FEAT_LRCPC2`) and `eor3` (`FEAT_SHA3`) → 3-instruction trampolines in `__TEXT` trailing zero padding

`include/pac_rewrite.h` is shared by `xnu.ko` (rewrites the kernel collection on load) and `tools/rewrite_macho_tree.c` (offline rewriter for macOS userspace Mach-O binaries).

For unmodified third-party binaries (e.g. Nixpkgs `/nix/store` `aarch64-darwin` closures compiled for `apple-m1`), `xnu.ko` also installs a lightweight EL0 `UNDEF` fallback emulator covering `FEAT_LRCPC2` (`ldapur*`/`stlur*`), `FEAT_SHA3` (`eor3`/`bcax`/`rax1`/`xar`), and `FEAT_PAuth` so store binaries run unchanged without breaking content hashes.

## Build

```bash
nix build .#rewrite-macho-tree
nix build .#xnulinux-kmods
```

To scan or rewrite an extracted macOS root directory:

```bash
./result/bin/rewrite-macho-tree --dry-run /path/to/macos-root
./result/bin/rewrite-macho-tree /path/to/macos-root
```

To rewrite a split dyld shared cache in place (`nix build .#rewrite-dyld-cache`). Subcaches come from the main file's header. Only image code sections (minus `LC_DATA_IN_CODE`) and the exact `adrp x17; add x17; ldr x16, [x17]; braa x16, x17` auth stubs in stub-text mappings are changed. Each run prints one line, `code= stub= dice_skipped= unrewritable= unmatched_stub= bad_images=`:

```bash
rewrite-dyld-cache --dry-run /path/to/System/Library/dyld dyld_shared_cache_arm64e
rewrite-dyld-cache /path/to/System/Library/dyld dyld_shared_cache_arm64e
# exit 1 if any rewrite is still pending or PAC encodings remain in stub text
rewrite-dyld-cache --verify /path/to/System/Library/dyld dyld_shared_cache_arm64e
# exit 0 only if the cache lists libdispatch and its dyld matches <root>/usr/lib/dyld
rewrite-dyld-cache --check-consistency /path/to/System/Library/dyld dyld_shared_cache_arm64e /path/to/root
```

## Benchmarks (Ampere Altra Q80-30, Neoverse N1)

Built with `clang 21.1.8 -O2 -fno-stack-protector` (3-round median on bare-metal & KVM `-cpu host`; 1 round on QEMU TCG `neoverse-n2,pauth-impdef=on`; identical checksums across all runs):

| Test | Host Linux | KVM Linux | macOS `arm64` | macOS `arm64e` (rewritten) | macOS `arm64e` (QEMU TCG) |
|---|---:|---:|---:|---:|---:|
| `int_sieve` | 100.28 ms | 102.36 ms | 94.53 ms | 99.58 ms | 597.88 ms |
| `call_vtable` (20M indirect) | 88.95 ms | 89.13 ms | 78.95 ms | 78.22 ms | 2,947.58 ms |
| `sha256_64mb` (1T) | 317.54 ms | 318.19 ms | 318.13 ms | 318.81 ms | 2,210.50 ms |
| `sha256_4thr` (4T) | 171.21 ms | 222.19 ms | 186.65 ms | 186.33 ms | 1,110.77 ms |
| `fp_dgemm` | 47.22 ms | 45.67 ms | 39.88 ms | 39.76 ms | 1,952.09 ms |
| `libc_qsort` | 28.75 ms | 28.51 ms | 20.65 ms | 20.74 ms | 402.42 ms |
| `zlib 1.3.2` deflate (16 MiB) | 212.43 ms | 213.21 ms | 263.33 ms | 262.76 ms | 1,521.18 ms |
| `zlib 1.3.2` inflate (16 MiB) | 27.72 ms | 27.89 ms | 29.81 ms | 29.77 ms | 725.71 ms |
| `syscall_getppid` (200k) | 26.73 ms | 26.74 ms | 104.40 ms | 104.89 ms | 16,947.96 ms |
| `mmap_fault_64m` | 16.46 ms | 15.44 ms | 15.85 ms | 15.48 ms | 1,608.06 ms |

Notes:
- PAC rewriting overhead (`arm64e` vs `arm64`) is <0.5% across all tests.
- The `zlib` deflate difference vs Linux (263 ms vs 212 ms) is identical on both `arm64` and `arm64e` — caused by clang defaulting `-target arm64-apple-macos15` to `-target-cpu apple-m1` vs `generic` on Linux.
- `syscall_getppid` is ~524 ns in `xnulinux` vs 134 ns on Linux due to the XNU/FKI exception path.

## Layout

- `include/pac_rewrite.h` — instruction rewriter (APSL-2.0, zero external headers)
- `patches/xnulinux/` — patches against `AFK-surf/xnulinux` (`1d2af51`)
- `tools/` — `rewrite_macho_tree.c`, `rewrite_dyld_cache.c`, `scan_pac.py`
- `tests/` — `dyld_cache_fixture.py` (synthetic cache, run as `checks.aarch64-linux.rewrite-dyld-cache-fixture`)
- `benchmarks/` — `bench_pac.c`, `cpu_bench.c`, `zlib_bench.c`
- `scripts/` — KVM/TCG test and HFS+ image scripts

No Apple binaries, IPSWs, or macOS images are included in this repo.
