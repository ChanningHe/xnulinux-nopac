/*
 * Fast recursive Mach-O / Fat Mach-O ARM64e -> ARMv8.2-A (Neoverse N1) rewriter.
 * Uses the same pac_rewrite.h engine as xnu.ko.
 *
 * Usage:
 *   rewrite_macho_tree [--dry-run] <root_dir>
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "pac_rewrite.h"

#define MH_MAGIC_64     0xfeedfacfU
#define FAT_MAGIC_BE    0xbebafecaU /* 0xcafebabe in little-endian memory */
#define FAT_MAGIC_64_BE 0xbfbafecaU
#define LC_SEGMENT_64   0x19U
#define S_ATTR_PURE_INSTRUCTIONS 0x80000000U
#define S_ATTR_SOME_INSTRUCTIONS 0x00000400U

struct mh64 {
	uint32_t magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved;
};
struct lc {
	uint32_t cmd, cmdsize;
};
struct seg64 {
	uint32_t cmd, cmdsize;
	char segname[16];
	uint64_t vmaddr, vmsize, fileoff, filesize;
	uint32_t maxprot, initprot, nsects, flags;
};
struct sect64 {
	char sectname[16], segname[16];
	uint64_t addr, size;
	uint32_t offset, align, reloff, nreloc, flags, r1, r2, r3;
};

static inline uint32_t bswap32(uint32_t x) { return __builtin_bswap32(x); }
static inline uint64_t bswap64(uint64_t x) { return __builtin_bswap64(x); }

static struct pac_rewrite_stats g_st;
static uint64_t g_files_macho = 0, g_slices = 0, g_insns = 0;
static uint64_t g_fjcvtzs = 0, g_fcma = 0, g_frint = 0, g_sha3_other = 0, g_ldra_oob = 0, g_stub_fail = 0;
static int g_dry_run = 0;

static void find_text_stub_pool(uint8_t *base, size_t slice_sz, const struct mh64 *mh,
				struct pac_stub_pool *stubs)
{
	pac_stub_pool_init(stubs, NULL, 0, 0);
	uint64_t off = sizeof(*mh);
	uint64_t end = off + mh->sizeofcmds;
	if (end > slice_sz) return;
	for (uint32_t i = 0; i < mh->ncmds && off + 8 <= end; i++) {
		const struct lc *l = (const struct lc *)(base + off);
		if (l->cmdsize < 8 || off + l->cmdsize > end) break;
		if (l->cmd == LC_SEGMENT_64 && l->cmdsize >= sizeof(struct seg64)) {
			const struct seg64 *s = (const struct seg64 *)l;
			if ((s->initprot & 4U) && s->filesize >= 4096 &&
			    s->fileoff + s->filesize <= slice_sz &&
			    (!strncmp(s->segname, "__TEXT", 16) || !strncmp(s->segname, "__TEXT_EXEC", 16))) {
				uint64_t max_end = s->fileoff;
				if ((uint64_t)s->nsects <= (l->cmdsize - sizeof(*s)) / sizeof(struct sect64)) {
					const struct sect64 *sc = (const struct sect64 *)(s + 1);
					for (uint32_t j = 0; j < s->nsects; j++) {
						if (sc[j].offset && sc[j].offset + sc[j].size > max_end)
							max_end = sc[j].offset + sc[j].size;
					}
				}
				uint64_t seg_end = s->fileoff + s->filesize;
				if (max_end < seg_end) {
					uint64_t gap = seg_end - max_end;
					uint64_t max_scan = gap < 16384 ? gap : 16384;
					uint32_t *tail = (uint32_t *)(base + seg_end);
					uint64_t zeros = 0;
					while (zeros < max_scan / 4 && tail[-1 - (long)zeros] == 0)
						zeros++;
					if (zeros > 16) {
						uint64_t avail = (zeros - 8) * 4;
						uint64_t pool_foff = seg_end - avail;
						uint64_t pool_va = s->vmaddr + (pool_foff - s->fileoff);
						pac_stub_pool_init(stubs, (pac_u32 *)(base + pool_foff), pool_va, avail);
						return;
					}
				}
			}
		}
		off += l->cmdsize;
	}
}

static int process_slice(uint8_t *base, size_t slice_sz, const char *path)
{
	if (slice_sz < sizeof(struct mh64)) return 0;
	const struct mh64 *mh = (const struct mh64 *)base;
	if (mh->magic != MH_MAGIC_64) return 0;
	if (mh->cputype != 0x0100000cU) return 0; /* CPU_TYPE_ARM64 */
	if (sizeof(*mh) + mh->sizeofcmds > slice_sz) return 0;

	g_slices++;
	struct pac_stub_pool stubs;
	/* In dry-run, use a dummy stack stub pool to count whether stubs fit */
	pac_u32 dummy_stubs[4096];
	find_text_stub_pool(base, slice_sz, mh, &stubs);
	if (g_dry_run && stubs.start) {
		size_t avail = (size_t)(stubs.end - stubs.start) * 4;
		if (avail > sizeof(dummy_stubs)) avail = sizeof(dummy_stubs);
		pac_stub_pool_init(&stubs, dummy_stubs, stubs.base_va, avail);
	}

	uint64_t off = sizeof(*mh);
	uint64_t end = off + mh->sizeofcmds;
	int modified = 0;
	for (uint32_t i = 0; i < mh->ncmds && off + 8 <= end; i++) {
		const struct lc *l = (const struct lc *)(base + off);
		if (l->cmdsize < 8 || off + l->cmdsize > end) break;
		if (l->cmd == LC_SEGMENT_64 && l->cmdsize >= sizeof(struct seg64)) {
			const struct seg64 *s = (const struct seg64 *)l;
			if (!(s->initprot & 4U)) { off += l->cmdsize; continue; }
			if ((uint64_t)s->nsects > (l->cmdsize - sizeof(*s)) / sizeof(struct sect64)) {
				off += l->cmdsize; continue;
			}
			const struct sect64 *sc = (const struct sect64 *)(s + 1);
			for (uint32_t j = 0; j < s->nsects; j++) {
				int is_code = (sc[j].flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS)) != 0 ||
					      strncmp(sc[j].sectname, "__text", 6) == 0 ||
					      strncmp(sc[j].sectname, "__stubs", 7) == 0 ||
					      strncmp(sc[j].sectname, "__auth_stubs", 12) == 0;
				if (!is_code || !sc[j].size || !sc[j].offset) continue;
				if ((uint64_t)sc[j].offset + sc[j].size > slice_sz || (sc[j].offset & 3)) continue;
				uint32_t *ins = (uint32_t *)(base + sc[j].offset);
				uint64_t cnt = sc[j].size / 4;
				g_insns += cnt;
				for (uint64_t k = 0; k < cnt; k++) {
					uint32_t w = ins[k];
					pac_u32 rep = 0;
					struct pac_rewrite_stats prev = g_st;
					int rc = pac_rewrite_insn(w, sc[j].addr + k * 4, &stubs, &rep, &g_st);
					if (rc == 1) {
						if (!g_dry_run) ins[k] = rep;
						modified = 1;
					} else if (rc == -1) {
						if ((w & 0xff200400U) == 0xf8200400U) g_ldra_oob++;
						else g_stub_fail++;
						if (g_st.unrewritable <= 20)
							fprintf(stderr, "  [unrewritable] %s @0x%llx insn=0x%08x\n",
								path, (unsigned long long)(sc[j].addr + k * 4), w);
					} else {
						/* Check other ARMv8.3+ / v8.5+ instructions */
						if ((w & 0xfffffc00U) == 0x1e7e0000U) g_fjcvtzs++;
						else if ((w & 0xbf20fc00U) == 0x2e00e400U || (w & 0xbf209c00U) == 0x2e00c400U) g_fcma++;
						else if ((w & 0xff3cf000U) == 0x1e284000U && ((w >> 10) & 3) == 0) g_frint++;
						else if ((w & 0xff000000U) == 0xce000000U) g_sha3_other++;
					}
					(void)prev;
				}
			}
		}
		off += l->cmdsize;
	}
	return modified;
}

static void process_file(const char *path)
{
	int fd = open(path, g_dry_run ? O_RDONLY : O_RDWR);
	if (fd < 0) return;
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 32) {
		close(fd);
		return;
	}
	uint32_t magic = 0;
	if (pread(fd, &magic, 4, 0) != 4) { close(fd); return; }
	if (magic != MH_MAGIC_64 && magic != FAT_MAGIC_BE && magic != FAT_MAGIC_64_BE) {
		close(fd);
		return;
	}

	void *map = mmap(NULL, (size_t)st.st_size,
			 g_dry_run ? PROT_READ : (PROT_READ | PROT_WRITE),
			 g_dry_run ? MAP_PRIVATE : MAP_SHARED, fd, 0);
	if (map == MAP_FAILED) { close(fd); return; }

	uint8_t *buf = (uint8_t *)map;
	size_t fsz = (size_t)st.st_size;
	g_files_macho++;

	if (magic == MH_MAGIC_64) {
		process_slice(buf, fsz, path);
	} else if (magic == FAT_MAGIC_BE && fsz >= 8) {
		uint32_t nfat = bswap32(*(uint32_t *)(buf + 4));
		for (uint32_t i = 0; i < nfat && 8 + (size_t)(i + 1) * 20 <= fsz; i++) {
			uint32_t foff = bswap32(*(uint32_t *)(buf + 8 + i * 20 + 8));
			uint32_t slsz = bswap32(*(uint32_t *)(buf + 8 + i * 20 + 12));
			if ((uint64_t)foff + slsz <= fsz)
				process_slice(buf + foff, slsz, path);
		}
	} else if (magic == FAT_MAGIC_64_BE && fsz >= 8) {
		uint32_t nfat = bswap32(*(uint32_t *)(buf + 4));
		for (uint32_t i = 0; i < nfat && 8 + (size_t)(i + 1) * 32 <= fsz; i++) {
			uint64_t foff = bswap64(*(uint64_t *)(buf + 8 + i * 32 + 8));
			uint64_t slsz = bswap64(*(uint64_t *)(buf + 8 + i * 32 + 16));
			if (foff + slsz <= fsz)
				process_slice(buf + foff, (size_t)slsz, path);
		}
	}

	munmap(map, fsz);
	close(fd);
}

static void walk_dir(const char *dir)
{
	DIR *d = opendir(dir);
	if (!d) return;
	struct dirent *de;
	char pbuf[4096];
	while ((de = readdir(d)) != NULL) {
		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
		snprintf(pbuf, sizeof(pbuf), "%s/%s", dir, de->d_name);
		struct stat st;
		if (lstat(pbuf, &st) != 0) continue;
		if (S_ISDIR(st.st_mode)) walk_dir(pbuf);
		else if (S_ISREG(st.st_mode)) process_file(pbuf);
	}
	closedir(d);
}

int main(int argc, char **argv)
{
	const char *root = NULL;
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--dry-run")) g_dry_run = 1;
		else root = argv[i];
	}
	if (!root) { fprintf(stderr, "usage: %s [--dry-run] <root_dir>\n", argv[0]); return 2; }
	walk_dir(root);
	printf("Mode: %s | Root: %s\n", g_dry_run ? "DRY-RUN" : "REWRITE", root);
	printf("  Mach-O files        : %llu (arm64 slices: %llu, total insns: %llu)\n",
	       (unsigned long long)g_files_macho, (unsigned long long)g_slices, (unsigned long long)g_insns);
	printf("  PAC data -> nop     : %llu\n", (unsigned long long)g_st.pac_data);
	printf("  PAC br/ret -> native: %llu\n", (unsigned long long)g_st.pac_branch);
	printf("  PACGA -> eor        : %llu\n", (unsigned long long)g_st.pac_ga);
	printf("  LDRAA/B -> ldr/ldur : %llu\n", (unsigned long long)g_st.pac_ldra);
	printf("  APKey mrs/msr       : %llu\n", (unsigned long long)g_st.pac_sysreg);
	printf("  LRCPC2/EOR3 -> stub : %llu\n", (unsigned long long)g_st.lrcpc2_stub);
	printf("  Unrewritable total  : %llu (ldra_oob=%llu, stub_fail=%llu)\n",
	       (unsigned long long)g_st.unrewritable, (unsigned long long)g_ldra_oob, (unsigned long long)g_stub_fail);
	printf("  Other v8.3+/v8.5+   : fjcvtzs=%llu, fcma=%llu, frint=%llu, sha3_other=%llu\n",
	       (unsigned long long)g_fjcvtzs, (unsigned long long)g_fcma, (unsigned long long)g_frint, (unsigned long long)g_sha3_other);
	return 0;
}
