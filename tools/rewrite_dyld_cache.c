/*
 * In-place ARM64e -> ARMv8.2-A (Neoverse N1) rewriter for a split dyld shared
 * cache, using the same pac_rewrite.h engine as xnu.ko and rewrite-macho-tree.
 *
 * Two passes, both conservative: a word that cannot be proven to be code is
 * left alone.
 *   code: every code section of every image in the main cache's image table,
 *         skipping LC_DATA_IN_CODE ranges.
 *   stub: executable DYLD_CACHE_MAPPING_TEXT_STUBS mappings, minus the dyld
 *         header and any image executable segment. Only the exact auth-stub
 *         sequence
 *           adrp x17, P; add x17, x17, #O; ldr x16, [x17]; braa x16, x17
 *         has its braa turned into br x16. --verify also counts any other
 *         PAC encoding left there.
 *
 * Files are accessed with pread/pwrite only. Nothing is written when any image
 * fails to parse.
 *
 * Usage:
 *   rewrite-dyld-cache [--dry-run|--verify] <dir> <main-name>
 *   rewrite-dyld-cache --check-consistency <dir> <main-name> <root>
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "pac_rewrite.h"

#define MH_MAGIC_64              0xfeedfacfU
#define FAT_MAGIC                0xcafebabeU
#define FAT_MAGIC_64             0xcafebabfU
#define CPU_TYPE_ARM64           0x0100000cU
#define CPU_SUBTYPE_MASK         0xff000000U
#define CPU_SUBTYPE_ARM64E       2U
#define LC_SEGMENT_64            0x19U
#define LC_UUID                  0x1bU
#define LC_DATA_IN_CODE          0x29U
#define VM_PROT_EXECUTE          4U
#define DYLD_CACHE_MAPPING_TEXT_STUBS (1U << 3)
#define S_ATTR_PURE_INSTRUCTIONS 0x80000000U
#define S_ATTR_SOME_INSTRUCTIONS 0x00000400U

/* dyld_cache_header field offsets (dyld-1378 include/mach-o/dyld_cache_format.h) */
#define DSC_MAPPING_OFFSET   0x10
#define DSC_UUID             0x58
#define DSC_MAPPING_SLIDE    0x138 /* dyld_cache_mapping_and_slide_info: 56 bytes, has flags */
#define DSC_DYLD_IN_CACHE_MH 0x78
#define DSC_SUBCACHE_ARRAY   0x188
#define DSC_IMAGES           0x1c0
#define DSC_CACHE_SUB_TYPE   0x1c8 /* mappingOffset beyond this => suffixed subcache entries */
#define DSC_HEADER_READ      0x1d0

#define MAX_SUBCACHES   128 /* dyld SharedCacheRuntime.cpp */
#define SUBCACHE_ENTRY  56  /* uuid[16], cacheVMOffset, fileSuffix[32] */
#define MAX_MAPPINGS    64
#define MAX_LC_BYTES    (1U << 20)
#define MAX_DICE_BYTES  (16U << 20)
#define CHUNK_BYTES     (4U << 20)
#define MAX_REPORTED    10

#define INSN_ADRP_X17_MASK 0x9f00001fU
#define INSN_ADRP_X17      0x90000011U
#define INSN_ADD_X17_MASK  0xffc003ffU
#define INSN_ADD_X17_X17   0x91000231U
#define INSN_LDR_X16_X17   0xf9400230U
#define INSN_BRAA_X16_X17  0xd71f0a11U
#define INSN_BR_X16        0xd61f0200U

#define LIBDISPATCH_PATH "/usr/lib/system/libdispatch.dylib"

struct cfile { int fd; int written; uint64_t size, header_end; char name[288]; };
struct vmap { uint64_t addr, size, foff, flags; uint32_t prot; int file; };
struct range { uint64_t start, end; };
struct vec { void *p; size_t n, cap, elsz; };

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

static struct cfile files[1 + MAX_SUBCACHES];
static int nfiles;
static struct vmap maps[(1 + MAX_SUBCACHES) * MAX_MAPPINGS];
static int nmaps;
static uint8_t main_hdr[DSC_HEADER_READ];

static struct vec code_ranges = { .elsz = sizeof(struct range) };
static struct vec dice_ranges = { .elsz = sizeof(struct range) };
static struct vec image_exec = { .elsz = sizeof(struct range) };

static struct pac_rewrite_stats g_st;
static uint64_t g_code, g_stub, g_dice_skipped, g_unmatched_stub, g_bad_images, g_residual;

static void die(const char *msg, const char *arg)
{
	fprintf(stderr, "rewrite-dyld-cache: %s%s%s\n", msg, arg ? ": " : "", arg ? arg : "");
	exit(1);
}

static void vec_push(struct vec *v, const void *el)
{
	if (v->n == v->cap) {
		v->cap = v->cap ? v->cap * 2 : 1024;
		v->p = realloc(v->p, v->cap * v->elsz);
		if (!v->p) die("out of memory", NULL);
	}
	memcpy((uint8_t *)v->p + v->n * v->elsz, el, v->elsz);
	v->n++;
}

static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t rd64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }

static int pread_all(int fd, void *buf, size_t len, uint64_t off)
{
	uint8_t *b = buf;
	while (len) {
		ssize_t r = pread(fd, b, len, (off_t)off);
		if (r < 0 && errno == EINTR) continue;
		if (r <= 0) return -1;
		b += r; len -= (size_t)r; off += (uint64_t)r;
	}
	return 0;
}

static void pwrite_all(int fi, const void *buf, size_t len, uint64_t off)
{
	const uint8_t *b = buf;
	while (len) {
		ssize_t r = pwrite(files[fi].fd, b, len, (off_t)off);
		if (r < 0 && errno == EINTR) continue;
		if (r <= 0) die("write failed", files[fi].name);
		b += r; len -= (size_t)r; off += (uint64_t)r;
	}
	files[fi].written = 1;
}

/* Index of the mapping holding [addr, addr+len) entirely, or -1. */
static int resolve(uint64_t addr, uint64_t len)
{
	for (int i = 0; i < nmaps; i++)
		if (addr >= maps[i].addr && len <= maps[i].size && addr - maps[i].addr <= maps[i].size - len)
			return i;
	return -1;
}

static int read_vm(uint64_t addr, void *buf, uint64_t len)
{
	int m = resolve(addr, len);
	if (m < 0) return -1;
	return pread_all(files[maps[m].file].fd, buf, len, maps[m].foff + (addr - maps[m].addr));
}

static void open_cache_file(const char *dir, const char *name, int writable, const uint8_t *want_uuid)
{
	if (nfiles >= 1 + MAX_SUBCACHES) die("too many cache files", NULL);
	struct cfile *f = &files[nfiles];
	char path[4096];
	snprintf(f->name, sizeof f->name, "%s", name);
	snprintf(path, sizeof path, "%s/%s", dir, name);
	f->fd = open(path, writable ? O_RDWR : O_RDONLY);
	if (f->fd < 0) die("cannot open", path);
	struct stat st;
	if (fstat(f->fd, &st) || !S_ISREG(st.st_mode)) die("not a regular file", path);
	f->size = (uint64_t)st.st_size;

	uint8_t h[DSC_HEADER_READ];
	if (f->size < sizeof h || pread_all(f->fd, h, sizeof h, 0) || memcmp(h, "dyld_v1", 7))
		die("not a dyld shared cache file", path);
	if (want_uuid && memcmp(h + DSC_UUID, want_uuid, 16))
		die("subcache UUID does not match the main cache header", path);
	if (nfiles == 0) memcpy(main_hdr, h, sizeof h);

	uint32_t moff = rd32(h + DSC_MAPPING_OFFSET), mcnt = rd32(h + DSC_MAPPING_OFFSET + 4);
	uint32_t soff = rd32(h + DSC_MAPPING_SLIDE), scnt = rd32(h + DSC_MAPPING_SLIDE + 4);
	if (moff <= DSC_CACHE_SUB_TYPE || scnt != mcnt || scnt > MAX_MAPPINGS ||
	    (uint64_t)soff + scnt * 56ULL > f->size)
		die("bad mapping table", path);
	f->header_end = moff + mcnt * 32ULL;
	if (soff + scnt * 56ULL > f->header_end) f->header_end = soff + scnt * 56ULL;
	uint8_t mt[MAX_MAPPINGS * 56];
	if (pread_all(f->fd, mt, scnt * 56U, soff)) die("cannot read mapping table", path);
	for (uint32_t i = 0; i < scnt; i++) {
		const uint8_t *m = mt + i * 56;
		struct vmap v = { rd64(m), rd64(m + 8), rd64(m + 16), rd64(m + 40), rd32(m + 52), nfiles };
		if (v.foff > f->size || v.size > f->size - v.foff || v.addr + v.size < v.addr)
			die("mapping exceeds file", path);
		maps[nmaps++] = v;
	}
	nfiles++;
}

static void load_cache(const char *dir, const char *main_name, int writable)
{
	open_cache_file(dir, main_name, writable, NULL);
	uint32_t soff = rd32(main_hdr + DSC_SUBCACHE_ARRAY), scnt = rd32(main_hdr + DSC_SUBCACHE_ARRAY + 4);
	if (scnt > MAX_SUBCACHES) die("too many subcaches", main_name);
	for (uint32_t i = 0; i < scnt; i++) {
		uint8_t e[SUBCACHE_ENTRY];
		if (pread_all(files[0].fd, e, sizeof e, soff + (uint64_t)i * SUBCACHE_ENTRY))
			die("cannot read subcache entry", main_name);
		const char *suffix = (const char *)e + 24;
		size_t slen = strnlen(suffix, 32);
		if (slen == 0 || slen == 32 || memchr(suffix, '/', slen))
			die("bad subcache suffix", main_name);
		char name[288];
		snprintf(name, sizeof name, "%s%.*s", main_name, (int)slen, suffix);
		open_cache_file(dir, name, writable, e);
	}
}

/* Reads a Mach-O header + load commands at VM address addr. Returns malloc'd commands. */
static uint8_t *read_image_cmds(uint64_t addr, uint32_t *ncmds, uint32_t *sizeofcmds)
{
	uint8_t mh[32];
	if (read_vm(addr, mh, sizeof mh) || rd32(mh) != MH_MAGIC_64 || rd32(mh + 4) != CPU_TYPE_ARM64)
		return NULL;
	*ncmds = rd32(mh + 16);
	*sizeofcmds = rd32(mh + 20);
	if (*sizeofcmds > MAX_LC_BYTES) return NULL;
	uint8_t *lc = malloc(*sizeofcmds + 1);
	if (!lc) die("out of memory", NULL);
	if (read_vm(addr + sizeof mh, lc, *sizeofcmds)) { free(lc); return NULL; }
	return lc;
}

static int is_code_section(const struct sect64 *s)
{
	return (s->flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS)) ||
	       !strncmp(s->sectname, "__text", 6) || !strncmp(s->sectname, "__stubs", 7) ||
	       !strncmp(s->sectname, "__auth_stubs", 12);
}

/* Records code, DICE and executable-segment ranges of one image. 0 on success. */
static int parse_image(uint64_t addr)
{
	uint32_t ncmds, sizeofcmds;
	uint8_t *lc = read_image_cmds(addr, &ncmds, &sizeofcmds);
	if (!lc) return -1;
	int ok = 0;
	uint64_t le_vmaddr = 0, le_fileoff = 0;
	uint32_t dice_off = 0, dice_size = 0;
	int have_le = 0;
	uint32_t off = 0;
	for (uint32_t c = 0; c < ncmds; c++) {
		if (sizeofcmds - off < 8) goto out;
		uint32_t cmd = rd32(lc + off), cmdsize = rd32(lc + off + 4);
		if (cmdsize < 8 || cmdsize > sizeofcmds - off) goto out;
		if (cmd == LC_SEGMENT_64) {
			struct seg64 s;
			if (cmdsize < sizeof s) goto out;
			memcpy(&s, lc + off, sizeof s);
			if (s.nsects > (cmdsize - sizeof s) / sizeof(struct sect64)) goto out;
			if (!strncmp(s.segname, "__LINKEDIT", 16)) {
				le_vmaddr = s.vmaddr; le_fileoff = s.fileoff; have_le = 1;
			}
			if (s.initprot & VM_PROT_EXECUTE) {
				vec_push(&image_exec, &(struct range){ s.vmaddr, s.vmaddr + s.vmsize });
				for (uint32_t j = 0; j < s.nsects; j++) {
					struct sect64 sc;
					memcpy(&sc, lc + off + sizeof s + j * sizeof sc, sizeof sc);
					if (!is_code_section(&sc) || !sc.size) continue;
					if ((sc.addr & 3) || resolve(sc.addr, sc.size) < 0) goto out;
					vec_push(&code_ranges, &(struct range){ sc.addr, sc.addr + (sc.size & ~3ULL) });
				}
			}
		} else if (cmd == LC_DATA_IN_CODE) {
			if (cmdsize < 16) goto out;
			dice_off = rd32(lc + off + 8);
			dice_size = rd32(lc + off + 12);
		}
		off += cmdsize;
	}
	if (dice_size) {
		if (!have_le || dice_off < le_fileoff || dice_size > MAX_DICE_BYTES || dice_size % 8) goto out;
		uint8_t *d = malloc(dice_size);
		if (!d) die("out of memory", NULL);
		if (read_vm(le_vmaddr + (dice_off - le_fileoff), d, dice_size)) { free(d); goto out; }
		for (uint32_t k = 0; k < dice_size; k += 8) {
			uint32_t doff = rd32(d + k);
			uint16_t dlen;
			memcpy(&dlen, d + k + 4, 2);
			if (dlen) vec_push(&dice_ranges, &(struct range){ addr + doff, addr + doff + dlen });
		}
		free(d);
	}
	ok = 1;
out:
	free(lc);
	return ok ? 0 : -1;
}

static int cmp_range(const void *a, const void *b)
{
	const struct range *x = a, *y = b;
	return x->start < y->start ? -1 : x->start > y->start;
}

/* Sorts and coalesces overlapping ranges in place. */
static void merge_ranges(struct vec *v)
{
	struct range *r = v->p;
	if (!v->n) return;
	qsort(r, v->n, sizeof *r, cmp_range);
	size_t o = 0;
	for (size_t i = 1; i < v->n; i++) {
		if (r[i].start <= r[o].end) { if (r[i].end > r[o].end) r[o].end = r[i].end; }
		else r[++o] = r[i];
	}
	v->n = o + 1;
}

static void parse_images(void)
{
	uint32_t ioff = rd32(main_hdr + DSC_IMAGES), icnt = rd32(main_hdr + DSC_IMAGES + 4);
	for (uint32_t i = 0; i < icnt; i++) {
		uint8_t ii[32];
		if (pread_all(files[0].fd, ii, sizeof ii, ioff + (uint64_t)i * sizeof ii))
			die("cannot read image table", files[0].name);
		size_t nc = code_ranges.n, nd = dice_ranges.n, ne = image_exec.n;
		if (parse_image(rd64(ii))) {
			g_bad_images++;
			code_ranges.n = nc; dice_ranges.n = nd; image_exec.n = ne;
			fprintf(stderr, "bad image #%u at 0x%llx\n", i, (unsigned long long)rd64(ii));
		}
	}
	qsort(code_ranges.p, code_ranges.n, sizeof(struct range), cmp_range);
	merge_ranges(&dice_ranges);
	merge_ranges(&image_exec);
}

enum pass { PASS_CODE, PASS_STUB };

/* Scans [start, end), which lies inside one mapping, in chunks; writes back dirty chunks. */
static void scan(enum pass pass, uint64_t start, uint64_t end, int write, int verify, size_t *dice_cur)
{
	if (end <= start) return;
	int m = resolve(start, end - start);
	if (m < 0) die("internal: unresolvable scan range", NULL);
	int fi = maps[m].file;
	uint64_t foff0 = maps[m].foff + (start - maps[m].addr);
	static uint32_t *buf;
	if (!buf && !(buf = malloc(CHUNK_BYTES))) die("out of memory", NULL);
	const struct range *dice = dice_ranges.p;
	uint32_t hist[3] = { 0, 0, 0 }; /* previous three words, hist[2] most recent */

	for (uint64_t pos = start; pos < end; pos += CHUNK_BYTES) {
		size_t len = end - pos < CHUNK_BYTES ? (size_t)(end - pos) : CHUNK_BYTES;
		uint64_t foff = foff0 + (pos - start);
		if (pread_all(files[fi].fd, buf, len, foff)) die("read failed", files[fi].name);
		int dirty = 0;
		for (size_t k = 0; k < len / 4; k++) {
			uint64_t a = pos + k * 4;
			uint32_t w = buf[k];
			pac_u32 rep;
			if (pass == PASS_CODE) {
				while (*dice_cur < dice_ranges.n && dice[*dice_cur].end <= a) (*dice_cur)++;
				if (*dice_cur < dice_ranges.n && dice[*dice_cur].start < a + 4) { g_dice_skipped++; continue; }
				if (pac_rewrite_insn(w, a, NULL, &rep, &g_st) == 1) {
					g_code++;
					if (write) { buf[k] = rep; dirty = 1; }
				}
				continue;
			}
			if (w == INSN_BRAA_X16_X17) {
				if ((hist[0] & INSN_ADRP_X17_MASK) == INSN_ADRP_X17 &&
				    (hist[1] & INSN_ADD_X17_MASK) == INSN_ADD_X17_X17 && hist[2] == INSN_LDR_X16_X17) {
					g_stub++;
					if (write) { buf[k] = INSN_BR_X16; dirty = 1; }
				} else {
					g_unmatched_stub++;
				}
			} else if (verify) {
				struct pac_rewrite_stats scratch = { 0 };
				if (pac_rewrite_insn(w, a, NULL, &rep, &scratch) != 0 && g_residual++ < MAX_REPORTED)
					fprintf(stderr, "residual PAC encoding outside images: %s+0x%llx insn=0x%08x\n",
						files[fi].name, (unsigned long long)(foff + k * 4), w);
			}
			hist[0] = hist[1]; hist[1] = hist[2]; hist[2] = w;
		}
		if (dirty) pwrite_all(fi, buf, len, foff);
	}
}

/*
 * Executable stub-text mappings, minus the dyld header and mapping tables at the
 * start of their file, minus any image executable segment.
 */
static void stub_pass(int write, int verify)
{
	const struct range *ex = image_exec.p;
	for (int i = 0; i < nmaps; i++) {
		if (!(maps[i].prot & VM_PROT_EXECUTE) || !(maps[i].flags & DYLD_CACHE_MAPPING_TEXT_STUBS)) continue;
		uint64_t cur = maps[i].addr, end = maps[i].addr + maps[i].size;
		uint64_t hdr_end = files[maps[i].file].header_end;
		if (maps[i].foff < hdr_end) cur += (hdr_end - maps[i].foff + 3) & ~3ULL;
		for (size_t j = 0; j < image_exec.n && cur < end; j++) {
			if (ex[j].end <= cur || ex[j].start >= end) continue;
			if (ex[j].start > cur) scan(PASS_STUB, cur, ex[j].start & ~3ULL, write, verify, NULL);
			cur = (ex[j].end + 3) & ~3ULL;
		}
		if (cur < end) scan(PASS_STUB, cur, end & ~3ULL, write, verify, NULL);
	}
}

static int run_rewrite(const char *dir, const char *main_name, int dry, int verify)
{
	load_cache(dir, main_name, !dry && !verify);
	parse_images();
	int write = !dry && !verify && !g_bad_images;
	const struct range *cr = code_ranges.p;
	size_t dice_cur = 0;
	for (size_t i = 0; i < code_ranges.n; i++)
		scan(PASS_CODE, cr[i].start, cr[i].end, write, verify, &dice_cur);
	stub_pass(write, verify);
	for (int f = 0; f < nfiles; f++)
		if (files[f].written && fsync(files[f].fd)) die("fsync failed", files[f].name);

	printf("code=%llu stub=%llu dice_skipped=%llu unrewritable=%llu unmatched_stub=%llu bad_images=%llu\n",
	       (unsigned long long)g_code, (unsigned long long)g_stub, (unsigned long long)g_dice_skipped,
	       (unsigned long long)g_st.unrewritable, (unsigned long long)g_unmatched_stub,
	       (unsigned long long)g_bad_images);
	if (g_bad_images) return 1;
	if (verify && (g_code || g_stub || g_residual)) {
		fprintf(stderr, "verify: %llu code and %llu stub rewrites pending, %llu residual PAC encodings outside images\n",
			(unsigned long long)g_code, (unsigned long long)g_stub, (unsigned long long)g_residual);
		return 1;
	}
	return 0;
}

static int find_uuid(const uint8_t *lc, uint32_t ncmds, uint32_t sizeofcmds, uint8_t uuid[16])
{
	uint32_t off = 0;
	for (uint32_t c = 0; c < ncmds && sizeofcmds - off >= 8; c++) {
		uint32_t cmd = rd32(lc + off), cmdsize = rd32(lc + off + 4);
		if (cmdsize < 8 || cmdsize > sizeofcmds - off) return -1;
		if (cmd == LC_UUID && cmdsize >= 24) { memcpy(uuid, lc + off + 8, 16); return 0; }
		off += cmdsize;
	}
	return -1;
}

static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }
static uint64_t be64(const uint8_t *p) { return (uint64_t)be32(p) << 32 | be32(p + 4); }

/* LC_UUID of the arm64e slice of a thin or fat Mach-O file. */
static int file_dyld_uuid(const char *path, uint8_t uuid[16])
{
	int fd = open(path, O_RDONLY);
	if (fd < 0) return -1;
	int rc = -1;
	uint8_t h[32];
	uint64_t base = 0;
	if (pread_all(fd, h, 8, 0)) goto out;
	uint32_t fat = be32(h);
	if (fat == FAT_MAGIC || fat == FAT_MAGIC_64) {
		uint32_t n = be32(h + 4), esz = fat == FAT_MAGIC ? 20 : 32;
		int found = 0;
		for (uint32_t i = 0; i < n && i < 64 && !found; i++) {
			uint8_t e[32];
			if (pread_all(fd, e, esz, 8 + (uint64_t)i * esz)) goto out;
			if (be32(e) != CPU_TYPE_ARM64 || (be32(e + 4) & ~CPU_SUBTYPE_MASK) != CPU_SUBTYPE_ARM64E) continue;
			base = fat == FAT_MAGIC ? be32(e + 8) : be64(e + 8);
			found = 1;
		}
		if (!found) goto out;
	}
	if (pread_all(fd, h, sizeof h, base) || rd32(h) != MH_MAGIC_64 || rd32(h + 4) != CPU_TYPE_ARM64 ||
	    (rd32(h + 8) & ~CPU_SUBTYPE_MASK) != CPU_SUBTYPE_ARM64E)
		goto out;
	uint32_t ncmds = rd32(h + 16), sizeofcmds = rd32(h + 20);
	if (sizeofcmds > MAX_LC_BYTES) goto out;
	uint8_t *lc = malloc(sizeofcmds + 1);
	if (!lc) die("out of memory", NULL);
	if (!pread_all(fd, lc, sizeofcmds, base + sizeof h))
		rc = find_uuid(lc, ncmds, sizeofcmds, uuid);
	free(lc);
out:
	close(fd);
	return rc;
}

static int cache_has_image(const char *want)
{
	uint32_t ioff = rd32(main_hdr + DSC_IMAGES), icnt = rd32(main_hdr + DSC_IMAGES + 4);
	size_t wlen = strlen(want) + 1;
	for (uint32_t i = 0; i < icnt; i++) {
		uint8_t ii[32];
		char path[64];
		if (pread_all(files[0].fd, ii, sizeof ii, ioff + (uint64_t)i * sizeof ii)) return 0;
		uint32_t poff = rd32(ii + 24);
		if (poff >= files[0].size || files[0].size - poff < wlen) continue;
		if (!pread_all(files[0].fd, path, wlen, poff) && !memcmp(path, want, wlen)) return 1;
	}
	return 0;
}

static int run_check(const char *dir, const char *main_name, const char *root)
{
	load_cache(dir, main_name, 0);
	int fails = 0;
	if (!cache_has_image(LIBDISPATCH_PATH)) {
		fprintf(stderr, "check-consistency: cache image table lacks %s\n", LIBDISPATCH_PATH);
		fails++;
	}
	uint8_t cache_uuid[16], disk_uuid[16];
	uint32_t ncmds, sizeofcmds;
	uint8_t *lc = read_image_cmds(rd64(main_hdr + DSC_DYLD_IN_CACHE_MH), &ncmds, &sizeofcmds);
	int have_cache = lc && !find_uuid(lc, ncmds, sizeofcmds, cache_uuid);
	free(lc);
	char path[4096];
	snprintf(path, sizeof path, "%s/usr/lib/dyld", root);
	int have_disk = !file_dyld_uuid(path, disk_uuid);
	if (!have_cache) {
		fprintf(stderr, "check-consistency: cannot read LC_UUID of the dyld inside the cache\n");
		fails++;
	} else if (!have_disk) {
		fprintf(stderr, "check-consistency: cannot read arm64e LC_UUID of %s\n", path);
		fails++;
	} else if (memcmp(cache_uuid, disk_uuid, 16)) {
		fprintf(stderr, "check-consistency: dyld UUID in cache differs from %s\n", path);
		fails++;
	}
	if (fails) return 1;
	printf("consistent\n");
	return 0;
}

static int usage(const char *argv0)
{
	fprintf(stderr,
		"usage: %s [--dry-run|--verify] <dir> <main-name>\n"
		"       %s --check-consistency <dir> <main-name> <root>\n", argv0, argv0);
	return 2;
}

int main(int argc, char **argv)
{
	if (argc == 5 && !strcmp(argv[1], "--check-consistency"))
		return run_check(argv[2], argv[3], argv[4]);
	if (argc == 4 && !strcmp(argv[1], "--dry-run"))
		return run_rewrite(argv[2], argv[3], 1, 0);
	if (argc == 4 && !strcmp(argv[1], "--verify"))
		return run_rewrite(argv[2], argv[3], 0, 1);
	if (argc == 3 && argv[1][0] != '-')
		return run_rewrite(argv[1], argv[2], 0, 0);
	return usage(argv[0]);
}
