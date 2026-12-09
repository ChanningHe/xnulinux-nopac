/*
 * Real-world compiled C application benchmark: upstream zlib 1.3.2
 * Compresses (level 6) and decompresses 16 MiB of realistic mixed C source/text data,
 * verifies byte-exact CRC32 round-trip, and reports median timing.
 */
#ifdef DARWIN_SHIM
#include "darwin_shim.h"
#else
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#endif

#include <zlib.h>

static uint64_t now_ns(void)
{
	struct timespec ts;
#ifdef CLOCK_MONOTONIC_RAW
	clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
#else
	clock_gettime(CLOCK_MONOTONIC, &ts);
#endif
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static voidpf z_my_alloc(voidpf opaque, uInt items, uInt size)
{
	(void)opaque;
	return malloc((size_t)items * (size_t)size);
}

static void z_my_free(voidpf opaque, voidpf address)
{
	(void)opaque;
	free(address);
}

/* Generate 16 MiB of realistic semi-compressible structured text + pseudo-random payloads */
static void fill_corpus(uint8_t *buf, size_t sz)
{
	static const char *const tokens[] = {
		"static inline uint64_t ", "struct vm_map_entry *entry = ",
		"if (unlikely(rc != KERN_SUCCESS)) return ", "for (size_t i = 0; i < count; i++) {\n",
		"\tuint32_t insn = pac_rewrite_insn(raw, pc, &pool, &out, &stats);\n",
		"\tif (entry->protection & VM_PROT_EXECUTE) {\n\t\tflush_icache_range(va, len);\n\t}\n",
		"/* Ampere Altra Q80-30 Neoverse N1 ARMv8.2-A benchmark corpus */\n",
		"0xdeadbeefcafebabeULL, 0x9e3779b97f4a7c15ULL, 0x6a09e667bb67ae85ULL;\n",
	};
	size_t pos = 0;
	uint64_t rng = 0x123456789abcdef1ULL;
	while (pos < sz) {
		rng = rng * 6364136223846793005ULL + 1442695040888963407ULL;
		const char *tok = tokens[(rng >> 32) & 7U];
		size_t n = strlen(tok);
		if (pos + n > sz) n = sz - pos;
		memcpy(buf + pos, tok, n);
		pos += n;
		/* Inject 12 bytes of hex-like varying payload so LZ77 works hard */
		for (int k = 0; k < 12 && pos < sz; k++) {
			rng = rng * 6364136223846793005ULL + 1442695040888963407ULL;
			buf[pos++] = (uint8_t)(' ' + ((rng >> 40) % 95));
		}
	}
}

static int run_zlib_deflate(const uint8_t *src, size_t src_sz, uint8_t *dst, size_t dst_cap, size_t *out_sz)
{
	z_stream strm;
	memset(&strm, 0, sizeof(strm));
	strm.zalloc = z_my_alloc;
	strm.zfree = z_my_free;
	if (deflateInit(&strm, 6) != Z_OK) return -1;
	strm.next_in = (Bytef *)src;
	strm.avail_in = (uInt)src_sz;
	strm.next_out = (Bytef *)dst;
	strm.avail_out = (uInt)dst_cap;
	int rc = deflate(&strm, Z_FINISH);
	*out_sz = strm.total_out;
	deflateEnd(&strm);
	return (rc == Z_STREAM_END) ? 0 : -2;
}

static int run_zlib_inflate(const uint8_t *src, size_t src_sz, uint8_t *dst, size_t dst_cap, size_t *out_sz)
{
	z_stream strm;
	memset(&strm, 0, sizeof(strm));
	strm.zalloc = z_my_alloc;
	strm.zfree = z_my_free;
	if (inflateInit(&strm) != Z_OK) return -1;
	strm.next_in = (Bytef *)src;
	strm.avail_in = (uInt)src_sz;
	strm.next_out = (Bytef *)dst;
	strm.avail_out = (uInt)dst_cap;
	int rc = inflate(&strm, Z_FINISH);
	*out_sz = strm.total_out;
	inflateEnd(&strm);
	return (rc == Z_STREAM_END) ? 0 : -2;
}

static double median(double *a, int n)
{
	for (int i = 0; i < n; i++)
		for (int j = i + 1; j < n; j++)
			if (a[j] < a[i]) { double t = a[i]; a[i] = a[j]; a[j] = t; }
	return a[n / 2];
}

int main(int argc, char **argv)
{
	int rounds = (argc > 1 && argv[1][0] == '1') ? 1 : 3;
	const size_t SZ = 16 * 1024 * 1024;
	const size_t CAP = SZ + SZ / 8 + 65536;
	uint8_t *orig = (uint8_t *)malloc(SZ);
	uint8_t *comp = (uint8_t *)malloc(CAP);
	uint8_t *decomp = (uint8_t *)malloc(SZ);
	fill_corpus(orig, SZ);

	uLong orig_crc = crc32(0L, Z_NULL, 0);
	orig_crc = crc32(orig_crc, orig, (uInt)SZ);

	double t_def[5], t_inf[5];
	size_t comp_sz = 0, decomp_sz = 0;
	uLong dec_crc = 0;

	for (int r = 0; r < rounds; r++) {
		uint64_t t0 = now_ns();
		int rc1 = run_zlib_deflate(orig, SZ, comp, CAP, &comp_sz);
		uint64_t t1 = now_ns();
		int rc2 = run_zlib_inflate(comp, comp_sz, decomp, SZ, &decomp_sz);
		uint64_t t2 = now_ns();
		if (rc1 != 0 || rc2 != 0 || decomp_sz != SZ) {
			printf("ZLIB ERROR rc1=%d rc2=%d decomp_sz=%zu\n", rc1, rc2, decomp_sz);
			return 1;
		}
		dec_crc = crc32(0L, Z_NULL, 0);
		dec_crc = crc32(dec_crc, decomp, (uInt)decomp_sz);
		t_def[r] = (double)(t1 - t0) / 1e6;
		t_inf[r] = (double)(t2 - t1) / 1e6;
	}

	printf("=== zlib %s Real App Benchmark (16 MiB, comp=%zu B, crc_ok=%d, rounds=%d) ===\n",
	       zlibVersion(), comp_sz, (dec_crc == orig_crc) ? 1 : 0, rounds);
	printf("BENCH %-16s %8.2f ms  (chk=0x%08lx, %.1f MB/s)\n",
	       "zlib_deflate_16m", median(t_def, rounds), (unsigned long)dec_crc,
	       16.0 / (median(t_def, rounds) / 1000.0));
	printf("BENCH %-16s %8.2f ms  (chk=0x%08lx, %.1f MB/s)\n",
	       "zlib_inflate_16m", median(t_inf, rounds), (unsigned long)dec_crc,
	       16.0 / (median(t_inf, rounds) / 1000.0));
	fflush(stdout);

	free(orig); free(comp); free(decomp);
	return (dec_crc == orig_crc) ? 0 : 2;
}
