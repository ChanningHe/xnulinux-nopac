/*
 * Cross-platform CPU & OS Benchmark Suite (Linux aarch64 & macOS arm64/arm64e).
 * Compiles with zero external dependencies (only standard libc / libSystem).
 *
 * Tests:
 *  1. int_sieve        : Sieve of Eratosthenes (integer + cache + branches)
 *  2. call_vtable      : 20M indirect function-pointer calls (arm64e PAC worst-case!)
 *  3. sha256_64mb      : 64 MiB SHA-256 hashing (ALU/bitwise throughput)
 *  4. fp_dgemm         : 256x256 double-precision matrix multiply x8 (FP/SIMD)
 *  5. libc_qsort       : qsort() 200k structs (cross-library arm64e callback!)
 *  6. syscall_getpid   : 200k getpid() calls (EL0<->EL1 trap overhead)
 *  7. mmap_fault_16m   : 16 MiB mmap + page-touch + munmap (VM fault overhead)
 */
#ifdef DARWIN_SHIM
#include "darwin_shim.h"
#else
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#endif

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

/* 1. Sieve of Eratosthenes */
static uint64_t bench_sieve(void)
{
	const int N = 2000000;
	uint8_t *is_comp = (uint8_t *)malloc((size_t)N + 1);
	uint64_t total_primes = 0;
	for (int rep = 0; rep < 20; rep++) {
		memset(is_comp, 0, (size_t)N + 1);
		for (int i = 2; i * i <= N; i++) {
			if (!is_comp[i]) {
				for (int j = i * i; j <= N; j += i)
					is_comp[j] = 1;
			}
		}
		uint64_t cnt = 0;
		for (int i = 2; i <= N; i++)
			cnt += !is_comp[i];
		total_primes += cnt;
	}
	free(is_comp);
	return total_primes;
}

/* 2. Indirect function-pointer / vtable call storm (PAC worst-case!) */
typedef uint64_t (*op_fn)(uint64_t, uint64_t);

__attribute__((noinline)) static uint64_t op0(uint64_t a, uint64_t b) { return (a ^ b) + 0x9e3779b97f4a7c15ULL; }
__attribute__((noinline)) static uint64_t op1(uint64_t a, uint64_t b) { return ((a << 7) | (a >> 57)) ^ (b + 17); }
__attribute__((noinline)) static uint64_t op2(uint64_t a, uint64_t b) { return (a * 6364136223846793005ULL) ^ b; }
__attribute__((noinline)) static uint64_t op3(uint64_t a, uint64_t b) { return (a + b) ^ (a >> 13); }

static volatile op_fn vtable[4];

static uint64_t bench_call_vtable(void)
{
	vtable[0] = op0;
	vtable[1] = op1;
	vtable[2] = op2;
	vtable[3] = op3;
	uint64_t acc = 0x123456789abcdef0ULL;
	for (uint64_t i = 0; i < 20000000ULL; i++) {
		op_fn fn = vtable[acc & 3U];
		acc = fn(acc, i);
	}
	return acc;
}

/* 3. Pure C SHA-256 (64 MiB) */
static inline uint32_t rotr32(uint32_t x, unsigned r) { return (x >> r) | (x << (32 - r)); }
static const uint32_t SHA_K[64] = {
	0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
	0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
	0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
	0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
	0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
	0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
	0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
	0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
};

static void sha256_block(uint32_t h[8], const uint8_t blk[64])
{
	uint32_t w[64];
	for (int i = 0; i < 16; i++)
		w[i] = ((uint32_t)blk[i*4] << 24) | ((uint32_t)blk[i*4+1] << 16) |
		       ((uint32_t)blk[i*4+2] << 8) | (uint32_t)blk[i*4+3];
	for (int i = 16; i < 64; i++) {
		uint32_t s0 = rotr32(w[i-15], 7) ^ rotr32(w[i-15], 18) ^ (w[i-15] >> 3);
		uint32_t s1 = rotr32(w[i-2], 17) ^ rotr32(w[i-2], 19) ^ (w[i-2] >> 10);
		w[i] = w[i-16] + s0 + w[i-7] + s1;
	}
	uint32_t a=h[0], b=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], hh=h[7];
	for (int i = 0; i < 64; i++) {
		uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
		uint32_t ch = (e & f) ^ ((~e) & g);
		uint32_t t1 = hh + S1 + ch + SHA_K[i] + w[i];
		uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
		uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		uint32_t t2 = S0 + maj;
		hh = g; g = f; f = e; e = d + t1;
		d = c; c = b; b = a; a = t1 + t2;
	}
	h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
}

static uint64_t bench_sha256(void)
{
	const size_t BUF_SZ = 1024 * 1024;
	uint8_t *buf = (uint8_t *)malloc(BUF_SZ);
	for (size_t i = 0; i < BUF_SZ; i++) buf[i] = (uint8_t)(i * 31 + 17);
	uint32_t h[8] = {
		0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
		0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
	};
	for (int rep = 0; rep < 64; rep++) {
		for (size_t off = 0; off < BUF_SZ; off += 64)
			sha256_block(h, buf + off);
	}
	free(buf);
	return ((uint64_t)h[0] << 32) | h[1];
}

/* 3b. Multi-threaded 4x32 MiB SHA-256 (128 MiB total across 4 cores) */
struct sha_arg {
	int tid;
	uint64_t out;
};

static void *sha256_worker(void *arg)
{
	struct sha_arg *a = (struct sha_arg *)arg;
	const size_t BUF_SZ = 1024 * 1024;
	uint8_t *buf = (uint8_t *)malloc(BUF_SZ);
	uint8_t seed = (uint8_t)(a->tid * 73 + 17);
	for (size_t i = 0; i < BUF_SZ; i++) buf[i] = (uint8_t)(i * 31 + seed);
	uint32_t h[8] = {
		0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
		0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
	};
	for (int rep = 0; rep < 32; rep++) {
		for (size_t off = 0; off < BUF_SZ; off += 64)
			sha256_block(h, buf + off);
	}
	free(buf);
	a->out = ((uint64_t)h[0] << 32) | h[1];
	return NULL;
}

static uint64_t bench_sha256_4thr(void)
{
	pthread_t th[4];
	struct sha_arg args[4];
	for (int i = 0; i < 4; i++) {
		args[i].tid = i;
		args[i].out = 0;
		pthread_create(&th[i], NULL, sha256_worker, &args[i]);
	}
	uint64_t acc = 0;
	for (int i = 0; i < 4; i++) {
		pthread_join(th[i], NULL);
		acc ^= args[i].out;
	}
	return acc;
}

/* 4. 256x256 DGEMM x8 */
static uint64_t bench_dgemm(void)
{
	const int N = 256;
	double *A = (double *)malloc((size_t)N * N * sizeof(double));
	double *B = (double *)malloc((size_t)N * N * sizeof(double));
	double *C = (double *)calloc((size_t)N * N, sizeof(double));
	for (int i = 0; i < N * N; i++) {
		A[i] = (double)((i % 97) - 48) * 0.01;
		B[i] = (double)((i % 89) - 44) * 0.01;
	}
	for (int rep = 0; rep < 8; rep++) {
		for (int i = 0; i < N; i++) {
			for (int k = 0; k < N; k++) {
				double aik = A[i * N + k];
				double *ci = &C[i * N];
				const double *bk = &B[k * N];
				for (int j = 0; j < N; j++)
					ci[j] += aik * bk[j];
			}
		}
	}
	double sum = 0.0;
	for (int i = 0; i < N * N; i++) sum += C[i];
	free(A); free(B); free(C);
	return (uint64_t)(int64_t)(sum * 1000.0);
}

/* 5. libc/libSystem qsort() 200k structs (cross-library arm64e callback) */
struct item { uint64_t key; uint64_t val; };
static int cmp_item(const void *pa, const void *pb)
{
	uint64_t a = ((const struct item *)pa)->key;
	uint64_t b = ((const struct item *)pb)->key;
	return (a > b) - (a < b);
}

static uint64_t bench_qsort(void)
{
	const size_t N = 200000;
	struct item *arr = (struct item *)malloc(N * sizeof(*arr));
	uint64_t s = 0xdeadbeefcafebabeULL;
	for (size_t i = 0; i < N; i++) {
		s = s * 6364136223846793005ULL + 1442695040888963407ULL;
		arr[i].key = s;
		arr[i].val = i;
	}
	qsort(arr, N, sizeof(*arr), cmp_item);
	uint64_t chk = arr[0].key ^ arr[N/2].key ^ arr[N-1].key;
	free(arr);
	return chk;
}

/* 6. Real kernel syscall overhead: 200,000 getppid() (uncached svc on both Linux & macOS) */
static uint64_t bench_syscall(void)
{
	uint64_t acc = 0;
	for (int i = 0; i < 200000; i++)
		acc += (uint64_t)getppid();
	return acc;
}

/* 7. VM mmap + page-fault touch (16 MiB x 4) */
static uint64_t bench_mmap_fault(void)
{
	const size_t SZ = 16 * 1024 * 1024;
	uint64_t acc = 0;
	for (int rep = 0; rep < 4; rep++) {
		uint8_t *p = (uint8_t *)mmap(NULL, SZ, PROT_READ | PROT_WRITE,
					     MAP_PRIVATE | MAP_ANON, -1, 0);
		if (p == MAP_FAILED) return 0;
		for (size_t off = 0; off < SZ; off += 4096) {
			p[off] = (uint8_t)(off >> 12);
			acc += p[off];
		}
		munmap(p, SZ);
	}
	return acc;
}

static int g_rounds = 3;

static void run_one(const char *name, uint64_t (*fn)(void))
{
	double times[5];
	uint64_t chk = 0;
	int r = g_rounds > 5 ? 5 : g_rounds;
	for (int i = 0; i < r; i++) {
		uint64_t t0 = now_ns();
		chk = fn();
		uint64_t t1 = now_ns();
		times[i] = (double)(t1 - t0) / 1e6;
	}
	for (int i = 0; i < r; i++)
		for (int j = i + 1; j < r; j++)
			if (times[j] < times[i]) { double tmp = times[i]; times[i] = times[j]; times[j] = tmp; }
	double med = times[r / 2];
	printf("BENCH %-16s %8.2f ms  (chk=0x%016llx, rounds=%d)\n",
	       name, med, (unsigned long long)chk, r);
	fflush(stdout);
}

int main(int argc, char **argv)
{
	if (argc > 1 && argv[1][0] == '1') g_rounds = 1;
	printf("=== CPU Benchmark (pid=%d, ppid=%d, ptr=%zuB, rounds=%d) ===\n",
	       (int)getpid(), (int)getppid(), sizeof(void *), g_rounds);
	run_one("int_sieve",       bench_sieve);
	run_one("call_vtable",     bench_call_vtable);
	run_one("sha256_64mb",     bench_sha256);
	run_one("sha256_4thr",     bench_sha256_4thr);
	run_one("fp_dgemm",        bench_dgemm);
	run_one("libc_qsort",      bench_qsort);
	run_one("syscall_getppid", bench_syscall);
	run_one("mmap_fault_64m",  bench_mmap_fault);
	printf("=== BENCHMARK COMPLETE ===\n");
	return 0;
}
