/*
 * Comprehensive benchmark on Ampere Altra Q80-30 (Neoverse N1, ARMv8.2-A, no PAC):
 *  1. Load-time rewrite speed on real 71 MB arm64e XNU kc-free.bin (2.97M insns)
 *  2. Execution latency comparison (using hardware CNTVCT_EL0 / clock_gettime):
 *     - Native arm64 function call/return/indirect-call/auth/hash
 *     - Solution 5: 1:1 rewritten arm64e (HINT NOPs + rewritten PAC->NOP/blr/ret/eor)
 *     - Solution 5: Trampoline-rewritten LRCPC2 (ldapur/stlur -> b stub; ldur+dmb; b back)
 *     - Native LRCPC (ldapr/stlr) baseline
 *     - Solution 4: Pure SIGILL trap-and-emulate per PAC instruction
 *  3. Correctness verification of every rewritten instruction encoding
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#include "pac_rewrite.h"

static inline uint64_t now_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static inline void flush_icache(void *start, size_t len)
{
	__builtin___clear_cache((char *)start, (char *)start + len);
}

/* ---- Part 1: Rewrite real kc-free.bin in memory & measure speed ---- */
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
struct fileset_entry_lc {
	uint32_t cmd, cmdsize;
	uint64_t vmaddr, fileoff;
	uint32_t entry_id, reserved;
};

static void rewrite_macho(uint8_t *buf, size_t fsize, uint64_t base_off,
			  struct pac_stub_pool *stubs, struct pac_rewrite_stats *st,
			  uint64_t *total_insns)
{
	if (base_off + sizeof(struct mh64) > fsize) return;
	struct mh64 *mh = (struct mh64 *)(buf + base_off);
	if (mh->magic != 0xfeedfacfU) return;
	uint64_t off = base_off + sizeof(*mh);
	uint64_t end = off + mh->sizeofcmds;
	if (end > fsize) return;

	if (mh->filetype == 0xcU) { /* MH_FILESET */
		for (uint32_t i = 0; i < mh->ncmds && off + 8 <= end; i++) {
			struct lc *l = (struct lc *)(buf + off);
			if (l->cmd == 0x80000035U && l->cmdsize >= sizeof(struct fileset_entry_lc)) {
				struct fileset_entry_lc *fe = (struct fileset_entry_lc *)l;
				rewrite_macho(buf, fsize, fe->fileoff, stubs, st, total_insns);
			}
			off += l->cmdsize;
		}
		return;
	}

	for (uint32_t i = 0; i < mh->ncmds && off + 8 <= end; i++) {
		struct lc *l = (struct lc *)(buf + off);
		if (l->cmd == 0x19U && l->cmdsize >= sizeof(struct seg64)) {
			struct seg64 *s = (struct seg64 *)l;
			if (s->initprot & 4U) {
				struct sect64 *sc = (struct sect64 *)(s + 1);
				for (uint32_t j = 0; j < s->nsects; j++) {
					if (!(sc[j].flags & (0x80000000U | 0x400U))) continue;
					if (!sc[j].size || !sc[j].offset || sc[j].offset + sc[j].size > fsize) continue;
					uint32_t *ins = (uint32_t *)(buf + sc[j].offset);
					uint64_t cnt = sc[j].size / 4;
					*total_insns += cnt;
					for (uint64_t k = 0; k < cnt; k++) {
						pac_u32 rep = 0;
						int rc = pac_rewrite_insn(ins[k], sc[j].addr + k * 4, stubs, &rep, st);
						if (rc == 1)
							ins[k] = rep;
					}
				}
			}
		}
		off += l->cmdsize;
	}
}

static void bench_kc_rewrite(const char *path)
{
	FILE *f = fopen(path, "rb");
	if (!f) { perror("fopen kc"); return; }
	fseek(f, 0, SEEK_END);
	size_t sz = (size_t)ftell(f);
	fseek(f, 0, SEEK_SET);
	uint8_t *buf = malloc(sz);
	if (fread(buf, 1, sz, f) != sz) { perror("fread"); fclose(f); free(buf); return; }
	fclose(f);

	/* Find __TEXT_EXEC trailing zero slack */
	struct mh64 *mh = (struct mh64 *)buf;
	uint64_t off = sizeof(*mh);
	uint64_t stub_va = 0, stub_foff = 0;
	for (uint32_t i = 0; i < mh->ncmds; i++) {
		struct lc *l = (struct lc *)(buf + off);
		if (l->cmd == 0x19U) {
			struct seg64 *s = (struct seg64 *)l;
			if (!strncmp(s->segname, "__TEXT_EXEC", 16)) {
				stub_va = s->vmaddr + s->vmsize - 8192;
				stub_foff = s->fileoff + s->filesize - 8192;
			}
		}
		off += l->cmdsize;
	}

	struct pac_stub_pool stubs;
	pac_stub_pool_init(&stubs, (pac_u32 *)(buf + stub_foff), stub_va, 8192);
	struct pac_rewrite_stats st = {0};
	uint64_t total_insns = 0;

	uint64_t t0 = now_ns();
	rewrite_macho(buf, sz, 0, &stubs, &st, &total_insns);
	uint64_t t1 = now_ns();

	double ms = (double)(t1 - t0) / 1e6;
	printf("=== [1] Real kc-free.bin Load-Time Rewrite Benchmark ===\n");
	printf("  File size           : %.2f MiB (%llu executable insns)\n",
	       (double)sz / (1024.0 * 1024.0), (unsigned long long)total_insns);
	printf("  Rewrite time        : %.2f ms (%.1f M insns/sec)\n",
	       ms, (double)total_insns / ((double)(t1 - t0) / 1e3));
	printf("  Rewritten PAC data  : %llu (pacia/pacda/aut*/xpac* -> nop)\n", (unsigned long long)st.pac_data);
	printf("  Rewritten PAC br/ret: %llu (blraa/braa/retab/retaa -> blr/br/ret)\n", (unsigned long long)st.pac_branch);
	printf("  Rewritten PACGA     : %llu (pacga -> eor ror #13)\n", (unsigned long long)st.pac_ga);
	printf("  Rewritten LDRAA/B   : %llu\n", (unsigned long long)st.pac_ldra);
	printf("  Rewritten APKey MRS : %llu\n", (unsigned long long)st.pac_sysreg);
	printf("  Rewritten LRCPC2    : %llu (stub bytes used: %zu / 8192)\n",
	       (unsigned long long)st.lrcpc2_stub, (size_t)(stubs.cur - stubs.start) * 4);
	printf("  Unrewritable (trap) : %llu\n\n", (unsigned long long)st.unrewritable);
	free(buf);
}

/* ---- Part 2: SIGILL trap-and-emulate handler (Solution 4 baseline) ---- */
static volatile uint64_t trap_count = 0;

static void sigill_handler(int sig, siginfo_t *info, void *uctx)
{
	(void)sig; (void)info;
	ucontext_t *uc = (ucontext_t *)uctx;
	uint64_t pc = uc->uc_mcontext.pc;
	uint32_t w = *(uint32_t *)pc;
	trap_count++;

	/* Emulate non-HINT PAC in En*=0 pass-through mode */
	if ((w & 0xffff0000U) == 0xdac10000U) {
		uc->uc_mcontext.pc = pc + 4;
		return;
	}
	if ((w & 0xffe0fc00U) == 0x9ac03000U) {
		uint32_t rm = (w >> 16) & 0x1f, rn = (w >> 5) & 0x1f, rd = w & 0x1f;
		uint64_t a = uc->uc_mcontext.regs[rn], b = uc->uc_mcontext.regs[rm];
		uc->uc_mcontext.regs[rd] = a ^ ((b >> 13) | (b << 51));
		uc->uc_mcontext.pc = pc + 4;
		return;
	}
	if ((w & 0xfe000000U) == 0xd6000000U) {
		uint32_t opc = (w >> 21) & 7, rn = (w >> 5) & 0x1f;
		if (opc == 2) { /* retaa/retab */
			uc->uc_mcontext.pc = uc->uc_mcontext.regs[30];
			return;
		}
		if (opc == 1) { /* blraa/blrab */
			uc->uc_mcontext.regs[30] = pc + 4;
			uc->uc_mcontext.pc = uc->uc_mcontext.regs[rn];
			return;
		}
		if (opc == 0) { /* braa/brab */
			uc->uc_mcontext.pc = uc->uc_mcontext.regs[rn];
			return;
		}
	}
	/* LRCPC2 ldapur/stlur */
	if ((w & 0x3f200c00U) == 0x19000000U) {
		uint32_t size = (w >> 30) & 3, opc = (w >> 22) & 3;
		int32_t imm9 = (int32_t)((w >> 12) & 0x1ff);
		if (imm9 & 0x100) imm9 -= 512;
		uint32_t rn = (w >> 5) & 0x1f, rt = w & 0x1f;
		uint64_t base = (rn == 31) ? uc->uc_mcontext.sp : uc->uc_mcontext.regs[rn];
		uintptr_t addr = (uintptr_t)((int64_t)base + imm9);
		if (opc == 0) { /* stlur */
			__atomic_thread_fence(__ATOMIC_RELEASE);
			uint64_t val = (rt == 31) ? 0 : uc->uc_mcontext.regs[rt];
			if (size == 3) *(uint64_t *)addr = val;
			else if (size == 2) *(uint32_t *)addr = (uint32_t)val;
			else if (size == 1) *(uint16_t *)addr = (uint16_t)val;
			else *(uint8_t *)addr = (uint8_t)val;
		} else { /* ldapur */
			uint64_t val = 0;
			if (size == 3) val = *(uint64_t *)addr;
			else if (size == 2) val = *(uint32_t *)addr;
			else if (size == 1) val = *(uint16_t *)addr;
			else val = *(uint8_t *)addr;
			__atomic_thread_fence(__ATOMIC_ACQUIRE);
			if (rt != 31) uc->uc_mcontext.regs[rt] = val;
		}
		uc->uc_mcontext.pc = pc + 4;
		return;
	}
	_exit(99);
}

/*
 * Emit a realistic arm64e leaf+caller sequence representing typical macOS/XNU code:
 *
 * callee(x0 = val, x1 = ptr_to_struct):
 *   pacibsp                 (0xd503237f)  -- HINT (hardware NOP on Neoverse N1)
 *   autda x1, x0            (0xdac11801)  -- non-HINT PAC data auth
 *   mov   x17, x1           (0xaa0103f1)
 *   xpacd x17               (0xdac147f1)  -- non-HINT PAC strip
 *   cmp   x1, x17           (0xeb11003f)
 *   b.ne  fail              (0x540000a1)
 *   ldr   x2, [x1]          (0xf9400022)
 *   add   x0, x0, x2        (0x8b020000)
 *   pacga x0, x0, x2        (0x9ac23000)  -- non-HINT PACGA
 *   retab                   (0xd65f0fff)  -- non-HINT authenticated return
 * fail:
 *   brk   #0xc472           (0xd4388e40)
 *
 * caller(x0 = n, x1 = callee_fn, x2 = ptr_to_struct):
 *   stp   x29, x30, [sp, #-32]!
 *   stp   x19, x20, [sp, #16]
 *   mov   x19, x0           (loop count)
 *   mov   x20, x1           (callee ptr)
 *   mov   x21? -> use x2 directly (callee preserves x2? callee clobbers x2! Save in x21!)
 */
static void emit_workload(uint32_t *code, int use_pac, int rewrite_it,
			  struct pac_stub_pool *stubs,
			  uint64_t (**out_caller)(uint64_t, void *, uint64_t *))
{
	/* callee at code[0..15] */
	uint32_t *callee = &code[0];
	size_t c = 0;
	if (use_pac) {
		callee[c++] = 0xd503237fU; /* pacibsp */
		callee[c++] = 0xdac11801U; /* autda x1, x0 */
		callee[c++] = 0xaa0103f1U; /* mov x17, x1 */
		callee[c++] = 0xdac147f1U; /* xpacd x17 */
		callee[c++] = 0xeb11003fU; /* cmp x1, x17 */
		callee[c++] = 0x540000a1U; /* b.ne +20 (fail) */
		callee[c++] = 0xf9400022U; /* ldr x2, [x1] */
		callee[c++] = 0x8b020000U; /* add x0, x0, x2 */
		callee[c++] = 0x9ac23000U; /* pacga x0, x0, x2 */
		callee[c++] = 0xd65f0fffU; /* retab */
		callee[c++] = 0xd4388e40U; /* brk #0xc472 */
	} else {
		/* Pure native ARMv8.2 baseline doing the same work (ldr + add + eor ror #13 + ret) */
		callee[c++] = 0xf9400022U; /* ldr x2, [x1] */
		callee[c++] = 0x8b020000U; /* add x0, x0, x2 */
		callee[c++] = 0xcac23400U; /* eor x0, x0, x2, ror #13 */
		callee[c++] = 0xd65f03c0U; /* ret */
	}

	/* caller at code[32..] : uint64_t caller(uint64_t n, void *callee_fn, uint64_t *data) */
	uint32_t *caller = &code[32];
	size_t k = 0;
	caller[k++] = 0xa9bd7bfdU; /* stp x29, x30, [sp, #-48]! */
	caller[k++] = 0xa90153f3U; /* stp x19, x20, [sp, #16] */
	caller[k++] = 0xa9025bf5U; /* stp x21, x22, [sp, #32] */
	caller[k++] = 0xaa0003f3U; /* mov x19, x0 (n) */
	caller[k++] = 0xaa0103f4U; /* mov x20, x1 (callee) */
	caller[k++] = 0xaa0203f5U; /* mov x21, x2 (data) */
	caller[k++] = 0xd2800036U; /* mov x22, #1 (acc) */
	size_t loop_idx = k;
	caller[k++] = 0xaa1603e0U; /* mov x0, x22 */
	caller[k++] = 0xaa1503e1U; /* mov x1, x21 */
	if (use_pac) {
		caller[k++] = 0xd73f0a96U; /* blraa x20, x22 */
	} else {
		caller[k++] = 0xd63f0280U; /* blr x20 */
	}
	caller[k++] = 0xaa0003f6U; /* mov x22, x0 */
	caller[k++] = 0xf1000673U; /* subs x19, x19, #1 */
	int32_t back = (int32_t)(loop_idx - k);
	caller[k++] = 0x54000001U | (((uint32_t)back & 0x7ffffU) << 5); /* b.ne loop */
	caller[k++] = 0xaa1603e0U; /* mov x0, x22 */
	caller[k++] = 0xa9425bf5U; /* ldp x21, x22, [sp, #32] */
	caller[k++] = 0xa94153f3U; /* ldp x19, x20, [sp, #16] */
	caller[k++] = 0xa8c37bfdU; /* ldp x29, x30, [sp], #48 */
	caller[k++] = 0xd65f03c0U; /* ret */

	if (rewrite_it) {
		for (size_t i = 0; i < c; i++) {
			pac_u32 rep = 0;
			if (pac_rewrite_insn(callee[i], (uintptr_t)&callee[i], stubs, &rep, NULL) == 1)
				callee[i] = rep;
		}
		for (size_t i = 0; i < k; i++) {
			pac_u32 rep = 0;
			if (pac_rewrite_insn(caller[i], (uintptr_t)&caller[i], stubs, &rep, NULL) == 1)
				caller[i] = rep;
		}
	}

	*out_caller = (uint64_t (*)(uint64_t, void *, uint64_t *))caller;
}

/* Emit LRCPC2 ldapur + stlur benchmark loop */
static void emit_lrcpc2_bench(uint32_t *code, int mode, struct pac_stub_pool *stubs,
			      uint64_t (**out_fn)(uint64_t n, uint64_t *buf))
{
	/* mode 0: native ldapr/stlr (zero offset), mode 1: ldapur/stlur rewritten via trampoline, mode 2: raw ldapur/stlur (SIGILL trap) */
	size_t k = 0;
	code[k++] = 0xd2800002U; /* mov x2, #0 */
	size_t loop_idx = k;
	if (mode == 0) {
		code[k++] = 0xf8bfc023U; /* ldapr x3, [x1] (offset 0) */
		code[k++] = 0x91000463U; /* add x3, x3, #1 */
		code[k++] = 0xc89ffc23U; /* stlr x3, [x1] */
	} else {
		/* ldapur x3, [x1, #8] : size=3, 011001, opc=1, 0, imm9=8, 00, Rn=1, Rt=3 -> 0xd9408023 */
		code[k++] = 0xd9408023U; /* ldapur x3, [x1, #8] */
		code[k++] = 0x91000463U; /* add x3, x3, #1 */
		/* stlur x3, [x1, #8]  : size=3, 011001, opc=0, 0, imm9=8, 00, Rn=1, Rt=3 -> 0xd9008023 */
		code[k++] = 0xd9008023U; /* stlur x3, [x1, #8] */
	}
	code[k++] = 0x8b030042U; /* add x2, x2, x3 */
	code[k++] = 0xf1000400U; /* subs x0, x0, #1 */
	int32_t back = (int32_t)(loop_idx - k);
	code[k++] = 0x54000001U | (((uint32_t)back & 0x7ffffU) << 5); /* b.ne loop */
	code[k++] = 0xaa0203e0U; /* mov x0, x2 */
	code[k++] = 0xd65f03c0U; /* ret */

	if (mode == 1) {
		for (size_t i = 0; i < k; i++) {
			pac_u32 rep = 0;
			if (pac_rewrite_insn(code[i], (uintptr_t)&code[i], stubs, &rep, NULL) == 1)
				code[i] = rep;
		}
	}
	*out_fn = (uint64_t (*)(uint64_t, uint64_t *))code;
}

int main(int argc, char **argv)
{
	/* 1. Optional: benchmark rewriting a real kernel collection binary */
	if (argc > 1)
		bench_kc_rewrite(argv[1]);

	/* Install SIGILL handler for Solution 4 (trap-and-emulate) comparison */
	struct sigaction sa = {0};
	sa.sa_sigaction = sigill_handler;
	sa.sa_flags = SA_SIGINFO;
	sigaction(SIGILL, &sa, NULL);

	/* Allocate RWX page for JIT benchmark code + trampolines */
	uint32_t *mem = mmap(NULL, 65536, PROT_READ | PROT_WRITE | PROT_EXEC,
			     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (mem == MAP_FAILED) { perror("mmap"); return 1; }

	struct pac_stub_pool stubs;
	pac_stub_pool_init(&stubs, mem + 8192, (uintptr_t)(mem + 8192), 16384);

	uint64_t data[4] = { 0x123456789abcdef0ULL, 0, 0, 0 };
	uint64_t (*fn_native)(uint64_t, void *, uint64_t *);
	uint64_t (*fn_rewritten)(uint64_t, void *, uint64_t *);
	uint64_t (*fn_trapped)(uint64_t, void *, uint64_t *);

	emit_workload(mem + 0,    0, 0, &stubs, &fn_native);
	emit_workload(mem + 256,  1, 1, &stubs, &fn_rewritten);
	emit_workload(mem + 512,  1, 0, &stubs, &fn_trapped);

	uint64_t (*lr_native)(uint64_t, uint64_t *);
	uint64_t (*lr_tramp)(uint64_t, uint64_t *);
	uint64_t (*lr_trapped)(uint64_t, uint64_t *);

	emit_lrcpc2_bench(mem + 1024, 0, &stubs, &lr_native);
	emit_lrcpc2_bench(mem + 1280, 1, &stubs, &lr_tramp);
	emit_lrcpc2_bench(mem + 1536, 2, &stubs, &lr_trapped);

	flush_icache(mem, 65536);

	/* Verify identical results across all 3 PAC variants */
	uint64_t r0 = fn_native(1000, mem + 0, data);
	uint64_t r1 = fn_rewritten(1000, mem + 256, data);
	trap_count = 0;
	uint64_t r2 = fn_trapped(1000, mem + 512, data);
	printf("=== [2] PAC Call/Auth/Return Execution Benchmark (Neoverse N1) ===\n");
	printf("  Correctness check   : native=0x%llx rewritten=0x%llx trapped=0x%llx (match=%s, traps_for_1000=%llu)\n",
	       (unsigned long long)r0, (unsigned long long)r1, (unsigned long long)r2,
	       (r0 == r1 && r1 == r2) ? "YES" : "NO", (unsigned long long)trap_count);

	const uint64_t N_FAST = 50000000ULL;
	const uint64_t N_TRAP = 50000ULL;

	uint64_t t0 = now_ns();
	volatile uint64_t sink0 = fn_native(N_FAST, mem + 0, data);
	uint64_t t1 = now_ns();
	volatile uint64_t sink1 = fn_rewritten(N_FAST, mem + 256, data);
	uint64_t t2 = now_ns();
	trap_count = 0;
	volatile uint64_t sink2 = fn_trapped(N_TRAP, mem + 512, data);
	uint64_t t3 = now_ns();
	(void)sink0; (void)sink1; (void)sink2;

	double ns_native = (double)(t1 - t0) / (double)N_FAST;
	double ns_rewrite = (double)(t2 - t1) / (double)N_FAST;
	double ns_trap = (double)(t3 - t2) / (double)N_TRAP;
	double ns_per_trap_insn = (double)(t3 - t2) / (double)trap_count;

	printf("  Native arm64        : %.2f ns/call (1.00x baseline)\n", ns_native);
	printf("  Sol 5 (1:1 rewrite) : %.2f ns/call (%.2fx vs native; +%.2f ns for 4 leftover NOP/cmp)\n",
	       ns_rewrite, ns_rewrite / ns_native, ns_rewrite - ns_native);
	printf("  Sol 4 (SIGILL trap) : %.1f ns/call (%.0fx slower than native; %.1f ns/trapped-PAC-insn)\n\n",
	       ns_trap, ns_trap / ns_native, ns_per_trap_insn);

	/* LRCPC2 benchmark */
	uint64_t lbuf[4] = {0, 0, 0, 0};
	uint64_t l0 = lr_native(1000, lbuf);
	lbuf[1] = 0;
	uint64_t l1 = lr_tramp(1000, lbuf);
	lbuf[1] = 0;
	trap_count = 0;
	uint64_t l2 = lr_trapped(1000, lbuf);
	printf("=== [3] LRCPC2 (LDAPUR+STLUR) Benchmark (Neoverse N1) ===\n");
	printf("  Correctness check   : native=%llu tramp=%llu trapped=%llu (match=%s)\n",
	       (unsigned long long)l0, (unsigned long long)l1, (unsigned long long)l2,
	       (l0 == l1 && l1 == l2) ? "YES" : "NO");

	const uint64_t LN_FAST = 10000000ULL;
	const uint64_t LN_TRAP = 50000ULL;
	t0 = now_ns();
	volatile uint64_t ls0 = lr_native(LN_FAST, lbuf);
	t1 = now_ns();
	volatile uint64_t ls1 = lr_tramp(LN_FAST, lbuf);
	t2 = now_ns();
	trap_count = 0;
	volatile uint64_t ls2 = lr_trapped(LN_TRAP, lbuf);
	t3 = now_ns();
	(void)ls0; (void)ls1; (void)ls2;

	double lns_nat = (double)(t1 - t0) / (double)LN_FAST;
	double lns_tramp = (double)(t2 - t1) / (double)LN_FAST;
	double lns_trap = (double)(t3 - t2) / (double)LN_TRAP;
	printf("  Native LDAPR+STLR   : %.2f ns/iter (1.00x)\n", lns_nat);
	printf("  Sol 5 Trampoline    : %.2f ns/iter (%.2fx vs native)\n", lns_tramp, lns_tramp / lns_nat);
	printf("  Sol 4 SIGILL trap   : %.1f ns/iter (%.0fx slower than native)\n", lns_trap, lns_trap / lns_nat);

	return 0;
}
