// SPDX-License-Identifier: APSL-2.0
/*
 * ARM64e non-PAC / ARMv8.2-A (Neoverse N1) instruction rewriter for xnu.ko.
 *
 * Rewrites ARMv8.3-A non-HINT FEAT_PAuth instructions, AP*Key*_EL1 sysreg
 * accesses, and ARMv8.4-A FEAT_LRCPC2 (LDAPUR/STLUR) instructions into
 * equivalent ARMv8.2-A native instructions (SCTLR_EL1.En*=0 semantics).
 *
 * Zero Linux headers: stays strictly on the APSL-2.0 side of FKI.
 */
#pragma once

typedef unsigned int pac_u32;
typedef unsigned long long pac_u64;

#define PAC_INSN_NOP       0xd503201fU
#define PAC_INSN_RET       0xd65f03c0U
#define PAC_INSN_ERET      0xd69f03e0U
#define PAC_INSN_DMB_ISH   0xd5033bbfU
#define PAC_INSN_DMB_ISHLD 0xd50339bfU

struct pac_rewrite_stats {
	pac_u64 pac_data;     /* pacia/pacib/pacda/pacdb/aut/xpaci/xpacd -> nop */
	pac_u64 pac_branch;   /* braa/brab/blraa/blrab/retaa/retab/ereta -> br/blr/ret/eret */
	pac_u64 pac_ga;       /* pacga -> eor Xd, Xn, Xm, ror #13 */
	pac_u64 pac_ldra;     /* ldraa/ldrab -> ldr/ldur */
	pac_u64 pac_sysreg;   /* mrs/msr AP*Key*_EL1 -> movz #0 / nop */
	pac_u64 lrcpc2_stub;  /* ldapur/stlur -> b trampoline */
	pac_u64 unrewritable; /* unrewritable instructions */
};

struct pac_stub_pool {
	pac_u32 *start;
	pac_u32 *cur;
	pac_u32 *end;
	pac_u64 base_va;
};

static inline void pac_stub_pool_init(struct pac_stub_pool *p, pac_u32 *buf,
				      pac_u64 buf_va, pac_u64 bytes)
{
	p->start = buf;
	p->cur = buf;
	p->end = buf + (bytes / 4);
	p->base_va = buf_va;
}

static inline int pac_encode_b(pac_u64 from_va, pac_u64 to_va, pac_u32 *out)
{
	long long diff = (long long)(to_va - from_va);
	if ((diff & 3LL) != 0)
		return 0;
	long long imm26 = diff >> 2;
	if (imm26 < -(1LL << 25) || imm26 >= (1LL << 25))
		return 0;
	*out = 0x14000000U | ((pac_u32)imm26 & 0x03ffffffU);
	return 1;
}

static inline int pac_rewrite_insn(pac_u32 w, pac_u64 pc_va,
				   struct pac_stub_pool *stubs,
				   pac_u32 *out_w,
				   struct pac_rewrite_stats *st)
{
	/* 1. Data-processing (1 source): PACIA..XPACD */
	if ((w & 0xffff0000U) == 0xdac10000U) {
		pac_u32 op = (w >> 10) & 0x3fU;
		pac_u32 rn = (w >> 5) & 0x1fU;
		if (op <= 0x07U || (op <= 0x11U && rn == 31U)) {
			*out_w = PAC_INSN_NOP;
			if (st) st->pac_data++;
			return 1;
		}
		return 0;
	}

	/* 2. PACGA Xd, Xn, Xm (in ARMv8.3-A: Rn=31 is XZR, Rm=31 is SP) */
	if ((w & 0xffe0fc00U) == 0x9ac03000U) {
		pac_u32 rm = (w >> 16) & 0x1fU;
		pac_u32 rn = (w >> 5) & 0x1fU;
		pac_u32 rd = w & 0x1fU;
		if (rm != 31U) {
			*out_w = 0xcac03400U | (rm << 16) | (rn << 5) | rd; /* eor Xd, Xn/xzr, Xm, ror #13 */
			if (st) st->pac_ga++;
			return 1;
		}
		if (st) st->unrewritable++;
		return -1;
	}

	/* 3. Authenticated branches / returns / erets */
	if ((w & 0xfe000000U) == 0xd6000000U) {
		pac_u32 z   = (w >> 24) & 1U;
		pac_u32 opc = (w >> 21) & 7U;
		pac_u32 op2 = (w >> 16) & 0x1fU;
		pac_u32 op3 = (w >> 10) & 0x3fU;
		pac_u32 rn  = (w >> 5) & 0x1fU;
		pac_u32 rm  = w & 0x1fU;
		if (op2 == 0x1fU && (op3 & 0x3eU) == 0x02U) {
			if (z == 0U && rm == 31U) {
				if (opc == 0U) { *out_w = 0xd61f0000U | (rn << 5); if (st) st->pac_branch++; return 1; }
				if (opc == 1U) { *out_w = 0xd63f0000U | (rn << 5); if (st) st->pac_branch++; return 1; }
				if (opc == 2U && rn == 31U) { *out_w = PAC_INSN_RET;  if (st) st->pac_branch++; return 1; }
				if (opc == 4U && rn == 31U) { *out_w = PAC_INSN_ERET; if (st) st->pac_branch++; return 1; }
			} else if (z == 1U) {
				if (opc == 0U) { *out_w = 0xd61f0000U | (rn << 5); if (st) st->pac_branch++; return 1; }
				if (opc == 1U) { *out_w = 0xd63f0000U | (rn << 5); if (st) st->pac_branch++; return 1; }
			}
		}
		return 0;
	}

	/* 4. LDRAA / LDRAB */
	if ((w & 0xff200400U) == 0xf8200400U) {
		pac_u32 s    = (w >> 22) & 1U;
		pac_u32 imm9 = (w >> 12) & 0x1ffU;
		pac_u32 wb   = (w >> 11) & 1U;
		pac_u32 rn   = (w >> 5) & 0x1fU;
		pac_u32 rt   = w & 0x1fU;
		int simm10   = (int)((s << 9) | imm9) - (s ? 1024 : 0);
		int byte_off = simm10 * 8;
		if (!wb) {
			if (byte_off >= 0 && byte_off <= 32760) {
				*out_w = 0xf9400000U | (((pac_u32)byte_off >> 3) << 10) | (rn << 5) | rt;
				if (st) st->pac_ldra++;
				return 1;
			}
			if (byte_off >= -256 && byte_off <= 255) {
				*out_w = 0xf8400000U | (((pac_u32)byte_off & 0x1ffU) << 12) | (rn << 5) | rt;
				if (st) st->pac_ldra++;
				return 1;
			}
		} else if (byte_off >= -256 && byte_off <= 255) {
			*out_w = 0xf8400c00U | (((pac_u32)byte_off & 0x1ffU) << 12) | (rn << 5) | rt;
			if (st) st->pac_ldra++;
			return 1;
		}
		if (st) st->unrewritable++;
		return -1;
	}

	/* 5. MRS / MSR AP*Key*_EL1 */
	if ((w & 0xffd00000U) == 0xd5100000U) {
		pac_u32 is_mrs = (w >> 21) & 1U;
		pac_u32 o0     = (w >> 19) & 1U;
		pac_u32 op1    = (w >> 16) & 7U;
		pac_u32 crn    = (w >> 12) & 0xfU;
		pac_u32 crm    = (w >> 8) & 0xfU;
		if (o0 == 1U && op1 == 0U && crn == 2U && crm >= 1U && crm <= 3U) {
			*out_w = is_mrs ? (0xd2800000U | (w & 0x1fU)) : PAC_INSN_NOP;
			if (st) st->pac_sysreg++;
			return 1;
		}
		return 0;
	}

	/* 6. FEAT_LRCPC2 (LDAPUR / STLUR) via 3-insn barriered trampoline */
	if ((w & 0x3f200c00U) == 0x19000000U) {
		pac_u32 opc = (w >> 22) & 3U;
		pac_u32 ldst = (w & 0xc0ffffffU) | 0x38000000U;
		if (stubs && stubs->cur + 3 <= stubs->end) {
			pac_u64 stub_va = stubs->base_va + (pac_u64)((stubs->cur - stubs->start) * 4);
			pac_u32 b_to_stub, b_back;
			if (pac_encode_b(pc_va, stub_va, &b_to_stub) &&
			    pac_encode_b(stub_va + 8, pc_va + 4, &b_back)) {
				if (opc == 0U) {
					stubs->cur[0] = PAC_INSN_DMB_ISH;
					stubs->cur[1] = ldst;
					stubs->cur[2] = b_back;
				} else {
					stubs->cur[0] = ldst;
					stubs->cur[1] = PAC_INSN_DMB_ISHLD;
					stubs->cur[2] = b_back;
				}
				stubs->cur += 3;
				*out_w = b_to_stub;
				if (st) st->lrcpc2_stub++;
				return 1;
			}
		}
		if (st) st->unrewritable++;
		return -1;
	}

	/* 7. FEAT_SHA3 EOR3 Vd.16b, Vn.16b, Vm.16b, Va.16b -> 2x EOR.16b trampoline */
	if ((w & 0xffe08000U) == 0xce000000U) {
		pac_u32 rm = (w >> 16) & 0x1fU;
		pac_u32 ra = (w >> 10) & 0x1fU;
		pac_u32 rn = (w >> 5) & 0x1fU;
		pac_u32 rd = w & 0x1fU;
		if (rd == rn && rd == rm && rd == ra) {
			*out_w = PAC_INSN_NOP;
			if (st) st->lrcpc2_stub++;
			return 1;
		}
		pac_u32 a, b, c;
		if (rd != ra) { a = rn; b = rm; c = ra; }
		else if (rd != rn) { a = ra; b = rm; c = rn; }
		else { a = rn; b = ra; c = rm; }
		if (stubs && stubs->cur + 3 <= stubs->end) {
			pac_u64 stub_va = stubs->base_va + (pac_u64)((stubs->cur - stubs->start) * 4);
			pac_u32 b_to_stub, b_back;
			if (pac_encode_b(pc_va, stub_va, &b_to_stub) &&
			    pac_encode_b(stub_va + 8, pc_va + 4, &b_back)) {
				stubs->cur[0] = 0x6e201c00U | (b << 16) | (a << 5) | rd;  /* eor vd.16b, va.16b, vb.16b */
				stubs->cur[1] = 0x6e201c00U | (c << 16) | (rd << 5) | rd; /* eor vd.16b, vd.16b, vc.16b */
				stubs->cur[2] = b_back;
				stubs->cur += 3;
				*out_w = b_to_stub;
				if (st) st->lrcpc2_stub++;
				return 1;
			}
		}
		if (st) st->unrewritable++;
		return -1;
	}

	return 0;
}
