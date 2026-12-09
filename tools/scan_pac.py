#!/usr/bin/env python3
"""Accurate ARMv8.3+ / PAC instruction scanner for Mach-O / MH_FILESET binaries."""
import struct
import sys
from collections import Counter

MH_MAGIC_64 = 0xFEEDFACF
MH_FILESET = 0xC
LC_SEGMENT_64 = 0x19
LC_FILESET_ENTRY = 0x80000035
S_ATTR_PURE_INSTRUCTIONS = 0x80000000
S_ATTR_SOME_INSTRUCTIONS = 0x00000400

def classify_insn(w):
    # 1. HINT space PAC/BTI instructions: 1101 0101 0000 0011 0010 CRm[3:0] op2[2:0] 11111
    if (w & 0xFFFFF01F) == 0xD503201F:
        imm7 = (w >> 5) & 0x7F
        hint_names = {
            7: "hint:xpaclri",
            8: "hint:pacia1716", 10: "hint:pacib1716",
            12: "hint:autia1716", 14: "hint:autib1716",
            24: "hint:paciaz", 25: "hint:paciasp",
            26: "hint:pacibz", 27: "hint:pacibsp",
            28: "hint:autiaz", 29: "hint:autiasp",
            30: "hint:autibz", 31: "hint:autibsp",
            32: "hint:bti", 34: "hint:bti_c", 36: "hint:bti_j", 38: "hint:bti_jc",
        }
        return hint_names.get(imm7)

    # 2. Data-processing (1 source) PAC/AUT/XPAC:
    # Bits 31..16 == 0xDAC1 (1 1 0 11010110 00001)
    # Bits 15..10 = opcode (6 bits): 0x00..0x11
    if (w & 0xFFFF0000) == 0xDAC10000:
        op = (w >> 10) & 0x3F
        rn = (w >> 5) & 0x1F
        names = {
            0x00: "pac:pacia",  0x01: "pac:pacib",  0x02: "pac:pacda",  0x03: "pac:pacdb",
            0x04: "pac:autia",  0x05: "pac:autib",  0x06: "pac:autda",  0x07: "pac:autdb",
            0x08: "pac:paciza", 0x09: "pac:pacizb", 0x0A: "pac:pacdza", 0x0B: "pac:pacdzb",
            0x0C: "pac:autiza", 0x0D: "pac:autizb", 0x0E: "pac:autdza", 0x0F: "pac:autdzb",
            0x10: "pac:xpaci",  0x11: "pac:xpacd",
        }
        if op in names:
            if op >= 0x08 and rn != 31:
                return None
            return names[op]

    # 3. PACGA: 1 0 0 11010110 Rm[4:0] 001100 Rn[4:0] Rd[4:0]
    if (w & 0xFFE0FC00) == 0x9AC03000:
        rm = (w >> 16) & 0x1F
        rn = (w >> 5) & 0x1F
        return "pac:pacga_sp" if (rm == 31 or rn == 31) else "pac:pacga"

    # 4. Authenticated branches / returns / erets:
    # 1101 011 Z[24] opc[23:21] op2[20:16]=11111 op3[15:10]=00001M Rn[9:5] Rm[4:0]
    if (w & 0xFE000000) == 0xD6000000:
        z = (w >> 24) & 1
        opc = (w >> 21) & 0x7   # 3 bits ONLY (bits 23:21)!
        op2 = (w >> 16) & 0x1F
        op3 = (w >> 10) & 0x3F
        rn = (w >> 5) & 0x1F
        rm = w & 0x1F
        if op2 == 0x1F and (op3 & 0x3E) == 0x02:
            key = "b" if (op3 & 1) else "a"
            if z == 0 and rm == 31:
                if opc == 0: return f"pac:bra{key}z"
                if opc == 1: return f"pac:blra{key}z"
                if opc == 2 and rn == 31: return f"pac:reta{key}"
                if opc == 4 and rn == 31: return f"pac:ereta{key}"
            elif z == 1:
                if opc == 0: return f"pac:bra{key}"
                if opc == 1: return f"pac:blra{key}"

    # 5. LDRAA / LDRAB:
    # 1111 1000 M[23] 0 1 S[22] imm9[20:12] W[11] 1 Rn[9:5] Rt[4:0]
    # Fixed bits: 31..24=11111000 (0xF8), bit 21=1, bit 10=1 -> mask 0xFF200400 == 0xF8200400
    # Wait: bit 23 is M, bit 22 is S, bit 21 is 1! Let's check:
    # 31..22: 1111 1000 M 0 1 S? Wait: 31..24 is 8 bits!
    # Bit 31..24 = 1111 1000 (8 bits: 31,30,29,28,27,26,25,24)
    # Bit 23 = M, Bit 22 = S, Bit 21 = 1!
    # Wait: ARM ARM LDRAA encoding:
    # 31..24 = 1111 1000 (0xF8)
    # 23 = M (0=LDRAA, 1=LDRAB)
    # 22 = S (sign bit of imm10)
    # 21 = 1
    # 20..12 = imm9
    # 11 = W (writeback)
    # 10 = 1
    # 9..5 = Rn, 4..0 = Rt
    if (w & 0xFF200400) == 0xF8200400:
        m = (w >> 23) & 1
        s = (w >> 22) & 1
        imm9 = (w >> 12) & 0x1FF
        wb = (w >> 11) & 1
        simm10 = ((s << 9) | imm9) - (1024 if s else 0)
        byte_off = simm10 * 8
        key = "b" if m else "a"
        if wb:
            return f"pac:ldra{key}_wb_fits" if (-256 <= byte_off <= 255) else f"pac:ldra{key}_wb_oob"
        else:
            return f"pac:ldra{key}_fits" if (0 <= byte_off <= 32760 or -256 <= byte_off <= 255) else f"pac:ldra{key}_oob"

    # 6. MSR/MRS to PAC key registers (op0=3, op1=0, CRn=2, CRm=1/2/3, op2=0..3)
    if (w & 0xFFD00000) == 0xD5100000:
        is_mrs = (w >> 21) & 1
        o0 = (w >> 19) & 1
        op1 = (w >> 16) & 7
        crn = (w >> 12) & 0xF
        crm = (w >> 8) & 0xF
        op2 = (w >> 5) & 7
        if o0 == 1 and op1 == 0 and crn == 2 and crm in (1, 2, 3):
            return f"sysreg:{'mrs' if is_mrs else 'msr'}_APKey_c{crm}_{op2}"
        if o0 == 1 and op1 == 0 and crn == 0 and crm == 6 and op2 == 2:
            return "sysreg:mrs_ID_AA64ISAR2_EL1"

    # 7. FJCVTZS (FEAT_JSCVT)
    if (w & 0xFFFFFC00) == 0x1E7E0000:
        return "v8.3:fjcvtzs"

    # 8. FCMLA / FCADD (FEAT_FCMA)
    if (w & 0xBF20FC00) == 0x2E00E400:
        return "v8.3:fcadd"
    if (w & 0xBF209C00) == 0x2E00C400:
        return "v8.3:fcmla_vec"
    if (w & 0xBF00E400) == 0x2F001000 and ((w >> 22) & 3) in (1, 2):
        return "v8.3:fcmla_idx"

    # 9. FEAT_FRINTTS: FRINT32Z/X, FRINT64Z/X (ARMv8.5)
    if (w & 0xFF3CF000) == 0x1E284000 and ((w >> 10) & 0x3) == 0:
        return "v8.5:frint32_64_scalar"

    return None

def scan_macho(buf, base_off, stats, per_entry=None, name="root"):
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _ = struct.unpack_from("<IIIIIIII", buf, base_off)
    if magic != MH_MAGIC_64:
        return
    off = base_off + 32
    end = off + sizeofcmds
    if filetype == MH_FILESET:
        for _ in range(ncmds):
            if off + 8 > end:
                break
            cmd, cmdsize = struct.unpack_from("<II", buf, off)
            if cmd == LC_FILESET_ENTRY:
                vmaddr, fileoff, entry_id = struct.unpack_from("<QQI", buf, off + 8)
                s_end = buf.find(b"\0", off + entry_id, off + cmdsize)
                ename = buf[off + entry_id:s_end].decode("utf-8", "replace")
                scan_macho(buf, fileoff, stats, per_entry, ename)
            off += cmdsize
        return

    for _ in range(ncmds):
        if off + 8 > end:
            break
        cmd, cmdsize = struct.unpack_from("<II", buf, off)
        if cmd == LC_SEGMENT_64:
            segname, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, segflags = struct.unpack_from("<16sQQQQIIII", buf, off + 8)
            if initprot & 4:
                sec_off = off + 72
                for _s in range(nsects):
                    sectname, s_segname, addr, size, soff, align, reloff, nreloc, sflags, r1, r2, r3 = struct.unpack_from("<16s16sQQIIIIIIII", buf, sec_off)
                    if (sflags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS)) and size > 0 and soff > 0:
                        cnt = size // 4
                        stats["total_insns"] += cnt
                        words = struct.unpack_from(f"<{cnt}I", buf, soff)
                        for w in words:
                            c = classify_insn(w)
                            if c:
                                stats[c] += 1
                                if per_entry is not None and (c.startswith("sysreg:") or "pacga" in c or "_oob" in c or c.startswith("v8.")):
                                    per_entry.append((name, c, hex(addr)))
                    sec_off += 80
        off += cmdsize

def main():
    path = sys.argv[1]
    with open(path, "rb") as f:
        buf = f.read()
    stats = Counter()
    specials = []
    scan_macho(buf, 0, stats, specials)
    total = stats.pop("total_insns", 0)
    print(f"File: {path}")
    print(f"Total executable instructions: {total:,}")
    non_hint_pac = 0
    rewritable_1to1 = 0
    trap_needed = 0
    for k, v in sorted(stats.items()):
        pct = (v / total * 100.0) if total else 0
        print(f"  {k:30s}: {v:10,d}  ({pct:.4f}%)")
        if k.startswith("pac:"):
            non_hint_pac += v
            if k in ("pac:pacga", "pac:pacga_sp") or k.endswith("_oob"):
                trap_needed += v
            else:
                rewritable_1to1 += v
        elif k.startswith("v8.3:") or k.startswith("v8.5:"):
            trap_needed += v
    print(f"\nSummary:")
    print(f"  Total non-HINT PAC insns : {non_hint_pac:,} ({non_hint_pac/total*100:.3f}%)")
    print(f"  1:1 in-place rewritable  : {rewritable_1to1:,} ({rewritable_1to1/max(non_hint_pac,1)*100:.2f}% of non-HINT PAC)")
    print(f"  Special / trap-needed    : {trap_needed:,} ({trap_needed/total*100:.5f}% of all insns)")
    print(f"\nSpecial occurrences ({len(specials)}):")
    for item in specials[:40]:
        print(" ", item)

if __name__ == "__main__":
    main()
