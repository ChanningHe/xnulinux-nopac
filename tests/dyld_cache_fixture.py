"""Synthetic split dyld shared cache exercising rewrite-dyld-cache.

Usage: dyld_cache_fixture.py <rewrite-dyld-cache binary> <empty work dir>

Expected instruction words come from the Arm ARM (FEAT_PAuth / FEAT_LRCPC2
encodings) and the tool's contract, not from the tool's output.
"""
import os
import struct
import subprocess
import sys

TOOL, WORK = sys.argv[1], sys.argv[2]
MAIN = "dyld_shared_cache_arm64e"
PAGE = 0x4000
BASE = 0x180000000
TEXT_STUBS = 1 << 3

# Arm encodings
PACIBSP = 0xD503237F  # HINT space, executes as NOP without PAuth: must stay
PACIA_X0_X1 = 0xDAC10020
RETAB = 0xD65F0FFF
BRAA_X16_X17 = 0xD71F0A11
BLRAA_X8_X9 = 0xD73F0909
LDAPUR_W0_X1 = 0x99400020  # FEAT_LRCPC2, needs a trampoline the cache has no room for
NOP, RET, BR_X16, BLR_X8 = 0xD503201F, 0xD65F03C0, 0xD61F0200, 0xD63F0100
ADRP_X17_0, ADRP_X17_1 = 0x90000011, 0xB0000011
ADD_X17_X17_0x10, ADD_X17_X17_0x18 = 0x91004231, 0x91006231
LDR_X16_X17, LDR_X16_X17_8 = 0xF9400230, 0xF9400630

DYLD_UUID = bytes(range(0x10, 0x20))
# Subcache header UUID shaped like PAC instructions: header bytes are data.
STUB_UUID = struct.pack("<IIII", RETAB, PACIA_X0_X1, 1, 2)


def words(*ws):
    return struct.pack("<%dI" % len(ws), *ws)


def cache_header(uuid, mappings, dyld_mh=0, subcaches=(0, 0), images=(0, 0)):
    """mappings: (addr, size, fileoff, initprot, flags)."""
    h = bytearray(PAGE)
    h[0:16] = b"dyld_v1  arm64e\0"
    moff = 0x238
    mws = moff + 32 * len(mappings)
    struct.pack_into("<II", h, 0x10, moff, len(mappings))
    h[0x58:0x68] = uuid
    struct.pack_into("<Q", h, 0x78, dyld_mh)
    struct.pack_into("<II", h, 0x138, mws, len(mappings))
    struct.pack_into("<II", h, 0x188, *subcaches)
    struct.pack_into("<II", h, 0x1C0, *images)
    for i, (addr, size, foff, prot, flags) in enumerate(mappings):
        struct.pack_into("<QQQII", h, moff + 32 * i, addr, size, foff, prot, prot)
        struct.pack_into("<QQQQQQII", h, mws + 56 * i, addr, size, foff, 0, 0, flags, prot, prot)
    return h


def macho(cputype, subtype, cmds):
    body = b"".join(cmds)
    return struct.pack("<IIIIIIII", 0xFEEDFACF, cputype, subtype, 6, len(cmds), len(body), 0, 0) + body


def segment(name, vmaddr, vmsize, fileoff, prot, sections=()):
    secs = b"".join(
        struct.pack("<16s16sQQIIIIIIII", s, name, addr, size, 0, 2, 0, 0, flags, 0, 0, 0)
        for s, addr, size, flags in sections
    )
    return struct.pack("<II16sQQQQIIII", 0x19, 72 + len(secs), name, vmaddr, vmsize,
                       fileoff, vmsize, prot, prot, len(sections), 0) + secs


def uuid_cmd(u):
    return struct.pack("<II", 0x1B, 24) + u


S_PURE = 0x80000000
SUB01, SUB02, SUB03 = BASE + 0x10000, BASE + 0x20000, BASE + 0x30000
LINKEDIT_VM = SUB03 + PAGE
IMG_A, IMG_DISPATCH, IMG_DYLD = SUB01 + PAGE, SUB01 + 2 * PAGE, SUB01 + 3 * PAGE

TEXT_A = [PACIBSP, PACIA_X0_X1, RETAB, BRAA_X16_X17, BLRAA_X8_X9,
          RETAB, PACIA_X0_X1,  # covered by LC_DATA_IN_CODE
          LDAPUR_W0_X1, RET]
TEXT_A_AFTER = [PACIBSP, NOP, RET, BR_X16, BLR_X8, RETAB, PACIA_X0_X1, LDAPUR_W0_X1, RET]
DICE_A = (0x1000 + 5 * 4, 8)
CONST_A = [RETAB, BRAA_X16_X17, PACIA_X0_X1]  # data section inside the executable segment

STUBS = [ADRP_X17_0, ADD_X17_X17_0x10, LDR_X16_X17, BRAA_X16_X17,
         ADRP_X17_1, ADD_X17_X17_0x18, LDR_X16_X17, BRAA_X16_X17,
         ADRP_X17_0, ADD_X17_X17_0x10, LDR_X16_X17_8, BRAA_X16_X17]  # last: not the exact pattern
STUBS_AFTER = STUBS[:3] + [BR_X16] + STUBS[4:7] + [BR_X16] + STUBS[8:]


def image(addr, text, const=(), dice=None, uuid=None):
    """One page: header at 0, __text at +0x1000, __const at +0x2000."""
    sects = [(b"__text", addr + 0x1000, 4 * len(text), S_PURE)]
    if const:
        sects.append((b"__const", addr + 0x2000, 4 * len(const), 0))
    cmds = [segment(b"__TEXT", addr, PAGE, 0, 5, sects),
            segment(b"__LINKEDIT", LINKEDIT_VM, PAGE, PAGE, 1)]
    cmds.append(struct.pack("<IIII", 0x29, 16, PAGE, 8 if dice else 0))
    if uuid:
        cmds.append(uuid_cmd(uuid))
    page = bytearray(PAGE)
    mh = macho(0x0100000C, 0x80000002, cmds)
    page[:len(mh)] = mh
    page[0x1000:0x1000 + 4 * len(text)] = words(*text)
    page[0x2000:0x2000 + 4 * len(const)] = words(*const)
    return page


SUBCACHES = [(b"\x01" * 16, SUB01 - BASE, ".01"), (STUB_UUID, SUB02 - BASE, ".02"),
             (b"\x03" * 16, SUB03 - BASE, ".03.dyldlinkedit")]


def build(d, dispatch_path=b"/usr/lib/system/libdispatch.dylib"):
    os.makedirs(d)
    paths = [b"/usr/lib/libA.dylib", dispatch_path, b"/usr/lib/dyld"]
    addrs = [IMG_A, IMG_DISPATCH, IMG_DYLD]
    main = cache_header(b"\x00" * 16, [(BASE, PAGE, 0, 5, 0)], dyld_mh=IMG_DYLD,
                        subcaches=(0x1000, len(SUBCACHES)), images=(0x800, len(paths)))
    poff = 0x2000
    for i, (p, a) in enumerate(zip(paths, addrs)):
        struct.pack_into("<QQQII", main, 0x800 + 32 * i, a, 0, 0, poff, 0)
        main[poff:poff + len(p)] = p
        poff += len(p) + 1
    for i, (u, off, suffix) in enumerate(SUBCACHES):
        struct.pack_into("<16sQ32s", main, 0x1000 + 56 * i, u, off, suffix.encode())

    sub01 = cache_header(SUBCACHES[0][0], [(SUB01, 4 * PAGE, 0, 5, 0)])
    sub01 += image(IMG_A, TEXT_A, CONST_A, dice=True)
    sub01 += image(IMG_DISPATCH, [RETAB])
    sub01 += image(IMG_DYLD, [RETAB], uuid=DYLD_UUID)

    sub02 = cache_header(STUB_UUID, [(SUB02, 2 * PAGE, 0, 5, TEXT_STUBS)]) + bytearray(PAGE)
    sub02[PAGE:PAGE + 4 * len(STUBS)] = words(*STUBS)

    sub03 = cache_header(SUBCACHES[2][0], [(SUB03, PAGE, 0, 5, 0), (LINKEDIT_VM, PAGE, PAGE, 1, 0)])
    sub03 += bytearray(PAGE)
    struct.pack_into("<IHH", sub03, PAGE, DICE_A[0], DICE_A[1], 1)

    # Same shape as a stub subcache but not listed in the main header: must be ignored.
    decoy = cache_header(b"\x09" * 16, [(BASE + 0x40000, 2 * PAGE, 0, 5, TEXT_STUBS)]) + bytearray(PAGE)
    decoy[PAGE:PAGE + 4 * len(STUBS)] = words(*STUBS)

    for name, data in [(MAIN, main), (MAIN + ".01", sub01), (MAIN + ".02", sub02),
                       (MAIN + ".03.dyldlinkedit", sub03), (MAIN + ".99", decoy)]:
        with open(os.path.join(d, name), "wb") as f:
            f.write(data)


def build_root(d, arm64e_uuid):
    """Universal /usr/lib/dyld whose arm64e slice comes after x86_64 and plain arm64."""
    slices = [(0x01000007, 3, b"\xee" * 16), (0x0100000C, 0, b"\xdd" * 16),
              (0x0100000C, 0x80000002, arm64e_uuid)]
    fat = bytearray(0x1000 * (len(slices) + 1))
    struct.pack_into(">II", fat, 0, 0xCAFEBABE, len(slices))
    for i, (cpu, sub, u) in enumerate(slices):
        m = macho(cpu, sub, [uuid_cmd(u)])
        off = 0x1000 * (i + 1)
        struct.pack_into(">IIIII", fat, 8 + 20 * i, cpu, sub, off, len(m), 12)
        fat[off:off + len(m)] = m
    os.makedirs(os.path.join(d, "usr/lib"))
    with open(os.path.join(d, "usr/lib/dyld"), "wb") as f:
        f.write(fat)


def snapshot(d):
    out = {}
    for n in sorted(os.listdir(d)):
        with open(os.path.join(d, n), "rb") as f:
            out[n] = f.read()
    return out


def run(*args):
    p = subprocess.run([TOOL, *args], capture_output=True, text=True)
    stats = {}
    if p.stdout.startswith("code="):
        stats = {k: int(v) for k, v in (kv.split("=") for kv in p.stdout.split())}
    return p.returncode, stats, p.stderr


def check(cond, what):
    if not cond:
        sys.exit("FAIL: " + what)
    print("ok:", what)


def patched(snap, name, file_off, new_words):
    b = bytearray(snap[name])
    b[file_off:file_off + 4 * len(new_words)] = words(*new_words)
    return bytes(b)


cache = os.path.join(WORK, "cache")
build(cache)
orig = snapshot(cache)

rc, _, _ = run("--verify", cache, MAIN)
check(rc == 1, "--verify fails before rewrite")

rc, st, err = run(cache, MAIN)
check(rc == 0, "rewrite exits 0")
check(st == {"code": 6, "stub": 2, "dice_skipped": 2, "unrewritable": 1,
             "unmatched_stub": 1, "bad_images": 0}, "rewrite stats %s" % st)

expected = dict(orig)
expected[MAIN + ".01"] = patched(orig, MAIN + ".01", PAGE + 0x1000, TEXT_A_AFTER)
expected[MAIN + ".01"] = patched(expected, MAIN + ".01", 2 * PAGE + 0x1000, [RET])
expected[MAIN + ".01"] = patched(expected, MAIN + ".01", 3 * PAGE + 0x1000, [RET])
expected[MAIN + ".02"] = patched(orig, MAIN + ".02", PAGE, STUBS_AFTER)
after = snapshot(cache)
for name in sorted(expected):
    check(after[name] == expected[name], "%s matches expected bytes" % name)

rc, st, _ = run(cache, MAIN)
check(rc == 0 and st["code"] == 0 and st["stub"] == 0, "second run rewrites nothing")
check(snapshot(cache) == after, "second run leaves files byte-identical")

rc, st, err = run("--verify", cache, MAIN)
check(rc == 0, "--verify passes after rewrite (stderr: %s)" % err.strip())

rc, st, _ = run("--dry-run", os.path.join(WORK, "cache"), MAIN)
check(rc == 0 and snapshot(cache) == after, "--dry-run writes nothing")

bad = os.path.join(WORK, "bad")
build(bad)
with open(os.path.join(bad, MAIN + ".01"), "r+b") as f:
    f.seek(PAGE)
    f.write(b"\0\0\0\0")  # libA mach_header magic
bad_before = snapshot(bad)
rc, st, _ = run(bad, MAIN)
check(rc == 1 and st["bad_images"] == 1, "bad image is counted and fails the run")
check(snapshot(bad) == bad_before, "nothing is written when an image is bad")

root = os.path.join(WORK, "root")
build_root(root, DYLD_UUID)
rc, _, err = run("--check-consistency", cache, MAIN, root)
check(rc == 0, "consistency passes (stderr: %s)" % err.strip())

no_dispatch = os.path.join(WORK, "no-dispatch")
build(no_dispatch, dispatch_path=b"/usr/lib/system/libdispatcX.dylib")
rc, _, err = run("--check-consistency", no_dispatch, MAIN, root)
check(rc != 0 and err, "consistency fails without libdispatch in the image table")

other_root = os.path.join(WORK, "other-root")
build_root(other_root, b"\x42" * 16)
rc, _, err = run("--check-consistency", cache, MAIN, other_root)
check(rc != 0 and err, "consistency fails on dyld UUID mismatch")
