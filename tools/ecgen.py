#!/usr/bin/env python3
"""ecgen.py K15 OUT [REGS]: the curve part of the image's read-only data, for GNU as.

  OUT/ec.inc    the curve machine's programs and its registers' numbers
  OUT/regs.inc  what `ecinit` reads: curve constants and the PRIVATE KEY (a secret, as
                OUT/k15/ is: build*/ and cert*/ are not in git)

The formulas are k15's (K15/tools/ec.py, which also has the bounds and a model of the
arithmetic); the constants and the key come from K15/tools/gen.py, run into OUT/k15/ (it
makes a test certificate and key in $CERT, default cert/, on first use). Where a build has
run it already, REGS is the regs.inc it wrote (NASM's syntax), and it is not run again.

What is this port's own (src/curves.s reads it):
  - a program is run where it is, 2 bytes an operation: a << 4 | b, then op << 4 | dst;
    op = the rows of the product (4; 1 where a has one limb; 3 for a square) | 8 to
    subtract or to square; 0 = add. A zero byte ends a program.
  - the registers' order (REGS below), so that what is copied or swapped as one lies together
  - the ladder's step is a program like any other; the inversion mod 2^255 - 19 is three
    programs (5 bits of the exponent at a time); the programs of `stock`, `binv` and
    `ecinit` that are not in ec.py
  - where a program lies: some are found from another's address (see LAYOUT)
  - the two base points are written with a Z that is not 1 (see the end)
"""
import os
import re
import subprocess
import sys

k15, out = sys.argv[1:3]
sys.dont_write_bytecode = True                      # (nothing is written into K15)
sys.path.insert(0, os.path.join(k15, "tools"))
import ec  # noqa: E402

# E0-E2: where a table entry lands (the base of the registers). X Y | Z T: the two halves
# `xdh` swaps, 64 bytes each, at a multiple of 64; X Y Z T is also what `stock` keeps of a
# nonce (T = k). T0-T3: a table entry as boot makes it; T1-T3: what `sign` takes of a
# nonce. D C X Y Z: read as one from regs.inc.
REGS = "E0 E1 E2 ZERO D C X Y Z T T0 T1 T2 T3 ONE A24".split()
REG = {n: i for i, n in enumerate(REGS)}
ADD, SUB, MUL, MUL1, SQR = 0, 8, 4, 1, 11


def op2(dst, a, op, b):
    if op == MUL and a == b:
        op = SQR
    assert a << 4 | b, "a zero byte ends a program"
    assert op != SQR or a == b
    return bytes([a << 4 | b, op << 4 | dst])


def asm(text):
    """'DST = A op B' lines -> the operations' bytes (no zero byte behind them). A register
    is a name, or rN: number N from wherever the base is (`binv`, `stock`)."""
    def reg(s):
        return int(s[1:]) if re.fullmatch(r"r\d+", s) else REG[s]
    o = b""
    for line in text.strip().splitlines():
        dst, _, a, op, b = line.split("#")[0].split()
        o += op2(reg(dst), reg(a), {"+": ADD, "-": SUB, "*": MUL, "1*": MUL1}[op], reg(b))
    return o


def port(prog):
    """A program of ec.py, in this port's encoding (no zero byte behind it)."""
    o = b""
    for i in range(0, len(prog) - 1, 2):
        b, a, dst, op = prog[i] & 15, prog[i] >> 4, prog[i + 1] & 15, prog[i + 1] >> 4
        a, b, dst = (REG[ec.REGS[r]] for r in (a, b, dst))
        o += op2(dst, a, {ec.ADD: ADD, ec.SUB: SUB, ec.MUL: MUL, ec.MUL1: MUL1, ec.SQR: MUL}[op], b)
    return o


P = ec.PROGRAMS
# The inversion mod 2^255 - 19, T1 = T0^(p - 2): p - 2 is 250 ones and then 01011, which is
# 11 + 31 (32 + 32^2 + ... + 32^50). IPRE makes T1 = x^11 and T3 = x^31 of T0 = x; then, 50
# times, ISTEP is T3 = T3^32 and ISMUL T1 = T1 T3 (254 squarings and 53 multiplications;
# T0-T3 only). The other fields go bit by bit: ISQ, and IMUL for a bit that is set.
IPRE = """
    T1 = T0 * T0            # 2
    T2 = T1 * T1            # 4
    T2 = T2 * T2            # 8
    T2 = T2 * T0            # 9
    T1 = T2 * T1            # 11
    T3 = T1 * T1            # 22
    T3 = T3 * T2            # 31
"""
ISTEP = "T3 = T3 * T3\n" * 5
ISMUL = "T1 = T1 * T3"


def exponent():
    """What IPRE and 50 times ISTEP, ISMUL make of T0 = x: x to the power of this."""
    e = {REG["T0"]: 1}
    for prog in [IPRE] + [ISTEP, ISMUL] * 50:
        code = asm(prog)
        for i in range(0, len(code), 2):
            a, b, dst, op = code[i] >> 4, code[i] & 15, code[i + 1] & 15, code[i + 1] >> 4
            assert all(REG["T0"] <= r <= REG["T3"] for r in (a, b, dst)) and op in (MUL, SQR)
            e[dst] = e[a] + e[b]
    return e[REG["T1"]]


assert exponent() == ec.P25519 - 2

# name, bytes, ended by a zero byte? (if not, the next one is run on from it), in the image's
# order. src/curves.s finds some where `vm` left off (BEHIND, below) and two by a distance.
LAYOUT = [
    ("ISTEP", asm(ISTEP), 1),
    ("ISMUL", asm(ISMUL), 1),
    ("TOPRE", port(P["TOPRE"]), 1),                 # boot: a point of edwards25519 as a table entry
    ("MADDED", port(P["MADDED"]), 1),
    ("KEYINIT", port(P["KEYED"]) + port(P["INIT25519"]), 1),  # our share as a fraction; the ladder's start
    # `sign`: T1 = X of k G, T2 = 1 / Z, T3 = R^2 / k (`stock`). X = r = x(k G), canonical and
    # raw (ec.py's FIN256); then Y = s (its SIGN; E0 = the hash, D = d R).
    ("FIN", asm("T0 = T2 * T2\nT0 = T1 * T0\nX = ONE 1* T0"), 1),
    ("SIGN", asm("T0 = X * D\nT0 = T0 + E0\nT0 = T0 * T3\nY = ONE 1* T0"), 1),
    # the registers' base is elsewhere for these two and BBW (src/curves.s says where):
    ("FILLK", asm("r7 = r0 - r10"), 1),             # `stock`, from T: KD = k - KOFFV (mod n)
    ("BFW", asm("r4 = r0 * r1"), 1),                # `binv`: the product so far
    ("MADD256", port(P["MADD256"]), 1),             # 64 bytes behind MADDED (`comb`)
    ("ISQ", asm("T0 = T0 * T0"), 1),
    ("IMUL", asm("T1 = T1 * T0"), 1),
    # boot: a point of P-256 as a table entry: x, y and a 1 (T1 = 1 / Z; ec.py's TOAFF takes
    # the 1 from a register, this one makes it: Z / Z)
    ("TOAFF", asm("T0 = T1 * T1\nT3 = T0 * T1\nT2 = Z * T1\nT0 = X * T0\nT1 = Y * T3"), 1),
    ("PFIRST", asm("E0 = T0 + ZERO\nE1 = T1 + ZERO"), 0),  # boot: a row's point, to be added 14 times, and twice it
    ("DBL256", port(P["DBL256"]), 1),
    ("EROW", asm("E0 = T0 + ZERO\nE1 = T1 + ZERO\nE2 = T2 + ZERO"), 0),  # boot: a row's point, to be added 16 times
    ("INITED", port(P["INITED"]), 1),
    ("IPRE", asm(IPRE), 1),
    ("STEP25519", port(ec.STEP25519), 1),
    ("XPRE", port(P["XPRE"]), 1),
    ("XPOST", port(P["XPOST"]), 1),
    ("ZT", asm("T0 = Z + ZERO\nT1 = Z + ZERO"), 1),  # boot: what `inv` is to invert
    ("BBW", asm("r0 = r5 * r0\nr1 = r5 * r1"), 1),  # `binv`: a number's inverse, and that of the product before it
]
BEHIND = [("ISTEP", "ISMUL"), ("ISMUL", "TOPRE"), ("TOPRE", "MADDED"), ("MADDED", "KEYINIT"), ("FIN", "SIGN"),
          ("ISQ", "IMUL"), ("IMUL", "TOAFF"), ("TOAFF", "PFIRST"), ("STEP25519", "XPRE")]
at, lines, image = {}, [], b""
for name, code, end in LAYOUT:
    assert all(code[::2])
    at[name] = len(image)
    code += bytes(end)
    image += code
    lines.append("X_%s: .byte %s" % (name, ",".join(map(str, code))))
order = [name for name, _, _ in LAYOUT]
assert all(order.index(b) == order.index(a) + 1 for a, b in BEHIND) and at["MADD256"] - at["MADDED"] == 64, at

# The constants and the key: k15's gen.py makes them (and the certificate, if there is none).
if len(sys.argv) > 3:
    made = sys.argv[3]
else:
    made = out + "/k15/regs.inc"
    os.makedirs(out + "/k15", exist_ok=True)
    env = dict(os.environ, CERT=os.environ.get("CERT") or "cert")
    subprocess.run([sys.executable, "-B", os.path.join(k15, "tools", "gen.py"), out + "/k15"], check=True, env=env)
db = dict(re.findall(r"^(\w+): db ([\d,]+)$", open(made).read(), re.M))
db = {n: bytes(map(int, v.split(","))) for n, v in db.items()}
assert [len(db[n]) for n in ("REGC", "NLOW", "EDC")] == [64, 24, 128]
num = lambda b: int.from_bytes(b, "little")
le = lambda v: v.to_bytes(32, "little")
assert db["NLOW"][16] & 3 == 3                      # (-1/n: `fmont` tells it from p's, which is 1, by bit 1)
# In the order `ecinit` reads them. NLOW: what it can't compute of n (its low half, -1/n mod
# 2^64). EDC: our key d, times R mod n, 2 d of edwards25519 and its base point (registers D,
# C, X, Y). REGC: G of P-256, times R (X, Y).
# Either point is copied with the 32 bytes that lie behind it as its Z, whatever they are:
# so it is written as the fractions it is with that Z. Behind G that is the programs' first
# bytes (ec.inc follows regs.inc), behind the base point of edwards25519 the X of G.
z = num(image[:32])                                 # (in Montgomery's form, as all of P-256 is: z / R)
assert z % ec.P256
z = z * pow(ec.R, -1, ec.P256)
gx, gy = (num(db["REGC"][i:i + 32]) for i in (0, 32))
db["REGC"] = le(gx * z ** 2 % ec.P256) + le(gy * z ** 3 % ec.P256)
z = num(db["REGC"][:32])
assert z % ec.P25519
bx, by = (num(db["EDC"][i:i + 32]) for i in (0, 32))
db["EDC"] = db["EDC"][64:] + le(bx * z % ec.P25519) + le(by * z % ec.P25519)

# regs.inc first: ec.inc is what make looks at, and is there only when both are.
os.makedirs(out, exist_ok=True)
fd = os.open(out + "/regs.inc", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
os.fchmod(fd, 0o600)
with os.fdopen(fd, "w") as f:
    f.write("// generated by tools/ecgen.py (k15's tools/gen.py): SECRET (holds the private key)\n")
    for n in ("NLOW", "EDC", "REGC"):
        f.write("%s: .byte %s\n" % (n, ",".join(map(str, db[n]))))
with open(out + "/ec.inc", "w") as f:
    f.write("// generated by tools/ecgen.py from k15's tools/ec.py: the curve machine's programs (%d bytes)\n" % len(image))
    f.write("".join(".equ V_%s, %d\n" % (n, 32 * i) for i, n in enumerate(REGS)))
    f.write(".if (R_X - REGS - V_X) | (R_Y - REGS - V_Y) | (KD - REGS - V_T - 7 * 32) | (KOFFV - REGS - V_T - 10 * 32)"
            " | (((REGS + V_X) & 127) - 64)\n  .error \"os.s and tools/ecgen.py differ\"\n.endif\n")
    f.write("\n".join(lines) + "\n")
    f.write(".if X_%s - REGC - 64\n  .error \"ec.inc is to lie behind regs.inc\"\n.endif\n" % order[0])
