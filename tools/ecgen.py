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
    op = 4 for a product (| 1 where a has one limb), else 0 to add and 8
    to subtract; | 2 on the last operation of a program.
  - the registers' order (REGS below), so that what is copied or swapped as one lies together
  - the ladder's step is a program like any other; the inversion mod 2^255 - 19 is three
    programs (5 bits of the exponent at a time); the programs of `stock` and `ecinit` that
    are not in ec.py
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
# nonce (T = k). T1-T3: a table entry as boot makes it (then 32 bytes that do not count),
# and what `sign` takes of a nonce. D X Y Z: read as one from regs.inc. C: 2 d of edwards25519 (made at boot: CPOST,
# for boot alone), then the hash `sign` signs or the client's u (`xdh`).
REGS = "E0 E1 E2 ZERO C D X Y Z T T0 T1 T2 T3 ONE A24".split()
REG = {n: i for i, n in enumerate(REGS)}
ADD, SUB, MUL, MUL1, END = 0, 8, 4, 5, 2


def op2(dst, a, op, b):
    return bytes([a << 4 | b, op << 4 | dst])


def asm(text):
    """'DST = A op B' lines -> the operations' bytes (the last one not marked END). A register
    is a name, or rN: number N from wherever the base is (`stock`)."""
    def reg(s):
        return int(s[1:]) if re.fullmatch(r"r\d+", s) else REG[s]
    o = b""
    for line in text.strip().splitlines():
        dst, _, a, op, b = line.split("#")[0].split()
        o += op2(reg(dst), reg(a), {"+": ADD, "-": SUB, "*": MUL, "1*": MUL1}[op], reg(b))
    return o


def port(prog):
    """A program of ec.py, in this port's encoding (the last operation not marked END)."""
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


# The ladder's step (RFC 7748, 5): ec.py's STEP25519, with z2 = E (BB + 121666 E), which is
# E (AA + 121665 E): A24 = 121666, which is also what `ecinit` inverts for C.
STEP = """
    T0 = X + Y              # A (x2 z2 = X Y, x3 z3 = Z T)
    T1 = X - Y              # B
    T2 = Z + T              # C
    T3 = Z - T              # D
    T3 = T3 * T0            # DA
    T2 = T2 * T1            # CB
    T0 = T0 * T0            # AA
    T1 = T1 * T1            # BB
    Z = T3 + T2
    T = T3 - T2
    X = T0 * T1             # x2 = AA BB
    T2 = T0 - T1            # E
    Z = Z * Z               # x3 = (DA + CB)^2
    T = T * T
    Y = A24 1* T2
    Y = Y + T1
    T = T * C               # z3 = u (DA - CB)^2
    Y = Y * T2              # z2
"""
# our share as a fraction (ec.py's KEYED: E1 / E2), and the ladder's start: ec.py's INIT25519,
# (1 : 0) and (u : 1), as the fractions (X : 0) and (u T : T) (with u in C). X and T of our
# share are not 0: it is no point of order 1, 2 or 4 (its order is the prime of the group).
KEYINIT = """
    E1 = Z + Y
    E2 = Z - Y
    Y = ZERO + ZERO
    Z = C * T
"""
# boot: a point of edwards25519 as a table entry, (y + x, y - x, 2 d x y) of x = X / Z, y = Y / Z
# (T1 = 1 / Z; ec.py's TOPRE, which makes it in T0-T2)
TOPRE = """
    T0 = X * T1
    T1 = Y * T1
    T3 = T0 * T1
    T3 = T3 * C
    T2 = T1 - T0
    T1 = T1 + T0
"""
# boot: twice the point of P-256 in E0, E1 (x, y, as TOAFF leaves them: T3 = 1, all times R),
# as X Y Z (ec.py's DBL256 with Z = 1: a = -3, so alpha = 3 (x^2 - 1); Z3 = 2 y, whose
# square is 4 gamma, and 8 gamma^2 = 4 gamma (y Z3))
DBL1 = """
    Z = E1 + E1             # Z3
    T0 = E0 * E0
    T0 = T0 - T3
    T1 = Z * Z              # 4 gamma = 4 y^2
    T3 = E0 * T1            # 4 beta = 4 x gamma
    X = T0 + T0
    T0 = X + T0             # alpha
    X = T0 * T0
    X = X - T3
    X = X - T3              # X3 = alpha^2 - 8 beta
    T3 = T3 - X
    T3 = T3 * T0
    T2 = E1 * Z
    T1 = T1 * T2            # 8 gamma^2
    Y = T3 - T1             # Y3 = alpha (4 beta - X3) - 8 gamma^2
"""


def exponent():
    """What IPRE and 50 times ISTEP, ISMUL make of T0 = x: x to the power of this."""
    e = {REG["T0"]: 1}
    for prog in [IPRE] + [ISTEP, ISMUL] * 50:
        code = asm(prog)
        for i in range(0, len(code), 2):
            a, b, dst, op = code[i] >> 4, code[i] & 15, code[i + 1] & 15, code[i + 1] >> 4
            assert all(REG["T0"] <= r <= REG["T3"] for r in (a, b, dst)) and op == MUL
            e[dst] = e[a] + e[b]
    return e[REG["T1"]]


assert exponent() == ec.P25519 - 2

# name, bytes, ended (its last operation marked END)? (if not, the next one is run on from
# it), in the image's order. src/curves.s finds some where `vm` left off (BEHIND, below) and
# two by a distance.
LAYOUT = [
    ("ISTEP", asm(ISTEP), 1),
    ("ISMUL", asm(ISMUL), 1),
    ("TOPRE", asm(TOPRE), 1),
    ("MADDED", port(P["MADDED"]), 1),
    ("KEYINIT", asm(KEYINIT), 1),
    # `sign`: T1 = X of k G, T2 = 1 / Z, T3 = R^2 / k (`stock`). X = r = x(k G), canonical and
    # raw (ec.py's FIN256); then Y = s (its SIGN; C = the hash, D = d R).
    ("FIN", asm("T0 = T2 * T2\nT0 = T1 * T0\nX = ONE 1* T0"), 1),
    ("SIGN", asm("T0 = X * D\nT0 = T0 + C\nT0 = T0 * T3\nY = ONE 1* T0"), 1),
    ("ZT", asm("T0 = Z + ZERO\nT1 = Z + ZERO"), 1),  # boot: what `inv` is to invert
    # the registers' base is elsewhere for these two and BFW (src/curves.s says where):
    ("BBW", asm("r0 = r5 * r0\nr1 = r5 * r1"), 1),  # `stock`'s divisions: a number's inverse, and that of the product before it
    ("FILLK", asm("r7 = r0 - r10"), 1),             # `stock`, from T: KD = k - KOFFV (mod n)
    ("MADD256", port(P["MADD256"]), 1),             # (`stock`'s `comb`, behind FILLK)
    ("ISQ", asm("T0 = T0 * T0"), 1),
    ("IMUL", asm("T1 = T1 * T0"), 1),
    # boot: a point of P-256 as a table entry: x, y and a 1 (T1 = 1 / Z; ec.py's TOAFF takes
    # the 1 from a register, this one makes it: Z / Z)
    ("TOAFF", asm("T0 = T1 * T1\nT2 = T0 * T1\nT3 = Z * T1\nT1 = X * T0\nT2 = Y * T2"), 1),
    ("PFIRST", asm("E0 = T1 + ZERO\nE1 = T2 + ZERO"), 0),  # boot: a row's point, to be added 14 times, and twice it
    ("DBL1", asm(DBL1), 1),
    ("EROW", asm("E0 = T1 + ZERO\nE1 = T2 + ZERO\nE2 = T3 + ZERO"), 0),  # boot: a row's point, to be added 16 times
    ("INITED", port(P["INITED"]), 1),
    ("IPRE", asm(IPRE), 1),
    ("STEP25519", asm(STEP), 1),
    ("XPRE", port(P["XPRE"]), 1),
    ("XPOST", port(P["XPOST"]), 1),
    ("BFW", asm("r4 = r0 * r1"), 1),                # `stock`'s divisions: the product so far
    # boot: C = 2 d, of T1 = 1 / 121666 (A24): d = -121665 / 121666 = T1 - 1
    ("CPOST", asm("C = T1 - ONE\nC = C + C"), 1),
]
BEHIND = [("ISTEP", "ISMUL"), ("ISMUL", "TOPRE"), ("TOPRE", "MADDED"), ("MADDED", "KEYINIT"), ("FIN", "SIGN"),
          ("FILLK", "MADD256"), ("ISQ", "IMUL"), ("IMUL", "TOAFF"), ("TOAFF", "PFIRST"), ("STEP25519", "XPRE")]
at, lines, image = {}, [], b""
for name, code, end in LAYOUT:
    at[name] = len(image)
    code = code[:-1] + bytes([code[-1] | (END << 4 if end else 0)])
    image += code
    lines.append("X_%s: .byte %s" % (name, ",".join(map(str, code))))
order = [name for name, _, _ in LAYOUT]
assert all(order.index(b) == order.index(a) + 1 for a, b in BEHIND), at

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
# In the order `ecinit` reads them. NLOW: what it can't compute of n (its low half, -1/n mod
# 2^64). EDC: our key d, times R mod n, and the base point of edwards25519 (registers D, X,
# Y). REGC: G of P-256, times R (X, Y).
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
db["EDC"] = db["EDC"][64:96] + le(bx * z % ec.P25519) + le(by * z % ec.P25519)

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
