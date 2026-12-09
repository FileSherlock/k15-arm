"""tcpt.py: `tcp` (src/tcp.s) against a model of what k15's src/tcp.asm does, frame by frame
(test_tcp in unit.py). The routines `tcp` calls are not run: test/drv.s's `tmock` stands in
for each, notes the call and gives what a script says; of the registers, it leaves alone
what the routine's header says it keeps (KEEP), and changes all else. The model (class Model: tcp.asm
followed label by label, with x86's registers) makes that script as it goes, with results
picked at random, and says which calls there must be, with what, and what memory must hold
afterwards."""
import random, struct

M32 = 0xffffffff
MOCK = ["csum", "clock", "find", "hold", "ackno", "tnote", "tcp_seg", "ckx", "sm", "oohold", "ooent", "record",
        "hsnew", "hsbuf", "handshake", "respond", "tcp_send", "geom", "sendseg", "sendrun", "tarm"]
def _keep(*regs, flags=0): return sum(1 << r for r in regs) | flags << 16
X19 = 1 << 17                            # (in KEEP: the routine changes x19 too; test/drv.s)
KEEP = dict(                             # which of x0-x15 each keeps, and (bit 16) the flags: as their headers say
    csum=_keep(1, 2, *range(7, 16)), clock=_keep(0, 1, 2, *range(5, 16), flags=1), find=_keep(0, 1, 2, 3),
    hold=_keep(0, 1, 2, 3, 5, 8, *range(10, 16)), ackno=_keep(*range(1, 16), flags=1), tnote=_keep(3, *range(8, 16)),
    ckx=_keep(0, 1, 2, 3, *range(5, 16)), sm=_keep(*range(16)), oohold=_keep(0, 4, *range(6, 14)),
    ooent=_keep(0, 1, 2, *range(4, 16)), record=_keep(3), hsnew=_keep(0, 1, 2, 3, 4, *range(10, 16)),
    hsbuf=_keep(*range(16)), respond=_keep(*range(1, 15)), geom=_keep(*range(8), 12), tarm=_keep(3, *range(8, 16)),
    tcp_seg=X19, tcp_send=X19, sendseg=X19, sendrun=X19)   # (seg.s, send.s: they change x19 too)
ZF, CF = 1 << 30, 1 << 29                # the flags as ARM has them: eq, cs
ARENA = 0x45000000                       # the test's own memory in the guest:
SLA, HSA, OOA, TMA, TXA = ARENA, ARENA + 0x1000, ARENA + 0x3000, ARENA + 0x4000, ARENA + 0x5000
LOGA, GATH = ARENA + 0x10000, ARENA + 0x40000
NAMES = """P_ADV P_IP P_PORTS P_SEQ P_ACK P_FL P_WIN P_MORE P_EV E_ACK E_RTO E_DUP E_SENT RXLEN NOW TMT TMMASK
TNOW TXM TXEND TXLIM SEGP HKO MAC HINT PSLOT OURIP P80_LEN CHMAX OB OBMAX FR_OFF HS_FLEN HS_CH HS_FL OO_TAG
OO_SEQ OO_LEN OO_FIN OO_DATA C_IP C_PORT C_FLG C_AGE C_NXT C_SND C_ACK C_ST C_SR C_RS C_HS C_LEN C_FL2 C_CW
C_KIV C_T0 C_RTO F_CLOSED F_DEFER F_SYN F_DUP F_DUP3 F_FIN F_ARMED F_CA TSLOT CLAIMQ""".split()

class Env:
    """Equates and addresses of the build under test (U: unit.py's module)."""
    def __init__(e, U):
        e.U = U
        for n in NAMES:                  # (an image without an address of its own: test/drv.s
            setattr(e, n, 0x0f02000a if n == "OURIP" and n not in U.SYM else U.sym(n))   # gives it MYIP)
        e.BSS, e.FRA, e.OBA, e.SYNOPT = U.BSS, U.BSS + e.FR_OFF, U.BSS + e.OB, U.ro("SYNOPT")
        e.DHCP = "dhcp" in U.SYM         # (and then UDP goes to `dhcp`, which is the image's own here)
        e.TSO = U.sym("TSO") if "TSO" in U.SYM else None   # (an image for a card that cuts frames: where it says so)
        e.V6 = "tcp6" in U.SYM           # (and then it says so of IPv4 and IPv6 apart: os.s)
        e.TMKA = U.IN + 0xff000

def be16(b, o): return b[o] << 8 | b[o + 1]
def sgn(x): return x & 0x80000000

class Ret(Exception): pass

class Model:
    """One frame through tcp.asm. Memory: fr (the frame, at FRA), sc (the BSS's scalars),
    slot (at SLA), hs (a handshake buffer, at HSA), oo (a place for an early segment, at
    OOA), ob (OB), tmt (TMT's table, at TMA), tx (the card's frame, at TXA)."""
    def __init__(s, e, mem, plan):
        s.e, s.plan = e, plan
        s.fr, s.sc, s.slot, s.hs, s.oo, s.ob, s.tmt, s.tx = (bytearray(mem[k]) for k in
                                                              ("fr", "sc", "slot", "hs", "oo", "ob", "tmt", "tx"))
        s.areas = [(e.FRA, s.fr), (e.BSS, s.sc), (SLA, s.slot), (HSA, s.hs), (OOA, s.oo), (e.OBA, s.ob),
                   (TMA, s.tmt), (TXA, s.tx)]
        s.log, s.script, s.txgo, s.steps = [], [], None, 0
    # memory by address
    def at(s, a, n=1):
        for base, b in s.areas:
            if base <= a and a + n <= base + len(b): return b, a - base
        raise Ret("the model reads or writes at %x" % a)
    def rd(s, a, n=1):
        b, o = s.at(a, n)
        return int.from_bytes(b[o:o + n], "little")
    def wr(s, a, n, v):
        b, o = s.at(a, n)
        b[o:o + n] = (v & (1 << 8 * n) - 1).to_bytes(n, "little")
    def F(s, o, n=1): return int.from_bytes(s.fr[o:o + n], "little")
    def Fw(s, o, n, v): s.fr[o:o + n] = (v & (1 << 8 * n) - 1).to_bytes(n, "little")
    def Cg(s, o, n=1): return int.from_bytes(s.slot[o:o + n], "little")
    def Cw(s, o, n, v): s.slot[o:o + n] = (v & (1 << 8 * n) - 1).to_bytes(n, "little")
    def V(s, o, n=4): return int.from_bytes(s.sc[o:o + n], "little")
    def Vw(s, o, n, v): s.sc[o:o + n] = (v & (1 << 8 * n) - 1).to_bytes(n, "little")
    def copy(s, to, frm, n):
        for i in range(n): s.wr(to + i, 1, s.rd(frm + i))
    # a call of another module's routine: noted, and answered by the script's next record
    def call(s, name, want, mask=0, x0=0, x3=0, x4=0, x19=0, x24=0, fl=0, pokes=()):
        s.steps += 1
        if s.steps > 150: raise Ret("the model calls without end")
        s.log.append((name, want))
        pokes = list(pokes) + [(0, 0, 0)] * (2 - len(pokes))
        for a, v, n in pokes:
            if n: s.wr(a, n, v)
        s.script.append(struct.pack("<13Q", mask, x0 & M32, x3, x4 & M32, x19, x24, fl,
                                    *[q for a, v, n in pokes for q in (a, v, n)]))
    def pokes(s, name):
        """What a routine writes this time, as the plan's function says: (address, value, bytes), two at most."""
        f = s.plan.get(name + "_pokes")
        return f(s) if f else ()
    def pick(s, name, default):
        """What a routine gives this time: the plan's word, or a choice of the test's."""
        v = s.plan.get(name, default)
        return v() if callable(v) else v
    # --- the routines, as tcp.asm calls them (x86's registers in, ARM's in `want`) ---
    def c_find(s):
        cf, bp = s.pick("find", (0, SLA))
        s.call("find", {}, mask=16, x24=bp, fl=CF * cf)
        s.ebp = bp
        return cf
    def c_ackno(s):
        v = s.pick("ackno", s.Cg(s.e.C_NXT, 4))
        s.call("ackno", dict(x24=s.ebp), mask=1, x0=v)
        s.edi = v
    def c_ckx(s):
        v = s.pick("ckx", 0)
        s.call("ckx", {}, mask=4, x4=v, fl=ZF * (v == 0))
        s.eax = v
        return v == 0
    def c_sm(s):
        cf = s.pick("sm", 0)
        s.call("sm", dict(x24=s.ebp), fl=CF * cf)
        return cf
    def c_seg(s):                        # tcp_seg: ecx bytes at esi, flags al, sequence number edx, ack edi
        w = dict(x2=s.ecx, x4b=s.eax & 255, x3=s.edx, x0=s.edi)
        if s.ecx: w["x1"] = s.esi
        s.call("tcp_seg", w)
    def c_send(s):                       # tcp_send: ecx bytes at esi, from edx, flags al on the last
        w = dict(x2=s.ecx, x3=s.edx, x4b=s.eax & 255, x24=s.ebp)
        if s.ecx: w["x1"] = s.esi
        s.call("tcp_send", w)
    def c_hsbuf(s, new=0):
        cf = 0 if new else s.pick("hsbuf", 0)
        s.call("hsnew" if new else "hsbuf", dict(x24=s.ebp), mask=8, x19=HSA, fl=CF * cf)
        s.ebx = HSA
        return cf
    def c_record(s):                     # record: at esi, edx bytes with its header
        cf = s.pick("record", 0)
        s.call("record", dict(x1=s.esi, x3=s.edx, x24=s.ebp), fl=CF * cf, pokes=s.pokes("record"))
        return cf
    def c_respond(s):
        w = dict(x0=s.edi)
        s.edi += s.e.P80_LEN
        s.call("respond", w, mask=1, x0=s.edi)

    def run(s, entry):
        s.eax = s.edx = s.esi = s.edi = s.r8 = s.ebx = 0
        s.ecx, s.ebp, pc = s.ecx0, s.ebp0, entry
        try:
            while pc: pc = getattr(s, "L_" + pc)()
        except Ret as r:
            if r.args: raise
    def p80(s): return s.F(s.e.P_PORTS + 2) == 0

    def L_tcp(s):
        e, fr = s.e, s.fr
        if s.F(12, 2) != 0x0608 or s.V(e.RXLEN) < 42 or s.F(20, 2) != 0x0100 or s.F(38, 4) != e.OURIP: return "ip"
        mac = s.sc[e.MAC:e.MAC + 6]
        s.tx[0:42] = fr[6:12] + mac + fr[12:21] + b"\2" + mac + fr[38:42] + fr[22:32]
        s.txgo = 42
    def L_ip(s):
        e = s.e
        udp = e.DHCP and s.F(23) == 17   # (UDP, to whatever address: it may be a DHCP server's)
        if s.F(12, 2) != 0x0008 or s.F(14) != 0x45 or s.F(20, 2) & 0xFF3F or s.F(23) != 6 and not udp: return
        if s.F(30, 4) != e.OURIP and not udp: return
        s.ecx = be16(s.fr, 16)
        if s.ecx + 14 > s.V(e.RXLEN) or s.ecx < 40: return
        s.ecx -= 20
        s.fr[22] = 0
        s.fr[24:26] = struct.pack(">H", s.ecx)
        v = s.pick("csum", 0)            # (tcp.asm puts a zero behind an odd length first: seg.s's `csum` needs none,
        s.call("csum", dict(x1=e.FRA + 22, x2=s.ecx + 12), mask=4, x4=v)  # and gives 16 bits, no more)
        if v or udp: return              # (`dhcp`: we are not asking, DHB = 0, so it is no answer)
        return "sums"
    def L_sums(s):
        e = s.e
        if s.F(36, 2) not in (0xBB01, 0x5000) or s.F(e.P_IP, 4) == 0: return
        s.eax = s.F(46) >> 2 & 0x3C
        if s.eax < 20 or s.ecx < s.eax: return
        s.ecx -= s.eax
        s.esi = e.FRA + s.eax + 34
        for o in (e.P_SEQ, e.P_ACK): s.fr[o:o + 4] = s.fr[o:o + 4][::-1]
        s.call("clock", {})
        s.fr[e.P_MORE] = s.fr[e.P_EV] = 0; s.more = 0   # (more: tcp.s has it in bit 8 of w0, not in FR)
        s.edx = s.F(e.P_FL)
        s.eax = M32 if s.c_find() else 0
        if s.eax == 0:
            zf = s.pick("hold", 1)
            s.call("hold", dict(x24=s.ebp), fl=ZF * zf)
            if not zf: return
        if s.edx & 4:
            if s.eax: return
            s.c_ackno()
            if s.edi != s.F(e.P_SEQ, 4): return
            return "free"
        if s.edx & 2:
            if s.edx & 16: return
            if s.eax:
                if not s.ebp: return "deny"
            else: s.slot[e.C_FLG] |= e.F_SYN
            return "syn"
        if not s.edx & 16: return
        return "miss" if s.eax else "est"
    def L_free(s): s.Cw(s.e.C_IP, 4, 0)
    def L_syn(s):
        e = s.e
        s.ecx, s.esi, s.edx, s.r8 = s.esi - e.FRA - 54, e.FRA + 54, 536, 0
        while s.ecx >= 2:
            al = s.rd(s.esi); s.esi += 1; s.ecx -= 1
            if al == 1: continue
            if al < 1: break
            s.edi = s.rd(s.esi) - 1
            if s.edi <= 0 or s.edi > s.ecx: break
            if al == 2:
                if s.edi == 3:
                    s.edx = s.rd(s.esi + 1) << 8 | s.rd(s.esi + 2)
                    if s.edx < 216: return "deny"
            elif al == 3 and s.edi == 2: s.r8 = min(s.rd(s.esi + 1), 14)
            s.esi += s.edi; s.ecx -= s.edi
        s.call("tnote", {})
        s.edx = min(s.edx, be16(s.fr, e.P_WIN))
        s.eax = s.F(e.P_SEQ, 4)
        s.edi = s.eax + 1 & M32
        s.eax = (s.eax << 14 ^ s.V(e.HKO + 8)) & M32 & ~0x3f
        s.eax += (s.edx >= 536) + (s.edx >= 1220) + (s.edx >= 1440) + 4 * s.r8
        s.edx, s.eax, s.esi, s.ecx = s.eax, 0x12, e.SYNOPT, 8 if s.r8 else 4
        s.c_seg()
    def L_deny(s):
        s.eax, s.edi, s.edx, s.ecx = 0x14, s.F(s.e.P_SEQ, 4) + 1 & M32, 0, 0
        s.c_seg()
    def L_miss(s):
        dl = s.edx
        if s.c_ckx(): return "make"
        if not s.eax & s.e.HINT: return
        if not dl & 1 and not s.ecx: return
        return "rst"
    def L_rst(s):
        s.eax, s.edx, s.ecx, s.edi = 4, s.F(s.e.P_ACK, 4), 0, 0
        s.c_seg()
    def L_make(s):
        e = s.e
        if not s.ebp: return "rst"
        if s.sc[e.CLAIMQ:e.CLAIMQ + 8] != s.slot[0:8]: return   # (no longer as `find` saw it: another processor's)
        return "mk1"
    def L_mk1(s):
        e = s.e
        s.slot[0:8] = s.fr[e.P_IP:e.P_IP + 4] + s.fr[e.P_PORTS:e.P_PORTS + 2] + bytes([0, s.sc[e.NOW]])
        s.wr(s.V(e.TMT, 8) + 4 * (s.V(e.HKO + 12) & s.V(e.TMMASK)), 4, 0)
        end = e.PSLOT if s.p80() else e.C_KIV
        s.slot[8:end] = bytes(end - 8)
        s.Cw(e.C_NXT, 4, s.F(e.P_SEQ, 4))
        s.eax = s.F(e.P_ACK, 4)
        d = (s.eax - 1) << 2 & 0xff
        if not s.p80(): s.slot[end - 2] = d & 0xF0     # (tcp.asm also on port 80, in the slot's spare bytes: tcp.s doesn't)
        s.slot[e.C_FLG] = d & 0x0C
        s.Cw(e.C_SND, 4, s.eax); s.Cw(e.C_ACK, 4, s.eax)
        return "est"
    def L_est(s):
        e = s.e
        s.edx = 0
        s.Fw(e.P_ADV, 4, 0)
        s.eax = (s.F(e.P_SEQ, 4) - s.Cg(e.C_NXT, 4) + 0x10000 & M32) >> 17
        if s.eax:
            s.edi = s.eax
            return "odd"
        s.eax = s.F(e.P_ACK, 4) - s.Cg(e.C_ACK, 4) & M32
        s.edi = s.Cg(e.C_SND, 4) - s.Cg(e.C_ACK, 4) & M32
        if s.eax > s.edi:
            s.edi = (-s.eax & M32) >> 19
            return "odd"
        if s.eax < s.edi:
            s.edx = 1 if s.eax else 2
            return "ak1"
        if s.slot[e.C_FLG] & e.F_CLOSED and (s.p80() or s.slot[e.C_FL2] & e.F_FIN): return "free"
        if not s.p80() and s.Cg(e.C_ST, 4):
            t = s.Cg(e.C_T0, 4)
            if t:
                s.Cw(e.C_T0, 4, 0)
                t = ((s.V(e.TNOW) - t & M32) >> 5) * 3 & M32
                if t < 16: t = 16
                if t > 64: t = 64
                s.Cw(e.C_RTO, 4, t)              # (tcp.s: with C_T0 in one store, as after the handshake)
            if s.Cg(e.C_LEN, 2) == 0: s.Cw(e.C_HS, 2, 0)
        if s.slot[e.C_FLG] & e.F_DEFER:
            s.slot[e.C_FLG] &= ~e.F_DEFER
            s.more = 1
        return "ak1"
    def L_odd(s):
        if s.slot[s.e.C_FLG] & s.e.F_SYN and s.c_ckx(): return "mk1"    # (its own slot, as it is)
        if s.edi == 0: return "ak"
        return "bare"
    def L_bare(s):                       # (tcp.asm: `ackno`, then `tcp_seg`; tcp.s: `tcp_send` of nothing, the same)
        s.ecx, s.eax, s.edx = 0, 0x10, s.Cg(s.e.C_SND, 4)
        s.c_send()
    def L_ak1(s):
        e = s.e
        s.Cw(e.C_ACK, 4, s.Cg(e.C_ACK, 4) + s.eax)
        s.Fw(e.P_ADV, 4, s.eax)
        s.slot[e.C_FLG] &= ~e.F_SYN
        return "ak"
    def L_ak(s):
        e = s.e
        s.sm = s.c_sm()                 # (tcp.s asks once, here; tcp.asm where it needs to know: the same)
        if not s.slot[e.C_FLG] & e.F_CLOSED: return "open"
        if s.edx and (s.edx == 2 or s.F(e.P_FL) & 1 or s.ecx): return "resend"
        return "quiet"
    def L_quiet(s):
        if s.sm: return "tx"
    def L_open(s):
        e = s.e
        s.eax = s.Cg(e.C_NXT, 4) - s.F(e.P_SEQ, 4) & M32
        if sgn(s.eax):
            if s.F(e.P_FL) & 1 | s.ecx: s.call("oohold", dict(x1=s.esi, x2=s.ecx))
            elif s.edx == 2: s.fr[e.P_EV] |= e.E_DUP
            return "ack"
        if s.eax == 0:
            if s.ecx or s.F(e.P_FL) & 1: return "new"
            if s.edx == 2: return "resend"
            return "ack" if s.more else "quiet"
        if s.eax > s.ecx or s.eax == s.ecx and not s.F(e.P_FL) & 1:
            if s.ecx and s.edx: return "resend"
            return "ack"
        s.esi += s.eax; s.ecx -= s.eax
        return "new"
    def L_ack(s):
        e = s.e
        if s.sm: return "txa"
        s.fr[e.P_FL] &= ~1
        s.edi = e.OBA
        return "reply" if s.Cg(e.C_SND, 4) == s.Cg(e.C_ACK, 4) else "out"
    def L_resend(s):
        e = s.e
        if not s.sm: return "lres"
        s.fr[e.P_EV] |= e.E_RTO | e.E_ACK if s.F(e.P_FL) & 1 or s.ecx else e.E_DUP
        return "tx"
    def L_new(s):
        s.edi = s.e.OBA
        return "more"
    def L_more(s):
        e = s.e
        s.Cw(e.C_NXT, 4, s.Cg(e.C_NXT, 4) + s.ecx)
        if s.p80(): return "plain"
        s.Vw(e.SEGP, 8, s.esi)
        return "walk"
    def L_walk(s):
        e = s.e
        if s.slot[e.C_FLG] & e.F_CLOSED: return "out"
        if not s.ecx: return "reply"
        s.eax = s.Cg(e.C_LEN, 2)
        if s.eax:
            if s.c_hsbuf(): return "reset"
        else:
            if s.Cg(e.C_ST, 4) and s.ecx >= 5:
                s.edx = (s.rd(s.esi + 3) << 8 | s.rd(s.esi + 4)) + 5
                if s.edx <= s.ecx:
                    if s.c_record(): return "busy"
                    s.esi += s.edx; s.ecx -= s.edx
                    return "walk"
            s.c_hsbuf(new=1)
        s.edx = 5
        if s.eax >= 5:
            s.edx = be16(s.hs, e.HS_CH + 3) + 5
            if s.edx > e.CHMAX: return "reset"
        s.edx = s.edx - s.eax & M32
        if s.edx > s.ecx: s.edx = s.ecx
        s.copy(HSA + e.HS_CH + s.eax, s.esi, s.edx)
        s.esi += s.edx; s.ecx -= s.edx; s.eax += s.edx
        s.Cw(e.C_LEN, 2, s.eax)
        if s.eax < 5: return "walk"
        s.edx = be16(s.hs, e.HS_CH + 3) + 5
        if s.eax < s.edx: return "walk"
        if s.Cg(e.C_ST, 4):
            keep = s.esi
            s.esi = HSA + e.HS_CH
            cf = s.c_record()
            s.esi = keep
            if cf:
                s.eax = s.esi - s.V(e.SEGP, 8) & M32
                s.Cw(e.C_LEN, 2, s.Cg(e.C_LEN, 2) - s.eax)
                s.ecx = s.ecx + s.eax & M32
                return "busy"
            s.Cw(e.C_HS, 2, 0)
        elif s.hs[e.HS_CH] == 22:
            n = s.pick("flight", 0)
            s.call("handshake", dict(x1=HSA + e.HS_CH + 5, x2=s.edx - 5, x24=s.ebp), mask=1, x0=e.OBA + n,
                   pokes=s.pokes("handshake"))
            s.edi = e.OBA + n
            s.wr(HSA + e.HS_FLEN, 4, n)
            s.Cw(e.C_RS, 4, s.Cg(e.C_SND, 4) + n)
            s.Cw(e.C_T0, 4, s.V(e.TNOW))
            s.Cw(e.C_RTO, 4, 16)             # (tcp.asm: one byte. tcp.s: with C_T0 in one store; the three behind it are nobody's)
            s.copy(HSA + e.HS_FL, e.OBA, n)
        s.Cw(e.C_LEN, 2, 0)
        return "walk"
    def L_busy(s):
        e = s.e
        s.Cw(e.C_NXT, 4, s.Cg(e.C_NXT, 4) - s.ecx)
        s.fr[e.P_FL] &= ~1
        return "out"
    def L_plain(s):
        e = s.e
        if not s.ecx: return "reply"
        if s.Cg(e.C_SND, 4) == s.Cg(e.C_ACK, 4):
            s.edx = s.slot[e.C_FLG] >> 7
            while True:
                al = s.rd(s.esi); s.esi += 1
                if al == 10:
                    s.edx += 1
                    if s.edx >= 2:
                        if (s.edi > e.OBA + 4096 - e.P80_LEN) if e.P80_LEN <= 4096 else (s.edi != e.OBA):
                            s.esi -= 1
                            s.slot[e.C_FLG] |= 0x80
                            break
                        s.c_respond()
                        s.edx = 0
                elif al != 13: s.edx = 0
                s.ecx -= 1
                if not s.ecx:
                    s.slot[e.C_FLG] = s.slot[e.C_FLG] & 0x7F | s.edx << 7 & 0x80
                    return "reply"
        s.Cw(e.C_NXT, 4, s.Cg(e.C_NXT, 4) - s.ecx)
        s.eax = s.F(e.P_SEQ, 4)
        s.Fw(e.P_SEQ, 4, s.Cg(e.C_NXT, 4))
        s.call("oohold", dict(x1=s.esi, x2=s.ecx))
        s.fr[e.P_FL] &= ~1
        if s.edi != e.OBA or s.eax == s.Cg(e.C_NXT, 4): return "out"
        return "resend" if s.F(e.P_ACK, 4) == s.Cg(e.C_ACK, 4) else "out"
    def L_reply(s):
        e = s.e
        zf = s.pick("ooent", 0)
        s.call("ooent", {}, mask=2, x3=OOA, fl=ZF * zf)
        if not zf: return "out"
        s.eax = s.Cg(e.C_NXT, 4) - s.rd(OOA + e.OO_SEQ, 4) & M32
        if sgn(s.eax): return "out"
        s.wr(OOA + e.OO_TAG, 4, 0)
        s.ecx = s.rd(OOA + e.OO_LEN, 4)
        if s.eax > s.ecx or s.eax == s.ecx and not s.oo[e.OO_FIN]: return "out"
        if s.F(e.P_FL) & 1: return "out"
        s.esi = OOA + e.OO_DATA + s.eax
        s.ecx -= s.eax
        s.fr[e.P_FL] |= s.oo[e.OO_FIN]
        return "more"
    def L_out(s):
        e = s.e
        if s.c_sm(): return "txo"
        s.esi, s.ecx = e.OBA, s.edi - e.OBA
        s.eax = 0x18 if s.ecx else 0x10
        if s.slot[e.C_FLG] & e.F_CLOSED: s.eax |= 1
        elif s.F(e.P_FL) & 1:
            s.Cw(e.C_NXT, 4, s.Cg(e.C_NXT, 4) + 1)
            s.eax |= 1
        s.edx = s.Cg(e.C_SND, 4)
        s.Cw(e.C_SND, 4, s.edx + s.ecx)
        if s.eax & 1:
            s.Cw(e.C_SND, 4, s.Cg(e.C_SND, 4) + 1)
            s.slot[e.C_FLG] |= e.F_CLOSED
            if not s.p80(): s.slot[e.C_FL2] |= e.F_FIN
            if not (s.F(e.P_ACK, 4) - s.edx & M32 | s.ecx):
                s.c_send()
                return "free"
        s.c_send()
    def L_txo(s):
        e = s.e
        if s.F(e.P_FL) & 1:
            s.Cw(e.C_NXT, 4, s.Cg(e.C_NXT, 4) + 1)
            s.slot[e.C_FLG] = (s.slot[e.C_FLG] | e.F_CLOSED) & ~e.F_DEFER
        return "txa"
    def L_txa(s):
        s.fr[s.e.P_EV] |= s.e.E_ACK
        return "tx"
    def win(s): return be16(s.fr, s.e.P_WIN) << (s.slot[s.e.C_FL2] >> 4) & M32
    def c_sseg(s, name, cuts=None):      # sendseg, sendrun: from sequence number eax (sendrun, TSO: x0: the card cuts)
        s.call(name, dict(x4=s.eax, x24=s.ebp) if cuts is None else dict(x0=cuts, x4=s.eax, x24=s.ebp), pokes=s.pokes(name))
    def L_tx(s):
        e, sl = s.e, s.slot
        s.call("geom", dict(x24=s.ebp))
        TXM = s.V(e.TXM)
        s.eax = s.Cg(e.C_SND, 4) - s.Cg(e.C_ACK, 4) & M32
        ev = s.fr[e.P_EV]
        if ev & e.E_RTO: return "loss"
        if ev & e.E_DUP:
            if not s.eax: return "pump"
            if sl[e.C_FLG] < e.F_DUP3:
                sl[e.C_FLG] = sl[e.C_FLG] + e.F_DUP & 255
                if s.eax <= 2 * TXM & M32 or sl[e.C_FLG] >= e.F_DUP3: return "loss"
                return "pump"
            if s.eax <= TXM and s.win() >= s.eax: return "rtx"
            # (if not, .Ltook goes on into .Ladv, which an ack that repeats leaves at P_ADV = 0)
        s.ecx = s.F(e.P_ADV, 4)
        if not s.ecx: return "pump"
        if sl[e.C_FLG] >= e.F_DUP3 and s.eax: return "rtx"
        sl[e.C_FLG] &= ~e.F_DUP3
        big = (sl[e.C_CW] * TXM & M32) >> 16
        if not big and not sl[e.C_FL2] & e.F_CA: s.eax = s.ecx // TXM
        else:
            a = s.Cg(e.C_ACK, 4)
            s.eax = (a ^ (a - s.ecx & M32)) >> (16 if big else 14)
            if not s.eax: return "pump"
            s.eax = 1
        sl[e.C_CW] = min(s.eax + sl[e.C_CW], 255)
        return "pump"
    def L_loss(s):
        e = s.e
        s.slot[e.C_CW] = max(s.slot[e.C_CW] >> 1, 2)
        s.slot[e.C_FL2] |= e.F_CA
        return "rtx"
    def L_rtx(s):
        s.slot[s.e.C_FLG] |= s.e.F_DUP3
        s.eax = s.Cg(s.e.C_ACK, 4)
        s.c_sseg("sendseg")
        return "pump"
    def L_pump(s):
        e, sl = s.e, s.slot
        s.eax = s.win()
        if sl[e.C_FL2] & e.F_CA: s.eax = min(s.eax, 0xFFFF)
        TXM = s.V(e.TXM)
        s.eax = min(s.eax, sl[e.C_CW] * TXM & M32) + s.Cg(e.C_ACK, 4) & M32
        s.Vw(e.TXLIM, 4, s.eax)
        if s.Cg(e.C_SND, 4) == s.Cg(e.C_RS, 4) and not sl[e.C_FLG] & e.F_CLOSED:
            if not sgn(s.eax - s.V(e.TXEND) & M32):
                n = s.V(e.TXEND) - s.Cg(e.C_RS, 4) & M32
                if n > TXM and not n >> 16: sl[e.C_FLG] |= e.F_DEFER
        while sl[e.C_FLG] < e.F_DUP3:
            s.eax = s.Cg(e.C_SND, 4)
            d = s.eax - s.V(e.TXEND) & M32
            if not sgn(d):
                if d == 0 and sl[e.C_FLG] & e.F_CLOSED: s.c_sseg("sendseg")
                break
            d = s.eax - s.V(e.TXLIM) & M32
            if not sgn(d): break
            d = -d & M32
            cuts = None if e.TSO is None else s.sc[e.TSO] & s.fr[12] if e.V6 else s.sc[e.TSO]   # (the card cuts, this way)
            if (s.V(e.TXEND) - s.eax & M32) > d:
                if d < TXM: break
                if cuts and (3 * d & M32) < (s.V(e.TXLIM) - s.Cg(e.C_ACK, 4) & M32): break
            s.c_sseg("sendrun", cuts)
        if not s.fr[e.P_EV] & e.E_SENT and s.fr[e.P_EV] & e.E_ACK:
            s.ecx, s.eax, s.edx = 0, 0x10, s.Cg(e.C_SND, 4)
            s.c_send()                   # (as in L_bare)
        s.eax = s.V(e.TXEND)
        if sl[e.C_FL2] & e.F_FIN:
            if s.eax == s.Cg(e.C_ACK, 4): return "free"
            s.eax = s.eax + 1 & M32
        if s.eax != s.Cg(e.C_ACK, 4) and not sl[e.C_FL2] & e.F_ARMED: s.call("tarm", dict(x24=s.ebp))
    def L_lres(s):
        e = s.e
        s.eax = s.Cg(e.C_SND, 4) - s.F(e.P_ACK, 4) - (s.slot[e.C_FLG] & e.F_CLOSED) & M32
        if s.p80():
            s.edi = e.OBA
            n = (s.eax + e.P80_LEN - 1 & M32) // e.P80_LEN
            s.esi = n * e.P80_LEN - s.eax & M32
            while n and s.edi <= e.OBA + e.OBMAX - e.P80_LEN:
                s.c_respond()
                n -= 1
            s.esi = s.esi + e.OBA & M32
            if s.edi < s.esi: return
            s.ecx = s.edi - s.esi
        else:                            # (tcp.asm copies the flight's end to OB; tcp.s sends it from where it is kept)
            s.ecx = s.eax
            if s.eax:
                if s.c_hsbuf(): return "reset"
                n = s.rd(HSA + e.HS_FLEN, 4)
                if n < s.eax: return
                s.esi = HSA + e.HS_FL + n - s.eax
        s.eax = 0x19
        if not s.slot[e.C_FLG] & e.F_CLOSED:
            s.eax = 0x18
            if not s.ecx: return
        s.edx = s.F(e.P_ACK, 4)
        s.c_send()
    def L_reset(s):
        s.eax, s.edx, s.ecx, s.edi = 4, s.Cg(s.e.C_SND, 4), 0, 0
        s.c_seg()
        return "free"

# --- the cases ---
SIZES = (215, 216, 217, 535, 536, 537, 1219, 1220, 1221, 1439, 1440, 1441, 1460, 9000, 65535)
def frame(e, R, cip, sport, dport, seq, ack, fl, win, opts=b"", data=b"", **over):
    """An Ethernet frame with a TCP segment for us (checksums: `csum` is the test's)."""
    hl = 20 + len(opts)
    tcp = struct.pack(">HHIIBBHHH", sport, dport, seq & M32, ack & M32, (over.get("off", hl // 4) & 15) << 4, fl, win, 0, 0)
    ip = struct.pack(">BBHHHBBH", over.get("vhl", 0x45), 0, over.get("tot", 20 + hl + len(data)), R.getrandbits(16),
                     over.get("frag", R.choice((0, 0x4000))), 64, over.get("proto", 6), 0)
    ip += cip + over.get("dst", struct.pack("<I", e.OURIP))
    return R.randbytes(6) + R.randbytes(6) + over.get("type", b"\x08\x00") + ip + tcp + opts + data

def records(R, n, st, whole=0):
    """n bytes that look like TLS records (whole ones, and a last that may not end here; whole:
    it does, and they are n bytes at least)."""
    b = b""
    while len(b) < n:
        m = R.choice((0, 0, 1, 3, 17, 40, 200, R.randrange(600)))
        b += bytes([22 if not st and R.random() < .8 else R.choice((20, 22, 23))]) + b"\3\3" + struct.pack(">H", m)
        b += R.randbytes(m)
    return b if whole and len(b) <= 1460 else b[:n]

def lines(R, n):
    """n bytes of a request's lines."""
    return bytes(R.choice(b"ab \r\r\n\n\n") for i in range(n))

def case(e, R):
    """One case: (entry, x2, mem, plan)."""
    sc = bytearray(0x1000)
    mem = dict(sc=sc, slot=bytearray(R.randbytes(128)), hs=bytearray(R.randbytes(4096)),
               oo=bytearray(R.randbytes(256)), ob=bytearray(R.randbytes(8192)), tmt=bytearray(R.randbytes(64)),
               tx=bytearray(64))
    sl, plan = mem["slot"], {}
    def put(b, o, n, v): b[o:o + n] = (v & (1 << 8 * n) - 1).to_bytes(n, "little")
    sc[0:0xe0] = R.randbytes(0xe0)
    sc[e.HKO:e.HKO + 16] = R.randbytes(16)
    sc[e.MAC:e.MAC + 8] = R.randbytes(8)
    put(sc, e.TMT, 8, TMA); put(sc, e.TMMASK, 4, 15)
    txm = R.choice((100, 204, 512, 524, 1208, 1428, R.randrange(1, 1461)))
    put(sc, e.TXM, 4, txm)
    cip, sport = R.randbytes(4), R.randrange(1, 65536)
    tls = R.random() < .6
    dport = 443 if tls else 80
    # a connection as it may be
    nxt, ack0 = R.getrandbits(32), R.choice((R.getrandbits(32), R.getrandbits(32), 0xfffffff0, 0x7ffffff0,
                                             (R.getrandbits(18) << 14) - R.choice((0, 1, 100, 2000)) & M32,
                                             (R.getrandbits(16) << 16) - R.choice((0, 1, 100, 2000)) & M32))
    out = R.choice((0, 0, 0, 0, 1, txm, 2 * txm, 2 * txm + 1, 5 * txm, R.randrange(70000), R.randrange(1 << 20)))
    closed = R.random() < .2
    if closed and R.random() < .6: out = R.choice((1, 1, 1, 2, txm + 1))
    good = R.random() < .7               # (a segment as the client would send one; or whatever)
    syn = not good and R.random() < .25
    took = tls and not closed and R.random() < .1    # (an ack that repeats, for the first time or after its segment
    if took:                             # went again, with a segment or two on their way or more, from a
        good, syn = True, False          # client that takes what is on its way, or not quite: `.Ltx`, `.Ltook`)
        out = R.choice((txm - 1, txm, txm, txm + 1, 1, 2 * txm - 1, 2 * txm, 2 * txm + 1, 2 * txm + 1, 5 * txm))
    grow = tls and not closed and not took and R.random() < .04   # (an ack that moves on, with nearly as many segments on
    if grow:                             # their way as there can be: `.Lgrow`, at the top of C_CW's byte)
        good, syn = True, False
        out = R.choice((txm, 2 * txm, 5 * txm))
        ack0 = (R.getrandbits(16) << 16) - R.choice((1, 50)) & M32
    snd = ack0 + out & M32
    st = R.choice((0, 1, 1, 1)) if tls else 0
    if took or grow: st = 1
    if not tls and R.random() < .3:      # (port 80: so many responses, or nearly, are on their way)
        out = max(R.choice((1, 2, 3, 30)) * e.P80_LEN + R.choice((0, 0, 0, 1, -1, closed)), 0)
        snd = ack0 + out & M32
    flg = closed * e.F_CLOSED | R.choice((0, 0, e.F_DEFER)) | R.choice((0, 0, 0, 1, 2, 3)) << 2
    flg |= R.choice((0, 0, 0, e.F_SYN)) | R.choice((0, 0, 0x20, 0x40, 0x60)) | (0 if tls else R.choice((0, 0x80)))
    if took: flg = R.choice((flg & 0x0e, 0, 0, 0)) | R.choice((0, 0x20, 0x40, 0x40, 0x60, 0x60))
    if grow: flg &= 0x0e
    put(sl, e.C_IP, 4, int.from_bytes(cip, "little")); put(sl, e.C_PORT, 2, sport); sl[e.C_FLG] = flg
    put(sl, e.C_NXT, 4, nxt); put(sl, e.C_SND, 4, snd); put(sl, e.C_ACK, 4, ack0)
    put(sl, e.C_ST, 4, st)
    n = R.choice((0, 0, 0, 1, 2, 5, 6, 40, R.randrange(300), R.randrange(1400)))
    if took or grow: n = 0
    data = records(R, n, st, R.random() < .4) if tls else lines(R, n)
    n = len(data)
    clen = R.choice((0, 0, 0, 1, 4, 5, 6, 100, 300)) if tls else 0
    put(sl, e.C_LEN, 2, clen)
    rl = R.choice((0, 1, 96, 295, 296, 500, 4075, 4076, 9000, max(clen + n - 5, 0), max(clen + n - 5, 0), max(clen + n - 6, 0),
                   clen + n, clen + n // 2))
    put(mem["hs"], e.HS_CH + 3, 2, int.from_bytes(struct.pack(">H", rl & 0xffff), "little"))
    mem["hs"][e.HS_CH] = R.choice((22, 22, 20, 23))
    put(mem["hs"], e.HS_FLEN, 4, R.choice((0, 1, 300, 1500, 4000, out, out, out - 1 & M32, out + 1)) % 4081)
    sl[e.C_FL2] = R.choice((0, 0, 7, 14, 15, R.randrange(16))) << 4 | R.choice((0, 0, e.F_FIN)) | R.choice((0, e.F_ARMED)) | R.choice((0, e.F_CA))
    sl[e.C_CW] = min(R.choice((0, 1, 2, 3, 10, 40, 200, 255, 65535 // txm, 65535 // txm + 1, 131071 // txm, 131071 // txm + 1)), 255)
    tnow = R.getrandbits(32)
    put(sc, e.TNOW, 4, tnow)
    put(sl, e.C_T0, 4, R.choice((0, 0, tnow - R.choice((0, 31, 32, 200, 512, 2048, 60000)))))
    rs = R.choice((snd, snd, ack0, snd - R.randrange(5000)))
    put(sl, e.C_RS, 4, rs)
    put(sc, e.TXEND, 4, R.choice((snd, snd, ack0, snd + 1, snd - 1, rs + R.randrange(100000), snd + R.randrange(1, 60000), ack0 + R.randrange(40000),
                                  rs + txm + R.choice((-1, 0, 1)), rs + R.choice((65535, 65536, 65537, 131071, 131072)))))
    pump = tls and R.random() < .12      # (a response about to go, to a client that takes a lot: `.Lpump`)
    if pump:
        put(sl, e.C_RS, 4, snd); sl[e.C_CW] = R.choice((255, 255, 200, 131071 // txm + 2 & 255))
        sl[e.C_FL2] = sl[e.C_FL2] & 15 | R.choice((2, 3, 7, 14)) << 4
        put(sc, e.TXEND, 4, snd + R.choice((txm - 1, txm, txm + 1, 2 * txm, 65535, 65536, 65537, 100000, 131071, 131072)))
    if grow: sl[e.C_CW] = R.choice((252, 253, 253, 254, 254, 255))
    put(sc, e.TXLIM, 4, R.getrandbits(32))
    if e.TSO is not None: sc[e.TSO] = R.choice((0, 0, 0x08, 0x08, 0xd8, 0xd8, 0x80, 1, R.randrange(256)))
    # what its client sends
    if good:
        d = R.choice((0,) * 8 + (-1, -n, -n, -R.randrange(1, 300), R.randrange(1, 300), R.randrange(1, 300)))
        a = R.choice((0, 0, out, out, out, out // 2, 1 if out else 0, min(txm, out)))
        fl = R.choice((16, 16, 16, 16, 24, 24, 17, 25))
    elif syn:                            # (a SYN, and what it may say its sender takes)
        d, a, fl = R.choice((0, 0, R.getrandbits(32))), R.choice((0, out, R.getrandbits(32))), 2
    elif R.random() < .4:                # (the edges of what counts as the client's)
        d = R.choice((0, 0, 0, 0, 65535, 65536, -65536, -65537))
        a = R.choice((-1, -(1 << 19) + 1, -(1 << 19), out + 1, out, 0))
        fl = R.choice((16, 16, 24, 17))
    else:
        d = R.choice((0, 0, -1, -5, -R.randrange(1, 300), R.randrange(1, 300), 65535, 65536, -65536, -65537, 1 << 31, R.getrandbits(32)))
        a = R.choice((0, 0, out, out, out // 2, out + 1, 1, txm, -1, -(1 << 19) + 1, -(1 << 19), R.getrandbits(32)))
        fl = R.choice((16, 16, 24, 17, 2, 2, 2, 18, 4, 4, 20, 0, 1, R.randrange(64)))
    opts = b""
    if fl & 2 or R.random() < .1:
        opts = R.choice((b"", b"\2\4\5\xb4", b"\2\4\0\xd7\1\3\3\7", b"\2\4\0\xd8\3\3\x10\0", b"\1\1\3\3\x0e\0\2\4\x02\x18",
                         b"\2\4\4\xc4\4\2\x08\x0a" + R.randbytes(8) + b"\1\3\3\2", b"\3\3\5\2\3\5\xa0", b"\2\0\0\0", b"\2\5\5\xb4",
                         b"\3\4\1\1\2\4\x05\xa0", bytes(R.choice(b"\0\1\2\3\4\5\x10\xff") for i in range(R.randrange(11))),
                         R.randbytes(R.randrange(41)), b"\5\1\2\4\2\x18", b"\x08\1\3\3\7\0", b"\5\0\2\4\2\x18", b"\1\2\4\5",
                         b"\2\4" + struct.pack(">H", R.choice(SIZES)), b"\2\4" + struct.pack(">H", R.choice(SIZES)),
                         b"\3\3" + bytes([R.choice((0, 1, 13, 14, 15, 255))]) + b"\2\4" + struct.pack(">H", R.choice(SIZES))))
        if syn and R.random() < .5:      # (a SYN at the edges of what `.Lsyn` tells apart)
            opts = b"\2\4" + struct.pack(">H", R.choice(SIZES)) + R.choice((b"", b"", b"\1\3\3" + bytes([R.choice((0, 1, 13, 14, 15, 255))])))
        opts += bytes(-len(opts) % 4)
    win = R.choice((0, 1, 100, 1000, 65535, R.getrandbits(16)))
    if closed and good and R.random() < .3: fl, data, n = R.choice((17, 17, 24)), b"", 0  # (the client's FIN again, or an ack)
    if syn: win = R.choice(SIZES + (0, 5000, 65535, 65535, 65535, R.getrandbits(16)))
    if took:
        sl[e.C_FL2] &= 15
        d, a, fl, win = 0, 0, R.choice((16, 16, 24)), min(max(out + R.choice((-1, 0, 0, 1)), 0), 65535)
    if grow: d, a, fl = 0, R.choice((txm, txm, out)), 16
    if pump: win = 65535
    elif tls and R.random() < .1:        # (the client takes just what is on its way, or nearly: `.Ltook`)
        win = min(max((out >> (sl[e.C_FL2] >> 4)) + R.choice((-1, 0, 0, 1)), 0), 65535)
    f = frame(e, R, cip, sport, R.choice((dport,) * 60 + (81, 8443)), nxt + d, ack0 + a, fl, win, opts, data)
    rx = len(f)
    entry, x2 = "tcp", 0
    k = R.random()
    if k < .05:                          # ARP
        f = R.randbytes(6) + R.randbytes(6) + b"\x08\x06\0\1\x08\0\6\4\0" + R.choice((b"\1", b"\1", b"\1", b"\2")) + R.randbytes(10)
        f += bytes(6) + R.choice((struct.pack("<I", e.OURIP),) * 4 + (R.randbytes(4),)) + bytes(18)
        rx = R.choice((60, 60, 42, 41, 14, 1514))
    elif k < .13:                        # not ours, or not as it must be
        o = dict((R.choice((("vhl", 0x46), ("vhl", 0x55), ("frag", 0x2000), ("frag", 0x00b9), ("frag", 0xc000), ("proto", 17), ("proto", 1),
                            ("dst", R.randbytes(4)), ("tot", R.randrange(60)), ("tot", len(f) - 13), ("tot", len(f) - 14),
                            ("type", b"\x86\xdd"), ("off", R.randrange(16)), ("off", (len(f) - 34) // 4 + 1),
                            ("frag", 1), ("frag", 0x8000), ("frag", 0x4001), ("tot", 39), ("tot", 40), ("tot", 41), ("off", 4), ("off", 4),
                            ("off", (len(f) - 34) // 4), ("cip", bytes(4)), ("cip", bytes(4)), ("cip", b"\1\0\0\0"),
                            ("type", b"\x09\x00"), ("type", b"\x08\x01"), ("vhl", 0x44), ("proto", 7))),))
        f = frame(e, R, o.pop("cip", cip if R.random() < .9 else bytes(4)), sport, dport, nxt + d, ack0 + a, fl, 1000, opts, data, **o)
        rx = R.choice((len(f), len(f), len(f) - 1, len(f) + 3, 60))
    elif k < .25:                        # the timer's turn, or a part by itself
        entry = R.choice(("tcp_tx",) * 8 + ("tcp_reset", "tcp_sums"))
        if entry == "tcp_sums": x2 = len(f) - 34
        else:
            f = bytearray(f)
            if e.V6 and R.random() < .5: f[12:14] = b"\x86\0"    # (a client over IPv6, as `tcp6` left its frame: what `.Lpump` asks TSO of)
            put(f, e.P_SEQ, 4, nxt + d); put(f, e.P_ACK, 4, ack0 + a)
            f[e.P_MORE] = R.choice((0, 1)); f[e.P_EV] = R.choice((0, e.E_RTO, e.E_RTO, e.E_ACK, e.E_DUP, e.E_DUP, R.randrange(32)))
            put(f, e.P_ADV, 4, R.choice((0, 1, txm, 3 * txm, 1 << 14, 1 << 16, R.getrandbits(18), 2001, 101, 1 << 15)))
    put(sc, e.RXLEN, 4, rx)
    mem["fr"] = bytearray(bytes(f[:2048]) + R.randbytes(2048 - len(f[:2048])))
    if entry != "tcp_tx" and entry != "tcp_reset" and entry != "tcp_sums" and k >= .13:
        put(mem["fr"], e.P_ADV, 4, R.getrandbits(32))
    # what the routines give
    kind = R.choice(("have",) * (12 if good else 4) + ("room", "room", "none"))
    plan["find"] = {"have": (0, SLA), "room": (1, SLA), "none": (1, 0)}[kind]
    plan["csum"] = R.choice((0,) * 40 + (0x8000, 0x100, 1, 0xffff))
    plan["hold"] = R.choice((1,) * 20 + (0,))
    plan["ackno"] = R.choice((None, None, nxt + d & M32, R.getrandbits(32)))
    if plan["ackno"] is None: del plan["ackno"]
    plan["ckx"] = R.choice((0, 0, 0, R.getrandbits(32) | 0x40, R.getrandbits(32) & ~e.HINT | 1, 1 << 14))
    plan["sm"] = (lambda: R.random() < .5) if tls else 0
    plan["hsbuf"] = lambda: R.random() < .1
    plan["record"] = lambda: R.random() < .15
    plan["ooent"] = lambda: R.random() < .4
    plan["flight"] = R.choice((0, 1, 127, 600, 3000))
    plan["handshake_pokes"] = lambda m: ((SLA + e.C_ST, 1, 4),) if R.random() < .8 else ((SLA + e.C_FLG, m.slot[e.C_FLG] | e.F_CLOSED, 1),)
    plan["record_pokes"] = lambda m: ((SLA + e.C_FLG, m.slot[e.C_FLG] | e.F_CLOSED, 1),) if R.random() < .1 else ()
    plan["sendrun_pokes"] = lambda m: ((SLA + e.C_SND, m.Cg(e.C_SND, 4) + R.choice((1, txm, 3 * txm, 40000)), 4),
                                       (e.FRA + e.P_EV, m.fr[e.P_EV] | e.E_SENT, 1))
    plan["sendseg_pokes"] = lambda m: ((e.FRA + e.P_EV, m.fr[e.P_EV] | R.choice((0, e.E_SENT)), 1),
                                       (SLA + e.C_SND, m.Cg(e.C_SND, 4) + R.choice((0, 0, 1)), 4))
    # a segment kept for later, where the client's next byte will or will not be
    put(mem["oo"], e.OO_SEQ, 4, nxt + R.choice((0, n, n, n, n - 1, n - 3, n + 1, n - 40, d + n)))
    put(mem["oo"], e.OO_LEN, 4, R.choice((0, 1, 3, 40, 200)))
    mem["oo"][e.OO_FIN] = R.choice((0, 0, 1))
    mem["oo"][e.OO_DATA:] = (records(R, 240, st) if tls else lines(R, 240))
    if R.random() < .85: sc[e.CLAIMQ:e.CLAIMQ + 8] = sl[0:8]    # (the slot as `find` saw it; or it has changed since)
    return entry, x2, mem, plan

ENTRY = {"tcp": "tcp", "tcp_tx": "tx", "tcp_reset": "reset", "tcp_sums": "sums"}
FIELD = dict(x0=1, x1=2, x2=3, x3=4, x4=5, x4b=5, x19=6, x24=7)

def run(U, seed, n, show=3):
    """n cases in one QEMU: failures. (Routines that are one address are one routine here:
    send.s's `sendseg` and `sendrun`.)"""
    e, R, r = Env(U), random.Random(seed), U.Run()
    b = lambda frm, to: struct.pack("<I", 0x14000000 | (to - frm >> 2 & 0x3ffffff))
    for i, name in enumerate(MOCK): r.call("copy", U.sym(name), r.data(b(U.sym(name), U.sym("tmk") + 8 * i)), 4)
    for name, to in (("txbuf", "tmtxb"), ("txgo", "tmtxg")): r.call("copy", U.sym(name), r.data(b(U.sym(name), U.sym(to))), 4)
    r.call("copy", e.TMKA + 0x200, r.data(struct.pack("<32I", *[KEEP.get(n, 0) for n in MOCK] + [0] * (32 - len(MOCK)))), 128)
    cases, skipped = [], 0
    while len(cases) < n:
        entry, x2, mem, plan = case(e, R)
        m = Model(e, mem, plan)
        m.ecx0, m.ebp0 = x2, SLA if entry in ("tcp_tx", "tcp_reset") else 0
        try: m.run(ENTRY[entry])
        except Ret: skipped += 1; continue
        sc = mem["sc"]
        script = r.data(b"".join(m.script) + struct.pack("<13Q", 32, *[0] * 12))
        sets = [(e.FRA, mem["fr"]), (e.BSS, sc[:0xe0]), (e.BSS + e.HKO, sc[e.HKO:e.HKO + 16]), (e.BSS + e.MAC, sc[e.MAC:e.MAC + 8]),
                *([(e.BSS + e.TSO, sc[e.TSO:e.TSO + 1])] if e.TSO is not None else []),
                (SLA, mem["slot"]), (HSA, mem["hs"]), (OOA, mem["oo"]), (e.OBA, mem["ob"][:4608]), (TMA, mem["tmt"]),
                (TXA, bytes(64)), (e.TMKA, struct.pack("<6Q", script, LOGA, TXA, 0, 0, 0))]
        r.call("tcpl", r.data(b"".join(struct.pack("<3Q", a, r.data(d), len(d)) for a, d in sets) + bytes(8)))
        c = r.call("ttcp", 0, 0, x2, 0, 0, 0, 0, U.sym(entry), s={24: m.ebp0 or 0xbad0bad0bad})
        want = [(e.FRA, m.fr), (e.BSS, m.sc[:0xe0]), (SLA, m.slot), (HSA, m.hs), (OOA, m.oo), (e.OBA, m.ob[:4608]),
                (TMA, m.tmt), (TXA, m.tx[:42]), (e.TMKA + 8, struct.pack("<3Q", LOGA + 64 * len(m.log), TXA, m.txgo or 0)[:20]),
                (LOGA, bytes(64 * len(m.log)))]
        at, gl = GATH, b""
        for a, d in want:
            gl += struct.pack("<3Q", at, a, len(d))
            at += len(d)
        g = r.call("tcpl", r.data(gl + bytes(8)), dump=(GATH, at - GATH))
        cases.append((entry, m, c, g, want))
    assert len(r.blob) < U.OUT - U.IN - (1 << 20), "too many cases for one run: their memory reaches the results"
    bad = r.run(timeout=300)
    for i, (entry, m, c, g, want) in enumerate(cases):
        why, got, at = [], r.res[g][2], 0
        if r.res[c][0]: why.append("x19-x23 not kept" if r.res[c][0] == 1 else "more calls than the model's")
        for (a, d), what in zip(want, ("FR", "scalars", "slot", "handshake buffer", "early segment", "OB", "TMT", "sent frame", "calls, txgo", "log")):
            have = got[at:at + len(d)]
            at += len(d)
            if what == "log":
                for j, (name, w) in enumerate(m.log):
                    q = struct.unpack_from("<8Q", have, 64 * j)
                    if U.sym(MOCK[q[0]]) != U.sym(name): why.append("call %d is %s, not %s" % (j, MOCK[q[0]], name)); break
                    for k, v in w.items():
                        x = q[FIELD[k]] & (255 if k == "x4b" else -1)
                        if x != v: why.append("call %d, %s: %s = %x, not %x" % (j, name, k, x, v))
            elif have != bytes(d):
                o = next(j for j in range(len(d)) if have[j] != d[j])
                why.append("%s at %#x: %s, not %s" % (what, o, have[o:o + 8].hex(), bytes(d[o:o + 8]).hex()))
        if why:
            bad += 1
            if bad <= show: print("FAIL tcp case %d of seed %d (%s; the model's calls: %s):\n  %s" % (
                i, seed, entry, " ".join(n for n, w in m.log), "\n  ".join(why[:6])))
    return bad, skipped, cases
