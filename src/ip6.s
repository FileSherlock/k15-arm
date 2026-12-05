// ip6.s: `tcp6`, `nd`, `our6` — IPv6 TCP dispatch and Neighbor Discovery when built
// with OURIP6 (port of ../k15/src/ip6.asm).

.ifdef OURIP6
tcp6:
    ret

nd:
    ret

our6:
    ret
.endif
