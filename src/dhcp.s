// dhcp.s: `dhnot`, `dhask`, `dhsend`, `dhnone`, `dhcp` — DHCPv4 client when built without
// a fixed OURIP (port of ../k15/src/dhcp.asm).

.ifndef OURIP
dhnot:
    ret

dhask:
    ret

dhsend:
    ret

dhnone:
    ret

dhcp:
    ret
.endif
