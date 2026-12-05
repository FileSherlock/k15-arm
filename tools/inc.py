#!/usr/bin/env python3
"""inc.py IN OUT: a NASM include of data and numbers, as GNU as reads it.

k15's tools (tools/gen.py, tools/pack.py) say what they have for the assembler in NASM's
syntax. This says the same to `as`, line by line:

    ; a comment                 // a comment
    global X                    .globl X
    %assign X 5                 .set X, 5
    X equ $ - Y                 .equ X, . - Y
    X: db 1,2,"ab",3            X: .byte 1,2; .ascii "ab"; .byte 3
    dw, dd, dq                  .hword, .long, .quad (aligned no more than NASM's are)
    align 8                     .balign 8 (the gap holds zeros, not NASM's 0x90)

Numbers and operators stay as they are (decimal and 0x.. are the same to both). Any other
line stops it with an error, and nothing is written: what is translated is data, never
code. OUT is for no more eyes than IN is (regs.inc holds the private key: its owner's only).
"""
import os
import re
import sys

DATA = {"db": ".byte", "dw": ".hword", "dd": ".long", "dq": ".quad"}
NAME = r"[A-Za-z_.][\w.]*"
STR = "\"[^\"]*\"|'[^']*'"
LINE = re.compile(rf"((?:{STR}|[^;\"'])*)(?:;(.*))?")       # what a line says, and its comment
FORMS = [(re.compile(pattern, re.I), form) for pattern, form in (
    (rf"global\s+({NAME}(?:\s*,\s*{NAME})*)", lambda m: ".globl " + m[1]),
    (rf"%assign\s+({NAME})\s+(.+)", lambda m: f".set {m[1]}, {expr(m[2])}"),
    (rf"({NAME})\s+equ\s+(.+)", lambda m: f".equ {m[1]}, {expr(m[2])}"),
    (r"align\s+([^,]+)", lambda m: ".balign " + expr(m[1])),
    (rf"({NAME}):", lambda m: m[1] + ":"),
    (rf"(?:({NAME}):?\s+)?(d[bwdq])\s+(.+)", lambda m: (m[1] + ": " if m[1] else "") + data(m[2].lower(), m[3])),
)]


def expr(e):
    """A number as NASM writes it: `$` is where we are."""
    if re.search(STR, e):
        raise ValueError
    return re.sub(r"(?<![\w$.])\$(?![\w$])", ".", e.strip())


def data(d, operands):
    """db's strings become .ascii, and what stands between them stays a list."""
    parts = re.findall(rf"(?:{STR}|[^,\"'])+|,", operands)
    if len(parts) % 2 == 0 or "," in parts[::2]:
        raise ValueError                                    # a comma with nothing before or behind it
    out, run = [], []
    for op in map(str.strip, parts[::2]):
        if d == "db" and re.fullmatch(STR, op):
            out += [".byte " + ",".join(run)] * bool(run)
            out.append('.ascii "%s"' % op[1:-1].replace("\\", "\\\\").replace('"', '\\"'))
            run = []
        elif not op or "$" in op:                           # (`$` is the line's start, `.` the number's own place)
            raise ValueError
        else:
            run.append(expr(op))
    return "; ".join(out + [DATA[d] + " " + ",".join(run)] * bool(run))


def convert(line):
    m = LINE.fullmatch(line.strip())
    if not m:
        raise ValueError
    said, comment = m[1].strip(), "" if m[2] is None else "//" + m[2]
    for pattern, form in FORMS if said else ():
        if found := pattern.fullmatch(said):
            said = form(found)
            break
    else:
        if said:
            raise ValueError
    return (said + " " + comment).strip()


def main(src, dst):
    out = [f"// {os.path.basename(src)} as GNU as reads it (tools/inc.py)"]
    for n, line in enumerate(open(src, encoding="latin-1"), 1):
        try:
            out.append(convert(line))
        except ValueError:
            sys.exit(f"inc.py: {src}:{n}: neither data nor a number: {line.strip()[:60]}")
    mode = os.stat(src).st_mode & 0o777
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    os.fchmod(fd, os.fstat(fd).st_mode & mode)              # (one that was there before, too)
    with os.fdopen(fd, "w", encoding="latin-1") as f:
        f.write("\n".join(out) + "\n")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__.split("\n")[0])
    main(*sys.argv[1:])
