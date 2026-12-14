#!/usr/bin/env python3
"""interp.py - brainfuck interpreter, 8-bit wrapping cells.

run.py prefers the compiled interp.c; this module is the no-compiler path and
the library the differential tests use.
"""
import sys

TAPE = 65536


def prepare(src):
    if isinstance(src, bytes):
        src = src.decode('latin-1')
    ops = [ord(c) for c in src if c in '><+-.,[]']
    n = len(ops)
    jump = [0] * n
    stk = []
    for i, c in enumerate(ops):
        if c == 0x5b:
            stk.append(i)
        elif c == 0x5d:
            if not stk:
                raise SyntaxError('unmatched ] at %d' % i)
            j = stk.pop()
            jump[i] = j
            jump[j] = i
    if stk:
        raise SyntaxError('unmatched [ at %d' % stk[-1])
    return ops, jump


def run(src, data, tape_size=TAPE):
    ops, jump = prepare(src)
    tape = [0] * tape_size
    out = bytearray()
    m = len(ops)
    ip = 0
    p = 0
    ii = 0
    inlen = len(data)
    L = 0x3c
    R = 0x3e
    INC = 0x2b
    DEC = 0x2d
    DOT = 0x2e
    COM = 0x2c
    LB = 0x5b
    while ip < m:
        c = ops[ip]
        if c == R:
            p = (p + 1) % tape_size
        elif c == L:
            p = (p + tape_size - 1) % tape_size
        elif c == INC:
            tape[p] = (tape[p] + 1) & 255
        elif c == DEC:
            tape[p] = (tape[p] - 1) & 255
        elif c == DOT:
            out.append(tape[p])
        elif c == COM:
            tape[p] = data[ii] if ii < inlen else 0
            ii += 1
        elif c == LB:
            if not tape[p]:
                ip = jump[ip]
        else:
            if tape[p]:
                ip = jump[ip]
        ip += 1
    return bytes(out)


def main():
    if len(sys.argv) != 2:
        sys.stderr.write('usage: interp.py program.bf < input\n')
        return 2
    code = open(sys.argv[1], 'rb').read()
    sys.stdout.buffer.write(run(code, sys.stdin.buffer.read()))
    return 0


if __name__ == '__main__':
    sys.exit(main())
