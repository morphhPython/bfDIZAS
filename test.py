#!/usr/bin/env python3
"""test.py - differential test: disasm.bf vs reference.py.

    python3 test.py [count] [seed]

Builds a corpus that covers every (n1, n4) pair with random middle nibbles,
plus random opcodes, and requries byte-identical output.
"""
import random
import sys

from reference import disasm
from run import disassemble


def corpus(count, rng):
    ops = []
    # every high/low nibble combination, random middle
    for n1 in range(16):
        for n4 in range(16):
            n2 = rng.randrange(16)
            n3 = rng.randrange(16)
            ops.append((n1 << 12) | (n2 << 8) | (n3 << 4) | n4)
    while len(ops) < count:
        ops.append(rng.randrange(0x10000))
    rng.shuffle(ops)
    return ops


def main():
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 1024
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    start = int(sys.argv[3]) if len(sys.argv) > 3 else None
    count = min(count, 1792)  # 12-bit address space: 0x200..0xFFF
    rng = random.Random(seed)
    if start is not None:
        ops = list(range(start, min(start + count, 0x10000)))
    else:
        ops = corpus(count, rng)
    rom = b''.join(o.to_bytes(2, 'big') for o in ops)
    want = disasm(rom).encode()
    got = disassemble(rom)
    if want == got:
        print('OK: %d instructions match (%d opcodes, seed %d)' %
              (count, len(ops), seed))
        return 0
    wl = want.decode('latin-1').splitlines()
    gl = got.decode('latin-1').splitlines()
    for i in range(max(len(wl), len(gl))):
        a = wl[i] if i < len(wl) else '<missing>'
        b = gl[i] if i < len(gl) else '<missing>'
        if a != b:
            print('MISMATCH line %d' % i)
            print('  opcode  %04X' % ops[i])
            print('  want    %r' % a)
            print('  got     %r' % b)
            return 1
    return 1


if __name__ == '__main__':
    sys.exit(main())
