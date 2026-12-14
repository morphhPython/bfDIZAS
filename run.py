#!/usr/bin/env python3
"""run.py - feed a CHIP-8 ROM through disasm.bf and print the listing.

    python3 run.py demo.ch8

Uses the compiled C interpreter when a C compiler is available (builds it on
first use), otherwise falls back to interp.py.
"""
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DISASM = os.path.join(HERE, 'disasm.bf')


def build_interp():
    src = os.path.join(HERE, 'interp.c')
    exe = os.path.join(HERE, 'interp')
    cc = shutil.which('cc') or shutil.which('gcc') or shutil.which('clang')
    if not cc:
        return None
    if (not os.path.exists(exe)
            or os.path.getmtime(exe) < os.path.getmtime(src)):
        subprocess.run([cc, '-O2', '-o', exe, src], check=True)
    return exe


def disassemble(rom):
    if len(rom) % 2:
        rom += b'\x00'
    n = len(rom) // 2
    data = bytes([(n >> 8) & 255, n & 255]) + rom
    if not os.path.exists(DISASM):
        sys.stderr.write('disasm.bf missing - run: python3 gen.py\n')
        raise SystemExit(2)
    exe = build_interp()
    if exe:
        return subprocess.run([exe, DISASM], input=data,
                              stdout=subprocess.PIPE, check=True).stdout
    import interp
    return interp.run(open(DISASM, 'rb').read(), data)


def main():
    if len(sys.argv) != 2:
        sys.stderr.write('usage: run.py ROM\n')
        return 2
    rom = open(sys.argv[1], 'rb').read()
    sys.stdout.buffer.write(disassemble(rom))
    return 0


if __name__ == '__main__':
    sys.exit(main())
