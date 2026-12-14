#!/usr/bin/env python3
"""reference.py - CHIP-8 disassembler in Python, same output format as
disasm.bf. Used by test.py to diff the brainfuck implementation byte for
byte.

    python3 reference.py demo.ch8
"""
import sys


def disasm(rom):
    if len(rom) % 2:
        rom += b'\x00'
    out = []
    addr = 0x200
    for i in range(0, len(rom), 2):
        op = (rom[i] << 8) | rom[i + 1]
        n1, n2, n3, n4 = (op >> 12) & 15, (op >> 8) & 15, (op >> 4) & 15, op & 15
        nnn = op & 0xFFF
        nn = op & 0xFF
        vx = 'V%X' % n2
        vy = 'V%X' % n3

        if n1 == 0x0:
            if op == 0x00E0:
                s = 'CLS'
            elif op == 0x00EE:
                s = 'RET'
            else:
                s = 'SYS %03X' % nnn
        elif n1 == 0x1:
            s = 'JP %03X' % nnn
        elif n1 == 0x2:
            s = 'CALL %03X' % nnn
        elif n1 == 0x3:
            s = 'SE %s, %02X' % (vx, nn)
        elif n1 == 0x4:
            s = 'SNE %s, %02X' % (vx, nn)
        elif n1 == 0x5:
            s = ('SE %s, %s' % (vx, vy)) if n4 == 0 else 'DW %04X' % op
        elif n1 == 0x6:
            s = 'LD %s, %02X' % (vx, nn)
        elif n1 == 0x7:
            s = 'ADD %s, %02X' % (vx, nn)
        elif n1 == 0x8:
            names = {0x0: 'LD', 0x1: 'OR', 0x2: 'AND', 0x3: 'XOR',
                     0x4: 'ADD', 0x5: 'SUB', 0x7: 'SUBN'}
            if n4 in names:
                s = '%s %s, %s' % (names[n4], vx, vy)
            elif n4 == 0x6:
                s = 'SHR %s' % vx
            elif n4 == 0xE:
                s = 'SHL %s' % vx
            else:
                s = 'DW %04X' % op
        elif n1 == 0x9:
            s = ('SNE %s, %s' % (vx, vy)) if n4 == 0 else 'DW %04X' % op
        elif n1 == 0xA:
            s = 'LD I, %03X' % nnn
        elif n1 == 0xB:
            s = 'JP V0, %03X' % nnn
        elif n1 == 0xC:
            s = 'RND %s, %02X' % (vx, nn)
        elif n1 == 0xD:
            s = 'DRW %s, %s, %X' % (vx, vy, n4)
        elif n1 == 0xE:
            if n3 == 0x9 and n4 == 0xE:
                s = 'SKP %s' % vx
            elif n3 == 0xA and n4 == 0x1:
                s = 'SKNP %s' % vx
            else:
                s = 'DW %04X' % op
        else:
            fx = {
                (0x0, 0x7): 'LD %s, DT' % vx,
                (0x0, 0xA): 'LD %s, K' % vx,
                (0x1, 0x5): 'LD DT, %s' % vx,
                (0x1, 0x8): 'LD ST, %s' % vx,
                (0x1, 0xE): 'ADD I, %s' % vx,
                (0x2, 0x9): 'LD F, %s' % vx,
                (0x3, 0x3): 'LD B, %s' % vx,
                (0x5, 0x5): 'LD [I], %s' % vx,
                (0x6, 0x5): 'LD %s, [I]' % vx,
            }
            s = fx.get((n3, n4), 'DW %04X' % op)
        out.append('%03X: %s\n' % (addr, s))
        addr += 2
    return ''.join(out)


def main():
    if len(sys.argv) != 2:
        sys.stderr.write('usage: reference.py ROM\n')
        return 2
    rom = open(sys.argv[1], 'rb').read()
    sys.stdout.write(disasm(rom))
    return 0


if __name__ == '__main__':
    sys.exit(main())
