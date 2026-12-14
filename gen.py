#!/usr/bin/env python3
"""gen.py - emits disasm.bf: a CHIP-8 disassembler written in brainfuck.

Input protocol (prepared by run.py):
    byte 0: instruction count high
    byte 1: instruction count low
    bytes:  raw CHIP-8 program, two bytes per instruction

Output: one line per instruction, e.g.

    200: CLS
    202: LD V0, 05
    204: DRW V1, V2, 3

Decoding follows the standard CHIP-8 opcode map; everything outside the map
prints as DW nnnn.
"""
import sys
from bfgen import BF


def build():
    g = BF()
    C = g.cell

    for nm in ('countH', 'countL', 'b', 'n1v', 'n1g', 'n2v', 'n2g',
               'n3v', 'n3g', 'n4v', 'n4g', 'lc'):
        C(nm)
    for i in range(12):
        C('a%d' % i)

    # ---- operand printers ----
    def pv(n):
        g.pstr("V")
        g.print_nib(C(n + 'v'), C(n + 'g'))

    def pnn():
        g.print_nib(C('n3v'), C('n3g'))
        g.print_nib(C('n4v'), C('n4g'))

    def pnnn():
        g.print_nib(C('n2v'), C('n2g'))
        pnn()

    def pn():
        g.print_nib(C('n4v'), C('n4g'))

    def pfour():
        g.print_nib(C('n1v'), C('n1g'))
        pnnn()

    def xy():
        g.pstr(", ")
        pv('n3')

    def dw():
        g.pstr("DW ")
        pfour()

    # ---- opcode cases ----
    def c0():
        def sys_():
            g.pstr("SYS ")
            pnnn()

        def n4_0():
            g.pstr("CLS")

        def n4_e():
            g.pstr("RET")

        def n3_e():
            g.dispatch(C('n4v'), [(0x0, n4_0), (0xE, n4_e)], sys_)

        def n2_0():
            g.dispatch(C('n3v'), [(0xE, n3_e)], sys_)

        g.dispatch(C('n2v'), [(0x0, n2_0)], sys_)

    def c1():
        g.pstr("JP ")
        pnnn()

    def c2():
        g.pstr("CALL ")
        pnnn()

    def c3():
        g.pstr("SE ")
        pv('n2')
        g.pstr(", ")
        pnn()

    def c4():
        g.pstr("SNE ")
        pv('n2')
        g.pstr(", ")
        pnn()

    def pair_se():
        g.pstr("SE ")
        pv('n2')
        xy()

    def c5():
        g.if_eq_else(C('n4v'), 0x0, pair_se, dw)

    def c6():
        g.pstr("LD ")
        pv('n2')
        g.pstr(", ")
        pnn()

    def c7():
        g.pstr("ADD ")
        pv('n2')
        g.pstr(", ")
        pnn()

    def c8():
        def alu(name, both):
            def f():
                g.pstr(name + " ")
                pv('n2')
                if both:
                    xy()
            return f

        g.dispatch(C('n4v'), [
            (0x0, alu("LD", True)),
            (0x1, alu("OR", True)),
            (0x2, alu("AND", True)),
            (0x3, alu("XOR", True)),
            (0x4, alu("ADD", True)),
            (0x5, alu("SUB", True)),
            (0x6, alu("SHR", False)),
            (0x7, alu("SUBN", True)),
            (0xE, alu("SHL", False)),
        ], dw)

    def pair_sne():
        g.pstr("SNE ")
        pv('n2')
        xy()

    def c9():
        g.if_eq_else(C('n4v'), 0x0, pair_sne, dw)

    def cA():
        g.pstr("LD I, ")
        pnnn()

    def cB():
        g.pstr("JP V0, ")
        pnnn()

    def cC():
        g.pstr("RND ")
        pv('n2')
        g.pstr(", ")
        pnn()

    def cD():
        g.pstr("DRW ")
        pv('n2')
        g.pstr(", ")
        pv('n3')
        g.pstr(", ")
        pn()

    def cE():
        def skp():
            g.pstr("SKP ")
            pv('n2')

        def sknp():
            g.pstr("SKNP ")
            pv('n2')

        def n3_9():
            g.dispatch(C('n4v'), [(0xE, skp)], dw)

        def n3_A():
            g.dispatch(C('n4v'), [(0x1, sknp)], dw)

        g.dispatch(C('n3v'), [(0x9, n3_9), (0xA, n3_A)], dw)

    def cF():
        def n3_0():
            def ld_dt():
                g.pstr("LD ")
                pv('n2')
                g.pstr(", DT")

            def ld_k():
                g.pstr("LD ")
                pv('n2')
                g.pstr(", K")

            g.dispatch(C('n4v'), [(0x7, ld_dt), (0xA, ld_k)], dw)

        def n3_1():
            def dt_vx():
                g.pstr("LD DT, ")
                pv('n2')

            def st_vx():
                g.pstr("LD ST, ")
                pv('n2')

            def add_i():
                g.pstr("ADD I, ")
                pv('n2')

            g.dispatch(C('n4v'), [(0x5, dt_vx), (0x8, st_vx),
                                  (0xE, add_i)], dw)

        def n3_2():
            def ld_f():
                g.pstr("LD F, ")
                pv('n2')
            g.dispatch(C('n4v'), [(0x9, ld_f)], dw)

        def n3_3():
            def ld_b():
                g.pstr("LD B, ")
                pv('n2')
            g.dispatch(C('n4v'), [(0x3, ld_b)], dw)

        def n3_5():
            def ld_i_vx():
                g.pstr("LD [I], ")
                pv('n2')
            g.dispatch(C('n4v'), [(0x5, ld_i_vx)], dw)

        def n3_6():
            def ld_vx_i():
                g.pstr("LD ")
                pv('n2')
                g.pstr(", [I]")
            g.dispatch(C('n4v'), [(0x5, ld_vx_i)], dw)

        g.dispatch(C('n3v'), [(0x0, n3_0), (0x1, n3_1), (0x2, n3_2),
                              (0x3, n3_3), (0x5, n3_5), (0x6, n3_6)], dw)

    # ---- per-instruction driver ----
    def print_addr():
        for grp in (('a8', 'a9', 'a10', 'a11'),
                    ('a4', 'a5', 'a6', 'a7'),
                    ('a0', 'a1', 'a2', 'a3')):
            g.print_addr_digit([C(x) for x in grp])

    def inc_addr():
        g.inc_bits([C('a%d' % i) for i in range(1, 12)], None)

    def process():
        print_addr()
        g.pstr(": ")
        g.go('b')
        g.emit(',')
        g.divmod('b', C('n2v'), C('n2g'), C('n1v'), C('n1g'))
        g.go('b')
        g.emit(',')
        g.divmod('b', C('n4v'), C('n4g'), C('n3v'), C('n3g'))
        g.dispatch(C('n1v'), [
            (0x0, c0), (0x1, c1), (0x2, c2), (0x3, c3), (0x4, c4),
            (0x5, c5), (0x6, c6), (0x7, c7), (0x8, c8), (0x9, c9),
            (0xA, cA), (0xB, cB), (0xC, cC), (0xD, cD), (0xE, cE),
            (0xF, cF),
        ], dw)
        g.pchar('\n')
        inc_addr()

    # ---- entry ----
    g.set(C('a9'), 1)          # start at 0x200
    g.go('countH')
    g.emit(',')
    g.go('countL')
    g.emit(',')
    g.set(C('lc'), 1)
    g.go('lc')
    g.emit('[')
    zh = g.eqflag(C('countH'), 0)
    zl = g.eqflag(C('countL'), 0)
    z = g.tmp()
    g.set(z, 0)
    g.on_bit(zh, lambda: g.on_bit(zl, lambda: g.set(z, 1)))
    g.free(zh)
    g.free(zl)
    g.on_bit(z, lambda: g.set(C('lc'), 0))
    nz = g.tmp()
    g.set(nz, 1)
    g.on_bit(z, lambda: g.set(nz, 0))
    g.on_bit(nz, process)

    def dec():
        def at_zero():
            g.set(C('countL'), 255)
            g.add(C('countH'), -1)

        def above_zero():
            g.add(C('countL'), -1)

        g.if_eq_else(C('countL'), 0, at_zero, above_zero)

    g.on_bit(nz, dec)
    g.free(nz)
    g.free(z)
    g.go('lc')
    g.emit(']')
    return g


if __name__ == '__main__':
    prog = build()
    out = sys.argv[1] if len(sys.argv) > 1 else 'disasm.bf'
    text = prog.text()
    with open(out, 'w') as f:
        f.write(text)
    print('%s: %d brainfuck commands, %d tape cells' %
          (out, sum(text.count(c) for c in '><+-.,[]'), prog.n))
