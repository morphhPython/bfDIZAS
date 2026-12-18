#!/usr/bin/env python3
"""selftest.py - checks the analysis layer against a hand-built ROM.

Builds a small CHIP-8 program that exercises calls, loops, a computed
jump into a stub table, a sprite and a string, then asserts the analyzer
recovers all of it. Runs with the Python decoder by default; pass --bf to
force the brainfuck decoder as well.

    python3 selftest.py
    python3 selftest.py --bf
"""
import json
import sys

import analysis
import chip8
import decompiler
import diff as diffmod
import emulator


def build_rom():
    mem = bytearray(b'\xff' * 0x400)  # 0xFFFF filler decodes as DW -> data

    def put(addr, mnem, ops):
        w = chip8.encode(mnem, ops)
        assert w is not None, (mnem, ops)
        off = addr - 0x200
        mem[off:off + 2] = w.to_bytes(2, 'big')

    code = [
        (0x200, 'LD', ['V0', '00']),
        (0x202, 'LD', ['V1', '03']),
        (0x204, 'CALL', ['230']),
        (0x206, 'LD', ['I', '340']),
        (0x208, 'LD', ['V2', '00']),
        (0x20A, 'ADD', ['V2', '01']),
        (0x20C, 'SE', ['V2', '20']),
        (0x20E, 'JP', ['20A']),
        (0x210, 'LD', ['V0', '02']),
        (0x212, 'JP', ['V0', '300']),
        (0x214, 'JP', ['200']),
        (0x216, 'RET', []),
        (0x218, 'RET', []),
        (0x21A, 'LD', ['I', '320']),
        (0x21C, 'DRW', ['V0', 'V1', '3']),
        (0x21E, 'LD', ['F', 'V0']),
        (0x220, 'LD', ['V3', '00']),
        (0x222, 'ADD', ['V3', '01']),
        (0x224, 'SE', ['V3', '05']),
        (0x226, 'JP', ['222']),
        (0x228, 'RET', []),
        (0x22A, 'RET', []),
        (0x22C, 'RET', []),
        (0x22E, 'RET', []),
        (0x230, 'LD', ['V4', '00']),
        (0x232, 'CALL', ['21A']),
        (0x234, 'LD', ['V5', '07']),
        (0x236, 'ADD', ['V5', '01']),
        (0x238, 'SE', ['V5', '0A']),
        (0x23A, 'JP', ['236']),
        (0x23C, 'RET', []),
        (0x23E, 'RET', []),
    ]
    for addr, mnem, ops in code:
        put(addr, mnem, ops)

    # stub table reached only through `JP V0, 300`
    put(0x300, 'JP', ['21A'])
    put(0x302, 'JP', ['230'])

    mem[0x320 - 0x200:0x320 - 0x200 + 3] = bytes([0xFF, 0x81, 0xFF])
    string = b'HELLO, CHIP-8!'
    mem[0x340 - 0x200:0x340 - 0x200 + len(string)] = string
    return bytes(mem)


def check(cond, what):
    if not cond:
        raise AssertionError(what)
    print('  ok  ' + what)


def run(decoder='py'):
    rom = build_rom()
    db = analysis.Database(rom, decoder=decoder, path='selftest.ch8')
    print('decoder=%s  code=%d funcs=%d blocks=%d loops=%d' % (
        decoder, len(db.code), len(db.funcs), len(db.blocks),
        sum(len(f.loops) for f in db.funcs.values())))

    check(0x200 in db.funcs and db.funcs[0x200].name == 'main', 'entry is main')
    check(0x230 in db.funcs, 'CALL target 230 found as function')
    check(0x21A in db.code and 0x230 in db.code, 'stub table targets are code')
    check(0x300 in db.code and 0x302 in db.code, 'stub table itself is code')
    check(0x212 in db.jump_tables and len(db.jump_tables[0x212]) == 2,
          'computed jump table resolved')
    check(any(s.text == 'HELLO, CHIP-8!' for s in db.strings), 'string found')
    check(0x320 in db.data_items and db.data_items[0x320].kind == 'sprite',
          'sprite typed at 0x320')
    check(all(f.loops for s, f in db.funcs.items() if f.body and s != 0x300),
          'natural loops detected in every real function')
    check(db.xrefs.get(0x20A), 'back-edge xref recorded')
    check(db.xrefs.get(0x340), 'data xref to string recorded')

    text = db.render_listing()
    check('main  0x200' in text, 'listing has function header')
    check('HELLO, CHIP-8!' in text, 'listing renders string')
    check('spr_320' in text, 'listing names sprite')

    js = db.to_json()
    json.dumps(js)
    check(js['functions'] and js['instructions'], 'json serializes')
    check('digraph cfg' in db.to_dot_cfg(0x200), 'cfg dot')
    check('digraph calls' in db.to_dot_calls(), 'call graph dot')

    pseudo = decompiler.decompile(db)
    check('void main(void)' in pseudo, 'pseudo-C main')
    check('while (1)' in pseudo, 'pseudo-C loop')
    check('if (' in pseudo, 'pseudo-C conditional')
    check('switch (V0)' in pseudo, 'pseudo-C switch from stub table')
    check('sub_230();' in pseudo, 'pseudo-C call')

    tr = emulator.Chip8(rom).run(20_000)
    check(tr.cycles > 100 and 0x200 in tr.executed, 'emulator executes entry')
    check(0x230 in tr.executed, 'emulator reaches called function')
    check(0x21A in tr.executed, 'emulator follows computed jump')

    same = diffmod.compare(rom, rom, decoder=decoder)
    check(same['changed'] == 0 and same['similarity'] == 100.0, 'diff identical')
    mutated = bytearray(rom)
    mutated[0x20A - 0x200 + 1] ^= 0x01
    res = diffmod.compare(rom, bytes(mutated), decoder=decoder)
    check(res['changed'] == 1, 'diff sees one changed word')
    return db


def main():
    decoders = ['py', 'bf'] if '--bf' in sys.argv else ['py']
    for d in decoders:
        print('== decoder', d)
        run(d)
    print('SELFTEST OK')
    return 0


if __name__ == '__main__':
    sys.exit(main())
