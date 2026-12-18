#!/usr/bin/env python3
"""analyze.py - IDA-style static analysis for CHIP-8 on top of disasm.bf.

The brainfuck program decodes every instruction. This front-end adds the
analysis a real disassembler gives you around it:

  recursive descent from 0x200, jump-table resolution, basic blocks,
  dominators, natural loops, code/data separation, sprite and string
  typing, bidirectional xrefs, function detection, call graphs, pseudocode,
  persistence and ROM diffing.

    python3 analyze.py rom.ch8                 annotated listing
    python3 analyze.py rom.ch8 --funcs         function table
    python3 analyze.py rom.ch8 --decompile     pseudo-C
    python3 analyze.py rom.ch8 --cfg           DOT control-flow graph
    python3 analyze.py rom.ch8 --calls         DOT call graph
    python3 analyze.py rom.ch8 --json          full database
    python3 analyze.py rom.ch8 --stats         summary
    python3 analyze.py rom.ch8 --emulate       trace coverage
    python3 analyze.py rom.ch8 --diff other    instruction diff
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import bfdb
import chip8
import decompiler
import diff as diffmod
import emulator
from analysis import Database
from chip8 import ENTRY

MODES = ('json', 'funcs', 'strings', 'xrefs', 'cfg', 'calls', 'decompile',
         'hex', 'stats', 'search', 'emulate', 'diff', 'listing')


def parse_addr(s):
    return int(s, 16)


def render_funcs(db):
    out = ['%-6s %-16s %5s %6s %3s %5s  %-22s %s' % (
        'ADDR', 'NAME', 'INSNS', 'BLOCKS', 'CC', 'LOOPS', 'TAGS', 'CALLS')]
    out.append('-' * 92)
    for start in sorted(db.funcs):
        fn = db.funcs[start]
        if not fn.body:
            continue
        out.append('%-6s %-16s %5d %6d %3d %5d  %-22s %s' % (
            '%03X' % start, db.label(start), fn.size, len(fn.blocks),
            fn.complexity, len(fn.loops), ','.join(sorted(fn.tags)) or '-',
            ', '.join(db.label(c) for c in sorted(fn.calls)) or '-'))
    out.append('')
    out.append('%d functions, %d instructions, %d blocks, %d loops' % (
        len([f for f in db.funcs.values() if f.body]), len(db.code),
        len(db.blocks), sum(len(f.loops) for f in db.funcs.values())))
    return '\n'.join(out) + '\n'


def render_strings(db):
    if not db.strings:
        return '; no strings\n'
    out = ['%-6s %5s  %s' % ('ADDR', 'LEN', 'TEXT')]
    out.append('-' * 60)
    for s in db.strings:
        out.append('%-6s %5d  "%s"' % ('%03X' % s.addr, s.length, s.text))
    return '\n'.join(out) + '\n'


def render_xrefs(db, addr):
    lines = ['xrefs to %03X (%s):' % (addr, db.label(addr))]
    xr = db.xrefs.get(addr, [])
    if not xr:
        lines.append('  (none)')
    for src, kind in xr:
        ins = db.insns.get(src)
        lines.append('  %03X  %-6s  %s' % (src, kind, ins.text if ins else ''))
    lines.append('')
    lines.append('xrefs from %03X:' % addr)
    for dst, lst in sorted(db.xrefs.items()):
        for src, kind in lst:
            if src == addr:
                lines.append('  %03X  %-6s  %s' % (dst, kind, db.label(dst)))
    if addr in db.insns:
        ins = db.insns[addr]
        extra = []
        if ins.target is not None:
            extra.append('target=%03X' % ins.target)
        if ins.data_ref is not None:
            extra.append('data=%03X' % ins.data_ref)
        if extra:
            lines.append('')
            lines.append('operands: ' + ' '.join(extra))
    if addr in db.comments:
        lines.append('comment: ' + db.comments[addr])
    return '\n'.join(lines) + '\n'


def render_hex(db, spec):
    if ':' in spec:
        a_s, n_s = spec.split(':', 1)
        start = int(a_s, 16)
        length = int(n_s, 16)
    else:
        start = int(spec, 16)
        length = 128
    start = max(ENTRY, start)
    end = min(db.end, start + length)
    lines = []
    for base in range(start, end, 16):
        chunk = db.rom[base - ENTRY:min(end, base + 16) - ENTRY]
        if not chunk:
            break
        hx = ' '.join('%02X' % b for b in chunk)
        txt = ''.join(chr(b) if 0x20 <= b < 0x7F else '.' for b in chunk)
        lines.append('%04X  %-47s  |%s|' % (base, hx, txt))
    return '\n'.join(lines) + '\n'


def render_stats(db):
    st = db.stats()
    lines = [
        'rom            %d bytes' % st['rom_bytes'],
        'instructions   %d' % st['instructions'],
        'code           %d' % st['code_insns'],
        'data bytes     %d' % st['data_bytes'],
        'functions      %d' % st['functions'],
        'blocks         %d' % st['blocks'],
        'loops          %d' % st['loops'],
        'strings        %d' % st['strings'],
        'jump tables    %d' % st['jump_tables'],
        'xrefs          %d' % st['xrefs'],
        'mnemonics      ' + ', '.join('%s %d' % kv for kv in st['mnemonics'].items()),
    ]
    return '\n'.join(lines) + '\n'


def render_search(db, query):
    hits = []
    if query.startswith('hex:'):
        pat = bytes.fromhex(query[4:].replace(' ', ''))
        for i in range(len(db.rom) - len(pat) + 1):
            if db.rom[i:i + len(pat)] == pat:
                hits.append((ENTRY + i, 'bytes ' + pat.hex()))
    else:
        q = query.lower()
        for a in sorted(db.insns):
            ins = db.insns[a]
            if q in ins.text.lower() or q in (db.names.get(a, '').lower()):
                hits.append((a, ins.text))
    if not hits:
        return '; no matches for %r\n' % query
    out = []
    for a, what in hits:
        out.append('%03X  %s' % (a, what))
    out.append('; %d matches' % len(hits))
    return '\n'.join(out) + '\n'


def run_emulation(db, cycles):
    vm = emulator.Chip8(db.rom)
    tr = vm.run(cycles)
    static = db.code
    new = sorted(a for a in tr.executed if a not in static)
    internal = sorted(a for a in tr.executed if a in static)
    lines = [
        '; emulation: halted=%s cycles=%d unique_pcs=%d' % (
            tr.halted, tr.cycles, len(tr.executed)),
        '; code covered: %d/%d static instructions' % (len(internal), len(static)),
        '; executed outside static code: %d' % len(new),
    ]
    if new:
        lines.append('; dynamic: ' + ', '.join('%03X' % a for a in new[:64]))
    if tr.data_reads:
        lines.append('; data reads: ' + ', '.join('%03X' % a for a in sorted(tr.data_reads)[:64]))
    if tr.data_writes:
        lines.append('; data writes: ' + ', '.join('%03X' % a for a in sorted(tr.data_writes)[:64]))
    return '\n'.join(lines) + '\n'


def main(argv=None):
    ap = argparse.ArgumentParser(
        description='IDA-style CHIP-8 static analysis, decoded by disasm.bf',
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('rom')
    ap.add_argument('--decoder', choices=('bf', 'py'), default='bf')
    ap.add_argument('--linear', action='store_true',
                    help='plain linear list, skip code/data separation')
    ap.add_argument('--json', action='store_true')
    ap.add_argument('--funcs', action='store_true')
    ap.add_argument('--strings', action='store_true')
    ap.add_argument('--xrefs', metavar='ADDR')
    ap.add_argument('--cfg', nargs='?', const='all', metavar='FUNC')
    ap.add_argument('--calls', action='store_true')
    ap.add_argument('--decompile', nargs='?', const='all', metavar='FUNC')
    ap.add_argument('--hex', nargs='?', const='all', metavar='ADDR[:LEN]')
    ap.add_argument('--stats', action='store_true')
    ap.add_argument('--search', metavar='QUERY')
    ap.add_argument('--emulate', action='store_true')
    ap.add_argument('--cycles', type=int, default=500_000)
    ap.add_argument('--diff', metavar='OTHER')
    ap.add_argument('--rename', action='append', metavar='ADDR=NAME')
    ap.add_argument('--comment', action='append', metavar='ADDR=TEXT')
    ap.add_argument('--asm', action='append', metavar='ADDR=INSN',
                    help='patch an instruction, e.g. 202="LD V0, 05"')
    ap.add_argument('--patch', action='append', metavar='ADDR=HEX4',
                    help='patch a raw 16-bit word')
    ap.add_argument('--save-rom', metavar='PATH',
                    help='write the (possibly patched) ROM to PATH')
    ap.add_argument('--script', metavar='FILE',
                    help='run a python script with db in scope')
    ap.add_argument('--db', metavar='PATH')
    ap.add_argument('--save', action='store_true')
    ap.add_argument('-o', '--out')
    args = ap.parse_args(argv)

    if not os.path.exists(args.rom):
        ap.error('no such rom: %s' % args.rom)
    rom = bytearray(open(args.rom, 'rb').read())
    for spec in args.asm or []:
        if '=' not in spec:
            ap.error('--asm needs ADDR=INSN')
        a_s, text = spec.split('=', 1)
        addr = parse_addr(a_s)
        word = chip8.assemble(text)
        if word is None:
            ap.error('cannot assemble: %s' % text)
        off = addr - ENTRY
        if off < 0 or off + 2 > len(rom):
            ap.error('--asm address outside ROM: %03X' % addr)
        rom[off:off + 2] = word.to_bytes(2, 'big')
    for spec in args.patch or []:
        if '=' not in spec:
            ap.error('--patch needs ADDR=HEX4')
        a_s, w_s = spec.split('=', 1)
        addr = parse_addr(a_s)
        word = int(w_s, 16) & 0xFFFF
        off = addr - ENTRY
        if off < 0 or off + 2 > len(rom):
            ap.error('--patch address outside ROM: %03X' % addr)
        rom[off:off + 2] = word.to_bytes(2, 'big')
    if args.save_rom:
        with open(args.save_rom, 'wb') as f:
            f.write(bytes(rom))
        sys.stderr.write('wrote %s\n' % args.save_rom)
    rom = bytes(rom)
    db = Database(rom, decoder=args.decoder, path=args.rom)

    db_path = args.db or bfdb.default_path(args.rom)
    if not args.db and os.path.exists(db_path):
        bfdb.load(db, db_path)
    elif args.db:
        bfdb.load(db, db_path)

    for pair in args.rename or []:
        if '=' in pair:
            a, name = pair.split('=', 1)
            db.names[parse_addr(a)] = name
    for pair in args.comment or []:
        if '=' in pair:
            a, text = pair.split('=', 1)
            db.comments[parse_addr(a)] = text
    if args.script:
        import chip8 as _c8
        scope = {'db': db, 'chip8': _c8, 'json': json, 'print': print}
        with open(args.script, encoding='utf-8') as f:
            exec(compile(f.read(), args.script, 'exec'), scope)
    if args.save:
        bfdb.save(db, db_path)
        sys.stderr.write('saved %s\n' % db_path)

    active = sum(bool(x) for x in (
        args.json, args.funcs, args.strings, args.xrefs, args.calls,
        args.stats, args.search, args.emulate, args.diff,
        args.cfg is not None, args.decompile is not None,
        args.hex is not None, args.linear))
    if args.script and not active:
        return 0

    text = None
    if args.json:
        text = json.dumps(db.to_json(), indent=2) + '\n'
    elif args.diff:
        other = open(args.diff, 'rb').read()
        res = diffmod.compare(rom, other, decoder=args.decoder)
        text = diffmod.render(res, args.rom, args.diff)
    elif args.cfg is not None:
        only = None if args.cfg == 'all' else parse_addr(args.cfg)
        text = db.to_dot_cfg(only)
    elif args.calls:
        text = db.to_dot_calls()
    elif args.decompile is not None:
        only = None if args.decompile == 'all' else parse_addr(args.decompile)
        text = decompiler.decompile(db, only)
    elif args.funcs:
        text = render_funcs(db)
    elif args.strings:
        text = render_strings(db)
    elif args.xrefs:
        text = render_xrefs(db, parse_addr(args.xrefs))
    elif args.hex is not None:
        text = render_hex(db, '200:1000' if args.hex == 'all' else args.hex)
    elif args.stats:
        text = render_stats(db)
    elif args.search:
        text = render_search(db, args.search)
    elif args.emulate:
        text = run_emulation(db, args.cycles)
    else:
        text = db.render_listing(linear=args.linear)

    if args.out:
        with open(args.out, 'w', encoding='utf-8') as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == '__main__':
    sys.exit(main())
