#!/usr/bin/env python3
"""diff.py - instruction-level diff of two CHIP-8 ROMs.

    python3 diff.py old.ch8 new.ch8
    python3 diff.py old.ch8 new.ch8 --json

Compares raw 16-bit words at each address, then annotates every change with
the decoded form from disasm.bf. Function-level summary uses the analysis
ranges so a caller knows which routines were touched.
"""
import argparse
import json
import sys

import analysis
import chip8
from chip8 import ENTRY


def _rows(db):
    out = {}
    for a in range(ENTRY, db.end, 2):
        off = a - ENTRY
        raw = db.rom[off:off + 2]
        if len(raw) < 2:
            break
        out[a] = raw
    return out


def compare(old_rom, new_rom, decoder='py'):
    a = analysis.Database(old_rom, decoder=decoder, path='a')
    b = analysis.Database(new_rom, decoder=decoder, path='b')
    ra, rb = _rows(a), _rows(b)
    addrs = sorted(set(ra) | set(rb))
    changes = []
    same = 0
    for addr in addrs:
        wa = ra.get(addr)
        wb = rb.get(addr)
        if wa == wb:
            same += 1
            continue
        ta = chip8.decode_word((wa[0] << 8) | wa[1]).text if wa else None
        tb = chip8.decode_word((wb[0] << 8) | wb[1]).text if wb else None
        kind = ('same' if ta == tb else
                'added' if wa is None else 'removed' if wb is None else 'changed')
        changes.append({
            'addr': addr, 'kind': kind,
            'old_bytes': wa.hex() if wa else None,
            'new_bytes': wb.hex() if wb else None,
            'old': ta, 'new': tb,
        })
    total = len(addrs)
    funcs_a = {f.start: f for f in a.funcs.values() if f.body}
    funcs_b = {f.start: f for f in b.funcs.values() if f.body}
    touched = []
    for start in sorted(set(funcs_a) | set(funcs_b)):
        fa, fb = funcs_a.get(start), funcs_b.get(start)
        lo = min(x.start for x in (fa, fb) if x)
        hi = max(x.end for x in (fa, fb) if x)
        hit = [c for c in changes if lo <= c['addr'] < hi]
        if hit:
            touched.append({'addr': '0x%03X' % start,
                            'name': (fb or fa).name,
                            'status': 'new' if fa is None else 'gone' if fb is None else 'changed',
                            'changes': len(hit)})
    return {
        'old_size': len(old_rom), 'new_size': len(new_rom),
        'total': total, 'same': same, 'changed': len(changes),
        'similarity': round(100.0 * same / total, 2) if total else 100.0,
        'changes': changes, 'functions': touched,
        'strings_a': [s.text for s in a.strings],
        'strings_b': [s.text for s in b.strings],
    }


def render(result, old_name='old', new_name='new'):
    out = ['--- %s' % old_name, '+++ %s' % new_name,
           '; %d bytes vs %d bytes, %d/%d words identical (%.2f%%)' % (
               result['old_size'], result['new_size'], result['same'],
               result['total'], result['similarity'])]
    if result['functions']:
        out.append('; functions touched:')
        for f in result['functions']:
            out.append(';   %s %s  (%d changes)' % (f['addr'], f['name'], f['changes']))
    if not result['changes']:
        out.append('; identical instruction stream')
        return '\n'.join(out) + '\n'
    for c in result['changes']:
        if c['kind'] == 'changed':
            out.append('@@ %03X @@' % c['addr'])
            out.append('- %s  %s' % (c['old_bytes'], c['old']))
            out.append('+ %s  %s' % (c['new_bytes'], c['new']))
        elif c['kind'] == 'added':
            out.append('+ %03X %s  %s' % (c['addr'], c['new_bytes'], c['new']))
        else:
            out.append('- %03X %s  %s' % (c['addr'], c['old_bytes'], c['old']))
    return '\n'.join(out) + '\n'


def main(argv=None):
    ap = argparse.ArgumentParser(description='diff two CHIP-8 ROMs')
    ap.add_argument('old')
    ap.add_argument('new')
    ap.add_argument('--decoder', choices=('bf', 'py'), default='py')
    ap.add_argument('--json', action='store_true')
    args = ap.parse_args(argv)
    old = open(args.old, 'rb').read()
    new = open(args.new, 'rb').read()
    result = compare(old, new, decoder=args.decoder)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        sys.stdout.write(render(result, args.old, args.new))
    return 0


if __name__ == '__main__':
    sys.exit(main())
