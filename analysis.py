#!/usr/bin/env python3
"""analysis.py - static analysis database for CHIP-8 ROMs.

Turns the linear listing produced by disasm.bf into what a real disassembler
works with:

  * recursive-descent code discovery from 0x200, plus jump-table resolution
  * basic blocks, per-function control-flow graphs
  * dominators and natural loops
  * code/data separation, sprite and string typing
  * bidirectional cross references
  * function detection with call graph, tags and cyclomatic complexity

Decoding itself is never done here: every opcode comes from the brainfuck
program. This module only structures the text it returns.
"""
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

import chip8
from chip8 import (CALL, IJUMP, INVALID, JUMP, NORMAL, RET, SKIP, SYS,
                   ENTRY, ROM_END)

LINE_RE = re.compile(r'^([0-9A-F]{3}): (.*)$')
PRINTABLE = set(range(0x20, 0x7F))


@dataclass
class Insn:
    addr: int
    word: int
    raw: bytes
    text: str
    mnem: str
    ops: List[str]
    kind: str
    target: Optional[int] = None
    data_ref: Optional[int] = None
    imm: Optional[int] = None
    reg: Optional[int] = None
    alias: Optional[str] = None


@dataclass
class Block:
    start: int
    insns: List[int]
    succ: List[int] = field(default_factory=list)
    term: str = NORMAL

    @property
    def end(self):
        return self.insns[-1] + 2 if self.insns else self.start

    @property
    def last(self):
        return self.insns[-1]


@dataclass
class Loop:
    header: int
    body: Set[int]
    back_edge: Tuple[int, int]


@dataclass
class Function:
    start: int
    name: str
    blocks: Dict[int, Block] = field(default_factory=dict)
    body: Set[int] = field(default_factory=set)
    calls: Set[int] = field(default_factory=set)
    callers: Set[int] = field(default_factory=set)
    loops: List[Loop] = field(default_factory=list)
    tags: Set[str] = field(default_factory=set)

    @property
    def end(self):
        return max(self.body) + 2 if self.body else self.start

    @property
    def size(self):
        return len(self.body)

    @property
    def complexity(self):
        edges = sum(len(b.succ) for b in self.blocks.values())
        nodes = max(1, len(self.blocks))
        return edges - nodes + 2


@dataclass
class DataItem:
    addr: int
    kind: str          # bytes | sprite | string | word
    length: int
    text: str = ''
    rows: int = 0


class Database:
    def __init__(self, rom: bytes, decoder: str = 'bf', path: str = ''):
        if len(rom) % 2:
            rom += b'\x00'
        self.rom = rom
        self.decoder = decoder
        self.path = path
        self.end = ENTRY + len(rom)
        self.insns: Dict[int, Insn] = {}
        self.code: Set[int] = set()
        self.edges: List[Tuple[int, int, str]] = []
        self.data_refs: List[Tuple[int, int]] = []
        self.funcs: Dict[int, Function] = {}
        self.blocks: Dict[int, Block] = {}
        self.xrefs: Dict[int, List[Tuple[int, str]]] = {}
        self.names: Dict[int, str] = {}
        self.comments: Dict[int, str] = {}
        self.data_items: Dict[int, DataItem] = {}
        self.strings: List[DataItem] = []
        self.jump_tables: Dict[int, List[int]] = {}
        self.entry_points: Set[int] = set()
        self._load()
        self._discover()
        self._resolve_jump_tables()
        self._build_blocks()
        self._build_functions()
        self._type_data()
        self._build_xrefs()

    # ------------------------------------------------------------------ load
    def _load(self):
        if self.decoder == 'bf':
            from run import disassemble
            text = disassemble(self.rom).decode('latin-1')
        else:
            from reference import disasm
            text = disasm(self.rom)
        for line in text.splitlines():
            m = LINE_RE.match(line)
            if not m:
                continue
            addr = int(m.group(1), 16)
            off = addr - ENTRY
            raw = self.rom[off:off + 2] if 0 <= off <= len(self.rom) - 2 else b'\x00\x00'
            word = (raw[0] << 8) | raw[1] if len(raw) == 2 else 0
            d = chip8.parse_text(m.group(2), word)
            self.insns[addr] = Insn(
                addr=addr, word=word, raw=raw, text=m.group(2), mnem=d.mnem,
                ops=d.ops, kind=d.kind, target=d.target, data_ref=d.data_ref,
                imm=d.imm, reg=d.reg, alias=d.alias)

    # -------------------------------------------------------------- discover
    def _discover(self):
        work = [ENTRY]
        self.entry_points.add(ENTRY)
        self._func_names = {ENTRY: 'main'}
        while work:
            a = work.pop()
            while a in self.insns and a not in self.code:
                ins = self.insns[a]
                if ins.kind == INVALID:
                    break
                self.code.add(a)
                if ins.kind == CALL:
                    t = ins.target
                    if t in self.insns:
                        self.edges.append((a, t, 'call'))
                        if t not in self._func_names:
                            self._func_names[t] = 'sub_%03X' % t
                            work.append(t)
                    a += 2
                elif ins.kind == JUMP:
                    t = ins.target
                    if t in self.insns:
                        self.edges.append((a, t, 'jump'))
                        if t in self.code:
                            break
                        a = t
                    else:
                        break
                elif ins.kind == SKIP:
                    self.edges.append((a, a + 2, 'skip'))
                    self.edges.append((a, a + 4, 'skip'))
                    if a + 4 in self.insns and a + 4 not in self.code:
                        work.append(a + 4)
                    a += 2
                elif ins.kind in (RET, IJUMP):
                    break
                else:
                    if ins.data_ref is not None:
                        self.data_refs.append((a, ins.data_ref))
                    a += 2

    def _resolve_jump_tables(self):
        # CHIP-8 has no memory-indirect jump, but `JP V0, nnn` is used as a
        # computed branch into a stub table of JP instructions that sits at
        # nnn. Those stubs are only reachable through the computed jump, so
        # recursive descent never sees them. Find them, sweep them as code,
        # and record each stub's target as a switch successor.
        for a in sorted(self.code):
            ins = self.insns[a]
            if ins.kind != IJUMP or ins.target is None:
                continue
            base = ins.target
            stubs = []
            off = base
            while off + 1 < self.end and len(stubs) < 64:
                w = (self.rom[off - ENTRY] << 8) | self.rom[off - ENTRY + 1]
                d = chip8.decode_word(w)
                if d.kind != JUMP or d.target not in self.insns:
                    break
                stubs.append((off, d.target))
                off += 2
            if len(stubs) < 2:
                continue
            self.jump_tables[a] = stubs
            for stub, target in stubs:
                self.entry_points.add(stub)
                self.edges.append((a, stub, 'switch'))
                self._sweep(stub)

    def _sweep(self, start):
        work = [start]
        while work:
            a = work.pop()
            while a in self.insns and a not in self.code:
                ins = self.insns[a]
                if ins.kind == INVALID:
                    break
                self.code.add(a)
                if ins.kind == CALL:
                    if ins.target in self.insns:
                        self.edges.append((a, ins.target, 'call'))
                        if ins.target not in self._func_names:
                            self._func_names[ins.target] = 'sub_%03X' % ins.target
                            work.append(ins.target)
                    a += 2
                elif ins.kind == JUMP:
                    if ins.target in self.insns:
                        self.edges.append((a, ins.target, 'jump'))
                        if ins.target in self.code:
                            break
                        a = ins.target
                    else:
                        break
                elif ins.kind == SKIP:
                    self.edges.append((a, a + 2, 'skip'))
                    self.edges.append((a, a + 4, 'skip'))
                    if a + 4 in self.insns and a + 4 not in self.code:
                        work.append(a + 4)
                    a += 2
                elif ins.kind in (RET, IJUMP):
                    break
                else:
                    if ins.data_ref is not None:
                        self.data_refs.append((a, ins.data_ref))
                    a += 2

    # ---------------------------------------------------------------- blocks
    def _build_blocks(self):
        leaders = set(self._func_names) | {ENTRY}
        leaders |= {t for _, t, _ in self.edges}
        for a in self.code:
            ins = self.insns[a]
            if ins.kind in (JUMP, RET, IJUMP, SKIP, INVALID):
                leaders.add(a + 2)
                if ins.kind == SKIP:
                    leaders.add(a + 4)
        leaders = {a for a in leaders if a in self.code}

        for start in sorted(leaders):
            insns = []
            a = start
            while a in self.code:
                insns.append(a)
                ins = self.insns[a]
                if ins.kind in (JUMP, RET, IJUMP, SKIP, INVALID):
                    break
                nxt = a + 2
                if nxt in leaders:
                    break
                a = nxt
            if not insns:
                continue
            last = self.insns[insns[-1]]
            blk = Block(start=start, insns=insns, term=last.kind)
            if last.kind == JUMP:
                if last.target in self.code:
                    blk.succ.append(last.target)
            elif last.kind == SKIP:
                for s in (last.addr + 2, last.addr + 4):
                    if s in self.code:
                        blk.succ.append(s)
            elif last.kind == INVALID:
                pass
            else:
                if insns[-1] + 2 in self.code:
                    blk.succ.append(insns[-1] + 2)
            self.blocks[start] = blk

    # ------------------------------------------------------------- functions
    def _build_functions(self):
        starts = sorted(self._func_names)
        owner = {}
        for start in starts:
            if start not in self.blocks:
                continue
            fn = Function(start=start, name=self._func_names[start])
            todo = [start]
            seen = set()
            while todo:
                b = todo.pop()
                if b in seen or b not in self.blocks:
                    continue
                if b != start and b in self._func_names:
                    continue
                seen.add(b)
                blk = self.blocks[b]
                fn.blocks[b] = blk
                for s in blk.succ:
                    if s not in seen:
                        todo.append(s)
            for b in seen:
                for a in self.blocks[b].insns:
                    fn.body.add(a)
            self.funcs[start] = fn
            for b in seen:
                owner.setdefault(b, start)

        for start, fn in self.funcs.items():
            for a in fn.body:
                ins = self.insns[a]
                if ins.kind == CALL and ins.target in self.funcs:
                    fn.calls.add(ins.target)
                    self.funcs[ins.target].callers.add(start)
                if ins.kind == IJUMP and a in self.jump_tables:
                    fn.tags.add('switch')
                if ins.mnem == 'DRW':
                    fn.tags.add('draw')
                if ins.mnem == 'LD' and ins.ops and ins.ops[1] == 'K':
                    fn.tags.add('input')
                if ins.mnem == 'LD' and ins.ops and ins.ops[1] in ('DT', 'ST'):
                    fn.tags.add('timer')
                if ins.mnem == 'LD' and ins.ops and ins.ops[0] == 'B':
                    fn.tags.add('bcd')
                if ins.mnem == 'CALL' and ins.target not in self.funcs:
                    fn.tags.add('external')
            self._dominators(fn)
            self._loops(fn)
            for a in fn.body:
                if a in self.comments:
                    continue
            self._tag_entry(fn)

    def _tag_entry(self, fn):
        if fn.callers and not fn.calls:
            fn.tags.add('leaf')
        if len(fn.callers) > 1:
            fn.tags.add('shared')

    def _dominators(self, fn):
        nodes = set(fn.blocks)
        if not nodes:
            return
        dom = {n: set(nodes) for n in nodes}
        dom[fn.start] = {fn.start}
        changed = True
        while changed:
            changed = False
            for n in sorted(nodes):
                if n == fn.start:
                    continue
                preds = [b for b in nodes if n in fn.blocks[b].succ]
                if preds:
                    new = set.intersection(*(dom[p] for p in preds))
                else:
                    new = set()
                new.add(n)
                if new != dom[n]:
                    dom[n] = new
                    changed = True
        fn.dom = dom

    def _loops(self, fn):
        for b in sorted(fn.blocks):
            for s in fn.blocks[b].succ:
                if s in fn.blocks and s in fn.dom.get(b, set()):
                    body = {s}
                    stack = [b]
                    while stack:
                        x = stack.pop()
                        if x in body:
                            continue
                        body.add(x)
                        for p in fn.blocks:
                            if x in fn.blocks[p].succ and p not in body:
                                stack.append(p)
                    fn.loops.append(Loop(header=s, body=body, back_edge=(b, s)))

    # ------------------------------------------------------------------ data
    def _type_data(self):
        self._sprite_len = {}
        for a in sorted(self.code):
            ins = self.insns[a]
            if ins.data_ref is not None and ins.data_ref not in self.code:
                nxt = self.insns.get(a + 2)
                if nxt and nxt.mnem == 'DRW':
                    try:
                        self._sprite_len[ins.data_ref] = max(1, int(nxt.ops[2], 16))
                    except (IndexError, ValueError):
                        pass

        data = [a for a in sorted(self.insns) if a not in self.code]
        i = 0
        while i < len(data):
            start = data[i]
            end = start + 2
            while end in self.insns and end not in self.code:
                end += 2
            self._type_region(start, end)
            i += 1
            while i < len(data) and data[i] < end:
                i += 1

    def _type_region(self, start, end):
        sprite = {a: n for a, n in self._sprite_len.items()
                  if start <= a < end}
        blocked = set()
        for a, n in sprite.items():
            blocked.update(range(a, min(a + n, end)))

        starts = set()
        run = None
        for a in range(start, end):
            printable = a not in blocked and self.rom[a - ENTRY] in PRINTABLE
            if printable:
                if run is None:
                    run = a
            elif run is not None:
                if a - run >= 4:
                    starts.add(run)
                run = None
        if run is not None and end - run >= 4:
            starts.add(run)

        special = set(sprite) | starts
        a = start
        while a < end:
            if a in sprite:
                n = min(sprite[a], end - a)
                self.data_items[a] = DataItem(a, 'sprite', n, rows=n)
                a += n
                continue
            if a in starts:
                n = self._run_len(a, end, blocked)
                item = DataItem(a, 'string', n, text=self._decode(a, n))
                self.data_items[a] = item
                self.strings.append(item)
                a += n
                continue
            b = a + 1
            while b < end and b not in special:
                b += 1
            self.data_items[a] = DataItem(a, 'bytes', b - a)
            a = b

    def _run_len(self, a, end, blocked):
        n = 0
        while (a + n < end and a + n not in blocked
               and self.rom[a + n - ENTRY] in PRINTABLE):
            n += 1
        return n

    def _decode(self, a, n):
        raw = self.rom[a - ENTRY:a - ENTRY + n]
        return raw.decode('latin-1')

    # ----------------------------------------------------------------- xrefs
    def _build_xrefs(self):
        for src, dst, kind in self.edges:
            self.xrefs.setdefault(dst, []).append((src, kind))
        for src, dst in self.data_refs:
            if ENTRY <= dst < self.end:
                self.xrefs.setdefault(dst, []).append((src, 'data'))

    # --------------------------------------------------------------- naming
    def name_of(self, addr):
        if addr in self.names:
            return self.names[addr]
        if addr in self.funcs:
            return self.funcs[addr].name
        if addr in self.data_items:
            item = self.data_items[addr]
            return {'sprite': 'spr_%03X', 'string': 'str_%03X',
                    'bytes': 'data_%03X', 'word': 'word_%03X'}[item.kind] % addr
        if addr in self.xrefs and any(k in ('jump', 'switch') for _, k in self.xrefs[addr]):
            return 'loc_%03X' % addr
        return None

    def label(self, addr):
        return self.name_of(addr) or ('loc_%03X' % addr)

    def set_name(self, addr, name):
        self.names[addr] = name

    def set_comment(self, addr, text):
        self.comments[addr] = text

    def xref_string(self, addr):
        return ', '.join('%03X %s' % (s, k) for s, k in self.xrefs.get(addr, []))

    # -------------------------------------------------------------- listing
    def render_listing(self, linear=False):
        out = self._header()
        a = ENTRY
        emitted_funcs = set()
        while a < self.end:
            if a in self.code:
                if not linear and a in self.funcs and a not in emitted_funcs:
                    emitted_funcs.add(a)
                    out.extend(self._func_header(self.funcs[a]))
                label = self.name_of(a)
                if label:
                    xr = self.xref_string(a)
                    out.append('%s:%s' % (label, ('  ; xrefs: ' + xr) if xr else ''))
                ins = self.insns[a]
                raw = ' '.join('%02X' % b for b in ins.raw)
                line = '%03X: %-5s %s' % (a, raw, ins.text)
                if a in self.comments:
                    line += '  ; ' + self.comments[a]
                elif a not in self.names and self.xrefs.get(a) and not label:
                    line += '  ; xrefs: ' + self.xref_string(a)
                out.append(line)
                a += 2
            else:
                item = self.data_items.get(a)
                if item is None:
                    a += 2
                    continue
                out.extend(self._data_lines(item))
                a += item.length
        return '\n'.join(out).rstrip() + '\n'

    def _header(self):
        nfuncs = len([f for f in self.funcs.values() if f.body])
        lines = [
            '; bfDIZAS - CHIP-8 static analysis',
            '; rom: %s (%d bytes)' % (self.path or '<memory>', len(self.rom)),
            '; decoder: %s' % ('brainfuck (disasm.bf)' if self.decoder == 'bf'
                               else 'python reference'),
            '; code: %d instructions, %d functions, %d data items, %d strings' % (
                len(self.code), nfuncs, len(self.data_items), len(self.strings)),
        ]
        if self.jump_tables:
            lines.append('; jump tables: %d' % len(self.jump_tables))
        lines.append('')
        return lines

    def _func_header(self, fn):
        calls = ', '.join(sorted(self.label(c) for c in fn.calls if c in self.funcs))
        callers = ', '.join(sorted(self.label(c) for c in fn.callers if c in self.funcs))
        tags = (' [' + ','.join(sorted(fn.tags)) + ']') if fn.tags else ''
        lines = ['; ' + '=' * 66]
        lines.append('; %s  0x%03X..0x%03X  %d insns  %d blocks  cc=%d%s' % (
            self.label(fn.start), fn.start, fn.end - 1, fn.size, len(fn.blocks),
            fn.complexity, tags))
        if calls:
            lines.append('; calls: ' + calls)
        if callers:
            lines.append('; called by: ' + callers)
        if fn.loops:
            lines.append('; loops: ' + ', '.join(
                '%03X..%03X' % (min(l.body), max(l.body)) for l in fn.loops))
        lines.append('; ' + '=' * 66)
        return lines

    def _data_lines(self, item):
        raw = self.rom[item.addr - ENTRY:item.addr - ENTRY + item.length]
        if item.kind == 'string':
            return ['%s:' % self.label(item.addr),
                    '%03X: %-23s db "%s"' % (item.addr,
                                             ' '.join('%02X' % b for b in raw),
                                             item.text.replace('"', '\\"'))]
        if item.kind == 'sprite':
            lines = ['%s:' % self.label(item.addr)]
            for i in range(0, len(raw), 8):
                chunk = raw[i:i + 8]
                lines.append('%03X: %-23s db %s' % (
                    item.addr + i, ' '.join('%02X' % b for b in chunk),
                    ','.join('$%02X' % b for b in chunk)))
            return lines
        lines = ['%s:' % self.label(item.addr)]
        for i in range(0, len(raw), 8):
            chunk = raw[i:i + 8]
            lines.append('%03X: %-23s db %s' % (
                item.addr + i, ' '.join('%02X' % b for b in chunk),
                ','.join('$%02X' % b for b in chunk)))
        return lines

    # ----------------------------------------------------------- json / dot
    def to_json(self):
        funcs = []
        for start in sorted(self.funcs):
            fn = self.funcs[start]
            if not fn.body:
                continue
            funcs.append({
                'name': self.label(start), 'addr': '0x%03X' % start,
                'end': '0x%03X' % (fn.end - 1), 'size': fn.size,
                'blocks': len(fn.blocks), 'complexity': fn.complexity,
                'tags': sorted(fn.tags),
                'calls': sorted(self.label(c) for c in fn.calls if c in self.funcs),
                'callers': sorted(self.label(c) for c in fn.callers if c in self.funcs),
                'loops': [{'header': '0x%03X' % l.header,
                           'size': len(l.body)} for l in fn.loops],
                'insns': ['0x%03X' % a for a in sorted(fn.body)],
            })
        insns = []
        for a in sorted(self.insns):
            ins = self.insns[a]
            insns.append({
                'addr': '0x%03X' % a, 'bytes': ins.raw.hex(), 'text': ins.text,
                'kind': ins.kind, 'code': a in self.code,
                'label': self.name_of(a),
                'target': ('0x%03X' % ins.target) if ins.target is not None else None,
                'data_ref': ('0x%03X' % ins.data_ref) if ins.data_ref is not None else None,
                'comment': self.comments.get(a),
            })
        strings = [{'addr': '0x%03X' % s.addr, 'len': s.length, 'text': s.text}
                   for s in self.strings]
        xrefs = {'0x%03X' % dst: [{'from': '0x%03X' % s, 'kind': k} for s, k in lst]
                 for dst, lst in self.xrefs.items()}
        return {
            'format': 'bfDIZAS/2', 'entry': '0x%03X' % ENTRY,
            'rom_size': len(self.rom), 'decoder': self.decoder,
            'functions': funcs, 'strings': strings, 'xrefs': xrefs,
            'instructions': insns,
        }

    def to_dot_calls(self):
        out = ['digraph calls {', '  rankdir=LR;',
               '  node [shape=box, fontname="monospace", style=rounded];']
        for start in sorted(self.funcs):
            fn = self.funcs[start]
            if not fn.body:
                continue
            out.append('  f%03X [label="%s\\n%d insns"];' % (start, self.label(start), fn.size))
        for start in sorted(self.funcs):
            fn = self.funcs[start]
            for c in sorted(fn.calls):
                if c in self.funcs:
                    out.append('  f%03X -> f%03X;' % (start, c))
        out.append('}')
        return '\n'.join(out) + '\n'

    def to_dot_cfg(self, only=None):
        out = ['digraph cfg {', '  node [shape=box, fontname="monospace"];']
        for start in sorted(self.funcs):
            fn = self.funcs[start]
            if not fn.body or (only is not None and start != only):
                continue
            out.append('  subgraph cluster_%03X {' % start)
            out.append('    label="%s"; style=dashed;' % self.label(start))
            for b in sorted(fn.blocks):
                blk = fn.blocks[b]
                head = self.insns[blk.start].text.replace('"', '\\"')
                out.append('    n%03X [label="%03X: %s\\n(%d insns)"];' % (
                    b, b, head, len(blk.insns)))
            for b in sorted(fn.blocks):
                for s in fn.blocks[b].succ:
                    if s in fn.blocks:
                        style = ''
                        for l in fn.loops:
                            if (b, s) == l.back_edge:
                                style = ' [style=bold,color=red]'
                        out.append('    n%03X -> n%03X%s;' % (b, s, style))
            out.append('  }')
        out.append('}')
        return '\n'.join(out) + '\n'

    # ---------------------------------------------------------------- stats
    def stats(self):
        funcs = [f for f in self.funcs.values() if f.body]
        mnems = {}
        for a in self.code:
            m = self.insns[a].mnem
            mnems[m] = mnems.get(m, 0) + 1
        loops = sum(len(f.loops) for f in funcs)
        return {
            'rom_bytes': len(self.rom),
            'instructions': len(self.insns),
            'code_insns': len(self.code),
            'data_bytes': (len(self.insns) - len(self.code)) * 2,
            'functions': len(funcs),
            'blocks': len(self.blocks),
            'loops': loops,
            'strings': len(self.strings),
            'jump_tables': len(self.jump_tables),
            'xrefs': sum(len(v) for v in self.xrefs.values()),
            'mnemonics': dict(sorted(mnems.items(), key=lambda kv: -kv[1])),
        }
