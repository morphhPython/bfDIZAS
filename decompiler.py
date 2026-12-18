#!/usr/bin/env python3
"""decompiler.py - structure recovery and C-like output for CHIP-8.

Turns the block graph from analysis.py into readable pseudo-C:

  * skip instructions become real if statements, including the
    `SE/SNE; JP target` idiom that compilers emit for every branch
  * natural loops become `while (1)` with `continue` on the back edge
  * `JP V0, nnn` with a resolved table becomes a switch
  * every other transfer becomes a labelled goto, which is what the
    hardware actually does

This is not a general decompiler and does not pretend to be one. It is a
faithful, structured view of one CHIP-8 function.
"""
from typing import Optional

import chip8
from chip8 import CALL, IJUMP, JUMP, RET, SKIP


def _negate(mnem, ops):
    flip = {'SE': 'SNE', 'SNE': 'SE', 'SKP': 'SKNP', 'SKNP': 'SKP'}
    return chip8.condition(flip.get(mnem, mnem), ops)


class Decompiler:
    def __init__(self, db):
        self.db = db
        self.lines = []
        self.indent = 1
        self.open_loops = []

    # ------------------------------------------------------------------
    def decompile(self, only: Optional[int] = None):
        chunks = []
        for start in sorted(self.db.funcs):
            fn = self.db.funcs[start]
            if not fn.body:
                continue
            if only is not None and start != only:
                continue
            chunks.append(self.function(fn))
        if not chunks:
            return '/* no functions */\n'
        return '\n\n'.join(chunks) + '\n'

    def function(self, fn):
        self.lines = ['void %s(void) {' % fn.name]
        self.indent = 1
        self.open_loops = []

        blocks = [fn.blocks[b] for b in sorted(fn.blocks)]
        if not blocks:
            return '\n'.join(self.lines + ['}'])

        order = [b.start for b in blocks]
        position = {a: i for i, a in enumerate(order)}
        loop_header = {}
        loop_close = {}
        for loop in fn.loops:
            body_pos = sorted(position[b] for b in loop.body if b in position)
            if not body_pos:
                continue
            if body_pos[-1] - body_pos[0] + 1 != len(body_pos):
                continue
            loop_header.setdefault(loop.header, loop)
            loop_close.setdefault(order[body_pos[-1]], []).append(loop)

        consumed = set()
        labelled = set()
        opened = set()

        for blk in blocks:
            if blk.start in loop_header and blk.start not in consumed:
                self._line('// loop at 0x%03X' % blk.start)
                self._line('while (1) {')
                self.indent += 1
                self.open_loops.append(blk.start)
                opened.add(blk.start)

            if blk.start not in consumed:
                label = self._label_for(fn, blk, labelled)
                if label:
                    self.lines.append('%s:' % label)
                self._block(fn, blk, consumed, loop_header)

            for loop in sorted(loop_close.get(blk.start, []),
                               key=lambda l: -l.header):
                if loop.header not in opened:
                    continue
                self.indent -= 1
                self._line('}  // end loop 0x%03X' % loop.header)
                if self.open_loops and self.open_loops[-1] == loop.header:
                    self.open_loops.pop()
                opened.discard(loop.header)

        self.lines.append('}')
        return '\n'.join(self.lines)

    def _line(self, text):
        self.lines.append('    ' * self.indent + text)

    def _label_for(self, fn, blk, labelled):
        if blk.start == fn.start or blk.start in labelled:
            return None
        if blk.start in self.db.xrefs or blk.start in self.db.names:
            labelled.add(blk.start)
            return self.db.label(blk.start)
        return None

    # ------------------------------------------------------------------
    def _block(self, fn, blk, consumed, loop_header):
        db = self.db
        body = list(blk.insns)
        last = db.insns[body[-1]]

        for a in body[:-1]:
            self._emit(a)
        if last.kind == SKIP:
            self._skip(last, consumed)
        elif last.kind == JUMP:
            self._jump(last)
        elif last.kind == CALL:
            self._emit(last.addr)
        elif last.kind == RET:
            self._line('return;')
        elif last.kind == IJUMP:
            self._ijump(last)
        else:
            self._emit(last.addr)

    def _emit(self, addr):
        db = self.db
        ins = db.insns[addr]
        text = chip8.lift(ins)
        if addr in db.comments:
            text += '  // ' + db.comments[addr]
        self._line(text)

    # ------------------------------------------------------------------
    def _skip(self, ins, consumed):
        db = self.db
        nxt_addr = ins.addr + 2
        nxt = db.insns.get(nxt_addr)
        cond = _negate(ins.mnem, ins.ops)

        shared = (any(k != 'skip' for _, k in db.xrefs.get(nxt_addr, []))
                  or nxt_addr in db.names)
        if nxt is not None and not shared and nxt_addr not in consumed:
            consumed.add(nxt_addr)
            if nxt.kind == JUMP:
                self._line('if (%s) %s' % (cond, self._goto(nxt.target)))
            elif nxt.kind == CALL:
                self._line('if (%s) %s();' % (cond, db.label(nxt.target)))
            elif nxt.kind == IJUMP:
                self._line('if (%s) goto *(0x%03X + V0);' % (cond, nxt.target))
            elif nxt.kind == RET:
                self._line('if (%s) return;' % cond)
            else:
                inner = chip8.lift(nxt)
                if nxt_addr in db.comments:
                    inner += '  // ' + db.comments[nxt_addr]
                self._line('if (%s) {' % cond)
                self.indent += 1
                self._line(inner)
                self.indent -= 1
                self._line('}')
            return

        self._line('if (%s) %s' % (
            chip8.condition(ins.mnem, ins.ops), self._goto(ins.addr + 4)))

    def _goto(self, target):
        if target in self.open_loops:
            return 'continue;'
        return 'goto %s;' % self.db.label(target)

    def _jump(self, ins):
        self._line(self._goto(ins.target))

    def _ijump(self, ins):
        db = self.db
        table = db.jump_tables.get(ins.addr)
        if not table:
            self._line('goto *(0x%03X + V0);' % ins.target)
            return
        self._line('switch (V0) {')
        self.indent += 1
        for stub, target in table:
            self._line('case 0x%03X: %s' % (stub - ins.target, self._goto(target)))
        self._line('default: goto *(0x%03X + V0);' % ins.target)
        self.indent -= 1
        self._line('}')


def decompile(db, only=None):
    return Decompiler(db).decompile(only)
