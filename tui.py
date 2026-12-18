#!/usr/bin/env python3
"""tui.py - interactive disassembler for CHIP-8 (curses).

    python3 tui.py rom.ch8 [--decoder bf|py]

Tabs: 1 Listing, 2 Pseudo-C, 3 Functions, 4 Strings, 5 Xrefs, 6 Hex,
7 CFG (DOT), 8 Log. Arrow keys scroll, Enter follows, g jumps, n renames,
; comments, a assembles a patch, x opens xrefs, e emulates, s saves.

The listing is produced by the analysis layer on top of disasm.bf.
"""
import argparse
import curses
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import bfdb
import chip8
import decompiler
import emulator
from analysis import Database

TABS = ['Listing', 'Pseudo-C', 'Functions', 'Strings', 'Xrefs', 'Hex',
        'CFG', 'Log']
ADDR_RE = re.compile(r'^([0-9A-F]{3}):')
LABEL_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*:')
PS_LABEL_RE = re.compile(r'^(?:loc|sub|data|spr|str)_([0-9A-F]{3}):')

HELP = [
    'bfDIZAS - interactive disassembler',
    '',
    '  1..8 / Tab   switch tab (Listing, Pseudo-C, Functions, Strings,',
    '                Xrefs, Hex, CFG, Log)',
    '  arrows/jk    move cursor          PgUp/PgDn/Home/End  scroll',
    '  Enter        follow branch/call, open function/string/xref',
    '  g            goto address (hex)',
    '  x            xrefs for address under cursor',
    '  n            rename label at address',
    '  ;            edit comment at address',
    '  /            search instruction text',
    '  a            assemble a patch at address (LD V0, 05)',
    '  e            emulation trace and coverage',
    '  b            back in navigation history',
    '  s            save analysis database (.bfdb)',
    '  ?            this help',
    '  q            quit',
    '',
    'press any key',
]


def build_listing(db, pseudo=False):
    if pseudo:
        text = decompiler.decompile(db)
    else:
        text = db.render_listing()
    lines = text.splitlines()
    addrs = [None] * len(lines)
    for i, line in enumerate(lines):
        m = ADDR_RE.match(line)
        if m:
            addrs[i] = int(m.group(1), 16)
            continue
        m = PS_LABEL_RE.match(line) if pseudo else None
        if m:
            addrs[i] = int(m.group(1), 16)
    if not pseudo:
        for i in range(len(lines) - 2, -1, -1):
            if addrs[i] is None and LABEL_RE.match(lines[i]):
                addrs[i] = addrs[i + 1] if i + 1 < len(lines) else None
    return lines, addrs


def build_funcs(db):
    lines = ['%-6s %-16s %5s %6s %3s %5s  %-20s %s' % (
        'ADDR', 'NAME', 'INSNS', 'BLOCKS', 'CC', 'LOOPS', 'TAGS', 'CALLS')]
    lines.append('-' * 92)
    addrs = [None, None]
    for start in sorted(db.funcs):
        fn = db.funcs[start]
        if not fn.body:
            continue
        lines.append('%-6s %-16s %5d %6d %3d %5d  %-20s %s' % (
            '%03X' % start, db.label(start), fn.size, len(fn.blocks),
            fn.complexity, len(fn.loops), ','.join(sorted(fn.tags)) or '-',
            ', '.join(db.label(c) for c in sorted(fn.calls)) or '-'))
        addrs.append(start)
    return lines, addrs


def build_strings(db):
    if not db.strings:
        return ['(no strings found)'], [None]
    lines = ['%-6s %5s  %s' % ('ADDR', 'LEN', 'TEXT'), '-' * 60]
    addrs = [None, None]
    for s in db.strings:
        lines.append('%-6s %5d  "%s"' % ('%03X' % s.addr, s.length, s.text))
        addrs.append(s.addr)
    return lines, addrs


def build_xrefs(db, addr):
    if addr is None:
        return ['(move the cursor onto an address and press x)'], [None]
    lines = ['xrefs to %03X (%s)' % (addr, db.label(addr)),
             '-' * 60]
    addrs = [None, None]
    xr = db.xrefs.get(addr, [])
    if not xr:
        lines.append('  (none)')
        addrs.append(None)
    for src, kind in xr:
        ins = db.insns.get(src)
        lines.append('  %03X  %-6s  %s' % (src, kind, ins.text if ins else ''))
        addrs.append(src)
    return lines, addrs


def build_hex(db, base=None):
    lines, addrs = [], []
    start = max(0x200, (base or 0x200) & ~0xF)
    for a in range(start, db.end, 16):
        chunk = db.rom[a - 0x200:min(db.end, a + 16) - 0x200]
        if not chunk:
            break
        hx = ' '.join('%02X' % b for b in chunk)
        txt = ''.join(chr(b) if 0x20 <= b < 0x7F else '.' for b in chunk)
        lines.append('%04X  %-47s  |%s|' % (a, hx, txt))
        addrs.append(a)
        if len(lines) >= 1024:
            break
    return lines, addrs


class App:
    def __init__(self, rom_path, decoder='bf'):
        self.rom_path = rom_path
        self.decoder = decoder
        self.rom = bytearray(open(rom_path, 'rb').read())
        self.db_path = bfdb.default_path(rom_path)
        self.db = self._build()
        if os.path.exists(self.db_path):
            bfdb.load(self.db, self.db_path)
        self.tab = 0
        self.cur = [0] * len(TABS)
        self.top = [0] * len(TABS)
        self.content = [[] for _ in TABS]
        self.addrs = [[] for _ in TABS]
        self.xref_addr = None
        self.history = []
        self.log = ['opened %s (%d bytes)' % (rom_path, len(self.rom))]
        self.dirty = False
        self.message = 'Enter follow  g goto  x xrefs  n rename  ; comment  a patch  e emulate  ? help'
        self.rebuild_all()
        for t in range(len(TABS)):
            for i, a in enumerate(self.addrs[t]):
                if a is not None:
                    self.cur[t] = i
                    break

    def _build(self):
        return Database(bytes(self.rom), decoder=self.decoder, path=self.rom_path)

    def rebuild_all(self):
        old_names, old_comments = self.db.names, self.db.comments
        self.db = self._build()
        self.db.names.update(old_names)
        self.db.comments.update(old_comments)
        self.content[0], self.addrs[0] = build_listing(self.db, False)
        self.content[1], self.addrs[1] = build_listing(self.db, True)
        self.content[2], self.addrs[2] = build_funcs(self.db)
        self.content[3], self.addrs[3] = build_strings(self.db)
        self.content[4], self.addrs[4] = build_xrefs(self.db, self.xref_addr)
        self.content[5], self.addrs[5] = build_hex(self.db, 0x200)
        self.content[6] = self.db.to_dot_cfg().splitlines()
        self.addrs[6] = [None] * len(self.content[6])
        self.content[7] = list(self.log)
        self.addrs[7] = [None] * len(self.content[7])
        for t in range(len(TABS)):
            if self.cur[t] >= len(self.content[t]):
                self.cur[t] = max(0, len(self.content[t]) - 1)

    def addr_at_cursor(self):
        lines = self.addrs[self.tab]
        i = self.cur[self.tab]
        return lines[i] if 0 <= i < len(lines) else None

    def jump_to(self, addr, tab=0, record=True):
        if record:
            self.history.append((self.tab, self.cur[self.tab],
                                 self.addrs[self.tab][self.cur[self.tab]]
                                 if self.addrs[self.tab] else None))
        self.tab = tab
        lines = self.addrs[tab]
        for i, a in enumerate(lines):
            if a == addr:
                self.cur[tab] = i
                return True
        return False

    def back(self):
        if not self.history:
            self.message = 'no history'
            return
        tab, cur, addr = self.history.pop()
        self.tab = tab
        self.cur[tab] = cur
        self.message = 'back to %s' % TABS[tab]

    def log_line(self, text):
        self.log.append(text)
        self.content[7] = list(self.log)
        self.addrs[7] = [None] * len(self.content[7])

    # ------------------------------------------------------------------
    def handle(self, stdscr, c):
        h, w = stdscr.getmaxyx()
        page = max(1, h - 4)
        if c == ord('q'):
            return False
        if c == ord('?'):
            self.show_help(stdscr)
            return True
        if 49 <= c <= 56:  # '1'..'8'
            self.tab = c - 49
            return True
        if c == 9:  # Tab
            self.tab = (self.tab + 1) % len(TABS)
            return True
        if c == 353:  # BackTab
            self.tab = (self.tab - 1) % len(TABS)
            return True
        lines = self.content[self.tab]
        cur = self.cur[self.tab]
        if c in (curses.KEY_UP, ord('k')):
            cur = max(0, cur - 1)
        elif c in (curses.KEY_DOWN, ord('j')):
            cur = min(len(lines) - 1, cur + 1)
        elif c == curses.KEY_PPAGE:
            cur = max(0, cur - page)
        elif c == curses.KEY_NPAGE:
            cur = min(len(lines) - 1, cur + page)
        elif c == curses.KEY_HOME:
            cur = 0
        elif c == curses.KEY_END:
            cur = max(0, len(lines) - 1)
        elif c in (10, 13, curses.KEY_ENTER):
            self.activate()
        elif c == ord('g'):
            s = self.prompt(stdscr, 'goto:')
            try:
                addr = int(s, 16)
            except ValueError:
                self.message = 'bad address %r' % s
            else:
                self.tab = 0
                if self.jump_to(addr, 0):
                    self.message = 'at %03X' % addr
                else:
                    self.message = 'address %03X not in listing' % addr
        elif c == ord('x'):
            a = self.addr_at_cursor()
            if a is None:
                self.message = 'no address here'
            else:
                self.history.append((self.tab, self.cur[self.tab], a))
                self.xref_addr = a
                self.content[4], self.addrs[4] = build_xrefs(self.db, a)
                self.tab = 4
                self.cur[4] = 0
                self.message = 'xrefs to %03X' % a
        elif c == ord('n'):
            a = self.addr_at_cursor()
            if a is None:
                self.message = 'no address here'
            else:
                s = self.prompt(stdscr, 'name %03X: ' % a)
                if s:
                    self.db.names[a] = s
                    self.dirty = True
                    self.rebuild_all()
                    self.jump_to(a, 0, record=False)
                    self.message = 'renamed %03X -> %s' % (a, s)
        elif c in (ord(';'), ord('c')):
            a = self.addr_at_cursor()
            if a is None:
                self.message = 'no address here'
            else:
                s = self.prompt(stdscr, 'comment %03X: ' % a)
                if s:
                    self.db.comments[a] = s
                elif a in self.db.comments:
                    del self.db.comments[a]
                self.dirty = True
                self.rebuild_all()
                self.message = 'comment set on %03X' % a
        elif c == ord('a'):
            a = self.addr_at_cursor()
            if a is None or a not in self.db.insns:
                self.message = 'no instruction here'
            else:
                s = self.prompt(stdscr, 'asm %03X: ' % a)
                if s:
                    self.patch(a, s)
        elif c == ord('/'):
            s = self.prompt(stdscr, 'search: ')
            if s:
                q = s.lower()
                hit = None
                for i, line in enumerate(self.content[0]):
                    if q in line.lower():
                        hit = i
                        break
                if hit is None:
                    self.message = 'not found: %s' % s
                else:
                    self.tab = 0
                    self.cur[0] = hit
                    self.message = 'match: ' + self.content[0][hit].strip()[:64]
        elif c == ord('e'):
            self.emulate()
        elif c == ord('b'):
            self.back()
        elif c == ord('s'):
            self.save()
        return True

    def patch(self, addr, text):
        word = chip8.assemble(text)
        if word is None:
            self.message = 'cannot assemble %r' % text
            return
        off = addr - 0x200
        self.rom[off:off + 2] = word.to_bytes(2, 'big')
        self.rebuild_all()
        self.jump_to(addr, 0, record=False)
        self.message = 'patched %03X = %04X (%s)' % (addr, word, text)

    def emulate(self):
        self.log_line('emulating %s...' % os.path.basename(self.rom_path))
        vm = emulator.Chip8(bytes(self.rom))
        tr = vm.run(200_000)
        new = sorted(a for a in tr.executed if a not in self.db.code)
        self.log_line('halted=%s cycles=%d unique_pcs=%d draws=%d' % (
            tr.halted, tr.cycles, len(tr.executed), tr.draws))
        self.log_line('covered %d/%d static instructions' % (
            len([a for a in tr.executed if a in self.db.code]),
            len(self.db.code)))
        if new:
            self.log_line('executed outside static code: ' +
                          ', '.join('%03X' % a for a in new[:48]))
        else:
            self.log_line('every executed address was already code')
        self.tab = 7
        self.cur[7] = max(0, len(self.content[7]) - 1)
        self.message = 'emulation done'

    def save(self):
        try:
            bfdb.save(self.db, self.db_path)
            self.dirty = False
            self.message = 'saved ' + self.db_path
        except OSError as e:
            self.message = 'save failed: %s' % e

    def activate(self):
        lines = self.addrs[self.tab]
        i = self.cur[self.tab]
        a = lines[i] if 0 <= i < len(lines) else None
        if a is None:
            self.message = 'nothing to follow'
            return
        if self.tab == 0:
            ins = self.db.insns.get(a)
            if ins is None:
                self.message = 'not an instruction'
                return
            if ins.kind in ('jump', 'call', 'ijump') and ins.target is not None:
                if self.jump_to(ins.target):
                    self.message = 'followed to %03X' % ins.target
                else:
                    self.message = 'target %03X is not code' % ins.target
            elif ins.data_ref is not None:
                self.jump_to(ins.data_ref)
                self.message = 'data at %03X' % ins.data_ref
            else:
                self.message = 'no branch or reference here'
        elif self.tab in (2, 3, 4):
            self.jump_to(a)
            self.message = 'jumped to %03X' % a
        elif self.tab == 5:
            if a in self.db.code:
                self.jump_to(a)
                self.message = 'jumped to %03X' % a
            else:
                self.message = '%03X is data' % a

    def show_help(self, stdscr):
        h, w = stdscr.getmaxyx()
        stdscr.erase()
        for i, line in enumerate(HELP):
            if i >= h:
                break
            stdscr.addnstr(i, 0, line[:max(0, w - 1)], max(0, w - 1))
        stdscr.refresh()
        stdscr.getch()

    def prompt(self, stdscr, label):
        h, w = stdscr.getmaxyx()
        curses = self.curses
        curses.echo()
        try:
            curses.curs_set(1)
        except curses.error:
            pass
        stdscr.addnstr(h - 1, 0, (label + ' ').ljust(w - 1)[:w - 1], w - 1,
                       curses.A_REVERSE)
        stdscr.refresh()
        try:
            raw = stdscr.getstr(h - 1, min(len(label) + 1, w - 2), 80)
        except curses.error:
            raw = b''
        curses.noecho()
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        return raw.decode('latin-1').strip()


def run(stdscr, app):
    curses = app.curses
    stdscr.keypad(True)
    try:
        curses.curs_set(0)
    except curses.error:
        pass

    while True:
        stdscr.erase()
        h, w = stdscr.getmaxyx()
        # tab bar
        bar = ' ' + '  '.join('%d %s' % (i + 1, t) for i, t in enumerate(TABS))
        stdscr.addnstr(0, 0, bar.ljust(w - 1)[:w - 1], w - 1, curses.A_REVERSE)
        # content
        body = max(1, h - 3)
        tab = app.tab
        lines = app.content[tab]
        cur = app.cur[tab]
        top = app.top[tab]
        if cur < top:
            top = cur
        if cur >= top + body:
            top = cur - body + 1
        app.top[tab] = top
        for row in range(body):
            i = top + row
            if i >= len(lines):
                break
            attr = curses.A_REVERSE if i == cur else curses.A_NORMAL
            text = lines[i].expandtabs(4)
            if len(text) > w - 1:
                text = text[:w - 2] + '~'
            stdscr.addnstr(1 + row, 0, text.ljust(w - 1)[:w - 1], w - 1, attr)
        # status
        a = app.addrs[tab][cur] if 0 <= cur < len(app.addrs[tab]) else None
        if a is not None:
            ins = app.db.insns.get(a)
            left = '%03X' % a
            if ins:
                left += '  ' + ins.text
            xr = app.db.xrefs.get(a, [])
            if xr:
                left += '  xrefs: ' + ','.join('%03X' % s for s, _ in xr[:4])
            if a in app.db.comments:
                left += '  ; ' + app.db.comments[a]
        else:
            left = '%s  (%d lines)' % (TABS[tab], len(lines))
        stdscr.addnstr(h - 2, 0, left.ljust(w - 1)[:w - 1], w - 1)
        # message / hints
        msg = app.message
        if app.dirty:
            msg = '[modified] ' + msg
        stdscr.addnstr(h - 1, 0, msg.ljust(w - 1)[:w - 1], w - 1,
                       curses.A_REVERSE)
        stdscr.refresh()
        c = stdscr.getch()
        if not app.handle(stdscr, c):
            return


def main():
    ap = argparse.ArgumentParser(description='bfDIZAS interactive disassembler')
    ap.add_argument('rom')
    ap.add_argument('--decoder', choices=('bf', 'py'), default='bf')
    args = ap.parse_args()
    if not os.path.exists(args.rom):
        sys.stderr.write('no such rom: %s\n' % args.rom)
        return 2
    if args.decoder == 'bf':
        sys.stderr.write('decoding with disasm.bf (one pass over the ROM)...\n')
        sys.stderr.flush()
    app = App(args.rom, args.decoder)
    app.curses = curses
    curses.wrapper(run, app)
    return 0


if __name__ == '__main__':
    sys.exit(main())
