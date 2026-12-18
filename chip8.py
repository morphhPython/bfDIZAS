#!/usr/bin/env python3
"""chip8.py - CHIP-8 instruction metadata: decode, encode, format, lift.

The canonical decoder is disasm.bf. This module only knows how to turn the
text it emits into structured fields, and how to encode a patch back into a
16-bit word. Nothing here replaces the brainfuck listing.
"""
from dataclasses import dataclass
from typing import Optional

ENTRY = 0x200
ROM_END = 0x1000

# flow kinds
NORMAL = 'normal'
JUMP = 'jump'
CALL = 'call'
RET = 'ret'
SKIP = 'skip'
IJUMP = 'ijump'
INVALID = 'invalid'
SYS = 'sys'

SKIP_MNEMS = ('SE', 'SNE', 'SKP', 'SKNP')

# Special 00E0-family opcodes that the linear disassembler prints as SYS nnn.
SYS_ALIASES = {
    0x0FB: ('SCROLL_DOWN', NORMAL),
    0x0FC: ('SCROLL_RIGHT', NORMAL),
    0x0FD: ('EXIT', RET),
    0x0FE: ('LOW', NORMAL),
    0x0FF: ('HIGH', NORMAL),
}


@dataclass
class Decoded:
    word: int
    text: str
    mnem: str
    ops: list
    kind: str
    target: Optional[int] = None
    data_ref: Optional[int] = None
    imm: Optional[int] = None
    reg: Optional[int] = None
    alias: Optional[str] = None


def _text_of(word):
    """Reference formatting, byte-identical to disasm.bf output."""
    n1, n2, n3, n4 = (word >> 12) & 15, (word >> 8) & 15, (word >> 4) & 15, word & 15
    nnn, nn = word & 0xFFF, word & 0xFF
    vx, vy = 'V%X' % n2, 'V%X' % n3
    if n1 == 0x0:
        if word == 0x00E0:
            return 'CLS'
        if word == 0x00EE:
            return 'RET'
        return 'SYS %03X' % nnn
    if n1 == 0x1:
        return 'JP %03X' % nnn
    if n1 == 0x2:
        return 'CALL %03X' % nnn
    if n1 == 0x3:
        return 'SE %s, %02X' % (vx, nn)
    if n1 == 0x4:
        return 'SNE %s, %02X' % (vx, nn)
    if n1 == 0x5:
        return 'SE %s, %s' % (vx, vy) if n4 == 0 else 'DW %04X' % word
    if n1 == 0x6:
        return 'LD %s, %02X' % (vx, nn)
    if n1 == 0x7:
        return 'ADD %s, %02X' % (vx, nn)
    if n1 == 0x8:
        names = {0x0: 'LD', 0x1: 'OR', 0x2: 'AND', 0x3: 'XOR',
                 0x4: 'ADD', 0x5: 'SUB', 0x7: 'SUBN'}
        if n4 in names:
            return '%s %s, %s' % (names[n4], vx, vy)
        if n4 == 0x6:
            return 'SHR %s' % vx
        if n4 == 0xE:
            return 'SHL %s' % vx
        return 'DW %04X' % word
    if n1 == 0x9:
        return 'SNE %s, %s' % (vx, vy) if n4 == 0 else 'DW %04X' % word
    if n1 == 0xA:
        return 'LD I, %03X' % nnn
    if n1 == 0xB:
        return 'JP V0, %03X' % nnn
    if n1 == 0xC:
        return 'RND %s, %02X' % (vx, nn)
    if n1 == 0xD:
        return 'DRW %s, %s, %X' % (vx, vy, n4)
    if n1 == 0xE:
        if n3 == 0x9 and n4 == 0xE:
            return 'SKP %s' % vx
        if n3 == 0xA and n4 == 0x1:
            return 'SKNP %s' % vx
        return 'DW %04X' % word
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
    return fx.get((n3, n4), 'DW %04X' % word)


def decode_word(word):
    text = _text_of(word)
    return parse_text(text, word)


def parse_text(text, word=None):
    parts = text.split(None, 1)
    mnem = parts[0] if parts else 'DW'
    rest = parts[1] if len(parts) > 1 else ''
    ops = [o.strip() for o in rest.split(',')] if rest else []

    d = Decoded(word=word if word is not None else 0, text=text,
                mnem=mnem, ops=ops, kind=NORMAL)

    if mnem == 'RET':
        d.kind = RET
    elif mnem == 'CLS':
        d.kind = NORMAL
    elif mnem == 'SYS':
        d.kind = SYS
        val = int(ops[0], 16) if ops else 0
        alias = SYS_ALIASES.get(val)
        if alias:
            d.alias, d.kind = alias
    elif mnem == 'JP':
        if len(ops) == 2:
            d.kind = IJUMP
            d.target = int(ops[1], 16)
        else:
            d.kind = JUMP
            d.target = int(ops[0], 16)
    elif mnem == 'CALL':
        d.kind = CALL
        d.target = int(ops[0], 16)
    elif mnem in SKIP_MNEMS:
        d.kind = SKIP
    elif mnem == 'DW':
        d.kind = INVALID
    elif mnem == 'LD':
        if ops and ops[0] == 'I':
            d.data_ref = int(ops[1], 16)
    elif mnem in ('SE', 'SNE', 'RND', 'DRW'):
        if len(ops) >= 2:
            try:
                d.imm = int(ops[-1], 16)
            except ValueError:
                d.imm = None
    elif mnem in ('ADD', 'OR', 'AND', 'XOR', 'SUB', 'SUBN', 'SHR', 'SHL'):
        if len(ops) >= 2:
            try:
                d.imm = int(ops[-1], 16)
            except ValueError:
                d.imm = None

    if ops and ops[0].startswith('V') and len(ops[0]) == 2:
        try:
            d.reg = int(ops[0][1], 16)
        except ValueError:
            pass
    return d


def encode(mnem, ops):
    """Assemble one instruction back to a 16-bit word, or None."""
    m = mnem.upper()
    ops = [o.strip() for o in ops]
    if m == 'CLS':
        return 0x00E0
    if m == 'RET':
        return 0x00EE
    if m in ('SCROLL_DOWN', 'SCROLL_RIGHT', 'EXIT', 'LOW', 'HIGH'):
        return {'SCROLL_DOWN': 0x00FB, 'SCROLL_RIGHT': 0x00FC, 'EXIT': 0x00FD,
                'LOW': 0x00FE, 'HIGH': 0x00FF}[m]
    if m == 'SYS':
        return 0x0000 | (int(ops[0], 16) & 0xFFF)
    if m == 'JP':
        if len(ops) == 2:
            return 0xB000 | (int(ops[1], 16) & 0xFFF)
        return 0x1000 | (int(ops[0], 16) & 0xFFF)
    if m == 'CALL':
        return 0x2000 | (int(ops[0], 16) & 0xFFF)

    def vx(s):
        return int(s[1], 16) & 0xF

    if m in ('SE', 'SNE') and len(ops) == 2:
        base = 0x3000 if m == 'SE' else 0x4000
        if ops[1].startswith('V'):
            base = 0x5000 if m == 'SE' else 0x9000
            return base | (vx(ops[0]) << 8) | (vx(ops[1]) << 4)
        return base | (vx(ops[0]) << 8) | (int(ops[1], 16) & 0xFF)
    if m == 'SKP':
        return 0xE09E | (vx(ops[0]) << 8)
    if m == 'SKNP':
        return 0xE0A1 | (vx(ops[0]) << 8)
    if m == 'LD':
        a, b = ops[0], ops[1]
        if a == 'I':
            return 0xA000 | (int(b, 16) & 0xFFF)
        if a == 'DT':
            return 0xF015 | (vx(b) << 8)
        if a == 'ST':
            return 0xF018 | (vx(b) << 8)
        if a == 'F':
            return 0xF029 | (vx(b) << 8)
        if a == 'B':
            return 0xF033 | (vx(b) << 8)
        if a == '[I]':
            return 0xF055 | (vx(b) << 8)
        if b == '[I]':
            return 0xF065 | (vx(a) << 8)
        if b == 'DT':
            return 0xF007 | (vx(a) << 8)
        if b == 'K':
            return 0xF00A | (vx(a) << 8)
        return 0x6000 | (vx(a) << 8) | (int(b, 16) & 0xFF)
    if m == 'ADD':
        if ops[0] == 'I':
            return 0xF01E | (vx(ops[1]) << 8)
        if ops[1].startswith('V'):
            return 0x8004 | (vx(ops[0]) << 8) | (vx(ops[1]) << 4)
        return 0x7000 | (vx(ops[0]) << 8) | (int(ops[1], 16) & 0xFF)
    if m in ('OR', 'AND', 'XOR', 'SUB', 'SUBN'):
        code = {'OR': 0x1, 'AND': 0x2, 'XOR': 0x3, 'SUB': 0x5, 'SUBN': 0x7}[m]
        return 0x8000 | (vx(ops[0]) << 8) | (vx(ops[1]) << 4) | code
    if m in ('SHR', 'SHL'):
        return (0x8006 if m == 'SHR' else 0x800E) | (vx(ops[0]) << 8)
    if m == 'RND':
        return 0xC000 | (vx(ops[0]) << 8) | (int(ops[1], 16) & 0xFF)
    if m == 'DRW':
        return 0xD000 | (vx(ops[0]) << 8) | (vx(ops[1]) << 4) | (int(ops[2], 16) & 0xF)
    return None


def assemble(text):
    """Parse one instruction line ('LD V0, 05') and return its word."""
    parts = text.strip().split(None, 1)
    if not parts:
        return None
    mnem = parts[0].upper()
    ops = [o.strip() for o in parts[1].split(',')] if len(parts) > 1 else []
    return encode(mnem, ops)


def condition(mnem, ops):
    """C-like condition for a skip instruction."""
    if mnem == 'SE':
        return '%s == %s' % (ops[0], _hex(ops[1]))
    if mnem == 'SNE':
        return '%s != %s' % (ops[0], _hex(ops[1]))
    if mnem == 'SKP':
        return 'key_pressed(%s)' % ops[0]
    if mnem == 'SKNP':
        return '!key_pressed(%s)' % ops[0]
    return '/* ? */'


def _hex(tok):
    try:
        int(tok, 16)
        return '0x' + tok
    except ValueError:
        return tok


def lift(ins):
    """One instruction -> one C-like statement. Branch targets use raw hex;
    the decompiler substitutes labels."""
    m, ops = ins.mnem, ins.ops
    if m == 'CLS':
        return 'cls();'
    if m == 'RET':
        return 'return;'
    if m == 'SYS':
        if ins.alias == 'EXIT':
            return 'exit();'
        if ins.alias:
            return '%s();' % ins.alias.lower()
        return 'sys(0x%s);' % ops[0]
    if m == 'JP':
        if len(ops) == 2:
            return 'goto *(0x%s + %s);' % (ops[1], ops[0])
        return 'goto 0x%s;' % ops[0]
    if m == 'CALL':
        return 'sub_%s();' % ops[0]
    if m in SKIP_MNEMS:
        return 'if (%s)' % condition(m, ops)
    if m == 'LD':
        a = ops[0]
        b = ops[1]
        if a == 'I':
            return 'I = 0x%s;' % b
        if a == 'DT':
            return 'DT = %s;' % b
        if a == 'ST':
            return 'ST = %s;' % b
        if a == 'F':
            return 'I = font(%s);' % b
        if a == 'B':
            return 'bcd(%s);' % b
        if a == '[I]':
            return 'save_regs(%s);' % b
        if b == '[I]':
            return 'load_regs(%s);' % a
        if b == 'DT':
            return '%s = DT;' % a
        if b == 'K':
            return '%s = get_key();' % a
        return '%s = %s;' % (a, _hex(b))
    if m == 'ADD':
        if ops[0] == 'I':
            return 'I += %s;' % ops[1]
        return '%s += %s;' % (ops[0], _hex(ops[1]))
    if m in ('OR', 'AND', 'XOR'):
        op = {'OR': '|=', 'AND': '&=', 'XOR': '^='}[m]
        return '%s %s %s;' % (ops[0], op, ops[1])
    if m == 'SUB':
        return '%s -= %s;' % (ops[0], ops[1])
    if m == 'SUBN':
        return '%s = %s - %s;' % (ops[0], ops[1], ops[0])
    if m == 'SHR':
        return '%s >>= 1;' % ops[0]
    if m == 'SHL':
        return '%s <<= 1;' % ops[0]
    if m == 'RND':
        return '%s = rand() & 0x%s;' % (ops[0], ops[1])
    if m == 'DRW':
        return 'draw(%s, %s, 0x%s);' % (ops[0], ops[1], ops[2])
    if m == 'DW':
        return 'dw(0x%s);' % ops[0]
    return '/* %s */' % ins.text
