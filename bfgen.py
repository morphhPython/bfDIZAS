#!/usr/bin/env python3
"""bfgen.py - brainfuck code emitter with the primitives the disassembler needs.

Cells are byte-sized (0..255, wrapping). Every composite op is emitted with
matched brackets: '[' and ']' always land on the same cell index.
"""


class BF:
    def __init__(self):
        self.idx = {}
        self.n = 0
        self.p = 0
        self.code = []
        self.free_t = []
        self.ntmp = 0
        self.cell('out')
        self.cell('home')

    # ---- layout / pointer ----
    def cell(self, name):
        if name not in self.idx:
            self.idx[name] = self.n
            self.n += 1
        return self.idx[name]

    def _i(self, x):
        return self.cell(x) if isinstance(x, str) else x

    def go(self, x):
        i = self._i(x)
        if i > self.p:
            self.code.append('>' * (i - self.p))
        elif i < self.p:
            self.code.append('<' * (self.p - i))
        self.p = i

    def emit(self, s):
        self.code.append(s)

    # ---- cells ----
    def clear(self, x):
        self.go(x)
        self.emit('[-]')

    def add(self, x, k):
        if k == 0:
            return
        self.go(x)
        self.emit('+' * k if k > 0 else '-' * (-k))

    def set(self, x, v):
        self.clear(x)
        self.add(x, v)

    def tmp(self):
        if self.free_t:
            t = self.free_t.pop()
            self.clear(t)
            return t
        t = self.cell('_t%d' % self.ntmp)
        self.ntmp += 1
        self.clear(t)
        return t

    def free(self, t):
        self.clear(t)
        self.free_t.append(t)

    # ---- copy / move ----
    def copy(self, src, dst):
        s, d = self._i(src), self._i(dst)
        if s == d:
            return
        t = self.tmp()
        self.clear(d)
        self.go(s)
        self.emit('[')
        self.add(s, -1)
        self.add(d, 1)
        self.add(t, 1)
        self.go(s)
        self.emit(']')
        self.go(t)
        self.emit('[')
        self.add(t, -1)
        self.add(s, 1)
        self.go(t)
        self.emit(']')
        self.free(t)

    def add_cell(self, src, dst):
        """dst += src, src is destroyed."""
        s, d = self._i(src), self._i(dst)
        self.go(s)
        self.emit('[')
        self.add(s, -1)
        self.add(d, 1)
        self.go(s)
        self.emit(']')

    def move(self, src, dst):
        self.clear(dst)
        self.add_cell(src, dst)

    # ---- flags / branches ----
    def bitcopy(self, x):
        t = self.tmp()
        self.copy(x, t)
        return t

    def eqflag(self, x, k):
        """returns a fresh flag cell: 1 if value(x) == k else 0. x preserved."""
        t = self.tmp()
        f = self.tmp()
        self.copy(x, t)
        self.add(t, -k)
        self.set(f, 1)
        self.go(t)
        self.emit('[')
        self.add(f, -1)
        self.go(t)
        self.emit('[-]')
        self.emit(']')
        self.free(t)
        return f

    def on_bit(self, bit, body):
        """run body() once iff value(bit) != 0. bit preserved."""
        t = self.tmp()
        self.copy(bit, t)
        self.go(t)
        self.emit('[')
        body()
        self.go(t)
        self.emit('[-]')
        self.emit(']')
        self.free(t)

    def if_flag_else(self, f, A, B):
        """A() if f != 0 else B(). f preserved."""
        g = self.tmp()
        self.set(g, 1)
        self.on_bit(f, lambda: self.set(g, 0))
        self.on_bit(f, A)
        self.on_bit(g, B)
        self.free(g)

    def if_eq_else(self, x, k, A, B):
        f = self.eqflag(x, k)
        self.if_flag_else(f, A, B)
        self.free(f)

    def dispatch(self, x, cases, default):
        if not cases:
            default()
            return
        k, fn = cases[0]
        self.if_eq_else(x, k, fn,
                        lambda: self.dispatch(x, cases[1:], default))

    # ---- bit groups: 4 cells little-endian weights 1,2,4,8 ----
    def ge10(self, bits, flag):
        """flag = 1 iff nibble value >= 10 (b3 and (b2 or b1))."""
        self.set(flag, 0)
        b1, b2, b3 = bits[1], bits[2], bits[3]

        def when3():
            u = self.tmp()
            self.set(u, 0)
            x = self.bitcopy(b1)
            self.on_bit(x, lambda: self.set(u, 1))
            self.free(x)
            x = self.bitcopy(b2)
            self.on_bit(x, lambda: self.set(u, 1))
            self.free(x)
            y = self.bitcopy(u)
            self.on_bit(y, lambda: self.set(flag, 1))
            self.free(y)
            self.free(u)

        x = self.bitcopy(b3)
        self.on_bit(x, when3)
        self.free(x)

    def bits_val(self, bits, dst):
        """dst = nibble value; destroys the bit cells."""
        self.set(dst, 0)
        for w, b in zip((1, 2, 4, 8), bits):
            self.go(b)
            self.emit('[')
            self.add(dst, w)
            self.go(b)
            self.emit('[-]')
            self.emit(']')

    def inc_bits(self, bits, carry):
        """increment little-endian bit list; run carry() on overflow."""
        if not bits:
            if carry:
                carry()
            return
        b = bits[0]
        f = self.eqflag(b, 1)

        def one():
            self.set(b, 0)
            self.inc_bits(bits[1:], carry)

        def zero():
            self.set(b, 1)

        self.if_flag_else(f, one, zero)
        self.free(f)

    # ---- byte -> nibbles ----
    def divmod(self, src, lo_v, lo_g, hi_v, hi_g):
        """split byte in src (destroyed) into low/high nibble value + ge10 flag."""
        bits = [self.cell('cb%d' % i) for i in range(4)]
        hbits = [self.cell('ch%d' % i) for i in range(4)]
        for b in bits + hbits:
            self.clear(b)
        self.go(src)
        self.emit('[')
        self.add(src, -1)
        self.inc_bits(bits, lambda: self.inc_bits(hbits, None))
        self.go(src)
        self.emit(']')
        self.ge10(bits, lo_g)
        self.ge10(hbits, hi_g)
        self.bits_val(bits, lo_v)
        self.bits_val(hbits, hi_v)

    # ---- output ----
    def pchar(self, ch):
        self.set('out', ord(ch))
        self.go('out')
        self.emit('.')

    def pstr(self, s):
        for ch in s:
            self.pchar(ch)

    def print_nib(self, v, g):
        out = 'out'
        self.set(out, 48)
        t = self.tmp()
        self.copy(v, t)
        self.add_cell(t, out)
        self.free(t)
        x = self.bitcopy(g)
        self.on_bit(x, lambda: self.add(out, 7))
        self.free(x)
        self.go(out)
        self.emit('.')

    def print_addr_digit(self, bits4):
        v = self.tmp()
        gg = self.tmp()
        tb = [self.bitcopy(b) for b in bits4]
        self.ge10(tb, gg)
        self.bits_val(tb, v)
        for t in tb:
            self.free(t)
        self.print_nib(v, gg)
        self.free(v)
        self.free(gg)

    # ---- output file ----
    def text(self):
        return ''.join(self.code)
