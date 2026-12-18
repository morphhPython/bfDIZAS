#!/usr/bin/env python3
"""emulator.py - headless CHIP-8 interpreter for dynamic analysis.

Static recursive descent cannot see past `JP V0, nnn` or self-modifying
code. Running the ROM fills that gap: every address that actually executes
is recorded, every byte a DRW or LD I touches is logged, and the trace can
be merged back into the Database as confirmed code.

    python3 emulator.py rom.ch8 --cycles 500000
"""
import argparse
import random
import sys

FONT = bytes([
    0xF0, 0x90, 0x90, 0x90, 0xF0,  # 0
    0x20, 0x60, 0x20, 0x20, 0x70,  # 1
    0xF0, 0x10, 0xF0, 0x80, 0xF0,  # 2
    0xF0, 0x10, 0xF0, 0x10, 0xF0,  # 3
    0x90, 0x90, 0xF0, 0x10, 0x10,  # 4
    0xF0, 0x80, 0xF0, 0x10, 0xF0,  # 5
    0xF0, 0x80, 0xF0, 0x90, 0xF0,  # 6
    0xF0, 0x10, 0x20, 0x40, 0x40,  # 7
    0xF0, 0x90, 0xF0, 0x90, 0xF0,  # 8
    0xF0, 0x90, 0xF0, 0x10, 0xF0,  # 9
    0xF0, 0x90, 0xF0, 0x90, 0x90,  # A
    0xE0, 0x90, 0xE0, 0x90, 0xE0,  # B
    0xF0, 0x80, 0x80, 0x80, 0xF0,  # C
    0xE0, 0x90, 0x90, 0x90, 0xE0,  # D
    0xF0, 0x80, 0xF0, 0x80, 0xF0,  # E
    0xF0, 0x80, 0xF0, 0x80, 0x80,  # F
])


class Trace:
    def __init__(self):
        self.executed = set()
        self.counts = {}
        self.data_reads = set()
        self.data_writes = set()
        self.cycles = 0
        self.halted = 'limit'
        self.final_pc = 0x200
        self.screen_writes = 0
        self.wait_keys = 0
        self.draws = 0


class Chip8:
    def __init__(self, rom: bytes, seed: int = 0x1234):
        self.rom = rom if len(rom) % 2 == 0 else rom + b'\x00'
        self.mem = bytearray(4096)
        self.mem[0x50:0x50 + len(FONT)] = FONT
        n = min(len(self.rom), 4096 - 0x200)
        self.mem[0x200:0x200 + n] = self.rom[:n]
        self.v = [0] * 16
        self.i = 0
        self.pc = 0x200
        self.stack = []
        self.dt = 0
        self.st = 0
        self.display = bytearray(64 * 32)
        self.rng = random.Random(seed)
        self.keys = [False] * 16

    # -- helpers ------------------------------------------------------
    def _word(self, addr):
        return (self.mem[addr] << 8) | self.mem[addr + 1]

    def _skip(self):
        self.pc = (self.pc + 2) & 0xFFF

    def step(self, trace: Trace):
        pc = self.pc
        if pc < 0x200 or pc > 0xFFE:
            trace.halted = 'pc-out-of-range'
            return False
        op = self._word(pc)
        trace.executed.add(pc)
        trace.counts[pc] = trace.counts.get(pc, 0) + 1
        trace.cycles += 1
        n1 = (op >> 12) & 0xF
        x = (op >> 8) & 0xF
        y = (op >> 4) & 0xF
        nn = op & 0xFF
        nnn = op & 0xFFF
        n = op & 0xF
        nxt = pc + 2

        if op == 0x00E0:
            self.display[:] = b'\x00' * len(self.display)
            trace.screen_writes += 1
        elif op == 0x00EE:
            if not self.stack:
                trace.halted = 'ret-without-call'
                return False
            nxt = self.stack.pop()
        elif n1 == 0x0:
            pass  # SYS / scroll / low-res are no-ops headless
        elif n1 == 0x1:
            nxt = nnn
        elif n1 == 0x2:
            self.stack.append(nxt)
            nxt = nnn
        elif n1 == 0x3:
            if self.v[x] == nn:
                nxt += 2
        elif n1 == 0x4:
            if self.v[x] != nn:
                nxt += 2
        elif n1 == 0x5 and n == 0:
            if self.v[x] == self.v[y]:
                nxt += 2
        elif n1 == 0x6:
            self.v[x] = nn
        elif n1 == 0x7:
            self.v[x] = (self.v[x] + nn) & 0xFF
        elif n1 == 0x8:
            if n == 0x0:
                self.v[x] = self.v[y]
            elif n == 0x1:
                self.v[x] |= self.v[y]
            elif n == 0x2:
                self.v[x] &= self.v[y]
            elif n == 0x3:
                self.v[x] ^= self.v[y]
            elif n == 0x4:
                s = self.v[x] + self.v[y]
                self.v[0xF] = 1 if s > 0xFF else 0
                self.v[x] = s & 0xFF
            elif n == 0x5:
                self.v[0xF] = 1 if self.v[x] >= self.v[y] else 0
                self.v[x] = (self.v[x] - self.v[y]) & 0xFF
            elif n == 0x6:
                self.v[0xF] = self.v[x] & 1
                self.v[x] >>= 1
            elif n == 0x7:
                self.v[0xF] = 1 if self.v[y] >= self.v[x] else 0
                self.v[x] = (self.v[y] - self.v[x]) & 0xFF
            elif n == 0xE:
                self.v[0xF] = (self.v[x] >> 7) & 1
                self.v[x] = (self.v[x] << 1) & 0xFF
            else:
                trace.halted = 'bad-op-8xxx'
                return False
        elif n1 == 0x9 and n == 0:
            if self.v[x] != self.v[y]:
                nxt += 2
        elif n1 == 0xA:
            self.i = nnn
        elif n1 == 0xB:
            nxt = (nnn + self.v[0]) & 0xFFF
        elif n1 == 0xC:
            self.v[x] = self.rng.randrange(256) & nn
        elif n1 == 0xD:
            self.v[0xF] = self._draw(x, y, n, trace)
            trace.draws += 1
        elif n1 == 0xE:
            if nn == 0x9E:
                if self.keys[self.v[x] & 0xF]:
                    nxt += 2
            elif nn == 0xA1:
                if not self.keys[self.v[x] & 0xF]:
                    nxt += 2
            else:
                trace.halted = 'bad-op-exxx'
                return False
        elif n1 == 0xF:
            if nn == 0x07:
                self.v[x] = self.dt
            elif nn == 0x0A:
                trace.wait_keys += 1
                self.v[x] = 0  # deterministic key in headless mode
            elif nn == 0x15:
                self.dt = self.v[x]
            elif nn == 0x18:
                self.st = self.v[x]
            elif nn == 0x1E:
                self.i = (self.i + self.v[x]) & 0xFFF
            elif nn == 0x29:
                self.i = 0x50 + (self.v[x] & 0xF) * 5
            elif nn == 0x33:
                val = self.v[x]
                self.mem[self.i & 0xFFF] = val // 100
                self.mem[(self.i + 1) & 0xFFF] = (val // 10) % 10
                self.mem[(self.i + 2) & 0xFFF] = val % 10
                for k in range(3):
                    trace.data_writes.add((self.i + k) & 0xFFF)
            elif nn == 0x55:
                for k in range(x + 1):
                    addr = (self.i + k) & 0xFFF
                    self.mem[addr] = self.v[k]
                    trace.data_writes.add(addr)
                self.i = (self.i + x + 1) & 0xFFF
            elif nn == 0x65:
                for k in range(x + 1):
                    addr = (self.i + k) & 0xFFF
                    self.v[k] = self.mem[addr]
                    trace.data_reads.add(addr)
                self.i = (self.i + x + 1) & 0xFFF
            else:
                trace.halted = 'bad-op-fx%02X' % nn
                return False
        else:
            trace.halted = 'bad-op-%04X' % op
            return False

        if self.dt:
            self.dt = max(0, self.dt - 1)
        self.pc = nxt & 0xFFF
        return True

    def _draw(self, x, y, n, trace):
        vx, vy = self.v[x], self.v[y]
        collision = 0
        for row in range(n):
            addr = (self.i + row) & 0xFFF
            trace.data_reads.add(addr)
            byte = self.mem[addr]
            for bit in range(8):
                if not (byte & (0x80 >> bit)):
                    continue
                px = (vx + bit) % 64
                py = (vy + row) % 32
                idx = py * 64 + px
                if self.display[idx]:
                    collision = 1
                self.display[idx] ^= 1
        return collision

    def run(self, max_cycles=1_000_000, stop_on_exit=True):
        trace = Trace()
        for _ in range(max_cycles):
            if self.pc == 0x00FD:
                trace.halted = 'exit'
                break
            if not self.step(trace):
                break
        trace.final_pc = self.pc
        trace.stack_depth = len(self.stack)
        return trace


def main(argv=None):
    ap = argparse.ArgumentParser(description='headless CHIP-8 emulator + trace')
    ap.add_argument('rom')
    ap.add_argument('--cycles', type=int, default=500_000)
    ap.add_argument('--seed', type=int, default=0x1234)
    ap.add_argument('--json', action='store_true')
    args = ap.parse_args(argv)
    rom = open(args.rom, 'rb').read()
    vm = Chip8(rom, seed=args.seed)
    tr = vm.run(args.cycles)
    if args.json:
        import json
        print(json.dumps({
            'cycles': tr.cycles, 'halted': tr.halted,
            'final_pc': '0x%03X' % tr.final_pc,
            'unique_pcs': len(tr.executed),
            'data_reads': len(tr.data_reads), 'data_writes': len(tr.data_writes),
            'draws': tr.draws, 'wait_keys': tr.wait_keys,
            'hot': sorted(('%03X' % a, c) for a, c in tr.counts.items()
                          if c > 1000),
        }, indent=2))
        return 0
    print('halted: %s  cycles: %d  unique pcs: %d  draws: %d' % (
        tr.halted, tr.cycles, len(tr.executed), tr.draws))
    print('pc range: %03X..%03X' % (min(tr.executed), max(tr.executed)))
    hot = sorted(tr.counts.items(), key=lambda kv: -kv[1])[:8]
    print('hottest: ' + ', '.join('%03X x%d' % (a, c) for a, c in hot))
    print('data reads: %d  writes: %d' % (len(tr.data_reads), len(tr.data_writes)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
