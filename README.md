<div align="center">

# bfDIZAS

**A CHIP-8 disassembler that is itself a brainfuck program.**

266 KB of `><+-.,[]` · 109 tape cells · all 65,536 opcodes verified byte-for-byte

![language](https://img.shields.io/badge/language-brainfuck-blueviolet)
![target](https://img.shields.io/badge/target-CHIP--8-informational)
![tests](https://img.shields.io/badge/opcodes-65536%2F65536-brightgreen)
![license](https://img.shields.io/badge/license-MIT-success)

</div>

`disasm.bf` reads a CHIP-8 program on stdin and writes a listing on stdout.
Nibble extraction, opcode dispatch, hex formatting and the address counter are
all brainfuck. Nothing is decoded by the host, the interpreter or a helper
script.

```
200: CLS
202: LD VA, 05
204: LD VB, 0A
206: ADD VA, V2
208: SE VA, 0F
20A: JP 200
20C: DRW VA, VB, C
20E: LD [I], V0
210: LD I, 123
212: DW 5A71
```

## Quick start

```sh
python3 run.py demo.ch8          # listing for the bundled ROM
python3 run.py rom.ch8 > rom.lst
```

`run.py` compiles `interp.c` on first use (fast path) and falls back to the
pure-Python `interp.py` when no C compiler is present.

## Verification

The brainfuck output is diffed against an independent Python disassembler
(`reference.py`) and must match byte for byte:

```sh
python3 test.py 1792 1           # mixed corpus
python3 test.py 1792 1 0         # opcodes 0x0000..0x06FF in order
```

Exhaustive sweep over the whole 16-bit opcode space:

```sh
for s in $(seq 0 1792 65535); do python3 test.py 1792 1 $s || break; done
```

Result: **37/37 chunks pass — 65,536 of 65,536 opcodes.** A full 3584-byte
ROM (1792 instructions, the largest the 12-bit address space holds) runs in
about 4.5 s with the C interpreter.

## Input protocol

```
byte 0   instruction count, high
byte 1   instruction count, low
bytes    program, two bytes per instruction
```

`run.py` prepares this header, so the brainfuck loop is a plain counted loop.
No EOF probing, no sentinel bytes. Odd-length ROMs are padded with `00`.

## Output format

```
ADDR: MNEMONIC OPERANDS
```

Three uppercase hex digits (`200`..`FFF`, the CHIP-8 address space).
Operands are uppercase hex. Anything outside the opcode map prints as
`DW nnnn`.

<details>
<summary>Full opcode map</summary>

```
00E0 CLS            00EE RET            0NNN SYS nnn
1NNN JP nnn         2NNN CALL nnn       3XNN SE Vx, nn
4XNN SNE Vx, nn     5XY0 SE Vx, Vy      6XNN LD Vx, nn
7XNN ADD Vx, nn     8XY0 LD Vx, Vy      8XY1 OR  Vx, Vy
8XY2 AND Vx, Vy     8XY3 XOR Vx, Vy     8XY4 ADD Vx, Vy
8XY5 SUB Vx, Vy     8XY6 SHR Vx          8XY7 SUBN Vx, Vy
8XYE SHL Vx         9XY0 SNE Vx, Vy      ANNN LD I, nnn
BNNN JP V0, nnn     CXNN RND Vx, nn     DXYN DRW Vx, Vy, n
EX9E SKP Vx         EXA1 SKNP Vx
FX07 LD Vx, DT      FX0A LD Vx, K       FX15 LD DT, Vx
FX18 LD ST, Vx      FX1E ADD I, Vx      FX29 LD F, Vx
FX33 LD B, Vx       FX55 LD [I], Vx     FX65 LD Vx, [I]
```

</details>

## How the brainfuck works

- **Byte → nibbles.** The byte cell counts down to zero while driving a 4-bit
  binary counter; a carry out of bit 3 increments the high nibble. Counting
  replaces division entirely.
- **Nibble → hex digit.** The digit is `'0' + nibble`, plus 7 when
  `bit3 & (bit2 | bit1)` — that expression is exactly "nibble ≥ 10", so no
  comparison primitive is needed for `A`..`F`.
- **Address.** Kept as 12 binary cells (one per address bit) and incremented
  by 2 per instruction with a ripple carry. Printing takes copies of the bit
  groups, so the counter survives the line.
- **Dispatch.** Equality tests only: copy the nibble, subtract the case value,
  zero-test the result. The 16-way chain falls through to `DW nnnn` for
  unknown opcodes.

The program assumes byte cells that wrap at 256, like `interp.c`. It uses 109
tape cells and has balanced brackets — every `[` is matched.

## Files

| file           | role                                                       |
|----------------|------------------------------------------------------------|
| `disasm.bf`    | the disassembler (generated)                               |
| `gen.py`       | meta-assembler that emits `disasm.bf`                      |
| `bfgen.py`     | brainfuck emitter: copies, branches, counters, printing    |
| `interp.c`     | brainfuck interpreter, 8-bit wrapping cells                |
| `interp.py`    | pure-Python interpreter (fallback + test library)          |
| `run.py`       | ROM loader and driver                                      |
| `reference.py` | independent Python CHIP-8 disassembler                     |
| `test.py`      | differential test against `reference.py`                   |
| `demo.ch8`     | sample ROM                                                 |
| `demo.lst`     | its listing, produced by `reference.py`                    |
| `Makefile`     | `make`, `make demo`, `make test`, `make clean`             |

## Rebuild the brainfuck

```sh
python3 gen.py            # writes disasm.bf
git diff --exit-code disasm.bf   # generation is deterministic
```

## License

MIT — see [LICENSE](LICENSE).
