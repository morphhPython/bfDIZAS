<div align="center">

# bfDIZAS

**A CHIP-8 disassembler that is itself a brainfuck program — with an IDA-style analysis layer on top.**

266 KB of `><+-.,[]` · 109 tape cells · all 65,536 opcodes verified byte-for-byte
· recursive descent, CFGs, dominators, loops, pseudo-C, patching, TUI

![language](https://img.shields.io/badge/language-brainfuck-blueviolet)
![target](https://img.shields.io/badge/target-CHIP--8-informational)
![tests](https://img.shields.io/badge/opcodes-65536%2F65536-brightgreen)
![analysis](https://img.shields.io/badge/analysis-IDA--style-blue)
![license](https://img.shields.io/badge/license-MIT-success)

</div>

`disasm.bf` reads a CHIP-8 program on stdin and writes a listing on stdout.
Nibble extraction, opcode dispatch, hex formatting and the address counter are
all brainfuck. Nothing is decoded by the host, the interpreter or a helper
script. Everything the analyzer knows about an instruction comes out of that
brainfuck listing.

On top of the listing sits `analysis.py` and `decompiler.py`: the same work a
real disassembler does around its decoder — recursive-descent discovery,
basic blocks, dominators, natural loops, code/data separation, cross
references, functions, call graphs, pseudo-C, patching and a full-screen
interactive view.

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
python3 run.py demo.ch8              # raw brainfuck listing
python3 analyze.py demo.ch8          # annotated listing (functions, xrefs, data)
python3 analyze.py demo.ch8 --funcs  # function table
python3 analyze.py demo.ch8 --decompile
python3 tui.py demo.ch8              # interactive: listing / CFG / hex / patch
```

`run.py` compiles `interp.c` on first use (fast path) and falls back to the
pure-Python `interp.py` when no C compiler is present.

### Analysis commands

```
analyze.py ROM                       annotated listing with function headers
analyze.py ROM --linear              plain linear sweep, no code/data split
analyze.py ROM --funcs               function table: size, blocks, cc, loops, tags
analyze.py ROM --strings             strings found in data
analyze.py ROM --xrefs ADDR          xrefs to and from an address
analyze.py ROM --cfg [FUNC]          DOT control-flow graph
analyze.py ROM --calls               DOT call graph
analyze.py ROM --decompile [FUNC]    pseudo-C
analyze.py ROM --json                full analysis database as JSON
analyze.py ROM --stats               summary metrics
analyze.py ROM --hex [ADDR[:LEN]]    hex dump
analyze.py ROM --search QUERY        instruction text, or hex:DEADBEEF bytes
analyze.py ROM --emulate             headless run: coverage and dynamic code
analyze.py ROM --diff OTHER          instruction-level ROM diff
analyze.py ROM --script FILE         run Python with `db` in scope
```

Annotations persist in `ROM.bfdb` (JSON, auto-loaded and saved with `--save`),
like an IDA database:

```sh
python3 analyze.py demo.ch8 --rename 20C=draw_sprite --comment 20C="frame loop" --save
python3 analyze.py demo.ch8 --linear     # names and comments now show up
```

Patching works from the command line or the TUI and assembles through
`chip8.encode`:

```sh
python3 analyze.py demo.ch8 --asm "202=LD VA, 09" --save-rom patched.ch8
python3 analyze.py demo.ch8 --patch 202=6A09
```

### Interactive TUI

```sh
python3 tui.py rom.ch8
```

Tabs: `1 Listing`, `2 Pseudo-C`, `3 Functions`, `4 Strings`, `5 Xrefs`,
`6 Hex`, `7 CFG (DOT)`, `8 Log`. Arrow keys scroll, `Enter` follows
branches/calls or opens a function/string/xref, `g` jumps to an address,
`x` opens xrefs, `n` renames, `;` edits a comment, `a` assembles a patch in
place, `e` runs coverage, `/` searches, `b` goes back, `s` saves, `?` help.

`Enter` follows the branch on the current line; `x` then shows both direction
references; `a` rebuilds the analysis immediately after patching.

## What the analysis layer does

- **Recursive descent** from `0x200`, following jumps, calls and both paths of
  every skip instruction. Anything never reached is data.
- **Computed jumps.** `JP V0, nnn` into a stub table of `JP` instructions is
  resolved: each stub and each stub target becomes code, and the decompiler
  emits a `switch`.
- **Basic blocks** split at leaders: function entries, branch targets, and
  instructions following a branch, call, ret or skip.
- **Dominators and natural loops** via the iterative dataflow fixpoint on
  the block graph; every back edge with its loop body is recorded.
- **Function detection** from CALL targets; function bodies stop at other
  entries. Per function: instruction count, block count, cyclomatic
  complexity, calls, callers, loops, and tags (`draw`, `input`, `timer`,
  `bcd`, `switch`, `leaf`, `shared`).
- **Bidirectional xrefs** for calls, jumps, computed-jump switches, data
  references from `LD I, nnn`, and skip fallthroughs.
- **Data typing**: sprites sized from the following `DRW`, printable strings
  of length ≥ 4, raw bytes chunked to 8. Overlapping sprite/string regions
  are handled.
- **Decompiler** recovers `if` from skips (both the inline instruction and
  the `SE; JP target` idiom), `while (1)` loops with `continue` on the back
  edge, and `switch` for jump stub tables, with labels for every other
  transfer.
- **Emulator** runs headless and reports executed addresses that static
  analysis missed, plus draw counts and data reads/writes.
- **Diff** compares two ROMs per instruction and per function, with raw
  bytes and decoded text.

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

The analysis layer has its own self-test that builds a ROM with calls, loops,
a computed jump table, a sprite and a string, and asserts the analyzer
recovers all of them:

```sh
python3 selftest.py              # Python decoder
python3 selftest.py --bf         # also through disasm.bf
```

CI runs both (`make test`, `make selftest`).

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

| file            | role                                                        |
|-----------------|-------------------------------------------------------------|
| `disasm.bf`     | the disassembler (generated)                                |
| `gen.py`        | meta-assembler that emits `disasm.bf`                       |
| `bfgen.py`      | brainfuck emitter: copies, branches, counters, printing     |
| `interp.c`      | brainfuck interpreter, 8-bit wrapping cells                 |
| `interp.py`     | pure-Python interpreter (fallback + test library)           |
| `run.py`        | ROM loader and driver                                       |
| `reference.py`  | independent Python CHIP-8 disassembler                      |
| `test.py`       | differential test against `reference.py`                    |
| `chip8.py`      | instruction parse/encode/lift metadata                      |
| `analysis.py`   | recursive descent, blocks, dominators, loops, xrefs, data   |
| `decompiler.py` | pseudo-C from the block graph                               |
| `emulator.py`   | headless CHIP-8 for coverage and dynamic discovery          |
| `diff.py`       | instruction-level ROM diff                                  |
| `bfdb.py`       | `.bfdb` name/comment database                               |
| `analyze.py`    | CLI front-end                                               |
| `tui.py`        | interactive curses disassembler                             |
| `selftest.py`   | self-test for the analysis layer                            |
| `demo.ch8`      | sample ROM                                                  |
| `demo.lst`      | its listing, produced by `reference.py`                     |
| `Makefile`      | `make`, `make demo`, `make test`, `make selftest`, `make clean` |

## Rebuild the brainfuck

```sh
python3 gen.py            # writes disasm.bf
git diff --exit-code disasm.bf   # generation is deterministic
```

## License

MIT — see [LICENSE](LICENSE).
