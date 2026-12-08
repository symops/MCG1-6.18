# eSi-RISC as used by the PFE firmware — encoding reference

Consolidated 2026-11-10 from `ISA_FINDINGS.md` (which holds the evidence and the history,
including withdrawn readings). Derived only from the three firmware images
(`class_c2000.elf`, `tmu_c2000.elf`, `util_c2000.elf`), their DWARF and symbol tables, the GNU
`as`/`gcc` eSi-RISC manual chapters and OpenOCD's `esirisc_regs.h`. Mnemonics are descriptive,
not the vendor assembler's. Big-endian; instructions are 16 bits, or 32 bits = a 16-bit *leader*
(`e0`-`ef XX`) followed by an ordinary 16-bit halfword that it modifies.

## Registers and calling convention

`r0` = SP, `r1` = RA (link), `r7` = global pointer (address of `.dmem_got`), `r8`… = arguments
(`r8` also the return value), `r2 r3 r4 r5 r6` callee-saved, `r9`-`r15` caller-saved temporaries.
Stack arguments start at `[sp+0]` of the caller. Flags are written only by compares.

**Register field** (used everywhere): 4 bits = `2·(opcode low 3 bits) + (bit 7 of the second byte)`.

## 16-bit instructions (`b0 b1`)

| `b0` | Form | Meaning |
|---|---|---|
| `00` | `00 00` | nop |
| `00` | `00 1ddddddd` | `b` pc + 2·sext7(d) |
| `01`-`05` | `0C sddddddd` | flag branch, condition (`C`, `s`), same displacement |
| `10`-`17` | `1r kkkkkkkk` | `li r, sext7(k)` (bit 7 = register LSB) |
| `18`-`1f` | — | only as second half of the GOT compound |
| `20`-`27` | `2r …` | `beqz r, disp7` |
| `28`-`2f` | `2r …` | `bnez r, disp7` |
| `30`-`37` | `3r HL` | shifts on `rA`: `H&7` = 0 `asr #L`, 1 `asr rL`, 2 `shl #L`, 3 `shl rL`, 4 `shr #L`, 5 `shr rL` (bit 0 = amount in a register) |
| `38`-`3f` | `3r HL` | `rA op= rB(L)`: `H&7` = 1 add, 2 sub, 4 or, 5 and, 6 mov, 7 cmp; 0 = jump/system: `L`=2 jump `rA` (`38 82` = ret), `L`=1 call `rA`, `L`=0 stop |
| `40`-`7f` | | SP-relative memory, 7-bit offset × size: `40` lb, `48` lbu, `50` lh, `58` lhu, `60` lw, `68` sb, `70` sh, `78` sw |
| `80`-`bf` | `b1` = regLSB : off3 : base4 | memory `[rB + off·size]`: `80` lb, `88` lbu, `90` lh, `98` lhu, `a0` lw, `a8` sb, `b0` sh, `b8` sw |
| `c0`-`c7` | `cr k` | `add r, sext7(k)`; the register is `2·(op&7) + bit 7 of the second byte` as everywhere, so `c0 ZZ` is a stack adjust on r0 when bit 7 is clear and `add r1, #k` when it is set (4 sites; the decoder printed all of them as stack adjusts until 2026-11-10 night) |
| `c8`-`cf` | `cr k` | `or r, k` |
| `d0`-`df` | `dY ZZ` | `call` pc + 2·sext12(Y:ZZ) |

Condition codes (`C`, `s` = bit 7 of `b1`): 0 never/always; 1 eq/ne; 2 gt/hi; 3 ge/hs; 4 lt/lo;
5 le/ls (`s`=0 signed, `s`=1 unsigned for 2-5).

## Leaders (`eL XX` + second halfword)

16-bit immediates are `imm = (L&1)<<15 | XX<<7 | (k & 0x7f)` with the register taken from the
second halfword.

| Leader | Second half | Meaning |
|---|---|---|
| `e0 XX` | `0C`/`2r` | long forward branch, displacement `XX:k` |
| `e7 XX` | `0C`/`2r` | long backward branch |
| `e0`/`ef XX` | `dY ZZ` | long call (20-bit displacement, `ef` negative) |
| `e0 0X`-`1X` | memory | offset extension: `((XX<<3) | off3)·size` |
| `e0 2X` | memory | indexed `[rB + rX·size]` |
| `e0 4X` | memory | negative offset `−((X<<3) | off3)·size` |
| `e0 8X` | memory | pre-increment `rB += ((X<<3)|off3)·size`, then access |
| `e1 8X` | memory | post-increment: access `[rB]`, then `rB += ((X<<3)|off3)·size` |
| `e1 cX` | memory | post-decrement (3 sites): access `[rB]`, then `rB −= ((X<<3)|off3)·size` |
| `e0 cX` | memory | pre-decrement with writeback (1 site) |
| `e2 0X` | `78-7f ZZ` | `lea rN, [sp + ((X<<7)|k)]` — address of a stack object, byte offset (11 sites) |
| `e0 0X` | `38-3f`, `30-37` | three-address: result to `rX` |
| `e0 2X` | `3r HL` | `H&7` = 0 `seteq`, 1 `setgt` (signed), 5 `mins` (signed minimum; operands are DWARF `int`), 7 three-address add → `rX` |
| `e1 2X` | `3r HL` | `H&7` = 0 `setne`, 1 `sethi`, 2 `seths` (unsigned `rA >= rL`; settled 2026-11-10 night: both sites are `8191 >= src`, the "source is DMEM" test of `efet_memcpy_unaligned`, fixed by which side is then handed to the EFET block; it was printed `setlo` and marked open), 5 `minu` → `rX` |
| `e2 0X` | `3r 4L` | `xor rX, rA, rB` |
| `e3 0X` | `3r 5L` | `bic rX, rA, rL` = `rA & ~rL` (3 sites, TMU image) |
| `e4 XX` | `30-37` | wide shift: amount 16+`L`, result to `rX` |
| `e0 41` | `3r 0L` / `3r 4L` | `not rA, rB` / `neg rA, rB` |
| `e0 43` | `3r 0L` / `3r 1L` | `sext8 rA, rL` / `sext16 rA, rL` (3 sites) |
| `e0 6X` | `3r 2L` | conditional move `rX = rL` if (`C` = `r`, `s`) |
| `e0 6B` / `e8 6B` | `3r 0L` | `rcsr rA, bank B, index L` / index `0x10 + L` |
| `e0 6B` | `3r 1L` | `wcsr bank B, index L, rA` |
| `e0 00`/`01` | `1(8-f) ZZ` | GOT load: `rN = [r7 + 4·((X<<7) | ZZ&0x7f)]` |
| `e0`/`e1 XX` | `1r k` | `li r, imm16` (upper half 0; `e1` = bit 15 set) |
| `e6`/`e7 XX` | `1r k` | `li r, 0xffff_0000 | imm16` (upper half ones; `e7` = bit 15 set) — `e6 1f | 15 7f` = `0xffff0fff`, a clear-bits-12-15 mask |
| `e2`/`e3 XX` | `1r k` | `li r, 0x0001_0000 | imm16` — for `li` the leader bits 2-1 are immediate bits 17-16 (sign-extended 18-bit value: `e0/e1` → `0x0000_xxxx`, `e2/e3` → `0x0001_xxxx`, `e6/e7` → `0xffff_xxxx`; `e4/e5` would be `0x0002_xxxx`, not seen) |
| `e0`/`e1 XX` | `c0-c7` | `add r, imm16` |
| `e0`/`e1 XX` | `c8-cf` | `or r, imm16` (zero-extended; the leader's low bit is immediate bit 15) |
| `e2`/`e3 XX` | `c0-c7` / `c8-cf` | `and r, imm16` / `cmp r, sext16(imm)` |
| `e4`/`e5 XX` | `c8-cf` | `xor r, imm16` (`e5` = bit 15 set; `e4 00 | cX 01` = boolean NOT, 13 sites) |
| `e8`/`e9 XX` | `c0-c7` / `c8-cf` | `addhi` / `orhi` (`imm16 << 16`) |
| `ea`/`eb XX` | `c0-c7` / `c8-cf` | `andhi` / `movhi` |
| `e8`/`e9 XX` | `6r`/`7r ZZ` | `lw`/`sw r, [r7 + 4·imm16]` (global scalar) |
| `ea XX` | `7r ZZ` | `lea r, [r7 + (XX<<7 | ZZ&0x7f)]` |

CSR banks/indexes follow OpenOCD (`THREAD` 0: TC 0, EPC 9, ECAS 10, EID 11, ED 12; `CONFIG` 5:
MPID 0x12).

## Not determined

* (Settled 2026-11-10: `e1 XX | c8-cf` is `or` with immediate bit 15 set — three sites, all `(x | 0xffff) − x + 1`, the distance to the next 64 KiB boundary in the UTIL IPsec code.)
* `e0 3X` is seen only as the `XX` byte of 16-bit immediates.
* (Settled 2026-11-10: `e0 2X | 3Y 5L` = signed minimum — its one site computes `size_now` from `size` and `length`, all three DWARF-typed `int` in the inlined chunk copier of `voicebuf_timer_handler`; the `e1` bank holds the unsigned twin `minu`.)
* Opcodes that do not occur in the three images (e.g. multiply/divide — `__mulsi3` is software).

## Encoder and round trip (2026-11-11)

`../esi_asm.py` is the inverse of everything above: `encode(text, address)` turns one line of
the compact listing into bytes. `../asm_pairs.py` supplies, for each of the 20 255 instructions
of the three images, its address, its bytes and its listing text. Result: **20 255 of 20 255
reproduced byte for byte** - every form in the tables above, written the other way round, gives
exactly what is in the images. That is the strongest statement available here that the
encoding is understood completely for the forms the firmware uses (the semantics are checked
separately, by execution).

Choice of form. An instruction that exists both short and with a leader is encoded short when
the operand fits; with that rule alone 20 145 instructions come out right. The other 110 are
calls that the images encode with a leader although a 12-bit displacement would reach. The
pattern behind it:

| | short (16-bit) | with leader |
|---|---|---|
| calls | 171, all backward (-2041 … -19 halfwords) | 421: every forward call, and backward calls from -196 on |
| `JMP` | 314, -63 … +61 | 223, nearest ±65 |
| conditional and zero branches | 1299, -63 … +63 | 486, nearest ±65 |

Jumps and branches switch form exactly at the reach of 7 bits. Calls do not: no image contains
a short call with a positive displacement, and some backward calls well within reach are long -
what one expects from a tool chain that fixes the form of a call before the distance to another
object file is known. `encode()` takes the original length as an optional hint to reproduce
that; code written afresh should use the long form for forward calls, the only one seen.

What this is not: an assembler. There are no labels, sections, relocations or data directives,
and a form that does not occur in the images is not known. It is the piece that was missing
between "the instruction set is decoded" and "code for these cores can be produced without the
vendor's tools".

## Assembler with labels (2026-11-11)

`../esi_as.py` adds the two things `encode()` lacks for writing code: labels (`name:`, targets
written `@name`) and relaxation - every branch and jump starts in its 16-bit form and is widened
to the leader form when its target is out of reach, repeated until nothing moves. Calls follow
the rule read off the images (long when the target lies ahead, short when it lies behind and is
in reach), with `CALL!` to force the long form.

Test: each of the 237 functions of the three images is turned into such a source - every target
inside the function becomes a label, so no address of the function body is given to the
assembler - and assembled again at its start address. **237 of 237 functions come out identical
to the image.** The assembler had to discover 709 long branches and jumps by relaxation; 34
backward calls needed `CALL!` (the image has them long although in reach).

Still missing for building an image from scratch: data and literal sections (the `.dmem_got`
table the GOT loads index, initialised data), section placement, and an ELF writer the driver's
loader accepts. The instruction side is complete for the forms the images contain.

## First new code (2026-11-11)

`../esi_new_code.py` holds two routines written by hand in the listing syntax - code that is in
no image - assembles them with `../esi_as.py` behind the TMU image's code and runs them on the
listing interpreter next to the firmware's own functions:

| routine | how it differs from the original | check |
|---|---|---|
| `my_lowest_bit` (28 instructions, 68 bytes) | binary search instead of the bit-by-bit scan of `tmu:get_lowest_bit` | 1288 inputs, same result every time; 23.5 instructions per call against 71.8 |
| `my_memset` (23 instructions, 62 bytes) | fills word-wise once aligned, where `tmu:memset` is a byte loop | 400 random fills of 0-64 bytes at any alignment: same memory as the original, nothing outside the area touched |

The bytes the assembler produced were also decoded again with the project's first disassembler
(`disasm_v1.py`, written long before the encoder): it prints the source back, instruction for
instruction.

So new code for these cores can be written, encoded and checked here without the vendor's tools.

**The loop is closed over the bytes** (same day): `../esi_dis.py` is a decoder written as the
inverse of the encoder - bytes to listing text - and it reproduces the listing text of all
20 255 instructions of the three images. `esi_new_code.py` now feeds the interpreter the text
decoded from the assembled bytes, not the source: source → `esi_as.py` → bytes → `esi_dis.py` →
text → interpreter. All 51 instructions of the two routines read back exactly as written, and
the results above are unchanged. What is executed is therefore what the bytes say.

The one limit left: nothing has run on a real PE.

## Whole code sections (2026-11-11)

`../esi_image.py` takes the complete code section of each image - not the functions of the
symbol table but every byte from the first to the last, so the start-up code and the exception
handler are in it - decodes it linearly with `esi_dis.py`, replaces every target inside the
section by a label, assembles the result with `esi_as.py` at the section's address and compares.

| image | section | bytes | instructions | labels | re-assembled |
|---|---|---|---|---|---|
| class | `.pmem` at `0x10000` | 30 866 | 11 134 | 926 | identical |
| tmu | `.pmem` at `0x10000` | 2 590 | 913 | 77 | identical |
| util | `.ddr_text` at `0x03f80000` | 23 828 | 8 362 | 798 | identical |

Three things this adds to the function-by-function test. The linear decode never loses step and
meets no halfword it cannot read: the code sections contain instructions only, no data. The 154
instructions outside the functions (start-up, handler) use the same forms, plus the one control
register write. And the hand-written start-up code is the only place where the images use a
leader form although the short one fits, other than calls: four instructions in all (`or r7,
#32` / `#40` when loading the global pointer in the tmu and util images, one `JMP` in the tmu
handler). The assembler takes `!` behind a mnemonic for that.

So the instruction side of a tool chain is complete in the sense that matters here: the code of
all three images, 57 284 bytes, can be regenerated from text.

## Loadable files (2026-11-11)

`../esi_elf.py` has the last two pieces: a writer for ELF files and a model of the loader in the
6.18 driver to check them against.

What the driver's loader asks of a firmware file (`pfe_firmware.c`, `pfe_hw_lib.c`) - all of it:

- ELF32, big-endian, `ET_EXEC`. Only section headers are read; program headers, the machine
  number and the entry point are not looked at (the PE starts at its reset vector).
- Every section with one of the flags write / alloc / exec is loaded according to its address:

  | address range | goes to | accepted | conditions |
  |---|---|---|---|
  | `0x0000`-`0x1fff` | the PE's data memory | PROGBITS copied, NOBITS zeroed | address a multiple of 4 |
  | `0x10000`-`0x17fff` | the PE's program memory | PROGBITS | even address and size; not for the UTIL PE |
  | `0xc3010000`-`0xc3017fff` | class local memory | PROGBITS, NOBITS | class PEs only; address a multiple of 4 |
  | the PFE's DDR area | DDR | PROGBITS copied, NOBITS zeroed | code only for the UTIL PE, even address and size |

  For all but plain DDR data the offset of the data in the file must equal the address modulo 4.
- A section `.version`; its string must be the same in the three files (a warning otherwise).
- By name: the symbols `sync_mbox` and `msg_mbox` in every image, `phy_port` in the class image,
  and the addresses of the sections `.dmem_sh` and `.pe_lmem_sh`.

Test: each original image is taken apart into its loadable sections and symbols; **the code
section is not copied but regenerated from text** (decoder, symbolic source, assembler); the
parts are written out with the writer; original and rebuilt file are both put through the
loader model.

| image | original file | rebuilt file | loadable sections | result of loading | symbols |
|---|---|---|---|---|---|
| class | 363 606 bytes | 50 184 bytes | 12 (50 840 bytes) | identical memories | 217 resolve identically |
| tmu | 33 102 bytes | 6 448 bytes | 8 (4 382 bytes) | identical memories | 47 resolve identically |
| util | 277 240 bytes | 36 984 bytes | 11 (51 741 bytes) | identical memories | 156 resolve identically |

(The rebuilt files are smaller because debug information is left out.) `readelf` and pyelftools
read them as ordinary ELF files.

With this the chain from text to a file the driver would accept exists end to end: `esi_asm.py`
(instruction encoding), `esi_as.py` (labels, relaxation), `esi_dis.py` (decoding, for checking),
`esi_elf.py` (file format), `listing_interp.py` (execution on a model). What it has been used
for so far is to reproduce the existing images exactly and to run two small routines; a
replacement firmware would be new text fed into the same chain. The loader model is a reading of
the driver's code, not the driver: a rebuilt file has not been loaded on the board.

## A trap when writing new code: the long immediate of `cmp`

Seen on the interpreter while writing `class_new.py`: the 16-bit immediate of `cmp` is
sign-extended, that of `and` and `or` is not. `cmp r11, #0x8100` therefore never equals a value
read with `lhu`; load the constant first (`li r13, #0` / `or r13, #0x8100` / `cmp r11, r13`).
The original loads such a constant into a register too (`li r10, #33024` before the comparisons with `0x8100`).
