#!/usr/bin/env python3
"""
disasm_v1: prototype disassembler for the eSi-RISC PFE firmware (class/tmu/util).

STATE 2026-11-10 (see ISA_FINDINGS.md for evidence): decoded - branches (families 0 and 2:
`0C ZZ`/`2C ZZ`, cond C, bit7 sense, signed-7 halfword disp from own address; e0/e7 leaders
give sext18 long forms), CALL (family d: `dY ZZ` disp12, e0/ef leaders disp20; 592/592 hit
function entries), prologue/epilogue (`c0 ZZ` add sp, `78-7b`/`60-67` push/pop = sp-relative
sw/lw), GOT compound (`e0 0X|1Y ZZ`, index = X<<7|k from .dmem_got base), e2/e3 imm16 ALU
ops, family-c/1 16-bit imm ops (flag|7-bit), ALU8B memory ops (opcode = 10 oooo rr, data reg
r4+rr, lb/lh/lw/sb/sh/sw, offset (hi&7)*size extended by `e0 0X` to 7 bits, `e1 80` =
post-increment), family-3 shifts (amount = L, wide e4 form = 16+L), `e0 0X|3Y HL` 3-address
form (X = destination). Old labels (CMP_IMM r{N}, ALU_E_?, IMM.e0, ALU8B op=..) are kept as
text prefixes for grep-compatibility with the findings document; the `; model:` tails carry
the current reading. Still open: ALU op semantics per sub-op, condition-code table, the
implicit (accumulator) operand model, families 94-97/b8-bb/a0-a3, e8/ea/eb, e0 modes 2/6/8.
Everything undecoded is emitted as a labelled structural line or ".word", never dropped.

Known limitations (logged honestly, not hidden):
- Most "semantic" mnemonics here are structural labels (REG r3 / IMM8 r2,-5),
  not real operation names (add/sub/and/or/...) - those remain unidentified
  for almost all opcodes.
- The eX|1Y ZZ compound, and the eX|dY|jump compare idiom, are detected only
  as fixed-shape sequences; no attempt is made to fuse them into a single
  pseudo-mnemonic to keep this tool mechanically simple and auditable.
- Operates on an already core_extract_v4-stripped body (no prologue/epilogue
  awareness) - run this AFTER extract_core(), not on raw function bytes.
- IMPORTANT (found this session): core_extract_v4 strips EVERY `38 82` RETURN
  occurrence (interior AND final) along with its footer/restore run, by design
  (it targets clean ALU-only statistics). This means `format_listing`/
  `disassemble` NEVER actually emits "RETURN" when fed a core_extract_v4
  output - confirmed empirically, 0 occurrences across the full 224-function,
  26075-instruction corpus listing. The "mid-function RETURN - likely
  PREDICATED" annotation below is correct logic but is currently unreachable
  given this tool's only supported input path; to see RETURN (predicated or
  not) in context, run disassemble() on the RAW, un-stripped function body
  instead (bypassing extract_core entirely), as was done manually for the
  `get_if_type`/`timediff`/`M_msp_set_tid` predicated-RETURN investigation in
  ISA_FINDINGS.md. A future version could add a "preserve RETURN" mode to
  extract_core, or a separate raw-body disassembly path, to close this gap.
"""
import sys


def disassemble(core, base_addr=0):
    out = []
    i = 0
    n = len(core)
    while i < n - 1:
        b0, b1 = core[i], core[i + 1]
        addr = base_addr + i
        mnem = None

        # 32-bit compound: e0 00/01 | 1Y ZZ  (100% validated this session)
        if b0 == 0xe0 and b1 in (0x00, 0x01) and i + 3 < n and 0x18 <= core[i + 2] <= 0x1f:
            y = core[i + 2] & 0xF
            zz = core[i + 3]
            mnem = f"CMPD.e0_1Y  mode={b1} Y={y:x} ZZ=0x{zz:02x}"
            out.append((addr, 4, [b0, b1, core[i + 2], core[i + 3]], mnem))
            i += 4
            continue

        if b0 == 0x38 and b1 == 0x82:
            # a RETURN not at the physical end of the core is likely PREDICATED, not dead code -
            # see ISA_FINDINGS.md's "predicated RETURN" finding (3/3 DWARF-confirmed examples
            # this session: get_if_type, timediff, M_msp_set_tid)
            mnem = "RETURN" if i + 2 >= n else "RETURN  ; mid-function - likely PREDICATED, not unreachable"
        elif b0 == 0x00 and b1 == 0x00:
            # NOT a real branch: disp=0 would jump to the next instruction, a no-op that
            # occurs far too often (22.1% of all `00 XX`, vs ~0.4% expected for a real signed
            # displacement spread normally) - most likely a distinct instruction, almost always
            # (96.7%) preceded by a 0xb8-0xbf opcode. True meaning not yet identified.
            # 2026-11-10: `nop` == `bf 0` per the as manual (§9.14.5); every real branch has bit7 set,
            # so `00 00` is the sense-0 form with displacement 0 = the architectural nop.
            mnem = "NOP?  (= `bf 0`, the as-manual nop; sense bit 7 = 0, disp 0)"
        elif b0 == 0x00:
            # CORRECTED 2026-11-10: ZZ = (bit7 sense flag | signed 7-bit displacement in halfwords),
            # target = addr + 2*disp7 (relative to the branch's OWN address, no +2). The old signed-8
            # "+2" reading sent 126 short FORWARD branches "backward out of the function". All 537
            # real branches have bit7=1; `00 00` = `bf 0` = nop (as manual). If the preceding
            # halfword is `e7 XX`, this is the 2nd half of a 32-bit LONG branch:
            # target = addr_e7 + 2*sext16((1<<15)|(XX<<7)|(ZZ&0x7f)) - 147/147 in-function, 0 interior hits.
            k = b1 & 0x7f
            disp = k - 128 if k >= 64 else k
            target = addr + 2 * disp
            if i >= 2 and core[i - 2] == 0xe7:
                d16 = ((0x8000 | (core[i - 1] << 7) | k) - 0x10000)
                mnem = f"JMP 0x{addr - 2 + 2 * d16:x}  ; 2nd half of e7 long branch, d16={d16} (short-read would be 0x{target:x})"
            elif i >= 2 and core[i - 2] == 0xe0:
                d = (core[i - 1] << 7) | k
                mnem = f"JMP 0x{addr - 2 + 2 * d:x}  ; 2nd half of e0 long forward branch, d={d} (short-read would be 0x{target:x})"
            else:
                mnem = f"JMP 0x{target:x}  ; disp7={disp} sense={b1 >> 7}"
        elif 0x30 <= b0 <= 0x37:
            # family 3, immediate side: H = register, L = 4-bit amount (0-15); with an e4 XX leader the
            # amount is 16+L and XX bit 1 gives the direction (2026-11-10 shift model, Ku05 split).
            # 2026-11-10 (late): full shift table - sub-op bit 0 = amount in a register, bits 2-1 = kind:
            # .0 asr #, .1 asr reg, .2 shl #, .3 shl reg, .4 shr #, .5 shr reg. asr witnesses: `e4 0d | 37 0f`
            # = r13 = r14 asr 31 (sign word), and the prefix-length compares `(x ^ y) asr (16 - n)`.
            # The destination of the e0 0X / e4 XX three-address forms is now printed.
            reg = 2 * (b0 & 7) + (b1 >> 7); sub = (b1 >> 4) & 7; snm = {0: 'asr', 1: 'asr', 2: 'shl', 3: 'shl', 4: 'shr', 5: 'shr'}.get(sub, f'shift.{sub}')
            pre0 = (i >= 2 and core[i - 2] == 0xe0 and core[i - 1] < 0x10)
            if sub in (1, 3, 5):
                dst = core[i - 1] if pre0 else reg
                mnem = f"ALU3_IMM op={b0&0xF:x} imm=0x{b1:02x} ; model: {snm} r{dst}, r{reg}, r{b1&0xF} (shift by register)"
            elif i >= 2 and core[i - 2] == 0xe4:
                xx = core[i - 1]
                mnem = f"ALU3_IMM op={b0&0xF:x} imm=0x{b1:02x} ; model: {snm} r{xx & 0xF}, r{reg}, #{16 + (b1 & 0xF)} (wide form XX=0x{xx:02x})"
            elif pre0:
                mnem = f"ALU3_IMM op={b0&0xF:x} imm=0x{b1:02x} ; model: {snm} r{core[i-1]}, r{reg}, #{b1&0xF}"
            else:
                mnem = f"ALU3_IMM op={b0&0xF:x} imm=0x{b1:02x} ; model: {snm} r{reg}, #{b1&0xF}"
        elif 0x38 <= b0 <= 0x3f:
            # 2026-11-10 (~13:30): rA = 2*(Y&7) + (b1>>7) (dest/first operand), rB = L (source), H&7 = sub-op
            # (.6 mov, .7 cmp, .0 test, .1/.2/.4/.5 arith). Two-address: rA op= rB. The ACC model is retired.
            rA = 2 * (b0 & 7) + (b1 >> 7); sub = (b1 >> 4) & 7; nm = {6: 'mov', 7: 'cmp', 0: 'tst', 1: 'add', 2: 'sub', 4: 'or', 5: 'and'}.get(sub, f'op{sub}')
            if i >= 2 and core[i - 2] == 0xe2 and sub == 4:
                # 2026-11-10: e2 0X | 3Y 4L = rX = rA XOR rB (hash folds `h ^= h >> 8`, 42/42 e2|3Y sites are sub-op 4)
                mnem = f"ALU3_REG op={b0&0xF:x} r{b1&0xF} ; model: xor r{core[i-1]&0xF}, r{rA}, r{b1&0xF} (e2 prefix: 3-address xor)"
            elif i >= 2 and core[i - 2] == 0xe3 and core[i - 1] < 0x10 and sub == 5:
                # 2026-11-10 (late): e3 0X | 3Y 5L = rX = rA AND NOT rL (bit clear), 3 sites, all in the TMU image:
                # round-robin candidates `cand & ~(-1 << rr)` (QM_get_packet), `mask &= ~shaper.queues` when the
                # shaper bit is clear (M_QM_process_packet), `word & ~(0xff << 8k)` before a field insert
                # (tmu_scheduler_config). Printed as a plain `and` until now.
                mnem = f"ALU3_REG op={b0&0xF:x} r{b1&0xF} ; model: bic r{core[i-1]&0xF}, r{rA}, r{b1&0xF} (e2 prefix: and-not, rX = rA & ~rL)"
            elif i >= 2 and core[i - 2] == 0xe1 and (core[i - 1] >> 4) == 2:
                # 2026-11-10: e1 2X | 3Y HL = three-address set/select bank: .0 setne, .1 sethi (unsigned >; the
                # end-around carry `r9 = (sum > 0xffff); sum += r9`), .5 minu, .2 open.
                x2 = core[i - 1] & 0xF
                nm2 = {0: 'setne', 1: 'sethi', 2: 'seths', 5: 'minu'}.get(sub, f'e1op{sub}')
                mnem = f"ALU3_REG op={b0&0xF:x} r{b1&0xF} ; model: {nm2} r{x2}, r{rA}, r{b1&0xF} (e1 2X compound)"
            elif sub == 0 and not (i >= 2 and core[i - 2] in (0xe0, 0xe1, 0xe2, 0xe4, 0xe8, 0xe9, 0xea, 0xeb)):
                # 2026-11-10: unprefixed sub-op 0 = jump/system group selected by L: 2 = jump rA (`38 82` = ret),
                # 1 = CALL rA (function-pointer dispatch, 14 sites), 0 = stop/wait (`3a 80` + `b .`, 6 sites).
                what = {1: f"call r{rA} (indirect call through a function pointer)", 2: f"jump r{rA}", 0: "wait/stop (followed by a self-loop)"}.get(b1 & 0xF, f"sys.{b1&0xF} r{rA}")
                mnem = f"ALU3_REG op={b0&0xF:x} r{b1&0xF} ; model: {what}"
            elif i >= 2 and core[i - 2] == 0xe0 and core[i - 1] < 0x10 and sub in (1, 2, 4, 5):
                # 2026-11-10 (late): print the destination of the three-address form e0 0X | 3Y HL.
                mnem = f"ALU3_REG op={b0&0xF:x} r{b1&0xF} ; model: {nm} r{core[i-1]}, r{rA}, r{b1&0xF}"
            else:
                mnem = f"ALU3_REG op={b0&0xF:x} r{b1&0xF} ; model: {nm} r{rA}, r{b1&0xF}"
        elif 0x10 <= b0 <= 0x1f:
            # 2026-11-10: family 1 = second immediate-op family, same register formula; 10-17 vs 18-1f op classes
            # 2026-11-10: li is signed Ks07; with an e0/e1/e7 XX leader the immediate is 16-bit (e7 = negative).
            reg = 2 * (b0 & 7) + (b1 >> 7); k = b1 & 0x7f
            if not (b0 & 8) and i >= 2 and core[i - 2] in (0xe0, 0xe1, 0xe2, 0xe3, 0xe6, 0xe7):
                # 2026-11-10 (late): the leader bits 2-1 are immediate bits 17-16 and its bit 0 is bit 15, the whole
                # 18-bit value sign-extended: e0/e1 = 0x0000_xxxx, e2/e3 = 0x0001_xxxx, e6/e7 = 0xffff_xxxx.
                # Witnesses for e2/e3: `e2 00 | 12 10` = 0x10010 and `e2 00 | 14 88` = 0x10008 are the EFET length
                # words for the DMEM->DDR direction (bit 16, cf. efet_memcpy's `orhi #0x0001_0000`); `e3 ff | 15 ff`
                # = 0x1ffff is the bound just below 0x20000 in pe_request_handler.
                ld_ = core[i - 2]
                v = (((ld_ >> 1) & 3) << 16) | ((ld_ & 1) << 15) | (core[i - 1] << 7) | k
                if v & 0x20000: v -= 0x40000
                mnem = f"BITMASK op={b0&0xF:x} mask=0x{b1:02x} ; model: li r{reg}, #{v} (16-bit form, leader {core[i-2]:02x})"
            else:
                mnem = f"BITMASK op={b0&0xF:x} mask=0x{b1:02x} ; model: {'op1b' if b0 & 8 else 'li'} r{reg}, #{k - 128 if (k >= 64 and not (b0 & 8)) else k}"
        elif 0x18 <= b0 <= 0x1f:
            mnem = f"ALU1_?   op={b0&0xF:x} ??=0x{b1:02x}  ; unresolved operand model"
        elif 0x01 <= b0 <= 0x0f:
            # 2026-11-10: family 0 is the BRANCH family: `0C ZZ` = conditional branch, condition code C
            # (0..5 seen), ZZ = (bit7 cond/sense bit | signed-7 displacement in halfwords), target relative
            # to this address. All of C=1..5 score 100% inside-function / 0% interior landings.
            # If preceded by `e0/e7 XX`, it is the 2nd half of a long branch (see the `00` case).
            k = b1 & 0x7f
            disp = k - 128 if k >= 64 else k
            if i >= 2 and core[i - 2] in (0xe0, 0xe7):
                lead = core[i - 2]; xx = core[i - 1]
                d = ((lead & 1) << 15 | (xx << 7) | k)
                if lead & 4: d -= 0x10000
                mnem = f"Bcc.{b0&0xF:x} 0x{addr - 2 + 2 * d:x}  ; 2nd half of long branch, cond={b0&0xF:x} b7={b1>>7} d={d}"
            else:
                # 2026-11-10 evening: bit 7 = signed(0)/unsigned(1) for C 2-5, eq/ne for C=1 (DWARF-typed census + memset/pfe_icc_ipv4 loops)
                cn = {(1, 1): 'bne', (1, 0): 'beq', (2, 0): 'bgt', (2, 1): 'bhi', (3, 0): 'bge', (3, 1): 'bhs',
                      (4, 0): 'blt', (4, 1): 'blo', (5, 0): 'ble', (5, 1): 'bls'}.get((b0 & 0xF, b1 >> 7), '')
                mnem = f"Bcc.{b0&0xF:x} 0x{addr + 2 * disp:x}  ; cond={b0&0xF:x} b7={b1>>7} disp7={disp}{' ; ' + cn if cn else ''}"
        elif 0x20 <= b0 <= 0x2f:
            # 2026-11-10: family 2 is a SECOND BRANCH family: `2C ZZ` = branch, cond C, ZZ = bit7 | signed-7
            # displacement (halfwords, relative to this address); e0/e7 leaders give the long form.
            # memcpy_aligned32: `25 8b/87/85` skip the 16/8/4-byte remainder blocks exactly; `2e ed` is its
            # main-loop back-edge; __mulsi3's loop is `2c 74` (-12). Corpus: ~99% inside, interior ≈ control-free.
            k = b1 & 0x7f
            disp = k - 128 if k >= 64 else k
            if i >= 2 and core[i - 2] in (0xe0, 0xe7):
                lead = core[i - 2]; xx = core[i - 1]
                d = ((lead & 1) << 15) | (xx << 7) | k
                if lead & 4: d -= 0x10000
                mnem = f"B2cc.{b0&0xF:x} 0x{addr - 2 + 2 * d:x}  ; 2nd half of long branch (family 2), cond={b0&0xF:x} b7={b1>>7} d={d} ; model: {'bnez' if b0 & 8 else 'beqz'} r{2*(b0&7)+(b1>>7)}"
            else:
                # 2026-11-10: family 2 = branch on REGISTER zero/non-zero: reg = 2*(R&7) + ZZ.7, bit 3 = polarity
                # (checksum fold loops, get_lowest_bit, ip_fast_checksum count loop; 76.9% vs 25.8% shuffle).
                mnem = f"B2cc.{b0&0xF:x} 0x{addr + 2 * disp:x}  ; family-2 branch, disp7={disp} ; model: {'bnez' if b0 & 8 else 'beqz'} r{2*(b0&7)+(b1>>7)}"
        elif b0 == 0xc0:
            # 2026-11-10: c0 ZZ = add sp, signed7(ZZ&0x7f) bytes (prologue negative, epilogue positive);
            # 140/140 epilogues mirror their prologue, delta == 4*pushes (+locals).
            k = b1 & 0x7f; d = k - 128 if k >= 64 else k
            mnem = (f"ADDSP #{d}  ; c0 frame op, sp += {d}" if not (b1 & 0x80) else f"CMPI.c0 #{d}  ; f=1 k={k} ; model: add r1, #{d}")  # 2026-11-10: bit 7 selects r1, as in every other c0-c7 row (4 sites)
        elif (0x78 <= b0 <= 0x7f or 0x60 <= b0 <= 0x67) and i >= 2 and core[i - 2] in (0xe8, 0xe9):
            # 2026-11-10: e8/e9 XX | 6Y/7Y ZZ = lw/sw rN, [GOT_BASE + 4*N], N = (lead&1)<<15 | XX<<7 | ZZ&0x7f
            # (small-data access; 98/98 sites land on scalar globals: timer_cycles, class_efet_status, pbuf_i ...).
            nn = ((core[i - 2] & 1) << 15) | (core[i - 1] << 7) | (b1 & 0x7f)
            mnem = f"{'SWGP' if b0 >= 0x78 else 'LWGP'} r{2*(b0&7)+(b1>>7)}  ; model: {'sw' if b0 >= 0x78 else 'lw'} r{2*(b0&7)+(b1>>7)}, [got_base+{4*nn}] (global scalar, word index {nn})"
        elif 0x78 <= b0 <= 0x7f and i >= 2 and core[i - 2] == 0xea:
            # 2026-11-10: ea XX | 7Y ZZ = rN = GOT_BASE + ((XX<<7)|(ZZ&0x7f)) bytes (address of a global: &mtd, &lro_table)
            mnem = f"LEAGP r{2*(b0&7)+(b1>>7)}  ; model: lea r{2*(b0&7)+(b1>>7)}, [got_base+{(core[i-1]<<7)|(b1&0x7f)}] (address of a global)"
        elif 0x78 <= b0 <= 0x7f and i >= 2 and core[i - 2] == 0xe2:
            # 2026-11-10 (late): e2 0X | 7Y ZZ = rN = SP + ((X<<7)|(ZZ&0x7f)) BYTES - address of a stack object.
            # Witnesses: `e2 00|7c 2c` then memcpy(r8, .., 40) (IPv6 header built on the stack); `e2 00|79 1c` then
            # `sb [sp+28]` and a pre-increment byte store through r2; `e2 00|79 54` then a post-decrement load of the
            # word just stored at [sp+84] (M_rtp_receive).
            mnem = f"LEASP r{2*(b0&7)+(b1>>7)}  ; model: lea r{2*(b0&7)+(b1>>7)}, [sp+{(core[i-1]<<7)|(b1&0x7f)}] (address of a stack object)"
        elif 0x78 <= b0 <= 0x7f:
            # 2026-11-10: push: reg = 2*(X&7) + (YY>>7), slot = YY&0x7f (4-byte slots); pops are 60-67 mirrored.
            mnem = f"PUSH r{2*(b0&7)+(b1>>7)} -> slot {b1&0x7f}  ; = sw r{2*(b0&7)+(b1>>7)}, [sp+{4*(b1&0x7f)}] (general SP-relative store)"
        elif 0x60 <= b0 <= 0x67:
            mnem = f"POP  r{2*(b0&7)+(b1>>7)} <- slot {b1&0x7f}  ; = lw r{2*(b0&7)+(b1>>7)}, [sp+{4*(b1&0x7f)}] (general SP-relative load)"
        elif 0x40 <= b0 <= 0x77:
            # 2026-11-10: the whole 40-7f block is the SP-relative mirror of 80-bf (row - 0x40), 7-bit offset scaled by
            # the access size: 40 lb, 48 lbu, 50 lh2, 58 lh, 60 lw, 68 sb, 70 sh, 78 sw. Witnesses: `5c 17`/`5c 19`
            # load u16 stack arguments at slot+2 (46, 50) and spill them; `6c 88..94` byte-initialise a stack struct.
            nm_, sz_ = {0x40: ('lb', 1), 0x48: ('lbu', 1), 0x50: ('lh', 2), 0x58: ('lhu', 2), 0x68: ('sb', 1), 0x70: ('sh', 2)}[b0 & 0xf8]
            mnem = f"SPMEM  ; model: {nm_} r{2*(b0&7)+(b1>>7)}, [sp+{sz_*(b1&0x7f)}] (SP-relative byte/halfword access)"
        elif b0 in (0xc1, 0xc4, 0xc5, 0xc6, 0xc8, 0xcc, 0xcd, 0xce):
            # Original 7-byte whitelist. Text frozen for grep-compatibility with
            # ISA_FINDINGS.md quotes. NOTE: the "r{N}" register reading of the low
            # nibble was RETRACTED (own-byte floor test); treat N as a sub-op index.
            imm = b1 if b1 < 128 else b1 - 256
            # 2026-11-10 (~13:30 unification): register = 2*(Y&7) + (b1>>7), imm7 = b1&0x7f; c0-c7 = ADD (signed
            # Ks07), c8-cf = CMP (unsigned Ku07). Leading text kept frozen for grep-compat; model appended.
            k = b1 & 0x7f; sk = k - 128 if k >= 64 else k; reg = 2 * (b0 & 7) + (b1 >> 7)
            mnem = f"CMP_IMM r{b0&0xF}, #{imm}  ; f={b1>>7} k={k} ; model: {'or r%d, #%d' % (reg, k) if b0 & 8 else 'add r%d, #%d' % (reg, sk)}"
        elif b0 in (0xc2, 0xc3, 0xc7, 0xc9, 0xcb, 0xcf):
            # Added 2026-11-10: pass the same signed-imm8 validation (|v|<=8 vs 6.6%
            # baseline; 7f/80/ff extremes vs 1.2%). 0xc0 is deliberately EXCLUDED
            # (frame header/footer opcode, slot byte, 0.3% extremes); 0xc8 (n=2) left open.
            imm = b1 if b1 < 128 else b1 - 256
            k = b1 & 0x7f; sk = k - 128 if k >= 64 else k; reg = 2 * (b0 & 7) + (b1 >> 7)
            mnem = f"CMPI.c{b0&0xF:x} #{imm}  ; f={b1>>7} k={k} ; model: {'or r%d, #%d' % (reg, k) if b0 & 8 else 'add r%d, #%d' % (reg, sk)}"
        elif b0 == 0xca:
            imm = b1 if b1 < 128 else b1 - 256
            mnem = f"CMPI.ca #{imm}  ; f={b1>>7} k={b1&0x7f} ; model: or r{4+(b1>>7)}, #{b1&0x7f}"
        elif 0x80 <= b0 <= 0xbf:
            # 2026-11-10 (corrected ~13:00): opcode = 10 ooo rrr, data reg = 2*(op&7) + (b1>>7) - the push/pop
            # formula (exception frame: 16 stores b8..bf x bit7 = r0..r15). Rows of 8: 88-8f lb, 98-9f lh,
            # a0-a7 lw, a8-af sb, b0-b7 sh, b8-bf sw; 80-87/90-97 open. offset = ((X<<3)|(hi&7))*size.
            # 2026-11-10: rows 80-87 / 90-97 are the second byte / halfword LOAD rows (M_vlan_encapsulate reads
            # mtd->length/offset and pEntry->VlanId with 96/97; setbit_in_array reads a byte with 85) - printed
            # lb2/lh2 until the signed-vs-unsigned split against 88/98 is settled. Offset extension XX < 0x20.
            row = b0 & 0xf8; wid = {0x80: ('lb', 1), 0x90: ('lh', 2), 0x88: ('lbu', 1), 0x98: ('lhu', 2), 0xa0: ('lw', 4), 0xa8: ('sb', 1), 0xb0: ('sh', 2), 0xb8: ('sw', 4)}.get(row)
            xo = core[i - 1] if i >= 2 and core[i - 2] == 0xe0 and core[i - 1] < 0x20 else 0
            dreg = 2 * (b0 & 7) + (b1 >> 7)
            tail = f" ; model: {wid[0]} r{dreg}, [r{b1&0xF}+{((xo<<3)|((b1>>4)&7))*wid[1]}]" if wid else f" ; model: row {row:02x} (open) r{dreg}, [r{b1&0xF}+{((xo<<3)|((b1>>4)&7))*4}?]"
            _ld = core[i - 2] if i >= 2 else None; _px = core[i - 1] if i >= 2 else 0
            if wid and _ld == 0xe1 and (_px & 0x80):
                # 2026-11-10 (late): e1 8X = POST-INCREMENT, e1 cX = POST-DECREMENT: access at [rB], then
                # rB +/-= ((X<<3)|hi)*size. (The memcpy loops; tmu init walks 48-byte scheduler records with
                # `e1 81|a5 c8`; M_rtp_receive reloads [sp+84] through `e1 c1|a4 82` and leaves r2 = sp+52.)
                _st = (((_px & 0x3f) << 3) | ((b1 >> 4) & 7)) * wid[1]; _sg = '-' if _px & 0x40 else '+'
                tail = f" ; model: {wid[0]} r{dreg}, [r{b1&0xF}]{_sg}{_st} (post-{'decrement' if _px & 0x40 else 'increment'}: access [r{b1&0xF}], then r{b1&0xF} {_sg}= {_st})"
            elif wid and _ld == 0xe0 and (_px >> 4) == 0xc:
                # 2026-11-10 (late, one site): e0 cX = PRE-DECREMENT with writeback (bit 7 writeback, bit 6 negative).
                _st = (((_px & 0xf) << 3) | ((b1 >> 4) & 7)) * wid[1]
                tail = f" ; model: {wid[0]} r{dreg}, [r{b1&0xF}-{_st}]! (pre-decrement: r{b1&0xF} -= {_st} first)"
            mnem = f"ALU8B op=0x{b0:02x} r{b1&0xF}{tail}"
        elif 0xd0 <= b0 <= 0xdf:
            # 2026-11-10: FAMILY d = CALL. `dY ZZ` = call with 12-bit signed displacement (Y:ZZ) in halfwords
            # relative to this address: 171/171 bare instances land exactly on function entries. With an
            # `e0/ef XX` leader it is a 32-bit long call, disp = sext20(XX:Y:ZZ) from the LEADER address
            # (421/421). The old "D_0xdf EFET-trigger" / "ALU_D" readings are retired.
            d12 = ((b0 & 0xF) << 8) | b1
            if d12 & 0x800: d12 -= 0x1000
            if i >= 2 and core[i - 2] in (0xe0, 0xef):
                d20 = (core[i - 1] << 12) | ((b0 & 0xF) << 8) | b1
                if d20 & 0x80000: d20 -= 0x100000
                mnem = f"CALL 0x{addr - 2 + 2 * d20:x}  ; 2nd half of {core[i-2]:02x} long call, d20={d20}"
            else:
                mnem = f"CALL 0x{addr + 2 * d12:x}  ; d{b0&0xF:x} disp12={d12}"
        elif b0 in (0xe0, 0xef) and i + 3 < n and 0xd0 <= core[i + 2] <= 0xdf:
            # 2026-11-10: e0/ef XX | dY ZZ = 32-bit long CALL, disp = sext20(XX:Y:ZZ) halfwords from THIS address.
            d20 = (b1 << 12) | ((core[i + 2] & 0xF) << 8) | core[i + 3]
            if d20 & 0x80000: d20 -= 0x100000
            mnem = f"LCALL.{b0:02x} -> 0x{addr + 2 * d20:x}  ; long call leader, d20={d20} (2nd half follows)"
        elif b0 == 0xe0 and b1 < 0x20 and i + 3 < n and 0x80 <= core[i + 2] <= 0xbf:
            # 2026-11-10: e0 0X/1X before a memory op = offset extension: offset = ((XX<<3)|(hi&7)) * size
            # (XX = 5 bits; the halfword rows were missing the 1X case until the reassembly context's
            # `e0 12 | 9c 96` = lhu [r6+290] exposed it).
            mnem = f"OFF.e0 {b1}  ; offset-extension prefix for the next memory op (high 5 bits of an 8-bit scaled offset)"
        elif b0 == 0xe0 and b1 < 0x10 and i + 3 < n and 0x38 <= core[i + 2] <= 0x3f and not (core[i + 2] == 0x38 and core[i + 3] == 0x82):
            # 2026-11-10: e0 0X before a family-3 register op = three-address form, X = DESTINATION register
            # (X == L in 77% vs 16% chance; rX newly live after, rL never). Plain 3Y HL writes an implicit ACC.
            mnem = f"DST.e0 r{b1}  ; 3-address prefix: next op writes r{b1} (= r{b1} = r{core[i+3]&0xF} op H)"
        elif b0 == 0xe0 and (b1 >> 4) == 2 and i + 3 < n and 0x38 <= core[i + 2] <= 0x3f:
            # 2026-11-10: mode 2 = set-on-condition: rX = (rA ?? rB) (TESTEQ_MACADDR2 returns via e0 28|3d 08).
            c2 = core[i + 2]; hl = core[i + 3]
            # 2026-11-10: sub-op 0 = set-if-equal, sub-op 7 = three-address ADD (the 64-bit statistics idiom's low word).
            s2 = (hl >> 4) & 7; rA2 = 2 * (c2 & 7) + (hl >> 7)
            txt = {0: f"seteq r{b1 & 0xF}, r{rA2}, r{hl & 0xF}", 1: f"setgt r{b1 & 0xF}, r{rA2}, r{hl & 0xF}", 5: f"mins r{b1 & 0xF}, r{rA2}, r{hl & 0xF}", 7: f"add3 r{b1 & 0xF}, r{rA2}, r{hl & 0xF}"}.get(s2, f"m2op{s2} r{b1 & 0xF}, r{rA2}, r{hl & 0xF}")
            mnem = f"SETcc.e0 r{b1 & 0xF}  ; model: {txt} (2nd half follows)"
        elif b0 == 0xe8 and (b1 >> 4) == 6 and i + 3 < n and 0x38 <= core[i + 2] <= 0x3f and ((core[i + 3] >> 4) & 7) == 0:
            # 2026-11-10: e8 6B | 3Y 0L = CSR read with index 0x10 + L (leader bit 3 = index bit 4):
            # `e8 65 | 3c 82` = r9 <- CONFIG[0x12] = MPID (Multiprocessor ID, OpenOCD esirisc_regs.h), stored to pe_id.
            c2 = core[i + 2]; hl = core[i + 3]; idx = 0x10 | (hl & 0xF); bank = b1 & 0xF
            nm = {(5, 0x10): 'MID', (5, 0x11): 'REV', (5, 0x12): 'MPID'}.get((bank, idx), '')
            bn = {0: 'THREAD', 1: 'INTERRUPT', 4: 'DEBUG', 5: 'CONFIG', 9: 'TRACE'}.get(bank, f'bank{bank:x}')
            mnem = f"CSRRD.e8  ; model: rcsr r{2*(c2&7)+(hl>>7)}, {bn}[0x{idx:x}]{'=' + nm if nm else ''} (2nd half follows)"
        elif b0 == 0xe0 and (b1 >> 4) == 6 and i + 3 < n and 0x38 <= core[i + 2] <= 0x3f:
            # 2026-11-10: mode 6 = CSR read: rA <- CSR(bank X, index L); handler reads THREAD[EPC,ECAS,EID,ED].
            NAMES = {(0, 0): 'TC', (0, 1): 'PC', (0, 2): 'CAS', (0, 3): 'AC', (0, 4): 'LF', (0, 5): 'LA', (0, 7): 'ETA', (0, 8): 'ETC', (0, 9): 'EPC', (0, 10): 'ECAS', (0, 11): 'EID', (0, 12): 'ED',
                     (1, 0): 'IP', (1, 1): 'IA', (1, 2): 'IM', (1, 3): 'IS', (1, 4): 'IT'}
            c2 = core[i + 2]; hl = core[i + 3]; rA = 2 * (c2 & 7) + (hl >> 7); bank = b1 & 0xF; idx = hl & 0xF
            nm = NAMES.get((bank, idx)); bn = {0: 'THREAD', 1: 'INTERRUPT', 4: 'DEBUG', 5: 'CONFIG', 9: 'TRACE'}.get(bank, f'bank{bank:x}')
            if ((hl >> 4) & 7) == 2:
                # 2026-11-10: mode 6 with sub-op 2 = CONDITIONAL MOVE: if cond(C = Y&7, s = H.7) rX = rL. All 91 sites in
                # functions have sub-op 2 and (C,s) only from the family-0 table (ne 31, lo 31, eq 15, hs 7, ls 5, hi 1, gt 1).
                cc = {(1, 1): 'ne', (1, 0): 'eq', (2, 0): 'gt', (2, 1): 'hi', (3, 0): 'ge', (3, 1): 'hs', (4, 0): 'lt', (4, 1): 'lo', (5, 0): 'le', (5, 1): 'ls'}.get((c2 & 7, hl >> 7), '??')
                mnem = f"CMOV.e0 r{bank}  ; model: mov{cc} r{bank}, r{idx} (conditional move on the last cmp; 2nd half follows)"
            elif ((hl >> 4) & 7) == 1:
                # 2026-11-10: mode 6 with sub-op 1 = CSR WRITE. All three __pfe_entry stubs do
                # `rcsr r8, THREAD.TC; or r8,#2; e0 60 | 3c 10` = TC |= 2 (read-modify-write).
                mnem = f"CSRWR  ; model: wcsr {bn}[{idx:x}]{'=' + nm if nm else ''}, r{rA} (2nd half follows)"
            else:
                mnem = f"CSRRD r{rA} <- {bn}[{idx:x}]{'=' + nm if nm else ''}  ; model: rcsr r{rA}, {bn}[{idx:x}]{'=' + nm if nm else ''} (2nd half follows)"
        elif b0 == 0xe0 and b1 < 0x10 and i + 3 < n and 0x30 <= core[i + 2] <= 0x37:
            # 2026-11-10 (unified model): e0 0X before a short shift = three-address form rX = rA shift #L
            # (X == rA never: in-place shifts use the plain form). memcpy_aligned32: e0 0e|35 45 = r14 = r10 >> 5.
            mnem = f"DST.e0 r{b1}  ; 3-address prefix: next shift writes r{b1} (= r{b1} = r{2*(core[i+2]&7)+(core[i+3]>>7)} shift #{core[i+3]&0xF})"
        elif b0 == 0xe0 and i + 3 < n and (core[i + 2] <= 0x0f or 0x20 <= core[i + 2] <= 0x2f) and core[i + 3] != 0:
            # 2026-11-10: e0 XX | 0C ZZ = 32-bit FORWARD branch (cond C), disp = (XX<<7)|(ZZ&0x7f) halfwords
            # from THIS address (76/76 inside function, 0 interior landings). Unified with e7: disp = sext18(N:XX:k).
            d = (b1 << 7) | (core[i + 3] & 0x7f)
            mnem = f"LBR.e0 -> 0x{addr + 2 * d:x}  ; long forward branch leader, cond={core[i+2]&0xF:x} d={d} (2nd half follows)"
        elif b0 == 0xe0:
            mode = b1 >> 4
            lo = b1 & 0xF
            _row = {0x80: ('lb', 1), 0x88: ('lbu', 1), 0x90: ('lh', 2), 0x98: ('lhu', 2), 0xa0: ('lw', 4), 0xa8: ('sb', 1), 0xb0: ('sh', 2), 0xb8: ('sw', 4)}.get(core[i + 2] & 0xf8) if i + 3 < n else None
            if mode == 4 and _row:
                # 2026-11-10: mode 4 before a memory op = NEGATIVE offset -((X<<3)|hi)*size (class memset,
                # efet_memcpy_any, checksum_partial_nofold read [p-1]/[p-2] after a pre-increment; cell X=0,hi=0 empty).
                c2 = core[i + 2]; c3 = core[i + 3]
                mnem = f"NEGOFF.e0 {lo}  ; model: {_row[0]} r{2*(c2&7)+(c3>>7)}, [r{c3&0xF}-{((lo<<3)|((c3>>4)&7))*_row[1]}] (the next line's positive offset is superseded)"
            elif mode == 2 and _row:
                # 2026-11-10: mode 2 before a memory op = register-indexed [rB + rX] (hi field always 7; setbit_in_array,
                # checksum_partial_nofold's odd byte).
                c2 = core[i + 2]; c3 = core[i + 3]
                mnem = f"INDEX.e0 r{lo}  ; model: {_row[0]} r{2*(c2&7)+(c3>>7)}, [r{c3&0xF}+r{lo}*{_row[1]}] (index scaled by the access size; the next line's offset is superseded)"
            elif mode == 8 and _row:
                # 2026-11-10: mode 8 before a memory op = PRE-INCREMENT with writeback: rB += ((X<<3)|hi)*size, then access
                # [rB]. Witnesses: SOCKET4_get_route `mov r9,r8; e0 81|a5 39; ...; movne r8,r9` returns &pSocket->route
                # (r9 = pSocket + 44 after the load); table loops in tmu init and the SA-handle compare loop in
                # M_IPV4_process_packet advance their pointers only through this form (hi = 1 in 31 of 33 sites).
                c2 = core[i + 2]; c3 = core[i + 3]; inc = ((lo << 3) | ((c3 >> 4) & 7)) * _row[1]
                mnem = f"PREINC.e0 {lo}  ; model: {_row[0]} r{2*(c2&7)+(c3>>7)}, [r{c3&0xF}+{inc}]! (pre-increment: r{c3&0xF} += {inc} first; the next line's plain form is superseded)"
            elif mode == 4 and lo == 1 and i + 3 < n and 0x38 <= core[i + 2] <= 0x3f and ((core[i + 3] >> 4) & 7) == 4:
                # 2026-11-10 (candidate): e0 41 | 3Y 4L = rA = -rB (util memset: head = (-dst) & 3)
                mnem = f"NEG.e0  ; model: neg r{2*(core[i+2]&7)+(core[i+3]>>7)}, r{core[i+3]&0xF} (2nd half follows; candidate)"
            elif mode == 4 and lo == 1 and i + 3 < n and 0x38 <= core[i + 2] <= 0x3f and ((core[i + 3] >> 4) & 7) == 0:
                # 2026-11-10: e0 41 | 3Y 0L = rA = NOT rB (final one's complement in checksum_partial/udpheader/ip_fast_checksum)
                mnem = f"NOT.e0  ; model: not r{2*(core[i+2]&7)+(core[i+3]>>7)}, r{core[i+3]&0xF} (2nd half follows)"
            elif mode == 4 and lo == 3 and i + 3 < n and 0x38 <= core[i + 2] <= 0x3f and ((core[i + 3] >> 4) & 7) in (0, 1):
                # 2026-11-10 (late): e0 43 | 3Y 0L = sign-extend byte, e0 43 | 3Y 1L = sign-extend halfword (3 sites):
                # the signed-char SA index `(s8)(idx - 1)` then `blt` (util outbound callback), a byte counter compared
                # with -1 (class), and the 16-bit RTP sequence difference `(s16)(seq - last)` (util M_rtp_receive).
                mnem = f"SEXT.e0  ; model: sext{16 if (core[i+3] >> 4) & 7 else 8} r{2*(core[i+2]&7)+(core[i+3]>>7)}, r{core[i+3]&0xF} (2nd half follows)"
            elif mode in (0, 4):
                mnem = f"IMM.e0  #{lo}  (mode={mode})"
            else:
                mnem = f"ALU_E0_?  mode={mode} val=0x{lo:x}  ; modes 2/6/8 unresolved"
        elif b0 == 0xe7 and i + 3 < n and (core[i + 2] <= 0x0f or 0x20 <= core[i + 2] <= 0x2f):
            # 2026-11-10: e7 XX | 00 ZZ = 32-bit long branch, displacement = sext16((1<<15)|(XX<<7)|(ZZ&0x7f))
            # halfwords relative to THIS address (147/147 inside function, 0/147 interior landings).
            d16 = (0x8000 | (b1 << 7) | (core[i + 3] & 0x7f)) - 0x10000
            mnem = f"LBR.e7 -> 0x{addr + 2 * d16:x}  ; long branch leader, d16={d16} (2nd half follows)"
        elif b0 in (0xe7, 0xef):
            mnem = f"ALU_E_{b0&0xF:x}  mask?=0x{b1:02x}  ; alignment-mask hypothesis, unaligned-access code"
        elif b0 in (0xe2, 0xe3) and i + 3 < n and core[i + 2] in (0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf):
            # 2026-11-10: e2/e3 XX | cY ZZ is one 32-bit instruction with imm16 = (b0&1)<<15 | XX<<7 | (ZZ&0x7f);
            # ZZ bit 7 is a separate flag. Annotation only - NOT fused, so the 2-byte grid (and every census) is unchanged.
            k = core[i + 3] & 0x7f
            imm16 = ((b0 & 1) << 15) | (b1 << 7) | k
            simm = imm16 - 0x10000 if imm16 & 0x8000 else imm16
            c2 = core[i + 2]; reg = 2 * (c2 & 7) + (core[i + 3] >> 7); opn = 'cmp' if c2 & 8 else 'and'
            mnem = f"ALU_E_? op=0x{b0:02x} val=0x{b1:02x}  ; imm16 with next c{c2&0xF:x}: 0x{imm16:04x} ({simm}) ; model: {opn} r{reg}, #0x{imm16:04x}"
        elif b0 in (0xe8, 0xe9, 0xea, 0xeb, 0xe5) and i + 3 < n and 0xc0 <= core[i + 2] <= 0xcf:
            # 2026-11-10 (~14:00, corrected): ea/eb XX | cY ZZ = MOVHI rN, #imm16 (upper 16 bits; gcc Lu16):
            # eb 82|cc 06 = r8 = 0xc1060000 (EFET block), tmu_baseaddr_init = TMU block bases, 0xc031 = TMU_CSR.
            # e8/e9 = another imm16 op pair (open). Register = 2*(Y&7) + (ZZ>>7), imm16 = (b0&1)<<15 | XX<<7 | k.
            c2 = core[i + 2]; zz = core[i + 3]; reg = 2 * (c2 & 7) + (zz >> 7)
            imm16 = ((b0 & 1) << 15) | (b1 << 7) | (zz & 0x7f)
            op = {0xeb: 'MOVHI', 0xea: 'ANDHI', 0xe9: 'ORHI?', 0xe8: 'ORHI?'}.get(b0, f'IMM16.{b0:02x}')
            mnem = f"{op} r{reg}, #0x{imm16:04x}  ; upper half = 0x{imm16:04x}_0000, 2nd half follows"
        elif b0 == 0xe4 and i + 3 < n and 0x30 <= core[i + 2] <= 0x3f:
            # 2026-11-10: e4 XX | 3Y HL = three-address WIDE shift: rX = rA shift #(16+L); X==rA 68% (in place).
            mnem = f"DST.e4 r{b1 & 0xF}  ; wide-shift prefix: next shift writes r{b1 & 0xF}, amount +16 (XX=0x{b1:02x})"
        elif b0 in (0xe4, 0xe8, 0xea, 0xeb):
            mnem = f"ALU_E_regbyte op=0x{b0:02x}(reg={b0&0xF}) val=0x{b1:02x}"
        elif 0xe0 <= b0 <= 0xef:
            mnem = f"ALU_E_? op=0x{b0:02x} val=0x{b1:02x}"
        else:
            mnem = f".word 0x{b0:02x}{b1:02x}  ; unclassified"

        out.append((addr, 2, [b0, b1], mnem))
        i += 2

    if i < n:
        out.append((base_addr + i, 1, [core[i]], f".byte 0x{core[i]:02x}  ; trailing odd byte"))
    return out


def format_listing(core, base_addr=0):
    lines = []
    for addr, size, raw, mnem in disassemble(core, base_addr):
        hexs = ' '.join(f'{x:02x}' for x in raw)
        lines.append(f"{addr:4x}: {hexs:<11} {mnem}")
    return '\n'.join(lines)


if __name__ == '__main__':
    print("Import this module and call disassemble(core_bytes) or format_listing(core_bytes).")
