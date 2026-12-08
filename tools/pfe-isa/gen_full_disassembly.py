#!/usr/bin/env python3
"""Regenerate full_disassembly.txt from RAW function bodies with the corrected
disasm_v1 (2026-11-10), and recount coverage on the 2-byte grid:
  resolved  = JMP/LBR/RETURN/NOP/LOAD/STORE/CMPD(GOT)/e2-e3 imm16 leader/
              family-c (k,flag)/ALU3 (reg+amount)/ALU8B(reg)/BITMASK
  structural = any other labelled family (ALU0/2/E/D, IMM.e0 ...)
  unknown   = .word
"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from collections import Counter
from elftools.elf.elffile import ELFFile
from disasm_v1 import disassemble
base = 'firmware/ls1024a-pfe/'
RES = ('JMP', 'LBR.e7', 'LBR.e0', 'RETURN', 'NOP?', 'LOAD', 'STORE', 'CMPD.e0_1Y', 'CMP_IMM', 'CMPI.', 'ALU3_IMM', 'ALU3_REG', 'ALU8B', 'BITMASK')
out = []; cov = Counter(); nfun = 0; ninsn = 0
for fw in ('class', 'tmu', 'util'):
    elf = ELFFile(open(base + fw + '_c2000.elf', 'rb'))
    secs = [(s['sh_addr'], s['sh_addr'] + s['sh_size'], s.data()) for s in elf.iter_sections() if s['sh_type'] == 'SHT_PROGBITS' and (s['sh_flags'] & 4)]
    def rb(a, n):
        for lo, hi, d in secs:
            if lo <= a and a + n <= hi: return d[a - lo:a - lo + n]
    syms = sorted((s['st_value'], s['st_size'], s.name) for s in elf.get_section_by_name('.symtab').iter_symbols() if s['st_info']['type'] == 'STT_FUNC' and s['st_size'] > 0)
    out.append(f"\n######## {fw}_c2000.elf: {len(syms)} functions ########")
    for addr, size, name in syms:
        body = rb(addr, size)
        if body is None: continue
        nfun += 1
        out.append(f"\n==== {fw}:{name} @0x{addr:x} size {size} ====")
        for a, s, r, m in disassemble(body, addr):
            ninsn += 1
            out.append(f"{a:6x}: {' '.join(f'{x:02x}' for x in r):<11} {m}")
            if m.startswith('.word') or m.startswith('.byte'): cov['unknown'] += 1
            elif m.startswith('ALU_E_? op=0xe2') or m.startswith('ALU_E_? op=0xe3'):
                cov['resolved' if 'imm16' in m else 'structural'] += 1
            elif any(m.startswith(p) for p in RES): cov['resolved'] += 1
            else: cov['structural'] += 1
open('full_disassembly.txt', 'w').write('\n'.join(out) + '\n')
tot = sum(cov.values())
print(f"functions {nfun}, instructions {ninsn} (2-byte grid; GOT compounds counted once)")
print(f"resolved {cov['resolved']} ({100*cov['resolved']/tot:.1f}%)  structural {cov['structural']} ({100*cov['structural']/tot:.1f}%)  unknown {cov['unknown']} ({100*cov['unknown']/tot:.1f}%)")
