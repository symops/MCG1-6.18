#!/usr/bin/env python3
"""Whole-image test of the decoder and the assembler: the complete code section of each PFE image is decoded
linearly from its first byte to its last (start-up code and exception handler included - they are not among the
functions), turned into symbolic source in which every target inside the section is a label, assembled again at
the section's address and compared with the section.

usage: esi_image.py     (exit status 0 = the three code sections come out identical)
"""
import re
import sys

from elftools.elf.elffile import ELFFile

import esi_as
import esi_asm
import esi_dis

U = ''
CODE = {'class': '.pmem', 'tmu': '.pmem', 'util': '.ddr_text'}


def main():
    ok = True
    for fw in ('class', 'tmu', 'util'):
        sec = ELFFile(open(U + fw + '_c2000.elf', 'rb')).get_section_by_name(CODE[fw])
        base, code = sec['sh_addr'], sec.data()
        code = code[:len(code) & ~1]
        lst = esi_dis.listing(code, base)
        undec = [(hex(a), b.hex()) for a, b, t in lst if t is None]
        if undec:
            # bytes that are no instruction of a known form: keep them as data so the rest can be checked
            print('%s: %d halfword group(s) not decoded as instructions, first: %s' % (fw, len(undec), undec[:6]))
        inside = {a for a, _b, _t in lst}
        wanted, src, forced = set(), [], []
        for a, b, t in lst:
            if t is None:
                src.append((a, '.bytes ' + b.hex()))
                continue
            if esi_as.TARGET.match(t):
                tgt = int(t.replace('->', ' ').split()[-1], 16)
                if tgt in inside:
                    wanted.add(tgt)
                    t = re.sub(r'0x[0-9a-f]+$', '@L%x' % tgt, t)
                if t.startswith('CALL') and len(b) == 4 and tgt <= a and -2048 <= (tgt - a) // 2:
                    t = t.replace('CALL', 'CALL!', 1)
            elif len(b) == 4 and not esi_as.TARGET.match(t):
                free = esi_asm.encode(t, a)
                if free is not None and len(free) == 2:   # the image uses the leader form where the short one fits
                    t = re.sub(r'^(\w+)', r'\1!', t)
                    forced.append((hex(a), t))
            if esi_as.TARGET.match(t) and not t.startswith('CALL') and len(b) == 4 and tgt in inside and -64 <= (tgt - a) // 2 <= 63:
                t = re.sub(r'^(\w+)', r'\1!', t)        # a long jump or branch within short reach
                forced.append((hex(a), t))
            src.append((a, t))
        lines = []
        for a, t in src:
            if a in wanted:
                lines.append('L%x:' % a)
            lines.append(t)
        got, labels = esi_as.assemble(lines, base)
        same = got == code
        ok &= same and not undec
        print('%-5s %s at %#x: %d bytes, %d instructions, %d labels; re-assembled: %s' % (
            fw, CODE[fw], base, len(code), len(lst), len(wanted), 'IDENTICAL' if same else 'DIFFERENT (%d bytes)' % len(got)))
        if forced:
            print('   long forms the image uses where a short one would do (other than calls): %d  %s' % (len(forced), forced[:6]))
        if not same:
            n = next((i for i in range(min(len(got), len(code))) if got[i] != code[i]), None)
            print('   first difference at %#x' % (base + (n if n is not None else min(len(got), len(code)))))
    return ok


if __name__ == '__main__':
    sys.exit(0 if main() else 1)
