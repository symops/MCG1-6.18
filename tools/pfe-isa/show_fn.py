#!/usr/bin/env python3
"""Compact view of one function from full_disassembly_annotated.txt.
usage: show_fn.py <fw:name-prefix> [first_line [last_line]]"""
import re, sys
src = 'full_disassembly_lines.txt'   # annotated listing + @file:line markers (dwarf_lines.py --annotate)
want = sys.argv[1]; a = int(sys.argv[2]) if len(sys.argv) > 2 else 0; b = int(sys.argv[3]) if len(sys.argv) > 3 else 10**9
on = False; out = []; skip_next = False
for line in open(src):
    line = line.rstrip('\n')
    if line.startswith('==== '):
        on = (line.split()[1] == want[:-1]) if want.endswith('=') else line.split()[1].startswith(want)
        if on: out.append(line)
        continue
    if not on or not line.strip(): continue
    if line.lstrip().startswith('@'):
        out.append('   ' + line.strip()); continue
    m = re.match(r' *([0-9a-f]+): ((?:[0-9a-f]{2} ?)+) +(.*)$', line)
    if not m: continue
    addr, byts, rest = m.groups()
    sym = re.search(r'=> (.*)$', rest); sym = '  => ' + sym.group(1) if sym else ''
    # a prefix line that already carries the whole compound's reading supersedes the 2nd half's own line
    if skip_next and len(byts.split()) == 2:
        skip_next = False; continue
    skip_next = bool(re.search(r'the next line|2nd half follows|\(pre-increment', rest)) and '; model:' in rest
    if re.search(r'imm16 with next', rest): continue      # the 2nd half line carries the rewritten model
    if '; model:' in rest:
        t = rest.split('; model:')[-1]
        tg = re.match(r'B2cc\.\w (0x[0-9a-f]+)', rest)
        if tg: t = t.strip() + ' -> ' + tg.group(1)
        t = re.sub(r' \(the next line.*| \(index scaled[^)]*\)?| *\[2nd half.*|\(global scalar[^)]*\)|\(address of a global\)|\(16-bit form[^)]*\)| \(conditional move.*| \(indirect call.*| \(wide form[^)]*\)| \(2nd half follows.*| \(SP-relative.*| \(e2 prefix.*| \(post-(?:in|de)crement.*| \(pre-decrement.*| \(address of a stack object\)|  => .*', '', t).strip()
    elif '; = ' in rest: t = rest.split('; = ')[1].split(' (general')[0]
    else:
        t = rest.split('  ;')[0].strip()
        if re.match(r'(OFF\.e0|DST\.e|ALU_E|IMM\.e0|LBR\.e0|LCALL|SETcc|IMM16|MOVHI|ANDHI|ORHI)', t): continue
        cn = re.search(r'; (b[a-z]{2})$', rest)
        if cn: t = re.sub(r'^Bcc\.\w', cn.group(1), t)
        lb = re.search(r'2nd half of long branch, cond=(\w) b7=(\d)', rest)
        if lb:
            nm = {('1', '1'): 'bne', ('1', '0'): 'beq', ('2', '0'): 'bgt', ('2', '1'): 'bhi', ('3', '0'): 'bge', ('3', '1'): 'bhs',
                  ('4', '0'): 'blt', ('4', '1'): 'blo', ('5', '0'): 'ble', ('5', '1'): 'bls'}.get(lb.groups())
            if nm: t = re.sub(r'^Bcc\.\w', nm, t)
        if t.startswith('LBR.e7'): continue
    out.append(f" {addr}: {t}{sym if sym and sym.strip('=> ') not in t else ''}")
print('\n'.join(out[:1] + out[1:][a:b]))
