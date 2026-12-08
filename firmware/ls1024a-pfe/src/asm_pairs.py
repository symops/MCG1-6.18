#!/usr/bin/env python3
"""Pairs (address, raw bytes, compact instruction text) for every instruction of the three images - the
reference an encoder has to reproduce.

Raw bytes come from upstream-check/full_disassembly_lines.txt (one line per halfword), the text from the
compact listings the interpreter executes (listing_<fw>.txt). A compact instruction owns its own halfword and
the other halfword of its pair when it has a leader (e0-ef XX): the compact line sits on either of the two.

usage: asm_pairs.py            census: instructions per mnemonic, 16- and 32-bit, with examples
       import asm_pairs; asm_pairs.pairs() -> list of (fw, addr, bytes, text)
"""
import collections
import re

T = ''
RAW = T + 'pfe-wc/upstream-check/full_disassembly_lines.txt'


def pairs():
    raw = {}
    fw = None
    for line in open(RAW):
        m = re.match(r'==== (\w+):', line)
        if m:
            fw = m.group(1)
            continue
        m = re.match(r' *([0-9a-f]+): ((?:[0-9a-f]{2} ){2,4})', line)
        if m and fw:                                     # a GOT load is printed as one line of four bytes
            raw[(fw, int(m.group(1), 16))] = bytes(int(x, 16) for x in m.group(2).split())
    out = []
    for fw in ('class', 'tmu', 'util'):
        comp = {}
        for line in open(T + 'listing_%s.txt' % fw):
            m = re.match(r' +([0-9a-f]+): (.*)$', line)
            if m:
                t = re.sub(r'\s+=> .*$', '', m.group(2))
                t = re.sub(r'\s*\((?!literal)[^)]*\)\s*$', '', t).strip()
                comp[int(m.group(1), 16)] = t
        for a in sorted(comp):
            b = raw.get((fw, a))
            if b is None:
                continue
            lead = raw.get((fw, a - 2))
            nxt = raw.get((fw, a + 2))
            if len(b) == 2 and 0xe0 <= b[0] <= 0xef and nxt is not None and (a + 2) not in comp:
                b = b + nxt                              # the compact line sits on the leader
            start = a
            elif_lead = False
            if len(b) == 2 and lead is not None and (a - 2) not in comp and 0xe0 <= lead[0] <= 0xef:
                b = lead + b                             # the compact line sits on the second halfword
                start = a - 2
            out.append((fw, start, b, comp[a]))          # start = address of the instruction's first halfword
    return out


def main():
    P = pairs()
    by = collections.defaultdict(list)
    for fw, a, b, t in P:
        by[(t.split()[0], len(b))].append((fw, a, b, t))
    print('%d instructions, %d of them with a leader' % (len(P), sum(len(b) == 4 for _f, _a, b, _t in P)))
    for (mn, n), v in sorted(by.items(), key=lambda kv: -len(kv[1])):
        ex = '   '.join('%s %s' % (b.hex(), t) for _f, _a, b, t in v[:3])
        print('%-9s %d-bit %5d   %s' % (mn, 8 * n, len(v), ex[:150]))


if __name__ == '__main__':
    main()
