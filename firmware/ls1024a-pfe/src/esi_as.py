#!/usr/bin/env python3
"""A small label-resolving assembler for the eSi-RISC forms of the PFE images, on top of esi_asm.encode().

Source: a list of lines, each either `name:` (a label) or one instruction in the compact listing syntax in which
a branch, jump or call target may be written `@name`. Branches and jumps are relaxed: every one starts in its
16-bit form and is widened to the leader form when its target is out of reach, until nothing changes. Calls:
long when the target lies ahead (the only form the images have for forward calls), short when it lies behind
and is in reach. A `!` behind any mnemonic (`CALL!`, `JMP!`, `or!` ...) forces the form with a leader.

Test (this file run as a program): every function of the three images is turned into such a source - targets
inside the function become labels - assembled again at its address and compared with the bytes of the image.

usage: esi_as.py          re-assemble all functions, report
       import esi_as; esi_as.assemble(lines, base) -> (bytes, {label: address})
"""
import collections
import re
import sys

import asm_pairs
import esi_asm

TARGET = re.compile(r'^(JMP|CALL|beqz|bnez|beq|bne|bgt|bhi|bge|bhs|blt|blo|ble|bls)!?\s')


def assemble(lines, base, want_listing=False):
    items = []                                        # ('label', name) | ('ins', text)
    for ln in lines:
        ln = ln.strip()
        if not ln:
            continue
        m = re.match(r'(\w+):$', ln)
        items.append(('label', m.group(1)) if m else ('ins', ln))
    wide = [False] * len(items)                       # branches/jumps/calls already widened
    size = [0 if k == 'label' else 2 for k, _ in items]
    for _round in range(64):
        addr, labels, a = [], {}, base
        for i, (k, v) in enumerate(items):
            addr.append(a)
            if k == 'label':
                labels[v] = a
            a += size[i]
        out, changed = [], False
        for i, (k, v) in enumerate(items):
            if k == 'label':
                out.append(b'')
                continue
            text, hint = v, None
            m = re.match(r'(\w+)!(\s.*)$', v)         # `op!` = use the form with a leader even if the short one fits
            force = bool(m)
            if m:
                v = text = m.group(1) + m.group(2)
                hint = 4
            if TARGET.match(v):
                text = re.sub(r'@(\w+)', lambda m: '%#x' % labels[m.group(1)], text)
                tgt = int(text.replace('->', ' ').split()[-1], 16)
                if text.startswith('CALL'):
                    hint = 4 if (force or tgt > addr[i] or wide[i]) else None
                else:
                    hint = 4 if (wide[i] or force) else None
            if text.startswith('.bytes '):               # raw data
                b = bytes.fromhex(text.split()[1])
            else:
                b = esi_asm.encode(text, addr[i], hint)
            if b is None:
                raise ValueError('cannot encode: %s' % v)
            if TARGET.match(v) and len(b) == 4 and not wide[i]:
                wide[i] = True                        # never shrink again: guarantees termination
            if len(b) != size[i]:
                size[i] = len(b)
                changed = True
            out.append(b)
        if not changed:
            if want_listing:                          # resolved text per instruction, as the interpreter reads it
                lst = []
                for i, (k, v) in enumerate(items):
                    if k == 'ins':
                        s = re.sub(r'@(\w+)', lambda m: '%#x' % labels[m.group(1)], re.sub(r'^(\w+)!', r'\1', v))
                        lst.append((addr[i], out[i], s))
                return b''.join(out), labels, lst
            return b''.join(out), labels
    raise RuntimeError('relaxation did not settle')


def functions():
    """per function: (fw, name, start address, [(addr, bytes, text)])"""
    from elftools.elf.elffile import ELFFile
    P = collections.defaultdict(list)
    for fw, a, b, t in asm_pairs.pairs():
        P[fw].append((a, b, t))
    out = []
    for fw in ('class', 'tmu', 'util'):
        elf = ELFFile(open('vendor-ref/%s_c2000.elf' % fw, 'rb'))
        fn = sorted({(s['st_value'], s.name) for s in elf.get_section_by_name('.symtab').iter_symbols()
                     if s['st_info']['type'] == 'STT_FUNC' and s.name})
        starts = [a for a, _n in fn]
        ins = sorted(P[fw])
        for (start, name), end in zip(fn, starts[1:] + [1 << 32]):
            body = [x for x in ins if start <= x[0] < end]
            if body:
                out.append((fw, name, body[0][0], body))
    return out


def to_source(body):
    """targets inside the function become labels; calls the image encodes long without need are marked CALL!"""
    inside = {a for a, _b, _t in body}
    wanted = set()
    src = []
    for a, b, t in body:
        if TARGET.match(t):
            tgt = int(t.replace('->', ' ').split()[-1], 16)
            if tgt in inside:
                wanted.add(tgt)
                t = re.sub(r'0x[0-9a-f]+$', '@L%x' % tgt, t)
            if t.startswith('CALL') and len(b) == 4 and tgt <= a and -2048 <= (tgt - a) // 2:
                t = t.replace('CALL', 'CALL!', 1)
        src.append((a, t))
    lines = []
    for a, t in src:
        if a in wanted:
            lines.append('L%x:' % a)
        lines.append(t)
    return lines


def main():
    ok = bad = forced = relaxed = 0
    fails = []
    F = functions()
    for fw, name, start, body in F:
        lines = to_source(body)
        forced += sum(l.startswith('CALL!') for l in lines)
        relaxed += sum(1 for _a, b, t in body if len(b) == 4 and TARGET.match(t) and not t.startswith('CALL'))
        want = b''.join(b for _a, b, _t in body)
        contiguous = all(body[i][0] + len(body[i][1]) == body[i + 1][0] for i in range(len(body) - 1))
        try:
            got, _labels = assemble(lines, start)
        except Exception as e:
            got = None
            fails.append('%s:%s %s' % (fw, name, e))
        if got == want and contiguous:
            ok += 1
        else:
            bad += 1
            if got is not None:
                fails.append('%s:%s %s' % (fw, name, 'not contiguous in the listing' if not contiguous else
                                           'differs (%d vs %d bytes)' % (len(got), len(want))))
    print('functions re-assembled from symbolic source: %d of %d identical to the image' % (ok, len(F)))
    print('long branches and jumps the assembler had to find by relaxation: %d; calls forced long: %d' % (relaxed, forced))
    for f in fails[:12]:
        print('  ', f)
    return bad == 0


if __name__ == '__main__':
    sys.exit(0 if main() else 1)
