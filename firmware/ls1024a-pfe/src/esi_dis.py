#!/usr/bin/env python3
"""Decoder for the eSi-RISC forms of the PFE images: bytes -> compact listing text (the inverse of esi_asm.py).

decode(code, addr) reads one instruction (2 or 4 bytes) at the start of `code` and returns (text, length), in the
syntax the listing interpreter executes. Checked by round trip: for every instruction of the three images the
text decoded from the image bytes must be the listing text (asm_pairs.py supplies the pairs; the annotation
behind a GOT load, "= value = &symbol", is not part of the instruction and is ignored).

usage: esi_dis.py            round-trip report
       import esi_dis; esi_dis.decode(b'\\xc4\\xff', 0x1016c) -> ('add r9, #-1', 2)
       esi_dis.listing(code, base) -> [(addr, bytes, text)]
"""
import collections
import sys

COND = {(1, 0): 'eq', (1, 1): 'ne', (2, 0): 'gt', (2, 1): 'hi', (3, 0): 'ge', (3, 1): 'hs', (4, 0): 'lt', (4, 1): 'lo',
        (5, 0): 'le', (5, 1): 'ls'}
MEM = {0: ('lb', 1), 1: ('lbu', 1), 2: ('lh', 2), 3: ('lhu', 2), 4: ('lw', 4), 5: ('sb', 1), 6: ('sh', 2), 7: ('sw', 4)}
ALU = {1: 'add', 2: 'sub', 4: 'or', 5: 'and', 6: 'mov', 7: 'cmp'}
SHIFT = {0: 'asr', 2: 'shl', 4: 'shr'}


def s7(k):
    k &= 0x7f
    return k - 128 if k & 0x40 else k


def rg(b0, b1):
    return 2 * (b0 & 7) + (b1 >> 7)


def rn(r):
    return 'r%d' % r


def short(b0, b1, addr):
    """a 16-bit instruction"""
    r = rg(b0, b1)
    if b0 == 0x00:
        return 'NOP?' if b1 == 0 else 'JMP %#x' % (addr + 2 * s7(b1))
    if 1 <= b0 <= 5:
        return 'b%s %#x' % (COND[(b0, b1 >> 7)], addr + 2 * s7(b1))
    if 0x10 <= b0 <= 0x17:
        return 'li %s, #%d' % (rn(r), s7(b1))
    if 0x20 <= b0 <= 0x2f:
        return '%s %s -> %#x' % ('beqz' if b0 < 0x28 else 'bnez', rn(r), addr + 2 * s7(b1))
    h, low = (b1 >> 4) & 7, b1 & 0xf
    if 0x30 <= b0 <= 0x37:
        if h & 1:
            return '%s %s, %s, %s' % (SHIFT[h & 6], rn(r), rn(r), rn(low))
        return '%s %s, #%d' % (SHIFT[h], rn(r), low)
    if 0x38 <= b0 <= 0x3f:
        if h == 0:
            if (b0, b1) == (0x38, 0x82):
                return 'RETURN'
            if (b0, b1) == (0x3a, 0x80):
                return 'wait/stop'
            if low == 1:
                return 'call %s' % rn(r)
            return None
        return '%s %s, %s' % (ALU[h], rn(r), rn(low)) if h in ALU else None
    if 0x40 <= b0 <= 0x7f:
        op, sz = MEM[(b0 >> 3) & 7]
        return '%s %s, [sp+%d]' % (op, rn(r), (b1 & 0x7f) * sz)
    if 0x80 <= b0 <= 0xbf:
        op, sz = MEM[(b0 >> 3) & 7]
        return '%s %s, [%s+%d]' % (op, rn(r), rn(low), h * sz)
    if 0xc0 <= b0 <= 0xc7:
        return 'ADDSP #%d' % s7(b1) if r == 0 else 'add %s, #%d' % (rn(r), s7(b1))
    if 0xc8 <= b0 <= 0xcf:
        return 'or %s, #%d' % (rn(r), b1 & 0x7f)
    if 0xd0 <= b0 <= 0xdf:
        d = ((b0 & 0xf) << 8) | b1
        return 'CALL %#x' % (addr + 2 * (d - 4096 if d & 0x800 else d))
    return None


def decode(code, addr):
    b0, b1 = code[0], code[1]
    if not 0xe0 <= b0 <= 0xef:
        return short(b0, b1, addr), 2
    L, X, c0, c1 = b0 & 0xf, b1, code[2], code[3]
    r = rg(c0, c1)
    k = c1 & 0x7f
    v16 = ((L & 1) << 15) | (X << 7) | k
    h, low = (c1 >> 4) & 7, c1 & 0xf
    t = None
    if c0 <= 0x05 or 0x20 <= c0 <= 0x2f:                       # long branch
        d = (X << 7) | k
        if L == 7:
            d -= 0x8000
        tgt = addr + 2 * d
        if c0 == 0:
            t = 'JMP %#x' % tgt
        elif c0 <= 5:
            t = 'b%s %#x' % (COND[(c0, c1 >> 7)], tgt)
        else:
            t = '%s %s -> %#x' % ('beqz' if c0 < 0x28 else 'bnez', rn(r), tgt)
    elif 0xd0 <= c0 <= 0xdf and L in (0, 0xf):                  # long call
        d = (X << 12) | ((c0 & 0xf) << 8) | c1
        if L == 0xf:
            d -= 1 << 20
        t = 'CALL %#x' % (addr + 2 * d)
    elif 0x10 <= c0 <= 0x17:                                   # li with a 16-bit immediate
        if L in (0, 1):
            t = 'li %s, #%d' % (rn(r), v16)
        elif L in (6, 7):
            t = 'li %s, #%d' % (rn(r), v16 - 0x10000)
        elif L in (2, 3):
            t = 'li %s, #%d' % (rn(r), 0x10000 | v16)
    elif 0x18 <= c0 <= 0x1f and L == 0:                        # GOT load
        t = 'lw %s, GOT[%d]' % (rn(r), (X << 7) | k)
    elif 0xc0 <= c0 <= 0xcf:
        hi = c0 >= 0xc8
        name = {(0, 0): 'add', (0, 1): 'or', (2, 0): 'and', (2, 1): 'cmp', (4, 1): 'xor',
                (8, 0): 'addhi', (8, 1): 'orhi', (0xa, 0): 'andhi', (0xa, 1): 'movhi'}.get((L & 0xe, int(hi)))
        if name == 'add':
            sv = v16 - 0x10000 if v16 & 0x8000 else v16
            t = 'add %s, #%d' % (rn(r), sv)
        elif name in ('or', 'and', 'cmp', 'xor'):
            t = '%s %s, #0x%04x' % (name, rn(r), v16)
        elif name:
            t = '%s %s, #0x%04x_0000' % (name, rn(r), v16)
    elif 0x60 <= c0 <= 0x67 and L in (8, 9):
        t = 'lw %s, [got_base+%d]' % (rn(r), 4 * v16)
    elif 0x78 <= c0 <= 0x7f and L in (8, 9):
        t = 'sw %s, [got_base+%d]' % (rn(r), 4 * v16)
    elif 0x78 <= c0 <= 0x7f and L == 2:
        t = 'lea %s, [sp+%d]' % (rn(r), (X << 7) | k)
    elif 0x78 <= c0 <= 0x7f and L == 0xa:
        t = 'lea %s, [got_base+%d]' % (rn(r), (X << 7) | k)
    elif 0x80 <= c0 <= 0xbf:                                   # memory with a modifier
        op, sz = MEM[(c0 >> 3) & 7]
        n = ((X & 0x1f) << 3) | h
        mode = X & 0xe0
        if L == 0 and mode == 0x00:
            t = '%s %s, [%s+%d]' % (op, rn(r), rn(low), n * sz)
        elif L == 0 and mode == 0x20:
            t = '%s %s, [%s+%s*%d]' % (op, rn(r), rn(low), rn(X & 0xf), sz)
        elif L == 0 and mode == 0x40:
            t = '%s %s, [%s-%d]' % (op, rn(r), rn(low), n * sz)
        elif L == 0 and mode == 0x80:
            t = '%s %s, [%s+%d]!' % (op, rn(r), rn(low), n * sz)
        elif L == 0 and mode == 0xc0:
            t = '%s %s, [%s-%d]!' % (op, rn(r), rn(low), n * sz)
        elif L == 1 and mode == 0x80:
            t = '%s %s, [%s]+%d' % (op, rn(r), rn(low), n * sz)
        elif L == 1 and mode == 0xc0:
            t = '%s %s, [%s]-%d' % (op, rn(r), rn(low), n * sz)
    elif 0x30 <= c0 <= 0x37:                                   # shifts with a destination
        if L == 4:
            t = '%s %s, %s, #%d' % (SHIFT[h & 6], rn(X & 0xf), rn(r), 16 + low)
        elif L == 0 and X < 0x10:
            t = '%s %s, %s, %s' % (SHIFT[h & 6], rn(X), rn(r), rn(low) if h & 1 else '#%d' % low)
    elif 0x38 <= c0 <= 0x3f:
        d = X & 0xf
        if L == 0 and X < 0x10 and h in ALU:
            t = '%s %s, %s, %s' % (ALU[h], rn(d), rn(r), rn(low))
        elif L == 0 and (X & 0xf0) == 0x20:
            name = {0: 'seteq', 1: 'setgt', 5: 'mins', 7: 'add3'}.get(h)
            t = name and '%s %s, %s, %s' % (name, rn(d), rn(r), rn(low))
        elif L == 1 and (X & 0xf0) == 0x20:
            name = {0: 'setne', 1: 'sethi', 2: 'seths', 5: 'minu'}.get(h)
            t = name and '%s %s, %s, %s' % (name, rn(d), rn(r), rn(low))
        elif L == 2 and X < 0x10 and h == 4:
            t = 'xor %s, %s, %s' % (rn(d), rn(r), rn(low))
        elif L == 3 and X < 0x10 and h == 5:
            t = 'bic %s, %s, %s' % (rn(d), rn(r), rn(low))
        elif L == 0 and X == 0x41 and h in (0, 4):
            t = '%s %s, %s' % ('not' if h == 0 else 'neg', rn(r), rn(low))
        elif L == 0 and X == 0x43 and h in (0, 1):
            t = '%s %s, %s' % ('sext8' if h == 0 else 'sext16', rn(r), rn(low))
        elif L in (0, 8) and (X & 0xf0) == 0x60 and h == 2:
            t = 'mov%s %s, %s' % (COND[(c0 & 7, c1 >> 7)], rn(d), rn(low))
        elif L in (0, 8) and (X & 0xf0) == 0x60 and h == 1:
            bank = {0: 'THREAD', 1: 'INTERRUPT', 4: 'DEBUG', 5: 'CONFIG'}.get(d, 'BANK%d' % d)
            t = 'wcsr %s[%#x], %s' % (bank, low | (0x10 if L == 8 else 0), rn(r))
        elif L in (0, 8) and (X & 0xf0) == 0x60 and h == 0:
            bank = {0: 'THREAD', 1: 'INTERRUPT', 4: 'DEBUG', 5: 'CONFIG'}.get(d, 'BANK%d' % d)
            idx = low | (0x10 if L == 8 else 0)
            name = {('CONFIG', 0x12): 'MPID'}.get((bank, idx))
            t = 'rcsr %s, %s[%#x]%s' % (rn(r), bank, idx, '=' + name if name else '')
    return t, 4


def listing(code, base):
    out, o = [], 0
    while o < len(code):
        t, n = decode(code[o:o + 4] + b'\0\0', base + o)
        out.append((base + o, code[o:o + n], t))
        o += n
    return out


def main():
    sys.path.insert(0, '.')
    import asm_pairs
    P = asm_pairs.pairs()
    ok = 0
    bad = collections.defaultdict(list)
    for fw, a, b, t in P:
        want = t.split(' = ')[0].strip() if 'GOT[' in t else t
        got, n = decode(b, a)
        if got == want and n == len(b):
            ok += 1
        else:
            bad[(t.split()[0], len(b) * 8)].append('%s %#x %s: image text "%s", decoded "%s"' % (fw, a, b.hex(), want, got))
    print('decoded to the listing text: %d of %d instructions (%.1f %%)' % (ok, len(P), 100.0 * ok / len(P)))
    for k, v in sorted(bad.items(), key=lambda kv: -len(kv[1])):
        print('  %s/%d  %d   e.g. %s' % (k[0], k[1], len(v), '   |   '.join(v[:2])))
    return ok == len(P)


if __name__ == '__main__':
    sys.exit(0 if main() else 1)
