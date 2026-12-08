#!/usr/bin/env python3
"""Encoder for the eSi-RISC instruction forms that occur in the three PFE images: compact listing text -> bytes.

The inverse of the decoder, written from upstream-check/ISA_REFERENCE.md. Its only claim to correctness is the
round trip: for every instruction of class/tmu/util_c2000.elf the bytes produced from the listing text must be
the bytes in the image (asm_pairs.py supplies the pairs).

usage: esi_asm.py              round-trip report: reproduced / total, and the forms not reproduced yet
       import esi_asm; esi_asm.encode('add r9, #-1', 0x1016c) -> b'\\xc4\\xff'   (None = form not implemented)
"""
import collections
import re
import sys

COND = {'beq': (1, 0), 'bne': (1, 1), 'bgt': (2, 0), 'bhi': (2, 1), 'bge': (3, 0), 'bhs': (3, 1),
        'blt': (4, 0), 'blo': (4, 1), 'ble': (5, 0), 'bls': (5, 1)}
MEM = {'lb': (0x80, 1), 'lbu': (0x88, 1), 'lh': (0x90, 2), 'lhu': (0x98, 2), 'lw': (0xa0, 4),
       'sb': (0xa8, 1), 'sh': (0xb0, 2), 'sw': (0xb8, 4)}
ALU = {'add': 1, 'sub': 2, 'or': 4, 'and': 5, 'mov': 6, 'cmp': 7}
SHIFT = {'asr': 0, 'shl': 2, 'shr': 4}
IMM16 = {'add': (0xe0, 0xc0), 'or': (0xe0, 0xc8), 'and': (0xe2, 0xc0), 'cmp': (0xe2, 0xc8), 'xor': (0xe4, 0xc8),
         'addhi': (0xe8, 0xc0), 'orhi': (0xe8, 0xc8), 'andhi': (0xea, 0xc0), 'movhi': (0xea, 0xc8)}


def reg(t):
    if t == 'sp':
        return 0
    m = re.match(r'r(\d+)$', t)
    return int(m.group(1)) if m else None


def num(t):
    t = t.lstrip('#').replace('_', '')
    try:
        return int(t, 0)
    except ValueError:
        return None


def hw(op, r, low7):
    """one halfword: opcode with the register's upper three bits, register LSB in bit 7, 7 more bits"""
    return bytes((op | (r >> 1), ((r & 1) << 7) | (low7 & 0x7f)))


def imm16(lead, op, r, v):
    v &= 0xffff
    return bytes((lead | (v >> 15), (v >> 7) & 0xff)) + hw(op, r, v & 0x7f)


def disp7(addr, target):
    d = (target - addr) // 2
    return d if -64 <= d <= 63 and (target - addr) % 2 == 0 else None


def encode(text, addr, size=None):
    """size: 2 or 4 when the caller knows which form the original used (branches and calls exist in both)"""
    text = text.split(' = ')[0].strip() if text.startswith(('lw', 'lea')) and 'GOT[' in text else text
    m = re.match(r'(\S+)\s*(.*)$', text)
    op, rest = m.group(1), m.group(2)
    a = [x.strip() for x in re.split(r',\s*(?![^\[]*\])', rest)] if rest else []
    if op == 'NOP?':
        return b'\x00\x00'
    if op == 'RETURN':
        return b'\x38\x82'
    if op == 'wait/stop':
        return b'\x3a\x80'
    if op == 'ADDSP':
        op, a = 'add', ['r0', a[0]]
    # ---- control flow
    if op in ('JMP', 'CALL') or op in COND or op in ('beqz', 'bnez'):
        tgt = num(a[-1].replace('->', '').strip()) if op not in ('beqz', 'bnez') else num(rest.split('->')[1].strip())
        if tgt is None:
            return None
        if op == 'CALL':
            d = (tgt - addr) // 2
            if size != 4 and -2048 <= d <= 2047:
                return bytes((0xd0 | ((d >> 8) & 0xf), d & 0xff))
            lead = 0xe0 if d >= 0 else 0xef
            return bytes((lead, (d >> 12) & 0xff, 0xd0 | ((d >> 8) & 0xf), d & 0xff))
        if op == 'JMP':
            def second(k): return bytes((0x00, 0x80 | (k & 0x7f)))
        elif op in COND:
            c, s = COND[op]
            def second(k): return bytes((c, (s << 7) | (k & 0x7f)))
        else:
            r = reg(rest.split('->')[0].strip())
            base = 0x20 if op == 'beqz' else 0x28
            def second(k): return hw(base, r, k)
        d = (tgt - addr) // 2
        if size != 4 and -64 <= d <= 63:
            return second(d)
        lead = 0xe0 if d >= 0 else 0xe7
        return bytes((lead, (d >> 7) & 0xff)) + second(d & 0x7f)
    if op == 'call' and len(a) == 1:
        r = reg(a[0])
        return bytes((0x38 | (r >> 1), ((r & 1) << 7) | 0x01))
    # ---- load immediate
    if op == 'li':
        r, v = reg(a[0]), num(a[1])
        if v is None:
            return None
        if size != 4 and -64 <= v <= 63:
            return hw(0x10, r, v)
        if 0 <= v <= 0xffff:
            return imm16(0xe0, 0x10, r, v)
        if -0x10000 <= v < 0:
            return imm16(0xe6, 0x10, r, v)
        if 0x10000 <= v <= 0x1ffff:
            return imm16(0xe2, 0x10, r, v)
        if 0xffff0000 <= v <= 0xffffffff:
            return imm16(0xe6, 0x10, r, v)
        return None
    # ---- GOT load and global-pointer forms
    m = re.match(r'GOT\[(\d+)\]', a[1]) if op == 'lw' and len(a) == 2 else None
    if m:
        r, i = reg(a[0]), int(m.group(1))
        return bytes((0xe0, i >> 7)) + bytes((0x18 | (r >> 1), ((r & 1) << 7) | (i & 0x7f)))
    if op == 'lea' and len(a) == 2:
        r = reg(a[0])
        m = re.match(r'\[(sp|got_base)\+(\d+)\]$', a[1])
        if m:
            n = int(m.group(2))
            return bytes((0xe2 if m.group(1) == 'sp' else 0xea, n >> 7)) + hw(0x78, r, n & 0x7f)
    if op == 'rcsr':
        m = re.match(r'(\w+)\[(0x[0-9a-f]+|\d+)\]', a[1])
        bank, idx, r = {'THREAD': 0, 'INTERRUPT': 1, 'DEBUG': 4, 'CONFIG': 5}[m.group(1)], int(m.group(2), 0), reg(a[0])
        return bytes((0xe8 if idx >= 0x10 else 0xe0, 0x60 | bank, 0x38 | (r >> 1), ((r & 1) << 7) | (idx & 0xf)))
    if op == 'wcsr':
        m = re.match(r'(\w+)\[(0x[0-9a-f]+|\d+)\]', a[0])
        bank, idx, r = {'THREAD': 0, 'INTERRUPT': 1, 'DEBUG': 4, 'CONFIG': 5}[m.group(1)], int(m.group(2), 0), reg(a[1])
        return bytes((0xe8 if idx >= 0x10 else 0xe0, 0x60 | bank, 0x38 | (r >> 1), ((r & 1) << 7) | 0x10 | (idx & 0xf)))
    # ---- memory
    if op in MEM and len(a) == 2:
        base, sz = MEM[op]
        r = reg(a[0])
        def second(n, b):
            return bytes((base | (r >> 1), ((r & 1) << 7) | ((n & 7) << 4) | b))
        m = re.match(r'\[got_base\+(\d+)\]$', a[1])
        if m and op in ('lw', 'sw'):                     # global scalar: [r7 + 4 * imm16]
            return imm16(0xe8, 0x60 if op == 'lw' else 0x78, r, int(m.group(1)) // 4)
        m = re.match(r'\[(r\d+)\+(r\d+)\*\d\]$', a[1])
        if m:                                           # indexed
            return bytes((0xe0, 0x20 | reg(m.group(2)))) + second(7, reg(m.group(1)))
        m = re.match(r'\[(r\d+)([+-])(\d+)\]!$', a[1])
        if m:                                           # pre-increment / pre-decrement with write-back
            n = int(m.group(3)) // sz
            return bytes((0xe0, (0x80 if m.group(2) == '+' else 0xc0) | (n >> 3))) + second(n, reg(m.group(1)))
        m = re.match(r'\[(r\d+)\]([+-])(\d+)$', a[1])
        if m:                                           # post-increment / post-decrement
            n = int(m.group(3)) // sz
            return bytes((0xe1, (0x80 if m.group(2) == '+' else 0xc0) | (n >> 3))) + second(n, reg(m.group(1)))
        m = re.match(r'\[(sp|r\d+)(?:([+-])(\d+))?\]$', a[1])
        if not m or r is None:
            return None
        b = reg(m.group(1))
        off = int(m.group(3) or 0) * (-1 if m.group(2) == '-' else 1)
        if off % sz:
            return None
        n = off // sz
        if b == 0 and m.group(1) == 'sp':
            if 0 <= n <= 127 and size != 4:
                return hw(base - 0x40, r, n)
            return None
        if n < 0:
            n = -n
            return bytes((0xe0, 0x40 | (n >> 3))) + bytes((base | (r >> 1), ((r & 1) << 7) | ((n & 7) << 4) | b))
        second = bytes((base | (r >> 1), ((r & 1) << 7) | ((n & 7) << 4) | b))
        if n <= 7 and size != 4:
            return second
        if n >> 3 <= 0x1f:
            return bytes((0xe0, n >> 3)) + second
        return None
    # ---- immediates with a register
    if op in IMM16 and len(a) == 2 and a[1].startswith('#'):
        r, v = reg(a[0]), num(a[1])
        if v is None or r is None:
            return None
        if op in ('add',) and -64 <= v <= 63 and size != 4:
            return hw(0xc0, r, v)
        if op == 'or' and 0 <= v <= 0x7f and size != 4:
            return hw(0xc8, r, v)
        if op in ('addhi', 'orhi', 'andhi', 'movhi'):
            v >>= 16
        lead, second = IMM16[op]
        return imm16(lead, second, r, v)
    # ---- register compounds with a leader
    SET = {'seteq': (0xe0, 0x20, 0), 'setgt': (0xe0, 0x20, 1), 'mins': (0xe0, 0x20, 5), 'add3': (0xe0, 0x20, 7),
           'setne': (0xe1, 0x20, 0), 'sethi': (0xe1, 0x20, 1), 'seths': (0xe1, 0x20, 2), 'minu': (0xe1, 0x20, 5),
           'xor': (0xe2, 0x00, 4), 'bic': (0xe3, 0x00, 5)}
    if op in SET and len(a) == 3 and all(reg(x) is not None for x in a):
        lead, hi, h = SET[op]
        d, r, s = reg(a[0]), reg(a[1]), reg(a[2])
        return bytes((lead, hi | d, 0x38 | (r >> 1), ((r & 1) << 7) | (h << 4) | s))
    UN = {'not': (0x41, 0), 'neg': (0x41, 4), 'sext8': (0x43, 0), 'sext16': (0x43, 1)}
    if op in UN and len(a) == 2:
        x, h = UN[op]
        r, s = reg(a[0]), reg(a[1])
        return bytes((0xe0, x, 0x38 | (r >> 1), ((r & 1) << 7) | (h << 4) | s))
    CMOV = {'moveq': (1, 0), 'movne': (1, 1), 'movgt': (2, 0), 'movhi': (2, 1), 'movge': (3, 0), 'movhs': (3, 1),
            'movlt': (4, 0), 'movlo': (4, 1), 'movle': (5, 0), 'movls': (5, 1)}
    if op in CMOV and len(a) == 2 and reg(a[1]) is not None:
        c, s = CMOV[op]
        return bytes((0xe0, 0x60 | reg(a[0]), 0x38 | c, (s << 7) | (2 << 4) | reg(a[1])))
    # ---- shifts
    if op in SHIFT:
        if len(a) == 2:
            r, s = reg(a[0]), a[1]
            if s.startswith('#'):
                n = num(s)
                if n <= 15:
                    return bytes((0x30 | (r >> 1), ((r & 1) << 7) | (SHIFT[op] << 4) | n))
                return bytes((0xe4, r, 0x30 | (r >> 1), ((r & 1) << 7) | (SHIFT[op] << 4) | (n - 16)))
            return bytes((0x30 | (r >> 1), ((r & 1) << 7) | ((SHIFT[op] | 1) << 4) | reg(s)))
        if len(a) == 3 and reg(a[0]) == reg(a[1]) and size != 4 and (not a[2].startswith('#') or num(a[2]) <= 15):
            return encode('%s %s, %s' % (op, a[0], a[2]), addr, size)
        if len(a) == 3:
            d, r, s = reg(a[0]), reg(a[1]), a[2]
            if s.startswith('#'):
                n = num(s)
                if n >= 16:
                    return bytes((0xe4, d, 0x30 | (r >> 1), ((r & 1) << 7) | (SHIFT[op] << 4) | (n - 16)))
                return bytes((0xe0, d, 0x30 | (r >> 1), ((r & 1) << 7) | (SHIFT[op] << 4) | n))
            return bytes((0xe0, d, 0x30 | (r >> 1), ((r & 1) << 7) | ((SHIFT[op] | 1) << 4) | reg(s)))
    # ---- two- and three-register arithmetic
    if op in ALU and len(a) == 2 and reg(a[1]) is not None:
        r, s = reg(a[0]), reg(a[1])
        return bytes((0x38 | (r >> 1), ((r & 1) << 7) | (ALU[op] << 4) | s))
    if op in ALU and len(a) == 3 and reg(a[2]) is not None:
        d, r, s = reg(a[0]), reg(a[1]), reg(a[2])
        return bytes((0xe0, d, 0x38 | (r >> 1), ((r & 1) << 7) | (ALU[op] << 4) | s))
    return None


def main():
    sys.path.insert(0, '.')
    import asm_pairs
    P = asm_pairs.pairs()
    ok = 0
    todo, wrong = collections.Counter(), collections.defaultdict(list)
    for fw, a, b, t in P:
        try:
            e = encode(t, a, len(b))
        except Exception:
            e = None
        if e == b:
            ok += 1
        elif e is None:
            todo[(t.split()[0], len(b) * 8)] += 1
        else:
            wrong[(t.split()[0], len(b) * 8)].append('%s %#x %s -> %s, image %s' % (fw, a, t, e.hex(), b.hex()))
    print('reproduced byte for byte: %d of %d instructions (%.1f %%)' % (ok, len(P), 100.0 * ok / len(P)))
    print('not implemented (%d): %s' % (sum(todo.values()), ', '.join('%s/%d %d' % (k[0], k[1], v) for k, v in todo.most_common(40))))
    print('WRONG (%d):' % sum(len(v) for v in wrong.values()))
    for k, v in sorted(wrong.items(), key=lambda kv: -len(kv[1])):
        print('  %s/%d  %d   e.g. %s' % (k[0], k[1], len(v), '   |   '.join(v[:2])))
    return ok == len(P)


if __name__ == '__main__':
    sys.exit(0 if main() else 1)
