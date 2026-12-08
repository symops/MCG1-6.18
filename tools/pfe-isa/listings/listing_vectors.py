#!/usr/bin/env python3
"""Run self-contained functions of the util and class listings on listing_interp.py and compare the
results with references that do not come from the firmware: integer multiplication, the Internet
checksum (RFC 1071), byte swap, C library memset/memcpy semantics.

usage: listing_vectors.py     (exit status 0 = every vector agrees)
"""
import os
import random
import sys

from listing_interp import Machine

M32 = 0xffffffff
# scratch areas per image, away from initialised data: class has nothing below 0x800; util's
# 0x0260-0x120f is .dmem_bss, which the functions tested here do not touch
SCRATCH = {'class': (0x0100, 0x0480), 'util': (0x0400, 0x0780)}


def machine(fw, pe):
    cache = 'listing_%s.txt' % fw
    m = Machine(fw, pe_id=pe, listing=open(cache).read() if os.path.exists(cache) else None)
    if not os.path.exists(cache):
        open(cache, 'w').write(m._listing_text)
    return m


def fold(s):
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return s


def words(b):
    s = sum(int.from_bytes(b[i:i + 2], 'big') for i in range(0, len(b) & ~1, 2))
    if len(b) & 1:
        s += b[-1] << 8
    return s


def run(fw, pe, rnd):
    m = machine(fw, pe)
    BUF, BUF2 = SCRATCH[fw]
    res = {}

    def check(name, ok):
        n, bad = res.get(name, (0, 0))
        res[name] = (n + 1, bad + (not ok))

    def put(addr, data):
        m.mem[addr:addr + len(data)] = data

    for _ in range(200):
        a, b = rnd.getrandbits(32), rnd.getrandbits(rnd.choice((1, 8, 16, 32)))
        if '__mulsi3' in m.fn:
            check('__mulsi3', m.call('__mulsi3', a, b) == (a * b) & M32)
        if '__swab32' in m.fn:
            check('__swab32', m.call('__swab32', a) == int.from_bytes(a.to_bytes(4, 'big'), 'little'))
        n = rnd.randrange(0, 80)
        data = bytes(rnd.getrandbits(8) for _ in range(n))
        seed = rnd.getrandbits(16)
        put(BUF, data + b'\xee' * 4)
        if 'checksum_partial' in m.fn:
            check('checksum_partial', m.call('checksum_partial', BUF, n, seed) == (~fold(words(data) + seed)) & 0xffff)
            check('checksum_partial_nofold', m.call('checksum_partial_nofold', BUF, n, seed) == words(data) + seed)
        ihl = rnd.randrange(5, 16)
        hdr = bytes(rnd.getrandbits(8) for _ in range(4 * ihl))
        put(BUF, hdr)
        if 'ip_fast_checksum' in m.fn:
            check('ip_fast_checksum', m.call('ip_fast_checksum', BUF, ihl) == (~fold(words(hdr))) & 0xffff)
        if 'udpheader_checksum' in m.fn:
            check('udpheader_checksum', m.call('udpheader_checksum', BUF, seed) == (~fold(words(hdr[:8]) + seed)) & 0xffff)
        if 'pseudoheader_checksum' in m.fn:
            sa, da, ln, proto = rnd.getrandbits(32), rnd.getrandbits(32), rnd.getrandbits(16), rnd.getrandbits(8)
            ph = sa.to_bytes(4, 'big') + da.to_bytes(4, 'big') + bytes((0, proto)) + ln.to_bytes(2, 'big')
            check('pseudoheader_checksum', fold(m.call('pseudoheader_checksum', sa, da, ln, proto)) == fold(words(ph)))
        # memset / memcpy on DMEM, every alignment, with guard bytes around the destination
        off, soff, c = rnd.randrange(4), rnd.randrange(4), rnd.getrandbits(8)
        if 'memset' in m.fn:
            put(BUF2, b'\x55' * 128)
            m.call('memset', BUF2 + 8 + off, c, n)
            exp = b'\x55' * (8 + off) + bytes([c]) * n + b'\x55' * (120 - off - n)
            check('memset', bytes(m.mem[BUF2:BUF2 + 128]) == exp)
        for f in ('memcpy', 'memcpy_unaligned'):
            if f in m.fn:
                put(BUF + soff, data)
                put(BUF2, b'\x55' * 128)
                m.call(f, BUF2 + 8 + off, BUF + soff, n)
                exp = b'\x55' * (8 + off) + data + b'\x55' * (120 - off - n)
                check(f, bytes(m.mem[BUF2:BUF2 + 128]) == exp)
        if 'memcpy_aligned' in m.fn:
            k = n & ~3
            put(BUF, data[:k])
            put(BUF2, b'\x55' * 128)
            m.call('memcpy_aligned', BUF2 + 8, BUF, k)
            check('memcpy_aligned', bytes(m.mem[BUF2:BUF2 + 128]) == b'\x55' * 8 + data[:k] + b'\x55' * (120 - k))
    bad = 0
    for name, (n, b) in sorted(res.items()):
        print('  %-5s %-26s %4d vectors  %s' % (fw, name, n, 'agree' if not b else '%d DISAGREE' % b))
        bad += b
    return bad


if __name__ == '__main__':
    rnd = random.Random(20261111)
    bad = run('util', 10, rnd) + run('class', 0, rnd)
    print('total disagreeing vectors:', bad)
    sys.exit(bad != 0)
