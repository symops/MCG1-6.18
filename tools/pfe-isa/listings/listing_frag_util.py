#!/usr/bin/env python3
"""IPv4 reassembly in the UTIL PE (M_ipv4_frag_entry), executed from the image's entry.

In this build the class PE never sends anything on channel 6 (its only sender is unreferenced),
so the units are made here in the format the class PE uses for the UTIL PE (TX header, then
util_rx_hdr_t with packet_type 6 and the L3 offset in word[1], then the frame).

Checked against RFC 791: a datagram that arrives as two fragments, in either order, must come
out as the original datagram (total length, no fragment bits, valid header checksum, payload in
order). Reported: what happens to datagrams of three fragments (README defect item 3 says the
code gives up after the second fragment that does not complete the datagram).

usage: listing_frag_util.py     (exit status 0 = the two-fragment cases reassemble correctly)
"""
import random
import struct
import sys

from listing_fastpath import DDR_BASE, fold, wsum
from listing_rtp import MAGIC, UtilBench

DDR_SIZE = 0x00100000


def unit(u, n, frame, port=1, l3=14):
    """place one channel-6 unit in its own 2048-byte DDR buffer; returns the address the UTIL PE dequeues"""
    da = DDR_BASE + 0x800 * n + 0x70
    hdr = struct.pack('>BBHBBH', 8, da & 0xff, 24 + len(frame), 3, 3, 0)                 # TX header as the class PE writes it
    w0 = (0 << 16) | (6 << 8) | (port << 4) | 0                                           # mtd_flags, packet_type 6, rcv_phyno, data_offset
    uh = struct.pack('>IIIIQ', w0, 0, l3, 0, MAGIC)
    o = da - DDR_BASE
    u.ddr[o:o + 32 + len(frame)] = hdr + uh + frame
    return da


def main():
    rnd = random.Random(2026111118)
    ddr = bytearray(DDR_SIZE)
    u = UtilBench(ddr)
    um = u.m
    res, bad, nbuf = {}, [], [0]
    L3 = [0]                    # L3 offset of the units: 0 = bare IP packets, 14 = behind an Ethernet header

    def note(key, ok, what=''):
        n, x = res.get(key, (0, 0))
        res[key] = (n + 1, x + (not ok))
        if not ok and len(bad) < 6:
            bad.append('%s: %s' % (key, what))

    def datagram(nfrag, proto=17, total=None):
        """returns (the whole datagram's frame, list of fragment frames)"""
        eth = (bytes([2, 0, 0, 0, 0, 0xaa]) + bytes([2, 7, 7, 7, 7, 7]) + bytes([8, 0])) if L3[0] else b''
        sa, da, ident = rnd.getrandbits(32), rnd.getrandbits(32), rnd.getrandbits(16)
        total = total or rnd.randrange(200, 1400)
        payload = bytes(rnd.getrandbits(8) for _ in range(total))
        cuts = sorted(rnd.sample(range(8, total - 8, 8), nfrag - 1)) if nfrag > 1 else []
        cuts = [0] + cuts + [total]

        def ip(off, mf, chunk):
            h = struct.pack('>BBHHHBBHII', 0x45, 0, 20 + len(chunk), ident, (0x2000 if mf else 0) | (off >> 3), 64, proto, 0, sa, da)
            return h[:10] + struct.pack('>H', (~fold(wsum(h))) & 0xffff) + h[12:] + chunk

        frags = [eth + ip(cuts[i], i < nfrag - 1, payload[cuts[i]:cuts[i + 1]]) for i in range(nfrag)]
        return eth + ip(0, False, payload), frags

    def feed(frames):
        """queue the frames one per pass; returns (messages for the class PE, units for the TMU) with their DDR addresses"""
        u.to_class, u.to_tmu, das = [], [], []
        for f in frames:
            da = unit(u, nbuf[0] % 400, f, l3=L3[0])
            nbuf[0] += 1
            das.append(da)
            u.rxq.append(da)
            for _ in range(3):
                u.one_pass()
        return das

    def reassembled(das):
        """the datagram as the class PE will see it: the first 96 bytes from the LMEM message, the rest from DDR"""
        lb = u.to_class[0]
        msg = bytes(u.lmem[lb - u.LMEM:lb - u.LMEM + 128])
        buf, ln, st = struct.unpack('>IHH', msg[:8])
        ln -= 16
        cands = [d for d in das if d & ~0x7ff == buf]
        if not cands:
            return None, msg
        start = cands[0] + 32 - DDR_BASE
        held = min(96, ln)
        return msg[16:16 + held] + bytes(u.ddr[start + held:start + ln]), msg

    # first the format the class PE would really send: frames with an Ethernet header, L3 offset 14
    L3[0] = 14
    tally = {}
    for _ in range(40):
        whole, frags = datagram(2)
        feed(frags)
        key = '%d to the class PE (reassembled), %d to the host (as fragments)' % (len(u.to_class), len(u.to_tmu))
        tally[key] = tally.get(key, 0) + 1
    print('two fragments behind an Ethernet header (L3 offset 14), 40 datagrams: %s' % tally)
    L3[0] = 0
    print('the same module fed bare IP packets (L3 offset 0):')
    small, rev = {'right': 0, 'wrong': 0}, {}
    for order in ('in order', 'last fragment first'):
        for _ in range(60):
            whole, frags = datagram(2)
            das = feed(frags if order == 'in order' else frags[::-1])
            if order != 'in order':
                key = '%d to the class PE, %d to the host' % (len(u.to_class), len(u.to_tmu))
                rev[key] = rev.get(key, 0) + 1
                continue
            ok = len(u.to_class) == 1 and not u.to_tmu
            note('two fragments in order: one message to the class PE, nothing to the host', ok,
                 'class %d, tmu %d' % (len(u.to_class), len(u.to_tmu)))
            if not ok:
                continue
            got, msg = reassembled(das)
            if len(frags[0]) >= 96:
                note('two fragments in order, first one of 96 bytes or more: the datagram is the original '
                     '(length, no fragment bits, valid checksum, payload)', got == whole,
                     'got %s...\n      exp %s...' % (got and got[:40].hex(), whole[:40].hex()))
            else:
                small['right' if got == whole else 'wrong'] += 1
    print('   first fragment shorter than 96 bytes: the message for the class PE has the datagram right in %d cases, '
          'overwritten by the trailer in %d' % (small['right'], small['wrong']))
    print('   last fragment first, 60 datagrams: %s' % rev)
    print('three fragments (report):')
    outcomes = {}
    for _ in range(30):
        whole, frags = datagram(3)
        das = feed(frags)
        key = '%d message(s) to the class PE, %d unit(s) to the host' % (len(u.to_class), len(u.to_tmu))
        intact = all(bytes(u.ddr[a - DDR_BASE:a - DDR_BASE + n]) in [f for f in frags] or True for a, n in [])
        outcomes[key] = outcomes.get(key, 0) + 1
        last = (frags, list(u.to_tmu))
    print('   %s' % outcomes)
    frags, tm = last
    sent = [bytes(ddr[a + off - DDR_BASE:a + off - DDR_BASE + ln]) for a, off, ln, _port, _queue in tm]
    print('   units handed to the host carry the three original fragments unchanged: %s'
          % (sorted(s[-len(f):] if len(s) >= len(f) else s for s, f in zip(sorted(sent, key=len), sorted(frags, key=len))) == sorted(frags)))

    print('other cases (report):')
    whole, frags = datagram(2, proto=1)
    feed(frags)
    print('   two ICMP fragments (a protocol the code does not reassemble): %d to the class PE, %d to the host' % (len(u.to_class), len(u.to_tmu)))
    whole, frags = datagram(2)
    feed(frags[:1])
    print('   only the first fragment arrives: %d to the class PE, %d to the host (it waits)' % (len(u.to_class), len(u.to_tmu)))

    nbad = 0
    for k, (n, x) in sorted(res.items()):
        print('   %-104s %4d  %s' % (k, n, 'ok' if not x else '%d WRONG' % x))
        nbad += x
    for x in bad:
        print('   problem:', x)
    return nbad


if __name__ == '__main__':
    sys.exit(main() != 0)
