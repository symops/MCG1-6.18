#!/usr/bin/env python3
"""Run the host-TX branch of class:M_RX_process_packet with a TSO header on listing_interp.py.

A "driver" here cuts a large TCP send into segments the way host_offload_protocols.md section 3
says a driver would: every segment is submitted with the SAME copy of the original headers
(whole-packet IP length, first IP id, first sequence number, FIN|PSH as in the original) plus a
12-byte TSO header describing the differences, and the firmware is expected to patch them.
The result is compared with segments cut independently by the usual TCP segmentation rules
(per segment: IPv4 id + k, total length / IPv6 payload length, valid IPv4 header checksum,
seq + k*mss, FIN and PSH only on the last one). The TCP checksum is excluded from the comparison:
the firmware does not write it (the request bit goes to the hardware instead).

Stubs: M_EXPT_rx_process_packet (the hand-over of a host frame bound for a GEM port), free_packet.
Hardware: none needed on this path.

usage: listing_tso.py     (exit status 0 = every segment agrees)
"""
import os
import random
import struct
import sys

from listing_interp import Machine

RXH = 0x0200                    # class: nothing of the image lives below 0x800
CSUM, TSO, TSO6, TSO_END = 4, 8, 16, 32


def fold(s):
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return s


def wsum(b):
    if len(b) & 1:
        b += b'\0'
    return sum(struct.unpack('>%dH' % (len(b) // 2), b))


def ip4(tot, ident, sa, da):
    h = struct.pack('>BBHHHBBH4s4s', 0x45, 0, tot, ident, 0x4000, 64, 6, 0, sa, da)
    return h[:10] + struct.pack('>H', (~fold(wsum(h))) & 0xffff) + h[12:]


def ip6(plen, sa, da):
    return struct.pack('>IHBB', 6 << 28, plen, 6, 64) + sa + da


def tcp(sport, dport, seq, ack, flags):
    return struct.pack('>HHIIHHHH', sport, dport, seq, ack, 0x5000 | flags, 8192, 0xbeef, 0)


def main():
    rnd = random.Random(2026111104)
    cache = 'listing_class.txt'
    m = Machine('class', pe_id=0, listing=open(cache).read() if os.path.exists(cache) else None)
    mtd = m.sym['mtd']
    res = {}

    def check(name, ok, what=''):
        n, bad = res.get(name, (0, 0))
        if not ok and not bad:
            print('  first disagreement in %s: %s' % (name, what))
        res[name] = (n + 1, bad + (not ok))

    for _ in range(120):
        v6 = rnd.getrandbits(1)
        vlan = rnd.getrandbits(1)                       # an 802.1Q tag moves both offsets by 4
        mss = rnd.randrange(8, 61)
        total = rnd.randrange(mss + 1, 4 * mss + 1)
        data = bytes(rnd.getrandbits(8) for _ in range(total))
        eth = bytes(rnd.getrandbits(8) for _ in range(12)) + (b'\x81\x00\x00\x05' if vlan else b'') \
            + (b'\x86\xdd' if v6 else b'\x08\x00')
        alen = 16 if v6 else 4
        sa, da = (bytes(rnd.getrandbits(8) for _ in range(alen)) for _ in range(2))
        sport, dport, seq0, ack = rnd.getrandbits(16), rnd.getrandbits(16), rnd.getrandbits(32), rnd.getrandbits(32)
        id0 = rnd.getrandbits(16)
        flags = 0x10 | rnd.choice((0, 0x08, 0x01, 0x09))        # ACK, with or without PSH / FIN
        phy, queue, want_csum = rnd.randrange(3), rnd.randrange(8), rnd.getrandbits(1)
        iph = 40 if v6 else 20
        ip_off, tcp_off = len(eth), len(eth) + iph
        # the one header copy the driver sends with every segment
        tmpl = eth + (ip6(20 + total, sa, da) if v6 else ip4(40 + total, id0, sa, da)) + tcp(sport, dport, seq0, ack, flags)
        nseg = (total + mss - 1) // mss
        for k in range(nseg):
            chunk = data[k * mss:(k + 1) * mss]
            last = k == nseg - 1
            # ---- independent reference segment
            ref = eth + (ip6(20 + len(chunk), sa, da) if v6 else ip4(40 + len(chunk), (id0 + k) & 0xffff, sa, da)) \
                + tcp(sport, dport, (seq0 + k * mss) & 0xffffffff, ack, flags if last else flags & ~0x09) + chunk
            # ---- what the driver submits
            frame = tmpl + chunk
            ctrl = (TSO6 if v6 else TSO) | (TSO_END if last else 0) | (CSUM if want_csum else 0)
            tso = struct.pack('<HHHHI', ip_off, (id0 + k) & 0xffff, (20 if v6 else 40) + len(chunk), tcp_off,
                              (seq0 + k * mss) & 0xffffffff)
            m.mem[RXH - 0x100:RXH + 0x300] = bytes(0x400)
            m.wr(RXH + 4, 2, len(frame) + 18)                   # length as the class RX header reports it
            m.wr(RXH + 6, 2, 3)                                 # RX status 3: from the host interface
            m.mem[RXH + 16:RXH + 22] = bytes((phy, queue)) + struct.pack('<I', ctrl)
            m.mem[RXH + 22:RXH + 34] = tso
            m.mem[RXH + 34:RXH + 34 + len(frame)] = frame
            m.wr(m.sym['pbuf_i'], 4, 0)
            m.wr(m.sym['class_rx_hdr_addr'], 4, RXH)
            out = []
            m.stubs = {m.fn['M_EXPT_rx_process_packet']: lambda mm: out.append(('expt_rx', mm.r[8])),
                       m.fn['free_packet']: lambda mm: out.append(('free', mm.r[8]))}
            m.call('M_RX_process_packet')
            check('handed on once, with the global mtd', out == [('expt_rx', mtd)], str(out))
            dp, off, ln = m.rd32(mtd + 8), m.rd(mtd + 6, 2), m.rd(mtd + 4, 2)
            got = bytes(m.mem[dp + off:dp + off + ln])
            check('frame position and length', (dp + off, ln) == (RXH + 34, len(frame)), '%x %d' % (dp + off, ln))
            cs = tcp_off + 16
            check('segment equals reference (TCP checksum aside)', got[:cs] + got[cs + 2:] == ref[:cs] + ref[cs + 2:],
                  '%s seg %d/%d\n     got %s\n     ref %s' % ('v6' if v6 else 'v4', k, nseg, got[:tcp_off + 20].hex(), ref[:tcp_off + 20].hex()))
            check('TCP checksum field left as submitted', got[cs:cs + 2] == tmpl[cs:cs + 2])
            if not v6:
                check('IPv4 header checksum valid', fold(wsum(got[ip_off:ip_off + 20])) == 0xffff)
            check('port and queue', (m.rd(mtd + 13, 1), m.rd(mtd + 14, 1)) == (phy, queue))
            check('checksum-request flag follows control bit 2', bool(m.rd(mtd + 16, 2) & 0x0100) == bool(want_csum))
    bad = 0
    for name, (n, b) in res.items():
        print('  %-48s %4d segments  %s' % (name, n, 'agree' if not b else '%d DISAGREE' % b))
        bad += b
    print('total disagreeing:', bad)
    return bad


if __name__ == '__main__':
    sys.exit(main() != 0)
