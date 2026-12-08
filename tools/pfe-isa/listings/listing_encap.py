#!/usr/bin/env python3
"""Run the class image's VLAN and PPPoE encapsulation helpers on listing_interp.py and compare the
bytes they write with headers built here from the standards (IEEE 802.1Q tag, RFC 2516 PPPoE
session header + PPP protocol number), not from the firmware.

Calling conventions as read from the listing (r8, r9, r10, r11):
    M_vlan_encapsulate(mtd, entry, ethertype, update_stats)
    M_pppoe_encapsulate(mtd, entry, ethertype, update_stats)
    M_pppoe_update_length(mtd)
mtd: +4 u16 length, +6 u16 offset, +8 data pointer, +16 a word whose bits 9-11 are the priority.
VLAN entry: +12 u16 VLAN id, +20 packets, +32/+36 bytes (64-bit, no carry).
PPPoE entry: +22 u16 session id, +68 packets.

usage: listing_encap.py     (exit status 0 = every vector agrees)
"""
import os
import random
import struct
import sys

from listing_interp import Machine

MTD, ENT, PKT = 0x0400, 0x0500, 0x0100      # below .dmem_pestatus (0x800): nothing of the image lives there
FEAT_PPPOE, FEAT_VLAN = 0x08, 0x40      # gFpStatFeatureBitMask bits tested by the two functions


def fold16(s):
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return s


def machine():
    cache = 'listing_class.txt'
    return Machine('class', pe_id=0, listing=open(cache).read() if os.path.exists(cache) else None)


def main():
    rnd = random.Random(2026111102)
    m = machine()
    res = {}
    nonrfc = [0]

    def check(name, ok, what=''):
        n, bad = res.get(name, (0, 0))
        if not ok and not bad:
            print('  first disagreement in %s: %s' % (name, what))
        res[name] = (n + 1, bad + (not ok))

    def setup(length, offset, prio_word):
        m.mem[MTD:MTD + 32] = bytes(32)
        m.wr(MTD + 4, 2, length)
        m.wr(MTD + 6, 2, offset)
        m.wr(MTD + 8, 4, PKT)
        m.wr(MTD + 16, 4, prio_word)
        m.mem[ENT:ENT + 96] = bytes(96)
        fill = bytes(rnd.getrandbits(8) for _ in range(256))
        m.mem[PKT:PKT + 256] = fill
        return fill

    for _ in range(300):
        length, offset = rnd.randrange(20, 1500), rnd.randrange(16, 120)
        etype = rnd.choice((0x0800, 0x86dd, 0x8864, 0x8100, rnd.getrandbits(16)))
        stats_on, feat = rnd.getrandbits(1), rnd.choice((0, FEAT_PPPOE, FEAT_VLAN, 0xffffffff))
        m.wr(m.sym['gFpStatFeatureBitMask'], 4, feat)

        # ---- 802.1Q: TCI = PCP(3) | DEI(1) | VID(12), then the encapsulated EtherType
        pcp, vid = rnd.randrange(8), rnd.randrange(1, 4095)
        fill = setup(length, offset, (pcp << 9) | (rnd.getrandbits(9)) | (rnd.getrandbits(20) << 12))
        m.wr(ENT + 12, 2, vid)
        m.wr(ENT + 20, 4, 5)
        m.wr(ENT + 36, 4, 1000)
        m.call('M_vlan_encapsulate', MTD, ENT, etype, stats_on)
        exp = bytearray(fill)
        exp[offset - 4:offset] = struct.pack('>HH', (pcp << 13) | vid, etype)
        check('M_vlan_encapsulate bytes', bytes(m.mem[PKT:PKT + 256]) == bytes(exp),
              'pcp %d vid %d: %s' % (pcp, vid, bytes(m.mem[PKT + offset - 4:PKT + offset]).hex()))
        check('M_vlan_encapsulate mtd', (m.rd(MTD + 4, 2), m.rd(MTD + 6, 2)) == (length + 4, offset - 4))
        counted = bool(stats_on and feat & FEAT_VLAN)
        check('M_vlan_encapsulate stats', (m.rd32(ENT + 20), m.rd32(ENT + 36), m.rd32(ENT + 32)) ==
              ((6, 1000 + length + 4, 0) if counted else (5, 1000, 0)))

        # ---- RFC 2516 session stage: ver 1, type 1, code 0, session id, length, then PPP protocol
        sid = rnd.getrandbits(16)
        fill = setup(length, offset, 0)
        m.wr(ENT + 22, 2, sid)
        m.wr(ENT + 68, 4, 9)
        m.call('M_pppoe_encapsulate', MTD, ENT, etype, stats_on)
        ppp = 0x0057 if etype == 0x86dd else 0x0021      # IPv6 / IPv4 (RFC 5072 / RFC 1332)
        exp = bytearray(fill)
        exp[offset - 8:offset] = struct.pack('>BBHHH', 0x11, 0x00, sid, length + 2, ppp)
        check('M_pppoe_encapsulate bytes', bytes(m.mem[PKT:PKT + 256]) == bytes(exp),
              'sid %04x len %d: %s' % (sid, length, bytes(m.mem[PKT + offset - 8:PKT + offset]).hex()))
        check('M_pppoe_encapsulate mtd', (m.rd(MTD + 4, 2), m.rd(MTD + 6, 2)) == (length + 8, offset - 8))
        check('M_pppoe_encapsulate stats', m.rd32(ENT + 68) == (10 if stats_on and feat & FEAT_PPPOE else 9))

        # ---- length fix-up of a complete frame: Ethernet(14) + PPPoE(6) + payload
        flen = rnd.randrange(22, 200)
        fill = setup(flen, offset, 0)
        m.call('M_pppoe_update_length', MTD)
        exp = bytearray(fill)
        exp[offset + 18:offset + 20] = struct.pack('>H', flen - 14 - 6)
        check('M_pppoe_update_length', bytes(m.mem[PKT:PKT + 256]) == bytes(exp))

        # ---- 802.1Q tag inserted into a complete Ethernet frame (bridge path)
        pcp, vid = rnd.randrange(8), rnd.randrange(1, 4095)
        fill = setup(length, offset, (pcp << 9) | rnd.getrandbits(9) | (rnd.getrandbits(20) << 12))
        m.wr(ENT + 12, 2, vid)
        m.wr(ENT + 20, 4, 5)
        m.wr(ENT + 36, 4, 0xfffffff0)
        m.call('M_vlan_br_encapsulate', MTD, ENT)
        exp = bytearray(fill)
        exp[offset - 4:offset + 12] = fill[offset:offset + 12] + struct.pack('>HH', 0x8100, (pcp << 13) | vid)
        check('M_vlan_br_encapsulate bytes', bytes(m.mem[PKT:PKT + 256]) == bytes(exp))
        check('M_vlan_br_encapsulate mtd', (m.rd(MTD + 4, 2), m.rd(MTD + 6, 2)) == (length + 4, offset - 4))
        check('M_vlan_br_encapsulate stats', (m.rd32(ENT + 20), m.rd32(ENT + 36), m.rd32(ENT + 32)) ==
              ((6, (0xfffffff0 + length + 4) & 0xffffffff, 0) if feat & FEAT_VLAN else (5, 0xfffffff0, 0)))

        # ---- a pair of MAC addresses (12 bytes): compare and copy
        a = bytes(rnd.getrandbits(8) for _ in range(12))
        b = a if rnd.getrandbits(1) else bytes(x ^ (1 << rnd.randrange(8) if i == rnd.randrange(12) else 0)
                                               for i, x in enumerate(a))
        m.mem[PKT:PKT + 12] = a
        m.mem[PKT + 32:PKT + 44] = b
        check('TESTEQ_MACADDR2', m.call('TESTEQ_MACADDR2', PKT, PKT + 32) == int(a == b))
        m.mem[PKT + 60:PKT + 76] = b'\x55' * 16
        m.call('COPY_MACADDR2', PKT + 62, PKT + 32)
        check('COPY_MACADDR2', bytes(m.mem[PKT + 60:PKT + 76]) == b'\x55\x55' + b + b'\x55\x55')

        # ---- IPv6 pseudo-header (RFC 8200 8.1): addresses, 32-bit upper-layer length, 3 zero bytes, next header
        sa, da = (bytes(rnd.getrandbits(8) for _ in range(16)) for _ in range(2))
        ulen, nh = rnd.getrandbits(16), rnd.choice((6, 17, 58, rnd.getrandbits(8)))
        m.mem[PKT:PKT + 16] = sa
        m.mem[PKT + 16:PKT + 32] = da
        got = m.call('ipv6_pseudoheader_checksum', PKT, PKT + 16, ulen, nh)
        ph = sa + da + struct.pack('>IHBB', ulen, 0, 0, nh)
        rfc = sum(struct.unpack('>20H', ph))
        check('ipv6_pseudoheader_checksum == RFC + 255*nexthdr', got == rfc + 255 * nh)
        nonrfc[0] += fold16(got) != fold16(rfc)

    print('  ipv6_pseudoheader_checksum: %d of 300 results differ from the RFC 8200 sum after folding' % nonrfc[0])
    bad = 0
    for name, (n, b) in sorted(res.items()):
        print('  class %-28s %4d vectors  %s' % (name, n, 'agree' if not b else '%d DISAGREE' % b))
        bad += b
    print('total disagreeing vectors:', bad)
    return bad


if __name__ == '__main__':
    sys.exit(main() != 0)
