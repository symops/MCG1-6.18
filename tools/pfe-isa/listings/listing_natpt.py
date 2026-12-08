#!/usr/bin/env python3
"""End-to-end run of class:M_NATPT_process_packet, direction IPv6 -> IPv4, on listing_interp.py.

Input: a well-formed UDP or TCP segment over IPv6 with a correct checksum (built here from the
RFCs). Output: whatever the function hands to M_PKT_TX_process_packet. Checked against the RFCs,
not against the firmware: IPv4 header fields and header checksum (RFC 791) and the validity of
the translated UDP/TCP checksum (RFC 768 / RFC 793 with the IPv4 pseudo-header).

Only the two socket look-ups and the three exits are stubbed (SOCKET_find_entry_by_id,
M_PKT_TX_process_packet, M_EXPT_process_packet, free_packet); everything else - both
pseudo-header helpers, the checksum helpers, the header writer - is the listing itself.
Structure offsets used to build the input are the ones the listing reads (see class_behaviour.md).

usage: listing_natpt.py     (prints a summary; exit status 0 always - it reports, it does not assert)
"""
import os
import random
import struct

from listing_interp import Machine

MTD, SOCK, PEER, REC, PKT = 0x0600, 0x0640, 0x06a0, 0x0700, 0x0100      # class: nothing lives below 0x800


def fold(s):
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return s


def wsum(b):
    if len(b) & 1:
        b += b'\0'
    return sum(struct.unpack('>%dH' % (len(b) // 2), b))


def machine():
    cache = 'listing_class.txt'
    return Machine('class', pe_id=0, listing=open(cache).read() if os.path.exists(cache) else None)


def one(m, rnd, proto, exits, real_tx=None, flags16=0):
    plen = rnd.randrange(0, 200)
    payload = bytes(rnd.getrandbits(8) for _ in range(plen))
    sa6, da6 = (bytes(rnd.getrandbits(8) for _ in range(16)) for _ in range(2))
    sport, dport = rnd.randrange(1024, 65536), rnd.randrange(1, 65536)
    if proto == 17:
        l4 = struct.pack('>HHHH', sport, dport, 8 + plen, 0)
        cs_off = 6
    else:
        l4 = struct.pack('>HHIIHHHH', sport, dport, rnd.getrandbits(32), rnd.getrandbits(32), 0x5010, 8192, 0, 0)
        cs_off = 16
    hl = len(l4)
    ph6 = sa6 + da6 + struct.pack('>IHBB', hl + plen, 0, 0, proto)
    cs = (~fold(wsum(ph6) + wsum(l4 + payload))) & 0xffff
    if proto == 17 and cs == 0:
        cs = 0xffff
    l4 = l4[:cs_off] + struct.pack('>H', cs) + l4[cs_off + 2:]
    hop, tc = rnd.randrange(2, 255), rnd.getrandbits(8)
    ip6 = struct.pack('>IHBB', (6 << 28) | (tc << 20), hl + plen, proto, hop) + sa6 + da6
    room = 64
    frame = ip6 + l4 + payload
    m.mem[PKT:PKT + 0x400] = bytes(0x400)
    m.mem[PKT + room:PKT + room + len(frame)] = frame
    ip, l4p = PKT + room, PKT + room + 40

    for a in (MTD, SOCK, PEER, REC):
        m.mem[a:a + 96] = bytes(96)
    m.wr(MTD + 4, 2, plen)                      # the metadata describes the payload behind the L4 header
    m.wr(MTD + 6, 2, room + 40 + hl)
    m.wr(MTD + 8, 4, PKT)
    m.wr(MTD + 44, 2, 0x11)                     # socket id of the IPv6 side
    m.wr(MTD + 48, 4, ip)
    m.wr(MTD + 52, 4, l4p)
    m.wr(SOCK + 18, 1, 1)                       # family: IPv6
    m.wr(SOCK + 20, 4, REC)
    m.wr(SOCK + 24, 2, 2)                       # owner type: translation record
    m.wr(REC + 6, 2, 0x22)                      # id of the IPv4-side socket
    m.wr(REC + 8, 2, 1)                         # 6 -> 4 enabled
    sa4, da4 = rnd.getrandbits(32), rnd.getrandbits(32)
    nsport, ndport, dscp, queue = rnd.randrange(1, 65536), rnd.randrange(1, 65536), rnd.randrange(64), rnd.randrange(8)
    m.wr(PEER + 26, 2, ndport)
    m.wr(PEER + 28, 2, nsport)
    m.wr(PEER + 32, 2, queue)
    m.wr(PEER + 34, 2, dscp)
    m.wr(PEER + 36, 4, da4)
    m.wr(PEER + 40, 4, sa4)
    m.wr(PEER + 54, 2, 1500)                    # route MTU

    out = []
    m.stubs = {
        m.fn['SOCKET_find_entry_by_id']: lambda mm: mm.r.__setitem__(8, {0x11: SOCK, 0x22: PEER}.get(mm.r[9], 0)),
        m.fn['M_PKT_TX_process_packet']: lambda mm: out.append('tx'),
        m.fn['M_EXPT_process_packet']: lambda mm: out.append('exception'),
        m.fn['free_packet']: lambda mm: out.append('free'),
    }
    if real_tx is not None:
        # let the real transmit routine run and watch tx_hdr_add store the action byte
        del m.stubs[m.fn['M_PKT_TX_process_packet']]
        m.wr(MTD + 16, 4, flags16 << 16)            # the flags halfword as the receive path left it
        m.wr(m.sym['class_tx_desc_addr'], 4, 0x07c0)
        m.wr(m.sym['g_qos_enable'], 4, 0)
        m.hw[0xc104000c] = 1                        # EFET copy block: always reports "done"
        a0 = m.target(m.fn['tx_hdr_add'])
        site = [a for a in m.addrs if a0 <= a < a0 + 68 and m.ins[a] == 'sb r11, [r14+4]']
        assert len(site) == 1
        m.hooks = {site[0]: lambda mm: real_tx.append(mm.r[11] & 0xff)}
        m.call('M_NATPT_process_packet', MTD)
        m.hooks = {}
        return None
    m.call('M_NATPT_process_packet', MTD)
    exits[tuple(out)] = exits.get(tuple(out), 0) + 1
    if out != ['tx']:
        return None
    off, ln = m.rd(MTD + 6, 2), m.rd(MTD + 4, 2)
    pkt = bytes(m.mem[PKT + off:PKT + off + ln])
    r = {}
    exp_hdr = struct.pack('>BBHHHBBHII', 0x45, dscp, 20 + hl + plen, 0, 0x4000, hop, proto, 0, sa4, da4)
    r['length and offset'] = (off, ln) == (room + 20, 20 + hl + plen)
    r['IPv4 header fields'] = pkt[:10] == exp_hdr[:10] and pkt[12:20] == exp_hdr[12:20]
    r['IPv4 header checksum'] = fold(wsum(pkt[:20])) == 0xffff
    seg = pkt[20:]
    r['ports rewritten'] = seg[:4] == struct.pack('>HH', nsport, ndport)
    r['payload untouched'] = seg[hl:] == payload
    r['queue'] = m.rd(MTD + 14, 1) == queue
    ph4 = struct.pack('>IIBBH', sa4, da4, 0, proto, len(seg))
    total = fold(wsum(ph4) + wsum(seg))
    r['L4 checksum valid'] = total == 0xffff
    # what the stored checksum would have to be, and by how much (one's complement) it is off
    good = (~fold(wsum(ph4) + wsum(seg[:cs_off] + b'\0\0' + seg[cs_off + 2:]))) & 0xffff
    have = struct.unpack('>H', seg[cs_off:cs_off + 2])[0]
    r['_delta'] = fold(have + ((~good) & 0xffff)) % 0xffff
    # the value the statement-level reading in class_behaviour.md predicts ("as coded")
    x6 = wsum(ph6) + 255 * proto + wsum(l4)                 # pseudo-header with nexthdr << 8, old L4 header
    hnew = wsum(seg[:cs_off] + b'\0\0' + seg[cs_off + 2:hl])
    if proto == 17:
        pred = fold(hnew + wsum(ph4) + fold(x6)) or 0xffff  # udpheader_checksum inverted back, twice
    else:
        pred = (~fold(hnew + wsum(ph4) + ((~fold(x6)) & 0xffff))) & 0xffff
    r['equals as-coded formula'] = have == pred
    return r


def one46(m, rnd, proto, exits, zero_udp=False):
    """IPv4 -> IPv6: the packet arrives on the IPv4-side socket, the peer is the IPv6-side one"""
    plen = rnd.randrange(0, 200)
    payload = bytes(rnd.getrandbits(8) for _ in range(plen))
    sa4, da4 = rnd.getrandbits(32), rnd.getrandbits(32)
    sport, dport = rnd.randrange(1024, 65536), rnd.randrange(1, 65536)
    if proto == 17:
        l4 = struct.pack('>HHHH', sport, dport, 8 + plen, 0)
        cs_off = 6
    else:
        l4 = struct.pack('>HHIIHHHH', sport, dport, rnd.getrandbits(32), rnd.getrandbits(32), 0x5010, 8192, 0, 0)
        cs_off = 16
    hl = len(l4)
    ph4 = struct.pack('>IIBBH', sa4, da4, 0, proto, hl + plen)
    cs = (~fold(wsum(ph4) + wsum(l4 + payload))) & 0xffff
    if proto == 17:
        cs = 0 if zero_udp else (cs or 0xffff)
    l4 = l4[:cs_off] + struct.pack('>H', cs) + l4[cs_off + 2:]
    ttl, tos = rnd.randrange(2, 255), rnd.getrandbits(8)
    ip4 = struct.pack('>BBHHHBBHII', 0x45, tos, 20 + hl + plen, rnd.getrandbits(16), 0x4000, ttl, proto, 0, sa4, da4)
    ip4 = ip4[:10] + struct.pack('>H', (~fold(wsum(ip4))) & 0xffff) + ip4[12:]
    room = 96
    frame = ip4 + l4 + payload
    m.mem[PKT:PKT + 0x400] = bytes(0x400)
    m.mem[PKT + room:PKT + room + len(frame)] = frame
    for a in (MTD, SOCK, PEER, REC):
        m.mem[a:a + 96] = bytes(96)
    m.wr(MTD + 4, 2, plen)
    m.wr(MTD + 6, 2, room + 20 + hl)
    m.wr(MTD + 8, 4, PKT)
    m.wr(MTD + 44, 2, 0x22)
    m.wr(MTD + 48, 4, PKT + room)
    m.wr(MTD + 52, 4, PKT + room + 20)
    m.wr(SOCK + 18, 1, 0)                       # family: not IPv6
    m.wr(SOCK + 20, 4, REC)
    m.wr(SOCK + 24, 2, 2)
    m.wr(REC + 4, 2, 0x11)                      # id of the IPv6-side socket
    m.wr(REC + 8, 2, 2)                         # 4 -> 6 enabled
    sa6, da6 = (bytes(rnd.getrandbits(8) for _ in range(16)) for _ in range(2))
    nsport, ndport, dscp, queue = rnd.randrange(1, 65536), rnd.randrange(1, 65536), rnd.randrange(64), rnd.randrange(8)
    m.wr(PEER + 26, 2, ndport)
    m.wr(PEER + 28, 2, nsport)
    m.wr(PEER + 32, 2, queue)
    m.wr(PEER + 34, 2, dscp)
    m.mem[PEER + 36:PEER + 52] = da6
    m.mem[PEER + 52:PEER + 68] = sa6
    m.wr(PEER + 78, 2, 1500)                    # route MTU of an IPv6 socket
    out = []
    m.stubs = {
        m.fn['SOCKET_find_entry_by_id']: lambda mm: mm.r.__setitem__(8, {0x22: SOCK, 0x11: PEER}.get(mm.r[9], 0)),
        m.fn['M_PKT_TX_process_packet']: lambda mm: out.append('tx'),
        m.fn['M_EXPT_process_packet']: lambda mm: out.append('exception'),
        m.fn['free_packet']: lambda mm: out.append('free'),
    }
    m.call('M_NATPT_process_packet', MTD)
    exits[tuple(out)] = exits.get(tuple(out), 0) + 1
    if out != ['tx']:
        return None
    off, ln = m.rd(MTD + 6, 2), m.rd(MTD + 4, 2)
    pkt = bytes(m.mem[PKT + off:PKT + off + ln])
    r = {}
    r['length and offset'] = (off, ln) == (room - 20, 40 + hl + plen)
    # RFC 8200 header: version 6, traffic class, flow label 0, payload length, next header, hop limit
    exp = struct.pack('>IHBB', (6 << 28) | (dscp << 20), hl + plen, proto, ttl) + sa6 + da6
    r['IPv6 header'] = pkt[:40] == exp
    seg = pkt[40:]
    r['ports rewritten'] = seg[:4] == struct.pack('>HH', nsport, ndport)
    r['payload untouched'] = seg[hl:] == payload
    r['queue'] = m.rd(MTD + 14, 1) == queue
    ph6 = sa6 + da6 + struct.pack('>IHBB', len(seg), 0, 0, proto)
    r['L4 checksum valid'] = fold(wsum(ph6) + wsum(seg)) == 0xffff
    good = (~fold(wsum(ph6) + wsum(seg[:cs_off] + b'\0\0' + seg[cs_off + 2:]))) & 0xffff
    have = struct.unpack('>H', seg[cs_off:cs_off + 2])[0]
    r['_delta'] = fold(have + ((~good) & 0xffff)) % 0xffff
    # as coded
    hnew = wsum(seg[:cs_off] + b'\0\0' + seg[cs_off + 2:hl])
    p6 = wsum(ph6) + 255 * proto
    if proto == 6:
        pred = (~fold(hnew + p6 + ((~fold(wsum(ph4) + wsum(l4))) & 0xffff))) & 0xffff
    elif zero_udp:
        pred = fold(hnew + p6 + fold(wsum(payload))) or 0xffff
    else:
        pred = fold(hnew + p6 + fold(wsum(ph4) + wsum(l4))) or 0xffff
    r['equals as-coded formula'] = have == pred
    return r


def main():
    rnd = random.Random(2026111103)
    m = machine()
    for proto, name in ((17, 'UDP'), (6, 'TCP')):
        exits, tally, deltas = {}, {}, {}
        for _ in range(300):
            r = one(m, rnd, proto, exits)
            if r is None:
                continue
            deltas[r.pop('_delta')] = 1
            for k, v in r.items():
                ok, n = tally.get(k, (0, 0))
                tally[k] = (ok + bool(v), n + 1)
        print('%s over IPv6 -> IPv4, 300 packets; exits: %s' % (name, dict(exits)))
        for k, (ok, n) in tally.items():
            print('   %-22s %3d of %d' % (k, ok, n))
        print('   stored minus correct checksum (one\'s complement): %d distinct values, e.g. %s'
              % (len(deltas), sorted(deltas)[:5]))
    for proto, zero, name in ((17, False, 'UDP'), (17, True, 'UDP with checksum 0'), (6, False, 'TCP')):
        exits, tally, deltas = {}, {}, {}
        for _ in range(300):
            r = one46(m, rnd, proto, exits, zero)
            if r is None:
                continue
            deltas[r.pop('_delta')] = 1
            for k, v in r.items():
                ok, n = tally.get(k, (0, 0))
                tally[k] = (ok + bool(v), n + 1)
        print('%s over IPv4 -> IPv6, 300 packets; exits: %s' % (name, dict(exits)))
        for k, (ok, n) in tally.items():
            print('   %-22s %3d of %d' % (k, ok, n))
        print('   stored minus correct checksum (one\'s complement): %d distinct values, e.g. %s'
              % (len(deltas), sorted(deltas)[:5]))


def tx_action(m, rnd):
    """NAT-PT output through the real M_PKT_TX_process_packet: the action byte of the TX header"""
    for flags, what in ((0, 'as left by the receive path for a packet from a GEM port'),
                        (0x0100, 'with the host-TX "checksum" flag forced on')):
        seen = []
        for _ in range(50):
            one(m, rnd, rnd.choice((6, 17)), {}, real_tx=seen, flags16=flags)
        print('TX header action byte, mtd flags %#06x (%s): %s' % (flags, what, sorted(set('%#04x' % v for v in seen))))


if __name__ == '__main__':
    main()
    tx_action(machine(), random.Random(7))
