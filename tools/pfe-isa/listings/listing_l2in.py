#!/usr/bin/env python3
"""Ingress de-encapsulation on the class PE's fast path, executed from the image's entry, no stubs:
M_VLAN_process_packet and M_PPPOE_process_packet in front of the IPv4 router, and the PPPoE relay.

Host model: `vlan_cache[16]` and `pppoe_cache[8]` chain heads (DMEM; a link points at the `list`
member, 8 bytes into the record), `_tVlanEntry` / `_tPPPoE_Info` records in DDR (layouts from the
DWARF), an interface index per physical port, and an IPv4 connection entry for the inner flow.

Checked against what a router with VLAN / PPPoE (RFC 2516) interfaces must do: a frame arriving
tagged, or inside a PPPoE session, or both, on a configured interface is routed like the bare
packet (route's Ethernet header, TTL - 1, valid checksum, payload intact); a frame for an unknown
VLAN, an unknown session, or a known session from another access concentrator goes to the host
unchanged.

usage: listing_l2in.py     (exit status 0 = everything as expected; the relay block is a report)
"""
import random
import struct
import sys

from listing_fastpath import DDR_BASE, PARSE_IPV4_HASHED, TABLE, Bench, fold, wsum

REC = DDR_BASE + 0xd0000
TAG, PPPOE = 0x2, 0x4               # parse-word bits


def main():
    rnd = random.Random(2026111116)
    b = Bench()
    m = b.m
    m.wr(m.sym['gFppGlobals'] + 84, 1, 1)
    mask = m.rd32(m.sym['class_route_table_hash_mask'])
    pp, vc, pc = m.sym['phy_port'], m.sym['vlan_cache'], m.sym['pppoe_cache']
    macs = [bytes([2, 0, 0, 0, 0, 0x10 + i]) for i in range(3)]
    for i in range(3):
        m.mem[pp + 16 * i + 8:pp + 16 * i + 14] = macs[i]
        m.wr(pp + 16 * i + 14, 1, i)
        m.wr(pp + 16 * i + 5, 1, i + 1)                       # interface index of the port
    res, bad = {}, []

    def note(key, ok, what=''):
        n, x = res.get(key, (0, 0))
        res[key] = (n + 1, x + (not ok))
        if not ok and len(bad) < 8:
            bad.append('%s: %s' % (key, what))

    def put(slot, rec):
        a = REC + 0x80 * slot
        b.ddr[a - DDR_BASE:a - DDR_BASE + 0x80] = rec + bytes(0x80 - len(rec))
        return a

    def vlan_if(slot, parent, index, vid):
        rec = bytearray(40)
        struct.pack_into('>IBB', rec, 0, parent, 2, index)
        struct.pack_into('>H', rec, 12, vid)
        a = put(slot, rec)
        m.wr(vc + 4 * ((vid ^ (vid >> 8)) & 15), 4, a + 8)
        return a

    def pppoe_if(slot, parent, index, sid, ac_mac, relay=0, l2=b'', relay_port=0):
        rec = bytearray(72)
        struct.pack_into('>IBB', rec, 0, parent, 4, index)
        struct.pack_into('>I6sH', rec, 12, relay, ac_mac, sid)
        rec[24:24 + len(l2)] = l2
        struct.pack_into('>HB', rec, 48, len(l2), relay_port)
        a = put(slot, rec)
        m.wr(pc + 4 * (((sid >> 8) ^ (sid & 0xff) ^ ac_mac[5]) & 7), 4, a + 8)
        return a

    def reset():
        m.mem[vc:vc + 64] = bytes(64)
        m.mem[pc:pc + 32] = bytes(32)
        b.ddr[TABLE - DDR_BASE:TABLE - DDR_BASE + ((mask + 1) << 7)] = bytes((mask + 1) << 7)

    def flow(outp):
        """an IPv4 UDP packet, its forwarded form, and its connection entry"""
        sa, da, sp, dp, hsh = rnd.getrandbits(32), rnd.getrandbits(32), rnd.randrange(1024, 65536), rnd.randrange(1, 65536), rnd.getrandbits(20)
        ttl = rnd.randrange(2, 255)
        payload = bytes(rnd.getrandbits(8) for _ in range(rnd.choice((30, 100, 700, 1300))))
        l4 = struct.pack('>HHHH', sp, dp, 8 + len(payload), 0)
        ip = struct.pack('>BBHHHBBHII', 0x45, 0, 28 + len(payload), rnd.getrandbits(16), 0x4000, ttl, 17, 0, sa, da)
        ip = ip[:10] + struct.pack('>H', (~fold(wsum(ip))) & 0xffff) + ip[12:]
        nip = ip[:8] + bytes([ttl - 1]) + ip[9:10] + b'\0\0' + ip[12:]
        nip = nip[:10] + struct.pack('>H', (~fold(wsum(nip))) & 0xffff) + nip[12:]
        gw = bytes(rnd.getrandbits(8) & (0xfe if i == 0 else 0xff) for i in range(6))
        e = bytearray(128)
        struct.pack_into('>IIHHBBH', e, 0, 0, 1, sp, dp, 17, 0, hsh & 0xffff)
        struct.pack_into('>II', e, 16, sa, da)
        struct.pack_into('>IIHH', e, 32, da, sa, dp, sp)
        struct.pack_into('>I6sH', e, 48, pp + 16 * outp, gw, 1500)
        struct.pack_into('>HH', e, 72, 0x0100, 0)
        bucket = TABLE - DDR_BASE + ((hsh & mask) << 7)
        b.ddr[bucket:bucket + 128] = e
        return ip + l4 + payload, gw + macs[outp] + b'\x08\x00' + nip + l4 + payload, hsh

    host_mac = bytes([2, 0, 0, 0, 0, 0xaa])
    for case in range(240):
        reset()
        kind = ('VLAN', 'PPPoE', 'PPPoE over VLAN')[case % 3]
        inp, outp = rnd.sample(range(3), 2)
        vid, sid = rnd.randrange(1, 4095), rnd.randrange(1, 65536)
        ac = bytes(rnd.getrandbits(8) & (0xfe if i == 0 else 0xff) for i in range(6))
        pkt, want, hsh = flow(outp)
        port = pp + 16 * inp
        ppp = struct.pack('>BBHHH', 0x11, 0, sid, len(pkt) + 2, 0x0021)
        if kind == 'VLAN':
            vlan_if(0, port, 40, vid)
            frame = host_mac + ac + struct.pack('>HHH', 0x8100, (rnd.randrange(8) << 13) | vid, 0x0800) + pkt
            parse = PARSE_IPV4_HASHED | TAG
        elif kind == 'PPPoE':
            pppoe_if(0, port, 41, sid, ac)
            frame = host_mac + ac + b'\x88\x64' + ppp + pkt
            parse = PARSE_IPV4_HASHED | PPPOE
        else:
            v = vlan_if(0, port, 40, vid)
            pppoe_if(1, v, 41, sid, ac)
            frame = host_mac + ac + struct.pack('>HHH', 0x8100, vid, 0x8864) + ppp + pkt
            parse = PARSE_IPV4_HASHED | TAG | PPPOE
        out, seen = b.rx(frame, inp, parse, hsh)
        ok = out is not None and out[0] == outp
        note('%s in: routed to the flow\'s port' % kind, ok, 'out %s; %s' % (out and out[0], sorted(x for x in seen if x.startswith('M_'))))
        if ok:
            note('%s in: frame = the bare packet forwarded (route\'s Ethernet header, TTL - 1, payload)' % kind, out[2] == want,
                 '\n      got %s\n      exp %s' % (out[2][:40].hex(), want[:40].hex()))

    # ---- must go to the host unchanged
    print('frames that must be left to the host:')

    def to_host(name, frame, parse, inp=0):
        out, seen = b.rx(frame, inp, parse, 0x777)
        ok = out is not None and out[0] == 3 and out[2][6:6 + len(frame)] == frame
        print('   %-62s -> %s' % (name, 'to the host unchanged' if ok else 'NOT as expected (%s)' % (out and out[0])))
        note('left to the host unchanged', ok, name)

    reset()
    pkt, want, hsh = flow(1)
    ac = bytes([2, 0x55, 0x55, 0x55, 0x55, 0x55])
    vlan_if(0, pp, 40, 100)
    pppoe_if(1, pp, 41, 0x1234, ac)
    ppp = struct.pack('>BBHHH', 0x11, 0, 0x1234, len(pkt) + 2, 0x0021)
    to_host('tag for a VLAN that has no interface', host_mac + ac + struct.pack('>HHH', 0x8100, 101, 0x0800) + pkt, PARSE_IPV4_HASHED | TAG)
    to_host('known VLAN id, but arriving on another port', host_mac + ac + struct.pack('>HHH', 0x8100, 100, 0x0800) + pkt, PARSE_IPV4_HASHED | TAG, inp=2)
    to_host('PPPoE session id without an interface', host_mac + ac + b'\x88\x64' + struct.pack('>BBHHH', 0x11, 0, 0x1235, len(pkt) + 2, 0x0021) + pkt, PARSE_IPV4_HASHED | PPPOE)
    to_host('known session id from another access concentrator MAC', host_mac + bytes([2, 0x55, 0x55, 0x55, 0x55, 0x54]) + b'\x88\x64' + ppp + pkt, PARSE_IPV4_HASHED | PPPOE)
    to_host('known session, arriving on another port', host_mac + ac + b'\x88\x64' + ppp + pkt, PARSE_IPV4_HASHED | PPPOE, inp=2)

    # ---- PPPoE relay (report): the entry points at a peer session; the frame is re-sent in the peer's session
    print('PPPoE relay (report):')
    reset()
    ac2, client2 = bytes([2, 0x66, 0x66, 0x66, 0x66, 0x66]), bytes([2, 0x77, 0x77, 0x77, 0x77, 0x77])
    peer_l2 = ac2 + client2 + b'\x88\x64'
    peer = pppoe_if(2, pp + 32, 42, 0x4321, ac2, l2=peer_l2)
    pppoe_if(1, pp, 41, 0x1234, ac, relay=peer, relay_port=2)
    frame = host_mac + ac + b'\x88\x64' + ppp + pkt
    out, seen = b.rx(frame, 0, PARSE_IPV4_HASHED | PPPOE, 0x777)
    exp = peer_l2 + struct.pack('>BBHHH', 0x11, 0, 0x4321, len(pkt) + 2, 0x0021) + pkt
    if out:
        print('   sent on PHY %d (entry says 2); frame = peer\'s L2 header + same PPPoE payload with the peer\'s session id: %s'
              % (out[0], 'yes' if out[2] == exp else 'no\n      got %s\n      exp %s' % (out[2][:36].hex(), exp[:36].hex())))
    else:
        print('   nothing sent; %s' % sorted(x for x in seen if x.startswith('M_')))

    nbad = 0
    for k, (n, x) in sorted(res.items()):
        print('   %-96s %4d  %s' % (k, n, 'ok' if not x else '%d WRONG' % x))
        nbad += x
    for x in bad:
        print('   problem:', x)
    return nbad


if __name__ == '__main__':
    sys.exit(main() != 0)
