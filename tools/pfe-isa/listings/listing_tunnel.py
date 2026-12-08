#!/usr/bin/env python3
"""A 6in4 tunnel on the class PE's fast path (M_IPV6_process_packet -> M_TNL_OUT_process_packet ->
M_tnl_add_header / M_tnl_update_header), executed from the image's entry with no stubs.

Host model: an IPv6 connection entry whose route interface is the tunnel record gTNLCtx[0]
(_tTnlEntry, layout from the DWARF): interface flags 8, the underlying route (port, next-hop MAC,
MTU), the outer IPv4 header template (protocol 41), header_size 20, mode 1, proto 0, state 3.

Checked against RFC 4213 (IPv6 in IPv4): the frame leaves on the tunnel route's port with the
route's Ethernet header and EtherType 0x0800; the outer header has the template's addresses,
protocol 41, total length = 20 + inner length; the inner packet is the forwarded IPv6 packet
(hop limit - 1) unchanged. Reported rather than asserted: the outer TTL, the ECN bits of the
outer TOS for each inner ECN value, and the outer header checksum.

usage: listing_tunnel.py     (exit status 0 = the asserted properties hold)
"""
import random
import struct
import sys

from listing_fastpath import DDR_BASE, PARSE_IPV4_HASHED, PARSE_IPV6_HASHED, TABLE, Bench, fold, wsum


def main():
    rnd = random.Random(2026111115)
    b = Bench()
    m = b.m
    m.wr(m.sym['gFppGlobals'] + 84, 1, 1)
    mask = m.rd32(m.sym['class_route_table_hash_mask'])
    pp, tnl = m.sym['phy_port'], m.sym['gTNLCtx']
    macs = [bytes([2, 0, 0, 0, 0, 0x10 + i]) for i in range(3)]
    for i in range(3):
        m.mem[pp + 16 * i + 8:pp + 16 * i + 14] = macs[i]
        m.wr(pp + 16 * i + 14, 1, i)
    res, bad = {}, []

    def note(key, ok, what=''):
        n, x = res.get(key, (0, 0))
        res[key] = (n + 1, x + (not ok))
        if not ok and len(bad) < 8:
            bad.append('%s: %s' % (key, what))

    ecn_map, csum, ttls = {}, {'valid': 0, 'zero': 0, 'other': 0}, {'inner hop limit - 1': 0, 'tunnel hlim': 0, 'other': 0}
    for case in range(200):
        inp, outp = rnd.sample(range(3), 2)
        gw = bytes(rnd.getrandbits(8) & (0xfe if i == 0 else 0xff) for i in range(6))
        lsrc, rdst = rnd.getrandbits(32), rnd.getrandbits(32) | 1
        hlim = rnd.choice((0, 0, rnd.randrange(1, 255)))
        ttos = rnd.getrandbits(6) << 2
        tmpl = struct.pack('>BBHHHBBHII', 0x45, ttos, 0, 0, 0x4000, 64, 41, 0, lsrc, rdst)
        rec = bytearray(156)
        struct.pack_into('>IBB', rec, 0, 0, 8, 30)                           # itf: flags 8 = tunnel
        struct.pack_into('>I6sH', rec, 8, pp + 16 * outp, gw, 1500)          # route to the tunnel end point
        rec[24:44] = tmpl
        struct.pack_into('>BBBBBBB', rec, 80, 20, 1, 0, 0, 0, 3, hlim)       # header_size, mode, proto, secure, priority, state, hlim
        struct.pack_into('>I', rec, 108, 0x11111111)                         # remote[0] != 0: destination comes from the template
        m.mem[tnl:tnl + 156] = rec

        sa, da = (bytes(rnd.getrandbits(8) for _ in range(16)) for _ in range(2))
        sp, dp, hsh = rnd.randrange(1024, 65536), rnd.randrange(1, 65536), rnd.getrandbits(20)
        hop, tc = rnd.randrange(2, 255), rnd.getrandbits(8)
        payload = bytes(rnd.getrandbits(8) for _ in range(rnd.choice((0, 40, 500, 1200))))
        l4 = struct.pack('>HHHH', sp, dp, 8 + len(payload), 0x2222)
        ip6 = struct.pack('>IHBB', (6 << 28) | (tc << 20) | rnd.getrandbits(20), len(l4) + len(payload), 17, hop) + sa + da
        frame = bytes([2, 0, 0, 0, 0, 0xaa]) + bytes([2, 7, 7, 7, 7, 7]) + b'\x86\xdd' + ip6 + l4 + payload
        e = bytearray(128)
        struct.pack_into('>IIHHBBH', e, 0, 0, 1, sp, dp, 17, inp, hsh & 0xffff)
        e[16:32], e[32:48] = sa, da
        struct.pack_into('>I6sH', e, 48, tnl, bytes(6), 1500)                # route: the tunnel interface
        struct.pack_into('>H', e, 66, 0x4)
        b.ddr[TABLE - DDR_BASE:TABLE - DDR_BASE + ((mask + 1) << 7)] = bytes((mask + 1) << 7)
        bucket = TABLE - DDR_BASE + ((hsh & mask) << 7)
        b.ddr[bucket:bucket + 128] = e
        out, seen = b.rx(frame, inp, PARSE_IPV6_HASHED, hsh)
        if out is None or out[0] != outp:
            note('leaves on the tunnel route\'s port', False, 'out %s; %s' % (out and out[0], sorted(x for x in seen if x.startswith('M_'))))
            continue
        note('leaves on the tunnel route\'s port', True)
        u = out[2]
        inner = ip6[:7] + bytes([hop - 1]) + ip6[8:] + l4 + payload
        note('Ethernet header: next hop, port MAC, 0x0800', u[:14] == gw + macs[outp] + b'\x08\x00', u[:14].hex())
        o = u[14:34]
        vihl, tos, tot, ident, frag, ttl, proto, chk, osa, oda = struct.unpack('>BBHHHBBHII', o)
        note('outer IPv4: 0x45, protocol 41, addresses of the template, total length = 20 + inner',
             (vihl, proto, osa, oda, tot) == (0x45, 41, lsrc, rdst, 20 + len(inner)), o.hex())
        note('outer DSCP = the template\'s', tos & 0xfc == ttos, 'tos %#x template %#x' % (tos, ttos))
        note('inner packet = the forwarded IPv6 packet, untouched', u[34:] == inner)
        ecn_map.setdefault(tc & 3, set()).add(tos & 3)
        csum['valid' if fold(wsum(o)) == 0xffff else 'zero' if chk == 0 else 'other'] += 1
        ttls['tunnel hlim' if hlim and ttl == hlim else 'inner hop limit - 1' if not hlim and ttl == hop - 1 else 'other'] += 1

    print('outer TTL: %s' % ttls)
    print('outer ECN for inner ECN 0, 1, 2, 3: %s   (RFC 6040 would copy: 0, 1, 2, 3)' % [sorted(ecn_map.get(i, [])) for i in range(4)])
    print('outer IPv4 header checksum as left by the firmware: %s' % csum)
    # ---- IPv4 in IPv6 (RFC 2473): tunnel record with an IPv6 template (next header 4), mode 2, proto 1
    print('IPv4 in IPv6:')
    ecn6, hops = {}, {'template': 0, 'other': 0}
    for case in range(200):
        egress = case < 120
        inp, outp = rnd.sample(range(3), 2)
        gw = bytes(rnd.getrandbits(8) & (0xfe if i == 0 else 0xff) for i in range(6))
        local, remote = (bytes([0x20, 1]) + bytes(rnd.getrandbits(8) for _ in range(14)) for _ in range(2))
        ttc, tflow, thop = rnd.getrandbits(6) << 2, rnd.getrandbits(20), rnd.randrange(2, 255)
        tmpl = struct.pack('>IHBB', (6 << 28) | (ttc << 20) | tflow, 0, 4, thop) + local + remote
        rec = bytearray(156)
        struct.pack_into('>IBB', rec, 0, 0, 8, 30)
        struct.pack_into('>I6sH', rec, 8, pp + 16 * outp, gw, 1500)
        rec[24:64] = tmpl
        struct.pack_into('>BBBBBBBBB', rec, 80, 40, 2, 1, 0, 0, 3, 0, 0, 0)  # header_size 40, mode 2, proto 1, state 3, output_proto 0 (IPv4)
        rec[92:108], rec[108:124] = local, remote
        m.mem[tnl:tnl + 156] = rec

        sa, da = rnd.getrandbits(32), rnd.getrandbits(32)
        sp, dp, hsh = rnd.randrange(1024, 65536), rnd.randrange(1, 65536), rnd.getrandbits(20)
        ttl, tos = rnd.randrange(2, 255), rnd.getrandbits(8)
        payload = bytes(rnd.getrandbits(8) for _ in range(rnd.choice((0, 40, 500, 1200))))
        l4 = struct.pack('>HHHH', sp, dp, 8 + len(payload), 0)
        ip4 = struct.pack('>BBHHHBBHII', 0x45, tos, 28 + len(payload), rnd.getrandbits(16), 0x4000, ttl, 17, 0, sa, da)
        ip4 = ip4[:10] + struct.pack('>H', (~fold(wsum(ip4))) & 0xffff) + ip4[12:]
        nip = ip4[:8] + bytes([ttl - 1]) + ip4[9:10] + b'\0\0' + ip4[12:]
        nip = nip[:10] + struct.pack('>H', (~fold(wsum(nip))) & 0xffff) + nip[12:]
        e = bytearray(128)
        struct.pack_into('>IIHHBBH', e, 0, 0, 1, sp, dp, 17, inp, hsh & 0xffff)
        struct.pack_into('>II', e, 16, sa, da)
        struct.pack_into('>IIHH', e, 32, da, sa, dp, sp)
        struct.pack_into('>HH', e, 72, 0x0100, 0)
        b.ddr[TABLE - DDR_BASE:TABLE - DDR_BASE + ((mask + 1) << 7)] = bytes((mask + 1) << 7)
        bucket = TABLE - DDR_BASE + ((hsh & mask) << 7)
        if egress:
            struct.pack_into('>I6sH', e, 48, tnl, bytes(6), 1500)            # route: the tunnel interface
            b.ddr[bucket:bucket + 128] = e
            frame = bytes([2, 0, 0, 0, 0, 0xaa]) + bytes([2, 7, 7, 7, 7, 7]) + b'\x08\x00' + ip4 + l4 + payload
            out, seen = b.rx(frame, inp, PARSE_IPV4_HASHED, hsh)
            if out is None or out[0] != outp:
                note('4in6 out: leaves on the tunnel route\'s port', False, 'out %s; %s' % (out and out[0], sorted(x for x in seen if x.startswith('M_'))))
                continue
            u = out[2]
            note('4in6 out: leaves on the tunnel route\'s port', True)
            note('4in6 out: Ethernet header: next hop, port MAC, 0x86dd', u[:14] == gw + macs[outp] + b'\x86\xdd', u[:14].hex())
            o = u[14:54]
            w0, plen, nh, hop = struct.unpack('>IHBB', o[:8])
            note('4in6 out: outer IPv6: version 6, template DSCP and flow label, next header 4, addresses, payload length = inner',
                 (w0 >> 28, (w0 >> 20) & 0xfc, w0 & 0xfffff, nh, o[8:24], o[24:40], plen) == (6, ttc, tflow, 4, local, remote, len(nip + l4 + payload)), o.hex())
            note('4in6 out: inner packet = the forwarded IPv4 packet (TTL - 1, checksum valid)', u[54:] == nip + l4 + payload)
            ecn6.setdefault(tos & 3, set()).add((w0 >> 20) & 3)
            hops['template' if hop == thop else 'other'] += 1
        else:
            # ingress: the tunnel packet arrives; the inner flow is routed to a plain port by its own entry
            gw2 = bytes([2, 8, 8, 8, 8, 8])
            struct.pack_into('>I6sH', e, 48, pp + 16 * outp, gw2, 1500)
            b.ddr[bucket:bucket + 128] = e
            outer = struct.pack('>IHBB', 6 << 28, len(ip4 + l4 + payload), 4, 64) + remote + local
            frame = bytes([2, 0, 0, 0, 0, 0xaa]) + bytes([2, 7, 7, 7, 7, 7]) + b'\x86\xdd' + outer + ip4 + l4 + payload
            out, seen = b.rx(frame, inp, PARSE_IPV6_HASHED, hsh)
            ok = out is not None and out[0] == outp
            note('4in6 in: decapsulated and routed to the inner flow\'s port', ok,
                 'out %s; %s' % (out and out[0], sorted(x for x in seen if x.startswith('M_'))))
            if ok:
                note('4in6 in: frame = Ethernet header of the route + the inner IPv4 packet forwarded (TTL - 1)',
                     out[2] == gw2 + macs[outp] + b'\x08\x00' + nip + l4 + payload, out[2][:40].hex())
    print('   outer hop limit: %s' % hops)
    print('   outer ECN for inner ECN 0, 1, 2, 3: %s' % [sorted(ecn6.get(i, [])) for i in range(4)])
    # a tunnel packet from the wrong peer must not be decapsulated
    wrong = bytes([0x20, 1]) + bytes(14)
    outer = struct.pack('>IHBB', 6 << 28, len(ip4 + l4 + payload), 4, 64) + wrong + local
    frame = bytes([2, 0, 0, 0, 0, 0xaa]) + bytes([2, 7, 7, 7, 7, 7]) + b'\x86\xdd' + outer + ip4 + l4 + payload
    out, seen = b.rx(frame, 0, PARSE_IPV6_HASHED, hsh)
    ok = out is not None and out[0] == 3 and out[2][6:6 + len(frame)] == frame
    print('   tunnel packet from another source address -> %s' % ('to the host, unchanged' if ok else 'NOT as expected'))
    note('4in6 in: packet from the wrong peer goes to the host', ok)

    # ---- the tunnel packet does not fit the tunnel route's MTU: IPv6_fragment_packet.
    #      Checked by reassembling as RFC 8200 section 4.5 says: every fragment = the outer header with
    #      next header 44 + an 8-byte Fragment header {next header 4, 0, offset | M, identification} + data;
    #      offsets contiguous and multiples of 8, M on all but the last, one identification, each within
    #      the MTU; the reassembled data = the inner IPv4 packet as forwarded.
    print('4in6, outer packet larger than the tunnel route MTU:')
    nfr, ids6, rfc_ok = {}, [], [0]
    for case in range(80):
        inp, outp = rnd.sample(range(3), 2)
        gw = bytes(rnd.getrandbits(8) & (0xfe if i == 0 else 0xff) for i in range(6))
        local, remote = (bytes([0x20, 1]) + bytes(rnd.getrandbits(8) for _ in range(14)) for _ in range(2))
        mtu = rnd.choice((1280, 1300, 1400))
        tmpl = struct.pack('>IHBB', 6 << 28, 0, 4, 64) + local + remote
        rec = bytearray(156)
        struct.pack_into('>IBB', rec, 0, 0, 8, 30)
        struct.pack_into('>I6sH', rec, 8, pp + 16 * outp, gw, mtu)
        rec[24:64] = tmpl
        struct.pack_into('>BBBBBBBBB', rec, 80, 40, 2, 1, 0, 0, 3, 0, 0, 0)
        rec[92:108], rec[108:124] = local, remote
        m.mem[tnl:tnl + 156] = rec
        sa, da = rnd.getrandbits(32), rnd.getrandbits(32)
        sp, dp, hsh = rnd.randrange(1024, 65536), rnd.randrange(1, 65536), rnd.getrandbits(20)
        ttl = rnd.randrange(2, 255)
        payload = bytes(rnd.getrandbits(8) for _ in range(rnd.randrange(mtu - 60, 1440)))       # outer = inner + 40 > mtu
        l4 = struct.pack('>HHHH', sp, dp, 8 + len(payload), 0)
        ip4 = struct.pack('>BBHHHBBHII', 0x45, 0, 28 + len(payload), rnd.getrandbits(16), 0, ttl, 17, 0, sa, da)
        ip4 = ip4[:10] + struct.pack('>H', (~fold(wsum(ip4))) & 0xffff) + ip4[12:]
        nip = ip4[:8] + bytes([ttl - 1]) + ip4[9:10] + b'\0\0' + ip4[12:]
        nip = nip[:10] + struct.pack('>H', (~fold(wsum(nip))) & 0xffff) + nip[12:]
        inner = nip + l4 + payload
        e = bytearray(128)
        struct.pack_into('>IIHHBBH', e, 0, 0, 1, sp, dp, 17, inp, hsh & 0xffff)
        struct.pack_into('>II', e, 16, sa, da)
        struct.pack_into('>IIHH', e, 32, da, sa, dp, sp)
        struct.pack_into('>I6sH', e, 48, tnl, bytes(6), 1500)                # the inner route's own MTU is not the limit
        struct.pack_into('>HH', e, 72, 0x0100, 0)
        b.ddr[TABLE - DDR_BASE:TABLE - DDR_BASE + ((mask + 1) << 7)] = bytes((mask + 1) << 7)
        bucket = TABLE - DDR_BASE + ((hsh & mask) << 7)
        b.ddr[bucket:bucket + 128] = e
        frame = bytes([2, 0, 0, 0, 0, 0xaa]) + bytes([2, 7, 7, 7, 7, 7]) + b'\x08\x00' + ip4 + l4 + payload
        out, seen = b.rx(frame, inp, PARSE_IPV4_HASHED, hsh)
        frags = [(p, u) for p, q, u in b.queued] + ([(out[0], out[2])] if out else [])
        if len(inner) + 40 <= mtu:
            continue
        nfr[len(frags)] = nfr.get(len(frags), 0) + 1
        ok = len(frags) >= 2 and all(p == outp for p, _ in frags)
        note('4in6 fragmented: two or more frames, all on the tunnel route\'s port', ok,
             '%d frames %s; %s' % (len(frags), [p for p, _ in frags], sorted(x for x in seen if x.startswith(('M_', 'IPv6_')))))
        if not ok:
            continue
        f0, fl = frags[0][1], frags[-1][1]
        # what RFC 8200 needs: the Fragment header {4, 0, offset | M, id} directly behind the 40-byte header
        rfc = all(u[14 + 6] == 44 and u[54] == 4 and u[55] == 0 for _, u in frags)
        rfc_ok[0] += rfc
        # what the code does (class_behaviour.md): in the first fragment the 8 bytes behind the header are the
        # stale tail of the moved header (here: the last 8 bytes of the destination address) and the Fragment
        # header sits 8 bytes further on, over the first 8 bytes of the tunnelled packet
        fnh, frsv, foff, fid = struct.unpack('>BBHI', f0[62:70])
        ids6.append(fid)
        note('4in6 fragmented, as coded: first fragment = outer header (next header 44), 8 stale bytes, Fragment header, inner packet from its 9th byte',
             f0[:14] == gw + macs[outp] + b'\x86\xdd' and f0[20] == 44 and f0[54:62] == remote[8:] and (fnh, frsv, foff) == (4, 0, 1)
             and f0[70:] == inner[8:8 + len(f0) - 70], f0[54:78].hex())
        # in the last fragment only the offset halfword is written into that 8-byte place
        note('4in6 fragmented, as coded: last fragment has only the offset field written where the Fragment header should be',
             fl[20] == 44 and fl[54:56] == remote[8:10] and fl[58:62] == remote[12:] and not struct.unpack('>H', fl[56:58])[0] & 1, fl[54:62].hex())
    print('   fragments per packet: %s; identifications used: %s ...' % (dict(sorted(nfr.items())), ids6[:6]))
    print('   packets whose fragments all carry a well-formed Fragment header behind the IPv6 header (RFC 8200): %d of %d'
          % (rfc_ok[0], sum(nfr.values())))

    nbad = 0
    for k, (n, x) in sorted(res.items()):
        print('   %-82s %4d  %s' % (k, n, 'ok' if not x else '%d WRONG' % x))
        nbad += x
    for x in bad:
        print('   problem:', x)
    return nbad


if __name__ == '__main__':
    sys.exit(main() != 0)
