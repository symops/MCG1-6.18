#!/usr/bin/env python3
"""IPv4 multicast forwarding of the class PE (M_MC4_process_packet), executed from the image's entry.

The firmware does not copy the packet per listener. It leaves one TX descriptor with a copy count
and, below the frame, one 16-byte record per copy:
    { u8 offset to the frame; u8 addr_low; u16 length; u8 port | 0x10 (source MAC given) | 0x20 (VLAN
      tag given); u8 queue; u8 src_mac[6]; u32 tag }
and the transmit hardware fans the packet out. This bench plays that hardware: for each record it
builds the copy (source MAC replaced, tag inserted after the addresses) and then checks the set of
copies against what multicast routing must deliver: one copy per listener on the listener's port,
destination MAC 01:00:5e + low 23 bits of the group (RFC 1112), the port's own source MAC, the
listener's VLAN tag if it is a VLAN interface, TTL - 1 with a valid header checksum, payload intact.

usage: listing_mcast.py     (exit status 0 = everything as expected)
"""
import random
import struct
import sys

from listing_fastpath import DDR_BASE, Bench, fold, wsum

ENT = DDR_BASE + 0xc0000
ITF = DDR_BASE + 0xc8000
PARSE_MC6 = 0x01000050              # the same with the IPv6 bit
PARSE_MC4 = 0x01000030              # the L2 demux sends this to the IPv4 multicast handler


def main():
    rnd = random.Random(2026111114)
    b = Bench()
    m = b.m
    m.wr(m.sym['gFppGlobals'] + 84, 1, 1)
    pp, tab = m.sym['phy_port'], m.sym['mc4_table_memory']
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

    def run(grp, src, listeners, ttl=None, proto=17, mask_len=0, entry_src=0, flags=0, entry_grp=None):
        """listeners: list of (port, vid or None). Returns (copies, host unit or None, dropped?, frame, ip)"""
        e = bytearray(0x80)
        struct.pack_into('>IIIII', e, 0, 1, ENT, 0, entry_src, grp if entry_grp is None else entry_grp)
        struct.pack_into('>BBBB', e, 20, mask_len, len(listeners), 0, flags)
        for i, (port, vid) in enumerate(listeners):
            itf = pp + 16 * port
            if vid is not None:
                itf = ITF + 0x40 * i
                rec = bytearray(0x40)
                struct.pack_into('>IBB', rec, 0, pp + 16 * port, 2, 20 + i)
                struct.pack_into('>H', rec, 12, vid)
                b.ddr[itf - DDR_BASE:itf - DDR_BASE + 0x40] = rec
            struct.pack_into('>I', e, 28 + 12 * i, itf)
        b.ddr[ENT - DDR_BASE:ENT - DDR_BASE + 0x80] = e
        m.mem[tab:tab + 64] = bytes(64)
        m.wr(tab + 4 * (grp & 0xf), 4, ENT)
        ttl = ttl if ttl is not None else rnd.randrange(2, 255)
        payload = bytes(rnd.getrandbits(8) for _ in range(rnd.choice((8, 60, 300, 1200))))
        ip = struct.pack('>BBHHHBBHII', 0x45, 0, 20 + len(payload), rnd.getrandbits(16), 0, ttl, proto, 0, src, grp)
        ip = ip[:10] + struct.pack('>H', (~fold(wsum(ip))) & 0xffff) + ip[12:]
        dmac = bytes([1, 0, 0x5e]) + struct.pack('>I', grp & 0x7fffff)[1:]
        frame = dmac + bytes([2, 9, 9, 9, 9, 9]) + b'\x08\x00' + ip + payload
        slot = m.rd32(m.sym['pbuf_i'])
        out, seen = b.rx(frame, 0, PARSE_MC4, 0)
        d = b.txd[slot]
        if 'send_to_tx_mcast' not in seen:
            return None, out, 'free_packet' in seen, frame, ip, payload
        count, nd, ha, da = m.rd(d, 1), m.rd(d + 1, 1), m.rd(d + 2, 2), m.rd32(d + 4)
        copies = []
        for k in range(count):
            a = ha + 16 * k
            off, _, ln, pf, queue = struct.unpack('>BBHBB', bytes(m.mem[a:a + 6]))
            start = a + off - ha
            unit = bytes(m.mem[ha:ha + nd]) + bytes(b.ddr[da - DDR_BASE + nd:da - DDR_BASE + start + ln])
            f = bytearray(unit[start:start + ln])
            if pf & 0x10:
                f[6:12] = m.mem[a + 6:a + 12]
            if pf & 0x20:
                f[12:12] = m.mem[a + 12:a + 16]
            copies.append((pf & 0xf, bytes(f)))
        return copies, None, False, frame, ip, payload

    hist = {}
    for _ in range(200):
        grp = (0xe0 << 24) | rnd.getrandbits(24) | (rnd.getrandbits(4) << 24)
        src = rnd.getrandbits(32)
        n = rnd.randrange(1, 5)
        listeners = [(rnd.randrange(3), rnd.choice((None, None, rnd.randrange(1, 4095)))) for _ in range(n)]
        copies, host, dropped, frame, ip, payload = run(grp, src, listeners)
        if copies is None:
            note('forwarded: one copy per listener', False, 'not replicated; host %s dropped %s' % (bool(host), dropped))
            continue
        ttl = ip[8]
        nip = ip[:8] + bytes([ttl - 1]) + ip[9:10] + b'\0\0' + ip[12:]
        nip = nip[:10] + struct.pack('>H', (~fold(wsum(nip))) & 0xffff) + nip[12:]
        want = sorted((port, frame[:6] + macs[port] + (struct.pack('>HH', 0x8100, vid) if vid is not None else b'')
                       + b'\x08\x00' + nip + payload) for port, vid in listeners)
        hist[n] = hist.get(n, 0) + 1
        note('forwarded: one copy per listener, on its port', sorted(p for p, _ in copies) == sorted(p for p, _ in want),
             'ports %s want %s' % (sorted(p for p, _ in copies), sorted(p for p, _ in want)))
        note('forwarded: every copy = group MAC, port MAC, listener\'s tag, TTL - 1, valid checksum, payload',
             sorted(copies) == want, '\n      got %s\n      exp %s' % (sorted(copies)[0][1][:40].hex(), want[0][1][:40].hex()))
    print('packets by number of listeners: %s' % dict(sorted(hist.items())))

    print('other cases:')

    def case(name, expect, **kw):
        grp = kw.pop('grp', 0xe1020304)
        src = kw.pop('src', 0x0a010203)
        copies, host, dropped, frame, ip, payload = run(grp, src, kw.pop('listeners', [(1, None)]), **kw)
        # a unit for the host shorter than 60 bytes is zero-padded to 60 by the transmit routine
        to_host = host is not None and host[0] == 3 and host[2][6:6 + len(frame)] == frame \
            and not any(host[2][6 + len(frame):]) and len(host[2]) == max(60, 6 + len(frame))
        got = 'copies' if copies else 'host' if to_host else 'dropped' if dropped else 'other'
        print('   %-66s -> %s' % (name, got))
        note('other cases as expected', got == expect, '%s: %s, wanted %s' % (name, got, expect))

    case('no entry for the group (entry is for another group)', 'host', entry_grp=0xe1020314)
    case('source-specific entry /24, source inside the prefix', 'copies', mask_len=24, entry_src=0x0a0102ff)
    case('source-specific entry /24, source outside the prefix', 'host', mask_len=24, entry_src=0x0a0103ff)
    case('source-specific entry /32, exact source', 'copies', mask_len=32, entry_src=0x0a010203)
    case('IGMP to a group that has an entry', 'host', proto=2)
    case('TTL 1', 'dropped', ttl=1)
    case('entry without listeners', 'dropped', listeners=[])
    case('entry without listeners, "also to the host" flag set', 'host', listeners=[], flags=2)

    # ---- IPv6 twin. _tMC6Entry: src_addr[4] +12, dst_addr[4] +28, src_mask_len +44, num_listeners +45,
    #      queue_base +46, flags +47, listeners from +52 (12 bytes each: interface pointer first, family last).
    #      Expected (RFC 2464): destination MAC 33:33 + last four bytes of the group, hop limit - 1.
    print('IPv6 multicast:')
    tab6 = m.sym['mc6_table_memory']

    def run6(grp, src, listeners, hop=None, mask_len=0, entry_src=bytes(16), flags=0, family=1, nh=17, entry_grp=None):
        e = bytearray(0x80)
        struct.pack_into('>III', e, 0, 1, ENT, 0)
        e[12:28], e[28:44] = entry_src, (grp if entry_grp is None else entry_grp)
        struct.pack_into('>BBBB', e, 44, mask_len, len(listeners), 0, flags)
        for i, (port, vid) in enumerate(listeners):
            itf = pp + 16 * port
            if vid is not None:
                itf = ITF + 0x40 * i
                rec = bytearray(0x40)
                struct.pack_into('>IBB', rec, 0, pp + 16 * port, 2, 20 + i)
                struct.pack_into('>H', rec, 12, vid)
                b.ddr[itf - DDR_BASE:itf - DDR_BASE + 0x40] = rec
            struct.pack_into('>I', e, 52 + 12 * i, itf)
            e[52 + 12 * i + 11] = family
        b.ddr[ENT - DDR_BASE:ENT - DDR_BASE + 0x80] = e
        m.mem[tab6:tab6 + 64] = bytes(64)
        m.wr(tab6 + 4 * (grp[15] & 0xf), 4, ENT)
        hop = hop if hop is not None else rnd.randrange(2, 255)
        payload = bytes(rnd.getrandbits(8) for _ in range(rnd.choice((8, 60, 300, 1200))))
        ip = struct.pack('>IHBB', (6 << 28) | rnd.getrandbits(20), len(payload), nh, hop) + src + grp
        frame = b'\x33\x33' + grp[12:] + bytes([2, 9, 9, 9, 9, 9]) + b'\x86\xdd' + ip + payload
        slot = m.rd32(m.sym['pbuf_i'])
        out, seen = b.rx(frame, 0, PARSE_MC6, 0)
        d = b.txd[slot]
        if 'send_to_tx_mcast' not in seen:
            return None, out, 'free_packet' in seen, frame, ip, payload, seen
        count, nd, ha, da = m.rd(d, 1), m.rd(d + 1, 1), m.rd(d + 2, 2), m.rd32(d + 4)
        copies = []
        for k in range(count):
            a = ha + 16 * k
            off, _, ln, pf, queue = struct.unpack('>BBHBB', bytes(m.mem[a:a + 6]))
            start = a + off - ha
            unit = bytes(m.mem[ha:ha + nd]) + bytes(b.ddr[da - DDR_BASE + nd:da - DDR_BASE + start + ln])
            f = bytearray(unit[start:start + ln])
            if pf & 0x10:
                f[6:12] = m.mem[a + 6:a + 12]
            if pf & 0x20:
                f[12:12] = m.mem[a + 12:a + 16]
            copies.append((pf & 0xf, bytes(f)))
        return copies, None, False, frame, ip, payload, seen

    for _ in range(120):
        grp = bytes([0xff, 0x10 | rnd.getrandbits(4)]) + bytes(rnd.getrandbits(8) for _ in range(14))
        src = bytes(rnd.getrandbits(8) for _ in range(16))
        listeners = [(rnd.randrange(3), rnd.choice((None, None, rnd.randrange(1, 4095)))) for _ in range(rnd.randrange(1, 5))]
        copies, host, dropped, frame, ip, payload, seen = run6(grp, src, listeners)
        if copies is None:
            note('IPv6: one copy per listener, on its port', False, 'not replicated; %s' % sorted(seen)[:8])
            continue
        nip = ip[:7] + bytes([ip[7] - 1]) + ip[8:]
        want = sorted((port, frame[:6] + macs[port] + (struct.pack('>HH', 0x8100, vid) if vid is not None else b'')
                       + b'\x86\xdd' + nip + payload) for port, vid in listeners)
        note('IPv6: one copy per listener, on its port', sorted(p for p, _ in copies) == sorted(p for p, _ in want))
        note('IPv6: every copy = 33:33 group MAC, port MAC, listener\'s tag, hop limit - 1, payload', sorted(copies) == want,
             '\n      got %s\n      exp %s' % (sorted(copies)[0][1][:30].hex(), want[0][1][:30].hex()))

    def case6(name, **kw):
        grp = kw.pop('grp', bytes([0xff, 0x1e]) + bytes(range(14)))
        src = kw.pop('src', bytes([0x20, 1, 0xd, 0xb8]) + bytes(range(12)))
        before = kw.pop('pre', None)
        if before:
            before()
        copies, host, dropped, frame, ip, payload, seen = run6(grp, src, kw.pop('listeners', [(1, None)]), **kw)
        to_host = host is not None and host[0] == 3 and host[2][6:6 + len(frame)] == frame
        got = '%d copies' % len(copies) if copies else 'host' if to_host else 'dropped' if dropped else 'other'
        if copies:
            got += ', EtherType %s' % copies[0][1][12:14].hex()
        print('   %-70s -> %s' % (name, got))

    print('IPv6 multicast, other cases (report):')
    pfx = bytes([0x20, 1, 0xd, 0xb8]) + bytes(range(12))
    case6('source-specific /64, source inside the prefix', mask_len=64, entry_src=pfx[:8] + bytes(8))
    case6('source-specific /64, source outside the prefix', mask_len=64, entry_src=bytes([0x20, 1, 0xd, 0xb9]) + bytes(12))
    case6('hop limit 1', hop=1)
    case6('no entry, gFppGlobals+32 (mc6 mode) = 0', entry_grp=bytes([0xff, 0x1e]) + bytes(14))
    case6('no entry, gFppGlobals+32 (mc6 mode) = 1', entry_grp=bytes([0xff, 0x1e]) + bytes(14),
          pre=lambda: m.wr(m.sym['gFppGlobals'] + 32, 1, 1))
    m.wr(m.sym['gFppGlobals'] + 32, 1, 0)
    case6('group without the transient flag (ff02::...), entry present', grp=bytes([0xff, 0x02]) + bytes(range(14)))
    case6('first listener\'s family byte = 0 (IPv4) on an IPv6 group', family=0)

    nbad = 0
    for k, (n, x) in sorted(res.items()):
        print('   %-88s %4d  %s' % (k, n, 'ok' if not x else '%d WRONG' % x))
        nbad += x
    for x in bad:
        print('   problem:', x)
    return nbad


if __name__ == '__main__':
    sys.exit(main() != 0)
