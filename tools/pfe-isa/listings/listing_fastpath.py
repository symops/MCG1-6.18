#!/usr/bin/env python3
"""The IPv4 fast path of the class PE, executed from the image's entry with no stubs.

A "host" prepares what the vendor's control code would prepare: fast forwarding switched on
(gFppGlobals byte +84), a MAC address per output port (phy_port[i].mac_addr), and one connection
entry (_tCtEntry, layout from the DWARF) in the DDR hash table the image reads through
CLASS_ROUTE_TABLE_BASE / CLASS_ROUTE_HASH_ENTRY_SIZE, with the two checksum corrections computed
here from the RFC 1624 identity (new = old + sum(old fields) + sum(~new fields)).

Frames then arrive in the PBUF slots with the hardware parse word the firmware expects for a
hashed IPv4 TCP/UDP frame. Checked against forwarding as the RFCs define it, not against the
firmware: output port, Ethernet header from the route, TTL - 1, addresses and ports rewritten as
the entry says, IPv4 header checksum and TCP/UDP checksum valid, payload untouched. Frames the
fast path must not take (no entry, TCP SYN/FIN/RST, TTL 1, too big with DF) must reach the host
unchanged.

usage: listing_fastpath.py     (exit status 0 = everything as expected)
"""
import os
import random
import struct
import sys

from listing_interp import Machine

DDR_BASE, DDR_SIZE = 0x03000000, 0x00100000
TABLE = DDR_BASE + 0x80000
HASH_BITS = 4
PARSE_IPV6_HASHED = 0x01000840          # the same with the IPv6 bit instead of the IPv4 one
PARSE_IPV4_HASHED = 0x01000820          # bits the L2 demux and CT4_lookup test (see class_behaviour.md)


def fold(s):
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return s


def wsum(b):
    if len(b) & 1:
        b += b'\0'
    return sum(struct.unpack('>%dH' % (len(b) // 2), b))


def crc32_mpeg2(data):
    """CRC-32/MPEG-2 as catalogued: poly 0x04c11db7, init 0xffffffff, MSB first, no final xor"""
    c = 0xffffffff
    for byte in data:
        c ^= byte << 24
        for _ in range(8):
            c = ((c << 1) ^ 0x04c11db7 if c & 0x80000000 else c << 1) & 0xffffffff
    return c


def soft_hash6(sa, da, sp, dp, proto):
    """the flow hash M_IPV6_process_packet computes itself when the hardware supplies none"""
    s = sum(struct.unpack('>4I', sa)) & 0xffffffff
    d = sum(struct.unpack('>4I', da)) & 0xffffffff
    return (crc32_mpeg2(struct.pack('>I', s ^ sp)) + d + proto + dp) & 0xffffffff


def corr(old, new):
    """RFC 1624: the constant to add (one's complement) to a checksum when `old` bytes become `new`"""
    return fold(wsum(old) + sum(0xffff - w for w in struct.unpack('>%dH' % (len(new) // 2), new)))


class Bench:
    def __init__(self):
        cache = 'listing_class.txt'
        m = self.m = Machine('class', pe_id=0, listing=open(cache).read() if os.path.exists(cache) else None)
        self.ddr = bytearray(DDR_SIZE)
        m.regions.append((DDR_BASE, self.ddr))
        m.hw[0xc104000c] = 1
        m.hw_write[0xc1040000] = self.efet
        m.hw_read[0xc100000c] = lambda mm: (0x6afd06ff + (mm.steps + 1000) % 0x9502f900) & 0xffffffff     # ~P + cycles into the period
        m.hw_write[0xc1020008] = lambda mm, v: mm.hw.__setitem__(0xc1020000, mm.hw.get(0xc1020000, 0) & ~v)
        m.hw[0xc1020020] = m.hw[0xc1020024] = 0xffff
        m.hw[0xc0320234] = (HASH_BITS << 16) | 128          # CLASS_ROUTE_HASH_ENTRY_SIZE
        m.hw[0xc0320238] = TABLE                            # CLASS_ROUTE_TABLE_BASE
        a0 = m.target(m.fn['class_scheduler'])
        nxt = min(a for a in m.fn.values() if a > m.fn['class_scheduler'])
        self.head = m.target(int(m.ins[max(a for a in m.addrs if a0 <= a < nxt)].split()[1], 16))
        self.pc = m.run_to(m.start('class_main'), self.head, max_steps=10 ** 8)
        self.rxh = [m.rd32(m.sym['class_rx_hdr_addr'] + 4 * i) for i in range(4)]
        self.txd = [m.rd32(m.sym['class_tx_desc_addr'] + 4 * i) for i in range(4)]
        self.mask = [m.rd32(m.sym['regMask'] + 4 * i) for i in range(4)]
        self.n = 0
        self.entered = set()
        self.queued = []                            # units queued to the TMU directly (fragments)
        self.queued_hdr_ok = True                   # TX header in DDR agrees with the 8-byte record
        self.bmu = 0
        m.hw_read[0xc0250030] = self.bmu_alloc      # BMU2 allocate
        self.ent = {m.target(a): n for n, a in m.fn.items()}

    def bmu_alloc(self, m):
        self.bmu += 1
        return DDR_BASE + 0xa0000 + 0x800 * (self.bmu % 64)

    def view(self, a, n):
        return (self.m.mem, a) if a < 0x2000 else (self.ddr, a - DDR_BASE)

    def efet(self, m, a0):
        ctl, a8 = m.hw[0xc1040004], m.hw[0xc1040008]
        n, d = ctl & 0x3ff, (ctl >> 16) & 1
        src, dst = (a8, a0) if d else (a0, a8)
        if dst == 0xc0310008:                       # TMU_PHY_INQ_PKTPTR: an 8-byte transmit record
            sb, so = self.view(src, n)
            ddr_addr, port, queue, ln = struct.unpack('>IBBH', bytes(sb[so:so + 8]))
            # the record points at a TX header in DDR { u8 data_offset; u8 ddr_low; u16 length; u8 phy; u8 queue }
            o = ddr_addr - DDR_BASE
            off, _, hln, hphy, hq = struct.unpack('>BBHBB', bytes(self.ddr[o:o + 6]))
            self.queued_hdr_ok &= (hln, hphy & 15, hq) == (ln, port, queue)
            self.queued.append((port, queue, bytes(self.ddr[o + off:o + off + ln])))
            return
        sb, so = self.view(src, n)
        db, do = self.view(dst, n)
        db[do:do + n] = sb[so:so + n]

    def rx(self, frame, port, parse, hsh):
        m = self.m
        slot = m.rd32(m.sym['pbuf_i'])
        h = self.rxh[slot]
        base = h & ~0xff
        wire = frame + b'\xde\xad\xbe\xef'
        buf = DDR_BASE + 0x800 * (self.n % 128)
        self.n += 1
        o = buf - DDR_BASE + ((h - 80) & 0xff) + 96
        self.ddr[o:o + len(wire)] = wire
        m.mem[base:base + 0x100] = bytes(0x100)
        m.wr(base + 16 + 12, 4, parse)                      # hardware parse word
        m.wr(base + 16 + 20, 4, hsh)                        # hardware hash of the 5-tuple
        m.wr(h + 0, 4, buf)
        m.wr(h + 4, 2, len(wire))
        m.wr(h + 6, 2, port)
        k = min(len(wire), 112)
        m.mem[h + 16:h + 16 + k] = wire[:k]
        m.hw[0xc1020000] = m.hw.get(0xc1020000, 0) | self.mask[slot]
        self.queued = []
        cls = type(m)
        o_step = cls.step
        seen = set()

        def step(mm, pc):
            if pc in self.ent:
                seen.add(self.ent[pc])
            return o_step(mm, pc)

        cls.step = step
        try:
            self.pc = m.run_to(self.pc, self.head, max_steps=10 ** 8)
        finally:
            cls.step = o_step
        self.entered |= seen
        d = self.txd[slot]
        if not m.rd(d, 1):
            return None, seen
        nd, ha, da = m.rd(d + 1, 1), m.rd(d + 2, 2), m.rd32(d + 4)
        off, _, ln, act, queue = struct.unpack('>BBHBB', bytes(m.mem[ha:ha + 6]))
        unit = (bytes(m.mem[ha:ha + nd]) + bytes(self.ddr[da - DDR_BASE + nd:da - DDR_BASE + off + ln]))[off:off + ln]
        return (act & 15, queue, unit), seen


def main():
    rnd = random.Random(2026111112)
    b = Bench()
    m = b.m
    mask = m.rd32(m.sym['class_route_table_hash_mask'])
    print('after class_init: route table base %#x, hash mask %#x' % (m.rd32(m.sym['class_route_table_base']), mask))
    m.wr(m.sym['gFppGlobals'] + 84, 1, 1)                   # fast forwarding on
    pp = m.sym['phy_port']
    macs = [bytes([2, 0, 0, 0, 0, 0x10 + i]) for i in range(3)]
    for i in range(3):
        m.mem[pp + 16 * i + 8:pp + 16 * i + 14] = macs[i]
        m.wr(pp + 16 * i + 14, 1, i)
    print('phy_port[0..2].itf.type as class_init left it: %s' % [hex(m.rd(pp + 16 * i + 4, 1)) for i in range(3)])

    res, bad = {}, []

    def note(key, ok, what=''):
        n, x = res.get(key, (0, 0))
        res[key] = (n + 1, x + (not ok))
        if not ok and len(bad) < 8:
            bad.append('%s: %s' % (key, what))

    host_mac = bytes([2, 0, 0, 0, 0, 0xaa])
    for case in range(240):
        proto = rnd.choice((6, 17))
        nat = rnd.getrandbits(1)
        inp, outp = rnd.sample(range(3), 2)
        sa, da = rnd.getrandbits(32), rnd.getrandbits(32)
        sp, dp = rnd.randrange(1024, 65536), rnd.randrange(1, 65536)
        nsa, nda = (rnd.getrandbits(32), da) if nat and rnd.getrandbits(1) else (sa, rnd.getrandbits(32) if nat else da)
        nsp, ndp = (rnd.randrange(1024, 65536) if nat and rnd.getrandbits(1) else sp), (rnd.randrange(1, 65536) if nat and rnd.getrandbits(1) else dp)
        gw = bytes(rnd.getrandbits(8) & (0xfe if i == 0 else 0xff) for i in range(6))
        hsh = rnd.getrandbits(20)
        plen = rnd.choice((0, 1, 17, 64, 200, 900, 1400))
        payload = bytes(rnd.getrandbits(8) for _ in range(plen))
        ttl = rnd.randrange(2, 255)
        udp_zero = proto == 17 and rnd.randrange(8) == 0
        if proto == 6:
            l4 = struct.pack('>HHIIHHHH', sp, dp, rnd.getrandbits(32), rnd.getrandbits(32), 0x5010 | rnd.choice((0, 8)), 8192, 0, 0)
            co = 16
        else:
            l4 = struct.pack('>HHHH', sp, dp, 8 + plen, 0)
            co = 6
        ph = struct.pack('>IIBBH', sa, da, 0, proto, len(l4) + plen)
        cs = 0 if udp_zero else ((~fold(wsum(ph) + wsum(l4 + payload))) & 0xffff or 0xffff)
        l4 = l4[:co] + struct.pack('>H', cs) + l4[co + 2:]
        ip = struct.pack('>BBHHHBBHII', 0x45, 0, 20 + len(l4) + plen, rnd.getrandbits(16), 0x4000, ttl, proto, 0, sa, da)
        ip = ip[:10] + struct.pack('>H', (~fold(wsum(ip))) & 0xffff) + ip[12:]
        frame = host_mac + bytes(rnd.getrandbits(8) & (0xfe if i == 0 else 0xff) for i in range(6)) + b'\x08\x00' + ip + l4 + payload

        # ---- the connection entry, as a host would write it
        e = bytearray(128)
        struct.pack_into('>IIHHBBH', e, 0, 0, 1, sp, dp, proto, inp, hsh & 0xffff)      # next, flags = valid
        struct.pack_into('>II', e, 16, sa, da)
        struct.pack_into('>IIHH', e, 32, nda, nsa, ndp, nsp)                            # twin_Saddr/Daddr/Sport/Dport
        struct.pack_into('>I6sH', e, 48, pp + 16 * outp, gw, 1500)                      # route: itf, dstmac, mtu
        old = struct.pack('>IIHH', sa, da, sp, dp)
        new = struct.pack('>IIHH', nsa, nda, nsp, ndp)
        struct.pack_into('>H', e, 66, 0x10 if nat else 0)                               # status: NAT
        struct.pack_into('>HH', e, 72, fold(0x0100 + corr(old[:8], new[:8])), corr(old, new))
        bucket = TABLE - DDR_BASE + ((hsh & mask) << 7)
        b.ddr[TABLE - DDR_BASE:TABLE - DDR_BASE + ((mask + 1) << 7)] = bytes((mask + 1) << 7)
        b.ddr[bucket:bucket + 128] = e

        out, seen = b.rx(frame, inp, PARSE_IPV4_HASHED, hsh)
        kind = '%s %s' % ('TCP' if proto == 6 else 'UDP', 'NAT' if nat else 'routed')
        if out is None:
            note(kind + ': transmitted', False, 'nothing sent; functions %s' % sorted(seen))
            continue
        phy, queue, unit = out
        note(kind + ': leaves on the route\'s port, not to the host', phy == outp, 'PHY %d, wanted %d (%s)' % (phy, outp, sorted(seen)[:6]))
        if phy != outp:
            continue
        note(kind + ': Ethernet header from the route', unit[:14] == gw + macs[outp] + b'\x08\x00', unit[:14].hex())
        oip, ol4, opl = unit[14:34], unit[34:34 + len(l4)], unit[34 + len(l4):]
        exp = struct.pack('>BBHHHBB', 0x45, 0, 20 + len(l4) + plen, struct.unpack('>H', ip[4:6])[0], 0x4000, ttl - 1, proto)
        note(kind + ': TTL - 1, addresses as the entry says', oip[:10] == exp and oip[12:20] == struct.pack('>II', nsa, nda), oip.hex())
        note(kind + ': IPv4 header checksum valid', fold(wsum(oip)) == 0xffff, oip.hex())
        note(kind + ': ports as the entry says', ol4[:4] == struct.pack('>HH', nsp, ndp), ol4[:4].hex())
        note(kind + ': payload untouched', opl == payload and len(unit) == len(frame))
        ph2 = struct.pack('>IIBBH', nsa, nda, 0, proto, len(l4) + plen)
        if udp_zero:
            note('UDP with checksum 0: still 0', ol4[6:8] == b'\0\0', ol4.hex())
        else:
            note(kind + ': L4 checksum valid', fold(wsum(ph2) + wsum(ol4 + opl)) == 0xffff, 'case %d' % case)

    # ---- frames the fast path must leave to the host
    def to_host(name, mutate=None, parse=PARSE_IPV4_HASHED, keep_entry=True):
        sa, da, sp, dp, hsh = 0x0a000001, 0x0a000102, 5000, 80, 0x12345
        tcp = struct.pack('>HHIIHHHH', sp, dp, 1, 2, 0x5010, 8192, 0, 0)
        flags = {'syn': 0x5002, 'fin': 0x5011, 'rst': 0x5014}.get(mutate, 0x5010)
        tcp = tcp[:12] + struct.pack('>H', flags) + tcp[14:]
        pl = bytes(1460 if mutate == 'big' else 40)
        ttl = 1 if mutate == 'ttl1' else 64
        ip = struct.pack('>BBHHHBBHII', 0x45, 0, 40 + len(pl), 7, 0x4000, ttl, 6, 0, sa, da)
        ip = ip[:10] + struct.pack('>H', (~fold(wsum(ip))) & 0xffff) + ip[12:]
        frame = host_mac + bytes([2, 9, 9, 9, 9, 9]) + b'\x08\x00' + ip + tcp + pl
        e = bytearray(128)
        struct.pack_into('>IIHHBBH', e, 0, 0, 1 if keep_entry else 0, sp, dp, 6, 0, hsh & 0xffff)
        struct.pack_into('>II', e, 16, sa, da)
        struct.pack_into('>IIHH', e, 32, da, sa, dp, sp)
        struct.pack_into('>I6sH', e, 48, pp + 16, bytes([2, 7, 7, 7, 7, 7]), 600 if mutate == 'big' else 1500)
        struct.pack_into('>HH', e, 72, 0x0100, 0)
        bucket = TABLE - DDR_BASE + ((hsh & mask) << 7)
        b.ddr[bucket:bucket + 128] = e
        out, seen = b.rx(frame, 0, parse, hsh)
        ok = out is not None and out[0] == 3 and out[2][6:] == frame
        print('   %-52s -> %s' % (name, 'to the host, unchanged' if ok else ('PHY %d, %d bytes' % (out[0], len(out[2])) if out else 'nothing sent')))
        note('left to the host unchanged', ok, name)

    print('frames the fast path must not take:')
    to_host('no connection entry for the flow', keep_entry=False)
    to_host('TCP SYN on an established entry', 'syn')
    to_host('TCP FIN', 'fin')
    to_host('TCP RST', 'rst')
    to_host('TTL 1', 'ttl1')
    to_host('1500-byte packet, DF set, route MTU 600', 'big')
    to_host('parse word without the hash bits', parse=0x01000020)

    # ---- IPv6: hop limit - 1 and nothing else; with the hardware hash, with the software hash,
    #      and with a destination-options header in front of the transport header
    print('IPv6:')

    def v6(kind, n, soft=False, ext=False, bad_case=None):
        for _ in range(n):
            proto = rnd.choice((6, 17))
            inp, outp = rnd.sample(range(3), 2)
            sa, da = (bytes(rnd.getrandbits(8) for _ in range(16)) for _ in range(2))
            sp, dp = rnd.randrange(1024, 65536), rnd.randrange(1, 65536)
            gw = bytes(rnd.getrandbits(8) & (0xfe if i == 0 else 0xff) for i in range(6))
            payload = bytes(rnd.getrandbits(8) for _ in range(1300 if bad_case == 'big' else rnd.choice((0, 5, 64, 500, 1300))))
            hop = 1 if bad_case == 'hop1' else rnd.randrange(2, 255)
            tflags = {'syn': 0x5002, 'fin': 0x5011, 'rst': 0x5014}.get(bad_case, 0x5010)
            if bad_case in ('syn', 'fin', 'rst'):
                proto = 6
            l4 = struct.pack('>HHIIHHHH', sp, dp, 1, 2, tflags, 8192, 0xabcd, 0) if proto == 6 \
                else struct.pack('>HHHH', sp, dp, 8 + len(payload), 0xabcd)
            exth = (bytes((proto, 1)) + bytes(14)) if ext else b''          # destination options, 16 bytes
            if bad_case == 'rt0':
                exth = bytes((proto, 0, 0, 1)) + bytes(4)                   # routing header type 0
            nh = 60 if ext else 43 if bad_case == 'rt0' else proto
            body = exth + l4 + payload
            ip = struct.pack('>IHBB', (6 << 28) | rnd.getrandbits(20), len(body), nh, hop) + sa + da
            frame = host_mac + bytes([2, 3, 3, 3, 3, 3]) + b'\x86\xdd' + ip + body
            hsh = soft_hash6(sa, da, sp, dp, proto) if soft else rnd.getrandbits(20)
            e = bytearray(128)
            struct.pack_into('>IIHHBBH', e, 0, 0, 0 if bad_case == 'noentry' else 1, sp, dp, proto, inp, hsh & 0xffff)
            e[16:32], e[32:48] = sa, da
            struct.pack_into('>I6sH', e, 48, pp + 16 * outp, gw, 600 if bad_case == 'big' else 1500)
            struct.pack_into('>H', e, 66, 0x4)                              # status: IPv6 entry
            b.ddr[TABLE - DDR_BASE:TABLE - DDR_BASE + ((mask + 1) << 7)] = bytes((mask + 1) << 7)
            bucket = TABLE - DDR_BASE + ((hsh & mask) << 7)
            b.ddr[bucket:bucket + 128] = e
            out, seen = b.rx(frame, inp, 0x01000040 if soft else PARSE_IPV6_HASHED, 0 if soft else hsh)
            if bad_case:
                ok = out is not None and out[0] == 3 and out[2][6:] == frame
                print('   %-52s -> %s' % (kind, 'to the host, unchanged' if ok else ('PHY %d' % out[0] if out else 'nothing sent')))
                note('IPv6: left to the host unchanged', ok, kind)
                continue
            if out is None or out[0] != outp:
                note(kind + ': leaves on the route\'s port', False, 'out %s, functions %s' % (out and out[0], sorted(seen)[:8]))
                continue
            note(kind + ': leaves on the route\'s port', True)
            exp = gw + macs[outp] + b'\x86\xdd' + ip[:7] + bytes([hop - 1]) + ip[8:] + body
            note(kind + ': frame = original with new Ethernet header and hop limit - 1', out[2] == exp,
                 'got %s' % out[2][:60].hex())

    v6('IPv6, hardware hash', 120)
    v6('IPv6, software hash (no hash from the parser)', 60, soft=True)
    v6('IPv6, destination-options header first', 40, ext=True)
    print('IPv6 frames the fast path must not take:')
    v6('no connection entry', 1, bad_case='noentry')
    v6('hop limit 1', 1, bad_case='hop1')
    v6('TCP SYN', 1, bad_case='syn')
    v6('TCP FIN', 1, bad_case='fin')
    v6('TCP RST', 1, bad_case='rst')
    v6('larger than the route MTU (1300 bytes, MTU 600)', 1, bad_case='big')
    v6('routing header type 0', 1, bad_case='rt0')

    # ---- logical output interfaces: the route points at a VLAN or PPPoE interface stacked on a port.
    #      Interface records as the code reads them: { parent pointer, flags (2 = VLAN, 4 = PPPoE), index },
    #      VLAN id at +12, PPPoE session id at +22. They are placed in DDR, which the PE reads directly.
    print('IPv4 routed through logical interfaces:')
    ITF = DDR_BASE + 0x90000

    def itf(slot, parent, flags, vid=0, sid=0):
        a = ITF + 0x80 * slot
        rec = bytearray(0x80)
        struct.pack_into('>IBB', rec, 0, parent, flags, 10 + slot)
        struct.pack_into('>H', rec, 12, vid)
        struct.pack_into('>H', rec, 22, sid)
        b.ddr[a - DDR_BASE:a - DDR_BASE + 0x80] = rec
        return a

    for kind in ('VLAN', 'stacked VLAN', 'PPPoE', 'PPPoE over VLAN'):
        for _ in range(40):
            inp, outp = rnd.sample(range(3), 2)
            port = pp + 16 * outp
            vid1, vid2, sid = rnd.randrange(1, 4095), rnd.randrange(1, 4095), rnd.getrandbits(16)
            if kind == 'VLAN':
                first = itf(0, port, 2, vid=vid1)
            elif kind == 'stacked VLAN':
                first = itf(0, itf(1, port, 2, vid=vid2), 2, vid=vid1)
            elif kind == 'PPPoE':
                first = itf(0, port, 4, sid=sid)
            else:
                first = itf(0, itf(1, port, 2, vid=vid2), 4, sid=sid)
            sa, da, sp, dp = rnd.getrandbits(32), rnd.getrandbits(32), rnd.randrange(1024, 65536), rnd.randrange(1, 65536)
            gw = bytes(rnd.getrandbits(8) & (0xfe if i == 0 else 0xff) for i in range(6))
            hsh, ttl = rnd.getrandbits(20), rnd.randrange(2, 255)
            payload = bytes(rnd.getrandbits(8) for _ in range(rnd.choice((0, 30, 400, 1200))))
            l4 = struct.pack('>HHHH', sp, dp, 8 + len(payload), 0)
            ip = struct.pack('>BBHHHBBHII', 0x45, 0, 28 + len(payload), rnd.getrandbits(16), 0x4000, ttl, 17, 0, sa, da)
            ip = ip[:10] + struct.pack('>H', (~fold(wsum(ip))) & 0xffff) + ip[12:]
            frame = host_mac + bytes([2, 4, 4, 4, 4, 4]) + b'\x08\x00' + ip + l4 + payload
            e = bytearray(128)
            struct.pack_into('>IIHHBBH', e, 0, 0, 1, sp, dp, 17, inp, hsh & 0xffff)
            struct.pack_into('>II', e, 16, sa, da)
            struct.pack_into('>IIHH', e, 32, da, sa, dp, sp)
            struct.pack_into('>I6sH', e, 48, first, gw, 1500)
            struct.pack_into('>HH', e, 72, 0x0100, 0)
            b.ddr[TABLE - DDR_BASE:TABLE - DDR_BASE + ((mask + 1) << 7)] = bytes((mask + 1) << 7)
            bucket = TABLE - DDR_BASE + ((hsh & mask) << 7)
            b.ddr[bucket:bucket + 128] = e
            out, seen = b.rx(frame, inp, PARSE_IPV4_HASHED, hsh)
            # ---- the forwarded IP packet, then the encapsulation the standards prescribe
            nip = ip[:8] + bytes([ttl - 1]) + ip[9:10] + b'\0\0' + ip[12:]
            nip = nip[:10] + struct.pack('>H', (~fold(wsum(nip))) & 0xffff) + nip[12:]
            inner = nip + l4 + payload
            if kind == 'VLAN':
                l2 = struct.pack('>HHH', 0x8100, vid1, 0x0800)
            elif kind == 'stacked VLAN':
                l2 = struct.pack('>HHHHH', 0x8100, vid2, 0x8100, vid1, 0x0800)
            elif kind == 'PPPoE':
                l2 = struct.pack('>HBBHHH', 0x8864, 0x11, 0, sid, len(inner) + 2, 0x0021)
            else:
                l2 = struct.pack('>HHHBBHHH', 0x8100, vid2, 0x8864, 0x11, 0, sid, len(inner) + 2, 0x0021)
            exp = gw + macs[outp] + l2 + inner
            if out is None or out[0] != outp:
                note('via %s: leaves on the underlying port' % kind, False, 'out %s; functions %s' % (out and out[0], sorted(seen)[:10]))
                continue
            note('via %s: leaves on the underlying port' % kind, True)
            note('via %s: frame equals the standard encapsulation' % kind, out[2] == exp,
                 '\n      got %s\n      exp %s' % (out[2][:48].hex(), exp[:48].hex()))

    # ---- fragmentation: a routed packet larger than the route MTU without DF.
    #      Checked by reassembling as RFC 791 says and comparing with the packet a router would forward.
    print('IPv4 fragmentation on the fast path:')
    nfr = {}
    kept_id, new_ids = 0, []
    for _ in range(120):
        inp, outp = rnd.sample(range(3), 2)
        sa, da, sp, dp = rnd.getrandbits(32), rnd.getrandbits(32), rnd.randrange(1024, 65536), rnd.randrange(1, 65536)
        gw = bytes(rnd.getrandbits(8) & (0xfe if i == 0 else 0xff) for i in range(6))
        hsh, ttl, ident = rnd.getrandbits(20), rnd.randrange(2, 255), rnd.getrandbits(16)
        mtu = rnd.choice((200, 400, 576, 800, 1006, 1280))
        plen = rnd.randrange(mtu, 1473)                              # UDP payload; the IP packet exceeds the MTU
        payload = bytes(rnd.getrandbits(8) for _ in range(plen))
        l4 = struct.pack('>HHHH', sp, dp, 8 + plen, 0)
        ip = struct.pack('>BBHHHBBHII', 0x45, 0, 28 + plen, ident, 0, ttl, 17, 0, sa, da)
        ip = ip[:10] + struct.pack('>H', (~fold(wsum(ip))) & 0xffff) + ip[12:]
        frame = host_mac + bytes([2, 5, 5, 5, 5, 5]) + b'\x08\x00' + ip + l4 + payload
        e = bytearray(128)
        struct.pack_into('>IIHHBBH', e, 0, 0, 1, sp, dp, 17, inp, hsh & 0xffff)
        struct.pack_into('>II', e, 16, sa, da)
        struct.pack_into('>IIHH', e, 32, da, sa, dp, sp)
        struct.pack_into('>I6sH', e, 48, pp + 16 * outp, gw, mtu)
        struct.pack_into('>HH', e, 72, 0x0100, 0)
        b.ddr[TABLE - DDR_BASE:TABLE - DDR_BASE + ((mask + 1) << 7)] = bytes((mask + 1) << 7)
        bucket = TABLE - DDR_BASE + ((hsh & mask) << 7)
        b.ddr[bucket:bucket + 128] = e
        out, seen = b.rx(frame, inp, PARSE_IPV4_HASHED, hsh)
        want = -(-(8 + plen) // ((mtu - 20) & ~7))                   # fragments a router needs
        frags = [(p, u) for p, q, u in b.queued] + ([(out[0], out[2])] if out else [])
        if want > 5:
            note('needs more than 5 fragments: nothing is sent', not frags, '%d units' % len(frags))
            continue
        nfr[len(frags)] = nfr.get(len(frags), 0) + 1
        ok = len(frags) == want and all(p == outp for p, _ in frags)
        note('fragmented: expected number of fragments, all on the route\'s port', ok, 'want %d got %d' % (want, len(frags)))
        if not ok:
            continue
        ok_l2 = all(u[:14] == gw + macs[outp] + b'\x08\x00' for _, u in frags)
        note('fragmented: every fragment has the Ethernet header', ok_l2)
        ids, data, expect_off, ok_h, ok_size = set(), b'', 0, True, True
        for i, (_, u) in enumerate(frags):
            h = u[14:34]
            tot, fid, fo = struct.unpack('>HHH', h[2:8])
            ids.add(fid)
            ok_h &= fold(wsum(h)) == 0xffff and h[0] == 0x45 and h[8] == ttl - 1 and h[9] == 17 and h[12:20] == ip[12:20]
            ok_h &= (fo & 0x1fff) * 8 == expect_off and bool(fo & 0x2000) == (i < len(frags) - 1) and not fo & 0x4000
            ok_size &= tot <= mtu and tot == len(u) - 14 and (i == len(frags) - 1 or (tot - 20) % 8 == 0)
            data += u[34:]
            expect_off += tot - 20
        note('fragmented: headers valid (checksum, TTL - 1, offsets contiguous, MF on all but the last)', ok_h)
        note('fragmented: one identification for all, each fragment within the MTU', len(ids) == 1 and ok_size)
        kept_id += ids == {ident}
        new_ids.append(min(ids))
        note('fragmented: reassembled payload equals the original', data == l4 + payload, '%d vs %d bytes' % (len(data), 8 + plen))
    print('   fragments per packet: %s' % dict(sorted(nfr.items())))
    print('   packets whose fragments keep the sender\'s identification: %d of %d; identifications used: %s ...'
          % (kept_id, len(new_ids), new_ids[:8]))
    note('fragmented: TX header of every queued fragment agrees with its record', b.queued_hdr_ok)

    # ---- QoS marking from the connection entry. The 16-bit field at +64 (DWARF bit-fields, MSB first):
    #      set_vlan_pbits:1, dscp_mark_value:6, dscp_mark_flag:1, vlan_pbits:3, queue:5.
    #      Expected: DS field = the mark, ECN bits kept (RFC 2474 / RFC 3168); PCP of the VLAN tag = vlan_pbits
    #      when set_vlan_pbits; TMU queue = queue once the host has switched QoS on for the port.
    print('QoS marking on the fast path:')
    for i in range(3):
        m.wr(m.sym['g_qos_enable'] + i, 1, 1)
    queues = {}
    for n in range(160):
        v6 = n >= 100
        inp, outp = rnd.sample(range(3), 2)
        port = pp + 16 * outp
        vid = rnd.randrange(1, 4095)
        first = itf(0, port, 2, vid=vid)
        set_pb, dscp, dflag, pbits, queue = rnd.getrandbits(1), rnd.getrandbits(6), rnd.getrandbits(1), rnd.getrandbits(3), rnd.getrandbits(5) & 15
        mark = (set_pb << 15) | (dscp << 9) | (dflag << 8) | (pbits << 5) | queue
        sp, dp = rnd.randrange(1024, 65536), rnd.randrange(1, 65536)
        gw = bytes(rnd.getrandbits(8) & (0xfe if i == 0 else 0xff) for i in range(6))
        hsh, ttl, tos = rnd.getrandbits(20), rnd.randrange(2, 255), rnd.getrandbits(8)
        payload = bytes(rnd.getrandbits(8) for _ in range(rnd.choice((0, 30, 400))))
        l4 = struct.pack('>HHHH', sp, dp, 8 + len(payload), 0x1111)
        e = bytearray(128)
        if v6:
            sa, da = (bytes(rnd.getrandbits(8) for _ in range(16)) for _ in range(2))
            flow = rnd.getrandbits(20)
            ip = struct.pack('>IHBB', (6 << 28) | (tos << 20) | flow, len(l4) + len(payload), 17, ttl) + sa + da
            frame = host_mac + bytes([2, 6, 6, 6, 6, 6]) + b'\x86\xdd' + ip + l4 + payload
            struct.pack_into('>IIHHBBH', e, 0, 0, 1, sp, dp, 17, inp, hsh & 0xffff)
            e[16:32], e[32:48] = sa, da
            struct.pack_into('>H', e, 66, 0x4)
            ntos = ((dscp << 2) | (tos & 3)) if dflag else tos
            nip = struct.pack('>IHBB', (6 << 28) | (ntos << 20) | flow, len(l4) + len(payload), 17, ttl - 1) + sa + da
            et = 0x86dd
        else:
            sa, da = rnd.getrandbits(32), rnd.getrandbits(32)
            ip = struct.pack('>BBHHHBBHII', 0x45, tos, 28 + len(payload), rnd.getrandbits(16), 0x4000, ttl, 17, 0, sa, da)
            ip = ip[:10] + struct.pack('>H', (~fold(wsum(ip))) & 0xffff) + ip[12:]
            frame = host_mac + bytes([2, 6, 6, 6, 6, 6]) + b'\x08\x00' + ip + l4 + payload
            struct.pack_into('>IIHHBBH', e, 0, 0, 1, sp, dp, 17, inp, hsh & 0xffff)
            struct.pack_into('>II', e, 16, sa, da)
            struct.pack_into('>IIHH', e, 32, da, sa, dp, sp)
            struct.pack_into('>HH', e, 72, 0x0100, 0)
            ntos = ((dscp << 2) | (tos & 3)) if dflag else tos
            nip = ip[:1] + bytes([ntos]) + ip[2:8] + bytes([ttl - 1]) + ip[9:10] + b'\0\0' + ip[12:]
            nip = nip[:10] + struct.pack('>H', (~fold(wsum(nip))) & 0xffff) + nip[12:]
            et = 0x0800
        struct.pack_into('>I6sH', e, 48, first, gw, 1500)
        struct.pack_into('>H', e, 64, mark)
        b.ddr[TABLE - DDR_BASE:TABLE - DDR_BASE + ((mask + 1) << 7)] = bytes((mask + 1) << 7)
        bucket = TABLE - DDR_BASE + ((hsh & mask) << 7)
        b.ddr[bucket:bucket + 128] = e
        out, seen = b.rx(frame, inp, PARSE_IPV6_HASHED if v6 else PARSE_IPV4_HASHED, hsh)
        fam = 'IPv6' if v6 else 'IPv4'
        if out is None or out[0] != outp:
            note('QoS %s: forwarded' % fam, False, 'out %s' % (out and out[0]))
            continue
        unit = out[2]
        tci, = struct.unpack('>H', unit[14:16])
        note('QoS %s: packet equals the forwarded one with the DS field as marked' % fam,
             unit[:12] == gw + macs[outp] and unit[12:14] == b'\x81\x00' and unit[16:18] == struct.pack('>H', et)
             and unit[18:] == nip + l4 + payload, 'dflag %d dscp %d tos %#x: %s' % (dflag, dscp, tos, unit[18:40].hex()))
        note('QoS %s: VLAN id kept; PCP = vlan_pbits when set_vlan_pbits, else 0' % fam,
             tci & 0xfff == vid and (tci >> 13) == (pbits if set_pb else 0), 'tci %#x set %d pbits %d' % (tci, set_pb, pbits))
        note('QoS %s: TMU queue = the entry\'s queue' % fam, out[1] == queue, 'queue %d, entry says %d' % (out[1], queue))
        queues[out[1]] = queues.get(out[1], 0) + 1
    print('   TMU queues used: %s' % sorted(queues))
    for i in range(3):
        m.wr(m.sym['g_qos_enable'] + i, 1, 0)

    nbad = 0
    for k, (n, x) in sorted(res.items()):
        print('   %-58s %4d  %s' % (k, n, 'ok' if not x else '%d WRONG' % x))
        nbad += x
    for x in bad:
        print('   problem:', x)
    print('functions entered: %s' % ' '.join(sorted(b.entered)))
    return nbad


if __name__ == '__main__':
    sys.exit(main() != 0)
