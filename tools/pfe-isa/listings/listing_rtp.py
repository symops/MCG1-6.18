#!/usr/bin/env python3
"""RTP relay across the PEs, executed. Part 1 (2026-11-11): the class side - a UDP packet for a
local RTP socket is found by SOCKET4_find_entry and handed towards the UTIL PE.

Host model on the class PE: fast forwarding on; `sock4_cache[128]` (PE-local memory, 0xc3011000)
pointing at a `_tSockEntry` in DDR (layout from the DWARF) whose owner type is 1 (RTP relay).

What leaves the class PE is decoded with the images' own DWARF type for this hand-off,
`util_rx_hdr_t` (24 bytes in front of the frame, ending 8-aligned):
    mtd_flags:16, packet_type:8, rcv_phyno:4, data_offset:4, word[3], magic_num (u64)
and checked for consistency: packet type 2 (the RTP channel), the input port, data_offset = the
padding between header and frame, the three words = socket id and the L3 / L4 header offsets,
and the frame itself untouched.

usage: listing_rtp.py     (exit status 0 = as expected)
"""
import random
import struct
import sys

import os

from listing_fastpath import DDR_BASE, PARSE_IPV4_HASHED, Bench, fold, wsum
from listing_interp import Machine

SOCK = DDR_BASE + 0xe0000
MAGIC = 0xffd8ffe000104a46


def sock4_hash(daddr, dport, proto):
    """chain selector of SOCKET4_find_entry (rotate-left 7 of the address, port << 11, fold)"""
    h = (((daddr << 7) | (daddr >> 25)) + (dport << 11)) & 0xffffffff
    h = (h + proto + (h >> 16)) & 0xffffffff
    return (h ^ (h >> 8)) & 0x7f


def setup_class():
    b = Bench()
    m = b.m
    m.wr(m.sym['gFppGlobals'] + 84, 1, 1)
    return b


def add_socket(b, slot, sock_id, saddr, sport, daddr, dport, owner_type=1):
    m = b.m
    a = SOCK + 0x80 * slot
    e = bytearray(0x80)
    struct.pack_into('>IIIIHBBIHHHBBHHII', e, 0, 1, a, 0, 0, sock_id, 0, 0, 0x1234, owner_type, sport, dport, 17, 1, 0, 0, saddr, daddr)
    b.ddr[a - DDR_BASE:a - DDR_BASE + 0x80] = e
    m.wr(m.sym['sock4_cache'] + 4 * sock4_hash(daddr, dport, 17), 4, a)
    return a


def class_to_util(b, frame, port, hsh=0x321):
    """feed one frame to the class PE; returns (phy, queue, unit) of what it transmits, and the functions entered"""
    return b.rx(frame, port, PARSE_IPV4_HASHED, hsh)


def rtp_frame(rnd, saddr, sport, daddr, dport, seq, ts, ssrc, plen=160):
    rtp = struct.pack('>BBHII', 0x80, 0, seq, ts, ssrc) + bytes(rnd.getrandbits(8) for _ in range(plen))
    udp = struct.pack('>HHHH', sport, dport, 8 + len(rtp), 0)
    ph = struct.pack('>IIBBH', saddr, daddr, 0, 17, len(udp) + len(rtp))
    udp = udp[:6] + struct.pack('>H', (~fold(wsum(ph) + wsum(udp + rtp))) & 0xffff or 0xffff)
    ip = struct.pack('>BBHHHBBHII', 0x45, 0xb8, 20 + len(udp) + len(rtp), rnd.getrandbits(16), 0x4000, 64, 17, 0, saddr, daddr)
    ip = ip[:10] + struct.pack('>H', (~fold(wsum(ip))) & 0xffff) + ip[12:]
    return bytes([2, 0, 0, 0, 0, 0xaa]) + bytes([2, 7, 7, 7, 7, 7]) + b'\x08\x00' + ip + udp + rtp


def class_unit_to_ddr(b, slot):
    """what the class TX hardware does with a descriptor: the DMEM-held head of the unit is written to
    DDR; returns the DDR address of the unit (its 8-byte TX header first)"""
    m = b.m
    d = b.txd[slot]
    nd, ha, da = m.rd(d + 1, 1), m.rd(d + 2, 2), m.rd32(d + 4)
    b.ddr[da - DDR_BASE:da - DDR_BASE + nd] = m.mem[ha:ha + nd]
    return da


class UtilBench:
    """the UTIL image from its entry, sharing the DDR array of a class bench.
    Devices: the input queue (0xc103000c non-empty flag, 0xc1030008 dequeue), two EFET copy blocks
    (0xc1040000 and 0xc1060000), LMEM (CBUS 0x300000, as memory), BMU1 allocation (0xc0240030),
    the class PE's input register (0xc0320010, captured), the cycle counter."""

    LMEM = 0xc0300000

    def __init__(self, ddr):
        cache = 'listing_util.txt'
        m = self.m = Machine('util', pe_id=10, listing=open(cache).read() if os.path.exists(cache) else None)
        self.ddr = ddr
        self.lmem = bytearray(0x10000)
        m.regions.append((DDR_BASE, ddr))
        m.regions.append((self.LMEM, self.lmem))
        self.rxq, self.to_class, self.freed, self.nb = [], [], [], 0
        self.to_tmu = []
        m.hw_read[0xc103000c] = lambda mm: 1 if self.rxq else 0
        m.hw_read[0xc1030008] = lambda mm: self.rxq.pop(0)
        m.hw_read[0xc100000c] = lambda mm: (0x6afd06ff + (mm.steps + 1000) % 0x9502f900) & 0xffffffff     # ~P + cycles into the period
        m.hw_read[0xc0240030] = self.bmu1
        m.hw_write[0xc0320010] = lambda mm, v: self.to_class.append(v)
        m.hw_write[0xc0250034] = lambda mm, v: self.freed.append(v)
        for base in (0xc1040000, 0xc1060000):
            m.hw[base + 12] = 1
            m.hw_write[base] = (lambda base: lambda mm, a0: self.efet(base, a0))(base)
        a0 = m.target(m.fn['util_main'])
        nxt = min(a for a in m.fn.values() if a > m.fn['util_main'])
        back = [(a, int(m.ins[a].split()[1], 16)) for a in m.addrs if a0 <= a < nxt and m.ins[a].startswith('JMP ')
                and int(m.ins[a].split()[1], 16) < a]
        self.head = m.target(max(back)[1])              # target of the LAST backward jump = head of the main loop
        self.pc = m.run_to(m.start('util_main'), self.head, max_steps=10 ** 8)
        for _ in range(3):                              # let the software timers catch up
            self.one_pass()

    def bmu1(self, mm):
        self.nb += 1
        return self.LMEM + 0x80 * (self.nb % 256)

    def view(self, a, n):
        if a < 0x2000:
            return self.m.mem, a
        for base, buf in reversed(self.m.regions):
            if base <= a and a + n <= base + len(buf):
                return buf, a - base
        raise AssertionError('EFET address %#x' % a)

    def efet(self, base, a0):
        m = self.m
        ctl, a8 = m.hw[base + 4], m.hw[base + 8]
        n, d = ctl & 0x3ff, (ctl >> 16) & 1
        src, dst = (a8, a0) if d else (a0, a8)
        sb, so = self.view(src, n)
        if dst == 0xc0310008:                           # TMU_PHY_INQ_PKTPTR: {DDR address, port, queue, length}
            addr, port, queue, ln = struct.unpack('>IBBH', bytes(sb[so:so + 8]))
            off = self.ddr[addr - DDR_BASE]             # data offset in the TX header the record points at
            self.to_tmu.append((addr, off, ln, port, queue))
            return
        db, do = self.view(dst, n)
        db[do:do + n] = sb[so:so + n]

    def one_pass(self):
        self.pc = self.m.run_to(self.pc, self.head, max_steps=10 ** 8)

    def table(self, name, index, addr):
        self.m.wr(self.m.sym[name] + 4 * index, 4, addr)

    def add_flow(self, addr, ingress, egress):
        e = bytearray(400)
        struct.pack_into('>IIIHHB', e, 0, 1, addr, 0, ingress, egress, 1)        # flags, dma_addr, next, ids, state = active
        self.ddr[addr - DDR_BASE:addr - DDR_BASE + 400] = e
        self.table('rtpflow_cache', ((ingress >> 8) ^ (ingress & 0xff)) & 0xff, addr)

    def add_socket(self, addr, sock_id, saddr, sport, daddr, dport, nextid=0):
        e = bytearray(200)
        struct.pack_into('>IIIIHBBIHHHBBHHII', e, 0, 1, addr, 0, nextid, sock_id, 0, 0, 0, 1, sport, dport, 17, 1, 0, 0, saddr, daddr)
        self.ddr[addr - DDR_BASE:addr - DDR_BASE + 200] = e
        return addr


def class_from_util(b, msg, parse=0, hsh=0):
    """deliver a UTIL->class message (the 128-byte LMEM buffer) into the class PE's next PBUF slot the way
    the hardware does - class_rx_hdr_t at the RX header position, the data behind it - and run one pass.
    Returns (phy, queue, frame) of what the class PE transmits, or None, and the functions entered."""
    m = b.m
    slot = m.rd32(m.sym['pbuf_i'])
    h = b.rxh[slot]
    base = h & ~0xff
    m.mem[base:base + 0x100] = bytes(0x100)
    m.mem[h:h + 128] = msg[:128]
    m.wr(base + 16 + 12, 4, parse)                     # hardware parse word and flow hash for this packet
    m.wr(base + 16 + 20, 4, hsh)
    m.hw[0xc1020000] = m.hw.get(0xc1020000, 0) | b.mask[slot]
    cls = type(m)
    o_step = cls.step
    seen = set()

    def step(mm, pc):
        if mm is m and pc in b.ent:
            seen.add(b.ent[pc])
        return o_step(mm, pc)

    cls.step = step
    try:
        b.pc = m.run_to(b.pc, b.head, max_steps=10 ** 8)
    finally:
        cls.step = o_step
    d = b.txd[slot]
    if not m.rd(d, 1):
        return None, seen
    nd, ha, da = m.rd(d + 1, 1), m.rd(d + 2, 2), m.rd32(d + 4)
    off, _, ln, act, queue = struct.unpack('>BBHBB', bytes(m.mem[ha:ha + 6]))
    unit = (bytes(m.mem[ha:ha + nd]) + bytes(b.ddr[da - DDR_BASE + nd:da - DDR_BASE + off + ln]))[off:off + ln]
    return (act & 15, queue, unit), seen


def add_class_egress_socket(b, addr, sock_id, remote, rport, local, lport, itf, dstmac):
    """class-side record of the egress socket: found by id in sockid_cache (PE-local memory)"""
    m = b.m
    e = bytearray(0x80)
    struct.pack_into('>IIIIHBBIHHHBBHHII', e, 0, 1, addr, 0, 0, sock_id, 0, 0, 0, 1, rport, lport, 17, 1, 0, 0xffff, remote, local)
    struct.pack_into('>I6sH', e, 44, itf, dstmac, 1500)
    b.ddr[addr - DDR_BASE:addr - DDR_BASE + 0x80] = e
    m.wr(m.sym['sockid_cache'] + 4 * (sock_id & 0x7f), 4, addr)


def decode_util_hdr(unit):
    """split a class->UTIL unit into (header fields, frame); the header ends where the frame starts"""
    w0, = struct.unpack('>I', unit[:4])
    pad = w0 & 0xf
    h = dict(mtd_flags=w0 >> 16, packet_type=(w0 >> 8) & 0xff, rcv_phyno=(w0 >> 4) & 0xf, data_offset=pad,
             words=struct.unpack('>III', unit[4:16]), magic=struct.unpack('>Q', unit[16:24])[0])
    return h, unit[24 + pad:]


def main():
    rnd = random.Random(2026111117)
    b = setup_class()
    res, bad = {}, []

    def note(key, ok, what=''):
        n, x = res.get(key, (0, 0))
        res[key] = (n + 1, x + (not ok))
        if not ok and len(bad) < 6:
            bad.append('%s: %s' % (key, what))

    pads = set()
    for i in range(120):
        saddr, daddr = rnd.getrandbits(32), rnd.getrandbits(32)
        sport, dport, sid = rnd.randrange(1024, 65536) & ~1, rnd.randrange(1024, 65536) & ~1, rnd.randrange(1, 1000)
        m = b.m
        m.mem_lmem = None
        # one socket in the table at a time
        base = m.sym['sock4_cache']
        for k in range(128):
            m.wr(base + 4 * k, 4, 0)
        add_socket(b, 0, sid, saddr, sport, daddr, dport)
        port = rnd.randrange(3)
        frame = rtp_frame(rnd, saddr, sport, daddr, dport, i, 160 * i, 0x11223344, plen=rnd.choice((20, 160, 400, 1200)))
        out, seen = class_to_util(b, frame, port)
        ok = out is not None and 'M_RTP_RELAY_process_packet' in seen
        note('found by the socket lookup and handed to the RTP channel', ok, 'out %s; %s' % (out and out[0], sorted(x for x in seen if x.startswith(('M_', 'SOCK')))))
        if not ok:
            continue
        phy, queue, unit = out
        h, fr = decode_util_hdr(unit)
        pads.add(h['data_offset'])
        note('sent on TMU-3 queue 2 (the UTIL PE\'s RTP queue)', (phy, queue) == (3, 2), 'PHY %d queue %d' % (phy, queue))
        note('util_rx_hdr_t: packet_type 2, rcv_phyno = input port, magic number', (h['packet_type'], h['rcv_phyno'], h['magic']) == (2, port, MAGIC),
             '%s' % h)
        note('util_rx_hdr_t: words = socket id, L3 offset 14, L4 offset 34', (h['words'][0] >> 16, h['words'][1], h['words'][2]) == (sid, 14, 34),
             'words %s' % [hex(x) for x in h['words']])
        note('frame behind the header is the received frame, untouched', fr == frame, '%d vs %d bytes' % (len(fr), len(frame)))
    print('data_offset values seen (padding between the 24-byte header and the frame): %s' % sorted(pads))

    # a packet for the same address/port from another source: the socket is connected, so no match
    saddr, daddr, sport, dport = 0x0a000001, 0x0a000002, 4000, 5000
    base = b.m.sym['sock4_cache']
    for k in range(128):
        b.m.wr(base + 4 * k, 4, 0)
    add_socket(b, 0, 7, saddr, sport, daddr, dport)
    frame = rtp_frame(rnd, 0x0a000009, sport, daddr, dport, 1, 160, 1)
    out, seen = class_to_util(b, frame, 0)
    what = 'dropped (free_packet), nothing sent' if out is None and 'free_packet' in seen else \
        'to the host' if out is not None and out[0] == 3 and out[1] != 2 else 'relayed' if out is not None else 'nothing'
    print('packet from another source address to a connected socket\'s address and port -> %s' % what)
    note('other source: not relayed to the UTIL PE', 'M_RTP_RELAY_process_packet' not in seen)

    # ---- part 2: the UTIL PE takes such a unit
    print('part 2: the UTIL PE')
    u = UtilBench(b.ddr)
    um = u.m
    FLOW, S_IN, S_OUT = DDR_BASE + 0xe8000, DDR_BASE + 0xe9000, DDR_BASE + 0xe9800
    seen_hdr = {}
    for i in range(60):
        saddr, daddr = rnd.getrandbits(32), rnd.getrandbits(32)
        sport, dport = rnd.randrange(1024, 65536) & ~1, rnd.randrange(1024, 65536) & ~1
        in_id = rnd.randrange(1, 0x7f)
        out_id = 0x80 | (in_id ^ 0x55)                 # egress socket: another bucket of sockid_cache
        base = b.m.sym['sock4_cache']
        for k in range(128):
            b.m.wr(base + 4 * k, 4, 0)
        add_socket(b, 0, in_id, saddr, sport, daddr, dport)
        for name, n in (('rtpflow_cache', 256), ('sockid_cache', 128)):
            um.mem[um.sym[name]:um.sym[name] + 4 * n] = bytes(4 * n)
        u.add_flow(FLOW, in_id, out_id)
        u.table('sockid_cache', in_id & 0x7f, u.add_socket(S_IN, in_id, saddr, sport, daddr, dport))
        u.table('sockid_cache', out_id & 0x7f, u.add_socket(S_OUT, out_id, 0xc0a80001, 20000, 0xc0a80002, 30000))
        port = rnd.randrange(3)
        frame = rtp_frame(rnd, saddr, sport, daddr, dport, 100 + i, 160 * i, 0x55667788, plen=rnd.choice((20, 160, 400, 1200)))
        slot = b.m.rd32(b.m.sym['pbuf_i'])
        out, seen = class_to_util(b, frame, port)
        da = class_unit_to_ddr(b, slot)
        u.to_class, u.freed = [], []
        drop0 = um.rd32(um.sym['pe_status'] + 16)
        u.rxq.append(da)
        for _ in range(4):
            u.one_pass()
            if u.to_class:
                break
        ok = len(u.to_class) == 1 and um.rd32(um.sym['pe_status'] + 16) == drop0
        note('UTIL: unit accepted, relayed towards the class PE (one message, nothing dropped)', ok,
             'messages %d, drops +%d, freed %s' % (len(u.to_class), um.rd32(um.sym['pe_status'] + 16) - drop0, [hex(x) for x in u.freed]))
        if not ok:
            continue
        lb = u.to_class[0]
        msg = bytes(u.lmem[lb - u.LMEM:lb - u.LMEM + 128])
        w0, ln, st, w8, w12 = struct.unpack('>IHHII', msg[:16])
        note('UTIL -> class: class_rx_hdr_t = {the packet\'s DDR buffer, length, 0x8000 | port << 11, 0x0f800000, 0}',
             (w0, st, w8, w12) == (da & ~0x7ff, 0x8000 | (port << 11), 0x0f800000, 0), '%08x %04x %04x %08x %08x' % (w0, ln, st, w8, w12))
        # the message for the class PE sits behind the 96 data bytes of the LMEM copy (lmem_trailer_t):
        # { u8 type; u8 offset; u16 mtd_flags; u16 l4offset; u16 socket id; u8 keep_hdr; pad; u32 checksum delta }
        held = min(96, len(frame))                         # frame bytes present in the copy
        toff = 16 + ((held + 3) & ~3)
        ty, off, fl, l4o, sid, keep, delta = struct.unpack('>BBHHHB3xI', msg[toff:toff + 16])
        note('UTIL -> class: trailer = type 2, L4 offset 34, the EGRESS socket id, keep_hdr 1, delta 0',
             (ty, l4o, sid, keep, delta) == (2, 34, out_id, 1, 0), 'type %d l4 %d sid %#x (want %#x) keep %d delta %#x' % (ty, l4o, sid, out_id, keep, delta))
        note('UTIL -> class: length = frame + 16, the copy starts with the frame', ln == len(frame) + 16 and msg[16:16 + held] == frame[:held])
        seen_hdr.setdefault((ln - len(frame), msg[16:16 + 14] == frame[:14]), 0)
        seen_hdr[(ln - len(frame), msg[16:16 + 14] == frame[:14])] += 1
        last_unit = (lb, msg, frame, out_id, port, da)

        # ---- part 3: the class PE takes the message and sends the relayed packet
        outp = rnd.randrange(3)
        remote, local = rnd.getrandbits(32), rnd.getrandbits(32)
        rport, lport = rnd.randrange(1024, 65536) & ~1, rnd.randrange(1024, 65536) & ~1
        gw = bytes(rnd.getrandbits(8) & (0xfe if j == 0 else 0xff) for j in range(6))
        cm = b.m
        cpp = cm.sym['phy_port']
        for j in range(3):
            cm.mem[cpp + 16 * j + 8:cpp + 16 * j + 14] = bytes([2, 0, 0, 0, 0, 0x10 + j])
            cm.wr(cpp + 16 * j + 14, 1, j)
        base = cm.sym['sockid_cache']
        for k in range(128):
            cm.wr(base + 4 * k, 4, 0)
        add_class_egress_socket(b, DDR_BASE + 0xea000, out_id, remote, rport, local, lport, cpp + 16 * outp, gw)
        out3, seen3 = class_from_util(b, msg)
        ok = out3 is not None and out3[0] == outp and 'IPv4_send_rtp_packet' in seen3
        note('class: relayed packet leaves on the egress socket\'s port', ok,
             'out %s; %s' % (out3 and out3[0], sorted(x for x in seen3 if x.startswith(('M_', 'IPv4', 'SOCK')))))
        if not ok:
            continue
        f3 = out3[2]
        oip, oudp, ortp = frame[14:34], frame[34:42], frame[42:]
        note('class: Ethernet header = next hop, port MAC, 0x0800', f3[:14] == gw + bytes([2, 0, 0, 0, 0, 0x10 + outp]) + b'\x08\x00', f3[:14].hex())
        nip = f3[14:34]
        note('class: IP header = the original with source = socket\'s local, destination = its remote address; checksum valid',
             nip[:10] == oip[:10] and nip[12:20] == struct.pack('>II', local, remote) and fold(wsum(nip)) == 0xffff, nip.hex())
        nudp = f3[34:42]
        note('class: UDP ports = socket\'s local -> remote; length kept', nudp[:6] == struct.pack('>HH', lport, rport) + oudp[4:6], nudp.hex())
        ph = struct.pack('>IIBBH', local, remote, 0, 17, len(f3) - 34)
        note('class: UDP checksum valid over the relayed packet', fold(wsum(ph) + wsum(f3[34:])) == 0xffff)
        note('class: RTP header and payload untouched', f3[42:] == ortp, '%d vs %d bytes' % (len(f3) - 42, len(ortp)))
    print('   (length field - frame length, "the LMEM copy starts with the frame\'s Ethernet header"): %s' % seen_hdr)
    lb, msg, frame, out_id, port, da = last_unit
    print('   last message, first 64 bytes: %s' % msg[:64].hex())
    print('   last message, bytes 64-127:   %s' % msg[64:].hex())

    # ---- take-over: one flow kept across packets, the UTIL PE rewrites SSRC, sequence number and timestamp.
    #      Checked: the relayed packet's UDP checksum is valid although the RTP header changed (the incremental
    #      correction travels UTIL -> class as `delta`); SSRC = the configured one; the output numbering is the
    #      configured base plus the input's own steps, so gaps in the input stay gaps of the same size.
    print('take-over (SSRC, sequence, timestamp rewritten by the UTIL PE):')
    saddr, daddr, sport, dport, in_id, out_id = 0x0a000001, 0x0a000002, 4000, 5000, 0x21, 0x80 | 0x52
    remote, local, rport, lport, outp = 0xc0a80105, 0xc0a80101, 6000, 7000, 2
    NEW_SSRC, SEQ0, TS0 = 0xcafe0001, 5000, 1_000_000
    base = b.m.sym['sock4_cache']
    for k in range(128):
        b.m.wr(base + 4 * k, 4, 0)
    add_socket(b, 0, in_id, saddr, sport, daddr, dport)
    for name, n in (('rtpflow_cache', 256), ('sockid_cache', 128)):
        um.mem[um.sym[name]:um.sym[name] + 4 * n] = bytes(4 * n)
    u.add_flow(FLOW, in_id, out_id)
    struct.pack_into('>BBB', b.ddr, FLOW - DDR_BASE + 19, 1, 1, 1)          # SSRC_takeover, Seq_takeover, TS_takeover
    struct.pack_into('>III', b.ddr, FLOW - DDR_BASE + 24, NEW_SSRC, TS0, 0)  # SSRC, TimestampBase, TimeStampIncr
    struct.pack_into('>H', b.ddr, FLOW - DDR_BASE + 36, SEQ0)                # Seq
    u.table('sockid_cache', in_id & 0x7f, u.add_socket(S_IN, in_id, saddr, sport, daddr, dport))
    u.table('sockid_cache', out_id & 0x7f, u.add_socket(S_OUT, out_id, remote, rport, local, lport))
    cm = b.m
    base = cm.sym['sockid_cache']
    for k in range(128):
        cm.wr(base + 4 * k, 4, 0)
    gw = bytes([2, 0x33, 0x33, 0x33, 0x33, 0x33])
    add_class_egress_socket(b, DDR_BASE + 0xea000, out_id, remote, rport, local, lport, cm.sym['phy_port'] + 16 * outp, gw)
    seq, ts, rows, deltas = 100, 80_000, [], set()
    for i in range(40):
        step_seq = 1 if i % 7 else 3                                         # some packets "lost" before the relay
        if i:
            seq, ts = (seq + step_seq) & 0xffff, (ts + 160 * step_seq) & 0xffffffff
        frame = rtp_frame(rnd, saddr, sport, daddr, dport, seq, ts, 0x12345678, plen=rnd.choice((20, 160, 400)))
        slot = b.m.rd32(b.m.sym['pbuf_i'])
        out, seen = class_to_util(b, frame, 0)
        u.to_class = []
        u.rxq.append(class_unit_to_ddr(b, slot))
        for _ in range(4):
            u.one_pass()
            if u.to_class:
                break
        if not u.to_class:
            note('take-over: relayed', False, 'packet %d not answered by the UTIL PE' % i)
            continue
        lb = u.to_class[0]
        msg = bytes(u.lmem[lb - u.LMEM:lb - u.LMEM + 128])
        held = min(96, len(frame))
        deltas.add(struct.unpack('>I', msg[16 + ((held + 3) & ~3) + 12:16 + ((held + 3) & ~3) + 16])[0] != 0)
        out3, seen3 = class_from_util(b, msg)
        if out3 is None or out3[0] != outp:
            note('take-over: relayed', False, 'packet %d: class sent %s' % (i, out3 and out3[0]))
            continue
        note('take-over: relayed', True)
        f3 = out3[2]
        ph = struct.pack('>IIBBH', local, remote, 0, 17, len(f3) - 34)
        note('take-over: UDP checksum valid after the RTP header was rewritten', fold(wsum(ph) + wsum(f3[34:])) == 0xffff,
             'packet %d' % i)
        vpt, oseq, ots, ossrc = struct.unpack('>HHII', f3[42:54])
        note('take-over: SSRC = the configured one, first two RTP bytes and the payload untouched',
             ossrc == NEW_SSRC and f3[42:44] == frame[42:44] and f3[54:] == frame[54:])
        rows.append((seq, ts, oseq, ots))
    s0, t0, os0, ot0 = rows[0]
    note('take-over: output sequence = first output + (input - first input) for every packet',
         all((os_ - os0) & 0xffff == (s - s0) & 0xffff for s, _, os_, _ in rows), str(rows[:4]))
    note('take-over: output timestamp = first output + (input - first input) for every packet',
         all((ot - ot0) & 0xffffffff == (t_ - t0) & 0xffffffff for _, t_, _, ot in rows), str(rows[:4]))
    print('   first packet: input seq %d ts %d -> output seq %d ts %d   (configured base: seq %d, ts %d)' % (s0, t0, os0, ot0, SEQ0, TS0))
    print('   checksum delta in the UTIL -> class trailer was non-zero: %s' % sorted(deltas))

    nbad = 0
    for k, (n, x) in sorted(res.items()):
        print('   %-76s %4d  %s' % (k, n, 'ok' if not x else '%d WRONG' % x))
        nbad += x
    for x in bad:
        print('   problem:', x)
    return nbad


if __name__ == '__main__':
    sys.exit(main() != 0)
