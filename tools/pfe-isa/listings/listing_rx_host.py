#!/usr/bin/env python3
"""Run class:M_RX_process_packet for frames arriving on a GEM port, with the class PE in the state
the image starts in (nothing configured by a host: no routes, no bridge, no sockets), and look at
what is handed to the host.

Only send_to_output_port and free_packet are stubs. DDR and the EFET block are modelled as in
listing_lro.py. The header in front of each frame is decoded with the GPL driver's declaration
(drivers/net/ethernet/freescale/pfe/pfe_hif.h):
    struct hif_hdr { u8 client_id; u8 qNo; u16 client_ctrl; u16 client_ctrl1; };   little-endian

usage: listing_rx_host.py [-v]
"""
import os
import random
import struct
import sys

from listing_interp import Machine

DDR_BASE, DDR_SIZE = 0x03000000, 0x00200000
TXD = 0x00c0                    # TX descriptor of this PBUF slot (class_tx_desc_addr[0])
RXH = 0x0250                    # class RX header in "PBUF"; frame copy at +16, mtd.data = RXH - 80


def fold(s):
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return s


def wsum(b):
    if len(b) & 1:
        b += b'\0'
    return sum(struct.unpack('>%dH' % (len(b) // 2), b))


class Bench:
    def __init__(self):
        cache = 'listing_class.txt'
        m = self.m = Machine('class', pe_id=0, listing=open(cache).read() if os.path.exists(cache) else None)
        self.ddr = bytearray(DDR_SIZE)
        m.regions = [(DDR_BASE, self.ddr)]
        m.hw[0xc104000c] = 1
        m.hw_write[0xc1040000] = self.efet
        self.out = []
        m.stubs = {m.fn['send_to_output_port']: self.to_output_port,
                   m.fn['free_packet']: lambda mm: self.out.append(('free',))}
        self.n = 0

    def view(self, a, n):
        if a < 0x2000:
            return self.m.mem, a
        return self.ddr, a - DDR_BASE

    def efet(self, m, a0):
        ctl, a8 = m.hw[0xc1040004], m.hw[0xc1040008]
        n, d = ctl & 0x3ff, (ctl >> 16) & 1
        src, dst = (a8, a0) if d else (a0, a8)
        sb, so = self.view(src, n)
        db, do = self.view(dst, n)
        db[do:do + n] = sb[so:so + n]

    def to_output_port(self, m):
        phy, queue, hp, dst, hl, total = (m.r[i] for i in range(8, 14))
        hdr = bytes(m.mem[hp:hp + hl])
        o = dst + hl - DDR_BASE
        self.out.append(('host' if phy == 3 else 'phy%d' % phy, queue, hdr, bytes(self.ddr[o:o + total - hl])))

    def rx(self, frame, port, status2=0, parse=0):
        m = self.m
        buf = DDR_BASE + 0x800 * self.n
        self.n += 1
        data = RXH - 80
        o = buf - DDR_BASE + (data & 0xff) + 96
        wire = frame + b'\xde\xad\xbe\xef'              # the MAC hands over the FCS too; the firmware cuts 4 bytes
        self.ddr[o:o + len(wire)] = wire
        m.mem[RXH - 96:RXH + 0x180] = bytes(0x1e0)
        m.wr(RXH + 0, 4, buf)
        m.wr(RXH + 4, 2, len(wire))
        m.wr(RXH + 6, 2, port)                          # RX status: 0-2 = GEM port
        m.wr(RXH + 8, 4, status2)
        m.wr((RXH & ~0xff) + 16 + 12, 4, parse)        # hardware parse/status word of this buffer (mtd+20 -> +12)
        k = min(len(wire), 112)
        m.mem[RXH + 16:RXH + 16 + k] = wire[:k]
        m.wr(m.sym['pbuf_i'], 4, 0)
        m.wr(m.sym['class_rx_hdr_addr'], 4, RXH)
        self.out = []
        m.wr(m.sym['class_tx_desc_addr'], 4, TXD)
        m.mem[TXD:TXD + 8] = bytes(8)
        m.call('M_RX_process_packet', max_steps=10 ** 9)
        if m.rd(TXD, 1):
            self.out.append(self.tx_unit())
        return self.out

    def rx_from_host(self, hif, frame):
        """a unit from the host interface: the 6 header bytes the driver wrote, then the frame"""
        m = self.m
        buf = DDR_BASE + 0x800 * self.n
        self.n += 1
        unit = hif + frame
        o = buf - DDR_BASE + ((RXH - 80) & 0xff) + 96
        self.ddr[o:o + len(unit)] = unit
        m.mem[RXH - 96:RXH + 0x180] = bytes(0x1e0)
        m.wr(RXH + 0, 4, buf)
        m.wr(RXH + 4, 2, len(unit))
        m.wr(RXH + 6, 2, 3)                             # RX status 3: host interface
        k = min(len(unit), 112)
        m.mem[RXH + 16:RXH + 16 + k] = unit[:k]
        m.wr(m.sym['pbuf_i'], 4, 0)
        m.wr(m.sym['class_rx_hdr_addr'], 4, RXH)
        m.wr(m.sym['class_tx_desc_addr'], 4, TXD)
        m.mem[TXD:TXD + 8] = bytes(8)
        self.out = []
        m.call('M_RX_process_packet', max_steps=10 ** 9)
        if m.rd(TXD, 1):
            self.out.append(self.tx_unit())
        return self.out

    def tx_unit(self):
        """What M_PKT_TX_process_packet left for the hardware (its reading, module_tx.c:186-203):
        descriptor { u8 valid; u8 dmem_bytes; u16 dmem_addr; u32 ddr_addr } points at the TX header
        { u8 data_offset; u8 ddr_addr_low; u16 length; u8 act_phyno; u8 queue }; the first dmem_bytes of
        the unit are taken from DMEM, the rest from DDR at the same offsets."""
        m = self.m
        nd, ha, da = m.rd(TXD + 1, 1), m.rd(TXD + 2, 2), m.rd32(TXD + 4)
        off, _, ln, act, queue = struct.unpack('>BBHBB', bytes(m.mem[ha:ha + 6]))
        unit = bytes(m.mem[ha:ha + nd]) + bytes(self.ddr[da - DDR_BASE + nd:da - DDR_BASE + off + ln])
        return ('tx', act & 0x0f, act & 0xf0, queue, unit[off:off + ln])


def frames(rnd):
    mac = lambda: bytes(rnd.getrandbits(8) & (0xfe if i == 0 else 0xff) for i in range(6))
    pl = lambda n: bytes(rnd.getrandbits(8) for _ in range(n))

    def ip4(proto, body, frag=0x4000):
        h = struct.pack('>BBHHHBBHII', 0x45, 0, 20 + len(body), rnd.getrandbits(16), frag, 64, proto, 0,
                        rnd.getrandbits(32), rnd.getrandbits(32))
        return h[:10] + struct.pack('>H', (~fold(wsum(h))) & 0xffff) + h[12:] + body

    udp = lambda n: struct.pack('>HHHH', 1234, 5678, 8 + n, 0) + pl(n)
    tcp = lambda n: struct.pack('>HHIIHHHH', 40000, 22, 1, 2, 0x5018, 8192, 0, 0) + pl(n)
    e = lambda t, body: mac() + mac() + struct.pack('>H', t) + body
    yield 'ARP request (broadcast)', b'\xff' * 6 + mac() + b'\x08\x06' + struct.pack('>HHBBH', 1, 0x0800, 6, 4, 1) + pl(20) + bytes(18)
    yield 'IPv4 TCP, 20 bytes of data', e(0x0800, ip4(6, tcp(20)))
    yield 'IPv4 TCP, 1460 bytes of data', e(0x0800, ip4(6, tcp(1460)))
    yield 'IPv4 UDP, 100 bytes', e(0x0800, ip4(17, udp(100)))
    yield 'IPv4 UDP, second fragment', e(0x0800, ip4(17, pl(200), frag=0x00b9))
    yield 'IPv4 ICMP echo', e(0x0800, ip4(1, struct.pack('>BBHHH', 8, 0, 0, 1, 1) + pl(56)))
    yield 'IPv6 TCP, 100 bytes of data', e(0x86dd, struct.pack('>IHBB', 6 << 28, 120, 6, 64) + pl(32) + tcp(100))
    yield 'IPv6 ICMPv6 neighbour solicitation', e(0x86dd, struct.pack('>IHBB', 6 << 28, 32, 58, 255) + pl(32) + pl(32))
    yield '802.1Q tagged IPv4 UDP', mac() + mac() + b'\x81\x00\x00\x07\x08\x00' + ip4(17, udp(64))
    yield 'PPPoE session, IPv4 inside', e(0x8864, struct.pack('>BBHHH', 0x11, 0, 7, 0, 0x0021) + ip4(17, udp(40)))
    yield 'unknown EtherType 0x88b5', e(0x88b5, pl(80))


def main():
    rnd = random.Random(2026111108)
    b = Bench()
    verbose = '-v' in sys.argv
    print('%-36s %-5s %s' % ('frame', 'port', 'handed on as'))
    problems = 0
    per_port = {}
    for name, f in frames(rnd):
        for port in (0, 1, 2):
            out = b.rx(f, port)
            desc = []
            for o in out:
                if o[0] == 'free':
                    desc.append('dropped')
                    continue
                if o[0] == 'tx':
                    _, phy, act, queue, unit = o
                    client, qno, c0, c1 = struct.unpack('<BBHH', unit[:6])
                    extra = len(unit) - 6 - len(f)
                    same = extra >= 0 and unit[6 + extra:] == f
                    problems += not same
                    desc.append('PHY %d queue %d action %#x | hif_hdr client %d qNo %d ctrl %#x%s | frame %s' % (
                        phy, queue, act, client, qno, c1 << 16 | c0, (' +%d bytes %s' % (extra, unit[6:6 + extra].hex())) if extra > 0 else '',
                        'intact, FCS removed' if same else 'DIFFERS (%d bytes after the header, sent %d)' % (len(unit) - 6, len(f))))
                    continue
                kind, queue, hdr, data = o
                desc.append('%s queue %d (send_to_output_port)' % (kind, queue))
            if port == 0 or verbose:
                print('%-36s %-5d %s' % (name, port, '; '.join(desc) or 'nothing'))
            per_port.setdefault(port, set()).add(tuple(d.split(' | ')[1] for d in desc if ' | ' in d))
    print('frames altered on the way to the host:', problems)
    for port, s in sorted(per_port.items()):
        print('port %d -> %s' % (port, sorted(s)))
    f = list(frames(random.Random(5)))[1][1]
    for word, what in ((0, 'parse word 0'), (0x80000000, 'parse word bit 31 set')):
        o = b.rx(f, 0, parse=word)[0]
        c = struct.unpack('<BBHH', o[4][:6])
        print('%-24s -> ctrl %#x (%s)' % (what, c[3] << 16 | c[2], 'RX_CHECKSUMMED' if c[2] & 4 else 'no RX_CHECKSUMMED'))
    problems += host_tx(b)
    return problems


def host_tx(b):
    """Host -> GEM port. The header is written exactly as pfe_hif_lib.c:hif_hdr_write() does on a
    little-endian host: one 32-bit store (client_ctrl << 16) | (qno << 8) | client_id - which leaves
    bytes 4-5 (client_ctrl1) of the 6-byte header as whatever was in the skb headroom."""
    rnd = random.Random(2026111109)
    TX_CHECKSUM = 1 << 2
    seen, bad, n = {}, [], 0
    for size in (42, 59, 60, 61, 300, 1514):
        for client in (0, 1, 2):
            for qno in (0, 1, 7, 15):
                for ctrl in (0, TX_CHECKSUM):
                    frame = bytes(rnd.getrandbits(8) for _ in range(size))
                    results = set()
                    for garbage in (b'\0\0', bytes(rnd.getrandbits(8) for _ in range(2)), b'\xff\xff'):
                        hif = struct.pack('<I', (ctrl << 16) | (qno << 8) | client) + garbage
                        out = b.rx_from_host(hif, frame)
                        n += 1
                        if len(out) != 1 or out[0][0] != 'tx':
                            bad.append('size %d client %d qno %d: %s' % (size, client, qno, [o[0] for o in out]))
                            continue
                        _, phy, act, queue, unit = out[0]
                        results.add((phy, act, queue, unit == frame, len(unit)))
                    if len(results) != 1:
                        bad.append('size %d client %d qno %d ctrl %d: depends on the unwritten bytes: %s' % (size, client, qno, ctrl, results))
                        continue
                    phy, act, queue, same, ln = results.pop()
                    if not same:
                        bad.append('size %d: frame altered (%d bytes out)' % (size, ln))
                    if phy != client or act != (0x40 if ctrl else 0):
                        bad.append('client %d ctrl %d -> PHY %d action %#x' % (client, ctrl, phy, act))
                    seen.setdefault(qno, set()).add(queue)
    print('host -> GEM: %d units (6 sizes x 3 ports x 4 queues x checksum on/off x 3 fillings of the unwritten bytes)' % n)
    print('  PHY = client_id, action 0x40 iff HIF_CTRL_TX_CHECKSUM, frame unchanged, no dependence on bytes 4-5: %s'
          % ('yes' if not bad else 'NO'))
    print('  hif_hdr.qNo -> TMU queue: %s' % {q: sorted(s) for q, s in sorted(seen.items())})
    m = b.m
    q = {}
    for port in (0, 1, 2):
        m.wr(m.sym['g_qos_enable'] + port, 1, 1)
        for qno in range(16):
            out = b.rx_from_host(struct.pack('<IH', (qno << 8) | port, 0), bytes(64))
            q.setdefault(port, []).append(out[0][3] if out and out[0][0] == 'tx' else None)
        m.wr(m.sym['g_qos_enable'] + port, 1, 0)
    print('  with g_qos_enable[port] = 1, hif_hdr.qNo 0..15 -> TMU queue: %s' % q)
    for x in bad[:6]:
        print('  problem:', x)
    return len(bad)


if __name__ == '__main__':
    sys.exit(main() != 0)
