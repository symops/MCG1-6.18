#!/usr/bin/env python3
"""Run class:M_LRO_process_packet on listing_interp.py with one TCP flow and check what goes to the host.

Model around the listing:
 * DDR: a byte array; every received frame sits whole in its own 2048-byte buffer (mtd.rx_next),
   only its first 112 bytes are also in DMEM (as M_RX_process_packet leaves it, mtd+28 = end of
   the DMEM copy).
 * EFET copy block as a device (the reading of class:__class_efet): 0xc1040004 = dir<<16 | len,
   0xc1040008 and 0xc1040000 = the two addresses, the write to 0xc1040000 starts the copy,
   dir 1 = from the 0xc1040008 address to the 0xc1040000 one; 0xc104000c bit 0 = done.
 * Stubs: class_send_to_host_port (an aggregate leaving), class_send_mtd_to_host_port (a packet
   leaving alone), __free_packet. Everything else is the listing: the session table, the
   sequence and flag tests, the ramp, the copies, the header rewrite at flush.

Checked without reference to the firmware: the frames delivered to the host, in order, must be
well-formed TCP/IPv4 packets (total length, header checksum) that carry the original byte stream
exactly once and in order, each with the ACK number and window of the last original segment it
contains and FIN/PSH if any of them had it.

usage: listing_lro.py      (exit status 0 = stream intact and every delivered header consistent)
"""
import os
import random
import struct
import sys

from listing_interp import Machine

DDR_BASE, DDR_SIZE = 0x03000000, 0x01000000
BMU_POOL = DDR_BASE + 0x00c00000     # buffers handed out by the BMU2 allocate register (0xc0250030)
LRO_HDR = 1 << 26                    # control bit the firmware sets on the first segment of an aggregate
CONTINUED = 0x02000000               # __swab32(2) in the control argument: more segments of this aggregate follow
MTD, DATA = 0x0040, 0x0130          # class: free DMEM below 0x800; 0x400-0x7ff is the firmware's own scratch


def fold(s):
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return s


def wsum(b):
    if len(b) & 1:
        b += b'\0'
    return sum(struct.unpack('>%dH' % (len(b) // 2), b))


class Bench:
    def __init__(self, real_host=False, rx_flags=0):
        cache = 'listing_class.txt'
        m = self.m = Machine('class', pe_id=0, listing=open(cache).read() if os.path.exists(cache) else None)
        self.ddr = bytearray(DDR_SIZE)
        self.out = []                   # ('agg' | 'single', frame bytes, extra)
        self.nbuf = 0
        m.regions = [(DDR_BASE, self.ddr)]   # the code also stores to DDR addresses directly (efet_memcpy_any, <= 4 bytes)
        m.hw[0xc104000c] = 1
        self.bmu, self.pending = 0, b''
        m.hw_read[0xc0250030] = self.bmu_alloc
        m.hw_write[0xc1040000] = self.efet
        m.stubs = {m.fn['class_send_to_host_port']: self.to_host_agg,
                   m.fn['class_send_mtd_to_host_port']: self.to_host_single,
                   m.fn['__free_packet']: lambda mm: None}
        m.max = 0
        self.rx_flags = rx_flags
        self.hdr_bad, self.hdr_seen = [], 0
        if real_host:
            # run the real class_send_to_host_port / send_to_host_port and catch the frame one level lower
            del m.stubs[m.fn['class_send_to_host_port']]
            m.stubs[m.fn['send_to_output_port']] = self.to_output_port
            self.cur = None

    def view(self, a, n):
        if a < 0x2000:
            return self.m.mem, a
        assert DDR_BASE <= a and a + n <= DDR_BASE + DDR_SIZE, 'EFET address %#x' % a
        return self.ddr, a - DDR_BASE

    def efet(self, m, a0):
        ctl, a8 = m.hw[0xc1040004], m.hw[0xc1040008]
        n, d = ctl & 0x3ff, (ctl >> 16) & 1
        src, dst = (a8, a0) if d else (a0, a8)
        sb, so = self.view(src, n)
        db, do = self.view(dst, n)
        db[do:do + n] = sb[so:so + n]

    def bmu_alloc(self, m):
        self.bmu += 1
        return BMU_POOL + 0x800 * (self.bmu - 1)

    def chain(self, addr, ln):
        """bytes of one segment: to the end of its 2048-byte buffer, then through the buffers linked
        by their first word, 1792 bytes each starting at +256 (the layout the LRO code writes)"""
        out, base = b'', addr & ~0x7ff
        n = min(ln, base + 0x800 - addr)
        while True:
            out += bytes(self.ddr[addr - DDR_BASE:addr - DDR_BASE + n])
            ln -= n
            if not ln:
                return out
            base = int.from_bytes(self.ddr[base - DDR_BASE:base - DDR_BASE + 4], 'big')
            assert DDR_BASE <= base < DDR_BASE + DDR_SIZE, 'broken buffer chain'
            self.links += 1
            addr, n = base + 256, min(ln, 1792)

    def to_output_port(self, m):
        """send_to_output_port(phy, queue, hdr in DMEM, DDR address of hdr+data, hdr length, total length).
        The header bytes are decoded as the GPL driver declares them (pfe_hif.h, little-endian host):
            struct hif_hdr     { u8 client_id; u8 qNo; u16 client_ctrl; u16 client_ctrl1; };
            struct hif_lro_hdr { u16 data_offset; u16 mss; };            ctrl = client_ctrl1 << 16 | client_ctrl
        """
        phy, queue, hp, dst, hl, total = (m.r[i] for i in range(8, 14))
        h = bytes(m.mem[hp:hp + hl])
        client, qno, c0, c1 = struct.unpack('<BBHH', h[:6])
        ctrl = c1 << 16 | c0
        first = self.cur is None
        if first:
            self.cur = dict(data=b'', nseg=0, mss=None, doff=None)
        c = self.cur
        self.hdr_seen += 1
        why = []
        if (phy, queue) != (3, 5):
            why.append('phy/queue %d/%d' % (phy, queue))
        if (client, qno) != (1, 2):
            why.append('client/qNo %d/%d' % (client, qno))
        if hl != (10 if first else 6):
            why.append('header length %d' % hl)
        if first and hl == 10:
            c['doff'], c['mss'] = struct.unpack('<HH', h[6:10])
        want = (4 if self.rx_flags & 0x0200 else 0) | (LRO_HDR if first else 0)     # RX_CHECKSUMMED, "LRO header follows"
        if ctrl & ~2 != want:
            why.append('ctrl %#x' % ctrl)
        if why and len(self.hdr_bad) < 5:
            self.hdr_bad.append(', '.join(why))
        c['data'] += self.chain(dst + hl, total - hl)
        c['nseg'] += 1
        if ctrl & 2:                                # HIF_CTRL_RX_CONTINUED
            return
        if self.segs_per_agg is not None:
            self.segs_per_agg[c['nseg']] = self.segs_per_agg.get(c['nseg'], 0) + 1
        self.out.append(('agg', c['data'], dict(seg=0, a=c['mss'], b=c['doff'])))
        self.cur = None

    links = 0
    segs_per_agg = None

    def to_host_agg(self, m):
        i, addr, ln, ctrl = m.r[8], m.r[9], m.r[10], m.r[12]
        self.pending += self.chain(addr, ln)
        if ctrl & CONTINUED:
            return
        if self.segs_per_agg is not None:
            self.segs_per_agg[i + 1] = self.segs_per_agg.get(i + 1, 0) + 1
        self.out.append(('agg', self.pending, dict(seg=0, port=m.r[11], ctrl=ctrl & ~CONTINUED, flags=m.r[13],
                                                    a=m.rd32(m.r[0] + 4), b=m.rd32(m.r[0] + 8))))
        self.pending = b''

    def to_host_single(self, m):
        mtd = m.r[8]
        a = m.rd32(mtd + 24) + (m.rd32(mtd + 8) & 0xff) + m.rd(mtd + 6, 2) - DDR_BASE
        self.out.append(('single', bytes(self.ddr[a:a + m.rd(mtd + 4, 2)]), {}))

    def rx(self, frame):
        """one received frame, set up the way M_RX_process_packet / M_IPV4_process_packet leave it"""
        m = self.m
        buf = DDR_BASE + 0x800 * self.nbuf
        self.nbuf += 1
        o = buf - DDR_BASE + (DATA & 0xff) + 96
        self.ddr[o:o + len(frame)] = frame
        m.mem[DATA:DATA + 0x200] = bytes(0x200)
        k = min(len(frame), 112)
        m.mem[DATA + 96:DATA + 96 + k] = frame[:k]
        m.mem[MTD:MTD + 64] = bytes(64)
        m.wr(MTD + 4, 2, len(frame) - 34 - 20)      # the IPv4 module has advanced to the TCP payload ...
        m.wr(MTD + 6, 2, 96 + 54)                   # ... the LRO module recomputes both from their sum
        m.wr(MTD + 8, 4, DATA)
        m.wr(MTD + 12, 1, 1)                        # input port
        m.wr(MTD + 16, 2, self.rx_flags)
        m.wr(MTD + 24, 4, buf)                      # rx_next: the frame's DDR buffer
        m.wr(MTD + 28, 4, DATA + 96 + k)            # end of the part held in DMEM
        m.wr(MTD + 32, 4, 1000 + self.nbuf)         # timestamp
        m.wr(MTD + 44, 4, DATA + 96 + 14)
        m.wr(MTD + 48, 4, DATA + 96 + 34)
        m.call('M_LRO_process_packet', MTD, max_steps=10 ** 9)


def main():
    rnd = random.Random(2026111105)
    b = Bench()
    eth = bytes(rnd.getrandbits(8) for _ in range(12)) + b'\x08\x00'
    sa, da, sport, dport = rnd.getrandbits(32), rnd.getrandbits(32), 40000, 445
    seq0 = seq = rnd.getrandbits(32)
    stream, sent = b'', []
    N = 900
    for i in range(N):
        pl = bytes(rnd.getrandbits(8) for _ in range(rnd.randrange(20, 121)))
        flags = 0x10 | (0x08 if (i == N - 1 or (i > 300 and rnd.randrange(40) == 0)) else 0)
        ack, win = rnd.getrandbits(32), rnd.getrandbits(16)
        ip = struct.pack('>BBHHHBBHII', 0x45, 0, 40 + len(pl), i & 0xffff, 0x4000, 64, 6, 0, sa, da)
        ip = ip[:10] + struct.pack('>H', (~fold(wsum(ip))) & 0xffff) + ip[12:]
        tcp = struct.pack('>HHIIHHHH', sport, dport, seq, ack, 0x5000 | flags, win, 0x1234, 0)
        sent.append(dict(seq=seq, n=len(pl), ack=ack, win=win, flags=flags))
        b.rx(eth + ip + tcp + pl)
        stream += pl
        seq = (seq + len(pl)) & 0xffffffff

    # ---- what reached the host
    bad, pos, idx, sizes, kinds = [], 0, 0, {}, {'agg': 0, 'single': 0}
    extras = set()
    for kind, f, x in b.out:
        kinds[kind] += 1
        ok = f[:14] == eth and f[14] == 0x45
        tot, = struct.unpack('>H', f[16:18])
        ok &= tot == len(f) - 14 and fold(wsum(f[14:34])) == 0xffff
        sq, ak, fl, wn = struct.unpack('>IIHH', f[38:50])
        pay = f[54:]
        ok &= sq == (seq0 + pos) & 0xffffffff and pay == stream[pos:pos + len(pay)]
        # which original segments does it cover?
        j, n, fl_or = idx, 0, 0
        while j < len(sent) and n < len(pay):
            n += sent[j]['n']
            fl_or |= sent[j]['flags']
            j += 1
        ok &= n == len(pay) and j > idx
        if ok:
            last = sent[j - 1]
            ok &= (ak, wn) == (last['ack'], last['win']) and fl == (0x5000 | fl_or)
            sizes[j - idx] = sizes.get(j - idx, 0) + 1
            if j - idx > 1 and (j - idx) > (j >> 7) + 1:
                bad.append('ramp: %d segments merged ending at segment %d' % (j - idx, j))
            if kind == 'agg':
                extras.add((x['seg'], x['port'], x['flags'], x['b']))
                ok &= x['a'] == max(s['n'] for s in sent[idx:j])        # mss = largest payload merged
        if not ok:
            bad.append('delivery %d (%s, %d bytes) inconsistent' % (kinds['agg'] + kinds['single'], kind, len(f)))
        pos += len(pay)
        idx = j
    if pos != len(stream):
        bad.append('stream: %d of %d bytes delivered' % (pos, len(stream)))
    print('%d segments in (%d payload bytes); deliveries to the host: %d aggregates/flushes, %d single packets'
          % (N, len(stream), kinds['agg'], kinds['single']))
    print('original segments per delivery: %s' % dict(sorted(sizes.items())))
    print('first delivery that merges more than one segment: #%s'
          % next((i + 1 for i, (k, f, x) in enumerate(b.out) if len(f) - 54 > 120), None))
    print('(segment index, input port, mtd flags, header length) seen on aggregates: %s' % sorted(extras))
    print('problems: %s' % (bad[:6] if bad else 'none'))
    return len(bad)


def scenario3():
    """One flow of full-size segments, long enough for aggregates that outgrow a buffer and a segment."""
    rnd = random.Random(2026111107)
    b = Bench(real_host=True, rx_flags=0x0200)      # 0x0200: the receive path's "checksum verified" flag
    b.segs_per_agg = {}
    eth = bytes(rnd.getrandbits(8) for _ in range(12)) + b'\x08\x00'
    sa, da = rnd.getrandbits(32), rnd.getrandbits(32)
    seq0 = seq = rnd.getrandbits(32)
    sent, stream, N = [], [], 2300
    for i in range(N):
        pl = bytes([i & 0xff, (i >> 8) & 0xff]) + rnd.randbytes(rnd.choice((1458, 1458, 1458, rnd.randrange(600, 1458))))
        flags = 0x10 | (0x08 if i == N - 1 else 0)
        ack, win = rnd.getrandbits(32), rnd.getrandbits(16)
        ip = struct.pack('>BBHHHBBHII', 0x45, 0, 40 + len(pl), i & 0xffff, 0x4000, 64, 6, 0, sa, da)
        ip = ip[:10] + struct.pack('>H', (~fold(wsum(ip))) & 0xffff) + ip[12:]
        tcp = struct.pack('>HHIIHHHH', 40009, 445, seq, ack, 0x5000 | flags, win, 0x1234, 0)
        sent.append(dict(seq=seq, n=len(pl), ack=ack, win=win, flags=flags))
        b.rx(eth + ip + tcp + pl)
        stream.append(pl)
        seq = (seq + len(pl)) & 0xffffffff
    stream = b''.join(stream)
    bad, pos, idx, biggest, most = [], 0, 0, 0, 0
    for kind, f, x in b.out:
        tot, = struct.unpack('>H', f[16:18])
        sq, ak, fl, wn = struct.unpack('>IIHH', f[38:50])
        pay = f[54:]
        ok = f[:14] == eth and fold(wsum(f[14:34])) == 0xffff and tot == (len(f) - 14) & 0xffff
        ok = ok and sq == (seq0 + pos) & 0xffffffff and pay == stream[pos:pos + len(pay)]
        j, n, fl_or = idx, 0, 0
        while j < N and n < len(pay):
            n += sent[j]['n']
            fl_or |= sent[j]['flags']
            j += 1
        ok = ok and n == len(pay) and j > idx and (ak, wn) == (sent[j - 1]['ack'], sent[j - 1]['win']) and fl == (0x5000 | fl_or)
        if kind == 'agg':                           # hif_lro_hdr as the driver's structure reads it
            ok = ok and x['b'] == 54 and x['a'] == max(s['n'] for s in sent[idx:j])
        if not ok:
            bad.append('delivery of %d bytes at stream offset %d inconsistent' % (len(f), pos))
            break
        biggest, most = max(biggest, len(f)), max(most, j - idx)
        pos += len(pay)
        idx = j
    if pos != len(stream):
        bad.append('stream: %d of %d bytes delivered' % (pos, len(stream)))
    print('%d full-size segments in (%d bytes); %d deliveries; largest %d bytes = %d original segments'
          % (N, len(stream), len(b.out), biggest, most))
    print('BMU2 buffers allocated: %d; chain links followed when reading the deliveries: %d; '
          'aggregates by number of host segments: %s' % (b.bmu, b.links, dict(sorted(b.segs_per_agg.items()))))
    print('direct stores to DDR by the PE code: %d' % b.m.direct_ext)
    print('host headers written by the firmware and decoded with the driver\'s structures: %d, wrong: %s'
          % (b.hdr_seen, b.hdr_bad or 'none'))
    bad += b.hdr_bad
    print('problems: %s' % (bad[:6] if bad else 'none'))
    return len(bad)


def scenario2():
    """Three interleaved flows (the table has two sessions) and two reordered segments in one of them.

    Rule checked (TCP/IP only): per flow, the deliveries taken in order consist of whole original
    segments in ARRIVAL order, each delivery covering consecutive arrivals that are contiguous in
    sequence space, with the first one's sequence number and the last one's ACK/window.
    """
    rnd = random.Random(2026111106)
    b = Bench()
    eth = bytes(rnd.getrandbits(8) for _ in range(12)) + b'\x08\x00'
    flows = {}
    for name, sport in (('A', 40001), ('B', 40002), ('C', 40003)):
        segs, seq = [], rnd.getrandbits(32)
        for i in range(330):
            n = rnd.randrange(20, 121)
            segs.append(dict(seq=seq, pl=bytes(rnd.getrandbits(8) for _ in range(n)), ack=rnd.getrandbits(32),
                             win=rnd.getrandbits(16), flags=0x10 | (0x08 if i == 329 else 0)))
            seq = (seq + n) & 0xffffffff
        flows[name] = dict(sport=sport, sa=rnd.getrandbits(32), da=rnd.getrandbits(32), segs=segs, arrived=[])
    a = flows['A']['segs']
    for i in (250, 300):                                    # two swaps of neighbours, late enough to hit merging
        a[i], a[i + 1] = a[i + 1], a[i]
    # arrival order: A and B start first and occupy both sessions, C joins after 10 segments of each
    order, left = [], {k: 0 for k in flows}
    while any(left[k] < 330 for k in flows):
        k = rnd.choice([k for k in flows if left[k] < 330 and (k != 'C' or (left['A'] >= 10 and left['B'] >= 10))])
        order.append(k)
        left[k] += 1
    pos = {k: 0 for k in flows}
    for k in order:
        f = flows[k]
        s = f['segs'][pos[k]]
        pos[k] += 1
        ip = struct.pack('>BBHHHBBHII', 0x45, 0, 40 + len(s['pl']), pos[k], 0x4000, 64, 6, 0, f['sa'], f['da'])
        ip = ip[:10] + struct.pack('>H', (~fold(wsum(ip))) & 0xffff) + ip[12:]
        tcp = struct.pack('>HHIIHHHH', f['sport'], 445, s['seq'], s['ack'], 0x5000 | s['flags'], s['win'], 0x1234, 0)
        b.rx(eth + ip + tcp + s['pl'])
    bad, stat = [], {k: dict(agg=0, single=0, merged=0, idx=0) for k in flows}
    by_port = {f['sport']: k for k, f in flows.items()}
    for kind, fr, x in b.out:
        k = by_port[struct.unpack('>H', fr[34:36])[0]]
        f, st = flows[k], stat[k]
        st[kind] += 1
        tot, = struct.unpack('>H', fr[16:18])
        sq, ak, fl, wn = struct.unpack('>IIHH', fr[38:50])
        pay = fr[54:]
        ok = tot == len(fr) - 14 and fold(wsum(fr[14:34])) == 0xffff
        j, got, fl_or, nxt = st['idx'], b'', 0, None
        while j < 330 and len(got) < len(pay):
            s = f['segs'][j]
            if nxt is not None and s['seq'] != nxt:
                ok = False                                  # merged across a sequence gap
            got += s['pl']
            fl_or |= s['flags']
            nxt = (s['seq'] + len(s['pl'])) & 0xffffffff
            j += 1
        ok = ok and j > st['idx'] and got == pay and sq == f['segs'][st['idx']]['seq'] \
            and (ak, wn) == (f['segs'][j - 1]['ack'], f['segs'][j - 1]['win']) and fl == (0x5000 | fl_or)
        if not ok:
            bad.append('flow %s delivery (%s, %d bytes) inconsistent at arrival %d' % (k, kind, len(fr), st['idx']))
        st['merged'] += j - st['idx'] > 1
        st['idx'] = j
    for k in sorted(flows):
        st = stat[k]
        if st['idx'] != 330:
            bad.append('flow %s: %d of 330 segments delivered' % (k, st['idx']))
        print('flow %s: 330 segments in; %d via flush (%d of them merging several), %d alone'
              % (k, st['agg'], st['merged'], st['single']))
    print('problems: %s' % (bad[:6] if bad else 'none'))
    return len(bad)


if __name__ == '__main__':
    r1 = main()
    print('---- three flows, two sessions, reordering in flow A')
    r2 = scenario2()
    print('---- one flow of full-size segments: buffer chains and multi-segment aggregates')
    r3 = scenario3()
    sys.exit((r1 + r2 + r3) != 0)
