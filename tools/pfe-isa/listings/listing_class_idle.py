#!/usr/bin/env python3
"""Run the class image from its entry (class_main) on listing_interp.py: start-up, an idle pass of
the scheduler loop, then frames delivered the way the hardware delivers them - into the PBUF slot
the firmware expects next, announced by that slot's bit in 0xc1020000.

No stubs at all. Devices modelled: DDR (byte array), the EFET copy block, the cycle counter
(counting up), and the class RX status register whose bits are cleared by a write to 0xc1020008
(the firmware's acknowledge). Everything else reads 0.

PBUF layout, from the image's initial data: four 256-byte slots in DMEM at 0x000, 0x100, 0x200,
0x300; TX descriptor at +0x00, RX header at +0x80, the frame's first 112 bytes from +0x90;
status-bit masks 0x1, 0x100, 0x10000, 0x1000000.

usage: listing_class_idle.py
"""
import os
import random
import struct

from listing_interp import Machine

DDR_BASE, DDR_SIZE = 0x03000000, 0x00100000
RX_STATUS, RX_ACK, TX_KICK = 0xc1020000, 0xc1020008, 0xc102000c


def main():
    cache = 'listing_class.txt'
    m = Machine('class', pe_id=0, listing=open(cache).read() if os.path.exists(cache) else None)
    ddr = bytearray(DDR_SIZE)
    m.regions.append((DDR_BASE, ddr))
    ent = {m.target(a): n for n, a in m.fn.items()}
    calls, reads, writes = [], {}, {}
    cls = type(m)
    o_step, o_rd, o_wr = cls.step, cls.rd, cls.wr

    def step(self, pc):
        if pc in ent and (not calls or calls[-1] != ent[pc]):
            calls.append(ent[pc])
        return o_step(self, pc)

    def rd(self, a, n):
        if (a & 0xffffffff) >= 0xc0000000:
            reads[a & ~3] = reads.get(a & ~3, 0) + 1
        return o_rd(self, a, n)

    def wr(self, a, n, v):
        if (a & 0xffffffff) >= 0xc0000000:
            writes.setdefault(a & ~3, []).append(v & 0xffffffff)
        return o_wr(self, a, n, v)

    cls.step, cls.rd, cls.wr = step, rd, wr

    def view(a, n):
        return (m.mem, a) if a < 0x2000 else (ddr, a - DDR_BASE)

    def efet(mm, a0):
        ctl, a8 = mm.hw[0xc1040004], mm.hw[0xc1040008]
        n, d = ctl & 0x3ff, (ctl >> 16) & 1
        src, dst = (a8, a0) if d else (a0, a8)
        sb, so = view(src, n)
        db, do = view(dst, n)
        db[do:do + n] = sb[so:so + n]

    m.hw[0xc104000c] = 1
    m.hw_write[0xc1040000] = efet
    m.hw_read[0xc100000c] = lambda mm: (0x6afd06ff + (mm.steps + 1000) % 0x9502f900) & 0xffffffff     # ~P + cycles into the period
    m.hw_write[RX_ACK] = lambda mm, v: mm.hw.__setitem__(RX_STATUS, mm.hw.get(RX_STATUS, 0) & ~v)

    a0 = m.target(m.fn['class_scheduler'])
    nxt = min(a for a in m.fn.values() if a > m.fn['class_scheduler'])
    last = max(a for a in m.addrs if a0 <= a < nxt)
    assert m.ins[last].startswith('JMP ')
    head = m.target(int(m.ins[last].split()[1], 16))

    def report(title):
        ps = m.sym['pe_status']
        print('--', title)
        seen = []
        for c in calls:
            if c not in seen:
                seen.append(c)
        print('   functions entered: %s' % (' '.join(seen) or 'none besides the loop'))
        print('   hardware reads:  %s' % ({'%#x' % a: n for a, n in sorted(reads.items())} or 'none'))
        print('   hardware writes: %s' % ({'%#x' % a: ['%#x' % v for v in vs] for a, vs in sorted(writes.items())} or 'none'))
        print('   pe_status: cpu_state "%s", activity %d, rx %d, tx %d, drop %d' % (
            bytes(m.mem[ps:ps + 4]).decode('latin1'), m.rd32(ps + 4), m.rd32(ps + 8), m.rd32(ps + 12), m.rd32(ps + 16)))
        calls.clear()
        reads.clear()
        writes.clear()

    pc = m.run_to(m.start('class_main'), head, max_steps=10 ** 8)
    report('start-up, from class_main to the head of the scheduler loop (%d instructions)' % m.steps)
    s0 = m.steps
    pc = m.run_to(pc, head)
    report('idle pass of class_scheduler (%d instructions)' % (m.steps - s0))

    # the two counters M_RX_process_packet compares with icctab[0] / icctab[1] before anything else
    # (ingress congestion control): large = no congestion
    m.hw[0xc1020020] = m.hw[0xc1020024] = 0xffff
    # ---- frames, the hardware way
    rnd = random.Random(2026111110)
    rxh, txd, mask = (lambda s: [m.rd32(m.sym[s] + 4 * i) for i in range(4)])('class_rx_hdr_addr'), None, None
    txd = [m.rd32(m.sym['class_tx_desc_addr'] + 4 * i) for i in range(4)]
    mask = [m.rd32(m.sym['regMask'] + 4 * i) for i in range(4)]
    print('-- 8 frames from GEM ports, one per pass; PBUF slots: RX header %s, TX descriptor %s, masks %s'
          % ([hex(x) for x in rxh], [hex(x) for x in txd], [hex(x) for x in mask]))
    ok_all = True
    for i in range(8):
        slot = m.rd32(m.sym['pbuf_i'])
        port = i % 3
        frame = bytes(rnd.getrandbits(8) & (0xfe if j == 0 else 0xff) for j in range(12)) + b'\x08\x00' \
            + bytes(rnd.getrandbits(8) for _ in range(rnd.choice((46, 100, 600, 1500))))
        wire = frame + b'\xde\xad\xbe\xef'
        buf = DDR_BASE + 0x800 * i
        h = rxh[slot]
        data = h - 80
        o = buf - DDR_BASE + (data & 0xff) + 96
        ddr[o:o + len(wire)] = wire
        m.mem[h - 0x80:h + 0x80] = bytes(0x100)                 # the whole slot
        m.wr(h + 0, 4, buf)
        m.wr(h + 4, 2, len(wire))
        m.wr(h + 6, 2, port)
        k = min(len(wire), 112)
        m.mem[h + 16:h + 16 + k] = wire[:k]
        m.hw[RX_STATUS] = m.hw.get(RX_STATUS, 0) | mask[slot]
        calls.clear()
        reads.clear()
        writes.clear()
        s0 = m.steps
        pc = m.run_to(pc, head, max_steps=10 ** 8)
        d = txd[slot]
        valid, nd, ha, da = m.rd(d, 1), m.rd(d + 1, 1), m.rd(d + 2, 2), m.rd32(d + 4)
        off, _, ln, act, queue = struct.unpack('>BBHBB', bytes(m.mem[ha:ha + 6]))
        unit = (bytes(m.mem[ha:ha + nd]) + bytes(ddr[da - DDR_BASE + nd:da - DDR_BASE + off + ln]))[off:off + ln]
        if len(unit) < 6:
            print('   frame %d: nothing transmitted (functions: %s)' % (i, calls))
            return 1
        client, qno, c0, c1 = struct.unpack('<BBHH', unit[:6])
        ok = valid == 1 and unit[6:] == frame and client == port and (act & 15, queue) == (3, (6, 8, 10)[port])
        ok_all &= ok
        print('   frame %d: %4d bytes on port %d -> slot %d | %5d instructions | writes %s | next slot %d | '
              'TX header PHY %d queue %d action %#x | to host: client %d qNo %d ctrl %#x, frame %s' % (
                  i, len(frame), port, slot, m.steps - s0,
                  ' '.join('%#x<-%s' % (a, ','.join('%#x' % v for v in vs)) for a, vs in sorted(writes.items()) if a >> 16 == 0xc102),
                  m.rd32(m.sym['pbuf_i']), act & 15, queue, act & 0xf0, client, qno, c1 << 16 | c0, 'intact' if unit[6:] == frame else 'ALTERED'))
    ps = m.sym['pe_status']
    print('   after 8 frames: pe_status rx %d, tx %d; RX status register %#x; all eight delivered correctly: %s'
          % (m.rd32(ps + 8), m.rd32(ps + 12), m.hw.get(RX_STATUS, 0), 'yes' if ok_all else 'NO'))
    icc(m, ddr, rxh, mask, head, pc, calls)
    return 0 if ok_all else 1


def icc(m, ddr, rxh, mask, head, pc, calls):
    """the same loop with the two counters at 0: which kinds of frame does pfe_icc let through?"""
    from listing_rx_host import frames
    it = m.sym['icctab']
    print('-- ingress congestion control: icctab after class_init = %s' % [m.rd32(it + 4 * i) for i in range(4)])
    ps = m.sym['pe_status']
    for c20, c24 in ((0, 0), (0, 0xffff), (0xffff, 0)):
        m.hw[0xc1020020], m.hw[0xc1020024] = c20, c24
        res = []
        for n, (name, frame) in enumerate(frames(random.Random(3))):
            slot = m.rd32(m.sym['pbuf_i'])
            wire = frame + b'\xde\xad\xbe\xef'
            buf = DDR_BASE + 0x40000 + 0x800 * n
            h = rxh[slot]
            o = buf - DDR_BASE + ((h - 80) & 0xff) + 96
            ddr[o:o + len(wire)] = wire
            m.mem[h - 0x80:h + 0x80] = bytes(0x100)
            m.wr(h + 0, 4, buf)
            m.wr(h + 4, 2, len(wire))
            m.wr(h + 6, 2, 0)
            k = min(len(wire), 112)
            m.mem[h + 16:h + 16 + k] = wire[:k]
            m.hw[RX_STATUS] = m.hw.get(RX_STATUS, 0) | mask[slot]
            calls.clear()
            d0 = m.rd32(ps + 16)
            pc = m.run_to(pc, head, max_steps=10 ** 8)
            res.append((name, 'dropped' if 'free_packet' in calls else 'passed'))
        print('   counters 0xc1020020 = %#x, 0xc1020024 = %#x:' % (c20, c24))
        print('      passed:  %s' % ([n for n, r in res if r == 'passed'] or 'nothing'))
        print('      dropped: %s' % ([n for n, r in res if r == 'dropped'] or 'nothing'))


if __name__ == '__main__':
    raise SystemExit(main())
