#!/usr/bin/env python3
"""The LRO flush timer (class:lro_timer_cb) against a realistic clock, on listing_interp.py.

The cycle counter is modelled as the firmware's time arithmetic needs it (pe_register_map.md):
it reads ~P + (cycles into the period), P = 2 500 000 000. One TCP flow is fed through
class:M_LRO_process_packet (bench of listing_lro.py) until segments are held back in an open
aggregate; then lro_timer_cb is called, as class_main does once per scheduler pass, after
chosen idle times. Reported, found by bisection on the idle time:
  * the shortest idle time after which the held segments are flushed to the host,
  * the shortest idle time after which the session is released,
both away from and across a reload of the counter.

usage: listing_lro_timer.py     (exit status 0 = thresholds equal in both situations and the stream intact)
"""
import random
import struct
import sys

from listing_lro import MTD, Bench, fold, wsum

P = 2_500_000_000
M32 = 0xffffffff


class Flow:
    def __init__(self, start_phase, seed):
        self.b = Bench()
        m = self.m = self.b.m
        self.phase = start_phase
        m.hw_read[0xc100000c] = lambda mm: (~P + self.phase % P) & M32
        m.call('hw_timer_init')
        # the packet's time stamp (mtd + 32) is what M_RX_process_packet reads from the counter: counter + P + 1.
        # The LRO bench writes a placeholder there; put the real value in as the LRO module is entered.
        m.hooks[m.target(m.fn['M_LRO_process_packet'])] = lambda mm: mm.wr(MTD + 32, 4, self.phase % P)
        m.call('lro_init')
        self.rnd = random.Random(seed)
        self.eth = bytes(self.rnd.getrandbits(8) for _ in range(12)) + b'\x08\x00'
        self.sa, self.da = self.rnd.getrandbits(32), self.rnd.getrandbits(32)
        self.seq = self.rnd.getrandbits(32)
        self.i = self.sent = 0

    def segment(self):
        pl = bytes(self.rnd.getrandbits(8) for _ in range(100))
        ip = struct.pack('>BBHHHBBHII', 0x45, 0, 40 + len(pl), self.i & 0xffff, 0x4000, 64, 6, 0, self.sa, self.da)
        ip = ip[:10] + struct.pack('>H', (~fold(wsum(ip))) & 0xffff) + ip[12:]
        tcp = struct.pack('>HHIIHHHH', 40000, 445, self.seq, 1, 0x5010, 1000, 0x1234, 0)
        self.b.rx(self.eth + ip + tcp + pl)
        self.seq = (self.seq + 100) & M32
        self.i += 1
        self.sent += 100

    def delivered(self):
        return sum(len(f) - 54 for k, f, x in self.b.out)

    def active(self):
        t = self.m.sym['lro_table']
        return [self.m.rd(t + 92 * s + 86, 1) for s in range(2)]

    def fill(self):
        """segments 1000 cycles apart until some are held back, lro_timer_cb after each as class_main does"""
        while self.i < 3000:
            self.phase += 1000
            self.segment()
            self.m.call('lro_timer_cb', max_steps=10 ** 12)
            if self.i > 400 and self.sent - self.delivered() >= 300:
                return
        raise AssertionError('nothing was ever held back')

    def snapshot(self):
        return (bytes(self.m.mem), bytes(self.b.ddr), list(self.b.out), self.b.pending, self.b.nbuf, self.b.bmu, self.phase)

    def restore(self, s):
        self.m.mem[:] = s[0]
        self.b.ddr[:] = s[1]
        self.b.out = list(s[2])
        self.b.pending, self.b.nbuf, self.b.bmu, self.phase = s[3], s[4], s[5], s[6]


def bisect(f, test, lo, hi):
    """smallest idle time in (lo, hi] for which test(idle) is true; test(lo) false, test(hi) true"""
    s = f.snapshot()

    def t(idle):
        f.restore(s)
        f.phase += idle
        f.m.call('lro_timer_cb', max_steps=10 ** 12)
        r = test()
        f.restore(s)
        return r
    assert not t(lo) and t(hi), 'bracket'
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if t(mid):
            hi = mid
        else:
            lo = mid
    return hi


def main():
    res = {}
    for name, start in (('away from a reload', 1_000_000), ('across a reload', P - 480_000)):
        f = Flow(start, 7)
        f.fill()
        held = f.sent - f.delivered()
        phase_at = f.phase % P
        flush = bisect(f, lambda: f.delivered() == f.sent, 1, 200_000)
        # after the flush: when is the session given up?
        f.phase += flush
        f.m.call('lro_timer_cb', max_steps=10 ** 12)
        assert f.delivered() == f.sent and any(f.active())
        rel = bisect(f, lambda: not any(f.active()), 1, 40_000_000)
        res[name] = (flush, rel)
        print('%-18s: %d segments in, %d bytes held at %d cycles into the period (period = %d); '
              'flushed after %d idle cycles, session released %d cycles after the flush'
              % (name, f.i, held, phase_at, P, flush, rel))
    a, b = res.values()
    print('thresholds equal in both situations: %s' % (a == b))
    print('at 250 MHz: flush after %.1f us without a segment, release after %.1f ms' % (a[0] / 250, a[1] / 250000))
    sys.exit(0 if a == b else 1)


if __name__ == '__main__':
    main()
