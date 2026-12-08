#!/usr/bin/env python3
"""Can a TMU stop itself (0xdead01nn / 0xdead02ss) in the state tmu_init leaves?

For every TMU (PE id 6-9) and chip_revision 0 and 1: print the scheduler table tmu_init builds,
check that every queue is owned by a scheduler and that no scheduler uses a hardware-assisted
algorithm (the only source of the time-out stop), then run tmu:M_QM_process_packet on
listing_interp.py for every single queue and for random combinations of ready queues, shaper
credit bits and destination-ready bits, and count stops.

usage: listing_tmu_selfstop.py
"""
import random

from listing_interp import Halt, Machine

ST, PHYR = 0xc1260000, 0xc1260054
LISTING = [None]


def main():
    rnd = random.Random(5)
    total = stops = 0
    for pe in (6, 7, 8, 9):
        for rev in (0, 1):
            m = Machine('tmu', pe_id=pe, listing=LISTING[0])
            LISTING[0] = m._listing_text
            c = m.sym['g_qm_context']
            m.wr(c + 3, 1, rev)
            m.call('tmu_init')
            m.wr(c + 3, 1, rev)                           # in case tmu_init rewrites it
            nsh, nsc = m.rd(c + 1, 1), m.rd(c + 2, 1)
            sched = []
            for s in range(nsc):
                d = c + 4 + 16 * 10 + 48 * s
                sched.append((m.rd(d + 12, 1), m.rd(d + 13, 1), m.rd32(d + 4)))
            owned = 0
            for alg, n, qmask in sched:
                owned |= qmask
            hw_alg = [s for s, x in enumerate(sched) if x[0] in (1, 2)]
            if rev == 0:
                print('PE %d: %d shapers, %d schedulers: %s' % (pe, nsh, nsc, ', '.join(
                    '#%d alg %d, %d queues, mask %#06x' % (s, a, n, q) for s, (a, n, q) in enumerate(sched))))
            cases = [(1 << q, 0x3ff, 7) for q in range(16)] + \
                [(rnd.getrandbits(16), rnd.getrandbits(10), rnd.randrange(8)) for _ in range(600)]
            st = 0
            for ready, credit, sel in cases:
                m.hw[ST] = (ready << 3) | (credit << 19)
                m.hw[PHYR] = sel << 29
                try:
                    m.call('M_QM_process_packet')
                except Halt:
                    st += 1
            total += len(cases)
            stops += st
            print('  chip_revision %d: queues owned %#06x, hardware-assisted schedulers %s, %d offers, stops: %d' %
                  (rev, owned, hw_alg or 'none', len(cases), st))
            assert owned == 0xffff and not hw_alg and not st
    print('total: %d offers, %d stops' % (total, stops))


if __name__ == '__main__':
    main()
