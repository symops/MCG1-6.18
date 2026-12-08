#!/usr/bin/env python3
"""Service order of the 16 TMU queues, obtained by running tmu:M_QM_process_packet on listing_interp.py.

For a GEM TMU (PE id 6-8) and for TMU 3 (PE id 9), in the state tmu_init leaves:
 1. strict order: all queues that are still "ready" are offered, the one served is removed, repeat;
 2. pairwise check: for every pair (a, b) offered alone, which one is served;
 3. steady state: all 16 kept ready for 4800 dequeues - how the service is shared.

Registers as read in tmu_behaviour.md: 0xc1260000 bits 3-18 = queue ready, bits 19-28 = shaper has
credit; 0xc1260054 top 3 bits = destination ready; the selected queue is written | 0x80 to
0xc1260048 + qresult_regoffset[q].

usage: listing_tmu_order.py
"""
from listing_interp import Machine

ST, QRES, PHYR = 0xc1260000, 0xc1260048, 0xc1260054
LISTING = [None]


def machine(pe):
    m = Machine('tmu', pe_id=pe, listing=LISTING[0])
    LISTING[0] = m._listing_text
    m.call('tmu_init')
    return m


def serve(m, ready):
    """offer the set `ready`, return the queue served or None"""
    n = len(m.hw_log)
    m.hw[ST] = (sum(1 << q for q in ready) << 3) | (0x3ff << 19)
    m.hw[PHYR] = 7 << 29
    m.call('M_QM_process_packet')
    got = [v & 0x7f for a, v in m.hw_log[n:] if QRES <= a < QRES + 12 and v & 0x80]
    assert len(got) <= 1
    return got[0] if got else None


def main():
    for pe, name in ((6, 'GEM port TMU (PE 6; 7 and 8 run the same code)'), (9, 'TMU 3 (PE 9: host, HIF_NOCPY, UTIL)')):
        m = machine(pe)
        c = m.sym['g_qm_context']
        ns = m.rd(c + 2, 1)
        print('==', name)
        for s in range(ns):
            a = c + 164 + 48 * s
            print('   scheduler %d: queues %s, algorithm %d' % (
                s, [q for q in range(16) if m.rd32(a + 4) >> q & 1], m.rd(a + 12, 1)))
        ready, order = set(range(16)), []
        while ready:
            q = serve(m, ready)
            if q is None:
                break
            order.append(q)
            ready.discard(q)
        print('   strict order (each queue offered until served once): %s' % order)
        if ready:
            print('   never served although ready: %s' % sorted(ready))
        m = machine(pe)
        wins = {q: 0 for q in range(16)}
        odd = []
        for a in range(16):
            for b in range(a + 1, 16):
                r = [serve(m, {a, b}) for _ in range(4)]
                for x in r:
                    if x is not None:
                        wins[x] += 1
                if len(set(r)) > 1:
                    odd.append((a, b, r))
        print('   pairwise wins (4 offers per pair): %s' % {q: w for q, w in wins.items()})
        print('   pairs whose winner alternates (round robin between them): %s'
              % ([(a, b) for a, b, _ in odd] or 'none'))
        m = machine(pe)
        cnt = {q: 0 for q in range(16)}
        for _ in range(4800):
            q = serve(m, set(range(16)))
            cnt[q] += 1
        print('   all 16 always ready, 4800 dequeues: %s' % {q: n for q, n in cnt.items() if n})


if __name__ == '__main__':
    main()
