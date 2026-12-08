#!/usr/bin/env python3
"""Run util:util_main on listing_interp.py with no host configuration and no traffic: what does the
UTIL PE do at start-up and in an idle pass of its main loop?

Hardware registers read as 0 unless a line below says otherwise; the EFET status reads "done".
Reported: the functions entered, every hardware register read or written (with counts), and the
state of pe_status. util_main does not return; the run stops each time control comes back to the
loop head (the target of the function's last backward JMP).

usage: listing_util_idle.py
"""
import os

from listing_interp import Halt, Machine


def main(direction):
    cache = 'listing_util.txt'
    m = Machine('util', pe_id=10, listing=open(cache).read() if os.path.exists(cache) else None)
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
    m.hw[0xc104000c] = 1
    # the cycle counter at 0xc100000c: one count per executed instruction (the real ratio is unknown)
    if direction == 'down':
        m.hw_read[0xc100000c] = lambda mm: (0x9502f8ff - mm.steps) % 0x9502f900
    elif direction == 'up':
        m.hw_read[0xc100000c] = lambda mm: (0x6afd06ff + (mm.steps + 1000) % 0x9502f900) & 0xffffffff     # ~P + cycles into the period
    print('==== cycle counter model: %s' % direction)

    a0 = m.target(m.fn['util_main'])
    nxt = min(a for a in m.fn.values() if a > m.fn['util_main'])
    body = [a for a in m.addrs if a0 <= a < nxt]
    back = [(a, int(m.ins[a].split()[1], 16)) for a in body if m.ins[a].startswith('JMP ') and int(m.ins[a].split()[1], 16) < a]
    head = m.target(max(back)[1]) if back else None
    print('util_main: %d instructions, backward jumps %s, loop head %s'
          % (len(body), [(hex(a), hex(t)) for a, t in back], hex(head) if head else None))

    def report(title):
        ps = m.sym['pe_status']
        print('--', title)
        seen = []
        for c in calls:
            if c not in seen:
                seen.append(c)
        print('   functions entered: %s' % ' '.join('%s(x%d)' % (c, calls.count(c)) for c in seen))
        print('   hardware reads:  %s' % ({'%#x' % a: n for a, n in sorted(reads.items())} or 'none'))
        print('   hardware writes: %s' % ({'%#x' % a: ['%#x' % v for v in vs[:4]] + (['... x%d' % len(vs)] if len(vs) > 4 else [])
                                           for a, vs in sorted(writes.items())} or 'none'))
        print('   pe_status: cpu_state "%s", activity %d, rx %d, tx %d, drop %d' % (
            bytes(m.mem[ps:ps + 4]).decode('latin1'), m.rd32(ps + 4), m.rd32(ps + 8), m.rd32(ps + 12), m.rd32(ps + 16)))
        calls.clear()
        reads.clear()
        writes.clear()

    try:
        pc = m.run_to(m.start('util_main'), head, max_steps=20_000_000)
        report('start-up, up to the first arrival at the loop head (%d instructions)' % m.steps)
        for i in range(4):
            s0 = m.steps
            pc = m.run_to(pc, head, max_steps=20_000_000)
            report('idle pass %d of the main loop (%d instructions)' % (i + 1, m.steps - s0))
    except (Halt, RuntimeError, AssertionError, NotImplementedError, KeyError) as e:
        report('STOPPED: %s: %s' % (type(e).__name__, e))


if __name__ == '__main__':
    for d in ('down', 'up'):
        main(d)
