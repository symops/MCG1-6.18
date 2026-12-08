#!/usr/bin/env python3
"""Differential test: the decoded TMU listing, executed by listing_interp.py, against tmu_model.c.

Runs the scenarios of tmu_model.c's TMU_MODEL_DUMP main() on the interpreter, prints the same
canonical dump and compares it with the model's output line by line.

usage: listing_diff.py <model_dump.txt> [interp_dump_out.txt]
       (model dump: cc -DTMU_MODEL_SELFTEST -DTMU_MODEL_DUMP tmu_model.c -o tmu_dump && ./tmu_dump)
"""
import sys

from listing_interp import Halt, Machine

ST, QLEN0, QRES, PHYR = 0xc1260000, 0xc1260008, 0xc1260048, 0xc1260054
LISTING = None
out = []


def new(pe_id, init=True):
    global LISTING
    m = Machine('tmu', pe_id=pe_id, listing=LISTING)
    if LISTING is None:
        LISTING = m._listing_text
    if init:
        m.call('tmu_init')
    return m


def halts(m, name):
    """call a function that is expected to end in the stop instruction"""
    try:
        m.call(name)
    except Halt:
        return
    raise AssertionError(name + ' returned, a halt was expected')


def dump(m, name):
    c = m.sym['g_qm_context']
    b = lambda a: m.rd(a, 1)
    w = m.rd32
    out.append('== ' + name)
    out.append('ctx %u %u %u %u' % (b(c), b(c + 1), b(c + 2), b(c + 3)))
    for i in range(10):
        s = c + 4 + 16 * i
        out.append('shaper %d %08x %08x' % (i, w(s), w(s + 4)))
    for i in range(8):
        s = c + 164 + 48 * i
        out.append('sched %d %08x %08x %u %u %u' % (i, w(s), w(s + 4), b(s + 12), b(s + 13), b(s + 14))
                   + ''.join(' %x' % w(s + 16 + 4 * k) for k in range(8)))
    out.append('qlen' + ''.join(' %x' % w(c + 548 + 4 * i) for i in range(16)))
    out.append('qres' + ''.join(' %u' % b(c + 612 + i) for i in range(16)))
    t = m.sym['tx_trans']
    out.append('txtrans' + ''.join(' %u' % w(t + 4 * i) for i in range(16)))
    p = m.sym['pe_status']
    out.append('status %08x %u %u' % (w(p), w(p + 8), w(p + 12)))
    out.append('loop %08x %u %u %u' % (w(p + 4), w(m.sym['msg_mbox'] + 12), w(m.sym['sync_mbox']),
                                       w(m.sym['sync_mbox'] + 4)))
    s = m.sym['stats']
    out.append('stats %u %u' % (m.rd(s, 8), w(s + 136)) + ''.join(' %u' % m.rd(s + 8 + 8 * i, 8) for i in range(16)))
    for a in sorted({a for a, _ in m.hw_log}):
        out.append('hw %08x %08x' % (a, m.hw[a]))


def run():
    dump(new(6), 'init gem')
    dump(new(9), 'init tmu3')

    m = new(6)
    pp = lambda: m.call('M_QM_process_packet')
    m.hw[ST] = 1 << 3
    pp()
    dump(m, 'gem q0')
    m.hw[ST] = (1 << 3) | (1 << 12)
    pp()
    dump(m, 'gem q0+q9')
    m.wr(m.sym['g_qm_context'] + 3, 1, 1)
    m.hw[PHYR] = 0
    pp()
    dump(m, 'gem rev1 not ready')
    m.hw[PHYR] = 1 << 29
    m.wr(m.sym['gFpStatFeatureBitMask'], 4, 3)
    m.hw[QLEN0 + 4 * 9] = 1514
    pp()
    dump(m, 'gem rev1 ready, stats on')

    m = new(9)
    pp = lambda: m.call('M_QM_process_packet')
    m.hw[ST] = (1 << 5) | (1 << 9) | (1 << 19)
    m.hw[PHYR] = 7 << 29
    pp()
    dump(m, 'tmu3 q2+q6')
    m.hw[ST] = (1 << 9) | (1 << 3)
    pp()
    dump(m, 'tmu3 shaper empty')
    m.hw[ST] = (1 << 9) | (1 << 19)
    m.hw[PHYR] = 3 << 29
    pp()
    dump(m, 'tmu3 host not ready')
    m.hw[PHYR] = 7 << 29
    for i in range(6):
        m.hw[ST] = (0x1560 << 3) | (1 << 19)
        pp()
        out.append('rr %d -> %x' % (i, m.hw.get(QRES, 0)))
    dump(m, 'tmu3 round robin')

    m = new(9)
    c = m.sym['g_qm_context']
    for i in range(16):
        m.wr(c + 628 + 2 * i, 2, 0 if i == 3 else 10 * i + 7)
    m.call('tmu_process_cmds', 0x08)
    dump(m, 'scheduler_config')
    g = m.sym['g_qm_cmd_info']
    for idx, (en, iw, fw, div, cred) in ((0, (1, 2, 0x1234, 77, 4096)), (2, (1, 7, 0x00ff, 3, 1))):
        e = g + 12 * idx
        m.wr(e, 1, en)
        m.wr(e + 1, 1, iw)
        m.wr(e + 2, 2, fw)
        m.wr(e + 4, 4, div)
        m.wr(e + 8, 4, cred)
    m.call('tmu_process_cmds', 0x10)
    dump(m, 'shaper_config')

    # second batch: tmu_main never returns; stop each time control is back at the loop head,
    # which is the target of the function's closing JMP
    m = new(6, init=False)
    last = max(a for a in m.addrs if a < m.fn['handle_exception'])
    assert m.ins[last].startswith('JMP '), m.ins[last]
    head = int(m.ins[last].split()[1], 16)
    pc = m.run_to(m.start('tmu_main'), head)
    dump(m, 'main started')
    pc = m.run_to(pc, head)
    dump(m, 'main idle')
    c, g, mb, sb = (m.sym[n] for n in ('g_qm_context', 'g_qm_cmd_info', 'msg_mbox', 'sync_mbox'))
    for i in range(16):
        m.wr(c + 628 + 2 * i, 2, 3 * i + 1)
    e = g + 12
    m.wr(e, 1, 1)
    m.wr(e + 1, 1, 5)
    m.wr(e + 2, 2, 0x0102)
    m.wr(e + 4, 4, 9)
    m.wr(e + 8, 4, 300)
    m.wr(mb, 4, 0x18)
    m.wr(mb + 12, 4, 1)
    m.wr(sb, 4, 1)
    m.hw[ST] = 1 << 3
    pc = m.run_to(pc, head)
    dump(m, 'main command while stopped')
    m.wr(sb, 4, 0)
    pc = m.run_to(pc, head)
    dump(m, 'main resumed')

    m = new(6)
    c = m.sym['g_qm_context']
    s0 = c + 164
    m.wr(s0 + 12, 1, 1)
    m.hw[m.rd32(s0) + 8] = 0x8000 | (3 << 24)
    m.hw[ST] = (1 << 4) | (1 << 6)
    m.call('M_QM_process_packet')
    dump(m, 'gem hardware algorithm')
    m.wr(s0 + 12, 1, 2)
    m.hw[m.rd32(s0) + 8] = 0
    halts(m, 'M_QM_process_packet')
    dump(m, 'gem hardware algorithm time-out')

    m = new(6)
    m.wr(m.sym['g_qm_context'] + 164 + 48 + 4, 4, 0)
    m.hw[ST] = 1 << 12
    halts(m, 'M_QM_process_packet')
    dump(m, 'gem no scheduler')

    m = new(6)
    s = m.sym['stats']
    m.wr(m.sym['gFpStatFeatureBitMask'], 4, 3)
    m.wr(s + 8, 8, 0xffffffff)
    m.wr(s, 8, 0xfffffff0)
    m.wr(s + 136, 4, 0xffffffff)
    m.wr(m.sym['tx_trans'], 4, 0xffffffff)
    m.hw[QLEN0] = 1514
    m.hw[ST] = 1 << 3
    m.call('M_QM_process_packet')
    dump(m, 'gem counter carry')


if __name__ == '__main__':
    run()
    if len(sys.argv) > 2:
        open(sys.argv[2], 'w').write('\n'.join(out) + '\n')
    ref = open(sys.argv[1]).read().splitlines()
    sect, bad, per = '', 0, {}
    for i in range(max(len(ref), len(out))):
        a = ref[i] if i < len(ref) else '<missing>'
        b = out[i] if i < len(out) else '<missing>'
        if b.startswith('== '):
            sect = b[3:]
            per.setdefault(sect, 0)
        if a != b:
            bad += 1
            per[sect] = per.get(sect, 0) + 1
            if bad <= 40:
                print('[%s] line %d\n   model:   %s\n   listing: %s' % (sect, i + 1, a, b))
    print('model lines %d, listing lines %d, differing %d' % (len(ref), len(out), bad))
    for k, v in per.items():
        print('  %-28s %s' % (k, 'same' if not v else '%d differ' % v))
    sys.exit(bad != 0)
