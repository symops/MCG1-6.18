#!/usr/bin/env python3
"""The last unexecuted corners of the TMU image, run on listing_interp.py.

 1. tmu:get_highest_bit over its whole input range, including masks above 16 bits (the queue
    masks the image passes never have those, so the suite's other tests leave that branch cold);
 2. tmu:get_lowest_bit likewise;
 3. tmu:handle_exception: what the PE leaves behind when it gives up.

usage: listing_tmu_rest.py
"""
import random

from listing_interp import Halt, Machine


def s32(v):
    return v - (1 << 32) if v & 0x80000000 else v


def main():
    m = Machine('tmu', pe_id=6)
    rnd = random.Random(11)
    vals = [0, 1, 2, 3, 0xffff, 0x10000, 0xffffffff, 0x80000000] + [1 << i for i in range(32)] + \
        [(1 << i) | rnd.getrandbits(i) for i in range(1, 32) for _ in range(40)]
    bad = 0
    for v in vals:
        got = s32(m.call('get_highest_bit', v))
        want = v.bit_length() - 1                      # 0 -> -1
        bad += got != want
    print('get_highest_bit: %d inputs (0, powers of two, random with every top bit 1..31), wrong: %d' % (len(vals), bad))
    assert not bad
    bad = 0
    for v in vals:
        got = s32(m.call('get_lowest_bit', v))
        want = (v & -v).bit_length() - 1               # 0 -> -1
        bad += got != want
    print('get_lowest_bit: %d inputs, wrong: %d' % (len(vals), bad))
    assert not bad

    st = m.sym['pe_status']
    seen = []
    pc = m.start('handle_exception', 0x12345678)
    for a in sorted(x for x in m.ins if pc < x <= pc + 0x14):
        m.hooks[a] = lambda mm: seen.append(bytes(mm.mem[st:st + 4])) if not seen or seen[-1] != bytes(mm.mem[st:st + 4]) else None
    before = bytes(m.mem[st:st + 4])
    halted = False
    try:
        m.run_to(pc, None, max_steps=100)
    except Halt as e:
        halted = str(e)
    print('handle_exception(0x12345678): pe_status.cpu_state %s -> %s, then: %s' % (before, seen, halted))
    assert halted and m.rd32(st) == 0x53544f50 and m.rd32(st + 4) == 0x12345678
    print('  pe_status.cpu_state ends as "%s", pe_status.activity_counter holds the argument %#x' %
          (m.mem[st:st + 4].decode(), m.rd32(st + 4)))


if __name__ == '__main__':
    main()
