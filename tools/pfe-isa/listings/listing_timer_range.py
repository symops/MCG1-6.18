#!/usr/bin/env python3
"""Which values must the PE cycle counter (0xc100000c) return for the firmware's time keeping to be right?

util:hw_timer_init programs a period of P = 2 500 000 000 cycles; util:hw_timer_update computes
now = counter + P + 1 and turns elapsed cycles into ticks of 250 000 cycles. The test lets a
counter run through three periods in irregular steps under two models of what the register
returns, with the timer interrupt (util:hw_timer_isr) delivered at each reload or not, and
compares the ticks the firmware counts with the true number.

  A: the register counts up from ~P to 0xffffffff, then reloads   (now runs 0 ... P)
  B: the register counts up from 0 to P - 1, then reloads

usage: listing_timer_range.py     (exit status 0 = model A exact, model B wrong)
"""
import os
import random
import sys

from listing_interp import Machine

P = 2_500_000_000
TICK = 250_000
M32 = 0xffffffff


def run(model, with_isr, rnd):
    cache = 'listing_util.txt'
    m = Machine('util', pe_id=10, listing=open(cache).read() if os.path.exists(cache) else None)
    m.call('hw_timer_init')
    ticks_at = m.sym['pending_ticks']
    phase, t, period = 1000, 0, 0                    # phase: cycles into the current period
    raw = (lambda ph: (~P + ph) & M32) if model == 'A' else (lambda ph: ph)
    m.hw[0xc100000c] = raw(phase)
    m.call('hw_timer_update')                        # sets the reference point
    base = m.rd32(ticks_at)
    while period < 3:
        d = rnd.choice((90, 5_000, 260_000, 37_000_001, 300_000_000))
        phase += d
        t += d
        if phase >= P:
            phase -= P
            period += 1
            if with_isr:                             # the interrupt comes first, just after the reload
                m.hw[0xc100000c] = raw(min(phase, 40))
                m.call('hw_timer_isr')
        m.hw[0xc100000c] = raw(phase)
        m.call('hw_timer_update')
    got = (m.rd32(ticks_at) - base) & M32
    left = m.rd32(0x66c)                             # elapsed_cycles: the part of a tick not yet counted
    return t, got, left


def main():
    ok = True
    for model in 'AB':
        for with_isr in (False, True):
            t, got, left = run(model, with_isr, random.Random(3))
            true = t // TICK
            exact = abs(got - true) <= 1
            print('model %s, timer interrupt %-13s: %d cycles = %d ticks; the firmware counted %d (%+d), remainder %d cycles: %s'
                  % (model, 'delivered' if with_isr else 'not delivered', t, true, got, got - true, left, 'right' if exact else 'WRONG'))
            if model == 'A' and not with_isr:
                ok &= exact
            if model == 'B':
                ok &= not exact
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
