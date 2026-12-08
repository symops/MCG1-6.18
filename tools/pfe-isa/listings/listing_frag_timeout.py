#!/usr/bin/env python3
"""How long does the UTIL PE keep an incomplete IPv4 datagram, and what happens to it then?

util:M_ipv4_frag_timer run from the image's own main loop against a realistic clock (cycle counter
as in pe_register_map.md: ~P + cycles into the period; one tick = 250 000 cycles). One first
fragment (more-fragments bit set) is handed to the PE; the rest of the datagram never comes. Time
then advances 10 ticks per pass of the main loop until the PE lets go of the fragment. Varied:
  * when the fragment arrives relative to the reassembly timer (which runs every 1000 ticks);
  * gUtilGlobals.FG_IPv4fragExpiryDrop (host-shared, half-word at +22): 0 or 1.
The other software timers (sa_timer_handler, voicebuf_timer_handler) run as in the image and find
nothing to do.

usage: listing_frag_timeout.py     (exit status 0 = expiry between 9000 and 10000 ticks after arrival in every case)
"""
import struct
import sys

from listing_fastpath import fold, wsum
from listing_frag_util import DDR_SIZE, unit
from listing_rtp import UtilBench

P, TICK, M32 = 2_500_000_000, 250_000, 0xffffffff


def case(arrive_at, drop):
    u = UtilBench(bytearray(DDR_SIZE))
    m = u.m
    clock = [(m.steps + 1000) % P]

    def counter(mm):
        clock[0] += 60          # never the same value twice: hw_timer_update takes that for a whole period
        return (~P + clock[0] % P) & M32
    m.hw_read[0xc100000c] = counter
    m.wr(m.sym['gUtilGlobals'] + 22, 2, drop)
    t = m.sym['ipv4_frag_timer']

    def advance(ticks):
        clock[0] += ticks * TICK
        u.one_pass()
        u.one_pass()

    # bring the reassembly timer's own count (half-word +8, period 1000 at +10) to the wanted point
    assert m.rd(t + 10, 2) == 1000
    guard = 0
    while m.rd(t + 8, 2) != arrive_at:
        advance(1)
        guard += 1
        assert guard < 3000, 'timer count never reached %d (now %d)' % (arrive_at, m.rd(t + 8, 2))
    h = struct.pack('>BBHHHBBHII', 0x45, 0, 20 + 400, 0x4242, 0x2000, 64, 17, 0, 0x0a000001, 0x0a000002)
    frame = h[:10] + struct.pack('>H', (~fold(wsum(h))) & 0xffff) + h[12:] + bytes(range(256)) + bytes(144)
    u.to_class, u.to_tmu, u.freed = [], [], []
    drop0 = m.rd32(m.sym['pe_status'] + 16)
    u.rxq.append(unit(u, 5, frame, l3=0))
    for _ in range(3):
        u.one_pass()
    held = not (u.to_class or u.to_tmu or u.freed)
    ticks = 0
    while held and ticks < 12000:
        advance(10)
        ticks += 10
        held = not (u.to_class or u.to_tmu or u.freed)
    what = ('%d unit(s) to the TMU (towards the host)' % len(u.to_tmu) if u.to_tmu else '') + \
        ('%d message(s) to the class PE' % len(u.to_class) if u.to_class else '') + \
        (' %d buffer(s) freed' % len(u.freed) if u.freed else '')
    return ticks, what.strip() or 'still held', m.rd32(m.sym['pe_status'] + 16) - drop0


def main():
    ok = True
    for drop in (0, 1):
        for arrive_at in (5, 500, 995):
            ticks, what, dropped = case(arrive_at, drop)
            good = 9000 <= ticks <= 10010
            ok &= good
            print('FG_IPv4fragExpiryDrop %d, fragment arrives %3d ticks after a timer run: let go after %5d ticks (%.2f s at 250 MHz): %s; '
                  'drop counter +%d%s' % (drop, arrive_at, ticks, ticks / 1000, what, dropped, '' if good else '   <-- outside 9000..10000'))
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
