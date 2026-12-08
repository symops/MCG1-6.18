#!/usr/bin/env python3
"""The L2 bridge of the class PE (M_BRIDGE_process_packet), executed from the image's entry, no stubs.

A host model fills what the control code would: L2bridge_enabled[port], the 256 chain heads of
bridge_cache (DMEM) and `_tL2Bridge_entry` records (72 bytes, layout from the DWARF) in DDR.
Frames arrive with the parse-word bit that sends them to the bridge (0x40000000; bit 1 = tagged).

Checked against what an 802.1Q bridge must do with a flow entry: the frame leaves on the entry's
port, addresses and payload untouched, the tag inserted / removed / rewritten as the entry's
input and output VLAN say; a frame with no entry, or on a port where bridging is off, goes to
the host unchanged.

usage: listing_bridge.py     (exit status 0 = everything as expected; the last block is a report)
"""
import random
import struct
import sys

from listing_fastpath import DDR_BASE, Bench

ENT = DDR_BASE + 0xb0000            # bridge entries live in DDR
BRIDGE = 0x40000000                 # parse word: hand the frame to the bridge
TAGGED = 0x2


def h1(frame, port, et):
    """lookup 1: both addresses + EtherType (the folding the firmware uses to pick a chain)"""
    s = sum(struct.unpack('>III', frame[:12])) & 0xffffffff
    h = (s + (s >> 16) + port + et) & 0xffffffff
    return (h ^ (h >> 8)) & 0xff


def h2(frame, port):
    """lookup 2: destination address only"""
    h = (sum(struct.unpack('>HHH', frame[:6])) + port) & 0xffffffff
    return (h ^ (h >> 8)) & 0xff


def main():
    rnd = random.Random(2026111113)
    b = Bench()
    m = b.m
    pp, bc, en = m.sym['phy_port'], m.sym['bridge_cache'], m.sym['L2bridge_enabled']
    for i in range(3):
        m.wr(pp + 16 * i + 14, 1, i)
        m.wr(en + 32 * i + 1, 1, 1)
        m.wr(m.sym['g_qos_enable'] + i, 1, 1)
    res, bad = {}, []

    def note(key, ok, what=''):
        n, x = res.get(key, (0, 0))
        res[key] = (n + 1, x + (not ok))
        if not ok and len(bad) < 8:
            bad.append('%s: %s' % (key, what))

    def clear():
        m.mem[bc:bc + 1024] = bytes(1024)

    def entry(slot, frame, et, in_vid, out_vid, outp, nxt=0, sa_wc=0, prio=0xff, vprio=0, mark=0, sid=0, da=None):
        a = ENT + 0x80 * slot
        e = bytearray(0x80)
        struct.pack_into('>IIII', e, 0, 1, a, nxt, 1)                      # flags, dma_addr, next, valid
        e[20:32] = (da + bytes(6)) if da else frame[:12]
        struct.pack_into('>HHHHI', e, 32, et, in_vid, out_vid, sid, pp + 16 * outp)
        struct.pack_into('>I', e, 44, (prio << 24) | (vprio << 21) | (mark << 20) | (sa_wc << 19))
        b.ddr[a - DDR_BASE:a - DDR_BASE + 0x80] = e
        return a

    def mk(tag_vid=None, pcp=0, et=None, plen=None):
        mac = lambda: bytes(rnd.getrandbits(8) & (0xfe if i == 0 else 0xff) for i in range(6))
        et = et or rnd.choice((0x0800, 0x86dd, 0x88b5, 0x0806))
        body = bytes(rnd.getrandbits(8) for _ in range(plen if plen is not None else rnd.choice((46, 100, 600, 1400))))
        tag = struct.pack('>HH', 0x8100, (pcp << 13) | tag_vid) if tag_vid is not None else b''
        return mac() + mac() + tag + struct.pack('>H', et) + body, et

    for case in range(320):
        clear()
        in_tag, out_tag = rnd.getrandbits(1), rnd.getrandbits(1)
        vin, vout, pcp = rnd.randrange(1, 4095), rnd.randrange(1, 4095), rnd.randrange(8)
        vprio, mark = rnd.randrange(8), rnd.getrandbits(1)
        wild = rnd.getrandbits(1)                                           # destination-only entry
        inp, outp = rnd.sample(range(3), 2)
        prio = rnd.choice((0xff, rnd.randrange(16)))
        frame, et = mk(vin if in_tag else None, pcp)
        a = entry(0, frame, et, vin if in_tag else 0xffff, vout if out_tag else 0xffff, outp,
                  sa_wc=wild, prio=prio, vprio=vprio, mark=mark)
        m.wr(bc + 4 * (h2(frame, inp) if wild else h1(frame, inp, et)), 4, a)
        out, seen = b.rx(frame, inp, BRIDGE | (TAGGED if in_tag else 0), 0)
        kind = '%s -> %s%s' % ('tagged' if in_tag else 'untagged', 'tagged' if out_tag else 'untagged',
                               ', destination-only entry' if wild else '')
        if out is None or out[0] != outp:
            note(kind + ': leaves on the entry\'s port', False, 'out %s functions %s' % (out and out[0], sorted(seen)[:8]))
            continue
        note(kind + ': leaves on the entry\'s port', True)
        inner = frame[16:] if in_tag else frame[12:]                        # EtherType onwards
        keep = pcp if in_tag else 0                                         # priority the frame came with
        newp = keep if mark else vprio
        exp = frame[:12] + (struct.pack('>HH', 0x8100, (newp << 13) | vout) if out_tag else b'') + inner
        note(kind + ': frame = original with the tag as the entry says', out[2] == exp,
             'mark %d vprio %d pcp %d\n      got %s\n      exp %s' % (mark, vprio, pcp, out[2][:24].hex(), exp[:24].hex()))
        note('queue = entry priority, or the received PCP when the entry says 0xff', out[1] == (keep if prio == 0xff else prio),
             'queue %d prio %#x pcp %d' % (out[1], prio, keep))

    # ---- no entry / bridging off
    print('frames the bridge must leave to the host:')
    for name, off, et in (('no entry for the flow', False, None), ('bridging switched off on the input port', True, None),
                          ('ARP without an entry', False, 0x0806), ('EAPOL without an entry', False, 0x888e)):
        clear()
        frame, et = mk(et=et, plen=60)
        if off:
            entry(0, frame, et, 0xffff, 0xffff, 1)
            m.wr(bc + 4 * h1(frame, 0, et), 4, ENT)
            m.wr(en + 1, 1, 0)
        out, seen = b.rx(frame, 0, BRIDGE, 0)
        m.wr(en + 1, 1, 1)
        ok = out is not None and out[0] == 3 and out[2][6:] == frame
        print('   %-44s -> %s' % (name, 'to the host unchanged' if ok else 'NOT as expected: %s' % (out and out[0])))
        note('left to the host unchanged', ok, name)

    # ---- report: a wildcard-EtherType candidate that is not the last element of its chain
    #      (README, "defects of the original", item 12)
    print('wildcard candidate followed by another chain element (README defect item 12):')
    clear()
    frame, et = mk(plen=60)
    other, _ = mk(plen=60)
    e2 = entry(1, other, 0x0800, 0xffff, 0xffff, 2, sa_wc=1)                # unrelated destination, port 2
    e1 = entry(0, frame, 0, 0xffff, 0xffff, 1, nxt=e2, sa_wc=1)             # ours: any EtherType, port 1
    m.wr(bc + 4 * h2(frame, 0), 4, e1)
    out, seen = b.rx(frame, 0, BRIDGE, 0)
    print('   matching entry says port 1, the unrelated element behind it says port 2 -> the frame went to %s'
          % ('PHY %d' % out[0] if out else 'nowhere'))
    clear()
    e1 = entry(0, frame, 0, 0xffff, 0xffff, 1, sa_wc=1)
    m.wr(bc + 4 * h2(frame, 0), 4, e1)
    out, seen = b.rx(frame, 0, BRIDGE, 0)
    print('   the same entry alone in its chain                                              -> PHY %s' % (out and out[0]))

    nbad = 0
    for k, (n, x) in sorted(res.items()):
        print('   %-74s %4d  %s' % (k, n, 'ok' if not x else '%d WRONG' % x))
        nbad += x
    for x in bad:
        print('   problem:', x)
    return nbad


if __name__ == '__main__':
    sys.exit(main() != 0)
