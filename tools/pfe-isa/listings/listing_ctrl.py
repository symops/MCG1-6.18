#!/usr/bin/env python3
"""Host control protocol of the class PE, executed: the image is started at class_main on
listing_interp.py and a "host" drives the two mailboxes the way the GPL driver's pfe_ctrl.c does.

 pe_request(dst, src, len):  msg_mbox.dst/src/len, then request = (cmd << 16) | 1; poll until
                             (request & 0xffff) == 0; result = request >> 16
 pe_sync_stop / pe_start:    sync_mbox.stop = 1, wait for stopped & 1; stop = 0

Checked: the result code and, byte for byte, both memories (DMEM and a DDR array) after every
request - the bytes asked for arrive, nothing else changes. Not covered: the two register windows
(LMEM 0xc0300000 and the PE-local 0xc3010000), which need memory this bench does not model.

usage: listing_ctrl.py     (exit status 0 = all as expected)
"""
import os
import random
import sys

from listing_interp import Machine

DDR_BASE, DDR_SIZE = 0x03000000, 0x00010000
DM_LO, DM_HI = 0x0300, 0x0400            # PBUF slot 3: free while no frame is in flight


def main():
    cache = 'listing_class.txt'
    m = Machine('class', pe_id=0, listing=open(cache).read() if os.path.exists(cache) else None)
    ddr = bytearray(DDR_SIZE)
    m.regions.append((DDR_BASE, ddr))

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
    m.hw[0xc1020020] = m.hw[0xc1020024] = 0xffff
    a0 = m.target(m.fn['class_scheduler'])
    nxt = min(a for a in m.fn.values() if a > m.fn['class_scheduler'])
    head = m.target(int(m.ins[max(a for a in m.addrs if a0 <= a < nxt)].split()[1], 16))
    st = {'pc': m.run_to(m.start('class_main'), head, max_steps=10 ** 8)}
    mb, sb = m.sym['msg_mbox'], m.sym['sync_mbox']

    def one_pass():
        st['pc'] = m.run_to(st['pc'], head, max_steps=10 ** 8)

    def pe_request(dst, src, ln, cmd=0):
        m.wr(mb + 0, 4, dst)
        m.wr(mb + 4, 4, src)
        m.wr(mb + 8, 4, ln)
        m.wr(mb + 12, 4, (cmd << 16) | 1)
        for passes in range(1, 6):
            one_pass()
            r = m.rd32(mb + 12)
            if not r & 0xffff:
                return r >> 16, passes
        return None, 5

    rnd = random.Random(2026111111)
    res, bad = {}, []

    def note(key, ok, what=''):
        n, b = res.get(key, (0, 0))
        res[key] = (n + 1, b + (not ok))
        if not ok and len(bad) < 8:
            bad.append('%s: %s' % (key, what))

    def snapshot():
        return bytes(m.mem[DM_LO:DM_HI]), bytes(ddr)

    def fill():
        m.mem[DM_LO:DM_HI] = bytes(rnd.getrandbits(8) for _ in range(DM_HI - DM_LO))
        ddr[:0x1000] = bytes(rnd.getrandbits(8) for _ in range(0x1000))

    for _ in range(400):
        fill()
        ln = rnd.choice((1, 2, 3, 4, 5, 7, 8, 16, 31, 32, 64, 100, 128))
        to_ddr = rnd.getrandbits(1)
        dm = rnd.randrange(DM_LO, DM_HI - ln)
        aligned = rnd.randrange(4) != 0
        dd = DDR_BASE + rnd.randrange(0x100, 0x800)
        dd = (dd & ~7) | (dm & 7) if aligned else (dd & ~7) | ((dm + rnd.randrange(1, 8)) & 7)
        dst, src = (dd, dm) if to_ddr else (dm, dd)
        d0, r0 = snapshot()
        code, passes = pe_request(dst, src, ln)
        d1, r1 = snapshot()
        exp_d, exp_r = bytearray(d0), bytearray(r0)
        if aligned:
            if to_ddr:
                exp_r[dd - DDR_BASE:dd - DDR_BASE + ln] = d0[dm - DM_LO:dm - DM_LO + ln]
            else:
                exp_d[dm - DM_LO:dm - DM_LO + ln] = r0[dd - DDR_BASE:dd - DDR_BASE + ln]
        key = '%s, %s' % ('DMEM -> DDR' if to_ddr else 'DDR -> DMEM', 'same low 3 address bits' if aligned else 'different low 3 bits')
        note(key + ': result %s' % (0 if aligned else 1), code == (0 if aligned else 1), 'got %s' % code)
        note(key + ': memory as expected', (d1, r1) == (bytes(exp_d), bytes(exp_r)), 'len %d dst %#x src %#x' % (ln, dst, src))
        note('answered in one scheduler pass', passes == 1, '%d passes' % passes)

    # ---- addresses the firmware should refuse
    for name, dst, src, ln, want in (
            ('DMEM destination running past 0x2000', 0x1ff8, DDR_BASE + 0x100 + 0, 16, 2),
            ('DMEM source running past 0x2000', DDR_BASE + 0x100, 0x1ff8, 16, 3),
            ('destination between DMEM and DDR (0x8000)', 0x8000, DDR_BASE + 0x100, 8, 2),
            ('source between DMEM and DDR (0x8000)', DDR_BASE + 0x100, 0x8000, 8, 3),
            ('DDR destination ending above 0x86000000', 0x85fffff8, DM_LO, 16, 2),
            ('DMEM -> DMEM', DM_LO + 0x40, DM_LO, 8, None),
            ('DDR -> DDR', DDR_BASE + 0x200, DDR_BASE + 0x100, 8, None)):
        fill()
        d0, r0 = snapshot()
        code, _ = pe_request(dst, src, ln)
        changed = snapshot() != (d0, r0)
        print('   %-46s -> result %s%s' % (name, code, ', memory changed' if changed else ', nothing written'))
        if want is not None:
            note('refused with the documented code', code == want and not changed, '%s: %s' % (name, code))

    # ---- stop handshake, with a request and a frame waiting
    m.wr(sb, 4, 1)
    one_pass()
    note('stop: stopped = 1 after one pass', m.rd32(sb + 4) == 1)
    fill()
    d0, r0 = snapshot()
    code, _ = pe_request(DDR_BASE + 0x108, DM_LO + 8, 32)
    note('stop: a request is still served while stopped', code == 0 and bytes(ddr[0x108:0x128]) == d0[8:40])
    rx0 = m.rd32(m.sym['pe_status'] + 8)
    m.hw[0xc1020000] = 1                                  # a frame is waiting in slot 0 (contents irrelevant here)
    for _ in range(3):
        one_pass()
    note('stop: a waiting frame is not taken', m.rd32(m.sym['pe_status'] + 8) == rx0 and m.hw[0xc1020000] == 1)
    m.hw[0xc1020000] = 0
    m.wr(sb, 4, 0)
    one_pass()
    note('start: stopped = 0 after one pass', m.rd32(sb + 4) == 0)

    nbad = 0
    for k, (n, b) in sorted(res.items()):
        print('   %-62s %4d  %s' % (k, n, 'ok' if not b else '%d WRONG' % b))
        nbad += b
    for x in bad:
        print('   problem:', x)
    return nbad


if __name__ == '__main__':
    sys.exit(main() != 0)
