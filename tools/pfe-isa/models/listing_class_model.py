#!/usr/bin/env python3
"""Differential test: class_min_model.c against the decoded class listing, for the path GEM port -> host.

Each case builds one state (a frame in the next PBUF slot and in its DDR buffer, the hardware parse
word, random DSCP_to_Q / CTRL_to_Q tables), hands a copy to the C model (through ctypes) and runs
the original on the listing interpreter from the same state, then compares:
  * DMEM 0x000-0x3ff (the four PBUF slots: hif_hdr, TX header, TX descriptor, padding),
  * the frame's DDR buffer,
  * pbuf_i and the rx / tx counters of pe_status,
  * the ordered writes to the class registers 0xc1020008 / 0xc102000c.

usage: listing_class_model.py     (builds class_min_model.so next to the C file; exit status 0 = identical)
"""
import ctypes
import os
import random
import struct
import subprocess
import sys

from listing_fastpath import DDR_BASE, Bench
from listing_rx_host import frames

HERE = os.path.dirname(os.path.abspath(__file__))


class Layout(ctypes.Structure):
    _fields_ = [(n, ctypes.c_uint32) for n in ('pe_status', 'class_rx_hdr_addr', 'class_tx_desc_addr', 'regMask', 'pbuf_i',
                                                'DSCP_to_Q', 'CTRL_to_Q', 'ddr_base', 'g_qos_enable', 'msg_mbox', 'sync_mbox', 'ddr_size', 'gFppGlobals', 'icctab')]


class Io(ctypes.Structure):
    _fields_ = [('dmem', ctypes.c_char_p), ('ddr', ctypes.c_char_p), ('wr_addr', ctypes.POINTER(ctypes.c_uint32)),
                ('wr_val', ctypes.POINTER(ctypes.c_uint32)), ('wr_n', ctypes.c_int), ('wr_max', ctypes.c_int),
                ('icc_bmu1', ctypes.c_uint32), ('icc_bmu2', ctypes.c_uint32)]


def build():
    so = os.path.join(os.environ.get('TMPDIR', '/tmp'), 'class_min_model.%d.so' % os.getpid())
    subprocess.run(['cc', '-shared', '-fPIC', '-O1', '-Wall', '-Wextra'] + os.environ.get('MODEL_CFLAGS', '').split() +
                   [os.path.join(HERE, 'class_min_model.c'), '-o', so],
                   check=True)
    lib = ctypes.CDLL(so)
    os.unlink(so)
    return lib


def main():
    rnd = random.Random(2026111120)
    lib = build()
    b = Bench()
    m = b.m
    L = Layout(*(m.sym[n] for n in ('pe_status', 'class_rx_hdr_addr', 'class_tx_desc_addr', 'regMask', 'pbuf_i', 'DSCP_to_Q', 'CTRL_to_Q')), DDR_BASE, m.sym['g_qos_enable'], m.sym['msg_mbox'], m.sym['sync_mbox'], 0x1000, m.sym['gFppGlobals'], m.sym['icctab'])
    print('gFppGlobals.FG_g_mc6_mode after class_init: %d' % m.rd32(m.sym['gFppGlobals'] + 32))
    kinds = [(n, f) for n, f in frames(random.Random(9))]
    diffs, n, uncovered, per_kind, by_parse, results = [], 0, 0, {}, {}, {}
    # ---- start-up: the register writes of class_main / hw_timer_init / class_init, and "RUN "
    cm = ctypes.create_string_buffer(len(m.mem))
    wa, wv = (ctypes.c_uint32 * 16)(), (ctypes.c_uint32 * 16)()
    io = Io(ctypes.cast(cm, ctypes.c_char_p), None, wa, wv, 0, 16, 0xffff, 0xffff)
    lib.class_min_init(ctypes.byref(io), ctypes.byref(L))
    init_same = [(wa[i], wv[i]) for i in range(io.wr_n)] == m.hw_log[:io.wr_n] and io.wr_n == 6 \
        and cm.raw[m.sym['pe_status']:m.sym['pe_status'] + 4] == bytes(m.mem[m.sym['pe_status']:m.sym['pe_status'] + 4]) == b'RUN '
    print('start-up: the model writes the same six registers in the same order and ends in "RUN ": %s' % init_same)
    lib.class_min_scheduler_pass.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]
    SCR = 0x700                                         # DMEM area used as the target / source of copy requests
    for case in range(2800):
        if case < 3 * len(kinds):
            name, frame = kinds[case // 3]
            port = case % 3
        else:
            name = 'random'
            et = rnd.choice((0x0800, 0x86dd, 0x8100, 0x0806, 0x8863, 0x8864, 0x88b5, rnd.getrandbits(16)))
            frame = bytes(rnd.getrandbits(8) for _ in range(12)) + struct.pack('>H', et) \
                + bytes(rnd.getrandbits(8) for _ in range(rnd.choice((30, 46, 47, 60, 97, 98, 99, 113, 200, 1500))))
            port = rnd.randrange(3)
            if rnd.randrange(4) == 0:                                         # IPv6 extension headers, ESP / AH in either family
                fb = bytearray(frame)
                if rnd.getrandbits(1):
                    fb[12:14] = b'\x86\xdd'
                    fb[14 + 6] = rnd.choice((0, 43, 60, 50, 51))
                    if len(fb) > 14 + 41:
                        fb[14 + 40 + 1] = rnd.choice((0, 0, 1))               # length of a first extension header
                else:
                    fb[12:14] = b'\x08\x00'
                    fb[14] = 0x45
                    fb[14 + 6:14 + 8] = rnd.choice((b'\x00\x00', b'\x40\x00'))
                    fb[14 + 8] = rnd.choice((64, 2, 255))
                    fb[14 + 9] = rnd.choice((50, 51))
                frame = bytes(fb)
                name = 'ext/ipsec ' + ('v6 nh %d' % fb[20] if fb[12] == 0x86 else 'v4 proto %d' % fb[23])
        parse = rnd.choice((0, 0, 0x80000000, 2, 0x80000002))
        from_host = 1200 <= case < 2000 or (case >= 2000 and rnd.getrandbits(1))
        sched = case >= 2000                            # whole scheduler passes: request, stop, frame or no frame
        if case % 2 and not from_host:                                    # every other case: what the parser gives an IP frame
            v6 = frame[12:14] == b'\x86\xdd' if name != 'random' else rnd.getrandbits(1)
            ext_case = name.startswith('ext/ipsec')
            parse = (0x01000040 if v6 else 0x01000020) | rnd.choice((0, 0x0800, 0x80000000))
            parse |= 0 if name.startswith('ext/ipsec') else rnd.choice((0, 0, 0, 2, 4, 6))                         # the parser also saw a VLAN tag / a PPPoE session
            parse |= 0 if name.startswith('ext/ipsec') else rnd.choice((0, 0, 0x10))  # ... a multicast destination
            parse |= 0 if name.startswith('ext/ipsec') else rnd.choice((0, 0, 0, 0, 0x40000000))                   # ... the parser's "bridge" bit
            m.wr(m.sym['gFppGlobals'] + 32, 4, rnd.choice((0, 0, 1)))        # FG_g_mc6_mode
            if parse & 2:                                                   # the tag's TCI as the parser stores it (word +8)
                tci = rnd.choice((0, 5, 0x2000 | rnd.getrandbits(12), rnd.getrandbits(16)))
            if name == 'random':                        # make the random body look like the right kind of packet, mostly
                body = bytearray(frame[14:])
                if v6 and len(body) >= 40:
                    body[0] = rnd.choice((0x60, 0x60, 0x60, 0x45))
                    body[6] = rnd.choice((6, 17, 58, 59, 4, 97, 1, 200))
                    struct.pack_into('>H', body, 4, rnd.choice((len(body) - 40, len(body) - 40, 0, 2000)))
                elif not v6 and len(body) >= 20:
                    body[0] = rnd.choice((0x45, 0x45, 0x45, 0x46))
                    body[9] = rnd.choice((6, 17, 1, 2, 47))
                    body[8] = rnd.choice((64, 64, 1, 0))
                    struct.pack_into('>H', body, 2, rnd.choice((len(body), len(body), len(body) - 7, 20, 0, 3000)))
                    struct.pack_into('>H', body, 6, rnd.choice((0, 0x4000, 0x2000, 0x00b9)))
                frame = frame[:12] + (b'\x86\xdd' if v6 else b'\x08\x00') + bytes(body)
        # ---- the common start state
        m.mem[m.sym['DSCP_to_Q']:m.sym['DSCP_to_Q'] + 64] = bytes(rnd.choice((0, 0, 1, 2, 3)) for _ in range(64))
        m.wr(m.sym['CTRL_to_Q'], 1, rnd.choice((0, 1, 3)))
        slot = m.rd32(m.sym['pbuf_i'])
        h = b.rxh[slot]
        base = h & ~0xff
        wire = frame + b'\xde\xad\xbe\xef'
        tso_case = False
        if from_host:
            # as the driver writes it: client_id, qNo, 16-bit control word (little-endian); client_ctrl1 left as it was
            client = rnd.choice((0, 1, 2, 0, 1, 2, 0, 1, 2, rnd.randrange(6, 256)))
            frame = frame[:rnd.choice((len(frame), len(frame), 20, 40, 58, 63, 64, 65))]
            wire = bytes((client, rnd.randrange(16))) + struct.pack('<H', rnd.choice((0, 4)) | rnd.choice((0, 0, 1, 2, 0x40, 0x43, 0xff00, rnd.getrandbits(16) & 0xff43))) + bytes(rnd.getrandbits(8) for _ in range(2)) + frame
            if rnd.randrange(3) == 0:                   # a TSO segment: headers the driver would repeat + the 12-byte description
                v6t, vl = rnd.getrandbits(1), rnd.getrandbits(1)
                eth = bytes(rnd.getrandbits(8) for _ in range(12)) + (b'\x81\x00\x00\x05' if vl else b'') + (b'\x86\xdd' if v6t else b'\x08\x00')
                iph = (struct.pack('>IHBB', 6 << 28, 999, 6, 64) + bytes(rnd.getrandbits(8) for _ in range(32))) if v6t else \
                    struct.pack('>BBHHHBBHII', 0x45, 0, 999, 7, 0x4000, 64, 6, 0x1234, rnd.getrandbits(32), rnd.getrandbits(32))
                tcp = struct.pack('>HHIIHHHH', 1, 2, 3, 4, 0x5019, 100, 0xbeef, 0)
                frame = eth + iph + tcp + bytes(rnd.getrandbits(8) for _ in range(rnd.choice((0, 1, 20, 300, 1400))))
                ctl = (16 if v6t else 8) | rnd.choice((0, 32)) | rnd.choice((0, 4))
                ctl |= rnd.choice((0, 0, 1, 2, 0x40, 0x43, 0xff00, rnd.getrandbits(16) & 0xff43))  # bits with no effect for clients 0-2
                tso = struct.pack('<HHHHI', len(eth), rnd.getrandbits(16), rnd.getrandbits(16), len(eth) + len(iph), rnd.getrandbits(32))
                wire = bytes((client, rnd.randrange(16))) + struct.pack('<H', ctl) + bytes(rnd.getrandbits(8) for _ in range(2)) + tso + frame
                tso_case = True
            port = 3
            name = 'from the host, TSO' if tso_case else 'from the host'
            for i in range(3):
                m.wr(m.sym['g_qos_enable'] + i, 1, rnd.getrandbits(1))
        buf = DDR_BASE + 0x800 * (case % 64)
        o = buf - DDR_BASE + ((h - 80) & 0xff) + 96
        b.ddr[buf - DDR_BASE:buf - DDR_BASE + 0x800] = bytes(rnd.getrandbits(8) for _ in range(0x800))
        b.ddr[o:o + len(wire)] = wire
        m.mem[base:base + 0x100] = bytes(rnd.getrandbits(8) for _ in range(0x100))     # stale slot contents
        m.wr(base + 16 + 12, 4, parse)
        if parse & 2 and parse & 0x01000000:
            m.wr(base + 16 + 8, 2, tci)
        m.wr(h + 0, 4, buf)
        m.wr(h + 4, 2, len(wire))
        odd_src = sched and not from_host and rnd.randrange(10) == 0
        if odd_src:                                     # a source number the image has no handler for
            port = rnd.choice((5, 6, 9, 300, 0x7fff))
        m.wr(h + 6, 2, port)
        rx_err = 0 if from_host or rnd.randrange(12) else rnd.choice((0x00010000, 0x10000000, 0x10010000, 0x00010000 | rnd.getrandbits(32)))
        m.wr(h + 8, 4, rx_err if rx_err else rnd.choice((0, 0, rnd.getrandbits(32) & ~0x10010000)))
        k = min(len(wire), 112)
        m.mem[h + 16:h + 16 + k] = wire[:k]
        # ---- the C model on a copy
        have_frame, req, stop = True, None, 0
        if sched:
            have_frame, stop = rnd.randrange(4) != 0, int(rnd.randrange(4) == 0)
            m.wr(m.sym['sync_mbox'], 4, stop)
            m.wr(m.sym['sync_mbox'] + 4, 4, rnd.getrandbits(1))
            m.mem[SCR:SCR + 0x100] = bytes(rnd.getrandbits(8) for _ in range(0x100))
            b.ddr[buf - DDR_BASE + 0x800:buf - DDR_BASE + 0x1000] = bytes(rnd.getrandbits(8) for _ in range(0x800))
            if rnd.randrange(3):
                ln = rnd.choice((1, 3, 8, 17, 64, 128))
                dm = SCR + rnd.randrange(0, 0x100 - ln)
                dd = buf + 0x800 + rnd.randrange(0x40, 0x700)
                if rnd.randrange(5):
                    dd = (dd & ~7) | (dm & 7)
                kind = rnd.randrange(8)
                req = (dd, dm, ln) if kind < 3 else (dm, dd, ln) if kind < 6 else rnd.choice(((dm, dm ^ 0x40, ln), (0x8000 | (dd & 7), dd, ln),
                                                                                               (dd, 0x4000 | (dd & 7), ln), (0x1ff8 | 0, dd & ~7, 16)))
                for i, v in enumerate(req):
                    m.wr(m.sym['msg_mbox'] + 4 * i, 4, v)
                m.wr(m.sym['msg_mbox'] + 12, 4, (rnd.getrandbits(15) << 17) | 1)
            else:
                m.wr(m.sym['msg_mbox'] + 12, 4, 0)
        dwin = 0x1000 if sched else 0x800
        cm = ctypes.create_string_buffer(bytes(m.mem), len(m.mem))
        cd = ctypes.create_string_buffer(bytes(b.ddr[buf - DDR_BASE:buf - DDR_BASE + dwin]), dwin)
        wa, wv = (ctypes.c_uint32 * 8)(), (ctypes.c_uint32 * 8)()
        # the two free-buffer counters the image reads before anything else (thresholds 64 and 128)
        short = (not from_host) and rnd.randrange(5) == 0
        bmu1 = rnd.choice((0, 63, 64, 0x10005, 0xffff)) if short else rnd.choice((64, 65, 0xffff, 0x7fff))
        bmu2 = rnd.choice((0, 127, 128, 0x20005, 0xffff)) if short else rnd.choice((128, 129, 0xffff, 0x7fff))
        m.hw[0xc1020020], m.hw[0xc1020024] = bmu1, bmu2
        io = Io(ctypes.cast(cm, ctypes.c_char_p), ctypes.cast(cd, ctypes.c_char_p), wa, wv, 0, 8, bmu1, bmu2)
        Lc = Layout(*[getattr(L, f) for f, _ in Layout._fields_])
        Lc.ddr_base = buf
        Lc.ddr_size = dwin
        if sched:
            rc = lib.class_min_scheduler_pass(ctypes.byref(io), ctypes.byref(Lc), b.mask[slot] if have_frame else 0)
        else:
            rc = (lib.class_min_rx_host if from_host else lib.class_min_rx_gem)(ctypes.byref(io), ctypes.byref(Lc))
        if rc:
            uncovered += 1
            continue
        # ---- the original
        nlog = len(m.hw_log)
        drop_before = m.rd32(m.sym['pe_status'] + 16)
        m.hw[0xc1020000] = b.mask[slot] if have_frame else 0
        trace = os.environ.get('TRACE_CASES') and str(case) in os.environ['TRACE_CASES'].split(',')
        if trace:                                       # exploration: which functions does the original enter?
            seen_fn = []
            for fname, a in m.fn.items():
                m.hooks[m.target(a)] = (lambda fname: lambda mm: seen_fn.append('%s[mtd %s]' % (fname, bytes(mm.mem[mm.r[8]:mm.r[8] + 24]).hex()) if fname in ('M_EXPT_process_packet', '_M_Rx_put_channel') else fname))(fname)
        b.pc = m.run_to(b.pc, b.head, max_steps=10 ** 8)
        if trace:
            m.hooks.clear()
            print('TRACE case %d (%s, parse %#x, port %d): %s' % (case, name, parse, port, ' '.join(seen_fn)))
        orig_wr = [(a, v) for a, v in m.hw_log[nlog:] if a in (0xc1020008, 0xc102000c, 0xc1020010, 0xc0250034)]
        model_wr = [(wa[i], wv[i]) for i in range(io.wr_n)]
        n += 1
        per_kind[name] = per_kind.get(name, 0) + 1
        pk = 'IPv6 handler' if parse & 0x01000000 and parse & 0x40 else 'IPv4 handler' if parse & 0x01000000 else 'bridge miss'
        if parse & 0x01000000 and parse & 0x16:
            pk = 'multicast handler' if parse & 0x10 and not parse & 2 else 'VLAN handler (miss)' if parse & 2 else 'PPPoE handler (miss)'
        if parse & 0x01000000 and parse & 0x40000000:
            pk = 'bridge miss (parser bridge bit on an IP frame)'
        if rx_err:
            pk = 'receive error status (dropped)'
        elif (not from_host) and ((bmu1 & 0xffff) < 64 or (bmu2 & 0xffff) < 128) and not sched:
            pk = 'buffers short: ' + ('dropped by congestion control' if m.rd32(m.sym['pe_status'] + 16) != drop_before else 'protected, ' + pk)
        if from_host:
            pk = ('host -> GEM port, TSO segment' if name.endswith('TSO') else 'host -> GEM port') if wire[0] <= 2 else 'host, no such port (dropped)'
        if sched:
            pk = 'scheduler pass: %s%s%s' % ('stopped' if stop else 'frame' if have_frame else 'idle', ', with a request' if req else '', '')
            if odd_src and have_frame and not stop:
                pk = 'scheduler pass: frame with an unknown source number (freed)'
            results[m.rd32(m.sym['msg_mbox'] + 12) >> 16] = results.get(m.rd32(m.sym['msg_mbox'] + 12) >> 16, 0) + (1 if req else 0)
        by_parse[pk] = by_parse.get(pk, 0) + 1
        what = []
        if bytes(m.mem[0:0x400]) != cm.raw[0:0x400]:
            d = [i for i in range(0x400) if m.mem[i] != cm.raw[i]]
            what.append('PBUF bytes differ at %s' % ['%#x: original %02x, model %02x' % (x, m.mem[x], cm.raw[x]) for x in d[:8]])
            what.append('EtherType %s, byte p+15 %02x, CTRL_to_Q %d, DSCP_to_Q[tos>>2] %d' % (frame[12:14].hex(), frame[15], m.rd(m.sym['CTRL_to_Q'], 1), m.rd(m.sym['DSCP_to_Q'] + (frame[15] >> 2), 1)))
        if bytes(b.ddr[buf - DDR_BASE:buf - DDR_BASE + dwin]) != cd.raw:
            what.append('DDR buffer differs')
        for nm, addr in (('pbuf_i', m.sym['pbuf_i']), ('pe_status.rx', m.sym['pe_status'] + 8), ('pe_status.tx', m.sym['pe_status'] + 12),
                         ('pe_status.drop', m.sym['pe_status'] + 16)) + \
                ((('pe_status.activity', m.sym['pe_status'] + 4), ('msg_mbox.request', m.sym['msg_mbox'] + 12),
                  ('sync_mbox.stopped', m.sym['sync_mbox'] + 4)) if sched else ()):
            if m.rd32(addr) != struct.unpack('>I', cm.raw[addr:addr + 4])[0]:
                what.append('%s %d vs %d' % (nm, m.rd32(addr), struct.unpack('>I', cm.raw[addr:addr + 4])[0]))
        if sched and bytes(m.mem[SCR:SCR + 0x100]) != cm.raw[SCR:SCR + 0x100]:
            what.append('DMEM request area differs')
        if orig_wr != model_wr:
            what.append('register writes %s vs %s' % ([(hex(a), hex(v)) for a, v in orig_wr], [(hex(a), hex(v)) for a, v in model_wr]))
        if what:
            diffs.append('case %d (%s, %d bytes, port %d, parse %#x): %s' % (case, name, len(frame), port, parse, '; '.join(what)))
    print('cases compared: %d (%s); inputs outside the model\'s scope: %d' % (n, ', '.join('%s %d' % kv for kv in sorted(per_kind.items())), uncovered))
    print('by path in the original: %s' % dict(sorted(by_parse.items())))
    print('result codes of the copy requests: %s' % dict(sorted((k, v) for k, v in results.items() if v)))
    print('cases in which the model and the original differ: %d' % len(diffs))
    for d in diffs[:8 if not os.environ.get('ALL_DIFFS') else None]:
        print('  ', d)
    return len(diffs) + (not init_same)


if __name__ == '__main__':
    sys.exit(main() != 0)
