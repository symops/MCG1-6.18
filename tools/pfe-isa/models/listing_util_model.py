#!/usr/bin/env python3
"""Differential test: util_min_model.c against the decoded util listing.

What is compared is what the host can observe of an idle UTIL PE: pe_status, the request mailbox
(msg_mbox), the stop mailbox (sync_mbox), the bytes a copy request moves (a DMEM scratch area and a
DDR window) and the register writes. The PE's private timer state is not part of the comparison.

Each case sets a random state (heartbeat value, a copy request of one of several kinds or none, a
stop request or none) and runs the same steps on both sides:
  pass     - from the head of the main loop to the stop test (heartbeat, request);
  turn     - while stopped: one turn of the waiting loop (acknowledge, heartbeat, request),
             possibly with a new request written in between, as a host would do;
  resume   - the stop is lifted: the rest of the pass, back to the loop head.

usage: listing_util_model.py     (exit status 0 = identical)
"""
import ctypes
import os
import random
import subprocess
import sys

from listing_fastpath import DDR_BASE
from listing_rtp import UtilBench

HERE = os.path.dirname(os.path.abspath(__file__))
STOP_TEST = 0x3f802a6                                   # util_main: "lw r9, &sync_mbox" - the stop test
SCR = 0x1300                                            # DMEM scratch (inside rtpflow_cache, unused when idle)
WIN = 0x2000


class Layout(ctypes.Structure):
    _fields_ = [(n, ctypes.c_uint32) for n in ('pe_status', 'msg_mbox', 'sync_mbox', 'ddr_base', 'ddr_size')]


class Io(ctypes.Structure):
    _fields_ = [('dmem', ctypes.c_char_p), ('ddr', ctypes.c_char_p), ('wr_addr', ctypes.POINTER(ctypes.c_uint32)),
                ('wr_val', ctypes.POINTER(ctypes.c_uint32)), ('wr_n', ctypes.c_int), ('wr_max', ctypes.c_int)]


def build():
    so = os.path.join(os.environ.get('TMPDIR', '/tmp'), 'util_min_model.%d.so' % os.getpid())
    subprocess.run(['cc', '-shared', '-fPIC', '-O1', '-Wall', '-Wextra'] + os.environ.get('MODEL_CFLAGS', '').split() +
                   [os.path.join(HERE, 'util_min_model.c'), '-o', so],
                   check=True)
    lib = ctypes.CDLL(so)
    os.unlink(so)
    return lib


def main():
    rnd = random.Random(20261111)
    lib = build()
    ddr = bytearray(0x10000)
    b = UtilBench(ddr)
    m = b.m
    assert m.ins[STOP_TEST].startswith('lw r9'), m.ins[STOP_TEST]
    # let the cycle counter crawl (7 cycles per read): at one cycle per interpreted instruction every pass
    # replays about 500 software-timer ticks (600 000 instructions), which changes nothing the host can see.
    # It must not stand still: hw_timer_update takes "same value as last time" for a full wrap of the counter.
    clock = [0x6afd06ff + 1000 + m.steps % 0x40000000]      # inside ~P ... 0xffffffff, far from the reload

    def crawl(mm):
        clock[0] += 7
        return clock[0]
    m.hw_read[0xc100000c] = crawl
    st, mb, sy = m.sym['pe_status'], m.sym['msg_mbox'], m.sym['sync_mbox']
    L = Layout(st, mb, sy, DDR_BASE, WIN)
    efet = lambda a: 0xc1040000 <= a < 0xc1040100 or 0xc1060000 <= a < 0xc1060100

    # ---- start-up
    cm = ctypes.create_string_buffer(0x2000)
    wa, wv = (ctypes.c_uint32 * 16)(), (ctypes.c_uint32 * 16)()
    io = Io(ctypes.cast(cm, ctypes.c_char_p), None, wa, wv, 0, 16)
    lib.util_min_init(ctypes.byref(io), ctypes.byref(L))
    orig = [(a, v) for a, v in m.hw_log if not efet(a)]
    init_same = [(wa[i], wv[i]) for i in range(io.wr_n)] == orig and cm.raw[st:st + 4] == bytes(m.mem[st:st + 4]) == b'RUN '
    print('start-up: the model makes the same %d register writes in the same order (all the original has made so far) '
          'and ends in "RUN ": %s' % (io.wr_n, init_same))

    def state():
        return {'pe_status': bytes(m.mem[st:st + 20]), 'msg_mbox': bytes(m.mem[mb:mb + 16]), 'sync_mbox': bytes(m.mem[sy:sy + 8]),
                'scratch': bytes(m.mem[SCR:SCR + 0x100]), 'ddr': bytes(ddr[:WIN])}

    def new_request():
        if not rnd.randrange(3):
            m.wr(mb + 12, 4, rnd.getrandbits(15) << 17)
            return 'no request'
        ln = rnd.choice((1, 3, 8, 17, 64, 128))
        dm = SCR + rnd.randrange(0, 0x100 - ln)
        dd = DDR_BASE + rnd.randrange(0x40, WIN - 0x100)
        if rnd.randrange(5):
            dd = (dd & ~7) | (dm & 7)
        kind = rnd.randrange(9)
        req, name = ((dd, dm, ln), 'DMEM -> DDR') if kind < 3 else ((dm, dd, ln), 'DDR -> DMEM') if kind < 6 else rnd.choice((
            ((dm, dm ^ 0x40, ln), 'DMEM -> DMEM'), ((0x8000 | (dd & 7), dd, ln), 'DDR -> low address'),
            ((dd, 0x4000 | (dd & 7), ln), 'low address -> DDR'), ((0x1ff8, dd & ~7, 16), 'DDR -> across the end of DMEM'),
            ((dd, 0x90000000 | (dd & 7), ln), 'above DDR -> DDR'), ((0x90000000 | (dm & 7), dm, ln), 'DMEM -> above DDR')))
        for i, v in enumerate(req):
            m.wr(mb + 4 * i, 4, v)
        m.wr(mb + 12, 4, (rnd.getrandbits(15) << 17) | 1)
        return name if (req[0] & 7) == (req[1] & 7) else name + ', misaligned'

    lib.util_min_pass.argtypes = lib.util_min_stopped_turn.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]
    steps = diffs = uncovered = 0
    kinds, codes = {}, {}
    for case in range(1500):
        m.wr(st + 4, 4, rnd.choice((rnd.getrandbits(32), 0xffffffff, rnd.randrange(1000))))
        m.mem[SCR:SCR + 0x100] = bytes(rnd.getrandbits(8) for _ in range(0x100))
        ddr[:WIN] = bytes(rnd.getrandbits(8) for _ in range(WIN))
        stop = int(rnd.randrange(4) == 0)
        m.wr(sy, 4, stop and rnd.choice((1, 1, 0x100, 0x80000000)))
        m.wr(sy + 4, 4, rnd.getrandbits(1))
        plan = [('pass' if stop else 'full', new_request())]
        if stop:
            plan += [('turn', None)] * rnd.randrange(1, 4) + [('resume', None)]
        for what, rq in plan:
            if what == 'turn' and rnd.getrandbits(1):
                rq = new_request()
            if what == 'resume':
                m.wr(sy, 4, 0)
                if rnd.getrandbits(1):
                    rq = new_request()
            cm = ctypes.create_string_buffer(bytes(m.mem), len(m.mem))
            cd = ctypes.create_string_buffer(bytes(ddr[:WIN]), WIN)
            wa, wv = (ctypes.c_uint32 * 8)(), (ctypes.c_uint32 * 8)()
            io = Io(ctypes.cast(cm, ctypes.c_char_p), ctypes.cast(cd, ctypes.c_char_p), wa, wv, 0, 8)
            want_rc = {'pass': 1, 'full': 0, 'turn': 1, 'resume': 0}[what]
            if what in ('pass', 'full'):
                rc = lib.util_min_pass(ctypes.byref(io), ctypes.byref(L), 0)
            else:
                rc = lib.util_min_stopped_turn(ctypes.byref(io), ctypes.byref(L), 0)
            nlog = len(m.hw_log)
            b.pc = m.run_to(b.pc, STOP_TEST if what in ('pass', 'turn') else b.head, max_steps=10 ** 8)
            if rc < 0:
                uncovered += 1
                break
            steps += 1
            key = {'pass': 'pass up to the stop test, stop asked', 'full': 'whole pass', 'turn': 'turn while stopped',
                   'resume': 'stop lifted, rest of the pass'}[what]
            kinds[key] = kinds.get(key, 0) + 1
            if rq and rq != 'no request' and what != 'resume':     # a request written at "resume" is served by the next pass
                code = m.rd32(mb + 12) >> 16
                codes.setdefault(rq, set()).add(code)
            got = state()
            model = {'pe_status': cm.raw[st:st + 20], 'msg_mbox': cm.raw[mb:mb + 16], 'sync_mbox': cm.raw[sy:sy + 8],
                     'scratch': cm.raw[SCR:SCR + 0x100], 'ddr': cd.raw}
            wr_orig = [(a, v) for a, v in m.hw_log[nlog:] if not efet(a)]
            bad = [k for k in got if got[k] != model[k]] + (['register writes'] if wr_orig or io.wr_n else []) + \
                ([] if rc == want_rc else ['return value %d, expected %d' % (rc, want_rc)])
            if bad:
                diffs += 1
                if diffs <= 8:
                    print('DIFFERENT case %d step %s (%s): %s' % (case, what, rq, bad))
                    for k in bad:
                        if k in got and len(got[k]) <= 20:
                            print('    %s original %s model %s' % (k, got[k].hex(), model[k].hex()))
    print('steps compared: %d  %s' % (steps, kinds))
    print('result codes seen per kind of request: %s' % {k: sorted(v) for k, v in sorted(codes.items())})
    print('steps outside the model: %d' % uncovered)
    print('steps in which the model and the original differ: %d' % diffs)
    sys.exit(0 if init_same and not diffs else 1)


if __name__ == '__main__':
    main()
