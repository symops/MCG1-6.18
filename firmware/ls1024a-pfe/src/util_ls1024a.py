#!/usr/bin/env python3
"""A replacement for the UTIL firmware as this board uses it, written by hand in assembly.

Scope (see upstream-check/util_min_model.c): on this board nothing is ever sent to the UTIL PE, so the image
only has to start, keep its heartbeat, answer the host's memory-copy requests and take part in the stop
handshake. That is what is here; the IPsec, RTP and reassembly code of the original has no counterpart, the
input queue is looked at but never served, and the IPsec statistics command is answered with result code 3.

Checked like the TMU replacement: source -> esi_as.py -> bytes -> esi_dis.py -> text -> interpreter, next to the
original image on the same interpreter (bench of listing_rtp.py), through the same steps with the same host
inputs; compared after every step: pe_status, both mailboxes, the copied bytes (data memory, DDR, the CBUS
window) and the register writes other than those to the copy engine's address registers.

usage: util_new.py     (exit status 0 = no difference; writes util_new.elf to the job directory)
"""
import random
import sys

import esi_as
import esi_dis
import esi_elf
# Optional self-test / benchmark hooks below use the separate PFE
# firmware-model interpreter (listing_interp / listing_fastpath /
# listing_rtp), which is NOT part of this release. build_image() -- the
# reproducible build entry point -- uses none of them, so keep the import
# optional and let the standalone build work without the research harness.
try:
    from listing_fastpath import DDR_BASE
    from listing_interp import Machine
    from listing_rtp import UtilBench
except ImportError:
    DDR_BASE = 0x80000000
    Machine = UtilBench = None

BASE = 0x03f80000
P = 2500000000

SOURCE = "u_entry:\n" + ''.join('    li r%d, #0\n' % i for i in range(16)) + '''    li r0, #7968
    li r7, #32
    rcsr r8, THREAD[0x0]
    or r8, #2
    wcsr THREAD[0x0], r8
    CALL @u_main
entry_stop:
    wait/stop
    JMP @entry_stop

u_exception:
    li r7, #8104
''' + ''.join('    sw r%d, [r7+%d]\n' % (i, 16 + 4 * i) for i in range(16)) + '''    rcsr r12, THREAD[0x9]
    rcsr r13, THREAD[0xa]
    rcsr r14, THREAD[0xb]
    rcsr r15, THREAD[0xc]
    sw r12, [r7+0]
    sw r13, [r7+4]
    sw r14, [r7+8]
    sw r15, [r7+12]
    li r7, #32
    mov r8, r12
    JMP @u_handle_exception

u_handle_exception:
    li r9, #0
    movhi r10, #0x4445_0000
    or r10, #0x4144
    sw r10, [r9+0]
    sw r8, [r9+4]
    movhi r10, #0x5354_0000
    or r10, #0x4f50
    sw r10, [r9+0]
hx_loop:
    wait/stop
    JMP @hx_loop

u_efet:
    and r10, #0x03ff
    movhi r11, #0xc106_0000
    cmp r9, #0x1fff
    bhi @ef_in
    orhi r10, #0x0001_0000
    sw r10, [r11+4]
    sw r9, [r11+8]
    sw r8, [r11+0]
    JMP @ef_wait
ef_in:
    sw r10, [r11+4]
    sw r8, [r11+8]
    sw r9, [r11+0]
ef_wait:
    lw r8, [r11+12]
    and r8, #0x0001
    beqz r8 -> @ef_wait
    RETURN

u_request:
    add r0, #-160
    sw r1, [sp+156]
    sw r4, [sp+152]
    sw r5, [sp+148]
    sw r6, [sp+144]
    li r11, #4744
    lw r4, [r11+0]
    lw r5, [r11+4]
    lw r6, [r11+8]
    mov r9, r4
    and r9, #0x0007
    mov r10, r5
    and r10, #0x0007
    li r8, #1
    cmp r9, r10
    bne @rq_out
    mov r11, r5
    add r11, r6
    mov r12, r4
    add r12, r6
    cmp r11, #0x2000
    bhi @rq_notdmem
    li r8, #2
    li r9, #131071
    cmp r4, r9
    bls @rq_out
    movhi r9, #0x8600_0000
    cmp r12, r9
    bhi @rq_out
    JMP @rq_copy
rq_notdmem:
    li r8, #3
    li r9, #131071
    cmp r5, r9
    bls @rq_out
    movhi r9, #0x8600_0000
    cmp r11, r9
    bhi @rq_win_src
    cmp r12, #0x2000
    bls @rq_copy
    li r8, #2
    movhi r9, #0xc02f_0000
    or r9, #0xffff
    cmp r4, r9
    bls @rq_out
    movhi r9, #0xc031_0000
    cmp r12, r9
    bhi @rq_out
    JMP @rq_bounce
rq_win_src:
    movhi r9, #0xc02f_0000
    or r9, #0xffff
    cmp r5, r9
    bls @rq_out
    movhi r9, #0xc031_0000
    cmp r11, r9
    bhi @rq_out
    li r8, #2
    li r9, #131071
    cmp r4, r9
    bls @rq_out
    movhi r9, #0x8600_0000
    cmp r12, r9
    bhi @rq_out
rq_bounce:
    mov r9, r0
    add r9, #11
    shr r9, #3
    shl r9, #3
    mov r10, r5
    and r10, #0x0007
    add r9, r10
    sw r9, [sp+140]
    mov r8, r9
    mov r9, r5
    mov r10, r6
    CALL @u_efet
    mov r8, r4
    lw r9, [sp+140]
    mov r10, r6
    CALL @u_efet
    li r8, #0
    JMP @rq_out
rq_copy:
    mov r8, r4
    mov r9, r5
    mov r10, r6
    CALL @u_efet
    li r8, #0
rq_out:
    lw r1, [sp+156]
    lw r4, [sp+152]
    lw r5, [sp+148]
    lw r6, [sp+144]
    add r0, #160
    RETURN

u_beat:
    ADDSP #-8
    sw r1, [sp+8]
    sw r4, [sp+4]
    li r9, #0
    lw r8, [r9+4]
    add r8, #1
    sw r8, [r9+4]
    li r4, #4744
    lw r8, [r4+12]
    mov r9, r8
    and r9, #0x0001
    beqz r9 -> @bt_out
    shr r8, r8, #16
    cmp r8, #0x0e09
    bne @bt_req
    li r8, #3
    JMP @bt_ans
bt_req:
    CALL @u_request
bt_ans:
    shl r8, r8, #16
    sw r8, [r4+12]
bt_out:
    lw r1, [sp+8]
    lw r4, [sp+4]
    ADDSP #8
    RETURN

u_main:
    li r9, #0
    movhi r8, #0x494e_0000
    or r8, #0x4954
    sw r8, [r9+0]
    movhi r8, #0x5255_0000
    or r8, #0x4e20
    sw r8, [r9+0]
    movhi r10, #0xc100_0000
    li r8, #-1
    sw r8, [r10+4]
    li r8, #13
    sw r8, [r10+8]
    movhi r8, #0x9502_0000
    or r8, #0xf900
    sw r8, [r10+16]
    add r8, #-1
    sw r8, [r10+20]
    li r8, #256
    sw r8, [r10+4]
u_loop:
    CALL @u_beat
u_check:
    li r4, #7448
    lw r8, [r4+0]
    beqz r8 -> @u_run
    li r8, #1
    sw r8, [r4+4]
    CALL @u_beat
    JMP @u_check
u_run:
    sw r8, [r4+4]
    movhi r9, #0xc103_0000
    lw r8, [r9+12]
    movhi r9, #0xc100_0000
    lw r8, [r9+12]
    JMP @u_loop
'''

DATA = dict(pe_status=0x0, msg_mbox=0x1288, sync_mbox=0x1d18, exception_dump=0x1fa8)
MB, SY, SCR, WIN, LM = 0x1288, 0x1d18, 0x1300, 0x2000, 0xc0300000


def build_image():
    lines = [l for l in SOURCE.strip().split('\n') if l.strip()]
    code, labels, lst = esi_as.assemble(lines, BASE, want_listing=True)
    dec = esi_dis.listing(code, BASE)
    assert dec == lst, 'the bytes do not read back as the source'
    fns = sorted((a, n) for n, a in labels.items() if n.startswith('u_') and n not in ('u_loop', 'u_check', 'u_run'))
    text = ''
    for (a, n), nxt in zip(fns, [x[0] for x in fns[1:]] + [BASE + len(code)]):
        text += '==== util:%s @%#x size %d ====\n' % (n, a, nxt - a)
        text += ''.join(' %x: %s\n' % (ia, s) for ia, _b, s in dec if a <= ia < nxt)
    vector = labels['u_entry'].to_bytes(4, 'big') + labels['u_exception'].to_bytes(4, 'big') * 9
    P1, N8, W, A, X = esi_elf.SHT_PROGBITS, esi_elf.SHT_NOBITS, esi_elf.SHF_WRITE, esi_elf.SHF_ALLOC, esi_elf.SHF_EXECINSTR
    sections = [('.ddr_text', P1, A | X, BASE, code),
                ('.ddr_sh', N8, W | A, 0x03f89e28, 0xcc0),            # the driver asks for this section by name
                ('.dmem_pestatus', P1, W | A, 0x0, b'****' + bytes(28)),
                ('.dmem_bss', N8, W | A, 0x20, 0x1200),
                ('.dmem_sh', P1, W | A, 0x1220, bytes(0xb04)),
                ('.dmem_stack', N8, W | A, 0x1d24, 0x200),
                ('.vector', P1, A, 0x1f80, vector),
                ('.version', P1, 0, 0xff000000, b'pfe_nas_2_00_3\0')]
    where = lambda a: '.dmem_pestatus' if a == 0 else '.vector' if a >= 0x1f80 else '.dmem_sh'
    names = {'u_entry': '__pfe_entry', 'u_exception': '__handle_exception'}
    symbols = [(n, a, 0, 0x11, where(a)) for n, a in sorted(DATA.items())] + [(names.get(n, n[2:]), a, 0, 0x12, '.ddr_text') for a, n in fns]
    return esi_elf.write(sections, symbols, labels['u_entry']), code, labels, text, len(dec)


def new_bench(text, mem0):
    """the bench of listing_rtp.UtilBench around the replacement image instead of the original"""
    b = UtilBench.__new__(UtilBench)
    m = b.m = Machine('util', pe_id=10, listing=text)
    m.regions = []                                             # the original's DDR sections do not belong to this image
    b.ddr, b.lmem = bytearray(0x10000), bytearray(0x10000)
    m.regions.append((DDR_BASE, b.ddr))
    m.regions.append((b.LMEM, b.lmem))
    b.rxq, b.to_class, b.freed, b.nb, b.to_tmu = [], [], [], 0, []
    m.hw_read[0xc103000c] = lambda mm: 0
    for base in (0xc1040000, 0xc1060000):
        m.hw[base + 12] = 1
        m.hw_write[base] = (lambda base: lambda mm, a0: b.efet(base, a0))(base)
    m.mem[0:0x2000] = bytes(0x2000)
    for (region, addr), data in mem0.items():
        if region == 'dmem':
            m.mem[addr:addr + len(data)] = data
    return b


def main():
    rnd = random.Random(20261112)
    elf, code, labels, text, n = build_image()
    mem0, version, _syms, secs = esi_elf.load(elf, 'util')
    out = 'util_new.elf'
    open(out, 'wb').write(elf)
    print('replacement image: %d instructions, %d bytes of code (original: 8362 instructions, 23828 bytes), ELF of %d bytes (%s), '
          'version "%s"; the loader model accepts it; .dmem_sh at %#x, .ddr_sh at %#x'
          % (n, len(code), len(elf), out, version, secs['.dmem_sh'], secs['.ddr_sh']))
    A = UtilBench(bytearray(0x10000))
    B = new_bench(text, mem0)
    clock = [A.m.steps % 0x40000000 + 0x6afd06ff + 1000]

    def crawl(mm):
        clock[0] += 7
        return clock[0]
    A.m.hw_read[0xc100000c] = crawl
    efet = lambda a: 0xc1040000 <= a < 0xc1040100 or 0xc1060000 <= a < 0xc1060100
    heads = {A: (A.head, 0x3f802a6), B: (labels['u_loop'], labels['u_check'])}
    B.pc = B.m.run_to(B.m.start('u_main'), labels['u_loop'], max_steps=10 ** 12)
    wa, wb = [x for x in A.m.hw_log if not efet(x[0])], [x for x in B.m.hw_log if not efet(x[0])]
    print('start-up: the same %d register writes in the same order: %s; cpu_state "%s" / "%s"' % (
        len(wa), wa == wb, bytes(A.m.mem[0:4]).decode(), bytes(B.m.mem[0:4]).decode()))
    ok = wa == wb and bytes(A.m.mem[0:4]) == bytes(B.m.mem[0:4]) == b'RUN '

    def state(b):
        m = b.m
        return {'pe_status': bytes(m.mem[0:20]), 'msg_mbox': bytes(m.mem[MB:MB + 16]), 'sync_mbox': bytes(m.mem[SY:SY + 8]),
                'scratch': bytes(m.mem[SCR:SCR + 0x100]), 'ddr': bytes(b.ddr[:WIN]), 'window': bytes(b.lmem[:0x400])}

    def new_request():
        if not rnd.randrange(3):
            return [(MB + 12, (rnd.getrandbits(15) << 17).to_bytes(4, 'big'))], 'no request', False
        ln = rnd.choice((1, 3, 8, 17, 64, 100))
        dm = SCR + rnd.randrange(0, 0x100 - ln)
        dd = DDR_BASE + rnd.randrange(0x40, WIN - 0x100)
        wn = LM + rnd.randrange(0x10, 0x300)
        if rnd.randrange(5):
            dd = (dd & ~7) | (dm & 7)
        wn = (wn & ~7) | (dd & 7)
        kind = rnd.randrange(11)
        req, name = ((dd, dm, ln), 'DMEM -> DDR') if kind < 3 else ((dm, dd, ln), 'DDR -> DMEM') if kind < 6 else \
            ((wn, dd, ln), 'DDR -> CBUS window') if kind == 6 else ((dd, wn, ln), 'CBUS window -> DDR') if kind == 7 else rnd.choice((
                ((dm, dm ^ 0x40, ln), 'DMEM -> DMEM'), ((0x8000 | (dd & 7), dd, ln), 'DDR -> low address'),
                ((dd, 0x4000 | (dd & 7), ln), 'low address -> DDR'), ((0x1ff8, dd & ~7, 16), 'DDR -> across the end of DMEM'),
                ((dd, 0x90000000 | (dd & 7), ln), 'above DDR -> DDR'), ((0x90000000 | (dm & 7), dm, ln), 'DMEM -> above DDR'),
                ((dm, wn, ln), 'CBUS window -> DMEM'), ((wn, dm, ln), 'DMEM -> CBUS window')))
        ed = [(MB + 4 * i, v.to_bytes(4, 'big')) for i, v in enumerate(req)] + [(MB + 12, ((rnd.getrandbits(15) << 17) | 1).to_bytes(4, 'big'))]
        return ed, name if (req[0] & 7) == (req[1] & 7) else name + ', misaligned', 'window' in name

    steps = diffs = 0
    kinds, codes = {}, {}
    for case in range(1500):
        beat = rnd.choice((rnd.getrandbits(32), 0xffffffff, rnd.randrange(1000))).to_bytes(4, 'big')
        scr = bytes(rnd.getrandbits(8) for _ in range(0x100))
        dd = bytes(rnd.getrandbits(8) for _ in range(WIN))
        lw = bytes(rnd.getrandbits(8) for _ in range(0x400))
        stop = int(rnd.randrange(4) == 0)
        base_ed = [(4, beat), (SCR, scr), (SY, (stop and rnd.choice((1, 1, 0x100))).to_bytes(4, 'big')), (SY + 4, rnd.getrandbits(1).to_bytes(4, 'big'))]
        for b in (A, B):
            b.ddr[:WIN] = dd
            b.lmem[:0x400] = lw
        ed, rq, win = new_request()
        plan = [('pass' if stop else 'full', base_ed + ed, rq, win)]
        if stop:
            for _ in range(rnd.randrange(1, 4)):
                e2, r2, w2 = new_request() if rnd.getrandbits(1) else ([], None, False)
                plan.append(('turn', e2, r2, w2))
            plan.append(('resume', [(SY, bytes(4))], None, False))
        for what, edits, rq, win in plan:
            res = []
            for b in (A, B):
                for a, v in edits:
                    b.m.mem[a:a + len(v)] = v
                n0 = len(b.m.hw_log)
                head, check = heads[b]
                b.pc = b.m.run_to(b.pc, check if what in ('pass', 'turn') else head, max_steps=10 ** 12)
                res.append((state(b), [x for x in b.m.hw_log[n0:] if not efet(x[0])]))
            steps += 1
            kinds[what] = kinds.get(what, 0) + 1
            if rq and rq != 'no request':
                codes.setdefault(rq, set()).add(int.from_bytes(res[0][0]['msg_mbox'][12:14], 'big'))
            if res[0] != res[1]:
                diffs += 1
                if diffs <= 6:
                    bad = [k for k in res[0][0] if res[0][0][k] != res[1][0][k]] + (['register writes'] if res[0][1] != res[1][1] else [])
                    print('   DIFFERENT case %d step %s (%s): %s  %s / %s' % (case, what, rq, bad, res[0][0]['msg_mbox'].hex(), res[1][0]['msg_mbox'].hex()))
    print('steps compared: %d  %s' % (steps, kinds))
    print('result codes per kind of request (same on both sides): %s' % {k: sorted(v) for k, v in sorted(codes.items())})
    print('steps in which the replacement and the original differ: %d' % diffs)
    return ok and diffs == 0


if __name__ == '__main__':
    sys.exit(0 if main() else 1)
