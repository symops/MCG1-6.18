#!/usr/bin/env python3
"""A replacement for the TMU firmware, written by hand in assembly - work in progress, function by function.

Each routine below is new text (written from upstream-check/tmu_model.c and tmu_behaviour.md, i.e. from the
documented behaviour), assembled with esi_as.py behind the original TMU code, decoded again from the bytes with
esi_dis.py and run on the listing interpreter next to the original function it is meant to replace, from the
same random states. A routine is "done" when return value, memory and hardware accesses agree in every case.

Done so far:
  r_highest_bit    <-> tmu:get_highest_bit
  r_QM_get_packet  <-> tmu:QM_get_packet   (strict priority, round robin, and the two hardware-assisted algorithms
                                            with their 10 000-poll time-out)
  r_M_QM_process_packet <-> tmu:M_QM_process_packet   (the whole dequeue step: port and shaper gating, choice of
                                            scheduler, result register, counters, statistics, both self-stops)
  r_lowest_bit     <-> tmu:get_lowest_bit
  r_tmu_process_cmds, r_tmu_shaper_config, r_tmu_scheduler_config <-> the originals (configuration on a host command)
  r_tmu_init with r_tmu_gem_init, r_tmu3_init, r_tmu_baseaddr_init, r_sched_set, r_memset <-> tmu:tmu_init
  r_tmu_main, r_handle_exception, r_entry, r_exception (HEAD) - and the whole as a stand-alone image (build_image):
      ELF file with its own vector table and data sections, run against the whole original from the main function

usage: tmu_new.py     (exit status 0 = every routine done so far agrees with the original)
"""
import random
import sys

import esi_as
import esi_dis
# Optional self-test / benchmark hooks below use the separate PFE
# firmware-model interpreter (listing_interp / listing_fastpath /
# listing_rtp), which is NOT part of this release. build_image() -- the
# reproducible build entry point -- uses none of them, so keep the import
# optional and let the standalone build work without the research harness.
try:
    from listing_interp import Machine
except ImportError:
    Machine = None

BASE = 0x10a20                      # behind the original .pmem (2590 bytes); TMU program memory is 0x2000 bytes

HEAD = '''
r_entry:
    li r0, #0
    li r1, #0
    li r2, #0
    li r3, #0
    li r4, #0
    li r5, #0
    li r6, #0
    li r7, #0
    li r8, #0
    li r9, #0
    li r10, #0
    li r11, #0
    li r12, #0
    li r13, #0
    li r14, #0
    li r15, #0
    li r0, #1900
    li r7, #160
    rcsr r8, THREAD[0x0]
    or r8, #2
    wcsr THREAD[0x0], r8
    CALL @r_tmu_main
entry_stop:
    wait/stop
    JMP @entry_stop

r_exception:
    li r7, #40
    sw r0, [r7+16]
    sw r1, [r7+20]
    sw r2, [r7+24]
    sw r3, [r7+28]
    sw r4, [r7+32]
    sw r5, [r7+36]
    sw r6, [r7+40]
    sw r7, [r7+44]
    sw r8, [r7+48]
    sw r9, [r7+52]
    sw r10, [r7+56]
    sw r11, [r7+60]
    sw r12, [r7+64]
    sw r13, [r7+68]
    sw r14, [r7+72]
    sw r15, [r7+76]
    rcsr r12, THREAD[0x9]
    rcsr r13, THREAD[0xa]
    rcsr r14, THREAD[0xb]
    rcsr r15, THREAD[0xc]
    sw r12, [r7+0]
    sw r13, [r7+4]
    sw r14, [r7+8]
    sw r15, [r7+12]
    li r7, #160
    mov r8, r12
    JMP @r_handle_exception

r_handle_exception:
    li r9, #128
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

r_tmu_main:
    ADDSP #-20
    sw r1, [sp+20]
    sw r2, [sp+16]
    sw r4, [sp+12]
    sw r5, [sp+8]
    sw r6, [sp+4]
    li r6, #128
    movhi r8, #0x494e_0000
    or r8, #0x4954
    sw r8, [r6+0]
    CALL @r_tmu_init
    movhi r8, #0x5255_0000
    or r8, #0x4e20
    sw r8, [r6+0]
    li r5, #1224
    li r4, #1448
main_loop:
    lw r8, [r6+4]
    add r8, #1
    sw r8, [r6+4]
    lw r8, [r5+12]
    beqz r8 -> @main_sync
    lw r8, [r5+0]
    CALL @r_tmu_process_cmds
    li r8, #0
    sw r8, [r5+12]
main_sync:
    lw r8, [r4+0]
    beqz r8 -> @main_go
    li r8, #1
    sw r8, [r4+4]
    JMP @main_loop
main_go:
    sw r8, [r4+4]
    CALL @r_M_QM_process_packet
    JMP @main_loop
'''

SOURCE = '''
r_highest_bit:
    li r9, #-1
    beqz r8 -> @hb_done
    li r9, #0
hb_nib:
    cmp r8, #0x000f
    bls @hb_bit
    shr r8, #4
    add r9, #4
    JMP @hb_nib
hb_bit:
    cmp r8, #0x0001
    bls @hb_done
    shr r8, #1
    add r9, #1
    JMP @hb_bit
hb_done:
    mov r8, r9
    RETURN

r_QM_get_packet:
    ADDSP #-12
    sw r1, [sp+12]
    sw r4, [sp+8]
    sw r5, [sp+4]
    mov r4, r8
    mov r5, r9
    lbu r10, [r4+12]
    mov r11, r10
    add r11, #-1
    cmp r11, #0x0001
    bhi @soft
    or r10, #16
    lbu r12, [r4+13]
    li r11, #0
    mov r13, r4
    add r13, #16
hwloop:
    cmp r11, r12
    bhs @hwgo
    lw r14, [r13+r11*4]
    and r14, r5
    beqz r14 -> @hwnext
    li r14, #1
    shl r14, r14, r11
    shl r14, #8
    or r10, r14
hwnext:
    add r11, #1
    JMP @hwloop
hwgo:
    lw r13, [r4+0]
    sw r10, [r13+0]
    li r11, #10000
poll:
    lw r12, [r13+8]
    mov r14, r12
    and r14, #0x8000
    bnez r14 -> @hwok
    add r11, #-1
    bnez r11 -> @poll
    li r8, #-1
    JMP @ret
hwok:
    shr r8, r12, #24
    JMP @ret
soft:
    lw r8, [r4+4]
    and r8, r5
    cmp r10, #0x0003
    bne @prio
    lbu r11, [r4+14]
    li r12, #-1
    shl r12, r12, r11
    not r12, r12
    and r12, r8
    beqz r12 -> @prio
    mov r8, r12
prio:
    CALL @r_highest_bit
    lbu r10, [r4+12]
    cmp r10, #0x0003
    bne @ret
    sb r8, [r4+14]
ret:
    lw r1, [sp+12]
    lw r4, [sp+8]
    lw r5, [sp+4]
    ADDSP #12
    RETURN

r_M_QM_process_packet:
    ADDSP #-24
    sw r1, [sp+24]
    sw r2, [sp+20]
    sw r3, [sp+16]
    sw r4, [sp+12]
    sw r5, [sp+8]
    sw r6, [sp+4]
    movhi r9, #0xc126_0000
    lw r8, [r9+0]
    mov r10, r8
    and r10, #0x0007
    bnez r10 -> @out
    shr r5, r8, #3
    and r5, #0xffff
    shr r3, r8, #19
    and r3, #0x03ff
    lw r10, [r9+84]
    shr r10, r10, #29
    li r4, #552
    lbu r11, [r4+0]
    cmp r11, #0x0009
    bne @gem
    li r11, #360
    lw r11, [r11+r10*4]
    and r5, r11
    JMP @shapers
gem:
    lbu r11, [r4+3]
    beqz r11 -> @shapers
    and r10, #0x0001
    beqz r10 -> @out
shapers:
    li r2, #-1
    lbu r12, [r4+1]
    li r11, #0
    mov r13, r4
    add r13, #8
shloop:
    cmp r11, r12
    bhs @shdone
    shr r14, r3, r11
    and r14, #0x0001
    bnez r14 -> @shnext
    lw r14, [r13+0]
    bic r2, r2, r14
shnext:
    add r13, #16
    add r11, #1
    JMP @shloop
shdone:
    and r2, r5
    beqz r2 -> @out
    li r9, #128
    lw r10, [r9+8]
    add r10, #1
    sw r10, [r9+8]
    lbu r3, [r4+2]
scan:
    add r3, #-1
    cmp r3, #0x0000
    blt @fatal1
    shl r5, r3, #5
    shl r10, r3, #4
    add r5, r10
    add r5, r4
    add r5, #164
    lw r10, [r5+4]
    and r10, r2
    beqz r10 -> @scan
    mov r8, r5
    mov r9, r10
    CALL @r_QM_get_packet
    cmp r8, #0x0000
    blt @fatal2
    mov r6, r8
    mov r10, r4
    add r10, #612
    lbu r10, [r10+r6*1]
    movhi r9, #0xc126_0000
    or r9, #72
    add r9, r10
    mov r10, r6
    or r10, #0x0080
    sw r10, [r9+0]
    li r9, #128
    lw r10, [r9+12]
    add r10, #1
    sw r10, [r9+12]
    li r9, #1456
    lw r10, [r9+r6*4]
    add r10, #1
    sw r10, [r9+r6*4]
    li r9, #416
    lw r3, [r9+0]
    mov r10, r3
    and r10, #0x0001
    beqz r10 -> @st2
    li r9, #1240
    shl r10, r6, #3
    add r9, r10
    lw r10, [r9+12]
    add r10, #1
    sw r10, [r9+12]
st2:
    mov r10, r3
    and r10, #0x0002
    beqz r10 -> @lenmask
    li r9, #1240
    lw r10, [r9+136]
    add r10, #1
    sw r10, [r9+136]
    movhi r11, #0xc126_0000
    or r11, #8
    shl r10, r6, #2
    add r11, r10
    lw r11, [r11+0]
    lw r10, [r9+4]
    add r10, r11
    sw r10, [r9+4]
lenmask:
    mov r10, r4
    add r10, #548
    lw r10, [r10+r6*4]
    movhi r9, #0xc126_0000
    sw r10, [r9+96]
out:
    lw r1, [sp+24]
    lw r2, [sp+20]
    lw r3, [sp+16]
    lw r4, [sp+12]
    lw r5, [sp+8]
    lw r6, [sp+4]
    ADDSP #24
    RETURN
fatal1:
    lbu r10, [r4+2]
    movhi r11, #0xdead_0000
    or r11, #0x0100
    add r10, r11
    JMP @die
fatal2:
    movhi r10, #0xdead_0000
    or r10, #0x0200
    add r10, r3
die:
    li r9, #128
    sw r10, [r9+4]
    movhi r10, #0x5354_0000
    or r10, #0x4f50
    sw r10, [r9+0]
dieloop:
    wait/stop
    JMP @dieloop

r_lowest_bit:
    mov r9, r8
    li r8, #-1
    beqz r9 -> @lb_done
    li r8, #0
lb_loop:
    mov r10, r9
    and r10, #0x0001
    bnez r10 -> @lb_done
    shr r9, #1
    add r8, #1
    JMP @lb_loop
lb_done:
    RETURN

r_tmu_shaper_config:
    li r9, #424
    li r10, #556
    li r11, #10
shc_loop:
    lw r12, [r10+0]
    lbu r13, [r9+0]
    bnez r13 -> @shc_on
    li r13, #0
    sw r13, [r12+0]
    JMP @shc_next
shc_on:
    lw r13, [r9+4]
    shl r13, r13, #16
    or r13, #1
    sw r13, [r12+0]
    lbu r13, [r9+1]
    and r13, #0x0003
    shl r13, #8
    lbu r14, [r9+3]
    or r13, r14
    lw r14, [r9+8]
    shl r14, #10
    or r13, r14
    sw r13, [r12+4]
shc_next:
    add r9, #12
    add r10, #16
    add r11, #-1
    bnez r11 -> @shc_loop
    RETURN

r_tmu_scheduler_config:
    ADDSP #-28
    sw r1, [sp+28]
    sw r2, [sp+24]
    sw r3, [sp+20]
    sw r4, [sp+16]
    sw r5, [sp+12]
    sw r6, [sp+8]
    li r4, #716
sc_s:
    lw r5, [r4+4]
    li r2, #0
    li r3, #0
    li r6, #0
sc_k:
    lw r9, [r4+0]
    shl r10, r6, #2
    add r9, r10
    add r9, #32
    bnez r5 -> @sc_have
    li r10, #0
    sw r10, [r9+0]
    JMP @sc_knext
sc_have:
    sw r9, [sp+4]
    mov r8, r5
    CALL @r_lowest_bit
    li r10, #1
    shl r10, r10, r8
    bic r5, r5, r10
    li r10, #1180
    lhu r11, [r10+r8*2]
    bnez r11 -> @sc_w
    li r11, #1
sc_w:
    lw r9, [sp+4]
    sw r11, [r9+0]
    mov r10, r8
    and r10, #0x001f
    mov r11, r6
    and r11, #0x0003
    shl r11, #3
    shl r10, r10, r11
    cmp r6, #0x0003
    bhi @sc_hi
    or r2, r10
    JMP @sc_knext
sc_hi:
    or r3, r10
sc_knext:
    add r6, #1
    cmp r6, #0x0008
    blo @sc_k
    lw r9, [r4+0]
    sw r2, [r9+12]
    sw r3, [r9+16]
    lbu r10, [r4+12]
    and r10, #0x000f
    or r10, #16
    sw r10, [r9+0]
    add r4, #48
    cmp r4, #0x044c
    blo @sc_s
    lw r1, [sp+28]
    lw r2, [sp+24]
    lw r3, [sp+20]
    lw r4, [sp+16]
    lw r5, [sp+12]
    lw r6, [sp+8]
    ADDSP #28
    RETURN

r_tmu_process_cmds:
    ADDSP #-8
    sw r1, [sp+8]
    sw r4, [sp+4]
    mov r4, r8
    and r8, #0x0010
    beqz r8 -> @pc2
    CALL @r_tmu_shaper_config
pc2:
    mov r8, r4
    and r8, #0x0008
    beqz r8 -> @pc3
    CALL @r_tmu_scheduler_config
pc3:
    lw r1, [sp+8]
    lw r4, [sp+4]
    ADDSP #8
    RETURN

r_memset:
    beqz r10 -> @ms_done
ms_loop:
    sb r9, [r8]+1
    add r10, #-1
    bnez r10 -> @ms_loop
ms_done:
    RETURN

r_sched_set:
    ADDSP #-24
    sw r1, [sp+24]
    sw r2, [sp+20]
    sw r3, [sp+16]
    sw r4, [sp+12]
    sw r5, [sp+8]
    sw r6, [sp+4]
    mov r4, r8
    mov r5, r10
    sb r9, [r4+12]
    sw r10, [r4+4]
    li r6, #0
    li r2, #0
    li r3, #0
ss_loop:
    beqz r5 -> @ss_done
    mov r8, r5
    CALL @r_lowest_bit
    li r9, #1
    shl r9, r9, r8
    bic r5, r5, r9
    mov r10, r4
    add r10, #16
    sw r9, [r10+r6*4]
    mov r10, r6
    and r10, #0x0003
    shl r10, #3
    shl r11, r8, r10
    cmp r6, #0x0003
    bhi @ss_hi
    or r2, r11
    JMP @ss_next
ss_hi:
    or r3, r11
ss_next:
    add r6, #1
    JMP @ss_loop
ss_done:
    sb r6, [r4+13]
    lw r9, [r4+0]
    sw r2, [r9+12]
    sw r3, [r9+16]
    lw r1, [sp+24]
    lw r2, [sp+20]
    lw r3, [sp+16]
    lw r4, [sp+12]
    lw r5, [sp+8]
    lw r6, [sp+4]
    ADDSP #24
    RETURN

r_tmu_baseaddr_init:
    li r9, #556
    movhi r10, #0xc102_0000
    li r11, #10
ba1:
    sw r10, [r9+0]
    add r9, #16
    addhi r10, #0x0001_0000
    add r11, #-1
    bnez r11 -> @ba1
    li r9, #716
    movhi r10, #0xc11c_0000
    li r11, #8
ba2:
    sw r10, [r9+0]
    add r9, #48
    addhi r10, #0x0001_0000
    add r11, #-1
    bnez r11 -> @ba2
    RETURN

r_tmu_gem_init:
    ADDSP #-8
    sw r1, [sp+8]
    sw r4, [sp+4]
    CALL @r_tmu_baseaddr_init
    li r4, #552
    li r9, #0
    sb r9, [r4+1]
    li r9, #2
    sb r9, [r4+2]
    li r8, #716
    li r9, #0
    li r10, #255
    CALL @r_sched_set
    li r8, #764
    li r9, #0
    li r10, #65280
    CALL @r_sched_set
    li r9, #716
    li r11, #8
    li r12, #0
g1:
    lw r10, [r9+0]
    sw r12, [r10+0]
    add r9, #48
    add r11, #-1
    bnez r11 -> @g1
    li r9, #556
    li r11, #10
g2:
    sw r12, [r9+4]
    lw r10, [r9+0]
    sw r12, [r10+0]
    sw r12, [r10+4]
    add r9, #16
    add r11, #-1
    bnez r11 -> @g2
    li r9, #1100
    li r11, #8
    li r12, #1
g3:
    sw r12, [r9+0]
    add r9, #4
    add r11, #-1
    bnez r11 -> @g3
    li r11, #8
    li r12, #2
g4:
    sw r12, [r9+0]
    add r9, #4
    add r11, #-1
    bnez r11 -> @g4
    lw r1, [sp+8]
    lw r4, [sp+4]
    ADDSP #8
    RETURN

r_tmu3_init:
    ADDSP #-8
    sw r1, [sp+8]
    sw r4, [sp+4]
    CALL @r_tmu_baseaddr_init
    li r4, #552
    mov r10, r4
    add r10, #612
    li r9, #8
    sb r9, [r10+0]
    sb r9, [r10+1]
    sb r9, [r10+2]
    sb r9, [r10+3]
    li r9, #4
    sb r9, [r10+14]
    li r9, #1
    sb r9, [r4+1]
    li r9, #4
    sb r9, [r4+2]
    li r9, #49136
    sw r9, [r4+8]
    li r8, #716
    li r9, #3
    li r10, #16
    CALL @r_sched_set
    li r8, #764
    li r9, #3
    li r10, #5483
    CALL @r_sched_set
    li r8, #812
    li r9, #3
    li r10, #10880
    CALL @r_sched_set
    li r8, #860
    li r9, #3
    li r10, #49156
    CALL @r_sched_set
    li r9, #716
    li r11, #8
t1:
    lw r10, [r9+0]
    li r12, #3
    sw r12, [r10+0]
    li r12, #1280
    sw r12, [r10+4]
    li r12, #592
    sw r12, [r10+32]
    li r12, #1280
    sw r12, [r10+36]
    li r12, #4096
    sw r12, [r10+40]
    li r12, #1872
    sw r12, [r10+44]
    li r12, #4096
    sw r12, [r10+48]
    li r12, #592
    sw r12, [r10+52]
    li r12, #1872
    sw r12, [r10+56]
    li r12, #1280
    sw r12, [r10+60]
    add r9, #48
    add r11, #-1
    bnez r11 -> @t1
    li r9, #572
    li r11, #9
t2:
    lw r10, [r9+0]
    li r12, #1
    sw r12, [r10+0]
    movhi r12, #0x3fff_0000
    or r12, #0xffff
    sw r12, [r10+4]
    add r9, #16
    add r11, #-1
    bnez r11 -> @t2
    li r9, #1100
    li r11, #16
    li r12, #256
t3:
    sw r12, [r9+0]
    add r9, #4
    add r11, #-1
    bnez r11 -> @t3
    lw r10, [r4+4]
    movhi r12, #0x0004_0000
    or r12, #1
    sw r12, [r10+0]
    li r12, #1664
    sw r12, [r10+4]
    lw r1, [sp+8]
    lw r4, [sp+4]
    ADDSP #8
    RETURN

r_tmu_init:
    ADDSP #-8
    sw r1, [sp+8]
    sw r4, [sp+4]
    li r8, #552
    li r9, #0
    li r10, #672
    CALL @r_memset
    rcsr r8, CONFIG[0x12]=MPID
    and r8, #0x00ff
    li r4, #552
    sb r8, [r4+0]
    cmp r8, #0x0009
    bne @init_gem
    li r9, #360
    li r12, #0
    sw r12, [r9+0]
    li r12, #15
    sw r12, [r9+4]
    li r12, #16384
    sw r12, [r9+8]
    li r12, #16399
    sw r12, [r9+12]
    li r12, #49136
    sw r12, [r9+16]
    li r12, #49151
    sw r12, [r9+20]
    li r12, #65520
    sw r12, [r9+24]
    li r12, #65535
    sw r12, [r9+28]
    CALL @r_tmu3_init
    JMP @init_done
init_gem:
    CALL @r_tmu_gem_init
init_done:
    lw r1, [sp+8]
    lw r4, [sp+4]
    ADDSP #8
    RETURN
'''


def build():
    lines = [l for l in SOURCE.strip().split('\n') if l.strip()]
    code, labels, lst = esi_as.assemble(lines, BASE, want_listing=True)
    dec = esi_dis.listing(code, BASE)
    assert [(a, b, t) for a, b, t in dec] == [(a, b, t) for a, b, t in lst], 'the bytes do not read back as the source'
    fns = sorted((a, n) for n, a in labels.items() if n.startswith('r_'))
    text = ''
    for (a, n), nxt in zip(fns, [x[0] for x in fns[1:]] + [BASE + len(code)]):
        text += '==== tmu:%s @%#x size %d ====\n' % (n, a, nxt - a)
        text += ''.join(' %x: %s\n' % (ia, t) for ia, _b, t in dec if a <= ia < nxt)
    return code, labels, text, len(dec)


def s32(v):
    return v - (1 << 32) if v & 0x80000000 else v


def main():
    code, labels, text, n = build()
    print('replacement so far: %d instructions, %d bytes (original image: 913 instructions, 2590 bytes)' % (n, len(code)))
    base = Machine('tmu', pe_id=6)
    m = Machine('tmu', pe_id=6, listing=base._listing_text + '\n' + text)
    rnd = random.Random(41)
    ok = True
    vals = [0, 1, 2, 3, 0xffff, 0x10000, 0xffffffff] + [1 << i for i in range(32)] + [rnd.getrandbits(rnd.randrange(1, 33)) for _ in range(800)]
    bad = sum(m.call('r_highest_bit', v, max_steps=10 ** 12) != m.call('get_highest_bit', v, max_steps=10 ** 12) for v in vals)
    print('r_highest_bit   against tmu:get_highest_bit: %d inputs, different: %d' % (len(vals), bad))
    ok &= bad == 0
    D, REG = 0x300, 0xc11c0000                      # a scheduler descriptor in data memory, its register block
    bad = cases = timeouts = 0
    for case in range(1500):
        alg = rnd.choice((0, 3, 3, 1, 2, 5, 0, 3))
        desc = bytearray(48)
        desc[0:4] = REG.to_bytes(4, 'big')
        desc[4:8] = rnd.getrandbits(16).to_bytes(4, 'big')
        desc[12], desc[13], desc[14] = alg, rnd.randrange(9), rnd.randrange(16)
        for i in range(8):
            desc[16 + 4 * i:20 + 4 * i] = (1 << rnd.randrange(16) | (rnd.getrandbits(16) if rnd.randrange(4) == 0 else 0)).to_bytes(4, 'big')
        mask = rnd.choice((rnd.getrandbits(16), rnd.getrandbits(16), 0, 0xffff, rnd.getrandbits(32)))
        answer = rnd.choice((0x8000 | (rnd.randrange(16) << 24), 0x8000 | (rnd.getrandbits(8) << 24) | rnd.getrandbits(15), 0))
        if answer == 0 and alg in (1, 2):
            if timeouts >= 3:
                answer = 0x8000 | (5 << 24)
            else:
                timeouts += 1
        res = []
        for name in ('QM_get_packet', 'r_QM_get_packet'):
            m.mem[D:D + 48] = desc
            m.hw[REG + 8] = answer
            n0 = len(m.hw_log)
            reads = [0]
            m.hw_read[REG + 8] = (lambda rr: lambda mm: (rr.__setitem__(0, rr[0] + 1), answer)[1])(reads)
            r = s32(m.call(name, D, mask, max_steps=10 ** 12))
            res.append((r, bytes(m.mem[D:D + 48]), list(m.hw_log[n0:]), reads[0]))
        cases += 1
        if res[0] != res[1]:
            bad += 1
            if bad <= 4:
                print('   DIFFERENT: alg %d mask %#x: original %s, new %s' % (alg, mask, res[0][:1] + res[0][2:], res[1][:1] + res[1][2:]))
    print('r_QM_get_packet against tmu:QM_get_packet:   %d random descriptors (algorithms 0, 1, 2, 3, 5; %d time-outs of 10 000 polls), '
          'different in result, descriptor, register writes or number of polls: %d' % (cases, timeouts, bad))
    ok &= bad == 0
    ok &= test_process_packet(text, rnd)
    ok &= test_config(text, rnd)
    ok &= test_init(text, rnd)
    ok &= test_image(rnd)
    return ok


DATA = dict(pe_status=0x80, phymask=0x168, gFpStatFeatureBitMask=0x1a0, g_qm_cmd_info=0x1a8, g_qm_context=0x228,
            msg_mbox=0x4c8, stats=0x4d8, sync_mbox=0x5a8, tx_trans=0x5b0, exception_dump=0x28)


def build_image():
    """the replacement as a file of its own: code at 0x10000 starting with the entry, data where the original has it"""
    import esi_elf
    lines = [l for l in (HEAD + SOURCE).strip().split('\n') if l.strip()]
    code, labels, lst = esi_as.assemble(lines, 0x10000, want_listing=True)
    dec = esi_dis.listing(code, 0x10000)
    assert dec == lst, 'the bytes do not read back as the source'
    fns = sorted((a, n) for n, a in labels.items() if n.startswith('r_'))
    text = ''
    for (a, n), nxt in zip(fns, [x[0] for x in fns[1:]] + [0x10000 + len(code)]):
        text += '==== tmu:%s @%#x size %d ====\n' % (n, a, nxt - a)
        text += ''.join(' %x: %s\n' % (ia, s) for ia, _b, s in dec if a <= ia < nxt)
    vector = labels['r_entry'].to_bytes(4, 'big') + labels['r_exception'].to_bytes(4, 'big') * 9
    P1, N8, W, A, X = esi_elf.SHT_PROGBITS, esi_elf.SHT_NOBITS, esi_elf.SHF_WRITE, esi_elf.SHF_ALLOC, esi_elf.SHF_EXECINSTR
    sections = [('.pmem', P1, A | X, 0x10000, code),
                ('.vector', P1, A, 0x0, vector),
                ('.dmem_pestatus', P1, W | A, 0x80, b'****' + bytes(28)),
                ('.dmem_bss', N8, W | A, 0x168, 0x20),
                ('.dmem_sh', P1, W | A, 0x1a0, bytes(0x450)),
                ('.dmem_stack', N8, W | A, 0x5f0, 0x180),
                ('.version', P1, 0, 0xff000000, b'pfe_nas_2_00_3\0')]   # the tag the driver compares across the three images
    where = lambda a: '.dmem_pestatus' if a == 0x80 else '.dmem_bss' if a == 0x168 else '.vector' if a < 0x80 else '.dmem_sh'
    symbols = [(n, a, 0, 0x11, where(a)) for n, a in sorted(DATA.items())] + \
        [(n[2:] if n not in ('r_entry', 'r_exception') else {'r_entry': '__pfe_entry', 'r_exception': '__handle_exception'}[n], a, 0, 0x12, '.pmem')
         for a, n in fns]
    elf = esi_elf.write(sections, symbols, labels['r_entry'])
    return elf, code, labels, text, len(dec)


def test_image(rnd):
    """the whole replacement image against the whole original: both run from their main function through the
    same sequence of main-loop passes with the same hardware and host inputs"""
    import esi_elf
    from listing_interp import Halt
    elf, code, labels, text, n = build_image()
    mem0, version, syms, _secs = esi_elf.load(elf, 'tmu')
    out = 'tmu_new.elf'
    open(out, 'wb').write(elf)
    print('replacement image: %d instructions, %d bytes of code, ELF of %d bytes (%s), version "%s"; the loader model accepts it: %d sections'
          % (n, len(code), len(elf), out, version, len(mem0)))
    ST, PHYR = 0xc1260000, 0xc1260054
    ok = True
    for pe in (6, 7, 9):
        A = Machine('tmu', pe_id=pe)
        B = Machine('tmu', pe_id=pe, listing=text)
        B.mem[0:0x800] = bytes(0x800)                               # data memory as the loader leaves it for the new file
        for (region, addr), data in mem0.items():
            if region == 'dmem':
                B.mem[addr:addr + len(data)] = data
        a0 = A.target(A.fn['tmu_main'])
        nxt = min(x for x in A.fn.values() if x > A.fn['tmu_main'])
        back = [(x, int(A.ins[x].split()[1], 16)) for x in A.addrs if a0 <= x < nxt and A.ins[x].startswith('JMP ') and int(A.ins[x].split()[1], 16) < x]
        heads = (A.target(min(tg for _x, tg in back)), labels['main_loop'])
        ms = (A, B)
        pcs = [A.run_to(A.start('tmu_main'), heads[0], max_steps=10 ** 12), B.run_to(B.start('r_tmu_main'), heads[1], max_steps=10 ** 12)]
        cmp_mem = lambda m: bytes(m.mem[0x80:0xa0]) + bytes(m.mem[0x168:0x5f0])
        same = cmp_mem(A) == cmp_mem(B) and A.hw_log == B.hw_log
        passes = diffs = stops = served = cmds = 0
        diffs += not same
        ctx, info, mb, sy = DATA['g_qm_context'], DATA['g_qm_cmd_info'], DATA['msg_mbox'], DATA['sync_mbox']
        halted = False
        for it in range(4000):
            edits = []                                              # (address, bytes) the host writes before this pass
            r = rnd.randrange(40)
            if r == 0:
                edits.append((ctx + 3, bytes([rnd.getrandbits(1)])))
            elif r == 1:
                edits.append((DATA['gFpStatFeatureBitMask'], rnd.randrange(4).to_bytes(4, 'big')))
            elif r == 2:
                edits.append((sy, rnd.choice((0, 1, 1, 0x100)).to_bytes(4, 'big')))
            elif r in (3, 4):
                for i in range(10):
                    edits.append((info + 12 * i, bytes((rnd.choice((0, 1)), rnd.getrandbits(8))) + rnd.getrandbits(16).to_bytes(2, 'big') +
                                  rnd.getrandbits(8).to_bytes(4, 'big') + rnd.getrandbits(12).to_bytes(4, 'big')))
                for q in range(16):
                    edits.append((ctx + 628 + 2 * q, rnd.choice((0, 1, rnd.getrandbits(12))).to_bytes(2, 'big')))
                edits.append((mb, rnd.choice((0x18, 0x10, 0x08, 0x18)).to_bytes(4, 'big')))
                edits.append((mb + 12, rnd.choice((1, 1, 0x10000)).to_bytes(4, 'big')))
                cmds += 1
            elif r == 5 and it > 3000:                              # late in the run: damage that leads to a self-stop
                edits.append((ctx + 164 + 4, bytes(4)))
                edits.append((ctx + 164 + 48 + 4, bytes(4)))
            ready = rnd.choice((rnd.getrandbits(16), 1 << rnd.randrange(16), 0, 0xffff))
            st = (ready << 3) | (rnd.getrandbits(10) << 19) | rnd.choice((0, 0, 0, 0, 0, 2))
            sel = rnd.randrange(8)
            lens = {0xc1260008 + 4 * q: rnd.getrandbits(16) for q in range(16)}
            res = []
            for k, m in enumerate(ms):
                for a, b in edits:
                    m.mem[a:a + len(b)] = b
                m.hw.update(lens)
                m.hw[ST], m.hw[PHYR] = st, sel << 29
                n0 = len(m.hw_log)
                try:
                    pcs[k] = m.run_to(pcs[k], heads[k], max_steps=10 ** 12)
                    h = False
                except Halt:
                    h = True
                res.append((h, cmp_mem(m), list(m.hw_log[n0:])))
            passes += 1
            served += any(0xc1260048 <= a < 0xc1260054 for a, _v in res[0][2])
            if res[0] != res[1]:
                diffs += 1
                if diffs <= 3:
                    d = [hex(0x80 + i if i < 0x20 else 0x168 + i - 0x20) for i in range(len(res[0][1])) if res[0][1][i] != res[1][1][i]][:8]
                    print('   DIFFERENT (PE %d, pass %d): stop %s/%s, memory at %s, writes %s / %s' % (pe, it, res[0][0], res[1][0], d, res[0][2][:4], res[1][2][:4]))
            if res[0][0] or res[1][0]:
                stops += 1
                halted = True
                break
        print('whole image against the original, PE %d: start-up and %d main-loop passes (%d served a queue, %d host commands, ended in a self-stop: %s), '
              'passes that differ in data memory, register writes or stopping: %d' % (pe, passes, served, cmds, halted, diffs))
        ok &= diffs == 0
    # the start-up code and the exception stub are not executed by the interpreter (control registers): compare their
    # instruction sequence with the original's instead
    from elftools.elf.elffile import ELFFile
    orig = ELFFile(open('vendor-ref/tmu_c2000.elf', 'rb')).get_section_by_name('.pmem').data()
    mine = esi_dis.listing(code[:labels['r_handle_exception'] - 0x10000], 0x10000)
    theirs = esi_dis.listing(orig[:0xa6], 0x10000)
    norm = lambda L: [__import__('re').sub(r'0x1[0-9a-f]{4}', 'ADDR', x[2]) for x in L]
    print('start-up code and exception stub: %d instructions here, %d in the original; same instructions: %d (the differences are the '
          'ways constants are loaded and the stop loops)' % (len(mine), len(theirs), len(set(norm(mine)) & set(norm(theirs)))))
    return ok


def test_init(text, rnd):
    """r_tmu_init against the original on the four TMUs, from random contents of data memory"""
    ok = True
    for pe in (6, 7, 8, 9):
        base = Machine('tmu', pe_id=pe)
        m = Machine('tmu', pe_id=pe, listing=base._listing_text + '\n' + text)
        bad = 0
        for case in range(6):
            mem = bytearray(m.mem)
            mem[0x168:0x5f0] = bytes(rnd.getrandbits(8) for _ in range(0x5f0 - 0x168)) if case else bytes(0x5f0 - 0x168)
            res = []
            for name in ('tmu_init', 'r_tmu_init'):
                m.mem[:] = mem
                n0 = len(m.hw_log)
                m.call(name, max_steps=10 ** 12)
                res.append((bytes(m.mem[:0x5f0]), list(m.hw_log[n0:])))
            if res[0] != res[1]:
                bad += 1
                if bad <= 2:
                    w0, w1 = res[0][1], res[1][1]
                    i = next((k for k in range(min(len(w0), len(w1))) if w0[k] != w1[k]), min(len(w0), len(w1)))
                    d = [hex(a) for a in range(0x5f0) if res[0][0][a] != res[1][0][a]][:10]
                    print('   DIFFERENT (PE %d): %d / %d register writes, first difference at write %d: %s / %s; memory differs at %s' % (
                        pe, len(w0), len(w1), i, [(hex(a), hex(v)) for a, v in w0[i:i + 3]], [(hex(a), hex(v)) for a, v in w1[i:i + 3]], d))
        print('r_tmu_init      against tmu:tmu_init (PE %d): 6 starting memories, %d register writes each, different in memory or ordered writes: %d'
              % (pe, len(res[0][1]), bad))
        ok &= bad == 0
    return ok


def test_config(text, rnd):
    """r_lowest_bit and r_tmu_process_cmds (shaper and scheduler configuration) against the originals"""
    ok = True
    for pe in (6, 9):
        base = Machine('tmu', pe_id=pe)
        m = Machine('tmu', pe_id=pe, listing=base._listing_text + '\n' + text)
        if pe == 6:
            vals = [0, 1, 2, 0x80000000, 0xffffffff] + [1 << i for i in range(32)] + [rnd.getrandbits(32) << rnd.randrange(32) & 0xffffffff for _ in range(400)]
            bad = sum(m.call('r_lowest_bit', v, max_steps=10 ** 12) != m.call('get_lowest_bit', v, max_steps=10 ** 12) for v in vals)
            print('r_lowest_bit    against tmu:get_lowest_bit:  %d inputs, different: %d' % (len(vals), bad))
            ok &= bad == 0
        m.call('tmu_init', max_steps=10 ** 12)
        c, info = m.sym['g_qm_context'], m.sym['g_qm_cmd_info']
        init = bytes(m.mem)
        bad = total = 0
        for case in range(500):
            mem = bytearray(init)
            for i in range(10):                                           # shaper command records
                rec = bytes((rnd.choice((0, 1, 1, 0x80)), rnd.getrandbits(8))) + rnd.getrandbits(16).to_bytes(2, 'big') + \
                    rnd.choice((rnd.getrandbits(4), rnd.getrandbits(32))).to_bytes(4, 'big') + rnd.choice((rnd.getrandbits(8), rnd.getrandbits(32))).to_bytes(4, 'big')
                mem[info + 12 * i:info + 12 * i + 12] = rec
            for q in range(16):                                           # weights, some zero
                mem[c + 628 + 2 * q:c + 630 + 2 * q] = rnd.choice((0, 1, rnd.getrandbits(12), rnd.getrandbits(16))).to_bytes(2, 'big')
            if rnd.randrange(3) == 0:                                     # other scheduler tables than the default
                for s in range(8):
                    d = c + 164 + 48 * s
                    mem[d + 4:d + 8] = rnd.choice((0, rnd.getrandbits(16), rnd.getrandbits(32), 1 << rnd.randrange(16))).to_bytes(4, 'big')
                    mem[d + 12] = rnd.getrandbits(8)
            cmd = rnd.choice((0x18, 0x10, 0x08, 0, 0x18, rnd.getrandbits(32)))
            res = []
            for name in ('tmu_process_cmds', 'r_tmu_process_cmds'):
                m.mem[:] = mem
                n0 = len(m.hw_log)
                m.call(name, cmd, max_steps=10 ** 12)
                res.append((bytes(m.mem[:0x5f0]), list(m.hw_log[n0:])))
            total += 1
            if res[0] != res[1]:
                bad += 1
                if bad <= 3:
                    w0, w1 = res[0][1], res[1][1]
                    i = next((k for k in range(min(len(w0), len(w1))) if w0[k] != w1[k]), min(len(w0), len(w1)))
                    print('   DIFFERENT (PE %d, cmd %#x): %d / %d writes, first difference at write %d: %s / %s; memory equal: %s' % (
                        pe, cmd, len(w0), len(w1), i, w0[i:i + 2], w1[i:i + 2], res[0][0] == res[1][0]))
        print('r_tmu_process_cmds against tmu:tmu_process_cmds (PE %d): %d random command records, weights and scheduler tables, '
              'different in memory or in the ordered register writes: %d' % (pe, total, bad))
        ok &= bad == 0
    return ok


def test_process_packet(text, rnd):
    """r_M_QM_process_packet against the original, from the state the original tmu_init leaves, on a GEM TMU
    and on TMU 3; some cases with a damaged scheduler table to reach the two self-stops"""
    from listing_interp import Halt
    ST, PHYR = 0xc1260000, 0xc1260054
    total = bad = stops = served = 0
    for pe in (6, 9):
        base = Machine('tmu', pe_id=pe)
        m = Machine('tmu', pe_id=pe, listing=base._listing_text + '\n' + text)
        m.call('tmu_init', max_steps=10 ** 12)
        c = m.sym['g_qm_context']
        init = bytes(m.mem)
        for case in range(1200):
            mem = bytearray(init)
            mem[c + 3] = rnd.getrandbits(1)                                  # chip_revision
            mem[m.sym['gFpStatFeatureBitMask'] + 3] = rnd.randrange(4)
            for a in (0x80 + 8, 0x80 + 12):
                mem[a:a + 4] = rnd.getrandbits(32).to_bytes(4, 'big')
            for a in range(m.sym['stats'], m.sym['stats'] + 140, 4):
                mem[a:a + 4] = rnd.choice((0, 0xffffffff, rnd.getrandbits(32))).to_bytes(4, 'big')
            for a in range(m.sym['tx_trans'], m.sym['tx_trans'] + 64, 4):
                mem[a:a + 4] = rnd.getrandbits(32).to_bytes(4, 'big')
            damage = rnd.randrange(12)
            if damage == 0:                                                   # a ready queue no scheduler owns
                for s in range(mem[c + 2]):
                    mem[c + 164 + 48 * s + 4:c + 164 + 48 * s + 8] = bytes(4)
            elif damage == 1:                                                 # a hardware-assisted scheduler that never answers
                for s in range(mem[c + 2]):
                    mem[c + 164 + 48 * s + 12] = rnd.choice((1, 2))
            ready = rnd.choice((rnd.getrandbits(16), 1 << rnd.randrange(16), 0, 0xffff))
            st = (ready << 3) | (rnd.getrandbits(10) << 19) | (rnd.choice((0, 0, 0, 0, 1, 4))) | (rnd.getrandbits(3) << 29)
            sel = rnd.randrange(8)
            lens = {0xc1260008 + 4 * q: rnd.getrandbits(16) for q in range(16)}
            res = []
            for name in ('M_QM_process_packet', 'r_M_QM_process_packet'):
                m.mem[:] = mem
                m.hw.update(lens)
                m.hw[ST], m.hw[PHYR] = st, sel << 29
                for s in range(8):
                    m.hw[0xc11c0000 + 0x10000 * s + 8] = 0                    # the hardware algorithm block stays silent
                n0 = len(m.hw_log)
                try:
                    m.call(name, max_steps=10 ** 12)
                    halted = False
                except Halt:
                    halted = True
                # the stack is scratch: compare everything below it
                res.append((halted, bytes(m.mem[:0x5f0]), list(m.hw_log[n0:])))
            total += 1
            stops += res[0][0]
            served += any(0xc1260048 <= a < 0xc1260054 for a, _v in res[0][2])
            if res[0] != res[1]:
                bad += 1
                if bad <= 4:
                    d = [hex(i) for i in range(0x5f0) if res[0][1][i] != res[1][1][i]][:8]
                    print('   DIFFERENT (PE %d, st %#x, sel %d): halted %s/%s, memory at %s, writes %s / %s'
                          % (pe, st, sel, res[0][0], res[1][0], d, [(hex(a), hex(v)) for a, v in res[0][2]], [(hex(a), hex(v)) for a, v in res[1][2]]))
    print('r_M_QM_process_packet against tmu:M_QM_process_packet: %d random states on a GEM TMU and on TMU 3 (%d served a queue, '
          '%d ended in a self-stop), different in data memory, register writes or stopping: %d' % (total, served, stops, bad))
    return bad == 0


if __name__ == '__main__':
    sys.exit(0 if main() else 1)
