#!/usr/bin/env python3
"""A replacement for the class firmware as this board uses it, written by hand in assembly.

Scope: upstream-check/class_min_model.c (what the class PE does with the 6.18 driver: start-up, the scheduler
loop with heartbeat, copy requests and stop handshake, frames from the GEM ports to the host on every path the
image takes with nothing configured, units from the host to the GEM ports). No fast path. See
upstream-check/class_replacement.md.

Checked like the other two replacements: source -> esi_as.py -> bytes -> esi_dis.py -> text -> interpreter, next
to the original image (bench of listing_fastpath.py) through the same passes with the same host inputs.

usage: class_new.py     (exit status 0 = no difference)
"""
import random
import struct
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
    from listing_fastpath import DDR_BASE, Bench
    from listing_interp import Machine
except ImportError:
    DDR_BASE = 0x80000000
    Bench = Machine = None

BASE = 0x10000
PE_STATUS, MSG, SYNC, PBUF_I, REGMASK = 0x800, 0x1600, 0x1860, 0xae8, 0x90c
DSCP, CTRLQ, ICCTAB, QOS = 0xbc8, 0xbc0, 0x12c0, 0x12b8
STATMASK, STATS = 0x10e8, 0x1820       # gFpStatFeatureBitMask; class_stats { u64 total_bytes_received[5]; u32 total_pkts_received[5] }


def save(regs, frame):
    return ''.join('    sw r%d, [sp+%d]\n' % (r, frame - 4 * i) for i, r in enumerate(regs))


def restore(regs, frame):
    return ''.join('    lw r%d, [sp+%d]\n' % (r, frame - 4 * i) for i, r in enumerate(regs))


BUF = '''    mov r9, r0
    add r9, #11
    shr r9, #3
    shl r9, #3
    mov r10, r5
    and r10, #0x0007
    add r9, r10
    sw r9, [sp+140]
'''
DST_DDR = '''    li r8, #2
    li r9, #131071
    cmp r4, r9
    bls @q_out
    movhi r9, #0x8600_0000
    cmp r12, r9
    bhi @q_out
'''

SOURCE = "c_entry:\n" + ''.join('    li r%d, #0\n' % i for i in range(16)) + '''    li r0, #7972
    li r7, #2080
    rcsr r8, THREAD[0x0]
    or r8, #2
    wcsr THREAD[0x0], r8
    CALL @c_main
entry_stop:
    wait/stop
    JMP @entry_stop

c_exception:
    li r7, #8104
''' + ''.join('    sw r%d, [r7+%d]\n' % (i, 16 + 4 * i) for i in range(16)) + '''    rcsr r12, THREAD[0x9]
    rcsr r13, THREAD[0xa]
    rcsr r14, THREAD[0xb]
    rcsr r15, THREAD[0xc]
    sw r12, [r7+0]
    sw r13, [r7+4]
    sw r14, [r7+8]
    sw r15, [r7+12]
    li r7, #2080
    mov r8, r12
    JMP @c_handle_exception

c_handle_exception:
    li r9, #2048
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

c_efet:
    and r10, #0x03ff
    movhi r11, #0xc104_0000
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

c_memcpy:
    beqz r10 -> @mc_done
mc_loop:
    lbu r11, [r9]+1
    sb r11, [r8]+1
    add r10, #-1
    bnez r10 -> @mc_loop
mc_done:
    RETURN

c_request:
    add r0, #-160
''' + save((1, 4, 5, 6), 156) + '''    li r11, #5632
    lw r4, [r11+0]
    lw r5, [r11+4]
    lw r6, [r11+8]
    mov r9, r4
    and r9, #0x0007
    mov r10, r5
    and r10, #0x0007
    li r8, #1
    cmp r9, r10
    bne @q_out
    mov r11, r5
    add r11, r6
    mov r12, r4
    add r12, r6
    cmp r11, #0x2000
    bhi @q_notdmem
''' + DST_DDR + '''    JMP @q_efet
q_notdmem:
    li r8, #3
    li r9, #131071
    cmp r5, r9
    bls @q_out
    movhi r9, #0x8600_0000
    cmp r11, r9
    bhi @q_srcwin
    cmp r12, #0x2000
    bls @q_efet
    li r8, #2
    movhi r9, #0xc02f_0000
    or r9, #0xffff
    cmp r4, r9
    bls @q_out
    movhi r9, #0xc031_0000
    cmp r12, r9
    bls @q_bounce
    movhi r9, #0xc300_0000
    or r9, #0xffff
    cmp r4, r9
    bls @q_out
    movhi r9, #0xc301_0000
    or r9, #0x8000
    cmp r12, r9
    bhi @q_out
''' + BUF + '''    mov r8, r9
    mov r9, r5
    mov r10, r6
    CALL @c_efet
    mov r8, r4
    lw r9, [sp+140]
    mov r10, r6
    CALL @c_memcpy
    li r8, #0
    JMP @q_out
q_srcwin:
    movhi r9, #0xc02f_0000
    or r9, #0xffff
    cmp r5, r9
    bls @q_out
    movhi r9, #0xc031_0000
    cmp r11, r9
    bhi @q_srclmem
''' + DST_DDR + '''    JMP @q_bounce
q_srclmem:
    movhi r9, #0xc300_0000
    or r9, #0xffff
    cmp r5, r9
    bls @q_out
    movhi r9, #0xc301_0000
    or r9, #0x8000
    cmp r11, r9
    bhi @q_out
''' + DST_DDR + BUF + '''    mov r8, r9
    mov r9, r5
    mov r10, r6
    CALL @c_memcpy
    mov r8, r4
    lw r9, [sp+140]
    mov r10, r6
    CALL @c_efet
    li r8, #0
    JMP @q_out
q_bounce:
''' + BUF + '''    mov r8, r9
    mov r9, r5
    mov r10, r6
    CALL @c_efet
    mov r8, r4
    lw r9, [sp+140]
    mov r10, r6
    CALL @c_efet
    li r8, #0
    JMP @q_out
q_efet:
    mov r8, r4
    mov r9, r5
    mov r10, r6
    CALL @c_efet
    li r8, #0
q_out:
''' + restore((1, 4, 5, 6), 156) + '''    add r0, #160
    RETURN

c_init_tables:
    li r9, #3016
    li r10, #0
    sb r10, [r9]+1
    li r10, #3
    li r11, #63
it_dscp:
    sb r10, [r9]+1
    add r11, #-1
    bnez r11 -> @it_dscp
    li r9, #3008
    sb r10, [r9+0]
    li r9, #4800
    li r10, #64
    sw r10, [r9+0]
    li r10, #128
    sw r10, [r9+4]
    add r9, #8
    li r11, #3
it_icc:
    li r10, #6
    sb r10, [r9+0]
    li r10, #4
    sb r10, [r9+7]
    add r9, #32
    add r11, #-1
    bnez r11 -> @it_icc
    RETURN

c_rx_packet:
    ADDSP #-32
''' + save((1, 2, 3, 4, 5, 6), 28) + '''    mov r2, r8
    li r9, #2344
    lw r3, [r9+r2*4]
    mov r4, r3
    add r4, #16
    li r11, #2048
    lw r8, [r11+8]
    add r8, #1
    sw r8, [r11+8]
    movhi r9, #0xc100_0000
    lw r9, [r9+12]
    lhu r8, [r3+6]
    cmp r8, #0x0003
    beq @h_host
    bhi @h_free
    JMP @g_gem
h_host:
    lbu r8, [r4+0]
    cmp r8, #0x0002
    bhi @h_free
    mov r5, r4
    add r5, #6
    lhu r6, [r3+4]
    add r6, #-6
    lbu r8, [r4+2]
    mov r9, r8
    and r9, #0x0018
    beqz r9 -> @h_notso
    add r5, #12
    add r6, #-12
    lbu r9, [r4+7]
    shl r9, #8
    lbu r10, [r4+6]
    or r9, r10
    add r9, r5
    and r8, #0x0010
    beqz r8 -> @h_v4
    lbu r10, [r4+11]
    sb r10, [r9+4]
    lbu r10, [r4+10]
    sb r10, [r9+5]
    JMP @h_tcp
h_v4:
    lbu r10, [r4+9]
    sb r10, [r9+4]
    lbu r10, [r4+8]
    sb r10, [r9+5]
    lbu r10, [r4+11]
    sb r10, [r9+2]
    lbu r10, [r4+10]
    sb r10, [r9+3]
    li r10, #0
    sb r10, [r9+10]
    sb r10, [r9+11]
    lbu r11, [r9+0]
    and r11, #0x000f
    shl r11, #1
    li r12, #0
    mov r13, r9
    beqz r11 -> @h_fold
h_sum:
    lbu r14, [r13]+1
    shl r14, #8
    lbu r15, [r13]+1
    or r14, r15
    add r12, r14
    add r11, #-1
    bnez r11 -> @h_sum
h_fold:
    mov r14, r12
    shr r14, r14, #16
    beqz r14 -> @h_fdone
    and r12, #0xffff
    add r12, r14
    JMP @h_fold
h_fdone:
    not r12, r12
    sb r12, [r9+11]
    shr r12, #8
    sb r12, [r9+10]
h_tcp:
    lbu r9, [r4+13]
    shl r9, #8
    lbu r10, [r4+12]
    or r9, r10
    add r9, r5
    lbu r10, [r4+17]
    sb r10, [r9+4]
    lbu r10, [r4+16]
    sb r10, [r9+5]
    lbu r10, [r4+15]
    sb r10, [r9+6]
    lbu r10, [r4+14]
    sb r10, [r9+7]
    lbu r8, [r4+2]
    and r8, #0x0020
    bnez r8 -> @h_notso
    lbu r10, [r9+13]
    and r10, #0x00f6
    sb r10, [r9+13]
h_notso:
    lbu r8, [r4+2]
    and r8, #0x0004
    shl r13, r8, #4
    lbu r14, [r4+0]
    li r9, #4792
    add r9, r14
    lbu r10, [r9+0]
    li r15, #0
    beqz r10 -> @h_q
    lbu r15, [r4+1]
h_q:
    mov r10, r5
    cmp r6, #0x0040
    bhi @h_long
    add r10, r6
    add r10, #-73
    JMP @h_al
h_long:
    add r10, #-8
h_al:
    shr r10, #3
    shl r10, #3
    lhu r8, [r3+4]
    cmp r8, #0x0070
    bls @h_n
    li r8, #112
h_n:
    add r8, r4
    sw r8, [sp+4]
h_tail:
    mov r11, r5
    sub r11, r10
    lw r12, [r3+0]
    mov r9, r5
    and r9, #0x00ff
    add r12, r9
    sub r12, r11
    sb r11, [r10+0]
    sb r12, [r10+1]
    sh r6, [r10+2]
    or r13, r14
    sb r13, [r10+4]
    sb r15, [r10+5]
    li r9, #2360
    lw r5, [r9+r2*4]
    li r8, #1
    sb r8, [r5+0]
    sh r10, [r5+2]
    sw r12, [r5+4]
    lw r8, [sp+4]
    sub r8, r10
    and r8, #0x00ff
    cmp r8, #0x0080
    bls @h_nd
    mov r9, r10
    add r9, #128
    mov r10, r8
    add r10, #-128
    mov r8, r12
    add r8, #128
    CALL @c_efet
    li r8, #128
h_nd:
    sb r8, [r5+1]
    li r9, #2316
    lw r9, [r9+r2*4]
    movhi r10, #0xc102_0000
    sw r9, [r10+12]
    li r11, #2048
    lw r8, [r11+12]
    add r8, #1
    sw r8, [r11+12]
    JMP @h_ack
h_free:
    li r9, #2316
    lw r9, [r9+r2*4]
    movhi r10, #0xc102_0000
    sw r9, [r10+16]
    lw r8, [r3+0]
    beqz r8 -> @h_nofree
    movhi r11, #0xc025_0000
    sw r8, [r11+52]
h_nofree:
    li r11, #2048
    lw r8, [r11+16]
    add r8, #1
    sw r8, [r11+16]
h_ack:
    sw r9, [r10+8]
    add r2, #1
    and r2, #0x0003
    li r9, #2792
    sw r2, [r9+0]
''' + restore((1, 2, 3, 4, 5, 6), 28) + '''    ADDSP #32
    RETURN
g_gem:
    lw r8, [r3+8]
    movhi r9, #0x1001_0000
    and r8, r9
    bnez r8 -> @h_free
    movhi r9, #0xc102_0000
    li r10, #4800
    lw r8, [r9+32]
    lw r12, [r9+36]
    and r8, #0xffff
    lw r11, [r10+0]
    cmp r8, r11
    blo @g_icc
    mov r8, r12
    and r8, #0xffff
    lw r11, [r10+4]
    cmp r8, r11
    bhs @g_noicc
g_icc:
    mov r8, r4
    lhu r9, [r3+6]
    CALL @c_icc
    bnez r8 -> @h_free
g_noicc:
    mov r9, r3
    shr r9, #8
    shl r9, #8
    lw r5, [r9+28]
    lhu r12, [r3+4]
    mov r8, r12
    cmp r8, #0x0070
    bls @g_end
    li r8, #112
g_end:
    add r8, r4
    sw r8, [sp+4]
    add r12, #-4
    movhi r13, #0x4000_0000
    and r13, r5
    bnez r13 -> @g_nostat
    li r13, #4328
    lw r13, [r13+0]
    and r13, #0x0002
    beqz r13 -> @g_nostat
    li r13, #6176
    lhu r10, [r3+6]
    mov r11, r10
    add r11, #10
    lw r8, [r13+r11*4]
    add r8, #1
    sw r8, [r13+r11*4]
    shl r10, #3
    add r13, r10
    mov r10, r12
    and r10, #0xffff
    lw r8, [r13+4]
    add r8, r10
    sw r8, [r13+4]
g_nostat:
    li r6, #0
    movhi r8, #0x0100_0000
    or r8, #16
    and r8, r5
    beqz r8 -> @g_notip
    mov r8, r5
    and r8, #0x0060
    beqz r8 -> @g_notip
    movhi r8, #0x4000_0000
    and r8, r5
    bnez r8 -> @g_notip
    mov r8, r5
    and r8, #0x0002
    bnez r8 -> @g_vlan
    mov r8, r5
    and r8, #0x0010
    bnez r8 -> @g_mc
    mov r8, r5
    and r8, #0x0004
    bnez r8 -> @g_exit
    mov r8, r5
    and r8, #0x0040
    bnez r8 -> @g_q6
    lhu r8, [r4+16]
    mov r9, r12
    add r9, #-14
    cmp r9, r8
    bls @g_v4q
    mov r12, r8
    add r12, #14
g_v4q:
    lbu r8, [r4+15]
    shr r8, #2
    li r9, #3016
    add r9, r8
    lbu r6, [r9+0]
    lbu r8, [r4+14]
    cmp r8, #0x0045
    bne @g_exit
    lhu r8, [r4+20]
    and r8, #0xbfff
    bnez r8 -> @g_exit
    lbu r8, [r4+22]
    cmp r8, #0x0001
    bls @g_exit
    lbu r8, [r4+23]
    add r8, #-50
    cmp r8, #0x0001
    bhi @g_exit
    li r6, #0
    JMP @g_exit
g_q6:
    lhu r8, [r4+14]
    shr r8, #6
    and r8, #0x003f
    li r9, #3016
    add r9, r8
    lbu r6, [r9+0]
    JMP @g_exit
g_vlan:
    lhu r6, [r9+24]
    shr r6, #13
    JMP @g_exit
g_mc:
    mov r8, r5
    and r8, #0x0040
    bnez r8 -> @g_mc6
    lbu r8, [r4+15]
    shr r8, #2
    li r9, #3016
    add r9, r8
    lbu r6, [r9+0]
    JMP @g_exit
g_mc6:
    lhu r8, [r4+14]
    shr r8, #6
    and r8, #0x003f
    li r9, #3016
    add r9, r8
    lbu r6, [r9+0]
    lbu r8, [r4+39]
    and r8, #0x0010
    beqz r8 -> @g_exit
    li r9, #4368
    lw r8, [r9+0]
    bnez r8 -> @g_exit
    JMP @h_free
g_notip:
    mov r8, r5
    and r8, #0x0002
    mov r9, r4
    beqz r8 -> @g_et
    add r9, #4
g_et:
    lhu r8, [r9+12]
    li r10, #0
    or r10, #0x8864
    cmp r8, r10
    bne @g_ctl
    lhu r8, [r9+20]
    li r10, #0
    or r10, #0xc223
    cmp r8, r10
    beq @g_cq
    li r10, #0
    or r10, #0xc023
    cmp r8, r10
    beq @g_cq
    li r10, #0
    or r10, #0xc021
    cmp r8, r10
    beq @g_cq
    li r10, #0
    or r10, #0x8021
    cmp r8, r10
    beq @g_cq
    JMP @g_exit
g_ctl:
    li r10, #0
    or r10, #0x8863
    cmp r8, r10
    beq @g_cq
    cmp r8, #0x0806
    beq @g_cq
    li r10, #0
    or r10, #0x888e
    cmp r8, r10
    bne @g_exit
g_cq:
    li r9, #3008
    lbu r6, [r9+0]
g_exit:
    movhi r8, #0xc000_0000
    and r8, r5
    li r9, #4
    beqz r8 -> @g_cs
    li r9, #0
g_cs:
    mov r10, r4
    add r10, #-6
    sb r9, [r10+2]
    li r9, #0
    sb r9, [r10+3]
    sb r9, [r10+4]
    sb r9, [r10+5]
    lhu r14, [r3+6]
    sb r14, [r10+0]
    mov r8, r6
    and r8, #0x0001
    sb r8, [r10+1]
    mov r15, r14
    shl r15, #1
    add r15, #6
    beqz r6 -> @g_q0
    add r15, #1
g_q0:
    mov r5, r10
    mov r6, r12
    add r6, #6
    cmp r6, #0x003c
    bhs @g_nopad
    li r8, #60
    sub r8, r6
    lw r9, [sp+4]
    add r9, r8
    sw r9, [sp+4]
    mov r9, r5
    add r9, r6
    li r10, #0
g_pad:
    sb r10, [r9]+1
    add r8, #-1
    bnez r8 -> @g_pad
    li r6, #60
g_nopad:
    mov r10, r5
    add r10, #-8
    shr r10, #3
    shl r10, #3
    li r13, #0
    li r14, #3
    JMP @h_tail

c_icc:
    mov r12, r9
    shl r12, #5
    li r13, #4808
    add r12, r13
    mov r10, r8
    add r10, #12
ic_tag:
    lhu r11, [r10+0]
    li r13, #0
    or r13, #0x8100
    cmp r11, r13
    beq @ic_skip
    li r13, #0
    or r13, #0x88a8
    cmp r11, r13
    bne @ic_et
ic_skip:
    add r10, #4
    cmp r10, #0x1fff
    bhi @ic_prot
    JMP @ic_tag
ic_et:
    add r10, #2
    cmp r11, #0x0800
    beq @ic_v4
    li r13, #0
    or r13, #0x86dd
    cmp r11, r13
    beq @ic_v6
    li r13, #0
    or r13, #0x8864
    cmp r11, r13
    bne @ic_other
    lhu r11, [r10+6]
    add r10, #8
    cmp r11, #0x0021
    beq @ic_v4
    cmp r11, #0x0057
    beq @ic_v6
    JMP @ic_prot
ic_other:
    cmp r11, #0x0806
    beq @ic_prot
    li r13, #0
    or r13, #0x8863
    cmp r11, r13
    beq @ic_prot
    li r13, #0
    or r13, #0x888e
    cmp r11, r13
    beq @ic_prot
ic_drop:
    li r8, #1
    RETURN
ic_prot:
    li r8, #0
    RETURN
ic_v4:
    lbu r11, [r10+9]
    mov r13, r11
    shr r13, #3
    add r13, r12
    lbu r13, [r13+0]
    mov r14, r11
    and r14, #0x0007
    shr r13, r13, r14
    and r13, #0x0001
    bnez r13 -> @ic_prot
    cmp r11, #0x0029
    bne @ic_drop
    add r10, #20
    li r15, #1
    JMP @ic_v6w
ic_v6:
    li r15, #0
ic_v6w:
    lbu r11, [r10+6]
    li r9, #40
ic_ext:
    beqz r11 -> @ic_hop
    cmp r11, #0x002b
    beq @ic_hop
    cmp r11, #0x003c
    bne @ic_v6p
ic_hop:
    mov r13, r10
    add r13, r9
    cmp r13, #0x1ffe
    bhi @ic_prot
    lbu r11, [r13+0]
    lbu r13, [r13+1]
    add r13, #1
    shl r13, #3
    add r9, r13
    JMP @ic_ext
ic_v6p:
    mov r13, r11
    shr r13, #3
    add r13, r12
    lbu r13, [r13+0]
    mov r14, r11
    and r14, #0x0007
    shr r13, r13, r14
    and r13, #0x0001
    beqz r15 -> @ic_n
    mov r8, r13
    RETURN
ic_n:
    li r8, #1
    beqz r13 -> @ic_r
    li r8, #0
ic_r:
    RETURN

c_main:
    li r6, #2048
    movhi r8, #0x494e_0000
    or r8, #0x4954
    sw r8, [r6+0]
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
    movhi r10, #0xc032_0000
    or r10, #0x0234
    lw r8, [r10+4]
    li r9, #2912
    sw r8, [r9+0]
    lw r8, [r10+0]
    shr r8, r8, #16
    li r11, #1
    shl r11, r11, r8
    add r11, #-1
    li r9, #2908
    sw r11, [r9+0]
    movhi r10, #0xc104_0000
    li r8, #3
    sw r8, [r10+16]
    CALL @c_init_tables
    movhi r8, #0x5255_0000
    or r8, #0x4e20
    sw r8, [r6+0]
c_loop:
    lw r8, [r6+4]
    add r8, #1
    sw r8, [r6+4]
    li r5, #5632
    lw r8, [r5+12]
    mov r9, r8
    and r9, #0x0001
    beqz r9 -> @c_sync
    CALL @c_request
    shl r8, r8, #16
    sw r8, [r5+12]
c_sync:
    li r4, #6240
    lw r8, [r4+0]
    beqz r8 -> @c_go
    li r8, #1
    sw r8, [r4+4]
    JMP @c_loop
c_go:
    sw r8, [r4+4]
    movhi r9, #0xc102_0000
    lw r8, [r9+0]
    li r10, #2792
    lw r10, [r10+0]
    li r11, #2316
    lw r11, [r11+r10*4]
    and r8, r11
    beqz r8 -> @c_loop
    mov r8, r10
    CALL @c_rx_packet
    JMP @c_loop
'''

INNER = ('c_loop', 'c_sync', 'c_go')



def build_image():
    lines = [l for l in SOURCE.strip().split('\n') if l.strip()]
    code, labels, lst = esi_as.assemble(lines, BASE, want_listing=True)
    dec = esi_dis.listing(code, BASE)
    assert dec == lst, 'the bytes do not read back as the source'
    fns = sorted((a, n) for n, a in labels.items() if n.startswith('c_') and n not in INNER)
    text = ''
    for (a, n), nxt in zip(fns, [x[0] for x in fns[1:]] + [BASE + len(code)]):
        text += '==== class:%s @%#x size %d ====\n' % (n, a, nxt - a)
        text += ''.join(' %x: %s\n' % (ia, s) for ia, _b, s in dec if a <= ia < nxt)
    vector = labels['c_entry'].to_bytes(4, 'big') + labels['c_exception'].to_bytes(4, 'big') * 9
    tables = b''.join(x.to_bytes(4, 'big') for x in (1, 0x100, 0x10000, 0x1000000)) + bytes(12) + \
        b''.join(x.to_bytes(4, 'big') for x in (0x80, 0x180, 0x280, 0x380, 0x000, 0x100, 0x200, 0x300))
    P1, N8, W, A, X = esi_elf.SHT_PROGBITS, esi_elf.SHT_NOBITS, esi_elf.SHF_WRITE, esi_elf.SHF_ALLOC, esi_elf.SHF_EXECINSTR
    sections = [('.pmem', P1, A | X, BASE, code),
                ('.pe_lmem_sh', N8, W | A, 0xc3010000, 0x1600),      # the driver asks for this section by name
                ('.dmem_pbuf', N8, W | A, 0x0, 0x800),               # the four packet slots
                ('.dmem_pestatus', P1, W | A, 0x800, b'****' + bytes(28)),
                ('.dmem_sdata', P1, W | A, 0x90c, tables),           # regMask, class_rx_hdr_addr, class_tx_desc_addr
                ('.dmem_bss', N8, W | A, 0x948, 0xbc0 - 0x948),
                ('.dmem_sh', P1, W | A, 0xbc0, bytes(0x11e8)),
                ('.dmem_stack', N8, W | A, 0x1da8, 0x180),
                ('.vector', P1, A, 0x1f80, vector),
                ('.version', P1, 0, 0xff000000, b'pfe_nas_2_00_3\0')]
    data = dict(pe_status=PE_STATUS, msg_mbox=MSG, sync_mbox=SYNC, pbuf_i=PBUF_I, regMask=REGMASK, class_rx_hdr_addr=0x928,
                class_tx_desc_addr=0x938, DSCP_to_Q=DSCP, CTRL_to_Q=CTRLQ, icctab=ICCTAB, g_qos_enable=QOS, phy_port=0x1610,
                gFppGlobals=0x10f0, exception_dump=0x1fa8)
    where = lambda a: '.dmem_pestatus' if a == 0x800 else '.dmem_sdata' if 0x90c <= a < 0x948 else '.dmem_bss' if a < 0xbc0 else \
        '.vector' if a >= 0x1f80 else '.dmem_sh'
    names = {'c_entry': '__pfe_entry', 'c_exception': '__handle_exception'}
    symbols = [(n, a, 0, 0x11, where(a)) for n, a in sorted(data.items())] + [(names.get(n, n[2:]), a, 0, 0x12, '.pmem') for a, n in fns]
    return esi_elf.write(sections, symbols, labels['c_entry']), code, labels, text, len(dec)


WINDOW, PELM = 0xc0300000, 0xc3010000


def view(self, a, n):
    """the copy engine's view of memory, with the two windows the copy requests may name"""
    if a < 0x2000:
        return self.m.mem, a
    if WINDOW <= a < WINDOW + 0x10000:
        return self.win, a - WINDOW
    if PELM <= a < PELM + 0x1600:
        return self.pelm, a - PELM
    return self.ddr, a - DDR_BASE


def new_bench(text, mem0):
    b = Bench.__new__(Bench)
    m = b.m = Machine('class', pe_id=0, listing=text)
    m.regions = []
    b.ddr = bytearray(0x100000)
    m.regions.append((DDR_BASE, b.ddr))
    m.regions.append((PELM, bytearray(0x1600)))
    m.hw[0xc104000c] = 1
    m.hw_write[0xc1040000] = b.efet
    m.hw_write[0xc1020008] = lambda mm, v: mm.hw.__setitem__(0xc1020000, mm.hw.get(0xc1020000, 0) & ~v)
    m.hw[0xc1020020] = m.hw[0xc1020024] = 0xffff
    b.queued, b.queued_hdr_ok, b.n, b.bmu = [], True, 0, 0
    m.mem[0:0x2000] = bytes(0x2000)
    for (region, addr), data in mem0.items():
        if region == 'dmem':
            m.mem[addr:addr + len(data)] = data
    return b


def host_units(A, B, labels, rnd):
    """stage 2: units from the host interface (source number 3), the same unit into both images"""
    am = A.m
    S = am.sym
    for b in (A, B):
        b.m.mem[SYNC:SYNC + 4] = bytes(4)
        b.m.mem[MSG + 12:MSG + 16] = bytes(4)
    kinds, diffs, RW = {}, 0, (0xc1020008, 0xc102000c, 0xc1020010, 0xc0250034)
    for case in range(3000):
        slot = am.rd32(PBUF_I)
        h = A.rxh[slot]
        base = h & ~0xff
        client = rnd.choice((0, 1, 2, 0, 1, 2, 0, 1, 2, rnd.randrange(6, 256)))
        frame = bytes(rnd.getrandbits(8) for _ in range(rnd.choice((20, 40, 58, 63, 64, 65, 66, 90, 106, 107, 150, 600, 1514))))
        junk = rnd.choice((0, 0, 1, 2, 0x40, 0x43, 0xff00, rnd.getrandbits(16) & 0xff43))       # bits with no effect for clients 0-2
        wire = bytes((client, rnd.randrange(16))) + struct.pack('<H', rnd.choice((0, 4)) | junk) + bytes(rnd.getrandbits(8) for _ in range(2)) + frame
        name = 'plain'
        if rnd.randrange(3) == 0:
            v6t, vl = rnd.getrandbits(1), rnd.getrandbits(1)
            eth = bytes(rnd.getrandbits(8) for _ in range(12)) + (b'\x81\x00\x00\x05' if vl else b'') + (b'\x86\xdd' if v6t else b'\x08\x00')
            iph = (struct.pack('>IHBB', 6 << 28, 999, 6, 64) + bytes(rnd.getrandbits(8) for _ in range(32))) if v6t else \
                struct.pack('>BBHHHBBHII', rnd.choice((0x45, 0x45, 0x46)), 0, 999, 7, 0x4000, 64, 6, 0x1234, rnd.getrandbits(32), rnd.getrandbits(32))
            tcp = struct.pack('>HHIIHHHH', 1, 2, 3, 4, 0x5019, 100, 0xbeef, 0)
            frame = eth + iph + tcp + bytes(rnd.getrandbits(8) for _ in range(rnd.choice((0, 1, 20, 300, 1400))))
            ctl = (16 if v6t else 8) | rnd.choice((0, 32)) | rnd.choice((0, 4)) | junk
            tso = struct.pack('<HHHHI', len(eth), rnd.getrandbits(16), rnd.getrandbits(16), len(eth) + len(iph), rnd.getrandbits(32))
            wire = bytes((client, rnd.randrange(16))) + struct.pack('<H', ctl) + bytes(rnd.getrandbits(8) for _ in range(2)) + tso + frame
            name = 'TSO segment, IPv%d' % (6 if v6t else 4)
        name = ('to GEM %d, ' % client + name + (', short' if len(frame) <= 64 else '')) if client <= 2 else 'no such port (freed)'
        qos = bytes(rnd.getrandbits(1) for _ in range(3))
        statbits = rnd.choice((0, 0, 2, 0x7f, rnd.getrandbits(7) & ~0x58))
        stale = bytes(rnd.getrandbits(8) for _ in range(0x100))
        buf = rnd.choice((0, DDR_BASE + 0x800 * (case % 64))) if client > 2 else DDR_BASE + 0x800 * (case % 64)
        fill = bytes(rnd.getrandbits(8) for _ in range(0x800))
        o = (DDR_BASE + 0x800 * (case % 64)) - DDR_BASE
        res = []
        for b, head in ((A, A.head), (B, labels['c_loop'])):
            m = b.m
            m.mem[QOS:QOS + 3] = qos
            m.wr(STATMASK, 4, statbits)
            b.ddr[o:o + 0x800] = fill
            m.mem[base:base + 0x100] = stale
            m.wr(base + 16 + 12, 4, 0)
            m.wr(h + 0, 4, buf)
            m.wr(h + 4, 2, len(wire))
            m.wr(h + 6, 2, 3)
            m.wr(h + 8, 4, 0)
            k = min(len(wire), 112)
            m.mem[h + 16:h + 16 + k] = wire[:k]
            m.hw[0xc1020000] = A.mask[slot]
            n0 = len(m.hw_log)
            b.pc = m.run_to(b.pc, head, max_steps=10 ** 12)
            res.append((bytes(m.mem[0:0x400]), bytes(b.ddr[o:o + 0x800]), bytes(m.mem[PE_STATUS:PE_STATUS + 20]), m.rd32(PBUF_I),
                        [x for x in m.hw_log[n0:] if x[0] in RW], m.hw.get(0xc1020000, 0), bytes(m.mem[STATS:STATS + 60])))
        kinds[name] = kinds.get(name, 0) + 1
        if res[0] != res[1]:
            diffs += 1
            if diffs <= 6:
                lab = ('slot memory', 'DDR buffer', 'pe_status', 'pbuf_i', 'register writes', 'status word', 'statistics')
                bad = [lab[i] for i in range(7) if res[0][i] != res[1][i]]
                d = [i for i in range(0x400) if res[0][0][i] != res[1][0][i]][:8]
                print('   DIFFERENT host unit %d (%s, %d bytes, slot %d, header at %#x): %s %s %s / %s' % (
                    case, name, len(wire), slot, h, bad, ['%#x: %02x/%02x' % (i, res[0][0][i], res[1][0][i]) for i in d], res[0][4], res[1][4]))
    print('units from the host compared: %d; units that differ: %d' % (sum(kinds.values()), diffs))
    print('by kind: %s' % dict(sorted(kinds.items())))
    return diffs


def icc_mirror(mem, port, p):
    """class_min_icc of the C model: 1 droppable, 0 protected, None when the walk leaves the packet's slot (what lies
    behind it - other slots, the offset table, the stack - is not the same in the two images)"""
    limit = (p & ~0xff) + 0x100
    be16 = lambda a: (mem[a] << 8) | mem[a + 1]
    bit = lambda proto: (mem[ICCTAB + 8 + 32 * port + (proto >> 3)] >> (proto & 7)) & 1

    def v6(ip6):
        nh, n = mem[ip6 + 6], 40
        while nh in (0, 43, 60):
            if ip6 + n + 1 >= limit:
                return None
            nh, n = mem[ip6 + n], n + ((mem[ip6 + n + 1] + 1) << 3)
        return 1 - bit(nh)

    def v4(ip):
        proto = mem[ip + 9]
        if bit(proto):
            return 0
        if proto == 41:
            r = v6(ip + 20)
            return None if r is None else int(r == 0)
        return 1
    q = p + 12
    et = be16(q)
    while et in (0x8100, 0x88a8):
        q += 4
        if q + 1 >= limit:
            return None
        et = be16(q)
    q += 2
    if et == 0x0800:
        return v4(q)
    if et == 0x86dd:
        return v6(q)
    if et == 0x8864:
        ppp = be16(q + 6)
        return v4(q + 8) if ppp == 0x0021 else v6(q + 8) if ppp == 0x0057 else 0
    return 0 if et in (0x0806, 0x8863, 0x888e) else 1


FRAME_HOOK = lambda rnd, frame: frame       # other frame lengths for experiments (class_frame_lengths.py)
PARSE_EXTRA = lambda rnd: 0        # more parser bits for experiments (class_parse_bits.py); the default draws no random numbers


def gem_frames(A, B, labels, rnd):
    """stage 3: frames from the GEM ports (and from source numbers nobody serves), the same frame into both images"""
    from listing_rx_host import frames
    am = A.m
    kinds, diffs, skipped, RW = {}, 0, 0, (0xc1020008, 0xc102000c, 0xc1020010, 0xc0250034)
    pool = []
    while len(pool) < 4000:
        for name, f in frames(rnd):
            pool.append((name, f))
            body = bytearray(rnd.getrandbits(8) for _ in range(rnd.choice((46, 60, 100, 400, 1500))))
            v6 = rnd.getrandbits(1)
            if v6:
                body[0] = rnd.choice((0x60, 0x60, 0x60, 0x45))
                body[6] = rnd.choice((6, 17, 58, 59, 4, 97, 1, 200, 0, 43, 60))
                body[7 + 25 - 7] = body[25] | rnd.choice((0, 0x10))
                if len(body) > 48:
                    body[40], body[41] = rnd.choice((6, 58, 0, 17)), rnd.choice((0, 0, 1))
            else:
                body[0] = rnd.choice((0x45, 0x45, 0x45, 0x46))
                body[9] = rnd.choice((6, 17, 1, 2, 47, 50, 51, 41))
                body[8] = rnd.choice((64, 64, 1, 0))
                struct.pack_into('>H', body, 2, rnd.choice((len(body), len(body), len(body) - 7, 20, 0, 3000)))
                struct.pack_into('>H', body, 6, rnd.choice((0, 0x4000, 0x2000, 0x00b9)))
            et = rnd.choice((b'\x86\xdd' if v6 else b'\x08\x00',) * 6 + (b'\x08\x06', b'\x88\x63', b'\x88\x8e', b'\x88\xb5'))
            pre = rnd.choice((b'', b'', b'', b'\x81\x00\xa0\x07', b'\x88\xa8\x00\x01\x81\x00\x20\x02'))
            ppp = rnd.choice((b'', b'', b'', b'\x88\x64\x11\x00\x00\x07\x00\x00' + rnd.choice((b'\x00\x21', b'\x00\x57', b'\xc0\x21', b'\xc2\x23', b'\xc0\x23',
                                                                                               b'\x80\x21', b'\x12\x34'))))
            mac = bytes(rnd.getrandbits(8) for _ in range(12))
            pool.append(('random', mac + pre + (ppp if ppp else et) + bytes(body)))
    for case, (fname, frame) in enumerate(pool[:4000]):
        slot = am.rd32(PBUF_I)
        h = A.rxh[slot]
        base = h & ~0xff
        frame = frame[:rnd.choice((len(frame),) * 6 + (14, 30, 49, 50, 51, 60))]
        frame = FRAME_HOOK(rnd, frame)
        wire = frame + b'\xde\xad\xbe\xef'
        port = rnd.randrange(3)
        odd = rnd.randrange(12) == 0
        if odd:
            port = rnd.choice((5, 6, 9, 300, 0x7fff))
        parse = 0
        if rnd.randrange(4):
            parse = 0x01000000 | rnd.choice((0x20, 0x20, 0x40, 0x40, 0x60, 0))
        for bit, odds in ((0x10, 4), (2, 4), (4, 6), (0x40000000, 8), (0x80000000, 6), (0x20, 12), (0x40, 12)):
            if rnd.randrange(odds) == 0:
                parse |= bit
        parse |= PARSE_EXTRA(rnd)
        tci = rnd.choice((0, 5, 0x2000 | rnd.getrandbits(12), rnd.getrandbits(16)))
        err = 0 if rnd.randrange(12) else rnd.choice((0x00010000, 0x10000000, 0x10010000, 0x00010000 | rnd.getrandbits(32)))
        status = err if err else rnd.choice((0, 0, rnd.getrandbits(32) & ~0x10010000))
        short = rnd.randrange(4) == 0
        bmu1 = rnd.choice((0, 63, 64, 0x10005, 0xffff)) if short else rnd.choice((64, 65, 0xffff, 0x7fff))
        bmu2 = rnd.choice((0, 127, 128, 0x20005, 0xffff)) if short else rnd.choice((128, 129, 0xffff, 0x7fff))
        mc6 = rnd.choice((0, 0, 1))
        dscp = bytes(rnd.choice((0, 0, 1, 2, 3)) for _ in range(64))
        ctq = rnd.choice((0, 1, 3))
        statbits = rnd.choice((0, 0, 2, 2, 0x27, rnd.getrandbits(6) & ~0x58))
        stale = bytes(rnd.getrandbits(8) for _ in range(0x100))
        fill = bytes(rnd.getrandbits(8) for _ in range(0x800))
        buf = DDR_BASE + 0x800 * (case % 64)
        o = buf - DDR_BASE
        res, icc = [], 0
        for b, head in ((A, A.head), (B, labels['c_loop'])):
            m = b.m
            m.mem[DSCP:DSCP + 64] = dscp
            m.mem[CTRLQ] = ctq
            m.wr(STATMASK, 4, statbits)
            m.wr(0x10f0 + 32, 4, mc6)
            b.ddr[o:o + 0x800] = fill
            b.ddr[o + ((h - 80) & 0xff) + 96:o + ((h - 80) & 0xff) + 96 + len(wire)] = wire
            m.mem[base:base + 0x100] = stale
            m.wr(base + 16 + 12, 4, parse)
            m.wr(base + 16 + 8, 2, tci)
            m.wr(h + 0, 4, buf)
            m.wr(h + 4, 2, len(wire))
            m.wr(h + 6, 2, port)
            m.wr(h + 8, 4, status)
            k = min(len(wire), 112)
            m.mem[h + 16:h + 16 + k] = wire[:k]
            m.hw[0xc1020020], m.hw[0xc1020024] = bmu1, bmu2
            if b is A and not odd and not err and ((bmu1 & 0xffff) < 64 or (bmu2 & 0xffff) < 128):
                icc = icc_mirror(m.mem, port, h + 16)
                if icc is None:
                    break
                icc += 2
            m.hw[0xc1020000] = A.mask[slot]
            n0 = len(m.hw_log)
            drop0 = m.rd32(PE_STATUS + 16)
            b.pc = m.run_to(b.pc, head, max_steps=10 ** 12)
            res.append((bytes(m.mem[0:0x400]), bytes(b.ddr[o:o + 0x800]), bytes(m.mem[PE_STATUS:PE_STATUS + 20]), m.rd32(PBUF_I),
                        [x for x in m.hw_log[n0:] if x[0] in RW], m.hw.get(0xc1020000, 0), m.rd32(PE_STATUS + 16) - drop0, bytes(m.mem[STATS:STATS + 60])))
        if len(res) < 2:
            skipped += 1
            continue
        dropped = res[0][6]
        ip = parse & 0x01000010 and parse & 0x60 and not parse & 0x40000000
        name = 'unknown source number (freed)' if odd else 'receive error status (dropped)' if err else \
            'buffers short, dropped' if icc == 3 else ('buffers short, protected: ' if icc == 2 else '') + (
            'dropped (transient IPv6 group)' if dropped else 'to the host, ' + (
                'not IP' if not ip else 'VLAN' if parse & 2 else 'multicast' if parse & 0x10 else 'PPPoE' if parse & 4 else 'IPv6' if parse & 0x40 else 'IPv4'))
        kinds[name] = kinds.get(name, 0) + 1
        if res[0] != res[1]:
            diffs += 1
            if diffs <= 8:
                lab = ('slot memory', 'DDR buffer', 'pe_status', 'pbuf_i', 'register writes', 'status word', 'dropped', 'statistics')
                bad = [lab[i] for i in range(8) if res[0][i] != res[1][i]]
                d = [i for i in range(0x400) if res[0][0][i] != res[1][0][i]][:8]
                print('   DIFFERENT frame %d (%s / %s, %d bytes, port %d, parse %#x, slot %d, header %#x, bmu %#x %#x): %s %s %s / %s' % (
                    case, fname, name, len(wire), port, parse, slot, h, bmu1, bmu2, bad, ['%#x: %02x/%02x' % (i, res[0][0][i], res[1][0][i]) for i in d],
                    [(hex(a), hex(v)) for a, v in res[0][4]], [(hex(a), hex(v)) for a, v in res[1][4]]))
                if res[0][7] != res[1][7]:
                    print('      statistics (statbits %#x): %s / %s' % (statbits, res[0][7].hex(), res[1][7].hex()))
    print('frames from the GEM ports compared: %d (left out because the congestion-control walk leaves the slot of the packet: %d); frames that differ: %d'
          % (sum(kinds.values()), skipped, diffs))
    print('by outcome in the original: %s' % dict(sorted(kinds.items())))
    return diffs


def main():
    rnd = random.Random(20261113)
    elf, code, labels, text, n = build_image()
    mem0, version, _syms, secs = esi_elf.load(elf, 'class')
    open('class_new.elf', 'wb').write(elf)
    print('replacement: %d instructions, %d bytes of code (original: 11134 instructions, 30866 bytes); the loader model accepts the file; '
          '.dmem_sh at %#x, .pe_lmem_sh at %#x' % (n, len(code), secs['.dmem_sh'], secs['.pe_lmem_sh']))
    Bench.view = view
    A = Bench()
    B = new_bench(text, mem0)
    for b in (A, B):
        b.win = bytearray(0x10000)
        b.pelm = [buf for base, buf in b.m.regions if base == PELM][0]
    B.pc = B.m.run_to(B.m.start('c_main'), labels['c_loop'], max_steps=10 ** 12)
    efet = lambda a: 0xc1040000 <= a <= 0xc104000c
    wa, wb = [x for x in A.m.hw_log if not efet(x[0])], [x for x in B.m.hw_log if not efet(x[0])]
    tabs = lambda m: (bytes(m.mem[DSCP:DSCP + 64]), m.mem[CTRLQ], bytes(m.mem[ICCTAB:ICCTAB + 696]), bytes(m.mem[QOS:QOS + 3]),
                      bytes(m.mem[REGMASK:REGMASK + 16]), bytes(m.mem[0x928:0x948]), bytes(m.mem[PE_STATUS:PE_STATUS + 4]))
    ok = wa == wb and tabs(A.m) == tabs(B.m)
    print('start-up: the same %d register writes in order: %s; DSCP_to_Q, CTRL_to_Q, icctab, g_qos_enable, the slot tables and cpu_state equal: %s'
          % (len(wa), wa == wb, tabs(A.m) == tabs(B.m)))
    SCR, WIN, PO = 0x700, 0x2000, 0x1400

    def state(b):
        m = b.m
        return {'pe_status': bytes(m.mem[PE_STATUS:PE_STATUS + 20]), 'msg_mbox': bytes(m.mem[MSG:MSG + 16]), 'sync_mbox': bytes(m.mem[SYNC:SYNC + 8]),
                'scratch': bytes(m.mem[SCR:SCR + 0x100]), 'ddr': bytes(b.ddr[:WIN]), 'cbus window': bytes(b.win[:0x400]),
                'pe lmem': bytes(b.pelm[PO:PO + 0x200]), 'pbuf_i': bytes(m.mem[PBUF_I:PBUF_I + 4])}
    steps = diffs = 0
    codes = {}
    for case in range(2500):
        fill = {'scr': bytes(rnd.getrandbits(8) for _ in range(0x100)), 'ddr': bytes(rnd.getrandbits(8) for _ in range(WIN)),
                'win': bytes(rnd.getrandbits(8) for _ in range(0x400)), 'pel': bytes(rnd.getrandbits(8) for _ in range(0x200))}
        edits = [(PE_STATUS + 4, rnd.choice((rnd.getrandbits(32), 0xffffffff, 5)).to_bytes(4, 'big')),
                 (SYNC, rnd.choice((0, 0, 0, 1, 0x100)).to_bytes(4, 'big')), (SYNC + 4, rnd.getrandbits(1).to_bytes(4, 'big'))]
        rq = 'no request'
        if rnd.randrange(4):
            ln = rnd.choice((1, 3, 8, 17, 64, 100))
            dm = SCR + rnd.randrange(0, 0x100 - ln)
            dd = DDR_BASE + rnd.randrange(0x40, WIN - 0x100)
            if rnd.randrange(6):
                dd = (dd & ~7) | (dm & 7)
            wn = ((WINDOW + rnd.randrange(0x10, 0x300)) & ~7) | (dd & 7)
            pl = ((PELM + PO + rnd.randrange(0x10, 0x100)) & ~7) | (dd & 7)
            req, rq = rnd.choice((
                ((dd, dm, ln), 'DMEM -> DDR'), ((dd, dm, ln), 'DMEM -> DDR'), ((dm, dd, ln), 'DDR -> DMEM'), ((dm, dd, ln), 'DDR -> DMEM'),
                ((wn, dd, ln), 'DDR -> CBUS window'), ((dd, wn, ln), 'CBUS window -> DDR'), ((pl, dd, ln), 'DDR -> PE local memory'),
                ((dd, pl, ln), 'PE local memory -> DDR'), ((dm, dm ^ 0x40, ln), 'DMEM -> DMEM'), ((0x8000 | (dd & 7), dd, ln), 'DDR -> low address'),
                ((dd, 0x4000 | (dd & 7), ln), 'low address -> DDR'), ((0x1ff8, dd & ~7, 16), 'DDR -> across the end of DMEM'),
                ((dd, 0x90000000 | (dd & 7), ln), 'above DDR -> DDR'), ((0x90000000 | (dm & 7), dm, ln), 'DMEM -> above DDR'),
                ((dm, wn, ln), 'CBUS window -> DMEM'), ((wn, dm, ln), 'DMEM -> CBUS window'), ((pl, wn, ln), 'CBUS window -> PE local memory'),
                ((wn, pl, ln), 'PE local memory -> CBUS window'), ((0xc3018000 - 8 + (dd & 7), dd, 16), 'DDR -> across the end of PE local memory')))
            if (req[0] & 7) != (req[1] & 7):
                rq += ', misaligned'
            edits += [(MSG + 4 * i, v.to_bytes(4, 'big')) for i, v in enumerate(req)] + [(MSG + 12, ((rnd.getrandbits(15) << 17) | 1).to_bytes(4, 'big'))]
        else:
            edits.append((MSG + 12, (rnd.getrandbits(15) << 17).to_bytes(4, 'big')))
        res = []
        for b, head in ((A, A.head), (B, labels['c_loop'])):
            b.m.mem[SCR:SCR + 0x100] = fill['scr']
            b.ddr[:WIN] = fill['ddr']
            b.win[:0x400] = fill['win']
            b.pelm[PO:PO + 0x200] = fill['pel']
            for a, v in edits:
                b.m.mem[a:a + len(v)] = v
            b.m.hw[0xc1020000] = 0                              # no frame in any slot
            n0 = len(b.m.hw_log)
            b.pc = b.m.run_to(b.pc, head, max_steps=10 ** 12)
            res.append((state(b), [x for x in b.m.hw_log[n0:] if not efet(x[0])]))
        steps += 1
        if rq != 'no request':
            codes.setdefault(rq, set()).add(int.from_bytes(res[0][0]['msg_mbox'][12:14], 'big'))
        if res[0] != res[1]:
            diffs += 1
            if diffs <= 6:
                bad = [k for k in res[0][0] if res[0][0][k] != res[1][0][k]] + (['register writes'] if res[0][1] != res[1][1] else [])
                print('   DIFFERENT case %d (%s): %s  %s / %s' % (case, rq, bad, res[0][0]['msg_mbox'].hex(), res[1][0]['msg_mbox'].hex()))
    print('scheduler passes without a frame compared: %d (copy requests of %d kinds, stop requests); passes that differ: %d' % (steps, len(codes), diffs))
    print('result codes per kind of request (same on both sides): %s' % {k: sorted(v) for k, v in sorted(codes.items())})
    hd = host_units(A, B, labels, rnd)
    gd = gem_frames(A, B, labels, rnd)
    return ok and diffs == 0 and hd == 0 and gd == 0


if __name__ == '__main__':
    sys.exit(0 if main() else 1)
