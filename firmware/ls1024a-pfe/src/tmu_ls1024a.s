; tmu_ls1024a.s - replacement for tmu_c2000.elf in the scope described in upstream-check/tmu_replacement.md
; Written by hand for the MCG1-6.18 project from the documented behaviour. The reset entry and the exception stub necessarily
; repeat the original (register clearing, register dump); for the rest see "Shared text" in upstream-check/tmu_replacement.md.
; Never loaded into a PE.
; Exported from tmu_ls1024a.py by export_sources.py - edit the .py, not this file.
; Code base address 0x10000. Assemble: strip the lines that start with ";", then esi_as.assemble(lines, 0x10000).
; Syntax: see upstream-check/ISA_REFERENCE.md. 674 instructions.


; reset entry, as in the class image; calls r_tmu_main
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

; all nine exception vectors: register and CSR dump, then r_handle_exception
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

; pe_status = "DEAD", activity = exception address, "STOP"; park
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

; initialise, then the main loop: heartbeat, host command, stop handshake, one dequeue step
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

; r8 = word: number of its highest set bit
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

; ask the scheduler hardware for the next packet of a queue set; strict priority, round robin, two hardware-assisted algorithms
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

; one dequeue step: status word, shaper and scheduler state, hand a packet to the port or stop on an inconsistency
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

; r8 = word: number of its lowest set bit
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

; host command: program one shaper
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

; host command: program one scheduler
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

; dispatch of the host command bits in msg_mbox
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

; r8 = address, r9 = byte, r10 = length
r_memset:
    beqz r10 -> @ms_done
ms_loop:
    sb r9, [r8]+1
    add r10, #-1
    bnez r10 -> @ms_loop
ms_done:
    RETURN

; helper of the initialisation: one scheduler descriptor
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

; table of the hardware block addresses of this TMU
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

; initial shaper and scheduler state of a GEM TMU (PE 6-8)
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

; initial state of TMU 3, the one towards the host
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

; initialisation by PE number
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
