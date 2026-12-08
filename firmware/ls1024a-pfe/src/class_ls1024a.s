; class_ls1024a.s - replacement for class_c2000.elf in the scope described in upstream-check/class_replacement.md
; Written by hand for the MCG1-6.18 project from the documented behaviour. The reset entry and the exception stub necessarily
; repeat the original (register clearing, register dump); for the rest see "Shared text" in upstream-check/tmu_replacement.md.
; Never loaded into a PE.
; Exported from class_ls1024a.py by export_sources.py - edit the .py, not this file.
; Code base address 0x10000. Assemble: strip the lines that start with ";", then esi_as.assemble(lines, 0x10000).
; Syntax: see upstream-check/ISA_REFERENCE.md. 837 instructions.


; reset entry: clear the registers, set the stack and data base, set bit 1 of thread CSR 0, call c_main
c_entry:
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
    li r0, #7972
    li r7, #2080
    rcsr r8, THREAD[0x0]
    or r8, #2
    wcsr THREAD[0x0], r8
    CALL @c_main
entry_stop:
    wait/stop
    JMP @entry_stop

; all nine exception vectors: save r0-r15 and four exception CSRs at 0x1fa8, go to c_handle_exception
c_exception:
    li r7, #8104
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
    li r7, #2080
    mov r8, r12
    JMP @c_handle_exception

; r8 = exception address: pe_status = "DEAD", activity = r8, then "STOP"; park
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

; r8 = dst, r9 = src, r10 = length: one transfer through the copy engine (direction from src <= 0x1fff), wait for it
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

; r8 = dst, r9 = src, r10 = length: byte copy inside directly addressable memory
c_memcpy:
    beqz r10 -> @mc_done
mc_loop:
    lbu r11, [r9]+1
    sb r11, [r8]+1
    add r10, #-1
    bnez r10 -> @mc_loop
mc_done:
    RETURN

; the copy request in msg_mbox { dst, src, len }: returns r8 = 0 done, 1 misaligned, 2 bad destination, 3 bad source
c_request:
    add r0, #-160
    sw r1, [sp+156]
    sw r4, [sp+152]
    sw r5, [sp+148]
    sw r6, [sp+144]
    li r11, #5632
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
    li r8, #2
    li r9, #131071
    cmp r4, r9
    bls @q_out
    movhi r9, #0x8600_0000
    cmp r12, r9
    bhi @q_out
    JMP @q_efet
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
    li r8, #2
    li r9, #131071
    cmp r4, r9
    bls @q_out
    movhi r9, #0x8600_0000
    cmp r12, r9
    bhi @q_out
    JMP @q_bounce
q_srclmem:
    movhi r9, #0xc300_0000
    or r9, #0xffff
    cmp r5, r9
    bls @q_out
    movhi r9, #0xc301_0000
    or r9, #0x8000
    cmp r11, r9
    bhi @q_out
    li r8, #2
    li r9, #131071
    cmp r4, r9
    bls @q_out
    movhi r9, #0x8600_0000
    cmp r12, r9
    bhi @q_out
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
    CALL @c_memcpy
    mov r8, r4
    lw r9, [sp+140]
    mov r10, r6
    CALL @c_efet
    li r8, #0
    JMP @q_out
q_bounce:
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
    lw r1, [sp+156]
    lw r4, [sp+152]
    lw r5, [sp+148]
    lw r6, [sp+144]
    add r0, #160
    RETURN

; DSCP_to_Q, CTRL_to_Q, congestion thresholds and protected-protocol bitmaps as the original leaves them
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

; r8 = slot: one unit from the host (h_*) or one frame from a GEM port (g_*); common end h_tail, drop h_free
c_rx_packet:
    ADDSP #-32
    sw r1, [sp+28]
    sw r2, [sp+24]
    sw r3, [sp+20]
    sw r4, [sp+16]
    sw r5, [sp+12]
    sw r6, [sp+8]
    mov r2, r8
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
    lw r1, [sp+28]
    lw r2, [sp+24]
    lw r3, [sp+20]
    lw r4, [sp+16]
    lw r5, [sp+12]
    lw r6, [sp+8]
    ADDSP #32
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

; r8 = frame, r9 = port: 1 if the frame may be dropped while buffers are short, 0 if it is protected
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

; timer block, route-table registers, copy-engine mode, tables; then the scheduler loop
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

; scheduler pass: heartbeat, copy request, stop handshake, slot poll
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
