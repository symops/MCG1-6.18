; util_ls1024a.s - replacement for util_c2000.elf in the scope described in upstream-check/util_replacement.md
; Written by hand for the MCG1-6.18 project from the documented behaviour. The reset entry and the exception stub necessarily
; repeat the original (register clearing, register dump); for the rest see "Shared text" in upstream-check/tmu_replacement.md.
; Never loaded into a PE.
; Exported from util_ls1024a.py by export_sources.py - edit the .py, not this file.
; Code base address 0x3f80000. Assemble: strip the lines that start with ";", then esi_as.assemble(lines, 0x3f80000).
; Syntax: see upstream-check/ISA_REFERENCE.md. 226 instructions.


; reset entry, as in the class image; calls u_main
u_entry:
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
    li r0, #7968
    li r7, #32
    rcsr r8, THREAD[0x0]
    or r8, #2
    wcsr THREAD[0x0], r8
    CALL @u_main
entry_stop:
    wait/stop
    JMP @entry_stop

; all nine exception vectors: register and CSR dump, then u_handle_exception
u_exception:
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
    li r7, #32
    mov r8, r12
    JMP @u_handle_exception

; pe_status = "DEAD", activity = exception address, "STOP"; park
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

; one transfer through the copy engine at 0xc1060000, wait for it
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

; the copy request in msg_mbox, with the address rules of the original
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

; heartbeat, then a pending request and its result code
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

; timer block, then the main loop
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

; main loop: beat, stop handshake (u_check), a look at the input queue and the timer (u_run)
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
