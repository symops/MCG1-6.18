# UTIL PE firmware (`util_c2000.elf`) — behavioural description

Written 2026-11-10 from the decoded listing (`full_disassembly_annotated.txt`, viewer `show_fn.py`).
Sources: the firmware binary, its symbol table and DWARF, the encoding model in `ISA_FINDINGS.md`.
No vendor source was used. Marks: **[S]** statement level, **[O]** outline, **[ ]** not read yet.

**Destination caveat (2026-11-10, late):** until this date the viewer dropped the destination
register of three-address forms (`e0 0X` / `e4 XX` leaders). Paragraphs written before the fix
may name the wrong result register of such an operation; the regenerated
`full_disassembly_annotated.txt` is authoritative. The same applies to thresholds taken from
condition codes 2/3 (swapped until the same date; see `class_behaviour.md`).

**Field names (2026-11-10, late):** the pseudo-code below uses the member names of the image's own DWARF (`dwarf_structs_util.txt`: `_tSAEntry`, `_t_clp30_espah_regs`, `_tFragIP4`, `_tUtilGlobals`, `_tRTPflow`); prose written earlier may still use positional names such as `byte25` — the mapping is at the end of `data_structures.md`.

83 functions, code in DDR at `0x3f80000` (`.ddr_text`, 23.8 KB), data in DMEM and in DDR
(`.ddr_bss`, `.ddr_sh`). The UTIL PE (PE id 10) does the work the class PEs hand over:
IPsec, IPv4 reassembly, RTP relay / voice buffers, and software timers.

## Main loop — `util_main` **[S]**

```
pe_status[0] = "INIT";  pe_status[0] = "RUN ";  util_init();
for (;;) {
    pe_status[4]++;
    if (msg_mbox[12] & 1) {
        if ((msg_mbox[12] >> 16) == 0x0e09) r = util_process_ipsec_stat_cmds(msg_mbox[0]) & 0xffff;
        else                                 r = pe_request_handler();
        msg_mbox[12] = r << 16;
    }
    if (sync_mbox[0]) { sync_mbox[4] = 1; continue; }
    sync_mbox[4] = 0;
    M_Util_RX_process_packets();
    for (i = 0; i < 7; i++) if (gCH_table[i].pending) gEventDataTable[i]();   /* indirect calls */
    while (pending_ticks) { pending_ticks--; M_timer_entry(); }
    hw_timer_update();
}
```

## Initialisation — `util_init` **[S]**

* (Re-checked line by line 2026-11-10 together with `util_main`: both agree with the listing.) `g_util_mtd_table` (32 metadata blocks of 36 bytes, DMEM; each block links to the previous one, the head is the last block) chained into the free list `gmtd_head`;
  `g_util_frag_mtd_table` (256 blocks, DDR) chained into `g_frag_mtd_head`.
* `gGetFillTable[0..6] = null_get_fill_level`, `gEventDataTable[0..6] = null_event_handler`
  (function addresses built with the load-address + add-upper pair: `0x20 + 136 + 0x03f8_0000`).
* `hw_timer_init()`, `sw_timer_init()`, `gEventDataTable[2] = M_rtp_entry`,
  `voice_buffer_init()`, `ipv4_frag_init()` (registers `M_ipv4_frag_entry`, `M_ipv4_frag_timer`),
  `util_ipsec_init()` (registers `M_ipsec_inbound_entry/_callback`, `M_ipsec_outbound_entry/_callback`).
* Details of the two init functions, statement level (2026-11-10): `ipv4_frag_init()` — `SFL_defpart(&frag4Part, Frag4Storage, 48, 64)` (64 reassembly contexts), `gUtilGlobals.FG_ipv4_fill_cntr = FG_ipv4_free_cntr = 0`, `FG_IPv4fragTimeout = 10000`, `gEventDataTable[6] = M_ipv4_frag_entry`, `timer_init(&ipv4_frag_timer, M_ipv4_frag_timer); timer_add(&ipv4_frag_timer, 1000)`. `util_ipsec_init()` — `gEventDataTable[0] = M_ipsec_inbound_entry`, `[1] = M_ipsec_outbound_entry`, `[3] = M_ipsec_inbound_callback`, `[4] = M_ipsec_outbound_callback`; both DMEM SA copies get `handle = 0`, `use = 0`; `timer_init(&sa_timer, sa_timer_handler); timer_add(&sa_timer, 20)`.
  These periods fix the time base: the reassembly timer runs every 1000 ticks and takes 1000 off a 10000 life time, the SA cache is flushed every 20 ticks and the voice player sends one frame per stream every 20 ticks — a tick is 1 ms (250 000 cycles of a 250 MHz counter), so a fragment context lives 10 s and voice frames go out every 20 ms.

## Receive — `M_Util_RX_process_packets` **[S]** (548 bytes)

Up to 8 packets per call. A 32-byte header buffer is `alloca`-ed (8-aligned).
```
for (n = 8; n; n--) {
    mtd = pop(gmtd_head);                    if (!mtd) return 0;
    if (*(0xc103000c) == 0) { push back mtd; return -1; }          /* input queue empty */
    ddr = *(0xc1030008);   mtd->ddr = ddr;   pe_status[8]++;        /* dequeue a DDR buffer */
    /* read the 32-byte packet header, up to 4 attempts, until the signature is present */
    efet_memcpy(hdr, ddr, 32);   valid = hdr[24] == 0xffd8ffe0 && hdr[28] == 0x00104a46;   /* u.magic_num, u = util_rx_hdr_t at hdr + 8 */
    clear the 8 signature bytes in DDR (efet_memcpy_nowait(ddr + 24, zeros, 8));
    if (!valid) {
        wait for EFET idle (*(0xc104000c) & 1, util_efet_status &= ~1);
        *(0xc0250034) = ddr & ~0x7ff;        /* give the buffer back to the buffer manager */
        push mtd back (frag pool or normal pool, by address); pe_status[16]++; continue;
    }
    pad = u.data_offset;   mtd->offset = pad + 32;   mtd->length = hdr[0] - 24 - pad;
    mtd->rx_dmem_end = (mtd->length < 0x61) ? util_buffers + 16 + mtd->length : util_buffers + 112;   /* +16; corrected 2026-11-10: not `data` */
    mtd->input_port = u.rcv_phyno;      ch = u.packet_type;
    mtd->flags = (ch == 2) ? u.mtd_flags : 0;
    mtd->priv.word[0..2] = u.word[0..2];
    append mtd to the list of channel ch (gCH_table[ch] = { head, tail });
}
```
Re-checked line by line against the final listing (2026-11-10, night): agrees. Two details: the header read is retried up to four times and the signature bytes are cleared in DDR in both outcomes; the budget of 8 counts only accepted packets (a rejected buffer does not decrement it). The length is the low half of `hdr.word0 − 24 − pad`.
The signature words `ff d8 ff e0 00 10 4a 46` mark a header written by the class PE; the channel
lists are what `util_main` then drains through `gEventDataTable[ch]()`.

## Send — the three exits **[S]**

Each one ends by returning the metadata block to its pool (address at or above
`g_util_frag_mtd_table` → `g_frag_mtd_head`, else `gmtd_head`).

* `util_send_to_classpe(mtd)`: build a 16-byte header in `util_buffers`:
  word 0 = `mtd->ddr & ~0x7ff`, half 4 = `length + 16`, half 6 = `0x8000 | (mtd->input_port << 11)`,
  word 8 = the constant `0x0f80_0000`, word 12 = 0 — this is a `class_rx_hdr_t` as the class PE expects it (DDR address, length, status, parser word); take a buffer `b = *(0xc0240030)` (`BMU1 ALLOC`), **retrying until one is returned**;
  `efet_memcpy(b, util_buffers, min((length + 35) & ~3, 128))`;
  `*(0xc0320010) = b` (inject into the class PE's input); `pe_status[12]++`.
  (Corrected 2026-11-10 in a line-by-line re-check: the earlier text had word 8 as "a masked copy of a metadata word" and the allocation as "return if none"; both were wrong.)
  The status halfword is exactly what `class:M_RX_process_packet` tests ("> 2, i.e. not a GEM port, with bit 15 set",
  channel in bits 11-14) — the two firmwares agree on this format.
* `util_send_to_host(mtd)`: `send_to_host_port(util_buffers + 24 + (offset & 7), mtd->ddr + offset,
  length, mtd->input_port, 0, 0, 0)`.
* `util_send_to_outputport(port, queue, mtd, len)`: `send_to_output_port(port & 0xff, queue & 0xff,
  mtd->data, len & 0xffff, mtd->length, mtd->offset, mtd->ddr + offset)`.
* Re-checked line by line 2026-11-10. `util_send_to_host(mtd)`: the call above, then the metadata
  block goes back to its free list (`gmtd_head` when `mtd` lies below `g_util_frag_mtd_table`,
  else `g_frag_mtd_head`). `util_send_to_outputport(port, queue, mtd, wb_len)` — argument list
  corrected: `send_to_output_port(port & 0xff, queue & 0xff, mtd->data, mtd->pkt_start +
  mtd->offset, wb_len & 0xffff, mtd->length)`, then the same return of `mtd` to its free list.
* `SOCKET4_send_rtp_packet(mtd, sock, keep_hdr, delta)` / `SOCKET6_send_rtp_packet(…)` **[S]**
  (92 / 74 bytes, both read line by line 2026-11-10):
  ```
  n = 8 + mtd->priv.socket.l4offset;  mtd->offset -= n;  mtd->length += n;
  h = ALIGN4(mtd->rx_dmem_end);                       /* message header for the class PE */
  h[0] = 2;  h[1] = mtd->offset;  h.half2 = mtd->flags;  h[8] = keep_hdr;  h.word12 = delta;
  SOCKET4:  h.half4 = mtd->priv.socket.l4offset;  h.half6 = sock ? sock->SocketID : 0;
  SOCKET6:  h.half6 = sock->SocketID;                 /* h.half4 is not written; no NULL test */
  util_send_to_classpe(mtd);  return 0;
  ```
  Both use message type 2, which the class PE hands to `M_IPV4_process_rtp_from_util` →
  `IPv4_send_rtp_packet`. Recorded as coded: nothing in the class image refers to
  `IPv6_send_rtp_packet` (no call, no GOT entry, no stored address in any loaded section — the
  ELF was scanned for it), so a packet sent with `SOCKET6_send_rtp_packet` is processed by the
  IPv4 routine with an IPv6 socket, and with a stale `half4` in the header. In this build the
  IPv6 leg of the RTP relay therefore does not look functional.

`send_to_output_port` and `send_to_host_port` (UTIL copies, 554 and 600 bytes) — statement level
**[S]**, 2026-11-10 (they were only named before). Unlike the class PE, which lets its transmit
hardware do the copy, the UTIL PE writes the packet head to DDR itself and then queues the
buffer to the TMU directly:
```
send_to_output_port(port, queue, dmem, ddr, wb_len, len):          /* dmem / ddr = start of the frame in the DMEM window / in the DDR buffer */
    if (port == 3 && len < 60) { zero dmem[len .. 59];  len = 60; }                /* host frames are padded */
    h = (port <= 2 && len + 8 <= 72) ? (dmem + len - 73) & ~7 : (dmem - 8) & ~7;   /* same rule as class:tx_hdr_add */
    n = dmem - h;
    h[0] = n;  h[1] = (ddr - n) & 0xff;  h.half2 = len;  h[4] = port & 0xf;  h[5] = queue;      /* class_tx_hdr_t */
    efet_copy(ddr - n, h, (wb_len + n) & 0x3ff);                                    /* header + wb_len bytes of the window -> DDR */
    efet_copy(&temp_ddr_wa, h, 16);                                                 /* a second, 16-byte write to a dummy DDR location */
    d = on-stack 8 bytes { .word0 = ddr - n, .byte4 = port, .byte5 = queue, .half6 = len };
    efet_copy(0xc0310008, &d, 8);                                                   /* TMU_PHY_INQ_PKTPTR / PKTINFO */
    pe_status.tx++;

send_to_host_port(dmem, ddr, len, in_port, ctrl, extra, special /* stack */):
    q = special ? 5 : in_port == 1 ? 8 : in_port == 2 ? 10 : (in_port == 3 || in_port == 4) ? 12 : 6;
    h = dmem - extra;
    h[-6] = in_port;  h[-5] = special ? 1 : 0;  h.half[-4] = ctrl >> 16;  h.half[-2] = ctrl;      /* struct hif_hdr */
    n = extra + 6;
    (the body of send_to_output_port(3, q, dmem - n, ddr - n, n, len + n), inlined, including the padding to 60 bytes)
```
`efet_copy` stands for the three register writes of the EFET block (`0xc1060004` length with
bit 16 = "DMEM is the source", `0xc1060008` DMEM address, `0xc1060000` DDR address) followed by
the wait on `0xc106000c`; each is written out twice in the listing, once per direction, chosen
by `address <= 0x1fff`. The dummy 16-byte write to `temp_ddr_wa` after every packet write is in
the code as such (the symbol name suggests a hardware work-around). Differences from the class
copies: the `qNo` byte of the host header is `special ? 1 : 0` here (`special ? 2 : q & 1`
there), and transmission is by the explicit descriptor write instead of the `0xc102000c` kick.

## Timers **[S]**

* `hw_timer_init`: `*(0xc1000004) = −1; *(0xc1000008) = 13; max_cycle_count = 0x9502f900`
  (2 500 000 000); `*(0xc1000010) = max_cycle_count; *(0xc1000014) = max_cycle_count − 1;
  *(0xc1000004) = 256`.
* `hw_timer_update`: `now = *(0xc100000c) + max_cycle_count + 1`; elapsed cycles since
  `timer_cycles` are accumulated in `elapsed_cycles` (a counter wrap increments `timer_wraps`);
  `while (elapsed_cycles > 249999) { elapsed_cycles −= 250000; pending_ticks++; }`;
  `timer_cycles = now`. One tick = 250 000 timer cycles.
* `M_timer_entry` (called once per pending tick): for each timer `t` in the list `gTimerCtx`:
  `if (++t.count (half +8) >= t.period (half +10)) { t.count = 0; t.handler (+4)(); }`.
* `timer_add` / `timer_del`: singly linked list insert (no duplicates) / unlink.
  `timediff(a, b, out)` **[S]**: `out.ticks = a.ticks − b.ticks; if (a.cycles > b.cycles) out.cycles = a.cycles − b.cycles; else { out.cycles = a.cycles + 250000 − b.cycles; out.ticks−−; }` (equal cycle counts take the borrow branch, giving `{ticks − 1, 250000}`). `cycles_diff(a, b)` **[S]**: `(a > b) ? a − b : a + max_cycle_count − b`. `get_time` (598 bytes) converts cycles with
  a shift-subtract division by 250 000 (its literal pool is 250000·2^k and the negatives).
  `get_time(out)` **[S]** (2026-11-10): `now = *(0xc100000c) + max_cycle_count + 1`; if `now <= timer_cycles`
  (the counter wrapped) `timer_wraps++` and `elapsed += max_cycle_count + now − timer_cycles`, else
  `elapsed += now − timer_cycles`; `while (elapsed > 249999) { elapsed −= 250000; pending_ticks++; }`;
  `q = now / 250000` by a fully unrolled 15-step restoring division (constants `250000 << 14 … 250000`,
  each step a compare and two conditional moves); `out[0] = timer_wraps · 10000 + q`,
  `out[4] = now − 250000 · q` (multiplications by shifts and adds); `timer_cycles = now`. So the
  time stamp is `{ticks, cycles within the tick}` with 250 000 cycles per tick and 10 000 ticks per
  counter period — i.e. `max_cycle_count` = 2.5·10⁹ cycles; with a 250 MHz clock a tick is 1 ms.

## RTP entry — `M_rtp_entry` **[S]**

Drains channel 2: `while ((mtd = gCH_table[2].head)) { gCH_table[2].head = mtd->next;
mtd->data = util_buffers + 16; efet_memcpy(mtd->data, (mtd->ddr + mtd->offset) & ~7,
min(mtd->length, 96)); mtd->offset = (mtd->offset & 7) + 8 + l4off; mtd->length −= 8 + l4off;
M_rtp_receive(mtd); }` with `l4off = (u16)mtd->socket.l4offset` (low half of `socket_info.l4offset`). (Corrected 2026-11-10 in a line-by-line re-check: the `+ l4off` in the new offset was missing.)

## The large handlers (first the original skeleton table, then the statement-level readings)

| Function | Size | Uses |
|---|---|---|
| `M_ipsec_inbound_entry` | 840 | channel list, `M_ipsec_sa_cache_lookup_by_h`, `g_dmem_in_sa` (SA copy in DMEM), `g_ipsec_hw_ctx`, `dmem_ddt` (descriptor table for the crypto engine), `sa_timer`/`timer_reset`, `efet_memcpy`, `util_send_to_host`, buffer free `0xc0250034` |
| `M_ipsec_inbound_callback` | 1384 | `g_ipsec_hw_ctx`, `g_dmem_in_sa`, `M_ipsec_ttl_check_data`, `memcpy`/`efet_memcpy` through `util_buffers`, `util_send_to_classpe` |
| `M_ipsec_outbound_entry` | 1092 | as inbound entry with `g_dmem_out_sa` |
| `M_ipsec_outbound_callback` | 916 | `g_dmem_out_sa`, `M_ipsec_ttl_check_data`, `util_send_to_outputport` |
| `sa_timer_handler` | 288 | writes `g_dmem_in_sa` / `g_dmem_out_sa` state back to DDR (`efet_memcpy`) |
| `util_process_ipsec_stat_cmds` | 538 | `g_sa_stats`, `sa_cache_by_h`, both DMEM SA copies |
| `M_ipv4_frag_entry` | 1874 | `frag4_cache`, `frag4Part` (SFL partition), `g_frag_mtd_head`, `gUtilGlobals`, `memcpy_ddr_to_ddr`, `ip_fast_checksum`, `M_IPV4_process_packet` (→ class), `M_EXPT_process_packet` |
| `M_ipv4_frag_timer` | 376 | ages `frag4_cache`, frees buffers, `M_EXPT_process_packet` |
| `M_rtp_receive` | 2192 | `RTP_find_flow`, `SOCKET_find_entry_by_id`, `RTP_check_seq`, `gDTMF_PT`, `get_time`/`timediff`, `SOCKET4/6_send_rtp_packet`, `RTP_tx_special_packet`, `RTP_send_packet_to_expt` |
| `voicebuf_timer_handler` | 1354 | `voicebuf`, `voice_buffers_loaded`, builds IP/UDP/RTP headers in `util_buffers`, all four checksum helpers |

IPsec processing is asynchronous: an `…_entry` handler submits the packet to the hardware crypto
engine through `dmem_ddt`, and the matching `…_callback` handler finishes it and sends it on.

`M_ipsec_inbound_entry` — earlier outline, superseded by the **[S]** reading below (first 600 of 840 bytes read): only when the engine is free
(`g_ipsec_hw_ctx[16]`) take the next packet from channel 0; its SA handle is `mtd.half[16 +
mtd.sec.sec_sa_op]`; the DMEM SA copy `g_dmem_in_sa` is reused when it holds the same handle and its
use count `[+112]` is below 128, otherwise its counters are written back (`[+32]`,`[+36]` to
the DDR SA at `[+4] + 80`), `sa_timer` is reset and `M_ipsec_sa_cache_lookup_by_h(handle,
&g_dmem_in_sa)` reloads it; an unusable SA sends the packet to the host. Then two descriptor
tables are built in `dmem_ddt` (source at `+0`, destination at `+8`; address/length pairs with
a zero terminator), every word byte-swapped by inline shift/mask sequences — the engine is
little-endian — and copied to DDR (`efet_memcpy(g_ipsec_hw_ctx[28], dmem_ddt, 48)`); the
engine registers at `g_ipsec_hw_ctx[0] + 64/68/72/80` receive the swapped source and
destination table addresses, the SA's 3-bit context index `<< 8` and the SA word `[+40]`.
Tail (read): the DDR descriptor slot pointer advances by 48 and wraps
(`g_ipsec_hw_ctx[28] = (slot == g_ipsec_hw_ctx[24]) ? g_ipsec_hw_ctx[20] : slot + 48` — a ring
of 48-byte slots, done with `moveq`); the free-request count `g_ipsec_hw_ctx[16]` is
decremented; the metadata block is appended to the pending list `gCH_table[3]` (head `+24`,
tail `+28`) that the callback handler drains; loop while requests are free. Exits: SA not
found → `util_send_to_host(mtd)`; SA unusable → wait for EFET idle, return the DDR buffer
(`*(0xc0250034) = ddr & ~0x7ff`), return the metadata block, `pe_status[16]++`; when the
statistics bit `0x20` is on, 24 bytes of SA counters are also copied to the DDR SA at `+168`
before the cache entry is replaced. Field-level contents of the engine words are now **[S]**: the field *names and offsets* come from the image's *own* DWARF - struct `_t_clp30_espah_regs` (size 136). The absolute *base* is **`0x9a000000`**, but note the provenance - it is **not** in DWARF (there is no global of this type at a hardware address; a scan of every DWARF global confirms all of them sit in DMEM). The base is pinned instead by two other legal sources that agree with the struct: (a) the firmware *code* reads/writes the literals `0x9a000080`/`0x9a000084` (`while(!*(0x9a000084)); *(0x9a000080)=own;`, `util:376/391`), which are exactly struct `+128`/`+132` = `espah_sa_cache_flush`/`_ready`, so base = `0x9a000000`; (b) the public AXI memory map `c2000doc/memmap.t2t` names the `0x9a000000` region "IPSEC" (and, separately, `0x9b000000` "SPACC PDU"). This is the engine `g_ipsec_hw_ctx[0]` points at; the full DWARF layout:

| off | field | off | field |
|-----|-------|-----|-------|
| +0  | `espah_irq_en`      | +48 | `espah_out_sai`     |
| +4  | `espah_irq_stat`    | +56 | `espah_out_pop`     |
| +8  | `espah_dma_burst_sz`| +60 | `espah_out_stat`    |
| +16 | `espah_iv_rnd`      | +64 | `espah_in_src_ptr`  |
| +24 | `espah_endian_ctrl` | +68 | `espah_in_dst_ptr`  |
| +32 | `espah_out_src_ptr` | +72 | `espah_in_offset`   |
| +36 | `espah_out_dst_ptr` | +76 | `espah_in_id`       |
| +40 | `espah_out_offset`  | +80 | `espah_in_sai`      |
| +44 | `espah_out_id`      | +88 | `espah_in_pop`      |
|     |                     | +92 | `espah_in_stat`     |
|     |                     | +128| `espah_sa_cache_flush` (+132 `_ready`) |

So the outbound path writes `out_src_ptr/out_dst_ptr/out_offset/out_sai` and kicks `out_pop`, reading `out_stat`; inbound uses the `in_*` group; both share `sa_cache_flush/ready`. The engine is the **Elliptic CLP-30 ESPAH** inline IPsec core, driven by the UTIL PE firmware - **not** the Synopsys SPAcc of `drivers/crypto/ls1024a-spacc.c`. (A correction: two earlier notes aligned these UTIL words to that SPAcc driver's `SRC_PTR 0x20`/`crypto_regs+0x40000`; that was a cross-engine mis-attribution - the SPAcc is the *separate* engine the Linux crypto driver uses for AF_ALG, `mcg1-spacc-driver-state`, while the firmware's inline IPsec engine is this CLP-30. The AXI map independently supports that split: it lists `0x9a000000` "IPSEC" and `0x9b000000` "SPACC PDU" as two separate, non-overlapping named regions. The CLP-30 register *field layout* comes straight from the firmware's DWARF; its *base* `0x9a000000` comes from the firmware code literals and the AXI map, as above.)

`M_ipsec_inbound_entry` — statement-level reading **[S]** (2026-11-10, whole body; corrects the
outline above in one point: the destination descriptor table is at `dmem_ddt + 24`, not `+8`).
`hw = &g_ipsec_hw_ctx`: `+0` engine register base, `+16` free requests, `+20` first / `+24` last
/ `+28` next 48-byte descriptor slot in DDR. `sa = &g_dmem_in_sa`: `+4` DDR address of the SA,
half `+16` handle, `+25` context index, `+27` flags, `+28` state, `+32/+36` counters, `+40`
engine context word, `+88…+111` statistics, `+112` use count.
```
eng = hw->base;
for (n = hw->free; n && (m = gCH_table.ch0.head); n = hw->free) {
    gCH_table.ch0.head = m->next;
    i = (s8)m->sec.sec_sa_op;  h = m->sec.sec_sa_h[i];  hdr = m->sec.l2_len[i];
    if (h == sa->handle && sa->use <= 0x7f) sa->use++, p = sa;
    else {
        if (sa->handle) {                                     /* write the cached SA back */
            d = sa->ddr + 80;  d->word32 = sa->word32;  d->word36 = sa->word36;
            if (gFpStatFeatureBitMask & 0x20) efet_memcpy(sa->ddr + 168, &sa->stats, 24);
            if (sa->state == 3 || sa->state == 4) { d->byte28 = sa->state;  d->byte27 = sa->flags; }
            sa->handle = 0;
        }
        sa->use = 0;  timer_reset(&sa_timer);
        p = M_ipsec_sa_cache_lookup_by_h(h, sa);
        if (!p) { util_send_to_host(m); continue; }
    }
    if (!(p->flags & 0x10)) { drop m; continue; }             /* common drop path, pe_status[16]++ */
    start = m->ddr + m->off + hdr;  len = m->len - hdr;
    m->sec.sec_sa_h[(s8)m->sec.sec_sa_op] = p->handle;
    t = dmem_ddt;                                             /* 48 bytes: source list at +0, destination list at +24 */
    if ((start ^ (start + len)) >> 16) {                      /* the data crosses a 64 KiB boundary */
        first = (start | 0xffff) - start + 1;
        t[0] = t[24] = bswap(start);  t[4] = t[28] = bswap(first);
        len -= bswap(first);  start += bswap(first);          /* as coded: the swapped value is reused */
        t += 8;
    }
    t[0] = t[24] = bswap(start);  t[4] = t[28] = bswap(len);  t[8] = t[32] = 0;  t[12] = t[36] = 0;
    slot = hw->next;  efet_memcpy(slot, dmem_ddt, 48);
    eng.espah_in_offset = (p->header_len & 7) << 8;   eng.espah_in_src_ptr = bswap(slot);   eng.espah_in_dst_ptr = bswap(slot + 24);
    eng.espah_in_sai = bswap(p->elp_sa);                               /* last write; every one is followed by a nop */
    hw->next = (slot == hw->last) ? hw->first : slot + 48;  hw->free--;
    m->next = 0;  append m to the pending list (gCH_table + 24 head, + 28 tail);
}
```
Both lists describe the same memory (the operation is done in place); a list is a sequence of
little-endian `{address, length}` pairs closed by a zero pair. In the two-segment case the code
subtracts and adds the *byte-swapped* first length (`sub r8, r9` / `add r10, r9` after `r9` has
been overwritten by its swapped form) — transcribed as coded; it only matters for a packet
that straddles a 64 KiB boundary of the buffer address space. The three `(x | 0xffff) − x + 1`
sites of this module are also what settled `e1 XX | c8-cf` as `or`.
Line table (2026-11-10): the swap and the store are one source line (`util_ipsec.c:465`, with the inlined byte-swap from `common_hal.h`), the address and length updates are the next two lines (466, 467) and use the register that now holds the swapped value; no unswapped copy is kept. That is what a source reading the just-written little-endian descriptor field back (`addr += ddt->len; len -= ddt->len;`) compiles to on this big-endian core — so it reads as a defect of the original code, present in all three sites.

`M_ipsec_outbound_entry` — statement-level reading **[S]** (2026-11-10, 1092 bytes). Same
skeleton as the inbound entry with these differences: channel 1 (`gCH_table + 8`), SA copy
`g_dmem_out_sa`, its own request ring (`hw + 32` free count, `+36` first, `+40` last, `+44`
next slot), its own engine register group, pending list at `gCH_table + 32/+36`, and a
destination list that is **128 bytes longer** than the source (room for the ESP header, padding
and trailer the engine adds).
```
for (n = hw->out_free; n && (m = gCH_table.ch1.head); n = hw->out_free) {
    gCH_table.ch1.head = m->next;
    h = m->sec.sec_sa_h[(s8)m->sec.sec_sa_op];
    p = (same SA cache step as inbound, on g_dmem_out_sa);
    if (!p || !(p->flags & 0x10)) { drop m; continue; }       /* no host fallback on this side */
    hdr = m->sec.l2_len[(s8)m->sec.sec_sa_op];
    start = m->ddr + m->off + hdr;  len = m->len - hdr;  end = start + len;
    t = dmem_ddt;
    if ((start ^ end) >> 16) {                                 /* source crosses a 64 KiB boundary */
        first = (start | 0xffff) - start + 1;
        t[0] = t[24] = bswap(start);  t[4] = t[28] = bswap(first);
        len -= bswap(first);  start += bswap(first);  end = start + len;     /* as coded, see above */
        t += 8;
    }
    t[0] = t[24] = bswap(start);  t[4] = bswap(len);  t[8] = t[12] = 0;
    if (!(((end + 127) ^ (end - 1)) >> 16)) {                  /* the 128 extra bytes stay in the same 64 KiB */
        t[28] = bswap(len + 128);  t[32] = t[36] = 0;
    } else {
        k = (end | 0xffff) - end + 1;                          /* bytes left up to the boundary */
        t[28] = bswap(len + k);                                /* (k == 0: plain len) */
        t[32] = bswap(end + k);  t[36] = bswap(128 - k);  t[40] = t[44] = 0;
    }
    slot = hw->out_next;  efet_memcpy(slot, dmem_ddt, 48);
    eng.espah_out_offset = 0;  eng.espah_out_src_ptr = bswap(slot);  eng.espah_out_dst_ptr = bswap(slot + 24);  eng.espah_out_sai = bswap(p->elp_sa);
    hw->out_next = (slot == hw->out_last) ? hw->out_first : slot + 48;  hw->out_free--;
    m->next = 0;  append m to the pending list (gCH_table + 32 head, + 36 tail);
}
```
Engine register use seen so far (offsets from `g_ipsec_hw_ctx[0]`): inbound group `+64` source
list, `+68` destination list, `+72` control (`(sa.header_len & 7) << 8`), `+80` SA context word;
outbound group `+32` source list, `+36` destination list, `+40` control (0), `+48` SA context
word. In both groups the context word is written last.

`M_ipsec_inbound_callback` — whole-body reading (2026-11-10, 1384 bytes; control flow and all
stores **[S]**, the meaning of three SA bytes named tentatively). SA bytes used: `+24` inner
family in transport mode / outer family in tunnel mode (0 = IPv4), `+25` length of the header
the engine leaves in front of the clear text, `+26` = 1 for tunnel mode.
```
eng = hw->base;
if (!(*(0xc1020000) & 1)) return;                          /* no result waiting */
for (budget = 8; budget; budget--) {
    eng.espah_in_pop = 0x01000000;  nop;                             /* take one result */
    st = eng.espah_in_stat;
    m = pending.head;  if (m) pending.head = m->next;       /* gCH_table + 24 */
    hw->free++;
    hdr = m->sec.l2_len[0];  h = m->sec.sec_sa_h[(s8)m->sec.sec_sa_op];
    p = (SA cache step on g_dmem_in_sa, as in the entry handler);
    if (!p) { drop m; goto next; }
    st = bswap(st);  m->sec.sec_sa_op++;                           /* this SA is done; next handle index */
    code = (st >> 24) & 0xf;
    if (code != 0 && code != 2) { drop m; goto life; }      /* engine reported an error */
    outlen = st & 0xffff;  total = outlen + hdr;  pad = m->off & 7;
    src = (m->ddr + m->off) & ~7;
    if (p->mode != 1) {                                   /* transport mode */
        efet_memcpy(util_buffers + 16, src, min(total, 96));
        inner = p->family;  kind = 32;  strip = 0;
    } else {                                                /* tunnel mode: remove the outer header */
        a = p->header_len & 7;  strip = (p->header_len + a) & 0xff;  total += a;
        if (p->family == 0) {                               /* outer IPv4 */
            n = min(total, 96);  efet_memcpy(util_buffers + 16, src, n);
            l3 = util_buffers + 16 + a + pad + hdr;
            inner = (l3[9] == 4) ? 0 : 1;  kind = 64;       /* IP-in-IP -> IPv4, anything else -> IPv6 */
        } else {                                            /* outer IPv6: walk the extension headers */
            n = min(total, 112);  efet_memcpy(util_buffers + 16, src, n);
            for (nh = l3[6], x = l3 + 40; ; nh = x[0], x += (x[1] + 1) * 8) {
                if (nh == 0 || nh == 43 || (nh == 60 && no routing header seen yet)) continue-if-in-range;
                break;
            }
            inner = (nh == 4) ? 0 : 1;  kind = 96;  n = min(total, 96);
        }
        memcpy(util_buffers + 16 + pad + hdr, util_buffers + 16 + pad + hdr + strip, n - hdr - strip);
    }
    if (gFpStatFeatureBitMask & 0x20) { p->stats.total_pkts_processed++;  p->stats.total_bytes_processed += (s32)(outlen - p->header_len); }
    m->len = total;
    m->rx_dmem_end = (total > 0x60) ? util_buffers + 112 : util_buffers + 16 + total;
    q = (m->rx_dmem_end + 3) & ~3;                               /* result header for the class PE */
    q[0] = 0;  q[1] = pad;  q.half2 = 0;  q.half4 = kind;  q[6] = strip;  q[7] = inner;
    q.ipsec.sa_handle[0] = m->sec.sec_sa_h[0];  q.ipsec.sa_handle[1] = m->sec.sec_sa_h[1];  q.ipsec.sa_op = m->sec.sec_sa_op;  q.ipsec.l2hdr_len = hdr;  q.ipsec.adj_dmem = strip;
    /* make the L2 header in the window match the inner packet */
    et = &util_buffers[28];  pp = &util_buffers[36];        /* EtherType of the frame at util_buffers + 16 */
    if (*et == 0x8100) { et += 4;  pp += 4; }               /* one VLAN tag */
    if (*et == 0x8864) {                                    /* PPPoE session */
        if (inner == 0) *pp = 0x0021; else if (inner == 1) *pp = 0x0057;
        pp[-1] = total - hdr + 2;                           /* PPPoE payload length (halfword before the PPP protocol) */
    } else if (inner == 0) *et = 0x0800; else if (inner == 1) *et = 0x86dd;
    util_send_to_classpe(m);                                /* type 0 */
    p->lft_cur.packets++;                                            /* packets through this SA */
  life:
    if (p->state == 4 || p->state == 1) M_ipsec_ttl_check_data(p, code);
  next:
    if (!(*(0xc1020000) & 1)) break;
}
```
Re-checked line by line (2026-11-10, night): the transport-mode and outer-IPv4 branches, the
result header, the L2 repair and the tail agree with the block above. Two details of the
outer-IPv6 branch are corrected: (1) the window copy and the following `memcpy` both use
`n = min(total, 112)` — the `memcpy` length is `n − hdr − strip`, not a value limited to 96;
(2) the byte written to `q[14]` is `min(total, 96) − (n − strip)`, which equals `strip` in the
IPv4 and transport cases (where `n = min(total, 96)`) but is smaller by `n − 96` for an IPv6
outer header when more than 96 bytes were fetched. The extension walk follows the header chain
correctly (`nh` is read from the header being left), stops on anything other than 0, 43 and
60-before-43, and yields `inner = (nh == 4) ? 0 : 1`; its running length, used only for the
bound against `total`, is the one that lags by a header.
Notes: the result word `eng.espah_in_stat` is little-endian (`code` in bits 24-27, output length in bits
0-15); codes 0 and 2 are accepted. The packet/byte statistics use a real 64-bit add here (the
high word receives `asr 31` of the signed addend). The header written at `q` is what
`class:M_IPsec_inbound_process_from_util` consumes (type byte 0). The exact reading of the
IPv6 extension-header loop is the inline helper of `module_ipv6.h:229-250`, written out at statement level in `class_behaviour.md` ("The IPv6 extension-header walk"); here its result selects the inner family (`nh == 4` → IPv4).

`M_ipsec_outbound_callback` — head at statement level **[S]** (2026-11-10; the tail was already
described above):
```
eng = hw->base;
if (!(*(0xc1020000) & 2)) return;                           /* bit 1 = an outbound result is waiting */
for (budget = 8; budget; budget--) {
    eng.espah_out_pop = 0x01000000;  nop;  st = eng.espah_out_stat;
    m = out_pending.head;  if (m) out_pending.head = m->next;    /* gCH_table + 32 */
    hw->out_free++;
    h = m->sec.sec_sa_h[(s8)m->sec.sec_sa_op];
    p = (SA cache step on g_dmem_out_sa);   if (!p) { drop m; goto next; }
    st = bswap(st);  code = (st >> 24) & 0xf;
    idx = (s8)(m->sec.sec_sa_op - 1);  m->sec.sec_sa_op = idx;            /* `sext8`; the SA just applied is consumed */
    hdr = m->sec.l2_len[old index];
    if (!(code == 0 || code == 2 || (code == 7 && (p->flags & 0x20)))) { drop m; goto life; }
    m->data = util_buffers + 40 + (m->off & 7);
    if (idx >= 0) {                                         /* another SA of the bundle is still to be applied */
        m->next = 0;  append m to channel 1 (gCH_table + 8 head, + 12 tail);   /* back to M_ipsec_outbound_entry */
    } else {
        (tail described above: statistics, mtd.length, PPPoE length repair,
         util_send_to_outputport(m->sec.output_port, m->sec.queue, m, 0), use counter)
    }
  life:
    if (p->state == 4 || p->state == 1) M_ipsec_ttl_check_data(p, code);
  next:
    if (!(*(0xc1020000) & 2)) break;
}
```
So the status word at `0xc1020000` carries one "result ready" bit per direction (bit 0 inbound,
bit 1 outbound), each direction has its own pop/result register pair (`+88/+92` inbound,
`+56/+60` outbound), and both callbacks handle at most 8 results per call. SA bundles are
processed one SA per engine pass: inbound counts `mtd.sec.sec_sa_op` up and lets the class PE re-submit,
outbound counts it down and re-queues the packet itself until the index goes negative.

`M_ipsec_inbound_callback` — earlier outline, superseded by the **[S]** reading above (1384 bytes; order of operations from the positioned
skeleton, bodies not read): poll the engine through `g_ipsec_hw_ctx` / EFET status
`0xc104000c`; take the oldest block from the pending list `gCH_table[3]`; make sure
`g_dmem_in_sa` holds its SA (same write-back / `timer_reset` / `M_ipsec_sa_cache_lookup_by_h`
sequence as the entry handler); fetch the decrypted packet head from DDR into
`util_buffers + 16` (`efet_memcpy`), remove the ESP/AH framing and move the inner header into
place (`memcpy`), update SA statistics when enabled, run `M_ipsec_ttl_check_data` (soft/hard
lifetime), build the class-PE header in `util_buffers` and return the packet with
`util_send_to_classpe(mtd)`; failed packets take the common drop path (buffer back to
`0xc0250034`, metadata block to its pool, `pe_status[16]++`). The outbound pair
(`M_ipsec_outbound_entry` / `_callback`) has the same shape with `g_dmem_out_sa` and ends in
`util_send_to_outputport`.
Outbound callback tail, statement level (second half of the 916 bytes): for a completed
packet — when the statistics bit `0x20` is on, `sa.packets (+88)++` and the 64-bit byte
counter at `+96/+100` gets the packet length (the no-carry idiom again); `mtd.length` is
updated to the encrypted size; if the packet is PPPoE-encapsulated the PPPoE length field is
repaired inline (same code as `M_ipsec_updateL2`); the packet leaves through
`util_send_to_outputport(mtd.sec.output_port, mtd.sec.queue, mtd, 0)` — the output port and queue the
class PE saved before the hand-off; then the SA's 64-bit sequence/use counter at `+32/+36` is
incremented. A packet longer than the SA limit (`sa.half18`) skips the send. An SA in state 4
(`byte28`) goes through `M_ipsec_ttl_check_data` first. Failures use the common drop path
(buffer to `0xc0250034`, block to its pool by address, `pe_status[16]++`), and the SA
statistics are flushed to DDR (`efet_memcpy(sa_ddr + 168, g_dmem_out_sa + 88, 24)`) when the
cache entry is replaced.

SA state keeping:
* `sa_timer_handler()` **[S]** (288 bytes; called from the software timer list): for the
  outbound cache and then the inbound cache — if the cache entry was used since the last tick
  (`[+112] != 0`) and holds a handle (`half16`): write its two counter words (`+32`, `+36`)
  into the DDR SA record (`sa_ddr + 80 + 32/36`), flush the 24 bytes of statistics when
  statistics bit `0x20` is on, copy the state bytes (`+27`, `+28`) back when the state is 3
  or 4, then invalidate the cache entry (`half16 = 0`, `[+112] = 0`) and `timer_reset(&sa_timer)`.
* `M_ipsec_ttl_check_data(sa, kind)` (216 bytes; outline first, **[S]** listing below): byte-lifetime check with two-word
  (64-bit) compares done as "high word `bhi` / `bne`, then low word". When the hard limit
  (`+80/+84`, non-zero) is reached by the counter (`+32/+36`): bit 0 of `half120` in the SA's
  owner record (`[+40]`) is cleared, the host is notified through the register pair
  `0x9a000084` (ready) / `0x9a000080` (the owner pointer is written there), flag `0x10` of
  `byte27` is cleared (the "usable" bit the class PE tests) and the state becomes 3. When only
  the soft limit (`+56/+60`, or the packet-count pair `+72/+76`) is passed the state becomes 4.
  State 1 is "valid".
  Statement level **[S]** (2026-11-10), `code` = the engine result code passed by the callbacks:
  ```
  if (code != 3 && (sa.lft_conf.hard_packet_limit == 0 || sa.lft_conf.hard_packet_limit > sa.lft_cur.packets)) {          /* hard limit not reached */
      if (code == 2) { sa.state = 4; return; }
      if (sa.state != 1) return;
      own = sa.elp_sa;
      if (sa.lft_conf.soft_byte_limit && ((u64)own->word112 << 32 | own->word124) > sa.lft_conf.soft_byte_limit) { sa.state = 4; return; }
      if (sa.lft_conf.soft_packet_limit && sa.lft_conf.soft_packet_limit <= sa.lft_cur.packets) sa.state = 4;
      return;
  }
  own = sa.elp_sa;  own->half120 &= ~1;                                    /* expire the SA */
  while (!*(0x9a000084)) ;  *(0x9a000080) = own;  while (!*(0x9a000084)) ;
  sa.flags &= ~0x10;  sa.state = 3;
  ```
  So result code 3 from the engine expires the SA at once, code 2 marks it "soft-expired"
  (state 4), and the two soft limits compare a 64-bit count kept in the owner record
  (`+112` high, `+124` low — as coded) and the SA's own packet counter.
* `util_process_ipsec_stat_cmds(cmd)` **[S]** (538 bytes; host command `0x0e09`): first both
  DMEM SA copies are flushed if they were used since the last flush (`use != 0`: counters,
  statistics and state written back to DDR exactly as in the entry handlers, `handle = 0`,
  `use = 0`, `timer_reset(&sa_timer)`). Then every SA of the 16 hash chains of
  `sa_cache_by_h` (link at `sa + 88`) has its 24-byte statistics block (`sa + 168`) read into
  `g_sa_stats`, modified and written back. The block is three "current / latched" groups —
  packets `+0` / `+4`, 64-bit bytes `+8,+12` / `+16,+20`:
  `cmd 1` = clear current and latched, `cmd 2` = latched ← current, `cmd 3` = latched ← current
  and clear current, any other value = no change. Returns 0.

`M_ipv4_frag_entry` — earlier outline, superseded by the **[S]** reading below (1874 bytes; first third read, rest from the skeleton): drains
channel 6 (`gCH_table[6]`); each fragment's metadata is moved into a block from the fragment
pool (`g_frag_mtd_head`) and the original block is returned; the 20-byte IPv4 header is read
from DDR into `util_buffers + 16`; only TCP, UDP, ESP, AH and IPv6-in-IP (6, 17, 50, 51, 41)
are reassembled — anything else goes to the host (`M_EXPT_process_packet`). Key = source
address, destination address and IP identification; `hash` = a rotate/add mix of the three
folded with `x ^ (x >> 8)` and masked to 7 bits → `frag4_cache[128]`; chain entries are 48-byte
DDR records read into `util_buffers + 256` and compared on the two addresses and the id;
fragment offset = `(frag_off & 0x1fff) << 3`, payload length = `tot_len − 20`. Remainder (from
the skeleton): new contexts come from the `frag4Part` partition, fragments are linked in
offset order, a complete datagram is assembled with `memcpy_ddr_to_ddr`, its header rewritten
(total length, cleared fragment field, `ip_fast_checksum`) and passed on through
`M_IPV4_process_packet` **[S]** (36 bytes: at the 4-aligned header pointer `(mtd[+16] + 3) & ~3`
writes type byte **7**, a zero byte, a zero halfword and the halfword `mtd[+28]`, then calls
`util_send_to_classpe` — type 7 is exactly the value `class:M_RX_process_packet` routes
straight to its own `M_IPV4_process_packet`);
overlaps and exhaustion go to `M_EXPT_process_packet` or the drop path. `M_ipv4_frag_timer`
ages the cache (`gUtilGlobals` tick) and releases expired contexts the same way.

`M_ipv4_frag_entry` — statement-level reading **[S]** (2026-11-10, whole body, from the
regenerated listing; supersedes the outline above where they differ).

Reassembly context `c` (48 bytes, lives in the `frag4Part` partition, worked on through the
copy at `util_buffers + 256`): `+0 next`, `+4 id`, `+8 saddr`, `+12 daddr`, `+16 count`
(fragments queued), `+20` = `gUtilGlobals.FG_IPv4fragTimeout` at creation (life time), `+24 frags` (list of
fragment blocks), `+28 bytes` (payload bytes collected), `+32 flags` (byte: 1 = last fragment
seen, 2 = first fragment seen, 4 = given up), `+33 proto`, `+34 total` (half: highest payload end
seen; the datagram's payload length once the last fragment is in), `+36 hash`, `+40 stamp`
(allocation sequence number), `+44 self`. `gUtilGlobals.FG_ipv4_fill_cntr` counts contexts ever allocated,
`gUtilGlobals.FG_ipv4_free_cntr` contexts ever freed, `gUtilGlobals.FG_IPv4fragExpiryDrop` selects "drop" over "send to the
host" on eviction. A fragment block is an ordinary metadata block with `half24 = foff`,
`half32 = end`.
```
loop:
m = gCH_table.ch6.head;                    if (!m) return;
gCH_table.ch6.head = m->next;
f = g_frag_mtd_head;
if (!f) { m->off += (u16)m->frag.l3_offset; m->len -= (u16)m->frag.l3_offset; M_EXPT_process_packet(m); return; }
g_frag_mtd_head = f->next;  f->next = 0;
m->data = util_buffers + 16;
efet_memcpy(m->data + (m->off & 7), m->ddr + m->off, 20);          /* see the open point below */
l3 = m->frag.l3_offset;                             /* header offset from the frame start, set by class:M_FRAG4 */
f->data = m->data + (m->off & 7);  f->off = m->off + (l3 & 0xffff);  f->len = m->len - (l3 & 0xffff);
f->frag.l3_offset = l3;  f->ddr = m->ddr;  f->input_port = m->input_port;  f->rx_dmem_end = m->rx_dmem_end;  f->flags = 0;
release m (below g_util_frag_mtd_table -> gmtd_head, else g_frag_mtd_head);
ip = f->data + l3;
if (ip->proto not in {6, 17, 50, 51, 41}) { to_host: M_EXPT_process_packet(f); goto loop; }
daddr = ip[16..19]; saddr = ip[12..15]; id = ip[4..5];
h = rotl(daddr, 7) + saddr + id;  h += h >> 16;  h = (h ^ (h >> 8)) & 0x7f;
foff = (ip->frag_off & 0x1fff) << 3;   end = (foff + ip->tot_len - 20) & 0xffff;
for (e = frag4_cache[h]; e; e = c.next) {            /* c = copy of *e (efet_memcpy, 48 bytes) */
    if (c.daddr == daddr && c.saddr == saddr && c.id == id) goto have_ctx;
}
alloc:
n = frag4Part.free;
if (!n) { reclaim(); goto alloc; }
frag4Part.free = n->next;
c = { next = frag4_cache[h], id, saddr, daddr, count = 0, +20 = gUtilGlobals.FG_IPv4fragTimeout, frags = 0,
      bytes = 0, flags = 0, total = 0, hash = h, stamp = gUtilGlobals.FG_ipv4_fill_cntr, self = n };
gUtilGlobals.FG_ipv4_fill_cntr++;  frag4_cache[h] = n;
have_ctx:
if (foff == 0) { c.last_in |= 2;  c.proto = ip->proto; }
if (ip->frag_off & 0x2000) {                          /* more fragments follow */
    if (end & 7) goto fail;
    if (end > c.end) { if (c.last_in & 1) goto fail;  c.end = end; }
} else {                                              /* last fragment */
    if (!(c.last_in & 4) && f->off + end + 20 > 0x780) goto fail;      /* would not fit one buffer */
    if (end < c.end) goto fail;
    if ((c.last_in & 1) && end != c.end) goto fail;
    c.last_in |= 1;  c.end = end;
}
if (c.last_in & 4) {                                    /* context already given up */
    c.cumul_len += end - foff;                            /* working copy only - not written back */
    if ((c.last_in & 3) == 3 && c.cumul_len >= c.end) { unlink c from frag4_cache[c.hash]; free_ctx(); }
    goto to_host;
}
f->half32 = end;  f->half24 = foff;
/* insert into c.mtd_frags ordered by foff */
prev = 0;  p = c.mtd_frags;
while (p && p->half24 < foff) { prev = p;  p = p->next; }
if (p && p->half6 < end) goto fail;                   /* as coded: field +6 of the successor */
if (prev && prev->half32 > foff) goto fail;           /* overlaps the predecessor */
f->next = p;  if (prev) prev->next = f; else c.mtd_frags = f;
c.cumul_len += end - foff;  c.refcnt++;
if ((c.last_in & 3) == 3 && c.cumul_len == c.end) goto complete;
if (c.refcnt <= 1) { save: efet_memcpy(c.ddr_addr, &c, 48); goto loop; }
/* a second fragment that does not complete the datagram: give up */
for (p = c.mtd_frags; p; p = nx) { nx = p->next; M_EXPT_process_packet(p); }
c.last_in |= 4;  c.mtd_frags = 0;  goto save;

fail:
for (p = c.mtd_frags; p; p = nx) { nx = p->next; M_EXPT_process_packet(p); }
c.last_in |= 4;  c.mtd_frags = 0;  efet_memcpy(c.ddr_addr, &c, 48);  goto to_host;

complete:
first = c.mtd_frags;                                      /* foff 0 */
dst = first->ddr + first->off + 20 + first->half32;   /* end of the first fragment's payload */
for (p = first->next; p; p = p->next) {
    n = (p->half32 - p->half24) & 0xffff;
    keep = *(u16 *)(dst - 2);
    memcpy_ddr_to_ddr(dst, p->ddr + p->off + 20, n, util_buffers + 128, 128);
    *(u16 *)(dst - 2) = keep;                         /* the copy may disturb the two bytes below dst */
    first->len += n;  dst += n;
}
first->off -= first->half30;  first->len += first->half30;           /* back to the frame start */
efet_memcpy(first->data, first->ddr + first->off, min(first->len, 96));
ip = first->data + first->word28;
ip->tot_len = c.cumul_len + 20;  ip->frag_off = 0;  ip->check = 0;
ip->check = ip_fast_checksum(ip, ip[0] & 0xf);
first->byte34 = 0;
for (p = first->next; p; p = nx) {                    /* give the other buffers back */
    nx = p->next;  wait until *(0xc104000c) & 1;  util_efet_status &= ~1;
    if (p->ddr) { *(0xc0250034) = p->ddr & ~0x7ff;  p->ddr = 0; }
    release block p (by address, as above);  pe_status[16]++;
}
unlink c from frag4_cache[c.hash];  free_ctx();
M_IPV4_process_packet(first);                         /* type 7 to the class PE */
goto loop;

free_ctx():  gUtilGlobals.FG_ipv4_free_cntr++;  c.ddr_addr->next = frag4Part.free;  frag4Part.free = c.ddr_addr;

reclaim():   /* partition empty */
T = gUtilGlobals.FG_ipv4_free_cntr + 4;
for each bucket b of frag4_cache (128), for each context e in it (c = copy of *e):
    A = gUtilGlobals.FG_ipv4_fill_cntr;
    old = (T < A) ? !(T < c.seq_num && c.seq_num < A)     /* stamp outside the "young" window (T, A) */
                  : !(c.seq_num > T || c.seq_num < A);    /* same test with the counter wrapped */
    if (!old) continue;
    if (gUtilGlobals.FG_IPv4fragExpiryDrop == 0) for each p in c.mtd_frags: M_EXPT_process_packet(p);
    else for each p in c.mtd_frags: { wait EFET idle; return p->ddr to 0xc0250034; release block p; pe_status[16]++; }
    c.mtd_frags = 0;  unlink e from its chain;  free_ctx();
```
Consequences that follow directly from the code:
* **Only two-fragment datagrams are reassembled.** After the second queued fragment the
  datagram must be complete (`flags & 3 == 3` and `bytes == total`); otherwise every queued
  fragment is sent to the host and the context is marked "given up" (flag 4), so the remaining
  fragments of that datagram follow them to the host one by one.
* A reassembled datagram must fit one buffer (`offset + length ≤ 0x780`), the payloads are
  appended in the first fragment's DDR buffer, and only the IPv4 header in the 96-byte DMEM
  window is rewritten.
* A given-up context is released when its last fragment arrives and the byte count has reached
  the total; otherwise it stays until `reclaim()` or the timer removes it. The byte count of a
  given-up context is updated only in the working copy.
* `reclaim()` evicts the contexts whose allocation number is not newer than `freed + 4`; the
  surrounding `goto alloc` retries without a bound.

`M_ipv4_frag_timer` **[S]** (376 bytes):
```
for each bucket of frag4_cache (128), for each context e (c = copy of *e, nx = c.next):
    c.timer -= 1000;                                   /* field +20, set from gUtilGlobals.FG_IPv4fragTimeout */
    if (c.timer > 0) { efet_memcpy(c.ddr_addr, &c, 48); continue; }
    if (gUtilGlobals.FG_IPv4fragExpiryDrop) for each p in c.mtd_frags: { wait EFET idle; util_efet_status &= ~1;
                                 if (p->ddr) { *(0xc0250034) = p->ddr & ~0x7ff; p->ddr = 0; }
                                 release block p; pe_status[16]++; }
    else                     for each p in c.mtd_frags: M_EXPT_process_packet(p);
    c.mtd_frags = 0;  unlink c.ddr_addr from frag4_cache[c.hash];  free_ctx();
```
So the context's `+20` word is a remaining life time counted down in steps of 1000 per timer
run (signed compare), and expiry treats the queued fragments exactly like `reclaim()` does.

`efet_memcpy(dst, src, n)` (UTIL copy, 82 bytes) **[S]**: the copy is done by the EFET block at
`0xc1060000`: `n &= 0x3ff`; if `src <= 0x1fff` (DMEM → DDR) `[+4] = n | 0x10000`, `[+8] = src`,
`[+0] = dst`; else (DDR → DMEM) `[+4] = n`, `[+8] = dst`, `[+0] = src`; then poll `[+12] & 1`.

Open points in this function:
* The head copies only 20 bytes from the *frame start* but reads the IPv4 header at
  `data + l3`. Either `efet_memcpy` fetches more than the count it is given, or the first read
  relies on bytes left in `util_buffers` — not resolved; the final step (96 bytes, same
  addressing) has no such problem.
  Narrowed 2026-11-10 with DWARF names: the word at `+28` is `frag_info.l3_offset`, the copy is source line `Module_ipv4frag.c:251` and `ip = data + l3_offset` is line 344, so the reading of the code stands. The metadata member at `+16` is called `rx_dmem_end` and the image has a compilation unit `util_lmem_storage.c`: which could suggest that the receive hardware pre-fills a window; but DWARF names the first 128 bytes of `util_buffers` `transmit_buffer`, which speaks against that. So the question stays open: as coded, the header fields are read `l3_offset` bytes beyond the start of a 20-byte copy.
* The successor check compares the successor's field `+6` (the buffer offset) with `end`, where
  an overlap test would use `+24` (`foff`). It is transcribed as coded (`9d 38`, no prefix).
  Line table and DWARF names (2026-11-10): the test is its own source line (`Module_ipv4frag.c:447`, after the walk at lines 439-444 and before the predecessor test at 452). `tMetadata` has a member `offset` at `+6` (the packet data offset), and the fragment data lives in `priv` as `struct frag_info { offset (+24), L4_offset, l3_offset (+28), end (+32), baseoff (+34) }`. Lines 441 and 452 use `frag_info.offset` / `.end`; line 447 reads the other `offset`. This looks like a same-name slip in the original source rather than a reading error — still "as coded", not verified on hardware.

(Metadata fields renamed 2026-11-11 to the DWARF members of the UTIL `tMetadata`: `rx_dmem_end`, `flags`, `input_port`, and the views of its `priv` union — `sec.` = `sec_path`, `socket.` = `socket_info`, `frag.` = `frag_info`.)

(Socket fields renamed 2026-11-11 to the DWARF members of `_tSockEntry`; `stats.` stands for the `_tRTCPStats` view of `SocketStats[32]` at +64.)

RTP relay — earlier outline, superseded where marked (`M_rtp_receive`, 2192 bytes — head read, rest from the skeleton):
* `RTP_find_flow(id)` **[S]**: `h = (id >> 8) ^ (id & 0xff)` → `rtpflow_cache[256]`; each
  80-byte DDR entry is read into `util_buffers + 128`; entries flagged `& 4` point (`+4`) to a
  400-byte flow record read in its place; match on the 16-bit id at `+12`; `next` at `+8`.
* `M_rtp_receive(mtd)`: ingress socket id `mtd.socket.id`; `flow = RTP_find_flow(id)` and
  `sock = SOCKET_find_entry_by_id(mtd, id)` must both exist, the flow must be enabled
  (`flow.Special_tx_active`) — otherwise `RTP_send_packet_to_expt` (= `SOCKET4_send_rtp_packet(mtd, 0, 0, 0)`,
  to the host). A packet whose first byte is not RTP version 2 (`(b & 0xc0) != 0x80`) takes the
  special-packet branch. Otherwise `sock.stats[+136]++`; on the first packet 128 bytes of
  socket state are mirrored into the peer record in DDR (`efet_memcpy(peer + 64, sock + 64,
  128)`); the egress socket is `SOCKET_find_entry_by_id(mtd, flow.egress_socketID)`. Optional header
  rewrites, each guarded by a flow byte and each folding `~old + new` into a running checksum
  delta: SSRC (`flow.SSRC_takeover`: RTP bytes 8-11 ← `flow[+24]`), sequence number (`flow.Seq_takeover`:
  bytes 2-3, counter at `flow.Seq`), timestamp (`flow.TS_takeover`: bytes 4-7). From the
  skeleton: `RTP_check_seq` (loss/reorder statistics), DTMF detection by payload type
  (`gDTMF_PT`), inter-arrival timing with `get_time`/`timediff`, then
  `SOCKET4_send_rtp_packet` / `SOCKET6_send_rtp_packet` out of the egress socket, or
  `RTP_tx_special_packet` for the injected ones.

  **Whole-body reading of `M_rtp_receive` (2026-11-10, supersedes the bullet above where they
  differ — in particular the version test selects the *statistics* branch, not a special-packet
  branch).** `in`/`out` are the working copies of the ingress and egress sockets, `flow` the
  working copy of the flow record, `rtp = m->data + m->off`. Main line **[S]**:
  ```
  id = m->socket.id;
  flow = RTP_find_flow(id);                      if (!flow) goto drop;
  in = SOCKET_find_entry_by_id(m, id);           if (!in)   goto drop;
  if (flow->Special_tx_active ? !m->input_port : (flow->Special_tx_type == 3 && !m->input_port))
      if (probe(m)) { RTP_send_packet_to_expt(m); return; }
  ts_add = 0;  seq_add = 0;                       /* reached in every other case */
  if (rtp) {
      if ((rtp[0] & 0xc0) == 0x80) statistics();  /* below; may set ts_add / seq_add */
      else in->stats.num_malformed_pkts++;                         /* not RTP version 2: _tRTCPStats.num_malformed_pkts */
  }
  d = in->dma_addr;  d->byte196 = in->initial_takeover_done;  efet_memcpy(d + 64, in + 64, 128);   /* save ingress state */
  out = SOCKET_find_entry_by_id(m, flow->egress_socketID);  if (!out) goto drop;
  if (out->initial_takeover_done != 1) { flow->takeover_resync = 0;  out->initial_takeover_done = 1;  ts_add = seq_add = 0; }
  else if (flow->takeover_resync) {                        /* first packet after a switch-over */
      flow->takeover_resync = 0;
      if (flow->word20 & 0xffff0000) {            /* seq or timestamp rewriting is on */
          if (!flow->TimeStampIncr) goto drop;
          ts_add = flow->TimeStampIncr;  seq_add = 1;
          if (flow->TSIncrMode) { get_time(&now);  ts_add = 0; }
      }
  }
  if (!flow->state) goto drop;                   /* flow not active */
  delta = 0;                                      /* checksum correction: old + ~new per rewritten field */
  if (flow->SSRC_takeover && rtp.ssrc != flow->SSRC) { delta += fold(rtp.ssrc) + ~fold(flow->SSRC);  rtp.ssrc = flow->SSRC; }
  if (flow->Seq_takeover) { flow->Seq += seq_add;
                      if (rtp.seq != flow->Seq) { delta += rtp.seq + ~flow->Seq;  rtp.seq = flow->Seq; } }
  if (flow->TS_takeover) { flow->TimestampBase += ts_add;
                      if (rtp.ts != flow->TimestampBase) { delta += fold(rtp.ts) + ~fold(flow->TimestampBase);  rtp.ts = flow->TimestampBase; }
                      out->stats.last_TimeStamp = in->stats.last_TimeStamp = flow->TimestampBase; }
  len = m->len;
  r = (out->SocketFamily == 1) ? SOCKET6_send_rtp_packet(m, out, 1, delta) : SOCKET4_send_rtp_packet(m, out, 1, delta);
  if (r == 0) { get_time(&out->stats.last_tx_time);  out->stats.num_tx_pkts++;  out->stats.num_tx_bytes += len - 12; }   /* packets, payload bytes */
  if (!out->SocketType && flow->Special_tx_active && !m->input_port) {          /* inject the two special packets */
      efet_memcpy(util_buffers + 544, flow->dma_addr + 80, 320);      /* tail of the 400-byte flow record */
      memcpy(hdr /* 12 bytes on the stack */, rtp, 12);
      RTP_tx_special_packet(out, hdr, util_buffers + 544);
      RTP_tx_special_packet(out, hdr, util_buffers + 704);
      if (flow->Special_tx_type == 3 || flow->Special_tx_type == 1) flow->Special_tx_active = 0;
  }
  efet_memcpy(flow->dma_addr, flow, 80);                              /* save the flow */
  d = out->dma_addr;  d->byte196 = out->initial_takeover_done;  efet_memcpy(d + 64, out + 64, 128);
  return;
  drop: wait until *(0xc104000c) & 1;  util_efet_status &= ~1;
        if (m->ddr) { *(0xc0250034) = m->ddr & ~0x7ff;  m->ddr = 0; }
        release m (by address);  pe_status[16]++;
  ```
  Head re-checked line by line 2026-11-10 (evening), one slip fixed in the block above: the
  version test and `statistics()` were shown as an `else if` of the probe conditions; in the
  code they run for every packet that the probe does not hand to the host. The rest of the head
  (ingress-socket save, egress lookup, `initial_takeover_done` (`byte196`) reset,
  `takeover_resync` branch, `!flow->state` drop) agrees.

  `probe(m)` = `!(m->flags & 0x10) && rtp.ssrc == flow->last_SSRC && rtp.seq == flow->last_Seq &&
  rtp.ts == flow->last_TS && rtp[12..14] == "VPN"` — a packet that repeats the last seen
  SSRC/sequence/timestamp and whose payload starts with the three bytes `56 50 4e` is handed to
  the host instead of being relayed.

  `statistics()` — first outline, superseded by the statement-level listing after this list (about 900 bytes; control flow and every field access read, the
  arithmetic summarised). Flow fields: `+38` first sequence number, `+40` time of the last
  packet (8 bytes), `+48` last timestamp, `+52` last SSRC, `+60` sequence cycles, `+64` last
  sequence number. Ingress-socket statistics block (the 128 bytes at `+64` that are mirrored to
  DDR): `+64/+68` 64-bit sum of inter-arrival times, `+72` previous and `+76` latest
  inter-arrival time, `+84` packets, `+88` in-order packets, `+92` last timestamp, `+96`
  duplicates, `+100` packets (second counter), `+108/+112` minimum/maximum jitter, `+116`
  jitter, `+124/+128` minimum/maximum inter-arrival time, `+132` expected packets, `+136`
  non-RTP packets, `+140` cycles, `+144` out-of-order packets, `+156/+160` restart and loss
  counters, half `+168` latest and `+170` base sequence number, half `+172` state, `+174` copy of
  the last RTP header (12 bytes).
  * `is_voice = !(gDTMF_PT[0] <= pt && pt <= gDTMF_PT[1])` with `pt = rtp[1] & 0x7f`
    (the two bytes of `gDTMF_PT` bound the DTMF payload-type range).
  * `r = RTP_check_seq(flow, ssrc, seq, restart)`; `restart` is 1 when the socket's state half
    is 1 (the state is then cleared and the base sequence number re-seeded).
  * `r == 0` (first packet): all counters cleared, minima set to `0xffffffff`, base sequence
    number and time stamp taken, state 3 → 4.
  * otherwise `ts_add = rtp.ts − flow.last_ts` and `seq_add = (s16)(rtp.seq − flow.last_Seq)`
    (the `e0 43 | 3Y 1L` sign extension) are produced for the rewriting above; unless `r` is 2 or 5 the inter-arrival time is measured:
    `get_time(&now); timediff(&now, &flow->last_rx_time, &d)`, value `= d.ticks · 1000 + d.cycles / 250` (microseconds if a tick is 1 ms — see `get_time`)
    (the division is a 25-step shift-and-subtract loop), stored at `+76`, and `flow->last_rx_time = now`.
  * `r == 4` or `r == 1` (in sequence): for voice packets the jitter estimator
    `J += |ts_delta-derived expected − measured| − ((J + 8) >> 4)` (the RFC 3550 form, 1/16 gain)
    with minimum/maximum tracking; then minimum/maximum/sum of the inter-arrival time.
    Exactly **[S]**: `exp = (ts_delta >> 3) · 1000` (computed as `((e << 7) + e − (e << 2)) << 3`, i.e. 125 µs per
    timestamp unit — an 8 kHz media clock); `D = |exp − in.stats.last_reception_period|`; `J = in.stats.mean_jitter − ((in.stats.mean_jitter + 8) >> 4) + D`
    (the estimator is kept scaled by 16); `in.stats.mean_jitter = J`; `in.stats.min_jitter = min(…, J)`, `in.stats.max_jitter = max(…, J)`.
    Then for every in-sequence packet `in.stats.min_reception_period = min(…, t)`, `in.stats.max_reception_period = max(…, t)` and the 64-bit sum
    `in.u64_64 += t` with `t = in.stats.last_reception_period` (the measured inter-arrival time in microseconds).
  * `r == 6`: duplicate counter; `r == 5` (and the never-returned 2): late-packet counter `+144`; `r == 3` or `7`: the RTP header
    is saved at `+174` and, for 3, the base sequence number is re-seeded and the loss counter
    updated from `expected − received`.
  * for every `r` other than 2, 5, 6: `flow.last_Seq = seq`, in-order counter, and
    `expected = ((seq − base) mod 65536) + 1 + flow.cycles`.
  * always: `flow.last_ts = rtp.ts`, `flow.last_ssrc = rtp.ssrc`, packet counters.

  `statistics()` at statement level **[S]** (2026-11-10, late; supersedes the bullet list above;
  `S` = the ingress socket's `SocketStats`, DWARF `_tRTCPStats` at `sock + 64`, so a positional
  `in + N` above is `S + (N − 64)`; `flow` members by their DWARF names):
  ```
  pt = rtp[1] & 0x7f;
  is_voice = !(gDTMF_PT[0] <= pt && pt <= gDTMF_PT[1]);
  S.prev_reception_period = S.last_reception_period;
  if (S.state == 1) {                                       /* statistics were restarted by the host */
      flow.seq_base = S.seq_base = rtp.seq;  flow.cycles = S.cycles = 0;  S.state = 0;
      r = RTP_check_seq(flow, rtp.ssrc, rtp.seq, 1);
  } else r = RTP_check_seq(flow, rtp.ssrc, rtp.seq, 0);

  if (r == 0) {                                             /* first packet of the flow */
      seq_add = ts_add = 0;
      S.average_reception_period = 0;  S.min_jitter = S.min_reception_period = 0xffffffff;
      S.max_jitter = S.mean_jitter = S.max_reception_period = 0;
      S.num_rx_pkts = S.packets_duplicated = S.num_expected_pkts = S.num_malformed_pkts = S.num_late_pkts = 0;
      S.state = 3;  S.seq_base = rtp.seq;  get_time(&flow.last_rx_time);  S.state = 4;
      memcpy(S.first_received_RTP_header, rtp, 12);
      goto count;
  }
  ts_add  = rtp.ts - flow.last_TS;
  seq_add = (s16)(rtp.seq - flow.last_Seq);
  if (r == 6) { S.packets_duplicated++;  goto count; }
  if (r == 2 || r == 5) S.num_late_pkts++;
  else {                                                    /* measure the inter-arrival time */
      get_time(&now);  timediff(&now, &flow.last_rx_time, &d);
      S.last_reception_period = d.ticks * 1000 + d.cycles / 250;         /* microseconds */
      flow.last_rx_time = now;
  }
  if (r == 4 || r == 1) {                                   /* in sequence */
      if (is_voice) {
          exp = (ts_add >> 3) * 1000;                       /* 125 us per timestamp unit */
          D = (exp >= S.last_reception_period) ? exp - S.last_reception_period : S.last_reception_period - exp;
          S.mean_jitter += D - ((S.mean_jitter + 8) >> 4);
          if (S.mean_jitter < S.min_jitter) S.min_jitter = S.mean_jitter;
          if (S.mean_jitter > S.max_jitter) S.max_jitter = S.mean_jitter;
      }
      t = S.last_reception_period;
      if (t < S.min_reception_period) S.min_reception_period = t;
      if (t > S.max_reception_period) S.max_reception_period = t;
      S.average_reception_period += t;                      /* U64 running sum (low word add) */
  }
  if (r == 3 || r == 7) {
      memcpy(S.first_received_RTP_header, rtp, 12);
      flow.seq_base = S.seq_base = rtp.seq;
      if (r == 3) {                                         /* big jump: close the interval */
          if (S.num_rx_pkts_in_seq < S.num_expected_pkts)
              S.num_previous_rx_lost_pkts += S.num_expected_pkts - S.num_rx_pkts_in_seq;
          S.num_big_jumps++;
      } else S.num_big_jumps = 0;                           /* new SSRC */
      S.num_rx_pkts_in_seq = 0;  flow.cycles = S.cycles = 0;
  }
  count:
  if (r != 5 && r != 6 && r != 2) {
      flow.last_Seq = S.last_rx_Seq = rtp.seq;  S.num_rx_pkts_in_seq++;
      x = rtp.seq;
      if (S.seq_base) { x = rtp.seq - S.seq_base;  if (rtp.seq < S.seq_base) x += 0x10000; }
      S.num_expected_pkts = ((x + 1) & 0xffff) + flow.cycles;  S.cycles = flow.cycles;
  }
  flow.last_TS = rtp.ts;  flow.last_SSRC = rtp.ssrc;
  S.last_TimeStamp = rtp.ts;  S.num_rx_pkts++;  S.num_rx_since_RTCP++;
  ```
  Also from the main line, in these names: a packet that is not RTP version 2 counts in
  `S.num_malformed_pkts`; a successful transmission updates the *egress* socket's
  `last_tx_time`, `num_tx_pkts` and `num_tx_bytes` (payload bytes); `sock.initial_takeover_done`
  (`+196`) is the byte the main line tests and sets. `num_rx_lost_pkts` itself is not written by
  this image — the host derives it from `num_expected_pkts`, `num_rx_pkts_in_seq` and
  `num_previous_rx_lost_pkts`.
* `voice_buffer_init()` **[S]**: `timer_init(&voicebuf_timer, voicebuf_timer_handler);
  timer_add(&voicebuf_timer, 20)` — the handler runs every 20 ticks.
* `voicebuf_timer_handler` (1354 bytes; head read, rest from the skeleton) — earlier outline, superseded by the **[S]** reading below: plays
  buffered voice data. For each of the 8 voice buffers (408-byte records in the DDR object
  `voicebuf`) whose bit is set in `voice_buffers_loaded`: read its 24-byte control block, then
  walk its chain of 32-byte stream descriptors (each read into `util_buffers`); the stream's
  socket (`SOCKET_find_entry_by_id`) must have an owner, be of type 1 and UDP; a metadata
  block is taken from `gmtd_head` with `data = util_buffers + 16`; the header room depends on
  the socket family (42 bytes for IPv4, 62 for IPv6); the 12-byte RTP header is written —
  first halfword `0x8000 | (payload type & 0x7f)`, sequence number, timestamp and SSRC from
  the descriptor — and the payload is fetched from the buffer's data list with `efet_memcpy`,
  the chunk size being a signed minimum of what is left and what fits. From the skeleton: the
  IP and UDP headers are then built in `util_buffers` with `ip_fast_checksum`,
  `pseudoheader_checksum`, `checksum_partial(_nofold)`, and the packet is sent through the
  socket.

`voicebuf_timer_handler` — statement-level reading **[S]** (2026-11-10, whole body; offsets
above 255 in this function were printed wrongly before the halfword-prefix fix of the same day).
Working copies in `util_buffers`: control block `cb` (24 bytes at `+288`): `+0` segment table,
`+8` payload bytes per packet, half `+14` payload type, `+20` number of segments; stream `st`
(32 bytes at `+312`): `+0` position inside the current segment, `+4` segment index, `+8` next
stream, half `+16` sequence number, half `+18` socket id, `+20` timestamp, `+24` SSRC, `+28` its
own address. A segment-table entry is 8 bytes `{address, length}`, the first one 24 bytes into
the table. The function keeps a frame pointer (`r2`) and an 8-byte on-stack scratch `seg`.

DWARF names for these records (2026-11-11; `dwarf_structs_util.txt`) — every positional field
above has an exact counterpart, and the sizes agree (408 = 24 + 48 × 8):

| Name used here | DWARF | Members |
|---|---|---|
| `voicebuf[i]` (408 bytes, 8 of them, in `.ddr_sh`) | `struct voice_buffer` | `dma_addr`, `data_len`, `frame_size`, `payload_type`, `source`, `sc_entries`, `sc[48]` |
| `cb` (the 24 bytes copied to DMEM) | `struct voice_buffer_reduced` | the same first six members: `cb.segtab` = `dma_addr` (the record's own DDR address; its `sc[]` starts 24 bytes in), `cb.framelen` = `frame_size`, `cb.pt` = `payload_type`, `cb.nseg` = `sc_entries`, `voicebuf[i].word16` = `source` |
| a segment-table entry `seg` | `struct scatter_entry` | `data`, `len` |
| `st` (32 bytes) | `struct voice_source` | `sci` = `struct scatter_info { offset, n }` (`st.pos`, `st.seg`), `next`, `seq`, `socket_id`, `timestamp`, `ssrc`, `dma_addr` (`st.self`) |

`data_len` (+4) is not used by the player. `voice_buffers_loaded` is a bit mask, bit `i` for
buffer `i`. A buffer therefore holds at most 48 scatter segments, and several sources (one per
socket) can play the same buffer, each with its own position.
```
for (i = 0; i < 8; i++) {
    if (!(voice_buffers_loaded & (1 << i))) continue;
    efet_memcpy(&cb, &voicebuf[i], 24);                       /* 408-byte records */
    for (s = voicebuf[i].word16; s; s = st.next) {
        efet_memcpy(&st, s, 32);
        sock = SOCKET_find_entry_by_id(0, st.sockid);
        if (!sock || !sock->owner_type || sock->SocketType != 1 || sock->proto != 17) continue;
        m = pop(gmtd_head);  if (!m) continue;
        m->next = 0;  m->data = util_buffers + 16;  v6 = sock->SocketFamily;
        ip  = util_buffers + 30;                                /* = data + 14 */
        udp = util_buffers + (v6 ? 70 : 50);   rtp = util_buffers + (v6 ? 78 : 58);
        m->off = v6 ? 62 : 42;   m->socket.l4offset = v6 ? 54 : 34;      /* RTP and UDP offsets */
        rtp[0..1] = 0x8000 | (cb.pt & 0x7f);  rtp[2..3] = st.seq;  rtp[4..7] = st.ts;  rtp[8..11] = st.ssrc;
        m->len = 12;
        /* collect cb.framelen payload bytes into util_buffers + 128 */
        segp = cb.segtab + 8 * (st.seg + 3);
        for (left = cb.framelen, out = 0; left; ) {
            efet_memcpy(&seg, segp, 8);
            n = min(left, seg.len - st.pos);                    /* `e0 2X | 3Y 5L`, its only site */
            efet_memcpy(util_buffers + 128 + out, seg.addr + st.pos, n);
            st.pos += n;  out += n;  left -= n;
            if (st.pos == seg.len) {
                st.pos = 0;  st.seg++;  segp += 8;
                if (st.seg == cb.nseg) { st.seg = 0;  segp = cb.segtab + 24; }     /* wrap: play in a loop */
            }
        }
        efet_memcpy(st.self, &st, 8);                           /* save position and segment */
        m->len += cb.framelen;
        if (!v6) {
            ip[0] = 0x45;  ip.tos = (sock->dscp == 0xffff) ? 0 : sock->dscp << 2;
            ip.tot_len = m->len + 28;  ip.id = 0;  ip.frag_off = 0x4000;  ip.ttl = 64;  ip.proto = 17;
            ip.saddr = sock->Daddr;  ip.daddr = sock->Saddr;
            ip.check = 0;  ip.check = ip_fast_checksum(ip, 5);
            udp = { sport = sock->Dport, dport = sock->Sport, len = m->len + 8, check = 0 };
            sum = pseudoheader_checksum(ip.saddr, ip.daddr, udp.len, ip.proto);
        } else {
            ip.half0 = (sock->dscp == 0xffff) ? 0x6000 : (sock->dscp << 6) | 0x6000;  ip.half2 = 0;
            ip.payload_len = m->len + 8;  ip.nexthdr = 17;  ip.hoplimit = 64;
            memcpy(ip + 8, sock + 52, 16);  memcpy(ip + 24, sock + 36, 16);
            sum = (ip.nexthdr << 8) + ip.payload_len + the sixteen address halfwords;   /* as coded */
            udp = { sport = sock->Dport, dport = sock->Sport, len = m->len + 8, check = 0 };
        }
        sum = checksum_partial_nofold(udp, 20, sum);            /* UDP header + RTP header */
        sum = checksum_partial(util_buffers + 128, cb.framelen, sum);
        udp.check = sum ? sum & 0xffff : 0xffff;
        st.seq++;  st.ts += cb.framelen;
        m->socket.id = sock->SocketID;                               /* socket id */
        efet_memcpy(st.self + 16, &st.seq, 8);                  /* save sequence number and timestamp */
        k = (84 - m->off) & 0xff;                               /* payload bytes that fit the 96-byte window */
        memcpy(m->data + m->off + 12, util_buffers + 128, k);
        do buf = *(0xc0250030); while (!buf);                   /* take a DDR buffer from the buffer manager */
        memcpy(buf + 240, util_buffers + 128 + k, cb.framelen - k);
        m->ddr = buf;
        m->rx_dmem_end = (m->len > 0x60) ? util_buffers + 112 : util_buffers + 16 + m->len;
        M_rtp_receive(m);                                       /* from here on it is an ordinary received RTP packet */
    }
}
```
Notes: the generated packet is not transmitted directly — it is injected into `M_rtp_receive`
with the stream's socket id, so the normal relay logic forwards it. The buffer-manager read at
`0xc0250030` is retried without a bound. In the IPv6 branch the pseudo-header term is built
from the next-header *byte shifted left by 8* plus the payload length; this is transcribed as
coded and not checked against the checksum helper's byte order. `timer_add(…, 20)` in
`voice_buffer_init` makes this a 20-tick (one packet per stream per period) player.
* `RTP_tx_special_packet(sock, rtp_hdr, payload)` **[S]** (264 bytes, 2026-11-10; it had no description of its own): `m = pop(gmtd_head)` (return if none); `m->data = util_buffers + 16; v6 = sock->SocketFamily == 1; m->offset = v6 ? 66 : 46; m->length = 172;` copy the 12-byte RTP header to `data + offset` and the first `k = 84 − offset` payload bytes behind it; take a DDR buffer (`*(0xc0250030)`, retried until one is returned) and copy the remaining `160 − k` payload bytes to `buf + 240`; `m->pkt_start = buf; m->rx_dmem_end = util_buffers + 112; m->priv.socket.l4offset = offset − 8;` `sum = checksum_partial_nofold(payload, 160, checksum_partial_nofold(rtp_hdr, 12, 0));` then `SOCKET6_send_rtp_packet` or `SOCKET4_send_rtp_packet(m, sock, 0, sum)`. So a special packet is always 12 + 160 bytes, goes out with `update = 0` (the class PE builds the IP/UDP headers from the socket) and carries the payload checksum in `payload_diff` — exactly the "bare payload" branch of `class:IPv4_send_rtp_packet`.
* `SOCKET4_send_rtp_packet(mtd, sock, a, b)` / `SOCKET6_send_rtp_packet` **[S]**: back the
  packet up over its UDP header and `(u16)mtd.socket.l4offset` bytes (`offset −= 8 + half34`, `length`
  correspondingly larger); at the 4-aligned header pointer `(mtd[+16] + 3) & ~3` write the
  UTIL→class header: type byte **2**, the offset byte, `mtd.flags`, the low half of
  `mtd[+32]`, the socket's `SocketID` (0 when no socket is given), the byte `a` at `+8` and
  the word `b` at `+12`; `util_send_to_classpe(mtd)`; return 0. Type 2 selects
  `RXFromUtilChannel[2]` on the class side, which `class_init` set to
  `M_IPV4_process_rtp_from_util` (and type 0, the IPsec return, selects
  `M_IPsec_inbound_process_from_util`) — the sixth cross-image agreement.
* `RTP_check_seq` (216 bytes; outline first, **[S]** listing below): sequence/SSRC state machine returning
  a small status code. First packet (`byte17 == 1`): store `seq` (`half38`, `half64`) and
  `ssrc` (`+52`), clear the probation counter (`byte70`), return 0. Later: an SSRC change
  returns 7 (3 when the sequence is also the expected one); with the same SSRC the difference
  to the last sequence number decides — 0 → 6 (duplicate), a jump above 2999 → 5 when it is
  within 256 of a full wrap (late packet) else 3, a small forward gap → 1 with the extended
  sequence word (`+60`) advanced by `0x1_0000` on wrap; a probation counter in `byte70` yields
  4 / 8 while a new stream is being confirmed. The exact code-per-branch table was read from
  control flow only.
  Statement level **[S]** (2026-11-10) — `RTP_check_seq(flow, ssrc, seq, restart)`:
  ```
  p = flow.probation;                                            /* probation counter */
  if (p == 0 && flow.last_SSRC == ssrc) {
      d = (seq - flow.last_Seq) & 0xffff;
      if (d == 0)      return 6;                              /* duplicate */
      if (d > 0xff00)  return 5;                              /* up to 255 behind: late */
      if (d > 2999)    return 3;                              /* big jump: resynchronise */
      if (restart)     return 1;
      base = flow.seq_base;
      if (base ? (flow.last_Seq < base && seq >= base) : (seq < flow.last_Seq))
          flow.cycles += 0x10000;                             /* one more sequence cycle */
      return 1;                                               /* in order */
  }
  if (flow.first_packet == 1) {                                     /* first packet of the flow */
      flow.seq_base = flow.last_Seq = seq;  flow.last_SSRC = ssrc;  flow.probation = 0;  flow.first_packet = 0;
      return 0;
  }
  if (seq != flow.last_Seq + 1) return (flow.last_SSRC == ssrc) ? 3 : 7;
  if (flow.last_SSRC != ssrc) return 7;                            /* new source */
  flow.probation = --p;  return p ? 8 : 4;                       /* probation running / finished */
  ```
  Re-checked line by line 2026-11-10: agrees; one addition — on the big-jump return 3 the function itself sets `flow.seq_base = seq` when `flow.last_Seq != 0`.
  Codes: 0 first, 1 in order, 3 resynchronise, 4 probation finished, 5 late, 6 duplicate,
  7 SSRC changed, 8 in probation. Code 2 is never produced; the caller's `r == 2` test shares
  its branch with `r == 5` (the `+144` counter — late packets — with no inter-arrival
  measurement). The function itself does not update `last_seq`; the caller does. Nothing in
  this image sets `byte70` to a non-zero value, so the probation arm depends on the host.

## Small helpers **[S]**

* `pe_request_handler()` (UTIL version, 240 bytes) **[S]** — `dst`, `src`, `len` from `msg_mbox`; returns 0, or 1 (the two addresses differ in their low three bits), 2 (bad destination), 3 (bad source). Accepted combinations: DMEM (`end <= 0x2000`) → DDR (`0x20000 … 0x8600_0000`) and DDR → DMEM, each one `efet_memcpy`; DDR → the CBUS window `0xc030_0000 … 0xc031_0000` and that window → DDR, both through a bounce buffer on the stack (two `efet_memcpy` calls). Unlike the class version there is no case for the PE-local window at `0xc301_0000`.
* **IPv6 sockets are handled with the IPv4 layout (as coded, 2026-11-11).** The image's DWARF has
  two socket records: `_tSockEntry` (200 bytes: `Saddr` +36, `Daddr` +40, `route` +44,
  `SocketStats[32]` +64, `initial_takeover_done` +196) and `_tSock6Entry` (224 bytes: `Saddr[4]`
  +36, `Daddr[4]` +52, `route` +68, `route_id` +84, `SocketStats[32]` +88,
  `initial_takeover_done` +220); the first 36 bytes are the same. Everything the UTIL PE does with
  a socket uses the first layout whatever the socket's family: `SOCKET_find_entry_by_id` copies
  200 bytes into the one working copy (its `pEntry` is a `PSockEntry`), and `M_rtp_receive`
  (`pSocketIn` / `pSocketOut` are `PSockEntry` too) keeps the statistics at +64 … +191 and the
  take-over flag at +196, and writes both back to DDR (`efet_memcpy(d + 64, sock + 64, 128)`,
  `d->byte196`). Only `SOCKET6_send_rtp_packet` is declared with a `PSock6Entry`, and it reads
  nothing beyond `SocketID`. For an IPv6 socket those offsets are the last word of `Daddr`, the
  whole `route`, `route_id` and the first 26 statistics words, so RTP statistics on an IPv6
  ingress socket would overwrite its destination address tail and route, and the take-over flag
  lands in `SocketStats[27]`. Not verified on hardware; it adds to the IPv6 RTP relay findings
  (README item 13).
* `SOCKET_find_entry_by_id(mtd, id)` (UTIL version, 154 bytes; `mtd` is not used): `e = sockid_cache[id & 0x7f]`; each chain element is read with `efet_memcpy(util_buffers + 864, e, 200)` and refreshed through its `dma_addr` while `flags & 4`; `SocketID == id` → return `util_buffers + 864`; next element `nextid`; 0 at the end. **There is one socket working copy**: `M_rtp_receive` looks up the ingress socket, writes its statistics back to DDR, and then looks up the egress socket into the *same* buffer — from that point its `in` and `out` pointers are the same address, so the few later stores through `in` (the `last_TimeStamp` update next to the timestamp rewrite) land in the egress copy.
* `M_expt_updateL2` (UTIL, 158 bytes) was compared with the class function statement by statement: same behaviour, different instruction order.
* **Same name does not mean same code.** `twin_diff.py class util …` (2026-11-10) compares same-named functions of two images after normalising addresses: only `pseudoheader_checksum`, `cycles_diff`, `hw_timer_init`, `SOCKET4/6_get_route` and `some_delay` are identical; the others differ — the UTIL image is compiled with heavier inlining and unrolling (`memset` 122 bytes against 18, `get_time` fully unrolled, the checksum helpers inlined into each other), and some are different functions altogether. Earlier remarks of the form "same code as in the class image" in this document were assumptions; the two below were checked.
* `M_EXPT_process_packet(m)` (UTIL, 34 bytes — *not* the class function of the same name): `l3 = m->priv.frag.l3_offset (low half); m->length += l3; m->offset −= l3; util_send_to_host(m);` — it rewinds a packet positioned at its L3 header to the frame start and passes it to the host.
* `M_ipsec_sa_cache_lookup_by_h(handle, buf)` (UTIL, 150 bytes): `e = sa_cache_by_h[handle & 0xf]`; each element is fetched with `efet_memcpy(buf, e + 80, 112)` — the UTIL view of an SA is the class record from offset 80 on; while `buf->hw_sa_flags & 4` it is re-read from `buf->dma_addr + 80` once that copy's flag has cleared; `buf->handle == handle` → return `buf`; next element `buf->next_h`; 0 at the end of the chain.
* **Two EFET blocks.** The UTIL PE has a copy engine at `0xc1060000` (`+0` DDR address, `+4` length | direction, `+8` DMEM address, `+12` done) used synchronously by `efet_memcpy` and by the inlined copies of the send functions, and a second one at `0xc1040000` with the same register layout, used through `util_efet_sync0` and `efet_memcpy_nowait`; the global `util_efet_status` bit 0 records "a transfer was started on block 0 and not yet waited for". The recurring sequence "wait until `*(0xc104000c) & 1`; `util_efet_status &= ~1`" before a buffer is given back is therefore the wait for a pending block-0 transfer (2026-11-10; this settles the two addresses that the structures file listed as a conflict).
* `util_efet_sync0(ddr, dmem, n, dir)` **[S]** (102 bytes): if `util_efet_status & 1` first wait for block 0 and clear the bit; `*(0xc1040004) = (dir << 16) | (n & 0x3ff); *(0xc1040008) = dmem; *(0xc1040000) = ddr;` set the status bit, wait for done, clear the bit.
* `efet_memcpy_any(dst, src, n)` **[S]** (210 bytes): for `n <= 4` with a destination that is not word-aligned the bytes are copied directly (one word move when both pointers are aligned and do not overlap, else a byte loop with post-increment); everything else goes through the block at `0xc1060000` exactly as `efet_memcpy` does.
* `RTP_find_flow(id)` re-checked line by line (2026-11-10): as described above; in addition an `id` of 0 never matches (the compare is skipped).
* `SOCKET4_get_route(sock)` / `SOCKET6_get_route(sock)` (18 bytes each): `p = sock + 44`
  (IPv4) or `sock + 68` (IPv6); return `p` unless its first word is `0xffff`, then NULL
  (pre-increment load + `movne`). `copy20`, `copy28`, `copy40` (2 bytes each): empty, a bare
  return. `ip_fast_checksum_gen` (4 bytes): returns 0.

* `SFL_defpart(part, storage, blksize, count)`: fixed-size block pool — `part.byte0 = 0`,
  `part[+8] = storage`, `part[+12] = blksize >> 2`, `part[+16] = count`, `part.half28 = count`,
  free head `part[+4] = storage`; the blocks are chained through their first word (stride
  `blksize` rounded down to 4; the last block's link is 0; `__mulsi3` computes the end).
* `SFL_alloc_partlist(part, n, &got)`: detaches up to `n` blocks from the free list, returns
  the first, stores the number actually taken in `*got`.
* `SFL_free_partlist(part, head, &tail_link, ret)`: `*tail_link = part.free; part.free = head`.
* `timer_init(t, handler)`: `t[+4] = handler`. `timer_reset(t)`: `t.half8 = 0`.
* `hw_timer_isr()`: `timer_wraps++; timer_cycles = now;` and the timer status register
  `0xc1000004` is rewritten with `(status & ~0x201) | 1`.
* `RTP_clear_stats(stats, mode)` (re-checked line by line 2026-11-10: agrees; mode 1 additionally clears words +8, +12, +24, +28, +104; modes 1 and 2 clear +16, +40; modes 1-3 clear +0, +4, +20, +32, +48, +52, +64, +68, +72, +80 and set +44, +60 to −1; any other mode only records itself): zeroes the statistics words selected by `mode` (1 = all,
  2-3 = the per-interval subset), sets the two "minimum" trackers at `+44`, `+60` to −1, and
  records `mode` in `stats.half108`.
* `M_ipsec_updateL2(mtd, pad)` (60 bytes) and `ipsec_inbound_update_L2(p, pad, family, len)`
  (106 bytes), statement level **[S]** (2026-11-10, checked line by line):
  ```
  M_ipsec_updateL2(mtd, pad):
      f = mtd->sec_outitf;                               /* byte +28: 2 = VLAN tag present, 4 = PPPoE */
      off = (f & 2) ? 24 : 20;                           /* offset of the PPP protocol field */
      if (f & 4) *(u16 *)(mtd->pkt_start + mtd->offset + off - 2) = mtd->length + 2 - pad;   /* PPPoE length */
      return 0;

  ipsec_inbound_update_L2(p, pad, family, len):          /* p = start of the Ethernet header */
      et = p + 12;  off = 20;
      if (*(u16 *)et == 0x8100) { et = p + 16;  off = 24; }
      if (*(u16 *)et == 0x8864) {
          *(u16 *)(p + off)     = family ? 0x0057 : 0x0021;        /* PPP protocol: IPv6 / IPv4 */
          *(u16 *)(p + off - 2) = len - pad + 2;                   /* PPPoE length */
      } else
          *(u16 *)et = family ? 0x86dd : 0x0800;
      return 0;
  ```
  Only one VLAN tag is stepped over in both. The UTIL `M_expt_updateTnl` (142 bytes) was read separately (2026-11-10): laid out differently, same statements as the class one. `M_expt_updateL2` / `M_expt_updateTnl` do the
  corresponding ethertype / PPP-protocol repairs on the exception path.
* UTIL checksum helpers and `memset`, read separately from the class copies (2026-11-10,
  **[S]**; `twin_diff.py` reports all of them as different code — here everything is inlined
  where the class image calls `checksum_partial_nofold` — but the statements are the same):
  ```
  checksum_partial_nofold(p, len, sum):  for (i = 0; i < len / 2; i++) sum += be16(p + 2*i);
                                         if (len & 1) sum += p[len - 1] << 8;   return sum;       /* 32-bit, not folded */
  checksum_partial(p, len, sum):         s = the same sum;  while (s >> 16) s = (s & 0xffff) + (s >> 16);   return ~s & 0xffff;
  ip_fast_checksum(p, ihl):              n = ihl * 2;  if (n == 0) return 0xffff;  s = sum of n halfwords;  fold;  return ~s & 0xffff;
  udpheader_checksum(udp, sum):          s = sum + the four halfwords of the UDP header;  fold;  return ~s & 0xffff;
  memset(dst, c, n):                     c &= 0xff;  if (n == 0) return;
                                         k = min((-dst) & 3, n);  k bytes one by one;                 /* up to word alignment */
                                         (n - k) / 4 words of c * 0x01010101;  the remaining 0-3 bytes one by one;
  ```
  `memset` does not return `dst` (register r8 is advanced by the word loop). `copy16/20/28/40` and
  `null_event_handler` are bare returns; `null_get_fill_level` returns the constant 8; `some_delay(n)` counts a stack variable down from `n` to 0 (a volatile busy loop); `__mulsi3` is the shift-and-add multiply.
* `memcpy_unaligned` (674), `efet_memcpy_unaligned` (1384), `memcpy_ddr_to_ddr_unaligned`
  (1918), `memcpy_aligned32` (150): alignment-case expansions of the byte / halfword / word
  copy loops, the DDR ones moving data through `util_buffers` with `efet_memcpy` chunks
  (statement-level description of the three routines in `class_behaviour.md`, "alignment-case copy loops"; the UTIL copies are the same code).

## Unreferenced functions (reachability census, 2026-11-10)

`reach.py` (see `class_behaviour.md`, same section; output in `reachability.txt`) finds 28 of
the 83 UTIL functions without a call, jump, GOT entry or stored address. They are the entry
points reached from start-up / vector code (`util_main`, `handle_exception`, `hw_timer_isr`),
the two `null_*` handlers (their addresses are computed, not stored), empty stubs
(`copy16/20/28/40`, `some_delay`), and out-of-line copies of helpers that the compiler expanded
in line in every caller: `SOCKET4/6_get_route`, `RTP_clear_stats`, `SFL_alloc_partlist`,
`SFL_free_partlist`, `cycles_diff`, `timer_del`, `ip_fast_checksum_gen`, `udpheader_checksum`,
`efet_memcpy_any`, `memcpy_aligned`, `efet_memcpy_unaligned`, `memset`, `util_efet_sync0`,
`M_ipsec_updateL2`, `ipsec_inbound_update_L2`, `M_expt_updateL2`, `M_expt_updateTnl`. Nothing
of substance is unreachable *inside* the UTIL image.

Two UTIL modules are, however, cut off from the class side in this build (as coded):
* **IPv4 reassembly** (`M_ipv4_frag_entry`, `M_ipv4_frag_timer`): its input is channel 6, and
  the only class function that sends on channel 6, `M_FRAG4_process_packet`, has no caller —
  the class PE sends received fragments to the host. The module runs (its timer fires) but
  never sees a packet, so the "as coded" remarks about two-fragment datagrams and
  `Module_ipv4frag.c:447` have no effect on traffic.
* **IPv6 leg of the RTP relay**: see `SOCKET6_send_rtp_packet` above.

## Function groups

| Group | Functions | State |
|---|---|---|
| Core | `util_main`, `util_init`, `pe_request_handler`, `handle_exception` | **[S]** / same shape as class |
| RX / TX glue | `M_Util_RX_process_packets` (548), `util_send_to_classpe`, `util_send_to_host`, `util_send_to_outputport`, `send_to_output_port` (554), `send_to_host_port` (600), `M_IPV4_process_packet` (36), `M_EXPT_process_packet` (34) | **[S]** (all read at statement level 2026-11-10) |
| IPsec | `M_ipsec_inbound_entry` (840), `M_ipsec_inbound_callback` (1384), `M_ipsec_outbound_entry` (1092), `M_ipsec_outbound_callback` (916), `sa_timer_handler`, `util_process_ipsec_stat_cmds`, `M_ipsec_sa_cache_lookup_by_h`, `M_ipsec_ttl_check_data`, L2 update helpers | entries, callbacks, lifetime check and statistics commands **[S]** |
| IPv4 reassembly | `M_ipv4_frag_entry` (1874), `M_ipv4_frag_timer` (376), `ipv4_frag_init` | **[S]** (entry, timer and init); cut off from the class side in this build, see "Unreferenced functions" |
| RTP / voice | `M_rtp_receive` (2192), `M_rtp_entry`, `RTP_*`, `SOCKET*`, `voicebuf_timer_handler` (1354), `voice_buffer_init` | all **[S]** (main line, statistics, sequence check, voice player) |
| Timers | `hw_timer_init/update/isr`, `get_time` (598), `timediff`, `cycles_diff`, `M_timer_entry`, `timer_add/del/reset`, `sw_timer_init` | `timediff`, `cycles_diff`, `timer_add/del` **[S]** |
| Memory / EFET | `efet_memcpy*`, `memcpy*` (8 variants, 5.7 KB together), `memset`, `util_efet_sync0`, `SFL_*` partition allocator | `memset`, `memcpy_aligned`, `efet_memcpy_any` **[S]** |
| Checksums | `checksum_partial(_nofold)`, `pseudoheader_checksum`, `ip_fast_checksum`, `udpheader_checksum` | **[S]** |
| Library | `__mulsi3`, `some_delay`, `copy16/20/28/40` (empty) | **[S]** |

The copy routines alone are a quarter of the code; they are mechanical (alignment cases of the
same loop) and can be replaced by straightforward C.

## Open points

* Same as class: 64-bit counters updated with a 32-bit add; PE-id read. (The halfword rows are settled: `lh` signed, `lhu` unsigned.)

## UTIL with nothing to do, by execution (2026-11-11, `../listing_util_idle.py`)

`util_main` run on the listing interpreter from its entry, no host configuration, no traffic,
every hardware register reading 0 except the EFET status ("done") and the cycle counter.

The image's own data is in DDR: besides DMEM the ELF has `.ddr_text` (0x03f80000), `.ddr_bss`
(0x03f85d18, 16 656 bytes) and `.ddr_sh` (0x03f89e28, 3264 bytes), and the code reads and writes
the last two with ordinary loads and stores - the first store of `util_init` already lands in
`.ddr_bss`. (The interpreter now maps such sections automatically.)

**Start-up** (2910 instructions to the loop head): `util_init` → `hw_timer_init`,
`sw_timer_init`, `voice_buffer_init`, three `timer_init` + `timer_add`, `ipv4_frag_init`
(`SFL_defpart`, `__mulsi3`), `util_ipsec_init`. Hardware writes, all to the timer block:
`0xc1000004` ← 0xffffffff then 0x100, `0xc1000008` ← 0xd, `0xc1000010` ← 0x9502f900
(= 2 500 000 000, `max_cycle_count`), `0xc1000014` ← 0x9502f8ff. No hardware reads.
`pe_status.cpu_state` = "RUN ".

**An idle pass of the main loop**: `M_Util_RX_process_packets` (one read of `0xc103000c`, which
is 0: nothing has arrived) and `hw_timer_update` (one read of the cycle counter `0xc100000c`).
No hardware write, no call into any protocol module; `pe_status.activity_counter` goes up by
one per pass. With the cycle counter modelled as the time arithmetic needs it - counting up
from `~P` to `0xffffffff` (`pe_register_map.md`, the timer block; one count per instruction) -
an idle pass is 91 instructions from the first pass on, and a software-timer tick comes once per
250 000 cycles. (Corrected 2026-11-11: the earlier bench returned `0 … P − 1`; the first
`hw_timer_update` then saw a whole period as elapsed, and the "catch-up of the software timers"
after start-up that was described here was an artefact of that model. Modelled as counting down,
every pass looks like a reload and runs hundreds of timer ticks.) The software timers that fire
(`sa_timer_handler`, `voicebuf_timer_handler`, `M_ipv4_frag_timer`) find nothing to do.

So without a host that configures IPsec, RTP relay or reassembly, and without the class PE
sending anything over (it does not on the everyday path, see the README), the UTIL PE polls one
register and keeps time. Whether the rest of the PFE works with the UTIL PE not started at all
is a hardware question (the driver always loads and starts it); it would matter for a
replacement firmware, which could then leave UTIL out at first.

## The RTP relay through the UTIL PE, executed (2026-11-11, `../listing_rtp.py`, part 2)

Two interpreters share one DDR array: the class image produces the unit for the UTIL PE
(`class_behaviour.md`, "Local sockets and the hand-off"), and the UTIL image, started at
`util_main`, takes it. Devices modelled for UTIL: the input queue (`0xc103000c` = non-empty,
`0xc1030008` = dequeue a DDR address), both EFET blocks (`0xc1040000`, `0xc1060000`), LMEM as
memory, `BMU1` allocation (`0xc0240030`), the class PE's input register (`0xc0320010`,
captured), the cycle counter. Host model: `rtpflow_cache[(id >> 8) ^ (id & 0xff)]` → a
`_tRTPflow` in DDR (`ingress_socketID` +12, `egress_socketID` +14, `state` +16 = 1, no takeover
flags), `sockid_cache[id & 0x7f]` → two 200-byte `_tSockEntry` records.

What the class PE's transmit hardware has to deliver is the DDR address of the unit, which
starts with the 8-byte TX header and continues with `util_rx_hdr_t`: the UTIL code reads 32
bytes there, finds the marker at +24, clears it in DDR, and reads the first 96 bytes of the
packet. Path taken: `M_Util_RX_process_packets` → `M_rtp_entry` → `M_rtp_receive`
(`RTP_find_flow`, `SOCKET_find_entry_by_id` twice, statistics) → `SOCKET4_send_rtp_packet` →
`util_send_to_classpe`.

60 packets (20-1200 payload bytes, random ports and socket ids):

| | result |
|---|---|
| accepted and answered with exactly one message to the class PE, nothing dropped | 60 of 60 |
| message = an LMEM buffer from BMU1 starting with `class_rx_hdr_t` `{the packet's DDR buffer, frame length + 16, 0x8000 \| input port << 11, 0x0f800000, 0}` | 60 of 60 |
| then the frame's first bytes (up to 96), unchanged | 60 of 60 |
| then, 4-aligned behind the bytes held, the trailer `{type 2, offset, mtd flags, L4 offset 34, socket id, keep_hdr 1, checksum delta 0}` with the **egress** socket's id | 60 of 60 |

So the two images agree on both hand-off formats when run against each other, not only when
read side by side. The trailer follows the data actually held (16 + ALIGN4(min(96, length))),
so for frames shorter than 96 bytes it is not at the fixed offset 112.

Part 3 - the class PE turning this message into the relayed packet - is in `class_behaviour.md`
("Local sockets and the hand-off", part 3).

**Take-over, through the whole chain (2026-11-11).** One flow kept across 40 packets, with
`SSRC_takeover`, `Seq_takeover`, `TS_takeover` (+19, +20, +21) set, `SSRC` (+24) = a new value,
`TimestampBase` (+28) = 1 000 000, `Seq` (+36) = 5000. The input stream starts at sequence 100,
timestamp 80 000 and has gaps (every seventh packet jumps by 3). Each packet goes class → UTIL →
class; the flow and socket records are written back to DDR by the UTIL code between packets.

| property | result |
|---|---|
| relayed | 40 of 40 |
| SSRC = the configured one; the first two RTP bytes and the payload untouched | 40 of 40 |
| **UDP checksum valid** when recomputed over the relayed packet | 40 of 40 |
| output sequence number = 5000 + (input - first input), i.e. the first packet gets the configured base and every input gap stays a gap of the same size | all 40 |
| output timestamp = 1 000 000 + (input - first input) | all 40 |

The checksum is the interesting part: the UTIL PE changes up to ten bytes of the RTP header and
sends the class PE only the one's-complement `delta` in the trailer (non-zero in all 40
messages); the class PE adds it, together with its own corrections for the addresses and ports,
to the UDP checksum it did not recompute. The result is valid every time, so this two-stage
incremental update is coded correctly - in contrast to NAT-PT.

Not driven: `TimeStampIncr` / `TSIncrMode` (re-synchronisation after a switch-over), the
special-packet injection, the "VPN" probe, IPv6 sockets, the voice-buffer player.

## IPv4 reassembly, executed (2026-11-11, `../listing_frag_util.py`)

The UTIL image from its entry; channel-6 units are made by the bench in the class PE's hand-off
format (the class PE itself never sends on channel 6 in this build, so nothing here affects
traffic). Units for the host and messages for the class PE are captured at the TMU input
register and at `CLASS_INQ_PKTPTR`.

| input | what happens | |
|---|---|---|
| two fragments behind an Ethernet header - L3 offset 14, the format `class:M_FRAG4_process_packet` would send | **never reassembled**: both fragments go to the host, 40 of 40 | settles the open point of `M_ipv4_frag_entry` on this model: the code copies 20 bytes from the frame start and reads protocol, addresses and id `l3_offset` bytes further on, i.e. outside the copy, from whatever the buffer held before |
| two bare IP fragments (L3 offset 0), in order, first fragment of 96 bytes or more | reassembled; the datagram handed to the class PE is the original - total length, no fragment bits, valid header checksum, payload in order (RFC 791) - 56 of 56 | the reassembly logic itself works |
| the same with a first fragment shorter than 96 bytes | reassembled, but the message for the class PE has the trailer inside the datagram's first 96 bytes, 4 of 4 | `rx_dmem_end` is still that of the first fragment, so the trailer is placed by the fragment's length while the length field announces the whole datagram; the class PE would look for the trailer elsewhere |
| two bare IP fragments, last one first | 57 of 60: both to the host as fragments; 3 of 60 reassembled (first fragment of at most 32 payload bytes) | README defect item 3, confirmed: the overlap test against the successor reads the metadata `offset` field instead of the fragment offset |
| three fragments | all three to the host, unchanged, 30 of 30 | as read: the second fragment that does not complete the datagram makes the code give up |
| two fragments of a protocol outside {TCP, UDP, ESP, AH, IPv6-in-IPv4} | to the host | |
| only the first fragment | kept, nothing sent (the timer would evict it) | |

In no case is a packet lost: whatever is not reassembled reaches the host as the original
fragments. But as coded the module reassembles only one shape of input (two fragments, in order,
IP header at the very start of the unit, first fragment at least 96 bytes), and the unit format
its only possible sender uses is not that shape.

## IPsec outbound through the UTIL PE and a model of the crypto engine, executed (2026-11-11, `../listing_ipsec.py`, part 2)

The unit the class PE produced (`class_behaviour.md`, "IPsec outbound, the class side") is taken
by the UTIL image; the two interpreters share the DDR array. New in the bench: an engine model.

**The engine as the code uses it** (offsets from `g_ipsec_hw_ctx.base`, a host-supplied address;
the host also fills the two request rings in that structure - free count, first, last and next
48-byte DDR slot at +16.. for inbound and +32.. for outbound): outbound `+32` source list, `+36`
destination list, `+40` control, `+48` SA index - the write that starts a request -, `+56` pop,
`+60` status; "result waiting" in the UTIL PE's own `0xc1020000`, bit 1 for outbound. All
values little-endian; a list is `{address, length}` pairs ended by a zero pair.

**What the model does with a request**: ESP by RFC 4303 on the IPv4 packet it is handed, in
place - the IP header stays in front with protocol 50, the new length and checksum; then SPI,
sequence number, IV, the encrypted payload with padding, pad length and next header (the old
protocol byte), and a 96-bit HMAC-SHA1 ICV; AES-128-CBC, keys per SA index, held by the model
only. Applied to the IP-in-IP packet the class PE built (outer header with protocol 4) this
yields tunnel mode. That this is what the real engine does is an assumption; what is tested is
the firmware around it.

The UTIL PE finds the SA through its own `sa_cache_by_h` (DMEM 0x1698), which points at the
same record the class PE uses; it reads 112 bytes from offset 80, so `elp_sa` (the engine's SA
index) is at record +120. Path: `M_Util_RX_process_packets` → `M_ipsec_outbound_entry` → engine
→ `M_ipsec_outbound_callback` → `util_send_to_outputport`.

80 flows, class PE → UTIL PE → engine → wire:

| property | result |
|---|---|
| one request to the engine, one unit sent, nothing dropped | 80 of 80 |
| request: the SA's engine index; source list = the packet behind the 14 clear bytes; destination list = the same place with 128 bytes more room; control 0 | 80 of 80 |
| frame sent = the clear Ethernet header + exactly the engine's output (the length taken from its status word) | 80 of 80 |
| packet: protocol 50, tunnel end points, valid header checksum, the SA's SPI and next sequence number | 80 of 80 |
| the far end of the tunnel (same keys) authenticates and decrypts it to next header 4 + the inner packet as forwarded | 80 of 80 |
| **output port and queue** | **exchanged in 80 of 80**: the unit goes to PHY = the flow's *queue* number and to queue = the flow's *port* number; right only when the two happen to be equal (1 of 80) |

The last row is README defect item 2, now confirmed by execution: the class PE stores output
port and queue in one order (`sec_pe.output_port`, then `.queue`) and the UTIL PE passes the two
bytes to `util_send_to_outputport` in the other. As coded, an encrypted packet of a flow on port
1 with queue 0 is transmitted on port 0, queue 1. Everything else about the outbound path is
consistent between the two images.

Not driven: transport mode, AH, SA bundles (the callback re-queues the packet for the next SA),
engine error codes, SA lifetime checks, the 64 KiB boundary case, and the whole inbound
direction.

## IPsec inbound, the whole chain, executed (2026-11-11, `../listing_ipsec.py`)

An ESP packet for a local tunnel end point arrives on a GEM port and the inner packet must come
out routed. Four executions in a row: class PE, UTIL PE, the engine model, UTIL PE again, class
PE again. The far end of the tunnel is played by the bench (it builds the ESP packet with the
SA's keys, RFC 4303).

Host model, in addition to the outbound one: the SA record also carries `id.daddr` (+40), `spi`
(+72) and `proto` (+76) = 50 and is linked from the class PE's `sa_cache_by_spi[h]`, with
`h = daddr ^ spi; h = (h + proto + (h >> 16)) & 0xffff; (h ^ h >> 8) & 0xf`; the inner flow has
a connection entry with `status` 0x800 and the same SA handle in `hSAEntry[0]`.

Engine model, inbound group (offsets from the engine base): `+64` source list, `+68`
destination list, `+72` control, `+80` SA index (starts the request), `+88` pop, `+92` status;
"result waiting" = bit 0 of the UTIL PE's `0xc1020000`. The model authenticates and decrypts in
place and leaves the IP header in front with the protocol from the ESP trailer. One detail had
to be taken from the callback's arithmetic: the UTIL code writes `(header_len & 7) << 8` to the
control register and then expects the result to start that many bytes into the destination
area (it reads the outer header at `start + a` and strips `header_len + a`), so the model
places its output there - with the output at the very start the callback mis-reads the inner
family and the packet ends at the host.

| stage | what is checked | result |
|---|---|---|
| 1, class: `M_IPV4_process_packet` → `M_IPS_IN_process_packet` → `M_ipsec_sa_cache_lookup_by_spi` | the ESP packet is handed to the UTIL PE on TMU 3 queue 0 with `packet_type` 0 and the SA handle | 80 of 80 |
| 2, UTIL: `M_ipsec_inbound_entry` → engine → `M_ipsec_inbound_callback` → `util_send_to_classpe` | one request naming the engine's SA index and the ESP packet in place behind the 14 clear bytes; one message back to the class PE, nothing dropped | 80 of 80 |
| 3, class: `M_RX_process_packet` → `M_IPsec_inbound_process_from_util` → `M_IPV4_process_packet` → `CT4_lookup` | the decrypted inner packet is routed to its flow's port; the frame is the route's Ethernet header + the inner packet with TTL - 1 | 80 of 80 |

For stage 3 the bench supplies the parse word and flow hash of the *inner* packet in the PBUF
slot, as the hardware parser is assumed to do for a packet re-entering the class PE; with a
zero parse word `CT4_lookup` finds nothing and the decrypted packet goes to the host instead
(observed on the way). Whether the hardware really re-parses injected packets is a question for
the board.

With this both directions of tunnel-mode ESP run end to end. Outbound has one coded defect
(port and queue exchanged, previous section); inbound has none in this scenario.

**Transport mode and engine errors (2026-11-11, same bench).** An SA with `mode` = 0 and
`header_len` = 0:

| direction | what happens | result |
|---|---|---|
| outbound, class | the forwarded packet itself (TTL - 1), with the route's Ethernet header and no outer header, is handed to the UTIL PE | 40 of 40 |
| outbound, UTIL + engine | the packet sent is ESP between the flow's own addresses (protocol 50, TTL kept, valid header checksum, next sequence number) and opens at the far end to next header 17 + the UDP datagram | 40 of 40 |
| inbound, class → UTIL → engine → UTIL → class | the ESP packet is decrypted and the result routed: the route's Ethernet header + the original packet with TTL - 1 | 40 of 40 |

So the callback's transport branch (no header stripped, `flags` 0x20 in the trailer, the class
PE skipping its three adjustments) fits the same engine behaviour as the tunnel branch, with
the result at offset 0 because `header_len & 7` is 0.

Engine error, one case per direction - an inbound packet whose ICV does not verify, and an
outbound request for an SA the engine does not have (status code 1): the UTIL PE sends nothing
to the class PE and nothing to the wire, counts one drop in `pe_status` and returns the DDR
buffer to BMU2. A packet that fails authentication therefore never reaches the class PE or the
host.

Not driven: AH, SA bundles, the SA lifetime checks (`M_ipsec_ttl_check_data`), IPv6 inside or
outside, the 64 KiB boundary case, `util_process_ipsec_stat_cmds`.

## The idle UTIL PE as a C model (2026-11-11)

`util_min_model.c` re-expresses what a host can observe of the UTIL PE when nothing is sent to
it (the situation on this board): start-up, the heartbeat, the copy-request mailbox and the stop
handshake. `../listing_util_model.py` runs the model and the decoded listing from the same random
states and compares `pe_status`, `msg_mbox`, `sync_mbox`, the copied bytes and the register
writes: 2594 of 2594 steps identical. Three things the comparison made explicit:

- **Stop handshake.** With `sync_mbox[0]` non-zero `util_main` does not finish its pass: it
  stays in a short loop that writes `sync_mbox[1] = 1`, counts the heartbeat and still serves
  copy requests. So the heartbeat keeps running while the PE is stopped, and the host can read
  and write PE memory through the mailbox in that state. When the stop is lifted, a request
  written at that moment is served by the next pass, not the current one.
- **Copy requests** (`pe_request_handler`, `msg_mbox = {dst, src, len, request}`): result 0 =
  done, 1 = source and destination differently aligned modulo 8, 2 = bad destination, 3 = bad
  source. DMEM (below `0x2000`) copies only to DDR (`0x20000` … `0x86000000`), DDR copies to DMEM
  or to the CBUS window `0xc0300000`-`0xc030ffff`, that window copies only to DDR. Unlike the
  class PE there is no second window at `0xc3010000`. Sums are 32-bit.
- **Timer code and the cycle counter.** `hw_timer_update` treats a counter value not greater
  than the one read last time as a wrap of the counter and adds a whole period (2.5·10⁹ cycles).
  On hardware two reads never return the same value, so this only matters to a test bench: the
  counter model must advance between reads (found when a frozen counter made every pass replay
  hundreds of timer ticks).

## IPv4 reassembly time-out, executed (2026-11-11, `../listing_frag_timeout.py`)

The image's own main loop and `M_ipv4_frag_timer`, against a clock modelled as the firmware needs
it (`pe_register_map.md`, the timer block; one tick = 250 000 cycles = 1 ms at 250 MHz). One
first fragment is handed over and the rest of the datagram never comes; time advances 10 ticks
per pass.

| `FG_IPv4fragExpiryDrop` | fragment arrives … after a timer run | the PE lets go after | what happens to the fragment |
|---|---|---|---|
| 0 (default) | 5 ticks | 10 000 ticks (10.00 s) | handed to the TMU towards the host, unchanged |
| 0 | 500 ticks | 9 500 ticks (9.50 s) | same |
| 0 | 995 ticks | 9 010 ticks (9.01 s) | same |
| 1 | 5 / 500 / 995 ticks | 10 000 / 9 500 / 9 010 ticks | buffer freed, `pe_status` drop counter + 1 |

So an incomplete datagram is kept for 9 to 10 seconds: the life time of 10 000 is counted down
by 1000 at each run of a timer that fires every 1000 ticks, whatever the moment of arrival, and
the context dies at the tenth run. By default the fragments then go to the host, which gets
them 9-10 s late and out of context; with the host-shared flag `gUtilGlobals + 22` set they are
dropped and counted. RFC 791 suggests a reassembly time of 15 s and RFC 1122 60-120 s; 10 s is
shorter than either, as coded.

A bench detail worth keeping: a first version of this test let the modelled counter stand still
between its time steps, and the fragment "expired" at once - `hw_timer_update` takes an
unchanged counter value for a whole period (10 000 ticks). The counter of a bench must move on
every read.
