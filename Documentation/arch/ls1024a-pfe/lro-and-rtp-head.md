# class LRO module and the head of util `M_rtp_receive` (read 2026-11-10, evening)

Read from `full_disassembly_lines.txt` of a working copy made by `relocate.sh`
(grammar audit: 0 unmodelled). Names are the DWARF member names (`struct lro_session`, 92 bytes;
`lro_table` = 2 sessions). Everything is "as coded", not verified on hardware. Not yet merged
into `class_behaviour.md` / `util_behaviour.md`.

## `M_LRO_process_packet(mtd)` (class, `module_lro.c:385-456`)

Called from `M_IPV4_process_packet` for TCP when `lro_enable`, with `mtd.lro.l3_hdr` (+44) = IPv4
header and `mtd.lro.l4_hdr` (+48) = TCP header.

```
end = mtd.offset + mtd.length;  mtd.offset = 96;  mtd.length = end - 96;   /* back to the frame start */
mtd.flags(+16, half) |= 0x0400;
iph = mtd.lro.l3_hdr;  tcph = mtd.lro.l4_hdr;
/* inlined lookup, lines 70-80 */
s = 0; free = 0;
for (i = 0; i < 2; i++) { e = &lro_table[i];
    if (!e->in_use) { if (!free) free = e; continue; }
    if (e->src_addr == iph.saddr && e->dst_addr == iph.daddr &&
        e->src_port == tcph.sport && e->dst_port == tcph.dport) { s = e; break; } }
if (!s) s = free;
if (!s) goto to_host;
len = (mtd.data + end) - tcph - 4 * (tcph.half12 >> 12);    /* TCP payload, from the BUFFER length, not ip.tot_len */
s->last_cycles = mtd.timestamp;
if (!s->in_use) { s->src_addr/dst_addr/src_port/dst_port = from the packet;  s->lcount = 1;  s->in_use = 1; }
else              s->lcount = (s->lcount + 1) & 0x0fffffff;
if (s->count) {
    if (s->tcp_next_seq != tcph.seq || !lro_tcp_check(iph, &tcph.half12, len)) { lro_flush_session(s); goto to_host; }
    if ((s->sg_num == 3 && s->ddr_len[3] + len > 0x3fe0) || s->count > (s->lcount >> 7)) {
        lro_flush_session(s);  goto start;                 /* this packet opens the next aggregate */
    }
    /* inlined add, lines 228-309 */
    hdr = tcph - (mtd.data + mtd.offset) + 4 * doff;  mtd.offset += hdr;  mtd.length -= hdr;   /* payload only */
    s->count++;  if (len > s->mss) s->mss = len;
    if (s->ddr_len[s->sg_num] + len > 0x3fe0) {            /* new segment: keep this packet's own buffer */
        s->sg_num++;  s->ddr_start = mtd.rx_next;
        s->ddr_offset = mtd.length + mtd.offset + (mtd.data & 0xff);  s->ddr_left = 2048 - s->ddr_offset;
        s->ddr_data[s->sg_num] = dmem_packet_writeback(mtd);  s->ddr_len[s->sg_num] = 0;  keep = 1;
    } else {                                               /* append the payload to the current buffer */
        if (s->ddr_left < mtd.length) {
            if (s->ddr_left) { class_mtd_copy_to_ddr(mtd, s->ddr_start + s->ddr_offset, s->ddr_left);
                               mtd.offset += s->ddr_left;  mtd.length -= s->ddr_left; }
            do buf = *(0xc0250030); while (!buf);          /* BMU2 allocate, busy wait */
            *(u32 *)s->ddr_start = buf;                    /* chain: first word of the old buffer -> new one */
            s->ddr_start = buf;  s->ddr_offset = 256;  s->ddr_left = 1792;
            class_mtd_copy_to_ddr(mtd, buf + 256, mtd.length);
        } else class_mtd_copy_to_ddr(mtd, s->ddr_start + s->ddr_offset, mtd.length);
        s->ddr_offset += mtd.length;  s->ddr_left -= mtd.length;  keep = 0;
    }
    s->total_len += len;  s->ddr_len[s->sg_num] += len;  s->total_ip_len += len;  s->tcp_next_seq += len;
    s->tcp_ack = tcph.ack;  s->window = tcph.window;
    if (keep) mtd.rx_next = 0;                             /* buffer now owned by the session */
    __free_packet(mtd);
    if (tcph.half12 & 9) { s->tcp_flags |= tcph.half12 & 9;  lro_flush_session(s); }   /* FIN or PSH */
    return;
}
if (!lro_tcp_check(iph, &tcph.half12, len)) goto to_host;
start:
if (tcph.half12 & 9) goto to_host;
lro_create_session(s, mtd, &iph.tot_len, tcph, len);  return;
to_host:
class_send_mtd_to_host_port(mtd);
```

Helpers:

* `lro_tcp_check(iph, &flags, len)`: 0 unless `len != 0`, `ihl == 5`, ECN field `!= 3`,
  `(flags & 0xf6) == 0x10` (ACK set; SYN, RST, URG, ECE, CWR clear; FIN/PSH free). Data offset:
  compared with 5 and with 8 by the same `e1 2X` set-op; with the settled `setne` reading the
  result is 1 **only for data offset 5** (8, the timestamp layout, is tested but yields 0). The
  older sentence in `class_behaviour.md` ("5 or the one option layout") is too generous. If that
  sub-op were `seteq` the accepted value would be 8 instead; a single value either way.
* `lro_create_session(s, mtd, &tot_len, tcph, len)`: `tcp_data_offset` = distance from frame start
  to payload; `input_port = mtd.byte12`; `flags = mtd.half16`; `iph`/`tcph` = DDR addresses of the
  headers (`mtd.rx_next + (data & 0xff) + (hdr − data)`); `count = 1`; `mss = len`;
  `tcp_next_seq = seq + len`; `tcp_ack`, `window`, `tcp_flags` from the header;
  `total_ip_len = ip.tot_len`; `total_len = mtd.length`; `sg_num = 0`; `ddr_start = mtd.rx_next`;
  `ddr_offset = length + offset + (data & 0xff)`; `ddr_left = 2048 − ddr_offset`;
  `ddr_data[0] = dmem_packet_writeback(mtd)`; `ddr_len[0] = mtd.length` (the whole first frame);
  `mtd.rx_next = 0; __free_packet(mtd)`.
* `lro_flush_session(s)` (had no description): copies `(tcph − iph) + 20` header bytes from DDR to
  DMEM scratch `1024 + (iph & 7)`; `ip.tot_len = total_ip_len`; IP checksum recomputed
  (`ip_fast_checksum`); `tcp.ack = tcp_ack`, `tcp.window = window`, flags/offset half =
  `tcp_flags`; copies the headers back. The TCP checksum is not touched. Then for
  `i = 0 … sg_num−1`: `class_send_to_host_port(i, ddr_data[i], ddr_len[i], input_port,
  lro_pe_id | __swab32(2), flags, mss, tcp_data_offset)`; the last segment the same without the
  `2`; `count = 0`. `__swab32(2)` = `HIF_CTRL_RX_CONTINUED` of the GPL driver. Because the first
  argument is the segment index, only segment 0 takes the "extra 4 bytes" path of
  `class_send_to_host_port`: those two swapped halves are `struct hif_lro_hdr { data_offset, mss }`
  (the earlier label "SA handles / have_dmem" for that parameter does not fit this caller).
* `lro_timer_cb` and `lro_init`: as already written in `class_behaviour.md` (30 000 cycles → flush,
  12 500 000 → slot released); re-read, agree.

Properties that follow: two flows at most; up to 4 segments of ≤ 0x3fe0 bytes, each a chain of
2048-byte BMU2 buffers linked through their first word; the aggregate size limit ramps with the
flow (`count ≤ lcount / 128`, so during the first 127 packets of a flow every packet is flushed
alone); an out-of-order or unsuitable segment flushes the session and goes to the host alone.

## Head of util `M_rtp_receive` (`module_rtp_relay.c:753-866`) — re-check

Agrees with the "whole-body reading" in `util_behaviour.md` except for one control-flow slip
(the 20th of the second pass). The listing's order is:

```
id = m->half24;  flow = RTP_find_flow(id);  if (!flow) goto drop;
in = SOCKET_find_entry_by_id(m, id);        if (!in)   goto drop;
rtp = m->data + m->offset;
if (flow->Special_tx_active ? !m->byte22 : (flow->Special_tx_type == 3 && !m->byte22))
    if (!(m->half20 & 0x10) && rtp.ssrc == flow->last_SSRC && rtp.seq == flow->last_Seq &&
        rtp.ts == flow->last_TS && rtp[12..14] == "VPN") { RTP_send_packet_to_expt(m); return; }
ts_add = 0;  seq_add = 0;                      /* reached in EVERY other case */
if (rtp) { if ((rtp[0] & 0xc0) == 0x80) statistics(); else in->stats.num_malformed_pkts++; }
```

The document's `else if (rtp)` chain made the version test and `statistics()` look conditional on
`Special_tx_active && m->byte22`; in the code they run for every packet that is not handed to the
host by the probe. The rest of the head agrees line by line: save of the ingress socket
(`initial_takeover_done` + 128 bytes of `SocketStats` to `dma_addr`), egress lookup by
`flow->egress_socketID`, the `initial_takeover_done != 1` reset, the `takeover_resync` branch
(`TimeStampIncr == 0` → drop; `TSIncrMode` → `get_time`, `ts_add = 0`), and `!flow->state` → drop.
`in->word136` = `_tRTCPStats.num_malformed_pkts`, `byte196` = `initial_takeover_done`.

## LRO executed on the listing interpreter (2026-11-11, `../listing_lro.py`)

One TCP/IPv4 flow of 900 in-order segments (20-120 payload bytes, ACK number and window different
in each, PSH on about one in forty after the 300th and on the last) was fed to
`M_LRO_process_packet`, set up as the receive path leaves a frame: the whole frame in its own
2048-byte DDR buffer (`mtd.rx_next`), the first 112 bytes also in DMEM (`mtd+28` = end of that
copy). Around the listing: a DDR byte array, the EFET block as a three-register device
(`0xc1040004` = direction<<16 | length, `0xc1040008` / `0xc1040000` = the two addresses, the last
write starts the copy), and stubs for the three exits only (`class_send_to_host_port`,
`class_send_mtd_to_host_port`, `__free_packet`). Session table, sequence and flag tests, the
ramp, `dmem_packet_writeback`, `class_mtd_copy_to_ddr`, the DDR-to-DDR copies and the header
rewrite in `lro_flush_session` all ran from the listing.

Result (checked against TCP/IP rules, not against this document): 335 deliveries to the host -
332 through `lro_flush_session`, 3 packets alone - carry the 63 338 payload bytes exactly once
and in order; every delivered frame has `tot_len` equal to its size, a valid IPv4 header
checksum, the sequence number of its first byte, the ACK number and window of the last segment
merged into it, and PSH iff one of them had it. The `mss` argument equals the largest payload
merged; the other arguments were constant (segment index 0, input port, flags 0x0400, header
length 54). The TCP checksum is not recomputed (not checked here; the host is told to trust it).

The ramp is as described above: segments per delivery were 1 (129 times), 2 (65), 3 (42), 4 (36),
5 (26), 6 (18), 7 (19); the first delivery merging two segments is the 128th, and no aggregate
exceeded `lcount >> 7` + 1 segments. So a flow gets no aggregation at all for its first 127
segments and reaches 7-segment aggregates only near its 900th.

A fact about the PE that the run forced into the open: `efet_memcpy_any(dst, src, len)` copies
with plain byte loads/stores when `len <= 4` and `dst` is not word-aligned, and
`memcpy_ddr_to_ddr_unaligned` calls it with a DDR destination - the code stores to DDR addresses
directly, without the EFET block (the interpreter counted these stores; the same goes for the
buffer-chain word written at `module_lro.c` when a segment outgrows its buffer, not reached by
this run). So DDR is in the PE's own address space and EFET is the fast path, not the only one.

Second scenario (same day): three interleaved flows of 330 segments each, A and B first, C
joining after ten segments of each, and two pairs of neighbouring segments swapped in A (arrivals
250/251 and 300/301). Rule checked per flow: the deliveries, in order, consist of whole original
segments in arrival order, each delivery covering consecutive arrivals contiguous in sequence
space, with the first one's sequence number and the last one's ACK/window.

| flow | via `lro_flush_session` | of these, merging several | alone |
|---|---|---|---|
| A (reordered twice) | 215 | 87 | 4 |
| B | 215 | 89 | 1 |
| C (third flow) | 0 | 0 | 330 |

No inconsistency in any of the 765 deliveries. So: the two sessions are independent; a third
flow gets no aggregation at all while both slots are taken (every one of its segments goes to the
host alone - and the slots are only released by the 12 500 000-cycle timer); a segment that does
not continue the sequence makes the firmware flush what it holds first and then pass that segment
alone, so the host sees everything in arrival order and nothing is merged across a gap.

Third scenario (same day): one flow of 2300 segments of 600-1460 payload bytes (3 109 011
bytes), with the BMU2 allocate register (`0xc0250030`) modelled as a source of fresh 2048-byte
buffers. The host side of the bench reads each segment the way the code lays it out: to the end
of its buffer, then through the buffers linked by their first word, 1792 bytes each from offset
256; segments of one aggregate are the calls of `class_send_to_host_port` up to the first one
without `__swab32(2)` in the control argument.

Result: 445 deliveries, the byte stream intact and in order, every header consistent (same rule
as the first scenario). The largest aggregate is 25 515 bytes = 18 original segments. 1435
buffers were allocated and exactly 1435 chain links were followed when reading the deliveries
back; 390 aggregates left as one host segment, 55 as two (the 0x3fe0 = 16 352-byte limit per
segment starts a second one). The PE code made 1456 direct stores to DDR in this run - the chain
words plus the short unaligned tails.

Not covered: three or four host segments in one aggregate and the flush at the fourth's limit
(needs a flow of roughly 6000 segments) and `lro_timer_cb`.

### Host headers, cross-checked with the GPL driver's structures (2026-11-11)

In the third scenario `class_send_to_host_port` and `send_to_host_port` now run from the listing
(the stub moved one level down, to `send_to_output_port`), and the header bytes they write in
front of each host segment are decoded with the declarations of
`drivers/net/ethernet/freescale/pfe/pfe_hif.h` (little-endian host): `struct hif_hdr { u8
client_id; u8 qNo; u16 client_ctrl; u16 client_ctrl1; }`, `struct hif_lro_hdr { u16 data_offset;
u16 mss; }`, `ctrl = client_ctrl1 << 16 | client_ctrl`. All 500 headers decode consistently:

| field | value written | meaning |
|---|---|---|
| `client_id` | the input port of the flow | which Ethernet client gets it |
| `qNo` | 2 | the LRO receive queue (the driver's `EMAC_RXQ_CNT` is 3, so queue 2 exists) |
| `ctrl` bit 1 | set on every segment of an aggregate but the last | `HIF_CTRL_RX_CONTINUED` |
| `ctrl` bit 2 | set iff the receive path's flag 0x0200 was on the first packet | `HIF_CTRL_RX_CHECKSUMMED` |
| `ctrl` bit 26 | set on the first segment only | no name in the 6.18 driver; marks "4 more bytes follow" |
| `hif_lro_hdr` | first segment only: `data_offset` = 54, `mss` = the largest payload merged | |
| header length | 10 bytes on the first segment, 6 on the others | |

`send_to_output_port` is called with PHY 3 and queue 5; the driver's own comment in
`pfe_hw_lib.c` ("Set TMU-3 queue 5 (LRO) in no-drop mode") names the same queue. The headers and
the data are sent as one unit: the DDR address handed over is the data address minus the header
length.

What this means for the 6.18 driver, which leaves LRO off on purpose (`pfe_hif.c`, `pfe_eth.c`
header comments): to turn `lro_enable` on it would need (1) to accept bit 26 and skip the 4-byte
`hif_lro_hdr`, (2) to reassemble segments marked `RX_CONTINUED`, (3) to follow 2048-byte buffer
chains (first word = next buffer, data from +256), which is the "page mode" the port dropped,
and (4) to hand the result to the stack as GSO with `gso_size = mss`, the TCP checksum being
stale. None of that exists today, so enabling the firmware switch alone would corrupt receive.
