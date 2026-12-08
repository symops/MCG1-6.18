# CLASS PE firmware (`class_c2000.elf`) — behavioural description (in progress)

Written 2026-11-10 from the decoded listing (`full_disassembly_annotated.txt`, viewer `show_fn.py`).
Sources: the firmware binary, its symbol table and DWARF, and the encoding model in
`ISA_FINDINGS.md`. No vendor source was used. Marks: **[S]** statement level, **[O]** outline,
**[ ]** not read yet. The file has 139 functions; all are named below; see "What is still in outline" at the end.

**Bridge and multicast entries (2026-11-11):** the scratch entry `e` of `M_BRIDGE_process_packet` now carries the members of `_tL2Bridge_entry` (`next`, `ethertype`, `input_vlan`, `output_vlan`, `session_id`, `output_itf` and the bit-fields at +44: `pkt_priority:8`, `vlan_priority:3`, `vlan_priority_mark:1`, `sa_wc:1`, `qmod:1`, `input_interface:8`), and the one of `M_MC4_process_packet` those of `_tMC4Entry` (`src_addr`, `dst_addr`, `mcdest.src_mask_len`, `.num_listeners`, `.queue_base`, `.flags`). The four bridge masks used by the code fall exactly on the DWARF bit-fields.

**Multicast listeners (2026-11-11):** `mcdest.listeners[]` is `MCListener[4]` (12 bytes each: `itf`, `timer`, `output_index`, `output_port`, `shaper_mask`, `family`), starting at +28 in `_tMC4Entry` and at +52 in `_tMC6Entry` (whose `src_addr[4]` / `dst_addr[4]` are at +12 / +28 and `mcdest` at +44 — the "+24" between the two functions). An entry therefore has at most four listeners. Checked in the listing of `M_MC4_process_packet` (2026-11-11): the family is read once, from `listeners[0]` (`lbu [e+39]`, the only access to that offset in the function), before the replication loop — `family == 1` selects ethertype `0x86dd`, anything else `0x0800` — while the loop steps a listener pointer by 12 and takes interface, output port and shaper mask per listener. So every copy gets the L2 type of the first listener; mixed-family listener lists are not handled (as coded). `1` = IPv6 is the same convention as the tunnel record's outer-family byte.

**Parser and interface records (2026-11-11):** `hw.parseFlags` / `hw.vlanid` are members of `_hwparse_t`; an output interface pointer `itf` points at a `struct physical_port` (`itf` = `{ phys, type, index }` in its first 8 bytes, then `mac_addr[6]` at +8 and `id` at +14, the value that goes into `mtd.output_port`) or, for PPPoE, at a `_tPPPoE_Info` whose `sessionID` is at +22.

**Security associations (2026-11-11):** the first 40 bytes of the class `_tSAEntry` are a ready outer header, `tunnel` = `union { ipv4_hdr_t ip4; ipv6_hdr_t ip6; }`; `sa.ip4.` / `sa.ip6.` below are its members (`TypeOfService`, `TotalLength`, `Flags_FragmentOffset`, `Protocol`, `HeaderChksum`; `Version_TC_FLHi`, `FlowLabelLo`, `TotalLength`, `NextHeader`). The values written — protocol 4 or 41 by the inner family, DF copied unless `sa.flags & 4`, TOS / traffic class copied from the inner header — agree with the field names.

**Receive header, transmit descriptor, transmit header (2026-11-11):** DWARF names — `class_rx_hdr_t { next_ptr, length, phyno, status, status2 }` (what this text called the "status halfword" is `phyno`, the number of the PHY the packet came from: 0-2 GEM, 3 host, 4 MSP, bit 15 = returned by UTIL; the parser flags are `status`); `class_tx_desc_t { num_cpy, dma_len, src_addr, dst_addr }`; and the 6-byte header written by `tx_hdr_add` is `class_tx_hdr_t { start_data_off, start_buf_off, pkt_length, act_phyno, queueno }` — the high nibble of `act_phyno` is the "action", where the transmit-checksum request (0x40) travels. The multicast per-copy record is `class_tx_hdr_mc_t` (the same six bytes, then `src_mac_msb`, `src_mac_lsb`, `vlanid`).

**Result header from UTIL (2026-11-11):** the 16 bytes UTIL appends are `lmem_trailer_t` in both images' DWARF, with identical layout: `packet_type`, `offset`, `mtd_flags`, then a 12-byte union — `ipsec` (`ipsec_info_out`: `flags`, `sa_adj_len`, `proto`, `sa_handle[2]`, `sa_op`, `l2hdr_len`, `adj_dmem`), `relay` (`relay_info_out`: `l4offset`, `socket_id`, `update`, `payload_diff`), `frag` (`frag_info_out`: `l3offset`). Types 0 / 2 / 7 use the three views in that order.

**Connection entries (2026-11-11):** `ct.` fields now carry the DWARF members of `_tCtEntry` — `twin_Saddr/Daddr/Sport/Dport`, `status`, `hSAEntry[2]`, and the bit-fields of the QoS halfword at +64 (`set_vlan_pbits:1`, `dscp_mark_value:6`, `dscp_mark_flag:1`, `vlan_pbits:3`, `queue:5`, MSB first), which match the masks and shifts the code uses.

**Metadata fields (2026-11-11):** the remaining positional `mtd.byteNN` / `halfNN` names were replaced by the DWARF members of the class `tMetadata` — `input_port`, `output_port`, `queue`, `flags` and the views of its `priv` union: `sec.` (`sec_path`, with `sec_pe.l2len[]`, `.output_port`, `.queue`), `input.itf_index`, `mcast.` (`mdma_transit`), `socket.` (`socket_info`).

**Field names (2026-11-10, late):** where possible the text uses the member names of the image's own DWARF (`dwarf_structs_class.txt`: `tMetadata`, `_tSockEntry`, `_tTnlEntry`, `_tNATPT_Entry`, `_tFppGlobals`, …). In this naming the socket's `Saddr`/`Sport` are the remote side and `Daddr`/`Dport` the local side, `SocketType` is 0 (forwarded), 1 (host) or 2 (MSP), `itf->flags`/`itf->next` of the pseudo-code are DWARF `itf.type`/`itf.phys`, and `tMetadata.rx_next` (+24) is used as the DDR buffer address (`mtd->ddr` below). Older paragraphs may keep positional names; the mapping is at the end of `data_structures.md`.

**Comparison caveat (correction of 2026-11-10, late):** condition codes 2 and 3 were swapped
in the decoder until this point — code 2 is "greater than" (`bgt`/`bhi`), code 3 is "greater
or equal" (`bge`/`bhs`). Wherever a paragraph below (or in `ISA_FINDINGS.md`) says "≥ N" or
"> N" for a threshold taken from one of those two branch kinds, the boundary case may be off
by one in the text; the regenerated listing is authoritative. Known instances: RX status
values 0-2 (not 0-1) are the three GEM ports; `tx_hdr_add` and the padding rule test
`port > 2` and `len + 8 > 72`; `efet_memcpy` treats addresses above `0x1fff` as DDR.

**Destination caveat (2026-11-10, late):** until the same date the viewer dropped the
destination register of three-address forms (`e0 0X` / `e4 XX` leaders: add, sub, or, and,
shifts). Paragraphs written before that may name the wrong register as the result of such an
operation, and may show a post-increment access `[rB]+n` as a plain access at offset `n` (the
listing text lacked the post-increment form until the same date); the regenerated
`full_disassembly_annotated.txt` is authoritative.

## Packet path

```
class_scheduler
  ├─ pe_request_handler            host "copy PE memory" request (msg_mbox)
  ├─ M_RX_process_packet           one RX buffer per call, 4 buffers round-robin
  │    ├─ (GEM port)  pfe_icc → __M_RX_process_packet → _M_Rx_put_channel | _M_Rx_no_ff
  │    ├─ (from UTIL) M_IPV4_process_packet | RXFromUtilChannel[type]
  │    ├─ (from host) control header → __M_RX_process_packet | M_EXPT_rx_process_packet
  │    └─ (status 4)  M_MSP_rx_process_packet
  └─ lro_timer_cb                  when lro_enable

_M_Rx_put_channel  (L2 demux on the hardware parser word)
  ├─ M_BRIDGE_process_packet       not IP / not for us
  ├─ M_VLAN_process_packet         tag → vlan_cache → same handler table
  └─ gFppGlobals.handler[n]        0 IPv4, 1 IPv6, 2 PPPoE, 3 MC4, 4 MC6

M_IPV4_process_packet → CT4_lookup → NAT/TTL/checksum → L2 re-encapsulation
  ├─ M_pppoe_encapsulate / M_vlan_encapsulate / M_TNL_OUT_process_packet
  ├─ M_IPS_OUT_process_packet / M_ipsec_prefragment_outbound / M_IPS_IN_process_packet
  ├─ IPv4_fragment_packet, M_LRO_process_packet, socket_output_channel[type]
  └─ M_EXPT_process_packet         everything the fast path refuses (to the host)

M_PKT_TX_process_packet → tx_hdr_add → TX descriptor → TX kick
```

## Data

| Object | Role |
|---|---|
| `pe_status` | word 4 heartbeat, word 8 RX count, word 12 TX count |
| `msg_mbox` / `sync_mbox` | host request (dst, src, len, pending/ack) / stop handshake |
| `mtd` (global `tMetadata`) | the packet being processed; fields per DWARF |
| `class_rx_hdr_addr[4]`, `class_tx_desc_addr[4]`, `regMask[4]`, `pbuf_i` | per-buffer RX header, TX descriptor, ack/kick bit, current buffer |
| `gFppGlobals` | byte 84 = fast-forward enable; words 16-20 = module handler table |
| `RXFromUtilChannel[]`, `socket_output_channel[]` | function-pointer tables |
| `vlan_cache[16]`, `bridge_cache[256]` | hash heads (entries in DMEM / DDR) |
| `class_route_table_base`, `class_route_table_hash_mask` | connection table in DDR, 128-byte buckets |
| `phy_port[]` (16-byte records), `L2bridge_enabled[]` (32-byte records) | per-port configuration |
| `DSCP_to_Q`, `DSCP_to_Qmod`, `CTRL_to_Q`, `g_qos_enable` | queue selection |
| `stats`, `gFpStatFeatureBitMask`, `icctab` | counters, feature bits, ingress-congestion thresholds |

Hardware parser word `mtd.hwparse->word12`: bit 1 VLAN-tagged, bit 2 PPPoE, bit 4 multicast,
bit 5 IPv4, bit 6 IPv6, bits 11-12 "flow hash valid", bit 30 bridge; `word20 & 0xfffff` = flow hash.

CBUS registers: `0xc1020008` RX acknowledge, `0xc102000c` TX kick, `0xc1020020`/`24` BMU counters,
`0xc100000c` timestamp, `0xc0320234`/`38` route-table size and base.

## Functions

`class_scheduler` **[S]**: `for(;;) { pe_status[4]++; if (msg_mbox[12] & 1) msg_mbox[12] =
pe_request_handler() << 16; if (sync_mbox[0]) sync_mbox[4] = 1; else { sync_mbox[4] = 0;
if (*RXREG & regMask[pbuf_i]) M_RX_process_packet(); } if (lro_enable) lro_timer_cb(); }`

`class_init` **[S]**: PE id; `gFppGlobals.FG_ff_enable = 1`; route table base = `*(0xc0320238)` (`CLASS_ROUTE_TABLE_BASE` in the host driver) and mask = `(1 << (*(0xc0320234) >> 16)) − 1` (`CLASS_ROUTE_HASH_ENTRY_SIZE`, hash bits in bits 23-16); `*(0xc1040010) = 3`; `gIPv6Ctx[0] = 1`; handler
table (IPv4, IPv6, PPPoE, MC4, MC6); `RXFromUtilChannel[0] = M_IPsec_inbound_process_from_util`,
`[2] = M_IPV4_process_rtp_from_util` (word index; `gFppGlobals.FG_RxOutputChannel[0..4]` is the handler table); `phy_port[i].itf.type = 0x81`, `phy_port[i].id = i` for the five ports (DWARF `physical_port`); `pfe_expt_queue_init()`, `pfe_icc_init()`,
`lro_init()`.

`pe_request_handler` **[S]**: `(dst, src, len)` from `msg_mbox`; 1 if alignments differ; unsigned
range ladder against DMEM (end `≤ 0x2000`), DDR (`0x20000 … 0x8600_0000`; the lower bound is `> 0x1ffff`, corrected 2026-11-10 when the `e3` leader of `li` was found to carry immediate bit 16) and PE-local windows →
2/3 on error; copies with `efet_memcpy` and/or DMEM `memcpy` through a 128-byte stack bounce
buffer; 0 on success.
Re-checked line by line 2026-11-10 (agrees); the ladder written out, with `DMEM` = end ≤ `0x2000`,
`DDR` = start > `0x1ffff` and end ≤ `0x8600_0000`, `W1` = start > `0xc02f_ffff` and end ≤
`0xc031_0000`, `W2` = start > `0xc300_ffff` and end ≤ `0xc301_8000`:
```
pe_request_handler():
    dst = msg_mbox[0];  src = msg_mbox[4];  len = msg_mbox[8];  buf = 8-aligned stack area (136 bytes reserved) + (src & 7);
    if ((src & 7) != (dst & 7)) return 1;
    src DMEM:  dst DDR  -> efet_memcpy(dst, src, len);                                   else return 2;
    src DDR:   dst DMEM -> efet_memcpy(dst, src, len);
               dst W1   -> efet_memcpy(buf, src, len);  efet_memcpy(dst, buf, len);
               dst W2   -> efet_memcpy(buf, src, len);  memcpy_aligned(dst, buf, len);    else return 2;
    src W1:    dst DDR  -> efet_memcpy(buf, src, len);  efet_memcpy(dst, buf, len);       else return 2;
    src W2:    dst DDR  -> memcpy_aligned(buf, src, len);  efet_memcpy(dst, buf, len);    else return 2;
    any other src: return 3;
    return 0;
```
One end of every request is therefore DDR. `len` is not compared with the size of the bounce
buffer (as coded; the host side decides the request size).

`M_RX_process_packet` **[S]**: fill `mtd` from `class_rx_hdr_addr[pbuf_i]` (data = hdr − 80,
offset 96, length, status, timestamp, hwparse); classify on the status halfword (see path);
on exit `*0xc1020008 = regMask[pbuf_i]; pbuf_i = (pbuf_i + 1) & 3`.
Whole body at statement level (2026-11-10, regenerated listing; capitalised names are from the
GPL host driver). `hdr` = the 16-byte receive header in front of the packet window
(`+0` DDR address, half `+4` length, half `+6` status, word `+8` parser flags), `p = hdr + 16`:
```
pe_status[8]++;
hdr = class_rx_hdr_addr[pbuf_i];
mtd = { data = hdr - 80, offset = 96, length = hdr.length, input_port = (u8)hdr.phyno, pbuf = pbuf_i,
        ddr = hdr.next_ptr, rx_status = hdr.status, hwparse (+20) = (hdr & ~0xff) + 16,
        rx_dmem_end = p + min(hdr.length, 112),                    /* end of the data present in DMEM */
        time (+32) = *(0xc100000c) + max_cycle_count + 1, word12 = word16 = 0 };
st = hdr.phyno;
if (st <= 2 && !(hdr.status & 0x1001_0000)) {                 /* a GEM port, no parser error */
    mtd.length -= 4;                                         /* FCS */
    if (((*(0xc1020020) & 0xffff) < icctab[0] || (*(0xc1020024) & 0xffff) < icctab[4])   /* buffers running low */
        && pfe_icc(st, p) == 1) free_packet(&mtd);           /* droppable under congestion */
    else __M_RX_process_packet();
} else if (st & 0x8000) {                                    /* returned by the UTIL PE */
    mtd.input_port = (st >> 11) & 0xf;                       /* the original input port comes back here */
    mtd.rx_dmem_end -= 16;  mtd.length -= 16;
    q = (old word28 - 13) & ~3;                              /* result header appended by UTIL */
    mtd.offset = 96 + q.offset;  mtd.flags = q.mtd_flags;
    if (q.packet_type == 7) { mtd.offset += q.frag.l3offset;  mtd.length -= q.frag.l3offset;  M_IPV4_process_packet(&mtd); }
    else RXFromUtilChannel[q.packet_type](&mtd);                       /* 7 entries, only [0] and [2] set; no check (README item 20) */
} else if (st == 3) {                                        /* from the host: struct hif_hdr at p */
    mtd.data = hdr - 74;  mtd.length -= 6;  mtd.input_port = 5;
    if (p[0] > 5) { free_packet(&mtd); goto out; }
    mtd.output_port = p[0];  mtd.queue = p[1];  ctrl = p[2..5];           /* client_id, qNo, client_ctrl:client_ctrl1 */
    if (ctrl & __swab32(4))    mtd.flags |= 0x100;                        /* HIF_CTRL_TX_CHECKSUM */
    if (ctrl & __swab32(0x80)) {                                          /* HIF_CTRL_TX_IPSEC_OUT: two SA handles follow */
        mtd.flags |= 0x800;  mtd.sec.sec_sa_h[0] = p[6..7];  mtd.sec.sec_sa_h[1] = p[8..9];  mtd.data = hdr - 70;  mtd.length -= 4;
    } else if (ctrl & (__swab32(8) | __swab32(16))) {                     /* HIF_CTRL_TX_TSO / TSO6: struct hif_tso_hdr */
        mtd.data = hdr - 62;  mtd.length -= 12;
        ip = mtd.data + 96 + swab16(p[6..7]);                             /* ip_off */
        if (ctrl & __swab32(16)) ip6.payload_len = swab16(p[10..11]);     /* ip_len */
        else { ip.check = 0;  ip.id = swab16(p[8..9]);  ip.tot_len = swab16(p[10..11]);
               ip.check = ip_fast_checksum(ip, ip[0] & 0xf); }
        tcp = mtd.data + mtd.offset + swab16(p[12..13]);                  /* tcp_off */
        tcp.seq = __swab32(p[14..17]);                                    /* tcp_seq */
        if (!(ctrl & __swab32(32))) tcp.half12 &= 0xfff6;                 /* not HIF_CTRL_TX_TSO_END: clear FIN and PSH */
    }
    if (p[0] != 3) M_EXPT_rx_process_packet(&mtd);                        /* host addressed a port: straight out */
    else {                                                                /* client 3: classify as if received */
        hw = mtd.hwparse;  hw.parseFlags &= ~0x10;
        if (ctrl & __swab32(64)) hw.parseFlags |= 0x0100_0000;                /* HIF_CTRL_TX_OWN_MAC */
        mtd.input_port = mtd.output_port = ((__swab32(ctrl) >> 8) + 3) & 0xff;      /* VAP id + 3 */
        __M_RX_process_packet();
    }
} else if (st == 4) { mtd.input_port = 6;  M_MSP_rx_process_packet(&mtd); }
else free_packet(&mtd);
out:
*(0xc1020008) = regMask[pbuf_i];  nop;  pbuf_i = (pbuf_i == 3) ? 0 : pbuf_i + 1;
```
Every control bit tested on the host-transmit path is one of the driver's `HIF_CTRL_TX_*`
values (4, 8, 16, 32, 64, 0x80), and the fields read for segmentation are the members of its
`struct hif_tso_hdr` in order (`ip_off`, `ip_id`, `ip_len`, `tcp_off`, `tcp_seq`) — the host
values are little-endian and are swapped here. The firmware therefore *does* implement the
receiving side of TSO: it patches IP id / length / checksum and the TCP sequence number of each
pre-cut segment and clears FIN/PSH on all but the last.

`__M_RX_process_packet` **[S]**: queue from the parser's VLAN priority; bridge bit →
`M_BRIDGE_process_packet`; per-port RX statistics; `gFppGlobals.FG_ff_enable ? _M_Rx_put_channel :
_M_Rx_no_ff`.
`M_EXPT_rx_process_packet(mtd)` **[S]** (74 bytes; a packet the host addressed to a port): `mtd.flags |= 0x10` (marks "came from the host" — this is the bit that makes later failure paths call `free_packet` instead of sending the packet back to the host); `if (mtd.flags & 0x800) { if (M_expt_ipsec_parser(mtd) == 0) M_IPS_OUT_process_packet(mtd); else free_packet(mtd); }` `else if (!SOCKET_expt_match(mtd)) M_PKT_TX_process_packet(mtd);`

`_M_Rx_put_channel` re-checked against the regenerated listing (2026-11-10): `mtd.input.itf_index = phy_port[input_port].byte5`; bridge unless `(hw.parseFlags & 0x0100_0010) != 0` and `(hw.parseFlags & 0x60) != 0`; otherwise strip 14 bytes and dispatch as described below (`gFppGlobals[16 + n]`, `n = mc ? 3 + v6 : pppoe ? 2 : v6`).

Statement level (2026-11-10): `hw = mtd.hwparse`;
`if (hw.parseFlags & 2) mtd.queue = hw.vlanid >> 13;` (VLAN priority);
`if (hw.parseFlags & 0x4000_0000) { M_BRIDGE_process_packet(&mtd); return; }`;
`if (!(hw.parseFlags & 0x8000_0000)) mtd.flags |= 0x200;` — the parser's top bit clear means the
checksums were verified, and flag `0x200` is what later becomes `HIF_CTRL_RX_CHECKSUMMED` for
the host; `if (gFpStatFeatureBitMask & 2) { stats.word[port + 10]++; stats.u64[port] += mtd.length; }`;
then `gFppGlobals.FG_ff_enable ? _M_Rx_put_channel(&mtd) : _M_Rx_no_ff(&mtd)`.

`_M_Rx_put_channel` **[S]**: interface index from `phy_port`; not-IP or not-for-us →
bridge; strip Ethernet; VLAN → `M_VLAN_process_packet`; else `handler[mc ? 3 + v6 : pppoe ? 2 : v6]`.

`M_VLAN_process_packet` **[S]**: `vid` hash `(v ^ v >> 8) & 15` → `vlan_cache` chain (match VlanId
and interface) → RX statistics, strip tag, store priority bits, same handler selection; miss →
`M_EXPT_process_packet`.
Re-checked line by line 2026-11-10 (no change of substance): chain links are the `list` members (`entry = link − 8`); a hit needs `e.VlanId == vid` and `e.itf.phys->index == mtd.priv.input.itf_index` (`+44`); then `mtd.itf_index = e.itf.index`; with statistics bit `0x40` `e.total_packets_received++`, `e.total_bytes_received += length`; `offset += 4; length −= 4`; `mtd.vlan_pbits = TCI >> 13`; dispatch through `gFppGlobals.FG_RxOutputChannel[n]`, `n = mc ? 3 + v6 : pppoe ? 2 : v6` from `hwparse.parseFlags` bits 4, 6, 2.

`M_BRIDGE_process_packet` **[S]**: L2 parse (0x8100, 0x8864); two hash chains in `bridge_cache`
(entries copied from DDR to scratch); hit → queue, VLAN strip/insert/rewrite, tunnel or
`M_PKT_TX_process_packet`; miss → control-protocol queue (PPP LCP/PAP/CHAP/IPCP, PPPoE discovery,
ARP, EAPOL) and `M_EXPT_process_packet`.
Head, lookup and miss path at statement level **[S]** (2026-11-10, read line by line; `p` = frame
start, `e` = the scratch copy at `0x400 + 128·pbuf_i` that every chain element is read into with
`efet_memcpy(e, ddr, 72)`, `next` = `e.next`):
```
tagged = (mtd->flags & 0x10) ? be16(p + 12) == 0x8100 : mtd->hwparse->parseFlags & 2;      /* host frames are parsed here */
if (tagged)                { tci = be16(p + 14);  prio = tci & 0xe000;  vid = tci & 0xfff;  et = be16(p + 16);  sid = 0; }
else { et = be16(p + 12);    prio = 0;  vid = 0xffff;  sid = (et == 0x8864) ? be16(p + 16) : 0; }
port = mtd->input_port;
if (!L2bridge_enabled[port].byte1) goto miss;

s = be32(p) + be32(p + 4) + be32(p + 8);  h = s + (s >> 16) + port + et;  h = (h ^ (h >> 8)) & 0xff;     /* 1: both MACs + ethertype */
for (each e in bridge_cache[h])
    if (TESTEQ_MACADDR2(p, e + 20) && e.ethertype == et && e.input_vlan == vid &&
        (et != 0x8864 || e.session_id == 0 || e.session_id == sid)) goto hit;

h = be16(p) + be16(p + 2) + be16(p + 4) + port;  h = (h ^ (h >> 8)) & 0xff;                              /* 2: destination MAC only */
c1 = c2 = 0;
for (each e in bridge_cache[h]) {
    if (e.sa_wc) {                                    /* entry without a source address */
        if (dst MAC != e[20..25]) continue;
        if (e.ethertype == 0) { if (e.input_vlan == vid) c2 = e; }          /* any ethertype */
        else if (e.ethertype == et && e.input_vlan == vid && (et != 0x8864 || e.session_id == 0 || e.session_id == sid)) goto hit;
    } else if (e.ethertype == 0 && TESTEQ_MACADDR2(p, e + 20) && e.input_vlan == vid) c1 = e;                    /* both MACs, any ethertype */
}
e = c1 ? c1 : c2;  if (e) goto hit;

miss:
    q = 0;
    if (et == 0x8864) { ppp = be16(p + (tagged ? 24 : 20));
                        if (ppp == 0xc223 || ppp == 0xc023 || ppp == 0xc021 || ppp == 0x8021) q = CTRL_to_Q; }
    else if (et == 0x8863 || et == 0x0806 || et == 0x888e) q = CTRL_to_Q;
    mtd->queue = q;  M_EXPT_process_packet(mtd);  return;
```
Recorded as coded: the candidates `c1` / `c2` of the second lookup are pointers to the one
scratch copy, and the walk goes on reading later chain elements into it — so when a wildcard
entry is not the last element of its chain, the hit path works on the fields of whichever
element was read last. In the tagged case the PPPoE session id is not read (`sid = 0`), so a
tagged PPPoE frame matches only entries with `half38 == 0`.
Hit path re-read from the regenerated listing (2026-11-10, statement level; `e` = bridge entry
copy, `eth` = frame start, `tci` = the priority bits saved from the received tag):
```
mtd->queue = (e.pkt_priority == 0xff) ? tci >> 13 : e.pkt_priority;
vid = e.output_vlan;                                           /* 0xffff = "untagged on output" */
if (frame is tagged) {
    if (vid == 0xffff) {                                  /* strip: MAC pair moves 4 bytes up */
        if (e.sa_wc) { COPY_MACADDR2(tmp /* on the stack */, eth);  COPY_MACADDR2(eth + 4, tmp); }
        else                          COPY_MACADDR2(eth + 4, e + 20);
        mtd->offset += 4;  mtd->length -= 4;
    } else {                                              /* rewrite the TCI in place */
        if (!e.vlan_priority_mark) tci = e.vlan_priority << 13;
        eth.half14 = vid | tci;
    }
} else if (vid != 0xffff) {                               /* insert a tag: MAC pair moves 4 bytes down */
    if (e.sa_wc) { COPY_MACADDR2(tmp, eth);  COPY_MACADDR2(eth - 4, tmp); }
    else                          COPY_MACADDR2(eth - 4, e + 20);
    eth.half8 = 0x8100;
    if (!e.vlan_priority_mark) tci = e.vlan_priority << 13;
    eth.half10 = vid | tci;
    mtd->offset -= 4;  mtd->length += 4;
}
if (e.qmod)                               /* DSCP-aware queue */
    mtd->queue += DSCP_to_Qmod[ IPv4 ? tos >> 2 : IPv6 ? (first halfword >> 6) & 0x3f : skip ];
itf = e.output_itf;
if (itf->flags & 8) { mtd[+44] = itf;  M_TNL_OUT_process_packet(mtd); }
else                { mtd->output_port = itf->id;  M_PKT_TX_process_packet(mtd); }
if (gFpStatFeatureBitMask & 0x10) (*(e.dma_addr))[pe_id + 12]++;     /* per-PE hit counter in the DDR entry: _tL2Bridge_entry.total_packets_transmitted[pe_id] (+48, U32[6]), written through dma_addr (+4); named 2026-11-11 */
```
`COPY_MACADDR2` copies the 12-byte address pair; entry flag `0x0008_0000` = keep the frame's
own addresses (else they come from `e + 20`), `0x0010_0000` = keep the received priority,
`0x0004_0000` = add the DSCP queue offset. The miss path classifies control protocols by the
PPP protocol field (`0xc223`, `0xc023`, …) as described above.

`CT4_lookup`, `M_IPV4_process_packet` — one-paragraph summary (the statement-level listing follows it): header
checks, connection lookup by parser hash, NAT rewrite of addresses/ports with checksum deltas,
TTL, keep-alive, priority/DSCP remark, IPsec in/out, local sockets, LRO, interface chain
(PPPoE bit 2, VLAN bit 1, tunnel bit 3), Ethernet header, exception tail via `DSCP_to_Q`.

`CT4_lookup(mtd, ip)` and `M_IPV4_process_packet(mtd)` — whole bodies at statement level **[S]**
(2026-11-10, from the final listing with DWARF names; this replaces the pointer to the archived
log above). `ct` = `_tCtEntry` copy in the per-buffer route area; in it `+16/+20` are the
addresses and `+8/+10` the ports the packet is matched on, `+32/+36/+40/+42` the values written
when the flow is NATed, `status` (`+66`) bits: `0x4` IPv6 entry, `0x10` NAT, `0x400` blocked,
`0x800` IPsec.
```
CT4_lookup(mtd, ip):                                   /* the header is assumed to be 20 bytes */
    hw = mtd->hwparse;
    if (!(hw->parseFlags & 0x1800) || (s32)hw->parseFlags < 0) return 0;      /* no usable hash from the parser */
    buf = (mtd->pbuf_i + 8) << 7;                      /* CLASS_ROUTEn area */
    e = class_route_table_base + ((hw->hash & class_route_table_hash_mask) << 7);
    do {
        efet_memcpy(buf, e, 100);  c = buf;
        if ((c->flags & 1) && !(c->status & 4) && c->Saddr == ip->saddr && c->Daddr == ip->daddr
            && c->Sport == ip.sport && c->Dport == ip.dport) {
            while (c->flags & 4) { d = c->dma_addr;  wait until !(d->flags & 4);  efet_memcpy(buf, d, 128); }
            return c;
        }
        e = c->list.next;
    } while (e);
    return 0;

M_IPV4_process_packet(mtd):
    ip = mtd->data + mtd->offset;
    if (mtd->length > ip->tot_len) mtd->length = ip->tot_len;                 /* drop link padding */
    if (ip[0] != 0x45 || (ip->frag_off & 0xbfff) || ip->ttl <= 1) goto expt;
    proto = ip->proto;
    if (proto == 50 || proto == 51) {                                         /* ESP / AH addressed to us */
        if (!(mtd->flags & 0x60)) clear mtd->priv;
        mtd->sec_proto = 0;  M_IPS_IN_process_packet(mtd);  return;
    }
    if (proto != 6 && proto != 17) goto expt;
    ct = CT4_lookup(mtd, ip);
    if (!ct) { hl = (proto == 6) ? 20 : 8;  goto local; }
    if (proto == 6 && (tcp.flags & 7)) goto expt;                             /* FIN, SYN or RST: the host sees it */
    if (mtd->flags & 0x60) {                                                  /* came out of inbound IPsec */
        if (!(ct->status & 0x800)) goto expt;
        for (i = 0; i < mtd->sec_sa_op; i++) if (mtd->sec_sa_h[i] != ct->hSAEntry[i]) goto expt;
    }
    if (mtd->length > ct->route.mtu && (ip->frag_off & 0x4000)) goto expt;    /* too big and DF */
    route = &ct->route;  r = -1;
    if ((ct->status & 0x800) && !(mtd->flags & 0x60)) {                       /* flow to be encrypted */
        clear mtd->priv;
        if (ct->status & 0x400) goto expt;
        mtd->sec_sa_h[0] = ct->hSAEntry[0];  if (ct->hSAEntry[0]) mtd->sec_sa_op = 0;
        mtd->sec_sa_h[1] = ct->hSAEntry[1];  if (ct->hSAEntry[1]) mtd->sec_sa_op = 1;
        mtd->sec_proto = 0;  mtd->sec_rt = route;
        r = M_ipsec_fragment_check(mtd);  if (r < 0) goto expt;
    }
    if (ct->status & 0x10) {                                                  /* NAT */
        if (proto == 6)            tcp.check = end_around(tcp.check + ct->tcp_udp_chksm_corr);
        else if (udp.check != 0)   udp.check = end_around(udp.check + ct->tcp_udp_chksm_corr);
        if (ct->twin_Saddr != ct->Daddr) ip->daddr = ct->twin_Saddr;
        if (ct->twin_Dport != ct->Sport) l4.sport  = ct->twin_Dport;
        if (ct->twin_Sport != ct->Dport) l4.dport  = ct->twin_Sport;
        if (ct->twin_Daddr != ct->Saddr) ip->saddr = ct->twin_Daddr;
    }
    ip->ttl--;  ip->check = end_around(ip->check + ct->ip_chksm_corr);        /* covers TTL and NAT in one constant */
    ct_keepalive(ct);
    if (ct->set_vlan_pbits) mtd->vlan_pbits = ct->vlan_pbits;
    if (ct->dscp_mark_flag) { old = ip->tos;  ip->tos = (ct->dscp_mark_value << 2) + (old & 3);
                                    ip->check = end_around(ip->check + fold(old + ~ip->tos)); }
    mtd->queue = ct->queue;
    if (r == 0) { M_IPS_OUT_process_packet(mtd);  return; }
    itf = route->itf;  len0 = mtd->length;
    if (r > 0) {                                                              /* fragment before encryption */
        l2_out(0x0800);
        M_ipsec_prefragment_outbound(mtd, ((len0 >> 1) + 40) & 0xfffc, mtd->length - len0, route->itf->type);
        return;
    }
    if (itf->type & 8) {                                                      /* tunnel interface */
        mtd->tnl_h = itf;  mtd->tnl_route = &ct->tnl_route;
        if (len0 <= route->mtu) M_TNL_OUT_process_packet(mtd);
        else for (m = IPv4_fragment_packet(mtd, ip, route->mtu, len0, itf->type); m; m = nx)
                 { nx = m->next;  M_TNL_OUT_process_packet(m); }
        return;
    }
    l2_out(0x0800);                                                           /* PPPoE / VLAN / Ethernet, dst MAC = route->dstmac */
    if (len0 <= route->mtu) M_PKT_TX_process_packet(mtd);
    else for (m = IPv4_fragment_packet(mtd, ip, route->mtu, len0, route->itf->type); m; m = nx)
             { nx = m->next;  M_PKT_TX_process_packet(m); }
    return;

local:                                                                        /* no connection entry */
    sock = SOCKET4_find_entry(ip->saddr, l4.sport, ip->daddr, l4.dport, proto, mtd);
    if (sock) {
        if (!sock->owner_type || sock->Saddr != ip->saddr) { free_packet(mtd);  return; }
        mtd->offset += 20 + hl;  mtd->length -= 20 + hl;
        mtd->socket.id = sock->SocketID;  mtd->socket.l3hdr = ip;  mtd->socket.l4hdr = ip + 20;
        socket_output_channel[sock->owner_type](mtd);  return;
    }
    if (proto == 6 && lro_enable) { mtd->lro.l3_hdr = ip;  mtd->lro.l4_hdr = ip + 20;  M_LRO_process_packet(mtd);  return; }
expt:
    mtd->queue = DSCP_to_Q[ip->tos >> 2];  M_EXPT_process_packet(mtd);
```
Notes: the size test against the route MTU is made on the *IP length before* the L2 header is
added; the fragmenter is called with that length as well. `end_around(x)` = 16-bit
one's-complement add (`x + 1` if it overflowed, as in `IPv4_send_rtp_packet`). The per-flow
`ip_chksm_corr` / `tcp_udp_chksm_corr` are precomputed by the host, so the fast path never
recomputes a checksum. `l2_out` is the sequence written out under `M_IPV6_process_packet`.

`M_vlan_encapsulate`, `M_vlan_br_encapsulate`, `tx_hdr_add`, `M_PKT_TX_process_packet`,
`send_to_host_port` (one-line summary; each has its own **[S]** block in this document): tag insertion, 6-byte TX header, TX descriptor, kick.

`M_vlan_encapsulate(mtd, vlan, ethertype, count)` **[S]** (90 bytes, 2026-11-10): `offset −= 4; length += 4; p = data + offset; p.half0 = (mtd.vlan_pbits << 13) | vlan.VlanId; p.half2 = ethertype;` — i.e. it writes the TCI and the *inner* ethertype in front of the payload (the `0x8100` in front of them is written by the Ethernet-header step that follows); `if (count && (gFpStatFeatureBitMask & 0x40)) { vlan.total_packets_transmitted++; vlan.total_bytes_transmitted += length; }`. The priority comes from the `vlan_pbits` bit-field of the metadata word at `+16` (`(word << 4) & 0xe000`), which older paragraphs describe as "priority bits from `mtd.flags`".

**[unreferenced in this build]** `M_vlan_br_encapsulate(mtd, vlan)` **[S]** (134 bytes, 2026-11-10; no description before) — the bridge-side variant that inserts a complete tag into a frame that already has its Ethernet header: the 12 address bytes are moved 4 bytes towards the start (six halfword moves), `offset −= 4; length += 4`, then `0x8100` is written at the new `+12` and the TCI `(mtd.vlan_pbits << 13) | vlan.VlanId` at `+14`; with statistics bit `0x40`, `vlan.total_packets_transmitted++` and `vlan.total_bytes_transmitted += length`.

`M_PKT_TX_process_packet(mtd)` — whole body at statement level **[S]** (2026-11-10, regenerated
listing; names in capitals are from the GPL host driver, see `data_structures.md`):
```
port = mtd->output_port;
if (port <= 2 && !g_qos_enable[port])       q = 0;                       /* GEM port without QoS */
else if (port != 3 && port != 4)            q = mtd->queue;
else {                                                                    /* to the host: prepend struct hif_hdr */
    q = mtd->queue ? 13 : 12;
    ctrl = (mtd->flags & 0x200) ? __swab32(4) : 0;                        /* HIF_CTRL_RX_CHECKSUMMED */
    in = mtd->input_port;
    if ((in == 3 || in == 4) && in == port) ctrl |= __swab32(8) | __swab32((in - 3) << 8);   /* WIFI_EXPT + VAP id */
    else                                    ctrl |= __swab32((port - 3) << 8);
    extra = 0;
    if (mtd->flags & 0x60) {                                              /* IPsec: pass the two SA handles */
        ctrl |= __swab32(16) | __swab32(0x0400_0000);                     /* HIF_CTRL_RX_IPSEC_IN */
        store mtd.sec.sec_sa_h[0], mtd.sec.sec_sa_h[1] (big-endian) at data + offset - 4;   extra = 4;
    }
    h = data + offset - extra;
    h[-6] = 3;  h[-5] = mtd->queue & 1;  h.half[-4] = ctrl >> 16;  h.half[-2] = ctrl;     /* client_id, qNo, client_ctrl, client_ctrl1 */
    n = extra + 6;  mtd->offset -= n;  mtd->length += n;
}
p = mtd->data + mtd->offset;
ddr = mtd->ddr + (p & 0xff) + mtd->ipsec_offset;                                /* same position in the DDR buffer */
if (mtd->output_port > 3) mtd->output_port = 3;
f = (mtd->flags & 0x100) ? 64 : 0;
if (mtd->output_port == 3 && mtd->length < 60) {                          /* pad host frames to 60 bytes */
    pad = 60 - mtd->length;  memset(p + mtd->length, 0, pad);  mtd->length = 60;  mtd->rx_dmem_end += pad;
}
n = tx_hdr_add(p, ddr, mtd->length, mtd->output_port, q, f);              /* bytes of TX header put in front */
d = class_tx_desc_addr[mtd->pbuf_i];                                      /* per-buffer transmit descriptor */
d.num_cpy = 1;  d.src_addr = p - n;  d.dst_addr = ddr - n;
d.dma_len = (mtd->rx_dmem_end - (p - n)) & 0xff;                                    /* bytes to take from the DMEM window */
if (d.dma_len > 0x80) { efet_memcpy(ddr - n + 128, p - n + 128, d.dma_len - 128);  d.dma_len = 0x80; }
*(0xc102000c) = regMask[mtd->pbuf_i];  nop;                               /* start the transfer for this buffer */
pe_status[12]++;
```
`mtd->rx_dmem_end` is thus the end of the valid data in the DMEM window, and the hardware copies at
most 128 bytes itself; anything beyond that is written to DDR by the firmware first. Host
queues 12 / 13 are selected by `mtd->queue == 0` / `!= 0`.

`tx_hdr_add(p, ddr, len, port, q, f)` **[S]** (68 bytes):
```
h = (port <= 2 && len + 8 <= 72) ? (p + len - 73) & ~7      /* short frame on a GEM port */
                                 : (p - 8) & ~7;
n = p - h;
h[0] = n;  h[1] = (ddr - n) & 0xff;  h.half2 = len;  h[4] = (f & 0xf0) | (port & 0xf);  h[5] = q;
return n;
```
The transmit header is 6 bytes at an 8-aligned address below the frame: distance to the frame,
low byte of the matching DDR address, frame length, flags|port, queue — the same layout as
the first six bytes of the multicast per-copy record. For a frame of at most 64 bytes on a GEM
port the header is placed so that header-to-end spans at least 73 bytes.

`dmem_header_writeback(mtd)` **[S]** (170 bytes, 2026-11-10; it had no description of its own): `p = data + offset; ddr = mtd.rx_next + (p & 0xff); q = (output_port <= 2 && !g_qos_enable[output_port]) ? 0 : mtd.queue;` pad a host-port (3) frame shorter than 60 bytes with zeros as in `M_PKT_TX_process_packet`; `n = tx_hdr_add(p, ddr, length, output_port, q, 0); efet_memcpy(ddr − n, p − n, mtd.rx_dmem_end − (p − n)); return ddr − n;` — i.e. it writes the transmit header and everything the DMEM window holds of the packet into the DDR buffer and returns the DDR address of the header (the value the fragmenters queue to `TMU_PHY_INQ_PKTPTR`). Unlike `M_PKT_TX_process_packet` it does not add `mtd.ipsec_offset` to the DDR address and does not start a hardware transfer.

`M_EXPT_process_packet(mtd)` **[S]** — packet to the host: undo the header stripping
(`offset = mtd.baseoff + 96`, `length` re-extended to the start of the frame); build the host
control header in front of the data: a flags word from `__swab32` bit constants (4 when
`mtd.flags & 0x200`; 8 and the port number `<< 8` when the packet came in on a host-side port and
goes back to it, otherwise the output port; 16 and `0x0400_0000…` when the parser's IP bits are
set, in which case the two 16-bit fields `mtd[+52]`, `mtd[+54]` are written as 4 extra bytes),
then the 6 header bytes `{port code 3, queue & 1, 16-bit field, flags >> 16}` at negative
offsets; `mtd.output_port = 5`; `mtd.queue` = 8 / 10 / 12 / 6 by input port (1, 2, 3-4, other),
plus 1 when the packet already had a non-zero queue; `data −= hdr; length += hdr`;
`M_PKT_TX_process_packet(mtd)`. The port→queue chain is the same one found in
`send_to_host_port`.
Re-read line by line 2026-11-10 — the paragraph above had three slips (the first header byte is
not always 3; the IPsec case is selected by `mtd.flags & 0x60`, not by parser bits; the order of
the header fields). Statement level **[S]**:
```
mtd->length += mtd->offset - 96 - mtd->baseoff;  mtd->offset = 96 + mtd->baseoff;     /* back to the frame start */
in = mtd->input_port;  out = mtd->output_port;  id = in;
ctrl = (mtd->flags & 0x200) ? __swab32(4) : 0;                         /* HIF_CTRL_RX_CHECKSUMMED */
if ((in == 3 || in == 4) && out == in) { ctrl |= __swab32(8) | __swab32((in - 3) << 8);  id = 3; }   /* WIFI_EXPT + VAP */
else if (out == 3 || out == 4)         { ctrl |= __swab32((out - 3) << 8);               id = 3; }
extra = 0;
if (mtd->flags & 0x60) {                                               /* IPsec: HIF_CTRL_RX_IPSEC_IN + two SA handles */
    ctrl |= __swab32(16) | __swab32(0x0400_0000);
    store mtd->sec_sa_h[0], mtd->sec_sa_h[1] (big-endian) at data + offset - 4;  extra = 4;
}
h = mtd->data + mtd->offset - extra;                                   /* struct hif_hdr just below */
h[-6] = id;  h[-5] = mtd->queue & 1;  h.half[-4] = ctrl >> 16;  h.half[-2] = ctrl;
n = extra + 6;
oldq = mtd->queue;
mtd->output_port = 5;
mtd->queue = (in == 1 ? 8 : in == 2 ? 10 : (in == 3 || in == 4) ? 12 : 6) + (oldq != 0);
mtd->data -= n;  mtd->length += n;                                     /* note: the data pointer moves, not the offset */
M_PKT_TX_process_packet(mtd);
```
So `client_id` in the host header is the *input port* (0-2 for the GEM ports) unless the packet
is associated with host-side port 3 or 4, where it is 3 and the VAP number goes into the
control word; the host queue is chosen by input port and the low bit carries "the packet
already had a queue".

`_M_Rx_no_ff(mtd)` **[S]** (rewritten 2026-11-10 after a line-by-line check) — the path when
fast-forwarding is disabled: nothing is forwarded; the function picks the host queue and hands
the packet to `M_EXPT_process_packet`, except ESP/AH which still goes to inbound IPsec:
```
_M_Rx_no_ff(mtd):
    mtd->queue = 0;  p = mtd->data + mtd->offset;
    et = (mtd->hwparse->parseFlags & 2) ? be16(p + 16) : be16(p + 12);            /* parser says "VLAN tagged" */
    if (et == 0x0800) {
        ip = p + 14;  mtd->queue = DSCP_to_Q[ip[1] >> 2];
        if (ip[9] == 50 || ip[9] == 51) { if (!(mtd->flags & 0x60)) mtd->priv = {0, 0, 0};
                                          mtd->sec_proto = 0;  M_IPS_IN_process_packet(mtd);  return; }
    } else if (et == 0x86dd) {
        ip6 = p + 14;  mtd->queue = DSCP_to_Q[(be16(ip6) >> 6) & 0x3f];
        if (ip6[6] == 50) { if (!(mtd->flags & 0x60)) mtd->priv = {0, 0, 0};
                            mtd->sec_proto = 1;  mtd->sec_L4off = 40;  M_IPS_IN_process_packet(mtd);  return; }
    } else if (et == 0x8100)  mtd->queue = DSCP_to_Q[p[19] >> 2];                 /* TOS of an IPv4 header behind the tag, not checked */
    else if (et == 0x0806)    mtd->queue = CTRL_to_Q;
    else if (et == 0x8863 || et == 0x8864) {
        ppp = be16(mtd->data + 116);                                              /* fixed position: frame start 96 + 20 */
        if (ppp == 0x0021)      mtd->queue = DSCP_to_Q[p[23] >> 2];
        else if (ppp == 0x0057) mtd->queue = DSCP_to_Q[(be16(p + 14) >> 6) & 0x3f];
        else                    mtd->queue = CTRL_to_Q;
    }
    M_EXPT_process_packet(mtd);
```
Corrections to the earlier paragraph: ESP/AH goes to `M_IPS_IN_process_packet` unconditionally
— the `flags & 0x60` test (the UTIL IPsec result bits) only decides whether the three `priv`
words are cleared first; the PPPoE test is `0x8863 or 0x8864` (was left open). Recorded as
coded: with the "tagged" parser bit the ethertype is read 4 bytes later but the IP header is
still taken at `p + 14`; in the PPPoE/IPv6 case the traffic class is read at `p + 14` (the
PPPoE header, so the index is a constant) where the IPv6 header is at `p + 22`; the PPP
protocol is read at the fixed address `data + 116`, not relative to `offset`.

`M_PPPOE_process_packet(mtd)` **[S]**: `sid = lh[pppoe+2]`; `h = (sid >> 8 ^ sid & 0xff ^ last
source-MAC byte) & 7`; walk `pppoe_cache[h]` (entries linked through `+8`, container at `−8`):
match session id (`+22`), the three source-MAC halfwords (`+16…+20`) and the input interface
(`entry.itf.phys->index == mtd.itf_index`, i.e. the index of the interface *below* the PPPoE one — corrected 2026-11-10; the earlier text compared the entry's own index). Hit with a relay peer (`entry[+12] != 0`): PPPoE relay —
session id rewritten to the peer's (`peer.half22`), `output_port = entry.byte50`, the peer's
stored L2 header (`peer+24`, length `peer.half48`) copied in front with `memcpy`,
`M_PKT_TX_process_packet`. Hit without relay: `mtd.input.itf_index = entry.itf.index`; strip the 8-byte
PPPoE/PPP header; `M_IPV4_process_packet` or `M_IPV6_process_packet` by the parser's IPv4 bit;
`entry.stats[+64]++` when statistics bit 3 is on. Miss → `M_EXPT_process_packet`.

`M_pppoe_encapsulate(mtd, itf, ethertype, update)` **[S]**: `length += 8; offset −= 8`; header
`0x1100` (ver 1, type 1, code 0), session id `itf.sessionID`, payload length = old length + 2, PPP
protocol `0x0057` for ethertype `0x86DD` else `0x0021`; `itf.stats[+68]++` when `update` and
statistics bit 3.

`M_MC4_process_packet(mtd)` (1312 bytes; head **[S]**, replication part **[S]** in the list at the end of this paragraph):
`mtd.mcast.dscp = tos >> 2`; `src = iph[12]`, `grp = iph[16]`; `mc4_table_memory[grp & 0xf]` chain,
each entry copied from DDR (`efet_memcpy(scratch, e, 80)`), valid unless `flags & 4`; match
`e[+16] == grp` and, when `e.mcdest.src_mask_len` (a source prefix length) is non-zero, `src` against `e[+12]`
under that prefix (xor, shift-right by register); `next = e[+8]`. Miss, IGMP (protocol 2), or an
entry with no listeners *and the host flag set* → `DSCP_to_Q` queue and `M_EXPT_process_packet` (without the host flag the packet is freed — corrected, see the block below). Hit:
unless `gMC4Ctx.byte0`, `ttl−−` and `free_packet` on 0; `mtd.queue = DSCP_to_Qmod[dscp] +
e.mcdest.queue_base`; entry flags (`mcdest.flags`): bit 1 = also deliver to the host (the frame start is restored
and the host queue chosen with the usual port chain), bit 0 = a second per-listener mode;
`e.mcdest.num_listeners` = number of listeners, looped over in the unread remainder (one L2 rewrite and
transmit per listener).
Head re-checked line by line (2026-11-10), with two corrections to the paragraph above, **[S]**:
```
dscp = ip->tos >> 2;  mtd->mcast.dscp = dscp;  src = ip->saddr;  grp = ip->daddr;
for (d = mc4_table_memory[grp & 0xf]; d; d = e.next /* +8 */) {
    do { while (*d & 4) ;  efet_memcpy(e /* scratch */, d, 80); } while (e.flags & 4);    /* bit 2 = entry being updated: wait, do not skip */
    if (e.dst_addr == grp && (e.mcdest.src_mask_len == 0 || ((src ^ e.src_addr) >> (32 - e.mcdest.src_mask_len)) == 0)) break;
}
if (!d || ip->proto == 2)            goto to_host;                    /* miss, or IGMP */
if (e.mcdest.num_listeners == 0) {                                                  /* no listeners */
    if (e.mcdest.flags & 2) goto to_host;
    free_packet(mtd);  return;                                        /* correction: dropped, not sent to the host */
}
if (gMC4Ctx.byte0 == 0) {                                             /* routed mode: TTL */
    if (--ip->ttl == 0) { free_packet(mtd);  return; }
    ip->check += 0x100 (with end-around carry);
}
mtd->mcast.flags = (e.mcdest.flags & 1) ? 2 : 0;
mtd->queue  = DSCP_to_Qmod[dscp] + e.mcdest.queue_base;
mtd->repl_msk = e.mcdest.listeners[0].shaper_mask & 0xf;                                       /* bits 15-12 of the word at +16 */
n = e.mcdest.num_listeners;  ... replication (below)

to_host:  mtd->queue = DSCP_to_Q[dscp];  M_EXPT_process_packet(mtd);  return;
```
In the host-copy part the queue is the per-port base (8 / 10 / 12 / 6) plus 1 when
`DSCP_to_Q[dscp]` is non-zero, and `mtd.mcast.refcnt = n + 1`.
Replication part, outline (2026-11-10): when the host copy is requested the usual host control
header is written first. For the first listener the function builds the complete L2 header in
place: destination = the multicast MAC derived from the group (`01:00:5e` + 23 address bits for
IPv4; the `33:33` prefix for the IPv6 twin, selected by `e.byte39` = `mcdest.listeners[0].family`), source MAC from the
listener's interface, optional PPPoE and VLAN layers through `M_pppoe_encapsulate` /
`M_vlan_encapsulate`, or a VLAN tag word (`0x8100` in the upper half, priority bits from
`mtd.flags`) kept aside. It then writes a table of 16-byte per-listener records below the
packet (8-aligned): record offset and length, queue, output port (low 4 bits), flag bits
(`0x10` = own source MAC present, `0x20` = VLAN tag word present, `0x80` = last-of-kind), the
listener's MAC words and tag word — one record per further listener, found by walking the
listener array at `e + 20` (16-byte steps) and each listener's interface chain. The records
are handed over by `send_to_tx_mcast`.
Replication part re-read from the regenerated listing (2026-11-10), corrections and exact
layouts **[S]**:
* The listener array at `e + 20` has **12-byte** entries (`idx·16 − idx·4`), the interface
  pointer at `+8` of each; `mtd.mcast.refcnt` = number of copies (the listener count, reduced by one
  for a listener that needs the double-VLAN form but has no tag of its own).
* Per-copy record, 16 bytes, at the 8-aligned address just below the frame start and then 16
  bytes lower for each further copy: byte 0 = distance from the record's 8-aligned address to
  the frame start, byte 1 = low byte of the record address (`& 0xf8`), half 2 = frame length,
  byte 4 = output port (low 4 bits) | `0x10` (source MAC given) | `0x20` (VLAN tag word given)
  | `0x80` (tag goes into a frame that already carries one), byte 5 = queue, bytes 6-11 =
  source MAC of the listener's interface, word 12 = VLAN tag word
  `0x8100_0000 | ((mtd.flags << 4) & 0xe000) | vlan id` or 0.
* First copy: Ethernet header written in place — destination `01:00:5e` + low 23 bits of the
  group (`e.mcdest.listeners[0].family == 0`) or `33:33` + last four address bytes (IPv6 twin), source MAC from
  the interface, ethertype `0x0800` / `0x86dd` (or `0x8864` / `0x8100` after
  `M_pppoe_encapsulate` / `M_vlan_encapsulate`); `mtd.output_port = itf.id`.
* Host copy (`e.byte23 & 2`): the control word is assembled from byte-swapped constants
  (`__swab32(4)` when `mtd.flags & 0x200`, `__swab32(8) | __swab32(0)` for input ports 3/4,
  `__swab32(16) | __swab32(0x0400_0000)` plus the two IPsec handles when `flags & 0x60`), and a
  6-byte header (`type 3`, queue bit, the word) is stored just below the frame at offset 96.
* TTL: `ttl−−` is done by adding `0x100` to the header checksum with end-around carry.

`M_MC6_process_packet(mtd)` (1518 bytes) — head read at statement level, the rest is the IPv6
twin of the function above **[S]** — a normalised diff of the two listings (2026-11-10) shows the replication part to be instruction-for-instruction identical apart from the entry offsets, all 24 higher in the IPv6 entry (listener count and flags `byte45`/`byte47` instead of `byte21`/`byte23`, listeners at `e + 44`, `byte63` instead of `byte39`), and a host-queue selection block placed before it; the head differs as follows: `mtd.mcast.dscp` = traffic class `(first halfword >> 6) &
0x3f`; a destination whose second byte lacks flag bit `0x10` is not looked up — queue from
`DSCP_to_Q` and to the host; otherwise `mc6_table_memory[last destination halfword & 0xf]`,
104-byte entries copied from DDR; match the four destination words against `e[+28…+42]`, then
the source address against `e[+12…]` under the prefix length `e.mcdest.src_mask_len` (+44 in `_tMC6Entry`) — whole halfwords
while at least 16 bits remain, then one xor-and-shift test for the remaining bits; `next` at
`+8`. From there (TTL→hop limit, queue from `DSCP_to_Qmod`, host copy, first listener's L2
header with the `33:33` multicast MAC, per-listener records, `send_to_tx_mcast`) the calls
match `M_MC4_process_packet` one for one.
Head re-checked line by line (2026-11-10), additions and one correction **[S]**: the entry copy uses the same "wait while bit 2 of word 0 is set" loop as the IPv4 routine; a lookup **miss** goes to the host only when `gFppGlobals.FG_g_mc6_mode` (`+32`) is non-zero, otherwise the packet is freed (the IPv4 routine always sends a miss to the host); after a hit the extension headers are walked from `ip6 + 40` (hop-by-hop 0, routing 43, destination options 60 are stepped over) and a routing header of type 0 sends the packet to the host; an entry with no listeners goes to the host when its flag bit 1 (`byte47 & 2`) is set and is **freed** otherwise (not sent to the host, same correction as for IPv4); with `gMC6Ctx.byte0 == 0` the hop limit is decremented and the packet freed at 0.

`send_to_tx_mcast(mtd, hdr)` **[S]** (154 bytes): one TX descriptor for the whole replicated
packet — `d = class_tx_desc_addr[pbuf_i]`; `d.src_addr = hdr & 0xfff8` (start of the record
table); `d.num_cpy = mtd.mcast.refcnt` (number of copies); `d.dma_len` = bytes held in DMEM
(`rx_dmem_end − hdr`); `d.dst_addr` = the DDR address of the same data; as in the unicast path
anything beyond 128 bytes is pushed out with `efet_memcpy` and `d.dma_len = 128`; when there is
more than one copy the buffer's use count is registered with the buffer manager
(`*(0xc0250044) = ddr | copies`); TX kick `*(0xc102000c) = regMask[pbuf_i]`; `pe_status[12]++`.
So the firmware does not loop over ports itself: it emits the per-listener records and a copy
count, and the hardware transmit path fans the packet out.

`M_IPV6_process_packet(mtd)` **[S]** (1556 bytes; first paragraph = the original skeleton, body not
read line by line): version nibble 6; next-header dispatch — 51/50 (AH/ESP) →
`M_IPS_IN_process_packet`; 4 and 97 (IP-in-IP, EtherIP) → `M_tnl6_match_ingress` →
`M_TNL_IN_process_packet`; 43, 60, 58 (routing header, destination options, ICMPv6) → host;
6 / 17 (TCP/UDP) → connection lookup in the same DDR table (`class_route_table_base`, 128-byte
buckets, two `efet_memcpy` reads); the hash comes from the parser (`& 0xfffff`) or is computed in
software with the CRC-32 polynomial `0x04c11db7` (`gIPv6Ctx`); then `M_ipsec_fragment_check`,
`ct_keepalive`, priority (`& 0xf1ff`) and traffic-class (`& 0xf03f`) remark, and the same
output stage as IPv4 with ethertype `0x86DD`: `M_IPS_OUT_process_packet` /
`M_ipsec_prefragment_outbound`, `M_pppoe_encapsulate`, `M_vlan_encapsulate` (×2),
`M_TNL_OUT_process_packet`, `M_PKT_TX_process_packet`; exception tail `DSCP_to_Q` →
`M_EXPT_process_packet`.
Head re-read at statement level (first ≈500 bytes): version nibble ≠ 6 → exception; a zero
payload length with next header 0, or `payload_len + 40` beyond `mtd.length` → exception; the
extension chain is walked in a loop from offset 40 — hop-by-hop (0) and destination options
(60) are skipped by `(len + 1) · 8`, a routing header (43) is skipped only when its
segments-left byte is 0; 51/50 with the parser's IP bits → `mtd.sec.sec_proto = 1`, `sec.sec_L4off` =
offset of the IPsec header, `byte50` = its protocol, `M_IPS_IN_process_packet`; 4/97 →
`M_tnl6_match_ingress(mtd, iph, …)` then `M_TNL_IN_process_packet`; ICMPv6 (58) → exception;
an unknown next header counts in `gIPv6Ctx[+16]` and goes to the exception path. TCP/UDP: hop
limit ≤ 1 → exception. Flow hash: the parser's (`hwparse->word20 & 0xfffff`) when its valid
bits are set, otherwise computed here — the four source-address words are summed, mixed with
the port word and run through a bitwise CRC-32 (`shl 1`, conditional xor with `0x04c11db7`
via `movgt`, 8 steps per byte over 4 bytes), then the four destination-address words, the
ports and the protocol are added; `& class_route_table_hash_mask`; the 128-byte bucket is read
with `efet_memcpy` into the scratch; an entry qualifies when `flags & 1` and `half66 & 4`
(IPv6 entry) and its addresses match word by word (`e[+16…]` against the header's source
words, then the destination words).
Head re-checked line by line (2026-11-10, night) — two corrections to the paragraph above:
(1) next header 50/51 goes to `M_IPS_IN_process_packet` **unconditionally**; the test
`mtd.flags & 0x60` (the UTIL IPsec result bits, not "the parser's IP bits") only decides
whether the three `priv` words are cleared first; then `sec_proto = 1`, `sec_L4off` = offset of
the IPsec header, `sec_L4_proto` = 50/51. (2) A routing header (43) is tested on its **type**
byte (`ext[2]`): type 0 → exception path (host), any other type is stepped over; the
segments-left byte is not looked at. Exact dispatch: 0 and 60 stepped over; 4 and 97 →
`M_tnl6_match_ingress(mtd, ip6, ip6 + n, nh)`, on success `M_TNL_IN_process_packet`, else
exception; 6 and 17 → flow lookup; 58 and 59 → exception; everything else counts in
`gIPv6Ctx[+16]` and goes to the exception path. This walk reads the next-header and length
bytes of the same extension header (no lag); the one-header lag recorded elsewhere belongs to
the separate inline walk that computes the unfragmentable length before
`IPv6_fragment_packet` (in `M_TNL_OUT_process_packet`, `M_NATPT_process_packet`,
`M_ipsec_prefragment_outbound`). The parser hash is used when `hwparse.word12 & 0x1800` is
non-zero and bit 31 of that word is clear.
Middle, statement level: after the addresses the two ports are compared (`e.half8`,
`e.half10`); `next = e[+0]`, end of chain → exception. On a hit the second half of the entry
is fetched through `e[+96]` when needed; an entry with `flags & 4` → exception; TCP segments
with FIN or RST (`flags & 5`) or SYN (`flags & 2`) → exception; the IPsec SA-handle
comparison loop and the IPsec field set-up are the same as in IPv4, followed by
`M_ipsec_fragment_check` (must return > 0) or, without IPsec, the size test
`mtd.length < ct.mtu (+58)` (else exception). Then: hop limit decremented (no checksum to
fix), `ct_keepalive(ct)`, forced VLAN priority when `ct.set_vlan_pbits` (`& 0xf1ff`), traffic
class remark when `ct.dscp_mark_flag` (`first halfword = (h & 0xf03f) | (ct.dscp_mark_value << 6)`),
`mtd.queue = ct.queue`; IPsec flows → `M_IPS_OUT_process_packet`; all others enter
the output stage with the route at `ct + 48` (interface chain, PPPoE with `0x86DD`, VLAN,
Ethernet header with the destination MAC from the route). There is no address or port
rewrite in the IPv6 path.
Middle re-checked line by line (2026-11-10, night) — corrections and exact conditions:
`flags & 4` on the matched entry is the "being updated" bit, not a reason for the exception
path: `while (e.flags & 4) { d = e.dma_addr (+96); wait until !(d->flags & 4); efet_memcpy(e, d, 128); }`
— the same idiom as `CT4_lookup`. The size test is `mtd.length > ct.mtu → exception` (equal
passes). IPsec handling, exactly:
```
if (mtd->flags & 0x60) {                                   /* packet came back from inbound IPsec */
    if (!(ct->status & 0x800)) goto exception;
    for (i = 0; i < mtd->sec_sa_op; i++) if (mtd->sec_sa_h[i] != ct->half[92 + 2*i]) goto exception;
}
if ((ct->status & 0x800) && !(mtd->flags & 0x60)) {        /* flow to be encrypted */
    mtd->priv = {0, 0, 0};
    if (ct->status & 0x400) goto exception;
    mtd->sec_sa_h[0] = ct->hSAEntry[0];  if (ct->hSAEntry[0]) mtd->sec_sa_op = 0;
    mtd->sec_sa_h[1] = ct->hSAEntry[1];  if (ct->hSAEntry[1]) mtd->sec_sa_op = 1;
    mtd->sec_rt = &ct->route;  mtd->sec_proto = 1;
    r = M_ipsec_fragment_check(mtd);  if (r < 0) goto exception;
} else { if (mtd->length > ct->mtu) goto exception;  r = -1; }
ip6->hop_limit--;  ct_keepalive(ct);  (priority and traffic-class remark, queue)
```
The output stage below was re-checked in the same pass and agrees.
Output stage, statement level (2026-11-10; with the head and middle above the whole function
is now read **[S]**). `r` = result of `M_ipsec_fragment_check` (−1 when the flow has no IPsec):
```
mtd->queue = ct->queue;
if (r == 0) { M_IPS_OUT_process_packet(mtd); return; }
itf = ct->route_itf (+48);
if (r == -1) {                                         /* plain forwarding */
    if (itf->flags & 8) { mtd[+44] = itf;  mtd[+48] = ct + 76;  M_TNL_OUT_process_packet(mtd);  return; }
    l2_out(0x86dd);  M_PKT_TX_process_packet(mtd);  return;
}
/* r > 0: the IPsec packet must be fragmented before encryption */
len0 = mtd->length;
l2_out(0x86dd);
M_ipsec_prefragment_outbound(mtd, ((len0 >> 1) + 40) & 0xfffc, mtd->length - len0, ct->route_itf->flags);
return;

l2_out(et):
    if (itf->flags & 4) { M_pppoe_encapsulate(mtd, itf, et, 1);  itf = itf->next;  et = 0x8864; }
    if (itf->flags & 2) { M_vlan_encapsulate(mtd, itf, et, 1);   itf = itf->next;
                          if (itf->flags & 2) { M_vlan_encapsulate(mtd, itf, 0x8100, 1);  itf = itf->next; }
                          et = 0x8100; }
    mtd->length += 14;  mtd->offset -= 14;  mtd->output_port = itf->id;
    eth = mtd->data + mtd->offset;  eth->dst = ct[+52..+57];  eth->src = itf[+8..+13];  eth->type = et;

exception:  mtd->queue = DSCP_to_Q[(first halfword >> 6) & 0x3f];  M_EXPT_process_packet(mtd);
```
The pre-fragmentation size is half the packet plus the 40-byte header, rounded down to a
multiple of 4, and the third argument is the L2 overhead just added. `l2_out` is the same
sequence that `IPv4_send_rtp_packet` and the IPv4 handler use.

Entry and the EFET core **[S]** (EFET = the block that copies between PE DMEM and DDR/CBUS):
* `class_main`: `pe_status[0] = "INIT"; hw_timer_init(); class_init(); pe_status[0] = "RUN ";
  class_scheduler();` (never returns; reached from `__pfe_entry`).
* `__class_efet(ddr, dmem, len, dir)`: `*(0xc1040004) = (dir << 16) | (len & 0x3ff);
  *(0xc1040008) = dmem; *(0xc1040000) = ddr;` (the last write starts the transfer)
  `class_efet_status |= 1`.
* `class_efet_wait()`: poll the EFET status register until its done bit is set, then
  `class_efet_status &= ~1`.
* `class_efet(ddr, dmem, len, dir)`: wait if a transfer is pending; transfers longer than 128
  bytes are cut into pieces — a first piece of `128 − (dmem & 7)` bytes to reach 8-byte
  alignment, then 128-byte pieces with a wait between them, then the remainder.
* `class_efet_sync` = `class_efet` + `class_efet_wait`; `class_efet_async` = `class_efet` only.
* `efet_memcpy(dst, src, len)`: the side below `0x1fff` is the DMEM one — `src` in DMEM →
  `class_efet_sync(dst, src, len, 1)` (write to DDR), else `class_efet_sync(src, dst, len, 0)`
  (read from DDR).

Socket lookup **[S]** (`_tSockEntry`, 60 bytes; every offset below is the DWARF member of that
name; the caches live in the PE-local shared memory at `0xc3011000`):
* `SOCKET4_find_entry(saddr, sport, daddr, dport, proto, mtd)`: hash of destination address,
  destination port and protocol (shift/add mix, `x ^ (x >> 8)`, 7 bits) → `sock4_cache[128]`;
  the entry is read into an on-stack copy with `efet_memcpy(…, 60)` and refreshed through its
  `dma_addr` (+4) unless `flags & 4`; match `Daddr` (+40), `Dport` (+28), `proto` (+30), and
  for a connected socket (`connected` +31) also `Saddr` (+36) and `Sport` (+26); a hit is
  copied to the per-buffer scratch `(pbuf_i + 8) << 7` with `memcpy` and that address is
  returned; `next` (+8) continues the chain; 0 when not found. As in the IPv6 twin (statement-level listing below), an unconnected hit is copied and the walk continues so that a connected entry later in the chain wins; the result address is set as soon as the destination triple matches.
* `SOCKET_find_entry_by_id(mtd, id)`: `sockid_cache[id & 0x7f]`, chain through `nextid` (+12),
  match `SocketID` (+16); entries are read straight into the scratch.
* `SOCKET4_get_route` / `SOCKET6_get_route`: `&sock->route` when its first word is not
  `0xffff`, else NULL (pre-increment load).

Small modules **[S]**:
* **[unreferenced in this build]** `M_FRAG4_process_packet(mtd)`: IPv4 fragment received → frame start restored (`offset = 96`),
  `mtd[+48]` = the header position as an offset, `output_port = 3`, `queue = 3` (re-checked 2026-11-10; the RTP relay sets `queue = 2`), and
  `M_PKT_TX_util_process_packet(mtd, 6)` — **channel 6**, the list `util:M_ipv4_frag_entry`
  drains.
* `M_RTP_RELAY_process_packet(mtd)`: same hand-off on **channel 2** (the list
  `util:M_rtp_entry` drains), with the two header pointers `mtd[+48]`, `mtd[+52]` converted to
  offsets from the frame start. So the class→UTIL channels are 0 = IPsec inbound, 1 = IPsec
  outbound, 2 = RTP, 6 = IPv4 reassembly — each confirmed on the UTIL side.
* `M_MSP_process_packet(mtd)`: prepend room for an Ethernet header (`length += 14;
  offset −= 14`), `queue = 14`, `output_port = 6`, `M_PKT_TX_process_packet`.
  `M_msp_set_tid(mtd, type)`: writes the ethertype in front of the data — `0x0800` for type 0,
  `0x86DD` for type 1.
* **[unreferenced in this build]** `get_if_type(mtd)`: the interface-flags byte of `mtd.priv`'s interface when present;
  otherwise derived from the frame — 1, or 3 when the ethertype at +12 is `0x8100`, with bit 2
  added when the (inner) ethertype is `0x8864`.
* **[unreferenced in this build]** `M_bridge_find_l2_flow_entry(mtd, hash, key)`: `bridge_cache[hash]` chain, 52-byte entries
  read into the scratch with `efet_memcpy`; match `TESTEQ_MACADDR2(key.mac, entry + 12)` and
  the three halfwords `key[+4,+6,+8]` against `entry[+24,+26,+28]`; `next` at `+8`.

Direct injection **[S]**:
* `send_to_output_port(port, queue, dmem, ddr, …, len)` **[S]** (252 bytes): the generic
  "transmit this buffer" path that does not use the RX buffer's TX descriptor. Frames for
  port 3 shorter than 60 bytes are zero-padded (`memset`); the 8-byte TX header position is
  chosen by the same rule as `tx_hdr_add` and its bytes written directly (data offset,
  DDR delta, port nibble, 16-bit length, queue); header and packet head are written to DDR
  with `efet_memcpy`; then an 8-byte descriptor `{DDR address, port, queue, length}` built on
  the stack is copied to **`0xc0310008`** (`efet_memcpy(…, 8)`) — the enqueue register of the
  TMU block — and `pe_status[12]++`. In the DWARF of class and UTIL this record is `tmu_tx_hdr_t { u32 pkt_ptr; u8 phyno; u8 queueno; u16 len; }`, and the two CBUS registers it covers are `TMU_PHY_INQ_PKTPTR` (+0x008) and `TMU_PHY_INQ_PKTINFO` (+0x00c) in the GPL driver: the first word is the packet pointer, the second the PHY, queue and length (named 2026-11-11).
* `send_to_host_port(…)` **[S]** (see the listing below): host variant — per-port code selection (see above), 6-byte
  header at negative offsets, tail call into `send_to_output_port`.
* `class_send_to_host_port(…)` **[S]** (168 bytes): assembles the host flags word
  (`__swab32` constants) and two byte-swapped 16-bit fields in front of the data, then
  `send_to_host_port`. `class_send_mtd_to_host_port(mtd)` **[S]**:
  `ddr = dmem_packet_writeback(mtd)`, `class_send_to_host_port(0, ddr, mtd.length,
  mtd.input_port, lro_pe_id, mtd.flags, …)`, `mtd.rx_next = 0`, `__free_packet(mtd)`.
  Re-checked line by line 2026-11-10: agrees; the two stack arguments are 0 and the distance from the packet start to the end of the TCP header (`priv[+48]` pointer − start + 4 × its data-offset nibble). `mtd.rx_next` (`+24`, DWARF name) is the DDR buffer address that `__free_packet` returns to BMU2 (`0xc0250034`) when non-zero, so clearing it hands the buffer over to the host.
  `class_mtd_copy_to_ddr(mtd, dst, len)` **[S]** (106 bytes; it had no description): `p = mtd.data + mtd.offset; off = mtd.offset; if (p < mtd.rx_dmem_end) { n = min(mtd.rx_dmem_end − p, len); efet_memcpy_unaligned(dst, p, n, 1024, 1016); dst += n; off += n; len −= n; } if (len) memcpy_ddr_to_ddr(dst, mtd.rx_next + mtd.baseoff + off, len, 1024, 1016);` — the head that lives in the DMEM window is copied from there, the rest DDR to DDR. `setbit_in_array(arr, n)`: `arr[n >> 3] |= 1 << (n & 7)`. `handle_exception(cause)`: `pe_status[0] = "DEAD"; pe_status[4] = cause; pe_status[0] = "STOP";` then the stop instruction in a self-loop.
  Both bodies at statement level **[S]** (2026-11-10):
  ```
  send_to_host_port(dmem, ddr, len, in_port, ctrl, extra, special /* stack */):
      q = special ? 5 : in_port == 1 ? 8 : in_port == 2 ? 10 : (in_port == 3 || in_port == 4) ? 12 : 6;
      h = dmem - extra;                                   /* 6-byte host header below the data */
      h[-6] = in_port;  h[-5] = special ? 2 : (q & 1);  h.half[-4] = ctrl >> 16;  h.half[-2] = ctrl;
      n = extra + 6;
      send_to_output_port(3, q, dmem - n, ddr - n, n, len + n);

  class_send_to_host_port(have_dmem, ddr, len, in_port, ctrl, flags, h1, h2 /* stack */):
      if (flags & 0x200) ctrl |= __swab32(4);
      a = ddr & 7;
      if (!have_dmem) {                                   /* also pass two 16-bit values (the SA handles) */
          ctrl |= __swab32(0x0400_0000);
          p = 1048 + a;  p.half[-2] = swab16(h1);  p.half[-4] = swab16(h2);
          send_to_host_port(p, ddr, len, in_port, ctrl, 4, flags & 0x400);
      } else send_to_host_port(1040 + a, ddr, len, in_port, ctrl, 0, flags & 0x400);
  ```
  The host header is thus `{input port, kind, 32-bit control word}` and the control word is
  stored byte-swapped (built from `__swab32` constants: 4 = flag `0x200` of the packet,
  `0x0400_0000` = "two handles follow"); DMEM addresses 1040/1048 are a small fixed scratch
  used for the header when the packet itself is only in DDR. Host queues: 5 (special), 8 and
  10 (ports 1, 2), 12 (ports 3, 4), 6 (others).

Exception-path helpers and tunnel match **[S]**:
* `M_expt_updateL2(mtd, family, &flags)`: repairs the L2 header of a packet that is handed to
  the host after its inner payload changed family. Walks from the ethertype at `+12`:
  `*flags = 0`; a VLAN tag (`0x8100`) is skipped and `*flags = 2`; PPPoE (`0x8864`): the PPP
  protocol is rewritten to `0x0021` / `0x0057` for family 0 / 1, the PPPoE length field
  recomputed from `length`, `*flags |= 4`; otherwise the ethertype is rewritten to `0x0800` /
  `0x86DD`. Returns 0.
* `M_expt_updateTnl(mtd)` (130 bytes) **[S]** (checked line by line 2026-11-10): same walk
  (`l3` = 14, 18 behind one VLAN tag, +8 behind PPPoE); behind PPPoE the PPPoE length field
  becomes `mtd.length − l3 + 2`; then, when the ethertype / PPP protocol is IPv6 (`0x86dd` /
  `0x0057`) and the IPv6 next header is 4 (IP-in-IP), the IPv6 payload length becomes
  `mtd.length − l3 − 40`. Returns 0. Nothing is done for an IPv4 outer header.
* `M_expt_ipsec_parser(mtd)`: finds the L3 offset (14, 18 with a VLAN tag, +8 with PPPoE) and
  the family from the ethertype / PPP protocol; neither IPv4 nor IPv6 → −1; else
  `mtd.sec_sa_op` (`+51`) = index of the last non-zero SA handle (0 if `sec_sa_h[0]`, then 1 if `sec_sa_h[1]`; wording corrected 2026-11-10 — it is an index, not a count), `mtd.sec.sec_proto = (family is
  IPv6)`, `mtd[+44] = 0`, `hwparse.pLayer3Hdr = L3 offset` (the value `outbound_build_headers` later takes as the L2 length), return 0.
* **[unreferenced in this build]** `M_tnl4_match_ingress(mtd, iph)` (re-checked line by line 2026-11-10; the earlier text mis-stated which tests apply to the loose matches): with `s = iph.saddr`, `d = iph.daddr` and the two `gTNLCtx` records `t0`, `t1` — (1) exact: `(t.state & 2) && t.proto == 0 && t.remote[0] == s && t.local[0] == d`, tried for `t0` then `t1`; (2) by remote only: `t.proto == 0 && t.remote[0] == s`, `t0` then `t1`; (3) by local only: `t.proto == 0 && t.local[0] == d`, `t0` then `t1`. The loose matches (2) and (3) do **not** test the `state` bit. On a match `mtd.priv.tnl_h = t` and `t` is returned, else 0.
* `M_tnl6_match_ingress(mtd, ip6, nexthdr)` **[S]** (700 bytes, 2026-11-10; it had no description of its own): for `t` = `gTNLCtx` record 0, then 1 — skip unless `(t.state & 2) && t.proto == 1` and `t.mode` is 0 or 2; the packet's source address (four words) must equal `t.remote[0..3]` and its destination `t.local[0..3]` (always the exact pair — there is no single-address match here, unlike the IPv4 variant); `mode 0` additionally requires `nexthdr == 97` (EtherIP) and, when the packet has come out of inbound IPsec (`mtd.flags & 0x60`), `mtd.sec_sa_op == t.SAReply_nr` and `mtd.sec_sa_h[i] == t.hSAEntry_in[i]` for each of them — a mismatch there ends the search with 0; `mode 2` requires `nexthdr == 4` (IPv4 in IPv6) and has no SA test. On a match `mtd.priv.tnl_h = t` and `t` is returned; else 0.

More lookups:
* **[unreferenced in this build]** `M_bridge_find_l3_flow_entry(mtd, hash, key)` **[S]** (352 bytes): `bridge_l3_cache[hash]`
  (the 1024-head table in PE-local shared memory); 112-byte entries read into a per-buffer
  scratch with `efet_memcpy`; the key is compared as eight 32-bit words `key[0…28]` against
  `entry[12…40]` (two 16-byte addresses, each word assembled from two halfwords), then the
  word `key[32]` against `entry[44]` (the port pair) and the byte `key[36]` against
  `entry[48]` (protocol); `next` at `+8`; 0 when the chain ends.
* `SOCKET6_find_entry(saddr*, sport, daddr*, dport, proto, mtd)` **[S]** (550 bytes; statement level 2026-11-10): the IPv6 twin of
  `SOCKET4_find_entry` on `sock6_cache` — the same hash/read/refresh/match/copy sequence with
  four-word address compares (eight word compares for a connected socket) and the two port /
  protocol compares.
  ```
  w = last word of daddr;
  h = rotl(w, 7) + (dport << 11);  h = h + proto + (h >> 16);  h = (h ^ (h >> 8)) & 0x7f;
  e = sock6_cache[h];  res = 0;  buf = 32-aligned stack scratch;
  for (; e; e = c.next /* +8 */) {
      efet_memcpy(buf, e, 84);  c = buf;
      while (c.flags & 4) { wait until !(*(c.dma /* +4 */) & 4);  efet_memcpy(buf, c.dma, 84); }
      if (c.Daddr[+52..+67] != daddr || c.Dport(+28) != dport || c.proto(+30) != proto) continue;
      res = (mtd->pbuf_i + 8) << 7;                            /* per-buffer scratch */
      if (!c.connected /* +31 */) { memcpy(res, c, 84);  continue; }      /* keep it, look for a better one */
      if (c.Saddr[+36..+51] != saddr || c.Sport(+26) != sport) continue;
      memcpy(res, c, 84);  break;
  }
  return res;
  ```
  An IPv6 socket entry is 84 bytes. Two details that the outline did not have: an
  *unconnected* match does not end the search — it is copied to the scratch and the chain is
  walked on, so a connected entry further down replaces it; and `res` is set as soon as the
  destination triple matches, i.e. before the source compare of a connected entry — if that
  compare then fails and nothing else matches, the function still returns the scratch
  address, whose contents are those of an earlier unconnected hit or stale (as coded).

Socket data path (first written as skeletons; the bullets now carry the statement-level readings):
* `SOCKET_expt_match(mtd)` (700 bytes), statement level **[S]** (rewritten 2026-11-10 after a
  line-by-line check; returns 1 when the packet was consumed, 0 when the caller should go on):
  ```
  SOCKET_expt_match(mtd):
      p = mtd->data + mtd->offset;  et = p[12..13];  l3 = 14;
      if (et == 0x8100) { et = p[16..17];  l3 = 18; }
      if (et == 0x8864) { l3 += 8;  et = p[l3-2 .. l3-1]; }             /* PPP protocol */
      if (et == 0x0021 || et == 0x0800) {                                /* IPv4 */
          ip = p + l3;
          if (ip[0] != 0x45 || (ip->frag_off & 0xbfff) || ip->proto != 17) return 0;
          s = SOCKET4_find_entry(ip->saddr, udp->sport, ip->daddr, udp->dport, 17, mtd);      /* udp = ip + 20 */
          if (!s) return 0;
          if (s->SocketType != 1 && !(s->SocketType == 2 && (mtd->flags & 0x80))) return 0;
          if (s->owner_type == 0 || s->Saddr != ip->saddr) {
              if (mtd->flags & 0x80) return 0;
              free_packet(mtd);  return 1;
          }
          mtd->offset += l3 + 28;  mtd->length -= l3 + 28;               /* strip L2 + IP + UDP */
          mtd->socket.id = s->SocketID;  mtd[+48] = ip;  mtd[+52] = udp;
      } else if (et == 0x0057 || et == 0x86dd) {                         /* IPv6 */
          ip6 = p + l3;
          if ((ip6->word0 >> 28) != 6) return 0;
          if ((ip6->payload_len || ip6->nexthdr) && ip6->payload_len + 40 > mtd->length) return 0;
          nh = ip6->nexthdr;  n = 40;
          while (nh == 0 || nh == 43 || nh == 60) { nh = ip6[n];  n += (ip6[n+1] + 1) << 3; }   /* hop-by-hop, routing, dest. options */
          if (nh != 17) return 0;                                        /* 6, 50, 51, 97 end the walk too, and are refused here */
          udp = ip6 + n;
          s = SOCKET6_find_entry(&ip6->saddr, udp->sport, &ip6->daddr, udp->dport, 17, mtd);
          if (!s || s->SocketType != 1) return 0;
          if (s->owner_type == 0 || s->Saddr6 != ip6->saddr) { free_packet(mtd);  return 1; }   /* 4 words at +36..+51 */
          mtd->offset += l3 + n + 8;  mtd->length -= l3 + n + 8;
          mtd->socket.id = s->SocketID;  mtd[+48] = ip6;  mtd[+52] = udp;
      } else return 0;
      socket_output_channel[s->owner_type](mtd);
      return 1;
  ```
  Two slips of the earlier paragraph are corrected here: a socket without `owner_type` is not
  simply "return 0", and the source-address mismatch is not always a drop — both go to the
  same tail, which returns 0 for packets with `flags & 0x80` (the MSP receive path) and frees
  the packet otherwise. The IPv6 branch has neither the `SocketType == 2` case nor the
  `flags & 0x80` exemption, and an IPv6 fragment header (44) ends in "return 0". Behind PPPoE
  the PPP protocol value is also compared with `0x0800` / `0x86dd` (the same compare chain
  serves both cases).
* `IPv4_send_rtp_packet(…)` (878 bytes) / `IPv6_send_rtp_packet(…)` (1124 bytes): send a
  locally generated UDP datagram for a socket — route from `SOCKET4/6_get_route`; IP and UDP
  headers built with `ip_fast_checksum`, `pseudoheader_checksum`, `checksum_partial`; no route
  → `DSCP_to_Q` queue and `M_EXPT_process_packet`; an MSP-owned socket →
  `M_msp_set_tid` + `M_MSP_process_packet`; otherwise the usual PPPoE / VLAN / Ethernet output
  stage and `M_PKT_TX_process_packet`; errors → `free_packet`.

  `IPv4_send_rtp_packet(mtd, sock, keep_hdr, delta)` — whole body **[S]** (2026-11-10). Returns
  0, or −1 after freeing the packet.
  ```
  len0 = mtd->length;
  if (!sock) { free_packet(mtd); return -1; }
  if (sock->proto != 17) return 0;
  mtd->offset -= 28;  mtd->length += 28;  ip = mtd->data + mtd->offset;  udp = ip + 20;
  route = SOCKET4_get_route(sock);
  if (!route && sock->SocketType == 0) {                         /* no way out: give it to the host */
      if (!keep_hdr || (mtd->flags & 0x10)) { free_packet(mtd); return -1; }
      if (delta && udp->check) udp->check = fold(udp->check + delta);
      M_EXPT_process_packet(mtd);  return 0;
  }
  if (keep_hdr) {                                            /* headers are present: readdress them */
      ip->daddr = sock->Saddr;  ip->saddr = sock->Daddr;  udp->sport = sock->Dport;  udp->dport = sock->Sport;
      da, sa, sp, dp = "old + ~new" of each field that changed (0 otherwise);
      t = 0;  if (sock->dscp != 0xffff) { old = ip->tos;  ip->tos = (sock->dscp << 2) + (old & 3);  t = old + ~ip->tos; }
      ip->check  = end_around(ip->check + fold(t + sa + da));
      if (udp->check) udp->check = fold(udp->check + delta + sa + da + sp + dp);
  } else {                                                   /* bare payload: build IPv4 + UDP */
      ip = { 0x45, tos = sock->byte35 << 2, tot_len = mtd->length, id = 0, frag_off = 0x4000, ttl = 64,
             proto = 17, saddr = sock->Daddr, daddr = sock->Saddr };  ip->check = ip_fast_checksum(ip, 5);
      udp = { sport = sock->Dport, dport = sock->Sport, len = len0 + 8, check = 0 };
      s = checksum_partial(udp, 8, pseudoheader_checksum(ip->saddr, ip->daddr, udp->len, 17) + delta);
      udp->check = s ? s : 0xffff;                           /* delta = the payload sum supplied by the caller */
  }
  switch (sock->SocketType) {
  case 1:  mtd->queue = DSCP_to_Q[ip->tos >> 2];  M_EXPT_process_packet(mtd);  return 0;
  case 2:  M_msp_set_tid(mtd, 0);  M_MSP_process_packet(mtd);  return 0;
  default: if (!route) { free_packet(mtd); return -1; }
           mtd->queue = sock->queue;  itf = route->itf;  et = 0x0800;
           if (itf->flags & 4) { M_pppoe_encapsulate(mtd, itf, et, 1);  itf = itf->next;  et = 0x8864; }
           if (itf->flags & 2) { M_vlan_encapsulate(mtd, itf, et, 1);   itf = itf->next;
                                 if (itf->flags & 2) { M_vlan_encapsulate(mtd, itf, 0x8100, 1);  itf = itf->next; }
                                 et = 0x8100; }
           mtd->length += 14;  mtd->offset -= 14;  mtd->output_port = itf->id;        /* output port */
           eth = mtd->data + mtd->offset;  eth->dst = route[4..9];  eth->src = itf[8..13];  eth->type = et;
           M_PKT_TX_process_packet(mtd);  return 0;
  }
  ```
  `sock->SocketType` is thus the socket's owner kind (0 = forwarded, 1 = host, 2 = MSP), `+36/+40`
  the remote/local addresses, `+26/+28` the remote/local ports, `+32` the queue, `+34` an
  optional DSCP (`0xffff` = keep). `IPv6_send_rtp_packet` (1124 bytes) follows the same plan; the
  40-byte stack buffer (`lea r8, [sp+44]`) only serves to move an existing header.
  **Reachability (2026-11-10, night):** nothing in the class image refers to `IPv6_send_rtp_packet` — no call, no GOT entry, no stored address in a loaded section (the ELF was scanned). `util:SOCKET6_send_rtp_packet` uses message type 2 like its IPv4 twin, and type 2 is handled by `M_IPV4_process_rtp_from_util` → `IPv4_send_rtp_packet`. The routine below is therefore dead code in this build, and its "as coded" oddities have no effect.
  `IPv6_send_rtp_packet(mtd, sock, keep_hdr, delta)` — the middle part is now read line by line
  too, whole body **[S]** (2026-11-10):
  ```
  len0 = mtd->length;  old = mtd->priv.socket.l3hdr;                     /* mtd[+48], saved by SOCKET_expt_match */
  if (!sock || sock->proto != 17) { free_packet(mtd); return -1; }
  mtd->offset -= 48;  mtd->length += 48;  ip6 = mtd->data + mtd->offset;  udp = ip6 + 40;
  route = SOCKET6_get_route(sock);
  if (!route && sock->SocketType == 0) {                                 /* no way out: give it to the host */
      if (!keep_hdr || (mtd->flags & 0x10)) { free_packet(mtd); return -1; }
      if (ip6 != old) { d = ip6 - old;  mtd->offset -= d;  mtd->length += d; }   /* extension headers stay in front */
      udp->check = fold(udp->check + delta);
      M_EXPT_process_packet(mtd);  return 0;
  }
  if (keep_hdr) {                                                        /* headers are present: readdress them */
      da = (old->daddr == sock->Saddr6) ? 0 : sum over 8 halfwords of (old->daddr[i] + ~sock->Saddr6[i]);
      sa = (old->saddr == sock->Daddr6) ? 0 : sum over 8 halfwords of (old->saddr[i] + ~sock->Daddr6[i]);
      if (ip6 != old) { memcpy(tmp /* 40 bytes on the stack */, old, 40);  memcpy(ip6, tmp, 40); }   /* header moved up against UDP */
      memcpy(&ip6->saddr, sock->Daddr6, 16);  memcpy(&ip6->daddr, sock->Saddr6, 16);
      ip6->nexthdr = 17;
      if (sock->dscp != 0xffff) ip6->half0 = (ip6->half0 & 0xf00f) | (sock->dscp << 6);
      dp = 0;  if (udp->dport != sock->Sport) { dp = udp->dport + ~sock->Sport;  udp->dport = sock->Sport; }
      sp = 0;  if (udp->sport != sock->Dport) { sp = udp->sport + ~sock->Dport;  udp->sport = sock->Dport; }
      udp->check = fold(udp->check + delta + da + sa + dp + sp);
  } else {                                                               /* bare payload: build IPv6 + UDP */
      ip6->half0 = (sock->dscp != 0xffff) ? 0x6000 | (sock->dscp << 6) : 0x6000;  ip6->half2 = 0;
      ip6->payload_len = len0 + 8;  ip6->nexthdr = 17;  ip6->hop_limit = 64;
      memcpy(&ip6->saddr, sock->Daddr6, 16);  memcpy(&ip6->daddr, sock->Saddr6, 16);
      seed = (ip6->nexthdr << 8) + ip6->payload_len + sum of the 16 address halfwords;
      udp = { sport = sock->Dport, dport = sock->Sport, len = len0 + 8, check = 0 };
      s = checksum_partial(udp, len0 + 8, seed);  udp->check = s ? s : 0xffff;
  }
  if (sock->SocketType == 1) { mtd->queue = DSCP_to_Q[sock->dscp];  M_EXPT_process_packet(mtd);  return 0; }
  if (!route) { free_packet(mtd); return -1; }
  (L2 output as in the IPv4 routine, with ethertype 0x86dd)
  ```
  Differences from the IPv4 routine: a non-UDP socket frees the packet and returns −1 (IPv4:
  returns 0 without freeing); there is no `SocketType == 2` (MSP) branch; the host queue is
  indexed with `sock->dscp` itself, not with a value taken from the packet, so a socket with
  `dscp == 0xffff` indexes `DSCP_to_Q` far out of range (as coded); in the build branch the
  checksum is computed over the whole datagram (`len0 + 8` bytes) and `delta` is not used,
  where the IPv4 routine sums the 8 header bytes and adds the caller's payload sum; the
  pseudo-header seed adds `nexthdr << 8`, the same form as `ipv6_pseudoheader_checksum` (see
  the list of "as coded" observations — on a big-endian sum the protocol belongs in the low
  byte). In the readdress branch the IPv6 header is moved over any extension headers and the
  next header forced to 17, but `payload_len` is left as it was and nothing subtracts the
  dropped headers' sum from the checksum — correct only when there were none (`ip6 == old`).
  The earlier wording "offset/length are adjusted by the difference" applies to the
  no-route branch only.
* `M_NATPT_process_packet(mtd)` (1286 bytes): IPv4↔IPv6 protocol translation, socket-driven.
  Head read: `sock = SOCKET_find_entry_by_id(mtd, mtd.socket.id)`; its `owner_type` (+24) must
  be 2 and `owner` (+20) is the translation record; the record's packet counter (`+12/+16`,
  64-bit idiom) is incremented; the peer socket is found by the id in the record
  (`rec.half6`); `rec.half8` bit 0 and the peer's `SocketType` gate the translation; the DSCP
  comes from the peer socket (`dscp` +34) unless that is above 0x3f, in which case it is
  copied from the packet. The socket's `SocketFamily` (+18) selects the direction. From the
  skeleton: for UDP a zero checksum is refused (`free_packet`); the new L4 checksum is
  computed from scratch (`ipv6_pseudoheader_checksum` or `pseudoheader_checksum`, then
  `udpheader_checksum` / `checksum_partial`); the new IP header is written (IPv4 with DF and
  `ip_fast_checksum`, or IPv6 with two address `memcpy`s); the result goes to
  `M_PKT_TX_process_packet`, through `IPv4_fragment_packet` / `IPv6_fragment_packet` when it
  exceeds the size limit (the IPv6 side walks extension headers 43/60 first); anything
  untranslatable → `M_EXPT_process_packet`.

  Whole body at statement level **[S]** (2026-11-10). `rec` = translation record
  (`sock->owner`): half `+4` / `+6` = ids of the IPv6-side / IPv4-side sockets, half `+8` flags
  (bit 0 = 6→4 enabled, bit 1 = 4→6 enabled, bit 8 = TCP connection closing), 64-bit counters
  at `+12` (6→4 received), `+20` (4→6 sent), `+36` (6→4 refused), `+44` (4→6 received), `+52`
  (6→4 sent), `+60` (6→4 dropped), `+68` (4→6 refused).
  ```
  sock = SOCKET_find_entry_by_id(mtd, mtd->socket.id);
  if (!sock || sock->owner_type != 2) { M_EXPT_process_packet(mtd); return; }
  rec = sock->owner;  ip = mtd[+48];  l4 = mtd[+52];
  if (sock->family == 1) {                                   /* arrived on the IPv6 socket: 6 -> 4 */
      rec->stat_v6_received++;
      peer = SOCKET_find_entry_by_id(mtd, rec->socketB);
      if (!peer || !(rec->control & 1) || peer->SocketType) goto refuse6;
      nh = ip[6];  hop = ip[7];
      dscp = (peer->dscp <= 0x3f) ? peer->dscp : (ip.half0 >> 4) & 0xff;      /* traffic class */
      if (nh == 17) {
          if (l4.check == 0) { free_packet(mtd);  rec->stat_v4_dropped++;  return; }
          hl = 8;   l4len = mtd->length + 8;
          old = ~udpheader_checksum(l4, ipv6_pseudoheader_checksum(ip + 8, ip + 24, l4len, 17)) & 0xffff;
      } else if (nh == 6) {
          if ((rec->control & 0x100) || (l4.half12 & 5)) { rec->control |= 0x100;  goto refuse6; }   /* FIN or RST seen */
          hl = 20;  l4len = mtd->length + 20;
          old = checksum_partial(l4, 20, ipv6_pseudoheader_checksum(ip + 8, ip + 24, l4len, 6));
      } else goto refuse6;
      mtd->offset -= 20 + hl;  mtd->length += 20 + hl;  n = mtd->data + mtd->offset;         /* new IPv4 header */
      n = { 0x45, tos = dscp, tot_len = mtd->length, id = 0, frag_off = 0x4000, ttl = hop, proto = nh,
            saddr = peer->Daddr, daddr = peer->Saddr };   n.check = ip_fast_checksum(n, 5);
      s = pseudoheader_checksum(peer->Daddr, peer->Saddr, l4len, nh);
      l4.sport = peer->Dport;  l4.dport = peer->Sport;
      if (nh == 17) { l4.check = 0;  c = ~udpheader_checksum(l4, old + s) & 0xffff;  l4.check = c ? c : 0xffff; }
          /* executed 2026-11-11 (listing_natpt.py): header, ports, payload right in 600/600 packets, L4 checksum
             valid in 0/600 - TCP off by 255*6, UDP by this double inversion as well; README, defect item 8 */
      else          { l4.check = 0;  l4.check = checksum_partial(l4, 20, old + s); }
      mtd->queue = peer->queue;                            /* queue */
      if (mtd->length <= peer->route.mtu) M_PKT_TX_process_packet(mtd);
      else for (m = IPv4_fragment_packet(mtd, n, peer->route.mtu, mtd->length, peer->route.itf->type); m; m = nx)
               { nx = m->next;  M_PKT_TX_process_packet(m); }
      rec->stat_v4_transmitted++;  return;
    refuse6:  rec->stat_v6_sent_to_ACP++;  M_EXPT_process_packet(mtd);  return;
  }
  /* arrived on the IPv4 socket: 4 -> 6 */
  rec->stat_v4_received++;
  peer = SOCKET_find_entry_by_id(mtd, rec->socketA);
  if (!peer || !(rec->control & 2) || peer->SocketType) goto refuse4;
  proto = ip[9];  ttl = ip[8];
  dscp = (peer->dscp <= 0x3f) ? peer->dscp : ip[1];
  len = mtd->length;
  if (proto == 17) {
      hl = 8;
      old = (l4.check == 0) ? ~checksum_partial(l4 + 8, len, 0)                      /* no checksum: sum the payload */
                            : ~udpheader_checksum(l4, pseudoheader_checksum(ip.saddr, ip.daddr, len + 8, 17));
  } else if (proto == 6) {
      if ((rec->control & 0x100) || (l4.half12 & 5)) { rec->control |= 0x100;  goto refuse4; }
      hl = 20;  old = checksum_partial(l4, 20, pseudoheader_checksum(ip.saddr, ip.daddr, len + 20, 6));
  } else goto refuse4;
  mtd->offset -= 40 + hl;  mtd->length += 40 + hl;  n = mtd->data + mtd->offset;             /* new IPv6 header */
  n.half0 = (dscp << 4) | 0x6000;  n.half2 = 0;  n.payload_len = len + hl;  n.nexthdr = proto;  n.hoplimit = ttl;
  memcpy(n + 8, peer + 52, 16);  memcpy(n + 24, peer + 36, 16);                               /* source, destination */
  s = ipv6_pseudoheader_checksum(n + 8, n + 24, n.payload_len, proto);
  l4.sport = peer->Dport;  l4.dport = peer->Sport;
  (same two checksum endings as above, with `old + s`)
  mtd->queue = peer->queue;
  if (mtd->length <= peer->route.mtu) M_PKT_TX_process_packet(mtd);
  else { walk the extension headers (0, 43, 60-before-43) to find the unfragmentable length;
         for (m = IPv6_fragment_packet(mtd, n, &last_nexthdr, peer->route.mtu, unfrag_len, mtd->length,
                                        peer->route.itf->type); m; m = nx) { nx = m->next;  M_PKT_TX_process_packet(m); } }
  rec->stat_v6_transmitted++;  return;
  refuse4:  rec->stat_v4_sent_to_ACP++;  M_EXPT_process_packet(mtd);  return;
  ```
  The L4 checksum is never recomputed over the payload (except for an IPv4 UDP datagram that
  had none): the old pseudo-header-plus-header sum is taken out and the new one put in. A TCP
  segment carrying FIN or RST switches the record to "closing" (bit 8) and from then on every
  segment of that record goes to the host. Path MTUs: `peer->route.mtu` (IPv4 side),
  `peer->route.mtu` (IPv6 side); the interface flag byte for the fragmenters comes from the
  socket's route (`+44` / `+68`). No Ethernet header is added in this function.
  Re-checked line by line against the final listing (2026-11-10, night): both directions agree
  with the block above (counters, gates, checksum arithmetic, header fields, fragmenter
  arguments; the fragment loops start from `mtd` itself and follow `next`, as everywhere).
  Recorded as coded: (a) nothing in this function sets `mtd.output_port` or builds an L2
  header — the translated packet is handed to `M_PKT_TX_process_packet` beginning with its IP
  header and with whatever output port the metadata block already held; (b) a socket DSCP
  (0-63) is written unshifted into the IPv4 TOS byte, respectively as the IPv6 traffic class
  (`IPv4_send_rtp_packet` shifts the same field left by 2), while the copied-from-packet case
  moves the whole 8-bit TOS / traffic class; (c) the extension walk before
  `IPv6_fragment_packet` has the usual one-header lag, harmless for a freshly built header.

Remaining small functions **[S]**:
* `M_MSP_rx_process_packet(mtd)` (48 bytes; RX status 4): `mtd.flags = 0x0080` (the word at `+16` becomes `0x0080_0000 | low half`); `if (!SOCKET_expt_match(mtd)) { mtd.length −= 14; mtd.offset += 14; M_MSP_process_packet(mtd); }` — flag `0x80` is the bit `SOCKET_expt_match` requires for sockets of `SocketType` 2.
* `pfe_expt_queue_init()`: `CTRL_to_Q = 3; DSCP_to_Q[0] = 0; DSCP_to_Q[1…63] = 3` — the default host-queue selection (best-effort DSCP 0 to queue 0, everything else and control traffic to queue 3).
* `efet_memcpy_nowait(dst, src, n)`: `efet_memcpy` with `class_efet_async` in place of `class_efet_sync` (the caller does not wait for the transfer).
* `M_ipsec_sa_cache_get_entry(dst, ddr)`: `ddr == 0` → NULL, else `efet_memcpy(dst, ddr, 112)`
  and return `dst` (one 112-byte SA record).
* `M_ipsec_sa_cache_lookup_by_h(handle, buf)` **[S]** (102 bytes, 2026-11-10; no description before): `e = sa_cache_by_h[handle & 0xf]`; for each chain element: `sa = M_ipsec_sa_cache_get_entry(buf, e)` (end of chain → 0); while `sa.hw_sa_flags & 4` the entry is re-read through `sa.dma_addr` once that copy's flag has cleared; `sa.handle == handle` → return `sa`; else `e = sa.next_h`. Callers pass `buf = 0x600` (`CLASS_IPSEC_SA0_BASE_ADDR`).
* `M_ipsec_sa_cache_lookup_by_spi(daddr*, spi, proto, family)` **[S]** (212 bytes): `h = daddr[0] ^ spi ^ daddr[1]; h = (h + proto + (h >> 16)) & 0xffff; h = (h ^ (h >> 8)) & 0xf` → `sa_cache_by_spi[h]`; entries are read to `0x600` and refreshed the same way; a hit needs `sa.id.proto == proto`, `sa.id.spi == spi`, all four words of `sa.id.daddr == daddr` and `sa.family == family`; chain through `sa.next_spi`; 0 when not found.
  In the class image the SA record (`_tSAEntry`, 112 bytes) starts with the outer-header template `tunnel` (`ip4` or `ip6`, `+0…+39`) and the selector `id` (`daddr`, `saddr`, `spi`, `proto`, `+40…+79`); `hw_sa_flags`, `dma_addr`, `next_h`, `next_spi`, `handle`, `dev_mtu`, `mtu`, `family`, `header_len`, `mode`, `flags`, `state` follow at `+80…+108` — which is where the UTIL image's view of the record begins.
* **[unreferenced in this build, like the v6 routine below]** `IPsec_Find_Natt_socket_v4(saddr, daddr, sport, dport)` **[S]** (checked line by line 2026-11-10; DWARF parameters `src_ip, dst_ip, sport, dport`): 4-bit hash (the same formula as the v6 routine below, on `dst_ip` and `src_ip`) of the four values into
  `gNatt_Sock_v4_cache[16]` (in `.ddr_bss`, read directly); chain through `[+0]`; match
  `[+8] == daddr`, `[+4] == saddr`, `half12 == sport`, `half14 == dport`.
  `IPsec_Find_Natt_socket_v6(saddr*, daddr*, sport, dport)` (332 bytes) **[S]**: `h = rotl(daddr[3], 7) + saddr[3] + ((dport << 11) | (dport >> 5)) + sport; h += h >> 16; h &= 0xffff; h ^= h >> 8; h &= 0xff; h ^= h >> 4; h &= 0xf` → `gNatt_Sock_v6_cache[16]`; chain through `[+0]`; match `[+4…+19] == saddr`, `[+20…+35] == daddr` (word by word), `half36 == sport`, `half38 == dport`; returns the entry or 0.
* `ipv6_pseudoheader_checksum(saddr, daddr, len, proto)`: sum of the eight halfwords of each
  address (pre-increment loads), plus `len` and `proto << 8` positioned for the fold.
  `udpheader_checksum`, `checksum_partial_nofold`: as read for the UTIL image.
* `hw_timer_init`, `hw_timer_update`, `hw_timer_isr`, `get_time`: the same timer code as in
  the UTIL image (see `util_behaviour.md`); `efet_memcpy_nowait`: `efet_memcpy` through
  `class_efet_async`; `handle_exception(code)`: `pe_status[4] = code`, state tag, stop.
* `some_delay(n)`: an on-stack countdown loop.
* Re-checked line by line 2026-11-10 (class copies): `hw_timer_init`, `hw_timer_update`, `hw_timer_isr`, `timediff`, `class_main`, `M_bridge_enqueue`, `M_ipsec_sa_cache_get_entry` agree with their descriptions. The class `get_time(out)` is a compact 128-byte version: `hw_timer_update(); q = timer_cycles / 250000` (15-step shift-subtract); `out.ticks = timer_wraps * 10000 + q; out.cycles = timer_cycles − q * 250000` (the multiplications by 10000 and 250000 are shift-add chains) — one counter period of 2 500 000 000 cycles is 10000 ticks.
* `memcpy_ddr_to_ddr(dst, src, len, buf, chunk)` **[S]** (182 bytes, 2026-11-10; it had no description
  of its own) — DDR to DDR through a DMEM bounce buffer, `chunk` bytes at a time:
  ```
  if ((src ^ dst) & 7) { memcpy_ddr_to_ddr_unaligned(dst, src, len, buf, chunk);  return; }
  done = 0;  a = src & 7;
  if (a) {                                                         /* bring the source to an 8-byte boundary */
      first = chunk - a;
      if (len >= first) { efet_memcpy(buf, src - a, chunk);  efet_memcpy(dst, buf + a, first);  len -= first;  done = first; }
      else              { efet_memcpy_any(buf, src - a, len + a);  efet_memcpy_any(dst, buf + a, len);  len = 0; }
  }
  while (len > chunk) { efet_memcpy(buf, src + done, chunk);  efet_memcpy(dst + done, buf, chunk);  len -= chunk;  done += chunk; }
  if (len)            { efet_memcpy_any(buf, src + done, len);  efet_memcpy_any(dst + done, buf, len); }
  ```
  The callers pass `buf = 1024, chunk = 1016` (class) or a 128-byte area of `util_buffers` (UTIL).
  The UTIL function of the same name (1332 bytes) is this routine with the EFET register
  sequences and the byte/word copy loops expanded in line (its aligned main loop was read against
  this text: read `chunk` bytes at `src + done` into `buf`, write them to `dst + done`).
* Stubs that only return: `multicast_init`, `msg_alloc` (return 0), `msg_free`, `msg_send`,
  `copy16`, `copy20`, `copy28`, `copy40` (empty stubs), `IPv6_tcp_termination`, `M_FRAG6_process_packet`, `ip_fast_checksum_gen`;
  `RTP_compute_stats(mtd)` just calls `free_packet`.
* `memcpy_unaligned`, `memcpy_ddr_to_ddr_unaligned`, `efet_memcpy_unaligned`,
  `memcpy_aligned32`: alignment-case copy loops:
  Read 2026-11-10 **[S]** for the dispatcher and the aligned loop, structure for the unaligned one:
  `memcpy(dst, src, n)`: `((src ^ dst) & 3) ? memcpy_unaligned : memcpy_aligned`.
  `memcpy_aligned32(dst, src, n)`: `n >> 5` blocks of eight word copies, then one 16-byte, one
  8-byte, one 4-byte, one 2-byte and one 1-byte step selected by bits 4…0 of `n` (the 4- and
  2-byte steps use post-increment loads and stores).
  `memcpy_unaligned(dst, src, n)`: `n <= 5` → plain byte loop; otherwise bytes are copied until
  `dst` is word-aligned, the 1-3 source bytes up to the next source word boundary are gathered
  into a carry word (`shift = 8, 16 or 24` according to `src & 3`), and the body writes aligned
  destination words composed from two consecutive aligned source words,
  `(carry << shift) | (next >> (32 − shift))`, in unrolled blocks of eight, followed by the same
  16/8/4-byte remainder ladder and a byte tail. `efet_memcpy_unaligned` and
  `memcpy_ddr_to_ddr_unaligned` are this routine with the source and/or destination words moved
  through the EFET block instead of plain loads and stores.
  **Correction (2026-11-10, night):** the last sentence above is wrong. `efet_memcpy_unaligned`
  and `memcpy_ddr_to_ddr_unaligned` are not word-shifting loops; they are chunked copies through
  the bounce buffer in which the buffer position is chosen to have the same low three address
  bits as the DDR side, so that every EFET transfer is 8-byte aligned, and the realignment is
  done by a plain DMEM `memcpy`. Both at statement level **[S]**:
  ```
  efet_memcpy_unaligned(dst, src, len, buf, chunk):             /* one side DMEM, the other DDR */
      as = src & 7;  ad = dst & 7;
      if (as == ad) { efet_memcpy_any(dst, src, len);  return; }
      src_dmem = (8191 >= src);  step = chunk - 8;
      for (; len > step; len -= step, src += step, dst += step)
          if (src_dmem) { memcpy(buf + ad, src, step);       efet_memcpy(dst, buf + ad, step); }      /* DMEM -> DDR */
          else          { efet_memcpy(buf + as, src, step);  memcpy(dst, buf + as, step); }           /* DDR -> DMEM */
      if (len)
          if (src_dmem) { memcpy(buf + ad, src, len);            efet_memcpy_any(dst, buf + ad, len); }
          else          { efet_memcpy_any(buf + as, src, len);   memcpy(dst, buf + as, len); }

  memcpy_ddr_to_ddr_unaligned(dst, src, len, buf, chunk):       /* (src ^ dst) & 7 != 0 */
      as = src & 7;  ad = dst & 7;  c = chunk - 8;  b = buf + 8;  first = c - as;
      if (len < first) { efet_memcpy_any(b, src - as, len + as);  memcpy(buf + ad, b + as, len);
                         efet_memcpy_any(dst, buf + ad, len);  return; }
      efet_memcpy(b, src - as, c);  memcpy(buf + ad, b + as, first);  efet_memcpy(dst, buf + ad, first);
      done = first;  rem = len - first;  t = buf + ((dst + first) & 7);  w = (dst + first) & 3;
      for (; rem > c; rem -= c, done += c) {
          efet_memcpy(b, src + done, c);                         /* source is 8-aligned from here on */
          if (w == 0) memcpy_aligned32(t, b, c); else memcpy(t, b, c);       /* slide the chunk down inside the buffer */
          efet_memcpy(dst + done, t, c);
      }
      if (rem) { efet_memcpy_any(b, src + done, rem);  memcpy(t, b, rem);  efet_memcpy_any(dst + done, t, rem); }
  ```
  With this the only code of the class image not at statement level is the body of
  `memcpy_unaligned` (described above at the level of its word-composition scheme) and the LRO
  code (LRO: read later the same day, see the LRO section).
  `memcpy_unaligned(dst, src, n)` transcribed line by line **[S]** (2026-11-10, night; the scheme
  given above is confirmed, this is the exact form):
  ```
  if (n <= 5) { while (n--) *dst++ = *src++;  return; }
  while (dst & 3) { *dst++ = *src++;  n--; }                       /* destination to a word boundary */
  switch (src & 3) {                                               /* gather the bytes up to the next source word */
  case 1:  carry = src[0] << 16 | be16(src + 1);  src += 3;  n -= 3;  sh = 8;   break;
  case 2:  carry = be16(src);                     src += 2;  n -= 2;  sh = 16;  break;
  default: carry = src[0];                        src += 1;  n -= 1;  sh = 24;  break;     /* 3 */
  }
  rs = 32 - sh;
  #define STEP  { w = *(u32 *)src;  src += 4;  *(u32 *)dst = (carry << sh) | (w >> rs);  dst += 4;  carry = w; }
  for (k = n >> 5; k; k--) { STEP x 8 }
  if (n & 16) { STEP x 4 }   if (n & 8) { STEP x 2 }   if (n & 4) { STEP }
  r = n & 3;                                                       /* source bytes still unread */
  tail = r == 1 ? src[0] << 24 : r == 2 ? be16(src) << 16 : r == 3 ? be16(src) << 16 | src[2] << 8 : 0;
  out = (carry << sh) | (tail >> rs);  m = rs / 8 + r;             /* m = bytes still to store: the carried ones + r */
  if (m & 4) { *(u32 *)dst = out;        dst += 4;  out = tail << sh; }
  if (m & 2) { *(u16 *)dst = out >> 16;  dst += 2;  out <<= 16; }
  if (m & 1)   *dst = out >> 24;
  ```
  (`src & 3` cannot be 0 here: the dispatcher calls this routine only when `(src ^ dst) & 3` is
  non-zero and `dst` has just been aligned.) With this block every function of the class image
  is at statement level (the LRO code was read later the same day, see the LRO section). The UTIL copies of the three unaligned routines
  are the same algorithms with `memcpy`, `efet_memcpy` and `efet_memcpy_any` expanded in line
  (the `8191 >= src` direction test and the chunk loops were located in them; they were not
  transcribed a second time).

Fast-path helpers **[S]**:
* `M_ipsec_fragment_check(mtd)`: looks up the SA of the last handle in `mtd`; no SA → 0. For a
  tunnel-mode SA (`byte106 == 1`) when `mtd.length > sa.mtu` (the SA's MTU): IPv4 with DF
  set → −1; IPv4 without DF → `gFppGlobals.FG_ipsec_pre_frag != 0` (1 = pre-fragment); IPv6 → −1. In all
  other cases 0. Callers continue on a non-negative result and take the exception path on −1.
* `ct_keepalive(ct)`: `if (ct[+68] == 0) *(ct[+96] + 68) = 1` — marks the paired entry as
  recently used, once.
* `M_tnl_update_header(tnl, mtd)` **[S]** (rewritten 2026-11-10 after a line-by-line check): per-packet
  fields of the outer header just copied (`o` = packet start, `in = o + tnl.header_size`), by `tnl.mode`:
  ```
  case 0:  o->payload_len = mtd->length - 40;  break;                       /* IPv6 outer */
  case 1:  o->tot_len = mtd->length;                                        /* IPv4 outer, IPv6 inside */
           if (tnl->remote[0] == 0) o->daddr = *(u32 *)ALIGN4(mtd->priv.tnl.tnl_route + 16);   /* the word stored after the 16-byte route entry */
           o->ttl = tnl->hlim ? tnl->hlim : in[7];                          /* inner hop limit */
           e = (be16(in) >> 4) & 3;  if (e == 3) e = 2;                      /* inner ECN; "congestion experienced" becomes 2 */
           o->tos = (o->tos & ~3) | e;
           o->check = ip_fast_checksum_gen(o);  break;
  case 2:  o->payload_len = mtd->length - 40;                               /* IPv6 outer, IPv4 inside */
           e = in[1] & 3;  if (e == 3) e = 2;
           o->half0 = (o->half0 & ~0x0030) | (e << 4);  break;
  }
  return 0;
  ```
  Correction: with no fixed remote address the outer IPv4 destination is **not** taken from the
  inner packet (earlier wording) but from the word that follows the route entry the fast path
  saved in `mtd.priv.tnl.tnl_route` — a per-route tunnel end-point supplied by the control
  plane. The ECN copy is not verbatim either: value 3 is replaced by 2 in both directions (as coded).
* `M_pppoe_update_length(mtd)`: PPPoE length field (at packet start + 18) `= length − 20`.
* `dmem_packet_writeback(mtd)` (re-checked 2026-11-10: agrees; the DDR address of a DMEM position `x` is `mtd.rx_next + (mtd.data & 0xff) + (x − mtd.data)`): copies the part of the packet still held in DMEM back to its
  DDR buffer (`efet_memcpy` from the 8-aligned packet start up to `rx_dmem_end`) and returns
  the DDR address of the packet start.

Packets returned by the UTIL PE, and freeing **[S]**:
* `M_IPV4_process_rtp_from_util(mtd)` (type 2): the UTIL header sits at the 4-aligned address
  after `mtd[+28]`; socket id `hdr.relay.socket_id` = 0 → `M_EXPT_process_packet`; otherwise
  `offset += hdr.relay.l4offset + 8`, `length −= hdr.relay.l4offset + 8`,
  `sock = SOCKET_find_entry_by_id(mtd, id)` and
  `IPv4_send_rtp_packet(mtd, sock, hdr.relay.update, hdr.relay.payload_diff)`. The fields read here
  (`relay_info_out`: `l4offset`, `socket_id`, `update`, `payload_diff`) are the ones `util:SOCKET4_send_rtp_packet` writes.
* `M_IPsec_inbound_process_from_util(mtd)` (type 0; re-checked line by line 2026-11-10, DWARF names of `lmem_trailer_t` / `ipsec_info_out`): `t = (mtd.rx_dmem_end + 3) & ~3`; `if (t.flags != 0x20) { mtd.rx_dmem_end −= t.adj_dmem; mtd.length −= t.sa_adj_len; mtd.ipsec_offset = t.sa_adj_len; }` — the three adjustments are skipped for a transport-mode result (`flags == 0x20`; the earlier text made them unconditional); then always `mtd.offset += t.l2hdr_len; mtd.length −= t.l2hdr_len; mtd.flags |= t.flags; mtd.sec_sa_op = t.sa_op; mtd.sec_sa_h[0..1] = t.sa_handle[0..1];` and by `t.proto`: 0 → `M_IPV4_process_packet`, 1 → `M_IPV6_process_packet`, other → `M_EXPT_process_packet`. `t.flags` is the value UTIL wrote as 32 / 64 / 96 (transport, tunnel with IPv4 outer, tunnel with IPv6 outer): OR-ed into `mtd.flags` it becomes exactly the `mtd.flags & 0x60` test by which the fast path recognises a packet that has come out of inbound IPsec.
* `M_ipsec_prefragment_outbound(mtd, mtu, l2len, itf_type)` **[S]** (190 bytes, 2026-11-10; it had
  no description of its own). Called when `M_ipsec_fragment_check` returned a positive value
  (`gFppGlobals.FG_ipsec_pre_frag` set, tunnel-mode SA, packet longer than the SA's MTU), after
  the caller has already put the L2 header in front:
  ```
  ip  = mtd->data + mtd->offset + l2len;   len = mtd->length - l2len;
  if (mtd->sec_proto == 0) m = IPv4_fragment_packet(mtd, ip, mtu, len, itf_type);
  else { (extension-header walk);  m = IPv6_fragment_packet(mtd, ip, p_nh, mtu, unfrag_len, len, itf_type); }
  if (!m) return;
  m->next = 0;
  for (x = mtd; x; x = x->next) { x->length -= l2len;  x->offset += l2len; }      /* take the L2 header off again */
  for (x = mtd; x; x = nx)      { nx = x->next;  M_IPS_OUT_process_packet(x); }
  ```
  **As coded this does not do what its shape suggests.** The two loops walk a chain of metadata
  blocks, but in this build the fragmenters return only the *last* fragment in `mtd` and queue
  all earlier fragments themselves, straight to the transmit queue (`TMU_PHY_INQ_PKTPTR`) with
  the output port and queue that the caller's L2 step has just set. So only the last fragment
  reaches `M_IPS_OUT_process_packet`; the earlier ones leave as ordinary frames, unencrypted.
  The same "walk the returned chain" loop is in every caller of the fragmenters. It is harmless
  where the caller only transmits (`M_IPV4_process_packet` plain path, NAT-PT, `M_TNL_OUT` after
  encapsulation), but the tunnel branch of `M_IPV4_process_packet` has the same problem as this
  function: it fragments *before* `M_TNL_OUT_process_packet`, so the earlier fragments are queued
  without the tunnel header (and before any L2 header or output port has been set).
  Whether these paths are ever taken depends on the host (route MTU versus tunnel MTU, and
  `FG_ipsec_pre_frag`); not verified on hardware.
* `M_bridge_enqueue(mtd)` = `M_BRIDGE_process_packet(mtd)`.
* `__free_packet(mtd)`: `*(0xc1020010) = regMask[pbuf_i]` (release the RX buffer slot) and,
  when `mtd.rx_next` is set, `*(0xc0250034) = mtd.rx_next` (return the DDR buffer).
  `free_packet(mtd)` = `__free_packet` + `pe_status[16]++` (drop counter).

Utilities **[S]**: `checksum_partial(_nofold)`, `pseudoheader_checksum`, `ip_fast_checksum`,
`memset`, `memcpy_aligned`, `efet_memcpy_any`, `class_efet_wait`, `TESTEQ_MACADDR2`,
`COPY_MACADDR2`, `__swab32`, `timediff`, `cycles_diff`, `SOCKET4/6_get_route`.

Checksum helpers at statement level **[S]** (2026-11-10; they were only named before — the UTIL
image has the same code):
```
checksum_partial_nofold(p, n, sum):  for (i = 0; i < n / 2; i++) sum += *(u16 *)(p + 2*i);
                                     if (n & 1) sum += p[n - 1] << 8;
                                     return sum;                          /* 32-bit, not folded */
checksum_partial(p, n, sum):         s = checksum_partial_nofold(p, n, sum);
                                     while (s >> 16) s = (s & 0xffff) + (s >> 16);
                                     return ~s & 0xffff;
ip_fast_checksum(ip, ihl):           return checksum_partial(ip, ihl * 4, 0);
udpheader_checksum(udp, sum):        return checksum_partial(udp, 8, sum);
pseudoheader_checksum(saddr, daddr, len, proto):                          /* IPv4 */
    return (saddr >> 16) + (saddr & 0xffff) + (daddr >> 16) + (daddr & 0xffff) + (len & 0xffff) + (proto & 0xff);
ipv6_pseudoheader_checksum(saddr*, daddr*, len, proto):
    s = 0;  for (i = 0; i < 8; i++) s += saddr.half[i] + daddr.half[i];
    return s + len + (proto << 8);                                        /* as coded */
```
The IPv4 pseudo-header adds the protocol number as it stands; the IPv6 one adds it **shifted
left by 8** (`35 a8` = `shl r11, #8`, a plain two-address shift). On this big-endian core the
16-bit words are summed in network order, so RFC 2460's pseudo-header calls for `+ proto`, as
in the IPv4 helper; `proto << 8` is what a little-endian implementation would add. The same
shift is inlined in `util:voicebuf_timer_handler`. If the reading is right, every checksum
that goes through this helper (NAT-PT in both directions, RTP over IPv6) is off by
`proto · 255`. Recorded as coded; not verified on hardware.

`M_TNL_IN_process_packet(mtd)` **[S]**: `tnl = mtd.priv (+44)`; none → `M_EXPT_process_packet`;
`mtd.flags |= 0x0002` (bit 17 of the word at `+16`, i.e. bit 1 of the 16-bit `flags` field — wording corrected 2026-11-10); skip the outer header (`offset += tnl.header_size; length −= tnl.header_size`);
`mtd.queue = tnl.priority`; `n = tnl.output_proto`: `0xff` → `M_bridge_enqueue(mtd)`, otherwise the
inner packet goes to `gFppGlobals.handler[n](mtd)` (indirect call).

`M_IPS_IN_process_packet(mtd)` **[S]**: address family from `mtd.sec.sec_proto`; a 16-byte destination
key is built on the stack (IPv4: the destination address and three zero words; IPv6: the four
destination words); header length and protocol from the IPv4 header (`(ihl & 0xf) << 2`,
`iph[9]`) or from `mtd.sec.sec_L4off` / `mtd.sec.sec_L4_proto`; `spi` = first word after the IP header for ESP
(protocol 50), second word for AH; `sa = M_ipsec_sa_cache_lookup_by_spi(key, spi, …)`; no SA →
host; SA without flag `sa.flags & 0x10` → `free_packet`; otherwise `mtd.sec.sec_sa_h[0] = sa.handle` (the
SA handle), `mtd.sec.sec_pe.l2len[0] = offset − 96`, frame start restored, `output_port = 3`, queue 0, and
`M_PKT_TX_util_process_packet(mtd, 0)` — the packet goes to the UTIL PE for decryption. Re-checked line by line 2026-11-10: agrees; also `mtd.sec_sa_op = 0`, and the restored start is `offset = 96 + mtd.baseoff` (length adjusted by the same amount).

`M_PKT_TX_util_process_packet(mtd, channel)` **[S]** — hand-off to the UTIL PE: `p = data +
offset`, aligned down to 8 (`pad = p & 7`); a 24-byte header is written below it:
`[p−24]` = word with `pad` in bits 0-3 and `mtd.input_port & 0xf` in bits 4-7 (other bits kept),
`[p−24]` half = `mtd.flags` high half, `[p−22]` byte = `channel`, `[p−20]`,`[p−16]`,`[p−12]` =
`mtd[+44]`, `mtd[+48]`, `mtd[+52]`, **`[p−8]` = `0xffd8ffe0`, `[p−4]` = `0x00104a46`**;
`offset −= 24 + pad; length += 24 + pad; output_port = 7`; `M_PKT_TX_process_packet(mtd)`. (Port 7 is a pseudo-port: in `M_PKT_TX_process_packet` it only steers past the host-header branch — `q = mtd.queue`, the channel's queue 0-3 set by the caller — and is then clamped to 3, so the frame leaves through TMU port 3, queues 0-3, which the fourth TMU PE forwards to the UTIL input (`tmu_behaviour.md`, "TMU 3: who is behind which queues"; noted 2026-11-11).)
This is field for field the header `util:M_Util_RX_process_packets` validates and unpacks
(signature, pad nibble, port nibble, channel byte, three pass-through words). In both images' DWARF this header is `util_rx_hdr_t`: one word of bit-fields `mtd_flags:16`, `packet_type:8` (the channel), `rcv_phyno:4` (the port nibble), `data_offset:4` (the pad nibble), then `word[3]` and the 64-bit `magic_num` = `0xffd8ffe0_00104a46` (named 2026-11-11).

`pfe_icc(port, pkt)` **[S]** — "is this packet droppable under congestion?" (1 = yes):
ethertype walk with VLAN nesting (`0x8100`, `0x88a8`: step 4 bytes, and when the port has VLAN
rules check VID and priority against up to `n` 8-byte range records); `0x0800` →
`pfe_icc_ipv4`, `0x86DD` → `pfe_icc_ipv6`, PPPoE `0x8864` with PPP `0x0021`/`0x0057` → the same
two; ARP `0x0806`, PPPoE discovery `0x8863`, EAPOL `0x888e` → 0 (never dropped); any other
ethertype is looked up in the port's protected-ethertype list in `icctab` (count byte, halfword
entries) → 0 when listed, else 1.
Re-checked line by line 2026-11-10: agrees. Details: PPPoE with any other PPP protocol returns 0 (protected); the VLAN rule records are `{vid_from, vid_to, prio_from, prio_to}` at `icctab+600+32·port` (count at `+140+port`), matched against the 12-bit VID and the 3-bit priority; the protected-ethertype list is at `icctab+144+8·port` (count at `+128+port`).

The helpers of `pfe_icc` at statement level **[S]** (2026-11-10; they were only named before).
`icctab` is DWARF `ICCTAB`; "protected" = never dropped under congestion (return 0), 1 = may be
dropped:
```
pfe_icc_init():
    icctab.bmu1_threshold = 64;  icctab.bmu2_threshold = 128;
    for (port = 0; port < 3; port++) set bits 1, 2 and 58 in icctab.ipproto[port];     /* ICMP, IGMP, ICMPv6 */

pfe_icc_ipv4(port, ip):
    proto = ip->proto;
    if (bit(icctab.ipproto[port], proto))      return 0;
    if (bit(icctab.dscp[port], ip->tos >> 2))  return 0;
    for (i = 0; i < icctab.num_ipv4addr[port]; i++) {                  /* 8-byte records {addr, masklen, which} */
        r = &icctab.ipv4addr[port][i];
        a = r->which ? ip->daddr : ip->saddr;
        if (((a ^ r->addr) & (~0 << (32 - r->masklen))) == 0) return 0;
    }
    if (proto == 6 || proto == 17) {
        n = icctab.num_port[port];  if (n == 0) return 1;
        for (i = 0; i < n; i++) {                                      /* 8-byte records: source range, destination range */
            r = &icctab.port[port][i];
            if (r->sfrom <= sport && sport <= r->sto && r->dfrom <= dport && dport <= r->dto) return 0;
        }
        return 1;
    }
    if (proto == 41) return pfe_icc_ipv6(port, ip + 20) == 0;          /* as coded: the inner result is inverted */
    return 1;
```
`pfe_icc_ipv6(port, ip6)` (412 bytes) — statement level **[S]** (2026-11-10, transcribed line by
line; before it was read for structure only):
```
pfe_icc_ipv6(port, ip6):
    nh = ip6->nexthdr;  n = 40;
    while (nh == 0 || nh == 43 || nh == 60) { nh = ip6[n];  n += (ip6[n+1] + 1) << 3; }    /* hop-by-hop, routing, dest. options */
    if (bit(icctab.ipproto[port], nh))                    return 0;
    if (bit(icctab.dscp[port], (ip6->half0 >> 6) & 0x3f)) return 0;
    for (i = 0; i < icctab.num_ipv6addr[port]; i++) {                  /* 20-byte records {addr[16], masklen, which}, 4 per port */
        r = &icctab.ipv6addr[port][i];
        a = r->which ? &ip6->daddr : &ip6->saddr;   p = r->addr;
        for (bits = r->masklen; ; bits -= 16, a += 2, p += 2) {         /* halfword by halfword */
            if (bits == 0) return 0;                                    /* whole prefix equal (masklen 0 matches everything) */
            if (bits > 15) { if (be16(a) != be16(p)) break;  continue; }
            if (((be16(a) ^ be16(p)) >> (16 - bits)) != 0) break;       /* the top `bits` bits of the last halfword */
            return 0;
        }
    }
    if (nh != 6 && nh != 17) return 1;
    cnt = icctab.num_port[port];  if (cnt == 0) return 1;
    sport = be16(ip6 + n);  dport = be16(ip6 + n + 2);
    for (i = 0; i < cnt; i++) {
        r = &icctab.port[port][i];                                      /* 8 bytes: sfrom, sto, dfrom, dto */
        if (r->sfrom <= sport && sport <= r->sto && r->dfrom <= dport && dport <= r->dto) return 0;
    }
    return 1;
```
Offsets in `icctab`: protocol bitmaps `+8 + 32·port`, DSCP bitmaps `+104 + 8·port`, IPv6 address
counts `+134 + port`, port-range counts `+137 + port`, IPv6 address records `+264 + 80·port`,
port-range records `+504 + 32·port`. Unlike the inline unfragmentable-length walk (`module_ipv6.h`, used before `IPv6_fragment_packet`) this one reads the next
header and the length of the *same* extension header, so it does not lag. A fragment header
(44) ends the walk and is then treated as the upper-layer protocol.
For IPv6-in-IPv4 (`proto == 41`) `pfe_icc_ipv4` returns the *negation* of the inner check
(`seteq` against 0), while `pfe_icc` itself passes the inner results through unchanged; recorded
as coded.

`M_IPS_OUT_process_packet(mtd)` **[S]** (572 bytes; first the earlier outline, field
arithmetic summarised): loop over the SA handles recorded in `mtd` (count `byte51`, 16-bit
handles from `+52`), last to first: `sa = M_ipsec_sa_cache_lookup_by_h(handle)`; no SA or SA
not usable (`byte107 & 0x10` clear) → `M_EXPT_process_packet` (or `free_packet` when the packet
is already marked). Tunnel-mode SAs (`sa.mode == 1`) get an outer IP header built from the
SA's template: for IPv4 (`sa.family == 0`) TOS copied from the inner header, protocol 4 (inner
IPv4) or 41 (inner IPv6), the DF bit copied unless SA flag bit 2, total length, and
`ip_fast_checksum`; for IPv6 traffic class and flow-label bits merged, next header 4/41, payload
length; the template (`sa.header_len` bytes) is copied in front with `memcpy` and `offset`/`length`
adjusted. For every SA `outbound_build_headers(mtd, sa + 104)` builds the L2 header (corrected below — not an ESP/AH header) and
its length is recorded in a small stack array. Finally the per-SA lengths go to `mtd.sec.sec_pe.l2len[0]/[1]`,
the original queue and output port are saved in `mtd.sec.sec_pe.queue` / `.output_port`, `queue = 1`, `output_port = 3`
and `M_PKT_TX_util_process_packet(mtd, 1)` sends the packet to the UTIL PE for encryption
(channel 1; inbound used channel 0).

Statement level **[S]** (2026-11-10, whole body). The SA record's first bytes are the outer
header template (`sa[0…]`, length `sa.header_len`); `sa.family` = outer family (0 = IPv4),
`sa.mode` = 1 for tunnel mode, `sa.flags` flags (`0x10` usable, `0x04` clear DF).
```
i = (s8)mtd->sec.sec_sa_op;  lens[0] = lens[1] = 0;  sa = 0;
while (i >= 0) {
    sa = M_ipsec_sa_cache_lookup_by_h(mtd->half[26 + i], 0x600);
    if (!sa || !(sa->flags & 0x10)) goto fail;
    if (sa->mode == 1) {                                   /* tunnel mode: add the outer header */
        if (!mtd[+44]) {                                      /* no output route recorded yet: step over L2 */
            l2 = mtd[+20]->byte6;  mtd->offset += l2;  mtd->length -= l2;
            memcpy(p - sa->header_len - 26, p - 26, 28);         /* p = data + offset; keep the 28 bytes in front */
        }
        ip = data + offset;
        if (sa->family == 0) {                               /* IPv4 outer */
            if (!mtd->sec.sec_proto) { sa.ip4.TypeOfService = ip[1];  sa.ip4.Protocol = 4;  sa.ip4.Flags_FragmentOffset = (sa->flags & 4) ? 0 : ip.frag_off & 0x4000; }
            else              { sa.ip4.TypeOfService = ip.half0 >> 4;  sa.ip4.Protocol = 41; }
            sa.ip4.TotalLength = mtd->length + sa->header_len;  sa.ip4.HeaderChksum = 0;  sa.ip4.HeaderChksum = ip_fast_checksum(sa, sa.ip4.Version_IHL & 0xf);
        } else {                                              /* IPv6 outer */
            if (!mtd->sec.sec_proto) { sa.ip6.Version_TC_FLHi = (sa.ip6.Version_TC_FLHi & 0xf00f) | (ip[1] << 4);  sa.ip6.NextHeader = 4; }
            else { sa.ip6.Version_TC_FLHi = (sa.ip6.Version_TC_FLHi & 0xf000) | (ip.half0 & 0x0fff);  sa.ip6.FlowLabelLo = ip.half2;  sa.ip6.NextHeader = 41; }
            sa.ip6.TotalLength = mtd->length;
        }
        memcpy(data + offset - sa->header_len, sa, sa->header_len);
        if (!mtd[+44]) { mtd->offset -= l2;  mtd->length += l2; }
        mtd->offset -= sa->header_len;  mtd->length += sa->header_len;
    }
    i = (s8)(i - 1);
    if (i == -1) break;
    n = outbound_build_headers(mtd, sa + 104);  lens[1 + i] = n;  mtd->offset += n;  mtd->length -= n;
}
if (!sa) return;
lens[0] = outbound_build_headers(mtd, sa + 104);
mtd->sec.sec_pe.l2len[1] = lens[1];  mtd->sec.sec_pe.l2len[0] = lens[0] + lens[1];
mtd->sec.sec_pe.queue = mtd->queue;  mtd->sec.sec_pe.output_port = mtd->output_port;  mtd->queue = 1;  mtd->output_port = 3;
M_PKT_TX_util_process_packet(mtd, 1);  return;
fail:  if (mtd->flags & 0x10) free_packet(mtd); else M_EXPT_process_packet(mtd);
```
(`mtd->sec.sec_proto` = 0 for an IPv4 inner packet. The IPv6-in-IPv6 case copies traffic class and
the whole flow label from the inner header; the listing does it in two masked steps.)

**Correction (2026-11-10, late): `outbound_build_headers` builds the L2 header, not an ESP/AH
header**, and the bytes `mtd.sec.sec_pe.l2len[0]/[1]` are L2 header lengths (DWARF: `sec_pe.l2len[2]`, UTIL
`sec_path.l2_len[2]`). The function had no description of its own; statement level **[S]**:
```
outbound_build_headers(mtd, &sa->family):
    rt = mtd->sec_rt;                                    /* route saved by the fast path, or 0 */
    if (rt) {
        itf = rt->itf;  et = (sa->family == 1) ? 0x86dd : 0x0800;  n = 14;
        if (itf->type & 4) { M_pppoe_encapsulate(mtd, itf, et, 1);  itf = itf->phys;  n = 22;  et = 0x8864; }
        if (itf->type & 2) { M_vlan_encapsulate(mtd, itf, et, 1);   itf = itf->phys;  n += 4;
                             if (itf->type & 2) { M_vlan_encapsulate(mtd, itf, 0x8100, 1);  itf = itf->phys;  n += 4; }
                             et = 0x8100; }
        mtd->length += 14;  mtd->offset -= 14;  mtd->output_port = itf->id;
        eth = mtd->data + mtd->offset;  eth->dst = rt->dstmac;  eth->src = itf.mac;  eth->type = et;
    } else n = mtd->hwparse->pLayer3Hdr;                 /* packet from the host: its L2 header is already there */
    M_expt_updateL2(mtd, sa->family, &mtd->sec.sec_proto);      /* fix ethertype / PPP protocol; leaves the L2 kind bits (2 = VLAN, 4 = PPPoE) in byte +48 */
    return n;
```
So in `M_IPS_OUT_process_packet` the values collected in `lens[]` are the lengths of the L2
header that precedes the data to be encrypted (`offset += n; length −= n` steps over it for the
next SA of a bundle), and what the UTIL PE receives as `l2_len[idx]` is the number of bytes to
leave in clear at the front of the buffer. The ESP/AH header itself is produced by the crypto
engine (the destination descriptor list is 128 bytes longer than the source). The last
statement also settles an earlier remark: byte `+48` is `sec_proto` (inner family) while the
class PE works on the packet, but at the hand-off it holds the L2 kind bits written by
`M_expt_updateL2` — exactly what the UTIL PE reads there as `sec_outitf` (bit 2 VLAN, bit 4
PPPoE) to repair the PPPoE length after encryption. The two images agree on this byte.

**Seventh cross-image agreement.** The class→UTIL header passes `mtd[+44]`, `mtd[+48]`,
`mtd[+52]` through as three words, which arrive in the UTIL block at `+24`, `+28`, `+32`. So
`byte44/45` (L2 header lengths, `l2len[]`) are exactly `util:m->byte[24 + idx]`, `byte46/47`
(saved output port and queue) are the `m->byte26`, `m->byte27` that
`util:M_ipsec_outbound_callback` passes to `util_send_to_outputport`, `byte51` (index of the
last SA) is `util:m->byte31` — counted down there once per engine pass — and the 16-bit handles
at `+52…` are `util:m->half[16 + idx]`.

**Correction to the agreement above — port and queue are crossed (2026-11-10, late).** Checking the
two bytes against each image's own DWARF shows that they do *not* line up:

| | byte 2 of the word (`class +46` = `util +26`) | byte 3 (`class +47` = `util +27`) |
|---|---|---|
| class `sec_pe_info` (DWARF) | `output_port` | `queue` |
| class code (`M_IPS_OUT_process_packet`, `14caa…14cb6`) | `mtd[+46] = mtd.output_port` (byte `+13`) | `mtd[+47] = mtd.queue` (byte `+14`) |
| util `sec_path` (DWARF) | `queue` | `output_port` |
| util code (`M_ipsec_outbound_callback`, `3f8570a…`) | second argument (`queue`) of `util_send_to_outputport` | first argument (`port`) |

The word is carried verbatim in the class→UTIL header, so as coded the UTIL PE transmits an
encrypted packet on port = the class PE's *queue* number and queue = the class PE's *output port*
number. The two structure definitions differ between the images in exactly this way, so this
is a disagreement of the original sources (the two images were built against different
versions of the structure), not a decoding slip: both member orders are confirmed by the code
of their own image. It is invisible when queue and port are both 0 and would misroute
otherwise. Not verified on hardware.

`M_tnl_add_header(mtd, tnl)` **[S]**: `n = tnl.header_size` (outer header length); `offset −= n;
length += n; memcpy(data + offset, tnl + 24, n)` (the tunnel's stored header template);
`M_tnl_update_header(tnl, mtd)` (per-packet fields); returns the new packet start. Together with
`M_TNL_IN_process_packet` this fixes the tunnel record: template at `+24`, its length at `+80`,
queue at `+84`, inner protocol index at `+88`.

`M_TNL_OUT_process_packet(mtd)` **[S]** for the first half (772 bytes): `gTNLCtx` holds two
156-byte tunnel records (enabled when `byte85 & 1`); `mtd.priv` must point at one of them,
otherwise the packet goes to the host. `tnl.proto != 1` selects the second half of the
function (IPv4 outer header; `proto` (+82) = outer family, 0 = IPv4, 1 = IPv6 — corrected 2026-11-10: `M_tnl4_match_ingress` requires 0, `M_tnl6_match_ingress` requires 1 and `mode` (+81) ∈ {0, 2}; `mode` (+81) is the tunnel mode that `M_tnl_update_header` switches on). Secured tunnel (`byte85 & 2`): no route
(`tnl[+8] == 0xffff`) → host; the tunnel's SA handles (`tnl.SA_nr` of them, list at `+136`,
walked with pre-increment loads) are each looked up and the usable ones stored into
`mtd.half[52…]` with their count; `M_tnl_add_header(mtd, tnl)`; `mtd[+44] = tnl + 8`;
`mtd.sec.sec_proto = tnl.proto`; `M_IPS_OUT_process_packet(mtd)`. Plain tunnel:
`M_tnl_add_header`, then the route's interface chain is unwound exactly as in the IPv4 output
stage (PPPoE bit 2 → `M_pppoe_encapsulate` with `0x86DD`, VLAN bit 1 → `M_vlan_encapsulate`
up to twice), the Ethernet header is written (destination MAC `tnl[+12…+17]`, source MAC
`itf.mac_addr`, ethertype), `output_port = itf.id`, and the length is compared with the
tunnel MTU `tnl.route.mtu` — fragmentation (`IPv6_fragment_packet`) or
`M_PKT_TX_process_packet`.
Corrections and the IPv4-outer half at statement level (2026-11-10, from the regenerated listing): in *both* halves `tnl.state & 2` must be set and the route word `tnl[+8]` must not be `0xffff`, otherwise the packet goes to the host — so bit 1 of `byte85` means "tunnel usable for output", not "secured"; the secured path of the IPv6-outer half is selected by `tnl.secure != 0` (SA handles `tnl.SA_nr` of them from `+136`; a missing or unusable SA → host).
```
/* tnl.proto == 0: IPv4 outer header (any value other than 0 or 1 -> host) */
limit = tnl.frag_off;  mtu = tnl.route.mtu;
if (limit) {                                   /* path-MTU style limit for the inner packet */
    eff = mtu - 20;
    if (eff <= 0x43) goto host;
    if (eff <= 0x4ff) { eff = 1280;  limit = 0; }
    if (mtd->length > eff) goto host;          /* too big: the host sends the ICMP error */
}
tnl.half30 = limit;
hdr = M_tnl_add_header(mtd, tnl);  len0 = mtd->length;
l2_out(0x0800) with itf = tnl[+8], destination MAC = tnl[+12..+17];      /* PPPoE / VLAN / Ethernet, as elsewhere */
if (len0 <= mtu) M_PKT_TX_process_packet(mtd);
else if (limit) goto host;
else for (m = IPv4_fragment_packet(mtd, hdr, mtu, len0, tnl[+8]->flags); m; m = nx) { nx = m->next;  M_PKT_TX_process_packet(m); }
```
IPv6-outer half at statement level **[S]** (2026-11-10, read line by line; with it the whole
function is at statement level):
```
tnl = (gTNLCtx[0].state & 1 && mtd->priv.tnl.tnl_h == &gTNLCtx[0]) ? &gTNLCtx[0]
    : (gTNLCtx[1].state & 1 && mtd->priv.tnl.tnl_h == &gTNLCtx[1]) ? &gTNLCtx[1] : 0;
if (!tnl) goto host;
if (tnl->proto == 1) {                                              /* IPv6 outer header */
    if (!(tnl->state & 2) || tnl->route.itf == 0xffff) goto host;
    if (tnl->secure) {
        mtd->priv = {0, 0, 0};
        if (tnl->SA_nr == 0) goto host;
        for (i = 0; i < tnl->SA_nr; i++) {
            sa = M_ipsec_sa_cache_lookup_by_h(tnl->hSAEntry_out[i] /* +138 + 2i */, 0x600);
            if (!sa || !(sa->flags & 0x10)) goto host;
            mtd->sec_sa_h[i] = sa->handle;                         /* mtd +52 + 2i */
        }
        M_tnl_add_header(mtd, tnl);  mtd->sec_rt = &tnl->route;  mtd->sec_proto = tnl->proto;
        M_IPS_OUT_process_packet(mtd);  return;
    }
    hdr = M_tnl_add_header(mtd, tnl);  len0 = mtd->length;
    l2_out(0x86dd) with itf = tnl->route.itf, destination MAC = tnl->route.dstmac;     /* PPPoE / VLAN / Ethernet, output_port */
    if (len0 <= tnl->route.mtu) { M_PKT_TX_process_packet(mtd);  return; }
    (walk for the unfragmentable length n, starting at 40 with the next-header byte at hdr + 6: 0 and 43 are
     stepped over, 60 only before a 43; the step added to n is taken from the previous header, see below)
    if (IPv6_fragment_packet(mtd, hdr, &nexthdr_byte, tnl->route.mtu, n, len0, tnl->route.itf->type))
        for (m = mtd; m; m = nx) { nx = m->next;  M_PKT_TX_process_packet(m); }
    return;
}
if (tnl->proto != 0) goto host;
(IPv4-outer half, above)
host:  M_EXPT_process_packet(mtd);
```
Corrections to the first paragraph: the SA handles are the `hSAEntry_out` array at `+138`
(not `+136`), and a missing or unusable SA sends the packet to the host (nothing is skipped).
The extension walk has the one-header lag of the inline unfragmentable-length walk (`module_ipv6.h`; the header walk at the top of `M_IPV6_process_packet` itself does not lag)
(the first step length is computed from the byte at `hdr + 7`, the hop limit); it has no
effect here because the tunnel's header template carries no extension headers, so the walk
stops at once with `n = 40`.
Second half, earlier summary (superseded by the two statement-level blocks above): before `IPv6_fragment_packet` the length of the unfragmentable part is
found by walking the outer header's extension chain from offset 40 (next header 0, 43 and 60 —
hop-by-hop, routing, destination options — each `(len + 1) · 8` bytes); the returned fragment
list is then sent one block at a time with `M_PKT_TX_process_packet`. The other outer family
(`tnl.proto == 0`, IPv4 outer header): the tunnel must be routed, else host; with the
tunnel's "limit" word (`tnl.frag_off`) set, an effective size `mtu − 20` is computed (too small
→ host; below 1280 it is raised to 1280 and the limit cleared) and a packet at or above it
goes to the host instead of being fragmented; `M_tnl_add_header`; the same PPPoE / VLAN /
Ethernet output stage with ethertype `0x0800`; a result longer than the MTU is split with
`IPv4_fragment_packet` and each fragment transmitted, otherwise one
`M_PKT_TX_process_packet`.

`IPv4_fragment_packet(mtd, iph, mtu, len, itf_flags)` — whole body at statement level **[S]**
(2026-11-10, from the regenerated listing; it supersedes the outline that follows in two
points: the earlier fragments are *transmitted from inside the function*, and only the last
fragment is returned to the caller in `mtd`).
```
d   = alloca(8);                                   /* transmit descriptor scratch */
pl  = (mtu - 20) & 0xfff8;                         /* payload bytes per fragment */
iph->id = gFppGlobals.FG_identification++;
left  = (len - 20) - pl;                           /* payload still to send after this fragment */
pppoe = itf_flags & 4;
cur  = mtd->data + mtd->offset;                    /* current start of the packet in the DMEM window */
hoff = (iph - cur) + 20;                           /* everything up to the end of the IPv4 header */
src  = mtd->ddr + (cur & 0xff);                    /* the same position in the original DDR buffer */
flen = hoff + pl;   mtd->length = flen;
if (pppoe) M_pppoe_update_length(mtd);
iph->frag_off = 0x2000;  iph->tot_len = pl + 20;  iph->check = 0;
iph->check = ip_fast_checksum(iph, iph[0] & 0xf);
ddr[0] = dmem_header_writeback(mtd);  lens[0] = mtd->length;        /* fragment 0 stays in its buffer */
inwin = 256 - ((cur + hoff) & 0xff);               /* payload bytes that fit the DMEM window after the header */
for (done = 0, n = 1; ; ) {
    do buf = *(0xc0250030); while (!buf);          /* a fresh DDR buffer */
    mtd->ddr = buf;  mtd->rx_dmem_end = cur + hoff;
    done += pl;  left -= pl;
    if (left <= 0) break;                          /* this is the last fragment */
    iph->frag_off = (done >> 3) | 0x2000;  iph->tot_len = pl + 20;  iph->check = 0;
    iph->check = ip_fast_checksum(iph, iph[0] & 0xf);
    mtd->length = flen;
    copy_payload(pl);
    ddr[n] = dmem_header_writeback(mtd);  lens[n] = mtd->length;
    if (++n == 5) goto too_many;
}
rem = left + pl;                                   /* 1 … pl bytes */
iph->frag_off = done >> 3;  iph->tot_len = rem + 20;  iph->check = 0;
iph->check = ip_fast_checksum(iph, iph[0] & 0xf);
mtd->length = rem + hoff;
if (pppoe) M_pppoe_update_length(mtd);
copy_payload(rem);
for (i = 0; i < n; i++) {                          /* queue the finished fragments for transmission */
    d = { .word0 = ddr[i], .byte4 = mtd->output_port, .byte5 = mtd->queue, .half6 = lens[i] };
    efet_memcpy(0xc0310008, &d, 8);
    pe_status[12]++;
}
return mtd;                                        /* the last fragment; the caller transmits it */

too_many:                                          /* a fifth non-final fragment would be needed */
for (i = 4; i >= 1; i--) *(0xc0250034) = ddr[i] & ~0x7ff;       /* post-decrement walk over the list */
mtd->ddr = ddr[0];  free_packet(mtd);  return 0;

copy_payload(k):
    if (inwin < k) { efet_memcpy(cur + hoff, src + hoff + done, inwin);  mtd->rx_dmem_end += inwin;
                     memcpy_ddr_to_ddr(buf + 256, src + hoff + done + inwin, k - inwin,
                                       (mtd->pbuf_i + 8) << 7, 128); }
    else           { efet_memcpy(cur + hoff, src + hoff + done, k);      mtd->rx_dmem_end += k; }
```
So a datagram is cut into at most five fragments (four queued here plus the returned one);
needing more frees everything and returns 0. The 8-byte record written to `0xc0310008` is the
same transmit descriptor the normal TX path produces: DDR address, two bytes copied from the
metadata block (`+13`, `+14`: output port and queue), 16-bit length. The fragment payload is
taken from the *original* DDR buffer (`src`), each new buffer receiving the first `inwin` bytes
through the DMEM window and the rest by a DDR-to-DDR copy to `buf + 256`. (For the last
fragment the listing compares `inwin` and `rem` signed, `ble`, and takes the split path also
when they are equal.)

`IPv6_fragment_packet(mtd, ip6h, nh_ptr, mtu, unfrag_len, total_len, itf_flags)` **[S]** head,
loop checked against the IPv4 one (same calls in the same order, same limit of five, same
`0xc0310008` descriptor loop, same `too_many` exit): the next-header byte at `nh_ptr` is saved
and replaced by 44; `id = gIPv6Ctx[0]++` (0 is skipped); an 8-byte Fragment header is kept on
the stack — `{saved next header, 0, 16-bit offset/M, 32-bit id}`, first one with offset 0 and
`M = 1`; payload per fragment `pl = (mtu − 8 − unfrag_len) & 0xfff8`; the unfragmentable part
is moved 8 bytes towards the start of the buffer (`memcpy(cur − 8, cur, …)`,
`mtd->offset −= 8`) and the Fragment header copied in behind it; `ip6h->payload_len =
unfrag_len − 32 + pl` (relative to the 40-byte base header, with the 8 new bytes); then the
same buffer-per-fragment loop, each fragment's offset/M halfword rewritten in the on-stack
header before it is copied, the last one with `M = 0` and its own payload length.

Re-checked line by line (2026-11-10, night) — exact quantities, and an inconsistency **in the
code itself** that the summary above glossed over. With `cur` = packet start on entry,
`hoff = (ip6h − cur) + unfrag_len` (everything up to the end of the unfragmentable part) and
`H = hoff + 8`:
```
fh  = { saved next header, 0, half 0x0001, id }                    /* on the stack; id = old gIPv6Ctx[0], counter skips 0 */
pl  = (mtu - 8 - unfrag_len) & 0xfff8;  left = total_len - unfrag_len - pl;
ip6h->payload_len = unfrag_len - 32 + pl;  mtd->length = H + pl;  (PPPoE length update)
memcpy(cur - 8, cur, hoff);  mtd->offset -= 8;                     /* unfragmentable part moved 8 bytes down */
memcpy(cur - 8 + H, &fh, 8);                                       /* = cur + hoff */
slot = cur - 8 + hoff;   pay = cur + hoff;   src = mtd->rx_next + (cur & 0xff);   inwin = 256 - (pay & 0xff);
ddr[0] = dmem_header_writeback(mtd);  lens[0] = mtd->length;
for (done = pl, n = 1; ; done += pl) {
    take a DDR buffer;  mtd->rx_next = buf;  mtd->rx_dmem_end = pay;
    left -= pl;  if (left <= 0) break;
    *(u16 *)(slot + 2) = (done & ~7) | 1;                          /* offset, more-fragments */
    copy pl payload bytes from  src + H + done  to  pay  (window part with efet_memcpy, the rest DDR to DDR at buf + 256, scratch 0x600);
    mtd->length = hoff + 16 + pl;
    ddr[n] = dmem_header_writeback(mtd);  lens[n] = mtd->length;  if (++n == 5) goto too_many;
}
*(u16 *)(slot + 2) = done & ~7;  rem = left + pl;  mtd->length = H + rem;  (payload_len and PPPoE length updated; payload copied as above)
```
What does not fit together, as coded: the 8-byte fragment header is copied to `cur + hoff`,
which is `pay`, the place every later payload copy writes to, while the per-fragment
offset/M update goes to `slot + 2`, eight bytes lower — a position that never receives the
next-header byte or the identification (it still holds the last 8 bytes of the header's old
position); the payload source offset is `H + done` where the payload of fragment *k* starts at
`hoff + done` in the original buffer; and the middle fragments get a length 8 bytes larger
than the first and the last. All three are the same confusion of `hoff` and `H`. The decoding of
these instructions was checked against the raw bytes; whether fragments built this way are
accepted by a receiver can only be settled on hardware. The earlier sentence "the Fragment
header copied in behind it" described the intent, not the code.

**The IPv6 extension-header walk** (an inline helper, `module_ipv6.h:229-250` in the line tables;
it precedes every call of `IPv6_fragment_packet` — in `M_TNL_OUT_process_packet`,
`M_NATPT_process_packet`, `M_ipsec_prefragment_outbound` — and the UTIL image has its own copy
of the same lines in `M_ipsec_inbound_callback`) **[S]**:
```
off = 40;  seen_rt = 0;  p_nh = &ip6->nexthdr;  x = (u8 *)ip6 + 40;
while (off + 1 < len) {
    nh = *p_nh;
    if      (nh == 43) seen_rt = 1;                    /* routing header */
    else if (nh == 60) { if (seen_rt) break; }         /* destination options: only before a routing header */
    else if (nh != 0)  break;                          /* anything but hop-by-hop ends the unfragmentable part */
    off += (p_nh[1] + 1) * 8;                          /* line 248 */
    p_nh = x;  x += (x[1] + 1) * 8;                    /* line 250 */
}
/* results: p_nh = where the Fragment header's "next header" value is taken from / written to, off = unfragmentable length */
```
As coded, line 248 takes the length byte that follows the *current* next-header field, i.e. it
lags one header behind the pointer advance of line 250: on the first pass `p_nh` is still
`&ip6->nexthdr`, so the byte read is the hop limit, and after that each step adds the length of
the header skipped one step earlier. For packets without extension headers (everything the
firmware builds itself: tunnel and NAT-PT output) the loop body never runs and `off = 40` is
right; with extension headers the computed length is not the true one. Recorded as coded.

Earlier outline of `IPv4_fragment_packet` **[O]** (946 bytes, about two thirds
read; kept for the notes on the IPv6 variant): frame pointer in `r2`, an `alloca`-ed scratch area and two small on-stack lists (DDR
addresses and lengths of the fragments, appended with pre-increment stores). Payload per
fragment = `(mtu − 20) & ~7`; the datagram gets a fresh identification from the counter
`gFppGlobals[+28]++`. First fragment in place: flags/offset = `0x2000` (more fragments), total
length, header checksum zeroed and recomputed with `ip_fast_checksum`,
`M_pppoe_update_length(mtd)` when the interface is PPPoE (flag bit 2),
`dmem_header_writeback(mtd)`. Each further fragment (at most five per call): a new DDR buffer
from the buffer manager (`*(0xc0250030)`, stop if none), offset field `= (offset >> 3) |
more-fragments`, checksum again, the header copied from DMEM with `efet_memcpy` and the payload
moved DDR-to-DDR with `memcpy_ddr_to_ddr` (or from DMEM while it is still there),
`dmem_header_writeback`, lists updated; the last fragment has the more-fragments bit clear and
its own total length. The tail (not read line by line) returns the fragments as a chain of
metadata blocks, which the callers transmit one by one; failures free the packet and count in
`pe_status`. `IPv6_fragment_packet` (936 bytes) has the same construction with a fragment
extension header. Its head, read at statement level: the next-header byte that the caller
located (end of the unfragmentable part) is saved and replaced by 44 (Fragment header); the
identification comes from `gIPv6Ctx[+0]++` (0 is skipped); payload per fragment =
`(mtu − 8 − unfragmentable_len) & ~7`; an 8-byte fragment header `{saved next header, 0,
offset | M, id}` is kept on the stack; for the first fragment the unfragmentable headers are
moved 8 bytes down (`memcpy`), the fragment header is copied in behind them, the IPv6
payload-length field and `mtd.offset`/`length` are adjusted, `M_pppoe_update_length` runs for
PPPoE interfaces, and `dmem_header_writeback` stores it. The loop for the following
fragments (new buffer from `0xc0250030`, offset field with the M bit set by `or #1` except on
the last one, header copy, DDR-to-DDR payload move, writeback, list append) mirrors the IPv4
function and was not read line by line.

LRO helpers **[S]** (`lro_table` = two 92-byte sessions):
* `lro_init`: both sessions inactive (`byte86 = 0`); `lro_pe_id = __swab32(pe_id << 16)`.
* `lro_timer_cb` (every scheduler pass): `now` from the timer; for each active session with
  queued frames: `cycles_diff(now, s.last) > 30000` → `lro_flush_session(s)`; and
  `cycles_diff(now, s.last) > 12 500 000` → session released.
* `lro_tcp_check(iph, tcph, len)`: 1 when the segment may be aggregated — payload present,
  `ihl == 5`, ECN field not 3, TCP flags `(flags & 0xf6) == 0x10` (ACK, none of
  SYN/RST/URG/ECE/CWR), and a data offset of 5 or the one option layout the session accepts
  (two `setne` tests).
* `lro_create_session(s, mtd, …)`: copies port/flags/timestamp words from `mtd`, header
  offsets, sequence and acknowledge numbers (two halfwords each), window, lengths, the
  remaining room `2048 − used`; `s.ddr = dmem_packet_writeback(mtd)`; first fragment length
  into the per-fragment table; `mtd.rx_next = 0; __free_packet(mtd)` (the buffer now belongs to
  the session).

### `M_LRO_process_packet(mtd)` and the LRO helpers at statement level **[S]** (2026-11-10, evening)

Supersedes the helper bullets above where they differ (`lro_tcp_check` data offset; `lro_flush_session` had no description). Source lines `module_lro.c:385-456`.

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
  to payload; `input_port = mtd.input_port`; `flags = mtd.flags`; `iph`/`tcph` = DDR addresses of the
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

## Unreferenced functions (reachability census, 2026-11-10)

`reach.py` (output in `reachability.txt`) looks, for every function symbol, for a call or jump
to its address in another function, for its address in the GOT or any other loaded data
section, and for the ELF entry. 28 of the 139 class functions have none of these. Leaving out
the entry points reached from the start-up / vector code (`class_main`, `handle_exception`,
`hw_timer_isr`) and the empty stubs (`copy16/20/28/40`, `some_delay`, `IPv6_tcp_termination`,
`multicast_init`, `M_FRAG6_process_packet`, `msg_alloc/free/send`, `RTP_compute_stats`), the
unreferenced out-of-line functions are:

| function | consequence in this build (as coded) |
|---|---|
| `M_FRAG4_process_packet` | the only sender on class→UTIL **channel 6**; `M_IPV4_process_packet` sends every fragment to the host instead (`frag_off & 0xbfff` → exception path), so the UTIL IPv4 reassembly module never receives a packet |
| `IPv6_send_rtp_packet` | see the reachability note at its description: the IPv6 leg of the RTP relay ends in the IPv4 routine |
| `M_tnl4_match_ingress` | no IPv4-outer tunnel ingress match in the fast path (only `M_tnl6_match_ingress` is called, from `M_IPV6_process_packet`); packets arriving in an IPv4-outer tunnel take the normal IPv4 path |
| `IPsec_Find_Natt_socket_v4`, `IPsec_Find_Natt_socket_v6` | the NAT-T socket caches are never consulted by the class PE |
| `M_bridge_find_l2_flow_entry`, `M_bridge_find_l3_flow_entry`, `M_vlan_br_encapsulate` | the flow-based bridge lookups are not used; `M_BRIDGE_process_packet` does its own two lookups in `bridge_cache` |
| `get_if_type`, `M_expt_updateTnl`, `efet_memcpy_nowait`, `get_time`, `timediff` | helpers without a caller |

Caveat: "unreferenced" is a statement about the out-of-line copy. A small function can also
have been inlined into its callers (GCC 4.6 keeps the out-of-line copy of a non-static
function). For the first row this was excluded: the hand-off signature `0xffd8ffe0` is written
only inside `M_PKT_TX_util_process_packet`, whose callers are `M_FRAG4_process_packet`,
`M_IPS_IN_process_packet`, `M_IPS_OUT_process_packet` and `M_RTP_RELAY_process_packet`. The
descriptions of the unreferenced functions elsewhere in this document remain correct as
descriptions of the code; they just do not take part in packet processing. Inlining was also excluded for the tunnel, NAT-T and flow-bridge rows by looking at who touches their tables: `gNatt_Sock_v4_cache` / `gNatt_Sock_v6_cache` and `bridge_l3_cache` are referenced only from the unreferenced functions themselves, and `gTNLCtx` only from `M_tnl4_match_ingress`, `M_tnl6_match_ingress` and `M_TNL_OUT_process_packet`.

## Module skeletons (callee and global lists; written before the bodies were read — every function listed here now has a statement-level description above)

| Module | Size | Uses |
|---|---|---|
| `M_TNL_OUT_process_packet` | 772 | `gTNLCtx`; `M_tnl_add_header`; `M_ipsec_sa_cache_lookup_by_h` → `M_IPS_OUT_process_packet`; `M_pppoe_encapsulate`, `M_vlan_encapsulate`; `IPv4/IPv6_fragment_packet`; `M_PKT_TX_process_packet`; `M_EXPT_process_packet` |
| `M_TNL_IN_process_packet` | 104 | `gFppGlobals` handler table (indirect call on the inner packet), `M_bridge_enqueue`, `M_EXPT_process_packet` |
| `M_IPS_OUT_process_packet` | 572 | `M_ipsec_sa_cache_lookup_by_h`, `outbound_build_headers`, `memcpy`, `ip_fast_checksum`, `M_PKT_TX_util_process_packet` (hand-off to the UTIL PE), `M_EXPT_process_packet`, `free_packet` |
| `M_IPS_IN_process_packet` | 278 | `M_ipsec_sa_cache_lookup_by_spi`, `M_PKT_TX_util_process_packet`, `free_packet`, `M_EXPT_process_packet` |
| `M_LRO_process_packet` | 850 | `lro_tcp_check`, `lro_create_session`, `lro_flush_session`, `dmem_packet_writeback`, `class_mtd_copy_to_ddr`, `class_send_mtd_to_host_port`, `__free_packet` |
| `IPv4_fragment_packet` | 946 | `M_pppoe_update_length`, `ip_fast_checksum`, `dmem_header_writeback`, `efet_memcpy`, `memcpy_ddr_to_ddr`, `free_packet` |
| `M_MC6_process_packet` | 1518 | `mc6_table_memory`, `gMC6Ctx`, `efet_memcpy`, `DSCP_to_Q(mod)`, `__swab32`, `M_pppoe_encapsulate`, `M_vlan_encapsulate`, `send_to_tx_mcast`, `M_EXPT_process_packet`, `free_packet` |
| `pfe_icc` | 278 | `icctab` (+8, +40, +72, +104 bitmaps), `setbit_in_array`, `pfe_icc_ipv4`, `pfe_icc_ipv6` |

IPsec is split between the PEs: the class PE only looks up the SA and builds/strips outer
headers, then passes the packet to the UTIL PE (`M_PKT_TX_util_process_packet`).

## What is still in outline

Status on 2026-11-10 (night): every one of the 139 functions is named in this document and
read at statement level, the LRO code (`M_LRO_process_packet` and the `lro_*` helpers)
included since the evening of 2026-11-10. 13 functions of substance are unreferenced in this build (see "Unreferenced
functions").

## Open points

* 64-bit statistics counters are updated with a 32-bit add (high word rewritten unchanged).
* (Settled 2026-11-10: rows 90-97 / 50-57 = `lh` signed, 98-9f / 58-5f = `lhu` unsigned; older paragraphs call them `lh2` and `lh`.)
* (Settled 2026-11-10: `e8 65 | 3c 82` = `rcsr rN, CONFIG[0x12]` = MPID, the Multiprocessor ID register.)

## The class image run from its entry (2026-11-11, `../listing_class_idle.py`)

`class_main` executed on the listing interpreter with **no stubs**: DDR, the EFET block, an
up-counting cycle counter and the class RX status register (bits cleared by the firmware's write
to `0xc1020008`) are modelled, every other register reads 0.

**Start-up** (508 instructions): "INIT", `hw_timer_init`, `class_init` (`pfe_expt_queue_init`,
`pfe_icc_init`, `lro_init`), "RUN ", `class_scheduler`. Hardware: the same four timer-block
writes as UTIL (`0xc1000004/08/10/14`), one write `0xc1040010` ← 3, two reads (`0xc0320234`,
`0xc0320238`).

**`class_scheduler` is the main loop** (`class_main` never loops itself). One idle pass is 19
instructions and a single hardware read: `pe_status.activity_counter++`; `msg_mbox.request` bit 0
→ `pe_request_handler`; `sync_mbox.stop` → `stopped = 1` and skip; otherwise
`if (*(0xc1020000) & regMask[pbuf_i]) M_RX_process_packet()`; `if (lro_enable) lro_timer_cb()`.

**PBUF slots** (initial data of `class_rx_hdr_addr`, `class_tx_desc_addr`, `regMask`): four
256-byte slots in DMEM at 0x000, 0x100, 0x200, 0x300; in each, the TX descriptor at +0x00, the
RX header at +0x80, the frame's first 112 bytes from +0x90; status bits 0x1, 0x100, 0x10000,
0x1000000. The firmware takes them strictly in turn: it tests only the bit of slot `pbuf_i`,
and `pbuf_i` goes 0, 1, 2, 3, 0, ... after each frame.

**Eight frames delivered the hardware way** (header and data written into the slot the firmware
expects, the slot's bit raised): each pass costs 427-437 instructions regardless of frame size
(60 to 1514 bytes), writes the slot's mask to `0xc1020008` (acknowledge) and to `0xc102000c`
(transmit), and leaves a TX descriptor from which the frame is recovered intact with `hif_hdr`
client = port, `qNo` 0, `RX_CHECKSUMMED`; TX header PHY 3, queue 6 / 8 / 10 for port 0 / 1 / 2.
`pe_status.rx` and `.tx` both read 8 afterwards.

**Ingress congestion control is on by default.** `pfe_icc_init` leaves `icctab` = {64, 128, ...},
and `M_RX_process_packet` compares the low 16 bits of `0xc1020020` with the first and of
`0xc1020024` with the second before doing anything else (GEM ports only). With both counters
large, `pfe_icc` is not called. With either one below its threshold (tried: 0/0, 0/0xffff,
0xffff/0), `pfe_icc` decides per frame:

| passed | dropped (`free_packet`, buffer returned through `0xc0250034`) |
|---|---|
| ARP, IPv4 ICMP, ICMPv6 | IPv4 TCP, IPv4 UDP, an IPv4 fragment, IPv6 TCP, VLAN-tagged IPv4, PPPoE, an unknown EtherType |

So the two registers behave as "buffers left" counters (most likely the two buffer pools), and
when either pool runs low the class PE sheds data traffic and keeps control traffic - before the
host sees anything, and without counting it in `pe_status.drop` in this run. On the board this
would show up under receive overload as TCP/UDP loss with ping still answering; whether it ever
triggers in practice depends on the pool sizes the driver sets up (hardware question).

**What the host can watch (2026-11-11).** The two congestion counters are PE-private registers
and have no name in the driver. The driver does configure the two buffer pools the firmware
allocates from - `BMU1_BUF_COUNT` = 256 (128-byte LMEM buffers) and `BMU2_BUF_COUNT` = 3840
(2048-byte DDR buffers), `pfe_mod.h` - and each BMU has host-readable `BMU_CURR_BUF_CNT` (0x3c)
and `BMU_REM_BUF_CNT` (0x48). If the PE counters mirror the pools' remaining buffers (an
assumption: the thresholds 64 and 128 would then be a quarter of BMU1 and 3 % of BMU2), the
congestion state could be observed from Linux by sampling those two registers of BMU1
(CBUS + 0x240000) and BMU2 (CBUS + 0x250000) during a receive flood. Not tried.

## The IPv4 fast path, executed (2026-11-11, `../listing_fastpath.py`)

The class image is started at `class_main` with no stubs, and a host model prepares what the
vendor's control code would: `gFppGlobals` byte +84 = 1 (fast forwarding on), a MAC address and
an id per `phy_port[]`, the route table registers before start-up (`CLASS_ROUTE_TABLE_BASE` =
a DDR address, `CLASS_ROUTE_HASH_ENTRY_SIZE` = 4 << 16 | 128 - `class_init` turns that into
`class_route_table_hash_mask` = 0xf), and for each test one 128-byte `_tCtEntry` in the bucket
`hash & mask`: `flags` = 1, the 5-tuple, the four `twin_*` values, `route` = {`&phy_port[out]`,
next-hop MAC, MTU 1500}, `status` = 0x10 for NAT, and the two corrections computed from the
RFC 1624 identity (`ip_chksm_corr` = 0x0100 for the TTL plus the address change,
`tcp_udp_chksm_corr` = addresses and ports). Frames arrive in the PBUF slots with the parse word
0x01000820 and the hash at +20 of the hardware header.

240 flows (TCP and UDP, routed and NATed with every mix of rewritten address and ports, payloads
0-1400 bytes, any pair of the three ports), checked against what forwarding must produce:

| property | result |
|---|---|
| sent on the route's port, not to the host | 240 of 240 |
| Ethernet header = next-hop MAC, the output port's MAC, 0x0800 | 240 of 240 |
| TTL - 1, the rest of the IPv4 header kept, addresses as the entry says | 240 of 240 |
| IPv4 header checksum valid | 240 of 240 |
| ports as the entry says | 240 of 240 |
| TCP/UDP checksum valid (recomputed over the whole segment) | 227 of 227 |
| UDP sent without a checksum still has 0 | 13 of 13 |
| payload and length untouched | 240 of 240 |

Seven frames the fast path must not take all reach the host byte-identical: no valid entry in
the bucket, TCP SYN, FIN and RST on an existing entry, TTL 1, a 1500-byte packet with DF against
a route MTU of 600, and a parse word without the hash bits.

So the routed/NAT path of this document's `CT4_lookup` / `M_IPV4_process_packet` reading does
what a router must, and the "host precomputes the corrections, the PE only adds them" design
holds end to end. Not driven here: the IPsec, tunnel, PPPoE/VLAN-interface, DSCP-remark,
fragmenting and local-socket branches of the same function.

**The IPv6 twin, same bench (2026-11-11).** `M_IPV6_process_packet` with an IPv6 `_tCtEntry`
(`status` = 0x4, the two addresses at +16 and +32, route as before) and the parse word 0x01000840:

| case | flows | result |
|---|---|---|
| hash supplied by the hardware parser | 120 | sent on the route's port; the frame equals the original with the new Ethernet header and hop limit - 1, byte for byte |
| no hash from the parser (word 0x01000040): the firmware computes its own | 60 | same - the entry was placed in the bucket given by a hash computed here |
| a destination-options header in front of TCP/UDP | 40 | same; the ports are taken behind the extension header |

Left to the host unchanged (one each): no valid entry, hop limit 1, TCP SYN, FIN, RST, a
1300-byte packet against a route MTU of 600, a routing header of type 0.

The software flow hash is thereby pinned down from outside the firmware:
`h = CRC-32/MPEG-2(be32((sum of the four source-address words) ^ source port)) + (sum of the four
destination-address words) + next header + destination port`, all mod 2^32, then
`& class_route_table_hash_mask` - with CRC-32/MPEG-2 implemented here from its catalogue
definition (poly 0x04c11db7, init 0xffffffff, MSB first, no final xor); 60 of 60 entries placed
by that formula were found. A host that fills the table for IPv6 must use the same function
when the hardware hash is not available.

**Logical output interfaces, same bench (2026-11-11).** The route's `itf` points at an interface
record stacked on a port - `{ parent pointer, flags (2 = VLAN, 4 = PPPoE), index }`, VLAN id at
+12, PPPoE session id at +22 - kept in DDR, which the code reads with ordinary loads. IPv4 UDP,
40 flows per kind; the frame sent must equal the forwarded IP packet inside the encapsulation
the standards prescribe:

| route through | L2 header produced (after the two MAC addresses) | result |
|---|---|---|
| VLAN | `8100 vid 0800` | 40 of 40, on the underlying port |
| VLAN on VLAN | `8100 vid(parent) 8100 vid(child) 0800` - the parent's tag outermost, both with TPID 0x8100 | 40 of 40 |
| PPPoE | `8864 11 00 session length+2 0021` | 40 of 40 |
| PPPoE on VLAN | `8100 vid 8864 11 00 session length+2 0021` | 40 of 40 |

The source MAC and the output port come from the physical port at the bottom of the chain.

**Fragmentation, same bench (2026-11-11).** 120 routed IPv4 UDP packets larger than the route
MTU (200 to 1280), DF clear; BMU2 allocation and the TMU input register modelled. The first
fragments are queued by an 8-byte record written to `TMU_PHY_INQ_PKTPTR` through the EFET block
(`{DDR address, port, queue, length}`; the address points at a TX header in DDR, the same 6-byte
header the normal path writes, whose data offset leads to the frame); the last one leaves through
`M_PKT_TX_process_packet`. Checked by reassembling as RFC 791 prescribes:

| | result |
|---|---|
| number of fragments = what a router needs (`ceil(payload / ((mtu - 20) & ~7))`), all on the route's port | 112 of 112 (2, 3, 4, 5 fragments: 88, 14, 6, 4 packets) |
| every fragment carries the route's Ethernet header | 112 of 112 |
| header checksum valid, TTL - 1, offsets contiguous, MF on all but the last, each within the MTU | 112 of 112 |
| reassembled payload equals the original datagram | 112 of 112 |
| a packet that would need more than five fragments | 8 of 8: nothing is sent at all - the buffers are released and the packet disappears, no ICMP, nothing to the host |

Two properties worth knowing, both as coded: (1) the sender's identification is **replaced** by
the firmware's own counter `FG_identification` (0, 1, 2, ... - 0 of 112 packets kept the original
value; a dropped over-long packet still consumes one), where RFC 791 has the router copy it; it
is harmless for reassembly as long as the counter does not collide with another datagram of the
same address pair; (2) the five-fragment limit means a full-size 1500-byte packet cannot be
forwarded onto a path with an MTU below about 316 bytes.

**QoS marking, same bench (2026-11-11).** The 16-bit field at `_tCtEntry` +64, DWARF bit-fields
MSB first: `set_vlan_pbits`:1, `dscp_mark_value`:6, `dscp_mark_flag`:1, `vlan_pbits`:3, `queue`:5.
160 flows (100 IPv4, 60 IPv6) routed through a VLAN interface with random values in all five
fields, incoming TOS / traffic class random, `g_qos_enable[port]` = 1:

| property | IPv4 | IPv6 |
|---|---|---|
| with `dscp_mark_flag`: DS field = `dscp_mark_value`, the two ECN bits kept (RFC 2474 / RFC 3168); without it: unchanged; the rest of the packet as plain forwarding, IPv4 header checksum valid | 100 of 100 | 60 of 60 (version and flow label kept) |
| VLAN tag: id from the interface, PCP = `vlan_pbits` when `set_vlan_pbits`, else 0 | 100 of 100 | 60 of 60 |
| TMU queue in the TX header = `queue` | 100 of 100 | 60 of 60 (all of 0-15 seen) |

Together with `tmu_behaviour.md` ("Service order") this closes the transmit-QoS chain for
forwarded traffic: the host picks a queue per connection, the class PE carries it to the TMU,
and the TMU serves queue 15 first.

Not driven: IPsec, tunnels, local sockets, and `IPv6_fragment_packet`.

## The L2 bridge, executed (2026-11-11, `../listing_bridge.py`)

Class image from its entry, no stubs. Host model: `L2bridge_enabled[port]` byte +1 = 1, the 256
chain heads of `bridge_cache` (DMEM 0xce8, DDR pointers), `_tL2Bridge_entry` records in DDR
(`flags`, `dma_addr`, `next` +8, `valid`, the address pair +20, `ethertype` +32, `input_vlan`
+34, `output_vlan` +36 with 0xffff = untagged, `session_id` +38, `output_itf` +40 = a
`phy_port`, the bit-fields at +44: `pkt_priority`:8, `vlan_priority`:3, `vlan_priority_mark`:1,
`sa_wc`:1). Frames come with the parse-word bit 0x40000000 (bit 1 = tagged); the chain is
picked with the two foldings given earlier in this document.

320 flows, every mix of tagged/untagged input and output, exact entries (both addresses +
EtherType) and destination-only entries (`sa_wc`), random VLAN ids and priorities:

| property | result |
|---|---|
| the frame leaves on the entry's port | 320 of 320 |
| addresses, EtherType and payload untouched; tag inserted, removed or rewritten to `output_vlan`; PCP = `vlan_priority`, or the received priority when `vlan_priority_mark` is set (0 for an untagged frame) | 320 of 320 |
| TMU queue = `pkt_priority`, or the received PCP when it is 0xff | 320 of 320 |
| no entry (also ARP, EAPOL); bridging off on the input port | to the host unchanged, 4 of 4 |

**Defect item 12 of the README, confirmed by execution.** A destination-only entry with
EtherType 0 ("any") that says port 1, followed in the same chain by an unrelated entry (another
destination, port 2): the frame is sent to **port 2**. With the matching entry alone in its
chain it goes to port 1. The candidate is remembered as a pointer to the one scratch copy, the
walk overwrites the copy with the next element, and the hit path then uses the last element
read. So "any EtherType" entries work only as the last element of their hash chain; a host that
adds entries at the head of a chain will break earlier wildcard entries of the same bucket.

Not driven: PPPoE session matching, the tunnel output, the DSCP queue offset (`qmod`), the hit
counter written back through `dma_addr`.

## IPv4 multicast, executed (2026-11-11, `../listing_mcast.py`)

Class image from its entry, no stubs. Host model: fast forwarding on, `mc4_table_memory[group &
0xf]` → one `_tMC4Entry` in DDR (`flags` = 1, `next` +8, `src_addr` +12, `dst_addr` +16,
`src_mask_len` +20, `num_listeners` +21, `queue_base` +22, `flags` +23, listeners from +28, 12
bytes each, the interface pointer first). Frames arrive with the parse word 0x01000030.

What the firmware leaves, as observed: **one** TX descriptor whose first byte is the number of
copies, and one 16-byte record per copy below the frame - `{u8 offset to the frame; u8; u16
length; u8 port | 0x10 (source MAC given) | 0x20 (VLAN tag given); u8 queue; u8 src_mac[6]; u32
tag}` - plus, for more than one copy, a write of `buffer | copies` to `BMU2_MCAST_ALLOC_CTRL`
(the buffer's use count). The frame itself is rewritten once (TTL, checksum); the transmit
hardware makes the copies. The bench plays that hardware (source MAC replaced from the record,
the tag word inserted behind the addresses) and compares the set of copies with what multicast
routing must deliver:

| | result |
|---|---|
| one copy per listener, on the listener's port (1-4 listeners, ports and VLAN interfaces mixed) | 200 of 200 packets |
| every copy: destination MAC 01:00:5e + low 23 bits of the group (RFC 1112), the output port's own source MAC, the listener's VLAN tag if it has one, TTL - 1 with a valid header checksum, payload intact | 200 of 200 |

Other cases, one each, all as a router should behave: no entry for the group → host; a
source-specific entry (/24, /32) forwards a source inside the prefix and sends one outside it to
the host; IGMP → host even when the group has an entry; TTL 1 → dropped; an entry without
listeners → dropped, or to the host when its "also to the host" flag (bit 1 of `mcdest.flags`)
is set.

Seen on the way: a unit for the host shorter than 60 bytes (the 6-byte `hif_hdr` included) is
zero-padded to 60 by `M_PKT_TX_process_packet`, so a 42-byte frame reaches the host as 54 bytes;
the earlier host-path tests used frames of 60 bytes and more and did not show it. The host
therefore cannot tell a short frame's true length from the unit length alone.

Limits: the fan-out is this bench's reading of the records, not hardware behaviour; the "frame
already tagged" record flag (0x80), the host copy together with listeners, PPPoE listeners, the
second per-listener mode were not driven.

**The IPv6 twin `M_MC6_process_packet`, same bench (2026-11-11).** Parse word 0x01000050;
`mc6_table_memory[last byte of the group & 0xf]` → `_tMC6Entry` (`src_addr` +12, `dst_addr` +28,
`src_mask_len` +44, `num_listeners` +45, `flags` +47, listeners from +52). 120 packets with 1-4
listeners (ports and VLAN interfaces): one copy per listener on its port, each with destination
MAC 33:33 + the last four bytes of the group (RFC 2464), the port's source MAC, the listener's
tag, hop limit - 1 and the payload intact - 120 of 120.

Other cases, as observed (they differ from IPv4 in two places):

| case | IPv6 | IPv4 for comparison |
|---|---|---|
| source-specific entry, source outside the prefix | **dropped** | to the host |
| no entry for the group | **dropped** unless `gFppGlobals` byte +32 (mc6 mode) is set, then to the host | to the host |
| hop limit / TTL 1 | dropped | dropped |
| group without the transient flag (ff02::...) | to the host, no lookup | - |
| first listener's `family` byte = 0 on an IPv6 group | the copies carry EtherType **0x0800** | - |

The last row confirms by execution the note at the top of this document: the L2 type of every
copy comes from the first listener's family byte, not from the packet. A host must set it to 1
for IPv6 groups or the copies leave as mis-typed frames.

## A 6in4 tunnel, executed (2026-11-11, `../listing_tunnel.py`)

Class image from its entry, no stubs. An IPv6 connection entry whose route interface is the
tunnel record `gTNLCtx[0]` (`_tTnlEntry`: interface flags 8, route {port, next-hop MAC, MTU} at
+8, the outer IPv4 header template at +24 with protocol 41, `header_size` 20, `mode` 1, `proto`
0, `state` 3, `hlim` at +86). Path: `M_IPV6_process_packet` → `M_TNL_OUT_process_packet` →
`M_tnl_add_header` → `M_tnl_update_header` → Ethernet header → `M_PKT_TX_process_packet`.
200 flows, checked against RFC 4213:

| property | result |
|---|---|
| leaves on the tunnel route's port; Ethernet header = next hop, port MAC, 0x0800 | 200 of 200 |
| outer IPv4 header: 0x45, protocol 41, the template's addresses and DSCP, total length = 20 + inner length | 200 of 200 |
| inner packet = the forwarded IPv6 packet (hop limit - 1), byte for byte | 200 of 200 |
| outer TTL | the tunnel's `hlim` when it is non-zero (59 flows), else the inner hop limit after its decrement (141) |

Two things that are not as a standard encapsulator would do them:

* **ECN (README defect item 11, confirmed by execution).** Outer ECN for inner ECN 0, 1, 2, 3 is
  0, 1, 2, **2**: an inner "congestion experienced" mark leaves as ECT(0) on the outer header.
  RFC 6040 copies the field; with this mapping a CE mark set before the tunnel is invisible to
  routers inside it (the inner header still carries it, so the end host is not misled).
* **The outer IPv4 header checksum is 0 in 200 of 200 packets.** `M_tnl_update_header` stores the
  result of `ip_fast_checksum_gen()`, and that function is `return 0` in this image. The TX
  header's action byte carries no checksum request on this path. So the frame is only valid on
  the wire if the transmit hardware fills in IPv4 header checksums by itself. The driver does
  switch on something of that kind for every output block (`GPI_TOE_CHKSUM_EN` = 1 in
  `pfe_hw_lib.c:gpi_set_config()`), and the name "..._gen" suggests the firmware's authors
  relied on it; whether the block rewrites the header checksum of every frame or only on request
  cannot be told from the sources. It can be told on the board without any tunnel: send a raw
  frame with a zero or wrong IPv4 header checksum and look at it on a peer
  (`tools/mcg1-diag/tx-csum-probe.py` in the user's tree does exactly that, and the same for a
  wrong UDP checksum - which also answers the checksum-seed question of
  `host_offload_protocols.md`).

**IPv4 in IPv6 (RFC 2473), same bench (2026-11-11).** Tunnel record with an IPv6 template (next
header 4) at +24, `header_size` 40, `mode` 2, `proto` 1, `local` at +92, `remote` at +108,
`output_proto` 0.

*Egress* - an IPv4 connection entry whose route interface is the tunnel (`M_IPV4_process_packet`
→ `M_TNL_OUT_process_packet`), 120 flows: the frame leaves on the tunnel route's port with
EtherType 0x86dd; the outer header is version 6 with the template's DSCP, flow label, next
header 4, hop limit and addresses, and payload length = the inner packet; the inner packet is
the forwarded IPv4 packet (TTL - 1, valid checksum) - 120 of 120. ECN is mapped 0, 1, 2, 3 →
0, 1, 2, **2** here as well.

*Ingress* - a packet from `remote` to `local` with next header 4 arrives
(`M_IPV6_process_packet` → `M_tnl6_match_ingress` → `M_TNL_IN_process_packet` → the IPv4
handler → `CT4_lookup` with the hardware hash): it is decapsulated and the inner flow is routed
by its own connection entry - the frame sent is the route's Ethernet header plus the inner IPv4
packet with TTL - 1, 80 of 80. The same packet from another source address is not decapsulated:
it goes to the host unchanged.

**Fragmentation of the outer IPv6 packet, executed (2026-11-11) - README defect item 18
confirmed.** 80 IPv4 packets whose 4in6 encapsulation exceeds the tunnel route's MTU (1280-1400):
`M_TNL_OUT_process_packet` → `IPv6_fragment_packet`, two frames each, both on the tunnel route's
port, identifications 1, 2, 3, ... What the frames contain is exactly what the line-by-line
reading above ("an inconsistency in the code itself") predicted:

* first fragment: Ethernet header, the outer IPv6 header with next header 44 and the right
  payload length, then **8 stale bytes** (the tail of the header's old position - here the last
  8 bytes of the destination address), then the Fragment header `{4, 0, offset 0 | M, id}`, then
  the tunnelled packet **from its 9th byte** - 80 of 80;
* last fragment: where the Fragment header should be, only the offset halfword is written; the
  next-header byte and the identification are stale bytes - 80 of 80.

A receiver reads the 8 bytes behind the IPv6 header as the Fragment header, so none of these
packets can be reassembled: **0 of 80 are well-formed by RFC 8200**, and the first 8 bytes of
the inner IPv4 header are gone in any case. This no longer needs hardware to settle - the bytes
are wrong before they reach the wire. In practice: an IPv4-in-IPv6 or NAT-PT flow works only
while its packets fit the path MTU; anything that needs fragmenting on the IPv6 side is lost.
(The IPv4 fragmenter, tested in the fast-path section, is correct.)

Not driven: IPv6-in-IPv6 / EtherIP (`mode` 0), the path-MTU limit (`frag_off`), secured
tunnels, and 6in4 ingress (`M_tnl4_match_ingress` is unreferenced
in this build, README item 15).

## VLAN and PPPoE on the way in, executed (2026-11-11, `../listing_l2in.py`)

Class image from its entry, no stubs. Host model: an interface index per `phy_port[]` (byte +5),
`vlan_cache[(vid ^ vid >> 8) & 15]` and `pppoe_cache[(sid >> 8 ^ sid ^ last byte of the peer MAC)
& 7]` as chain heads pointing at the `list` member (+8) of `_tVlanEntry` (`VlanId` +12) and
`_tPPPoE_Info` (`relay` +12, `DstMAC` +16, `sessionID` +22, `relay_l2hdr` +24, its size +48,
`relay_output_port` +50) records in DDR, each with `itf.phys` = the interface below it; an IPv4
connection entry for the inner flow. Parse word 0x01000820 plus bit 1 (tagged) and/or bit 2
(PPPoE).

| arriving as | path | result |
|---|---|---|
| 802.1Q-tagged IPv4 on a VLAN interface | `M_VLAN_process_packet` → `M_IPV4_process_packet` | routed like the bare packet (route's Ethernet header, TTL - 1, valid checksum, payload intact): 80 of 80 |
| IPv4 in a PPPoE session | `M_PPPOE_process_packet` → `M_IPV4_process_packet` | 80 of 80 |
| PPPoE session inside a VLAN | `M_VLAN_process_packet` → `M_PPPOE_process_packet` → `M_IPV4_process_packet` | 80 of 80 |

Left to the host unchanged (one each): a tag for a VLAN without an interface; a known VLAN id
arriving on another port; a session id without an interface; a known session id from another
access-concentrator MAC; a known session arriving on another port. So both lookups are bound to
the input interface, and the PPPoE one to the peer's MAC as well.

PPPoE relay (one case, as described earlier in this document, now run): an entry whose `relay`
points at a peer session re-sends the frame on `relay_output_port` as the peer's stored L2
header followed by the same PPPoE payload with the session id replaced by the peer's - byte
for byte.

Not driven: IPv6 behind VLAN/PPPoE, the receive statistics, and the PPPoE control frames (LCP
and friends go to the host through the bridge's miss path).

## Local sockets and the hand-off to the UTIL PE, executed (2026-11-11, `../listing_rtp.py`, part 1)

Class image from its entry, no stubs. Host model: fast forwarding on, `sock4_cache[128]` -
which lives in the PE-local memory at 0xc3011000 (`.pe_lmem_sh`), not in DMEM - pointing at a
`_tSockEntry` in DDR (`SocketID` +16, `owner_type` +24 = 1 for the RTP relay, `Sport` +26,
`Dport` +28, `proto` +30, `connected` +31, `Saddr` +36, `Daddr` +40). The chain is picked by
`h = rotl32(daddr, 7) + (dport << 11); h += proto + (h >> 16); (h ^ h >> 8) & 0x7f`.

120 RTP packets (UDP, 20-1200 payload bytes) for such a socket, no connection entry: path
`M_IPV4_process_packet` → `SOCKET4_find_entry` → `M_RTP_RELAY_process_packet` →
`M_PKT_TX_util_process_packet` → `M_PKT_TX_process_packet`. What leaves, decoded with the DWARF
type of this hand-off, `util_rx_hdr_t` (24 bytes in front of the frame):

| field | value | result |
|---|---|---|
| TX header | PHY 3, queue 2 - the RTP queue of the UTIL PE on TMU 3 | 120 of 120 |
| `packet_type` | 2 (the RTP channel) | 120 of 120 |
| `rcv_phyno` | the input port | 120 of 120 |
| `data_offset` | padding between the header and the frame; 0 here, the frame starts 8-aligned in its slot | - |
| `word[0]`, `[1]`, `[2]` | socket id in the upper half; offset of the IP header (14) and of the UDP header (34) from the frame start | 120 of 120 |
| `magic_num` | 0xffd8ffe000104a46 (the first eight bytes of a JFIF file, used as a marker) | 120 of 120 |
| frame behind the header | the received frame, untouched | 120 of 120 |

A packet for a connected socket's address and port from **another source address** is not
relayed and not passed to the host either: it is dropped (`free_packet`), as the reading of
`M_IPV4_process_packet` says (`sock->Saddr != ip->saddr`).

The interpreter learnt memory above 0xc0000000 for this (regions are looked up before the
register dictionary; ELF sections such as `.pe_lmem_sh` are mapped automatically). Part 2 - the
UTIL PE taking this unit and answering - is in `util_behaviour.md` (last section).

**Part 3: the relayed packet (2026-11-11).** The 128-byte LMEM message the UTIL image produced
is put into the class PE's next PBUF slot the way the hardware would (the 16 bytes of
`class_rx_hdr_t` at the RX header position, the data and the trailer behind it) and one scheduler
pass is run. Host model on the class side: `sockid_cache[id & 0x7f]` (PE-local memory
0xc3011400) → the egress `_tSockEntry` with its route (`itf` = a `phy_port`, next-hop MAC, MTU)
and `dscp` = 0xffff ("keep"). Path: `M_RX_process_packet` (status bit 15: "back from UTIL") →
`RXFromUtilChannel[2]` = `M_IPV4_process_rtp_from_util` → `SOCKET_find_entry_by_id` →
`IPv4_send_rtp_packet` → `M_PKT_TX_process_packet`.

So the whole relay ran through three executions - class, UTIL, class - with only the hardware
hand-offs played by the bench. 60 packets, compared with what an RTP relay must emit:

| property | result |
|---|---|
| leaves on the port of the egress socket's route, Ethernet header = next hop, port MAC, 0x0800 | 60 of 60 |
| IP header = the received one with source = the socket's local address and destination = its remote address; header checksum valid | 60 of 60 |
| UDP ports = the socket's local → remote port, length kept; UDP checksum valid when recomputed over the whole relayed packet | 60 of 60 |
| RTP header and payload untouched | 60 of 60 |

The TTL and the IP identification are those of the received packet: the relay readdresses the
headers in place and corrects the two checksums incrementally (the "keep_hdr" branch); it does
not act as a router hop. The incremental UDP correction is right here - unlike NAT-PT - because
it only swaps addresses and ports.

Not driven: the "build new headers" branch (`keep_hdr` = 0), a socket DSCP, host and MSP socket
types, PPPoE/VLAN egress interfaces, and the take-over rewriting of SSRC / sequence / timestamp
with its checksum delta.

## IPsec outbound, the class side, executed (2026-11-11, `../listing_ipsec.py`, part 1)

How the work is split, as the code shows: the PEs never hold a key. The class PE builds the
tunnel-mode outer header and the L2 header, the UTIL PE queues the packet to a crypto engine
(descriptor lists and an SA index; the engine has its own SA memory), and the ESP or AH
transform itself happens in that engine. So the class side can be checked on its own, against
RFC 4301 section 5.1.2.

Class image from its entry, no stubs. Host model: an IPv4 connection entry with `status` bit
0x800 and the SA handle in `hSAEntry[0]` (+92); `sa_cache_by_h[handle & 0xf]` (DMEM 0x17a0) →
a `_tSAEntry` in DDR: outer IPv4 header template at +0, `hw_sa_flags` +80, `dma_addr` +84,
`next_h` +88, `handle` +96, `family` +104 = 0, `header_len` +105 = 20, `mode` +106 = 1,
`flags` +107 (0x10 usable, 0x04 clear DF). Path: `M_IPV4_process_packet` →
`M_ipsec_fragment_check` → `M_IPS_OUT_process_packet` (`M_ipsec_sa_cache_lookup_by_h`,
`outbound_build_headers`) → `M_PKT_TX_util_process_packet`.

160 flows (random SA handles, tunnel end points, DF set or clear, SA with or without
"clear DF", any output port and queue):

| property | result |
|---|---|
| handed to the UTIL PE: TMU 3 queue 1, `util_rx_hdr_t.packet_type` 1, `rcv_phyno` = input port | 160 of 160 |
| hand-off words: clear-text length 14 (the L2 header) for the SA, the flow's output port and queue saved for later, the SA handle | 160 of 160 |
| frame: the route's Ethernet header in front | 160 of 160 |
| outer IPv4 header = the SA's template with the inner TOS copied, protocol 4, total length = inner + 20, valid checksum | 160 of 160 |
| outer DF = the inner packet's DF, or 0 when the SA has "clear DF" | 160 of 160 |
| inner packet = the forwarded packet (TTL - 1, valid checksum, payload intact) | 160 of 160 |

Not handed over, one each: a handle that is not in the table and an SA without the usable
flag → to the host, **with the TTL already decremented** (the fast path has done its header
rewrite before `M_IPS_OUT_process_packet` finds out; a host that then forwards the packet takes
a second hop off it); a connection marked blocked (status 0x400) → to the host unchanged.

Parts still to do: the UTIL PE queuing this unit to a model of the crypto engine and handling
its completion (`M_ipsec_outbound_entry`, `M_ipsec_outbound_callback`), and the inbound
direction (`M_IPS_IN_process_packet`, `M_ipsec_inbound_entry/_callback`,
`M_IPsec_inbound_process_from_util`). Not driven here: transport mode, IPv6, SA bundles (two
handles), pre-fragmentation.

## Tagged and PPPoE frames with nothing configured (2026-11-11)

Executed and modelled (`class_min_model.c`, `../listing_class_model.py`: 202 VLAN and 93 PPPoE
cases among 2800, all identical). When the hardware parser reports an IP packet for this host
behind a VLAN tag (parse flag 2) or inside a PPPoE session (flag 4), `_M_Rx_put_channel` does not
call the IP handler but `M_VLAN_process_packet` or `M_PPPOE_process_packet`. With no VLAN and no
PPPoE interface configured - the state the 6.18 driver leaves - both look up an empty table and
go straight to `M_EXPT_process_packet`. Compared with an untagged IP packet, which goes through
`M_IPV4_process_packet` / `M_IPV6_process_packet`, the unit the host receives differs in two
ways:

- **Host queue class.** `__M_RX_process_packet` sets `mtd.queue` from the parser for a tagged
  frame only: `hwparse[+8] >> 13`, the three priority bits of the tag. Nothing replaces it on the
  miss path, so the frame takes the higher TMU-3 queue (7 / 9 / 11 instead of 6 / 8 / 10) when
  the tag priority is not 0, while the byte in the host header (`hif_hdr.qNo`) is the lowest
  bit of the priority - the two disagree for priorities 2, 4 and 6 (as coded: `queue != 0`
  against `queue & 1`). The DSCP → queue table is not consulted, and for a PPPoE frame the
  class is always 0.
- **Length.** The IP handlers cut the frame to the IP total length before the exception exit;
  these two do not, so link padding of a short tagged or PPPoE frame reaches the host.

Checksum status and everything else are the same. For the driver: VLAN sub-interfaces on the
board work through this path (the frame arrives whole, tag included), and their receive
priority follows the 802.1p bits, not DSCP.

## Multicast with nothing configured (2026-11-11)

Executed and modelled (`class_min_model.c`, `../listing_class_model.py`: 156 cases through the
multicast handlers among 2800, all identical). The parser's multicast flag (16) on an IP packet
selects `M_MC4_process_packet` or `M_MC6_process_packet` (a VLAN tag takes precedence and goes
the VLAN way described above). With the group tables empty, the state the 6.18 driver leaves:

- **IPv4**: every packet is a lookup miss and goes to the host through `M_EXPT_process_packet`
  with the DSCP queue class, whole (no cut to the IP length). IGMP takes the same exit.
- **IPv6, group without the "transient" flag** (second byte of the destination address, bit
  `0x10` clear: `ff02::1`, solicited-node addresses, MLD, mDNS - every well-known group): not
  looked up at all, to the host with the queue class of the traffic class.
- **IPv6, transient group** (`ff1x::/12`, the addresses applications allocate themselves):
  looked up, missed, and then **dropped** - `free_packet`, drop counter + 1 - unless
  `gFppGlobals.FG_g_mc6_mode` (word at +32, host-shared) is non-zero. `class_init` leaves it 0.

So, as coded, a host behind this firmware does not receive IPv6 multicast sent to a transient
group unless something sets that mode word, and the 6.18 driver does not write it. Whether this
happens on the board depends on one thing the images cannot tell: whether the hardware parser
raises the multicast flag for such frames. It is a cheap thing to try (`hardware_tests_pending.md`,
item 11). IPv4 multicast and the IPv6 groups a NAS normally needs are not affected.

## Receive errors and the parser's bridge bit (2026-11-11)

Executed and modelled (`class_min_model.c`, `../listing_class_model.py`: 104 and 103 cases among
2799, all identical).

- **Receive status bits `0x10010000`** (`class_rx_hdr_t.status`, written by the receive
  hardware): a frame from a GEM port with either bit set is not looked at. `M_RX_process_packet`
  counts it as received, frees it and counts it as dropped. The public GPI description
  (`c2000doc/pfe_gpi.t2t`) names the word: it is the upper half of the MAC's 64-bit receive
  status, and the two bits are 60 and 48 of that - listed there, with question marks, as
  `OVERFLOW_ERR` and `CUMULATIVE_ERR` / `BAD_FRAME_ERR` (the same list has the individual error
  bits 49-53, the three "checksum correct" bits 57-59 and the address-match bits). For the
  host it means frames the MAC flagged as bad never arrive and show up only in `pe_status`
  (receive and drop counters).
- **Parser bit `0x40000000`**: `__M_RX_process_packet` sends the frame to
  `M_BRIDGE_process_packet` before anything else, also when the parser found an IP packet for
  this host. With bridging off it is a bridge miss and goes to the host like a non-IP frame
  (queue class from the control-protocol rule, not from DSCP), and - because the branch comes
  before the line that sets it - **without the "checksum verified" flag** even when the parser's
  top bit would allow it. The host then verifies the checksum itself; nothing is lost.

**ESP, AH and IPv6 extension headers** (same test, 342 such cases among 2800, all identical):

- IPv4 ESP or AH (protocol 50 / 51) for this host, in a 20-byte header that is not a fragment
  and has a TTL above 1, is taken by `M_IPS_IN_process_packet` before the queue class is set.
  No SA exists, so it goes to the host like any other packet - but with queue class 0 whatever
  its DSCP. A VPN end point on the NAS itself (IPsec in the Linux stack) therefore works; its
  traffic just never gets the higher host queue.
- IPv6 packets whose next header is hop-by-hop (0), routing (43), destination options (60), ESP
  or AH take the ordinary IPv6 exit to the host: with no connection entry nothing looks further
  than the fixed header.

**Unknown source number** (24 scheduler passes in the same test): a slot whose receive header
names a source other than 0-2 (GEM), 3 (host), 4 (MSP) or one with bit 15 (back from UTIL) is
counted as received, freed and counted as dropped.

With this the model answers **every** frame a GEM port can deliver in the state the 6.18 driver
leaves the firmware in (the differential test has no input left that the model declines).

## What the image does with `phy_port[]` when nothing is configured (2026-11-11)

Asked because the 6.18 driver writes each port's MAC address and interface index into
`phy_port[]` of all six class PEs when the interface comes up, and its source says this was
"confirmed on real hardware to be required for the firmware to forward any received frame to
the host" (commit d6c1cfe3b, "register real MAC/interface with CLASS firmware").

The decoded image does not explain that. The class code refers to `phy_port` in exactly two
places (every literal and every global-pointer-relative access into `0x1610`-`0x165f` was
searched): `class_init`, which writes the defaults (`itf.type` = 0x81, `id` = port number), and
`_M_Rx_put_channel`, which copies **one byte**, `phy_port[input_port].itf.index` (+5), into
`mtd.input.itf_index`. That index is compared only by the VLAN and PPPoE lookups, whose tables
are empty. The MAC address at +8 is never read through `phy_port` itself; it is reached only
through route entries that point at a `phy_port` record, and there are none. In the
differential test the image delivers frames to the host on every path with `phy_port` as
`class_init` left it (2800 of 2800 states), and for port 0 the driver's index write stores the
value that is already there.

The commit that added the write changed two other things at the same time: the interface got
the board's real MAC address instead of a random one (this is what the GEM's address filter is
programmed with), and `CLASS_TOE` was set in the classifier's `ROUTE_MULTI` register. Either of
those acts in the hardware in front of the firmware. So the reading here is that the receive
path started working because of one of them, not because of `phy_port` - **an inference from
the image, not something tested**. Of the two, the MAC address alone is a weak candidate: the
symptom recorded in the commit was that not even broadcast frames (ARP, DHCP) arrived, and the
GEM passes broadcast whatever address it is programmed with. That leaves `CLASS_TOE`, or
something else that changed in the same series of commits (the receive buffer allocator was
rewritten in the commit just before). It matters for a replacement image: a minimal class
firmware would not need the array at all. `hardware_tests_pending.md`, item 14.

**RESOLVED 2026-12-03 (hardware + git history) — the Stage-P8 claim was WRONG-THEN, not stale-now.**
Two debug-kernel switches were booted on the board (mcg1-pfe-hardware-test-results, mcg1-debug-kernel-state):
`skip_class_port=1` (skip the `phy_port[]`/MAC write entirely) → host RX on GEM fully alive (ping 3/3, a
TCP Pi4→board flow delivered 100%, rx_bytes +195 MB); and `class_toe_off=1` (leave `CLASS_TOE` clear in the
classifier `ROUTE_MULTI`) → host RX also clean (netstat "0 bad segments", rx_errors/dropped 0). So of the
three things commit `d6c1cfe3b` ("Stage P8 RX fix") bundled, **two are now empirically shown NOT required
for host RX** (the `phy_port` write and `CLASS_TOE`), and the third — programming the real MAC into the GEM
address filter — cannot explain the recorded symptom ("not even broadcast ARP/DHCP arrived"), because the
GEM passes broadcast regardless of the unicast filter. The real RX fix therefore lived in the two commits
**immediately before** `d6c1cfe3b`: `67d825a98` "fix HIF/CLASS hardware init sequence for
barebox-preinitialized PFE" and/or `726528fd5` "fix Rx buffer allocator — dma_alloc_coherent + non-atomic
recycling pool". `d6c1cfe3b` landed in the same bring-up window and its commit message claimed the credit;
the `phy_port` write got mislabelled "required for any RX". **Conclusion:** the strong Stage-P8 claim is
false. Keep the `phy_port` write anyway (cheap, harmless, and genuinely used for multi-port forwarding /
VLAN / PPPoE routing — paths this single-GEM NAS never exercises), but a minimal replacement class image can
omit it. This matches the decoded image exactly: the only reader, `_M_Rx_put_channel`, copies one byte
(`phy_port[input_port].itf.index`, +5) into `mtd.input.itf_index`, compared solely by the (empty)
VLAN/PPPoE/route lookups — never on the basic deliver-to-host path.

## The class image has no running software clock (2026-11-11)

`../class_timer_reach.py` looks for every way the timer functions could be reached - a call, an
entry in the offset table, an exception vector, their address stored anywhere in a loaded
section - and for the users of the variables the tick maintains:

**class**

| function | called from | address taken (offset table) | in a vector | address stored in a loaded section |
|---|---|---|---|---|
| `hw_timer_init` `0x12fb4` | `class_main` | no | no | no |
| `hw_timer_update` `0x12ff0` | `get_time` | no | no | no |
| `hw_timer_isr` `0x13056` | nowhere | no | no | no |
| `get_time` `0x130a4` | nowhere | no | no | no |
| `timediff` `0x13124` | nowhere | no | no | no |
| `cycles_diff` `0x1308c` | `lro_timer_cb` | no | no | no |

| variable | referred to in |
|---|---|
| `timer_cycles` `0xad8` | `get_time`, `hw_timer_isr`, `hw_timer_update` |
| `timer_wraps` `0xadc` | `get_time`, `hw_timer_isr`, `hw_timer_update` |
| `pending_ticks` `0xba8` | `hw_timer_update` |
| `max_cycle_count` `0xba4` | `M_RX_process_packet`, `cycles_diff`, `hw_timer_init`, `hw_timer_isr`, `hw_timer_update`, `lro_timer_cb` |

**UTIL**

| function | called from | address taken (offset table) | in a vector | address stored in a loaded section |
|---|---|---|---|---|
| `hw_timer_init` `0x3f81208` | `util_init` | no | no | no |
| `hw_timer_update` `0x3f81244` | `util_main` | no | no | no |
| `hw_timer_isr` `0x3f812ac` | nowhere | no | no | no |
| `get_time` `0x3f812f8` | `M_rtp_receive` | no | no | no |
| `timediff` `0x3f8154e` | `M_rtp_receive` | no | no | no |
| `cycles_diff` `0x3f812e0` | nowhere | no | no | no |

| variable | referred to in |
|---|---|
| `timer_cycles` `0x664` | `get_time`, `hw_timer_isr`, `hw_timer_update` |
| `timer_wraps` `0x668` | `get_time`, `hw_timer_isr`, `hw_timer_update` |
| `pending_ticks` `0x120c` | `get_time`, `hw_timer_update`, `util_main` |
| `max_cycle_count` `0x1208` | `cycles_diff`, `get_time`, `hw_timer_init`, `hw_timer_isr`, `hw_timer_update` |

In the class image `hw_timer_update` is called only from `get_time`, `get_time` and
`hw_timer_isr` are called from nowhere, and no address of any of them is stored anywhere
(interrupts are never enabled either, `pe_exception_dump.md`). `timer_cycles`, `timer_wraps`
and `pending_ticks` therefore keep the value they have after loading, for ever. The UTIL image
is different: `util_main` calls `hw_timer_update` in every pass, and `M_rtp_receive` uses
`get_time`.

Inlining is excluded by the second table: if the tick had been compiled into some caller, that
caller would refer to `timer_cycles`, `timer_wraps` or `pending_ticks`, and only the three
unreachable functions do.

What the class image does with time is read the raw cycle counter (`0xc100000c`):

- `M_RX_process_packet` reads it once for every packet (the time stamp in the working record);
- `lro_timer_cb`, called from the scheduler in every pass while `lro_enable` is set, compares
  counter values through `cycles_diff`, which corrects for one wrap by `max_cycle_count`.

The counter's period is 2 500 000 000 cycles, 10 seconds at 250 MHz. Every time difference the
class image forms is therefore a difference modulo 10 seconds: an LRO session that sat idle for
10.1 s looks 0.1 s old. With LRO off - the state of this board under the 6.18 driver - the time
stamp is the only use of time left, and nothing on a path reached by the tests reads it back.

For the replacement (`class_replacement.md`) this is why it needs no timer code: it programs
the timer block as the original does and reads the counter once per packet, and that is all the
original's class image does with it while LRO is off.

## IPsec pre-fragmentation: reached on the interpreter, not finished (2026-11-11)

`M_ipsec_prefragment_outbound` and the 64 instructions of `M_IPV4_process_packet` in front of it
(`0x15e04`-`0x15ea6`) are the largest part of the IPv4 handler that no test executes.
`../probe_prefrag.py` is a first run into it. What it establishes by execution:

- the way in is as read: a connection hit whose entry names an outbound SA; the SA in tunnel
  mode (`+106` = 1); the packet longer than the SA's MTU (`+100`); the IPv4 header without DF;
  and the host's flag `FG_ipsec_pre_frag` (`gFppGlobals` + 85) non-zero. Then
  `M_ipsec_fragment_check` returns 1 and the pre-fragmentation code runs. With the flag clear
  the packet goes to the encryption hand-off unfragmented, whatever its size; with DF set it
  goes to the host (result -1);
- with SA MTU 600 and a 1028-byte packet the first thing that happens is one unit queued to the
  TMU of the output port directly (port 1, queue 0): 562 bytes, the route's Ethernet header and
  an IPv4 fragment of 548 bytes with "more fragments" set and the TTL already decremented.

Then the run stops: `M_IPS_OUT_process_packet` reads a route pointer out of the connection
entry's working copy in data memory and finds rubbish there. Traced to the cause (`probe_prefrag3.py`
watches the bytes): the fragmentation stages its DDR-to-DDR copies through a data-memory window
at `(pbuf_i + 8) << 7`, which for the slot in use (`pbuf_i` = 1) is `0x480` - the very place the
bench fetched the connection-table bucket into (`CLASS_ROUTE0 + 0x80 * slot`, also `0x480`). The
staging writes overwrite the bucket copy, and with it the route the IPsec code re-reads
afterwards.

So the two uses collide on this bench because the bench puts the bucket at `0x400 + 0x80 * slot`
(as the hardware classifier does with `HW_ROUTE_FETCH`) while the firmware, with that bit clear,
fetches the bucket itself and may keep it elsewhere - the IPsec path was written for the
hardware-fetch configuration. Whether the collision also happens on the real board is a hardware
question: it depends on where the classifier leaves the bucket and on `pbuf_i` at that moment.
What is executed and sound up to the collision: the entry condition, `M_ipsec_fragment_check`
returning 1, and the first fragment (eth header of the route + a 548-byte IPv4 fragment with MF
set) queued to the output port's TMU. Beyond that nothing on this path should be taken as
verified. Confirmed (`probe_prefrag4.py`): when the connection-entry copy is preserved across
`IPv4_fragment_packet` (a bench patch, not firmware behaviour), the whole path runs to the end -
`M_ipsec_prefragment_outbound`, `IPv4_fragment_packet`, `M_IPS_OUT_process_packet`,
`outbound_build_headers` all execute and return. So the DMEM collision was the only blocker on
the bench, and the 64 + 83 instructions of this path can now be exercised; the probes stage this
way for the next step (a differential reading against `class_behaviour.md`, not yet done).

One observation from that single run, left as a question rather than a conclusion: a 1028-byte
datagram with SA MTU 600 is cut into two fragments of ~half each (the fragmentation MTU is
`((len0 >> 1) + 40) & 0xfffc`, derived from the length, not the SA MTU), and the two fragments
leave by different routes - the first is queued straight to the output port's TMU (port 1,
queue 0), the last goes through `M_IPS_OUT_process_packet` toward the UTIL PE for encryption
(port 3, queue 1). Whether the first fragment is meant to reach the wire without encryption, or
whether the artificial entry-preservation distorts this, needs a careful read of
`M_ipsec_prefragment_outbound` and of how `IPv4_fragment_packet` routes the non-last fragments
when called from it; it is not settled here.

Decoded (`probe_prefrag5.py`, read-only): on this hand-built configuration the non-last fragment
that `IPv4_fragment_packet` transmits directly is a cleartext IPv4/UDP datagram (protocol 17,
EtherType `0x0800`, MF set, not ESP) addressed to the egress GEM port (`mtd.output_port` = 1,
`mtd.queue` = 0 at that point), while the last fragment is handed to the UTIL PE on the IPsec
channel (port 3, queue 1) to become an ESP packet. The two fragments thus leave by different
routes on the model.

This is recorded as an observation, not a conclusion, and deliberately not called a defect:

- the connection entry and the SA were assembled by hand from the fields of `listing_ipsec.py`,
  in a size/DF combination that test does not exercise; the split could be an artefact of a
  malformed hand-built entry;
- this configuration never arises with the 6.18 driver on this board (no IPsec SA is set up,
  `HW_ROUTE_FETCH` is clear), so it changes nothing about `class_new`, which implements no IPsec;
- settling whether the firmware really emits a cleartext fragment here would need a connection
  entry and SA built exactly as the host control plane builds them, cross-checked against the
  public `fpp.h` semantics, and ultimately hardware confirmation - none of which is available
  from the model alone. No exploitation of this is pursued; it is noted so a correct replacement
  of the IPsec path, if ever written, gets the pre-fragmentation routing right.
