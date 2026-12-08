# PFE firmware data structures — field offsets collected from the three behaviour documents
Date: 2026-11-10
Compiled mechanically from the three behaviour documents; no new analysis; line references are to the documents as of this date.
Marks: **CONFLICT** = two passages disagree (both quoted, both referenced); **(tentative)** / **(as coded)** / **(outline)** / **(open)** = qualifier carried over from the source; **n/s** = offset or width not stated in the source.
References: `class:N` = class_behaviour.md line N, `util:N` = util_behaviour.md line N, `tmu:N` = tmu_behaviour.md line N. Width: byte / half (16 bit) / word (32 bit) / u64 / bytes n.

Rows named "overlay" are fields that the source uses for different purposes on different code paths
(not marked as conflicts, because the source describes them as per-path uses).

## 1. CLASS metadata block (`mtd`, global `tMetadata`, class image)

Layout differs from the UTIL block (section 2). "fields per DWARF" (class:55).

### 1a. Fields with a stated offset

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +13 | byte | output port (`mtd->byte13 = itf->byte14; /* output port */`); copied to TX descriptor byte 4 | class:485, class:809, class:828 |
| +14 | byte | queue (`mtd->byte14 = DSCP_to_Q[...]`, `mtd->byte14 = peer->half32; /* queue */`); copied to TX descriptor byte 5 | class:477, class:540, class:828 |
| +16 | half | tested `mtd->half16 & 0x10` before handing a socket packet to the host (meaning not stated) | class:459 |
| +19 | byte | `mtd.byte19 = hdr.byte6` on the IPsec return from UTIL | class:630 |
| +20 | word | pointer; `mtd[+20]->byte6` = L2 length stepped over in `M_IPS_OUT_process_packet` | class:700 |
| +28 | word | UTIL result header sits at the 4-aligned address after `mtd[+28]`; in the fragmenter `mtd->word28 = cur + hoff`, advanced by copied bytes | class:622, class:792, class:820 |
| +40 | byte | used as `(mtd->byte40 + 8) << 7` = per-buffer scratch address (elsewhere written `(pbuf_i + 8) << 7`) | class:415, class:822, class:311 |
| +44 | byte | overlay: interface byte (`entry.itf.byte5 == mtd.byte44`, `mtd.byte44 = entry.itf.byte5`) | class:139, class:142 |
| +44 | half | overlay: `mtd.half44 = SocketID` (socket delivery; read by `M_NATPT_process_packet`) | class:440, class:495 |
| +44 | word | overlay: `mtd.priv` = tunnel record (`tnl = mtd.priv (+44)`); `mtd[+44] = itf` before `M_TNL_OUT_process_packet`; `mtd[+44] = tnl + 8` (route) for a secured tunnel; "no output route recorded yet" when 0; set to 0 by `M_expt_ipsec_parser` | class:644, class:265, class:751, class:699, class:390 |
| +44 | byte | overlay: IPsec inbound `mtd.byte44 = offset − 96`; IPsec outbound `mtd->byte44 = lens[0] + lens[1]` (L2 header lengths) | class:655, class:723 |
| +45 | byte | IPsec outbound `mtd->byte45 = lens[1]` (L2 header length, `l2len[1]`) | class:723, class:733 |
| +46 | half | overlay: `mtd.half46` = number of multicast copies | class:177, class:209 |
| +46 | byte | overlay: saved output port before the IPsec hand-off | class:724, class:734 |
| +47 | byte | saved queue before the IPsec hand-off | class:724, class:734 |
| +48 | word | overlay: fragment hand-off: the header position as an offset; RTP hand-off: header pointer converted to offset; socket delivery: pointer to the IP header (`ip = mtd[+48]`); `mtd[+48] = ct + 76` before `M_TNL_OUT_process_packet` | class:320, class:324, class:440, class:517, class:265 |
| +48 | byte | overlay: `mtd.byte48 = 1` for IPv6 AH/ESP; `= (family is IPv6)`; `= tnl.byte82`; "0 for an IPv4 inner packet" | class:233, class:389, class:752, class:728 |
| +49 | byte | offset of the IPsec header (IPv6 path) | class:233, class:652 |
| +50 | byte | overlay: `mtd.byte50 = tos >> 2` (MC4) / traffic class (MC6); protocol of the IPsec header (IPv6 path) | class:152, class:197, class:234 |
| +51 | byte | **CONFLICT**: "number of SA handles present" / "count `byte51`" versus "index of the last SA" (`i = (s8)mtd->byte51; while (i >= 0)`) | class:389, class:676 vs class:694, class:736 |
| +52 | half | first SA handle (`mtd.half52 = sa.half96`; `mtd->half[26 + i]`; restored from `hdr.half8`) | class:654, class:696, class:632 |
| +52 | word | overlay: second header pointer (RTP hand-off, converted to offset); pointer to the UDP/L4 header (`l4 = mtd[+52]`) | class:324, class:441, class:517 |
| +54 | half | second SA handle (`half54 = hdr.half10`); with `+52` written as 4 extra bytes in the host header | class:632, class:120, class:389 |

### 1b. Named fields whose offset is not stated

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| n/s | n/s | `data` (= RX header − 80) | class:87 |
| n/s | n/s | `offset` (96 at RX; frame start restored with `offset = 96`) | class:88, class:319 |
| n/s | n/s | `length` | class:88, class:116 |
| n/s | half | `status` (classified on the status halfword) | class:88 |
| n/s | n/s | `timestamp` | class:88 |
| n/s | n/s | `hwparse` pointer (see section 22) | class:65, class:88 |
| n/s | n/s | `baseoff` (`offset = mtd.baseoff + 96`) | class:116 |
| n/s | n/s | `output_port` (5 for host exception; 3, 6, 7 on other paths) | class:122, class:328, class:663 |
| n/s | n/s | `queue` | class:122, class:254 |
| n/s | n/s | `input_port` (low 4 bits go into the class→UTIL header) | class:353, class:660 |
| n/s | n/s | `flags`: `0x200` (host flag 4), `0x80` (SocketType 2 accepted), `0x10` (free instead of exception), `0x400` (host "special"), `0x60` (IPsec handles in host copy), bit 17 set by tunnel ingress, upper half receives `hdr.half4`; `(flags << 4) & 0xe000` = VLAN priority bits | class:118, class:437, class:726, class:369, class:192, class:645, class:630, class:185 |
| n/s | n/s | `rx_next` (DDR buffer returned through `0xc0250034` when set) | class:353, class:637 |
| n/s | n/s | `ddr` (DDR address of the buffer) | class:783, class:792 |
| n/s | n/s | `next` (chain of fragment blocks) | class:543 |
| n/s | n/s | `priv` (stated at +44, see 1a); its interface gives `get_if_type` | class:331, class:644 |

## 2. UTIL metadata block (`m` / `mtd`, UTIL image)

32 blocks in `g_util_mtd_table` (DMEM), 256 in `g_util_frag_mtd_table` (DDR) (util:39-40).

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| n/s | n/s | `next` (free list / channel list link) | util:108, util:161 |
| n/s | n/s | `ddr` (DDR buffer address) | util:54 |
| n/s | n/s | `offset` / `off` (`pad + 32` at RX) | util:63 |
| n/s | n/s | `length` / `len` (`hdr[0] − 24 − pad` at RX) | util:63 |
| n/s | n/s | `data` (`util_buffers + 16` when length < 0x61, else `util_buffers + 112`) | util:64 |
| +6 | half | "field `+6` (the buffer offset)" — compared with `end` in the successor check (as coded) | util:487, util:576 |
| +16 | word | header pointer: result header written at `(mtd[+16] + 3) & ~3`; set to `util_buffers + 112` when length > 0x60, else `util_buffers + 16 + length` | util:281, util:419, util:764, util:777 |
| +20 | half | `(ch == 2) ? lh[hdr + 8] : 0`; tested `& 0x10` in `probe()`; written into the type-2 result header; cleared for fragment blocks | util:66, util:651, util:778, util:450 |
| +22 | byte | `(hdr[8] >> 4) & 0xf` (port nibble of the class header); passed as port to `send_to_host_port`; tested `!m->byte22` in `M_rtp_receive` | util:65, util:86, util:608 |
| +24 | word | pass-through word 1 from the class header (`hdr[12]`) = class `mtd[+44]` | util:67, class:731-732 |
| +24 | half | overlay (RTP): ingress socket id (`id = m->half24`; `m->half24 = sock->half16`) | util:603, util:757 |
| +24 | half | overlay (fragments): `half24 = foff` (fragment offset) | util:437, util:483 |
| +24+i | byte | overlay (IPsec): `m->byte[24 + i]` = L2 header length (`l2_len[i]`; bytes left in clear before the data to encrypt) (class `byte44/45`) | util:162, class:733-734 |
| +26 | byte | IPsec outbound: saved output port (class `byte46`), second argument of `util_send_to_outputport(m->byte27, m->byte26, m, 0)`; described as "the output port and queue the class PE saved" | util:326, util:357, class:734-735 |
| +27 | byte | IPsec outbound: saved queue (class `byte47`), first argument of the same call | util:326, util:357, class:734-735 |
| +28 | word | pass-through word 2 (`hdr[16]`) = class `mtd[+48]`; fragments: `l3 = m->word28` = header offset from the frame start, set by `class:M_FRAG4`; its halfword goes into the type-7 header | util:67, util:448, util:420 |
| +28 | byte | overlay: `mtd.byte28 & 4` = PPPoE-encapsulated, `& 2` = VLAN tag (`M_ipsec_updateL2`) | util:841-843 |
| +30 | half | `m->off += m->half30; m->len -= m->half30` before the host; `first->off -= first->half30` "back to the frame start" | util:444, util:511 |
| +31 | byte | IPsec: index of the current SA handle (`i = (s8)m->byte31`); counted up inbound, down outbound; class `byte51` | util:162, util:255, util:318, class:736 |
| +32 | word | pass-through word 3 (`hdr[20]`) = class `mtd[+52]`; voice player `m->word32 = v6 ? 54 : 34` "RTP and UDP offsets"; low half written into the type-2 header | util:67, util:722, util:779 |
| +32 | half | overlay (fragments): `half32 = end` (payload end of the fragment) | util:438, util:483 |
| +32+2i | half | overlay (IPsec): `m->half[16 + i]` = SA handle (class `half52…`); `q.half8 = m->half32` | util:162, util:177, util:284, class:736-737 |
| +34 | half | RTP: `length −= 8 + mtd->half34`, `offset −= 8 + half34`; IPsec: `q.half10 = m->half34` (second handle) | util:110, util:776, util:284 |
| +34 | byte | `first->byte34 = 0` after reassembly | util:516 |

## 3. class→UTIL hand-off header

### 3a. As written by the class PE (24 bytes below `p`, `p` = packet start aligned down to 8)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| p−24 | word | `pad` in bits 0-3, `mtd.input_port & 0xf` in bits 4-7 (other bits kept) | class:660 |
| p−24 | half | `mtd.flags` high half | class:661 |
| p−22 | byte | `channel` (0 IPsec inbound, 1 IPsec outbound, 2 RTP, 6 IPv4 reassembly) | class:661, class:325-326 |
| p−20 | word | `mtd[+44]` | class:661-662 |
| p−16 | word | `mtd[+48]` | class:661-662 |
| p−12 | word | `mtd[+52]` | class:661-662 |
| p−8 | word | signature `0xffd8ffe0` | class:662 |
| p−4 | word | signature `0x00104a46` | class:662 |

After writing: `offset −= 24 + pad; length += 24 + pad; output_port = 7` (class:663).

### 3b. As read by the UTIL PE (32-byte header buffer)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| 0 | word | `hdr[0]`: `mtd->length = hdr[0] − 24 − pad` | util:63 |
| 8 | word | `pad = hdr[8] & 0xf`; `(hdr[8] >> 4) & 0xf` → `mtd->byte22` | util:63, util:65 |
| 8 | half | `lh[hdr + 8]` → `mtd->half20` when channel is 2 | util:66 |
| 10 | byte | `ch = hdr.byte10` (channel) | util:65 |
| 12 | word | → `mtd[24]` | util:67 |
| 16 | word | → `mtd[28]` | util:67 |
| 20 | word | → `mtd[32]` | util:67 |
| 24 | word | signature, must be `0xffd8ffe0`; the 8 signature bytes are cleared in DDR after the read | util:56-57 |
| 28 | word | signature, must be `0x00104a46` | util:56 |

## 4. UTIL→class header (16 bytes, `util_send_to_classpe`)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| 0 | word | `mtd->ddr & ~0x7ff` | util:80 |
| 4 | half | `length + 16` | util:80 |
| 6 | half | `0x8000 OR (mtd->byte22 << 11)` — **CONFLICT**: `byte22` is set from the port nibble `(hdr[8] >> 4) & 0xf` (util:65), while the note on the same header says the status halfword has "bit 15 set, channel in bits 11-14" | util:80, util:65 vs util:84-85 |
| 8 | word | "a masked copy of a metadata word" | util:81 |
| 12 | word | 0 | util:81 |

Related: class RX status values 0-2 are the three GEM ports; status 4 → `M_MSP_rx_process_packet`; type 7 is routed straight to `class:M_IPV4_process_packet`; other types index `RXFromUtilChannel[type]` (class:12-13, class:32, util:421-422, class:30).

## 5. Per-type result headers (at the 4-aligned address `(mtd[+16] + 3) & ~3`)

### 5a. Type 0 — IPsec inbound result

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| 0 | byte | 0 (type byte 0) | util:283, util:303 |
| 1 | byte | `pad` (`m->off & 7`) | util:283, util:258 |
| 2 | half | 0 | util:283 |
| 4 | half | `kind` (32 transport, 64 tunnel/outer IPv4, 96 tunnel/outer IPv6); class side: OR-ed into the upper half of `mtd.flags` | util:283, util:262, util:268, util:275, class:630-631 |
| 6 | byte | `strip`; class side: removed from `length`, copied to `mtd.byte19` | util:283, class:629-630 |
| 7 | byte | `inner` (0 → `M_IPV4_process_packet`, 1 → `M_IPV6_process_packet`, other → exception) | util:283, class:632-633 |
| 8 | half | `m->half32`; class side: `half52` (first handle) | util:284, class:632 |
| 10 | half | `m->half34`; class side: `half54` | util:284, class:632 |
| 12 | byte | `m->byte31`; class side: `mtd.byte51` | util:284, class:631 |
| 13 | byte | `hdr`; class side: removed from `length`, `offset += hdr.byte13` | util:284, class:629-630 |
| 14 | byte | `strip`; class side: removed "from the end pointer" (trailer) | util:284, class:629 |

### 5b. Type 2 — RTP (`SOCKET4/6_send_rtp_packet`)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| 0 | byte | type byte 2 | util:778 |
| n/s (next) | byte | "the offset byte" | util:778 |
| n/s (next) | half | `mtd.half20` | util:778 |
| 4 | half | "the low half of `mtd[+32]`" (offset from the class side: `offset += hdr.half4 + 8`, `length −= hdr.half4 + 8`) | util:778-779, class:624 |
| 6 | half | socket's `SocketID` (0 when no socket is given → class sends to the host) | util:779, class:623 |
| 8 | byte | byte `a`; class side: `keep_hdr` argument of `IPv4_send_rtp_packet` | util:779, class:626 |
| 12 | word | word `b`; class side: `delta` (checksum correction) | util:780, class:626 |

### 5c. Type 7 — reassembled IPv4 datagram (`util:M_IPV4_process_packet`)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| 0 | byte | type byte 7 | util:420 |
| n/s (next) | byte | zero byte | util:420 |
| n/s (next) | half | zero halfword | util:420 |
| n/s (next) | half | the halfword `mtd[+28]` | util:420 |

## 6. Transmit descriptors and TX header

### 6a. 8-byte transmit descriptor written to `0xc0310008`

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| 0 | word | DDR address | class:809, class:827 |
| 4 | byte | output port (`mtd->byte13`) | class:809, class:828 |
| 5 | byte | queue (`mtd->byte14`) | class:809, class:828 |
| 6 | half | length | class:809, class:828 |

Also described without offsets as `{DDR address, port, queue, length}` built on the stack by `send_to_output_port` (class:344).

### 6b. Per-RX-buffer TX descriptor (`class_tx_desc_addr[pbuf_i]`), as filled by `send_to_tx_mcast`

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| 0 | byte | `mtd.half46` (number of copies) | class:209 |
| 1 | byte | bytes held in DMEM (`rx_dmem_end − hdr`); 128 when more was pushed out with `efet_memcpy` | class:209-211 |
| 2 | half | `hdr & 0xfff8` (start of the per-copy record table) | class:208 |
| 4 | word | DDR address of the same data | class:210 |

### 6c. 8-byte TX header (`send_to_output_port` / `tx_hdr_add`)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| n/s | bytes 8 | "data offset, DDR delta, port nibble, 16-bit length, queue" (field offsets not stated; called "6-byte TX header" in the function list) | class:341-343, class:113 |

## 7. Host header (6 bytes below the data) and control word

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| −6 | byte | **CONFLICT**: `h[-6] = in_port` ("`{input port, kind, 32-bit control word}`") versus "port code 3" (`M_EXPT_process_packet`) / "`type 3`" (multicast host copy) | class:359, class:372 vs class:121, class:193 |
| −5 | byte | `special ? 2 : (q & 1)` ("kind"); "queue & 1" / "queue bit" | class:359, class:121, class:193 |
| −4 … −1 | half + half | **CONFLICT**: `h.half[-4] = ctrl >> 16; h.half[-2] = ctrl` (32-bit control word) versus the order "16-bit field, flags >> 16" given for `M_EXPT_process_packet` | class:359 vs class:121 |
| (extra) −2 | half | when two handles follow (`extra` = 4): `p.half[-2] = swab16(h1)` | class:368 |
| (extra) −4 | half | `p.half[-4] = swab16(h2)`; in `M_EXPT_process_packet` the two fields `mtd[+52]`, `mtd[+54]` "are written as 4 extra bytes" | class:368, class:120 |

Control word (stored byte-swapped, built from `__swab32` constants):

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| n/s | word | `__swab32(4)` when `mtd.flags & 0x200` | class:117-118, class:364, class:373 |
| n/s | word | 8 and the port number `<< 8` when the packet came in on a host-side port and goes back to it (otherwise the output port); multicast: `__swab32(8) OR __swab32(0)` for input ports 3/4 | class:118-119, class:191 |
| n/s | word | 16 and `0x0400_0000…` when the parser's IP bits are set (two 16-bit fields follow); `class_send_to_host_port`: `__swab32(0x0400_0000)` = "two handles follow" | class:119-120, class:367, class:374 |

Host queues: 5 (special), 8 and 10 (ports 1, 2), 12 (ports 3, 4), 6 (others) (class:375-376); `M_EXPT_process_packet`: 8 / 10 / 12 / 6 plus 1 when the packet already had a non-zero queue (class:122-123). DMEM addresses 1040 / 1048 are a fixed scratch for the header (class:374).

## 8. Connection (conntrack) entry of the class PE

Table in DDR at `class_route_table_base`, 128-byte buckets (class:60, class:221). The IPv4 use is described only by reference to `ISA_FINDINGS.md` (class:107-110), so no IPv4-specific offsets are stated in the three documents; rows below come from the IPv6 path and `ct_keepalive`.

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +0 | word | `next` (end of chain → exception) | class:246 |
| n/s | n/s | `flags`: `& 1` entry qualifies; `& 4` → exception | class:242, class:247 |
| +8 | half | port compared (first of "the two ports") | class:245 |
| +10 | half | port compared (second) | class:245 |
| +16 … | words | IPv6: addresses, compared word by word against the header's source words, then the destination words | class:243-244 |
| +48 | word | route: `itf = ct->route_itf (+48)`; "the route at `ct + 48`" | class:255, class:263 |
| +52 … +57 | bytes 6 | destination MAC (`eth->dst = ct[+52..+57]`) | class:280 |
| +58 | n/s | `ct.mtu` (`mtd.length < ct.mtu (+58)`) | class:251 |
| +64 | word | `ct.word64`: bit 31 = forced VLAN priority, bit 24 = traffic-class remark, `(ct.word64 >> 19) & 0x0fc0` = new traffic-class bits | class:252-253 |
| +64 | half | `ct.half64 & 0x1f` = queue | class:254, class:261 |
| +66 | half | `half66 & 4` = IPv6 entry | class:242-243 |
| +68 | word | keep-alive: `if (ct[+68] == 0) *(ct[+96] + 68) = 1` | class:608 |
| +76 | n/s | `ct + 76` passed in `mtd[+48]` to `M_TNL_OUT_process_packet` | class:265 |
| +96 | word | pointer to the paired entry / "the second half of the entry is fetched through `e[+96]`" | class:247, class:608-609 |

## 9. IPv4 socket entry (`_tSockEntry`, 60 bytes)

"every offset below is the DWARF member of that name" (class:304-305). Caches live at `0xc3011000`.

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| n/s | n/s | `flags` (`& 4`: do not refresh through `dma_addr`; IPv6 listing: wait while `& 4`) | class:309, class:413 |
| +4 | word | `dma_addr` | class:309 |
| +8 | word | `next` | class:312 |
| +12 | word | `nextid` (chain of `sockid_cache[id & 0x7f]`) | class:313 |
| +16 | half | `SocketID` (`sock->half16` = socket id) | class:314, util:757 |
| +18 | byte | `SocketFamily` (selects NAT-PT direction; `family == 1` = IPv6 socket; `byte18` = v6 in UTIL) | class:500, class:518, util:719 |
| +19 | byte | **CONFLICT**: "the socket's owner kind (0 = forwarded, 1 = host, 2 = MSP)" versus the outlines that call the field tested at the same places "SocketType" / "type 1" (statement-level code tests `peer->byte19`, `sock->byte19 != 1`) | class:490, class:476 vs class:498 + class:521, util:692 + util:717 |
| +20 | word | `owner` (NAT-PT: the translation record) | class:496 |
| +24 | n/s | `owner_type` (must be 2 for NAT-PT; index into `socket_output_channel[]`); UTIL tests `!sock->half24` | class:495, class:432, util:717 |
| +26 | half | `Sport`; "remote" port (`udp->dport = sock->half26`) | class:310, class:464, class:491 |
| +28 | half | `Dport`; "local" port (`udp->sport = sock->half28`) | class:309, class:464, class:491 |
| +30 | byte | `proto` | class:309 |
| +31 | byte | `connected` | class:310 |
| +32 | half | queue (`mtd->byte14 = sock->half32`) | class:480, class:491 |
| +34 | half | `dscp`; optional DSCP, `0xffff` = keep; NAT-PT uses it unless above 0x3f | class:499, class:466, class:491-492 |
| +35 | byte | `tos = sock->byte35 << 2` when building a header | class:470 |
| +36 | word | `Saddr`; "remote" address (`ip->daddr = sock->word36`) | class:310, class:464, class:490-491 |
| +40 | word | `Daddr`; "local" address (`ip->saddr = sock->word40`) | class:309, class:464, class:490-491 |
| +44 | word | `route` (`p = sock + 44`; NULL when its first word is `0xffff`); `peer->word44->byte4` = interface flag byte | util:823-824, class:315, class:542, class:580-581 |
| +54 | half | path MTU, IPv4 side (`peer->half54`) | class:541, class:579 |
| n/s | n/s | `SocketType` (1 accepted, 2 only when `mtd.flags & 0x80`) | class:436-437 |

## 10. IPv6 socket entry (84 bytes)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| n/s | n/s | `flags` (`& 4`: wait and re-read through `dma`) | class:413 |
| +4 | word | `dma` | class:413 |
| +8 | word | `next` | class:411 |
| +26 | half | `Sport` | class:417 |
| +28 | half | `Dport` | class:414 |
| +30 | byte | `proto` | class:414 |
| +31 | byte | `connected` | class:416 |
| +32 | half | queue (`mtd->byte14 = peer->half32`) | class:568 |
| +34 | half | DSCP (`peer->half34 <= 0x3f`); UTIL: `0xffff` = none | class:552, util:747 |
| +36 … +51 | bytes 16 | `Saddr`; copied to the IPv6 header destination (`memcpy(n + 24, peer + 36, 16)`) | class:417, class:564, util:749 |
| +52 … +67 | bytes 16 | `Daddr`; copied to the IPv6 header source (`memcpy(n + 8, peer + 52, 16)`) | class:414, class:564, util:749 |
| +68 | word | `route` (`sock + 68`); `peer->word68->byte4` = interface flag byte | util:824, class:572, class:580-581 |
| +78 | half | path MTU, IPv6 side (`peer->half78`) | class:569, class:580 |

## 11. Socket working copies in the UTIL image (RTP statistics)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +4 | word | `in->word4` / `out->word4` = record in DDR to which state is saved (`efet_memcpy(d + 64, in + 64, 128)`) | util:615, util:645 |
| +64 … +191 | bytes 128 | statistics block mirrored to DDR | util:615, util:659-660 |
| +64 / +68 | u64 | sum of inter-arrival times | util:660 |
| +72 | word | previous inter-arrival time | util:660 |
| +76 | word | latest inter-arrival time (`d.sec · 1000 + d.sub / 250`) | util:660-661, util:675-676 |
| +80 | word | `out->word80++` after a successful send ("packets") | util:636 |
| +84 | word | packets | util:661 |
| +88 | word | in-order packets | util:661 |
| +92 | word | last timestamp (`out->word92 = in->word92 = flow->word28`) | util:661, util:633 |
| +96 | word | duplicates | util:661-662 |
| +100 | word | packets (second counter) | util:662 |
| +104 | word | `out->word104 += len − 12` ("payload bytes") | util:636 |
| +108 / +112 | word, word | minimum / maximum jitter | util:662 |
| +116 | word | jitter | util:662-663 |
| +124 / +128 | word, word | minimum / maximum inter-arrival time | util:663 |
| +132 | word | expected packets | util:663 |
| +136 | word | non-RTP packets (`in->word136++` when not RTP version 2) | util:613, util:663-664 |
| +140 | word | cycles | util:664 |
| +144 | word | out-of-order packets; "late-packet counter" | util:664, util:680 |
| +148 | bytes n/s | `out->time148` (time of the last send, filled by `get_time`) | util:636 |
| +156 / +160 | word, word | restart and loss counters | util:664-665 |
| +168 | half | latest sequence number | util:665 |
| +170 | half | base sequence number | util:665 |
| +172 | half | state (1 = restart requested; 3 → 4 on the first packet) | util:665, util:669-672 |
| +174 | bytes 12 | copy of the last RTP header | util:665-666, util:680-681 |
| +196 | byte | `byte196` (set to 1 on the egress socket; copied to the DDR record) | util:615, util:617, util:645 |

Note: the older outline has `sock.stats[+136]++` on the valid-RTP path (util:587); the whole-body reading (util:598-600, util:613) supersedes it and is used above. The `statistics()` field list is marked [O] in the source (util:656).

`RTP_clear_stats(stats, mode)` (offsets relative to its `stats` argument; relation to the block above is not stated):

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +44, +60 | word | the two "minimum" trackers, set to −1 | util:839 |
| +108 | half | `stats.half108` = `mode` | util:840 |

## 12. IPsec SA record — class view (112-byte record)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +0 … | bytes `byte105` | outer header template (`sa[0…]`, length `sa.byte105`) | class:690-691 |
| +0 | half | (template, IPv6 outer) traffic class / flow-label bits | class:709-710 |
| +1 | byte | (template, IPv4 outer) TOS, copied from the inner header | class:705-706 |
| +2 | half | (template) IPv4 total length `mtd->length + sa->byte105`; IPv6: `sa.half2 = ip.half2` | class:707, class:710 |
| +4 | half | (template, IPv6 outer) payload length `= mtd->length` | class:711 |
| +6 | half / byte | (template) IPv4: `sa.half6` = DF bit copied unless flag 4; IPv6: `sa[6]` = next header 4 / 41 | class:705, class:709-710 |
| +9 | byte | (template, IPv4 outer) protocol 4 / 41 | class:705-706 |
| +10 | half | (template, IPv4 outer) header checksum | class:707 |
| +96 | half | SA handle (`mtd.half52 = sa.half96`) | class:654-655 |
| +100 | half | the SA's MTU (`mtd.length > sa.half100`) | class:605 |
| +104 | byte | outer family (0 = IPv4); `sa + 104` is the argument of `outbound_build_headers` | class:691, class:719 |
| +105 | byte | template length | class:683, class:691 |
| +106 | byte | 1 = tunnel mode | class:605, class:692 |
| +107 | byte | flags: `0x10` usable, `0x04` clear DF | class:654, class:692 |

Record size: `efet_memcpy(dst, ddr, 112)` "one 112-byte SA record" (class:584-585).

## 13. IPsec SA — UTIL DMEM copy (`g_dmem_in_sa` / `g_dmem_out_sa`)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +4 | word | DDR address of the SA | util:155 |
| +16 | half | handle (0 = cache entry invalid) | util:156, util:369-371 |
| +18 | half | SA limit: "a packet longer than the SA limit (`sa.half18`) skips the send" | util:359 |
| +24 | byte | inner family in transport mode / outer family in tunnel mode (0 = IPv4) (tentative) | util:241-242 |
| +25 | byte | **CONFLICT**: "context index" (`eng[72] = (p->byte25 & 7) << 8`) versus "length of the header the engine leaves in front of the clear text" (tentative; used as `strip = (p->byte25 + a) & 0xff`, `outlen − p->byte25`) | util:156, util:187 vs util:242-243, util:264, util:279 |
| +26 | byte | 1 for tunnel mode (tentative) | util:243, util:260 |
| +27 | byte | flags: `0x10` usable (cleared on expiry); `0x20` lets result code 7 be accepted outbound | util:156, util:175, util:320, util:377, util:392 |
| +28 | byte | state: 1 = valid, 3 = expired, 4 = soft-expired | util:156, util:379, util:392, util:394-395 |
| +32 / +36 | u64 | counters; "packets through this SA" (`p->u64_32++`); "64-bit sequence/use counter" | util:156, util:293, util:358 |
| +40 | word | **CONFLICT**: "engine context word" (`eng[80] = bswap(p->word40)`) versus pointer to the SA's owner record (`own = sa.word40; own->half120 &= ~1`) | util:156-157, util:188 vs util:375, util:385, util:390 |
| +56 / +60 | u64 | soft limit (compared against the 64-bit count kept in the owner record) | util:378, util:386 |
| +72 / +76 | u64 | packet-count soft limit (`sa.u64_72 <= sa.u64_32` → state 4) | util:378, util:387 |
| +80 / +84 | u64 | hard limit (non-zero; reached by the counter `+32/+36` → expire) | util:373-374, util:382 |
| +88 … +111 | bytes 24 | statistics | util:157 |
| +88 | word | packets (`p->word88++` when statistics bit `0x20` is on) | util:279, util:353 |
| +96 / +100 | u64 | byte counter (`p->u64_96 += …`) | util:279, util:353-354 |
| +112 | n/s | use count (reused while `<= 0x7f`; non-zero = used since last tick) | util:157, util:163, util:368 |

Note: the outline at util:378 says the soft limit `+56/+60` is "passed" (by the SA counter); the statement-level listing (util:386, util:394-396) compares it with the owner-record count and is used above.

DDR SA record, as written back from the DMEM copy (`d = sa->ddr + 80`):

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| ddr+80+27 | byte | flags, copied back when state is 3 or 4 | util:168, util:370 |
| ddr+80+28 | byte | state, copied back when state is 3 or 4 | util:168, util:370 |
| ddr+80+32 / +36 | word, word | the two counter words | util:166, util:369-370 |
| ddr+88 | word | link of the `sa_cache_by_h` hash chains (16 chains) | util:400-401 |
| ddr+168 | bytes 24 | statistics block (flushed when statistics bit `0x20` is on) | util:167, util:362, util:401 |

Statistics block (24 bytes; "three current / latched groups" in the source, two listed):

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +0 | word | packets, current | util:403 |
| +4 | word | packets, latched | util:403 |
| +8, +12 | u64 | bytes, current | util:403 |
| +16, +20 | u64 | bytes, latched | util:403 |

SA owner record (pointed to by SA `+40`):

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +112 | word | high word of the 64-bit count compared with the soft limit (as coded) | util:386, util:395-396 |
| +120 | half | bit 0 cleared when the SA expires | util:375, util:390 |
| +124 | word | low word of the same count (as coded) | util:386, util:395-396 |

## 14. Crypto engine bookkeeping (UTIL)

### 14a. `g_ipsec_hw_ctx`

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +0 | word | engine register base | util:154 |
| +16 | word | inbound free requests | util:154, util:189 |
| +20 | word | inbound: first 48-byte descriptor slot in DDR | util:154 |
| +24 | word | inbound: last slot | util:154-155 |
| +28 | word | inbound: next slot | util:155, util:189 |
| +32 | word | outbound free count | util:202 |
| +36 | word | outbound: first slot | util:202 |
| +40 | word | outbound: last slot | util:202 |
| +44 | word | outbound: next slot | util:203 |

### 14b. `dmem_ddt` — 48-byte descriptor table

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +0 | bytes 24 | source list: little-endian `{address, length}` pairs closed by a zero pair | util:178, util:193-194 |
| +24 | bytes 24 | destination list (same memory inbound; 128 bytes longer outbound) | util:178, util:204, util:223 |
| +0 / +4 | word, word | first pair: `bswap(start)`, `bswap(len)` (or `bswap(first)` when the data crosses a 64 KiB boundary, second pair at +8) | util:181-185 |
| +28 | word | outbound destination length `bswap(len + 128)` or `bswap(len + k)` | util:223, util:226 |
| +32 / +36 | word, word | outbound second destination pair `bswap(end + k)`, `bswap(128 − k)` when the 128 extra bytes cross the boundary; else 0 | util:223, util:227 |

Note: the older outline placed the destination table at `dmem_ddt + 8` (util:137); the statement-level reading says `+24` and explicitly corrects it (util:152-153); the older statement is dropped.

### 14c. Engine registers (offsets from `g_ipsec_hw_ctx[0]`)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +32 | word | outbound: source list address (`bswap(slot)`) | util:230, util:237 |
| +36 | word | outbound: destination list address (`bswap(slot + 24)`) | util:230, util:237 |
| +40 | word | outbound: control (0) | util:230, util:237 |
| +48 | word | outbound: SA context word (`bswap(p->word40)`), written last | util:230, util:237-238 |
| +56 | word | outbound: pop a result (`eng[56] = 0x01000000`) | util:312, util:335-336 |
| +60 | word | outbound: result word | util:312, util:335-336 |
| +64 | word | inbound: source list address | util:187, util:235 |
| +68 | word | inbound: destination list address | util:187, util:236 |
| +72 | word | inbound: control `(sa.byte25 & 7) << 8` | util:187, util:236 |
| +80 | word | inbound: SA context word, written last | util:188, util:236-238 |
| +88 | word | inbound: pop a result (`eng[88] = 0x01000000`) | util:248, util:335 |
| +92 | word | inbound: result word — little-endian; code in bits 24-27 (0 and 2 accepted), output length in bits 0-15 | util:249, util:300-301 |

### 14d. `gCH_table` (per channel `{ head, tail }`)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +0 | word | channel 0 head (IPsec inbound) | util:160-161, util:68 |
| +8 / +12 | word, word | channel 1 head / tail (IPsec outbound) | util:201, util:323 |
| +24 / +28 | word, word | inbound pending list head / tail (`gCH_table[3]`) | util:145-146, util:190 |
| +32 / +36 | word, word | outbound pending list head / tail | util:203, util:232 |
| n/s | n/s | channel 2 (RTP), channel 6 (IPv4 fragments) heads; `gCH_table[i].pending` tested for i < 7 | util:108, util:441, util:31 |

## 15. Tunnel record (`gTNLCtx`: two 156-byte records)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +8 | word | route (`tnl[+8] == 0xffff` = no route; `mtd[+44] = tnl + 8`) | class:749, class:751 |
| +12 … +17 | bytes 6 | destination MAC | class:755 |
| +18 | half | tunnel MTU | class:757 |
| +24 | bytes `byte80` | stored outer header template | class:740, class:742 |
| +80 | byte | outer header length | class:645, class:739, class:742 |
| +81 | byte | selector in `M_tnl_update_header`: 0 → IPv6 outer payload length; 1 → IPv4 outer; 2 → IPv6 outer with inner IPv4 ECN merge | class:611-615 |
| +82 | byte | **CONFLICT**: "family 0 (`byte82 == 0`)" is what `M_tnl4_match_ingress` requires (matching `saddr`/`daddr` of an IPv4 header) versus "`tnl.byte82 == 1`, IPv4 outer header" in `M_TNL_OUT_process_packet` (the `byte82 == 0` half uses `0x86DD` and `IPv6_fragment_packet`); also copied to `mtd.byte48` | class:391-392 vs class:747-748, class:763, class:752 |
| +84 | byte | queue | class:646, class:743 |
| +85 | byte | flags: bit 0 = enabled, bit 1 = secured(-capable) | class:392, class:746, class:748 |
| +86 | byte | TTL for the IPv4 outer header (else copied from the inner hop limit) | class:613 |
| +88 | byte | inner protocol index into `gFppGlobals.handler[]`; `0xff` → `M_bridge_enqueue` | class:646-647, class:743 |
| +92 | word | compared with the packet's `daddr` on ingress | class:392-393 |
| +108 | word | compared with the packet's `saddr` on ingress; 0 = tunnel has no fixed remote | class:392, class:612-613 |
| +128 | half | the tunnel's "limit" word | class:764 |
| +132 | half | number of SA handles | class:749 |
| +136 … | halves | list of SA handles (corrected: `hSAEntry_out[]` starts at `+138`, see the 2026-11-10 night section at the end) | class:749 |

## 16. NAT-PT translation record (`sock->owner`)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +4 | half | id of the IPv6-side socket | class:510, class:549 |
| +6 | half | id of the IPv4-side socket | class:510, class:520 |
| +8 | half | flags: bit 0 = 6→4 enabled, bit 1 = 4→6 enabled, bit 8 = TCP connection closing | class:510-511 |
| +12 | u64 | counter: 6→4 received | class:512, class:519 |
| +20 | u64 | counter: 4→6 sent | class:512, class:573 |
| +36 | u64 | counter: 6→4 refused | class:512, class:545 |
| +44 | u64 | counter: 4→6 received | class:512, class:548 |
| +52 | u64 | counter: 6→4 sent | class:512-513, class:544 |
| +60 | u64 | counter: 6→4 dropped | class:513, class:525 |
| +68 | u64 | counter: 4→6 refused | class:513, class:574 |

## 17. RTP flow record (80-byte DDR entry / 400-byte flow record)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| n/s | n/s | flag `& 4`: the entry points (`+4`) to a 400-byte flow record read in its place | util:581-582 |
| +4 | word | pointer to the flow record in DDR (`efet_memcpy(flow->word4, flow, 80)` saves the flow) | util:581-582, util:644 |
| +8 | word | `next` | util:582 |
| +12 | half | 16-bit id (matched) | util:582 |
| +14 | half | egress socket id | util:589, util:616 |
| +16 | byte | flow active (`if (!flow->byte16) goto drop`) | util:626 |
| +17 | byte | 1 = first packet of the flow | util:785, util:807-808 |
| +18 | byte | "first packet after a switch-over" flag | util:617-619 |
| +19 | byte | SSRC rewrite enable | util:591, util:628 |
| +20 | byte | sequence-number rewrite enable | util:591-592, util:629 |
| +21 | byte | timestamp rewrite enable | util:592, util:631 |
| +20 | word | `flow->word20 & 0xffff0000` = "seq or timestamp rewriting is on" | util:620 |
| +24 | word | SSRC to write | util:591, util:628 |
| +28 | word | timestamp to write (`flow->word28 += ts_add`) | util:631-632 |
| +32 | word | timestamp increment taken on switch-over (`ts_add = flow->word32`; 0 → drop) | util:621-622 |
| +36 | half | sequence-number counter | util:592, util:629-630 |
| +38 | half | first sequence number (`base`) | util:657, util:802, util:808 |
| +40 | bytes 8 | time of the last packet | util:657-658, util:675-676 |
| +48 | word | last timestamp | util:651-652, util:658 |
| +52 | word | last SSRC | util:651, util:658 |
| +60 | word | sequence cycles (`flow.word60 += 0x10000`) | util:658, util:804 |
| +64 | half | last sequence number | util:651, util:658-659 |
| +68 | byte | `if (flow->byte68) { get_time(&now); ts_add = 0; }` (meaning not stated) | util:623 |
| +70 | byte | probation counter (nothing in this image sets it non-zero) | util:795, util:813, util:818-819 |
| +71 | byte | `!flow->byte71` = "statistics off"; cleared after the special packets when `byte72` is 3 or 1 | util:607, util:642 |
| +72 | byte | mode byte: values 3 and 1 tested | util:608, util:642 |
| +80 … +399 | bytes 320 | tail of the 400-byte record, read to `util_buffers + 544`; the two special packets are at `util_buffers + 544` and `+ 704` | util:638-641 |

Note: the older outline calls `flow.byte71` "the flow must be enabled" (util:584-585); the whole-body reading (util:598-600, util:607) supersedes it and is used above.

## 18. Voice buffers (`voicebuf`: 8 records of 408 bytes)

### 18a. Control block `cb` (first 24 bytes of a record)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +0 | word | segment table | util:704 |
| +8 | word | payload bytes per packet (`cb.framelen`) | util:705 |
| +14 | half | payload type | util:705 |
| +16 | word | first stream (`s = voicebuf[i].word16`) | util:714 |
| +20 | word | number of segments | util:705 |

### 18b. Stream record `st` (32 bytes)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +0 | word | position inside the current segment | util:706 |
| +4 | word | segment index | util:706 |
| +8 | word | next stream | util:706-707 |
| +16 | half | sequence number | util:707 |
| +18 | half | socket id | util:707 |
| +20 | word | timestamp | util:707 |
| +24 | word | SSRC | util:707 |
| +28 | word | its own address | util:707-708 |

### 18c. Segment table

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +24 + 8·n | bytes 8 | entry `{address, length}`; "the first one 24 bytes into the table" (`segp = cb.segtab + 8 * (st.seg + 3)`) | util:708-709, util:726 |

## 19. Multicast entries (class)

### 19a. IPv4 multicast entry (80 bytes, `mc4_table_memory[grp & 0xf]`)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| n/s | n/s | `flags & 4` = not valid | class:153 |
| +8 | word | `next` | class:155 |
| +12 | word | source address (compared under the prefix) | class:154 |
| +16 | word | group | class:154 |
| +20 | byte | source prefix length | class:154 |
| +21 | byte | number of listeners | class:160 |
| +22 | byte | added to the queue (`DSCP_to_Qmod[dscp] + e.byte22`) | class:157-158 |
| +23 | byte | entry flags: bit 1 = also deliver to the host, bit 0 = a second per-listener mode | class:158-159, class:190 |
| +20 … | 12-byte entries | listener array "at `e + 20`", interface pointer at `+8` of each | class:176-177 |
| +39 | byte | selects the IPv6 twin (`e.byte39 == 0` = IPv4 multicast MAC) | class:165, class:187 |

Note: the first outline gives the listener array "16-byte steps" (class:172); the re-read marked [S] says 12-byte entries (class:176) and is used above. The source states both `byte20…byte23` and "listener array at `e + 20`" without relating them.

### 19b. IPv6 multicast entry (104 bytes, `mc6_table_memory[…]`) (outline)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +8 | word | `next` | class:202-203 |
| +12 … | n/s | source address (compared under the prefix length) | class:201 |
| +28 … +42 | words | destination address ("the four destination words against `e[+28…+42]`") | class:200 |
| +44 | byte | source prefix length | class:201 |

### 19c. Per-copy record (16 bytes, below the frame start, 8-aligned)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| 0 | byte | distance from the record's 8-aligned address to the frame start | class:180-181 |
| 1 | byte | low byte of the record address (`& 0xf8`) | class:181 |
| 2 | half | frame length | class:181 |
| 4 | byte | output port (low 4 bits), `0x10` = source MAC given, `0x20` = VLAN tag word given, `0x80` = tag goes into a frame that already carries one | class:182-183 |
| 5 | byte | queue | class:183 |
| 6 … 11 | bytes 6 | source MAC of the listener's interface | class:183-184 |
| 12 | word | VLAN tag word `0x8100_0000 OR ((mtd.flags << 4) & 0xe000) OR vlan id`, or 0 | class:184-185 |

Note: the first outline describes flag `0x80` as "last-of-kind" (class:170); the [S] re-read (class:183) is used above.

## 20. IPv4 reassembly context (48 bytes, `frag4Part` partition, UTIL)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +0 | word | `next` | util:430 |
| +4 | n/s | `id` | util:430 |
| +8 | word | `saddr` | util:430 |
| +12 | word | `daddr` | util:430 |
| +16 | n/s | `count` (fragments queued) | util:430-431 |
| +20 | word | life time: `gUtilGlobals.half20` at creation, counted down by 1000 per timer run (signed compare) | util:431, util:556, util:564-565 |
| +24 | word | `frags` (list of fragment blocks) | util:431-432 |
| +28 | n/s | `bytes` (payload bytes collected) | util:432 |
| +32 | byte | `flags`: 1 = last fragment seen, 2 = first fragment seen, 4 = given up | util:432-433 |
| +33 | byte | `proto` | util:433 |
| +34 | half | `total` (highest payload end seen; datagram payload length once the last fragment is in) | util:433-434 |
| +36 | n/s | `hash` | util:434 |
| +40 | n/s | `stamp` (allocation sequence number) | util:434-435 |
| +44 | word | `self` | util:435 |

## 21. Interface and route records (class)

### 21a. Interface (`itf`)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| n/s | n/s | `flags`: `& 8` tunnel, `& 4` PPPoE, `& 2` VLAN ("PPPoE bit 2, VLAN bit 1, tunnel bit 3") | class:265, class:275-276, class:110 |
| n/s | n/s | `next` (next interface in the chain) | class:275-277 |
| +4 | byte | `byte4` of the socket route's interface = "the interface flag byte for the fragmenters" | class:542, class:580-581 |
| +5 | byte | `itf.byte5`, compared with / copied to `mtd.byte44` | class:139, class:142 |
| +8 … +13 | bytes 6 | MAC address (`eth->src = itf[+8..+13]`) | class:280, class:486, class:756 |
| +14 | byte | output port (`mtd->output_port = itf->byte14`) | class:279, class:485, class:756 |
| +22 | half | PPPoE session id (`itf.half22`) | class:147 |
| +68 | n/s | `itf.stats[+68]++` on PPPoE encapsulation (statistics bit 3) | class:148-149 |

### 21b. Route (`sock->route`, connection `+48`, tunnel `+8`)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +0 | word | interface pointer (`itf = route->itf`; `ct->route_itf (+48)`); `0xffff` = no route | class:480, class:263, class:315-316 |
| +4 … +9 | bytes 6 | destination MAC (`eth->dst = route[4..9]`; connection `ct[+52..+57]`; tunnel `tnl[+12…+17]`) | class:486, class:280, class:755 |

## 22. Other class-PE lookup entries and parser block

### 22a. PPPoE cache entry (`pppoe_cache[h]`)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +8 | word | chain link (container at `−8`) | class:137 |
| +12 | word | relay peer (non-zero = PPPoE relay) | class:139 |
| +16 … +20 | halves 3 | source MAC | class:138 |
| +22 | half | session id (peer's: `peer.half22`) | class:138, class:140 |
| +24 | bytes `half48` | stored L2 header (`peer + 24`) | class:141 |
| +48 | half | length of the stored L2 header | class:141 |
| +50 | byte | output port (`entry.byte50`) | class:140 |
| +64 | n/s | `entry.stats[+64]++` (statistics bit 3) | class:144 |

### 22b. L2 bridge entry (52 bytes, `bridge_cache[hash]`)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +8 | word | `next` | class:336 |
| +12 | bytes n/s | MAC pair compared with `TESTEQ_MACADDR2(key.mac, entry + 12)` | class:335 |
| +24, +26, +28 | half ×3 | compared with `key[+4, +6, +8]` | class:336 |

### 22c. L3 bridge entry (112 bytes, `bridge_l3_cache[hash]`, 1024 heads)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +8 | word | `next` | class:402 |
| +12 … +40 | word ×8 | two 16-byte addresses (compared with `key[0…28]`) | class:399-400 |
| +44 | word | port pair (`key[32]`) | class:401 |
| +48 | byte | protocol (`key[36]`) | class:401-402 |

### 22d. NAT-T socket entry (`gNatt_Sock_v4_cache[16]`)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +0 | word | chain link | class:587 |
| +4 | word | `saddr` | class:588 |
| +8 | word | `daddr` | class:588 |
| +12 | half | `sport` | class:588 |
| +14 | half | `dport` | class:588 |

### 22e. LRO session (`lro_table`: two 92-byte sessions)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +0 / +4 | word | `iph`, `tcph`: DDR addresses of the first packet's IPv4 and TCP headers (rewritten at flush) | LRO section |
| +8 / +12 | word | `src_addr`, `dst_addr` (flow key) | LRO section |
| +16 / +20 | word | `tcp_next_seq` (expected sequence number), `tcp_ack` (latest ack, written back at flush) | LRO section |
| +24 | half | `total_len`: running length of the aggregate | LRO section |
| +26 / +30 | half | `src_port`, `dst_port` (flow key) | LRO section |
| +28 | half | `total_ip_len`: IP total length written back at flush | LRO section |
| +32 / +34 | half | `window`, `tcp_flags` (FIN/PSH of the closing segment are ORed in) | LRO section |
| +36 | half | `mss`: largest payload seen; sent to the host in `hif_lro_hdr.mss` | LRO section |
| +38 | half | `tcp_data_offset`: frame start to TCP payload; `hif_lro_hdr.data_offset` | LRO section |
| +40 | half | `count`: packets in the open aggregate, 0 = none open | LRO section |
| +44 | word | `last_cycles`: timestamp of the last packet (30 000 cycles → flush, 12 500 000 → slot released) | LRO section |
| +48 | word | `lcount`: packets of this flow since the slot was taken (28 bits); aggregate limit = `lcount >> 7` | LRO section |
| +52 | word[4] | `ddr_data[]`: DDR address of each of up to four pieces | LRO section |
| +68 | half[4] | `ddr_len[]`: length of each piece, at most `0x3fe0` | LRO section |
| +76 / +80 / +82 | word, half, half | `ddr_start`, `ddr_offset`, `ddr_left`: current 2048-byte buffer, fill position and room | LRO section |
| +84 | half | `flags`: copy of `mtd.flags` (`0x400` set by the LRO entry, `0x200` = checksummed) | LRO section |
| +86 | byte | `in_use`: 0 = slot free | LRO section |
| +87 | byte | `sg_num`: index of the piece being filled (0-3) | LRO section |
| +88 | byte | `input_port` | LRO section |

### 22f. Hardware parser block (`mtd.hwparse`)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +6 | byte | L3 offset (`hwparse.byte6 = L3 offset`) | class:390 |
| +12 | word | bit 1 VLAN-tagged, bit 2 PPPoE, bit 4 multicast, bit 5 IPv4, bit 6 IPv6, bits 11-12 "flow hash valid", bit 30 bridge | class:65-66 |
| +20 | word | `& 0xfffff` = flow hash | class:66, class:237 |

**What the class image takes from the parser, in one table (2026-11-11).** Member names and
offsets from the image's DWARF (`_hwparse_t`, 32 bytes, at `(receive header & ~0xff) + 16` in
the packet slot); "read in" from a scan of the listing for accesses through `mtd.hwparse`
(`../hwparse_uses.py`, a heuristic: the hits in `M_NATPT_process_packet` are another pointer
reusing the register and are left out).

| member | offset | read in | used for |
|---|---|---|---|
| `parseFlags` | +12 | `__M_RX_process_packet`, `_M_Rx_put_channel`, `_M_Rx_no_ff`, `M_VLAN_`, `M_PPPOE_`, `M_BRIDGE_`, `M_MC4_`, `M_MC6_process_packet`, `M_IPV6_process_packet`, `CT4_lookup` | choice of path, see the bits below |
| `vlanid` | +8 | `__M_RX_process_packet` | the tag's control word; its top three bits become `mtd.queue` for a tagged frame |
| `hash` (20 bits of the word at +20) | +20 | `CT4_lookup`, `M_IPV6_process_packet` | index into the connection table |
| `pLayer3Hdr` | +6 | `M_IPS_OUT_process_packet`, `outbound_build_headers` | offset of the IP header (outbound IPsec only) |
| `sid`, `connid`, `toevec`, `pLayer2Hdr`, `pLayer4Hdr`, `ifParseFlags`, `srcport`, `dstport`, `proto`, `port`, the `*_res_valid` / `*_lookup` fields | +0 … +28 | nowhere | - |

Bits of `parseFlags` the image tests, with the meaning the code gives them (the same bits are
the inputs of `class_min_model.c`):

| bit | mask | meaning as used |
|---|---|---|
| 31 | `0x80000000` | set: do not mark the frame "checksum verified"; also: do not use the hardware flow hash (see bits 12, 11) |
| 30 | `0x40000000` | send the frame to the bridge handler first, and do not mark it "checksum verified" |
| 24 | `0x01000000` | together with bit 5 or 6: an IP packet for this host (unicast) |
| 12, 11 | `0x00001800` | either bit set, and bit 31 clear: the flow hash at +20 is valid and the connection lookup uses it (`CT4_lookup`, `module_ipv4.c:189`; `M_IPV6_process_packet`, `module_ipv6.c:124`: `(parseFlags & 0x1800) && (int)parseFlags >= 0`). Without it IPv4 makes no lookup at all, IPv6 computes the hash itself. Corrected 2026-11-11: this row used to name bit 11 only |
| 6 | `0x40` | IPv6 |
| 5 | `0x20` | IPv4 |
| 4 | `0x10` | multicast destination (with bit 5 or 6: the multicast handlers) |
| 2 | `0x04` | PPPoE session |
| 1 | `0x02` | VLAN tag present |

**Checked mechanically (2026-11-11).** `../class_parse_sensitivity.py` runs two copies of the
original image from the same state on the same frame, one of them with a single bit of the
parser word flipped, 300 frames for each of the 32 bits, and compares the number of executed
instructions, the register writes, the copy-engine transfers and the packet slots. The image
behaves differently for exactly the ten bits of the table, and for none of the other 22 does
even the instruction count change on a single frame:

| bit | mask | frames (of 300) on which the image behaves differently | instructions | register writes | copy engine | packet slots | in the table as |
| 31 | `0x80000000` | 265 | 265 | 0 | 3 | 252 | no "checksum verified"; no hardware hash |
| 30 | `0x40000000` | 300 | 300 | 14 | 13 | 275 | bridge handler first |
| 24 | `0x01000000` | 191 | 191 | 0 | 5 | 84 | IP packet for this host |
| 12 | `0x00001000` | 5 | 5 | 0 | 3 | 0 | hardware hash valid (with 11) |
| 11 | `0x00000800` | 5 | 5 | 0 | 4 | 0 | hardware hash valid (with 12) |
| 6 | `0x00000040` | 178 | 178 | 26 | 14 | 131 | IPv6 |
| 5 | `0x00000020` | 125 | 125 | 0 | 7 | 82 | IPv4 |
| 4 | `0x00000010` | 193 | 193 | 43 | 17 | 60 | multicast destination |
| 2 | `0x00000004` | 80 | 80 | 0 | 13 | 59 | PPPoE session |
| 1 | `0x00000002` | 300 | 300 | 12 | 17 | 104 | VLAN tag present |

(The columns after the first count the frames on which that particular thing differs.) This is
the receive path with nothing configured; a path that needs configuration to be reached (NAT-PT,
tunnels, a bridge or connection hit) could test further bits and is not covered by it.

The same check on the receive status word of the slot header (+8), `class_parse_sensitivity.py
300 status`: of its 32 bits the image acts on two, bit 28 (`0x10000000`) and bit 16
(`0x00010000`) - either one makes it drop the frame (on about 265 of 300 frames the instruction
count and the register writes differ; the rest are frames dropped for another reason anyway).
For the other 30 bits nothing differs on any frame. That is the mask `0x10010000` of
`class_behaviour.md`, confirmed bit by bit.

And on the 48 bits of the header the host puts in front of a unit to transmit - `client_id`,
`qNo` and the four bytes of `client_ctrl` as they lie in memory - with
`../class_hostctl_sensitivity.py` (150 units per bit, clients 0-2, every unit with a valid TSO
description behind the header). The 21 bits that make a difference:

| header byte | bit | name in the driver | units (of 150) handled differently | instructions | register writes | copy engine | packet slots |
|---|---|---|---|---|---|---|---|
| 0 (client_id) | 7 | - | 150 | 150 | 150 | 0 | 150 |
| 0 (client_id) | 6 | - | 150 | 150 | 150 | 0 | 150 |
| 0 (client_id) | 5 | - | 150 | 150 | 150 | 0 | 150 |
| 0 (client_id) | 4 | - | 150 | 150 | 150 | 0 | 150 |
| 0 (client_id) | 3 | - | 150 | 150 | 150 | 0 | 150 |
| 0 (client_id) | 2 | - | 150 | 150 | 51 | 0 | 150 |
| 0 (client_id) | 1 | - | 150 | 100 | 0 | 0 | 150 |
| 0 (client_id) | 0 | - | 150 | 91 | 0 | 0 | 150 |
| 1 (qNo) | 7 | - | 75 | 0 | 0 | 0 | 75 |
| 1 (qNo) | 6 | - | 75 | 0 | 0 | 0 | 75 |
| 1 (qNo) | 5 | - | 75 | 0 | 0 | 0 | 75 |
| 1 (qNo) | 4 | - | 85 | 0 | 0 | 0 | 85 |
| 1 (qNo) | 3 | - | 81 | 0 | 0 | 0 | 81 |
| 1 (qNo) | 2 | - | 84 | 0 | 0 | 0 | 84 |
| 1 (qNo) | 1 | - | 78 | 0 | 0 | 0 | 78 |
| 1 (qNo) | 0 | - | 74 | 0 | 0 | 0 | 74 |
| 2 (client_ctrl, 1st) | 7 | `HIF_CTRL_TX_IPSEC_OUT` | 150 | 150 | 150 | 0 | 150 |
| 2 (client_ctrl, 1st) | 5 | `HIF_CTRL_TX_TSO_END` | 109 | 109 | 0 | 0 | 109 |
| 2 (client_ctrl, 1st) | 4 | `HIF_CTRL_TX_TSO6` | 150 | 150 | 0 | 0 | 150 |
| 2 (client_ctrl, 1st) | 3 | `HIF_CTRL_TX_TSO` | 97 | 97 | 0 | 0 | 97 |
| 2 (client_ctrl, 1st) | 2 | `HIF_CTRL_TX_CHECKSUM` | 150 | 150 | 0 | 0 | 150 |

The other 27 bits change nothing on any unit: bits 6, 1 and 0 of the first control byte
(`HIF_CTRL_TX_OWN_MAC` among them, which matters only on the Wi-Fi client's path) and all of the
second, third and fourth control bytes. Read from the table:

- `client_id` is used as a number: any bit that takes it out of 0-2 changes everything;
- `qNo` changes the unit only where QoS is switched on for the port (about half of the units
  here), and never the path: all eight bits are copied into the queue byte of the transmit
  header as they are. The class image does not check the queue number against the number of
  queues the TMU has - AS CODED;
- the TSO bits change the patching of the frame but no register write; `TSO_END` matters only
  together with a TSO bit;
- the IPsec bit changes everything: the unit is dropped (`class_replacement.md`).

So a replacement of the class firmware for this board needs from the hardware parser only one
word and, for tagged frames, the tag. Which of these bits the classifier really sets for the
traffic of this board is board question 13 (the per-port counters of the CLASS CSR block).

### 22g. `icctab`

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +8, +40, +72, +104 | n/s | bitmaps | class:899 |

## 23. TMU structures

### 23a. `g_qm_context` (672 bytes, at 0x228)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| 0 | byte | PE id | tmu:30 |
| 1 | byte | number of shapers | tmu:30 |
| 2 | byte | number of schedulers | tmu:30 |
| 3 | byte | a per-TMU flag | tmu:31 |
| +4 + 16·i | bytes 16 | shaper record `i` (0-9) | tmu:31 |
| +164 + 48·j | bytes 48 | scheduler record `j` (0-7) | tmu:32-33 |
| +548 … +611 | word ×16 | queue-number → scheduler-bit table (`ctx.qbit[q]`, word at `ctx + 548 + 4*q`) | tmu:35, tmu:111, tmu:115-116 |
| +612 … | bytes | per-queue bytes (`ctx.qbyte[q]` = byte at `ctx + 612 + q`); TMU 3: `+612…+615 = 8`, `+626 = 4` | tmu:35, tmu:107, tmu:73 |
| n/s | half per queue | weight table indexed by `get_lowest_bit(mask)` | tmu:85-86 |

Shaper record:

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +0 | word | register base `0xc102_0000 + i·0x1_0000` | tmu:32 |
| +4 | word | queues governed by the shaper (word at `ctx + 8 + 16*i`; removed from the eligible set with `bic` while the shaper status bit is clear — corrected after compilation) | tmu:32, tmu:99, tmu:113 |

Scheduler record:

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +0 | word | register base `0xc11c_0000 + j·0x1_0000` | tmu:33 |
| +4 | word | group queue mask | tmu:33 |
| +12 | byte | algorithm | tmu:33-34 |
| +13 | byte | queue count | tmu:34 |
| +14 | byte | round-robin position | tmu:34 |
| +16 … +44 | word ×8 | eight queue masks | tmu:34 |

### 23b. `g_qm_cmd_info` (ten 12-byte shaper command records, at 0x1a8)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| n/s | n/s | `r.enable` | tmu:82 |
| +1 | byte | `(r.byte1 & 3) << 8` into `reg[4]` | tmu:82 |
| +3 | byte | OR-ed into `reg[4]` | tmu:82 |
| +4 | word | `reg[0] = (r.word4 << 16) OR 1` | tmu:82 |
| +8 | word | `r.word8 << 10` into `reg[4]` | tmu:82 |

### 23c. Shaper register block (per shaper base)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +0 | word | `(r.word4 << 16) OR 1` when enabled, 0 when disabled; init: 0 (GEM), 1 (TMU 3), shaper 0 = `0x00040001` | tmu:82, tmu:70, tmu:78-79 |
| +4 | word | `((r.byte1 & 3) << 8) OR r.byte3 OR (r.word8 << 10)`; init: 0 (GEM), `0x3fffffff` (TMU 3), shaper 0 = 1664 | tmu:82, tmu:70-71, tmu:78-79 |

### 23d. Scheduler register block (per scheduler base)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +0 | word | algorithm (written by config; 0 GEM init, 3 TMU 3 init); polled for the done bit, result `[reg+0] >> 24` | tmu:88, tmu:70, tmu:77, tmu:122 |
| +4 | word | weight register (TMU 3 init, with `+32…+60`) | tmu:77 |
| +8 | word | request (`[reg+8] = req`) | tmu:122 |
| +12, +16 | word, word | the two position words | tmu:69, tmu:87-88 |
| +32 … +60 | word ×8 | per-slot weights (`[reg + 4·(8+k)]`), 0 for an empty slot | tmu:85, tmu:77 |

### 23e. TMU `stats` (at 0x4d8)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| 0 | u64 | `stats.q64[0]`: accumulates `*(0xc1260008 + 4*q)` (meaning of that register open) | tmu:110, tmu:117-118 |
| 8·(q+1) | u64 | `stats.q64[q + 1]`: per-queue dequeue count (8-byte slots, low word at +4) | tmu:109 |
| +136 | word | `stats.word136++` | tmu:110 |

## 24. `pe_status`, mailboxes

### 24a. `pe_status`

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| 0 | word | state tag (`"INIT"`, `"RUN "`, `"STOP"`) | class:289, util:20, tmu:21, tmu:133-134 |
| 4 | word | heartbeat; error code (`handle_exception`: `pe_status[4] = code`; TMU `0xdeadNNnn`) | class:53, class:595, util:22, tmu:21, tmu:133 |
| 8 | word | class: RX count; UTIL: incremented per dequeued DDR buffer; TMU: scheduling passes | class:53, util:54, tmu:21 |
| 12 | word | class: TX count; UTIL: packets sent to the class PE; TMU: dequeues | class:53, class:213, util:83, tmu:21 |
| 16 | word | drop counter (class `free_packet`; UTIL drop paths) | class:638, util:61 |

### 24b. `msg_mbox` / `sync_mbox`

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| msg 0 | word | class: first of (dst, src, len); UTIL: command argument of `util_process_ipsec_stat_cmds(msg_mbox[0])`; TMU: command bits from the host | class:54, class:82, util:24, tmu:22 |
| msg 12 | word | bit 0 = request pending; result written back as `r << 16`; UTIL: `>> 16 == 0x0e09` selects the IPsec statistics command; TMU: "request pending", cleared to 0 | class:73-74, util:23-26, tmu:22, tmu:48 |
| sync 0 | word | stop request | class:74, tmu:23 |
| sync 4 | word | stopped acknowledge | class:74, tmu:23 |

## 25. Globals and small records

### 25a. `gFppGlobals` (class)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| 16-20 | words | "words 16-20 = module handler table" (handlers 0 IPv4, 1 IPv6, 2 PPPoE, 3 MC4, 4 MC6) | class:57, class:38 |
| +28 | n/s | IPv4 identification counter (`iph->id = gFppGlobals[28]++`) | class:778, class:850 |
| +84 | byte | fast-forward enable | class:57, class:77 |
| +85 | byte | non-zero = pre-fragment (IPsec, IPv4 without DF) | class:606 |

### 25b. `gUtilGlobals` (UTIL)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| 0 | word | reassembly contexts ever allocated | util:435 |
| 4 | word | reassembly contexts ever freed | util:436 |
| +20 | half | context life time at creation | util:431 |
| +22 | half | selects "drop" over "send to the host" on eviction | util:436-437 |

### 25c. `gIPv6Ctx`, `gMC4Ctx` (class)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| gIPv6Ctx +0 | n/s | fragment identification counter (0 is skipped) | class:837, class:863 |
| gIPv6Ctx +16 | n/s | count of unknown next headers | class:236 |
| gMC4Ctx 0 | byte | when set, the TTL decrement is skipped | class:157 |

### 25d. Software timer record (UTIL)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +4 | word | handler | util:101, util:835 |
| +8 | half | count | util:101, util:835 |
| +10 | half | period | util:101 |

### 25e. SFL partition (UTIL)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| 0 | byte | set to 0 | util:828 |
| +4 | word | free head | util:830 |
| +8 | word | storage | util:829 |
| +12 | word | `blksize >> 2` | util:829 |
| +16 | word | count | util:829 |
| +28 | half | count | util:829 |

### 25f. `util_buffers` scratch layout (UTIL)

| Offset | Width | Meaning | Where stated |
|---|---|---|---|
| +0 | bytes 16 | UTIL→class header is built here | util:79 |
| +16 | n/s | packet window (`mtd->data`), up to 96 bytes fetched | util:64, util:109-110 |
| +24 | n/s | base used by `util_send_to_host` (`util_buffers + 24 + (offset & 7)`) | util:86 |
| +28 / +36 | half | EtherType / PPP protocol of the frame at `util_buffers + 16` | util:286 |
| +40 | n/s | `m->data = util_buffers + 40 + (m->off & 7)` (IPsec outbound) | util:321 |
| +112 | n/s | `mtd->data` / header pointer for longer packets | util:64, util:281 |
| +128 | n/s | RTP flow entry copy; DDR-to-DDR copy scratch (128); voice payload | util:581, util:507, util:725 |
| +256 | bytes 48 | reassembly context working copy | util:429-430 |
| +288 | bytes 24 | voice control block `cb` | util:704 |
| +312 | bytes 32 | voice stream `st` | util:705-706 |
| +544, +704 | n/s | the two special packets (from the flow record tail) | util:638-641 |

## 26. Hardware registers

Addresses `0xc0xx_xxxx` are the CBUS as the host driver maps it (`0xc000_0000` + the CBUS offset, so the driver's register names apply: `0x24` BMU1, `0x25` BMU2, `0x31` TMU CSR, `0x32` CLASS CSR); `0xc1xx_xxxx` are PE-private blocks the driver has no names for; `0xc301_0000` is the PE-local memory (`PE_LMEM_BASE_ADDR`). Driver names were added to the rows on 2026-11-11.

The same address can appear with different uses in different images (for example `0xc1020000` and following); the documents do not comment on this, so the rows are listed per image.

| Address | Width | Described use | Where stated |
|---|---|---|---|
| `0x9a000080` | word | host notification: the SA owner pointer is written there | util:376, util:391 |
| `0x9a000084` | word | host notification "ready" (polled before and after the write) | util:376, util:391 |
| `0xc0240030` | word | `BMU1` + `BMU_ALLOC_CTRL` (the LMEM buffer pool). UTIL: allocate a buffer for the header sent to the class PE | util:82 |
| `0xc0250030` | word | `BMU2` + `BMU_ALLOC_CTRL` (the DDR buffer pool): take a fresh DDR buffer (read, retried while 0) | class:791, class:854, util:761 |
| `0xc0250034` | word | `BMU2` + `BMU_FREE_CTRL`: return a DDR buffer (`ddr & ~0x7ff`; class `mtd.rx_next`) | class:637, class:816, util:60 |
| `0xc0250044` | word | `BMU2_MCAST_ALLOC_CTRL`: register the buffer's use count for multicast copies (`ddr OR copies`) | class:213 |
| `0xc0310008` | bytes 8 | `TMU_PHY_INQ_PKTPTR` + `TMU_PHY_INQ_PKTINFO`: enqueue to the TMU block; the 8 bytes are `tmu_tx_hdr_t { pkt_ptr, phyno, queueno, len }` | class:345-346, class:810 |
| `0xc0320010` | word | `CLASS_INQ_PKTPTR`. UTIL: inject a buffer into the class PE's input | util:83 |
| `0xc0320234` / `0xc0320238` | word | `CLASS_ROUTE_HASH_ENTRY_SIZE` / `CLASS_ROUTE_TABLE_BASE`: route-table size and base | class:69 |
| `0xc1000004` | word | timer control/status (`= −1`, then `= 256`; ISR rewrites `(status & ~0x201) OR 1`) | util:93, util:95, util:836-837 |
| `0xc1000008` | word | timer: written 13 | util:93 |
| `0xc100000c` | word | timestamp / timer counter (`now = *(0xc100000c) + max_cycle_count + 1`) | class:69, util:96 |
| `0xc1000010` | word | timer: `= max_cycle_count` | util:94 |
| `0xc1000014` | word | timer: `= max_cycle_count − 1` | util:94 |
| `0xc1020000` | word | UTIL: status word, bit 0 = inbound IPsec result ready, bit 1 = outbound | util:246, util:310, util:334-335 |
| `0xc1020000 + i·0x10000` | block | TMU: shaper `i` register block (i = 0-9) | tmu:32 |
| `0xc1020008` | word | class: RX acknowledge (`= regMask[pbuf_i]`) | class:68, class:89 |
| `0xc102000c` | word | class: TX kick | class:68, class:213 |
| `0xc1020010` | word | class: release the RX buffer slot | class:636 |
| `0xc1020020` / `0xc1020024` | word | class: BMU counters | class:68 |
| `0xc1030008` | word | UTIL: dequeue a DDR buffer from the input queue | util:54 |
| `0xc103000c` | word | UTIL: input queue non-empty test (0 = empty) | util:53 |
| `0xc1040000` | word | class EFET: DDR address; the write starts the transfer | class:292 |
| `0xc1040004` | word | class EFET: `(dir << 16) OR (len & 0x3ff)` | class:291 |
| `0xc1040008` | word | class EFET: DMEM address | class:292 |
| `0xc104000c` | word | **CONFLICT**: UTIL "wait for EFET idle (`*(0xc104000c) & 1`)" / "EFET status `0xc104000c`" versus the UTIL `efet_memcpy`, which uses "the EFET block at `0xc1060000`" and polls `[+12] & 1` | util:59, util:342, util:518 vs util:567-569 |
| `0xc1060000` (+0, +4, +8, +12) | words | UTIL EFET block: `[+0]` DDR address, `[+4]` length (OR `0x10000` for DMEM → DDR), `[+8]` DMEM address, `[+12] & 1` done | util:567-569 |
| `0xc11c0000 + j·0x10000` | block | TMU: scheduler `j` register block (j = 0-7) | tmu:33 |
| `0xc1260000` | word | TMU: status (`& 7` busy/return; bits 3-18 queue ready; bits 19-28 one bit per shaper) | tmu:37, tmu:92-93, tmu:97 |
| `0xc1260008` (+ 4·q) | word | TMU: length in bytes of the packet just dequeued from queue `q` (settled 2026-11-11: added to `tmu_stats.total_bytes_transmitted`) | tmu:38, tmu:110, tmu:117-118, tmu:141 |
| `0xc1260048` (+ `g_qm_context.qresult_regoffset[q]`) | n/s | TMU: queue-result register, written `q OR 0x80` after the selection | tmu:38, tmu:107 |
| `0xc1260054` | word | TMU: phy/port select (`>> 29`, 3 bits) | tmu:37, tmu:94 |
| `0xc1260060` | word | TMU: post-dequeue write of `g_qm_context.q_len_masks[q]` (a queue-length mask by its DWARF name; what the hardware does with it is not established) | tmu:38, tmu:111 |
| `0xc3011000` | region | PE-local shared memory holding the socket caches | class:305 |

Other absolute addresses mentioned (not registers):

| Address | Width | Described use | Where stated |
|---|---|---|---|
| `0x3f80000` | region | UTIL code in DDR (`.ddr_text`, 23.8 KB); function addresses built as `… + 0x03f8_0000` | util:13, util:42 |
| `≤ 0x2000` / `0x1fff` | region | DMEM range (addresses above `0x1fff` are DDR for `efet_memcpy`) | class:83, class:14, class:300 |
| `0x10000 … 0x8600_0000` | region | DDR range accepted by `pe_request_handler` | class:83 |
| `0x080`, `0x4c8`, `0x5a8`, `0x1a8`, `0x228`, `0x168`, `0x5b0`, `0x4d8` | objects | TMU DMEM: `pe_status`, `msg_mbox`, `sync_mbox`, `g_qm_cmd_info`, `g_qm_context`, `phymask`, `tx_trans`, `stats` | tmu:21-28 |
| 1040 / 1048 | DMEM | class: fixed scratch for the host header when the packet is only in DDR | class:374-375 |

## Reconciliation of the CONFLICT rows (added 2026-11-10 after the mechanical compilation)

These notes are analysis, unlike the tables above; each was checked against the listing or follows from a statement-level passage.

1. **CLASS mtd `+51`** — index of the last SA (0 for one SA, counted with `while (i >= 0)`); "count" in the older outlines is loose wording for the same byte. Not a real conflict.
2. **UTIL→class header, half 6** — resolved from `class:M_RX_process_packet`: for a status with bit 15 set the class PE stores `(status >> 11) & 0xf` into `mtd.input_port`, so the nibble UTIL carries back is the packet's original input port (UTIL received it in bits 4-7 of the class→UTIL header). The result *type* (0, 2, 7) is the first byte of the header UTIL appends after the data, not part of this halfword; "channel in bits 11-14" in the older text is wrong.
3. **Host header, byte −6** — `client_id`. `send_to_host_port` stores its `in_port` argument; `M_EXPT_process_packet` stores the input port, or 3 when the packet belongs to host-side port 3 or 4 (corrected 2026-11-10: an earlier paragraph said "always 3"); `M_PKT_TX_process_packet` (host branch) and the multicast handlers store 3.
4. **Host header, bytes −4…−1** — the statement-level reading (32-bit control word, stored as two halves) is the current one; the 16-bit description is the older outline.
5. **Socket entry `+19`** — one field; "owner kind" (0 forwarded, 1 host, 2 MSP) is the statement-level name, "SocketType" the name used in older outlines.
6. **UTIL SA copy `+25`** — both uses are in the code: the low three bits go into the engine control word, and the byte is subtracted from the output length in the statistics / added (rounded) to the stripped header length. Its name stays tentative.
7. **UTIL SA copy `+40`** — one word with two uses: it is written (byte-swapped) to the engine as the SA context address, and the lifetime check dereferences it (`+112`, `+120`, `+124`). So it is the address of the engine-side SA context, which also carries the counters.
8. **Tunnel record `+82`** — resolved from the listing: `byte82` is the outer-header family (0 = IPv4, 1 = IPv6): `M_tnl4_match_ingress` requires 0, `M_tnl6_match_ingress` requires 1 (and `byte81` 0 or 2), and `M_TNL_OUT_process_packet` takes its IPv6-outer path when it is 1. `byte81` is the tunnel mode `M_tnl_update_header` switches on. The sentence in the behaviour document that had the polarity reversed is corrected.
9. **`0xc104000c` vs `0xc1060000`** — two EFET blocks with the same register layout: `0xc1060000` is used synchronously by `efet_memcpy` and the send functions, `0xc1040000` asynchronously through `util_efet_sync0` / `efet_memcpy_nowait`; `0xc104000c` bit 0 is the done flag of the second one, polled (together with `util_efet_status`) before a buffer is returned. Not a conflict.

Later corrections that post-date the compilation (see `tmu_behaviour.md`): the TMU per-shaper word at `ctx + 8 + 16·i` is the set of queues the shaper governs (removed with `bic` when its status bit is clear), and in `QM_get_packet` the request goes to `[reg+0]`, done/result come from `[reg+8]`.

## Names taken from the GPL host driver in this kernel tree (added 2026-11-10)

Source: `drivers/net/ethernet/freescale/pfe/` (`pfe_hw_lib.h`, `pfe_hif.h`, `pfe_ctrl.h`, `pfe_cbus.h`, `cbus/*.h`) — GPL code, a legal source. These are names for things the firmware reading had already found by position.

| Found in the firmware | Name in the host driver |
|---|---|
| 6-byte host header `{byte, byte, 32-bit control word}` written by `send_to_host_port` | `struct hif_hdr { u8 client_id; u8 qNo; u16 client_ctrl; u16 client_ctrl1; }` |
| control-word constant `__swab32(4)` (packet flag `0x200`) | `HIF_CTRL_RX_CHECKSUMMED` (1 << 2) |
| `__swab32(8)` (input ports 3 / 4) | `HIF_CTRL_RX_WIFI_EXPT` (1 << 3) |
| `__swab32(16)` (IPsec handles follow) | `HIF_CTRL_RX_IPSEC_IN` (1 << 4) |
| `msg_mbox` words 0 / 4 / 8 / 12 | `struct pe_msg_mailbox { dst, src, len, request }` |
| `sync_mbox` words 0 / 4 | `struct pe_sync_mailbox { stop, stopped }` |
| `0xc0240030` | `BMU1_BASE_ADDR + BMU_ALLOC_CTRL` |
| `0xc0250030` / `0xc0250034` | `BMU2_BASE_ADDR + BMU_ALLOC_CTRL` / `BMU_FREE_CTRL` (the DDR buffer pool) |
| `0xc0310008` (8-byte transmit descriptor) | `TMU_PHY_INQ_PKTPTR` (+ `TMU_PHY_INQ_PKTINFO` at `…0c`) |
| `0xc0320010` (UTIL injects a buffer into the class PEs) | `CLASS_INQ_PKTPTR` |
| DMEM address `0x600` passed to `M_ipsec_sa_cache_lookup_by_h` | `CLASS_IPSEC_SA0_BASE_ADDR` |
| PE ids 0-5 class, 6-9 TMU, 10 UTIL | `CLASS0_ID … UTIL_ID` |

The PE-local peripheral addresses (`0xc1xx_xxxx`, `0x9a00_008x`) have no names in the host driver.

### Class PE DMEM layout, from `cbus/class_csr.h` of the same GPL driver (added 2026-11-10)

| Found in the firmware | Name / value in the host driver |
|---|---|
| four 256-byte packet windows, `mtd->data` in `0x000…0x3ff`, frame data from `+0x80` of the window | `CLASS_PBUF_SIZE 0x100` ("fixed by hardware"), `CLASS_PBUFn_BASE_ADDR = n·0x100`, `CLASS_PBUF_HEADER_OFFSET 0x80` |
| per-buffer scratch `(mtd.byte40 + 8) << 7` = `0x400 + 128·n` (socket copies, `memcpy_ddr_to_ddr` scratch, connection entry) | `CLASS_ROUTEn_BASE_ADDR = 0x400 + n·CLASS_ROUTE_SIZE`, `CLASS_ROUTE_SIZE 128` — the area the hardware route fetch (`HW_ROUTE_FETCH`) fills |
| 128-byte connection buckets, second half fetched separately | `CLASS_ROUTE_SIZE 128`, `CLASS_MAX_ROUTE_SIZE 256`, `TWO_LEVEL_ROUTE` |
| parser hash `& 0xfffff`, `class_route_table_hash_mask` | `CLASS_ROUTE_HASH_BITS 20`, `CLASS_ROUTE_HASH_MASK` |
| SA scratch at DMEM `0x600` | `CLASS_IPSEC_SA0_BASE_ADDR 0x600`, `CLASS_SA_SIZE 128` |
| software CRC-32 flow hash used when the parser's hash is not valid | `HASH_CRC_PORT_IP` and siblings (hash modes of the hardware) |
| `class_route_table_base`, hash mask set at init | `CLASS_CFG { toe_mode, route_table_baseaddr, route_table_hash_bits, pe_sys_clk_ratio }` |

### Mailbox protocol, from `pfe_ctrl.c` of the same GPL driver (added 2026-11-10)

| Found in the firmware | Host side (`pe_request()`) |
|---|---|
| main loops test `msg_mbox[12]` and clear it / return a code in it | the host writes `request = (cmd_type << 16) \| 1` last, polls until the low 16 bits are 0, and takes `request >> 16` as the result |
| TMU: `tmu_process_cmds(msg_mbox[0])`, bits `0x10` shaper / `0x08` scheduler | `tmu_pe_request()` = `pe_request(id, cmd_type 0, dst = tmu_cmd_bitmask, 0, 0)` — the command bitmask travels in the `dst` word |
| UTIL: `(msg_mbox[12] >> 16) == 0x0e09` → `util_process_ipsec_stat_cmds(msg_mbox[0])` | a `cmd_type` of `0x0e09` with the argument in `dst` |
| default request in class / UTIL `pe_request_handler` | "copy data to/from the PE's internal memory from/to DDR" (`dst`, `src`, `len`) |
| `sync_mbox[0]` = hold request, `sync_mbox[4]` = acknowledged | `pe_sync_mailbox.stop` written by the host, `.stopped` polled |

## Authoritative member names from the firmware's own DWARF (added 2026-11-10)

`dwarf_structs.py <fw>` dumps every named structure of an image with member offsets and types:
`dwarf_structs_class.txt` (87 structures), `dwarf_structs_util.txt` (57), `dwarf_structs_tmu.txt` (8).
These come from the binaries themselves (a legal source) and supersede the positional names
(`byte25`, `word40`, …) used in the tables above and in the behaviour documents. Every offset that
the reading had established by position agrees with the DWARF layout; the table gives the real
names for the fields that mattered most.

| Structure (DWARF) | Positional name used so far | DWARF member |
|---|---|---|
| `tMetadata` (UTIL, 36 bytes) | `+0, +4, +6, +8` | `next`, `length`, `offset`, `data` |
| | `+12 ddr` | `pkt_start` |
| | `+16` | `rx_dmem_end` |
| | `+20 half20`, `+22 byte22` | `flags`, `input_port` |
| | `+24…` (overlay) | `priv` (union) |
| `_tSAEntry` (112 bytes) | `+4 ddr`, `+16 handle` | `dma_addr`, `handle`; `+8 next_h`, `+12 next_spi`, `+18 dev_mtu`, `+20 mtu` |
| | `+24`, `+25`, `+26`, `+27`, `+28` | `family`, `header_len`, `mode`, `flags`, `state` |
| | `+32/+36` use counter | `lft_cur.packets` (U64) |
| | `+40` engine context word | `elp_sa` (`struct _tElliptic_SA *`) |
| | `+56`, `+64`, `+72`, `+80` | `lft_conf.soft_byte_limit`, `.hard_byte_limit`, `.soft_packet_limit`, `.hard_packet_limit` |
| | `+88…+111` statistics | `stats` = `_tSAStatEntry { total_pkts_processed, last_pkts_processed, total_bytes_processed, last_bytes_processed }` |
| `tIPSec_hw_context` (56 bytes) | `+0` engine base | `ELP_REGS`; `+16 in_pe`, `+32 out_pe` = `elp_packet_engine { wq_avail, pe_wq_ring, pe_wq_ringlast, pe_wq_free }` |
| `elp_wqentry` (48 bytes) | descriptor slot, lists at `+0` / `+24` | `src_ddt[3]`, `dst_ddt[3]` of `elp_ddtdesc` (8 bytes) |
| `_t_clp30_espah_regs` | inbound `+64/+68/+72/+80/+88/+92` | `espah_in_src_ptr`, `_dst_ptr`, `_offset`, `_sai`, `_pop`, `_stat` |
| | outbound `+32/+36/+40/+48/+56/+60` | `espah_out_src_ptr`, `_dst_ptr`, `_offset`, `_sai`, `_pop`, `_stat` |
| | `0x9a000080` / `0x9a000084` | `espah_sa_cache_flush` / `espah_sa_cache_ready` (so `ELP_REGS` = `0x9a000000`) |
| `_tFragIP4` (48 bytes) | `+16 count`, `+20 life`, `+24 frags`, `+28 bytes` | `refcnt`, `timer`, `mtd_frags`, `cumul_len` |
| | `+32 flags`, `+33`, `+34 total`, `+36`, `+40 stamp`, `+44 self` | `last_in`, `protocol`, `end`, `hash`, `seq_num`, `ddr_addr` |
| `_tUtilGlobals` | `[0]`, `[4]` | `FG_ipv4_fill_cntr`, `FG_ipv4_free_cntr` |
| | `half20`, `half22` | `FG_IPv4fragTimeout`, `FG_IPv4fragExpiryDrop` |
| `_tRTPflow` (400 bytes) | `half12`, `half14` | `ingress_socketID`, `egress_socketID` |
| | `byte16…byte21` | `state`, `first_packet`, `takeover_resync`, `SSRC_takeover`, `Seq_takeover`, `TS_takeover` |
| | `+24`, `+28`, `+32`, `+36`, `+38` | `SSRC`, `TimestampBase`, `TimeStampIncr`, `Seq`, `seq_base` |
| | `+40`, `+48`, `+52`, `+60`, `+64` | `last_rx_time`, `last_TS`, `last_SSRC`, `cycles`, `last_Seq` |
| | `byte68`, `byte70`, `byte71`, `byte72`, `+80`, `+240` | `TSIncrMode`, `probation`, `Special_tx_active`, `Special_tx_type`, `Special_payload1`, `Special_payload2` |
| `_tRTCPStats` (at socket `+64`) | `+64…` | `average_reception_period` (U64), `prev_`/`last_reception_period`, `num_tx_pkts`, `num_rx_pkts`, `num_rx_pkts_in_seq`, `last_TimeStamp`, `packets_duplicated`, …, `min_`/`max_`/`mean_jitter`, `num_rx_lost_pkts`, `min_`/`max_reception_period`, `num_expected_pkts`, `num_malformed_pkts`, `cycles`, `num_late_pkts`, `last_tx_time`, `num_big_jumps`, …, `last_rx_Seq`, `seq_base`, `state`, `first_received_RTP_header[12]` |
| `voice_buffer_reduced` (24 bytes) | `+0, +8, +12, +16, +20` | `dma_addr`, `frame_size`, `payload_type`, `source`, `sc_entries` (`+4 data_len`) |
| `voice_source` (32 bytes) | `+0/+4`, `+8`, `+16`, `+18`, `+20`, `+24`, `+28` | `sci` (`scatter_info`), `next`, `seq`, `socket_id`, `timestamp`, `ssrc`, `dma_addr` |
| `class_tx_hdr_t` (8 bytes) | TX header bytes 0, 1, 2-3, 4, 5 | `start_data_off`, `start_buf_off`, `pkt_length`, `act_phyno`, `queueno` |
| `util_rx_hdr_t` (24 bytes) | class→UTIL header | bitfields `mtd_flags:16`, `packet_type:8`, `rcv_phyno:4`, `data_offset:4`; `word[3]`; `magic_num` (U64) |
| `lmem_trailer_t` (16 bytes) | UTIL→class result header | `packet_type`, `offset`, `mtd_flags`, union |
| `tPE_STATUS` | `pe_status[0, 4, 8, 12, 16]` | `cpu_state`, `activity_counter`, `rx`, `tx`, `drop` |
| `itf` / `_tRouteEntry` | `itf->next`, `->flags`; route `+0`, `+4`, `+10` | `phys`, `type`, `index`; `itf`, `dstmac[6]`, `mtu`, `dAddr` |

Consequences for the reconciliation notes above: conflict 6 (`_tSAEntry +25`) is `header_len`,
whose low bits are written to `espah_in_offset`; conflict 7 (`+40`) is `elp_sa`, the pointer to
the engine-side SA, and the "expire" sequence in `M_ipsec_ttl_check_data` is a flush of that SA
from the engine's cache (`espah_sa_cache_flush` / `_ready`). In the lifetime check the hard limit
that is compared is `hard_packet_limit`, the soft ones are `soft_byte_limit` (against the
engine-side byte count) and `soft_packet_limit`. In `_tRTPflow`, what the behaviour text calls
"statistics enabled" (`byte71`) is `Special_tx_active`, and `byte18` is `takeover_resync`.

### Class-image structures (same source: `dwarf_structs_class.txt`)

| Structure (DWARF) | Positional name used so far | DWARF member |
|---|---|---|
| `tMetadata` (class, 56 bytes) | `+0, +4, +6, +8` | `next`, `length`, `offset`, `data` |
| | `+12…+19` | bit-fields: `input_port` (`+12`), `output_port` (`+13`), `queue` (`+14`), `baseoff` (`+15`); `flags` (`+16`, 16 bits), `repl_msk` (4 bits), `vlan_pbits` (3 bits), `wifi_flag` (1 bit), `ipsec_offset` (`+19`) |
| | `+20`, `+24 ddr`, `+28 word28`, `+32`, `+36`, `+40 byte40` | `hwparse`, `rx_next` (used as the DDR buffer address), `rx_dmem_end`, `timestamp`, `rx_status`, `pbuf_i` |
| | `+44…+55` | `priv` (union) |
| `_hwparse_t` (32 bytes) | `half8`, `word12`, `word20 & 0xfffff` | `vlanid`, `parseFlags`, bitfields `proto:8`, `port:4`, `hash:20`; also `sid`, `connid`, `toevec`, `pLayer2Hdr`, `pLayer3Hdr`, `pLayer4Hdr`, `ifParseFlags`, `srcport`, `dstport`, `*_res_valid`, `*_lookup` |
| `class_rx_hdr_t` / `class_tx_desc_t` | descriptor bytes 0, 1, 2-3, 4-7 | `num_cpy`, `dma_len`, `src_addr`, `dst_addr` (`+14 tsv`) |
| `class_tx_hdr_mc_t` (16 bytes) | multicast per-copy record | `start_data_off`, `start_buf_off`, `pkt_length`, `act_phyno`, `queueno`, `src_mac_msb`, `src_mac_lsb`, `vlanid` |
| `_tCtEntry` (100 bytes) | `+0`, `+4`, `+8`, `+10`, `+48`, `+58`, `+64`, `+66`, `+76`, `+92`, `+96` | `list`, `flags`, `Sport`, `Dport`, `route` (`RouteEntry`: `itf`, `dstmac`, `mtu`, `dAddr`), route `mtu`, union, `status`, `tnl_route`, `hSAEntry[2]`, `dma_addr`; also `proto`, `inPhyPortNum`, `hash`, `active` (`+68`), `ip_chksm_corr`, `tcp_udp_chksm_corr` |
| `_tTnlEntry` (156 bytes) | `+0`, `+8`, `+24` template | `itf`, `route`, header union |
| | `byte80…byte88` | `header_size`, `mode`, `proto`, `secure`, `priority`, `state`, `hlim`, `elim`, `output_proto` |
| | `+92`, `+108`, `half128`, `half132`, `+136…` | `local[4]`, `remote[4]`, `frag_off`, `SA_nr`, `hSAEntry_in[2]` (`+134`), `hSAEntry_out[2]` (`+138`); also `fl`, `SAReply_nr` |
| `_tNATPT_Entry` (76 bytes) | `half4`, `half6`, `half8` | `socketA`, `socketB`, `control` (`+10 protocol`) |
| | counters `+12 … +68` | `stat_v6_received`, `stat_v6_transmitted`, `stat_v6_dropped`, `stat_v6_sent_to_ACP`, `stat_v4_received`, `stat_v4_transmitted`, `stat_v4_dropped`, `stat_v4_sent_to_ACP` |
| `_tMC4Entry` (80) / `_tMCxEntry` (56, at `+20`) | `+12`, `+16`, `byte20…23`, `+28…` | `src_addr`, `dst_addr`; `src_mask_len`, `num_listeners`, `queue_base`, `flags`, `wifi_listener_timer`, `listeners[4]` (`_tMCListener`, 12 bytes) |
| `_tL2Bridge_entry` (72 bytes) | `+20`, `+26`, `half36`, `+40`, `+44`, `+48…` | `da[6]`, `sa[6]`, `output_vlan` (`+34 input_vlan`, `+38 session_id`), `output_itf`, flag struct, `total_packets_transmitted[6]` |
| `physical_port` (16 bytes) | `phy_port[]`: `+5`, `+8`, `+14` | `itf.index`, `mac_addr[6]`, `id` |
| `hif_pkt_hdr`, `hif_tso_hdr`, `hif_ipsec_hdr`, `hif_lro_hdr` | host header formats | present in the image's DWARF with the same member names as in the GPL host driver |

Naming notes that follow: the tunnel bytes are `mode` (`+81`), `proto` (`+82`, 0 = IPv4 / 1 = IPv6
by use), `secure` (`+83`), `state` (`+85`), and the "limit" word is `frag_off`. The NAT-PT counters
called "refused" in the behaviour text are `…_sent_to_ACP`. The multicast listener array has four
12-byte `_tMCListener` entries. `tMetadata +24` is declared `rx_next` although the code uses the
word as the address of the packet's DDR buffer.

### The `priv` area of the UTIL metadata block (`tMetadata +24 … +35`), by use

| Use | DWARF structure | Members (offset inside `priv` → offset in the block) |
|---|---|---|
| fragments | `frag_info` (12 bytes) | `offset` (+0 → `+24`), `L4_offset` (+2 → `+26`), `l3_offset` (+4 → `+28`), `end` (+8 → `+32`), `baseoff` (+10 → `+34`) |
| IPsec | `sec_path` (12 bytes) | `l2_len[2]` (`+24`, `+25`), `queue` (`+26`), `output_port` (`+27`), `sec_outitf` (`+28`), `sec_L4off` (`+29`), `sec_L4_proto` (`+30`), `sec_sa_op` (`+31`, signed), `sec_sa_h[2]` (`+32`, `+34`) |
| RTP | `socket_info` (12 bytes) | `id` (`+24`), `l4cksum` (`+28`), `l4offset` (`+32`) |
| results sent back to the class PE (`lmem_trailer_t` union) | `frag_info_out`, `relay_info_out`, `ipsec_info_out` | `l3offset`; `l4offset`, `socket_id`, `update`, `payload_diff`; `flags`, `sa_adj_len`, `proto`, `sa_handle[2]`, `sa_op`, `l2hdr_len`, `adj_dmem` |

These names replace `byte[24 + idx]` (`l2_len[idx]` — the length of the L2 header in front of the data, handed over by the class PE),
`byte26/27` (`queue`, `output_port`), `byte31` (`sec_sa_op`), `half[16 + idx]` (`sec_sa_h[idx]`),
`half24`/`half32` of a fragment block (`frag_info.offset` / `.end`) and `word28` (`l3_offset`).
Note that `tMetadata` also has its own `offset` member at `+6`; the fragment-insert test at
`Module_ipv4frag.c:447` reads that one where `frag_info.offset` would be expected (see `util_behaviour.md`).

### More class structures checked against the reading (2026-11-10)

| Structure (DWARF) | Where the reading used it | Members |
|---|---|---|
| `ICCTAB` (696 bytes, `icctab`) | `M_RX_process_packet` thresholds, `pfe_icc*` | `bmu1_threshold` (+0), `bmu2_threshold` (+4) — so `0xc1020020` / `0xc1020024` are the BMU1 / BMU2 levels they are compared with; per-port (3 ports) tables: `ipproto[3][32]` bitmaps (+8), `dscp[3][8]` (+104), counts `num_ethertype` (+128), `num_ipv4addr`, `num_ipv6addr`, `num_port`, `num_vlan` (+140), lists `ethertype[3][4]` (+144), `ipv4addr` (+168), `ipv6addr` (+264), `port` (+504), `vlan[3][4]` (+600, 8-byte range records) |
| `class_stats` (60 bytes, `stats`) | `__M_RX_process_packet` | `total_bytes_received[5]` (U64), `total_pkts_received[5]` (+40) |
| `sec_pe_info` (in the class `priv` union) | `M_IPS_OUT_process_packet` (`byte44…47`) | `l2len[2]`, `output_port`, `queue` — the same four bytes UTIL reads as `sec_path.l2_len[2]`, `queue`, `output_port` (note the two images name bytes 2 and 3 in opposite order; the code on both sides puts the output port at +46 / +26 and the queue at +47 / +27) |
| `_tVlanEntry` (40 bytes) | `M_VLAN_process_packet`, `M_vlan_encapsulate` | `itf`, `list`, `VlanId` (+12), `total_packets_received/transmitted`, `total_bytes_received/transmitted` (U64) |
| `_tPPPoE_Info` (72 bytes) | `M_PPPOE_process_packet`, `M_pppoe_encapsulate` | `itf`, `list`, `relay`, `DstMAC[6]` (+16), `sessionID` (+22), `relay_l2hdr[24]`, `relay_l2hdrsize`, `relay_output_port`, `ppp_flags`, `last_pkt_rcvd`, `last_pkt_xmit`, packet counters |
| `_tL2Flow_entry` (52) / `L2Flow` (18) / `_tL3Flow_entry` (112) | the two bridge hash chains | `flags`, `dma_addr`, `next`, `l2flow { da, sa, ethertype, session_id, vlan_tag }`, `last_l2flow_timer`, `input_if`, `output_if`, `status`, `nb_l3_ref`, `output_if_h`, `output_if_type`; `l3flow`, embedded `l2flow_entry` |
| `lro_info`, `lro_session` (92 bytes) | `mtd.lro` = `{l3_hdr (+44), l4_hdr (+48)}`; session members used under their DWARF names in the LRO section of `class_behaviour.md` | `M_LRO_process_packet`, `lro_*` |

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

## Additions and corrections from the line-by-line verification (2026-11-10, night)

Rows above that these supersede are named. Sources: `class_behaviour.md`, `util_behaviour.md`,
`tmu_behaviour.md` (the blocks dated 2026-11-10 night).

| Structure | Offset | Type | Meaning | Note |
|---|---|---|---|---|
| tunnel record (`_tTnlEntry`) | +138 | half ×2 | `hSAEntry_out[]`, the SA handles used by `M_TNL_OUT_process_packet` | supersedes the row "+136 … list of SA handles" (`+134` is `hSAEntry_in[]`, `+136` its second element) |
| tunnel record | +80 / +81 / +86 | byte | `header_size`, `mode` (0 IPv6 outer plain, 1 IPv4 outer with IPv6 inside, 2 IPv6 outer with IPv4 inside), `hlim` (0 = copy the inner hop limit) | `M_tnl_update_header` |
| route entry + extra | route + 16 (4-aligned) | word | tunnel end-point used as outer IPv4 destination when the tunnel has no fixed remote | read through `mtd.priv.tnl.tnl_route` |
| `tMetadata` (class) | +24 | ptr | `rx_next`: DDR buffer address; returned to BMU2 by `__free_packet` when non-zero; DDR address of a DMEM position `x` is `rx_next + (data & 0xff) + (x − data)` | |
| `tMetadata` (class) | +16 bits 15-12 | 4 bits | `repl_msk`, set from the multicast entry (`byte38` / `byte62` & 0xf) | |
| `tMetadata` (util) | +0 | ptr | free-list link; blocks are 36 bytes, 32 in DMEM (`gmtd_head`) and 256 in DDR (`g_frag_mtd_head`) | |
| UTIL → class message header (at `ALIGN4(mtd.rx_dmem_end)`) | +0 | byte | type: 2 = RTP packet for `M_IPV4_process_rtp_from_util`, 7 = IPv4 packet for `M_IPV4_process_packet` | |
| | +1 | byte | `mtd.offset` (low byte) | type 2 only |
| | +2 | half | `mtd.flags` | type 2; 0 for type 7 |
| | +4 | half | L4 offset (`priv.socket.l4offset`); for type 7 the low half of `mtd[+28]` | not written by `SOCKET6_send_rtp_packet` |
| | +6 | half | `SocketID` of the egress socket, 0 = none (→ host) | |
| | +8 | byte | `keep_hdr` | |
| | +12 | word | checksum delta | |
| class → UTIL hand-off header (24 bytes below the 8-aligned packet start) | −24 | half | `mtd.flags` | `M_PKT_TX_util_process_packet` |
| | −22 | byte | channel (0 IPsec in, 1 IPsec out, 2 RTP; 6 = reassembly, never sent in this build) | |
| | −21 | byte | high nibble = input port, low nibble = pad (`start & 7`) | |
| | −20, −16, −12 | word | `mtd.priv` words (`+44`, `+48`, `+52`) | |
| | −8, −4 | word | signature `0xffd8ffe0`, `0x00104a46` | |
| `icctab` | +128+port / +144+8·port | byte / half[] | count and list of protected ethertypes | `pfe_icc` |
| `icctab` | +134+port / +264+80·port | byte / 20-byte records | count and list of IPv6 prefixes `{addr[16], masklen, which}` | `pfe_icc_ipv6` |
| `icctab` | +137+port / +504+32·port | byte / 8-byte records | count and list of port ranges `{sfrom, sto, dfrom, dto}` | |
| `icctab` | +140+port / +600+32·port | byte / 8-byte records | count and list of VLAN rules `{vid_from, vid_to, prio_from, prio_to}` | |
| bridge entry (72-byte copy) | +8 | ptr | next in chain | `M_BRIDGE_process_packet` |
| | +20 | 12 bytes | destination + source MAC | |
| | +32 / +34 / +38 | half | ethertype (0 = any), VLAN id (`0xffff` = untagged), PPPoE session id (0 = any) | |
| | +44 | word | flags: `0x0008_0000` entry without source MAC, `0x0010_0000` keep priority, `0x0004_0000` DSCP queue offset; low byte = queue (`0xff` = from the tag) | |
| multicast entry (80 / 104 bytes) | +0 bit 2 | flag | entry being updated by the host: the reader waits until it clears | `M_MC4/MC6_process_packet` |
| `gFppGlobals` | +32 | word | `FG_g_mc6_mode`: non-zero = an IPv6 multicast lookup miss goes to the host (else dropped) | |
| TMU `g_qm_context` (TMU 3) | +548 … +611 | word ×16 | ends up as `0x100` in every word (the scheduler bits are overwritten by a second loop) | qualifies the row "queue-number → scheduler-bit table"; true as described on the GEM TMUs |
| TMU 3 schedulers | | | 0: queue 4; 1: queues 0, 1, 3, 5, 6, 8, 10, 12; 2: queues 7, 9, 11, 13; 3: queues 2, 14, 15; all round-robin (algorithm 3) | `tmu3_init` |
| UTIL software timers | +0 / +4 / +8 / +10 | ptr / ptr / half / half | next, handler, count, period (ticks of 1 ms) | `timer_add`, `M_timer_entry` |
| `SFL` partition | +4 / +8 / +12 / +16 / +28 | ptr / ptr / word / word / half | free head, storage, block size in words, block count, block count | `SFL_defpart` |

## Control-plane command fields (public `fpp.h`) against firmware record members (2026-11-11)

`fpp.h` is the GPL-2 header of the user-space control plane (Mindspeed, 2010); it describes the
commands a management daemon sends to the host driver, not firmware memory layouts. Where a
command carries the same quantity as a record the firmware reads, the names line up with the
DWARF members found independently in the images:

| `fpp.h` | Field | Firmware record (DWARF) | Member |
|---|---|---|---|
| `fpp_ct_cmd` | `saddr`, `daddr`, `sport`, `dport`, `protocol` | class `_tCtEntry` | `Saddr_v4`, `Daddr_v4`, `Sport`, `Dport`, `proto` |
| | `saddr_reply`, `daddr_reply`, `sport_reply`, `dport_reply` | | `twin_Saddr`, `twin_Daddr`, `twin_Sport`, `twin_Dport` — the "twin" is the reply direction |
| | `fwmark` (32 bits) | | `fwmark` (16 bits at +64, overlaid with `set_vlan_pbits`, `dscp_mark_value`, `dscp_mark_flag`, `vlan_pbits`, `queue`) — the QoS action travels in the mark |
| | `route_id`, `route_id_reply` | | no id in the entry: it holds the resolved `route` (`itf`, `dstmac`, `mtu`, `dAddr`), so the host resolves the id before writing the entry |
| `fpp_stat_bridge_entry_response` | `total_packets_transmitted` (one value) | class `_tL2Bridge_entry` | `total_packets_transmitted[6]`, one per class PE — the host has to add the six up |
| | `src_mac`, `ether_type`, `output_vlan`, `session_id` | | `sa`, `ethertype`, `output_vlan`, `session_id` |
| `fpp_stat_ipsec_entry_response` | `total_pkts_processed`, `total_bytes_processed[2]` | UTIL `_tSAStatEntry` | `total_pkts_processed`, `total_bytes_processed` (U64) |
| `FPP_STAT_*_BITMASK`, `FPP_CMD_STAT_IPSEC_STATUS` | values | `gFpStatFeatureBitMask`, UTIL mailbox sub-command | see `host_control_protocol.md` section 4 |

The command structures do not name the `status` bits of a connection entry (`0x800`, `0x400`,
`0x10` as used by the fast path), so those stay described by their effect only.

## The UTIL → class result header is `lmem_trailer_t` (2026-11-11)

Both images carry the same 16-byte structure in their DWARF (`dump_trailer.py`):
`packet_type` (+0), `offset` (+1), `mtd_flags` (+2) and a 12-byte union at +4 with three views.

| `packet_type` | View | Members (offset in the header) | Written by (UTIL) | Read by (class) |
|---|---|---|---|---|
| 0 | `ipsec` = `ipsec_info_out` | `flags` +4, `sa_adj_len` +6, `proto` +7, `sa_handle[2]` +8, `sa_op` +12, `l2hdr_len` +13, `adj_dmem` +14 | the IPsec callbacks | `M_IPsec_inbound_process_from_util` |
| 2 | `relay` = `relay_info_out` | `l4offset` +4, `socket_id` +6, `update` +8, `payload_diff` +12 | `SOCKET4/6_send_rtp_packet` | `M_IPV4_process_rtp_from_util` |
| 7 | `frag` = `frag_info_out` | `l3offset` +4 | the reassembly exit | `M_RX_process_packet` directly |

Every field the two behaviour documents had located by position falls on a member of the
matching view, on both the writing and the reading side: the earlier "cross-image agreement" on
this header is now also an agreement with the original type definitions.

## The class → UTIL hand-off header is `util_rx_hdr_t` (2026-11-11)

24 bytes, the same definition in both images' DWARF:

| Offset | Member | Positional name used earlier |
|---|---|---|
| +0, bits 31-16 | `mtd_flags` | halfword copied to `mtd.flags` on channel 2 |
| +0, bits 15-8 | `packet_type` | "channel byte": 0 IPsec in, 1 IPsec out, 2 RTP, 6 reassembly |
| +0, bits 7-4 | `rcv_phyno` | "port nibble" → `mtd.input_port` |
| +0, bits 3-0 | `data_offset` | "pad nibble" (0-7, the frame start's offset inside its 8-byte slot) |
| +4 | `word[3]` | "three pass-through words" = the sender's `mtd.priv` |
| +16 | `magic_num` (u64) | "signature" `0xffd8ffe0`, `0x00104a46` |

In the UTIL receive loop the structure sits 8 bytes into the 32 bytes read from DDR (after the
length word). Together with `lmem_trailer_t` for the way back, both directions of the
inter-PE protocol are now tied to type definitions as well as to the code on both sides. The
name `rcv_phyno` matches `class_rx_hdr_t.phyno`: the UTIL PE is told which PHY the packet
originally came from, and hands the same nibble back in the status of the returned packet.

## The TMU enqueue record is `tmu_tx_hdr_t` (2026-11-11)

Class and UTIL queue a frame for transmission by writing 8 bytes to `0xc0310008`. Three sources
describe the same thing:

| Source | What it says |
|---|---|
| code (`send_to_output_port` in both images, the fragmenters, the multicast replication) | `{ DDR address, port, queue, length }` built on the stack, `efet_memcpy(0xc0310008, &d, 8)` |
| DWARF of class and UTIL | `struct tmu_tx_hdr_t { u32 pkt_ptr; u8 phyno; u8 queueno; u16 len; }` |
| GPL driver (`cbus/tmu_csr.h`) | `TMU_PHY_INQ_PKTPTR` at TMU CSR +0x008, `TMU_PHY_INQ_PKTINFO` at +0x00c |

`0xc0310008` is CBUS `0x310000` (the TMU CSR block) + 8, so one 8-byte write fills both
registers. On the other side the TMU PE reads the length of each dequeued packet from its
per-queue register (`tmu_behaviour.md`); the firmware of the TMU PE never sees this record.

## `phy_port[]`: the driver's offsets against the image's DWARF (2026-11-11)

The one class-PE table the 6.18 driver writes directly is `phy_port[]`
(`pfe_eth_class_register_port()` in `pfe_eth.c`). Its constants and the image agree:

| Driver (`pfe_eth.c`) | Image |
|---|---|
| symbol `phy_port`, looked up by name; comment "@ 0x1610, size 80 = 5 * 16" | `phy_port` at DMEM `0x1610`, 80 bytes, `struct physical_port[5]` (`host_shared_variables.md`) |
| `PHY_PORT_STRUCT_SIZE` = 16 | `struct physical_port`, 16 bytes |
| `PHY_PORT_ITF_INDEX_OFF` = 5 | `itf.index` at +5 (`struct itf { phys, type, index }`) |
| `PHY_PORT_MAC_ADDR_OFF` = 8 | `mac_addr[6]` at +8 |

The firmware itself fills the other two members at start-up (`class_init`: `itf.type = 0x81`,
`id = i` at +14) and reads `itf.index` back in `_M_Rx_put_channel`
(`mtd.input.itf_index = phy_port[input_port].itf.index`). The driver writes the same values
into all six class PEs, which is required: each PE has its own copy of `.dmem_sh`.

**A discrepancy to keep in mind (2026-11-11).** The listing has exactly two references to
`phy_port` in the whole class image: `class_init` (stores `itf.type` and `id`) and
`_M_Rx_put_channel` (loads `itf.index`, one byte, into `mtd.input.itf_index`). Nothing reads
`mac_addr`: the "is this frame for us" decision in that function comes from the parser flag
`0x0100_0000`, i.e. from the hardware address match, not from this table. On this board the
single Ethernet port is GEM 0 (`gem0`, `reg = <0>` in the board DTS), so the index the driver
writes is 0 — the value the field already has. The port's own documentation
(`Documentation/arm/ls1024a-wdmycloud.rst`) credits the `phy_port[]` write with the first
packet ever delivered to the host, among five fixes none of which was sufficient alone. As
read here, that write changes nothing the firmware looks at for GEM 0, so the effect must have
come through something else changed in the same round (the receive enable in `.ndo_open`, or
the real MAC reaching the GEM address filter). Not tested: leaving the write out, or writing a
wrong MAC there, and checking that reception still works would settle it.

## The class PE packet buffer: firmware tables against the driver's constants (2026-11-11)

Initial data of three tables in `class_c2000.elf` (`dump_sym_words.py class …`) and the
constants of the GPL driver's `cbus/class_csr.h`:

| Firmware (`.dmem_sdata`) | Value | Driver |
|---|---|---|
| `class_tx_desc_addr[4]` | `0x000, 0x100, 0x200, 0x300` | `CLASS_PBUFn_BASE_ADDR` (`CLASS_PBUF_SIZE` = `0x100`, "fixed by hardware"), written to `CLASS_PEn_RO_DM_ADDR0/1` |
| `class_rx_hdr_addr[4]` | `0x080, 0x180, 0x280, 0x380` | `CLASS_PBUFn_HEADER_BASE_ADDR` = base + `CLASS_PBUF_HEADER_OFFSET` (`0x80`), written to `CLASS_PEn_QB_DM_ADDR0/1` |
| `regMask[4]` | `0x1, 0x100, 0x10000, 0x1000000` | one byte per buffer in the ack / kick registers |

So a class PE has four 256-byte packet buffers at the bottom of its DMEM, and the offsets the
behaviour document found by reading the code make up the whole buffer:

| Offset in the buffer | Size | Content |
|---|---|---|
| `0x00` | 16 | `class_tx_desc_t` (`class_tx_desc_addr[i]`) |
| `0x10` | 32 | `_hwparse_t` (`mtd.hwparse = (hdr & ~0xff) + 16`) |
| `0x30` | 80 | headroom: `mtd.data = hdr − 80`; host header, VLAN tag, PPPoE, tunnel and UTIL headers are built downwards into it |
| `0x80` | 16 | `class_rx_hdr_t` (`class_rx_hdr_addr[i]`) |
| `0x90` | 112 | the first bytes of the frame (`mtd.offset = 96` from `data`; `rx_dmem_end = p + min(length, 112)`) |

`0x90 + 112 = 0x100`: the "112" in the receive path is simply the rest of the buffer. The same
header lists `CLASS_ROUTE0_BASE_ADDR` = `0x400` (four 128-byte slots) and
`CLASS_IPSEC_SA0_BASE_ADDR` = `0x600` as further fixed DMEM areas the hardware can fill; the
image's own sections start at `0x800` (`.dmem_pestatus`), above them.

## DMEM map of a class PE (2026-11-11)

Putting the packet buffers, the driver's fixed areas and the image's sections together covers
the 8 KiB data memory (`0x0000 … 0x1fff`) without a gap that is in use:

| Range | Size | What |
|---|---|---|
| `0x0000 … 0x03ff` | 4 × 256 | the four packet buffers (previous section) |
| `0x0400 … 0x07ff` | 1024 | scratch. The driver's header names it as four hardware route slots (`CLASS_ROUTE0_BASE_ADDR`, 4 × 128) and SA slots (`CLASS_IPSEC_SA0_BASE_ADDR` = `0x600`), but the driver does not enable `HW_ROUTE_FETCH` (it writes `HASH_CRC_PORT_IP \| QB2BUS_LE \| CLASS_TOE` to `CLASS_ROUTE_MULTI`), and the firmware uses the area as its bounce buffer: `buf = 1024`, `chunk = 1016` in the unaligned copies, `1024 + (addr & 7)` in `lro_flush_session`, `1040` / `1048` for the host header of a DDR-only packet |
| `0x0800 … 0x081f` | 32 | `.dmem_pestatus` (`pe_status`: state word, heartbeat, rx / tx / drop counters) |
| `0x0820 … 0x090b` | 236 | `.dmem_got` — register `r7` points here |
| `0x090c … 0x0947` | 60 | `.dmem_sdata` (`regMask`, `class_rx_hdr_addr`, `class_tx_desc_addr`, …) |
| `0x0948 … 0x0a03` | 188 | `.dmem_lit4` (literal words) |
| `0x0a20 … 0x0baf` | 400 | `.dmem_bss` (`lro_table`, `pbuf_i`, `pe_id`, `class_route_table_base`, …) |
| `0x0bc0 … 0x1da7` | 4584 | `.dmem_sh`, the host-shared variables (`host_shared_variables.md`) |
| `0x1da8 … 0x1f27` | 384 | `.dmem_stack` |
| `0x1f28 … 0x1f7f` | 88 | not covered by any section |
| `0x1f80 … 0x1fa7` | 40 | `.vector` (exception vectors; corrected 2026-11-11 — the first version of this table had this range as unused) |
| `0x1fa8 … 0x1fff` | 88 | not covered by any section |

Outside DMEM the class image has `.pmem` (code, `0x10000`, 30 866 bytes) with a 34-byte
`.text.unlikely`, `.ddr_bss` at `0x03fb_0000` (8384 bytes) and `.pe_lmem_sh` at `0xc301_0000`
(5632 bytes) — the PE-local shared memory that holds the socket caches (`PE_LMEM_BASE_ADDR` in
the driver).

The `1016` is now explained: a copy may start up to 7 bytes into the scratch (to keep the
source's alignment), and `7 + 1016 = 1023` stays below `0x800`, where `pe_status` begins.
The fast-path lookup fetches its table entries from DDR in software (`efet_memcpy` in
`CT4_lookup` and the others), which is consistent with hardware route fetch being off.

## Memory maps of the TMU and UTIL images (2026-11-11)

Generated by `section_maps.py` from the ELF section headers (allocated sections; sizes in
bytes; the objects named are the four largest of each section).

### tmu_c2000.elf

| Range | Size | Section | Largest objects |
|---|---|---|---|
| `0x0 … 0x27` | 40 | `.vector` | — |
| `0x80 … 0x9f` | 32 | `.dmem_pestatus` | `pe_status` (32) |
| `0xa0 … 0x113` | 116 | `.dmem_got` | `_GLOBAL_OFFSET_TABLE_` (0) |
| `0x114 … 0x167` | 84 | `.dmem_lit4` | — |
| `0x168 … 0x187` | 32 | `.dmem_bss` | `phymask` (32) |
| `0x1a0 … 0x5ef` | 1104 | `.dmem_sh` | `g_qm_context` (672), `stats` (204), `g_qm_cmd_info` (128), `tx_trans` (64) |
| `0x5f0 … 0x76f` | 384 | `.dmem_stack` | `stack` (384) |
| `0x10000 … 0x10a1d` | 2590 | `.pmem` | code |

### util_c2000.elf

| Range | Size | Section | Largest objects |
|---|---|---|---|
| `0x0 … 0x1f` | 32 | `.dmem_pestatus` | `pe_status` (32) |
| `0x20 … 0x157` | 312 | `.dmem_got` | `_GLOBAL_OFFSET_TABLE_` (0) |
| `0x158 … 0x15b` | 4 | `.dmem_sdata` | `is_room_available` (4) |
| `0x15c … 0x25f` | 260 | `.dmem_lit4` | — |
| `0x260 … 0x120f` | 4016 | `.dmem_bss` | `g_util_mtd_table` (1152), `util_buffers` (1120), `frag4_cache` (512), `frag6_cache` (512) |
| `0x1220 … 0x1d20` | 2817 | `.dmem_sh` | `rtpflow_cache` (1024), `sock6_cache` (512), `sockid_cache` (512), `sock4_cache` (512) |
| `0x1d24 … 0x1f23` | 512 | `.dmem_stack` | `stack` (512) |
| `0x1f80 … 0x1fa7` | 40 | `.vector` | — |
| `0x3f80000 … 0x3f85d13` | 23828 | `.ddr_text` | code |
| `0x3f85d18 … 0x3f89e27` | 16656 | `.ddr_bss` | `g_util_frag_mtd_table` (9216), `Frag6Storage` (4352), `Frag4Storage` (3072), `temp_ddr_wa` (16) |
| `0x3f89e28 … 0x3f8aae7` | 3264 | `.ddr_sh` | `voicebuf` (3264) |

Notes. The TMU image is small enough to leave the lower DMEM untouched: its first section
starts at `0x80`. The UTIL image keeps its code and two data sections in DDR (`0x03f8_0000`
upwards), not in the PE's program memory, and its DMEM starts at address 0 with `pe_status`:
unlike the class PE it has no hardware packet buffers at the bottom of DMEM, and receives
packets through the buffers in `util_buffers` instead.

## Function-pointer tables of the class image and the values that index them (2026-11-11)

| Table | Size | Contents | Indexed by | Checked? |
|---|---|---|---|---|
| `gFppGlobals.FG_RxOutputChannel[5]` | 5 | IPv4, IPv6, PPPoE, MC4, MC6 handlers, set by `class_init` | a value 0-4 computed from the parser flags | by construction |
| `RXFromUtilChannel[7]` | 7 | `[0]` inbound IPsec, `[2]` RTP; the rest stay 0 | `lmem_trailer_t.packet_type` | no (type 7 is taken before the table) |
| `socket_output_channel[3]` | 3 | `{ 0, M_RTP_RELAY_process_packet, M_NATPT_process_packet }`, initialised data | `_tSockEntry.owner_type` | only against 0 |

Census (2026-11-11): the three images contain 14 indirect calls in all. The six in the class
image are exactly the users of the three tables above (`_M_Rx_put_channel`,
`M_VLAN_process_packet`, `M_TNL_IN_process_packet`; `M_RX_process_packet`;
`M_IPV4_process_packet`, `SOCKET_expt_match`). TMU has none. UTIL has eight: seven in
`util_main` — the loop over `gEventDataTable[7]` unrolled, each guarded by
`gCH_table[i].pending` — and the timer callback in `M_timer_entry`. UTIL is the careful one:
`util_init` first fills all seven event slots with `null_event_handler` and only then installs
the real handlers, so no slot can be null. Its weak spot is one step earlier:
`M_Util_RX_process_packets` uses `util_rx_hdr_t.packet_type` as the index into `gCH_table[7]`
(8-byte list heads) without a range check, so a channel number of 7 or more would link the
packet into whatever follows the table. The class image only sends channels 0, 1, 2 and 6, and
the 64-bit `magic_num` is checked first.

This also gives the meaning of `owner_type`: 0 = the socket has no fast-path owner (the packet
is dropped where a socket matched but nothing claims it), 1 = RTP relay, 2 = NAT-PT.

## DWARF enumerations: symbolic names for the magic numbers (2026-11-11)

Extracted from the images' own DWARF by `enums_scan.py` into `dwarf_enums.txt` (no source text).
They put firmware-defined names on constants this research had been using as bare numbers, and two
of them **authoritatively confirm** facts established earlier by other means:

- **PE ids** (TMU image): `CLASS0_ID..CLASS5_ID = 0..5`, `TMU0_ID..TMU3_ID = 6..9`, `UTIL_ID = 10`,
  `MAX_PE = 11` - confirms the class 0-5 / TMU 6-9 / UTIL 10 numbering (`g_qm_context` byte 0 is this id).
- **Egress port ids** (class): `GEM0..GEM2_PORT = 0..2`, `WIFI0_PORT = 3`, `EXPT_PORT = 5`,
  `MSP_PORT = 6`, `UTIL_PORT = 7` (note the gap at 4); plus a separate TMU-instance enum
  `TMU0..TMU3_PORT = 0..3` and a HIF enum `PHY0..PHY2_PORT = 0..2`, `HIF_PORT = 3`, `HIF_NOCPY_PORT = 4`.
  So `TMU0..TMU2` map to `GEM0..GEM2` - exactly the ports the `tmu_chip_rev` control drives ("1 30"
  sets TMU0-2), consistent with the `chip_revision` gate being on the GEM TMUs (`tmu_behaviour.md`).
- **`FPP_PROTO`** (all three): `PROTO_IPV4=0, IPV6=1, PPPOE=2, MC4=3, MC6=4` - the protocol selector.
- **`EVENTS`** (class, util): the UTIL event-handler dispatch order - `EVENT_IPS_IN=0, IPS_OUT=1,
  RTP_RELAY=2, IPS_IN_CB=3, IPS_OUT_CB=4, FRAG6=5, FRAG4=6` (indexes `gEventDataTable`).
- **`TNL_MODE`** (class): `ETHERIP=0, 6O4=1, 4O6=2` - the tunnel-interface mode (distinct from the SA
  `mode` byte, where 1 = IPsec tunnel).
- **RTP/RTCP** (util): `RCVD_FIRST_PACKET..RCVD_DUPLICATED_PACKET=0..6, RCVD_NEW_SSRC_DECTECTED=7,
  INVALID=8` (RTP relay sequence tracking) and the RTCP packet types `RTCP_SR=200..RTCP_XR=207`.
- **`INET_ECN`** (class): standard ECN codepoints `NOT_ECT=0, ECT_1=1, ECT_0=2, CE=3, MASK=3`.

No enum contradicts an earlier claim; the PE-id and GEM/TMU-port enums strengthen the chip_revision
and queue/port write-ups.
