# Host-facing offload protocols of the class firmware: TX checksum, TSO, LRO

Written 2026-11-11 for the author of the Linux host driver
(`drivers/net/ethernet/freescale/pfe/`). It collects, in one place, what the class image
(`class_c2000.elf`) does on the three offload paths, which host-side names the fields
correspond to, what has been seen working on hardware, and what is still unknown.

Source of every firmware statement: the statement-level readings in `class_behaviour.md`
(`M_RX_process_packet`, `M_PKT_TX_process_packet`, `tx_hdr_add`, `class_send_to_host_port`,
`send_to_host_port`, the LRO section). Host-side names are from the GPL driver's `pfe_hif.h`.
"Hardware-confirmed" means observed on a WD My Cloud Gen1 running that driver; everything else
is a reading of the binary and has not been run.

## 1. Byte order and the control word

The host writes `struct hif_hdr { u8 client_id; u8 qNo; u16 client_ctrl; u16 client_ctrl1; }`
(6 bytes) in front of every frame it transmits; the firmware puts the same 6 bytes in front of
every frame it hands to the host. The 32-bit control word (`client_ctrl1:client_ctrl`) and all
multi-byte fields of the extra headers below are **little-endian on the wire**; the firmware,
which is big-endian, reads and builds them through `__swab32`/`swab16`.

Bits 31-24 of the control word, in the firmware-to-host direction, are the **length of an
extra header** that follows `hif_hdr` (the firmware ORs `0x0400_0000` whenever it prepends a
4-byte one; the driver reads it as `rx_ctrl >> 24`). Two independent readings agree here.

## 2. TX checksum (`HIF_CTRL_TX_CHECKSUM`, bit 2) — hardware-confirmed

Firmware side, complete:

- `M_RX_process_packet` (host path, RX status 3): `if (ctrl & 4) mtd.flags |= 0x100`.
- `M_PKT_TX_process_packet`: `f = (mtd.flags & 0x100) ? 64 : 0`, passed to `tx_hdr_add`, which
  stores `(f & 0xf0) | (port & 0xf)` in byte 4 of the 6-byte transmit header in front of the
  frame. In the image's DWARF that header is `class_tx_hdr_t { start_data_off, start_buf_off,
  pkt_length, act_phyno, queueno }`: the request is bit 6 of `act_phyno`, i.e. it sits in the "action"
  nibble next to the output PHY number.

These are the only two places in the class image that touch flag `0x100` (checked over the
whole listing; the `0x100` tests in `M_NATPT_process_packet` are a different word,
`rec->control`). **The firmware therefore computes nothing**: it forwards the request as bit 6
of the transmit header's flags byte, and whatever sits behind the class PE on the transmit path
inserts the checksums. The comment in `pfe_eth.c` ("The class PE computes the IPv4 header and
TCP/UDP checksums") describes the effect, not the mechanism.

Hardware-confirmed: `CHECKSUM_PARTIAL` skbs sent with this bit are accepted by a peer at
380 Mbit/s with 0 retransmits (2026-11-10). So the usual Linux pseudo-header seed in the L4
checksum field is compatible. **Not known:** whether the hardware uses that seed or ignores it
and computes the whole sum; this matters for section 3.

**Names from the public GPI description (added 2026-11-11; `c2000doc/pfe_gpi.t2t`, the unofficial
Comcerto 2000 documentation kept in this directory).** It documents the 6-byte "Tx pre-header"
with the same five fields as the image's `class_tx_hdr_t`, and says how the action bits are
split over two bytes: `act_phyno` bits 7-4 = action bits 3-0, `queueno` bits 7-4 = action bits
7-4. Action bits by name: 0 `SRC_MAC_REPLACE`, 1 `VLAN_ADD`, 2 `TCPCHKSUM_REPLACE`,
3 `VLAN_REPLACE`, 5 `DONT_FREE_BUFFER`, 6 `IPCHKSUM_REPLACE`.

So the value 64 that the firmware puts into `act_phyno` for `HIF_CTRL_TX_CHECKSUM` is action
bit 2, **`TCPCHKSUM_REPLACE`** - what this text called "bit 6 of the flags byte" above is bit 6
of the byte, not of the action field. `IPCHKSUM_REPLACE` would be `0x40` in the *queue* byte,
and `tx_hdr_add` writes only the queue number there on this path. Read with these names, the
firmware asks the hardware for the transport checksum only and never for the IPv4 header
checksum: that fits everything else found - Linux hands over frames with a valid IPv4 header
checksum, the TSO path recomputes it in firmware for every segment, and the paths where the
firmware leaves an outer IPv4 checksum at 0 (tunnels, README item list) get no help unless the
GPI rewrites every frame on its own, which is what board test 1 asks. Whether "TCP" in the
name covers UDP is not stated; UDP from the NAS works on the board with the same request bit.

## 3. TSO (`HIF_CTRL_TX_TSO` bit 3, `_TSO6` bit 4, `_TSO_END` bit 5)

> **CORRECTION (2026-12-01) — the "firmware does not segment / not worth it" conclusion below is RETRACTED, disproven by hardware.**
> This section's model was built **only on the listing interpreter**; no TSO frame was ever sent
> to the real firmware (the section says so itself). Later, PR **symops/MCG1-6.18 #16**
> (`net: pfe: TSO, scatter-gather, BQL`) wired up this hardware-TSO path on a real WD My Cloud Gen1
> and measured **+45 % TX throughput** (516 → 751 Mbit/s) with the softirq load dropping ~4×
> (`ksoftirqd` 99 % → a few %). That saving is only possible if segmentation genuinely moved off
> the CPU onto the PFE — i.e. **the firmware does replicate the header and segment from a single
> submission**, contrary to the "does not segment / host submits one finished segment per frame"
> claim below. The #16 design maps the header once and submits one super-frame + a 12-byte
> `hif_tso_hdr` per segment; its own comment confirms "for every segment it repeats the
> Ethernet/IP/TCP header."
>
> **What stands vs. what is retracted.** The **field-layout table** (the five little-endian fields
> + control bits) is *confirmed* — #16's independent implementation uses exactly it. **Retracted**
> are (a) "the firmware does not segment" and (b) "hardware TSO is not worth it / keep software
> GSO": the interpreter work missed a segmentation mode the silicon has. Two field-level caveats
> this section already flagged held up as the fragile spots and were raised on #16: IPv6 `ip_len`
> (caveat 2 — #16 includes the IPv6 header length, likely wrong for the payload-length field) and
> `TSO_END`/FIN-PSH (#16 never sets bit 5). See the #16 review.

**Why this section matters for the driver.** The 6.18 driver does not use this hardware TSO
path: its own comment (`pfe_eth.c`, `pfe_eth_probe_gem()`) says it falls back to software GSO
because "the exact field semantics (byte order and units of `ip_off`/`ip_id`/`ip_len`/
`tcp_off`/`tcp_seq`) aren't confirmed anywhere accessible right now, and guessing wrong there
risks silently corrupting TCP streams ... Revive the hardware path once that firmware protocol
is actually confirmed." The table below is exactly that confirmation, read from the class image
and checked against it over 241 random TSO segments with no difference: the five fields are
little-endian, with the meanings given, and they match `struct hif_tso_hdr` in `pfe_hif.h`
field for field (the struct was already declared; only its semantics were unknown).

**[RETRACTED 2026-12-01 — disproven on hardware by PR #16; see the correction box at the top of §3.]**
**But wiring it up is not worth it, and this resolves the standing "implement TSO later" item in
the negative.** The firmware does not segment (next subsection): the host still submits one
finished segment per frame, exactly as the driver's current software GSO already does. All the
`hif_tso_hdr` path would offload is the per-segment header fix-up - `ip.id`, `ip.tot_len`, the
IPv4 header checksum, `tcp.seq`, the FIN/PSH clear - which `skb_gso_segment()` already does on
the host for free, and the TCP/UDP checksum is already offloaded by `HIF_CTRL_TX_CHECKSUM`
(the class PE). So the firmware's "TSO" is header patching, not segmentation offload; replacing
the working software-GSO path with it adds the `hif_tso_hdr` bookkeeping for no real saving.
The semantics are documented here in case a future need arises, but the current driver design
(software GSO + checksum offload) is the right one and should stay.


### What the firmware does

For a frame from the host with bit 3 or bit 4 set, 12 more bytes follow `hif_hdr`
(`struct hif_tso_hdr` minus its embedded `hif_hdr`), all little-endian:

| Field | Meaning as used by the firmware |
|---|---|
| `ip_off` (u16) | offset of the IP header from the start of the frame |
| `ip_id` (u16) | written to `ip.id` (IPv4 only) |
| `ip_len` (u16) | written to `ip.tot_len` (IPv4) or to the IPv6 payload-length field |
| `tcp_off` (u16) | offset of the TCP header from the start of the frame |
| `tcp_seq` (u32) | written to `tcp.seq` |

Per frame: IPv4 — `id` and `tot_len` are replaced and the header checksum is recomputed over
`ihl` words; IPv6 — only the payload length is replaced. Then `tcp.seq` is replaced, and unless
bit 5 (`TSO_END`) is set, FIN and PSH are cleared in the TCP flags (`flags &= 0xfff6`). After
that the frame continues like any other host frame (to a port, or through classification for
client 3).

**The firmware does not segment.** Each submitted frame is one finished segment: complete L2,
IP and TCP headers followed by that segment's payload. What the host saves is patching the IP
id / length / checksum, the sequence number and the flags per segment; it can send the same
header bytes every time and describe the differences in the 12-byte header.

The firmware does not write the TCP checksum on this path. With bit 2 set as well, the
checksum is inserted further down as in section 2.

### What a driver would have to do

For each segment: `hif_hdr` with bits 3 (or 4), 2 and — on the last one — 5; the 12-byte
header; the headers of the original skb; the segment's payload. The payload does not have to
be copied if the driver can submit a frame as several buffers; that part is a property of the
HIF block and the driver's descriptor handling, not of this firmware, and was not studied here.

### Open before anyone writes this

1. **The L4 checksum seed.** Linux leaves a pseudo-header sum in `tcp.check` that includes the
   L4 length. With one shared header copy, that length is wrong for every segment but possibly
   the last. Whether that matters depends on the unknown in section 2. A safe first
   implementation writes a per-segment seed (or zero, if tests show the hardware ignores it). The board test that settles it is `tools/mcg1-diag/tx-csum-probe.py`: if its frame 4 (a
   deliberately wrong UDP checksum, no checksum requested) arrives correct on the peer, the GEM
   regenerates L4 checksums for every frame and the seed is irrelevant, so hardware TSO can send
   any seed.
2. **IPv6 `ip_len`** is taken as the payload length verbatim; extension headers are the
   host's business.
3. **Run on the listing interpreter, not on hardware (2026-11-11, `../listing_tso.py`).** 120
   random sends (IPv4 and IPv6, with and without a VLAN tag, 2-4 segments each, 361 segments)
   were submitted exactly as described above - the same header copy every time (whole-packet
   length, first id, first sequence number, original FIN/PSH) plus the 12-byte header - and
   every frame the firmware hands on equals the segment cut independently by the usual rules
   (id + k, per-segment length, valid IPv4 header checksum, seq + k·mss, FIN/PSH only on the
   segment sent with `TSO_END`), the TCP checksum field aside: it is left as submitted in 361 of
   361. Port and queue bytes are taken from the `hif_hdr`, and the checksum-request flag follows
   control bit 2. Offsets count from the start of the Ethernet frame, so a VLAN tag just adds 4
   to both. So the description in this section is what the decoded code does. Still true: no TSO
   frame has ever been sent to this firmware by the 6.18 driver. The driver currently does software GSO (hardware-confirmed, about +18%
   throughput); hardware TSO would mainly save the per-segment linearisation and header work.
4. **Re-expressed in C and compared (2026-11-11, `class_min_model.c`, `../listing_class_model.py`).**
   The same rules written as about 35 lines of C in `class_min_rx_host` give byte-identical PBUF
   memory, DDR contents and register writes to the decoded code in 241 of 241 random TSO
   segments (IPv4 and IPv6, with and without a VLAN tag, with and without `TSO_END`, payloads of
   0 to 1400 bytes). Note what this means for a driver: the firmware does **not** cut a large
   send into segments. The host submits every segment itself, each with a full copy of the
   headers and its own 12-byte description; the firmware only fixes five header fields. The
   kernel's generic helpers (`tso_start()`, `tso_build_hdr()`, `tso_build_data()` in
   `net/core/tso.c`) do the same header work on the host with no dependence on this firmware
   path, so the gain over them is at most those five field updates per segment.

## 4. LRO (receive aggregation in the class PE)

### Switch

`lro_enable` is one byte at DMEM address `0x1578` of the class PE, in the section the host
shares (`.dmem_sh`). The firmware only reads it (two places: the scheduler loop, which then
calls `lro_timer_cb` every pass, and `M_IPV4_process_packet`); nothing in the image writes it,
so it is the host's to set. `lro_init` runs from `class_init` regardless.

### Which packets

Only IPv4 TCP with **no fast-path connection entry and no socket** — i.e. traffic terminating
on the host — and only segments with: payload present, IP header of 20 bytes, ECN field not 3,
ACK set and none of SYN/RST/URG/ECE/CWR, and a TCP data offset of 5 (as decoded; see the LRO
section for the one-value caveat). Two flows at a time (`lro_table[2]`).

### What the host receives

An aggregate is flushed (on FIN/PSH, sequence break, size limits, or after 30 000 timer cycles
idle) as up to four pieces, each a separate frame to the host:

- `hif_hdr.client_id` = the original input port, `hif_hdr.qNo` = 2 (the frame was marked with
  flag `0x400`, which also selects output queue 5 towards the host port instead of the
  per-port queues 6-12);
- control word: `lro_pe_id` (`pe_id << 16`), plus `HIF_CTRL_RX_CONTINUED` (bit 1) on every
  piece but the last, plus `HIF_CTRL_RX_CHECKSUMMED` when the first packet had it;
- **the first piece only** carries a 4-byte extra header, announced by `0x04` in bits 31-24:
  `struct hif_lro_hdr { u16 data_offset; u16 mss; }` — offset of the TCP payload from the start
  of the frame, and the largest segment payload seen;
- piece 0 is the first packet as received, headers included, followed by the appended payloads
  of later packets; pieces 1-3 are payload only. A piece can be up to `0x3fe0` bytes and then
  spans several 2048-byte BMU2 buffers linked through their first word.

Before flushing, the firmware rewrites in the first packet's headers: IP total length and IP
header checksum, TCP ack, window and flags. **The TCP checksum is left as received** (it no
longer matches); the host is expected to trust `CHECKSUMMED`.

### What a driver would need

Multi-descriptor receive with `CONTINUED` reassembly (the driver has the flag and a
`rx_ctrl >> 24` extra-header skip, but states that page-mode / LRO receive was dropped),
receive buffers and a client queue 2 sized for 16 KiB pieces, and GRO-style metadata from
`hif_lro_hdr` (`gso_size = mss`). The 6.18 driver already does software GRO
(hardware-confirmed), so the gain would be the per-packet cost in the class PE and HIF, not
something the host stack lacks.

### Properties worth knowing before enabling it

- Aggregation ramps up slowly: at most `lcount / 128` packets per aggregate, where `lcount`
  counts packets of the flow since the slot was taken — the first 127 packets of a flow are
  each flushed alone.
- Timestamps defeat it if the data-offset reading is right (Linux peers send data offset 8).
- The payload length is computed from the buffer length, not from `ip.tot_len`.

None of section 4 has been run on hardware.

## Addendum (2026-11-11): where the checksum request comes from, by execution

The request bit travels `HIF control word bit 2` → `M_RX_process_packet` host branch sets 0x0100
in the flags halfword at `mtd+16` (`module_Rx.c:456-457`; the only setter in the image) →
`M_PKT_TX_process_packet` (`module_tx.c:179-180`) turns it into 0x40 for `tx_hdr_add` → bit 6 of
the TX header's action byte. Run on the listing interpreter (`../listing_natpt.py`): flags 0 →
action 0x00, flags 0x0100 → action 0x40. Consequence: only packets that come from the host with
the flag get a hardware checksum; firmware-originated or firmware-rewritten packets (NAT-PT, RTP
relay) never do.

### LRO timing, executed (2026-11-11, `../listing_lro_timer.py`)

`lro_timer_cb` was run against a clock modelled as the firmware needs it (`pe_register_map.md`,
the timer block), with each packet carrying the time stamp `M_RX_process_packet` would give it.
One flow, segments 1000 cycles apart, until 300 bytes were held in an open aggregate; then the
idle time was bisected:

| event | idle time since the last segment | at 250 MHz |
|---|---|---|
| held segments are flushed to the host | more than 30 000 cycles (first at 30 001) | 120 µs |
| the session is released | more than 12 500 000 cycles (first at 12 500 001) | 50 ms |

Both thresholds are the same when the wait runs across a reload of the cycle counter (checked
for the release; `cycles_diff` adds the period when the newer value is the smaller one). For a
driver this bounds the extra latency LRO can add to the last segments of a burst: 120 µs plus
one scheduler pass. Not on hardware: LRO has never been enabled on the board.

## 5. What the host receives, by kind of frame (2026-11-11)

The state the 6.18 driver leaves the class PE in: no connection, bridge, VLAN, PPPoE or
multicast entries, `class_init` defaults. Every row is in `class_min_model.c` and identical to
the decoded code in the differential test (`../listing_class_model.py`, 2800 of 2800 states);
nothing here has been observed on the board. "For us" means the hardware parser set its IP
bits; what makes it do so is not in the images.

Defaults read from the image after `class_init` (all three live in the host-shared section, so
a host could change them): `DSCP_to_Q[0]` = 0 and `DSCP_to_Q[1 … 63]` = 3; `CTRL_to_Q` = 3;
`g_qos_enable` = 0 for the three ports.

| frame from a GEM port | path in the firmware | queue class | reaches the host as |
|---|---|---|---|
| ARP, EAPOL, PPPoE discovery, PPP LCP / PAP / CHAP / IPCP | bridge miss | `CTRL_to_Q` (3) | whole frame |
| any other frame without the parser's IP bits | bridge miss | 0 | whole frame |
| IPv4 for us | `M_IPV4_process_packet` | `DSCP_to_Q[DSCP]`: 0 for DSCP 0, else 3 | cut to the IPv4 total length (link padding removed) |
| IPv4 ESP / AH for us | `M_IPS_IN_process_packet`, no SA | 0 | cut to the IPv4 total length |
| IPv6 for us (extension headers included) | `M_IPV6_process_packet` | `DSCP_to_Q[traffic class >> 2]` | whole frame |
| IP for us behind a VLAN tag | `M_VLAN_process_packet`, miss | the tag's 802.1p priority | whole frame, tag included |
| IP for us in a PPPoE session | `M_PPPOE_process_packet`, miss | 0 | whole frame |
| IPv4 multicast (IGMP too) | `M_MC4_process_packet`, miss | `DSCP_to_Q[DSCP]` | whole frame |
| IPv6 multicast, well-known group (`ff0x::`) | `M_MC6_process_packet`, no lookup | `DSCP_to_Q[…]` | whole frame |
| IPv6 multicast, transient group (`ff1x::`) | `M_MC6_process_packet`, miss | - | **not at all** (dropped, drop counter) unless `FG_g_mc6_mode` is set |
| frame with receive status bits `0x10010000` | `M_RX_process_packet` | - | **not at all** (dropped, drop counter) |
| frame with parser bit `0x40000000` | bridge miss | as a non-IP frame | whole frame, never marked "checksum verified" |

How the queue class shows up: the unit goes to TMU 3 on queue 6 / 8 / 10 for input port
0 / 1 / 2, one higher (7 / 9 / 11) when the class is not 0; and `hif_hdr.qNo` carries the lowest
bit of the class. `HIF_CTRL_RX_CHECKSUMMED` is set unless one of the parser's two top bits is
set. A unit shorter than 60 bytes is padded with zeros to 60.
`hif_hdr.qNo` = 2, the third receive queue the driver creates, is used by the firmware for LRO
aggregates only (section 4; TMU-3 queue 5), so with LRO off nothing ever arrives there.

Read as a whole: by default the firmware already gives the host two receive classes per port -
best-effort IP (DSCP 0) and unknown protocols in the lower one; ARP, EAPOL, PPP control and
every IP packet with a non-zero DSCP in the higher one. The 6.18 driver does use the byte: it
puts each unit into the client receive queue numbered `qNo` (0 or 1 of the three it creates,
`pfe_hif.c`) and drains whichever queue was indicated from the one shared NAPI poll, without any
priority between them. So today the class only decides which of two software queues a frame
passes through; frames of one flow keep their order (same DSCP, same queue).

**While buffers are short** the table above does not apply to most traffic. Before anything else
`M_RX_process_packet` reads the two free-buffer counters (`0xc1020020`: BMU1, `0xc1020024`:
BMU2). If the first is below 64 or the second below 128 (`icctab`, host-shared), every frame
from a GEM port is freed and counted as dropped unless it is protected: ARP, PPPoE discovery,
EAPOL, a PPPoE session frame that carries neither IPv4 nor IPv6, and IP protocols 1, 2 and 58
(ICMP, IGMP, ICMPv6, also behind VLAN tags, PPPoE and IPv6 extension headers). TCP and UDP are
not protected by default. One quirk as coded: IPv6 carried directly in IPv4 (protocol 41) gets
the inner answer inverted - protected when the inner packet is not, and the other way round.
In the model and the differential test (150 frames dropped, 55 protected ones passed, all
identical). Whether the pools of this board ever get that low is `hardware_tests_pending.md`,
item 4; if they do, the symptom on the host is plain loss of TCP/UDP at receive with ping still
answering, and a rising drop counter in the class PE's `pe_status`.

*The thresholds against the sizes the 6.18 driver programs* (constants from `pfe_mod.h`,
`pfe_hif.h`, `pfe_hw_lib.c`; the reasoning about who holds which buffer is an inference, not
something read from the images):

| | size | the firmware starts dropping when |
|---|---|---|
| BMU1 (128-byte local-memory buffers) | 256 | fewer than 64 are free, i.e. more than 192 in use |
| BMU2 (2048-byte DDR buffers) | 3840 | fewer than 128 are free, i.e. more than 3712 in use |
| TMU tail drop, per queue | 511 packets (all TMU-3 queues, GEM queues 0-7), 255 (GEM queues 8-15); 31 only for chip revision 0, and this board reads 1 | - |
| HIF receive ring | 256 descriptors | - |

(The driver also programs `CLASS_MAX_BUF_CNT` = 24 and `CLASS_AFULL_THRES` = 23 in the classifier block,
which by their names cap the frames held for the class PEs at 24 - far below the 190 that would
reach the BMU1 threshold.) A frame waiting for the class PE occupies a BMU1 buffer; a frame the class PE has passed on sits
in a BMU2 buffer in a TMU queue or with the host. So the BMU1 limit is reached only if about
190 frames are waiting for the class PE at once - an input rate above what the class PE can
classify. The BMU2 limit needs about 3700 frames parked behind it: with the six TMU-3 queues the
default paths use (6 to 11, 511 each) plus the receive ring that is at most 3322 towards a host
that has stopped reading, so receive traffic alone stays below the limit by a few hundred
buffers, and it is reached only when frames from the host are queued towards slow GEM ports
at the same time. With these sizes congestion control is therefore an overload mechanism of last
resort, not something ordinary traffic meets; item 4 of `hardware_tests_pending.md` would
confirm it by sampling the two BMU counters during a flood.

## 6. What the firmware does with a unit from the host (2026-11-11)

The other direction, same footing as section 5: every row is in `class_min_model.c`
(`class_min_rx_host`) and identical to the decoded code in the differential test (about 800
host units among the 2800 states, 241 of them TSO segments); not observed on the board.

| in the `hif_hdr` | the class PE |
|---|---|
| `client_id` 0, 1, 2 | sends the frame behind the header to that GEM port's TMU, bytes unchanged |
| `client_id` above 5 | frees the unit and counts a drop |
| `client_id` 3, 4, 5 | other paths (the host-side ports, UTIL); not used by the 6.18 driver, not modelled |
| `qNo` | **ignored** while `g_qos_enable[port]` is 0 (the default): the unit goes to TMU queue 0. With the byte set to 1 the TMU queue is `qNo` |
| `HIF_CTRL_TX_CHECKSUM` (bit 2) | sets the `TCPCHKSUM_REPLACE` action bit in the transmit header (0x40 in `act_phyno`): the hardware is asked to insert the transport checksum |
| `HIF_CTRL_TX_TSO` / `_TSO6` / `_TSO_END` (bits 3, 4, 5) | per-segment header fix-up, section 3 |
| `HIF_CTRL_TX_IPSEC_OUT` (bit 7) | outbound IPsec with two SA handles behind the header; not modelled |
| every other bit of the control word (bits 0, 1, 6, 8-15 and all of `client_ctrl1`) | no effect for `client_id` 0-2 (random values in the test, 2800 of 2800 identical); `HIF_CTRL_TX_OWN_MAC` (bit 6) is read only on the `client_id` 3 path |

Two consequences for the driver as it is:

- It sends everything with one fixed queue number (`PFE_ETH_TXQ`), and the firmware would ignore
  any other value anyway. On the wire side each GEM TMU serves its 16 queues in strict priority
  15 → 0 (`tmu_behaviour.md`), so transmit priorities are available at the cost of one byte
  written to host-shared PE memory per port (`g_qos_enable`) and a queue number per packet -
  `hardware_tests_pending.md`, item 6.
- The frame is not padded, not length-checked and not parsed on this path. Whatever the host
  hands over goes to the GEM as it is; minimum frame size is the MAC's business.
