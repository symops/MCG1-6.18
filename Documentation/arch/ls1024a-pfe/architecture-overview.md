# PFE data path at a glance: blocks, hand-offs and the record at each hand-off

Written 2026-11-11 as a map for a new reader. Every line points to where the detail and the
evidence are; nothing here is new. Names in `code font` are either DWARF members of the
firmware images or identifiers of the GPL host driver. "Driver" = `drivers/net/ethernet/
freescale/pfe/` in the kernel tree. Nothing was run on hardware for this note.

## Processors

| PE id | Image | Role |
|---|---|---|
| 0-5 | `class_c2000.elf` (six instances) | classify and forward each received packet |
| 6-8 | `tmu_c2000.elf` | queue selection for the three GEM ports |
| 9 | `tmu_c2000.elf` | queue selection for "port 3": host, HIF_NOCPY and the UTIL PE |
| 10 | `util_c2000.elf` | IPsec through the crypto engine, RTP relay and statistics, voice player, IPv4 reassembly (not reachable in this build) |

The six class PEs share nothing but the host-written tables; per-PE counters exist where they
would collide (`_tL2Bridge_entry.total_packets_transmitted[6]`).

## One packet, receive to transmit

1. **Into a class PE.** Hardware puts the first 112 bytes in the PE's DMEM window and the whole
   frame in a 2048-byte DDR buffer (BMU2), preceded by `class_rx_hdr_t { next_ptr, length,
   phyno, status, status2 }` and a parser block `_hwparse_t` (`parseFlags`, `vlanid`, flow
   `hash`). `phyno`: 0-2 a GEM port, 3 the host, 4 MSP, bit 15 a packet coming back from UTIL.
   → `class_behaviour.md`, `M_RX_process_packet`.
2. **Working state.** `tMetadata` (56 bytes): `length`, `offset`, `data`, `input_port`,
   `output_port`, `queue`, `flags`, and a 12-byte `priv` union with one view per module
   (`sec`, `socket`, `mcast`, `tnl`, `frag`, `lro`, `input`).
3. **Lookup.** Tables are built by the host and only read here: connection entries
   `_tCtEntry` (with the reply-direction `twin_*` fields and the QoS bit-fields), bridge
   `_tL2Bridge_entry`, VLAN, PPPoE, multicast `_tMC4Entry` / `_tMC6Entry` (up to four
   `MCListener`), tunnels, SAs, sockets. → `host_shared_variables.md` for the table roots and
   who writes what.
4. **Out of the class PE**, one of:
   - *to a port*: 6-byte `class_tx_hdr_t { start_data_off, start_buf_off, pkt_length,
     act_phyno, queueno }` in front of the frame, and a `class_tx_desc_t { num_cpy, dma_len,
     src_addr, dst_addr }` telling the hardware what to copy from the DMEM window; or, for
     frames built elsewhere, an 8-byte `tmu_tx_hdr_t { pkt_ptr, phyno, queueno, len }` written to
     `TMU_PHY_INQ_PKTPTR/PKTINFO`. Bit 6 of `act_phyno` asks for transmit checksums.
   - *to the host*: the same, on port 3, with `struct hif_hdr` (6 bytes, little-endian control
     word) prepended; extra 4 bytes for IPsec SA handles or `hif_lro_hdr`.
     → `host_offload_protocols.md`.
   - *to the UTIL PE*: `util_rx_hdr_t` (24 bytes: `mtd_flags`, `packet_type` = channel,
     `rcv_phyno`, `data_offset`, three `priv` words, `magic_num`) and port 3, queue 0-3.
5. **TMU.** The class/UTIL side only enqueues; a TMU PE picks the next queue
   (`M_QM_process_packet`: ready bits, shapers, schedulers) and reports it to the hardware.
   PE 9 serves three outputs, in the driver's PHY order: PHY 3 = host (queues 4-13, 15, under
   the one shaper), PHY 4 = HIF_NOCPY (queue 14), PHY 5 = UTIL (queues 0-3).
   → `tmu_behaviour.md`, "TMU 3: who is behind which queues".
6. **UTIL and back.** UTIL validates `magic_num`, dispatches by `packet_type` (0 IPsec in,
   1 IPsec out, 2 RTP, 6 reassembly), and returns the packet to a class PE with a 16-byte
   `lmem_trailer_t` (`packet_type`, `offset`, `mtd_flags`, then `ipsec_info_out` /
   `relay_info_out` / `frag_info_out`); the class PE sees it as `phyno` bit 15.
   → `util_behaviour.md`; both headers in `data_structures.md`.

## What the 6.18 driver actually exercises

The driver registers the ports (`phy_port[]`) and writes no table, no switch and no statistics
mask, so on this board only a thin slice of the class image runs:

1. `M_RX_process_packet` → `__M_RX_process_packet` (queue from the VLAN priority, if tagged)
   → `_M_Rx_put_channel` (`FG_ff_enable` is 1 by `class_init`).
2. Two ways to the host, both ending in `M_EXPT_process_packet`:
   - frames that are not IP, or not addressed to the port, go to `M_BRIDGE_process_packet`;
     bridging is off for every port (`L2bridge_enabled[port].enabled` = 0), so it takes its
     "miss" exit: `mtd.queue = CTRL_to_Q` (3 by default) for ARP, EAPOL, PPPoE discovery and
     the PPP control protocols, 0 for everything else;
   - IP frames for the port go to the protocol handler, which finds no connection entry, no
     socket and no group, and — `lro_enable` being 0 — sets `mtd.queue = DSCP_to_Q[dscp]`
     (0 for DSCP 0, 3 for any other value, by `pfe_expt_queue_init`).
     Checked per handler (2026-11-11): `M_IPV4_process_packet` and `M_IPV6_process_packet` use
     the DSCP of the header, `M_MC4/MC6_process_packet` the same on their to-host exit.
     `M_PPPOE_process_packet` is the exception: with no session entry it calls
     `M_EXPT_process_packet` without touching `mtd.queue` (the listing has no reference to
     `DSCP_to_Q` or `CTRL_to_Q` in that function), so PPPoE session frames keep the queue from
     the VLAN priority, 0 if untagged. `_M_Rx_no_ff`, the path used only when the host clears
     `FG_ff_enable`, has its own copy of the DSCP / control selection.

   `M_EXPT_process_packet` restores the frame start, prepends `struct hif_hdr` and picks the
   TMU queue 6 / 8 / 10 / 12 by input port, plus 1 when `mtd.queue` is non-zero →
   `M_PKT_TX_process_packet` → TMU port 3 → host. So on this board ARP and every packet with a
   non-zero DSCP travel to the host on the odd queues, which TMU 3 serves first, and arrive
   with `hif_hdr.qNo` = 1; best-effort traffic arrives with `qNo` = 0. The third value the
   firmware can produce, `qNo` = 2, is the "special" class used by LRO. That is the driver's
   `EMAC_RXQ_CNT` = 3: one client receive queue per value.
3. From the host: `M_RX_process_packet` with `phyno` 3 → `M_EXPT_rx_process_packet` → straight
   out of the addressed GEM port, with the checksum bit when the driver asked for it.

The UTIL image idles: no hand-off reaches it, its seven event slots hold `null_event_handler`
or handlers with empty lists, and its timers find nothing to do. Of the TMU image only the
dequeue loop runs, with the scheduler set-up the firmware gives itself:

- towards a GEM port (PEs 6-8, `tmu_gem_init`): two schedulers, queues 0-7 and 8-15. The class
  PE picks `q = 0` for a GEM port whenever `g_qos_enable[port]` is 0 — which it is, the driver
  never sets it — so everything the board transmits leaves through queue 0 of its port's TMU:
  one FIFO, no egress prioritisation, whatever `mtd.queue` said.
- towards the host (PE 9, `tmu3_init`): the priority split described above (odd queues on
  scheduler 2 before even queues on scheduler 1), under the one shaper. The "as coded"
defects listed in `README.md` therefore mostly sit in code this board does not execute today;
the ones that do are the TMU 3 length-charging value and the `chip_revision` gap.

## Host control

- Stop / start and memory copies: `sync_mbox`, `msg_mbox` in each image's `.dmem_sh`, found by
  symbol name. TMU takes two command bits instead of a copy; UTIL has one extra sub-command.
  → `host_control_protocol.md`.
- Switches the host writes directly: `gFpStatFeatureBitMask` (six bits, each gating named
  counters), `lro_enable`, `g_qos_enable[]`, five members of `gFppGlobals`, four of
  `gUtilGlobals`. → `host_shared_variables.md`.
- Offloads visible to the driver: transmit checksum (hardware, requested per frame), TSO (the
  firmware patches headers of pre-cut segments), LRO (class PE, two flows).
  → `host_offload_protocols.md`.

## How sure is each layer

| Layer | Basis |
|---|---|
| Instruction decoding | every one of 20 255 instructions fits the model (`grammar_audit.txt`) |
| What each function does | statement-level reading of all 237 functions; 138 early paragraphs re-checked, 20 slips fixed |
| Field names | the images' own DWARF; nine mask/shift expressions in the code fall exactly on DWARF bit-fields |
| Inter-PE and host protocols | writer code, reader code and type definitions agree; host side also against the driver and the public `fpp.h` |
| Executed on a model | 60 % of all instructions (tmu 100 % of reachable, class 66 %, util 49 %) run on an interpreter of the decoded listings with results checked against RFCs, IEEE 802.1Q, the GPL driver's structures or a C model - table below, `execution_coverage.md` |
| Behaviour on hardware | not tested (`hardware_tests_pending.md`); "as coded" remarks are collected in `README.md` |

## Verified by execution (2026-11-11)

`../listing_interp.py` executes the decoded listing text of an image on modelled memory (DMEM,
DDR) and modelled devices (EFET copy block, cycle counter, class RX/TX slots, BMU2 allocation,
TMU input register). `../run_all_listing_tests.py` runs 48 tests (a representative set below) in about fifteen
minutes. "Reference" is what the result is compared with; none of it comes from the firmware.

Three hand-written replacement images (`class_new.py`, `tmu_new.py`, `util_new.py`) reproduce
what the board needs from each original on this interpreter - memory, register writes and reads -
and build into loadable ELF files; see `class_replacement.md`, `tmu_replacement.md`,
`util_replacement.md`. None has run on hardware.

| What | Test | Reference | Result | Written up in |
|---|---|---|---|---|
| Whole TMU image: init, scheduling, mailbox commands, halts | `listing_diff.py` | `tmu_model.c`, a C re-expression | 20 scenarios, 0 differing lines of 1891 | `tmu_behaviour.md` |
| TMU queue service order | `listing_tmu_order.py` | - (measurement) | GEM: strict 15 → 0; TMU 3: four strict groups, round robin inside | `tmu_behaviour.md` |
| Checksum, copy, multiply, byte-swap helpers (class, util) | `listing_vectors.py` | RFC 1071, C library semantics | 20 functions x 200 vectors | `README.md` |
| VLAN / PPPoE encapsulators, MAC pair helpers, IPv6 pseudo-header | `listing_encap.py` | 802.1Q, RFC 2516, RFC 8200 | 14 checks x 300; pseudo-header adds `nexthdr << 8` | `README.md` |
| Class image from its entry: start-up, idle loop, PBUF slots | `listing_class_idle.py` | frame in = frame out | 8 of 8 frames; congestion control on by default | `class_behaviour.md` |
| UTIL image from its entry | `listing_util_idle.py` | - (measurement) | idle: one register poll + timekeeping | `util_behaviour.md` |
| GEM → host and host → GEM, the board's everyday path | `listing_rx_host.py` | the driver's `struct hif_hdr` | 33 + 432 frames intact; `qNo` ignored unless `g_qos_enable` | `README.md` |
| Host mailboxes (memory copy, stop/start) | `listing_ctrl.py` | the driver's `pe_request` / `pe_sync_stop` | 400 requests + handshake | `host_control_protocol.md` |
| TSO header patching | `listing_tso.py` | TCP segmentation rules | 361 segments | `host_offload_protocols.md` |
| LRO: sessions, ramp, buffer chains, host headers | `listing_lro.py` | TCP stream integrity, `hif_lro_hdr` | 3 scenarios, up to 3.1 MB | `lro_and_rtp_head.md` |
| IPv4 / IPv6 fast path: route, NAT, VLAN/PPPoE output, fragmentation, QoS marking | `listing_fastpath.py` | RFC 791, 1624, 2474, 8200, 802.1Q, 2516 | about 1000 flows, all right; IP id replaced, > 5 fragments dropped | `class_behaviour.md` |
| VLAN / PPPoE on the way in, PPPoE relay | `listing_l2in.py` | same | 240 frames | `class_behaviour.md` |
| L2 bridge | `listing_bridge.py` | 802.1Q bridging | 320 flows; defect 12 confirmed | `class_behaviour.md` |
| IPv4 / IPv6 multicast | `listing_mcast.py` | RFC 1112, RFC 2464 | 320 packets (fan-out played by the bench) | `class_behaviour.md` |
| Tunnels: 6in4 out, 4in6 out and in | `listing_tunnel.py` | RFC 4213, RFC 2473 | 480 flows; ECN 3 → 2, outer IPv4 checksum left 0, **IPv6 fragments malformed (80 of 80)** | `class_behaviour.md` |
| RTP relay across the PEs: class socket → UTIL → class, with SSRC / sequence / timestamp take-over | `listing_rtp.py` | UDP/IP validity, RTP stream continuity, the images' own `util_rx_hdr_t` | 120 + 60 + 40 packets, all right; both hand-off formats agree | `class_behaviour.md`, `util_behaviour.md` |
| UTIL IPv4 reassembly | `listing_frag_util.py` | RFC 791 | works only for two bare-IP fragments in order; never in the class PE's own format (moot: no sender in this build) | `util_behaviour.md` |
| Tunnel-mode IPsec (ESP), both directions, class → UTIL → crypto-engine model → UTIL → class | `listing_ipsec.py` | RFC 4301 header construction, RFC 4303 ESP (real AES-CBC / HMAC-SHA1 in the model) | 160 + 80 + 80 flows in tunnel mode and 80 in transport mode right; engine errors drop the packet; **outbound port and queue exchanged (defect 2)** | `class_behaviour.md`, `util_behaviour.md` |
| A C re-expression of the class PE as this board uses it (start-up, scheduler pass with mailboxes, GEM → host on seven paths, host → GEM incl. TSO segment patching) | `listing_class_model.py` | `class_min_model.c` | 2800 states, PBUF memory / DDR / mailboxes / counters / register writes identical | `README.md` |
| The rest of the TMU image: bit-index helpers, `handle_exception` | `listing_tmu_rest.py` | plain arithmetic (bit index of a mask) | 1280 inputs each; `pe_status` ends as "STOP" + cause code | `tmu_behaviour.md` |
| TMU self-stops (`0xdead01nn`, `0xdead02ss`) unreachable in the default tables | `listing_tmu_selfstop.py` | the tables `tmu_init` builds | 4928 offers, 4 TMUs × `chip_revision` 0/1, no stop | `tmu_behaviour.md` |
| A C re-expression of the idle UTIL PE (start-up, heartbeat, copy requests, stop handshake) | `listing_util_model.py` | `util_min_model.c` | 2594 steps, host-visible state identical | `util_behaviour.md` |
| Value range of the PE cycle counter implied by the time arithmetic | `listing_timer_range.py` | true elapsed cycles / 250 000 | 3 periods: exact for `~P`…`0xffffffff`, 2.7× wrong for `0`…`P-1` | `pe_register_map.md` |
| LRO flush and session release times | `listing_lro_timer.py` | bisection on the idle time, realistic clock | flush after 30 000 cycles (120 µs), release after 12 500 000 (50 ms), also across a counter reload | `host_offload_protocols.md` |
| IPv4 reassembly time-out in the UTIL PE | `listing_frag_timeout.py` | realistic clock, lone first fragment | let go after 9-10 s; to the host by default, dropped and counted with `FG_IPv4fragExpiryDrop` | `util_behaviour.md` |
| NAT-PT, both directions | `listing_natpt.py` | RFC 768 / 793 checksums | headers right, **L4 checksum wrong in 1500 of 1500** | `README.md` |

Not executed: IPsec AH and SA bundles, EtherIP, the voice-buffer player. For those the statement-level reading is all there is.

What execution does not prove: the instruction table is shared by the listing and the
interpreter, so a mis-decoded opcode shows only where a reference would notice (it would have to
yield correct checksums, copies and headers by accident); the devices are models; nothing ran
on the board.
