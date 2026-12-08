# PFE firmware research — index

Reverse-engineering notes for the three packet-forwarding-engine firmware images of the
LS1024A / Comcerto 2000 SoC (WD My Cloud Gen1): `class_c2000.elf`, `tmu_c2000.elf`,
`util_c2000.elf`. Sources used: the firmware ELF files themselves (code, symbols, DWARF),
OpenOCD's `esirisc_regs.h`, the GNU `as`/`gcc` manuals, the community `c2000doc` notes and the
GPL host driver in the kernel tree (`drivers/net/ethernet/freescale/pfe/`). No vendor firmware
source was used. State: 2026-11-11.

## Read in this order

| File | What it is |
|---|---|
| `architecture_overview.md` | Start here: the processors, the path of one packet, the record at each hand-off, host control — one page of pointers into the documents below (2026-11-11). |
| `ISA_REFERENCE.md` | The eSi-RISC instruction encoding as decoded: registers, 16-bit table, leaders, addressing forms. |
| `ISA_FINDINGS.md` | Current state and dated findings (short); roadmap and status; withdrawn readings. |
| `tmu_behaviour.md` | What the TMU image does, all 15 functions, pseudo-code. |
| `class_behaviour.md` | What the class image does (139 functions): RX, demux, IPv4/IPv6, bridge, VLAN, PPPoE, tunnels, IPsec hand-off, multicast, NAT-PT, sockets/RTP, TX. |
| `util_behaviour.md` | What the UTIL image does (83 functions): IPsec through the crypto engine, IPv4 reassembly, RTP relay and statistics, voice player, timers. |
| `data_structures.md` | Field offsets per structure with references into the three documents, reconciliation notes, and the tables mapping positional names to DWARF member names and host-driver names. |
| `source_layout.md` | Original source-file names and the functions of each, from DWARF; tool chain (GNU C 4.6.1). |
| `pe_register_map.md` | Every hardware address that occurs as a literal in the three images, named from the GPL driver's headers: `0xc0000000 + X` is CBUS offset X (BMU1/BMU2 allocate and free, `TMU_PHY_INQ_PKTPTR`, `CLASS_INQ_PKTPTR`, the route-table registers - 8 of 8 land on a named register); `0xc1xxxxxx` is private to each kind of PE (timer block with the `CBUS_GPT` layout, EFET, class RX/TX slots, TMU shapers and schedulers). Regenerate with `../pe_register_map.py <kernel tree>`. |
| `execution_coverage.md` | Which instructions of the three images have been executed by the listing tests (`../run_all_listing_tests.py`, 48 tests, about 9 minutes; `LISTING_COV=<file>` records, `../listing_coverage.py <file>` reports): tmu 100 %, class 65 %, util 48 %, 60 % of 20 255 overall, with the lists of functions fully, partly and never executed. |
| `hardware_tests_pending.md` | The sixteen questions only the board can answer, each with a concrete test and what it needs. Several (1, 3, 4, 10, 11, 12, 13, 15) need no new kernel; scripts for them are in `tools/mcg1-diag/` with a one-page run sheet, `PFE-TESTS.md`. |
| `class_min_model.c` | The class PE as far as this board uses it, in portable C (about 540 lines): `class_min_init` (start-up register writes, "RUN "), `class_min_scheduler_pass` (heartbeat, the host's memory-copy request with its four result codes, the stop handshake, the slot poll), `class_min_rx_gem` (a frame from a GEM port to the host on the five paths the image takes after `class_init` with nothing configured: bridge miss, IPv4 handler, IPv6 handler, the VLAN and PPPoE handlers, which miss and pass the frame on untouched, and the two multicast handlers, of which the IPv6 one drops packets to "transient" groups) and `class_min_rx_host` (a unit from the host to its GEM port, or dropped for a client id above 5). `../listing_class_model.py` feeds the same random state to the model and to the decoded listing and compares PBUF memory, the DDR window, the mailboxes, the counters and the ordered register writes: **2800 of 2800 states identical** (2026-11-11), 800 of them whole scheduler passes; the start-up writes match as well. Together with `tmu_model.c` this is a complete, executable-checked description of what the two PEs that matter on this board do with the 6.18 driver (the UTIL PE only keeps time). TSO segments from the host are covered too (241 of the 2800 states: IPv4 id / total length / header checksum, IPv6 payload length, TCP sequence number, FIN and PSH cleared on all but the last segment; the TCP checksum is left alone). Ingress congestion control with the default tables is in the model as well (150 frames dropped and 55 protected ones passed in the test). Outside the model on purpose: the IPsec control bit, statistics, everything a host would have to configure. Models, not images: there is no eSi-RISC tool chain here and nothing has met hardware. |
| `tmu_model.c` | The TMU firmware re-expressed as portable C from `tmu_behaviour.md` (all 15 functions, DWARF structure names, register offsets as used by the code), with a self-test: `cc -DTMU_MODEL_SELFTEST tmu_model.c && ./a.out`. A model and a starting point for a replacement, not an image: there is no eSi-RISC tool chain here and it has not met hardware (2026-11-11). Checked against the decoded listing by `../listing_diff.py` (see `tmu_behaviour.md`, "Differential test"). |
| `pe_exception_dump.md` | What a PE leaves behind when it takes an exception: all vectors but reset lead to `__handle_exception`, which saves `EPC`/`ECAS`/`EID`/`ED` and `r0`-`r15` in the 80-byte `exception_dump` (class/util DMEM `0x1fa8`, tmu `0x0028`) and stops with `pe_status` = `"STOP"` + the faulting address. Static reading of the three images; `../pe_crash_decode.py` turns the two areas into a crash report (self-tested on synthetic records only). |
| `util_min_model.c` | The UTIL PE as this board uses it, in portable C (about 160 lines): `util_min_init` (five start-up register writes, "RUN "), `util_min_pass` (heartbeat, the host's memory-copy request with result codes 0/1/2/3, the stop test) and `util_min_stopped_turn` (the waiting loop while stopped). `../listing_util_model.py` compares what a host can observe - `pe_status`, both mailboxes, the copied bytes in DMEM and DDR, register writes - with the decoded listing: **2594 of 2594 steps identical** (2026-11-11). The software timers the original also runs (they touch only private memory when nothing is configured) and any pass with a packet in the input queue are outside the model. With `tmu_model.c` and `class_min_model.c` this completes the set: all three PEs, as the 6.18 driver uses them, exist as C checked against the decoded code. Models, not images; nothing has met hardware. |
| `../esi_asm.py`, `../asm_pairs.py` | Encoder for the instruction forms of the images (listing text → bytes) and its reference set. Round trip over all 20 255 instructions of the three images: **20 255 reproduced byte for byte** (2026-11-11); details at the end of `ISA_REFERENCE.md`. `../esi_as.py` adds labels and branch relaxation on top: all 237 functions, turned into symbolic source and assembled again, are identical to the images. `../esi_dis.py` is the matching decoder (bytes → listing text, 20 255 of 20 255), and `../esi_new_code.py` runs two hand-written routines through source → bytes → text → interpreter against the firmware's own functions. `../esi_image.py` decodes the complete code section of each image linearly, turns it into symbolic source and assembles it again: 57 284 bytes, identical. `../esi_elf.py` writes ELF files and models the driver's loader: the three images rebuilt from their sections, with the code regenerated from text, load to identical memories. |
| `tmu_replacement.md`, `../tmu_new.py` | A complete replacement for the TMU image written by hand in assembly from the documented behaviour (674 instructions against 913), built into an ELF file and compared with the original on the interpreter: every routine, and the whole image over about 9000 main-loop passes on three TMUs, with no difference in data memory, register writes or stopping. Never loaded into a PE. |
| `util_replacement.md`, `../util_new.py` | A replacement for the UTIL image in the scope this board uses (start-up, heartbeat, copy requests, stop handshake): 226 instructions against 8362, compared with the original over 2607 steps with no difference. Deliberately without IPsec, RTP and reassembly. Never loaded into a PE. |
| `class_replacement.md`, `../class_new.py` | A replacement for the class image in the scope this board uses (start-up, scheduler loop, copy requests, stop handshake, host units to the GEM ports with TSO patching, received frames to the host with queue classes, congestion control and drops): 837 instructions against 11 134, compared with the original over 2500 passes, 3000 host units and 4000 received frames with no difference. Without the fast path. Never loaded into a PE. |
| `register_footprint.md`, `../register_footprint.py` | Generated: every hardware register address the three images reach through an address constant (class 21, TMU 3, UTIL 20 direct ones, plus the constants used indirectly), with read/write, the functions, and the names of the GPL driver headers. A static reading of the listings (constant propagation over each function's control flow). |
| `dead_code.md`, `../dead_code.py` | Generated: functions nothing can reach (call graph with jumps between functions, offset-table references, stored addresses): class 29 functions / 1092 instructions (10 %), TMU none, UTIL 26 / 1007 (12 %). |
| `../replacement/class_new.s`, `tmu_new.s`, `util_new.s`, `../export_sources.py` | The three replacement images as flat assembly text (837, 674 and 226 instructions), one comment per routine. Exported from the `.py` files; the test `export_sources` assembles each file again and compares it with the code section of the image, byte for byte. |
| `host_offload_protocols.md` | For the host-driver author: TX checksum, TSO and LRO as the class firmware implements them, with the driver's names, what is hardware-confirmed and what is open (2026-11-11). |
| `host_shared_variables.md` | Generated by `shared_vars.py`: every variable in the host-shared sections of the three images (address, size, DWARF type, referencing functions) — the direct configuration surface a driver or a replacement firmware has to honour (2026-11-11). |
| `host_control_protocol.md` | Stop handshake and mailbox requests of the three PEs, firmware side next to the GPL driver's `pe_sync_stop()` / `pe_request()` / `tmu_pe_request()`, with the points where the two were checked against each other (2026-11-11). |

## Reference material (generated)

| File | Generated by | Content |
|---|---|---|
| `full_disassembly_lines.txt` | `gen_full_disassembly.py` → `annotate_listing.py` → `dwarf_lines.py --annotate` | Listing of all 237 functions with symbol names, resolved GOT words, rewritten 32-bit compounds and `@file:line` markers. `show_fn.py <fw:name=>` prints one function compactly. |
| `full_disassembly.txt`, `full_disassembly_annotated.txt` | same chain | Intermediate listings. |
| `grammar_audit.txt` | `grammar_audit.py` | Every instruction assigned to a production of the encoding model (20 255 instructions, 0 outside the model), with frequencies. |
| `dwarf_structs_{class,util,tmu}.txt` | `dwarf_structs.py` | All named structures with member offsets. `dwarf_struct_deep.py` expands one structure; `dwarf_struct_diff.py` compares two images (`dwarf_struct_diff_class_util.txt`). |
| `dwarf_globals.txt` | `globals_scan.py` | Every DWARF global (57 class / 11 TMU / 55 UTIL) with its DMEM/absolute address and type. Confirms every DMEM symbol address this research established by code-reading, with no discrepancies (see `host_shared_variables.md`). |
| `dwarf_enums.txt` | `enums_scan.py` | DWARF enumerations - symbolic names for the magic numbers (PE ids, egress/TMU/HIF port ids, `FPP_PROTO`, the `EVENTS` dispatch order, `TNL_MODE`, RTP/RTCP, ECN). Decoded in `data_structures.md`. |
| `dwarf_inlined.txt` | `inlined_scan.py` | The 188 compiler-inlined helper functions (185 with no top-level symbol: class 89 / TMU 6 / util 93) - the author's fine-grained source decomposition below the symbol table. Overview in `source_layout.md`. |
| `dwarf_inline_sigs.txt` | `inline_sigs.py` | C-style prototypes (return type + parameter names/types) of those helpers, 193 recovered. The directly reusable clean-room interface list; highlights and cross-confirmations in `source_layout.md`. |
| `coverage.md` | `coverage_report.py` | Which functions are named in the behaviour documents (237 / 237). |
| `reachability.txt` | `reach.py` | For every function: calls / jumps to it, its address in the GOT or other loaded data, or "UNREFERENCED". |
| `call_graph.txt`, `got_lit4_resolved_table_v2.txt` | earlier scripts | Call graph; resolved GOT literals. |
| `ISA_FINDINGS_LOG_ARCHIVE.md` | — | The full 12 000-line evidence log up to 2026-11-10, including withdrawn readings. Frozen. |



## Re-running the tools

The scripts contain the absolute path of the session directory they were written in, so they
do not run in place. `sh relocate.sh DEST` builds a working copy with the expected layout
(tools in `DEST/`, data and listings in `DEST/`, the three firmware ELF files
under `DEST/the vendor source tree/…/firmware/`) and rewrites the path. Then, in `DEST`:
`python3 gen_full_disassembly.py && python3 annotate_listing.py && python3 dwarf_lines.py --annotate
&& python3 grammar_audit.py && python3 coverage_report.py && python3 reach.py`. Needs python3
with pyelftools. Checked 2026-11-10: a relocated copy regenerates `full_disassembly_lines.txt`
byte for byte, with 237 functions, 20 255 instructions, 0 unmodelled, coverage 139/15/83 of
139/15/83, unreferenced 28/2/28. `python3 show_fn.py <image>:<function>=` prints one function.
The C models under sanitizers (done 2026-11-11, no report from either tool): the two differential
tests build their model with the flags in `MODEL_CFLAGS`, so
`LD_PRELOAD=$(gcc -print-file-name=libasan.so) ASAN_OPTIONS=detect_leaks=0 MODEL_CFLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all -g" python3 ../listing_class_model.py`
(and `../listing_util_model.py`) runs all 2800 / 2594 comparisons with AddressSanitizer and UBSan
watching the model; `tmu_model.c` is a program of its own
(`cc -DTMU_MODEL_SELFTEST -fsanitize=address,undefined tmu_model.c && ./a.out`). The set-up was
checked to catch a deliberate out-of-bounds write into the data-memory buffer and an oversized
shift.

## State of verification (2026-11-11)

* Instruction encoding: closed. 20 255 instructions, 0 outside the model; the last decoder fix
  fixes (`c0 ZZ` with bit 7 = `add r1, #k`; `e1 2X` sub-op 2 = `seths`) changed four listing lines.
* TMU: 15 of 15 functions read at statement level and verified against the final listing.
* Class (139 functions) and UTIL (83): every function is at statement level, the LRO code included (read 2026-11-10, evening;
  `class_behaviour.md`, LRO section); the three unaligned copy routines of UTIL are the class algorithms with their helpers expanded in line and were not transcribed a second time.
* Line-by-line re-check of the paragraphs written before the decoder was final: 138 checked,
  substantive slips found and fixed in 20. Paragraphs written after the final listing were
  written from it directly.
* Reachability (`reach.py` → `reachability.txt`): 13 class functions of substance have no
  reference in this build (items 13-15 below). An "as coded" remark about an unreferenced
  function does not affect traffic; such items are marked "moot".
* The head of `util:M_rtp_receive` was re-checked on 2026-11-10 (evening): one control-flow slip fixed (the 20th).
* Since 2026-11-11 a large part is also executed on a model: 60 % of all instructions (tmu 100 % of reachable,
  class 66 %, util 49 %) run on an interpreter of the decoded listings, 48 tests, results checked against RFCs, 802.1Q,
  the GPL driver's structures or a C model - overview table in `architecture_overview.md`
  ("Verified by execution"), numbers in `execution_coverage.md`. Execution confirmed defect items 2, 3, 8, 11,
  12 and 18 below and found three further "as coded" properties (IP id replaced when fragmenting, more than
  five fragments dropped, tunnel outer IPv4 checksum left 0).
* Three C models re-express what the board needs from the firmware and are compared with the decoded code
  state by state: `tmu_model.c` (the whole TMU image), `class_min_model.c` (every frame a GEM port or the
  host can deliver with nothing configured), `util_min_model.c` (the idle UTIL PE).
* Three hand-written replacement images (`class_new.py` 837, `tmu_new.py` 674, `util_new.py` 226 instructions)
  reproduce what the board needs from each original on the model - memory, register writes and reads - and are
  built into loadable ELF files. Never loaded on hardware. See `class_replacement.md`, `tmu_replacement.md`,
  `util_replacement.md`; class_new is additionally checked over every host-writable config byte its base paths
  read (DSCP, congestion-control tables, multicast mode) and every bit of the parser, status and host-header
  input words.
* Nothing here was run on hardware. The questions that need the board are listed, each with its test, in
  `hardware_tests_pending.md`.
## Things recorded "as coded" that look like defects of the original firmware (none verified on hardware)

1. UTIL IPsec descriptor builders reuse the byte-swapped first-segment length (`util_ipsec.c:465-467`); matters only across a 64 KiB boundary.
2. Outbound IPsec hand-off: the class PE and the UTIL PE disagree on the order of the saved output port and queue. **Confirmed by execution 2026-11-11 (`../listing_ipsec.py`): 80 of 80 encrypted packets are sent to PHY = the flow's queue number and queue = its port number.**
3. IPv4 reassembly: only two-fragment datagrams are reassembled; the successor-overlap test reads `tMetadata.offset` instead of `frag_info.offset` (`Module_ipv4frag.c:447`). (Moot in this build: the reassembly module never receives a packet, see item 14.) **Executed 2026-11-11 (`../listing_frag_util.py`): confirmed - three fragments and reversed pairs go to the host; and with the Ethernet header in front (the format the class PE would send) nothing is reassembled at all, because the header fields are read outside the 20-byte copy.**
4. The inline IPv6 extension-header walk that computes the unfragmentable length before `IPv6_fragment_packet` (`module_ipv6.h:229-250`) adds header lengths one header late; harmless where the header was just built (tunnel, NAT-PT). The header walk at the top of `M_IPV6_process_packet` does not lag.
5. 64-bit statistics counters are updated without carry in several places. **Confirmed by execution 2026-11-11 (`../probe_stat_carry.py`): `class_stats.total_bytes_received[port]` with the interface-statistics bit on - adding 346 bytes to a low word of `0xffffff00` wraps it to `0x5a` and leaves the high word at 0; so the per-port byte counter stops being right after ~4 GiB.**
6. IPsec pre-fragmentation (`M_ipsec_prefragment_outbound`, only with `FG_ipsec_pre_frag`): the fragmenters queue all fragments but the last directly for transmission, so only the last fragment is handed to the IPsec path; the earlier ones would leave unencrypted. The tunnel branch of `M_IPV4_process_packet` (fragment, then `M_TNL_OUT_process_packet` per fragment) has the same flaw.
7. Tunnel ingress match (`M_tnl4_match_ingress`): the two single-address matches do not test the tunnel's `state` bit. (Moot in this build: the function is unreferenced, see item 15.)
8. `ipv6_pseudoheader_checksum` adds `proto << 8` where the IPv4 helper (correctly, for a big-endian sum) adds `proto`; affects NAT-PT and RTP over IPv6 checksums. **Executed 2026-11-11 (`../listing_natpt.py`): in the NAT-PT IPv6→IPv4 direction every translated packet leaves the function with an invalid L4 checksum** — TCP off by exactly 255·6 = 1530 (this item alone), UDP off by a packet-dependent amount (this item plus a second slip: the UDP branch inverts both `udpheader_checksum` results, so it stores `H' + pseudo4 + (pseudo6' + H)` where a valid checksum needs the complement with the old-header term inverted). See "Executing the decoded listings".
9. `class:IPv6_send_rtp_packet`: the inline pseudo-header seed also adds `nexthdr << 8` (same form as item 8); the host branch indexes `DSCP_to_Q` with `sock->dscp` without excluding the "keep" value `0xffff`; the readdress branch moves the IPv6 header over extension headers without correcting `payload_len`. (Moot in this build: the function is unreferenced, see item 13.)
10. `class:_M_Rx_no_ff` (fast-forwarding disabled): with the parser's "VLAN tagged" bit the IP header is still taken at +14; for PPPoE/IPv6 the traffic class is read from the PPPoE header; the PPP protocol is read at a fixed buffer address. Affects only the choice of the host queue. **Confirmed by execution 2026-11-11 (`../probe_noff_vlan.py`): a VLAN-tagged IPv4 frame on the `_M_Rx_no_ff` path (fast-forward off) takes its DSCP queue from the tag byte at p+15, not the real IPv4 TOS at p+19 - the IP header is read at p+14, inside the tag. (Moot on this board: `FG_ff_enable` is never cleared.)**
11. `class:M_tnl_update_header`: an inner ECN value of 3 is written to the outer header as 2. **Confirmed by execution 2026-11-11 (`../listing_tunnel.py`); the same run shows the outer IPv4 header checksum left at 0 (`ip_fast_checksum_gen` returns 0), i.e. the hardware is expected to fill it in.**
12. `class:M_BRIDGE_process_packet`, second (destination-only) lookup: wildcard candidates are kept as pointers to the single scratch copy that later chain elements overwrite; correct only when the candidate is the last element of its hash chain. **Confirmed by execution 2026-11-11 (`../listing_bridge.py`): with an unrelated element behind the matching "any EtherType" entry, the frame leaves on the unrelated element's port.**
13. IPv6 leg of the RTP relay: `util:SOCKET6_send_rtp_packet` sends message type 2, which the class PE handles with the IPv4 routine (`M_IPV4_process_rtp_from_util` → `IPv4_send_rtp_packet`); `class:IPv6_send_rtp_packet` is linked but never referenced. The header field `half4` (L4 offset) is not written by the IPv6 sender either. Added 2026-11-11: the UTIL PE handles every socket with the IPv4 record layout (`_tSockEntry`, 200 bytes) although IPv6 sockets are `_tSock6Entry` (224 bytes, statistics at +88 instead of +64, take-over flag at +220 instead of +196); RTP statistics on an IPv6 ingress socket would be written over its `Daddr` tail, `route` and `route_id`.
14. UTIL IPv4 reassembly is cut off: `class:M_FRAG4_process_packet`, the only sender on class→UTIL channel 6, has no caller; the class PE sends every received fragment to the host.
15. Other unreferenced class functions (reachability census, `reachability.txt`): `M_tnl4_match_ingress` (no IPv4-outer tunnel ingress match in the fast path), `IPsec_Find_Natt_socket_v4/v6`, `M_bridge_find_l2/l3_flow_entry`, `M_vlan_br_encapsulate`, `get_if_type`, `M_expt_updateTnl`.
16. `tmu:tmu3_init`: the queue → scheduler-bit table is filled and then overwritten by a second loop through the same pointer, leaving `0x100` in all 16 words; this is the value written to `0xc1260060` after every dequeue on TMU 3. Added 2026-11-11: the DWARF name of the table is `q_len_masks`, and the two loops use bit ranges that fit "bits 0-7 scheduler, bits 8-17 shaper"; if the register tells the hardware which accounts to charge the packet length to, the code as built charges shaper 0 for every queue and no scheduler at all (inference, see `tmu_behaviour.md`).
17. `class:M_NATPT_process_packet` (reachable through `socket_output_channel[2]`): the translated packet is transmitted without an L2 header and without setting the output port; a socket DSCP value is written unshifted into the TOS byte / traffic class.
18. `class:IPv6_fragment_packet` (reachable from the tunnel, NAT-PT and IPsec pre-fragmentation paths): the fragment header is copied 8 bytes too high (onto the payload position), the per-fragment offset update goes to the intended slot which never gets the next-header byte and identification, the payload source offset is 8 too large, and middle fragments are 8 bytes too long — one confusion of "header length" with "header length + 8" in three places. Decoding checked against raw bytes. **Confirmed by execution 2026-11-11 (`../listing_tunnel.py`): 80 of 80 fragmented 4in6 packets come out with 8 stale bytes where the Fragment header belongs and without the first 8 bytes of the tunnelled packet; 0 of 80 are well-formed, so this is not a question for hardware any more.**

## Agreement with the GPL driver, and what this research offers it

Independent checks: the firmware behaviour read from the binaries agrees with the GPL host
driver and the public `fpp.h` header wherever the two describe the same thing - raising
confidence that the reading is right, since the two sources are unrelated.

- **`HIF_CTRL_*` control bits** (TX checksum, TSO/TSO6/TSO_END, IPSEC_OUT, OWN_MAC; RX
  CHECKSUMMED, WIFI_EXPT) - the bit meanings match `pfe_hif.h` (`host_control_protocol.md`).
- **Statistics switches and shaper units** - the six `gFpStatFeatureBitMask` bits and the
  packets-per-millisecond / bits unit of the host shapers match `fpp.h`
  (`host_control_protocol.md` section 4, `tmu_behaviour.md`).
- **RX checksum reporting** - `pfe_eth.c`: "GEM verifies IPv4/TCP/UDP checksums; the class PE
  reports the result as `HIF_CTRL_RX_CHECKSUMMED`" - matches the class image.
- **`phy_port[]` layout** - `pfe_eth.c` confirms five 16-byte records at `0x1610`
  (`GEM_PORTS(3) + MAX_WIFI_VAPS(2)`), the `itf`/`mac`/`id` field offsets, and that receive
  stays at 0 on hardware without the registration (answers hardware question 14; `class_replacement.md`).
- **`chip_revision` gate** - the test kernel's own comment states it as
  `if (chip_revision != 0 && !(port_ready & 1)) return;` for the GEM TMUs and names bit 29 of
  `0xc1260054` the port-ready status - the same condition this research found by execution
  (`tmu_behaviour.md`).

What the research gives the driver that the GPL side said it lacked:

- **Hardware TSO - the `hif_tso_hdr` semantics are confirmed and useful; the old "leave it as
  software GSO" conclusion is RETRACTED (disproven on hardware, 2026-12-01).** `pfe_eth.c` fell
  back to software GSO because the `hif_tso_hdr` field semantics "aren't confirmed anywhere
  accessible". `host_offload_protocols.md` section 3 is that confirmation (five little-endian
  fields, = `struct hif_tso_hdr` in `pfe_hif.h`, verified over 241 segments) - and it **stands**:
  PR symops/MCG1-6.18 #16 implements exactly this layout. What was **wrong** was the reasoning that
  followed it: this research concluded (interpreter-only, no TSO frame ever sent to the real
  firmware) that "the firmware does not segment" and so hardware TSO "saves nothing meaningful".
  PR #16 wired up the hardware path on a real board and measured **+45 % TX (516 → 751 Mbit/s)**
  with softirq load down ~4× - proof the firmware does move segmentation off the CPU. So the
  "implement TSO later" item is resolved **in the positive** (hardware TSO is worth it); only the
  field layout from this research carried over, plus two caveats flagged on #16 (IPv6 `ip_len`,
  `TSO_END`/FIN-PSH). See `host_offload_protocols.md` section 3 correction box.

- **The inline IPsec engine is identified.** The firmware's own DWARF names it
  (`struct _t_clp30_espah_regs`): the **Elliptic CLP-30 ESPAH** core, register file at base
  **`0x9a000000`** (pinned from the firmware's own code literals `0x9a000080/84` and the public AXI
  map's "IPSEC" region, not from DWARF - the field *names/offsets* are the DWARF part). Full register
  layout, outbound/inbound groups and SA-cache registers, in `util_behaviour.md`/`pe_register_map.md`.
  This is a **different engine** from the Synopsys SPAcc the Linux crypto driver
  (`drivers/crypto/ls1024a-spacc.c`) drives via AF_ALG: the AXI map lists `0x9a000000` "IPSEC" and
  `0x9b000000` "SPACC PDU" as separate regions, and the UTIL `dmem_ddt` type `elp_wqentry` ("elp" =
  Elliptic) corroborates it. So the firmware's IPsec offload path is fully mapped without needing the
  SPAcc driver.

## Reliability note

Paragraphs dated "2026-11-10" and marked "statement level" or "re-read" were written from the final listing (with source-line markers and DWARF names). Older paragraphs in the same documents were written earlier, from a listing that still mis-printed several addressing forms; a spot check of five of them found slips in two. Where a paragraph and the listing disagree, the listing (`full_disassembly_lines.txt`) is right.

19. LRO (`module_lro.c`, only when the host sets `lro_enable`): `lro_tcp_check` accepts a single TCP data offset (5 as decoded), so segments carrying the timestamp option are never aggregated; the payload length is taken from the buffer length rather than `ip.tot_len`; a flushed aggregate keeps the first segment's TCP checksum. Details in `host_offload_protocols.md`.

20. `class:M_RX_process_packet`, packets returned by UTIL: after the special case for type 7 the handler is called as `RXFromUtilChannel[trailer.packet_type](mtd)` with no range or null check. The table has seven entries (28 bytes of `.dmem_bss`) and `class_init` fills two, `[0]` (inbound IPsec) and `[2]` (RTP). Types 1, 3-6 would call address 0 and types above 7 read past the table. The UTIL image only ever sends 0, 2 and 7, so this is a robustness remark, reachable only with a damaged trailer (added 2026-11-11). The second function-pointer table has the same shape: `socket_output_channel[]` holds exactly three words in the image, `{ 0, M_RTP_RELAY_process_packet, M_NATPT_process_packet }`, and is indexed with the socket's `owner_type` (a 16-bit value the host writes). Both call sites refuse 0 (`free_packet`); neither refuses 3 and above. So `owner_type` 1 = RTP relay, 2 = NAT-PT, and any other non-zero value in a socket entry would call through whatever follows the table. Third of the kind, in UTIL: `M_Util_RX_process_packets` indexes `gCH_table[7]` with `util_rx_hdr_t.packet_type` unchecked (after the `magic_num` test). All 14 indirect calls of the three images are accounted for in `data_structures.md`.

## Gaps between the firmware's expectations and the 6.18 GPL driver (2026-11-11)

Not firmware defects: places where an image reads something only the host can supply and the
current driver does not supply it.

1. `tmu: g_qm_context.chip_revision` — gates the "port ready" test of the GEM TMUs; left 0 by
   the driver although the SoC reports revision 1 (`tmu_behaviour.md`).
2. `class: lro_enable`, `gFpStatFeatureBitMask` (all three images) — never written by the
   driver, so LRO and every statistics class are off; consistent with what the driver intends.
   For comparison, the driver's own source records how the stock WD system loaded the vendor
   module: `pfe lro_mode=1 tx_qos=1 alloc_on_init=1 disable_wifi_offload=1` (`pfe_hw.c`). So on
   the stock system LRO and the transmit queue selection were in use - the two firmware
   features the 6.18 driver leaves off (it does keep the related hardware bit `CLASS_TOE`).
3. Transmit: the firmware's TSO header path and the multi-queue selection (`mtd.queue`,
   `g_qos_enable[]`) are unused by the driver (`host_offload_protocols.md`).
4. `class: gFppGlobals.FG_g_mc6_mode` — 0 after `class_init` and never written by the driver:
   as coded, IPv6 multicast to a "transient" group (`ff1x::`) that misses the (empty) group table
   is dropped instead of going to the host (`class_behaviour.md`, "Multicast with nothing
   configured"; board test 11).
5. `tmu: shaper 0 of TMU 3` — `tmu3_init` leaves a rate limiter enabled on every queue towards
   the host; the driver neither configures nor disables it, and its rate cannot be read from
   the images (`tmu_behaviour.md`, last section; board test 12).
6. Control mailboxes (`sync_mbox`, `msg_mbox`) — implemented in all three images and in
   `pfe_ctrl.c`, but the driver has no caller for them, so no PE is ever stopped or queried
   that way (`host_control_protocol.md`, section 7).
7. Receive classes — the class PE already sorts host-bound frames into two classes per port
   (`hif_hdr.qNo` 0 / 1, TMU-3 queues 6-11, strict priority between them); the driver accepts
   both but treats them alike (`host_offload_protocols.md`, section 5).

**What the driver would have to write if a board test confirms one of these** (all through
mechanisms it already has: `get_elf_symbol_addr()` on the firmware file, `pe_dmem_write()`, and
for the TMU the so far unused `tmu_pe_request()`). There are six class PEs (ids 0-5), each with
its own copy of the data memory, so a class-side value has to be written to all six; four TMU
PEs (6-9), of which 9 is TMU 3; one UTIL PE (10).

| gap | write | to |
|---|---|---|
| 4, IPv6 multicast to transient groups | 32-bit 1 at `gFppGlobals` + 32 (`FG_g_mc6_mode`) | class PEs 0-5 |
| 3, transmit priorities | byte 1 at `g_qos_enable` + port, then a queue number 0-15 in `hif_hdr.qNo` of every packet (15 = most urgent) | class PEs 0-5 |
| 1, `chip_revision` | byte at `g_qm_context` + 3 | TMU PEs 6-8 (test kernel `tmu-chip-rev-switch` does this) |
| 5, the shaper towards the host | record 0 of `g_qm_cmd_info` (`enable`, `int_wt`, `frac_wt`, `clk_div`, `max_credit`), then `tmu_pe_request(ctrl, 9, 0x10)` | TMU PE 9 |

For the shaper two things are not known and need the board before anyone relies on it: the
unit of the rate (`tmu_behaviour.md`, last section), and what the hardware reports for a shaper
whose record has `enable` = 0 - the firmware then writes 0 to the shaper's control register, and
whether its "has credit" status bit then stays set (traffic flows) or clear (the host queues
stop) is not in the images.

## Closed on 2026-11-11

* TMU register `0xc1260008 + 4·q`: byte length of the packet just dequeued (from `tmu_stats.total_bytes_transmitted` in the TMU image's DWARF). `tmu_behaviour.md` now has a table of DWARF member names for `tQM_context`, the scheduler/shaper records and `tmu_stats`.

## Not described on purpose

Nothing. (`class:M_LRO_process_packet` and the LRO helpers were left out until the evening of
2026-11-10; they are now in `class_behaviour.md`, with the stand-alone note `lro_and_rtp_head.md`.)

The `memory_*.md` files are copies of the assistant's project notes (state, methodology pitfalls,
the TSO note for the host driver).

## Executing the decoded listings (2026-11-11)

`../listing_interp.py` runs the compact listing text of any of the three images on a fake DMEM
(loaded from the ELF) and a dictionary of hardware registers. It now knows every mnemonic that
occurs in the three images (tmu 858, util 8307, class 11090 instructions). Two tests use it:

| test | what is compared | result |
|---|---|---|
| `../listing_diff.py` | the TMU listing against `tmu_model.c`, 20 scenarios, full state dump (see `tmu_behaviour.md`, "Differential test") | 1891 lines, 0 differing |
| `../listing_vectors.py` | self-contained util and class functions against references that do not come from the firmware, 200 random vectors each | 20 functions, 0 disagreeing |

Functions covered by `listing_vectors.py`, in both images unless noted: `__mulsi3` (util; 32-bit
product), `__swab32` (class; byte swap), `checksum_partial(buf, len, sum)` (= `~fold`, 16 bits),
`checksum_partial_nofold` (unfolded sum; an odd last byte is the high byte of a word),
`ip_fast_checksum(hdr, ihl)` (RFC 1071 over `4*ihl` bytes), `udpheader_checksum(p, sum)` (four
words at `p` plus `sum`, folded and inverted), `pseudoheader_checksum(saddr, daddr, len, proto)`
(unfolded sum of the IPv4 pseudo-header), `memset`, `memcpy`, `memcpy_unaligned`,
`memcpy_aligned` (DMEM to DMEM, every alignment, guard bytes checked on both sides).

`../listing_encap.py` (class, 300 random vectors, 0 disagreeing) checks three functions against
headers built from the standards: `M_vlan_encapsulate(mtd, entry, ethertype, update_stats)` writes
the 802.1Q TCI (`PCP<<13 | VID`, PCP = bits 9-11 of the word at `mtd+16`, VID = u16 at `entry+12`)
and the encapsulated EtherType 4 bytes in front of the packet (the 0x8100 TPID is not written
here); `M_pppoe_encapsulate(mtd, entry, ethertype, update_stats)` writes the RFC 2516 session
header `11 00 | session id (entry+22) | length+2 | PPP protocol` with protocol 0x0057 for
EtherType 0x86dd and 0x0021 for everything else; `M_pppoe_update_length(mtd)` stores
`length - 20` at byte 18 of a complete frame. Both encapsulators move `mtd->offset` back and
`mtd->length` up by the header size, and count only when `update_stats` is set **and** the
feature bit is on in `gFpStatFeatureBitMask` (0x40 VLAN: packets at `entry+20`, bytes at
`entry+32/+36`, again 64-bit without carry; 0x08 PPPoE: packets at `entry+68`).

Added the same day to `listing_encap.py` (300 vectors each, 0 disagreeing):
`M_vlan_br_encapsulate(mtd, entry)` takes a complete Ethernet frame, moves the two MAC addresses
4 bytes back and writes `81 00 | TCI` after them - the result is the frame tagged as 802.1Q
prescribes; its counters depend on the feature bit only (no `update_stats` argument), the byte
counter wraps at 2^32 without carry (run across the boundary). `TESTEQ_MACADDR2(a, b)` returns 1
iff 12 bytes are equal, `COPY_MACADDR2(dst, src)` copies 12 bytes and nothing around them.
`ipv6_pseudoheader_checksum(saddr, daddr, len, nexthdr)`: executed, it returns exactly
`RFC 8200 pseudo-header sum + 255 * nexthdr` for every vector, i.e. the next-header value enters
as `nexthdr << 8`; after folding, 299 of 300 results differ from the standard sum (the one equal
case has `nexthdr` = 0). This confirms by execution item 8 of the probable defects of the original
listed above; all three call sites (`M_NATPT_process_packet`, with constants 17 and 6, and the
RTP-over-IPv6 sender) pass the protocol number unshifted. Whether a packet with a wrong checksum
really leaves the device depends on paths not run here.

`../listing_natpt.py` runs `class:M_NATPT_process_packet` end to end in the IPv6→IPv4 direction:
300 UDP and 300 TCP segments over IPv6, built here with correct checksums, are handed in; only the
two socket look-ups and the three exits (`M_PKT_TX_process_packet`, `M_EXPT_process_packet`,
`free_packet`) are Python stubs, the rest is the listing. All 600 packets go to
`M_PKT_TX_process_packet`. Correct in 600 of 600: new `offset`/`length`, the IPv4 header (0x45,
TOS = socket DSCP, total length, id 0, DF, TTL = hop limit, protocol, addresses from the peer
socket), its header checksum, the rewritten ports, the untouched payload, the queue byte.
**Valid L4 checksum: 0 of 600.** TCP: stored minus correct is 1530 = 255·6 in every packet, the
`nexthdr << 8` of `ipv6_pseudoheader_checksum` and nothing else. UDP: 299 distinct differences;
the stored value equals `fold(H' + pseudo4 + fold(pseudo6' + H))` in 300 of 300 (`H` = old UDP
header words with its checksum, `H'` = new header with a zero checksum, `pseudo6'` the IPv6
pseudo-header sum with `nexthdr << 8`) - the statement-level text in `class_behaviour.md` is
confirmed, and it is not a valid update: for a valid input `pseudo6 + H = -payload`, so the code
stores `H' + pseudo4 - payload (+ 255·17)` where UDP needs `-(H' + pseudo4 + payload)`. The TCP
branch has the inversions right (`checksum_partial` once on each side). So, as coded, this
direction of NAT-PT emits TCP and UDP segments a receiver would drop, unless something after
`M_PKT_TX_process_packet` recomputes the checksum (the class TX header has a checksum-request
bit; whether this path sets it was not followed here). Not hardware-verified.

The IPv4→IPv6 direction, run the same way (300 UDP, 300 UDP with a zero checksum, 300 TCP; the
peer socket supplies the addresses at `+52` (source) and `+36` (destination), the MTU at `+78`):
all 900 go to `M_PKT_TX_process_packet`; correct in 900 of 900 are `offset`/`length`, the IPv6
header (version 6, traffic class = the socket's DSCP value, flow label 0, payload length, next
header, hop limit = TTL, both addresses), the ports, the payload, the queue. **Valid L4 checksum:
0 of 900**, and the stored value equals the as-coded formula in 900 of 900:

| case | stored checksum | error |
|---|---|---|
| TCP | `~fold(H' + pseudo6' + ~fold(pseudo4 + H))` | exactly −1530 (= 255·6) in every packet: the pseudo-header slip only |
| UDP, checksum present | `fold(H' + pseudo6' + fold(pseudo4 + H))` | packet-dependent: the double inversion again |
| UDP, checksum 0 | `fold(H' + pseudo6' + fold(payload))` (the payload is summed with `checksum_partial`) | packet-dependent: the sum is stored without the final complement |

So neither direction of `M_NATPT_process_packet` produces a valid TCP or UDP checksum as coded.

**Is the hardware asked to redo the checksum? No.** `M_PKT_TX_process_packet` (`module_tx.c:179-180`)
passes 0x40 to `tx_hdr_add` iff bit 0x0100 of the flags halfword at `mtd+16` is set, and that
becomes bit 6 of the TX header's action byte (the checksum request, `host_offload_protocols.md`
section 2). A search of every store to `mtd+16` in the class image finds one place that sets
0x0100: the host branch of `M_RX_process_packet` (`module_Rx.c:456-457`, RX status 3), when the
HIF control word has bit 2 (`HIF_CTRL_TX_CHECKSUM`). The same function clears the word at the
start of every received packet, and `M_NATPT_process_packet` does not write it. Executed
(`listing_natpt.py`, last two lines): 50 translated packets sent through the real
`M_PKT_TX_process_packet` give action byte 0x00; with the flag forced to 0x0100 beforehand, 0x40.
So a packet that arrives on a GEM port and is translated leaves with the firmware's own L4
checksum, i.e. the invalid one. (Flags set elsewhere in that halfword: 0x0002 tunnel ingress,
0x0010 exception RX, 0x0080 MSP RX, 0x0200 and 0x0800 in the receive path, 0x0e00 priority
field writers - none of them is the request bit.)

`../listing_tso.py` runs the host branch of `class:M_RX_process_packet` with a TSO header:
361 segments, each equal to an independently cut TCP segment apart from the TCP checksum the
firmware does not write (`host_offload_protocols.md`, section 3, item 3). Layout confirmed by the
run: `hif_hdr` at class RX header `+16` (port, queue, control word little-endian), the 12 TSO
bytes at `+22` (all little-endian: `ip_off`, `ip_id`, `ip_len`, `tcp_off`, `tcp_seq`), the frame
at `+34`; RX header `+4` = length (frame + 18), `+6` = status 3 for "from the host".

`../listing_lro.py` runs `class:M_LRO_process_packet` with one TCP flow of 900 segments on a
DDR + EFET model: 335 deliveries to the host carry the byte stream exactly once, in order, with
consistent headers; the aggregation ramp (`count <= lcount >> 7`) is confirmed - nothing is merged
before the flow's 128th segment (`lro_and_rtp_head.md`, last section). The interpreter gained
device models (`m.hw_write`), directly reachable memory regions (`m.regions`) and observers
(`m.hooks`); it now refuses loads and stores outside the memory it was given.

`../listing_rx_host.py` runs the everyday path of this board, `class:M_RX_process_packet` for a
frame from a GEM port with nothing configured by the host (the 6.18 driver configures nothing):
11 kinds of frame (ARP, IPv4 TCP/UDP/ICMP/fragment, IPv6, VLAN-tagged, PPPoE, unknown EtherType)
on each of the three ports. Call chain observed in all 33 runs: `M_RX_process_packet` →
`__M_RX_process_packet.constprop.6` → `_M_Rx_no_ff` → `M_EXPT_process_packet` →
`M_PKT_TX_process_packet` → `tx_hdr_add`. **Correction (2026-11-11, later): that chain is the
one of this bench, which starts the image without `class_init`.** After `class_init`
`FG_ff_enable` is 1 and the image takes `_M_Rx_put_channel` instead: a frame whose hardware
parse word has no IP bits goes to `M_BRIDGE_process_packet` (bridging off → miss) and from there
to `M_EXPT_process_packet`; a frame the parser marks as IP goes through `M_IPV4_process_packet` /
`M_IPV6_process_packet` first (no connection entry, no socket → `M_EXPT_process_packet`). What
reaches the host is the same in every variant checked - the frame intact behind a `struct
hif_hdr` - only the host queue class is chosen by different code (`class_min_model.c` and
`../listing_class_model.py` are built on the real, post-init path).

What the model had to copy from the IPv4 handler, as coded: the frame length is cut to the IPv4
total length before any header check (link padding is dropped, also when the header then turns
out to be malformed), and the host queue class is `DSCP_to_Q[tos >> 2]` on every exit; the IPv6
handler does not cut and uses the traffic class. Together with the 60-byte padding of host units
this means a minimum-size IP frame reaches the host with its Ethernet padding replaced by zeros. The frame is
read back the way the hardware would take it - TX descriptor `{u8 valid; u8 dmem_bytes; u16
dmem_addr; u32 ddr_addr}`, TX header `{u8 data_offset; u8 ddr_low; u16 length; u8 act_phyno;
u8 queue}`, the first `dmem_bytes` from DMEM and the rest from DDR - and decoded with the
driver's `struct hif_hdr`:

| | value |
|---|---|
| TX header | PHY 3 (host), action 0; queue 6, 8, 10 for GEM port 0, 1, 2 (corrected 2026-11-11: the first note said 6 for all) |
| `hif_hdr.client_id` | the GEM port number (0, 1, 2) |
| `hif_hdr.qNo` | 0 |
| `ctrl` | 4 = `HIF_CTRL_RX_CHECKSUMMED` when bit 31 of the buffer's hardware parse word is clear, 0 when it is set; nothing else |
| frame | byte-identical to what arrived, minus the 4 FCS bytes, in 33 of 33 (including a 1514-byte frame split between DMEM and DDR) |

So with this driver the class PE is a pass-through with one decision in it, and that decision
is made by hardware: the checksum flag is the inverse of a status bit the firmware does not
compute. It is set for every frame whose parse word has bit 31 clear, including ARP and unknown
EtherTypes - which is harmless (`CHECKSUM_UNNECESSARY` on a non-IP frame means nothing) provided
the hardware raises bit 31 for every IP frame it could not verify; that provision is a property
of the classifier hardware and can only be tested on the board (send a frame with a bad TCP
checksum and see whether the stack counts it).

Host → GEM, the other half of the everyday path (same file): 432 units built the way
`pfe_hif_lib.c:hif_hdr_write()` builds them - one 32-bit little-endian store
`(client_ctrl << 16) | (qno << 8) | client_id`, which leaves bytes 4-5 of the 6-byte `hif_hdr`
(`client_ctrl1`) holding whatever was in the skb headroom - were run through
`M_RX_process_packet` (RX status 3) → `M_EXPT_rx_process_packet` → `M_PKT_TX_process_packet`.
Sizes 42-1514, three ports, queues 0/1/7/15, checksum request on and off, the two unwritten bytes
filled with zeros, random values and 0xff:

* output PHY = `client_id`; the frame is unchanged (no padding of short frames by the firmware -
  that is left to the MAC); the action byte is 0x40 iff `HIF_CTRL_TX_CHECKSUM`;
* **the result does not depend on the two bytes the driver leaves unwritten** - on this path the
  firmware tests only bits of the low control byte (the other bits are read only for client 3);
* **`hif_hdr.qNo` is ignored: every frame goes to TMU queue 0**, because `g_qos_enable[port]`
  (class `.dmem_sh`, 0x12b8, one byte per port) is 0 and nothing in the 6.18 driver writes it.
  With that byte set to 1 the run gives TMU queue = `qNo` for all 16 values on all three ports.
  So transmit priority queues exist in the firmware and in the TMU (two strict-priority
  schedulers per GEM port, see `tmu_behaviour.md`) and are switched by one host-written byte per
  port; the driver's 16 TX queues currently all land in the same hardware queue.

**An interpreter bug found and fixed on 2026-11-11** (worth knowing when reading older
results). When the interpreter learnt to map ELF sections outside DMEM automatically (the UTIL
`.ddr_*` sections), it merged them into one span over all of them; for the class image that span
ran from `.text` at 0x10000 to a section at 0x3fb0000 and so covered any DDR array a bench added
afterwards at 0x03000000. Direct loads and stores of DDR addresses then went to the empty
automatic buffer while the EFET model used the bench's array. It showed when the fast path read
an interface record from DDR and saw zeros. Now there is one region per section and a bench's
own regions are searched first. Benches written in between that appended a DDR region
(`listing_class_idle.py`, `listing_ctrl.py`, `listing_fastpath.py`) were re-run after the fix
with the same results; `listing_lro.py` and `listing_rx_host.py` replace the region list and
were never affected. All 48 tests pass (`../run_all_listing_tests.py`).

Argument orders above were taken from the listings and are confirmed by the agreement. Things
fixed in the interpreter on the way, each a rule for reading the listings: a `cmp` immediate
`#0x8000`-`#0xffff` is negative; `movhi` is two instructions (`movhi r, #imm` loads the upper
half, `movhi r, r` is the conditional move "if higher"); `andhi/orhi/addhi/movhi #imm` print the
full 32-bit operand and `andhi` clears the low half; a function's entry address may be a prefix
halfword that the compact listing does not show as a line of its own.

Limits: both tests share the ISA table with the listing, so they check the *reading*, not the
decoding of opcodes into mnemonics, except where an independent reference exists (the vector
test: an instruction decoded as the wrong operation would have to produce a correct checksum,
product or copy by accident). Paths that call the EFET block or touch DDR are not run.
