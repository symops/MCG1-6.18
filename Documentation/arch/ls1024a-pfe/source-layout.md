# Source layout of the three images, as recorded in their own DWARF

Generated 2026-11-10 by `dwarf_cus.py` from the compilation-unit entries of the firmware ELF files (names of the
original source files and the functions each one defines; no source text is involved). Useful as the module
structure for documentation and for a future clean-room rewrite. Tool chain recorded in the same DWARF:
**GNU C 4.6.1** and **GNU AS 2.21.1**.

The images were built with `-g` (not `-g3`): they carry `.debug_info`/`.debug_abbrev`/`.debug_line`/
`.debug_str` but **no `.debug_macro` or `.debug_macinfo`**, so the C `#define` constants (field masks,
magic numbers, register offsets as named macros) did not survive. Every named constant recovered in
this research therefore comes from a DWARF *enumeration* (`dwarf_enums.txt`) or from reading the code,
never from a preprocessor macro - there is no further "named-constant" DWARF seam to mine.

## class_c2000.elf
- `../../c2000/class_pe_lmem_storage.c` (0): 
- `../../c2000/class_ddr_storage.c` (0): 
- `../../c2000/pe_status.c` (0): 
- `../../c2000/class_dmem_storage.c` (0): 
- `../../c2000/stack.c` (0): 
- `../../c2000/version.c` (0): 
- `../../common/system.c` (5): copy16, copy20, copy28, copy40, some_delay
- `../../common/module_ipv4.c` (7): M_RTP_RELAY_process_packet, ct_keepalive, IPv4_fragment_packet, M_IPV4_process_packet, RTP_compute_stats, IPv4_send_rtp_packet, M_IPV4_process_rtp_from_util
- `../../common/module_ipv6.c` (3): M_IPV6_process_packet, IPv6_fragment_packet, IPv6_send_rtp_packet
- `../../common/module_vlan.c` (3): M_VLAN_process_packet, M_vlan_encapsulate, M_vlan_br_encapsulate
- `../../common/module_pppoe.c` (3): M_PPPOE_process_packet, M_pppoe_update_length, M_pppoe_encapsulate
- `../../common/module_bridge.c` (6): COPY_MACADDR2, TESTEQ_MACADDR2, M_bridge_find_l2_flow_entry, M_bridge_find_l3_flow_entry, M_BRIDGE_process_packet, M_bridge_enqueue
- `../../common/pfe.c` (3): pe_request_handler, class_scheduler, class_main
- `../../common/module_mc4.c` (2): __swab32, M_MC4_process_packet
- `../../common/module_mc6.c` (2): __swab32, M_MC6_process_packet
- `../../common/module_natpt.c` (2): ipv6_pseudoheader_checksum, M_NATPT_process_packet
- `../../common/multicast.c` (1): multicast_init
- `../../common/module_tunnel.c` (6): M_tnl_update_header, M_tnl_add_header, M_TNL_IN_process_packet, M_TNL_OUT_process_packet, M_tnl6_match_ingress, M_tnl4_match_ingress
- `../../common/Module_ipv4frag.c` (1): M_FRAG4_process_packet
- `../../common/Module_ipv6frag.c` (1): M_FRAG6_process_packet
- `../../common/module_hidrv.c` (3): msg_alloc, msg_free, msg_send
- `../../common/channels.c` (2): __free_packet, free_packet
- `../../common/fppdiag_lib.c` (1): handle_exception
- `../../common/module_ipsec.c` (8): M_ipsec_sa_cache_get_entry, get_if_type, M_ipsec_prefragment_outbound, IPsec_Find_Natt_socket_v6, IPsec_Find_Natt_socket_v4, M_ipsec_sa_cache_lookup_by_h, M_ipsec_fragment_check, M_ipsec_sa_cache_lookup_by_spi
- `../../common/module_socket.c` (6): SOCKET4_get_route, SOCKET6_get_route, SOCKET_find_entry_by_id, SOCKET4_find_entry, SOCKET6_find_entry, SOCKET_expt_match
- `../../common/checksum.c` (6): checksum_partial_nofold, checksum_partial, pseudoheader_checksum, ip_fast_checksum, ip_fast_checksum_gen, udpheader_checksum
- `../../common/timer.c` (6): hw_timer_init, hw_timer_update, hw_timer_isr, cycles_diff, get_time, timediff
- `../../c2000/pe.c` (12): efet_memcpy, efet_memcpy_nowait, memcpy_aligned32, memcpy_aligned, memcpy_unaligned, memcpy, memcpy_ddr_to_ddr_unaligned, memcpy_ddr_to_ddr, efet_memcpy_unaligned, memset, send_to_output_port, send_to_host_port
- `../../c2000/class.c` (5): class_efet_wait, __class_efet, class_efet, class_efet_sync, class_efet_async
- `../../c2000/module_Rx.c` (5): __swab32, _M_Rx_no_ff, class_init, _M_Rx_put_channel, M_RX_process_packet
- `../../c2000/icc.c` (4): pfe_icc_init, pfe_icc_ipv6, pfe_icc_ipv4, pfe_icc
- `../../c2000/module_tx.c` (6): __swab32, tx_hdr_add, send_to_tx_mcast, dmem_header_writeback, M_PKT_TX_process_packet, M_PKT_TX_util_process_packet
- `../../c2000/module_ipsec.c` (3): M_IPS_OUT_process_packet, M_IPS_IN_process_packet, M_IPsec_inbound_process_from_util
- `../../c2000/module_expt.c` (7): __swab32, M_expt_ipsec_parser, M_expt_updateL2, M_expt_updateTnl, pfe_expt_queue_init, M_EXPT_process_packet, M_EXPT_rx_process_packet
- `../../c2000/module_msp.c` (3): M_msp_set_tid, M_MSP_process_packet, M_MSP_rx_process_packet
- `../../c2000/module_lro.c` (9): __swab32, dmem_packet_writeback, class_mtd_copy_to_ddr, class_send_to_host_port, lro_flush_session, class_send_mtd_to_host_port, lro_init, lro_timer_cb, M_LRO_process_packet
- `../../c2000/class_startup.s` (0): 

producer: GNU AS 2.21.1

producer: GNU C 4.6.1

## tmu_c2000.elf
- `../../c2000/pe_status.c` (0): 
- `../../c2000/tmu_dmem_storage.c` (0): 
- `../../c2000/stack.c` (0): 
- `../../c2000/version.c` (0): 
- `../../common/pfe.c` (1): tmu_main
- `../../common/fppdiag_lib.c` (1): handle_exception
- `../../c2000/pe.c` (1): memset
- `../../c2000/module_qm.c` (12): get_highest_bit, get_lowest_bit, tmu_scheduler_config, tmu_shaper_config, tmu_process_cmds, tmu_init_queue_mapping, tmu_baseaddr_init, tmu_gem_init, tmu3_init, tmu_init, QM_get_packet, M_QM_process_packet
- `../../c2000/tmu_startup.s` (0): 

producer: GNU AS 2.21.1

producer: GNU C 4.6.1

## util_c2000.elf
- `../../c2000/util_ddr_storage.c` (0): 
- `../../c2000/util_lmem_storage.c` (0): 
- `../../c2000/pe_status.c` (0): 
- `../../c2000/util_dmem_storage.c` (0): 
- `../../c2000/stack.c` (0): 
- `../../c2000/version.c` (0): 
- `../../common/pfe.c` (5): null_event_handler, null_get_fill_level, pe_request_handler, util_init, util_main
- `../../common/module_socket.c` (5): SOCKET4_get_route, SOCKET6_get_route, SOCKET_find_entry_by_id, SOCKET4_send_rtp_packet, SOCKET6_send_rtp_packet
- `../../common/module_rtp_relay.c` (5): RTP_send_packet_to_expt, RTP_find_flow, RTP_tx_special_packet, M_rtp_receive, M_rtp_entry
- `../../common/module_ipsec.c` (1): M_ipsec_sa_cache_lookup_by_h
- `../../common/fppdiag_lib.c` (1): handle_exception
- `../../common/system.c` (5): copy16, copy20, copy28, copy40, some_delay
- `../../common/fpart.c` (4): __mulsi3, SFL_defpart, SFL_alloc_partlist, SFL_free_partlist
- `../../common/timer.c` (5): hw_timer_init, hw_timer_isr, cycles_diff, get_time, timediff
- `../../common/module_timer.c` (6): M_timer_entry, sw_timer_init, timer_init, timer_add, timer_del, timer_reset
- `../../common/voicebuf.c` (2): voicebuf_timer_handler, voice_buffer_init
- `../../common/Module_ipv4frag.c` (2): M_ipv4_frag_timer, M_ipv4_frag_entry
- `../../common/control_ipv4frag.c` (1): ipv4_frag_init
- `../../common/checksum.c` (4): pseudoheader_checksum, ip_fast_checksum, ip_fast_checksum_gen, udpheader_checksum
- `../../c2000/pe.c` (7): efet_memcpy_nowait, memcpy_aligned32, memcpy_unaligned, efet_memcpy_unaligned, memcpy_ddr_to_ddr_unaligned, memcpy_ddr_to_ddr, send_to_host_port
- `../../c2000/util.c` (1): util_efet_sync0
- `../../c2000/util_tx.c` (4): util_send_to_outputport, util_send_to_classpe, util_send_to_host, M_IPV4_process_packet
- `../../c2000/util_rx.c` (1): M_Util_RX_process_packets
- `../../c2000/util_ipsec.c` (6): M_ipsec_inbound_entry, M_ipsec_inbound_callback, M_ipsec_outbound_entry, M_ipsec_outbound_callback, util_ipsec_init, util_process_ipsec_stat_cmds
- `../../c2000/module_expt.c` (3): M_expt_updateL2, M_expt_updateTnl, M_EXPT_process_packet
- `../../c2000/util_startup.s` (0): 

producer: GNU AS 2.21.1

producer: GNU C 4.6.1

## Functions present but unreferenced in this build (2026-11-10, from `reachability.txt`)

Per source file, functions of substance that no code or data in the image refers to (entry
points, empty stubs and helpers inlined into every caller are left out):

- `../../common/Module_ipv4frag.c` (class side): `M_FRAG4_process_packet` — the whole class half of IPv4 reassembly
- `../../common/module_ipv6.c`: `IPv6_send_rtp_packet`
- `../../common/module_tunnel.c`: `M_tnl4_match_ingress`
- `../../common/module_ipsec.c`: `IPsec_Find_Natt_socket_v4`, `IPsec_Find_Natt_socket_v6`, `get_if_type`
- `../../common/module_bridge.c`: `M_bridge_find_l2_flow_entry`, `M_bridge_find_l3_flow_entry`; `../../common/module_vlan.c`: `M_vlan_br_encapsulate`
- helpers: `M_expt_updateTnl` (class), `get_time`, `timediff`, `efet_memcpy_nowait` (class)

These look like features that the source tree contains but this firmware build does not wire
in (the functions are compiled as non-static and therefore kept by the linker).

## Shared names across the class and UTIL images are not shared code (2026-11-11)

`../compare_shared.py` compares the 40 functions that have the same name in both the class and
UTIL images, as instruction sequences with code/literal addresses and GOT indices made
anonymous. Only **11** are identical that way: `SOCKET4_get_route`, `SOCKET6_get_route`, `copy16`, `copy20`, `copy28`, `copy40`, `cycles_diff`, `hw_timer_init`, `ip_fast_checksum_gen`, `pseudoheader_checksum`, `some_delay`. The other 29 differ, in two ways:

- **recompiled from the same source** - the same logic with different register allocation and
  stack-frame size (e.g. `memcpy_aligned32`, `hw_timer_update`, `memcpy_unaligned`): the vendor
  built both images from one source tree, and the compiler allocated registers per image.
- **a different function of the same name** - each PE's module has its own version. The clearest
  case is `M_IPV4_process_packet`: in the class image it is the full IPv4 fast path (522
  instructions), in the UTIL image an 18-instruction stub that writes a small header (type 7)
  and calls `util_send_to_classpe` to hand the packet back to the class PEs. The copy routines
  `efet_memcpy_unaligned` and `memcpy_ddr_to_ddr` are several times larger in UTIL.

So a function name is not a promise of the same code across images. This is why each replacement
image was written with its own helpers rather than copying another image's - confirmed here to
be the right choice.

The TMU image (15 functions, its own queue-manager code) shares only two names with the others,
`handle_exception` and `memset`, and both are byte-identical to the class versions; UTIL's are
not (`memset` 47 instructions against 7, `handle_exception` one instruction longer). So the
simplest leaf helpers were compiled the same for class and TMU, while UTIL carries larger
variants - consistent with the per-image compilation above.

## Inlined helper functions (the source decomposition below the symbol table, 2026-11-11)

The function lists above come from `DW_TAG_subprogram` entries - the functions that survive as
their own symbols. The compiler **inlined** many more helpers, which therefore have no symbol and
are invisible above; their source names survive in the DWARF as `DW_TAG_inlined_subroutine`
abstract origins. `inlined_scan.py` dumps them into `dwarf_inlined.txt`: **188 distinct inlined
helpers, 185 of them not present as top-level symbols at all** (class 89, TMU 6, util 93). This is
the author's intended fine-grained decomposition - exactly the helper-function boundaries a
clean-room reimplementation wants. Highlights:

- **class** - `l2_prepend_header`/`fill_real_vlan_header`/`hif_hdr_add`/`tx_hdr_add` (header build),
  `get_tmu3_queue`/`get_hif_queue`/`send_to_tmu`/`M_EXPT_compute_queue` (egress routing),
  `INET_ECN_is_ce`/`INET_ECN_encapsulate` (ECN), `mc_clone_and_send`/`mc_mac_from_ip`/
  `mc_prepend_upper_header` (multicast replication), `crc32_be`/`gen_ipv4_ident`/
  `ipv6_pseudoheader_checksum`/`checksum_fold` (checksums/ids), the `HASH_*` family
  (`HASH_CT6`/`HASH_SA`/`HASH_SOCK`/`HASH_VLAN`/`HASH_PPPOE`/`HASH_L2BRIDGE`...) that names every
  hash this research traced positionally, `pktbuffer_alloc`/`pktbuffer_free`, `tso_rx`, and the
  `lro_get_session`/`lro_match_tcp_session`/`lro_add_packet`/`lro_update_ip_tcp_hdr` set.
- **TMU** - `QM_dequeue` and `QM_shp_sch_update_credits` (the queue-manager dequeue and
  shaper/scheduler credit update this research read by execution now have their source names),
  `tmu_scheduler`, `pe_request_handler`.
- **util** - `efet_memcpy`/`util_efet_wait`/`util_efet_complete`/`util_efet_sync2` (the EFET copy
  primitives), `M_ipsec_sa_cache_lookup`/`ipsec_sa_cache_flush`/`hw_sa_cache_flush`/
  `prepare_ipsec_packet`/`ipsec_inbound_update_L2`/`M_ipsec_ttl_check_data` (IPsec helpers),
  `frag4_*`/`SFL_*`/`M_ipv4_frag_reassemble` (reassembly), and the `RTP_*`/`voicebuf_fill_*`
  helpers of the voice path.
- **shared across all three** - `esi_pe_stop`, `esi_get_mpid`, `read_cycle_counter`,
  `convert_cycles_to_time`, `memcpy8`, `slist_*`, `__READ_UNALIGNED_INT`/`__WRITE_UNALIGNED_INT` -
  the ESI-library and small-helper layer.

These names are from the images' own DWARF (no vendor source); they rename many helpers this
project had described only by position or by their caller's logic.

**Recovered prototypes (`inline_sigs.py` -> `dwarf_inline_sigs.txt`).** The abstract DIEs also carry
each helper's return type and parameter names/types, so 193 C-style prototypes were recovered
(class 103, TMU 6, util 97). They sharpen and independently confirm several earlier findings:

- `void QM_dequeue(int qnum)` and `int QM_shp_sch_update_credits(U32 len_mask)` - the queue-manager
  dequeue and shaper/scheduler credit ops this project read by execution now have exact signatures.
- `u16 hif_hdr_add(void *dmem_addr, u8 client_id, u8 client_queue, u32 ctrl)` - the host-header
  builder's parameters match the GPL driver's `struct hif_hdr { client_id, qNo, client_ctrl }`.
- `u8 get_tmu3_queue(u8 input_port, u32 high_priority)` - TMU-3 queue selection takes the input port
  and a high-priority flag (the hook a multi-queue QoS change would use).
- `U16 gen_ipv4_ident(void)` - no argument, confirming the IP id comes from a firmware counter, not
  the sender (matches the "as coded" note on `IPv4_fragment_packet`).
- `void hw_sa_cache_flush(PElliptic_SA elp_sa_ptr, int sa_cache_flush)` - the SA pointer's own type
  is `PElliptic_SA`, an independent DWARF confirmation of the Elliptic IPsec engine (alongside
  `elp_wqentry` and `_t_clp30_espah_regs`).
- `U8 INET_ECN_encapsulate(U8 outer, U8 inner)` - the ECN-on-encapsulation rule as a two-argument
  function (RFC 6040 shape).

Full list in `dwarf_inline_sigs.txt`.
