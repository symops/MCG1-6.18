# A replacement for the class firmware, as far as this board uses it

State of 2026-11-11. `../class_new.py` contains a class image written by hand in assembly: 837
instructions, 2224 bytes of code (`class_new.elf`). The original has 11 134 instructions in
30 866 bytes. **It has never been loaded into a PE.** Read together with `tmu_replacement.md`,
which describes the method; with this file all three images have a replacement on the model.

## Scope - deliberately not complete

The target is `class_min_model.c`: what the class PE does with the 6.18 driver and nothing
configured - no connection entries, no bridge, VLAN, PPPoE or multicast tables, no LRO, no
IPsec. In that state every received frame ends at the host or is dropped, and every unit from
the host goes out of a GEM port. The fast path itself (routing by connection entry, NAT,
bridging, LRO, fragmentation, IPsec, RTP) does not exist in the replacement.

| part | routines |
|---|---|
| start-up, vectors, exception path | `c_entry`, `c_exception` (dump at `0x1fa8`), `c_handle_exception` |
| main loop | `c_main`: the six register writes of the original, tables, then heartbeat, request, stop test, slot poll |
| tables | `c_init_tables`: `DSCP_to_Q` (0, then 3), `CTRL_to_Q` 3, the congestion thresholds 64/128 and the per-port protected protocols |
| copy request | `c_request` (all address rules of the original: data memory, DDR, the CBUS window `0xc0300000`, PE local memory `0xc3010000`; a stack bounce buffer where the original uses one), `c_efet` (copy engine at `0xc1040000`), `c_memcpy` |
| packets | `c_rx_packet`: one routine with three parts - units from the host, frames from a GEM port, and the common end (transmit header, descriptor, copy of the bytes beyond 128, kick, acknowledge); `c_icc`: which frames are protected while buffers are short |

Data lives at the original addresses (`pe_status` `0x800`, `msg_mbox` `0x1600`, `sync_mbox`
`0x1860`, the slot tables at `0x90c`), and the ELF file has the sections the driver asks for by
name (`.dmem_sh`, `.pe_lmem_sh`) and the symbols it looks up, `phy_port` included.

## How it was checked

Source -> assembler -> bytes -> decoder -> interpreter, next to the original image on the bench
of `../listing_fastpath.py`, both driven with the same inputs:

| compared | cases | differences |
|---|---|---|
| start-up | the six register writes in order; `DSCP_to_Q`, `CTRL_to_Q`, `icctab`, `g_qos_enable`, the slot tables, `cpu_state` | 0 |
| a scheduler pass with no frame in any slot | 2500, with random heartbeat values, stop requests and copy requests of 21 kinds | 0 |
| a unit from the host | 3000: plain frames of 20 to 1514 bytes and TSO segments (IPv4 with and without options, IPv6, with and without a VLAN tag) to each GEM port, 295 units for a port that does not exist | 0 |
| a frame from a GEM port | 4000 (table below) | 0 |
| `c_icc` alone against the rule as `class_min_model.c` states it | 3000 | 0 |

The received frames, by what the original did with them:

| outcome | frames |
|---|---|
| to the host: not IP for the parser 1125, IPv4 275, IPv6 431, VLAN 360, PPPoE 125, multicast 218 | 2534 |
| buffers short and the frame protected: handed on as above | 259 |
| buffers short: dropped | 436 |
| dropped: IPv6 group with the transient flag (9 of them while buffers were short) | 70 |
| receive error status: dropped | 337 |
| a source number nobody serves: freed | 364 |

The frames are the eleven well-formed kinds of `listing_rx_host.py` and random ones (nested
tags, PPPoE with five inner protocols, IPv4 with protocols 1, 2, 6, 17, 41, 47, 50, 51, IPv6
with extension headers, truncations down to 14 bytes); the parser word is random over all the
bits the image looks at, including combinations a real parser would not produce.

After every case: the four packet slots (the first `0x400` bytes of data memory, transmit
descriptors included), the DDR buffer, `pe_status`, the slot index, the status word, and the
ordered writes to the acknowledge, transmit, release and buffer-free registers; for the passes
without a frame also both mailboxes, scratch data memory, a DDR window, the CBUS window and a
piece of PE local memory.

## Instructions per pass

`../class_new_cost.py` drives single passes into both images from the same state and counts the
instructions the interpreter executes from one head of the scheduler loop to the next:

| pass | original | replacement | ratio |
|---|---|---|---|
| idle pass (no frame, no request) | 19 | 20 | 0.9 |
| pass while stopped | 14 | 14 | 1.0 |
| pass with a copy request, 8 bytes DMEM -> DDR | 146 | 77 | 1.9 |
| pass with a copy request, 128 bytes DMEM -> DDR | 146 | 77 | 1.9 |
| host -> GEM, ARP (short frame) | 349 | 124 | 2.8 |
| host -> GEM, TCP 1460 with checksum request | 362 | 123 | 2.9 |
| host -> GEM, TSO segment IPv4 | 548 | 251 | 2.2 |
| GEM -> host, ARP | 438 | 183 | 2.4 |
| GEM -> host, IPv4 TCP 1460 | 554 | 207 | 2.7 |
| GEM -> host, IPv4 UDP 100 | 542 | 207 | 2.6 |
| GEM -> host, IPv4 ICMP echo | 446 | 206 | 2.2 |
| GEM -> host, IPv6 TCP | 914 | 191 | 4.8 |
| GEM -> host, IPv6 neighbour solicitation | 443 | 190 | 2.3 |
| GEM -> host, 802.1Q tagged IPv4 | 405 | 178 | 2.3 |
| GEM -> host, PPPoE session | 425 | 180 | 2.4 |
| GEM, IPv4 TCP dropped while buffers are short | 230 | 119 | 1.9 |
| GEM, IPv4 ICMP protected while buffers are short | 518 | 235 | 2.2 |

The interpreter counts instructions, not cycles, so these are ratios of work and not times. What
they say:

- the idle and the stopped pass cost the same in both images, so a host that watches the
  heartbeat sees it advance at about the same rate while there is no traffic;
- every pass with a packet is two to three times shorter in the replacement (five times for
  IPv6 TCP, see the profile below). The
  difference is the code the original runs before it finds out that nothing is configured;
- nothing in the hardware model depends on how long a pass takes, so the tests cannot tell
  whether the real hardware minds a class PE that answers faster. Each frame is handed over
  through the same register writes in the same order.

## Where the original spends them

`../class_pass_profile.py` charges every instruction the original executes on one received
frame to the function whose address range it lies in (one count less than above for IPv6 and
ARP, one more for ICMP: the bench of that script starts from a different slot).

**IPv4 TCP: 554 instructions**

| function (in order of first entry) | instructions |
|---|---|
| `class_scheduler` | 20 |
| `M_RX_process_packet` | 90 |
| `__M_RX_process_packet.constprop.6` | 35 |
| `_M_Rx_put_channel` | 45 |
| `M_IPV4_process_packet` | 71 |
| `CT4_lookup.isra.2` | 32 |
| `SOCKET4_find_entry` | 53 |
| `M_EXPT_process_packet` | 88 |
| `M_IPsec_inbound_process_from_util` | 11 |
| `M_PKT_TX_process_packet` | 91 |
| `tx_hdr_add` | 18 |

**IPv6 TCP: 913 instructions**

| function (in order of first entry) | instructions |
|---|---|
| `class_scheduler` | 20 |
| `M_RX_process_packet` | 90 |
| `__M_RX_process_packet.constprop.6` | 35 |
| `_M_Rx_put_channel` | 45 |
| `M_IPV6_process_packet` | 442 |
| `efet_memcpy` | 12 |
| `class_efet_sync` | 7 |
| `class_efet` | 29 |
| `__class_efet` | 16 |
| `class_efet_wait` | 9 |
| `M_EXPT_process_packet` | 88 |
| `M_IPsec_inbound_process_from_util` | 11 |
| `M_PKT_TX_process_packet` | 91 |
| `tx_hdr_add` | 18 |

**ARP: 437 instructions**

| function (in order of first entry) | instructions |
|---|---|
| `class_scheduler` | 20 |
| `M_RX_process_packet` | 90 |
| `__M_RX_process_packet.constprop.6` | 35 |
| `_M_Rx_put_channel` | 19 |
| `M_BRIDGE_process_packet` | 63 |
| `M_EXPT_process_packet` | 90 |
| `M_IPsec_inbound_process_from_util` | 11 |
| `M_PKT_TX_process_packet` | 91 |
| `tx_hdr_add` | 18 |

**IPv4 ICMP echo: 447 instructions**

| function (in order of first entry) | instructions |
|---|---|
| `class_scheduler` | 20 |
| `M_RX_process_packet` | 91 |
| `__M_RX_process_packet.constprop.6` | 35 |
| `_M_Rx_put_channel` | 45 |
| `M_IPV4_process_packet` | 48 |
| `M_EXPT_process_packet` | 88 |
| `M_IPsec_inbound_process_from_util` | 11 |
| `M_PKT_TX_process_packet` | 91 |
| `tx_hdr_add` | 18 |

What this shows:

- about 350 instructions are the same for every frame that goes to the host: scheduler,
  `M_RX_process_packet` and its inner part, `_M_Rx_put_channel`, `M_EXPT_process_packet`,
  `M_PKT_TX_process_packet`, `tx_hdr_add`. The replacement does that part in about 150;
- an IPv4 TCP packet adds the connection lookup and the local-socket lookup (`CT4_lookup`,
  `SOCKET4_find_entry`), both of which find nothing; ICMP skips them;
- an IPv6 TCP packet costs 442 instructions inside `M_IPV6_process_packet` alone and makes one
  read through the copy engine (the five `efet` rows, 73 instructions) - a read the IPv4 path
  does not make. The register writes of that read are the ones every comparison leaves out
  (the copy engine's own registers), and its destination lies outside the compared packet
  slots. So this is one thing the original does on the wire side of the PE and the replacement
  does not: **with nothing configured, the original still reads from DDR through the copy
  engine for every IPv6 TCP or UDP packet**. The next section says what it reads;
- the 11 instructions under `M_IPsec_inbound_process_from_util` are an attribution by address
  range - a piece of code that lies behind that symbol and is reached from
  `M_EXPT_process_packet` on every frame; it is not the IPsec path.

## The one read the replacement leaves out

`../class_efet_reads.py` logs every transfer the original makes through the copy engine while it
handles one received frame (bench registers: route table at DDR + `0x80000`, 16 buckets of 128
bytes):

| frame | parser word | hash word | transfers through the copy engine |
|---|---|---|---|
| ARP | `0x0` | `0x0` | none |
| IPv4 TCP | `0x1000020` | `0x1234` | none |
| IPv4 UDP | `0x1000020` | `0x1234` | none |
| IPv4 ICMP echo | `0x1000020` | `0x0` | none |
| IPv6 TCP | `0x1000040` | `0x1234` | 128 bytes from route table, bucket 1, +0 to DMEM 0x400 |
| IPv6 TCP, another hash word | `0x1000040` | `0x7` | 128 bytes from route table, bucket 1, +0 to DMEM 0x480 |
| IPv6 TCP, hash word 0 | `0x1000040` | `0x0` | 128 bytes from route table, bucket 1, +0 to DMEM 0x500 |
| IPv6 neighbour solicitation | `0x1000040` | `0x0` | none |
| 802.1Q tagged IPv4 UDP | `0x1000022` | `0x1234` | none |
| PPPoE session, IPv4 inside | `0x1000024` | `0x1234` | none |

- for an IPv6 TCP packet (UDP takes the same code) the original fetches one whole 128-byte
  bucket of the connection table from DDR into data memory at `0x400 + 0x80 * slot` - a
  per-slot copy next to the four packet slots - and searches it. The table is empty, the search
  fails, the packet goes to the host;
- the bucket number does not follow the hardware hash word: three different hash words gave the
  same bucket. For IPv6 the image computes the hash of the addresses and ports itself;
- IPv4 packets, with or without a tag or PPPoE header, and IPv6 packets that are neither TCP nor
  UDP make no transfer at all in this state.

For the replacement this means: it skips a read whose result cannot change anything while the
host has put no entry into the table, and the 6.18 driver never does. Data memory `0x400` to
`0x5ff` therefore stays untouched in the replacement and holds stale bucket copies in the
original - outside what the comparisons look at (they compare `0` to `0x3ff`), and outside what
the driver reads. On hardware the difference is one DDR access less per IPv6 TCP or UDP packet.

## All of data memory, compared

The comparisons above look at the packet slots, `pe_status`, the mailboxes and the registers.
`../class_dmem_inventory.py` looks at everything else once: both images get the 3000 host units
and 4000 received frames, then all 8 KiB of data memory are compared and every differing byte
is charged to the data symbol of the original it lies in.

**What traffic leaves behind.** In the original, apart from the packet slots, `pe_status` and
the stack: 22 bytes of `mtd`, the working record of the packet in hand, rewritten for every
packet. Nothing else - no statistics, no learned state. (The rows `CTRL_to_Q`, `DSCP_to_Q`,
`gFppGlobals`, `g_qos_enable` in the script's output are the test's own inputs.) The
replacement keeps no such record. So there is no state that accumulates in the original with
traffic and is missing in the replacement.

**What start-up leaves behind.** The original's initialisation fills memory the replacement
leaves zero:

| where | original after start-up | what it is |
|---|---|---|
| `.dmem_got` `0x820`-`0x90b`, `.dmem_lit4` `0x948`-`0xa1f` | from the file | offset table and literals of the compiled code; the replacement loads constants as immediates |
| `socket_output_channel` `0x91c` (+4, +8) | `0x000100c0`, `0x00011644`, from the file | code addresses |
| `RXFromUtilChannel` `0xb40` | `0x00014e0a`, 0, `0x0001092a` | code addresses, set by the initialisation |
| `class_route_table_hash_mask` `0xb5c`, `class_route_table_base` `0xb60` | `0xf`, `0x03080000` | read from the two route-table registers (bench values) |
| `gIPv6Ctx` `0xb80` | 1 | a flag |
| `max_cycle_count` `0xba4` | `0x9502f900` | the timer period (2 500 000 000) |
| `gFppGlobals` + `0x40` | five code addresses and a byte 1 at `0x1144` | handler table; the byte is consistent with `FG_ff_enable` = 1 that `class_min_model.c` assumes |
| `phy_port[0..4]` `0x1610`-`0x165f` | byte +4 = `0x81` and byte +14 = the record's own number, in each of five records (`class_init`, `module_Rx.c:86-87`) | see below |

None of this is read by the 6.18 driver, and none of it is consulted on a path the replacement
has. Two of the rows are worth a note:

- `phy_port`: the original prepares **five** 16-byte records, not three, each with `0x81` at
  +4 and its number at +14. The driver writes the interface index at +5 and the MAC address at
  +8 to +13, so it overwrites neither. (An earlier version of this section said the number was
  at +13 and the MAC address ran over it; that was a miscount.) The next section says what the
  image does with the array;
- the route-table base and mask are what the IPv6 path of the original uses for the bucket
  read described above.

The driver's header has names for the memory behind the packet slots: `0x400`-`0x5ff` are
`CLASS_ROUTE0..3` (the per-slot bucket copies), `0x600`-`0x7ff` `CLASS_IPSEC_SA0..3`
(`pe_register_map.md`).

## `phy_port`: one reader, and no effect on the model

The listing of the original has two references to `phy_port` in the whole image: the
initialisation above, and one read in `_M_Rx_put_channel` (`module_Rx.c:125`), which copies
byte +5 of the record of the input port - the "interface index" the driver writes - into byte
+44 of the packet's working record. The MAC address at +8 has no reader.

`../class_phy_port_effect.py` then runs the 3000 host units and 4000 received frames into the
original with the array filled in four ways, each time next to the replacement, which never
reads it:

| `phy_port` | host units that differ | received frames that differ |
|---|---|---|
| as the firmware leaves it | 0 | 0 |
| as the driver writes it (index 0, 1, 2 and a MAC address) | 0 | 0 |
| index 7, 200, 255 | 0 | 0 |
| all 48 bytes random | 0 | 0 |

The index does arrive in the working record (255 and 147 were seen there after the last packet
of the last two runs), and nothing that leaves the PE depends on it: not the packet handed to
the host, not the queue, not a drop decision. With no bridge, VLAN or PPPoE interface
configured the input interface is never looked up.

So on the model the driver's `pfe_eth_class_register_port()` changes nothing observable. The
driver's comment (`pfe_eth.c`) answers the other side from hardware: without the registration
"RX stayed at 0 packets forever, even after minutes of real broadcast/DHCP traffic", while TX
worked - so the registration IS required for receive on this board. Since the class image's
logic does not read the array's contents on any path the model reaches, what the registration
feeds is not the firmware's forwarding logic but something in front of it - most likely the
hardware classifier matching the port's MAC to decide a frame is "for us" (the same layer as
`CLASS_TOE`, question 15). The same comment also confirms the array's layout exactly: five
16-byte `physical_port` records at `0x1610` = `GEM_PORTS(3) + MAX_WIFI_VAPS(2)`, so the two
extra records are the Wi-Fi virtual ports of the vendor's offload (client 3, `PFE_CL_VWD`),
unused here. Both act in hardware, in front of the firmware: the image never reads the
register that holds `CLASS_TOE` (`pe_register_map.md`), and the GEM address filter decides
which frames reach the classifier at all (the driver switches unicast matching off and
broadcast on before it sets the address). On the model every frame that does reach the class PE
goes to the host unless it carries a receive-error status, falls to congestion control or is a
transient IPv6 group - whatever the parser word says. So if `CLASS_TOE` was the fix, it worked
by making the hardware deliver frames or by clearing an error status, not by changing a
decision of the firmware. Only the board can settle it (question 14 of
`hardware_tests_pending.md`).

One thing this run found in the test itself: a first version reported differences for one
filling. They were not about `phy_port` - a frame with a chain of IPv6 extension headers made
the congestion-control walk run past the packet's slot into memory that legitimately differs
between the two images (offset table, stack). The frame selection now leaves out walks that
leave the slot, not only those that leave data memory; on hardware such a frame makes the
original decide on bytes that are not part of the packet.

## Register reads made the same

A count of register reads (`pe_register_map.md`, `../register_footprint_check.py`) showed three
reads the original makes and the first version of the replacement did not: the timer count once
per packet, the second free-buffer counter even when the first is already short, and the two
route-table registers at start-up. The model gives none of them a side effect, but the hardware
is not known that well, so the replacement now makes them too (and stores the route-table base
and mask where the original has them). Over start-up and 7000 packets:

| | reads | addresses |
|---|---|---|
| original | 20 742 | 7 |
| replacement | 20 732 | the same 7 |

No timer code is missing from the replacement: the original class image has no running software
clock at all (`class_behaviour.md`, last section) - its tick function is unreachable.

The ten reads that remain are the copy-engine status polls of the bucket fetch on IPv6 TCP and
UDP packets, which the replacement still leaves out.

## Every bit of the parser word

The frame generator sets eight bits of the hardware parser word (`0x01000000`, `0x40000000`,
`0x80000000`, `0x10`, `0x20`, `0x40`, `2`, `4`) - those `class_min_model.c` knows. Real
hardware may set others, the "hash computed" bit in the first place. `../class_parse_bits.py`
runs the 4000 received frames again 24 times, each time with one of the other 24 bits set in
every parser word, next to the replacement:

| extra parser bit | frames that differ (of 4000) | copy-engine transfers of the original |
|---|---|---|
| none | 0 | 35 |
| `0x00000001` | 0 | 35 |
| `0x00000008` | 0 | 35 |
| `0x00000080` | 0 | 35 |
| `0x00000100` | 0 | 35 |
| `0x00000200` | 0 | 35 |
| `0x00000400` | 0 | 35 |
| `0x00000800` | 0 | 69 |
| `0x00001000` | 0 | 69 |
| `0x00002000` | 0 | 35 |
| `0x00004000` | 0 | 35 |
| `0x00008000` | 0 | 35 |
| `0x00010000` | 0 | 35 |
| `0x00020000` | 0 | 35 |
| `0x00040000` | 0 | 35 |
| `0x00080000` | 0 | 35 |
| `0x00100000` | 0 | 35 |
| `0x00200000` | 0 | 35 |
| `0x00400000` | 0 | 35 |
| `0x00800000` | 0 | 35 |
| `0x02000000` | 0 | 35 |
| `0x04000000` | 0 | 35 |
| `0x08000000` | 0 | 35 |
| `0x10000000` | 0 | 35 |
| `0x20000000` | 0 | 35 |

No bit changes what leaves the class PE: every one of the 24 runs ends with no difference in
the packet slots, the DDR buffers, `pe_status` or the register writes. Two bits are acted on
all the same - `0x00000800` and `0x00001000` double the number of copy-engine transfers of the original (35
to 69): with either set, the original fetches a connection-table bucket for IPv4 packets too,
not only for IPv6. The table is empty, so the fetch finds nothing and the packet takes the same
way out. The listing has the exact condition, in `CT4_lookup` and in `M_IPV6_process_packet`
alike: the hardware hash is used when `(parseFlags & 0x1800) != 0` and the top bit of the word is
clear; otherwise IPv4 makes no lookup and IPv6 computes the hash itself (`data_structures.md`,
the table of parser bits, corrected accordingly). The replacement fetches nothing in either case; that remains the one difference on
the bus (see "The one read the replacement leaves out").

Combinations, `../class_parse_combos.py` (test `class_parse_combos`):

| extra parser bits | frames that differ (of 4000) | copy-engine transfers of the original |
|---|---|---|
| a random subset of the 24 for every frame | 0 | 62 |
| a random subset, second series | 0 | 61 |
| all 24 at once | 0 | 69 |

So over the whole 32-bit parser word there is no value, among those tried, for which the two
images hand on a frame differently.

## Frame lengths at the edges

The frames of the main comparison are 14 to 1514 bytes long. `../class_frame_lengths.py` (test
`class_frame_lengths`) runs the 4000 received frames three more times, each frame cut or
stretched to a length from one set:

| lengths (without the FCS) | frames compared | frames that differ |
|---|---|---|
| runts, 0 to 13 bytes - shorter than an Ethernet header | 4000 | 0 |
| 44 to 62 bytes - around the point where the unit for the host is padded to 60 | 4000 | 0 |
| 1515 to 1536 bytes, and 1800 and 1900 | 3999 | 0 |

A runt makes both images read the EtherType and the IP fields from whatever the slot held
before; they do so alike, because the stale bytes are the same on both sides. (One long frame
was left out by the rule about congestion-control walks that leave the slot.)

## The configuration the base paths consult

Which bytes of data memory does the original look at when it handles a packet with nothing
configured? `../class_shmem_sensitivity.py` answers mechanically: a snapshot of the original
after start-up; thirteen different packets (received frames of every kind the parser can
announce, with and without a valid hash, and two units from the host) as the baseline; then for
each byte of `.dmem_sdata`, `.dmem_bss` and `.dmem_sh` (`0x90c` to `0x1da8`, 5276 bytes) the
byte is inverted and the thirteen packets run again. **106 bytes** change the handling of at
least one packet:

| where | bytes | what it is | the replacement |
|---|---|---|---|
| `regMask`, `class_rx_hdr_addr`, `class_tx_desc_addr` (`0x90c`-`0x947`), `pbuf_i` | 52 | the slot tables and the slot index - internal | has the same tables at the same addresses |
| `class_efet_status` +3 | 1 | internal state of the copy engine | not kept |
| `class_route_table_hash_mask`, `class_route_table_base` | 4 | where the connection-table bucket is fetched from (packets with a valid hash, IPv6) | stored at start-up, not used: no fetch |
| `gFppGlobals` +64 to +83 | 20 | the five handler addresses and the "fast forward enabled" byte set at start-up - internal | no handler table |
| `msg_mbox` +15, `sync_mbox` +0 to +3 | 5 | request bit and stop word, written by the host | honoured |
| `CTRL_to_Q`, `DSCP_to_Q` | 2 | queue class of control protocols and of DSCP 0 in the random scan; all 64 `DSCP_to_Q` entries checked separately (`class_dscp_queue.py`, test `class_dscp_queue`: IPv4, IPv6, IPv4/IPv6 multicast at every DSCP with random tables, 256 cases, same queue every time) | honoured |
| `g_qos_enable` +0, +1 | 2 | QoS per output port (the two ports the host units went to) | honoured |
| `icctab` +0, +1, +4, +5 | 4 | the two congestion thresholds; the protected-protocol bitmaps (`+8` on, per port) checked separately with random tables (`class_icc_table.py`, test `class_icc_table`: `c_icc` vs the rule for every IP protocol 0..255 on 3 ports, IPv4/IPv6/VLAN/PPPoE, 9144 cases, 0 differences) | honoured |
| `lro_enable` | 1 | scheduler calls `lro_timer_cb` in every pass; TCP receive goes to the LRO code | **ignored** |
| `L2bridge_enabled` +1 and +33 | 2 | bridging switched on for a port: non-IP frames are looked up in the bridge table | **ignored** |
| `gFpStatFeatureBitMask` +3 | 1 | statistics switches (`host_control_protocol.md`, section 4): with bit `0x02` the original counts received packets and bytes per port in `stats` (`0x1820`) - the 10 packets of 13 that are frames passing the receive path | honoured since this scan (see below) |
| `mc4_table_memory` +60 to +63, `pppoe_cache` +16 to +19, `vlan_cache` +28 to +31 | 12 | the head of the hash chain that the multicast group, the PPPoE session and the VLAN of the test packets fall into - an entry there would be followed | **ignored** (no tables) |

A blind spot of inverting a byte: a flag that defaults non-zero and gates on "is it zero" is
not caught, because the inverted value is usually still non-zero. `../class_shmem_sensitivity.py
<range> zero` repeats the scan setting each byte to 0 instead. Over the whole range it turned up
one host-meaningful byte the inversion missed - `gFppGlobals + 84`, `FG_ff_enable` (above) - and
otherwise only the handler-address table at `gFppGlobals + 64..83`, which is internal (zeroing a
handler pointer breaks dispatch). So no further host switch with a non-zero default gates the
base paths. The host-writable switches the base paths consult are now fully enumerated: honoured
by the replacement (the mailboxes, `CTRL_to_Q`, `DSCP_to_Q`, `g_qos_enable`, the `icctab`
thresholds, `gFpStatFeatureBitMask`) and deliberately not (the three above: `lro_enable`,
`L2bridge_enabled`, `FG_ff_enable`), plus the hash-chain heads of a configured fast path.

Of the 106 bytes, 56 made the image run off into memory the bench has no model for when
inverted (a wrecked pointer or slot address); those rows say "consulted", not what would
happen.

What this adds to the list of deliberate differences: besides the tables of a configured fast
path, two single switches in host-writable memory change the original's behaviour and are not
looked at by the replacement - `lro_enable` and `L2bridge_enabled`. The third the scan pointed
at, the interface-statistics bit of `gFpStatFeatureBitMask`, was added to the replacement: with
bit `0x02` set it counts `total_pkts_received[port]` and `total_bytes_received[port]` as the
original does (not for frames with the parser's bridge bit, which the original hands to the
bridge before it counts - the first version of the addition got that wrong and the comparison
showed it). The comparisons now set the statistics word at random and compare the 60 bytes of
`stats`: 3000 host units and 3999 received frames, no difference. The other statistics bits
gate counters inside VLAN, PPPoE and bridge table entries, which the replacement does not have. The 6.18 driver writes none of them (the only data memory it writes
is `phy_port` and the mailboxes, see `tmu_replacement.md`), so nothing is lost on this board;
a host that set one of them would get the unconfigured behaviour instead.

What the two ignored switches cost, measured by `../class_switches.py`: the switch is set in
the original only, then the 3000 host units and 4000 received frames run next to the
replacement.

| set in the original | host units that differ | received frames that differ |
|---|---|---|
| nothing (reference) | 0 | 0 |
| `L2bridge_enabled` for port 0, for port 1, for port 2, and the byte at +33 - each alone | 0 | 0 |
| `lro_enable` | 0 | 111 |
| `FG_ff_enable` = 0 (fast-forward off) | 0 | 3997 |

- Bridging switched on with an empty bridge table changes nothing that leaves the PE: every
  frame is a miss and takes the way it took before. Ignoring `L2bridge_enabled` costs nothing
  until the host also puts entries into the table.
- `lro_enable` is different: the original then keeps *aggregatable* IPv4 TCP segments back in one
  of two sessions instead of forwarding them - those with a payload, `ihl == 5`, ECN not 3 and
  only the ACK flag set (`(flags & 0xf6) == 0x10`), per `lro_tcp_check` (`class_behaviour.md`,
  the LRO section). For such a segment the slot is released, the DDR buffer is not freed and
  nothing is transmitted at that moment; the session is flushed after 30 000 timer cycles (about
  120 us at 250 MHz) or when a non-aggregatable packet of the same flow arrives, and released
  after 12.5 M cycles idle. The replacement hands every segment to the host at once. The 111
  differing frames are the aggregatable segments among the 4000; the non-aggregatable TCP and
  the non-TCP frames are unaffected, which is why it is 111 and not all of them. A host that sets `lro_enable` gets
  no aggregation from the replacement - packets still arrive, one by one. The stock firmware of
  this box ran with LRO on (`lro_mode=1`); the 6.18 driver does not set it.
- `FG_ff_enable` = 0 changes almost every frame, but only in two header bytes of the delivered
  unit (the received length by one, and the queue byte), never in whether a frame is delivered
  or in the register writes: with fast-forward off the original takes the `_M_Rx_no_ff` path,
  which builds the host hand-off slightly differently. `class_init` sets `FG_ff_enable` to 1 and
  the 6.18 driver never clears it (the only data memory it writes is `phy_port` and the
  mailboxes), so the replacement, which always takes the fast-forward path, matches this board.
  A host that cleared `FG_ff_enable` would get frames whose two header bytes differ from the
  original.

Limits of the scan: thirteen packets, so a byte that matters only for another kind of packet is
missed, and inverting a whole byte cannot tell which of its bits matter. The three gaps the scan
named have since been closed by separate tests: the other `DSCP_to_Q` entries
(`class_dscp_queue`), the protected-protocol bitmaps (`class_icc_table`), and `FG_g_mc6_mode`
for transient IPv6 groups (`class_mc6.py`, test `class_mc6`: transient and well-known IPv6
multicast groups with the flag clear and set, 1500 frames, no difference). Other hash buckets of
a configured fast path remain outside scope.

## What the comparison caught in the replacement

Two errors of the new code, both invisible in the description and both found by the first run:

- for a short frame the transmit header lands on top of the receive header, so the received
  length has to be taken before the header is written;
- the 16-bit immediate of `cmp` is sign-extended (unlike that of `and`/`or`), so a comparison
  with `0x8100`, `0x86dd`, `0x8864` and the like needs the constant in a register.

## On purpose different from the original

All outside what the 6.18 driver produces:

- units from the host for client numbers 3-5, frames from source number 4 and frames coming back
  from the UTIL PE are freed like any unknown source (the original has handlers for them);
- the IPsec control bit of a host unit is ignored;
- the congestion-control tables beyond the protected-protocol bitmaps (DSCP, address, port, VLAN
  and ethertype rules the host could fill in) are not looked at;
- an IPv6 extension-header walk that would leave data memory ends with "protected"; one that
  leaves the packet's slot but stays in data memory reads what lies there, as in the original,
  and the outcome then depends on memory the two images do not share.

### What the original does in the two host cases

`../class_host_other.py` sends one unit of each kind into the original (nothing configured; a
68-byte unit: 6 bytes of host header and a 62-byte UDP frame):

| unit from the host | the original | the replacement |
|---|---|---|
| client 0-2, plain | transmitted: port = client, queue 0, the 62-byte frame | the same |
| client 0-2 with the IPsec control bit (`0x80`), with or without the checksum bit | **dropped**: `M_expt_ipsec_parser`, then released, buffer freed, counted as dropped (no SA exists) | transmitted like a plain unit - the bit is ignored |
| client 3 | transmitted to port 3 (the host), queue 12, all 68 bytes, the first bytes rewritten to a host header `03 00 0c 00`: the unit goes through the receive path as a frame "from port 3" and comes back to the host | freed, counted as dropped |
| client 4 | transmitted to port 3, queue 12, 68 bytes, first bytes `03 00 00 01` | freed, counted as dropped |
| client 5 | transmitted to port 3, queue 0, the 62-byte frame without a host header | freed, counted as dropped |
| client 6 and above | freed, counted as dropped | the same |

The same script for the two kinds of received frame the replacement frees (a 62-byte UDP frame
put into a slot with the source number changed):

| source number | the original | the replacement |
|---|---|---|
| 5 (and 6, 9, ... - no handler) | freed, counted as dropped | the same |
| 4 | `M_MSP_rx_process_packet`, `M_MSP_process_packet`: transmitted to port 3 (the host), queue 14, the frame as it came, no host header put in front | freed, counted as dropped |
| top bit set (`0x8000` and up): a packet handed back by the UTIL PE | `M_IPsec_inbound_process_from_util`, then the IPv4 handler and the exit to the host. The test frame is not a UTIL hand-back record, so what came out (lengths of 245 to 33 014 bytes, queue 6 or 7) only shows that the slot is read as such a record | freed, counted as dropped |

Neither can occur with the 6.18 driver and the replacement UTIL image: nothing produces source
number 4 on this board as far as the tests go, and neither UTIL image ever hands a packet back
while nothing is sent to it.

So the two deliberate differences are real differences in behaviour, not only missing code: a
unit with the IPsec bit leaves the replacement on the wire where the original drops it, and
units for clients 3 to 5 are dropped where the original sends something to the host side. The
6.18 driver produces neither (it registers clients 0 to 2 and never sets the bit). The rows say what was
observed; the names below come from the driver's header.

**Names for these cases** (`drivers/net/ethernet/freescale/pfe/pfe_hif.h`, GPL): the client
numbers are `PFE_CL_GEM0`, `_GEM1`, `_GEM2` (0-2), `PFE_CL_VWD` (3), `PFE_CL_EVENT` (4),
`PFE_CL_RTP_CUT` (5), `PFE_CL_PCAP0` and up (6-8). With that the observations read:

- client 3 is the virtual Wi-Fi device of the vendor's Wi-Fi offload: a frame the host got from
  a Wi-Fi card and hands to the classifier as if it had been received. With nothing configured
  it comes straight back, and the four bytes the original puts in front, `03 00 0c 00`, are a
  host header: client 3, queue 0, control `0x0c` = `HIF_CTRL_RX_WIFI_EXPT | HIF_CTRL_RX_CHECKSUMMED`;
- clients 4 and 5 are the event and RTP-cut-through clients; client 6 and above (packet
  capture) are not accepted from the host by the original either;
- the control bit `0x40`, which the comparisons set at random and which changes nothing for
  clients 0-2, is `HIF_CTRL_TX_OWN_MAC`;
- source number 4 has no name in the 6.18 driver; the handler's name (`M_MSP_...`) points at
  the vendor's voice processor.

The driver's transmit code agrees with the first point from the other side: for every client
except `PFE_CL_VWD` it marks the descriptor `BD_CTRL_PARSE_DISABLE | BD_CTRL_RTFETCH_DISABLE |
BD_CTRL_BRFETCH_DISABLE` (`pfe_hif.c`) - only a Wi-Fi frame is meant to be parsed and classified.

None of these clients exists in the 6.18 driver (its Wi-Fi, event, RTP and capture parts were
not ported), which is why the replacement can drop them without being noticed there.

## Limits

Those of `tmu_replacement.md`: nothing ran on hardware; the first instructions (control
registers) were not executed, only written as the original has them; timing is not modelled;
the copy engine, the two windows and the meaning of the parser word are the model's - an error
in that understanding would sit on both sides of every comparison. And the scope: a host that
programs connection entries into this image gets no acceleration, every packet goes through the
host - which is also what the 6.18 driver gets from the original today.
