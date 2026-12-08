# Host control protocol of the three PEs: stop handshake and mailbox requests

Written 2026-11-11. It puts the firmware side (statement-level readings of `class_scheduler`,
`util_main`, `tmu_main`, the two `pe_request_handler` versions and `tmu_process_cmds`) next to
the host side (GPL driver, `pfe_ctrl.c`: `pe_sync_stop()`, `pe_request()`, `tmu_pe_request()`),
and says where the two were checked against each other. The class side of sections 1 and 2 has since been
executed on the listing interpreter (section 6); the driver side is in daily use on the board,
so the common path is hardware-confirmed by that.

Both structures live in each image's `.dmem_sh` and are found by symbol name
(`host_shared_variables.md`). All fields are 32-bit big-endian as the PE sees them; the driver
converts with `cpu_to_be32`. The driver's `relax()` comment (`pfe_ctrl.c`) notes the PE
side normally replies "within a handful of microseconds" - consistent with a scheduler pass of
about 20 instructions idle and 150 with a packet (`class_replacement.md`, instructions per pass).

## 1. Stop handshake — `sync_mbox` (`struct pe_sync_mailbox { u32 stop; u32 stopped; }`)

| | Host (`pe_sync_stop`) | Class | UTIL | TMU |
|---|---|---|---|---|
| request | writes `stop = 1` | tested once per scheduler pass | same | same |
| acknowledge | waits for `stopped & 1` | `stopped = 1`, and no packet is taken while `stop` is set | same | `stopped = 1; continue` |
| release | writes `stop = 0` | `stopped = 0`, packet processing resumes | same | same |

The mailbox request below is serviced **before** the stop test in all three main loops, so a
stopped PE still answers requests. In the class image `lro_timer_cb` also keeps running while
stopped (it is outside the `else`), so an open LRO aggregate can still be flushed to the host
during a stop; as coded.

## 2. Memory-copy request — `msg_mbox` on class and UTIL

`struct pe_msg_mailbox { u32 dst; u32 src; u32 len; u32 request; }`

| Step | Host (`pe_request`) | Firmware |
|---|---|---|
| submit | writes `dst`, `src`, `len`, then `request = (cmd_type << 16) \| 1` (written last) | acts when `request & 1` |
| execute | — | `pe_request_handler()`: copy `len` bytes from `src` to `dst` (UTIL: unless `cmd_type == 0x0e09`, see below) |
| reply | polls until `request & 0xffff == 0`, returns `request >> 16` | `request = result << 16` |
| time-out | writes `request = 0`, returns `-EIO` | — |

Agreement checked: the bit the firmware tests is the one the host sets, the firmware's reply
clears exactly the half the host polls, and the result lands in the half the host returns.

**`cmd_type`:** the class image ignores the upper half of `request`; it has one operation.
The UTIL image tests it for one value: `cmd_type == 0x0e09` calls
`util_process_ipsec_stat_cmds(dst)` instead of the copy (the SA statistics command — the value is
`FPP_CMD_STAT_IPSEC_STATUS` in the public `fpp.h`, see section 4; its 16-bit
return value is the result). Any other value means "copy". Copy results: 0 done, 1 `src` and `dst` differ in their low three bits,
2 destination not acceptable, 3 source not acceptable.

Address classes accepted (one end is always DDR):

| Region | Range | Class | UTIL |
|---|---|---|---|
| DMEM | end ≤ `0x2000` | yes | yes |
| DDR | start > `0x1ffff`, end ≤ `0x8600_0000` | yes | yes |
| CBUS window | `0xc030_0000 … 0xc031_0000` (LMEM) | yes | yes |
| PE-local window | `0xc301_0000 … 0xc301_8000` (`PE_LMEM_BASE_ADDR` in the driver) | yes | **no** |

`len` is not checked against the 128-byte bounce buffer used for the window cases; the host
decides the request size. As coded.

## 3. Command request — `msg_mbox` on the TMU PEs

Same structure, different meaning: `tmu_main` acts when `request != 0` (any bit), calls
`tmu_process_cmds(dst)` and then writes `request = 0`. The host side is
`tmu_pe_request(ctrl, id, bitmask)` = `pe_request(ctrl, id, 0, bitmask, 0, 0)`: the command
bit mask travels in the `dst` field and the returned result is always 0.

| Bit in `dst` | Action |
|---|---|
| `0x10` | `tmu_shaper_config()` — applies the shaper records the host prepared (`g_qm_cmd_info`, `g_qm_context.shaper[]`) |
| `0x08` | `tmu_scheduler_config()` — applies the scheduler records (`g_qm_context.sched[]`) |

No other bit is tested. Agreement checked: the host's `request` value `1` is non-zero, and its
poll condition (low half zero) is met by the firmware's `request = 0`.

## 4. Statistics switches — `gFpStatFeatureBitMask`

One 32-bit word in `.dmem_sh` of each image, written by the host. Every test of it in the
three images was collected from the listing (14 functions) and compared with the
`FPP_STAT_*_BITMASK` values of the public control-plane header `fpp.h`:

| Bit | `fpp.h` name | Tested in | What it gates |
|---|---|---|---|
| `0x01` | `FPP_STAT_QUEUE_BITMASK` | tmu `M_QM_process_packet` | `tmu_stats.emitted_pkts[q]` |
| `0x02` | `FPP_STAT_INTERFACE_BITMASK` | tmu `M_QM_process_packet`; class `__M_RX_process_packet` | TMU: `tmu_stats.total_pkts_transmitted`, `.total_bytes_transmitted`; class: `class_stats.total_pkts_received[port]` and `.total_bytes_received[port]` (five ports) |
| `0x08` | `FPP_STAT_PPPOE_BITMASK` | class `M_PPPOE_process_packet`, `M_pppoe_encapsulate` | `PPPoE_Info.total_packets_received` (+64) in the receive function, `.total_packets_transmitted` (+68) in the encapsulation; `last_pkt_rcvd` / `last_pkt_xmit` are not written by either |
| `0x10` | `FPP_STAT_BRIDGE_BITMASK` | class `M_BRIDGE_process_packet` | `L2Bridge_entry.total_packets_transmitted[pe_id]` (+48, six words — one per class PE, matching `CLASS0_ID … CLASS5_ID` of the driver): read from the PE's working copy of the entry, incremented, written to the entry in DDR through `dma_addr` |
| `0x20` | `FPP_STAT_IPSEC_BITMASK` | util: both IPsec entries and callbacks, `sa_timer_handler`, `util_process_ipsec_stat_cmds` | per packet, in the two callbacks: `SAEntry.stats.total_pkts_processed` (+88) and `.total_bytes_processed` (+96, 64-bit, low word added without carry; inbound counts the length less `header_len`). When a cached SA is replaced or released (the same inlined sequence in all six functions): the 24-byte `SAStatEntry` is copied to the SA's DDR record at `dma_addr + 168` (= 80-byte prefix + `stats` at +88) |
| `0x40` | `FPP_STAT_VLAN_BITMASK` | class `M_VLAN_process_packet`, `M_vlan_encapsulate`, `M_vlan_br_encapsulate` | `VlanEntry.total_packets_received` (+16) and `.total_bytes_received` (+24) on receive; `.total_packets_transmitted` (+20) and `.total_bytes_transmitted` (+32) in both encapsulation functions |

The gated fields were read from the listing for every row (2026-11-11); the names are the DWARF
members. No other bit is tested anywhere, and `fpp.h` defines no other bit: the two lists are the same
six values. The UTIL sub-command of section 2, `0x0e09`, is `FPP_CMD_STAT_IPSEC_STATUS` in the
same header. These are two more agreements between the binary reading and an independent
public source.

Each PE reads only its own copy, so the host has to write the word to all three images for a
statistics class that spans them (interface statistics: class and TMU).

## 5. What a replacement firmware must keep

- the two symbols `sync_mbox` and `msg_mbox` in a section named `.dmem_sh`, with these layouts;
- request serviced even while stopped; `stopped` following `stop` within the host's 2-jiffy
  wait;
- for class/UTIL: the single copy operation with result codes 0-3 in the upper half of
  `request` and the lower half cleared; for UTIL also sub-command `0x0e09`;
- the six `gFpStatFeatureBitMask` bits with the meanings of section 4, if statistics are to work;
- for TMU: bits `0x08` and `0x10` of `dst`, `request` cleared when done.

## 6. Executed: class mailboxes driven like `pfe_ctrl.c` (2026-11-11, `../listing_ctrl.py`)

The class image was started at `class_main` on the listing interpreter (no stubs; DDR and the
EFET block modelled) and a host model wrote the mailboxes exactly as `pe_request()` and
`pe_sync_stop()` / `pe_start()` do. Both memories were compared byte for byte after every request.

| case | requests | result code | memory |
|---|---|---|---|
| DMEM → DDR, same low 3 address bits | 142 | 0 | exactly `len` bytes arrive, nothing else changes |
| DDR → DMEM, same low 3 address bits | 144 | 0 | same |
| DMEM → DDR, different low 3 bits | 52 | 1 | nothing written |
| DDR → DMEM, different low 3 bits | 62 | 1 | nothing written |
| DMEM destination running past 0x2000; destination at 0x8000; DDR destination ending above 0x86000000 | 3 | 2 | nothing written |
| DMEM source running past 0x2000; source at 0x8000 | 2 | 3 | nothing written |
| DMEM → DMEM | 1 | 2 | nothing written |
| DDR → DDR | 1 | 2 | nothing written |

Lengths 1 to 128. Every one of the 400 copy requests was answered within one pass of
`class_scheduler`. The last two rows sharpen "one end is always DDR": exactly one end must be DDR
(or a window) and the other DMEM; two ends of the same kind are refused as "destination not
acceptable".

Stop handshake: `stop = 1` → `stopped = 1` after one pass; while stopped a copy request is still
served and a frame announced in `0xc1020000` is left untouched (three passes, `pe_status.rx`
unchanged, the status bit still set); `stop = 0` → `stopped = 0` after one pass.

Not run: the LMEM and PE-local windows, the UTIL handler (`cmd_type` 0x0e09), the TMU command
bits (those are covered by `listing_diff.py`, scenarios "scheduler_config", "shaper_config" and
"main command while stopped").

## 7. Checked against the 6.18 driver and the three main loops again (2026-11-11)

- **The 6.18 driver never uses the mailboxes.** `pe_sync_stop()`, `pe_start()`, `pe_request()`
  and `tmu_pe_request()` are defined in `pfe_ctrl.c` and have no caller anywhere in
  `drivers/net/ethernet/freescale/pfe/` (searched). On the board today no PE is ever stopped
  through `sync_mbox` and no request is ever written to `msg_mbox`; everything in sections 1-3
  is firmware behaviour that this driver has not exercised on hardware. The driver's code and
  the firmware agree on every field (stop = 1, `stopped & 1`, `request = cmd << 16 | 1`, wait
  for the low 16 bits to clear, result in the high 16 bits).
- **UTIL waits in its own loop.** The table in section 1 says "same" for UTIL; seen from the
  host it is. Inside, class and TMU go round their whole main loop while stopped, UTIL stays in
  a short loop inside `util_main` (acknowledge, heartbeat, mailbox request) and does not call
  `hw_timer_update` or its software timers until the stop is lifted (`util_min_model.c`,
  `../listing_util_model.py`: 724 such turns compared). Its time base is the difference of two
  reads of a counter with a period of 2.5·10⁹ cycles = 10 000 timer ticks, so a stop longer than
  one period makes the UTIL timers lose whole periods. Nothing on this board depends on those
  timers.
- **The heartbeat is not a "running" indicator.** All three PEs keep counting
  `pe_status.activity_counter` while stopped. A host that wants to know whether a PE processes
  packets must read `sync_mbox.stopped`, not watch the counter; the counter only tells a live PE
  from one that took an exception (`pe_exception_dump.md`).
- **`stopped` can read 1 before the PE has seen a new stop request** - if the host lifts a stop
  and asks again before the PE has gone through its stop test, the 1 is the old acknowledge. This
  is harmless as coded: a PE that has not passed the test since is still in its stopped state,
  and a PE that has passed it writes `stopped = 0` in the very next instructions, long before a
  host access through the indirect DMEM registers can complete. `pe_sync_stop()` needs no change
  for it.
- **Any non-zero `stop` word stops a PE** (the three loops test the whole word), while the
  acknowledge is always exactly 1. The TMU loop likewise takes any non-zero `request` word as a
  command and clears the whole word; class and UTIL test bit 0 only.

