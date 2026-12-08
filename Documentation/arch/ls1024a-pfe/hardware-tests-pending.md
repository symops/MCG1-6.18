# Questions only the board can answer (collected 2026-11-11)

Everything in this directory is a reading or an execution on a model. The items below are the
places where the conclusion depends on hardware behaviour. Each has a concrete test; none has
been run. Scripts named `tools/mcg1-diag/...` are in the user's tree
(`tools/mcg1-diag/`), not in this directory. All eight were reviewed on
2026-11-11: they compile, their register addresses match the docs, the read-only ones were run
against a stub, and the checksum frames were verified to carry correct reference sums. Ready to
run; the one that writes PE memory (`pfe-pe-peek.py`) stays gated behind its flag.

## RESULTS from real hardware (2026-12-02)

Run on the board for the first time, over a dedicated Pi4 jump/direct-link setup (SSH to the MCG1
via a Raspberry Pi; peer-based probes sent over a **direct wired cable** MCG1 `eth0` ↔ Pi `eth0`
on `192.168.200.0/24`, because the WiFi path filtered malformed frames). Seven of the questions
are now answered with live data; the rest need the debug kernel.

- **#1 (TX checksum) — ANSWERED: the GEM/GPI does NOT regenerate checksums on its own.** `tx-csum-probe`
  frames with IP checksum 0, IP checksum wrong, and UDP checksum wrong all arrived at the peer
  **unchanged/bad** (IP `bad cksum 0`/`bad cksum 8ed2`, UDP `bad udp cksum 0x5388`). So checksums
  are inserted only on explicit request (`HIF_CTRL_TX_CHECKSUM`). Consequence: firmware paths that
  leave a checksum 0 (tunnel outer header) or wrong (NAT-PT) emit invalid frames unless they set
  that bit; and hardware TSO (#16 PR) must set `HIF_CTRL_TX_CHECKSUM` per segment (resolves the
  §3 "L4 seed" open question). This **corrects** the §3 tentative hope that the GPI rewrites every frame.
- **#3 (RX checksum) — ANSWERED: the GEM drops bad-checksum frames before the host.** `rx-csum-probe`:
  5 good UDP datagrams reached the app, 5 bad ones did not, `Udp InCsumErrors +0` (kernel never saw
  them); tcpdump on `eth0` confirmed only the 5 good frames reached the host. So `HIF_CTRL_RX_CHECKSUMMED`
  is trustworthy and marking frames `CHECKSUM_UNNECESSARY` is safe — no driver bug. Matches the prediction.
- **#4 (BMU congestion) — PARTIAL: not triggered.** Under a 53 000 pps flood, `BMU1 free` stayed 256/256
  and `BMU2 free` 3840/3840 — never near the 64/128 drop thresholds. Consistent with #12: the host-queue
  shaper caps delivery at ~30k pps, so the BMU never sees the full flood rate. Depleting it would need a
  source faster than a single Pi (or a backed-up receive workload).
- **#10 (clock rates) — ANSWERED: AXI/`pfe_sys` = 200 MHz, `pfe` = 400 MHz, `gemtx` = 125 MHz**
  (from `/sys/kernel/debug/clk/clk_summary`). ~20% below the driver-header assumption of SYS/AXI 250 /
  core 500 MHz. If the PE timer is clocked from the 200 MHz domain while the firmware assumes 250, its
  "1 ms" tick is really ~1.25 ms — firmware timers run slow.
- **#11 (transient IPv6 multicast) — ANSWERED: the class PE drops transient (`ff15::`) and passes
  well-known (`ff05::`).** tcpdump on `eth0` saw the 6 `ff05::1234` probes, zero `ff15::1234`. Decisive
  detail: both groups share the same L2 multicast MAC `33:33:00:00:12:34` (MAC is the low 32 bits,
  `::1234` for both), so the GEM MAC filter cannot distinguish them — the drop is made by the class PE
  parsing the IPv6 address's transient flag, exactly as read (`FG_g_mc6_mode=0`).
- **#12 (host-queue shaper) — ANSWERED: ~30 000 pps ceiling, independent of packet size.** Direct
  `rx_packets` measurement under flood: the board received ~29 900–29 975 pps for **both** 18-byte and
  1400-byte payloads while the Pi sent 54–60k pps. A size-independent packets-per-second cap = the TMU
  shaper `tmu3_init` leaves on the host queues (the rate that could not be read from the images; RE guess
  was 2500 or 40000 — real value ~30k).
- **#13 / #15 (hardware classifier) — ANSWERED: the parser recognises L3/L4 per port, counters are
  clear-on-read.** `pfe-cbus-peek` shows per-port `V4/V6/ICMP/TCP/UDP` counts; a controlled 5-ping test
  moved the PHY1 `ICMP` counter by exactly +5 and `V4` by +5. The counters reset on each read (RX went
  4444 → 8 between reads), so they are per-interval, not cumulative.

Tooling notes: the MCG1 has no `tcpdump` by default (installed via apt over the Pi NAT for these tests);
`rx-pps-probe.py count` reported 0 (tool bug) — the direct `/sys/class/net/eth0/statistics/rx_packets`
delta was used instead. The `pfe-pe-peek.py` register-writing tool was **not** run (still gated).

**Still needing the debug kernel:** #2 (chip_revision — needs `build/mcg1-tmu-chip-rev-test`, which
also lacks the ASIX driver), #5 (UTIL off), #6 (multi-queue QoS), #9 (exception dump read), #14
(phy_port registration), #16 (load a replacement image).

| # | Question | Why it matters | Test | Needs |
|---|---|---|---|---|
| 1 | Does the transmit hardware (GPI, `GPI_TOE_CHKSUM_EN`) rewrite IPv4 header and TCP/UDP checksums of every frame, or only on request (the `TCPCHKSUM_REPLACE` action bit, value 0x40 in the transmit header's `act_phyno` byte)? | Decides whether hardware TSO needs a per-segment checksum seed; whether tunnel outer headers (checksum left 0 by the firmware) and NAT-PT output (wrong L4 checksum) are valid on the wire | `tools/mcg1-diag/tx-csum-probe.py <iface> <peer>` on the NAS, `tcpdump -vv udp port 47999` on the peer | current kernel, a second machine |
| 2 | Does `chip_revision` = 1 in the TMU context change anything? | The SoC is revision 1, the driver leaves 0; with 1 the GEM TMUs wait for a "port ready" bit | test kernel `build/mcg1-tmu-chip-rev-test`, `tmu-chip-rev-test.sh <peer>` (auto-revert) | the test kernel |
| 3 | Is `HIF_CTRL_RX_CHECKSUMMED` withheld for frames whose checksum the hardware could not verify? | The driver marks such frames `CHECKSUM_UNNECESSARY`; the firmware only forwards one status bit | `tools/mcg1-diag/rx-csum-probe.py listen` on the NAS, `… send <NAS IPv4> [<NAS IPv6>%<iface>]` as root on a peer: 5 good and 5 bad-checksum UDP datagrams per family; the listener reports what reached the application and how far the kernel's checksum-error counters moved, with a verdict (tried over loop-back only). Prediction from the driver and the public MAC description: with `NETIF_F_RXCSUM` on (the default) the driver sets the GEM's `RXCHKSUMEN`, and a GEM with that bit "discards frames with bad IP, TCP or UDP checksums" (`c2000doc/pfe_emac.t2t`), so the bad datagrams should vanish before the kernel and the MAC's `UDP_CKSUM` counter (EMAC + 0x1b0) should rise by 5 | current kernel, a second machine |
| 4 | Can the two congestion counters (`0xc1020020`, `0xc1020024`) fall below 64 / 128 under load? (That they count BMU1 / BMU2 buffers is no longer a guess: the thresholds are named `bmu1_threshold` and `bmu2_threshold` in the image's DWARF, `ICCTAB`.) | Below the thresholds the class PE drops TCP/UDP and keeps ARP/ICMP - "ping works, transfers stall" | `tools/mcg1-diag/pfe-cbus-peek.py watch 30` on the NAS during a receive flood (`rx-pps-probe.py flood …` on a peer): it samples `REM_BUF_CNT` / `CURR_BUF_CNT` of both BMUs once a second through `/dev/mem`, read-only, and prints the lowest free counts | current kernel (`CONFIG_DEVMEM=y`, no `IO_STRICT_DEVMEM`) |
| 5 | Does the network work with the UTIL PE not started? | UTIL only keeps time on this board; a replacement firmware could leave it out at first | boot a kernel that skips `util_enable()` | a debug kernel |
| 6 | Does `g_qos_enable[port]` = 1 give 16 transmit priorities as the model says (queue = `qNo`, queue 15 first)? | Transmit QoS for the driver | write the byte through the driver's DMEM access, send on two queues, watch which starves | a debug kernel with multi-queue TX |
| 7 | Can the PE images be reloaded without a reboot? | Needed for any firmware experiment | `unbind` / `bind` of `fsl-ls1024a-pfe` (the network drops meanwhile) | a second way into the box |
| 8 | Does the hardware parser run again on a packet the UTIL PE injects into the class PE (parse word and flow hash of the decrypted inner packet)? | Without it the class PE cannot fast-path a packet that came out of inbound IPsec; it would go to the host | needs an IPsec configuration; not relevant to the 6.18 driver | - |
| 9 | Do `pe_status` and the 80 bytes at `exception_dump` (class/util DMEM `0x1fa8`, tmu `0x0028`) read as `pe_exception_dump.md` says? | A stopped PE leaves the faulting address and all registers there; a ready decoder turns any future PE crash into a report | read them on a healthy system through the debug kernel (expected `"RUN "`, a moving counter); no exception is provoked | a debug kernel with PE memory read |
| 10 | What are the real rates of the `axi` / `pfe_sys` and `pfe` clocks? | The firmware's time base assumes 250 MHz on the PE timer (1 ms tick); the driver header says SYS/AXI 250 MHz, core 500 MHz | `grep -e axi -e pfe /sys/kernel/debug/clk/clk_summary` (needs debugfs mounted) | nothing new |
| 11 | Does IPv6 multicast sent to a "transient" group (`ff15::…`) reach the host? | As coded the class PE drops it (`FG_g_mc6_mode` = 0) if the hardware parser flags the frame as multicast; well-known groups (`ff05::…`) are passed | `tools/mcg1-diag/mc6-transient-probe.py listen eth0` on the NAS, then `… send <iface>` on a LAN peer; the listener prints what arrived for each group and a verdict (tried on one machine through multicast loop-back only) | nothing new |
| 12 | Does the shaper that `tmu3_init` leaves enabled on the host queues (`clk_div` 4, weight 2.5, bucket 1) limit the receive rate? | Everything for the host CPU passes it; its rate cannot be read from the images. A packet-rate cap would limit small-packet receive throughput | `tools/mcg1-diag/rx-pps-probe.py count eth0` on the NAS and `… flood <NAS> <size> <rate>` on a peer (tried on loop-back only), or by hand: first any TCP receive test (`iperf3 -s` on the NAS, `iperf3 -c` on a peer): the packets-per-second ceiling it shows; then a UDP flood with small datagrams at rising rates (`iperf3 -u -l 64 -b …`) and with 1400-byte ones, received packets per second on the NAS (`ip -s link`); look for a plateau in packets per second that is the same for both sizes (candidates from the public header: 2500 or 40 000 per second) | nothing new |
| 13 | What does the hardware classifier recognise on this board? (per-port counters `PHYn_V4_PKTS`, `V6_PKTS`, `TCP`, `UDP`, `ICMP`, `IGMP`, `INTF_MATCH_PKTS`, `CHKSUM_ERR_PKTS` in the CLASS CSR block, named in `c2000doc/pfe_class_csr.t2t`) | Which firmware path a frame takes depends on the parser's result ("IP for us", multicast, VLAN); these counters are the only host-visible trace of it | `pfe-cbus-peek.py` before and after known traffic (a ping, a TCP transfer, a multicast datagram): see which counters move | current kernel |
| 14 | What in the firmware/hardware uses the `phy_port[]` registration? (That it is needed for receive is already ANSWERED - the driver confirmed on hardware RX stays at 0 without it.) | The driver source says receive stayed at 0 without it, but the image reads only one byte of the array (`_M_Rx_put_channel`, the interface index, copied into the working record) and on the model 7000 packets come out the same whatever the array holds (`class_phy_port_effect.py`); the same commit also set `CLASS_TOE` and the real MAC address | a test kernel with a switch that skips `pfe_eth_class_register_port()`: does receive still work? And one that leaves `CLASS_TOE` clear. The firmware never reads `CLASS_ROUTE_MULTI`, so with `CLASS_TOE` clear the thing to look at is what the hardware hands over: the receive counters of the class PEs (`pe_status` +8 and +16) say whether frames arrive and whether they are dropped, the parser word and receive status of a slot say why | a test kernel |
| 15 | Which bits does the hardware parser set in the parser word on this board - in particular `0x800` and `0x1000` (hash valid when either is set and bit 31 is clear)? | With either set the original class image fetches a connection-table bucket from DDR for every IPv4 TCP/UDP packet as well (it always does for IPv6), although the table is empty; without them it does not (`class_replacement.md`, "Every bit of the parser word"). It decides how much work the original does per received packet, and it is the one bus access the replacement class image leaves out | the parser word is a per-packet value in the packet slot, so catching it by polling data memory through the slow `MEM_ACCESS` path is racy; the practical reads are the per-port CLASS classifier counters of question 13 (`V4_PKTS`, `TCP`, `UDP` ... tell what the hardware recognised) and, for the exact bits, a debug kernel that logs the class parse word once per received frame | question 13's counters now (`pfe-cbus-peek.py` already reads the per-port `V4/V6/TCP/UDP/ICMP/IGMP/INTF_MATCH/CHKSUM_ERR` counters), or the debug kernel for the exact bits |
| 16 | If a replacement image is ever loaded: does the PE come up, and does anything in the hardware depend on the reads and the timing the model cannot see? | The three replacements match the originals on the model in memory, register writes and (after today's changes) register reads, except the bucket fetch of item 15; they run two to three times fewer instructions per packet (`class_replacement.md`). Hardware side effects of reads and any dependence on pass time are unknown | the owner's decision. Least invasive order: UTIL alone first (nothing is ever sent to it), then TMU, then class; after each: `pe_status` of the PEs (`"RUN "`, moving heartbeat), then traffic. A way back (the original files, a second way into the box) before any of it | a test kernel with the one file swapped |

Order suggested: 1, 3, 4, 10, 11, 12 and 13 need nothing new and answer the most; 15 answers a question about the original firmware itself with a read-only look; 2 is ready; 5-9 need the debug
kernel that was agreed to be built once board access is arranged.

Items 6 (the read-back part) and 9 could also be done on the current kernel with
`tools/mcg1-diag/pfe-pe-peek.py`: the host reaches PE data memory through the
`MEM_ACCESS_ADDR` / `MEM_ACCESS_RDATA` registers of the CLASS, TMU and UTIL blocks (the driver's
`pe_dmem_read()`; documented in `c2000doc/pfe_class_csr.t2t`). That tool writes read commands to
those registers through `/dev/mem`, so it is gated behind an explicit flag and is the user's
call; it has not been run on a board.

**What the MAC lets through, from the driver (context for items 11 and 13).** `pfe_eth.c`
programs the GEM's address filter the usual way: the interface's own address in specific-address
register 1 (further unicast addresses from 2 on), broadcast allowed, and the 64-bit multicast
hash register built from the kernel's multicast list (all ones with `IFF_ALLMULTI`, "copy all"
with `IFF_PROMISC`). So a frame reaches the class PE because of a specific-address match, the
broadcast bit, or a multicast hash hit - and the MAC reports which in the receive status
(`SPECn_ADD_MATCH`, `MC_HASH_MATCH`, `c2000doc/pfe_gpi.t2t`). It is a fair guess, not more,
that the classifier's "for us" and "multicast" results, which select the firmware path, are
derived from those bits; item 13's counters are the way to see it.
For item 11 this means the two probe groups are equivalent in front of the firmware:
`ff05::1234` and `ff15::1234` map to the same Ethernet address `33:33:00:00:12:34` and the same
hash bit, so if one arrives and the other does not, the difference was made behind the MAC.
