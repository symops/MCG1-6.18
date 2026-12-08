# PFE checks that need only the current kernel and a second machine

Seven questions about the PFE firmware that only the board can answer and that need no new
kernel. Background and the full list of thirteen are in
`pfe-isa-research-backup/hardware_tests_pending.md` (numbers below are the
item numbers there). NAS = the WD My Cloud Gen1 (eth0); peer = any Linux machine on the same LAN.
Nothing here changes the NAS configuration; every script prints its own verdict.

| # | question | on the NAS | on the peer |
|---|---|---|---|
| 1 | Does the transmit hardware rewrite checksums of every frame or only on request? | `python3 tx-csum-probe.py eth0 <peer IPv4>` (root) | `tcpdump -vv -n udp port 47999` and read the checksum remarks |
| 3 | Can a datagram with a wrong UDP checksum reach an application? | `python3 rx-csum-probe.py listen` | `python3 rx-csum-probe.py send <NAS IPv4> [<NAS IPv6>%<iface>]` (root) |
| 4 | Do the buffer pools ever run low (the firmware then drops TCP/UDP)? | `python3 pfe-cbus-peek.py watch 30` (root; reads registers through `/dev/mem`, read-only) | a receive flood meanwhile: `python3 rx-pps-probe.py flood <NAS> 1400 60000 20` |
| 10 | Real clock rates of the PFE | `mount -t debugfs none /sys/kernel/debug 2>/dev/null; grep -e axi -e pfe /sys/kernel/debug/clk/clk_summary` | - |
| 11 | Does IPv6 multicast to a "transient" group reach the host? | `python3 mc6-transient-probe.py listen eth0` | `python3 mc6-transient-probe.py send <iface>` |
| 12 | Is there a packets-per-second ceiling on receive (the default shaper)? | `python3 rx-pps-probe.py count eth0 60` | `python3 rx-pps-probe.py flood <NAS> 18 5000 8`, then `… 18 20000 8`, `… 18 60000 8`, and the same three with `1400` |
| 13 | What does the hardware classifier recognise? | `python3 pfe-cbus-peek.py` before and after a ping, a TCP transfer, a multicast datagram: see which `PHYn_*` counters moved | the traffic |

What each answer decides:

- **1** - whether hardware TSO in the driver needs a per-segment checksum seed.
- **3** - if "bad" datagrams are delivered, the driver must stop trusting the firmware's
  "checksum verified" bit (a correctness bug, not an optimisation).
- **4** - if BMU1 free falls below 64 or BMU2 free below 128, the firmware's congestion control is
  what drops traffic under load (TCP/UDP lost, ping still answered).
- **10** - the firmware's time base assumes 250 MHz on the PE timer (1 ms tick).
- **11** - if only `ff05::1234` arrives, the class PE drops transient groups as its code says,
  and the driver should set the firmware's `FG_g_mc6_mode` word.
- **13** - which classifier results exist on this board decides which of the firmware paths described
  in the research notes are live (IP handlers, multicast handlers) and which never run.
- **12** - the same plateau for 18-byte and 1400-byte datagrams, below the offered rate, is the
  firmware's default rate limit towards the host; the driver could then reprogram or disable it.

Order does not matter; each takes under a minute. Tests 3, 11 and 12 were tried on one machine
only (loop-back or multicast loop-back), test 1 was only syntax-checked, and `pfe-cbus-peek.py`
(tests 4 and 13) was tried against a file standing in for the register space: none has run on
the board yet. `pfe-cbus-peek.py` reads device registers through `/dev/mem`; it is limited to a
fixed list of counters and version words and never touches a register with a read side effect.
The scripts need Python 3; nothing else.

## One more tool, different in kind: `pfe-pe-peek.py`

It reads the state of all eleven PEs (running or stopped, heartbeat, receive / transmit / drop
counters, the host-settable words of the class PEs, `chip_revision` of the TMUs) on the current
kernel - what items 6 and 9 of the research list otherwise need a debug kernel for. To do that
it **writes read commands to the PEs' memory-access registers through `/dev/mem`**, the same
sequence as the driver's own `pe_dmem_read()`. It never issues a write command to PE memory,
but it is a write to live hardware from outside the driver, and it has not been run on a board.
It refuses to do anything without `--yes-write-command-registers`. Use it only on a system you
can reboot, with the network interface left alone while it runs; if anything looks wrong
afterwards, reboot before drawing conclusions.

## The chip_revision test (the `mcg1-tmu-chip-rev-test` kernel)

What the byte does, from the firmware (research notes, `tmu_behaviour.md`, confirmed by
executing the image): on each of the three GEM TMUs (PE 6-8) the firmware reads
`g_qm_context + 3`. If it is zero the packet dequeue runs normally. If it is non-zero the dequeue
of a pass happens only when **bit 29 of the TMU status register `0xc1260054`** is set, and
otherwise the pass returns without taking a packet. TMU 3 (towards the host) ignores the byte. The test kernel's own comment states the gate as `if (chip_revision != 0 && !(port_ready & 1))` where `port_ready` is `0xc1260054 >> 29` - the same condition, bit 29.
So a non-zero `chip_revision` adds a hardware-gated condition in front of forwarding on the GEM
ports - the shape of a chip-revision workaround in the queue manager.

The test kernel exposes the byte as a parameter. Steps:

1. boot the `mcg1-tmu-chip-rev-test` kernel; confirm networking works (it defaults to the byte
   the firmware leaves);
2. read the current value (no `/dev/mem`, no root beyond read):
   `cat /sys/module/fsl_ls1024a_pfe/parameters/tmu_chip_rev` prints the byte of TMU0, TMU1, TMU2;
3. set it with the built-in auto-revert timer:
   `echo "1 30" > /sys/module/fsl_ls1024a_pfe/parameters/tmu_chip_rev` sets `chip_revision = 1`
   on TMU0-2 for 30 seconds, then the kernel puts it back to 0 on its own (so a hang cannot
   outlast the timer). During those 30 s run a ping and an `iperf3` through a GEM port and watch
   whether frames still leave;
4. (optional) `echo "1" > ...` sets it with no timer; `echo "0" > ...` clears it. Confirm
   forwarding recovers at 0.

Reading the result: if forwarding stops (or stalls) with the byte non-zero and recovers at zero,
bit 29 of `0xc1260054` is not set during normal operation on this silicon, so the workaround
gates real traffic. If forwarding is unaffected either way, the bit is set anyway and the byte
is inert here. Either outcome tells whether this board needs the workaround - which is the
question the test kernel was built for.
