# TMU PE firmware (`tmu_c2000.elf`) — behavioural description

Written 2026-11-10 from the decoded listing (`full_disassembly_annotated.txt`, viewer `show_fn.py`).
Sources: the firmware binary itself, its own symbol table and DWARF, and the encoding model in
`ISA_FINDINGS.md`. No vendor source was used. Confidence marks: **[S]** read statement by statement,
**[O]** read in outline (control flow and hardware accesses certain, some arithmetic summarised),
**[?]** open.

**Destination caveat (2026-11-10, late):** until this date the viewer dropped the destination
register of three-address forms (`e0 0X` / `e4 XX` leaders). Statements written before the fix
may name the wrong result register of such an operation; the regenerated
`full_disassembly_annotated.txt` is authoritative.

The file has 15 functions and about 2.6 KB of code. One copy runs on each of the four TMU PEs
(PE ids 6-9); id 9 ("TMU 3") serves the host/exception port and takes a different init path.

## Data

| Object | Address | Role |
|---|---|---|
| `pe_status` | 0x080 | word 0 = state tag, word 4 = heartbeat / error code, word 8 = scheduling passes, word 12 = dequeues |
| `msg_mbox` | 0x4c8 | word 0 = command bits from the host, word 12 = "request pending" |
| `sync_mbox` | 0x5a8 | word 0 = stop request, word 4 = stopped acknowledge |
| `g_qm_cmd_info` | 0x1a8 | ten 12-byte shaper command records written by the host |
| `g_qm_context` | 0x228 | 672 bytes, see below |
| `phymask` | 0x168 | eight 32-bit queue masks, TMU 3 only |
| `tx_trans` | 0x5b0 | per-queue dequeue counters |
| `stats` | 0x4d8 | optional 64-bit counters (enabled by `gFpStatFeatureBitMask`) |

`g_qm_context`: byte 0 = PE id, byte 1 = number of shapers, byte 2 = number of schedulers,
byte 3 = a per-TMU flag; shaper `i` (0-9) is a 16-byte record at `+4 + 16·i` =
{register base `0xc102_0000 + i·0x1_0000`, queue mask, …}; scheduler `j` (0-7) is a 48-byte record
at `+164 + 48·j` = {register base `0xc11c_0000 + j·0x1_0000`, group queue mask (+4), algorithm
(byte +12), queue count (byte +13), round-robin position (byte +14), eight queue masks (+16…+44)};
`+548…+611` = queue-number → scheduler-bit table (16 words); `+612…` = per-queue bytes;
`+628…` = 16-bit weight per queue (read by `tmu_scheduler_config`).

Hardware registers used (CBUS): `0xc1260000` status, `0xc1260054` phy/port select,
`0xc1260048` dequeue command, `0xc1260008` a counter, `0xc1260060` post-dequeue write, plus the
per-shaper and per-scheduler register blocks above. Every CBUS store is followed by a `nop`.

## Control flow

`tmu_main` **[S]**
```
pe_status[0] = "INIT";  tmu_init();  pe_status[0] = "RUN ";
for (;;) {
    pe_status[4]++;                                   /* heartbeat */
    if (msg_mbox[12]) { tmu_process_cmds(msg_mbox[0]); msg_mbox[12] = 0; }
    if (sync_mbox[0]) { sync_mbox[4] = 1; continue; } /* host asked the PE to hold */
    sync_mbox[4] = 0;
    M_QM_process_packet();
}
```

`tmu_init` **[S]**: `memset(&g_qm_context, 0, 672)`; `id = rcsr CONFIG.MPID` (`e8 65 | 3c 82`; reads the PE id,
believed to be a user-CSR read); `g_qm_context.id = id`; `tmu_init_queue_mapping(id)`;
`if (id == 9) tmu3_init(); else tmu_gem_init();`

`tmu_init_queue_mapping(id)` **[S]**: only for `id == 9`:
`phymask[] = { 0, 0x000f, 0x4000, 0x400f, 0xbff0, 0xbfff, 0xfff0, 0xffff }`.

`tmu_process_cmds(cmd)` **[S]**: `if (cmd & 0x10) tmu_shaper_config(); if (cmd & 0x08) tmu_scheduler_config();`

`tmu_baseaddr_init` **[S]**: stores the 10 shaper and 8 scheduler register bases listed above.

`tmu_gem_init` **[S]** (ids 6-8): bases; clear 16 per-queue bytes; 0 shapers, 2 schedulers;
scheduler 0 = queues 0-7 (masks `1<<0 … 1<<7`, group `0x00ff`, 8 queues, algorithm 0),
scheduler 1 = queues 8-15 (masks `1<<8 … 1<<15`, group `0xff00`, 8 queues, algorithm 0);
position words `0x03020100`, `0x07060504` → scheduler 0 `[reg+12]`, `[reg+16]`;
`0x0b0a0908`, `0x0f0e0d0c` → scheduler 1; `[reg+0] = 0` for all schedulers; `[reg+0] = [reg+4] = 0`
for all shapers; scheduler-bit table `qbit[i] = 1 << (i > 7)` for 16 queues — 1 for queues 0-7 (scheduler 0), 2 for queues 8-15 (scheduler 1); the on-stack table is `t[0] = 0`, `t[i] = setgt(i, 7)`.

`tmu3_init` **[S]** (id 9): bases; per-queue bytes `+612…+615 = 8`, `+626 = 4`; 1 shaper
(`mask = 0xbff0`), 4 schedulers; scheduler 1 queue masks `1, 2, 8, 0x20, 0x40, 0x100, 0x400, 0x1000`
(group `0x156b`), scheduler 2 `0x80, 0x200, 0x800, 0x2000` (group `0x2a80`), scheduler 3
`0x4000, 0x8000` (group `0xc004`); position words `0x05030100`, `0x0c0a0806`, `0x0d0b0907`,
`0x000f0e02`; every scheduler `[reg+0] = 3` and weight registers `[reg+4]`, `[reg+32…+60]` loaded
with 1280 / 592 / 4096 / 1872; every shaper `[reg+0] = 1`, `[reg+4] = 0x3fffffff`; two queue-bit
tables; shaper 0 `[reg+0] = 0x00040001`, `[reg+4] = 1664`.
`tmu3_init` re-checked line by line (2026-11-10), exact layout and two corrections **[S]**:
```
tmu_baseaddr_init();
ctx.qbyte[0..3] = 8;  ctx.qbyte[4..15] = 0;  ctx.qbyte[14] = 4;
ctx.num_shapers = 1;  ctx.shaper[0].mask = 0xbff0;  ctx.num_schedulers = 4;
                 alg  inputs  group    queue masks                                position words [reg+12], [reg+16]
scheduler 0:      3     1     0x0010   0x10                                       4, 0
scheduler 1:      3     8     0x156b   1, 2, 8, 0x20, 0x40, 0x100, 0x400, 0x1000  0x05030100, 0x0c0a0806
scheduler 2:      3     4     0x2a80   0x80, 0x200, 0x800, 0x2000                 0x0d0b0907, 0
scheduler 3:      3     3     0xc004   4, 0x4000, 0x8000                          0x000f0e02, 0
for (each of the 8 scheduler register blocks) { reg[0] = 3;  reg[4] = 1280;
    reg[32..60] = 592, 1280, 4096, 1872, 4096, 592, 1872, 1280; }
for (shapers 1..9) { reg[0] = 1;  reg[4] = 0x3fffffff; }
for (q = 0; q < 16; q++) ctx.qbit[q] = 1 << sched_of[q];      /* sched_of = 1,1,3,1,0,1,1,2,1,2,1,2,1,2,3,3 */
for (q = 0; q < 16; q++) ctx.qbit[q] = 1 << (t2[q] + 8);      /* t2 = sixteen zeros: every word becomes 0x100 */
shaper 0: reg[0] = 0x00040001;  reg[4] = 1664;
```
Corrections: scheduler 0 is not empty — it serves queue 4 alone (the group and mask words are
written with the value 16 left in a register by the preceding loop); scheduler 3 has three
inputs, queues 2, 14 and 15 (the earlier text listed only `0x4000, 0x8000`). The position words
are the queue numbers of each scheduler's inputs, one byte per input, lowest byte first.
Recorded as coded: the two "queue-bit tables" are one table — both loops store through the same
pre-incremented pointer (`ctx + 548 + 4q`, identical encodings `e0 80 | bX`), so the second loop
overwrites the scheduler bits with `1 << 8` for every queue, and the word that
`M_QM_process_packet` writes to `0xc1260060` after each dequeue is `0x100` on TMU 3 whatever
the queue. (`tmu_gem_init` has only the first loop.) Whether the source meant a second array or
an OR is not visible in the binary.

`tmu_shaper_config` **[S]**: for shaper `i` and command record `r = g_qm_cmd_info[i]` (12 bytes):
`if (r.enable) { reg[0] = (r.word4 << 16) | 1; reg[4] = ((r.byte1 & 3) << 8) | r.byte3 | (r.word8 << 10); } else reg[0] = 0;`

`tmu_scheduler_config` **[S]** (corrected 2026-11-10 late, after the `bic` form was decoded):
```
for each scheduler s (48-byte records):
    m = s.group;  w0 = w1 = 0;
    for (k = 0; k < 8; k++) {
        if (m == 0) { reg[4*(8+k)] = 0;  continue; }
        q = get_lowest_bit(m);  m &= ~(1 << q);            /* take the queues of the group, lowest first */
        w = ctx.half[628 + 2*q];  reg[4*(8+k)] = w ? w : 1; /* weight, 0 is replaced by 1 */
        v = (q & 0x1f) << (8*k);  if (k > 3) w1 |= v; else w0 |= v;
    }
    reg[12] = w0;  reg[16] = w1;  reg[0] = (s.algo & 0xf) | 16;
```
(The slots are filled from the scheduler's *group* mask, one queue per slot in ascending queue
order; the earlier text said "per-slot mask".)

`M_QM_process_packet` **[S]** (re-read 2026-11-10 from the regenerated listing, all destinations checked)
```
st = *(0xc1260000);  if (st & 7) return;
ready = (st >> 3) & 0xffff;                       /* one bit per queue */
sel = *(0xc1260054) >> 29;                        /* 3 bits */
if (ctx.id == 9)        ready &= phymask[sel];
else if (ctx.flag && !(sel & 1)) return;
sh = (st >> 19) & 0x3ff;  mask = ~0;              /* one bit per shaper */
for (i = 0; i < ctx.nshapers; i++)
    if (!((sh >> i) & 1)) mask &= ~shaper[i].queues;  /* `bic`; word at ctx + 8 + 16*i */
mask &= ready;  if (!mask) return;
pe_status[8]++;
n = ctx.nschedulers;
for (s = n - 1; s != -1; s--) if (scheduler[s].group & mask) break;
if (s == -1) { pe_status[4] = 0xdead0100 + n; pe_status[0] = "STOP"; halt; }
q = QM_get_packet(&scheduler[s], mask & scheduler[s].group);
if (q < 0) { pe_status[4] = 0xdead0200 + s; pe_status[0] = "STOP"; halt; }   /* -1 = time-out */
*(0xc1260048 + ctx.qbyte[q]) = q | 0x80;  nop;    /* ctx.qbyte[q] = byte at ctx + 612 + q */
pe_status[12]++;  tx_trans[q]++;
if (gFpStatFeatureBitMask & 1) stats.q64[q + 1] += 1;            /* 8-byte slots, low word at +4 */
if (gFpStatFeatureBitMask & 2) { stats.word136++;  stats.q64[0] += *(0xc1260008 + 4*q); }
*(0xc1260060) = ctx.qbit[q];  nop;                /* word at ctx + 548 + 4*q */
```
The per-shaper word is the set of queues the shaper governs, and the instruction is an and-not
(`e3 09 | 3c dd` = `bic`; it was first printed as a plain `and`, which had led to the opposite
"pass mask" reading here): `tmu3_init` stores `0xbff0` for shaper 0, so while that shaper has its
status bit clear queues 4-13 and 15 are withheld and queues 0-3 and 14 stay eligible. `ctx.qbit[]` is the 16-word table that the init functions fill by
pre-increment from `+544` (first word at `+548`): `1 << t[q]`, the bit of the scheduler serving
queue `q` (on the GEM TMUs; on TMU 3 every word ends up as `0x100`, see `tmu3_init`). The register at `0xc1260008 + 4·q` is read once per dequeue and accumulated into the
first 64-bit counter. Settled 2026-11-11 from the image's own DWARF: that counter is `tmu_stats.total_bytes_transmitted`, so the register holds the **length in bytes of the packet just taken from queue `q`**.

(Re-checked line by line 2026-11-10 together with `M_QM_process_packet`, `tmu_baseaddr_init` and `tmu_gem_init`: all four agree; `tmu_gem_init` also zeroes the queue-mask word of all ten shaper records. With this every one of the 15 TMU functions has been verified against the final listing.) `QM_get_packet(sched, mask)` **[S]**: hardware-assisted algorithms (`sched.algo` = 1 or 2; any other
value takes the software path below): `req = sched.algo | 16 | OR over i < sched.nqueues of
((sched.q[i] & mask) ? (1 << i) << 8 : 0)`; **`[reg+0] = req`**; poll **`[reg+8]`** up to 10000 times
for bit 15; return `[reg+8] >> 24`, or −1 on time-out. (Corrected 2026-11-10 late: the store is the
post-increment form `sw [r11]+8`, which the listing used to print as `[r11+8]`, so the two
registers were swapped in the earlier text.) Software path: `cand = mask & sched.group`; for
`algo == 3` (round robin) `t = cand & ~(−1 << sched.rr)` — only positions *below* the last
served one — and `cand = t` unless `t` is empty; `q = get_highest_bit(cand)`; `sched.rr = q`.
Any other algorithm value: strict priority, `get_highest_bit(cand)`.

(Re-checked line by line 2026-11-10, with `tmu_main`, `tmu_init`, `tmu_process_cmds`, `tmu_init_queue_mapping`, `tmu_shaper_config`: all agree; `get_highest_bit` returns `x − 1` for `x <= 1`, i.e. −1 for 0.) `get_highest_bit(x)` / `get_lowest_bit(x)` **[S]**: binary search for the highest set bit;
linear scan for the lowest, −1 for 0. `memset` **[S]**: byte loop. `handle_exception(code)` **[S]**: `pe_status.cpu_state = "DEAD"; pe_status.activity_counter = code; pe_status.cpu_state = "STOP";` stop instruction, self-loop. (Earlier wording:
store a status word and halt.)

Executed 2026-11-11 (`../listing_tmu_rest.py`): `get_highest_bit` and `get_lowest_bit` give the
expected bit index for 1280 inputs each (0, every power of two, random masks with every top bit
1-31), which also runs the over-16-bit branch the image itself never reaches;
`handle_exception(0x12345678)` leaves `cpu_state` as `"****"` → `"DEAD"` → `"STOP"` with the
argument in `activity_counter`, then stops. A host polling `pe_status` therefore sees `"STOP"`
plus the cause code, never `"DEAD"` (it is overwritten two instructions later). No instruction
in the decoded functions calls or jumps to `handle_exception`; it is reached from the nine
exception vectors through `__handle_exception`, which saves the registers and passes the
interrupted address as the code (`pe_exception_dump.md`).

## Halt convention

A fatal condition writes an error code `0xdeadNNnn` to `pe_status[4]`, the tag `"STOP"` to
`pe_status[0]`, executes the stop instruction (`3a 80`) and then branches to itself.

Can either stop happen with the 6.18 driver? Not in the state `tmu_init` leaves
(`../listing_tmu_selfstop.py`, executed 2026-11-11). The scheduler tables it builds are

| PE | shapers | schedulers (algorithm, queue mask) |
|---|---|---|
| 6, 7, 8 (GEM ports) | 0 | #0 strict priority `0x00ff`, #1 strict priority `0xff00` |
| 9 (host, HIF_NOCPY, UTIL) | 1 | #0 round robin `0x0010`, #1 round robin `0x156b`, #2 round robin `0x2a80`, #3 round robin `0xc004` |

so every one of the 16 queues is owned by a scheduler (no `0xdead01nn`), and no scheduler uses
a hardware-assisted algorithm (1 or 2), the only code that can time out (no `0xdead02ss`). 4928
offers - every single queue and 600 random combinations of ready queues, shaper credit bits
and destination-ready bits, for the four TMUs and for `chip_revision` 0 and 1 - end without a
stop. The tables change only through `tmu_process_cmds` (host command bits 3 and 4), and the
6.18 driver has no code that writes scheduler or shaper configuration. So a `"STOP"` in a TMU's
`pe_status` on this board would mean a real exception or corrupted TMU memory, not a
configuration the firmware rejects; the `chip_revision` test kernel cannot cause one this way.

## Open points

* (Settled 2026-11-10: the table in `tmu_gem_init` is `t[i] = (i > 7)`; `e0 2X | 3Y 1L` = signed set-if-greater.)
* (Settled 2026-11-10: `e8 65 | 3c 82` = `rcsr rN, CONFIG[0x12]` = MPID, the Multiprocessor ID register; `id & 0xff` is stored.)
* (Settled 2026-11-10: the shaper word in `M_QM_process_packet` at `ctx + 8 + 16·i` is the set of queues the shaper governs, removed with `bic` while the shaper's status bit is clear; the function is [S].)
* (Settled 2026-11-11: the per-queue register `0xc1260008 + 4·q` is the byte length of the packet just dequeued from queue `q`; it is added to `tmu_stats.total_bytes_transmitted`.)

## `chip_revision`: a host-supplied switch the 6.18 driver leaves at 0 (2026-11-11)

`ctx.flag` in `M_QM_process_packet` is `g_qm_context.chip_revision` (byte +3; the listing has
`lbu [ctx+3]`). For the three GEM TMUs (ids 6-8) the function reads

```
if (chip_revision != 0 && !(sel & 1)) return;      /* sel = *(0xc1260054) >> 29 */
```

i.e. on a non-zero revision it dequeues only while the "destination can take a packet" bit of
its port is set, and on revision 0 it does not look at that bit at all. (TMU 3 ignores the
field: it always masks with `phymask[sel]`.)

Nothing in the TMU image writes the field: `tmu_init` clears the whole context
(`memset(&g_qm_context, 0, 672)`) and sets only `tmu_id`; `ptr_field_uses.py g_qm_context`
finds no store to +3 in any function. The context is in `.dmem_sh`, so the value has to come
from the host after the PE has started. The 6.18 GPL driver does not provide it: its only
writes into PE data memory are the mailboxes, the firmware load and the per-port interface
index / MAC address in the class PEs (`pfe_ctrl.c`, `pfe_hw_lib.c`, `pfe_eth.c`), and its own
`pfe_chip_rev` — which the driver reads as 1 on this SoC — is used only on the host side (a
queue-depth workaround for revision 0).

Consequence, as coded: under the 6.18 driver the GEM TMUs run their revision-0 path on
revision-1 silicon and never wait for the port's ready bit. Whether that matters on hardware
is not known — the board transmits at 380 Mbit/s without visible trouble — and what the
original host software wrote here was not looked up (it is outside the sources this work
uses). A driver experiment is cheap: write the revision byte to DMEM address
`g_qm_context + 3` (`0x22b`) of PEs 6-8 once they run, and compare transmit behaviour under
back-pressure.

Context from the driver itself (added 2026-11-11). `pfe_hw_lib.h` and `pfe_platform.c` of the
6.18 driver document a host-side workaround that exists only for revision 0 — "workaround for
the reordered packet and BMU2 buffer leakage issue", which limits every TMU queue to a depth of
31 — and record that an earlier state of this port applied it by mistake (the revision was
read as 0), which matched the receive-side symptom being chased at the time (BMU2 buffers
piling up). So revision 0 silicon has a known problem around the TMU, the host half of its
handling is revision-gated, and the firmware has its own revision-gated half in exactly this
function. The driver now gets the host half right (revision 1, full queue depth) while the
firmware half still runs as revision 0. That does not show the mismatch is harmful, but it
makes it the first thing to try if transmit-side reordering or buffer loss is ever suspected
on this board.

## TMU 3: who is behind which queues (2026-11-11)

TMU 3 (PE id 9) is "port 3" for the class and UTIL images. Putting its tables next to the
callers in the other two images gives the plan of its 16 queues:

| Queues | `phymask` bit (`*(0xc1260054) >> 29`) | Destination | Evidence |
|---|---|---|---|
| 0-3 (`0x000f`) | bit 0 | **the UTIL PE** — queue 0 inbound IPsec, 1 outbound IPsec, 2 RTP relay, 3 IPv4 reassembly | class sets `output_port = 3` with exactly these queue numbers before `M_PKT_TX_util_process_packet(mtd, channel)` (`class_behaviour.md`) |
| 4-13 and 15 (`0xbff0`) | bit 2 | **the host** (HIF) — 5 for marked ("special") packets incl. LRO, 6 / 8 / 10 / 12 by input port (GEM0, GEM1, GEM2, ports 3-4) from `send_to_host_port` and from `M_EXPT_process_packet`, which adds 1 when the packet already carried a non-zero queue — so 7 / 9 / 11 / 13 are the same destinations at higher priority (corrected 2026-11-11: an earlier version of this row listed them as unused); 12 / 13 also from `M_PKT_TX_process_packet` for port 3 / 4; no caller was found for 4 and 15 | `send_to_host_port` in both images |
| 14 (`0x4000`) | bit 1 | most likely **HIF_NOCPY** (by elimination, see below); no caller in class or UTIL uses queue 14 of port 3 | driver PHY list |

The GPL driver confirms that there are exactly three destinations behind this TMU. Its `tmu_init()` (`pfe_hw_lib.c`) gives the TMU block six output PHYs: `TMU_PHY0…2_INQ_ADDR` = the three EGPI blocks (the GEM ports, served by TMU PEs 6-8), `TMU_PHY3_INQ_ADDR` = `HGPI` (the host interface), `TMU_PHY4_INQ_ADDR` = `HIF_NOCPY_RX_INQ0_PKTPTR`, `TMU_PHY5_INQ_ADDR` = `UTIL_INQ_PKTPTR`. PHY 3, 4 and 5 are the fourth TMU PE's: host, HIF_NOCPY and the UTIL PE. Queues 0-3 are UTIL and the big group is the host by their callers; the remaining single queue 14 is then HIF_NOCPY. A second, independent pointer is `qresult_regoffset[]`, the byte added to `0xc1260048` when the selected queue is reported: `tmu3_init` sets it to 8 for queues 0-3, 4 for queue 14 and 0 for the rest. Three result registers at `+0x48`, `+0x4c`, `+0x50`, in the driver's PHY order 3, 4, 5: offset 0 = PHY 3 (HGPI, the host group), offset 4 = PHY 4 (HIF_NOCPY, queue 14), offset 8 = PHY 5 (UTIL, queues 0-3). So queue 14 → HIF_NOCPY rests on the register layout as well as on elimination. The status bits read from `0xc1260054` are in the opposite order (bit 0 = the UTIL group, bit 2 = the host group); that pairing comes from `phymask` alone.

So the three bits read from `0xc1260054` are "this destination can take a packet" flags, and
`ready &= phymask[sel]` simply withholds the queues of a destination that is busy. The one
shaper of TMU 3 has `qmask = 0xbff0` — the host group exactly: it is a rate limit on traffic
towards the host CPU, and the UTIL queues are outside it. Scheduler membership
(`tmu3_init`): queue 4 alone on scheduler 0; queues 0, 1, 3 (UTIL) share scheduler 1 with host
queues 5, 6, 8, 10, 12; host queues 7, 9, 11, 13 (the prioritised exception traffic) are scheduler 2, which is served before scheduler 1; UTIL queue 2 (RTP) is on
scheduler 3 with 14 and 15. `M_QM_process_packet` serves the highest-numbered scheduler with
a ready queue first, so RTP hand-offs to UTIL overtake everything else.

## DWARF member names for this document (2026-11-11)

The text above was written with positional names. The image's DWARF (`dwarf_structs_tmu.txt`)
gives the real ones:

| Name used above | DWARF member | Structure |
|---|---|---|
| `ctx.id`, `ctx.nshapers`, `ctx.nschedulers` | `tmu_id`, `num_shapers`, `num_sched` (`chip_revision` at +3) | `tQM_context` (672 bytes) |
| `shaper[i]` (+4, 16 bytes each, 10 of them); its "queues" word at +4 of the record | `shaper[i]`: `baseaddr`, `qmask`, `shaper_rate`, `bucket_size` | `tQM_ShaperDesc` |
| `scheduler[s]` (+164, 48 bytes each, 8 of them); "group" word, `algo`, `nqueues`, `q[i]` | `sched[s]`: `baseaddr`, `qmask`, `alg`, `numqueues`, `current_qnum`, `queue_mask[8]` | `tQM_SchedDesc` |
| `ctx.qbit[q]` (+548), written to `0xc1260060` after a dequeue | `q_len_masks[q]` | `tQM_context` |
| `ctx.qbyte[q]` (+612), the offset added to `0xc1260048` for the dequeue command | `qresult_regoffset[q]` | `tQM_context` |
| the 16 halfwords at +628 | `weight[q]` | `tQM_context` |
| (size) | members end at +660, `DW_AT_byte_size` is 672: the structure is 16-byte aligned | `tQM_context` |
| `stats.q64[0]`, `stats.q64[q + 1]`, `stats.word136` | `total_bytes_transmitted`, `emitted_pkts[q]`, `total_pkts_transmitted` (`peak_queue_occ[16]` at +140) | `tmu_stats` (204 bytes) |
| the shaper control record written by the host | `enable`, `int_wt`, `frac_wt`, `clk_div`, `max_credit` | `tQM_ShaperDesc_ctl` |

The names bear on two readings. `q_len_masks` says the word written to `0xc1260060` after each
dequeue is a *queue-length* mask, not (as worded above) "the bit of the scheduler serving the
queue"; the value is the same `1 << t[q]`, so the code reading stands and only the
interpretation of the register is open. And `qresult_regoffset` confirms that
`0xc1260048 + offset` is where the result of the queue selection is reported back to the
hardware.

**What `q_len_masks` most likely is (inference, 2026-11-11).** The two loops of `tmu3_init`
build the word from two different indices: the first stores `1 << sched_of[q]`, the second
`1 << (t2[q] + 8)`. A context has 8 schedulers and 10 shapers (`sched[8]`, `shaper[10]`), so
bits 0-7 can name a scheduler and bits 8-17 a shaper; `tmu_gem_init`, which configures no
shaper, has only the scheduler loop. Read with the DWARF name, the word written to
`0xc1260060` after every dequeue would then be the set of scheduler and shaper accounts that
the length of the packet just sent is charged to — "queue length masks". Under that reading
the intended value in `tmu3_init` is the OR of the two loops, and what the code leaves
(`0x100` for every queue, see above) charges shaper 0 only: no scheduler is charged, and
shaper 0 is charged even for the queues its own mask (`0xbff0`) excludes (0-3 and 14). What
the hardware does with the register was not observed; the bit ranges and the name are the
evidence.
* The 64-bit statistics counters are updated with a 32-bit add; the high word is rewritten
  unchanged (same idiom as in the class firmware).

## Differential test: the decoded listing executed against `tmu_model.c` (2026-11-11)

`listing_interp.py` executes the compact listing text of the 15 TMU functions (858 instructions)
on a fake DMEM loaded from the ELF and a dictionary of hardware registers; `listing_diff.py` runs
on it the scenarios of `tmu_model.c`'s `TMU_MODEL_DUMP` main and compares a canonical dump line
by line: all of `g_qm_context` (header bytes, 10 shapers, 8 schedulers with their `queue_mask[8]`,
`q_len_masks`, `qresult_regoffset`), `tx_trans`, `pe_status` (`cpu_state`, `rx`, `tx`), `stats`
and the final value of every hardware register written.

    cc -DTMU_MODEL_SELFTEST -DTMU_MODEL_DUMP tmu_model.c -o tmu_dump && ./tmu_dump > model_dump.txt
    python3 listing_diff.py model_dump.txt

| scenario | what it exercises |
|---|---|
| init gem, init tmu3 | `tmu_init` for PE id 6 and 9 |
| gem q0; q0+q9 | `M_QM_process_packet`, `chip_revision` 0 |
| gem rev1 not ready; rev1 ready, stats on | the `chip_revision` gate on 0xc1260054, statistics with a 1514-byte length |
| tmu3 q2+q6; shaper empty; host not ready | TMU 3 scheduler/shaper/PHY-ready selection |
| tmu3 round robin | six dequeues with queues 5, 6, 8, 10, 12 ready (results 8c 8a 88 86 85 8c) |
| scheduler_config, shaper_config | `tmu_process_cmds(0x08)` with 16 weights (one zero), `(0x10)` with two shaper requests |

Result: 1255 lines each; first run 12 differing lines, one per scenario and all the same one:
`pe_status.cpu_state` is `0x2a2a2a2a` ("****") in the listing run and 0 in the model. It is ELF
initial data (present before `tmu_init`, no instruction writes it in these scenarios; the direct
calls skip `main`, which sets "INIT"/"RUN "). The model lacked the static initialiser; added.
After that: 0 differing lines.

What this does and does not establish. The model was written by a person from the prose of this
document; the interpreter knows nothing of either and only follows the decoded instructions, so
agreement means the reading of these paths is right *given the decoding*. A decoding error shared
by listing and interpreter semantics (both come from the same ISA table) would not show, and
neither would paths the scenarios do not reach. No hardware was involved.

### Second batch (2026-11-11): main loop, hardware algorithm, fatal paths, counter wrap

| scenario | what it exercises |
|---|---|
| main started; idle | `tmu_main` up to its loop head ("INIT", `tmu_init`, "RUN "), one idle pass (heartbeat, `stopped` = 0) |
| main command while stopped | `msg_mbox.request` with `dst` = 0x18 (both configuration commands), `sync_mbox.stop` = 1, a queue ready: command done, `request` cleared, `stopped` = 1, nothing dequeued |
| main resumed | `stop` = 0: `stopped` = 0 and the waiting packet is dequeued |
| gem hardware algorithm | scheduler 0 `alg` = 1, answer register `baseaddr+8` = 0x8000 \| 3<<24: request word written, queue 3 served |
| gem hardware algorithm time-out | `alg` = 2, no answer: 10000 polls, `activity_counter` = 0xdead0200, "STOP", stop instruction |
| gem no scheduler | a ready queue whose scheduler `qmask` was cleared: `activity_counter` = 0xdead0102, "STOP" |
| gem counter carry | `emitted_pkts[0]`, `total_bytes_transmitted` (+1514), `total_pkts_transmitted`, `tx_trans[0]` at the 32-bit boundary |

`tmu_main` never returns, so the interpreter stops each time control reaches the loop head (the
target of the function's closing `JMP`); the model was split into `tmu_main_start()` and
`tmu_main_iteration()` for the same purpose. The dump gained a line with
`pe_status.activity_counter`, `msg_mbox.request`, `sync_mbox.stop`, `sync_mbox.stopped`.

Result: 1891 lines each. The first run differed in two scenarios, and each was a real error on
one side:

- **Interpreter.** `cmp r4, #0xffff` closes the scheduler search loop; the listing prints the 16
  immediate bits, the instruction sign-extends them (`ISA_FINDINGS.md`: "`cmp rN,#imm16`
  sign-extends its immediate"), so it is a compare with −1. Taken as 0x0000ffff the loop ran below
  `sched[0]` and served a queue from stray memory. Fixed in `listing_interp.py`. Anyone reading
  the listing should read a `cmp` immediate of `#0x8000`-`#0xffff` as negative (`and` immediates
  are zero-extended and are not affected).
- **Model.** `stats.emitted_pkts[q]` and `stats.total_bytes_transmitted` are 64-bit, and the code
  adds into the low word and adds 0 to the high word (`lw hi; lw lo; add hi,#0; add3 lo,…; sw; sw`):
  no carry, each wraps at 2^32. The model carried, against its own "AS CODED" comment; it now
  uses `add64_nocarry()`. A host reading these as 64-bit values gets 32-bit counters.

After both fixes: 0 differing lines in all 20 scenarios.

Still not covered: non-zero weights read back through the hardware-algorithm registers beyond one
answer value, `memset` on its own, PE ids 7 and 8 (same code path as 6), and anything that needs
real register behaviour.

## Service order of the queues, by execution (2026-11-11, `../listing_tmu_order.py`)

`M_QM_process_packet` run on the listing interpreter in the state `tmu_init` leaves, all shapers
with credit and the destination ready. Three experiments per TMU: every still-ready queue offered
until each was served once; every pair offered alone four times; all 16 kept ready for 4800
dequeues.

**GEM port TMU (PE 6, 7, 8).** Two schedulers (queues 0-7 and 8-15), both algorithm 0. The order
is one strict priority ladder: 15, 14, ..., 1, 0. In all 120 pairs the higher queue number wins
every time; with all 16 always ready, queue 15 gets 4800 of 4800 dequeues. There is no fairness
of any kind in the default set-up: a higher queue that never empties starves everything below it
(shapers and the hardware-assisted algorithms 1/2 are the only brakes, and both need host
configuration).

**TMU 3 (PE 9: host, HIF_NOCPY, UTIL).** Four schedulers, all algorithm 3 (round robin):
`{4}`, `{0, 1, 3, 5, 6, 8, 10, 12}`, `{7, 9, 11, 13}`, `{2, 14, 15}`. Between schedulers the order
is strict, highest scheduler first: `{2, 14, 15}` > `{7, 9, 11, 13}` > `{0, 1, 3, 5, 6, 8, 10, 12}`
> `{4}`; inside a scheduler the winner alternates (every pair inside a scheduler alternated, no
pair across schedulers did). With all 16 always ready, queues 2, 14 and 15 get 1600 dequeues each
and nothing else is served. (Frames for the host from GEM port 0, 1, 2 use queue 6, 8, 10 and LRO aggregates
queue 5, both in the third group - see the README, "Executing the decoded listings".)

Put together with the class side (`g_qos_enable[port]` = 1 makes TMU queue = `hif_hdr.qNo`):
a driver that enabled transmit QoS would get 16 strict priority levels per GEM port, `qNo` 15
the most urgent. All traffic of the 6.18 driver is in queue 0, the lowest, which is harmless
only because nothing else is queued above it.

## The shaper in front of the host, as left by `tmu3_init` (2026-11-11)

Put together from what is already in this file; no new decoding. `tmu3_init` enables exactly one
shaper and leaves it on: shaper 0 with queue mask `0xbff0` - every TMU-3 queue that leads to the
host (4 … 13 and 15), none of the UTIL queues. `M_QM_process_packet` withholds all those queues
whenever the shaper's status bit says it has no credit. The 6.18 driver never writes a shaper
command and has no shaper register definitions, so this is the state on the board.

The two words written to the shaper's register block, read with the field layout that
`tmu_shaper_config` uses for a host command (`tQM_ShaperDesc_ctl` in the image's DWARF:
`enable`, `int_wt`, `frac_wt`, `clk_div`, `max_credit`):

| register | value | fields |
|---|---|---|
| `+0` | `0x00040001` | enable = 1, `clk_div` = 4 |
| `+4` | `1664` = `0x680` | `int_wt` = 2, `frac_wt` = `0x80` (the low byte; 128 / 256 = one half if it is an 8-bit fraction), `max_credit` = 1 |

So everything the PFE hands to the host CPU passes a rate limiter with a weight of 2.5 per step
of a clock divided by setting 4 and a bucket of 1. **What rate that is cannot be read from the
images**: the unit of a credit (a packet? a number of bytes?), the clock that is divided and the
meaning of the divider setting are properties of the TMU hardware, and the GPL driver does not
describe the shaper registers. If the credit is a packet the limit is a packet rate, which
would cap receive throughput for small packets and not for large ones.

This is worth one measurement on the board (`hardware_tests_pending.md`, item 12): flood the
NAS with small UDP datagrams from a LAN peer at increasing rates and watch the received packet
rate on the NAS. A plateau that does not depend on packet size, with the excess dropped inside
the PFE rather than by the kernel, is this shaper; no plateau below the wire rate means its
default rate is above what the port can deliver.

**What the public host API header adds (`fpp.h`, GPL, Mindspeed 2010; in this directory).** It
defines the host commands that would configure these things, and their units:

- `FPP_CMD_QM_EXPT_RATE` (0x020c) with `struct fpp_qm_expt_rate_cmd { u16 if_type; u16
  pkts_per_msec; }` - a rate for exception traffic, i.e. packets to the host, in **packets per
  millisecond**;
- the query structure describes shapers as "bits worth of tokens available on every 1 msec clock
  period" and "max bucket size in bytes" - the port shapers count bits.

So the vendor's host software thought of the limit towards the host as a packet rate with a
1 ms period, which fits a shaper whose default bucket is 1. It does not settle the default
rate, because how `clk_div` = 4 turns the shaper clock into steps is still unknown. Two
readings and what they would mean for the board:

| if one step is | default rate (weight 2.5) | with 1500-byte frames |
|---|---|---|
| 1 ms | 2500 packets/s | about 30 Mbit/s |
| 1 ms / 16 | 40 000 packets/s | about 480 Mbit/s |

Two indications that point different ways on the unit, both short of proof. For packets: the
images contain no other exception-rate mechanism (no rate counter in the class image's
`module_expt.c` symbols; `tmu_shaper_config` is the only rate code in the three images), so the
host command in packets per millisecond can only have ended up in this shaper. For lengths:
after every dequeue the TMU firmware writes a word to `0xc1260060` that selects which scheduler
and shaper the hardware should charge, and on TMU 3 it is always "shaper 0" (README item 16) -
charging per dequeue is what a byte-counting shaper needs, though a packet counter would be
charged the same way.

Any receive throughput measured on the board well above 30 Mbit/s rules out the first; the
second would look like a ceiling on receive (write-to-NAS) speed that does not move with CPU
load. Neither is a claim about the board - only what item 12 should look for.

Checked for completeness (2026-11-11): the unofficial public register documentation kept in
`c2000doc/` (`pfe_tmu_csr.t2t`) lists the TMU registers the host sees on the CBUS (`0x310000`:
queue admission `TEQ_*`, de-queue `TDQ*_SCH_CTRL`, linked-list memory, PE memory access,
`PE_SYS_CLK_RATIO`, twelve offsets marked undocumented). The scheduler and shaper blocks the TMU
firmware programs live in the PE-private space (`0xc126xxxx`) and are not described there, so
it adds nothing on the shaper's clock or unit. The PE-side queue-manager block itself is
undocumented in *every* public source: the memory map (`c2000doc/pfe.t2t`) lists the whole range
`0xc1260000-0xc126ffff` as `PHY_QUEUE` with its register column left as "`?`". So the
queue-manager map above - the status word's gate/ready/count fields, the `0xc1260054` port-ready
selector that `chip_revision` gates, and the `+0x48/+0x4c/+0x50` result registers - rests on
execution plus the GPL driver's own comment, with **no** third public-document confirmation. (That
contrasts with the IPsec engine, which three independent legal sources agree on; see
`pe_register_map.md`.) It is exactly what the board test is meant to pin down.

## The chip_revision byte (g_qm_context + 3) and what it gates (2026-11-11)

The driver's test switch `mcg1-tmu-chip-rev-test` writes one byte, `g_qm_context + 3`, on the
three GEM TMUs (PE 6-8). Where the TMU firmware reads it, from the listing (`M_QM_process_packet`,
`module_qm.c:781-786`):

- the first byte of `g_qm_context` is compared with 9, the PE id of TMU-3 (the host-facing TMU).
  TMU-3 takes a path through `phymask`; the GEM TMUs do not;
- for a GEM TMU the `chip_revision` byte at `+3` is read. If it is zero, the dequeue proceeds
  normally. If it is non-zero, the pass dequeues a packet only when **bit 29 of the hardware
  register at `0xc1260054`** (a TMU status/result register of the PE-side block at `0xc1260000`)
  is set; otherwise `M_QM_process_packet` returns at once without taking a packet.

The same register's top three bits (`>> 29`) serve the host TMU differently: TMU-3 uses them as
an index into `phymask[8]`. So bit 29 is the low one of that three-bit selector, and
`chip_revision` repurposes it on the GEM TMUs as a go/no-go for the dequeue. Two more fields of
the companion register `0xc1260000` are read in the same place: its low 3 bits gate an even
earlier return (`(status & 7) != 0` -> no dequeue this pass), bits 3-18 are a 16-bit
queue-ready mask, bits 19-28 a 10-bit count.

So a non-zero `chip_revision` adds a gate (bit 29 of `0xc1260054`) in front of the packet
dequeue on the GEM TMUs - the shape of a workaround for a queue-manager difference between chip
revisions, which is what the name suggests. This is the branch structure as read; the hardware reason is not established from
the model, and that is exactly what the board test is for: set the byte and watch whether frames
still leave the GEM ports (`pe_status` tx counter, or traffic). The replacement image follows
this byte identically - the whole-image comparison (`tmu_replacement.md`) randomises
`chip_revision` across its passes with no difference.

Confirmed by execution (`../probe_chiprev.py`, test `probe_chiprev`), isolating the one
variable on a GEM TMU (PE 6) with queue 0 ready:

| chip_revision | bit 29 of `0xc1260054` | original dequeues | replacement |
|---|---|---|---|
| 0 | 0 | yes | yes |
| 0 | 1 | yes | yes |
| 1 | 0 | **no** | no |
| 1 | 1 | yes | yes |

So a non-zero `chip_revision` does gate the dequeue on bit 29, and the replacement matches. On
TMU-3 (PE 9) bit 29 is instead part of the `phymask` selector regardless of `chip_revision`.

**Independently confirmed by a GPL source (the test kernel's own comment, `pfe_platform.c`).**
It states the gate as `if (chip_revision != 0 && !(port_ready & 1)) return;` for the three GEM
TMUs - the same condition, and it names the field: the value read from `0xc1260054` and shifted
right by 29 is the hardware's **port-ready** status, of which bit 0 (= bit 29 of the register) is
the one the gate tests. The comment adds the fact the images alone cannot give: **the SoC is
revision 1, but the firmware leaves the byte 0, so the GEM TMUs have always run the revision-0
path (dequeue without checking port-ready).** Whether the revision-1 path is actually needed on
this silicon is exactly what the board test decides (`tools/mcg1-diag/PFE-TESTS.md`, "The
chip_revision test"); the parameter writes 1 with a 30 s auto-revert so a transmit stall cannot
outlast the timer.

## QoS toward the wire: what the firmware supports and whether the driver should use it (2026-11-11)

The 6.18 driver sends every transmit packet on one fixed HIF queue (`PFE_ETH_TXQ`) and the
Stage-P8 notes list "multi-queue QoS classification" as a deliberate cut. What the firmware
offers, from this document:

- each GEM TMU (PE 6-8) schedules **16 queues** (`tmu_gem_init`: two schedulers, queues 0-7 and
  8-15, algorithm 0, equal weight by default);
- a host unit is placed on the host's `qNo` only when `g_qos_enable[port]` is set in class DMEM,
  else queue 0 (`class_behaviour.md`); the received-frame queue class comes from `DSCP_to_Q` /
  `CTRL_to_Q`.

Unlike the routing/NAT fast path (which needs the FCI control-plane the driver dropped), the
**whole path to use this is available**: the driver already writes class DMEM (for `phy_port`),
so it can set `g_qos_enable`; it can map `skb->priority` to `qNo` in the `hif_hdr`; and the TMU
scheduler weights and shapers are programmed by a direct mailbox command -
`tmu_pe_request(id, 0x08 | 0x10)` -> `tmu_process_cmds` -> `tmu_scheduler_config` /
`tmu_shaper_config`, reading the descriptors the host leaves in `g_qm_context` / `g_qm_cmd_info`.
`tmu_pe_request()` is already defined in `pfe_ctrl.c` (it has no caller yet), and the HIF client
already allocates `EMAC_TXQ_CNT = 16` TX queues.

So, in contrast to hardware TSO (which offloads nothing worth having, `host_offload_protocols.md`
section 3), **multi-queue QoS is genuinely implementable and could give real egress
prioritisation** - 16 scheduled queues per port with host-set weights. Whether it is worth doing
is a product decision, not a firmware limitation: the single-user NAS baseline (DHCP + ping, one
bulk flow at a time) gains nothing from it, so it is a reasonable deferral; a box that must
protect latency-sensitive traffic under a saturating transfer would benefit. This is the
accurate status of that Stage-P8 cut.

**The three Stage-P8 cuts, accurate status.** (1) Hardware TSO - not worth wiring up; the
firmware only patches per-segment headers, not segments (`host_offload_protocols.md` section 3).
(2) Multi-queue QoS - genuinely implementable (this section), the control path is present;
deferred, not blocked. (3) Tx stop/wake-queue flow control - outside the firmware images
entirely: it concerns the HIF DMA ring between the driver and the HIF block (`EMAC_TXQ_DEPTH` =
1024, host-side), which the class/tmu/util images never see. The current drop-on-full is a
driver choice, independent of anything in this research; the firmware investigation has nothing
to add to it.
