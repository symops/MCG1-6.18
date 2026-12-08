# A replacement for the TMU firmware, written from the documented behaviour

State of 2026-11-11. `../tmu_new.py` contains a complete TMU image written by hand in assembly:
674 instructions, 1744 bytes of code (the original has 913 instructions in 2590 bytes), built
into an ELF file of 4328 bytes (`tmu_new.elf`). **It has since been loaded into real TMU PEs and verified on hardware (2026-12-03):** embedded via `CONFIG_EXTRA_FIRMWARE`, selected at runtime with `fw_tmu` + driver unbind/bind; all four TMU PEs reported `cpu_state="RUN "`, iperf3 TX 467 / RX 372 Mbit/s, ping 0% loss (see `mcg1-debug-kernel-state` / the project memory). It had not been loaded when the model work below was first done. What
follows is what was done to it on the model, and what that does and does not show.

## What it is

New text, not a transformation of the original image. The routines were written from
`tmu_model.c` and `tmu_behaviour.md`, i.e. from the description of what the TMU does, in the
assembly syntax of this project, with their own register use, loops and layout. They do not use
a global offset table: every address and constant is loaded as an immediate. Data lives where
the original has it (`pe_status` `0x80`, `g_qm_context` `0x228`, the mailboxes, the statistics),
so that the host driver and the tests see the same memory.

| part | routines |
|---|---|
| start-up, vectors, exception path | `r_entry`, `r_exception`, `r_handle_exception` |
| main loop | `r_tmu_main` (heartbeat, host command, stop handshake, dequeue step) |
| dequeue | `r_M_QM_process_packet`, `r_QM_get_packet`, `r_highest_bit` |
| configuration on a host command | `r_tmu_process_cmds`, `r_tmu_shaper_config`, `r_tmu_scheduler_config`, `r_lowest_bit` |
| initialisation | `r_tmu_init`, `r_tmu_gem_init`, `r_tmu3_init`, `r_tmu_baseaddr_init`, `r_sched_set`, `r_memset` |

The file has the sections the driver's loader wants (`.pmem`, `.vector`, `.dmem_pestatus`,
`.dmem_bss`, `.dmem_sh`, `.dmem_stack`, `.version`) and the symbols it looks up (`sync_mbox`,
`msg_mbox`, `g_qm_context`, and the rest by their original names). `.version` carries the same
tag as the original three files, because the driver compares the tags of the three images.

## How it was checked

Every step goes source → `esi_as.py` → bytes → `esi_dis.py` → text → listing interpreter, so
what runs is what the bytes say. The original runs on the same interpreter from the same state.

| compared | cases | what must be equal | differences |
|---|---|---|---|
| `r_highest_bit`, `r_lowest_bit` with the originals | 839 and 437 inputs | result | 0 |
| `r_QM_get_packet` | 1500 random scheduler descriptors (strict priority, round robin, both hardware-assisted algorithms, three 10 000-poll time-outs) | result, descriptor, register writes, number of polls | 0 |
| `r_M_QM_process_packet` | 2400 random states on a GEM TMU and on TMU 3; 649 serve a queue, 120 end in a self-stop | data memory, ordered register writes, stopping | 0 |
| `r_tmu_process_cmds` | 500 random command records, weights and scheduler tables on each of PE 6 and PE 9 | data memory, ordered register writes | 0 |
| `r_tmu_init` | PE 6, 7, 8, 9, six starting memories each | data memory, ordered register writes (32 on a GEM TMU, 108 on TMU 3) | 0 |
| **the whole image against the whole original** | PE 6, 7 and 9: start-up from the main function, then about 3000 main-loop passes each with random hardware status, host commands (shaper and scheduler configuration), stop requests, statistics switches, `chip_revision` changes, ending in a self-stop | `pe_status`, all data from `0x168` to the stack, ordered register writes, stopping - after every pass | 0 |

Also: the ELF file goes through the model of the driver's loader (`esi_elf.load`) without
complaint, and `readelf` reads it.

## What this does not show

- **Hardware.** Nothing here has run on a PE. The model of the hardware around the TMU
  (status word, result registers, shaper and scheduler blocks) is the one the original was
  understood with; an error in that understanding would be in both sides of every comparison.
- **The first instructions.** `r_entry` and `r_exception` read and write control registers of
  the core, which the interpreter does not model. They were not executed; they are the same
  instruction sequence as the original's (47 of 52 instructions literally, the rest being how
  constants are loaded and how the code parks after a stop), with the one write to `TC` that the
  original makes and whose meaning is not known.
- **Timing.** The replacement executes a different number of instructions per pass than the
  original. If anything in the hardware depends on how fast the TMU PE polls, the model cannot
  see it.
- **As-coded oddities were kept**, so that the comparison is exact: the scheduler-charge word of
  TMU 3 that ends up `0x100` for every queue, the statistics counters without carry, the
  self-stop codes. A firmware meant to be better than the original would change those on
  purpose, and then be compared against `tmu_model.c` with the same changes.

## The instructions that are never executed

`../startup_compare.py` (test `startup_compare`) lines up the start-up code and the exception
stub of all three replacements with those of the originals, instruction by instruction in order.
The same result for the TMU, UTIL and class images:

| | original | replacement | in common, in order |
|---|---|---|---|
| instructions from the entry to the jump into `handle_exception` | 55 | 52 | 47 |

- the six control-register accesses are the same and in the same order: read and write of
  `THREAD[0]` (the one bit set at start-up), and the four reads `THREAD[9]` to `THREAD[12]`
  that go into the exception dump;
- the stack pointer, the data base register and the dump address get the same values (the
  original loads each with `movhi` + `or`, the replacement with one `li`);
- the replacement has a jump back behind the `wait/stop` that follows the return of the main
  function, where the original falls through into the exception stub;
- in each original all nine exception vectors point at the one stub, as in the replacements.

So what is not executed on the model differs from the original only in how three constants are
loaded and in one added parking jump.

## Shared text

How much of the replacements' instruction text also stands in the originals, measured by
`../similarity.py`: both sides decoded by the same decoder, code addresses made anonymous, then
every run of consecutive instructions that occurs in both.

| image | instructions | longest run shared with the original | where (replacement) | inside a shared run of 6+ | of 8+ | of 12+ |
|---|---|---|---|---|---|---|
| class | 837 | 24 | from `c_exception` | 58 | 40 | 40 |
| tmu | 674 | 24 | from `r_exception` | 115 | 56 | 40 |
| util | 226 | 24 | from `u_exception` | 40 | 40 | 40 |

The runs of eight and more:

- run of 16 from `c_entry`: li r0, #0; li r1, #0; li r2, #0; li r3, #0 ...
- run of 24 from `c_exception`: sw r0, [r7+16]; sw r1, [r7+20]; sw r2, [r7+24]; sw r3, [r7+28] ...
- run of 16 from `r_entry`: li r0, #0; li r1, #0; li r2, #0; li r3, #0 ...
- run of 24 from `r_exception`: sw r0, [r7+16]; sw r1, [r7+20]; sw r2, [r7+24]; sw r3, [r7+28] ...
- run of 8 from `main_sync`: lw r8, [r4+0]; beqz r8 -> ADDR; li r8, #1; sw r8, [r4+4] ...
- run of 8 from `sc_knext`: RETURN; ADDSP #-8; sw r1, [sp+8]; sw r4, [sp+4] ...
- run of 16 from `u_entry`: li r0, #0; li r1, #0; li r2, #0; li r3, #0 ...
- run of 24 from `u_exception`: sw r0, [r7+16]; sw r1, [r7+20]; sw r2, [r7+24]; sw r3, [r7+28] ...

- In all three images the two long runs are the reset entry (sixteen `li rN, #0`) and the
  register dump of the exception stub (sixteen stores, four control-register reads, four
  stores). They cannot be written another way without changing what the host finds in the dump.
- In the class and UTIL replacements there is nothing else of eight instructions or more.
- In the TMU replacement two more runs of eight exist: the stop handshake of the main loop, and
  a return followed by a function prologue. Both are idiom.
- A first measurement found a third: fifteen instructions in `r_highest_bit`, a binary search
  for the highest set bit that had come out the same as the original's. The routine was
  rewritten (steps of four bits, then single bits) and the replacement checked again in full -
  839 inputs of the routine, and the whole image on PE 6, 7 and 9 with no difference. That is
  why the instruction count went from 686 to 674.

## Register reads

The comparisons look at memory and at register writes. `../reads_audit.py` (test
`reads_audit`) counts the reads as well, over the whole-image run: on PE 6, 7 and 9 together
the original and the replacement each make 5428 register reads, from the same eighteen
addresses of the status and result block (`0xc1260000` to `0xc1260054`), with the same count at
every single address.

## The exception handler executed

`startup_compare` lines up the entry and the exception *stub* as instruction text (they read
control registers the interpreter does not model). The handler each replacement's stub jumps to
is plain code, and `../probe_exception.py` (test `probe_exception`) executes it: called with an
exception address in r8, the original and the replacement of all three images leave the same
bytes in `pe_status` - the tag `"STOP"` (the original writes `"DEAD"`, then the address, then
`"STOP"` over the tag) followed by the exception address. So the whole exception path is
verified: the stub as text, the handler by execution.

## The ELF files carry exactly the verified images

The tests run the code of `build_image()` directly; the driver would run what its loader places
from the ELF file. `../replacement_elf_roundtrip.py` (test `replacement_elf_roundtrip`) loads
each replacement ELF with the loader model and checks that the code it places in program memory
is byte-for-byte what `build_image()` produced and reads back as the same instructions (class
2224 bytes / 837 instructions, TMU 1744 / 674, UTIL 590 / 226). So each ELF is a faithful
container of the image the rest of the tests verified, not merely structurally valid.

## What the host driver needs from the three files

Read off the 6.18 driver (`drivers/net/ethernet/freescale/pfe/`) and checked by
`../driver_contract.py` (test `driver_contract`) for the three replacements against the
originals. The driver touches PE memory in four places only:

| in the driver | what | checked |
|---|---|---|
| `pfe_firmware.c` | sections `.dmem_sh`, `.pe_lmem_sh` (class), `.dmem_sh` (TMU), `.dmem_sh`, `.ddr_sh` (UTIL) looked up by name; the version tags of the three files compared | present, same addresses; tag `pfe_nas_2_00_3` in all three |
| `pfe_firmware.c`, `pfe_ctrl.c` | symbols `sync_mbox` and `msg_mbox` of each image; 8 and 16 bytes read and written there (`pe_sync_stop`, `pe_start`, `pe_request` - none of which has a caller today) | same addresses, inside loaded sections, zero after loading as in the originals |
| `pfe_eth.c` | symbol `phy_port` of the class image; the interface index and MAC address of each GEM written into three 16-byte records | same address (`0x1610`), 48 bytes inside `.dmem_sh`, zero after loading |
| `pfe_platform.c` (test branch only) | symbol `g_qm_context` of the TMU image, byte 3 (`chip_revision`) read and written | same address (`0x228`), loaded, zero after loading |

Nothing is missing or at a different place. Two remarks:

- the class replacement never reads `phy_port`. Neither does the original on any path the tests
  reach with nothing configured (`class_min_model.c` matches it without that array), while the
  driver's comment says the writes were needed to receive at all - question 14 of
  `hardware_tests_pending.md` stays open, and a board trial of the class replacement would
  answer it from the other side;
- the files are small because they carry no debug information: 8360, 4328 and 4448 bytes against
  363 606, 33 102 and 277 240.

## If it is ever tried on the board

That is the owner's decision and needs a way back (the original file, a second way into the
box). The driver takes the file by name from the firmware it has built in; the least invasive
trial is a test kernel that loads this one file in place of `tmu_c2000.elf` and leaves class and
UTIL alone. What to look at first: `pe_status` of the four TMUs (`"RUN "` and a moving
heartbeat), then whether frames leave the box at all (every transmitted frame passes a TMU).
