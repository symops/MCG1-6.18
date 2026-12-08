# What a PE leaves behind when it takes an exception

State of 2026-11-11. Sources: the three firmware ELF files only (symbol tables, `.vector`, the
raw bytes of `__handle_exception`, the decoded `handle_exception`). Read statically, and
`handle_exception` also executed on the listing interpreter (`../listing_tmu_rest.py`). Nothing
here has been observed on hardware: no PE of this board has been seen to take an exception.

## Start-up, for completeness (2026-11-11)

What runs between the host releasing a PE from reset and the first instruction of the C code -
read from the raw bytes of `__pfe_entry` (64 bytes at the ELF entry point, the same code in the
three images apart from three constants) and the `.vector` section:

1. the reset slot of `.vector` (ten 4-byte big-endian addresses) points to `__pfe_entry`, the
   other nine to `__handle_exception`, 0x40 behind it;
2. `r0` … `r15` are set to 0, one instruction each;
3. `sp` (`r0`) = top of `.dmem_stack` minus 4;
4. `r7` = address of `.dmem_got` - the global pointer every compiled function relies on;
5. `TC` (thread control) is read, bit 1 is set, and it is written back - the only control
   register write in an image; bit 0, the interrupt enable, is left alone;
6. call the C entry (`class_main`, `tmu_main`, `util_main`); it never returns; behind the call
   sits a stop instruction, and behind that `__handle_exception` begins.

| image | entry | `sp` | `r7` (`.dmem_got`) | C entry | `.vector` (in data memory) |
|---|---|---|---|---|---|
| class | `0x10000` | `0x1f24` | `0x0820` | `class_main` `0x115e0` | `0x1f80` |
| tmu | `0x10000` | `0x076c` | `0x00a0` | `tmu_main` `0x100a6` | `0x0000` |
| util | `0x03f80000` | `0x1f20` | `0x0020` | `util_main` `0x03f80250` | `0x1f80` |

Nothing else is initialised here: no copy of initialised data and no clearing of `.bss` - the
host driver loads every section, zero-filled ones included, before it starts the PE, and the C
code relies on that. A replacement image needs exactly these pieces besides its C code: the
vector table at the address the core expects, the sixteen clears, the two pointer loads, the
`TC` write (whatever bit 1 means, the original sets it) and the two handlers described below.

## The path

1. `.vector` holds ten 4-byte slots: `_reset_vector` → `__pfe_entry`; `_unrecoverable_vector`,
   `_hardwarefailure_vector`, `_runtime_vector`, `_memory_vector`, `_systemcall_vector`,
   `_debug_vector`, `_nmi_vector`, `_interrupt_0_vector`, `_interrupt_1_vector` → all
   `__handle_exception` (same in the three images).
2. `__handle_exception` (102 bytes, identical in the three images apart from two constants and
   the final jump distance):
   - `r7 = &exception_dump`;
   - stores `r0` … `r15` at `exception_dump + 16 + 4·n` (`r7` is stored after it was overwritten,
     so slot 7 holds the dump address, not the interrupted value);
   - reads the four exception registers of the core into `r12` … `r15`: `EPC`, `ECAS`, `EID`,
     `ED`, and stores them at `exception_dump + 0, 4, 8, 12`;
   - `r7 = &.dmem_got` again (the value compiled code expects);
   - `r8 = EPC`, jump to `handle_exception`.
3. `handle_exception(code)`: `pe_status.cpu_state = "DEAD"`, `pe_status.activity_counter = code`,
   `pe_status.cpu_state = "STOP"`, stop instruction, self-loop. There is no return and no
   restart: the PE stays stopped until the host resets it.

`M_QM_process_packet` in the TMU image stops the same way by itself in two places, with a code
instead of a program counter in `activity_counter`: `0xdead0100 + n` (a queue is ready and has
shaper credit, but none of the `n` schedulers owns it) and `0xdead0200 + s` (scheduler `s` was
chosen but `QM_get_packet` found no queue in it); see `tmu_behaviour.md`.

These are all the writers of the word `"STOP"` in the three images (searched by its literal,
2026-11-11): `handle_exception` in each image and the two TMU places. No decoded function calls
`handle_exception`; a stop requested by the host goes through the mailbox and leaves `cpu_state`
at `"RUN "`. So `"STOP"` always means the PE gave up by itself.

The two interrupt vectors lead here as well, so an interrupt would stop the PE. None is ever
enabled: the only interrupt routine in the images, `hw_timer_isr`, has no caller, and the timer
is polled instead (`pe_register_map.md`, the timer block).

## What the host can read afterwards

| image | `exception_dump` (DMEM) | `pe_status` (DMEM) | `.dmem_got` |
|---|---|---|---|
| class | `0x1fa8` | `0x0800` | `0x0820` |
| tmu | `0x0028` | `0x0080` | `0x00a0` |
| util | `0x1fa8` | `0x0000` | (not needed here) |

The addresses are the ELF symbols; the constants built in the code agree with them
(`0x3f·128 + 40 = 0x1fa8`, `0x10·128 + 32 = 0x820` in class; `40` and `128 + 32` in tmu), which
is also one more independent check of the long-immediate encoding.

`exception_dump`, 80 bytes, big-endian words:

| offset | content |
|---|---|
| 0 | `EPC` - address of the instruction that was interrupted |
| 4 | `ECAS` - saved status word of the core |
| 8 | `EID` - exception number (which vector) |
| 12 | `ED` - exception data (for a memory exception, by the vector's name, the offending address - not verified) |
| 16 … 76 | `r0` (stack pointer), `r1` (return address), `r2` … `r15`; slot `r7` = `&exception_dump` |

and in `pe_status`: `cpu_state` = `"STOP"`, `activity_counter` = `EPC`.

So a crashed PE is recognisable from the host without any firmware support: the heartbeat
counter stops and holds a code-range address (`0x0001xxxx`, or `0x03f8xxxx` for UTIL),
`cpu_state` reads `"STOP"` although the host did not ask for a stop, and the 80 bytes at
`exception_dump` give the faulting address and all registers. With the function table of the
decoded listings (`r1` and `EPC` → function + offset) that is a usable crash report.

## For the driver

The GPL driver in the 6.18 tree does not look at any of this (no reference to `exception_dump`
or to the `"STOP"`/`"DEAD"` words). A debug build that can read PE data memory (`pe_dmem_read()`
exists in the driver's hardware library) could print the dump when a PE's heartbeat stops. This
is item 9 in `hardware_tests_pending.md`: provoking an exception on purpose is not needed; it is
enough to read `pe_status` and the 80 bytes on a healthy system (expected: `"RUN "` and whatever
the memory held) and to have the decoder ready if a PE ever stops.

## Decoder

`../pe_crash_decode.py <image>.elf <pe_status> <exception_dump>` takes the two areas as the host
reads them (hex strings or files) and prints the state, the interrupted function + offset, the
caller (`r1`) and the registers; `--where <image>.elf` prints the two DMEM addresses. It tells
four situations apart: running, an exception, a stop the firmware made itself (the two
`0xdeadNNnn` codes, spelled out), and `"STOP"` with a dump that `__handle_exception` cannot have
written (then the read-out is suspect: wrong PE or address). `--selftest the vendor reference` checks
these on made-up records for the three images (15 of 15 pass, 2026-11-11). The
records are synthetic: the tool has not seen a dump from hardware.

## Exception numbers (`EID`)

The numbering is not in the images, but OpenOCD's eSi-RISC support names it
(`openocd_src/src/target/esirisc.h`, `esirisc.c`, GPL):

| `EID` | name | `EID` | name |
|---|---|---|---|
| 0x00 | Reset | 0x07 | InstBusError |
| 0x01 | HardwareFailure | 0x08 | DataBusError |
| 0x02 | NMI | 0x09 | AlignmentError |
| 0x03 | InstBreakpoint | 0x0a | ArithmeticError |
| 0x04 | DataBreakpoint | 0x0b | SystemCall |
| 0x05 | Unsupported | 0x0c | MemoryManagement |
| 0x06 | PrivilegeViolation | 0x0d | Unrecoverable |
| 0x20 + n | Interrupt n (up to 32) | | |

The ten vector slots of the images are coarser than this list (several numbers share a slot, as
their names - "runtime", "memory", "debug" - suggest; which number goes to which slot is the
core's business), and since nine of them lead to the same handler it does not matter: the
handler stores `EID` itself. The same header names the registers the handler reads: `EPC`
exception PC, `ECAS` exception copy of `CAS` (the status word), `ED` exception data, and `ETC`
(exception copy of the thread-control register `TC`), which the handler does not save.
`pe_crash_decode.py` prints the name next to the number.

## Interrupts are never enabled (2026-11-11)

Every access to a control register in the executable sections of the three images, found by
scanning for the access compound (`e0`/`e8 6b | 3r sx`: bank `b`, index `x`, bit 4 of the last
byte = write):

| where | access |
|---|---|
| `__pfe_entry` (each image) | read `TC`, write `TC` with bit 1 added - the only register write in an image |
| `__handle_exception` (each image) | read `EPC`, `ECAS`, `EID`, `ED` |
| `class_init`, `tmu_init` | read `MPID`, the multiprocessor ID (configuration bank 5, index 0x12): the PE's own number |

OpenOCD's eSi-RISC code names bit 0 of `TC` as `TC.I`, the interrupt enable it clears and sets
around single-stepping. The images never set that bit (start-up adds bit 1 only) and never
touch the interrupt bank at all (bank 1: pending, acknowledge, mask, sense, trigger). So no PE
ever takes an interrupt; the two interrupt vector slots and `hw_timer_isr` are dead, as the
timer analysis in `pe_register_map.md` had concluded from the other side.

Open: what bit 1 of `TC` enables, and the bit layout of `CAS` / `ECAS`; neither is in a source
used here.
