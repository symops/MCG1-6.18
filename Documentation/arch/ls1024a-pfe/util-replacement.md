# A replacement for the UTIL firmware, as far as this board uses it

State of 2026-11-11. `../util_new.py` contains a UTIL image written by hand in assembly: 226
instructions, 590 bytes of code, an ELF file of 4448 bytes (`util_new.elf`). The original has
8362 instructions in 23 828 bytes. **It has never been loaded into a PE.** Read together with
`tmu_replacement.md`, which describes the method; only what is particular to UTIL is here.

## Scope - this one is deliberately not complete

The original UTIL image does IPsec through the crypto engine, RTP relay with statistics, a voice
player and IPv4 reassembly. With the 6.18 driver nothing is ever sent to the UTIL PE (no SA, no
relay flow; the class PE's only sender to the reassembly channel has no caller), and what the
host can then observe of it is start-up, the heartbeat, the memory-copy mailbox and the stop
handshake (`util_min_model.c`). The replacement implements exactly that:

| part | routines |
|---|---|
| start-up, vectors, exception path | `u_entry`, `u_exception`, `u_handle_exception` |
| main loop | `u_main`: timer block programmed as the original does, then heartbeat, request, stop test, a look at the input queue |
| heartbeat and request | `u_beat` |
| copy request | `u_request` (all the address rules of the original, the two-step copy through a stack buffer for the CBUS window included), `u_efet` (the copy engine at `0xc1060000`) |

What it does differently on purpose, because the code behind it does not exist here:

- a packet in the input queue is not taken out - the flag is read and ignored;
- the IPsec statistics command (request code `0x0e09`) is answered with result code 3;
- no software timers run (in the original they only touch private memory while nothing is
  configured). The timer count is still read once per pass, as the original does - see below.

A host that configured IPsec offload, an RTP relay or reassembly through this image would get
nothing; a host that does what the 6.18 driver does cannot tell the difference on the model.

## How it was checked

Same chain as for the TMU (source → assembler → bytes → decoder → interpreter), next to the
original image on the bench of `../listing_rtp.py`, both driven through the same steps:

| compared | cases | differences |
|---|---|---|
| start-up | the five register writes in order, `cpu_state` | 0 |
| a whole pass of the main loop | 1126 | 0 |
| a pass up to the stop test with a stop asked | 374 | 0 |
| a turn of the waiting loop while stopped (some with a new request) | 733 | 0 |
| the stop lifted, rest of the pass | 374 | 0 |

After each of the 2607 steps: `pe_status`, both mailboxes, a scratch area of data memory, a DDR
window, the CBUS window, and the register writes other than those into the copy engine's address
registers (the bounce buffer sits at a different stack address in the two images). The copy
requests cover sixteen kinds - both directions between data memory and DDR, both directions
between DDR and the CBUS window, misaligned pairs, and the refused combinations - with the same
result code on both sides for every kind. The window cases go beyond `util_min_model.c`, which
declined them.

The ELF file has the two sections the driver asks for by name (`.dmem_sh`, `.ddr_sh`) at the
original addresses and the symbols `sync_mbox` and `msg_mbox`; the loader model accepts it.

## Register reads

`../reads_audit.py` (test `reads_audit`) counts the register reads both images make during the
comparison above. A first count showed that the original reads the timer count
(`0xc100000c`) once per pass and the replacement never did; the model gives that read no effect,
the hardware is not known that well, so the replacement now makes it too.

| address | original | replacement |
|---|---|---|
| `0xc100000c` timer count | 1503 | 1500 |
| `0xc103000c` input-queue flag | 1503 | 1500 |
| `0xc106000c` copy-engine status | 1024 | 1024 |

The three reads by which the first two rows differ are made before the comparison starts: when
the bench takes the original over at the head of its main loop it has already made three passes
(its heartbeat reads 3) and three reads of each of the two registers; the replacement is taken
over before its first pass. Inside the compared run the counts are 1500 and 1500.

## Limits

Those of `tmu_replacement.md` (no hardware; the first instructions were not executed, only
written as the original has them; timing is not modelled), and one more: the copy engine's
behaviour is the model's - it is the reading of `efet_memcpy` that both images were run against.
