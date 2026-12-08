# PFE ISA reverse-engineering tools

Reverse-engineering and methodology tooling behind the LS1024A / Comcerto-2000
PFE firmware documentation in `Documentation/arch/ls1024a-pfe/`.

Clean-room: these tools and the docs they produced were written from the
firmware ELF binaries, their DWARF debug info, and public documentation only —
no vendor source was used.

## Layout
- `disasm.py` — eSi-RISC disassembler / instruction decoder (the ISA decode).
- `gen_full_disassembly.py` — run the decoder over the three firmware images.
- `listing_interp.py` — firmware-model interpreter (executes a decoded listing
  on a modelled register/memory state).
- `show_fn.py`, `pe_register_map.py`, `pe_crash_decode.py`, `esi_image.py` —
  listing viewer, HW register map, crash-frame decoder, ELF helper.
- `models/` — hand-written behavioural models (C and Python) cross-checked
  against the images.
- `listings/` — per-feature interpreters (fastpath, RTP, IPsec, LRO, tunnel,
  NAT-PT, multicast, bridge, TSO, …).

## Reference input
Several tools read the vendor images `firmware/ls1024a-pfe/{class,tmu,util}_c2000.elf`
(present in this tree) as the binary under study, and some need the Python
`pyelftools` package. They are research / reference tools, not part of the
kernel build. The reproducible build of the *open* firmware lives separately in
`firmware/ls1024a-pfe/src/`.
