# Open clean-room PFE firmware — source and reproducible build

The LS1024A / Comcerto-2000 PFE packet engine runs three firmware images on its
CLASS, TMU and UTIL processing engines. This directory holds the **source** for
the open, clean-room reimplementations that the kernel embeds and loads by
default (`firmware/ls1024a-pfe/{class,tmu,util}_ls1024a.elf`, selected by
`CONFIG_EXTRA_FIRMWARE` and `pfe_firmware.h`).

The images here were written by hand for this project from documented and
observed behaviour. They are **not** derived from, and do not contain, the
proprietary vendor `*_c2000.elf` blobs.

## Building

```
make            # assembles the 3 images into ../ (firmware/ls1024a-pfe/)
make clean
```

Requirements: `python3` only (standard library — no third-party packages, no
cross toolchain, no vendor blob, no network). The build runs fully offline and
isolated (`python3 -I`).

`make` fails if any produced image does not match its recorded md5, so a
successful build is a byte-for-byte reproduction of the shipped images:

| image              | md5                              |
|--------------------|----------------------------------|
| `class_ls1024a.elf`| `c98db819f5dd1518f69e3a40e29cd927`|
| `tmu_ls1024a.elf`  | `6b5c85e852da7db24afc3129a1a73fea`|
| `util_ls1024a.elf` | `abe517ea7cf51213c7b8610ea331deea`|

## Files

Authoritative source (hand-written assembly + ELF assembler driver):

- `class_ls1024a.py`, `tmu_ls1024a.py`, `util_ls1024a.py` — one per engine. The
  assembly source is the `SOURCE`/`HEAD` text inside each module; `build_image()`
  assembles it and emits the finished ELF (sections, symbols and data tables
  are constructed in code). This is what `make` runs.

Assembler toolchain (shared, used by `build_image()`):

- `esi_as.py`  — label-resolving assembler (`assemble()`).
- `esi_asm.py` — instruction encoder.
- `asm_pairs.py` — instruction-table helper imported by the assembler.
- `esi_dis.py` — disassembler, used for a read-back self-check during the build.
- `esi_elf.py` — ELF writer.

Build driver:

- `build.py` — assembles all three images, writes them, and asserts the md5s.
- `Makefile` — `make` wrapper.

Cross-check reference (NOT build inputs):

- `class_ls1024a.s`, `tmu_ls1024a.s`, `util_ls1024a.s` — a flat human-readable
  assembly export of each image's code section, for review and diffing. The
  build does not read them; they are regenerated from the builders.

## Notes

- The `*_ls1024a.py` modules also carry dormant self-test / benchmark hooks that
  import a separate PFE firmware-model interpreter (not part of this release).
  Those imports are optional — `build_image()`, and therefore `make`, never uses
  them, which is why the build works with only the files in this directory.
