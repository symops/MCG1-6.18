# MCG1-6.18

Porting Linux **v6.18.67** to the WD My Cloud (Gen 1) NAS.

The stock kernel on this device is a vendor 3.2.26 build from 2012
(see [symops/MCG1-3.2.26](https://github.com/symops/MCG1-3.2.26)).
This repository tracks the effort to replace it with a current
long-term-support kernel, keeping the same (already modernized,
Devuan-based) rootfs.

For a full step-by-step build walkthrough -- toolchain setup on a
clean Debian 13 machine through packaging and deploying to real
hardware for testing -- see [`BUILDING.md`](BUILDING.md).

## Hardware

- **Board:** WD My Cloud, Gen 1
- **SoC:** Mindspeed "Comcerto 2000", later renamed **LS1024A**
  after the Mindspeed -> MACOM -> NXP lineage. Dual-core ARM
  Cortex-A9 (ARMv7).
- No public mainline support for this SoC has ever existed. The
  closest available thing is a WIP out-of-tree port,
  [Bonstra/linux-ls1024a](https://github.com/Bonstra/linux-ls1024a)
  (branch `ls1024a`, based on v6.2.0, last updated 2023-03-11),
  written against the QNAP TS-x31 (a different product on the same
  SoC). This repository forward-ports that work to v6.18.67 and
  adapts it to the WD My Cloud gen1 board specifically.

## Status: Stage 2 -- boots to a shell on real hardware

```
make ARCH=arm CROSS_COMPILE=arm-linux-gnueabihf- ls1024a_defconfig
make ARCH=arm CROSS_COMPILE=arm-linux-gnueabihf- LOCALVERSION= zImage dtbs modules
cat arch/arm/boot/zImage arch/arm/boot/dts/nxp/ls/ls1024a-wdmycloud.dtb \
    > arch/arm/boot/zImage-w-dtb
mkimage -A arm -O linux -T kernel -C none -a 0x00008000 -e 0x00008000 \
    -n "Linux-6.18.67-ls1024a-wdmycloud" \
    -d arch/arm/boot/zImage-w-dtb arch/arm/boot/uImage
make ARCH=arm CROSS_COMPILE=arm-linux-gnueabihf- LOCALVERSION= \
    INSTALL_MOD_PATH=/some/staging/dir modules_install
```

`ls1024a_defconfig` sets `# CONFIG_LOCALVERSION_AUTO is not set`, which
drops the `-g<commit>` suffix from `uname -r`, but `scripts/setlocalversion`
still appends a bare `+` for an uncommitted/dirty tree unless the
`LOCALVERSION` make variable is explicitly passed (even empty, as
above) -- that's what makes the release string a clean `6.18.67`
matching the module directory (`/lib/modules/6.18.67/`) installed
above.

produces a `uImage` (~5.3 MiB) that, flashed to this board's kernel
partition, boots all the way to userspace: `md0` (the RAID1 rootfs)
assembles and mounts, sysvinit runs, udev populates `/dev`, both
filesystems get fscked, swap activates, cron/Dropbear SSH/MD
monitoring start -- the *same* Devuan rootfs the old 3.2.26 kernel
boots, now running under v6.18.67. (Plain `make uImage` still works
for a quick build check, but doesn't produce a bootable image for
this board on its own -- see below for why.)

The baseline has since been bumped repeatedly via upstream incremental
patches from the original v6.18.46 import, currently at v6.18.67 --
none touching any board-specific file (see git log for the `chore:`
commits) -- **confirmed on real hardware** at each step: same clean
boot to login, `eth0` link up, no regressions, size unchanged
(~5.3 MiB, well under barebox's 10 MiB image budget).

Getting here surfaced a chain of board-specific fixes, each confirmed
against real hardware, in order:

1. barebox loads the kernel from a fixed 10 MiB raw region on disk
   (partitions 5/6) regardless of the uImage header's declared size,
   so the original 11.8 MiB image (a direct `multi_v7_defconfig`
   derivative, dozens of unrelated platforms built in) was silently
   truncated and failed its checksum. Fixed by trimming
   `ls1024a_defconfig` and switching the kernel's compressor from
   gzip to XZ.
2. This board's barebox (2011.06.0, Dec 2013) has no device-tree-aware
   `bootm` at all -- it only ever hands off via the old ATAG protocol,
   which a `DT_MACHINE_START`-only machine (ours) cannot match. Fixed
   with `CONFIG_ARM_APPENDED_DTB` + `CONFIG_ARM_ATAG_DTB_COMPAT`: the
   DTB is concatenated directly onto `zImage` at build time, so the
   kernel finds it itself without any bootloader cooperation.
3. `CONFIG_DEBUG_LL` + `CONFIG_EARLY_PRINTK` (UART1) added to get
   visibility into early boot at all -- essential for diagnosing the
   next two.
4. `arch/arm/mach-ls1024a/platsmp.c` wrote the Cortex-A9 secondary-CPU
   reset vector via `phys_to_virt(0)`, assuming physical address 0 is
   real RAM. It oopsed because the kernel's memory map didn't include
   physical address 0 at boot time -- see item 7 for why. Guarded with
   `memblock_is_memory()` as defense in depth; falls back to
   single-CPU boot instead of crashing if this ever recurs.
5. This SoC's AHCI HBA reads back `PORTS_IMPLEMENTED = 0` from
   hardware no matter how many ports exist (the old 3.2.26 driver
   forced this too) -- added `ports-implemented = <0x3>;` to the SATA
   DT node.
6. `ls1024a_defconfig` never built MD/RAID at all, and `root=/dev/md0`
   turns out to be genuinely correct (verified against a live boot log
   of the real Devuan install) -- enabled `CONFIG_MD`/`BLK_DEV_MD`/
   `MD_RAID1`.
7. Physical address 0 *is* real RAM on this board (the old kernel
   reports "Memory: 44MB 192MB = 236MB total" -- two banks, one
   starting near 0) and `CONFIG_ARM_ATAG_DTB_COMPAT` correctly imports
   both from barebox's ATAGs. But `CONFIG_AUTO_ZRELADDR` places the
   decompressed kernel (and hence `PHYS_OFFSET`) by rounding the
   *load* address down to a 128 MiB boundary -- with the old
   `LOADADDR=0x0F008000`, that lands on `0x08000000`, so the lower
   bank gets silently excluded from the kernel's own memory map (hence
   item 4's oops, and only ~128 MiB usable). Building with
   `LOADADDR=0x00008000` instead rounds to `0x0`, recovers the full
   ~236 MiB, and lets secondary-CPU bring-up work without needing
   item 4's guard to trigger at all. **Confirmed on hardware:** both
   CPU cores online, 235 MiB total memory.

See `Documentation/arm/ls1024a-wdmycloud.rst` for the full writeup of
each. Networking (PFE) and the RJ45 port LEDs, once the largest
remaining gaps, are now both working -- see "What's in this repo"
and "What's *not* ported yet" below.

## What's in this repo

- One squashed baseline commit importing `linux-stable` v6.18.67
  (full upstream history intentionally not carried here to keep the
  repo a reasonable size -- it's on
  [git.kernel.org](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git),
  tag `v6.18.67`, for anyone who needs to trace a specific change).
- On top of that, one or two commits per subsystem, each importing
  the relevant file(s) from `Bonstra/linux-ls1024a@d751daba` and, if
  needed, a separate commit adapting them to the v6.18 kernel API:

  | Subsystem | Files |
  |---|---|
  | Machine / SMP | `arch/arm/mach-ls1024a/` |
  | Device tree | `arch/arm/boot/dts/nxp/ls/ls1024a{.dtsi,-evm.dts,-tsx31.dts}` |
  | Clock | `drivers/clk/clk-ls1024a.c` |
  | Pin control | `drivers/pinctrl/freescale/pinctrl-ls1024a.c` |
  | GPIO | `drivers/gpio/gpio-ls1024a.c` |
  | Reset controller | `drivers/reset/reset-ls1024a.c` |
  | SerDes / USB3 PHY | `drivers/phy/freescale/phy-ls1024a-{serdes,usb3}.c` |
  | I2C | `drivers/i2c/busses/i2c-ls1024a.c` |
  | Watchdog | `drivers/watchdog/ls1024a_wdt.c` |
  | PCIe | `drivers/pci/controller/dwc/pcie-ls1024a.c` |

  UART (`8250_dw`), AHCI SATA (`ahci_platform`) and SPI (`dw_spi`)
  needed no driver porting at all -- they're already generic mainline
  drivers, wired up purely through the device tree.

- **`arch/arm/boot/dts/nxp/ls/ls1024a-wdmycloud.dts`** -- new board
  file for this specific product, based on `ls1024a-evm.dts` (the old
  3.2.26 kernel identifies this machine as "Comcerto 2000 EVM", and
  the peripheral MMIO addresses captured from a live boot log on this
  exact unit match `ls1024a.dtsi` closely enough that it is almost
  certainly the same reference design). Enables UART1 (console), AHCI
  SATA, USB3 (dwc3 + PHY), both DesignWare SPI controllers, I2C, and
  the boot/env SPI-NOR flash (actual chip: Winbond `w25x40`, 512 KiB
  -- barebox's own vendor driver calls it "S25FL064A"/Spansion, a
  stale device name from a BOM second-source substitution that was
  never updated; the real JEDEC ID was read and confirmed live on
  hardware) -- everything confirmed present in that boot log or
  barebox's device list. `/dev/mtd0` reads reliably on real hardware
  (`dd if=/dev/mtd0 ...` tested over many consecutive reads) after
  fixing a chain of controller-specific quirks in `drivers/spi/
  spi-dw-*.c` -- see `Documentation/arm/ls1024a-wdmycloud.rst`,
  "SPI-NOR boot flash access from Linux", for the full story (missing
  pinctrl, a broken EEPROM-read hardware mode, chip-select timing
  across the command/data phase boundary, and scratch-buffer sizing).
- **`drivers/net/ethernet/freescale/pfe/`** -- new driver for the
  Comcerto Packet Forwarding Engine (EMAC0, EGPI1, HGPI, BMU1-2,
  CLASS, TMU, UTIL, HIF), this SoC's entire network path and this
  project's largest single piece of work. No mainline or Bonstra-fork
  driver existed to forward-port; this is a from-scratch port of the
  old 3.2.26 kernel's custom `pfe` module (`symops/MCG1-3.2.26`,
  `kmodules/mspd-c2k/pfe`). The datapath runs three firmware images
  (CLASS, TMU, UTIL): this repo now ships **open, clean-room** images
  (`class_ls1024a.elf`, `tmu_ls1024a.elf`, `util_ls1024a.elf`), loaded
  by default and reproducible from source in `firmware/ls1024a-pfe/src/`.
  The proprietary vendor blobs (`*_c2000.elf`) remain in the tree only as
  an A/B reference, no longer embedded or loaded. Confirmed on real hardware: DHCP,
  ping, and sustained multi-hundred-MB transfers over the single
  physical RJ45 port (GEM0), including both port LEDs behaving
  correctly (see `Documentation/arm/ls1024a-wdmycloud.rst` for the
  register-level story behind the LED fix). This board has only one
  physical Ethernet port, so GEM1/GEM2 (present in the SoC but unwired
  on this board) are not applicable -- see below.
- **`drivers/clocksource/timer-ls1024a.c`** -- new driver for a
  free-running hardware counter in this SoC's own "timer" register
  block (the same block, and syscon regmap, as the watchdog driver
  above). Without it, this board's only clocksource was the generic
  `jiffies` fallback, whose 1/`HZ` resolution (4 ms at this board's
  `CONFIG_HZ=250`) quantized every `CLOCK_MONOTONIC` timestamp to that
  step -- most visibly, every userspace `ping` RTT landing on an exact
  multiple of 4 ms. The 3.2.26 vendor tree never used the ARM Cortex-A9
  Global Timer either (it's left `status = "disabled"` in
  `ls1024a.dtsi`); it drove `sched_clock()`/its clocksource from this
  same peripheral counter instead, and this driver ports that same
  design. **Confirmed on real hardware**: `clocksource: Switched to
  clocksource ls1024a-timer2` at 200 MHz, `ping` RTTs no longer
  quantized.
- `CONFIG_THUMB2_KERNEL` enabled.
- **`drivers/power/reset/ls1024a-poweroff.c`** -- cosmetic power-off
  driver: neither mainline nor the vendor 3.2.26 source implements a
  real power-off for this board (`arch/arm/mach-comcerto/` has zero
  `pm_power_off` references anywhere), so `halt`/`poweroff` just parks
  the CPU with the board still fully powered and the front-panel LEDs
  stuck lit. This driver turns off the same 5 LED GPIO lines used
  above (`system_leds`/`wifi_leds`) by reaching the "gpio" block's own
  output register directly through its syscon regmap, the same
  pattern the watchdog and clocksource drivers already use. No USB
  VBUS cut-off exists for this board (checked the vendor kernel,
  barebox, and -- empirically, on real hardware -- whether the
  standard USB hub port-power-control protocol actually cuts power on
  this board's USB hub chips; it doesn't), so this driver is LED-only,
  unlike the equivalent driver on symops/monarch-6.18. **Confirmed on
  real hardware**, including a bug the first version had: registering
  any power-off handler makes the kernel actually attempt a real
  power-off instead of silently falling back to `halt`, and if that
  handler returns instead of parking forever, the kernel panics
  ("Attempted to kill init!") and reboots a few seconds later. Fixed
  by never returning from the handler, the same way `machine_halt()`
  doesn't either.
- **`firmware/ls1024a-pfe/`** -- the open, clean-room PFE firmware
  (CLASS/TMU/UTIL `*_ls1024a.elf`) that `ls1024a_defconfig` embeds and the
  driver loads by default, plus its reproducible build under
  `firmware/ls1024a-pfe/src/`: `make -C firmware/ls1024a-pfe/src`
  regenerates the three images byte-for-byte with `python3` alone (no
  vendor blob, no cross toolchain, no network). The proprietary
  `*_c2000.elf` blobs stay only as an A/B reference. See `BUILDING.md`
  section 10.
- **`Documentation/arch/ls1024a-pfe/`** and **`tools/pfe-isa/`** -- the
  clean-room reverse-engineering record behind that firmware: the eSi-RISC
  ISA decode, per-engine (CLASS/TMU/UTIL) behaviour, data structures and
  host/PE protocols, plus the decoders, interpreters and models used to
  produce them. Written from the firmware binaries, their DWARF debug info
  and public documentation only -- no vendor source was used.
- **`arch/arm/configs/ls1024a_defconfig`** -- the config this was all
  built and verified against.
- **`Documentation/arm/ls1024a-wdmycloud.rst`** -- longer-form porting
  notes: exact API changes fixed per file, and details on the gaps
  below.

## What's *not* ported yet

- **GEM1/GEM2** (the two other EMACs the PFE silicon supports, beyond
  the GEM0 port that's fully working -- see "What's in this repo"):
  this board exposes exactly one physical RJ45 Ethernet port, so the
  other two MACs have nothing wired to them. The old kernel's
  production board file (`board-c2kasic.c`) configures all three GEMs
  with PHY addresses 4/5/6, but that's a shared-silicon default, not
  confirmed per-board wiring -- this exact board's GEM0 PHY turned
  out to live at address 0, not 4, so those defaults can't be trusted
  for GEM1/GEM2 either without hardware that's actually populated to
  test against. Treated as not applicable rather than pending work,
  same as RTC and PCIe below; no DT nodes added for MACs nothing is
  connected to.
- **RTC.** Proprietary "c2k-rtc" block, no driver in mainline or in
  the fork. NTP-only timekeeping -- and this board has no RTC backup
  battery, so even a working driver wouldn't retain time across power
  loss. NTP-after-boot is the correct permanent behavior here, not a
  gap to close; low priority.
- **Board LED breathing/pulse effect.** Plain on/off LED support
  (`system_led`, `wifi_led` under `/sys/class/leds`) is wired up via
  `gpio-leds` + `leds-group-multicolor`, matching the GPIO bit
  positions the old kernel's `drivers/leds/leds-wd.c` poked directly.
  Only the vendor driver's hardware PWM "pulse"/breathing mode is
  still missing -- no LS1024A PWM driver exists yet in this fork, so
  only software-side LED triggers are available for smooth fades.
  (The 3.2.26 tree also has `drivers/hwmon/wd-fan.c`, but this board
  has no physical fan -- that driver is for a different SKU sharing
  the same vendor kernel image.)
- **PCIe**, though the driver compiles and is included: nothing is
  physically connected on this board (the old kernel's boot log shows
  "PCIe0: Link Up Failed"), so it's left disabled in the board DTS --
  this SKU doesn't appear to expose a usable PCIe slot/device at all,
  so treat this as not applicable rather than pending work.

See `Documentation/arm/ls1024a-wdmycloud.rst` for the full detail on
each of these, including the exact register-level behavior of the
LED code for whoever picks that up later.
