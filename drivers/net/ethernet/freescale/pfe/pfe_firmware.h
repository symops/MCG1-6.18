/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _PFE_FIRMWARE_H_
#define _PFE_FIRMWARE_H_

/*
 * Namespaced under "ls1024a-pfe/" both at build time (firmware/ls1024a-pfe/
 * in this tree, see CONFIG_EXTRA_FIRMWARE) and at runtime fallback
 * (/lib/firmware/ls1024a-pfe/) -- avoids any collision with a same-named
 * blob some other driver might request.
 *
 * These default to the open clean-room "_ls1024a" images (firmware/ls1024a-pfe/
 * in this tree). The proprietary "_c2000" vendor blobs are kept in the tree for
 * A/B reference only -- they are no longer embedded or loaded by default.
 */
#define CLASS_FIRMWARE_FILENAME	"ls1024a-pfe/class_ls1024a.elf"
#define TMU_FIRMWARE_FILENAME		"ls1024a-pfe/tmu_ls1024a.elf"
#define UTIL_FIRMWARE_FILENAME		"ls1024a-pfe/util_ls1024a.elf"

int pfe_firmware_init(struct pfe *pfe);
void pfe_firmware_exit(struct pfe *pfe);

#endif /* _PFE_FIRMWARE_H_ */
