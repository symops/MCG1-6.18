#!/usr/bin/env python3
"""Reproducible build of the three open clean-room PFE firmware ELF images.

Each image is assembled from the hand-written assembly source embedded in its
builder module (class_ls1024a / tmu_ls1024a / util_ls1024a); build_image()
returns the finished ELF. The build is self-contained: no vendor blob, no
firmware-model interpreter, no research data file, Python standard library only.

Usage:  python3 -I build.py [OUTDIR]
        OUTDIR defaults to this directory. The in-tree Makefile passes "..",
        so `make` writes the ELFs straight into firmware/ls1024a-pfe/.

Exit status is non-zero if any image fails to match its known-good md5.
"""
import hashlib
import os
import sys

# python3 -I (isolated) drops the script dir from sys.path; add ONLY this dir
# back so the build imports nothing but the toolchain shipped alongside it.
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import class_ls1024a
import tmu_ls1024a
import util_ls1024a

OUTDIR = sys.argv[1] if len(sys.argv) > 1 else HERE

# known-good md5 of the three validated images (hardware-soaked release)
TARGETS = [
    ('class_ls1024a.elf', class_ls1024a, 'c98db819f5dd1518f69e3a40e29cd927'),
    ('tmu_ls1024a.elf',   tmu_ls1024a,   '6b5c85e852da7db24afc3129a1a73fea'),
    ('util_ls1024a.elf',  util_ls1024a,  'abe517ea7cf51213c7b8610ea331deea'),
]

ok = True
for name, mod, want in TARGETS:
    elf = mod.build_image()[0]
    open(os.path.join(OUTDIR, name), 'wb').write(elf)
    got = hashlib.md5(elf).hexdigest()
    good = got == want
    ok = ok and good
    print('%-20s %6d bytes  md5=%s  %s' % (name, len(elf), got, 'OK' if good else 'MISMATCH(want %s)' % want))

print('reproducible build: %s' % ('ALL MATCH' if ok else 'FAILED'))
sys.exit(0 if ok else 1)
