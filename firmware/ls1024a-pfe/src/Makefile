# Reproducible build of the open clean-room PFE firmware images.
#
# `make` assembles the three firmware images from source and writes them into
# the parent directory (firmware/ls1024a-pfe/), i.e. exactly the files the
# kernel embeds via CONFIG_EXTRA_FIRMWARE. build.py verifies each image against
# its known-good md5 and fails the build on any mismatch.
#
# Requirements: python3 only (standard library). No cross toolchain, no vendor
# blob, no network. Runs fully offline under `python3 -I` (isolated).

PYTHON ?= python3
FWDIR  ?= ..

.PHONY: all clean

all:
	$(PYTHON) -I build.py $(FWDIR)

clean:
	rm -rf __pycache__
