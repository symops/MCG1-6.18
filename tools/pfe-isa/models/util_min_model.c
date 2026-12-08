// SPDX-License-Identifier: GPL-2.0
/*
 * The UTIL PE of the PFE as the WD My Cloud Gen1 (LS1024A) uses it with the 6.18 driver, written
 * as portable C from the behaviour of the decoded util_c2000.elf listing (util:util_main,
 * util_init, hw_timer_init, pe_request_handler). A model for comparison and documentation, not
 * an image: there is no eSi-RISC tool chain here and nothing in this file has met hardware.
 *
 * On this board nothing is ever sent to the UTIL PE (no IPsec, no RTP relay, no fragments to
 * reassemble are configured by the driver), so what the host can observe of it is:
 *   - the start-up register writes and pe_status.cpu_state = "RUN ";
 *   - the heartbeat (pe_status.activity_counter), one count per pass of the main loop;
 *   - the memory-copy request mailbox (msg_mbox) with its result codes;
 *   - the stop handshake (sync_mbox).
 * That is what this model reproduces. The original also runs software timers every pass
 * (SA lifetimes, voice buffers, the IPv4 reassembly time-out); with nothing configured they only
 * change the PE's private memory and are left out. A pass in which the input queue is not empty
 * is outside the model (util_min_pass returns -1).
 *
 * Checked against the listing by ../listing_util_model.py (pe_status, mailboxes, the copied
 * bytes, the ordered register writes).
 */
#include <stdint.h>
#include <string.h>

typedef uint8_t u8;
typedef uint32_t u32;

struct util_min_layout {
	u32 pe_status, msg_mbox, sync_mbox;	/* DMEM addresses (ELF symbols) */
	u32 ddr_base, ddr_size;			/* the DDR window the caller provides */
};

struct util_min_io {
	u8 *dmem;				/* 0x2000 bytes */
	u8 *ddr;				/* ddr_size bytes at ddr_base */
	u32 *wr_addr, *wr_val;			/* log of register writes */
	int wr_n, wr_max;
};

static u32 be32(const u8 *p) { return (u32)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }
static void put32(u8 *p, u32 v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }

static void reg_wr(struct util_min_io *io, u32 a, u32 v)
{
	if (io->wr_n < io->wr_max) {
		io->wr_addr[io->wr_n] = a;
		io->wr_val[io->wr_n] = v;
	}
	io->wr_n++;
}

/* util_main up to the loop: "INIT", "RUN ", then hw_timer_init (a free-running 2.5e9-cycle counter) */
void util_min_init(struct util_min_io *io, const struct util_min_layout *L)
{
	memcpy(io->dmem + L->pe_status, "RUN ", 4);
	reg_wr(io, 0xc1000004, 0xffffffff);
	reg_wr(io, 0xc1000008, 0xd);
	reg_wr(io, 0xc1000010, 2500000000u);
	reg_wr(io, 0xc1000014, 2500000000u - 1);
	reg_wr(io, 0xc1000004, 0x100);
}

/*
 * pe_request_handler: msg_mbox = { dst, src, len, request }. All sums are 32-bit, as coded.
 * Result: 0 done, 1 src and dst differently aligned (mod 8), 2 bad destination, 3 bad source;
 * -1 = a copy that involves the CBUS window 0xc0300000-0xc030ffff (not modelled) or leaves the
 * DDR window the caller gave.
 */
static int util_min_request(struct util_min_io *io, const struct util_min_layout *L)
{
	u8 *m = io->dmem;
	u32 dst = be32(m + L->msg_mbox), src = be32(m + L->msg_mbox + 4), len = be32(m + L->msg_mbox + 8);
	u32 se = src + len, de = dst + len;

	if ((src & 7) != (dst & 7))
		return 1;
	if (se <= 0x2000) {					/* from DMEM ... */
		if (dst <= 0x1ffff || de > 0x86000000u)
			return 2;				/* ... only to DDR */
		if (dst < L->ddr_base || de > L->ddr_base + L->ddr_size)
			return -1;
		memcpy(io->ddr + (dst - L->ddr_base), m + src, len);
		return 0;
	}
	if (src <= 0x1ffff)
		return 3;
	if (se <= 0x86000000u) {				/* from DDR ... */
		if (de <= 0x2000) {				/* ... to DMEM */
			if (src < L->ddr_base || se > L->ddr_base + L->ddr_size)
				return -1;
			memcpy(m + dst, io->ddr + (src - L->ddr_base), len);
			return 0;
		}
		if (dst <= 0xc02fffffu || de > 0xc0310000u)
			return 2;
		return -1;					/* ... to the CBUS window, through the stack */
	}
	if (src <= 0xc02fffffu || se > 0xc0310000u)
		return 3;
	if (dst <= 0x1ffff || de > 0x86000000u)			/* from the CBUS window: only to DDR */
		return 2;
	return -1;
}

/* the part every turn of the loop starts with: heartbeat, then a pending request */
static int beat(struct util_min_io *io, const struct util_min_layout *L)
{
	u8 *m = io->dmem;
	u32 req;

	put32(m + L->pe_status + 4, be32(m + L->pe_status + 4) + 1);
	req = be32(m + L->msg_mbox + 12);
	if (req & 1) {
		int r;

		if (req >> 16 == 0x0e09)			/* IPsec statistics command */
			return -1;
		r = util_min_request(io, L);
		if (r < 0)
			return -1;
		put32(m + L->msg_mbox + 12, (u32)r << 16);
	}
	return 0;
}

/*
 * One pass of the main loop. rx_flag is the "input queue not empty" register (0xc103000c).
 * Returns 0 after a complete pass, 1 when the host has asked for a stop - the original then
 * does not finish the pass: it sits in a short loop (util_min_stopped_turn) until sync_mbox[0]
 * is cleared - and -1 for anything outside the model.
 */
int util_min_pass(struct util_min_io *io, const struct util_min_layout *L, u32 rx_flag)
{
	u8 *m = io->dmem;

	if (beat(io, L))
		return -1;
	if (be32(m + L->sync_mbox))
		return 1;
	put32(m + L->sync_mbox + 4, 0);
	if (rx_flag)
		return -1;
	return 0;
}

/*
 * One turn of the loop the PE is in while stopped: acknowledge, heartbeat, serve a request.
 * Returns 1 while the stop is still asked for; 0 when it was lifted: the pass then continues
 * as in util_min_pass after the stop test (sync_mbox[1] = 0, input queue, timers).
 */
int util_min_stopped_turn(struct util_min_io *io, const struct util_min_layout *L, u32 rx_flag)
{
	u8 *m = io->dmem;

	if (!be32(m + L->sync_mbox)) {
		put32(m + L->sync_mbox + 4, 0);
		return rx_flag ? -1 : 0;
	}
	put32(m + L->sync_mbox + 4, 1);
	if (beat(io, L))
		return -1;
	return 1;
}
