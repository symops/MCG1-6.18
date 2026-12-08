/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Behavioural model of the TMU PE firmware (tmu_c2000.elf), written from
 * tmu_behaviour.md -- i.e. from the reading of the binary, its symbol table
 * and its DWARF. No vendor source was used. Names of structures and members
 * are the DWARF names; register offsets are those the code uses.
 *
 * This is a model, not a drop-in image: there is no eSi-RISC tool chain in
 * this project yet, the start-up code / vectors / exception handler are not
 * here, and nothing in it has been run against hardware. It is meant as the
 * starting point of a replacement and as an executable statement of what the
 * 15 functions do. Build it on any host for a syntax and logic check:
 *
 *	cc -Wall -Wextra -DTMU_MODEL_SELFTEST tmu_model.c -o tmu_model && ./tmu_model
 *
 * With -DTMU_MODEL_DUMP in addition it prints a canonical state dump after a fixed list of
 * scenarios; listing_diff.py produces the same dump by interpreting the firmware's decoded
 * listing and compares the two.
 *
 * "AS CODED" marks behaviour reproduced on purpose although it looks like a
 * defect of the original (see README.md items 5 and 16).
 */
#include <stdint.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;

/* ---- hardware access: on the PE these are plain big-endian word accesses ---- */
#ifdef TMU_MODEL_SELFTEST
static u32 fake_regs[0x400000 / 4];
static u8 fake_written[0x400000 / 4];
static u32 *reg_ptr(u32 addr) { return &fake_regs[(addr & 0x3fffff) / 4]; }
#define RD(addr)	(*reg_ptr(addr))
/* the original follows every CBUS store with a nop */
#define WR(addr, v)	(fake_written[((addr) & 0x3fffff) / 4] = 1, *reg_ptr(addr) = (v))
static u32 model_pe_id = 6;
#define PE_ID()		model_pe_id		/* rcsr CONFIG[0x12] = MPID on the PE */
#define HALT()		return
#else
#define RD(addr)	(*(volatile u32 *)(uintptr_t)(addr))
#define WR(addr, v)	(*(volatile u32 *)(uintptr_t)(addr) = (v))
extern u32 tmu_read_mpid(void);
#define PE_ID()		tmu_read_mpid()
#define HALT()		for (;;) ;
#endif

#define TMU_STATUS		0xc1260000u	/* bits 0-2 busy, 3-18 queue ready, 19-28 shaper ok */
#define TMU_Q_PKT_LEN(q)	(0xc1260008u + 4 * (q))	/* length of the packet just dequeued */
#define TMU_Q_RESULT		0xc1260048u	/* + qresult_regoffset[q]: selected queue | 0x80 */
#define TMU_PHY_READY		0xc1260054u	/* top 3 bits: destination can take a packet */
#define TMU_Q_LEN_MASK		0xc1260060u	/* written with q_len_masks[q] after a dequeue */
#define SHAPER_BASE(i)		(0xc1020000u + (i) * 0x10000u)
#define SCHED_BASE(j)		(0xc11c0000u + (j) * 0x10000u)

/* ---- data, with the DWARF layouts ---- */
struct pe_status { u32 cpu_state, activity_counter, rx, tx, drop, pad[3]; };
struct pe_msg_mailbox { u32 dst, src, len, request; };
struct pe_sync_mailbox { u32 stop, stopped; };
struct QM_ShaperDesc { u32 baseaddr, qmask, shaper_rate, bucket_size; };
struct QM_SchedDesc {
	u32 baseaddr, qmask, unused;
	u8 alg, numqueues, current_qnum, pad;
	u32 queue_mask[8];
};
struct QM_context {
	u8 tmu_id, num_shapers, num_sched, chip_revision;
	struct QM_ShaperDesc shaper[10];
	struct QM_SchedDesc sched[8];
	u32 q_len_masks[16];
	u8 qresult_regoffset[16];
	u16 weight[16];
} __attribute__((aligned(16)));	/* the members end at 660; DWARF gives the size as 672, i.e. 16-byte alignment */
struct QM_ShaperDesc_ctl { u8 enable, int_wt; u16 frac_wt; u32 clk_div, max_credit; };
struct tmu_stats {
	u64 total_bytes_transmitted, emitted_pkts[16];
	u32 total_pkts_transmitted, peak_queue_occ[16];
};

/* host-shared (.dmem_sh in the original) */
u32 gFpStatFeatureBitMask;
struct QM_ShaperDesc_ctl g_qm_cmd_info[10];
struct QM_context g_qm_context;
volatile struct pe_msg_mailbox msg_mbox;
volatile struct pe_sync_mailbox sync_mbox;
struct tmu_stats stats;
u32 tx_trans[16];
/* private */
/* ELF initial data: cpu_state is "****" until tmu_init() runs (found by listing_diff.py) */
struct pe_status pe_status = { .cpu_state = 0x2a2a2a2au };
static u32 phymask[8];

#define TAG(a, b, c, d)	(((u32)(a) << 24) | ((b) << 16) | ((c) << 8) | (d))

static int get_highest_bit(u32 x)
{
	int n = -1;

	while (x) { n++; x >>= 1; }
	return n;			/* -1 for 0 */
}

static int get_lowest_bit(u32 x)
{
	int n;

	for (n = 0; n < 32; n++)
		if (x & (1u << n))
			return n;
	return -1;
}

static void tmu_baseaddr_init(void)
{
	int i;

	for (i = 0; i < 10; i++)
		g_qm_context.shaper[i].baseaddr = SHAPER_BASE(i);
	for (i = 0; i < 8; i++)
		g_qm_context.sched[i].baseaddr = SCHED_BASE(i);
}

static void sched_set(int s, u8 alg, const u8 *queues, int n)
{
	struct QM_SchedDesc *d = &g_qm_context.sched[s];
	u32 w[2] = { 0, 0 };
	int k;

	d->alg = alg;
	d->numqueues = n;
	d->qmask = 0;
	for (k = 0; k < n; k++) {
		d->queue_mask[k] = 1u << queues[k];
		d->qmask |= 1u << queues[k];
		w[k / 4] |= (u32)queues[k] << (8 * (k % 4));	/* position words: queue numbers, low byte first */
	}
	WR(d->baseaddr + 12, w[0]);
	WR(d->baseaddr + 16, w[1]);
}

/* PE ids 6-8: one GEM port each */
static void tmu_gem_init(void)
{
	static const u8 lo[8] = { 0, 1, 2, 3, 4, 5, 6, 7 }, hi[8] = { 8, 9, 10, 11, 12, 13, 14, 15 };
	int i;

	tmu_baseaddr_init();
	memset(g_qm_context.qresult_regoffset, 0, 16);
	g_qm_context.num_shapers = 0;
	g_qm_context.num_sched = 2;
	sched_set(0, 0, lo, 8);			/* strict priority, highest queue first */
	sched_set(1, 0, hi, 8);
	for (i = 0; i < 8; i++)
		WR(g_qm_context.sched[i].baseaddr + 0, 0);
	for (i = 0; i < 10; i++) {
		g_qm_context.shaper[i].qmask = 0;
		WR(g_qm_context.shaper[i].baseaddr + 0, 0);
		WR(g_qm_context.shaper[i].baseaddr + 4, 0);
	}
	for (i = 0; i < 16; i++)
		g_qm_context.q_len_masks[i] = 1u << (i > 7);	/* bit of the scheduler serving the queue */
}

/* PE id 9: host (queues 4-13, 15), HIF_NOCPY (14), UTIL (0-3) */
static void tmu3_init(void)
{
	static const u8 s0[] = { 4 }, s1[] = { 0, 1, 3, 5, 6, 8, 10, 12 }, s2[] = { 7, 9, 11, 13 }, s3[] = { 2, 14, 15 };
	static const u8 sched_of[16] = { 1, 1, 3, 1, 0, 1, 1, 2, 1, 2, 1, 2, 1, 2, 3, 3 };
	static const u16 wt[8] = { 592, 1280, 4096, 1872, 4096, 592, 1872, 1280 };
	int i, k;

	tmu_baseaddr_init();
	memset(g_qm_context.qresult_regoffset, 0, 16);
	for (i = 0; i < 4; i++)
		g_qm_context.qresult_regoffset[i] = 8;	/* result register of PHY 5 (UTIL) */
	g_qm_context.qresult_regoffset[14] = 4;		/* PHY 4 (HIF_NOCPY); 0 = PHY 3 (host) */
	g_qm_context.num_shapers = 1;
	g_qm_context.shaper[0].qmask = 0xbff0;		/* the host group */
	g_qm_context.num_sched = 4;
	sched_set(0, 3, s0, 1);				/* 3 = round robin (software) */
	sched_set(1, 3, s1, 8);
	sched_set(2, 3, s2, 4);
	sched_set(3, 3, s3, 3);
	for (i = 0; i < 8; i++) {
		u32 b = g_qm_context.sched[i].baseaddr;

		WR(b + 0, 3);
		WR(b + 4, 1280);
		for (k = 0; k < 8; k++)
			WR(b + 32 + 4 * k, wt[k]);
	}
	for (i = 1; i < 10; i++) {
		WR(g_qm_context.shaper[i].baseaddr + 0, 1);
		WR(g_qm_context.shaper[i].baseaddr + 4, 0x3fffffff);
	}
	for (i = 0; i < 16; i++)
		g_qm_context.q_len_masks[i] = 1u << sched_of[i];
	/* AS CODED: a second loop stores through the same pointer, so every word ends up 1 << 8
	 * (shaper 0) and the scheduler bit above is lost; an OR was presumably intended. */
	for (i = 0; i < 16; i++)
		g_qm_context.q_len_masks[i] = 1u << (0 + 8);
	WR(g_qm_context.shaper[0].baseaddr + 0, 0x00040001);
	WR(g_qm_context.shaper[0].baseaddr + 4, 1664);
}

static void tmu_init_queue_mapping(u8 id)
{
	static const u32 m[8] = { 0, 0x000f, 0x4000, 0x400f, 0xbff0, 0xbfff, 0xfff0, 0xffff };

	if (id == 9)
		memcpy(phymask, m, sizeof(m));
}

static void tmu_init(void)
{
	u8 id;

	memset(&g_qm_context, 0, sizeof(g_qm_context));	/* also clears chip_revision: the host sets it */
	id = PE_ID() & 0xff;
	g_qm_context.tmu_id = id;
	tmu_init_queue_mapping(id);
	if (id == 9)
		tmu3_init();
	else
		tmu_gem_init();
}

static void tmu_shaper_config(void)
{
	int i;

	for (i = 0; i < 10; i++) {
		const struct QM_ShaperDesc_ctl *r = &g_qm_cmd_info[i];
		u32 b = g_qm_context.shaper[i].baseaddr;

		if (!r->enable) {
			WR(b + 0, 0);
			continue;
		}
		WR(b + 0, (r->clk_div << 16) | 1);
		WR(b + 4, ((u32)(r->int_wt & 3) << 8) | (r->frac_wt & 0xff) | (r->max_credit << 10));
	}
}

static void tmu_scheduler_config(void)
{
	int s, k;

	for (s = 0; s < 8; s++) {
		struct QM_SchedDesc *d = &g_qm_context.sched[s];
		u32 m = d->qmask, w0 = 0, w1 = 0;

		for (k = 0; k < 8; k++) {
			int q;
			u32 v;

			if (!m) {
				WR(d->baseaddr + 4 * (8 + k), 0);
				continue;
			}
			q = get_lowest_bit(m);
			m &= ~(1u << q);
			WR(d->baseaddr + 4 * (8 + k), g_qm_context.weight[q] ? g_qm_context.weight[q] : 1);
			v = (u32)(q & 0x1f) << (8 * (k & 3));
			if (k > 3)
				w1 |= v;
			else
				w0 |= v;
		}
		WR(d->baseaddr + 12, w0);
		WR(d->baseaddr + 16, w1);
		WR(d->baseaddr + 0, (d->alg & 0xf) | 16);
	}
}

static void tmu_process_cmds(u32 cmd)
{
	if (cmd & 0x10)
		tmu_shaper_config();
	if (cmd & 0x08)
		tmu_scheduler_config();
}

/* returns the queue to serve, or -1 */
static int QM_get_packet(struct QM_SchedDesc *d, u32 mask)
{
	u32 cand;
	int i, q;

	if (d->alg == 1 || d->alg == 2) {		/* hardware-assisted algorithms */
		u32 req = d->alg | 16;

		for (i = 0; i < d->numqueues; i++)
			if (d->queue_mask[i] & mask)
				req |= (1u << i) << 8;
		WR(d->baseaddr + 0, req);
		for (i = 0; i < 10000; i++) {
			u32 r = RD(d->baseaddr + 8);

			if (r & 0x8000)
				return r >> 24;
		}
		return -1;				/* time-out */
	}
	cand = mask & d->qmask;
	if (d->alg == 3) {				/* round robin: prefer positions below the last one served */
		u32 t = cand & ~(~0u << d->current_qnum);

		if (t)
			cand = t;
	}
	q = get_highest_bit(cand);			/* any other value: strict priority */
	if (d->alg == 3)
		d->current_qnum = q;
	return q;
}

static void fatal(u32 code)
{
	pe_status.activity_counter = code;
	pe_status.cpu_state = TAG('S', 'T', 'O', 'P');
}

/* AS CODED: the original adds into the low word and adds 0 to the high word, there is no carry */
static void add64_nocarry(u64 *p, u32 v)
{
	*p = (*p & 0xffffffff00000000ull) | (u32)((u32)*p + v);
}

static void M_QM_process_packet(void)
{
	struct QM_context *c = &g_qm_context;
	u32 st = RD(TMU_STATUS), ready, sel, sh, mask = ~0u;
	int i, s, q;

	if (st & 7)
		return;
	ready = (st >> 3) & 0xffff;
	sel = RD(TMU_PHY_READY) >> 29;
	if (c->tmu_id == 9)
		ready &= phymask[sel];
	else if (c->chip_revision && !(sel & 1))
		return;
	sh = (st >> 19) & 0x3ff;
	for (i = 0; i < c->num_shapers; i++)
		if (!((sh >> i) & 1))
			mask &= ~c->shaper[i].qmask;	/* withhold the queues of a shaper that is out of credit */
	mask &= ready;
	if (!mask)
		return;
	pe_status.rx++;					/* scheduling passes */
	for (s = c->num_sched - 1; s >= 0; s--)
		if (c->sched[s].qmask & mask)
			break;
	if (s < 0) {
		fatal(0xdead0100u + c->num_sched);
		HALT();
	}
	q = QM_get_packet(&c->sched[s], mask & c->sched[s].qmask);
	if (q < 0) {
		fatal(0xdead0200u + s);
		HALT();
	}
	WR(TMU_Q_RESULT + c->qresult_regoffset[q], (u32)q | 0x80);
	pe_status.tx++;					/* dequeues */
	tx_trans[q]++;
	if (gFpStatFeatureBitMask & 1)
		add64_nocarry(&stats.emitted_pkts[q], 1);
	if (gFpStatFeatureBitMask & 2) {
		stats.total_pkts_transmitted++;
		add64_nocarry(&stats.total_bytes_transmitted, RD(TMU_Q_PKT_LEN(q)));
	}
	WR(TMU_Q_LEN_MASK, c->q_len_masks[q]);
}

static void tmu_main_start(void)
{
	pe_status.cpu_state = TAG('I', 'N', 'I', 'T');
	tmu_init();
	pe_status.cpu_state = TAG('R', 'U', 'N', ' ');
}

static void tmu_main_iteration(void)
{
	pe_status.activity_counter++;		/* heartbeat */
	if (msg_mbox.request) {
		tmu_process_cmds(msg_mbox.dst);
		msg_mbox.request = 0;
	}
	if (sync_mbox.stop) {
		sync_mbox.stopped = 1;
		return;
	}
	sync_mbox.stopped = 0;
	M_QM_process_packet();
}

void tmu_main(void)
{
	tmu_main_start();
	for (;;) {
		tmu_main_iteration();
#ifdef TMU_MODEL_SELFTEST
		return;
#endif
	}
}

#ifdef TMU_MODEL_SELFTEST
#include <stdio.h>
#define CHECK(c)	do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); bad++; } } while (0)

#ifdef TMU_MODEL_DUMP
/* Canonical state dump; listing_diff.py prints the same from the interpreted listing. */
static void dump(const char *name)
{
	const struct QM_context *c = &g_qm_context;
	u32 a;
	int i, k;

	printf("== %s\n", name);
	printf("ctx %u %u %u %u\n", c->tmu_id, c->num_shapers, c->num_sched, c->chip_revision);
	for (i = 0; i < 10; i++)
		printf("shaper %d %08x %08x\n", i, c->shaper[i].baseaddr, c->shaper[i].qmask);
	for (i = 0; i < 8; i++) {
		printf("sched %d %08x %08x %u %u %u", i, c->sched[i].baseaddr, c->sched[i].qmask,
		       c->sched[i].alg, c->sched[i].numqueues, c->sched[i].current_qnum);
		for (k = 0; k < 8; k++)
			printf(" %x", c->sched[i].queue_mask[k]);
		printf("\n");
	}
	printf("qlen");
	for (i = 0; i < 16; i++)
		printf(" %x", c->q_len_masks[i]);
	printf("\nqres");
	for (i = 0; i < 16; i++)
		printf(" %u", c->qresult_regoffset[i]);
	printf("\ntxtrans");
	for (i = 0; i < 16; i++)
		printf(" %u", tx_trans[i]);
	printf("\nstatus %08x %u %u\n", pe_status.cpu_state, pe_status.rx, pe_status.tx);
	printf("loop %08x %u %u %u\n", pe_status.activity_counter, msg_mbox.request, sync_mbox.stop,
	       sync_mbox.stopped);
	printf("stats %llu %u", (unsigned long long)stats.total_bytes_transmitted, stats.total_pkts_transmitted);
	for (i = 0; i < 16; i++)
		printf(" %llu", (unsigned long long)stats.emitted_pkts[i]);
	printf("\n");
	for (a = 0; a < 0x400000; a += 4)
		if (fake_written[a / 4])
			printf("hw %08x %08x\n", 0xc1000000u + a, fake_regs[a / 4]);
}

static void reset_state(u32 id)
{
	memset(fake_regs, 0, sizeof(fake_regs));
	memset(fake_written, 0, sizeof(fake_written));
	memset(&stats, 0, sizeof(stats));
	memset(tx_trans, 0, sizeof(tx_trans));
	memset(&pe_status, 0, sizeof(pe_status));
	pe_status.cpu_state = 0x2a2a2a2au;
	memset(g_qm_cmd_info, 0, sizeof(g_qm_cmd_info));
	memset((void *)&msg_mbox, 0, sizeof(msg_mbox));
	memset((void *)&sync_mbox, 0, sizeof(sync_mbox));
	memset(&g_qm_context, 0, sizeof(g_qm_context));
	gFpStatFeatureBitMask = 0;
	model_pe_id = id;
}

static void reset_all(u32 id)
{
	reset_state(id);
	tmu_init();
}

int main(void)
{
	int i;

	reset_all(6);
	dump("init gem");
	reset_all(9);
	dump("init tmu3");

	reset_all(6);
	*reg_ptr(TMU_STATUS) = 1u << 3;
	M_QM_process_packet();
	dump("gem q0");
	*reg_ptr(TMU_STATUS) = (1u << 3) | (1u << 12);
	M_QM_process_packet();
	dump("gem q0+q9");
	g_qm_context.chip_revision = 1;
	*reg_ptr(TMU_PHY_READY) = 0;
	M_QM_process_packet();
	dump("gem rev1 not ready");
	*reg_ptr(TMU_PHY_READY) = 1u << 29;
	gFpStatFeatureBitMask = 3;
	*reg_ptr(TMU_Q_PKT_LEN(9)) = 1514;
	M_QM_process_packet();
	dump("gem rev1 ready, stats on");

	reset_all(9);
	*reg_ptr(TMU_STATUS) = (1u << 5) | (1u << 9) | (1u << 19);
	*reg_ptr(TMU_PHY_READY) = 7u << 29;
	M_QM_process_packet();
	dump("tmu3 q2+q6");
	*reg_ptr(TMU_STATUS) = (1u << 9) | (1u << 3);
	M_QM_process_packet();
	dump("tmu3 shaper empty");
	*reg_ptr(TMU_STATUS) = (1u << 9) | (1u << 19);
	*reg_ptr(TMU_PHY_READY) = 3u << 29;
	M_QM_process_packet();
	dump("tmu3 host not ready");
	/* round robin on scheduler 1: queues 5, 6, 8, 10, 12 ready, six dequeues */
	*reg_ptr(TMU_PHY_READY) = 7u << 29;
	for (i = 0; i < 6; i++) {
		*reg_ptr(TMU_STATUS) = (0x1560u << 3) | (1u << 19);
		M_QM_process_packet();
		printf("rr %d -> %x\n", i, *reg_ptr(TMU_Q_RESULT));
	}
	dump("tmu3 round robin");

	reset_all(9);
	for (i = 0; i < 16; i++)
		g_qm_context.weight[i] = i == 3 ? 0 : 10 * i + 7;
	tmu_process_cmds(0x08);
	dump("scheduler_config");
	g_qm_cmd_info[0] = (struct QM_ShaperDesc_ctl){ 1, 2, 0x1234, 77, 4096 };
	g_qm_cmd_info[2] = (struct QM_ShaperDesc_ctl){ 1, 7, 0x00ff, 3, 1 };
	tmu_process_cmds(0x10);
	dump("shaper_config");

	/* second batch: the main loop and its mailboxes */
	reset_state(6);
	tmu_main_start();
	dump("main started");
	tmu_main_iteration();
	dump("main idle");
	for (i = 0; i < 16; i++)
		g_qm_context.weight[i] = 3 * i + 1;
	g_qm_cmd_info[1] = (struct QM_ShaperDesc_ctl){ 1, 5, 0x0102, 9, 300 };
	msg_mbox.dst = 0x18;
	msg_mbox.request = 1;
	sync_mbox.stop = 1;
	*reg_ptr(TMU_STATUS) = 1u << 3;
	tmu_main_iteration();
	dump("main command while stopped");
	sync_mbox.stop = 0;
	tmu_main_iteration();
	dump("main resumed");

	/* hardware-assisted scheduler algorithm: answer present, then time-out (fatal 0xdead0200 + s) */
	reset_all(6);
	g_qm_context.sched[0].alg = 1;
	*reg_ptr(g_qm_context.sched[0].baseaddr + 8) = 0x8000u | (3u << 24);
	*reg_ptr(TMU_STATUS) = (1u << 4) | (1u << 6);
	M_QM_process_packet();
	dump("gem hardware algorithm");
	g_qm_context.sched[0].alg = 2;
	*reg_ptr(g_qm_context.sched[0].baseaddr + 8) = 0;
	M_QM_process_packet();
	dump("gem hardware algorithm time-out");

	/* a ready queue no scheduler owns (fatal 0xdead0100 + num_sched) */
	reset_all(6);
	g_qm_context.sched[1].qmask = 0;
	*reg_ptr(TMU_STATUS) = 1u << 12;
	M_QM_process_packet();
	dump("gem no scheduler");

	/* counters at the 32-bit boundary */
	reset_all(6);
	gFpStatFeatureBitMask = 3;
	stats.emitted_pkts[0] = 0xffffffffu;
	stats.total_bytes_transmitted = 0xfffffff0u;
	stats.total_pkts_transmitted = 0xffffffffu;
	tx_trans[0] = 0xffffffffu;
	*reg_ptr(TMU_Q_PKT_LEN(0)) = 1514;
	*reg_ptr(TMU_STATUS) = 1u << 3;
	M_QM_process_packet();
	dump("gem counter carry");
	return 0;
}
#else
int main(void)
{
	int bad = 0, q;

	CHECK(sizeof(struct QM_SchedDesc) == 48 && sizeof(struct QM_ShaperDesc) == 16);
	CHECK(sizeof(struct QM_context) == 672 && sizeof(struct tmu_stats) == 204 + 4);	/* 204 on the PE: no tail padding */
	CHECK(get_highest_bit(0) == -1 && get_highest_bit(1) == 0 && get_highest_bit(0x8000) == 15);
	CHECK(get_lowest_bit(0) == -1 && get_lowest_bit(0x30) == 4);

	/* a GEM TMU: queue 0 ready, nothing else */
	model_pe_id = 6;
	*reg_ptr(TMU_STATUS) = 1u << 3;
	tmu_main();
	CHECK(pe_status.cpu_state == TAG('R', 'U', 'N', ' '));
	CHECK(g_qm_context.num_sched == 2 && g_qm_context.sched[1].qmask == 0xff00);
	CHECK(*reg_ptr(TMU_Q_RESULT) == 0x80 && tx_trans[0] == 1);
	CHECK(*reg_ptr(TMU_Q_LEN_MASK) == 1);
	/* strict priority: queue 9 wins over queue 0 and reports scheduler 1 */
	*reg_ptr(TMU_STATUS) = (1u << 3) | (1u << (3 + 9));
	M_QM_process_packet();
	CHECK(*reg_ptr(TMU_Q_RESULT) == (9 | 0x80) && *reg_ptr(TMU_Q_LEN_MASK) == 2);
	/* chip_revision set and the port not ready: nothing is dequeued */
	g_qm_context.chip_revision = 1;
	*reg_ptr(TMU_PHY_READY) = 0;
	q = tx_trans[9];
	M_QM_process_packet();
	CHECK((int)tx_trans[9] == q);
	*reg_ptr(TMU_PHY_READY) = 1u << 29;
	M_QM_process_packet();
	CHECK((int)tx_trans[9] == q + 1);

	/* TMU 3: UTIL queue 2 and host queue 6 ready, all three destinations ready, shaper has credit */
	memset(tx_trans, 0, sizeof(tx_trans));
	model_pe_id = 9;
	*reg_ptr(TMU_STATUS) = (1u << (3 + 2)) | (1u << (3 + 6)) | (1u << 19);
	*reg_ptr(TMU_PHY_READY) = 7u << 29;
	tmu_main();
	CHECK(g_qm_context.num_sched == 4 && g_qm_context.sched[1].qmask == 0x156b);
	CHECK(g_qm_context.sched[2].qmask == 0x2a80 && g_qm_context.sched[3].qmask == 0xc004);
	CHECK(tx_trans[2] == 1);				/* scheduler 3 (RTP to UTIL) goes first */
	CHECK(*reg_ptr(TMU_Q_RESULT + 8) == (2 | 0x80));	/* reported on the PHY 5 result register */
	CHECK(*reg_ptr(TMU_Q_LEN_MASK) == 0x100);		/* AS CODED */
	/* shaper out of credit: the host queue is withheld, the UTIL queue is not */
	*reg_ptr(TMU_STATUS) = (1u << (3 + 6)) | (1u << (3 + 0));
	M_QM_process_packet();
	CHECK(tx_trans[6] == 0 && tx_trans[0] == 1);
	/* host not ready (bit 2 clear): queue 6 stays even with credit */
	*reg_ptr(TMU_STATUS) = (1u << (3 + 6)) | (1u << 19);
	*reg_ptr(TMU_PHY_READY) = 3u << 29;
	M_QM_process_packet();
	CHECK(tx_trans[6] == 0);

	printf(bad ? "%d check(s) failed\n" : "all checks passed\n", bad);
	return bad != 0;
}
#endif /* TMU_MODEL_DUMP */
#endif
