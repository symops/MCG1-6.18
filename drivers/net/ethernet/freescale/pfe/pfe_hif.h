/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Host Interface (HIF) DMA engine definitions for LS1024A PFE (Linux 6.18).
 *
 * Manages the shared host-to-PFE TX/RX descriptor rings, single centralized
 * NAPI poll instance, page_pool RX buffer recycling, and TX completion
 * batching for GEM0.
 */
#ifndef _PFE_HIF_H_
#define _PFE_HIF_H_

#include <linux/bitops.h>
#include <linux/netdevice.h>
#include <linux/spinlock.h>
#include <linux/types.h>
#include <linux/workqueue.h>
#include <net/page_pool/helpers.h>

#include "pfe_hw_lib.h"
#include "pfe_hif_lib.h"

#define HIF_RX_DESC_NT		256
#define HIF_TX_DESC_NT		2048

enum {
	PFE_CL_GEM0 = 0,
	HIF_CL_MAX
};

/*
 * HIF_TX_CTRL / HIF_RX_CTRL, HIF_INT_ENABLE and buffer-descriptor bit
 * definitions live in cbus/hif.h (pulled in via pfe_hw_lib.h); do not
 * redefine them here -- duplicate definitions only produce warnings and
 * risk drifting from the hardware header.
 *
 * hif_hdr.client_ctrl flags, struct hif_tso_hdr, the TX descriptor map kinds
 * and struct pfe_tx_sg_seg live in pfe_hif_lib.h, which is the interface
 * shared with the Ethernet layer.
 */

#define HIF_RX_POLL_WEIGHT	64
#define TX_FREE_MAX_COUNT	256
#define HIF_TX_STOP_THRES	16

/*
 * Hardware Buffer Descriptor (16 bytes, naturally aligned in coherent DMA).
 * Shared between ARM Cortex-A9 host and the PFE HIF DMA engine.
 */
struct hif_desc {
	u32 ctrl;
	u32 status;
	u32 data;
	u32 next;
};

struct pfe_tx_sw_desc {
	struct sk_buff *skb;
	dma_addr_t dma;
	u16 len;
	u16 pkt_bytes;
	u8 map_type;
	u8 client_id;
	u8 client_gen;
};

struct pfe_rx_sw_desc {
	struct page *page;
	u16 page_offset;
};

struct pfe_tx_done_batch {
	unsigned int pkts;
	unsigned int bytes;
	u8 gen;
	bool active;
	unsigned int total_reclaimed;
};

/* ethtool counters: keep the order in sync with pfe_ethtool_stat_names[]. */
enum {
	NAPI_SCHED_COUNT = 0,
	NAPI_POLL_COUNT,
	NAPI_PACKET_COUNT,
	NAPI_DESC_COUNT,
	NAPI_FULL_BUDGET_COUNT,
	NAPI_CLIENT_FULL_COUNT,
	NAPI_MAX_COUNT
};

struct pfe_hif {
	/*
	 * Lock hierarchy (outer -> inner):
	 *   priv->tx_clean_lock -> hif->tx_lock -> hif->irq_lock
	 * Never acquire an outer lock while holding an inner lock.
	 */
	spinlock_t tx_lock;
	spinlock_t irq_lock;
	u32 int_en_cache;

	void *descr_baseaddr_v;
	unsigned long descr_baseaddr_p;

	struct hif_desc *RxBase;
	u32 RxRingSize;
	u32 Rxtoclean;
	struct pfe_rx_sw_desc *rx_sw_desc;
	struct page_pool *rx_pool;
	bool rx_drop_multi_bd;
	bool rx_oom_stalled;
	struct delayed_work rx_oom_work;

	struct hif_desc *TxBase;
	u32 TxRingSize;
	u32 Txtosend;
	u32 Txtoclean;
	u32 TxAvail;
	struct pfe_tx_sw_desc *tx_sw_desc;

	/*
	 * Per-descriptor TSO headers consumed by the PFE firmware. One slot per TX
	 * ring entry: a slot is rewritten only when its ring index is reused, so
	 * its contents stay valid for the whole DMA lifetime of that descriptor.
	 */
	struct hif_tso_hdr *tso_hdr_v;
	dma_addr_t tso_hdr_p;

	unsigned long client_active;
	unsigned int client_tx_pending[HIF_CLIENTS_MAX];
	u8 client_gen[HIF_CLIENTS_MAX];
	unsigned long tx_irq_clients;
	u32 tx_irq_count;

	unsigned int napi_counters[NAPI_MAX_COUNT];

	int irq;
	struct device *dev;
	struct net_device *dummy_dev;
	struct napi_struct napi;
};

int __hif_xmit_pkt_sg(struct pfe_hif *hif, unsigned int client_id,
		      const struct pfe_tx_sg_seg *segs, unsigned int nr_segs,
		      const struct hif_tso_hdr *tso, unsigned int nr_tso,
		      struct sk_buff *skb);
void hif_tx_done_process(struct pfe_hif *hif, int count,
			 struct pfe_tx_done_batch *batch);
void pfe_tx_dispatch_batch(struct pfe_hif *hif,
			   const struct pfe_tx_done_batch *batch);
void pfe_hif_request_tx_irq(struct pfe_hif *hif, unsigned int client_id);
void pfe_hif_release_tx_irq(struct pfe_hif *hif, unsigned int client_id);
int pfe_hif_init(struct pfe *pfe);
void pfe_hif_exit(struct pfe *pfe);

#endif /* _PFE_HIF_H_ */
