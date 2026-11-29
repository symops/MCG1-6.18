/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Host Interface (HIF) DMA engine definitions for LS1024A PFE (Linux 6.18).
 *
 * Manages the shared host-to-PFE TX/RX descriptor rings, single centralized
 * NAPI poll instance, page_pool RX buffer recycling, and per-client TX
 * completion batching.
 */
#ifndef _PFE_HIF_H_
#define _PFE_HIF_H_

#include <linux/atomic.h>
#include <linux/bitops.h>
#include <linux/netdevice.h>
#include <linux/spinlock.h>
#include <linux/types.h>
#include <net/page_pool/helpers.h>

#include "pfe_hif_lib.h"

#define HIF_RX_DESC_NT		256
#define HIF_TX_DESC_NT		2048

#define HIF_FIRST_BUFFER	(1 << 0)
#define HIF_LAST_BUFFER		(1 << 1)
#define HIF_DONT_DMA_MAP	(1 << 2)
#define HIF_DATA_VALID		(1 << 3)
#define HIF_TSO			(1 << 4)

enum {
	PFE_CL_GEM0 = 0,
	PFE_CL_GEM1,
	PFE_CL_GEM2,
	PFE_CL_VWD0,
	PFE_CL_PCAP0,
	HIF_CL_MAX
};

/* HIF_TX_CTRL / HIF_RX_CTRL bits */
#define HIF_CTRL_DMA_EN			(1 << 0)
#define HIF_CTRL_BDP_POLL_CTRL_EN	(1 << 1)
#define HIF_CTRL_BDP_CH_START_WSTB	(1 << 2)

/* HIF_INT_ENABLE bits */
#define HIF_INT_EN		(1 << 0)
#define HIF_RXBD_INT_EN		(1 << 1)
#define HIF_RXPKT_INT_EN	(1 << 2)
#define HIF_TXBD_INT_EN		(1 << 3)
#define HIF_TXPKT_INT_EN	(1 << 4)

/* HIF_POLL_CTRL cycles */
#define HIF_TX_POLL_CTRL_CYCLE	0x0400
#define HIF_RX_POLL_CTRL_CYCLE	0x0400

/* Buffer descriptor control bits */
#define BD_CTRL_BUFLEN_MASK	0x3fff
#define BD_BUF_LEN(x)		((x) & BD_CTRL_BUFLEN_MASK)
#define BD_CTRL_CBD_INT_EN	(1 << 16)
#define BD_CTRL_PKT_INT_EN	(1 << 17)
#define BD_CTRL_LIFM		(1 << 18)
#define BD_CTRL_LAST_BD		(1 << 19)
#define BD_CTRL_DIR		(1 << 20)
#define BD_CTRL_LMEM_CPY	(1 << 21)
#define BD_CTRL_PKT_XFER	(1 << 24)
#define BD_CTRL_DESC_EN		(1 << 31)
#define BD_CTRL_PARSE_DISABLE	(1 << 25)
#define BD_CTRL_BRFETCH_DISABLE	(1 << 26)
#define BD_CTRL_RTFETCH_DISABLE	(1 << 27)

/* Ring status flags */
#define HIF_TX_DMA_STOP		(1 << 0)
#define HIF_RX_DMA_STOP		(1 << 1)
#define HIF_TX_INIT_FAILED	(1 << 2)
#define HIF_RX_INIT_FAILED	(1 << 3)

/* hif_hdr.client_ctrl flags */
#define HIF_CTRL_TX_CHECKSUM		(1 << 2)
#define HIF_CTRL_RX_CHECKSUMMED		(1 << 4)

#define HIF_RX_POLL_WEIGHT	64
#define TX_FREE_MAX_COUNT	256
#define HIF_TX_STOP_THRES	16

enum {
	NAPI_SCHED_COUNT = 0,
	NAPI_POLL_COUNT,
	NAPI_PACKET_COUNT,
	NAPI_DESC_COUNT,
	NAPI_FULL_BUDGET_COUNT,
	NAPI_CLIENT_DROP_COUNT,
	MAX_NAPI_COUNTERS
};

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

enum pfe_tx_map_type {
	PFE_TX_MAP_NONE = 0,
	PFE_TX_MAP_SINGLE,
	PFE_TX_MAP_PAGE,
};

struct pfe_tx_sg_seg {
	dma_addr_t dma;
	u16 len;
	u8 map_type;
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
	unsigned int pkts[HIF_CLIENTS_MAX];
	unsigned int bytes[HIF_CLIENTS_MAX];
	u8 gen[HIF_CLIENTS_MAX];
	unsigned int total_reclaimed;
};

struct pfe_hif {
	/*
	 * Lock hierarchy (outer -> inner):
	 *   priv->tx_clean_lock -> hif->tx_lock -> hif->irq_lock
	 * Never acquire an outer lock while holding an inner lock.
	 */
	spinlock_t tx_lock;
	spinlock_t lock;
	spinlock_t irq_lock;

	void *descr_baseaddr_v;
	unsigned long descr_baseaddr_p;

	struct hif_desc *RxBase;
	u32 RxRingSize;
	u32 Rxtoclean;
	struct pfe_rx_sw_desc *rx_sw_desc;
	struct page_pool *rx_pool;
	bool rx_drop_multi_bd;

	struct hif_desc *TxBase;
	u32 TxRingSize;
	u32 Txtosend;
	u32 Txtoclean;
	u32 TxAvail;
	struct pfe_tx_sw_desc *tx_sw_desc;

	unsigned long client_active;
	unsigned int client_tx_pending[HIF_CLIENTS_MAX];
	u8 client_gen[HIF_CLIENTS_MAX];
	unsigned long tx_irq_clients;

	unsigned long status;
	int irq;
	struct device *dev;
	struct net_device dummy_dev;
	struct napi_struct napi;

	unsigned int napi_counters[MAX_NAPI_COUNTERS];
	unsigned int tx_irq_count;
};

void __hif_xmit_pkt(struct pfe_hif *hif, unsigned int client_id, void *data,
		    u32 len, u32 client_flags);
int __hif_xmit_pkt_sg(struct pfe_hif *hif, unsigned int client_id,
		      const struct pfe_tx_sg_seg *segs, unsigned int nr_segs,
		      struct sk_buff *skb);
int hif_xmit_pkt(struct pfe_hif *hif, unsigned int client_id, void *data, u32 len);
void hif_tx_done_process(struct pfe_hif *hif, int count,
			 struct pfe_tx_done_batch *batch);
void pfe_tx_dispatch_batch(struct pfe_hif *hif,
			   const struct pfe_tx_done_batch *batch);
void pfe_hif_request_tx_irq(struct pfe_hif *hif, unsigned int client_id);
void pfe_hif_release_tx_irq(struct pfe_hif *hif, unsigned int client_id);
void hif_process_client_req(struct pfe_hif *hif, int req, int data1);
int pfe_hif_init(struct pfe *pfe);
void pfe_hif_exit(struct pfe *pfe);

#endif /* _PFE_HIF_H_ */
