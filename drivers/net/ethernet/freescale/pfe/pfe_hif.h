/* SPDX-License-Identifier: GPL-2.0 */
/*
 * HIF (Host Interface) DMA descriptor ring definitions for LS1024A PFE
 * (Linux 6.18).
 */
#ifndef _PFE_HIF_H_
#define _PFE_HIF_H_

#include <linux/bitops.h>
#include <linux/netdevice.h>
#include <linux/spinlock.h>
#include <linux/types.h>

#include "pfe_hw_lib.h" /* struct hif_hdr */

struct pfe;
struct hif_shm;
struct rx_queue_desc;
struct tx_queue_desc;
struct sk_buff;
struct page;
struct page_pool;

#define HIF_CLIENT_QUEUES_MAX	16
#define HIF_RX_POLL_WEIGHT	64

enum {
	NAPI_SCHED_COUNT = 0,
	NAPI_POLL_COUNT,
	NAPI_PACKET_COUNT,
	NAPI_DESC_COUNT,
	NAPI_FULL_BUDGET_COUNT,
	NAPI_CLIENT_FULL_COUNT,
	NAPI_CLIENT_DROP_COUNT,
	NAPI_MAX_COUNT
};

#define PAGE_RATIO	1
/*
 * HIF_TX_DESC_NT must remain > 4 so HIF_TX_POLL_MARK (if used) is non-zero
 * and power-of-two ring wrap masks stay valid.
 */
#define HIF_RX_DESC_NT		256
#define HIF_TX_DESC_NT		1024

#define HIF_FIRST_BUFFER	(1 << 0)
#define HIF_LAST_BUFFER		(1 << 1)
#define HIF_DONT_DMA_MAP	(1 << 2)
#define HIF_DATA_VALID		(1 << 3)

/* Hardware buffer descriptor -- layout read/written by the PFE DMA engine. */
struct hif_desc {
	volatile u32 ctrl;
	volatile u32 status;
	volatile u32 data;
	volatile u32 next;
};

enum pfe_tx_map_type {
	PFE_TX_MAP_NONE = 0,
	PFE_TX_MAP_SINGLE,
	PFE_TX_MAP_PAGE,
};

struct pfe_hif_rx_buf {
	void *pkt;
	struct page *page;
	dma_addr_t dma;
	unsigned int page_offset;
};

struct hif_desc_sw {
	dma_addr_t data;
	struct sk_buff *skb;
	u16 len;
	u8 client_id;
	u8 q_no;
	u8 client_gen;
	u8 map_type;
	bool is_last;
};

struct pfe_tx_sg_seg {
	dma_addr_t dma;
	u16 len;
	u8 map_type;
};

struct pfe_tx_done_batch {
	unsigned int pkts[HIF_CLIENTS_MAX];
	unsigned int bytes[HIF_CLIENTS_MAX];
	unsigned int total_reclaimed;
};

/* HIF_CTRL_TX / RX flags */
#define HIF_CTRL_TX_OWN_MAC	(1 << 6)
#define HIF_CTRL_TX_TSO_END	(1 << 5)
#define HIF_CTRL_TX_TSO6	(1 << 4)
#define HIF_CTRL_TX_TSO		(1 << 3)
#define HIF_CTRL_TX_CHECKSUM	(1 << 2)

#define HIF_CTRL_RX_IPSEC_IN	(1 << 4)
#define HIF_CTRL_RX_WIFI_EXPT	(1 << 3)
#define HIF_CTRL_RX_CHECKSUMMED	(1 << 2)
#define HIF_CTRL_RX_CONTINUED	(1 << 1)
#define HIF_CTRL_VAPID_OFST	8

/* Lock hierarchy:
 *  - tx_clean_lock (pfe_eth) -> hif->tx_lock (BH)
 *  - tx_clean_lock (pfe_eth) -> hif->irq_lock (leaf)
 *  - hif->irq_lock is a leaf lock guarding HIF_INT_ENABLE, started, and
 *    tx_irq_clients.
 */
struct pfe_hif {
	struct hif_shm *shm;
	unsigned long client_active;
	u32 client_tx_pending[HIF_CLIENTS_MAX];
	u8 client_gen[HIF_CLIENTS_MAX];
	struct page_pool *rx_pool;
	int irq;

	void *descr_baseaddr_v;
	dma_addr_t descr_baseaddr_p;

	struct hif_desc *RxBase;
	u32 RxRingSize;
	u32 RxtocleanIndex;
	struct pfe_hif_rx_buf rx_buf[HIF_RX_DESC_NT];
	unsigned int started;

	struct hif_desc *TxBase;
	u32 Txtosend;
	u32 Txtoclean;
	u32 TxAvail;
	struct hif_desc_sw tx_sw_queue[HIF_TX_DESC_NT];

	spinlock_t tx_lock;	/* protects TX ring indices, TxAvail, and tx_sw_queue */
	spinlock_t irq_lock;	/* leaf lock for HIF_INT_ENABLE, started, tx_irq_clients */
	struct net_device *dummy_dev;
	struct napi_struct napi;
	struct device *dev;
	unsigned long tx_irq_clients;
	u32 tx_irq_count;

	unsigned int napi_counters[NAPI_MAX_COUNT];
};

int __hif_xmit_pkt_sg(struct pfe_hif *hif, unsigned int client_id,
		      const struct pfe_tx_sg_seg *segs, unsigned int nr_descs,
		      struct sk_buff *skb);
int __hif_tx_done_process(struct pfe_hif *hif, int count,
			  struct pfe_tx_done_batch *batch);
void pfe_tx_dispatch_batch(struct pfe_hif *hif,
			   const struct pfe_tx_done_batch *batch);
void pfe_hif_request_tx_irq(struct pfe_hif *hif, unsigned int client_id);
void pfe_hif_release_tx_irq(struct pfe_hif *hif, unsigned int client_id);
void hif_process_client_req(struct pfe_hif *hif, int req, int data1);
int pfe_hif_init(struct pfe *pfe);
void pfe_hif_exit(struct pfe *pfe);

static inline int hif_tx_done_process(struct pfe_hif *hif, int count,
				      struct pfe_tx_done_batch *batch)
{
	int processed;

	spin_lock_bh(&hif->tx_lock);
	processed = __hif_tx_done_process(hif, count, batch);
	spin_unlock_bh(&hif->tx_lock);
	return processed;
}

#endif /* _PFE_HIF_H_ */
