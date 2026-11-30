/* SPDX-License-Identifier: GPL-2.0 */
/*
 * HIF client registration, RX buffer sizing, and TX SG submission helpers
 * for LS1024A PFE (Linux 6.18), single-GEM0 configuration.
 */
#ifndef _PFE_HIF_LIB_H_
#define _PFE_HIF_LIB_H_

#include <linux/skbuff.h>
#include <linux/spinlock.h>
#include <linux/types.h>

#include "pfe_hw_lib.h"

struct pfe;
struct page;
struct net_device;
struct pfe_tx_sg_seg;

enum {
	REQUEST_CL_REGISTER = 0,
	REQUEST_CL_UNREGISTER,
};

#define HIF_CLIENTS_MAX		16
#define HIF_RX_QUEUES_MAX	16
#define HIF_TX_QUEUES_MAX	16

/*
 * Maximum scatter-gather descriptors per packet on the shared HIF TX ring.
 * Must stay <= PFE_TX_STOP_THRES so a single multi-frag packet never deadlocks
 * queue wakeups.
 */
#define PFE_TX_MAX_SG_DESCS	16
#define PFE_HIF_MAX_BD_LEN	4096U

/*
 * With PFE_PKT_HEADROOM (128) + PFE_PKT_HEADER_SZ (6) + ETH_HLEN (14) = 148,
 * the IP header starts on a 4-byte aligned boundary for optimal stack RX.
 */
#define PFE_PKT_HEADER_SZ	sizeof(struct hif_hdr)
#define PFE_BUF_SIZE		2048	/* headroom + pkt size + skb shared info */
#define PFE_PKT_HEADROOM	128
#define PFE_PKT_SIZE		1544
#define PFE_RX_MAX_DMA_LEN	(PFE_BUF_SIZE - SKB_DATA_ALIGN(sizeof(struct skb_shared_info)))

struct hif_client_s {
	int id;
	struct pfe *pfe;
	void *priv;
	spinlock_t *tx_clean_lock;
	int tx_qn;
	int rx_qn;
	int tx_qsize;
	int rx_qsize;
	void (*rx_pkt)(void *priv, struct page *rx_page, unsigned int rx_offset,
		       unsigned int len, unsigned int offset, u32 client_ctrl);
	void (*tx_done)(void *priv, unsigned int pkts, unsigned int bytes);
};

extern unsigned int pfe_pkt_size;
extern unsigned int pfe_pkt_headroom;

/*
 * Write the 6-byte struct hif_hdr directly into the headroom ahead of
 * @head_data so the HIF DMA engine reads header + packet as one segment.
 */
static inline void hif_lib_prepare_hdr(void *head_data, unsigned int client_id,
				       unsigned int qno, u32 client_ctrl)
{
	struct hif_hdr *pkt_hdr =
		(struct hif_hdr *)((u8 *)head_data - sizeof(struct hif_hdr));

	pkt_hdr->client_id = client_id;
	pkt_hdr->qNo = qno;
	pkt_hdr->client_ctrl = client_ctrl & 0xFFFF;
	pkt_hdr->client_ctrl1 = client_ctrl >> 16;
}

int hif_lib_client_register(struct hif_client_s *client);
int hif_lib_client_unregister(struct hif_client_s *client);
unsigned int hif_lib_tx_avail(struct hif_client_s *client);
unsigned int hif_lib_tx_pending(struct hif_client_s *client);
int hif_lib_xmit_pkt_sg(struct hif_client_s *client,
			const struct pfe_tx_sg_seg *segs,
			unsigned int nr_segs,
			struct sk_buff *skb, struct net_device *dev);
int pfe_hif_lib_init(struct pfe *pfe);
void pfe_hif_lib_exit(struct pfe *pfe);

#endif /* _PFE_HIF_LIB_H_ */
