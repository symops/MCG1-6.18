/* SPDX-License-Identifier: GPL-2.0 */
/*
 * HIF client registration, page_pool RX buffer helpers, and direct SG TX
 * submission interface for LS1024A PFE (Linux 6.18).
 */
#ifndef _PFE_HIF_LIB_H_
#define _PFE_HIF_LIB_H_

#include <linux/bitops.h>
#include <linux/dma-mapping.h>
#include <linux/mm.h>
#include <linux/netdevice.h>
#include <net/page_pool/helpers.h>

#include "pfe_hif.h"

enum {
	REQUEST_CL_REGISTER = 0,
	REQUEST_CL_UNREGISTER,
	HIF_REQUEST_MAX
};

struct hif_client_s {
	int id;
	struct pfe *pfe;
	void *priv;
	void (*rx_pkt)(void *priv, void *buf_addr, unsigned int len,
		       unsigned int offset, u32 client_ctrl);
	void (*tx_done)(void *priv, unsigned int pkts, unsigned int bytes);
};

#define PFE_PKT_HEADER_SZ	sizeof(struct hif_hdr)
#define PFE_BUF_SIZE		2048	/* headroom + pkt size + skb shared info */
#define PFE_PKT_HEADROOM	128
#define PFE_PKT_SIZE		1544	/* maximum ethernet packet size */

extern unsigned int pfe_pkt_size;
extern unsigned int pfe_pkt_headroom;

static inline int pfe_hif_rx_buf_alloc(struct page_pool *pool,
				       struct pfe_hif_rx_buf *rbuf,
				       bool allow_direct)
{
	struct page *page;
	unsigned int offset;
	dma_addr_t dma;

	if (unlikely(!pool))
		return -ENODEV;

	page = page_pool_dev_alloc_frag(pool, &offset, PFE_BUF_SIZE);
	if (unlikely(!page))
		return -ENOMEM;

	dma = page_pool_get_dma_addr(page) + offset + PFE_PKT_HEADROOM;
	if (unlikely(upper_32_bits(dma))) {
		WARN_ON_ONCE(1);
		page_pool_put_full_page(pool, page, allow_direct);
		return -EIO;
	}

	rbuf->page = page;
	rbuf->pkt = page_address(page) + offset + PFE_PKT_HEADROOM;
	rbuf->dma = dma;

	return 0;
}

int pfe_hif_lib_init(struct pfe *pfe);
void pfe_hif_lib_exit(struct pfe *pfe);

int hif_lib_client_register(struct hif_client_s *client);
int hif_lib_client_unregister(struct hif_client_s *client);

#define PFE_TX_MAX_SG_DESCS	(MAX_SKB_FRAGS + 1)
#define PFE_HIF_MAX_BD_LEN	0x3FFFU

unsigned int hif_lib_tx_avail(struct hif_client_s *client);
unsigned int hif_lib_tx_pending(struct hif_client_s *client);
int hif_lib_xmit_pkt_sg(struct hif_client_s *client, unsigned int qno,
			void *head_data, unsigned int head_len,
			const struct pfe_tx_sg_seg *frag_segs,
			unsigned int nr_frags, u32 client_ctrl,
			struct sk_buff *skb, struct net_device *dev,
			unsigned int pkt_len);

#endif /* _PFE_HIF_LIB_H_ */
