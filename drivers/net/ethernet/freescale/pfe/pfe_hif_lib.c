// SPDX-License-Identifier: GPL-2.0
/*
 * HIF client registration, RX page_pool lifecycle, and direct TX submission
 * for LS1024A PFE (Linux 6.18).
 */

#include <linux/cache.h>
#include <linux/kernel.h>
#include <linux/netdevice.h>
#include <linux/rcupdate.h>
#include <linux/skbuff.h>
#include <linux/slab.h>

#include "pfe_mod.h"
#include "pfe_hif_lib.h"
#include "pfe_hw_lib.h"

unsigned int pfe_pkt_size = PFE_PKT_SIZE;
unsigned int pfe_pkt_headroom = PFE_PKT_HEADROOM;

int hif_lib_client_register(struct hif_client_s *client)
{
	struct pfe *pfe;

	if (!client || !client->pfe || client->id < 0 ||
	    client->id >= HIF_CLIENTS_MAX)
		return -EINVAL;

	pfe = client->pfe;
	if (READ_ONCE(pfe->hif_client[client->id]))
		return -EINVAL;

	WRITE_ONCE(pfe->hif_client[client->id], client);
	hif_process_client_req(&pfe->hif, REQUEST_CL_REGISTER, client->id);

	return 0;
}

int hif_lib_client_unregister(struct hif_client_s *client)
{
	struct pfe *pfe;

	if (!client || !client->pfe || client->id < 0 ||
	    client->id >= HIF_CLIENTS_MAX)
		return -EINVAL;

	pfe = client->pfe;
	hif_process_client_req(&pfe->hif, REQUEST_CL_UNREGISTER, client->id);
	WRITE_ONCE(pfe->hif_client[client->id], NULL);
	synchronize_rcu();
	napi_synchronize(&pfe->hif.napi);

	return 0;
}

/*
 * Write the 6-byte struct hif_hdr directly into the headroom ahead of the
 * payload so the HIF DMA engine reads header + packet as one contiguous segment.
 */
static inline void hif_hdr_write(struct hif_hdr *pkt_hdr, unsigned int client_id,
				  unsigned int qno, u32 client_ctrl)
{
	pkt_hdr->client_id = client_id;
	pkt_hdr->qNo = qno;
	pkt_hdr->client_ctrl = client_ctrl & 0xFFFF;
	pkt_hdr->client_ctrl1 = client_ctrl >> 16;
}

unsigned int hif_lib_tx_avail(struct hif_client_s *client)
{
	struct pfe_hif *hif;
	unsigned int avail;

	if (unlikely(!client || !client->pfe ||
		     client->id < 0 || client->id >= HIF_CLIENTS_MAX))
		return 0;

	hif = &client->pfe->hif;
	spin_lock_bh(&hif->tx_lock);
	if (unlikely(!test_bit(client->id, &hif->client_active)))
		avail = 0;
	else
		avail = hif->TxAvail;
	spin_unlock_bh(&hif->tx_lock);

	return avail;
}

unsigned int hif_lib_tx_pending(struct hif_client_s *client)
{
	struct pfe_hif *hif;
	unsigned int pending;

	if (unlikely(!client || !client->pfe ||
		     client->id < 0 || client->id >= HIF_CLIENTS_MAX))
		return 0;

	hif = &client->pfe->hif;
	spin_lock_bh(&hif->tx_lock);
	pending = hif->client_tx_pending[client->id];
	spin_unlock_bh(&hif->tx_lock);

	return pending;
}

/*
 * Prepend struct hif_hdr onto head_data, DMA-map the linear head, and enqueue
 * all scatter-gather segments directly into the HIF TX descriptor ring.
 */
int hif_lib_xmit_pkt_sg(struct hif_client_s *client, unsigned int qno,
			void *head_data, unsigned int head_len,
			const struct pfe_tx_sg_seg *frag_segs,
			unsigned int nr_frags, u32 client_ctrl,
			struct sk_buff *skb, struct net_device *dev)
{
	struct pfe_hif *hif;
	struct pfe_tx_sg_seg segs[PFE_TX_MAX_SG_DESCS];
	unsigned int nr_descs = 1 + nr_frags;
	unsigned int i;
	int rc;

	if (unlikely(!client || !client->pfe ||
		     client->id < 0 || client->id >= HIF_CLIENTS_MAX ||
		     nr_descs > PFE_TX_MAX_SG_DESCS))
		return -EINVAL;

	hif = &client->pfe->hif;
	head_data -= sizeof(struct hif_hdr);
	head_len += sizeof(struct hif_hdr);
	if (unlikely(head_len > PFE_HIF_MAX_BD_LEN))
		return -EINVAL;

	hif_hdr_write(head_data, client->id, qno, client_ctrl);

	segs[0].dma = dma_map_single(hif->dev, head_data, head_len, DMA_TO_DEVICE);
	if (unlikely(dma_mapping_error(hif->dev, segs[0].dma)))
		return -ENOMEM;
	segs[0].len = head_len;
	segs[0].map_type = PFE_TX_MAP_SINGLE;

	for (i = 0; i < nr_frags; i++)
		segs[i + 1] = frag_segs[i];

	spin_lock_bh(&hif->tx_lock);
	if (unlikely(!test_bit(client->id, &hif->client_active))) {
		spin_unlock_bh(&hif->tx_lock);
		dma_unmap_single(hif->dev, segs[0].dma, segs[0].len, DMA_TO_DEVICE);
		return -ENODEV;
	}

	if (skb)
		skb_tx_timestamp(skb);

	rc = __hif_xmit_pkt_sg(hif, client->id, segs, nr_descs, skb);
	if (unlikely(rc)) {
		spin_unlock_bh(&hif->tx_lock);
		dma_unmap_single(hif->dev, segs[0].dma, segs[0].len, DMA_TO_DEVICE);
		return rc;
	}

	/* Account the exact skb->len that __hif_tx_done_process() will complete. */
	if (dev && skb)
		netdev_sent_queue(dev, skb->len);
	spin_unlock_bh(&hif->tx_lock);

	return 0;
}

int pfe_hif_lib_init(struct pfe *pfe)
{
	struct page_pool_params pp_params = {
		.flags = PP_FLAG_DMA_MAP | PP_FLAG_DMA_SYNC_DEV,
		.order = 0,
		.pool_size = HIF_RX_DESC_NT,
		.nid = dev_to_node(pfe->dev),
		.dev = pfe->dev,
		.napi = &pfe->hif.napi,
		.dma_dir = DMA_FROM_DEVICE,
		.max_len = PAGE_SIZE,
		.offset = 0,
	};
	struct page_pool *pool;

	/*
	 * LS1024A ARM Cortex-A9 uses non-coherent DMA: ensure page_pool
	 * fragments and packet headrooms align to CPU cache-line boundaries.
	 * Each 4 KiB page holds two 2048-byte fragments without sharing cache
	 * lines between halves or between skb headroom and the DMA RX buffer.
	 */
	BUILD_BUG_ON(PFE_BUF_SIZE > PAGE_SIZE);
	BUILD_BUG_ON(!IS_ALIGNED(PFE_PKT_HEADROOM, SMP_CACHE_BYTES));
	BUILD_BUG_ON(!IS_ALIGNED(PFE_BUF_SIZE, SMP_CACHE_BYTES));

	pool = page_pool_create(&pp_params);
	if (IS_ERR(pool)) {
		dev_err(pfe->dev, "%s: failed to create RX page_pool: %ld\n",
			__func__, PTR_ERR(pool));
		return PTR_ERR(pool);
	}

	pfe->hif.rx_pool = pool;
	dev_info(pfe->dev, "pfe_hif_lib_init: pkt size %u, rx buffers %u (page_pool)\n",
		 pfe_pkt_size, HIF_RX_DESC_NT);

	return 0;
}

void pfe_hif_lib_exit(struct pfe *pfe)
{
	if (pfe->hif.rx_pool) {
		page_pool_destroy(pfe->hif.rx_pool);
		pfe->hif.rx_pool = NULL;
	}
}
