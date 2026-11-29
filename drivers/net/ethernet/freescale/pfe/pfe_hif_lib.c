// SPDX-License-Identifier: GPL-2.0
/*
 * HIF client registration, RX page_pool lifecycle, and SG TX submission
 * for LS1024A PFE (Linux 6.18), single-GEM0 configuration.
 */

#include <linux/cache.h>
#include <linux/dma-mapping.h>
#include <linux/kernel.h>
#include <linux/netdevice.h>
#include <linux/rcupdate.h>
#include <linux/skbuff.h>
#include <net/page_pool/helpers.h>

#include "pfe_mod.h"
#include "pfe_hif_lib.h"
#include "pfe_hw_lib.h"

unsigned int pfe_pkt_size = PFE_PKT_SIZE;
unsigned int pfe_pkt_headroom = PFE_PKT_HEADROOM;

int hif_lib_client_register(struct hif_client_s *client)
{
	struct pfe *pfe;
	struct pfe_hif *hif;

	if (!client || !client->pfe || client->id != PFE_CL_GEM0)
		return -EINVAL;

	pfe = client->pfe;
	hif = &pfe->hif;
	if (READ_ONCE(pfe->hif_client[PFE_CL_GEM0]))
		return -EINVAL;

	rcu_assign_pointer(pfe->hif_client[PFE_CL_GEM0], client);
	spin_lock_bh(&hif->tx_lock);
	hif->client_gen[PFE_CL_GEM0]++;
	set_bit(PFE_CL_GEM0, &hif->client_active);
	spin_unlock_bh(&hif->tx_lock);

	return 0;
}

int hif_lib_client_unregister(struct hif_client_s *client)
{
	struct pfe *pfe;
	struct pfe_hif *hif;
	struct pfe_tx_done_batch batch;

	if (!client || !client->pfe || client->id != PFE_CL_GEM0)
		return -EINVAL;

	pfe = client->pfe;
	hif = &pfe->hif;
	pfe_hif_release_tx_irq(hif, PFE_CL_GEM0);
	spin_lock_bh(&hif->tx_lock);
	clear_bit(PFE_CL_GEM0, &hif->client_active);
	hif->client_gen[PFE_CL_GEM0]++;
	hif->client_tx_pending[PFE_CL_GEM0] = 0;
	spin_unlock_bh(&hif->tx_lock);

	hif_tx_done_process(hif, HIF_TX_DESC_NT, &batch);
	pfe_tx_dispatch_batch(hif, &batch);

	RCU_INIT_POINTER(pfe->hif_client[PFE_CL_GEM0], NULL);
	/*
	 * Wait for any concurrent pfe_hif_rx_process() or pfe_tx_dispatch_batch()
	 * RCU readers to finish before the caller frees client->priv.
	 */
	synchronize_rcu();
	napi_synchronize(&hif->napi);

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

	if (unlikely(!client || !client->pfe || client->id != PFE_CL_GEM0))
		return 0;

	hif = &client->pfe->hif;
	spin_lock_bh(&hif->tx_lock);
	avail = test_bit(PFE_CL_GEM0, &hif->client_active) ? hif->TxAvail : 0;
	spin_unlock_bh(&hif->tx_lock);

	return avail;
}

unsigned int hif_lib_tx_pending(struct hif_client_s *client)
{
	struct pfe_hif *hif;
	unsigned int pending;

	if (unlikely(!client || !client->pfe || client->id != PFE_CL_GEM0))
		return 0;

	hif = &client->pfe->hif;
	spin_lock_bh(&hif->tx_lock);
	pending = hif->client_tx_pending[PFE_CL_GEM0];
	spin_unlock_bh(&hif->tx_lock);

	return pending;
}

static void hif_lib_unmap_head_segs(struct device *dma_dev,
				    const struct pfe_tx_sg_seg *segs,
				    unsigned int count)
{
	unsigned int i;

	for (i = 0; i < count; i++)
		dma_unmap_single(dma_dev, segs[i].dma, segs[i].len,
				 DMA_TO_DEVICE);
}

/*
 * Prepend struct hif_hdr onto head_data, DMA-map the linear head (splitting into
 * PFE_HIF_MAX_BD_LEN chunks if needed), and enqueue all scatter-gather segments
 * directly into the HIF TX descriptor ring.
 */
int hif_lib_xmit_pkt_sg(struct hif_client_s *client, unsigned int qno,
			void *head_data, unsigned int head_len,
			const struct pfe_tx_sg_seg *frag_segs,
			unsigned int nr_frags, u32 client_ctrl,
			struct sk_buff *skb, struct net_device *dev)
{
	struct pfe_hif *hif;
	struct pfe_tx_sg_seg segs[PFE_TX_MAX_SG_DESCS];
	unsigned int nr_head_segs = 0;
	unsigned int nr_descs;
	unsigned int skb_len = skb ? skb->len : 0;
	unsigned int rem, i;
	u8 *ptr;
	int rc;

	if (unlikely(!client || !client->pfe || !head_data ||
		     client->id != PFE_CL_GEM0))
		return -EINVAL;

	hif = &client->pfe->hif;
	head_data -= sizeof(struct hif_hdr);
	head_len += sizeof(struct hif_hdr);

	nr_descs = DIV_ROUND_UP(head_len, PFE_HIF_MAX_BD_LEN) + nr_frags;
	if (unlikely(nr_descs > PFE_TX_MAX_SG_DESCS))
		return -EINVAL;

	hif_hdr_write(head_data, client->id, qno, client_ctrl);

	ptr = head_data;
	rem = head_len;
	while (rem > 0) {
		unsigned int chunk = min_t(unsigned int, rem, PFE_HIF_MAX_BD_LEN);

		segs[nr_head_segs].dma = dma_map_single(hif->dev, ptr, chunk,
							DMA_TO_DEVICE);
		if (unlikely(dma_mapping_error(hif->dev, segs[nr_head_segs].dma))) {
			hif_lib_unmap_head_segs(hif->dev, segs, nr_head_segs);
			return -ENOMEM;
		}
		segs[nr_head_segs].len = chunk;
		segs[nr_head_segs].map_type = PFE_TX_MAP_SINGLE;
		nr_head_segs++;
		ptr += chunk;
		rem -= chunk;
	}

	for (i = 0; i < nr_frags; i++)
		segs[nr_head_segs + i] = frag_segs[i];

	/*
	 * Follow lock hierarchy: tx_clean_lock -> hif->tx_lock.
	 * Account netdev_sent_queue() before publishing the descriptor so an
	 * immediate TX completion on another CPU cannot call
	 * netdev_completed_queue() ahead of netdev_sent_queue().
	 */
	if (client->tx_clean_lock)
		spin_lock_bh(client->tx_clean_lock);
	spin_lock_bh(&hif->tx_lock);

	if (unlikely(!test_bit(PFE_CL_GEM0, &hif->client_active))) {
		spin_unlock_bh(&hif->tx_lock);
		if (client->tx_clean_lock)
			spin_unlock_bh(client->tx_clean_lock);
		hif_lib_unmap_head_segs(hif->dev, segs, nr_head_segs);
		return -ENODEV;
	}

	if (dev && skb) {
		skb_tx_timestamp(skb);
		netdev_sent_queue(dev, skb_len);
	}

	rc = __hif_xmit_pkt_sg(hif, client->id, segs, nr_descs, skb);
	if (unlikely(rc)) {
		if (dev && skb)
			netdev_completed_queue(dev, 1, skb_len);
		spin_unlock_bh(&hif->tx_lock);
		if (client->tx_clean_lock)
			spin_unlock_bh(client->tx_clean_lock);
		hif_lib_unmap_head_segs(hif->dev, segs, nr_head_segs);
		return rc;
	}

	spin_unlock_bh(&hif->tx_lock);
	if (client->tx_clean_lock)
		spin_unlock_bh(client->tx_clean_lock);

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
	if (IS_ERR(pool))
		return PTR_ERR(pool);

	pfe->hif.rx_pool = pool;
	return 0;
}

void pfe_hif_lib_exit(struct pfe *pfe)
{
	if (pfe->hif.rx_pool) {
		page_pool_destroy(pfe->hif.rx_pool);
		pfe->hif.rx_pool = NULL;
	}
}
