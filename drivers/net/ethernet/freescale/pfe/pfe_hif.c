// SPDX-License-Identifier: GPL-2.0
/*
 * Host Interface (HIF) DMA engine driver for LS1024A PFE (Linux 6.18).
 *
 * Implements:
 *  - Shared coherent TX/RX descriptor rings with power-of-two masking.
 *  - Zero-copy page_pool RX buffer allocation, cache invalidation via
 *    PP_FLAG_DMA_SYNC_DEV, and direct demux to registered HIF clients.
 *  - Scatter-gather TX submission with 32-bit DMA address bounds validation
 *    and per-client completion batching.
 *  - Centralized NAPI polling with on-demand TX interrupt unmasking.
 */

#include <linux/delay.h>
#include <linux/dma-mapping.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/kernel.h>
#include <linux/netdevice.h>
#include <linux/rcupdate.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <net/page_pool/helpers.h>

#include "pfe_mod.h"
#include "pfe_hif.h"
#include "pfe_hw_lib.h"

#define HIF_RING_DIAG_MAX_STEPS		2048
#define HIF_DMA_STOP_POLL_US		10
#define HIF_DMA_STOP_TIMEOUT_US		10000

static void hif_rx_refill_one(struct pfe_hif *hif, struct hif_desc *desc,
			      struct pfe_rx_sw_desc *sw)
{
	struct page *page;
	unsigned int offset;
	dma_addr_t dma;

	page = page_pool_dev_alloc_frag(hif->rx_pool, &offset, PFE_BUF_SIZE);
	if (unlikely(!page)) {
		sw->page = NULL;
		sw->page_offset = 0;
		WRITE_ONCE(desc->data, 0);
		dma_wmb();
		WRITE_ONCE(desc->ctrl, 0);
		return;
	}

	dma = page_pool_get_dma_addr(page) + offset;
	if (unlikely(upper_32_bits(dma) ||
		     upper_32_bits(dma + PFE_BUF_SIZE - 1))) {
		dev_err_ratelimited(hif->dev,
				    "RX page_pool DMA address %pad exceeds 32-bit HIF limit\n",
				    &dma);
		page_pool_put_full_page(hif->rx_pool, page, false);
		sw->page = NULL;
		sw->page_offset = 0;
		WRITE_ONCE(desc->data, 0);
		dma_wmb();
		WRITE_ONCE(desc->ctrl, 0);
		return;
	}

	sw->page = page;
	sw->page_offset = offset;
	WRITE_ONCE(desc->data, lower_32_bits(dma));
	WRITE_ONCE(desc->status, 0);
	/* Ensure data/status writes are visible to HIF DMA before setting DESC_EN. */
	dma_wmb();
	WRITE_ONCE(desc->ctrl, BD_CTRL_PKT_INT_EN | BD_CTRL_LIFM |
		   BD_CTRL_DIR | BD_CTRL_DESC_EN | BD_BUF_LEN(PFE_BUF_SIZE));
}

static int hif_rx_desc_init(struct pfe_hif *hif)
{
	struct hif_desc *desc;
	u32 ctrl;
	int i;

	BUILD_BUG_ON(!is_power_of_2(HIF_RX_DESC_NT));
	BUILD_BUG_ON(!is_power_of_2(HIF_TX_DESC_NT));

	hif->Rxtoclean = 0;
	hif->rx_drop_multi_bd = false;
	hif->rx_sw_desc = kcalloc(hif->RxRingSize, sizeof(*hif->rx_sw_desc),
				  GFP_KERNEL);
	if (!hif->rx_sw_desc)
		return -ENOMEM;

	desc = hif->RxBase;
	ctrl = BD_CTRL_PKT_INT_EN | BD_CTRL_LIFM | BD_CTRL_DIR |
	       BD_CTRL_DESC_EN | BD_BUF_LEN(PFE_BUF_SIZE);

	for (i = 0; i < hif->RxRingSize; i++) {
		u32 next_idx = (i + 1) & (hif->RxRingSize - 1);

		WRITE_ONCE(desc->next,
			   hif->descr_baseaddr_p + next_idx * sizeof(struct hif_desc));
		hif_rx_refill_one(hif, desc, &hif->rx_sw_desc[i]);
		if (!hif->rx_sw_desc[i].page) {
			dev_err(hif->dev, "%s: failed to allocate RX buffer %d\n",
				__func__, i);
			goto err_alloc;
		}
		desc++;
	}

	/* Ensure all descriptors are written to coherent memory before DMA starts. */
	wmb();
	writel(hif->descr_baseaddr_p, HIF_RX_BDP_ADDR);
	writel((readl(HIF_RX_CTRL) & ~HIF_CTRL_BDP_CH_START_WSTB) |
	       HIF_CTRL_BDP_POLL_CTRL_EN, HIF_RX_CTRL);
	hif_rx_dma_start();

	return 0;

err_alloc:
	while (--i >= 0) {
		if (hif->rx_sw_desc[i].page) {
			page_pool_put_full_page(hif->rx_pool,
						hif->rx_sw_desc[i].page, false);
			hif->rx_sw_desc[i].page = NULL;
		}
	}
	kfree(hif->rx_sw_desc);
	hif->rx_sw_desc = NULL;
	(void)ctrl;
	return -ENOMEM;
}

static void hif_rx_desc_exit(struct pfe_hif *hif)
{
	int i;

	if (!hif->rx_sw_desc)
		return;

	for (i = 0; i < hif->RxRingSize; i++) {
		if (hif->rx_sw_desc[i].page) {
			page_pool_put_full_page(hif->rx_pool,
						hif->rx_sw_desc[i].page, false);
			hif->rx_sw_desc[i].page = NULL;
		}
		if (hif->RxBase)
			WRITE_ONCE(hif->RxBase[i].ctrl, 0);
	}
	wmb();

	kfree(hif->rx_sw_desc);
	hif->rx_sw_desc = NULL;
}

static int hif_tx_desc_init(struct pfe_hif *hif)
{
	struct hif_desc *desc;
	int i;

	hif->Txtosend = 0;
	hif->Txtoclean = 0;
	hif->TxAvail = hif->TxRingSize;
	hif->tx_sw_desc = kcalloc(hif->TxRingSize, sizeof(*hif->tx_sw_desc),
				  GFP_KERNEL);
	if (!hif->tx_sw_desc)
		return -ENOMEM;

	desc = hif->TxBase;
	for (i = 0; i < hif->TxRingSize; i++) {
		u32 next_idx = (i + 1) & (hif->TxRingSize - 1);

		WRITE_ONCE(desc->next,
			   hif->descr_baseaddr_p +
			   (hif->RxRingSize + next_idx) * sizeof(struct hif_desc));
		WRITE_ONCE(desc->ctrl, 0);
		desc++;
	}

	wmb();
	writel(hif->descr_baseaddr_p + hif->RxRingSize * sizeof(struct hif_desc),
	       HIF_TX_BDP_ADDR);
	writel((readl(HIF_TX_CTRL) & ~HIF_CTRL_BDP_CH_START_WSTB) |
	       HIF_CTRL_BDP_POLL_CTRL_EN, HIF_TX_CTRL);

	return 0;
}

static void hif_tx_unmap_sw_desc(struct device *dma_dev,
				 struct pfe_tx_sw_desc *sw)
{
	if (sw->map_type == PFE_TX_MAP_SINGLE)
		dma_unmap_single(dma_dev, sw->dma, sw->len, DMA_TO_DEVICE);
	else if (sw->map_type == PFE_TX_MAP_PAGE)
		dma_unmap_page(dma_dev, sw->dma, sw->len, DMA_TO_DEVICE);

	sw->map_type = PFE_TX_MAP_NONE;
	sw->dma = 0;
	sw->len = 0;
}

static void hif_tx_desc_exit(struct pfe_hif *hif)
{
	int i;

	if (!hif->tx_sw_desc)
		return;

	for (i = 0; i < hif->TxRingSize; i++) {
		struct pfe_tx_sw_desc *sw = &hif->tx_sw_desc[i];

		hif_tx_unmap_sw_desc(hif->dev, sw);
		if (sw->skb) {
			dev_kfree_skb_any(sw->skb);
			sw->skb = NULL;
		}
		if (hif->TxBase)
			WRITE_ONCE(hif->TxBase[i].ctrl, 0);
	}
	wmb();

	kfree(hif->tx_sw_desc);
	hif->tx_sw_desc = NULL;
}

static int hif_init_buffers(struct pfe_hif *hif)
{
	dma_addr_t dma_handle;
	size_t total_size;
	int rc;

	hif->RxRingSize = HIF_RX_DESC_NT;
	hif->TxRingSize = HIF_TX_DESC_NT;
	total_size = (hif->RxRingSize + hif->TxRingSize) * sizeof(struct hif_desc);

	hif->descr_baseaddr_v = dma_alloc_coherent(hif->dev, total_size,
						   &dma_handle, GFP_KERNEL);
	if (!hif->descr_baseaddr_v) {
		dev_err(hif->dev, "%s: failed to allocate descriptor rings\n", __func__);
		return -ENOMEM;
	}
	if (upper_32_bits(dma_handle) ||
	    upper_32_bits(dma_handle + total_size - 1)) {
		dev_err(hif->dev, "%s: descriptor ring DMA %pad exceeds 32-bit HIF limit\n",
			__func__, &dma_handle);
		dma_free_coherent(hif->dev, total_size, hif->descr_baseaddr_v,
				  dma_handle);
		hif->descr_baseaddr_v = NULL;
		return -EOVERFLOW;
	}

	hif->descr_baseaddr_p = lower_32_bits(dma_handle);
	hif->RxBase = hif->descr_baseaddr_v;
	hif->TxBase = hif->RxBase + hif->RxRingSize;

	rc = hif_rx_desc_init(hif);
	if (rc)
		goto err_free_coherent;

	rc = hif_tx_desc_init(hif);
	if (rc)
		goto err_rx_exit;

	return 0;

err_rx_exit:
	hif_rx_desc_exit(hif);
err_free_coherent:
	dma_free_coherent(hif->dev, total_size, hif->descr_baseaddr_v, dma_handle);
	hif->descr_baseaddr_v = NULL;
	hif->RxBase = NULL;
	hif->TxBase = NULL;
	return rc;
}

static void hif_exit_buffers(struct pfe_hif *hif)
{
	size_t total_size = (hif->RxRingSize + hif->TxRingSize) * sizeof(struct hif_desc);

	hif_tx_desc_exit(hif);
	hif_rx_desc_exit(hif);

	if (hif->descr_baseaddr_v) {
		dma_free_coherent(hif->dev, total_size,
				  hif->descr_baseaddr_v, hif->descr_baseaddr_p);
		hif->descr_baseaddr_v = NULL;
		hif->RxBase = NULL;
		hif->TxBase = NULL;
	}
}

void pfe_hif_request_tx_irq(struct pfe_hif *hif, unsigned int client_id)
{
	unsigned long flags;

	if (unlikely(client_id >= HIF_CLIENTS_MAX))
		return;

	spin_lock_irqsave(&hif->irq_lock, flags);
	if (!__test_and_set_bit(client_id, &hif->tx_irq_clients)) {
		u32 en = readl(HIF_INT_ENABLE);

		if (!(en & HIF_TXPKT_INT_EN))
			writel(en | HIF_INT_EN | HIF_TXPKT_INT_EN, HIF_INT_ENABLE);
	}
	spin_unlock_irqrestore(&hif->irq_lock, flags);
}

void pfe_hif_release_tx_irq(struct pfe_hif *hif, unsigned int client_id)
{
	unsigned long flags;

	if (unlikely(client_id >= HIF_CLIENTS_MAX))
		return;

	spin_lock_irqsave(&hif->irq_lock, flags);
	if (__test_and_clear_bit(client_id, &hif->tx_irq_clients) &&
	    !hif->tx_irq_clients) {
		u32 en = readl(HIF_INT_ENABLE);

		if (en & HIF_TXPKT_INT_EN)
			writel(en & ~HIF_TXPKT_INT_EN, HIF_INT_ENABLE);
	}
	spin_unlock_irqrestore(&hif->irq_lock, flags);
}

/*
 * Reclaim up to @count completed TX descriptors under hif->tx_lock and return
 * per-client reclaimed packet/byte totals in @batch so the caller can run
 * BQL netdev_completed_queue() and netif_wake_queue() outside hif->tx_lock.
 */
static void __hif_tx_done_process(struct pfe_hif *hif, int count,
				  struct pfe_tx_done_batch *batch)
{
	u32 ring_mask = hif->TxRingSize - 1;
	struct hif_desc *desc;
	struct pfe_tx_sw_desc *sw;
	u32 desc_p;
	unsigned int cid;
	u32 ctrl;
	int i;

	memset(batch, 0, sizeof(*batch));
	for (i = 0; i < HIF_CLIENTS_MAX; i++)
		batch->gen[i] = hif->client_gen[i];

	while (count--) {
		if (hif->TxAvail >= hif->TxRingSize)
			break;

		desc_p = hif->Txtoclean;
		desc = hif->TxBase + desc_p;
		ctrl = READ_ONCE(desc->ctrl);
		/* Hardware clears BD_CTRL_DESC_EN once DMA has read the buffer. */
		if (ctrl & BD_CTRL_DESC_EN)
			break;
		/* Order subsequent descriptor/sw_desc reads after observing !DESC_EN. */
		dma_rmb();

		sw = &hif->tx_sw_desc[desc_p];
		cid = sw->client_id;
		hif_tx_unmap_sw_desc(hif->dev, sw);

		if (sw->skb) {
			unsigned int pkt_bytes = sw->pkt_bytes;

			dev_consume_skb_any(sw->skb);
			sw->skb = NULL;
			sw->pkt_bytes = 0;

			if (likely(cid < HIF_CLIENTS_MAX)) {
				if (likely(hif->client_tx_pending[cid] > 0))
					hif->client_tx_pending[cid]--;
				if (likely(sw->client_gen == hif->client_gen[cid])) {
					batch->pkts[cid]++;
					batch->bytes[cid] += pkt_bytes;
				}
			}
		}

		hif->Txtoclean = (desc_p + 1) & ring_mask;
		hif->TxAvail++;
		batch->total_reclaimed++;
	}
}

void hif_tx_done_process(struct pfe_hif *hif, int count,
			 struct pfe_tx_done_batch *batch)
{
	spin_lock_bh(&hif->tx_lock);
	__hif_tx_done_process(hif, count, batch);
	spin_unlock_bh(&hif->tx_lock);
}

void pfe_tx_dispatch_batch(struct pfe_hif *hif,
			   const struct pfe_tx_done_batch *batch)
{
	struct pfe *pfe = container_of(hif, struct pfe, hif);
	int i;

	if (!batch->total_reclaimed)
		return;

	rcu_read_lock();
	for (i = 0; i < HIF_CLIENTS_MAX; i++) {
		struct hif_client_s *client;

		if (!batch->pkts[i])
			continue;
		if (unlikely(batch->gen[i] != READ_ONCE(hif->client_gen[i])))
			continue;
		client = rcu_dereference(pfe->hif_client[i]);
		if (likely(client && client->tx_done))
			client->tx_done(client->priv, batch->pkts[i],
					batch->bytes[i]);
	}
	rcu_read_unlock();
}

/*
 * Enqueue a scatter-gather packet (1..PFE_TX_MAX_SG_DESCS segments) onto the
 * shared HIF TX ring. Caller must hold hif->tx_lock.
 */
int __hif_xmit_pkt_sg(struct pfe_hif *hif, unsigned int client_id,
		      const struct pfe_tx_sg_seg *segs, unsigned int nr_segs,
		      struct sk_buff *skb)
{
	u32 ring_mask = hif->TxRingSize - 1;
	u32 start_idx;
	unsigned int i;

	lockdep_assert_held(&hif->tx_lock);

	if (unlikely(!nr_segs || nr_segs > PFE_TX_MAX_SG_DESCS))
		return -EINVAL;
	if (unlikely(client_id >= HIF_CLIENTS_MAX ||
		     !test_bit(client_id, &hif->client_active)))
		return -ENODEV;
	if (unlikely(hif->TxAvail < nr_segs))
		return -EBUSY;

	for (i = 0; i < nr_segs; i++) {
		if (unlikely(!segs[i].len ||
			     segs[i].len > BD_CTRL_BUFLEN_MASK ||
			     upper_32_bits(segs[i].dma) ||
			     upper_32_bits(segs[i].dma + segs[i].len - 1)))
			return -EINVAL;
	}

	start_idx = hif->Txtosend;

	for (i = 0; i < nr_segs; i++) {
		u32 idx = (start_idx + i) & ring_mask;
		struct hif_desc *desc = hif->TxBase + idx;
		struct pfe_tx_sw_desc *sw = &hif->tx_sw_desc[idx];
		bool is_last = (i == nr_segs - 1);
		u32 ctrl;

		sw->dma = segs[i].dma;
		sw->len = segs[i].len;
		sw->map_type = segs[i].map_type;
		sw->client_id = client_id;
		sw->client_gen = hif->client_gen[client_id];
		sw->skb = is_last ? skb : NULL;
		sw->pkt_bytes = (is_last && skb) ? skb->len : 0;

		WRITE_ONCE(desc->data, lower_32_bits(segs[i].dma));
		WRITE_ONCE(desc->status, 0);

		ctrl = BD_CTRL_PKT_XFER | BD_CTRL_DESC_EN | BD_BUF_LEN(segs[i].len);
		if (is_last)
			ctrl |= BD_CTRL_LIFM | BD_CTRL_CBD_INT_EN;

		/*
		 * Write descriptors 1..N-1 first and descriptor 0 last so the
		 * HIF DMA engine never sees DESC_EN set on the head descriptor
		 * before all trailing SG descriptors are valid in coherent RAM.
		 */
		if (i > 0) {
			dma_wmb();
			WRITE_ONCE(desc->ctrl, ctrl);
		}
	}

	{
		struct hif_desc *first = hif->TxBase + start_idx;
		u32 first_ctrl = BD_CTRL_PKT_XFER | BD_CTRL_DESC_EN |
				 BD_BUF_LEN(segs[0].len);

		if (nr_segs == 1)
			first_ctrl |= BD_CTRL_LIFM | BD_CTRL_CBD_INT_EN;

		dma_wmb();
		WRITE_ONCE(first->ctrl, first_ctrl);
	}

	hif->Txtosend = (start_idx + nr_segs) & ring_mask;
	hif->TxAvail -= nr_segs;
	if (skb)
		hif->client_tx_pending[client_id]++;

	/* Ensure descriptor writes reach coherent memory before poking DMA. */
	wmb();
	hif_tx_dma_start();

	return 0;
}

void __hif_xmit_pkt(struct pfe_hif *hif, unsigned int client_id, void *data,
		    u32 len, u32 client_flags)
{
	struct pfe_tx_sg_seg seg;
	dma_addr_t dma;
	int rc;

	(void)client_flags;
	dma = dma_map_single(hif->dev, data, len, DMA_TO_DEVICE);
	if (unlikely(dma_mapping_error(hif->dev, dma)))
		return;

	seg.dma = dma;
	seg.len = len;
	seg.map_type = PFE_TX_MAP_SINGLE;

	rc = __hif_xmit_pkt_sg(hif, client_id, &seg, 1, NULL);
	if (unlikely(rc))
		dma_unmap_single(hif->dev, dma, len, DMA_TO_DEVICE);
}

int hif_xmit_pkt(struct pfe_hif *hif, unsigned int client_id, void *data, u32 len)
{
	struct pfe_tx_sg_seg seg;
	dma_addr_t dma;
	int rc;

	dma = dma_map_single(hif->dev, data, len, DMA_TO_DEVICE);
	if (unlikely(dma_mapping_error(hif->dev, dma)))
		return -ENOMEM;

	seg.dma = dma;
	seg.len = len;
	seg.map_type = PFE_TX_MAP_SINGLE;

	spin_lock_bh(&hif->tx_lock);
	rc = __hif_xmit_pkt_sg(hif, client_id, &seg, 1, NULL);
	spin_unlock_bh(&hif->tx_lock);
	if (unlikely(rc))
		dma_unmap_single(hif->dev, dma, len, DMA_TO_DEVICE);

	return rc;
}

/*
 * Process up to @budget received frames from the HIF RX ring inside NAPI poll.
 * Each frame starts with a 6-byte struct hif_hdr placed at PFE_PKT_HEADROOM
 * by the PFE Class/TMU firmware, followed immediately by the Ethernet frame.
 */
static int pfe_hif_rx_process(struct pfe_hif *hif, int budget)
{
	struct pfe *pfe = container_of(hif, struct pfe, hif);
	u32 ring_mask = hif->RxRingSize - 1;
	struct hif_desc *desc;
	struct pfe_rx_sw_desc *sw;
	struct hif_hdr *pkt_hdr;
	struct hif_client_s *client;
	void *buf_addr;
	u32 desc_p;
	u32 ctrl;
	unsigned int len;
	unsigned int client_id;
	int work_done = 0;
	bool refilled = false;

	hif->napi_counters[NAPI_POLL_COUNT]++;

	rcu_read_lock();
	while (work_done < budget) {
		desc_p = hif->Rxtoclean;
		desc = hif->RxBase + desc_p;
		sw = &hif->rx_sw_desc[desc_p];

		if (unlikely(!sw->page)) {
			hif_rx_refill_one(hif, desc, sw);
			if (!sw->page)
				break;
			refilled = true;
		}

		ctrl = READ_ONCE(desc->ctrl);
		/* Hardware clears BD_CTRL_DESC_EN when a received packet is ready. */
		if (ctrl & BD_CTRL_DESC_EN)
			break;
		/* Order subsequent descriptor/sw_desc reads after observing !DESC_EN. */
		dma_rmb();

		hif->napi_counters[NAPI_DESC_COUNT]++;

		if (unlikely(hif->rx_drop_multi_bd)) {
			if (ctrl & BD_CTRL_LIFM)
				hif->rx_drop_multi_bd = false;
			hif->napi_counters[NAPI_CLIENT_DROP_COUNT]++;
			page_pool_put_full_page(hif->rx_pool, sw->page, true);
			hif_rx_refill_one(hif, desc, sw);
			refilled = true;
			hif->Rxtoclean = (desc_p + 1) & ring_mask;
			continue;
		}

		if (unlikely(!(ctrl & BD_CTRL_LIFM))) {
			dev_warn_ratelimited(hif->dev,
					     "dropping oversized multi-BD RX frame\n");
			hif->rx_drop_multi_bd = true;
			hif->napi_counters[NAPI_CLIENT_DROP_COUNT]++;
			page_pool_put_full_page(hif->rx_pool, sw->page, true);
			hif_rx_refill_one(hif, desc, sw);
			refilled = true;
			hif->Rxtoclean = (desc_p + 1) & ring_mask;
			continue;
		}

		len = BD_BUF_LEN(ctrl);
		if (unlikely(len <= PFE_PKT_HEADROOM + sizeof(struct hif_hdr) ||
			     len > PFE_BUF_SIZE - SKB_DATA_ALIGN(sizeof(struct skb_shared_info)))) {
			hif->napi_counters[NAPI_CLIENT_DROP_COUNT]++;
			page_pool_put_full_page(hif->rx_pool, sw->page, true);
			hif_rx_refill_one(hif, desc, sw);
			refilled = true;
			hif->Rxtoclean = (desc_p + 1) & ring_mask;
			continue;
		}

		/* Invalidate CPU cache lines for the received frame (PP_FLAG_DMA_SYNC_DEV). */
		page_pool_dma_sync_for_cpu(hif->rx_pool, sw->page,
					   sw->page_offset, len);

		buf_addr = page_address(sw->page) + sw->page_offset;
		pkt_hdr = buf_addr + PFE_PKT_HEADROOM;
		client_id = pkt_hdr->client_id;

		if (unlikely(client_id >= HIF_CLIENTS_MAX)) {
			hif->napi_counters[NAPI_CLIENT_DROP_COUNT]++;
			page_pool_put_full_page(hif->rx_pool, sw->page, true);
			hif_rx_refill_one(hif, desc, sw);
			refilled = true;
			hif->Rxtoclean = (desc_p + 1) & ring_mask;
			continue;
		}

		client = rcu_dereference(pfe->hif_client[client_id]);
		if (unlikely(!client || !client->rx_pkt)) {
			hif->napi_counters[NAPI_CLIENT_DROP_COUNT]++;
			page_pool_put_full_page(hif->rx_pool, sw->page, true);
			hif_rx_refill_one(hif, desc, sw);
			refilled = true;
			hif->Rxtoclean = (desc_p + 1) & ring_mask;
			continue;
		}

		/*
		 * Ownership of sw->page transfers to client->rx_pkt (which
		 * calls build_skb() + skb_mark_for_recycle() or returns it to
		 * rx_pool on error). Refill this ring slot with a fresh page.
		 */
		hif_rx_refill_one(hif, desc, sw);
		refilled = true;

		client->rx_pkt(client->priv, buf_addr,
			       len - PFE_PKT_HEADROOM - sizeof(struct hif_hdr),
			       PFE_PKT_HEADROOM + sizeof(struct hif_hdr),
			       pkt_hdr->client_ctrl | (pkt_hdr->client_ctrl1 << 16));

		hif->napi_counters[NAPI_PACKET_COUNT]++;
		work_done++;
		hif->Rxtoclean = (desc_p + 1) & ring_mask;
	}
	rcu_read_unlock();

	if (refilled) {
		wmb();
		hif_rx_dma_start();
	}

	if (work_done == budget)
		hif->napi_counters[NAPI_FULL_BUDGET_COUNT]++;

	return work_done;
}

static int pfe_hif_rx_poll(struct napi_struct *napi, int budget)
{
	struct pfe_hif *hif = container_of(napi, struct pfe_hif, napi);
	struct pfe_tx_done_batch tx_batch;
	int work_done;
	unsigned long flags;

	hif_tx_done_process(hif, TX_FREE_MAX_COUNT, &tx_batch);
	pfe_tx_dispatch_batch(hif, &tx_batch);

	work_done = pfe_hif_rx_process(hif, budget);
	if (work_done < budget) {
		if (napi_complete_done(napi, work_done)) {
			spin_lock_irqsave(&hif->irq_lock, flags);
			writel(readl(HIF_INT_ENABLE) | HIF_INT_EN | HIF_RXPKT_INT_EN,
			       HIF_INT_ENABLE);
			spin_unlock_irqrestore(&hif->irq_lock, flags);
		}
	}

	return work_done;
}

static irqreturn_t wol_isr(int irq, void *dev_id)
{
	(void)irq;
	(void)dev_id;
	return IRQ_HANDLED;
}

static irqreturn_t hif_isr(int irq, void *dev_id)
{
	struct pfe_hif *hif = (struct pfe_hif *)dev_id;
	u32 int_status;
	u32 int_enable_mask;

	(void)irq;
	int_status = readl(HIF_INT_SRC);
	int_enable_mask = readl(HIF_INT_ENABLE);

	if (!(int_status & int_enable_mask))
		return IRQ_NONE;

	int_status &= ~(HIF_INT);

	if (int_status & HIF_TXPKT_INT) {
		int_status &= ~(HIF_TXPKT_INT);
		hif->tx_irq_count++;
	}

	if (int_status & HIF_RXPKT_INT) {
		int_status &= ~(HIF_RXPKT_INT);
		int_enable_mask &= ~(HIF_RXPKT_INT_EN);
		hif->napi_counters[NAPI_SCHED_COUNT]++;
	}

	if (int_status)
		dev_err_ratelimited(hif->dev, "%s: unhandled HIF interrupt %#x\n",
				    __func__, int_status);

	spin_lock(&hif->irq_lock);
	writel(int_enable_mask, HIF_INT_ENABLE);
	spin_unlock(&hif->irq_lock);

	/* Acknowledge cleared interrupt sources in HIF_INT_SRC (write-1-to-clear). */
	writel(HIF_INT | HIF_RXPKT_INT | HIF_TXPKT_INT, HIF_INT_SRC);

	if (napi_schedule_prep(&hif->napi))
		__napi_schedule(&hif->napi);

	return IRQ_HANDLED;
}

static void hif_wait_dma_idle(struct pfe_hif *hif)
{
	u32 val;

	if (readl_poll_timeout(HIF_RX_STATUS, val, !(val & 0x7),
			       HIF_DMA_STOP_POLL_US, HIF_DMA_STOP_TIMEOUT_US))
		dev_warn(hif->dev, "HIF RX DMA did not go idle (status=%#x)\n", val);

	if (readl_poll_timeout(HIF_TX_STATUS, val, !(val & 0x7),
			       HIF_DMA_STOP_POLL_US, HIF_DMA_STOP_TIMEOUT_US))
		dev_warn(hif->dev, "HIF TX DMA did not go idle (status=%#x)\n", val);
}

void hif_process_client_req(struct pfe_hif *hif, int req, int data1)
{
	unsigned int client_id = data1;
	struct pfe_tx_done_batch batch;

	if (client_id >= HIF_CLIENTS_MAX)
		return;

	switch (req) {
	case REQUEST_CL_REGISTER:
		spin_lock_bh(&hif->tx_lock);
		hif->client_gen[client_id]++;
		set_bit(client_id, &hif->client_active);
		spin_unlock_bh(&hif->tx_lock);
		break;

	case REQUEST_CL_UNREGISTER:
		pfe_hif_release_tx_irq(hif, client_id);
		spin_lock_bh(&hif->tx_lock);
		clear_bit(client_id, &hif->client_active);
		hif->client_gen[client_id]++;
		hif->client_tx_pending[client_id] = 0;
		__hif_tx_done_process(hif, HIF_TX_DESC_NT, &batch);
		spin_unlock_bh(&hif->tx_lock);
		pfe_tx_dispatch_batch(hif, &batch);
		break;

	default:
		dev_err(hif->dev, "%s: unsupported request %d\n", __func__, req);
		break;
	}
}

static int pfe_hif_alloc_irq(struct pfe *pfe)
{
	struct pfe_hif *hif = &pfe->hif;
	int rc;

	hif->irq = pfe->hif_irq;
	rc = devm_request_irq(pfe->dev, hif->irq, hif_isr, 0, "pfe_hif", hif);
	if (rc) {
		dev_err(pfe->dev, "%s: failed to get the hif IRQ (%d): %d\n",
			__func__, hif->irq, rc);
		return rc;
	}

	if (pfe->wol_irq >= 0) {
		rc = devm_request_irq(pfe->dev, pfe->wol_irq, wol_isr, 0,
				      "pfe_wol", hif);
		if (rc) {
			dev_err(pfe->dev, "%s: failed to get the wol IRQ (%d): %d\n",
				__func__, pfe->wol_irq, rc);
			devm_free_irq(pfe->dev, hif->irq, hif);
			return rc;
		}
	}

	return 0;
}

static void pfe_hif_free_irq(struct pfe *pfe)
{
	struct pfe_hif *hif = &pfe->hif;

	if (hif->irq > 0) {
		devm_free_irq(pfe->dev, hif->irq, hif);
		hif->irq = 0;
	}
	if (pfe->wol_irq >= 0) {
		devm_free_irq(pfe->dev, pfe->wol_irq, hif);
		pfe->wol_irq = -1;
	}
}

int pfe_hif_init(struct pfe *pfe)
{
	struct pfe_hif *hif = &pfe->hif;
	int rc;

	dev_info(pfe->dev, "%s\n", __func__);

	hif->dev = pfe->dev;
	spin_lock_init(&hif->tx_lock);
	spin_lock_init(&hif->lock);
	spin_lock_init(&hif->irq_lock);

	rc = pfe_hif_lib_init(pfe);
	if (rc)
		return rc;

	init_dummy_netdev(&hif->dummy_dev);
	netif_napi_add_weight(&hif->dummy_dev, &hif->napi, pfe_hif_rx_poll,
			      HIF_RX_POLL_WEIGHT);

	rc = hif_init_buffers(hif);
	if (rc) {
		dev_err(pfe->dev, "%s: could not initialize buffer descriptors\n",
			__func__);
		goto err_napi;
	}

	/*
	 * Enable NAPI before unmasking HIF RX interrupts so an immediate IRQ
	 * can schedule NAPI cleanly.
	 */
	napi_enable(&hif->napi);

	rc = pfe_hif_alloc_irq(pfe);
	if (rc)
		goto err_napi_disable;

	hif_rx_enable();
	hif_tx_enable();

	/* Enable HGPI (host-side GPI bridging HIF <-> PFE Class/TMU). */
	gpi_enable(HGPI_BASE_ADDR);

	writel(HIF_INT_EN | HIF_RXPKT_INT_EN, HIF_INT_ENABLE);

	return 0;

err_napi_disable:
	napi_disable(&hif->napi);
	hif_exit_buffers(hif);
err_napi:
	netif_napi_del(&hif->napi);
	pfe_hif_lib_exit(pfe);
	return rc;
}

void pfe_hif_exit(struct pfe *pfe)
{
	struct pfe_hif *hif = &pfe->hif;
	unsigned long flags;

	dev_info(pfe->dev, "%s\n", __func__);

	/*
	 * Mask all HIF interrupts and free the IRQ handler before disabling
	 * NAPI or tearing down rings so hif_isr() cannot re-schedule NAPI
	 * concurrently with napi_disable().
	 */
	spin_lock_irqsave(&hif->irq_lock, flags);
	writel(0, HIF_INT_ENABLE);
	spin_unlock_irqrestore(&hif->irq_lock, flags);

	pfe_hif_free_irq(pfe);
	napi_disable(&hif->napi);
	netif_napi_del(&hif->napi);

	gpi_disable(HGPI_BASE_ADDR);
	hif_rx_disable();
	hif_tx_disable();
	hif_wait_dma_idle(hif);

	hif_exit_buffers(hif);
	pfe_hif_lib_exit(pfe);
}
