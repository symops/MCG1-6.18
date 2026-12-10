// SPDX-License-Identifier: GPL-2.0
/*
 * Host Interface (HIF) DMA engine driver for LS1024A PFE (Linux 6.18),
 * streamlined for single-GEM0 operation.
 *
 * Implements:
 *  - Shared coherent TX/RX descriptor rings with power-of-two masking.
 *  - Zero-copy page_pool RX buffer allocation, cache invalidation via
 *    PP_FLAG_DMA_SYNC_DEV, batched two-pass RX refill (one dma_wmb/wmb and
 *    one BDP strobe per batch of 16), and direct demux to GEM0.
 *  - Scatter-gather TX submission with 32-bit DMA address bounds validation
 *    and TX completion batching.
 *  - Centralized NAPI polling with on-demand TX interrupt unmasking and
 *    OOM backoff recovery.
 *  - Teardown must precede pfe_hw_exit() so HGPI and HIF DMA are stopped
 *    before BMU1/BMU2 are disabled and reset.
 */

#include <linux/delay.h>
#include <linux/dma-mapping.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/netdevice.h>
#include <linux/rcupdate.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/workqueue.h>
#include <net/page_pool/helpers.h>

#include "pfe_mod.h"
#include "pfe_hif.h"
#include "pfe_hw_lib.h"

#define HIF_DMA_STOP_POLL_US		10
#define HIF_DMA_STOP_TIMEOUT_US		10000
#define HIF_RX_OOM_RETRY_MS		10
#define HIF_RX_REFILL_BATCH		16

static inline void pfe_hif_set_int_enable_locked(struct pfe_hif *hif, u32 mask)
{
	lockdep_assert_held(&hif->irq_lock);
	hif->int_en_cache = mask;
	writel(mask, HIF_INT_ENABLE);
}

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

	/* The HIF writes the frame at the descriptor address. Offset the DMA
	 * address by PFE_PKT_HEADROOM so the 6-byte hif_hdr lands exactly at
	 * PFE_PKT_HEADROOM, leaving the same headroom for the network stack
	 * that the vendor driver relied on.
	 */
	dma = page_pool_get_dma_addr(page) + offset + PFE_PKT_HEADROOM;
	if (unlikely(upper_32_bits(dma) ||
		     upper_32_bits(dma + PFE_PKT_SIZE - 1))) {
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

	/*
	 * Flush dirty CPU D-cache lines across the remainder of this
	 * 2048-byte fragment (PFE_BUF_SIZE - PFE_PKT_HEADROOM = 1920 bytes,
	 * strictly cache-line aligned) before setting DESC_EN.
	 * page_pool_dev_alloc_frag() does not sync on allocation, so lines
	 * dirtied by a previous occupant of this fragment (skb_shared_info,
	 * packet edits) may still be pending writeback and would then be evicted
	 * over incoming DMA data on Cortex-A9. The direction is DMA_TO_DEVICE on
	 * purpose: arch_sync_dma_for_device() cleans for TO_DEVICE but only
	 * invalidates for FROM_DEVICE (dmac_map_area), and invalidating would
	 * discard those dirty lines instead of writing them back.
	 */
	dma_sync_single_for_device(hif->dev, dma,
				   PFE_BUF_SIZE - PFE_PKT_HEADROOM,
				   DMA_TO_DEVICE);

	sw->page = page;
	sw->page_offset = offset;
	WRITE_ONCE(desc->data, lower_32_bits(dma));
	WRITE_ONCE(desc->status, 0);
	/* Ensure data/status writes are visible to HIF DMA before setting DESC_EN. */
	dma_wmb();
	WRITE_ONCE(desc->ctrl, BD_CTRL_PKT_INT_EN | BD_CTRL_LIFM |
		   BD_CTRL_DIR | BD_CTRL_DESC_EN | BD_BUF_LEN(PFE_PKT_SIZE));
}

/*
 * Refill the RX ring slots in [@start, @start + @count) that do not hold a
 * buffer yet. @start is the poll cursor snapshot taken when the batch began
 * and @count its distance to the current hif->Rxtoclean, so the range only
 * covers slots the poll loop has already consumed. Slots refilled in place by
 * the poll loop (sw->page set) are skipped. DESC_EN must never be used to
 * decide what is free: hardware has already cleared it on received packets
 * that are still waiting to be read.
 *
 * The buffer setup is the one of hif_rx_refill_one(): the first pass writes
 * desc->data/status and the sw page state, then one dma_wmb(), then the
 * second pass sets DESC_EN with the head of the batch written last, then
 * wmb() and a single hif_rx_dma_start() for the whole batch.
 *
 * If the page pool runs dry, the first slot that could not be armed is
 * reported in @hole. The caller must then move hif->Rxtoclean back onto it:
 * the HIF DMA engine stops at the first descriptor without DESC_EN and only
 * goes on once that descriptor is armed, so an un-armed descriptor left
 * behind the cursor would stall RX for good. With the cursor on it, the next
 * poll recovers it through the in-place refill and the OOM backoff, exactly
 * like the per-packet refill did.
 *
 * Returns 0, or -ENOMEM with the first slot that could not be armed stored
 * in @hole.
 */
static int hif_rx_refill_batch(struct pfe_hif *hif, unsigned int start,
			       unsigned int count, u32 *hole)
{
	unsigned int curs[HIF_RX_REFILL_BATCH];
	bool hole_found = false;
	u32 hole_pos = 0;
	unsigned int n = 0;
	unsigned int i;

	if (!count)
		return 0;

	/* The poll loop flushes every HIF_RX_REFILL_BATCH consumed slots, so
	 * count never exceeds the shadow array. Clamp anyway; a clamped tail is
	 * reported like an allocation failure, so that the cursor is moved
	 * back onto it.
	 */
	if (unlikely(count > HIF_RX_REFILL_BATCH)) {
		count = HIF_RX_REFILL_BATCH;
		hole_pos = (start + count) & (hif->RxRingSize - 1);
		hole_found = true;
	}

	/* First pass: buffer setup for every consumed slot without a page. */
	for (i = 0; i < count; i++) {
		unsigned int cur = (start + i) & (hif->RxRingSize - 1);
		struct hif_desc *desc = &hif->RxBase[cur];
		struct pfe_rx_sw_desc *sw = &hif->rx_sw_desc[cur];
		struct page *page;
		unsigned int offset;
		dma_addr_t dma;

		if (sw->page)
			continue;

		page = page_pool_dev_alloc_frag(hif->rx_pool, &offset, PFE_BUF_SIZE);
		if (unlikely(!page)) {
			hole_pos = cur;
			hole_found = true;
			break;
		}

		dma = page_pool_get_dma_addr(page) + offset + PFE_PKT_HEADROOM;
		if (unlikely(upper_32_bits(dma) ||
			     upper_32_bits(dma + PFE_PKT_SIZE - 1))) {
			dev_err_ratelimited(hif->dev,
					    "RX page_pool DMA address %pad exceeds 32-bit HIF limit\n",
					    &dma);
			page_pool_put_full_page(hif->rx_pool, page, false);
			hole_pos = cur;
			hole_found = true;
			break;
		}

		/* Clean CPU cache lines over the buffer, same reason as in
		 * hif_rx_refill_one(): a recycled fragment may carry dirty lines
		 * that would otherwise be evicted over incoming DMA data.
		 */
		dma_sync_single_for_device(hif->dev, dma,
					   PFE_BUF_SIZE - PFE_PKT_HEADROOM,
					   DMA_TO_DEVICE);

		WRITE_ONCE(desc->data, lower_32_bits(dma));
		WRITE_ONCE(desc->status, 0);
		sw->page = page;
		sw->page_offset = (u16)offset;
		curs[n++] = cur;
	}

	/* Nothing was set up: no barrier and no DMA strobe needed. */
	if (!n)
		goto out;

	/* All descriptor data/status writes visible before ownership handoff. */
	dma_wmb();

	/* Second pass: hand the descriptors to hardware, the head of the batch
	 * last, so the DMA engine never sees it enabled while trailing
	 * descriptors are still being written.
	 */
	for (i = n; i-- > 0;) {
		struct hif_desc *desc = &hif->RxBase[curs[i]];

		WRITE_ONCE(desc->ctrl, BD_CTRL_PKT_INT_EN | BD_CTRL_LIFM |
			   BD_CTRL_DIR | BD_CTRL_DESC_EN | BD_BUF_LEN(PFE_PKT_SIZE));
	}

	/* Descriptor ownership visible to MMIO before the BDP strobe. */
	wmb();
	hif_rx_dma_start();

out:
	*hole = hole_pos;
	return hole_found ? -ENOMEM : 0;
}

static int hif_rx_desc_init(struct pfe_hif *hif)
{
	struct hif_desc *desc;
	int i;

	BUILD_BUG_ON(!is_power_of_2(HIF_RX_DESC_NT));
	BUILD_BUG_ON(!is_power_of_2(HIF_TX_DESC_NT));
	BUILD_BUG_ON(PFE_RX_MAX_DMA_LEN <= PFE_PKT_HEADROOM + sizeof(struct hif_hdr));
	BUILD_BUG_ON(PFE_BUF_SIZE - PFE_PKT_HEADROOM < PFE_PKT_SIZE);

	hif->Rxtoclean = 0;
	hif->rx_drop_multi_bd = false;
	hif->rx_oom_stalled = false;
	hif->rx_sw_desc = kcalloc(hif->RxRingSize, sizeof(*hif->rx_sw_desc),
				  GFP_KERNEL);
	if (!hif->rx_sw_desc)
		return -ENOMEM;

	desc = hif->RxBase;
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

	/* Ensure all descriptors are written to coherent memory before programming BDP. */
	wmb();
	writel(hif->descr_baseaddr_p, HIF_RX_BDP_ADDR);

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
	dma_addr_t tso_p = 0;
	size_t tso_size;
	int i;

	hif->Txtosend = 0;
	hif->Txtoclean = 0;
	hif->TxAvail = hif->TxRingSize;
	hif->tx_sw_desc = kcalloc(hif->TxRingSize, sizeof(*hif->tx_sw_desc),
				  GFP_KERNEL);
	if (!hif->tx_sw_desc)
		return -ENOMEM;

	/*
	 * One TSO header slot per TX descriptor, in 32-bit addressable coherent
	 * memory because the HIF reads them as descriptor payloads directly.
	 */
	tso_size = hif->TxRingSize * sizeof(struct hif_tso_hdr);
	hif->tso_hdr_v = dma_alloc_coherent(hif->dev, tso_size, &tso_p,
					    GFP_KERNEL);
	if (!hif->tso_hdr_v) {
		kfree(hif->tx_sw_desc);
		hif->tx_sw_desc = NULL;
		return -ENOMEM;
	}
	if (upper_32_bits(tso_p) || upper_32_bits(tso_p + tso_size - 1)) {
		dev_err(hif->dev,
			"%s: TSO header DMA %pad exceeds 32-bit HIF limit\n",
			__func__, &tso_p);
		dma_free_coherent(hif->dev, tso_size, hif->tso_hdr_v, tso_p);
		hif->tso_hdr_v = NULL;
		kfree(hif->tx_sw_desc);
		hif->tx_sw_desc = NULL;
		return -EOVERFLOW;
	}
	hif->tso_hdr_p = tso_p;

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

	if (hif->tso_hdr_v) {
		dma_free_coherent(hif->dev,
				  hif->TxRingSize * sizeof(struct hif_tso_hdr),
				  hif->tso_hdr_v,
				  hif->tso_hdr_p);
		hif->tso_hdr_v = NULL;
		hif->tso_hdr_p = 0;
	}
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
	/* HIF descriptor ring pointers are 32-bit physical addresses on LS1024A. */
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
		if (!(hif->int_en_cache & HIF_TXPKT_INT_EN))
			pfe_hif_set_int_enable_locked(hif,
						      hif->int_en_cache |
						      HIF_INT_EN |
						      HIF_TXPKT_INT_EN);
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
		u32 mask = hif->int_en_cache & ~HIF_TXPKT_INT_EN;

		if (!(mask & (HIF_RXPKT_INT_EN | HIF_TXPKT_INT_EN)))
			mask &= ~HIF_INT_EN;
		if (mask != hif->int_en_cache)
			pfe_hif_set_int_enable_locked(hif, mask);
	}
	spin_unlock_irqrestore(&hif->irq_lock, flags);
}

/*
 * Reclaim up to @count completed TX descriptors under hif->tx_lock and return
 * reclaimed packet/byte totals for GEM0 in @batch so BQL and queue wakeups run
 * outside hif->tx_lock.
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

	memset(batch, 0, sizeof(*batch));
	batch->gen = hif->client_gen[PFE_CL_GEM0];
	batch->active = test_bit(PFE_CL_GEM0, &hif->client_active);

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

			/*
			 * Only the current generation may decrement: a late completion
			 * from a previous open() must not eat into the new session's
			 * in-flight count.
			 */
			if (likely(cid < HIF_CLIENTS_MAX) &&
			    hif->client_tx_pending[cid] > 0 &&
			    sw->client_gen == hif->client_gen[cid])
				hif->client_tx_pending[cid]--;

			if (cid == PFE_CL_GEM0 && batch->active &&
			    likely(sw->client_gen == batch->gen)) {
				batch->pkts++;
				batch->bytes += pkt_bytes;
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
	struct hif_client_s *client;

	if (!batch->pkts || !batch->active)
		return;

	rcu_read_lock();
	if (likely(batch->gen == READ_ONCE(hif->client_gen[PFE_CL_GEM0]))) {
		client = rcu_dereference(pfe->hif_client[PFE_CL_GEM0]);
		if (likely(client && client->tx_done))
			client->tx_done(client->priv, batch->pkts, batch->bytes);
	}
	rcu_read_unlock();
}

/*
 * Enqueue a scatter-gather packet (1..PFE_TX_MAX_SG_DESCS segments) onto the
 * HIF TX ring. Caller must hold hif->tx_lock.
 */
int __hif_xmit_pkt_sg(struct pfe_hif *hif, unsigned int client_id,
		      const struct pfe_tx_sg_seg *segs, unsigned int nr_segs,
		      const struct hif_tso_hdr *tso, unsigned int nr_tso,
		      struct sk_buff *skb)
{
	u32 ring_mask = hif->TxRingSize - 1;
	u32 start_idx;
	u32 head_ctrl;
	unsigned int tso_idx = 0;
	unsigned int i;

	lockdep_assert_held(&hif->tx_lock);

	if (unlikely(!nr_segs || nr_segs > PFE_TX_MAX_SG_DESCS))
		return -EINVAL;
	if (unlikely(client_id != PFE_CL_GEM0 ||
		     !test_bit(PFE_CL_GEM0, &hif->client_active)))
		return -ENODEV;
	if (unlikely(hif->TxAvail < nr_segs))
		return -EBUSY;
	if (unlikely(nr_tso && (!tso || !hif->tso_hdr_v)))
		return -EINVAL;

	for (i = 0; i < nr_segs; i++) {
		if (unlikely(!segs[i].len ||
			     segs[i].len > BD_CTRL_BUFLEN_MASK))
			return -EINVAL;
		if (segs[i].map_type == PFE_TX_MAP_TSO_HDR) {
			if (unlikely(tso_idx >= nr_tso ||
				     segs[i].len != sizeof(struct hif_tso_hdr)))
				return -EINVAL;
			tso_idx++;
			continue;
		}
		if (unlikely(upper_32_bits(segs[i].dma) ||
			     upper_32_bits(segs[i].dma + segs[i].len - 1)))
			return -EINVAL;
	}
	if (unlikely(tso_idx != nr_tso))
		return -EINVAL;

	start_idx = hif->Txtosend;
	tso_idx = 0;
	head_ctrl = 0;

	for (i = 0; i < nr_segs; i++) {
		u32 idx = (start_idx + i) & ring_mask;
		struct hif_desc *desc = hif->TxBase + idx;
		struct pfe_tx_sw_desc *sw = &hif->tx_sw_desc[idx];
		bool is_last = (i == nr_segs - 1);
		u32 ctrl;

		sw->client_id = client_id;
		sw->client_gen = hif->client_gen[client_id];
		sw->skb = is_last ? skb : NULL;
		sw->pkt_bytes = (is_last && skb) ? skb->len : 0;

		if (segs[i].map_type == PFE_TX_MAP_TSO_HDR) {
			/*
			 * TSO segment header: the slot is reserved for ring entry
			 * @idx, so it stays untouched until this descriptor is done.
			 */
			struct hif_tso_hdr *slot = hif->tso_hdr_v + idx;
			dma_addr_t slot_dma = hif->tso_hdr_p +
				(dma_addr_t)idx * sizeof(*slot);

			memcpy(slot, &tso[tso_idx++], sizeof(*slot));
			sw->dma = slot_dma;
			sw->len = sizeof(*slot);
			sw->map_type = PFE_TX_MAP_NONE;
			WRITE_ONCE(desc->data, lower_32_bits(slot_dma));
			WRITE_ONCE(desc->status, 0);
			ctrl = BD_CTRL_DESC_EN | BD_BUF_LEN(sizeof(*slot));
		} else {
			sw->dma = segs[i].dma;
			sw->len = segs[i].len;
			sw->map_type = segs[i].map_type;
			WRITE_ONCE(desc->data, lower_32_bits(segs[i].dma));
			WRITE_ONCE(desc->status, 0);
			ctrl = BD_CTRL_DESC_EN | BD_BUF_LEN(segs[i].len);
		}

		/*
		 * Match the vendor HIF TX descriptor: host-originated frames must
		 * not be parsed or prefetched on a last buffer. With TSO every
		 * segment ends a frame, so LIFM comes from the segment plan.
		 */
		if (segs[i].flags & PFE_TX_SEG_LIFM)
			ctrl |= BD_CTRL_LIFM | BD_CTRL_BRFETCH_DISABLE |
				BD_CTRL_RTFETCH_DISABLE | BD_CTRL_PARSE_DISABLE;
		/* One completion interrupt per packet, on its final descriptor. */
		if (is_last)
			ctrl |= BD_CTRL_PKT_INT_EN;

		/*
		 * Write descriptors 1..N-1 first and descriptor 0 last so the
		 * HIF DMA engine never sees DESC_EN set on the head descriptor
		 * before all trailing SG descriptors are valid in coherent RAM.
		 */
		if (i > 0) {
			dma_wmb();
			WRITE_ONCE(desc->ctrl, ctrl);
		} else {
			head_ctrl = ctrl;
		}
	}

	{
		struct hif_desc *first = hif->TxBase + start_idx;

		dma_wmb();
		WRITE_ONCE(first->ctrl, head_ctrl);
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

/*
 * Recycle the buffer of a descriptor whose frame is being dropped. The slot
 * itself is left empty (sw->page == NULL) and is refilled by
 * hif_rx_refill_batch() before the poll returns.
 */
static inline void hif_rx_drop_slot(struct pfe_hif *hif,
					    struct pfe_rx_sw_desc *sw)
{
	if (sw->page) {
		page_pool_put_full_page(hif->rx_pool, sw->page, true);
		sw->page = NULL;
		sw->page_offset = 0;
	}
}

static inline void hif_rx_drop_advance(struct pfe_hif *hif,
											 struct pfe_rx_sw_desc *sw, u32 desc_p,
											 u32 ring_mask)
{
	hif_rx_drop_slot(hif, sw);
	hif->Rxtoclean = (desc_p + 1) & ring_mask;
}

static void pfe_hif_rx_oom_work(struct work_struct *work)
{
	struct pfe_hif *hif = container_of(work, struct pfe_hif, rx_oom_work.work);

	if (napi_schedule_prep(&hif->napi))
		__napi_schedule(&hif->napi);
}

/*
 * Process up to @budget received frames from the HIF RX ring inside NAPI poll.
 * Each frame starts with a 6-byte struct hif_hdr placed at PFE_PKT_HEADROOM
 * by the PFE Class/TMU firmware, followed immediately by the Ethernet frame.
 *
 * Consumed slots are not refilled one by one: they are collected and handed
 * back to hardware in batches by hif_rx_refill_batch(), with the remainder
 * flushed before the poll returns.
 */
static int pfe_hif_rx_process(struct pfe_hif *hif, int budget, bool *rx_stall)
{
	struct pfe *pfe = container_of(hif, struct pfe, hif);
	u32 ring_mask = hif->RxRingSize - 1;
	struct hif_desc *desc;
	struct pfe_rx_sw_desc *sw;
	struct hif_hdr *pkt_hdr;
	struct hif_client_s *client;
	struct page *rx_page;
	unsigned int rx_offset;
	void *buf_addr;
	u32 desc_p;
	u32 ctrl;
	unsigned int len;
	unsigned int batch_start;
	unsigned int span;
	u32 hole = 0;
	int work_done = 0;

	*rx_stall = false;

	rcu_read_lock();
	client = rcu_dereference(pfe->hif_client[PFE_CL_GEM0]);

	/* Every slot in [batch_start, hif->Rxtoclean) has been consumed by
	 * this poll and is refilled in one batch.
	 */
	batch_start = hif->Rxtoclean;

	while (work_done < budget) {
		/* Batched refill: HIF_RX_REFILL_BATCH slots per two-pass batch
		 * and one DMA strobe.
		 */
		span = (hif->Rxtoclean - batch_start) & ring_mask;
		if (unlikely(span >= HIF_RX_REFILL_BATCH)) {
			if (hif_rx_refill_batch(hif, batch_start, span, &hole)) {
				/* Keep the un-armed slot at the cursor, see
				 * hif_rx_refill_batch().
				 */
				hif->Rxtoclean = hole;
				*rx_stall = true;
				break;
			}
			batch_start = hif->Rxtoclean;
		}

		desc_p = hif->Rxtoclean;
		desc = hif->RxBase + desc_p;
		sw = &hif->rx_sw_desc[desc_p];

		if (unlikely(!sw->page)) {
			hif_rx_refill_one(hif, desc, sw);
			if (!sw->page) {
				*rx_stall = true;
				break;
			}
			/* hif_rx_refill_one() armed this slot on its own: order the
			 * ctrl write before the DMA strobe.
			 */
			wmb();
			hif_rx_dma_start();
			hif->Rxtoclean = (desc_p + 1) & ring_mask;
			continue;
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
			hif_rx_drop_advance(hif, sw, desc_p, ring_mask);
			work_done++;
			continue;
		}

		if (unlikely(!(ctrl & BD_CTRL_LIFM))) {
			hif->rx_drop_multi_bd = true;
			hif_rx_drop_advance(hif, sw, desc_p, ring_mask);
			work_done++;
			continue;
		}

		len = BD_BUF_LEN(ctrl);
		if (unlikely(len <= sizeof(struct hif_hdr) ||
			     len > PFE_PKT_SIZE)) {
			hif_rx_drop_advance(hif, sw, desc_p, ring_mask);
			work_done++;
			continue;
		}

		/*
		 * Invalidate CPU cache lines for the received frame
		 * (PP_FLAG_DMA_SYNC_DEV). The DMA wrote at page_offset +
		 * PFE_PKT_HEADROOM, so the sync range must start there; syncing
		 * from page_offset would leave the last 128 bytes stale.
		 */
		page_pool_dma_sync_for_cpu(hif->rx_pool, sw->page,
					   sw->page_offset + PFE_PKT_HEADROOM, len);

		rx_page = sw->page;
		rx_offset = sw->page_offset;
		/* The slot is consumed from here on: drop our reference before the
		 * buffer is handed over, so that hif_rx_refill_batch() re-arms it.
		 */
		sw->page = NULL;
		sw->page_offset = 0;

		buf_addr = page_address(rx_page) + rx_offset;
		pkt_hdr = buf_addr + PFE_PKT_HEADROOM;

		if (unlikely(pkt_hdr->client_id != PFE_CL_GEM0 ||
			     !client || !client->rx_pkt)) {
			page_pool_put_full_page(hif->rx_pool, rx_page, true);
			hif->Rxtoclean = (desc_p + 1) & ring_mask;
			work_done++;
			continue;
		}

		/*
		 * Ownership of rx_page transfers to client->rx_pkt (which
		 * calls build_skb() + skb_mark_for_recycle() or returns it to
		 * rx_pool on error).
		 */
		client->rx_pkt(client->priv, rx_page, rx_offset,
			       len - sizeof(struct hif_hdr),
			       PFE_PKT_HEADROOM + sizeof(struct hif_hdr),
			       pkt_hdr->client_ctrl | (pkt_hdr->client_ctrl1 << 16));

		work_done++;
		hif->napi_counters[NAPI_PACKET_COUNT]++;
		hif->Rxtoclean = (desc_p + 1) & ring_mask;
	}
	rcu_read_unlock();

	/*
	 * Flush the remainder before leaving poll. Nothing is left to flush once
	 * the poll stalled: the cursor then sits on the first un-armed slot, and
	 * every slot of this batch before it already holds a buffer.
	 */
	if (!*rx_stall) {
		span = (hif->Rxtoclean - batch_start) & ring_mask;
		if (span && hif_rx_refill_batch(hif, batch_start, span, &hole)) {
			hif->Rxtoclean = hole;
			*rx_stall = true;
		}
	}

	return work_done;
}

static int pfe_hif_rx_poll(struct napi_struct *napi, int budget)
{
	struct pfe_hif *hif = container_of(napi, struct pfe_hif, napi);
	struct pfe_tx_done_batch tx_batch;
	int work_done;
	bool rx_stall = false;
	bool tx_more;
	unsigned long flags;

	hif->napi_counters[NAPI_POLL_COUNT]++;

	hif_tx_done_process(hif, TX_FREE_MAX_COUNT, &tx_batch);
	pfe_tx_dispatch_batch(hif, &tx_batch);
	tx_more = (tx_batch.total_reclaimed >= TX_FREE_MAX_COUNT);

	work_done = pfe_hif_rx_process(hif, budget, &rx_stall);

	if (unlikely(rx_stall))
		hif->napi_counters[NAPI_CLIENT_FULL_COUNT]++;

	/*
	 * On RX OOM stall, back off NAPI so ksoftirqd does not spin at 100% CPU
	 * starving page reclaim; schedule delayed refill work instead.
	 */
	if (unlikely(rx_stall) && !tx_more && budget > 0) {
		int reported = max(0, min(work_done, budget - 1));

		if (napi_complete_done(napi, reported)) {
			u32 unmask;

			spin_lock_irqsave(&hif->irq_lock, flags);
			WRITE_ONCE(hif->rx_oom_stalled, true);
			unmask = hif->int_en_cache & ~HIF_RXPKT_INT_EN;
			if (hif->tx_irq_clients)
				unmask |= HIF_INT_EN | HIF_TXPKT_INT_EN;
			else
				unmask &= ~HIF_INT_EN;
			pfe_hif_set_int_enable_locked(hif, unmask);
			spin_unlock_irqrestore(&hif->irq_lock, flags);

			schedule_delayed_work(&hif->rx_oom_work,
					      msecs_to_jiffies(HIF_RX_OOM_RETRY_MS));
		}
		return reported;
	}

	if (!rx_stall && !tx_more && work_done < budget) {
		/*
		 * napi_complete_done() returns false when the instance was already
		 * rescheduled while we were polling (NAPI_STATE_MISSED). Falling
		 * through to the full-budget return below in that case makes
		 * net_rx_action() report 'Budget exhausted after napi rescheduled'
		 * and skip the repoll, so always report the work actually done.
		 */
		if (napi_complete_done(napi, work_done)) {
			u32 unmask;

			spin_lock_irqsave(&hif->irq_lock, flags);
			WRITE_ONCE(hif->rx_oom_stalled, false);
			unmask = hif->int_en_cache | HIF_INT_EN | HIF_RXPKT_INT_EN;
			if (hif->tx_irq_clients)
				unmask |= HIF_TXPKT_INT_EN;
			pfe_hif_set_int_enable_locked(hif, unmask);
			spin_unlock_irqrestore(&hif->irq_lock, flags);
		}
		return work_done;
	}

	hif->napi_counters[NAPI_FULL_BUDGET_COUNT]++;
	return budget;
}

static irqreturn_t hif_isr(int irq, void *dev_id)
{
	struct pfe_hif *hif = (struct pfe_hif *)dev_id;
	unsigned long flags;
	u32 int_status;
	u32 int_enable_mask;

	(void)irq;
	int_status = readl(HIF_INT_SRC);
	if (!(int_status & HIF_INT))
		return IRQ_NONE;

	spin_lock_irqsave(&hif->irq_lock, flags);
	int_enable_mask = hif->int_en_cache;

	/* Mask the sources we are about to service; NAPI re-enables them. */
	if (int_status & HIF_RXPKT_INT)
		int_enable_mask &= ~HIF_RXPKT_INT_EN;
	if (int_status & HIF_TXPKT_INT) {
		hif->tx_irq_count++;
		int_enable_mask &= ~HIF_TXPKT_INT_EN;
	}
	if (!(int_enable_mask & (HIF_RXPKT_INT_EN | HIF_TXPKT_INT_EN)))
		int_enable_mask &= ~HIF_INT_EN;

	pfe_hif_set_int_enable_locked(hif, int_enable_mask);

	/*
	 * Acknowledge every bit we observed, including unknown ones: a pending
	 * source left unacked would keep the level-triggered line asserted and
	 * cause an interrupt storm. Do this under irq_lock so a concurrent
	 * pfe_hif_request_tx_irq() cannot unmask TXPKT between the mask update
	 * and the ack and lose the completion.
	 */
	writel(int_status, HIF_INT_SRC);
	spin_unlock_irqrestore(&hif->irq_lock, flags);

	if (unlikely(int_status & ~(HIF_INT | HIF_RXPKT_INT | HIF_TXPKT_INT)))
		dev_err_ratelimited(hif->dev, "%s: unhandled HIF interrupt %#x\n",
				    __func__,
				    int_status & ~(HIF_INT | HIF_RXPKT_INT | HIF_TXPKT_INT));

	hif->napi_counters[NAPI_SCHED_COUNT]++;
	if (napi_schedule_prep(&hif->napi))
		__napi_schedule(&hif->napi);

	return IRQ_HANDLED;
}

static void hif_wait_dma_idle(struct pfe_hif *hif)
{
	/*
	 * HIF_TX/RX_STATUS low bits are not a DMA-idle indicator: they read
	 * back non-zero (0x8e04 / 0xf8016) even after both channels are
	 * disabled, and the vendor driver never polls them -- it writes 0 to
	 * HIF_TX/RX_CTRL and frees the rings. Keep a short grace period for
	 * any in-flight burst instead of waiting on a misleading bit.
	 */
	(void)hif;
	msleep(10);
}

static int pfe_hif_alloc_irq(struct pfe *pfe)
{
	struct pfe_hif *hif = &pfe->hif;

	hif->irq = pfe->hif_irq;
	return devm_request_irq(pfe->dev, hif->irq, hif_isr, 0, "pfe_hif", hif);
}

static void pfe_hif_free_irq(struct pfe *pfe)
{
	struct pfe_hif *hif = &pfe->hif;

	if (hif->irq > 0) {
		devm_free_irq(pfe->dev, hif->irq, hif);
		hif->irq = 0;
	}
}

int pfe_hif_init(struct pfe *pfe)
{
	struct pfe_hif *hif = &pfe->hif;
	unsigned long flags;
	int rc;

	hif->dev = pfe->dev;
	spin_lock_init(&hif->tx_lock);
	spin_lock_init(&hif->irq_lock);
	hif->int_en_cache = 0;
	INIT_DELAYED_WORK(&hif->rx_oom_work, pfe_hif_rx_oom_work);

	/*
	 * Allocate dummy_dev and initialize hif->napi BEFORE pfe_hif_lib_init()
	 * so page_pool_create() receives a valid, registered napi_struct pointer.
	 */
	hif->dummy_dev = alloc_netdev_dummy(0);
	if (!hif->dummy_dev)
		return -ENOMEM;

	netif_napi_add_weight(hif->dummy_dev, &hif->napi, pfe_hif_rx_poll,
			      HIF_RX_POLL_WEIGHT);

	rc = pfe_hif_lib_init(pfe);
	if (rc)
		goto err_napi_del;

	rc = hif_init_buffers(hif);
	if (rc)
		goto err_lib_exit;

	/*
	 * Enable NAPI before unmasking HIF RX interrupts so an immediate IRQ
	 * can schedule NAPI cleanly.
	 */
	napi_enable(&hif->napi);

	/* Quiesce anything the bootloader left behind before taking the IRQ. */
	writel(0, HIF_INT_ENABLE);
	writel(0xffffffff, HIF_INT_SRC);

	rc = pfe_hif_alloc_irq(pfe);
	if (rc)
		goto err_napi_disable;

	/* Program the HIF BDP poll cycles exactly like the vendor driver. */
	hif_init();
	hif_rx_dma_start();
	hif_rx_enable();
	hif_tx_enable();
	/* HGPI is initialized via gpi_init() in pfe_hw_init(); enable it here. */
	gpi_enable(HGPI_BASE_ADDR);

	spin_lock_irqsave(&hif->irq_lock, flags);
	pfe_hif_set_int_enable_locked(hif, HIF_INT_EN | HIF_RXPKT_INT_EN);
	spin_unlock_irqrestore(&hif->irq_lock, flags);

	return 0;

err_napi_disable:
	napi_disable(&hif->napi);
	hif_exit_buffers(hif);
err_lib_exit:
	pfe_hif_lib_exit(pfe);
err_napi_del:
	netif_napi_del(&hif->napi);
	free_netdev(hif->dummy_dev);
	hif->dummy_dev = NULL;
	return rc;
}

void pfe_hif_exit(struct pfe *pfe)
{
	struct pfe_hif *hif = &pfe->hif;
	unsigned long flags;

	/*
	 * Mask all HIF interrupts and free the IRQ handler first, then disable
	 * NAPI before cancelling/disabling rx_oom_work so an active poll cannot
	 * schedule rx_oom_work or re-enable interrupts after teardown starts.
	 */
	spin_lock_irqsave(&hif->irq_lock, flags);
	pfe_hif_set_int_enable_locked(hif, 0);
	spin_unlock_irqrestore(&hif->irq_lock, flags);

	pfe_hif_free_irq(pfe);
	napi_disable(&hif->napi);
	disable_delayed_work_sync(&hif->rx_oom_work);

	spin_lock_irqsave(&hif->irq_lock, flags);
	pfe_hif_set_int_enable_locked(hif, 0);
	spin_unlock_irqrestore(&hif->irq_lock, flags);

	gpi_disable(HGPI_BASE_ADDR);
	writel(readl(HIF_RX_CTRL) & ~HIF_CTRL_BDP_POLL_CTRL_EN, HIF_RX_CTRL);
	writel(readl(HIF_TX_CTRL) & ~HIF_CTRL_BDP_POLL_CTRL_EN, HIF_TX_CTRL);
	hif_rx_disable();
	hif_tx_disable();
	hif_wait_dma_idle(hif);

	hif_exit_buffers(hif);
	pfe_hif_lib_exit(pfe);
	netif_napi_del(&hif->napi);
	if (hif->dummy_dev) {
		free_netdev(hif->dummy_dev);
		hif->dummy_dev = NULL;
	}
}
