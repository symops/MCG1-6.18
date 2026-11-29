// SPDX-License-Identifier: GPL-2.0
/*
 * HIF (Host Interface) DMA descriptor ring + ISR -- ported from the
 * 3.2.26 vendor tree's pfe_ctrl/pfe_hif.c (kmodules/mspd-c2k/pfe/ in
 * symops/MCG1-3.2.26). This is the highest-risk file in the whole PFE
 * port: a fully custom host<->firmware DMA/descriptor protocol with no
 * mainline equivalent to crib from.
 *
 * PFE HIF (Host Interface) DMA ring and NAPI RX/TX management for Linux 6.18.
 */

#include <linux/interrupt.h>
#include <linux/bitops.h>
#include <linux/delay.h>
#include <linux/dma-mapping.h>
#include <linux/etherdevice.h>
#include <linux/io.h>
#include <linux/string.h>
#include <linux/kernel.h>
#include <linux/netdevice.h>
#include <linux/rcupdate.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <net/page_pool/helpers.h>

#include "pfe_mod.h"
#include "pfe_hif.h"
#include "pfe_hif_lib.h"
#include "pfe_hw_lib.h"

#define TX_FREE_MAX_COUNT	64
#define HIF_INT_ALL_MASK	(HIF_INT | HIF_RXPKT_INT | HIF_TXPKT_INT)

static inline u32 hif_active_int_mask(const struct pfe_hif *hif)
{
	u32 mask = HIF_INT | HIF_RXPKT_INT;

	if (hif->tx_irq_clients)
		mask |= HIF_TXPKT_INT;
	return mask;
}

static inline struct pfe *hif_to_pfe(struct pfe_hif *hif)
{
	return container_of(hif, struct pfe, hif);
}

static int pfe_hif_alloc_descr(struct pfe_hif *hif)
{
	size_t size = (HIF_RX_DESC_NT + HIF_TX_DESC_NT) * sizeof(struct hif_desc);
	dma_addr_t dma_addr;
	void *addr;

	addr = dma_alloc_coherent(hif->dev, size, &dma_addr, GFP_KERNEL);
	if (!addr) {
		dev_err(hif->dev, "%s: failed to allocate buffer descriptors\n", __func__);
		return -ENOMEM;
	}

	if (unlikely(upper_32_bits(dma_addr))) {
		dev_err(hif->dev, "%s: descriptor ring DMA address %pad exceeds 32 bits\n",
			__func__, &dma_addr);
		dma_free_coherent(hif->dev, size, addr, dma_addr);
		return -EIO;
	}

	hif->descr_baseaddr_p = dma_addr;
	hif->descr_baseaddr_v = addr;
	hif->RxRingSize = HIF_RX_DESC_NT;
	hif->TxRingSize = HIF_TX_DESC_NT;
	return 0;
}

static void pfe_hif_free_descr(struct pfe_hif *hif)
{
	if (!hif->descr_baseaddr_v)
		return;

	dma_free_coherent(hif->dev,
			  (hif->RxRingSize + hif->TxRingSize) * sizeof(struct hif_desc),
			  hif->descr_baseaddr_v, hif->descr_baseaddr_p);
	hif->descr_baseaddr_v = NULL;
	hif->descr_baseaddr_p = 0;
	hif->RxBase = NULL;
	hif->TxBase = NULL;
}

/*
 * Return RX page_pool buffers still held in the HIF ring.
 * Must be called only after DMA and interrupts are stopped.
 */
static void pfe_hif_release_buffers(struct pfe_hif *hif)
{
	int i;

	if (!hif->RxBase)
		return;

	for (i = 0; i < hif->RxRingSize; i++) {
		struct hif_desc *desc = hif->RxBase + i;

		if (hif->rx_pool && hif->rx_buf[i].page)
			page_pool_put_full_page(hif->rx_pool,
						hif->rx_buf[i].page, false);
		memset(&hif->rx_buf[i], 0, sizeof(hif->rx_buf[i]));
		writel(0, &desc->data);
		writel(0, &desc->status);
		writel(0, &desc->ctrl);
	}
}

/*
 * Unmap any remaining TX DMA mappings and free skbs on teardown.
 * Must be called only after TX DMA and interrupts are stopped.
 */
static void pfe_hif_release_tx_buffers(struct pfe_hif *hif)
{
	int i;

	for (i = 0; i < hif->TxRingSize; i++) {
		struct hif_desc_sw *sw = &hif->tx_sw_queue[i];

		if (sw->map_type != PFE_TX_MAP_NONE &&
		    !dma_mapping_error(hif->dev, sw->data)) {
			if (sw->map_type == PFE_TX_MAP_PAGE)
				dma_unmap_page(hif->dev, sw->data, sw->len,
					       DMA_TO_DEVICE);
			else
				dma_unmap_single(hif->dev, sw->data, sw->len,
						 DMA_TO_DEVICE);
		}
		if (sw->skb)
			dev_kfree_skb_any(sw->skb);
		memset(sw, 0, sizeof(*sw));
	}
}

static int pfe_hif_rx_buf_alloc(struct page_pool *pool,
				struct pfe_hif_rx_buf *buf, bool napi_ctx)
{
	unsigned int offset;
	struct page *page;
	dma_addr_t dma;

	page = napi_ctx ? page_pool_dev_alloc_frag(pool, &offset, PFE_BUF_SIZE)
			: page_pool_alloc_frag(pool, &offset, PFE_BUF_SIZE, GFP_KERNEL);
	if (unlikely(!page))
		return -ENOMEM;

	dma = page_pool_get_dma_addr(page) + offset + PFE_PKT_HEADROOM;
	if (unlikely(upper_32_bits(dma))) {
		page_pool_put_full_page(pool, page, napi_ctx);
		return -EIO;
	}

	buf->page = page;
	buf->page_offset = offset;
	buf->pkt = (u8 *)page_address(page) + offset + PFE_PKT_HEADROOM;
	buf->dma = dma;
	return 0;
}

/*
 * Populate the HIF RX ring directly from page_pool and initialize the TX ring.
 */
static int pfe_hif_init_buffers(struct pfe_hif *hif)
{
	struct hif_desc *desc, *first_desc_p;
	int i, rc;

	if (!hif->rx_pool)
		return -ENODEV;

	hif->RxBase = hif->descr_baseaddr_v;
	memset(hif->RxBase, 0, hif->RxRingSize * sizeof(struct hif_desc));
	memset(hif->rx_buf, 0, sizeof(hif->rx_buf));

	first_desc_p = (struct hif_desc *)(uintptr_t)hif->descr_baseaddr_p;

	for (i = 0; i < hif->RxRingSize; i++) {
		u32 next_addr = (i == hif->RxRingSize - 1) ?
				(u32)(uintptr_t)first_desc_p :
				(u32)(uintptr_t)(first_desc_p + i + 1);

		desc = hif->RxBase + i;
		rc = pfe_hif_rx_buf_alloc(hif->rx_pool, &hif->rx_buf[i], false);
		if (rc)
			goto err;
		writel((u32)hif->rx_buf[i].dma, &desc->data);
		writel(0, &desc->status);
		writel(next_addr, &desc->next);
		wmb();
		writel(BD_CTRL_PKT_INT_EN | BD_CTRL_LIFM | BD_CTRL_DIR |
		       BD_CTRL_DESC_EN | BD_BUF_LEN(pfe_pkt_size), &desc->ctrl);
	}

	/* Ensure all RX descriptors are visible in DRAM before programming BDP. */
	wmb();
	WRITE_ONCE(hif->RxtocleanIndex, 0);
	writel((u32)(uintptr_t)first_desc_p, HIF_RX_BDP_ADDR);

	hif->TxBase = hif->RxBase + hif->RxRingSize;
	first_desc_p = (struct hif_desc *)((uintptr_t)hif->descr_baseaddr_p +
					   hif->RxRingSize * sizeof(struct hif_desc));
	memset(hif->TxBase, 0, hif->TxRingSize * sizeof(struct hif_desc));
	memset(hif->tx_sw_queue, 0, sizeof(hif->tx_sw_queue));

	for (i = 0; i < hif->TxRingSize; i++) {
		u32 next_addr = (i == hif->TxRingSize - 1) ?
				(u32)(uintptr_t)first_desc_p :
				(u32)(uintptr_t)(first_desc_p + i + 1);

		desc = hif->TxBase + i;
		writel(next_addr, &desc->next);
		writel(0, &desc->ctrl);
		writel(0, &desc->status);
	}

	/* Ensure all TX descriptors are visible in DRAM before programming BDP. */
	wmb();
	WRITE_ONCE(hif->TxAvail, hif->TxRingSize);
	WRITE_ONCE(hif->Txtosend, 0);
	WRITE_ONCE(hif->Txtoclean, 0);
	writel((u32)(uintptr_t)first_desc_p, HIF_TX_BDP_ADDR);

	return 0;

err:
	pfe_hif_release_buffers(hif);
	return rc;
}

/*
 * Process completed RX descriptors up to @budget and deliver frames directly
 * to the registered client's rx_pkt callback in NAPI softirq context.
 */
static int pfe_hif_rx_process(struct pfe_hif *hif, int budget)
{
	struct pfe *pfe = hif_to_pfe(hif);
	struct pfe_hif_rx_buf new_buf, *rx_buf;
	struct hif_client_s *client;
	struct hif_desc *desc;
	struct hif_hdr *pkt_hdr;
	u32 ctrl, client_ctrl;
	int rtc, len, rx_processed = 0;

	rtc = hif->RxtocleanIndex;

	while (rx_processed < budget) {
		unsigned int pkt_len, offset;
		u16 priv_sz;
		u8 cid;

		desc = hif->RxBase + rtc;
		ctrl = readl(&desc->ctrl);
		if (ctrl & BD_CTRL_DESC_EN)
			break;

		len = BD_BUF_LEN(ctrl);
		rx_buf = &hif->rx_buf[rtc];

		if (unlikely(!rx_buf->pkt)) {
			if (pfe_hif_rx_buf_alloc(hif->rx_pool, rx_buf, true))
				break;
			goto program_desc;
		}

		if (unlikely(!(ctrl & BD_CTRL_LIFM) || len < sizeof(*pkt_hdr) ||
			     len > pfe_pkt_size))
			goto drop_rearm;

		dma_sync_single_range_for_cpu(hif->dev,
					      page_pool_get_dma_addr(rx_buf->page),
					      rx_buf->page_offset + PFE_PKT_HEADROOM,
					      len, DMA_FROM_DEVICE);
		pkt_hdr = (struct hif_hdr *)rx_buf->pkt;
		cid = pkt_hdr->client_id;
		if (unlikely(cid >= HIF_CLIENTS_MAX ||
			     !test_bit(cid, &hif->client_active)))
			goto drop_rearm;

		client_ctrl = ((u32)pkt_hdr->client_ctrl1 << 16) | pkt_hdr->client_ctrl;
		priv_sz = client_ctrl >> 24;
		if (unlikely(len < sizeof(*pkt_hdr) + priv_sz))
			goto drop_rearm;

		pkt_len = len - sizeof(*pkt_hdr) - priv_sz;
		offset = PFE_PKT_HEADROOM + sizeof(*pkt_hdr) + priv_sz;
		if (unlikely(pkt_len < ETH_HLEN ||
			     offset + pkt_len > SKB_WITH_OVERHEAD(PFE_BUF_SIZE)))
			goto drop_rearm;

		rcu_read_lock();
		client = READ_ONCE(pfe->hif_client[cid]);
		if (unlikely(!client || !client->rx_pkt)) {
			rcu_read_unlock();
			goto drop_rearm;
		}

		/* Allocate replacement fragment before passing ownership to client. */
		if (unlikely(pfe_hif_rx_buf_alloc(hif->rx_pool, &new_buf, true))) {
			rcu_read_unlock();
			goto drop_rearm;
		}

		client->rx_pkt(client->priv, (u8 *)rx_buf->pkt - PFE_PKT_HEADROOM,
			       pkt_len, offset, client_ctrl);
		rcu_read_unlock();

		*rx_buf = new_buf;
		WRITE_ONCE(hif->napi_counters[NAPI_PACKET_COUNT],
			   READ_ONCE(hif->napi_counters[NAPI_PACKET_COUNT]) + 1);
		goto program_desc;

drop_rearm:
		WRITE_ONCE(hif->napi_counters[NAPI_CLIENT_DROP_COUNT],
			   READ_ONCE(hif->napi_counters[NAPI_CLIENT_DROP_COUNT]) + 1);
		dma_sync_single_range_for_device(hif->dev,
						 page_pool_get_dma_addr(rx_buf->page),
						 rx_buf->page_offset + PFE_PKT_HEADROOM,
						 pfe_pkt_size, DMA_FROM_DEVICE);

program_desc:
		writel((u32)rx_buf->dma, &desc->data);
		writel(0, &desc->status);
		wmb();
		writel(BD_CTRL_PKT_INT_EN | BD_CTRL_LIFM | BD_CTRL_DIR |
		       BD_CTRL_DESC_EN | BD_BUF_LEN(pfe_pkt_size), &desc->ctrl);

		rtc = (rtc + 1) & (hif->RxRingSize - 1);
		rx_processed++;
		WRITE_ONCE(hif->napi_counters[NAPI_DESC_COUNT],
			   READ_ONCE(hif->napi_counters[NAPI_DESC_COUNT]) + 1);
	}

	WRITE_ONCE(hif->RxtocleanIndex, rtc);
	/* Re-kick RX DMA if it stalled while the ring was temporarily full. */
	if (rx_processed > 0)
		hif_rx_dma_start();

	return rx_processed;
}

/*
 * Reclaim up to @count completed TX descriptors, unmap DMA segments, free
 * completed skbs, and accumulate per-client BQL counters in @batch.
 * Caller must hold hif->tx_lock.
 */
int __hif_tx_done_process(struct pfe_hif *hif, int count,
			  struct pfe_tx_done_batch *batch)
{
	struct hif_desc *desc;
	struct hif_desc_sw *sw;
	u32 ctrl;
	int ttc, tx_processed = 0;

	if (batch)
		memset(batch, 0, sizeof(*batch));

	ttc = hif->Txtoclean;
	while (tx_processed < count) {
		if (hif->TxAvail == hif->TxRingSize)
			break;
		desc = hif->TxBase + ttc;
		ctrl = readl(&desc->ctrl);
		if (ctrl & BD_CTRL_DESC_EN)
			break;

		sw = &hif->tx_sw_queue[ttc];
		if (sw->map_type != PFE_TX_MAP_NONE &&
		    !dma_mapping_error(hif->dev, sw->data)) {
			if (sw->map_type == PFE_TX_MAP_PAGE)
				dma_unmap_page(hif->dev, sw->data, sw->len,
					       DMA_TO_DEVICE);
			else
				dma_unmap_single(hif->dev, sw->data, sw->len,
						 DMA_TO_DEVICE);
		}
		if (sw->client_id < HIF_CLIENTS_MAX &&
		    hif->client_tx_pending[sw->client_id])
			hif->client_tx_pending[sw->client_id]--;
		if (sw->is_last && sw->skb) {
			if (batch && sw->client_id < HIF_CLIENTS_MAX &&
			    sw->client_gen == hif->client_gen[sw->client_id]) {
				batch->pkts[sw->client_id]++;
				batch->bytes[sw->client_id] += sw->skb->len;
			}
			dev_consume_skb_any(sw->skb);
		}
		memset(sw, 0, sizeof(*sw));
		writel(0, &desc->ctrl);
		writel(0, &desc->status);
		ttc = (ttc + 1) & (hif->TxRingSize - 1);
		WRITE_ONCE(hif->TxAvail, hif->TxAvail + 1);
		tx_processed++;
	}

	if (batch)
		batch->total_reclaimed = tx_processed;
	WRITE_ONCE(hif->Txtoclean, ttc);
	return tx_processed;
}

/*
 * Deliver completed TX packet/byte counts to clients so they can update BQL
 * and wake stopped queues. Must be called WITHOUT holding hif->tx_lock or
 * priv->tx_clean_lock. Protected against concurrent client unregistration by
 * RCU read-side critical section paired with synchronize_rcu() on unregister.
 *
 * Because all clients share a single HIF TX ring, also notify any client
 * waiting on tx_irq_clients whenever descriptors were reclaimed in this batch,
 * so a port whose queue stopped due to another port's burst wakes immediately.
 */
void pfe_tx_dispatch_batch(struct pfe_hif *hif,
			   const struct pfe_tx_done_batch *batch)
{
	struct pfe *pfe = hif_to_pfe(hif);
	unsigned long tx_irq_mask = READ_ONCE(hif->tx_irq_clients);
	int i;

	rcu_read_lock();
	for (i = 0; i < HIF_CLIENTS_MAX; i++) {
		struct hif_client_s *client;
		bool notify_shared_free = batch->total_reclaimed &&
					  (tx_irq_mask & BIT(i));

		if (!batch->pkts[i] && !notify_shared_free)
			continue;

		client = READ_ONCE(pfe->hif_client[i]);
		if (client && client->tx_done)
			client->tx_done(client->priv, batch->pkts[i],
					batch->bytes[i]);
	}
	rcu_read_unlock();
}

/*
 * Enqueue pre-mapped SG segments into the HIF TX ring.
 * Caller must hold hif->tx_lock.
 *
 * To avoid racing with an active TX DMA engine on multi-segment packets,
 * trailing descriptors (1..nr_descs-1) are armed first and descriptor 0 is
 * published last with BD_CTRL_DESC_EN after a write barrier.
 */
int __hif_xmit_pkt_sg(struct pfe_hif *hif, unsigned int client_id,
		      const struct pfe_tx_sg_seg *segs, unsigned int nr_descs,
		      struct sk_buff *skb)
{
	struct hif_desc *first_desc = NULL;
	struct hif_desc *desc;
	struct hif_desc_sw *sw;
	u32 first_ctrl = 0;
	u32 tts;
	unsigned int i;

	if (unlikely(!segs || nr_descs == 0 || client_id >= HIF_CLIENTS_MAX))
		return -EINVAL;
	if (unlikely(hif->TxAvail < nr_descs))
		return -EBUSY;

	for (i = 0; i < nr_descs; i++) {
		if (unlikely(segs[i].len == 0 ||
			     segs[i].len > PFE_HIF_MAX_BD_LEN))
			return -EINVAL;
		if (unlikely(upper_32_bits(segs[i].dma))) {
			WARN_ON_ONCE(1);
			return -EIO;
		}
	}

	tts = hif->Txtosend;
	for (i = 0; i < nr_descs; i++) {
		bool last = (i == nr_descs - 1);
		u32 ctrl = BD_CTRL_DIR | BD_CTRL_DESC_EN | BD_BUF_LEN(segs[i].len);

		if (last)
			ctrl |= BD_CTRL_LIFM | BD_CTRL_PKT_INT_EN;

		desc = hif->TxBase + tts;
		sw = &hif->tx_sw_queue[tts];

		sw->data = segs[i].dma;
		sw->skb = last ? skb : NULL;
		sw->len = segs[i].len;
		sw->client_id = client_id;
		sw->client_gen = hif->client_gen[client_id];
		sw->map_type = segs[i].map_type ? segs[i].map_type : PFE_TX_MAP_SINGLE;
		sw->is_last = last;

		writel((u32)segs[i].dma, &desc->data);
		writel(0, &desc->status);

		if (i == 0) {
			first_desc = desc;
			first_ctrl = ctrl;
		} else {
			wmb();
			writel(ctrl, &desc->ctrl);
		}

		tts = (tts + 1) & (hif->TxRingSize - 1);
	}

	/* Make all SG descriptors visible before arming descriptor 0. */
	wmb();
	writel(first_ctrl, &first_desc->ctrl);
	/*
	 * On ARM Cortex-A9 (LS1024A), writel() orders writes before the store
	 * but not after it; flush descriptor 0 to coherent DRAM before kicking
	 * the TX DMA MMIO control register.
	 */
	wmb();

	WRITE_ONCE(hif->Txtosend, tts);
	WRITE_ONCE(hif->TxAvail, hif->TxAvail - nr_descs);
	hif->client_tx_pending[client_id] += nr_descs;
	hif_tx_dma_start();

	return 0;
}

void hif_process_client_req(struct pfe_hif *hif, int req, int data1)
{
	unsigned long flags;
	int id = data1;

	if (id < 0 || id >= HIF_CLIENTS_MAX)
		return;

	switch (req) {
	case REQUEST_CL_REGISTER:
		spin_lock_bh(&hif->tx_lock);
		set_bit(id, &hif->client_active);
		spin_unlock_bh(&hif->tx_lock);
		break;

	case REQUEST_CL_UNREGISTER:
		spin_lock_bh(&hif->tx_lock);
		clear_bit(id, &hif->client_active);
		hif->client_gen[id]++;
		spin_unlock_bh(&hif->tx_lock);

		spin_lock_irqsave(&hif->irq_lock, flags);
		clear_bit(id, &hif->tx_irq_clients);
		if (likely(hif->started) && !hif->tx_irq_clients)
			writel(readl_relaxed(HIF_INT_ENABLE) & ~HIF_TXPKT_INT,
			       HIF_INT_ENABLE);
		spin_unlock_irqrestore(&hif->irq_lock, flags);
		break;

	default:
		break;
	}
}

void pfe_hif_request_tx_irq(struct pfe_hif *hif, unsigned int client_id)
{
	unsigned long flags;

	if (client_id >= HIF_CLIENTS_MAX)
		return;

	spin_lock_irqsave(&hif->irq_lock, flags);
	set_bit(client_id, &hif->tx_irq_clients);
	if (likely(hif->started)) {
		u32 int_enable = readl_relaxed(HIF_INT_ENABLE);
		/*
		 * Only unmask HIF_TXPKT_INT immediately if NAPI is idle; when
		 * NAPI is active, pfe_hif_rx_poll() will apply
		 * hif_active_int_mask() upon napi_complete_done().
		 */
		if (int_enable & HIF_RXPKT_INT)
			writel(int_enable | HIF_TXPKT_INT, HIF_INT_ENABLE);
	}
	spin_unlock_irqrestore(&hif->irq_lock, flags);
}

void pfe_hif_release_tx_irq(struct pfe_hif *hif, unsigned int client_id)
{
	unsigned long flags;

	if (client_id >= HIF_CLIENTS_MAX)
		return;

	spin_lock_irqsave(&hif->irq_lock, flags);
	clear_bit(client_id, &hif->tx_irq_clients);
	if (likely(hif->started) && !hif->tx_irq_clients)
		writel(readl_relaxed(HIF_INT_ENABLE) & ~HIF_TXPKT_INT,
		       HIF_INT_ENABLE);
	spin_unlock_irqrestore(&hif->irq_lock, flags);
}

static int pfe_hif_rx_poll(struct napi_struct *napi, int budget)
{
	struct pfe_hif *hif = container_of(napi, struct pfe_hif, napi);
	struct pfe_tx_done_batch tx_batch;
	unsigned long flags;
	int work_done, tx_done;

	WRITE_ONCE(hif->napi_counters[NAPI_POLL_COUNT],
		   READ_ONCE(hif->napi_counters[NAPI_POLL_COUNT]) + 1);

	work_done = pfe_hif_rx_process(hif, budget);
	tx_done = hif_tx_done_process(hif, TX_FREE_MAX_COUNT, &tx_batch);
	pfe_tx_dispatch_batch(hif, &tx_batch);

	/* Keep polling if TX reclaim hit its per-poll cap and budget allows. */
	if (tx_done >= TX_FREE_MAX_COUNT && budget > 0)
		work_done = budget;

	if (work_done < budget) {
		if (napi_complete_done(napi, work_done)) {
			spin_lock_irqsave(&hif->irq_lock, flags);
			if (likely(hif->started))
				writel((readl_relaxed(HIF_INT_ENABLE) &
					~HIF_INT_ALL_MASK) |
				       hif_active_int_mask(hif),
				       HIF_INT_ENABLE);
			spin_unlock_irqrestore(&hif->irq_lock, flags);
		}
	} else {
		WRITE_ONCE(hif->napi_counters[NAPI_FULL_BUDGET_COUNT],
			   READ_ONCE(hif->napi_counters[NAPI_FULL_BUDGET_COUNT]) + 1);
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
	struct pfe_hif *hif = dev_id;
	u32 int_status, int_enable, active;

	(void)irq;
	spin_lock(&hif->irq_lock);
	int_status = readl_relaxed(HIF_INT_SRC);
	int_enable = readl_relaxed(HIF_INT_ENABLE);
	active = int_status & int_enable & HIF_INT_ALL_MASK;
	if (!active) {
		spin_unlock(&hif->irq_lock);
		return IRQ_NONE;
	}

	writel(active, HIF_INT_SRC);
	writel(int_enable & ~HIF_INT_ALL_MASK, HIF_INT_ENABLE);
	spin_unlock(&hif->irq_lock);

	if (active & HIF_TXPKT_INT)
		WRITE_ONCE(hif->tx_irq_count, READ_ONCE(hif->tx_irq_count) + 1);

	if (napi_schedule_prep(&hif->napi)) {
		WRITE_ONCE(hif->napi_counters[NAPI_SCHED_COUNT],
			   READ_ONCE(hif->napi_counters[NAPI_SCHED_COUNT]) + 1);
		__napi_schedule(&hif->napi);
	}

	return IRQ_HANDLED;
}

int pfe_hif_init(struct pfe *pfe)
{
	struct pfe_hif *hif = &pfe->hif;
	unsigned long flags;
	int err;

	hif->dev = pfe->dev;
	hif->irq = pfe->irq;
	spin_lock_init(&hif->tx_lock);
	spin_lock_init(&hif->irq_lock);

	err = pfe_hif_alloc_descr(hif);
	if (err)
		return err;

	err = pfe_hif_init_buffers(hif);
	if (err) {
		dev_err(hif->dev, "%s: failed to initialize buffer descriptors\n", __func__);
		goto err_free_descr;
	}

	/*
	 * HIF's NAPI instance is shared by all future client net_devices
	 * (GEM0-2), not owned by any single one of them -- needs its own
	 * carrier net_device. alloc_netdev_dummy() is the current public
	 * replacement for init_dummy_netdev().
	 */
	hif->dummy_dev = alloc_netdev_dummy(0);
	if (!hif->dummy_dev) {
		err = -ENOMEM;
		goto err_free_bufs;
	}

	netif_napi_add(hif->dummy_dev, &hif->napi, pfe_hif_rx_poll);

	hif_init();
	gpi_enable(HGPI_BASE_ADDR);
	spin_lock_irqsave(&hif->irq_lock, flags);
	hif->started = 0;
	writel(readl_relaxed(HIF_INT_ENABLE) & ~HIF_INT_ALL_MASK,
	       HIF_INT_ENABLE);
	spin_unlock_irqrestore(&hif->irq_lock, flags);

	err = devm_request_irq(pfe->dev, hif->irq, hif_isr, 0, "pfe_hif", hif);
	if (err) {
		dev_err(hif->dev, "%s: failed to request hif irq %d: %d\n",
			__func__, hif->irq, err);
		goto err_del_napi;
	}

	if (pfe->wol_irq > 0) {
		err = devm_request_irq(pfe->dev, pfe->wol_irq, wol_isr, 0,
				       "pfe_wol", hif);
		if (err) {
			dev_err(hif->dev, "%s: failed to request wol irq %d: %d\n",
				__func__, pfe->wol_irq, err);
			goto err_free_hif_irq;
		}
	}

	napi_enable(&hif->napi);
	hif_rx_enable();
	hif_tx_enable();
	spin_lock_irqsave(&hif->irq_lock, flags);
	hif->started = 1;
	writel((readl_relaxed(HIF_INT_ENABLE) & ~HIF_INT_ALL_MASK) |
	       hif_active_int_mask(hif), HIF_INT_ENABLE);
	spin_unlock_irqrestore(&hif->irq_lock, flags);
	return 0;

err_free_hif_irq:
	devm_free_irq(pfe->dev, hif->irq, hif);
err_del_napi:
	netif_napi_del(&hif->napi);
	free_netdev(hif->dummy_dev);
	hif->dummy_dev = NULL;
err_free_bufs:
	pfe_hif_release_buffers(hif);
err_free_descr:
	pfe_hif_free_descr(hif);
	return err;
}

void pfe_hif_exit(struct pfe *pfe)
{
	struct pfe_hif *hif = &pfe->hif;
	unsigned long flags;

	spin_lock_irqsave(&hif->irq_lock, flags);
	hif->started = 0;
	writel(readl_relaxed(HIF_INT_ENABLE) & ~HIF_INT_ALL_MASK,
	       HIF_INT_ENABLE);
	spin_unlock_irqrestore(&hif->irq_lock, flags);

	gpi_disable(HGPI_BASE_ADDR);
	hif_rx_disable();
	hif_tx_disable();
	/* Allow any in-flight AXI/AHB DMA bursts on LS1024A to quiesce. */
	usleep_range(100, 200);
	devm_free_irq(pfe->dev, hif->irq, hif);
	if (pfe->wol_irq > 0)
		devm_free_irq(pfe->dev, pfe->wol_irq, hif);

	napi_disable(&hif->napi);
	netif_napi_del(&hif->napi);
	if (hif->dummy_dev) {
		free_netdev(hif->dummy_dev);
		hif->dummy_dev = NULL;
	}

	pfe_hif_release_buffers(hif);
	pfe_hif_release_tx_buffers(hif);
	pfe_hif_free_descr(hif);
}
