// SPDX-License-Identifier: GPL-2.0
/*
 * PFE HIF (Host Interface) DMA ring and NAPI rx/tx management.
 * Ported from LS1024A vendor PFE driver (3.2.26) to Linux 6.18.
 */

#include <linux/bitops.h>
#include <linux/dma-mapping.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/kernel.h>
#include <linux/netdevice.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/spinlock.h>

#include "pfe_mod.h"
#include "pfe_hif.h"
#include "pfe_hif_lib.h"

#define HIF_INT_MASK	(HIF_INT | HIF_RXPKT_INT | HIF_TXPKT_INT)

static int pfe_hif_alloc_descr(struct pfe_hif *hif)
{
	void *addr;
	dma_addr_t dma_addr;

	addr = dma_alloc_coherent(hif->dev,
				  HIF_RX_DESC_NT * sizeof(struct hif_desc) +
				  HIF_TX_DESC_NT * sizeof(struct hif_desc),
				  &dma_addr, GFP_KERNEL);
	if (!addr) {
		dev_err(hif->dev, "%s: failed to allocate buffer descriptors\n", __func__);
		return -ENOMEM;
	}

	if (unlikely(upper_32_bits(dma_addr))) {
		dev_err(hif->dev, "%s: descriptor ring DMA address %pad exceeds 32 bits\n",
			__func__, &dma_addr);
		dma_free_coherent(hif->dev,
				  HIF_RX_DESC_NT * sizeof(struct hif_desc) +
				  HIF_TX_DESC_NT * sizeof(struct hif_desc),
				  addr, dma_addr);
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
			  hif->RxRingSize * sizeof(struct hif_desc) +
			  hif->TxRingSize * sizeof(struct hif_desc),
			  hif->descr_baseaddr_v, hif->descr_baseaddr_p);
	hif->descr_baseaddr_v = NULL;
	hif->descr_baseaddr_p = 0;
	hif->RxBase = NULL;
	hif->TxBase = NULL;
}

void pfe_hif_desc_dump(struct pfe_hif *hif)
{
	struct hif_desc *desc;
	u32 desc_p;
	int i;

	if (!hif->RxBase || !hif->TxBase)
		return;

	desc = hif->RxBase;
	desc_p = (u32)hif->descr_baseaddr_p;
	dev_info(hif->dev, "HIF Rx desc base %p physical %#x\n", desc, desc_p);
	for (i = 0; i < hif->RxRingSize; i++, desc++) {
		dev_info(hif->dev, "rx[%d]: status=%08x ctrl=%08x data=%08x next=%08x\n",
			 i, readl(&desc->status), readl(&desc->ctrl),
			 readl(&desc->data), readl(&desc->next));
	}

	desc = hif->TxBase;
	desc_p = (u32)(hif->descr_baseaddr_p +
		       hif->RxRingSize * sizeof(struct hif_desc));
	dev_info(hif->dev, "HIF Tx desc base %p physical %#x\n", desc, desc_p);
	for (i = 0; i < hif->TxRingSize; i++, desc++) {
		dev_info(hif->dev, "tx[%d]: status=%08x ctrl=%08x data=%08x next=%08x\n",
			 i, readl(&desc->status), readl(&desc->ctrl),
			 readl(&desc->data), readl(&desc->next));
	}
}

/*
 * Release RX buffers still held in the HIF ring and unmap any active
 * DMA mappings. Must be called only after DMA and interrupts are stopped.
 */
static void pfe_hif_release_buffers(struct pfe_hif *hif)
{
	struct hif_desc *desc;
	void *buf;
	int i;

	if (!hif->RxBase)
		return;

	for (i = 0; i < hif->RxRingSize; i++) {
		desc = hif->RxBase + i;
		buf = hif->rx_buf_addr[i];
		if (buf) {
			pfe_hif_buf_unmap(hif->dev, buf);
			pfe_hif_buf_free(hif->dev, buf);
			hif->rx_buf_addr[i] = NULL;
		}
		writel(0, &desc->data);
		writel(0, &desc->status);
		writel(0, &desc->ctrl);
	}
}

/*
 * Initialize RX and TX descriptor rings from pre-allocated shared-memory
 * RX buffers and program HIF BDP base registers.
 */
static int pfe_hif_init_buffers(struct pfe_hif *hif)
{
	struct hif_shm *shm = hif->shm;
	struct hif_desc *desc, *first_desc_p;
	dma_addr_t dma;
	void *buf;
	int i;

	if (!shm || shm->rx_buf_pool_cnt < hif->RxRingSize)
		return -ENOMEM;

	hif->RxBase = hif->descr_baseaddr_v;
	memset(hif->RxBase, 0, hif->RxRingSize * sizeof(struct hif_desc));

	first_desc_p = (struct hif_desc *)(uintptr_t)hif->descr_baseaddr_p;

	for (i = 0; i < hif->RxRingSize; i++) {
		desc = hif->RxBase + i;
		buf = (void *)shm->rx_buf_pool[i];
		if (!buf)
			goto err;

		dma = pfe_hif_buf_map(hif->dev, buf);
		if (dma_mapping_error(hif->dev, dma))
			goto err;

		shm->rx_buf_pool[i] = NULL;
		hif->rx_buf_addr[i] = buf;

		writel((u32)dma, &desc->data);
		writel(0, &desc->status);
		wmb();
		writel(BD_CTRL_PKT_INT_EN | BD_CTRL_LIFM | BD_CTRL_DIR |
		       BD_CTRL_DESC_EN | BD_BUF_LEN(pfe_pkt_size), &desc->ctrl);
		writel((u32)(uintptr_t)(first_desc_p + i + 1), &desc->next);
	}

	/* Close the RX descriptor ring loop back to descriptor 0. */
	writel((u32)(uintptr_t)first_desc_p, &hif->RxBase[hif->RxRingSize - 1].next);
	WRITE_ONCE(hif->RxtocleanIndex, 0);
	writel((u32)(uintptr_t)first_desc_p, HIF_RX_BDP_ADDR);

	hif->TxBase = hif->RxBase + hif->RxRingSize;
	first_desc_p = (struct hif_desc *)((uintptr_t)hif->descr_baseaddr_p +
					   hif->RxRingSize * sizeof(struct hif_desc));
	memset(hif->TxBase, 0, hif->TxRingSize * sizeof(struct hif_desc));
	memset(hif->tx_sw_queue, 0, sizeof(hif->tx_sw_queue));

	for (i = 0; i < hif->TxRingSize; i++) {
		desc = hif->TxBase + i;
		writel((u32)(uintptr_t)(first_desc_p + i + 1), &desc->next);
		writel(0, &desc->ctrl);
		writel(0, &desc->status);
	}

	/* Close the TX descriptor ring loop back to descriptor 0. */
	writel((u32)(uintptr_t)first_desc_p, &hif->TxBase[hif->TxRingSize - 1].next);
	WRITE_ONCE(hif->TxAvail, hif->TxRingSize);
	WRITE_ONCE(hif->Txtosend, 0);
	WRITE_ONCE(hif->Txtoclean, 0);
	writel((u32)(uintptr_t)first_desc_p, HIF_TX_BDP_ADDR);

	return 0;

err:
	pfe_hif_release_buffers(hif);
	return -ENOMEM;
}

static void *pfe_hif_rx_alloc_replacement(struct device *dev)
{
	void *buf = pfe_hif_spare_buf_get();

	if (!buf)
		buf = pfe_hif_buf_alloc(dev);

	return buf;
}

/*
 * Enqueue a received packet buffer into the client RX queue and return a
 * replacement buffer for the HIF RX descriptor ring, or NULL if the client
 * queue is full or no replacement buffer could be allocated/mapped.
 */
static void *client_put_rxpacket(struct hif_rx_queue *queue,
				 void *pkt, u32 len, u32 flags, u32 client_ctrl,
				 struct device *dev)
{
	struct rx_queue_desc *desc;
	void *free_pkt;
	dma_addr_t dma;
	u32 widx;

	if (!queue->base || !queue->size)
		return NULL;

	widx = queue->write_idx;
	desc = queue->base + widx;

	/* CL_DESC_OWN set = HIF owns the slot; clear = client has not consumed it yet. */
	if (!(READ_ONCE(desc->ctrl) & CL_DESC_OWN))
		return NULL;

	free_pkt = pfe_hif_rx_alloc_replacement(dev);
	if (!free_pkt)
		return NULL;

	dma = pfe_hif_buf_map(dev, free_pkt);
	if (dma_mapping_error(dev, dma)) {
		pfe_hif_spare_buf_put(free_pkt);
		return NULL;
	}

	desc->data = pkt;
	desc->client_ctrl = client_ctrl;
	/* Pairs with smp_rmb() in hif_lib_receive_pkt(). */
	smp_wmb();
	WRITE_ONCE(desc->ctrl, CL_DESC_BUF_LEN(len) | flags);
	WRITE_ONCE(queue->write_idx, (widx + 1) & (queue->size - 1));

	return free_pkt;
}

/*
 * Process completed RX descriptors from the HIF ring up to @budget.
 * Records client queues needing EVENT_RX_PKT_IND in @rx_ind so the caller
 * can indicate clients after releasing hif->lock.
 * Caller must hold hif->lock (may be temporarily dropped on client-full retry).
 */
static int pfe_hif_rx_process(struct pfe_hif *hif, int budget,
			      u16 rx_ind[HIF_CLIENTS_MAX])
{
	struct hif_desc *desc;
	struct hif_hdr *pkt_hdr;
	struct hif_rx_queue *queue;
	void *pkt_hdr_ptr, *free_buf;
	dma_addr_t dma;
	u32 ctrl, client_ctrl;
	int rtc, len, rx_processed = 0;
	int i, q;
	bool retried_full;

	rtc = hif->RxtocleanIndex;

	while (rx_processed < budget) {
		u8 cid, qno;

		desc = hif->RxBase + rtc;
		ctrl = readl(&desc->ctrl);
		if (ctrl & BD_CTRL_DESC_EN)
			break;

		len = BD_BUF_LEN(ctrl);
		pkt_hdr_ptr = hif->rx_buf_addr[rtc];

		if (unlikely(!pkt_hdr_ptr)) {
			free_buf = pfe_hif_rx_alloc_replacement(hif->dev);
			if (!free_buf)
				break;
			goto rearm_desc;
		}

		/* Unmap before CPU reads header/payload so cache is invalidated. */
		pfe_hif_buf_unmap(hif->dev, pkt_hdr_ptr);

		if (unlikely(len < sizeof(*pkt_hdr))) {
			free_buf = pkt_hdr_ptr;
			goto drop_rearm;
		}

		pkt_hdr = (struct hif_hdr *)pkt_hdr_ptr;
		cid = pkt_hdr->client_id;
		qno = pkt_hdr->qNo;

		if (unlikely(cid >= HIF_CLIENTS_MAX ||
			     qno >= hif->client[cid].rx_qn ||
			     !test_bit(cid, &hif->client_status))) {
			free_buf = pkt_hdr_ptr;
			goto drop_rearm;
		}

		client_ctrl = ((u32)pkt_hdr->client_ctrl1 << 16) | pkt_hdr->client_ctrl;
		retried_full = false;

retry_put:
		queue = &hif->client[cid].rx_q[qno];
		free_buf = client_put_rxpacket(queue, pkt_hdr_ptr, len,
					       CL_DESC_FIRST | CL_DESC_LAST,
					       client_ctrl, hif->dev);
		if (!free_buf) {
			if (!retried_full) {
				retried_full = true;
				WRITE_ONCE(hif->napi_counters[NAPI_CLIENT_FULL_COUNT],
					   READ_ONCE(hif->napi_counters[NAPI_CLIENT_FULL_COUNT]) + 1);
				spin_unlock_bh(&hif->lock);
				hif_lib_indicate_client(cid, EVENT_RX_PKT_IND, qno);
				spin_lock_bh(&hif->lock);
				if (unlikely(!test_bit(cid, &hif->client_status) ||
					     qno >= hif->client[cid].rx_qn)) {
					free_buf = pkt_hdr_ptr;
					goto drop_rearm;
				}
				goto retry_put;
			}
			free_buf = pkt_hdr_ptr;
			goto drop_rearm;
		}

		WRITE_ONCE(hif->napi_counters[NAPI_PACKET_COUNT],
			   READ_ONCE(hif->napi_counters[NAPI_PACKET_COUNT]) + 1);
		goto rearm_desc;

drop_rearm:
		dma = pfe_hif_buf_map(hif->dev, free_buf);
		if (unlikely(dma_mapping_error(hif->dev, dma))) {
			/* Avoid trapping the ring on an unmapped descriptor. */
			pfe_hif_spare_buf_put(free_buf);
			hif->rx_buf_addr[rtc] = NULL;
			writel(0, &desc->data);
			writel(0, &desc->status);
			wmb();
			writel(0, &desc->ctrl);
			rtc = (rtc + 1) & (hif->RxRingSize - 1);
			rx_processed++;
			WRITE_ONCE(hif->napi_counters[NAPI_DESC_COUNT],
				   READ_ONCE(hif->napi_counters[NAPI_DESC_COUNT]) + 1);
			continue;
		}
		goto program_desc;

rearm_desc:
		dma = pfe_hif_buf_dma(free_buf);
		if (unlikely(dma_mapping_error(hif->dev, dma))) {
			dma = pfe_hif_buf_map(hif->dev, free_buf);
			if (unlikely(dma_mapping_error(hif->dev, dma))) {
				pfe_hif_spare_buf_put(free_buf);
				hif->rx_buf_addr[rtc] = NULL;
				writel(0, &desc->data);
				writel(0, &desc->status);
				wmb();
				writel(0, &desc->ctrl);
				rtc = (rtc + 1) & (hif->RxRingSize - 1);
				rx_processed++;
				WRITE_ONCE(hif->napi_counters[NAPI_DESC_COUNT],
					   READ_ONCE(hif->napi_counters[NAPI_DESC_COUNT]) + 1);
				continue;
			}
		}

program_desc:
		hif->rx_buf_addr[rtc] = free_buf;
		writel((u32)dma, &desc->data);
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

	for (i = 0; i < HIF_CLIENTS_MAX; i++) {
		if (!test_bit(i, &hif->client_status))
			continue;

		for (q = 0; q < hif->client[i].rx_qn; q++) {
			struct hif_rx_queue *rxq = &hif->client[i].rx_q[q];
			u32 prev_idx;

			if (!rxq->base || !rxq->size)
				continue;

			prev_idx = (rxq->write_idx - 1) & (rxq->size - 1);
			if (!(READ_ONCE(rxq->base[prev_idx].ctrl) & CL_DESC_OWN))
				rx_ind[i] |= BIT(q);
		}
	}

	return rx_processed;
}

/*
 * Acknowledge completed descriptors in the client TX queue so
 * hif_lib_tx_get_next_complete() can reclaim the associated sk_buff.
 * Caller must hold hif->tx_lock.
 */
static void pfe_hif_ack_client_tx_desc(struct pfe_hif *hif, u8 client_id, u8 q_no)
{
	struct hif_tx_queue *txq;
	struct tx_queue_desc *cl_desc;
	u32 c_ctrl;

	if (client_id >= HIF_CLIENTS_MAX || q_no >= HIF_CLIENT_QUEUES_MAX)
		return;

	txq = &hif->client[client_id].tx_q[q_no];
	if (!txq->base || !txq->size)
		return;

	cl_desc = txq->base + txq->ack_idx;
	c_ctrl = READ_ONCE(cl_desc->ctrl);
	if (c_ctrl & CL_DESC_OWN)
		WRITE_ONCE(cl_desc->ctrl, c_ctrl & ~CL_DESC_OWN);

	txq->ack_idx = (txq->ack_idx + 1) & (txq->size - 1);
}

/*
 * Reclaim up to @count completed TX descriptors from the HIF ring and
 * unmap associated DMA buffers. Caller must hold hif->tx_lock.
 */
void __hif_tx_done_process(struct pfe_hif *hif, int count)
{
	struct hif_desc *desc;
	struct hif_desc_sw *sw;
	u32 ctrl;
	int ttc, tx_processed = 0;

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

		pfe_hif_ack_client_tx_desc(hif, sw->client_id, sw->q_no);

		if (sw->orphaned_skb) {
			dev_consume_skb_any(sw->orphaned_skb);
			sw->orphaned_skb = NULL;
		}

		sw->data = 0;
		sw->len = 0;
		sw->map_type = PFE_TX_MAP_NONE;
		sw->is_last = false;

		writel(0, &desc->ctrl);
		writel(0, &desc->status);

		ttc = (ttc + 1) & (hif->TxRingSize - 1);
		WRITE_ONCE(hif->TxAvail, hif->TxAvail + 1);
		tx_processed++;
	}

	WRITE_ONCE(hif->Txtoclean, ttc);
}

/*
 * Notify clients requesting TXDONE interrupts once descriptors have been
 * acknowledged by __hif_tx_done_process(). Must be called WITHOUT holding
 * hif->tx_lock or hif->lock so client event handlers can safely acquire
 * tx_clean_lock -> hif->tx_lock without lock inversion or self-deadlock.
 */
void pfe_tx_do_cleanup(struct pfe_hif *hif)
{
	u16 tx_ind[HIF_CLIENTS_MAX] = { 0 };
	unsigned long flags;
	int i, q;

	spin_lock_bh(&hif->tx_lock);
	for (i = 0; i < HIF_CLIENTS_MAX; i++) {
		bool want_irq;

		if (!test_bit(i, &hif->client_status))
			continue;

		spin_lock_irqsave(&hif->irq_lock, flags);
		want_irq = test_bit(i, &hif->tx_irq_clients);
		spin_unlock_irqrestore(&hif->irq_lock, flags);
		if (!want_irq)
			continue;

		for (q = 0; q < hif->client[i].tx_qn; q++) {
			struct hif_tx_queue *txq = &hif->client[i].tx_q[q];

			if (!txq->base || !txq->size)
				continue;

			tx_ind[i] |= BIT(q);
		}
	}
	spin_unlock_bh(&hif->tx_lock);

	for (i = 0; i < HIF_CLIENTS_MAX; i++) {
		unsigned long mask = tx_ind[i];

		for_each_set_bit(q, &mask, HIF_CLIENT_QUEUES_MAX)
			hif_lib_indicate_client(i, EVENT_TXDONE_IND, q);
	}
}

/*
 * Enqueue pre-mapped SG segments (head already mapped by
 * hif_lib_xmit_pkt_sg()) into the HIF TX ring. Caller must hold hif->tx_lock.
 */
int __hif_xmit_pkt_sg(struct pfe_hif *hif, unsigned int client_id, unsigned int q_no,
		      const struct pfe_tx_sg_seg *segs, unsigned int nr_descs)
{
	struct hif_tx_queue *txq;
	struct hif_desc *desc;
	struct hif_desc_sw *sw;
	u32 tts;
	unsigned int i;

	if (unlikely(!segs || nr_descs == 0 || client_id >= HIF_CLIENTS_MAX ||
		     q_no >= hif->client[client_id].tx_qn))
		return -EINVAL;

	txq = &hif->client[client_id].tx_q[q_no];
	if (unlikely(!txq->base || !txq->size))
		return -EINVAL;

	if (unlikely(hif->TxAvail < nr_descs))
		return -EBUSY;

	for (i = 0; i < nr_descs; i++) {
		if (unlikely(upper_32_bits(segs[i].dma))) {
			WARN_ON_ONCE(1);
			return -EIO;
		}
	}

	tts = hif->Txtosend;

	for (i = 0; i < nr_descs; i++) {
		bool last = (i == nr_descs - 1);
		u32 ctrl = BD_CTRL_PKT_INT_EN | BD_CTRL_DIR | BD_CTRL_DESC_EN |
			   BD_BUF_LEN(segs[i].len);

		if (last)
			ctrl |= BD_CTRL_LIFM;

		desc = hif->TxBase + tts;
		sw = &hif->tx_sw_queue[tts];

		sw->data = segs[i].dma;
		sw->orphaned_skb = NULL;
		sw->len = segs[i].len;
		sw->client_id = client_id;
		sw->q_no = q_no;
		sw->map_type = segs[i].map_type ? segs[i].map_type : PFE_TX_MAP_SINGLE;
		sw->is_last = last;

		writel((u32)segs[i].dma, &desc->data);
		writel(0, &desc->status);
		wmb();
		writel(ctrl, &desc->ctrl);

		tts = (tts + 1) & (hif->TxRingSize - 1);
	}

	WRITE_ONCE(hif->Txtosend, tts);
	WRITE_ONCE(hif->TxAvail, hif->TxAvail - nr_descs);

	hif_tx_dma_start();

	return 0;
}

/*
 * Orphan any in-flight client TX descriptors on interface teardown so HIF TX
 * completion reclaims skbs without touching the client queue afterward.
 * Caller must hold hif->tx_lock.
 */
void pfe_hif_tx_orphan_client(struct pfe_hif *hif, unsigned int client_id,
			      struct hif_client_tx_queue *cl_q)
{
	u32 idx, in_flight, i;

	if (client_id >= HIF_CLIENTS_MAX || !cl_q || !cl_q->base || !cl_q->size)
		return;

	in_flight = min_t(u32, READ_ONCE(cl_q->tx_pending), cl_q->size);
	idx = cl_q->read_idx;

	while (in_flight-- > 0) {
		struct tx_queue_desc *cdesc = cl_q->base + idx;
		u32 c_ctrl = READ_ONCE(cdesc->ctrl);
		struct sk_buff *skb = cdesc->data;

		if (skb && (CL_DESC_GET_FLAGS(c_ctrl) & HIF_DATA_VALID)) {
			u32 tx_in_flight = hif->TxRingSize - hif->TxAvail;
			u32 s_idx = hif->Txtoclean;

			/*
			 * Attach orphaned_skb to the packet's last (LIFM) HIF
			 * descriptor so it is freed only after all SG fragments
			 * have finished DMA and been unmapped.
			 */
			for (i = 0; i < tx_in_flight; i++) {
				struct hif_desc_sw *sw = &hif->tx_sw_queue[s_idx];

				if (sw->client_id == client_id && sw->is_last &&
				    !sw->orphaned_skb) {
					sw->orphaned_skb = skb;
					skb = NULL;
					break;
				}
				s_idx = (s_idx + 1) & (hif->TxRingSize - 1);
			}

			if (skb)
				dev_consume_skb_any(skb);
		}

		cdesc->data = NULL;
		WRITE_ONCE(cdesc->ctrl, 0);
		idx = (idx + 1) & (cl_q->size - 1);
	}

	cl_q->read_idx = idx;
	WRITE_ONCE(cl_q->tx_pending, 0);
}

/*
 * Handle client registration/unregistration requests from hif_lib.
 */
void hif_process_client_req(struct pfe_hif *hif, int req, int data1, int data2)
{
	struct hif_client_shm *client_shm;
	struct hif_client_s *lib_client;
	unsigned long flags;
	int id = data1;
	int q;

	(void)data2;

	if (id < 0 || id >= HIF_CLIENTS_MAX)
		return;

	switch (req) {
	case REQUEST_CL_REGISTER:
		if (!hif->shm)
			return;
		client_shm = &hif->shm->client[id];
		lib_client = READ_ONCE(g_pfe->hif_client[id]);

		spin_lock_bh(&hif->lock);
		spin_lock_bh(&hif->tx_lock);
		hif->client[id].rx_qn = CLIENT_CTRL_RX_Q_CNT(client_shm->ctrl);
		hif->client[id].tx_qn = CLIENT_CTRL_TX_Q_CNT(client_shm->ctrl);

		for (q = 0; q < hif->client[id].rx_qn && q < HIF_CLIENT_QUEUES_MAX; q++) {
			struct rx_queue_desc *rbase =
				(lib_client && lib_client->rx_q[q].base) ?
				lib_client->rx_q[q].base :
				(struct rx_queue_desc *)(uintptr_t)client_shm->rx_qbase +
				q * client_shm->rx_qsize;

			hif->client[id].rx_q[q].base = rbase;
			hif->client[id].rx_q[q].size = client_shm->rx_qsize;
			hif->client[id].rx_q[q].write_idx = 0;
		}

		for (q = 0; q < hif->client[id].tx_qn && q < HIF_CLIENT_QUEUES_MAX; q++) {
			struct tx_queue_desc *tbase =
				(lib_client && lib_client->tx_q[q].base) ?
				lib_client->tx_q[q].base :
				(struct tx_queue_desc *)(uintptr_t)client_shm->tx_qbase +
				q * client_shm->tx_qsize;

			hif->client[id].tx_q[q].base = tbase;
			hif->client[id].tx_q[q].size = client_shm->tx_qsize;
			hif->client[id].tx_q[q].ack_idx = 0;
		}

		set_bit(id, &hif->client_status);
		spin_unlock_bh(&hif->tx_lock);
		spin_unlock_bh(&hif->lock);
		break;

	case REQUEST_CL_UNREGISTER:
		spin_lock_bh(&hif->lock);
		spin_lock_bh(&hif->tx_lock);
		clear_bit(id, &hif->client_status);
		memset(&hif->client[id], 0, sizeof(hif->client[id]));
		spin_unlock_bh(&hif->tx_lock);
		spin_unlock_bh(&hif->lock);

		spin_lock_irqsave(&hif->irq_lock, flags);
		clear_bit(id, &hif->tx_irq_clients);
		spin_unlock_irqrestore(&hif->irq_lock, flags);
		break;

	default:
		break;
	}
}

void pfe_hif_request_tx_irq(struct pfe_hif *hif, unsigned int client_id)
{
	unsigned long flags;

	if (client_id < HIF_CLIENTS_MAX) {
		spin_lock_irqsave(&hif->irq_lock, flags);
		set_bit(client_id, &hif->tx_irq_clients);
		spin_unlock_irqrestore(&hif->irq_lock, flags);
	}
}

void pfe_hif_release_tx_irq(struct pfe_hif *hif, unsigned int client_id)
{
	unsigned long flags;

	if (client_id < HIF_CLIENTS_MAX) {
		spin_lock_irqsave(&hif->irq_lock, flags);
		clear_bit(client_id, &hif->tx_irq_clients);
		spin_unlock_irqrestore(&hif->irq_lock, flags);
	}
}

/*
 * NAPI poll routine servicing RX descriptors and TX completions.
 */
static int pfe_hif_rx_poll(struct napi_struct *napi, int budget)
{
	struct pfe_hif *hif = container_of(napi, struct pfe_hif, napi);
	u16 rx_ind[HIF_CLIENTS_MAX] = { 0 };
	unsigned long flags;
	int work_done, i, q;

	WRITE_ONCE(hif->napi_counters[NAPI_POLL_COUNT],
		   READ_ONCE(hif->napi_counters[NAPI_POLL_COUNT]) + 1);

	spin_lock_bh(&hif->lock);
	work_done = pfe_hif_rx_process(hif, budget, rx_ind);
	spin_unlock_bh(&hif->lock);

	for (i = 0; i < HIF_CLIENTS_MAX; i++) {
		unsigned long mask = rx_ind[i];

		for_each_set_bit(q, &mask, HIF_CLIENT_QUEUES_MAX)
			hif_lib_indicate_client(i, EVENT_RX_PKT_IND, q);
	}

	spin_lock_bh(&hif->tx_lock);
	__hif_tx_done_process(hif, TX_FREE_MAX_COUNT);
	spin_unlock_bh(&hif->tx_lock);

	pfe_tx_do_cleanup(hif);

	if (work_done < budget) {
		if (napi_complete_done(napi, work_done)) {
			spin_lock_irqsave(&hif->irq_lock, flags);
			writel_relaxed(readl_relaxed(HIF_INT_ENABLE) | HIF_INT_MASK,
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
	active = int_status & int_enable & HIF_INT_MASK;
	if (!active) {
		spin_unlock(&hif->irq_lock);
		return IRQ_NONE;
	}

	/* Ack active HIF interrupts before masking so edge/level status clears. */
	writel_relaxed(active, HIF_INT_SRC);
	writel_relaxed(int_enable & ~HIF_INT_MASK, HIF_INT_ENABLE);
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
	spin_lock_init(&hif->lock);
	spin_lock_init(&hif->irq_lock);

	err = pfe_hif_alloc_descr(hif);
	if (err)
		return err;

	err = pfe_hif_init_buffers(hif);
	if (err) {
		dev_err(hif->dev, "%s: failed to initialize buffer descriptors\n", __func__);
		goto err_free_descr;
	}

	hif->dummy_dev = alloc_netdev_dummy(0);
	if (!hif->dummy_dev) {
		err = -ENOMEM;
		goto err_free_bufs;
	}

	netif_napi_add(hif->dummy_dev, &hif->napi, pfe_hif_rx_poll);

	hif_init();

	spin_lock_irqsave(&hif->irq_lock, flags);
	writel_relaxed(readl_relaxed(HIF_INT_ENABLE) & ~HIF_INT_MASK, HIF_INT_ENABLE);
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
	writel_relaxed(readl_relaxed(HIF_INT_ENABLE) | HIF_INT_MASK, HIF_INT_ENABLE);
	spin_unlock_irqrestore(&hif->irq_lock, flags);

	hif->started = 1;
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

	hif->started = 0;

	spin_lock_irqsave(&hif->irq_lock, flags);
	writel_relaxed(readl_relaxed(HIF_INT_ENABLE) & ~HIF_INT_MASK, HIF_INT_ENABLE);
	spin_unlock_irqrestore(&hif->irq_lock, flags);

	hif_rx_disable();
	hif_tx_disable();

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
	pfe_hif_free_descr(hif);
}
