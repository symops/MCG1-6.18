// SPDX-License-Identifier: GPL-2.0
/*
 * PFE net_device / MDIO / PHY and zero-copy RX / SG TX driver for GEM0
 * on NXP/Mindspeed LS1024A (Linux 6.18).
 *
 * Architecture notes:
 *  - GEM0 uses the shared HIF DMA TX/RX ring and centralized NAPI poll
 *    (struct pfe_hif.napi) demultiplexing frames by hif_hdr.client_id.
 *  - RX uses page_pool fragments wrapped into sk_buffs via build_skb() +
 *    skb_mark_for_recycle() for zero-copy page recycling across NAPI polls,
 *    working alongside toe_mode=1 (CLASS_TOE in CLASS_ROUTE_MULTI) configured
 *    in pfe_hw_init() and HIF_CTRL_RX_CHECKSUMMED.
 *  - TX maps linear headroom (with prepended 6-byte struct hif_hdr) plus
 *    paged skb frags directly into scatter-gather HIF descriptors, using BQL
 *    and HIF_TXPKT_INT on-demand unmasking when the ring runs low.
 *  - EGPI1 and HGPI are initialized via gpi_init() in pfe_hw_init();
 *    pfe_eth_start()/pfe_eth_stop() toggle EGPI1 and EMAC1 enable/disable.
 */

#include <linux/bitops.h>
#include <linux/brcmphy.h>
#include <linux/clk.h>
#include <linux/delay.h>
#include <linux/dma-mapping.h>
#include <linux/ethtool.h>
#include <linux/etherdevice.h>
#include <linux/if_vlan.h>
#include <linux/init.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/mii.h>
#include <linux/moduleparam.h>
#include <linux/netdevice.h>
#include <linux/of.h>
#include <linux/of_mdio.h>
#include <linux/of_net.h>
#include <linux/phy.h>
#include <linux/skbuff.h>
#include <linux/string.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/unaligned.h>
#include <net/gso.h>
#include <net/page_pool/helpers.h>

#include "pfe_eth.h"
#include "pfe_hw_lib.h"
#include "pfe_mod.h"

#define HIF_GEMAC_TMUQ_BASE			6
#define PFE_PHY_SHD_RGMII_MODE_VENDOR_VAL	0x08c

/* PHY ID mask used for OUI/model comparison (linux/phy.h dropped it). */
#define PFE_PHY_ID_MASK		0xfffffff0U

struct pfe_mdio_priv {
	void __iomem *EMAC_baseaddr;
	int mdc_div;
};

static struct pfe_mdio_priv pfe_mdio_priv;
static struct mii_bus *pfe_mii_bus;
static struct net_device *pfe_gem0_netdev;

/*
 * Restore Broadcom BCM54612E shadow registers (LED1/LED3 link-speed mapping,
 * RGMII RX/TX clock skew, and interrupt mask) after phylib soft-reset.
 */
static void pfe_phy_restore_led_mode(struct phy_device *phydev)
{
	u16 leds1 = BCM54XX_SHD_LEDS1_LED1(BCM_LED_SRC_LINKSPD1) |
		    BCM54XX_SHD_LEDS1_LED3(BCM_LED_SRC_LINKSPD2);
	int rc;

	if (!phydev || (phydev->phy_id & PFE_PHY_ID_MASK) != PHY_ID_BCM54612E)
		return;

	rc = phy_write(phydev, MII_BCM54XX_SHD,
		       MII_BCM54XX_SHD_WRITE | MII_BCM54XX_SHD_VAL(BCM54XX_SHD_LEDS1) |
		       MII_BCM54XX_SHD_DATA(leds1));
	if (rc < 0)
		phydev_warn(phydev, "failed to write PHY LEDS1 shadow: %d\n", rc);
	rc = phy_modify(phydev, MII_BCM54XX_ECR, MII_BCM54XX_ECR_IM, 0);
	if (rc < 0)
		phydev_warn(phydev, "failed to update PHY ECR: %d\n", rc);
	rc = phy_write(phydev, MII_BCM54XX_SHD,
		       MII_BCM54XX_SHD_WRITE | MII_BCM54XX_SHD_VAL(BCM54XX_SHD_RGMII_MODE) |
		       MII_BCM54XX_SHD_DATA(PFE_PHY_SHD_RGMII_MODE_VENDOR_VAL));
	if (rc < 0)
		phydev_warn(phydev, "failed to write PHY RGMII mode shadow: %d\n", rc);
}

static int pfe_phy_bcm54612e_fixup(struct phy_device *phydev)
{
	if (!pfe_mii_bus || phydev->mdio.bus != pfe_mii_bus)
		return 0;

	phydev->dev_flags |= PHY_BRCM_RX_REFCLK_UNUSED;
	return 0;
}

static int pfe_mdio_wait_idle(void __iomem *emac_base)
{
	u32 val;

	return readl_poll_timeout(emac_base + EMAC_NETWORK_STATUS,
				  val, val & EMAC_PHY_IDLE,
				  10, EMAC_MDIO_TIMEOUT * 10);
}

static int pfe_eth_mdio_read(struct mii_bus *bus, int mii_id, int regnum)
{
	struct pfe_mdio_priv *mpriv = bus->priv;
	u32 write_data;

	if (pfe_mdio_wait_idle(mpriv->EMAC_baseaddr))
		return -ETIMEDOUT;

	/* Clause 22 read frame: ST=01, OP=10, PHYAD, REGAD, TA=10 */
	write_data = 0x60020000 | ((mii_id & 0x1F) << 23) | ((regnum & 0x1F) << 18);
	writel(write_data, mpriv->EMAC_baseaddr + EMAC_PHY_MANAGEMENT);

	if (pfe_mdio_wait_idle(mpriv->EMAC_baseaddr))
		return -ETIMEDOUT;

	return readl(mpriv->EMAC_baseaddr + EMAC_PHY_MANAGEMENT) & 0xFFFF;
}

static int pfe_eth_mdio_write(struct mii_bus *bus, int mii_id, int regnum, u16 value)
{
	struct pfe_mdio_priv *mpriv = bus->priv;
	u32 write_data;

	if (pfe_mdio_wait_idle(mpriv->EMAC_baseaddr))
		return -ETIMEDOUT;

	/* Clause 22 write frame: ST=01, OP=01, PHYAD, REGAD, TA=10, DATA */
	write_data = 0x50020000 | ((mii_id & 0x1F) << 23) | ((regnum & 0x1F) << 18) | value;
	writel(write_data, mpriv->EMAC_baseaddr + EMAC_PHY_MANAGEMENT);

	return pfe_mdio_wait_idle(mpriv->EMAC_baseaddr);
}

/*
 * Register the MDIO bus wired through EMAC1 (GEM0).
 * Requires an explicit 'mdio' child node in Device Tree.
 */
static int pfe_eth_mdio_init(struct pfe *pfe, struct device_node *pfe_np)
{
	struct device_node *mdio_np;
	struct mii_bus *bus;
	u32 net_ctrl;
	int rc;

	mdio_np = of_get_child_by_name(pfe_np, "mdio");
	if (!mdio_np) {
		dev_err(pfe->dev, "missing required 'mdio' child node under %pOF\n", pfe_np);
		return -ENODEV;
	}
	if (!of_device_is_available(mdio_np)) {
		of_node_put(mdio_np);
		return -ENODEV;
	}

	pfe_mdio_priv.EMAC_baseaddr = EMAC1_BASE_ADDR;
	pfe_mdio_priv.mdc_div = 96;
	gemac_set_mdc_div(pfe_mdio_priv.EMAC_baseaddr, pfe_mdio_priv.mdc_div);
	net_ctrl = readl(pfe_mdio_priv.EMAC_baseaddr + EMAC_NETWORK_CONTROL);
	writel(net_ctrl | EMAC_MDIO_EN,
	       pfe_mdio_priv.EMAC_baseaddr + EMAC_NETWORK_CONTROL);

	bus = mdiobus_alloc();
	if (!bus) {
		of_node_put(mdio_np);
		return -ENOMEM;
	}

	bus->name = "pfe_mdio";
	snprintf(bus->id, MII_BUS_ID_SIZE, "ls1024a-pfe-mdio");
	bus->read = pfe_eth_mdio_read;
	bus->write = pfe_eth_mdio_write;
	bus->priv = &pfe_mdio_priv;
	bus->phy_mask = 0;
	bus->parent = pfe->dev;

	pfe_mii_bus = bus;
	rc = phy_register_fixup_for_uid(PHY_ID_BCM54612E, PFE_PHY_ID_MASK,
					pfe_phy_bcm54612e_fixup);
	if (rc)
		dev_warn(pfe->dev, "failed to register BCM54612E PHY fixup: %d\n", rc);

	rc = of_mdiobus_register(bus, mdio_np);
	of_node_put(mdio_np);
	if (rc) {
		dev_err(pfe->dev, "of_mdiobus_register() failed: %d\n", rc);
		phy_unregister_fixup_for_uid(PHY_ID_BCM54612E, PFE_PHY_ID_MASK);
		pfe_mii_bus = NULL;
		mdiobus_free(bus);
		return rc;
	}

	return 0;
}

static void pfe_eth_mdio_exit(void)
{
	if (!pfe_mii_bus)
		return;

	mdiobus_unregister(pfe_mii_bus);
	phy_unregister_fixup_for_uid(PHY_ID_BCM54612E, PFE_PHY_ID_MASK);
	mdiobus_free(pfe_mii_bus);
	pfe_mii_bus = NULL;
}

/*
 * Synchronize EMAC speed, duplex, and RGMII TX clock rate with phylib state.
 * Note: clk_set_rate() may sleep, so clock reconfiguration is performed outside
 * the priv->lock spinlock before enabling GEMAC.
 */
static void pfe_eth_adjust_link(struct net_device *dev)
{
	struct pfe_eth_priv_s *priv = netdev_priv(dev);
	struct phy_device *phydev = priv->phydev;
	unsigned long flags;
	bool status_change = false;
	bool need_enable = false;
	int speed = SPEED_UNKNOWN;
	int link = 0;

	if (!phydev)
		return;

	spin_lock_irqsave(&priv->lock, flags);
	if (phydev->link) {
		if (priv->oldduplex != phydev->duplex ||
		    priv->oldspeed != phydev->speed ||
		    !priv->oldlink) {
			MAC_SPEED mac_speed = SPEED_1000M;
			int mac_duplex = (phydev->duplex == DUPLEX_FULL) ?
					 DUP_FULL : DUP_HALF;

			if (phydev->speed == SPEED_10)
				mac_speed = SPEED_10M;
			else if (phydev->speed == SPEED_100)
				mac_speed = SPEED_100M;

			gemac_set_speed(priv->EMAC_baseaddr, mac_speed);
			gemac_set_duplex(priv->EMAC_baseaddr, mac_duplex);
			if (!priv->oldlink)
				need_enable = true;

			priv->oldduplex = phydev->duplex;
			priv->oldspeed = phydev->speed;
			priv->oldlink = 1;
			speed = phydev->speed;
			link = 1;
			status_change = true;
		}
	} else if (priv->oldlink) {
		/* Stop GEMAC on link-down so frames are not passed while link is down. */
		gemac_disable(priv->EMAC_baseaddr);
		priv->oldlink = 0;
		priv->oldspeed = SPEED_UNKNOWN;
		priv->oldduplex = DUPLEX_UNKNOWN;
		status_change = true;
	}
	spin_unlock_irqrestore(&priv->lock, flags);

	if (!status_change)
		return;

	if (link && !IS_ERR_OR_NULL(priv->pfe->clk_gem_tx) &&
	    phy_interface_mode_is_rgmii(priv->phy_mode)) {
		unsigned long rate = 2500000;

		if (speed == SPEED_1000)
			rate = 125000000;
		else if (speed == SPEED_100)
			rate = 25000000;
		clk_set_rate(priv->pfe->clk_gem_tx, rate);
	}

	if (need_enable) {
		spin_lock_irqsave(&priv->lock, flags);
		if (priv->oldlink && !READ_ONCE(priv->closing))
			gemac_enable(priv->EMAC_baseaddr);
		spin_unlock_irqrestore(&priv->lock, flags);
	}

	if (link)
		pfe_phy_restore_led_mode(phydev);

	phy_print_status(phydev);
}

/*
 * Connects the PHY described by phy-handle. A missing phy-handle is not an
 * error worth warning about (it only means "link will stay down"), so it is
 * reported through @no_handle instead of an errno that of_phy_connect() could
 * also return -- otherwise a genuine connect failure would be logged as
 * "no phy-handle".
 */
static int pfe_phy_init(struct net_device *dev, bool *no_handle)
{
	struct pfe_eth_priv_s *priv = netdev_priv(dev);
	struct device_node *phy_np;
	struct phy_device *phydev;

	*no_handle = false;
	priv->oldlink = 0;
	priv->oldspeed = SPEED_UNKNOWN;
	priv->oldduplex = DUPLEX_UNKNOWN;

	phy_np = of_parse_phandle(priv->of_node, "phy-handle", 0);
	if (!phy_np) {
		*no_handle = true;
		return -ENODEV;
	}

	phydev = of_phy_connect(dev, phy_np, &pfe_eth_adjust_link,
				0, priv->phy_mode);
	of_node_put(phy_np);
	if (!phydev)
		return -ENODEV;

	priv->phydev = phydev;
	phy_attached_info(phydev);
	phy_start(phydev);
	return 0;
}

static void pfe_phy_exit(struct net_device *dev)
{
	struct pfe_eth_priv_s *priv = netdev_priv(dev);

	if (!priv->phydev)
		return;

	phy_stop(priv->phydev);
	phy_disconnect(priv->phydev);
	priv->phydev = NULL;
}

/*
 * Configure EMAC registers using the vendor GEMAC_CFG constants from emac.h
 * before enabling EGPI/EMAC packet RX/TX.
 */
static void pfe_gemac_init(struct pfe_eth_priv_s *priv)
{
	GEMAC_CFG cfg = {
		.mode = GMII,
		.speed = SPEED_1000M,
		.duplex = DUP_FULL,
	};

	lockdep_assert_held(&priv->lock);

	if (phy_interface_mode_is_rgmii(priv->phy_mode))
		cfg.mode = RGMII;
	else if (priv->phy_mode == PHY_INTERFACE_MODE_RMII)
		cfg.mode = RMII;
	else if (priv->phy_mode == PHY_INTERFACE_MODE_SGMII)
		cfg.mode = SGMII;
	else if (priv->phy_mode == PHY_INTERFACE_MODE_MII)
		cfg.mode = MII;

	gemac_set_config(priv->EMAC_baseaddr, &cfg);
	gemac_set_bus_width(priv->EMAC_baseaddr, 64);
	gemac_allow_broadcast(priv->EMAC_baseaddr);
	gemac_disable_copy_all(priv->EMAC_baseaddr);
	gemac_disable_fcs_rx(priv->EMAC_baseaddr);
	gemac_enable_1536_rx(priv->EMAC_baseaddr);
}

/* EGPI is initialized by gpi_init() in pfe_hw_init(); enable it here on open. */
static void pfe_eth_start(struct pfe_eth_priv_s *priv)
{
	gpi_enable(priv->GPI_baseaddr);
}

static void pfe_eth_stop(struct pfe_eth_priv_s *priv)
{
	unsigned long flags;

	spin_lock_irqsave(&priv->lock, flags);
	gemac_disable(priv->EMAC_baseaddr);
	priv->oldlink = 0;
	priv->oldspeed = SPEED_UNKNOWN;
	priv->oldduplex = DUPLEX_UNKNOWN;
	spin_unlock_irqrestore(&priv->lock, flags);
	gpi_disable(priv->GPI_baseaddr);
}

static void __pfe_eth_set_tx_irq_locked(struct pfe_eth_priv_s *priv, bool enable)
{
	lockdep_assert_held(&priv->tx_clean_lock);
	if (enable && !priv->tx_irq_requested) {
		pfe_hif_request_tx_irq(&priv->pfe->hif, PFE_CL_GEM0);
		priv->tx_irq_requested = true;
	} else if (!enable && priv->tx_irq_requested) {
		pfe_hif_release_tx_irq(&priv->pfe->hif, PFE_CL_GEM0);
		priv->tx_irq_requested = false;
	}
}

static void __pfe_eth_update_txq_locked(struct pfe_eth_priv_s *priv,
				      unsigned int stop_thres, bool force_stop,
				      bool apply_stop_logic)
{
	struct net_device *dev = priv->dev;
	struct netdev_queue *txq = netdev_get_tx_queue(dev, 0);
	unsigned int avail = hif_lib_tx_avail(&priv->client);

	lockdep_assert_held(&priv->tx_clean_lock);
	if (unlikely(priv->closing || !netif_running(dev)))
		return;

	if (unlikely(netif_queue_stopped(dev)) &&
	    avail >= priv->tx_wake_thres) {
		priv->tx_wake_thres = PFE_TX_WAKE_THRES;
		priv->sw_stats.tx_queue_wakes++;
		netif_wake_queue(dev);
	}

	if (apply_stop_logic) {
		unsigned int wake_thres = max_t(unsigned int, PFE_TX_WAKE_THRES,
						stop_thres);

		if (unlikely(avail < stop_thres) ||
		    (force_stop && avail < wake_thres)) {
			priv->tx_wake_thres = wake_thres;
			if (!netif_queue_stopped(dev)) {
				netif_stop_queue(dev);
				priv->sw_stats.tx_queue_stops++;
			}
			__pfe_eth_set_tx_irq_locked(priv, true);

			/*
			 * Re-check after unmasking TX IRQ so a completion that
			 * raced with enabling the IRQ cannot leave the queue
			 * wedged until tx_timeout.
			 */
			if (hif_lib_tx_avail(&priv->client) < wake_thres) {
				struct pfe_tx_done_batch recheck;

				hif_tx_done_process(&priv->pfe->hif,
						    TX_FREE_MAX_COUNT, &recheck);
				if (recheck.pkts && likely(priv->tx_wake_thres))
					netdev_completed_queue(dev, recheck.pkts,
							       recheck.bytes);
				avail = hif_lib_tx_avail(&priv->client);
			}

			if (unlikely(netif_queue_stopped(dev)) &&
			    avail >= priv->tx_wake_thres) {
				priv->tx_wake_thres = PFE_TX_WAKE_THRES;
				priv->sw_stats.tx_queue_wakes++;
				netif_wake_queue(dev);
			}
		} else if (unlikely(netif_xmit_stopped(txq))) {
			struct pfe_tx_done_batch recheck;

			__pfe_eth_set_tx_irq_locked(priv, true);
			/* A completion may have raced with the unmask. */
			hif_tx_done_process(&priv->pfe->hif, TX_FREE_MAX_COUNT,
					    &recheck);
			if (recheck.pkts && likely(priv->tx_wake_thres))
				netdev_completed_queue(dev, recheck.pkts,
						       recheck.bytes);
			avail = hif_lib_tx_avail(&priv->client);
			if (unlikely(netif_queue_stopped(dev)) &&
			    avail >= priv->tx_wake_thres) {
				priv->tx_wake_thres = PFE_TX_WAKE_THRES;
				priv->sw_stats.tx_queue_wakes++;
				netif_wake_queue(dev);
			}
		}
	}

	/*
	 * Keep the TX-completion IRQ armed while any frame is still in flight,
	 * not only while the queue is stopped. A unidirectional TX flow (e.g. a
	 * one-way UDP stream) never fills the ring enough to stop the queue and
	 * has no inbound traffic to drive NAPI, so otherwise the in-flight
	 * descriptors are never reclaimed: the skbs stay allocated, the socket
	 * send buffer fills and sendto() stalls (measured ~18 pps). NAPI
	 * coalescing bounds the resulting IRQ rate, and bidirectional flows
	 * (TCP) are unaffected since their inbound ACKs already take RX IRQs
	 * that drive the same reclaim.
	 */
	__pfe_eth_set_tx_irq_locked(priv, hif_lib_tx_pending(&priv->client) > 0);
}

/*
 * Reclaim completed TX descriptors from the HIF ring and update BQL/queue
 * state for GEM0 in a single flat pass under tx_clean_lock.
 */
static unsigned int pfe_eth_poll_tx(struct pfe_eth_priv_s *priv, int reap_count,
				    unsigned int stop_thres, bool force_stop,
				    bool apply_stop_logic)
{
	struct pfe_hif *hif = &priv->pfe->hif;
	struct pfe_tx_done_batch batch;

	spin_lock_bh(&priv->tx_clean_lock);
	if (unlikely(priv->closing || !netif_running(priv->dev))) {
		spin_unlock_bh(&priv->tx_clean_lock);
		return 0;
	}

	hif_tx_done_process(hif, reap_count, &batch);
	if (batch.pkts && likely(priv->tx_wake_thres))
		netdev_completed_queue(priv->dev, batch.pkts, batch.bytes);

	__pfe_eth_update_txq_locked(priv, stop_thres, force_stop,
				    apply_stop_logic);
	spin_unlock_bh(&priv->tx_clean_lock);

	return hif_lib_tx_avail(&priv->client);
}

static void pfe_eth_tx_done(void *data, unsigned int pkts, unsigned int bytes)
{
	struct pfe_eth_priv_s *priv = data;

	spin_lock_bh(&priv->tx_clean_lock);
	if (unlikely(priv->closing || !netif_running(priv->dev))) {
		spin_unlock_bh(&priv->tx_clean_lock);
		return;
	}
	if (pkts && likely(priv->tx_wake_thres))
		netdev_completed_queue(priv->dev, pkts, bytes);
	__pfe_eth_update_txq_locked(priv, 0, false, false);
	spin_unlock_bh(&priv->tx_clean_lock);
}

/*
 * Direct RX callback invoked from pfe_hif_rx_process() inside HIF NAPI poll.
 * Wraps the page_pool fragment via build_skb() + skb_mark_for_recycle() and
 * passes it to GRO.
 */
static void pfe_eth_rx_pkt(void *data, struct page *rx_page,
			   unsigned int rx_offset, unsigned int len,
			   unsigned int offset, u32 client_ctrl)
{
	struct pfe_eth_priv_s *priv = data;
	struct net_device *dev = priv->dev;
	void *buf_addr = page_address(rx_page) + rx_offset;
	struct sk_buff *skb;

	BUILD_BUG_ON(PFE_PKT_HEADROOM + PFE_PKT_SIZE +
		     SKB_DATA_ALIGN(sizeof(struct skb_shared_info)) > PFE_BUF_SIZE);
	BUILD_BUG_ON(PFE_RX_MAX_DMA_LEN +
		     SKB_DATA_ALIGN(sizeof(struct skb_shared_info)) > PFE_BUF_SIZE);

	if (unlikely(READ_ONCE(priv->closing) || !netif_running(dev) ||
		     len < ETH_HLEN || offset > PFE_RX_MAX_DMA_LEN ||
		     len > PFE_RX_MAX_DMA_LEN - offset)) {
		page_pool_put_full_page(priv->pfe->hif.rx_pool, rx_page, true);
		dev_core_stats_rx_dropped_inc(dev);
		return;
	}

	skb = build_skb(buf_addr, PFE_BUF_SIZE);
	if (unlikely(!skb)) {
		page_pool_put_full_page(priv->pfe->hif.rx_pool, rx_page, true);
		dev_core_stats_rx_dropped_inc(dev);
		return;
	}
	skb_mark_for_recycle(skb);
	skb_reserve(skb, offset);
	skb_put(skb, len);
	skb->dev = dev;
	skb->protocol = eth_type_trans(skb, dev);
	if ((dev->features & NETIF_F_RXCSUM) && (client_ctrl & HIF_CTRL_RX_CHECKSUMMED))
		skb->ip_summed = CHECKSUM_UNNECESSARY;
	else
		skb_checksum_none_assert(skb);
	dev_sw_netstats_rx_add(dev, len);
	napi_gro_receive(&priv->pfe->hif.napi, skb);
}

/*
 * Program the PFE Class PE DMEM port table so firmware associates incoming
 * frames on GEM0 with interface index 0 and the primary MAC address.
 */
#define PHY_PORT_STRUCT_SIZE	16
#define PHY_PORT_ITF_INDEX_OFF	5
#define PHY_PORT_MAC_ADDR_OFF	8

static void pfe_eth_class_register_port(struct pfe_eth_priv_s *priv)
{
	unsigned long base;
	u8 mac_padded[8] = { 0 };
	int id;

	if (!priv->pfe->class_phy_port_dmem)
		return;
	base = priv->pfe->class_phy_port_dmem;
	memcpy(mac_padded, priv->dev->dev_addr, ETH_ALEN);
	mac_padded[ETH_ALEN] = 0;
	for (id = CLASS0_ID; id <= CLASS_MAX_ID; id++) {
		pe_dmem_write(id, 0, base + PHY_PORT_ITF_INDEX_OFF, 1);
		pe_dmem_memcpy_to32(id, base + PHY_PORT_MAC_ADDR_OFF,
				    mac_padded, sizeof(mac_padded));
	}
}

static void pfe_eth_apply_rxcsum_feature_locked(struct pfe_eth_priv_s *priv,
						netdev_features_t features)
{
	lockdep_assert_held(&priv->lock);
	if (features & NETIF_F_RXCSUM)
		gemac_enable_rx_checksum_offload(priv->EMAC_baseaddr);
	else
		gemac_disable_rx_checksum_offload(priv->EMAC_baseaddr);
}

static void pfe_eth_apply_rxcsum_feature(struct pfe_eth_priv_s *priv,
					 netdev_features_t features)
{
	unsigned long flags;

	spin_lock_irqsave(&priv->lock, flags);
	pfe_eth_apply_rxcsum_feature_locked(priv, features);
	spin_unlock_irqrestore(&priv->lock, flags);
}

static int pfe_eth_open(struct net_device *dev)
{
	struct pfe_eth_priv_s *priv = netdev_priv(dev);
	struct hif_client_s *client = &priv->client;
	unsigned long flags;
	MAC_ADDR addr;
	int rc;
	bool no_phy_handle;

	if (!is_valid_ether_addr(dev->dev_addr)) {
		netdev_err(dev, "invalid MAC address\n");
		return -EADDRNOTAVAIL;
	}

	memset(client, 0, sizeof(*client));
	client->id = PFE_CL_GEM0;
	client->tx_qn = EMAC_TXQ_CNT;
	client->rx_qn = EMAC_RXQ_CNT;
	client->tx_qsize = EMAC_TXQ_DEPTH;
	client->rx_qsize = EMAC_RXQ_DEPTH;
	client->priv = priv;
	client->pfe = priv->pfe;
	client->tx_clean_lock = &priv->tx_clean_lock;
	client->rx_pkt = pfe_eth_rx_pkt;
	client->tx_done = pfe_eth_tx_done;

	spin_lock_bh(&priv->tx_clean_lock);
	WRITE_ONCE(priv->closing, false);
	priv->tx_wake_thres = PFE_TX_WAKE_THRES;
	priv->tx_irq_requested = false;
	netdev_reset_queue(dev);
	spin_unlock_bh(&priv->tx_clean_lock);

	rc = hif_lib_client_register(client);
	if (rc) {
		netdev_err(dev, "hif_lib_client_register(GEM0) failed: %d\n", rc);
		spin_lock_bh(&priv->tx_clean_lock);
		WRITE_ONCE(priv->closing, true);
		spin_unlock_bh(&priv->tx_clean_lock);
		return rc;
	}

	addr.bottom = get_unaligned_le32(dev->dev_addr);
	addr.top = get_unaligned_le16(dev->dev_addr + 4);

	spin_lock_irqsave(&priv->lock, flags);
	pfe_gemac_init(priv);
	pfe_eth_apply_rxcsum_feature_locked(priv, dev->features);
	gemac_set_laddrN(priv->EMAC_baseaddr, &addr, 1);
	spin_unlock_irqrestore(&priv->lock, flags);

	pfe_eth_class_register_port(priv);
	pfe_eth_start(priv);

	rc = pfe_phy_init(dev, &no_phy_handle);
	if (no_phy_handle) {
		netdev_info(dev, "no phy-handle in DT -- link will stay down\n");
		netif_carrier_off(dev);
	} else if (rc) {
		netdev_warn(dev, "failed to connect PHY (%d) -- link will stay down\n",
			    rc);
		netif_carrier_off(dev);
	}

	netif_start_queue(dev);

	return 0;
}

static int pfe_eth_close(struct net_device *dev)
{
	struct pfe_eth_priv_s *priv = netdev_priv(dev);
	int retries = 100;

	/* Ensure a single max-SG packet can never deadlock stop/wake thresholds. */
	BUILD_BUG_ON(PFE_TX_STOP_THRES < PFE_TX_MAX_SG_DESCS);
	BUILD_BUG_ON(PFE_TX_WAKE_THRES < PFE_TX_STOP_THRES);

	spin_lock_bh(&priv->tx_clean_lock);
	WRITE_ONCE(priv->closing, true);
	__pfe_eth_set_tx_irq_locked(priv, false);
	spin_unlock_bh(&priv->tx_clean_lock);

	netif_tx_disable(dev);

	/*
	 * Drain in-flight TX while the PFE can still transmit: disabling
	 * GEMAC/EGPI first can leave the ring full until the drain times out.
	 */
	while (hif_lib_tx_pending(&priv->client) && retries-- > 0) {
		struct pfe_tx_done_batch batch;

		spin_lock_bh(&priv->tx_clean_lock);
		hif_tx_done_process(&priv->pfe->hif, HIF_TX_DESC_NT, &batch);
		if (batch.pkts && likely(priv->tx_wake_thres))
			netdev_completed_queue(dev, batch.pkts, batch.bytes);
		spin_unlock_bh(&priv->tx_clean_lock);

		if (!hif_lib_tx_pending(&priv->client))
			break;
		usleep_range(100, 200);
	}
	if (unlikely(hif_lib_tx_pending(&priv->client)))
		netdev_warn(dev, "closing with %u pending TX descriptors\n",
			    hif_lib_tx_pending(&priv->client));

	/*
	 * Stop and disconnect PHY BEFORE disabling GEMAC so phylib cannot run
	 * pfe_eth_adjust_link() concurrently and re-enable GEMAC during close.
	 */
	if (priv->phydev)
		pfe_phy_exit(dev);

	pfe_eth_stop(priv);

	/* Unregisters client, runs synchronize_rcu(), and calls napi_synchronize(). */
	hif_lib_client_unregister(&priv->client);

	spin_lock_bh(&priv->tx_clean_lock);
	priv->tx_wake_thres = 0;
	netdev_reset_queue(dev);
	spin_unlock_bh(&priv->tx_clean_lock);
	return 0;
}

static void pfe_eth_unmap_segs(struct device *dma_dev,
			       const struct pfe_tx_sg_seg *segs,
			       unsigned int count)
{
	unsigned int i;

	for (i = 0; i < count; i++) {
		if (segs[i].map_type == PFE_TX_MAP_SINGLE)
			dma_unmap_single(dma_dev, segs[i].dma, segs[i].len,
					 DMA_TO_DEVICE);
		else if (segs[i].map_type == PFE_TX_MAP_PAGE)
			dma_unmap_page(dma_dev, segs[i].dma, segs[i].len,
				       DMA_TO_DEVICE);
	}
}

/*
 * DMA-map the linear head (including the prepended struct hif_hdr) and any
 * paged skb fragments into @segs in a single pass.
 */
static int pfe_eth_map_skb(struct device *dma_dev,
			   const struct sk_buff *skb,
			   u8 *head_ptr, unsigned int head_len,
			   struct pfe_tx_sg_seg *segs,
			   unsigned int *nr_segs)
{
	unsigned int nr_frags = skb_shinfo(skb)->nr_frags;
	unsigned int count = 0;
	unsigned int rem = head_len;
	u8 *ptr = head_ptr;
	unsigned int i;

	while (rem > 0) {
		unsigned int chunk = min_t(unsigned int, rem, PFE_HIF_MAX_BD_LEN);

		if (unlikely(count >= PFE_TX_MAX_SG_DESCS)) {
			pfe_eth_unmap_segs(dma_dev, segs, count);
			return -E2BIG;
		}
		segs[count].dma = dma_map_single(dma_dev, ptr, chunk,
						 DMA_TO_DEVICE);
		if (unlikely(dma_mapping_error(dma_dev, segs[count].dma))) {
			pfe_eth_unmap_segs(dma_dev, segs, count);
			return -ENOMEM;
		}
		segs[count].len = chunk;
		segs[count].map_type = PFE_TX_MAP_SINGLE;
		segs[count].flags = 0;
		count++;
		ptr += chunk;
		rem -= chunk;
	}

	for (i = 0; i < nr_frags; i++) {
		const skb_frag_t *frag = &skb_shinfo(skb)->frags[i];
		unsigned int flen = skb_frag_size(frag);
		unsigned int off = 0;

		while (flen > 0) {
			unsigned int chunk = min_t(unsigned int, flen,
						   PFE_HIF_MAX_BD_LEN);

			if (unlikely(count >= PFE_TX_MAX_SG_DESCS)) {
				pfe_eth_unmap_segs(dma_dev, segs, count);
				return -E2BIG;
			}
			segs[count].dma =
				skb_frag_dma_map(dma_dev, frag, off,
						 chunk, DMA_TO_DEVICE);
			if (unlikely(dma_mapping_error(dma_dev,
						       segs[count].dma))) {
				pfe_eth_unmap_segs(dma_dev, segs, count);
				return -ENOMEM;
			}
			segs[count].len = chunk;
			segs[count].map_type = PFE_TX_MAP_PAGE;
			segs[count].flags = 0;
			count++;
			off += chunk;
			flen -= chunk;
		}
	}

	/* The last descriptor of a packet always terminates the frame. */
	if (likely(count))
		segs[count - 1].flags = PFE_TX_SEG_LIFM;

	*nr_segs = count;
	return 0;
}

/*
 * Upper bound on the descriptors a TCP GSO skb needs: two per segment (one
 * hif_tso_hdr plus one repeated Ethernet/IP/TCP header) and one payload piece
 * per segment, plus at most one extra piece wherever a segment boundary falls
 * inside a fragment.
 */
static unsigned int pfe_eth_tso_desc_bound(const struct sk_buff *skb)
{
	const struct skb_shared_info *sh = skb_shinfo(skb);
	unsigned int sh_len = skb_transport_offset(skb) + tcp_hdrlen(skb);
	unsigned int payload;
	unsigned int segs;

	if (unlikely(!sh->gso_size || skb->len <= sh_len))
		return ~0U;

	payload = skb->len - sh_len;
	segs = DIV_ROUND_UP(payload, sh->gso_size);
	if (segs > PFE_TSO_MAX_SEGS)
		return ~0U;

	return 3 * segs + sh->nr_frags;
}

/*
 * Build the descriptor plan for a TCP GSO skb that the PFE firmware can
 * segment itself: per segment a hif_tso_hdr descriptor, a repetition of the
 * Ethernet/IP/TCP header mapped only once, and the payload cut at the segment
 * boundary with LIFM on the descriptor that ends it.
 */
static int pfe_eth_build_tso(struct device *dma_dev, struct sk_buff *skb,
			     struct pfe_eth_priv_s *priv,
			     unsigned int *nr_segs, unsigned int *nr_tso,
			     unsigned int *wire_segs)
{
	struct pfe_tx_sg_seg *segs = priv->tx_segs;
	struct hif_tso_hdr *tso = priv->tx_tso;
	struct skb_shared_info *sh = skb_shinfo(skb);
	unsigned int sh_len = skb_transport_offset(skb) + tcp_hdrlen(skb);
	unsigned int l3l4_len = sh_len - skb_network_offset(skb);
	unsigned int tso_len_base = l3l4_len;
	unsigned int payload = skb->len - sh_len;
	unsigned int gso_size = sh->gso_size;
	unsigned int gso_segs = DIV_ROUND_UP(payload, gso_size);
	unsigned int lin_off = sh_len;
	unsigned int lin_left = skb_headlen(skb) - sh_len;
	unsigned int frag_idx = 0;
	unsigned int frag_off = 0;
	unsigned int frag_left = 0;
	unsigned int count = 0;
	unsigned int ntso = 0;
	unsigned int seq = ntohl(tcp_hdr(skb)->seq);
	unsigned int ip_id;
	dma_addr_t hdr_dma;
	u32 ctrl;
	unsigned int s;
	int rc = -EINVAL;

	*nr_segs = 0;
	*nr_tso = 0;
	*wire_segs = 0;

	if (unlikely(!payload || !gso_size || sh_len > skb_headlen(skb) ||
		     gso_segs > PFE_TSO_MAX_SEGS || skb->len > PFE_TSO_MAX_SIZE))
		return -EINVAL;
	if (unlikely(sh->gso_segs && sh->gso_segs != gso_segs))
		return -EINVAL;

	if (skb->protocol == htons(ETH_P_IP)) {
		ip_id = ntohs(ip_hdr(skb)->id);
		ctrl = HIF_CTRL_TX_CHECKSUM | HIF_CTRL_TX_TSO;
	} else if (skb->protocol == htons(ETH_P_IPV6)) {
		ip_id = 0;
		ctrl = HIF_CTRL_TX_CHECKSUM | HIF_CTRL_TX_TSO6;
		/*
		 * hif_tso_hdr.ip_len carries the L3 length and is correct as-is
		 * for IPv4, where ip.tot_len counts the IPv4 header. The IPv6
		 * analogue, ip6.payload_len, does not count the fixed 40-byte
		 * header (it does count extension headers), so pass the length
		 * from after that header. Requires the firmware to write the
		 * field verbatim into payload_len.
		 */
		tso_len_base = l3l4_len - sizeof(struct ipv6hdr);
	} else {
		return -EINVAL;
	}

	hdr_dma = dma_map_single(dma_dev, skb->data, sh_len, DMA_TO_DEVICE);
	if (unlikely(dma_mapping_error(dma_dev, hdr_dma)))
		return -ENOMEM;

	for (s = 0; s < gso_segs; s++) {
		unsigned int s_len = min_t(unsigned int, gso_size, payload);
		unsigned int rem;

		payload -= s_len;

		if (unlikely(count + 2 > PFE_TX_MAX_SG_DESCS))
			goto out;

		/* Per-segment header consumed by the PFE segmentation firmware. */
		segs[count].dma = 0;
		segs[count].len = sizeof(struct hif_tso_hdr);
		segs[count].map_type = PFE_TX_MAP_TSO_HDR;
		segs[count].flags = 0;
		count++;

		/*
		 * The last segment of the chain carries HIF_CTRL_TX_TSO_END, as
		 * the vendor driver does (pfe_tso(): "segment == gso_segs - 1").
		 * The firmware treats a segment without it as an intermediate one
		 * of a longer chain, which changes how the TCP flags of that
		 * segment are patched -- so omitting it is not a no-op.
		 */
		if (s == gso_segs - 1)
			ctrl |= HIF_CTRL_TX_TSO_END;

		tso[ntso].pkt_hdr.client_id = PFE_CL_GEM0;
		tso[ntso].pkt_hdr.qNo = PFE_ETH_TXQ;
		tso[ntso].pkt_hdr.client_ctrl = ctrl & 0xFFFF;
		tso[ntso].pkt_hdr.client_ctrl1 = ctrl >> 16;
		tso[ntso].ip_off = skb_network_offset(skb);
		tso[ntso].ip_id = ip_id;
		/*
		 * IPv4: ip.tot_len, counted from the network header. IPv6:
		 * ip6.payload_len, which excludes the fixed IPv6 header.
		 */
		tso[ntso].ip_len = tso_len_base + s_len;
		tso[ntso].tcp_off = skb_transport_offset(skb);
		tso[ntso].tcp_seq = seq;
		ntso++;

		/* Ethernet/IP/TCP header: mapped once, referenced per segment. */
		segs[count].dma = hdr_dma;
		segs[count].len = sh_len;
		segs[count].map_type = s ? PFE_TX_MAP_REUSE : PFE_TX_MAP_SINGLE;
		segs[count].flags = 0;
		count++;

		rem = s_len;
		while (rem) {
			unsigned int chunk;
			dma_addr_t dma;

			if (unlikely(count >= PFE_TX_MAX_SG_DESCS))
				goto out;

			if (lin_left) {
				chunk = min_t(unsigned int, rem, lin_left);
				dma = dma_map_single(dma_dev, skb->data + lin_off,
						     chunk, DMA_TO_DEVICE);
				if (unlikely(dma_mapping_error(dma_dev, dma))) {
					rc = -ENOMEM;
					goto out;
				}
				segs[count].map_type = PFE_TX_MAP_SINGLE;
				lin_off += chunk;
				lin_left -= chunk;
			} else {
				const skb_frag_t *frag;

				if (!frag_left) {
					if (unlikely(frag_idx >= sh->nr_frags))
						goto out;
					frag_left = skb_frag_size(&sh->frags[frag_idx]);
					frag_off = 0;
					if (unlikely(!frag_left)) {
						frag_idx++;
						continue;
					}
				}
				frag = &sh->frags[frag_idx];
				chunk = min_t(unsigned int, rem, frag_left);
				dma = skb_frag_dma_map(dma_dev, frag, frag_off,
						       chunk, DMA_TO_DEVICE);
				if (unlikely(dma_mapping_error(dma_dev, dma))) {
					rc = -ENOMEM;
					goto out;
				}
				segs[count].map_type = PFE_TX_MAP_PAGE;
				frag_off += chunk;
				frag_left -= chunk;
				if (!frag_left)
					frag_idx++;
			}

			segs[count].dma = dma;
			segs[count].len = chunk;
			rem -= chunk;
			segs[count].flags = rem ? 0 : PFE_TX_SEG_LIFM;
			count++;
		}

		seq += s_len;
		ip_id++;
	}

	*nr_segs = count;
	*nr_tso = ntso;
	*wire_segs = gso_segs;
	return 0;

out:
	*nr_segs = count;
	*nr_tso = ntso;
	return rc;
}

static netdev_tx_t pfe_eth_send_frame(struct sk_buff *skb, struct net_device *dev)
{
	struct pfe_eth_priv_s *priv = netdev_priv(dev);
	struct device *dma_dev = priv->pfe->hif.dev;
	struct pfe_tx_sg_seg *segs = priv->tx_segs;
	unsigned int nr_segs = 0;
	unsigned int pkt_len;
	unsigned int avail;
	u32 ctrl = 0;
	int rc;

	BUILD_BUG_ON(ETH_FRAME_LEN + VLAN_HLEN + sizeof(struct hif_hdr) >
		     PFE_HIF_MAX_BD_LEN);

	if (skb->ip_summed == CHECKSUM_PARTIAL)
		ctrl = HIF_CTRL_TX_CHECKSUM;

	if (skb_is_nonlinear(skb) && skb_has_frag_list(skb) &&
	    unlikely(skb_linearize(skb)))
		goto drop_skb;

	if (unlikely(eth_skb_pad(skb))) {
		dev_core_stats_tx_dropped_inc(dev);
		return NETDEV_TX_OK;
	}

	pkt_len = skb->len;
	if (skb_headlen(skb) < min_t(unsigned int, pkt_len, PFE_TX_MIN_HEADLEN) &&
	    unlikely(!pskb_may_pull(skb, min_t(unsigned int, pkt_len, PFE_TX_MIN_HEADLEN))))
		goto drop_skb;

	if (unlikely(skb_cow_head(skb, sizeof(struct hif_hdr)) < 0))
		goto drop_skb;

	hif_lib_prepare_hdr(skb->data, PFE_CL_GEM0, PFE_ETH_TXQ, ctrl);

	rc = pfe_eth_map_skb(dma_dev, skb,
			     skb->data - sizeof(struct hif_hdr),
			     skb_headlen(skb) + sizeof(struct hif_hdr),
			     segs, &nr_segs);
	if (unlikely(rc == -E2BIG)) {
		/*
		 * Too many SG segments for the ring. Linearize once and retry
		 * instead of silently dropping the frame.
		 */
		priv->sw_stats.tx_sg_linearized++;
		if (skb_linearize(skb))
			goto drop_skb;
		if (skb_cow_head(skb, sizeof(struct hif_hdr)) < 0)
			goto drop_skb;
		hif_lib_prepare_hdr(skb->data, PFE_CL_GEM0, PFE_ETH_TXQ, ctrl);
		rc = pfe_eth_map_skb(dma_dev, skb,
				     skb->data - sizeof(struct hif_hdr),
				     skb_headlen(skb) + sizeof(struct hif_hdr),
				     segs, &nr_segs);
	}
	if (unlikely(rc))
		goto drop_skb;

	avail = hif_lib_tx_avail(&priv->client);
	if (unlikely(avail < nr_segs))
		avail = pfe_eth_poll_tx(priv, HIF_TX_DESC_NT,
					max_t(unsigned int, PFE_TX_STOP_THRES, nr_segs),
					true, true);
	if (unlikely(avail < nr_segs)) {
		pfe_eth_unmap_segs(dma_dev, segs, nr_segs);
		priv->sw_stats.tx_busy_retries++;
		if (netif_queue_stopped(dev))
			return NETDEV_TX_BUSY;
		goto drop_skb;
	}

	rc = hif_lib_xmit_pkt_sg(&priv->client, segs, nr_segs, NULL, 0, skb, dev);
	if (unlikely(rc)) {
		pfe_eth_unmap_segs(dma_dev, segs, nr_segs);
		/* Never return NETDEV_TX_BUSY unless the queue is stopped. */
		if (rc == -EBUSY && netif_queue_stopped(dev)) {
			priv->sw_stats.tx_busy_retries++;
			return NETDEV_TX_BUSY;
		}
		goto drop_skb;
	}

	if (nr_segs > 1) {
		priv->sw_stats.tx_sg_pkts++;
		priv->sw_stats.tx_sg_frags += nr_segs - 1;
	}

	dev_sw_netstats_tx_add(dev, 1, pkt_len);
	/*
	 * Reclaim and unmask TX IRQ when ring space nears stop threshold OR
	 * when BQL (netdev_sent_queue) stopped the xmit queue.
	 */
	/*
	 * The third term arms the TX-completion IRQ for a one-way flow: such a
	 * flow never nears the stop threshold, so this is where the IRQ first
	 * gets armed (via __pfe_eth_update_txq_locked). Once armed the hint is
	 * true and the test short-circuits, so there is no per-packet lock on
	 * the hot path until the ring drains and the IRQ is released again.
	 */
	if (unlikely(hif_lib_tx_avail(&priv->client) < PFE_TX_STOP_THRES * 2 ||
		     netif_xmit_stopped(netdev_get_tx_queue(dev, 0)) ||
		     !READ_ONCE(priv->tx_irq_requested)))
		pfe_eth_poll_tx(priv, PFE_ETH_TX_FREE_MAX,
				PFE_TX_STOP_THRES, false, true);
	return NETDEV_TX_OK;

drop_skb:
	dev_kfree_skb_any(skb);
	dev_core_stats_tx_dropped_inc(dev);
	return NETDEV_TX_OK;
}

/*
 * Submit a prepared TSO plan. The descriptor count is known up front, so ring
 * space is checked before anything is handed to the HIF; on failure the plan is
 * unmapped and the skb dropped, never partially enqueued.
 */
static netdev_tx_t pfe_eth_submit_tso(struct pfe_eth_priv_s *priv,
				      struct sk_buff *skb,
				      unsigned int nr_segs,
				      unsigned int nr_tso,
				      unsigned int wire_segs,
				      struct net_device *dev)
{
	struct device *dma_dev = priv->pfe->hif.dev;
	struct pfe_tx_sg_seg *segs = priv->tx_segs;
	unsigned int avail;
	int rc;

	avail = hif_lib_tx_avail(&priv->client);
	if (unlikely(avail < nr_segs))
		avail = pfe_eth_poll_tx(priv, HIF_TX_DESC_NT,
					max_t(unsigned int, PFE_TX_STOP_THRES,
					      nr_segs), true, true);
	if (unlikely(avail < nr_segs)) {
		pfe_eth_unmap_segs(dma_dev, segs, nr_segs);
		priv->sw_stats.tx_tso_busy++;
		if (netif_queue_stopped(dev))
			return NETDEV_TX_BUSY;
		dev_kfree_skb_any(skb);
		dev_core_stats_tx_dropped_inc(dev);
		return NETDEV_TX_OK;
	}

	rc = hif_lib_xmit_pkt_sg(&priv->client, segs, nr_segs,
				 priv->tx_tso, nr_tso, skb, dev);
	if (unlikely(rc)) {
		pfe_eth_unmap_segs(dma_dev, segs, nr_segs);
		if (rc == -EBUSY && netif_queue_stopped(dev)) {
			priv->sw_stats.tx_busy_retries++;
			return NETDEV_TX_BUSY;
		}
		dev_kfree_skb_any(skb);
		dev_core_stats_tx_dropped_inc(dev);
		return NETDEV_TX_OK;
	}

	priv->sw_stats.tx_tso_pkts++;
	priv->sw_stats.tx_tso_segs += wire_segs;
	/* One skb became @wire_segs frames on the wire. */
	dev_sw_netstats_tx_add(dev, wire_segs, skb->len);

	if (unlikely(hif_lib_tx_avail(&priv->client) < PFE_TX_STOP_THRES * 2 ||
		     netif_xmit_stopped(netdev_get_tx_queue(dev, 0))))
		pfe_eth_poll_tx(priv, PFE_ETH_TX_FREE_MAX, PFE_TX_STOP_THRES,
				false, true);
	return NETDEV_TX_OK;
}

/*
 * Segment a GSO skb in software and send the pieces as ordinary frames. Used
 * for every packet the hardware TSO path cannot express, so enabling TSO never
 * changes what goes on the wire for those.
 */
static netdev_tx_t pfe_eth_send_gso_sw(struct sk_buff *skb,
				       struct net_device *dev)
{
	netdev_features_t features = dev->features & ~(NETIF_F_TSO | NETIF_F_TSO6);
	struct sk_buff *segs;
	struct sk_buff *next;

	segs = skb_gso_segment(skb, features);
	if (unlikely(IS_ERR(segs))) {
		dev_kfree_skb_any(skb);
		dev_core_stats_tx_dropped_inc(dev);
		return NETDEV_TX_OK;
	}
	if (!segs)
		return pfe_eth_send_frame(skb, dev);

	dev_kfree_skb_any(skb);
	while (segs) {
		next = segs->next;
		segs->next = NULL;
		pfe_eth_send_frame(segs, dev);
		segs = next;
	}
	return NETDEV_TX_OK;
}

/*
 * GSO entry point: hardware TSO when the PFE firmware can segment the packet
 * within the descriptor budget, otherwise software segmentation.
 */
static netdev_tx_t pfe_eth_send_gso(struct sk_buff *skb, struct net_device *dev)
{
	struct pfe_eth_priv_s *priv = netdev_priv(dev);
	struct device *dma_dev = priv->pfe->hif.dev;
	unsigned int nr_segs = 0;
	unsigned int nr_tso = 0;
	unsigned int wire_segs = 0;
	int rc;

	if (likely(skb_is_gso_tcp(skb) && !skb_has_frag_list(skb) &&
		   pfe_eth_tso_desc_bound(skb) <= PFE_TX_MAX_SG_DESCS)) {
		rc = pfe_eth_build_tso(dma_dev, skb, priv, &nr_segs, &nr_tso,
				       &wire_segs);
		if (likely(!rc))
			return pfe_eth_submit_tso(priv, skb, nr_segs, nr_tso,
						  wire_segs, dev);
		pfe_eth_unmap_segs(dma_dev, priv->tx_segs, nr_segs);
	}

	priv->sw_stats.tx_tso_sw_fallback++;
	return pfe_eth_send_gso_sw(skb, dev);
}

static netdev_tx_t pfe_eth_send_packet(struct sk_buff *skb,
				       struct net_device *dev)
{
	if (unlikely(skb_is_gso(skb)))
		return pfe_eth_send_gso(skb, dev);

	return pfe_eth_send_frame(skb, dev);
}

static void pfe_eth_tx_timeout(struct net_device *dev, unsigned int txqueue)
{
	struct pfe_eth_priv_s *priv = netdev_priv(dev);
	struct pfe_hif *hif = &priv->pfe->hif;

	(void)txqueue;
	priv->sw_stats.tx_timeouts++;
	netdev_warn(dev, "TX timeout (pending=%u avail=%u send=%u clean=%u)\n",
		    hif_lib_tx_pending(&priv->client), READ_ONCE(hif->TxAvail),
		    READ_ONCE(hif->Txtosend), READ_ONCE(hif->Txtoclean));
	pfe_eth_poll_tx(priv, HIF_TX_DESC_NT, 0, false, false);
	spin_lock_bh(&hif->tx_lock);
	hif_tx_dma_start();
	spin_unlock_bh(&hif->tx_lock);
	spin_lock_bh(&priv->tx_clean_lock);
	if (!priv->closing && netif_running(dev)) {
		__pfe_eth_update_txq_locked(priv, 0, false, false);
		if (hif_lib_tx_pending(&priv->client))
			__pfe_eth_set_tx_irq_locked(priv, true);
	}
	spin_unlock_bh(&priv->tx_clean_lock);
}

/*
 * Cadence GEMAC 64-bit MAC address hash function: XOR-folds the 48-bit
 * little-endian MAC address into a 6-bit hash bucket index (0..63).
 */
static unsigned int pfe_eth_get_hash(const u8 *addr)
{
	u64 val = get_unaligned_le32(addr) |
		  ((u64)get_unaligned_le16(addr + 4) << 32);
	unsigned int hash = 0;
	int i;

	for (i = 0; i < 8; i++) {
		hash ^= val & 0x3f;
		val >>= 6;
	}
	return hash;
}

static void pfe_eth_hash_add_addr(MAC_ADDR *hash_addr, const u8 *addr)
{
	unsigned int bit = pfe_eth_get_hash(addr);

	if (bit < 32)
		hash_addr->bottom |= BIT(bit);
	else
		hash_addr->top |= BIT(bit - 32);
}

/*
 * Program EMAC specific-address registers (slots 2..EMAC_SPEC_ADDR_MAX) and
 * the 64-bit multicast/unicast hash filter from netdev uc/mc address lists.
 * Slot 1 holds the primary dev->dev_addr.
 */
static void pfe_eth_set_multi(struct net_device *dev)
{
	struct pfe_eth_priv_s *priv = netdev_priv(dev);
	struct netdev_hw_addr *ha;
	MAC_ADDR hash_addr = { .bottom = 0, .top = 0 };
	MAC_ADDR spec_addr;
	MAC_ADDR zero_addr = { .bottom = 0, .top = 0 };
	unsigned long flags;
	bool uc_hash_needed = false;
	int programmed_uc = 0;
	int slot;

	spin_lock_irqsave(&priv->lock, flags);

	if (dev->flags & IFF_PROMISC)
		gemac_enable_copy_all(priv->EMAC_baseaddr);
	else
		gemac_disable_copy_all(priv->EMAC_baseaddr);

	netdev_for_each_uc_addr(ha, dev) {
		if (programmed_uc < EMAC_SPEC_ADDR_MAX - 1) {
			spec_addr.bottom = get_unaligned_le32(ha->addr);
			spec_addr.top = get_unaligned_le16(ha->addr + 4);
			gemac_set_laddrN(priv->EMAC_baseaddr, &spec_addr,
					 programmed_uc + 2);
			programmed_uc++;
		} else {
			pfe_eth_hash_add_addr(&hash_addr, ha->addr);
			uc_hash_needed = true;
		}
	}

	for (slot = programmed_uc + 2; slot <= EMAC_SPEC_ADDR_MAX; slot++)
		gemac_set_laddrN(priv->EMAC_baseaddr, &zero_addr, slot);

	if (dev->flags & IFF_ALLMULTI) {
		hash_addr.bottom = 0xFFFFFFFF;
		hash_addr.top = 0xFFFFFFFF;
		gemac_set_hash(priv->EMAC_baseaddr, &hash_addr);
		gemac_enable_multicast(priv->EMAC_baseaddr);
	} else if (netdev_mc_count(dev)) {
		netdev_for_each_mc_addr(ha, dev)
			pfe_eth_hash_add_addr(&hash_addr, ha->addr);
		gemac_set_hash(priv->EMAC_baseaddr, &hash_addr);
		gemac_enable_multicast(priv->EMAC_baseaddr);
	} else {
		gemac_set_hash(priv->EMAC_baseaddr, &hash_addr);
		gemac_disable_multicast(priv->EMAC_baseaddr);
	}

	if (uc_hash_needed)
		gemac_enable_unicast(priv->EMAC_baseaddr);
	else
		gemac_disable_unicast(priv->EMAC_baseaddr);

	spin_unlock_irqrestore(&priv->lock, flags);
}

static netdev_features_t pfe_eth_features_check(struct sk_buff *skb,
						struct net_device *dev,
						netdev_features_t features)
{
	(void)dev;

	/*
	 * The GEM TX checksum-offload engine wedges the EGPI egress path on
	 * UDP datagrams: the first host-transmitted UDP frame that carries a
	 * HIF_CTRL_TX_CHECKSUM request stalls the port, and no further frames
	 * (of any protocol) leave that GEM until the PFE is unbound/rebound.
	 * Confirmed on hardware 2026-12-03 with BOTH the stock vendor TMU
	 * firmware and the open-source TMU replacement, and with TSO disabled,
	 * so it is a GEM/EGPI checksum-engine limitation, not a TMU/firmware
	 * issue. TCP checksum offload and TSO are unaffected (verified: TCP at
	 * line rate, 12.7M frames, no stall; UDP stalls within a few hundred
	 * frames at any rate; UDP with tx-checksum offload off flows fine).
	 *
	 * Withdraw the checksum-offload features for UDP skbs so the stack
	 * computes the UDP checksum in software; ip_summed is then no longer
	 * CHECKSUM_PARTIAL and pfe_eth_send_packet() leaves HIF_CTRL_TX_CHECKSUM
	 * clear. A CHECKSUM_PARTIAL UDP frame is identified by
	 * csum_offset == offsetof(struct udphdr, check) (6), vs 16 for TCP;
	 * this needs no L3/L4 header walk and is correct for IPv4, IPv6 and
	 * VLAN-tagged frames alike.
	 */
	if (skb->ip_summed == CHECKSUM_PARTIAL &&
	    skb->csum_offset == offsetof(struct udphdr, check))
		features &= ~NETIF_F_CSUM_MASK;

	return vlan_features_check(skb, features);
}

static int pfe_eth_set_features(struct net_device *dev, netdev_features_t features)
{
	struct pfe_eth_priv_s *priv = netdev_priv(dev);

	if (!netif_running(dev))
		return 0;
	pfe_eth_apply_rxcsum_feature(priv, features);
	return 0;
}

static int pfe_eth_set_mac_address(struct net_device *dev, void *p)
{
	struct pfe_eth_priv_s *priv = netdev_priv(dev);
	unsigned long flags;
	MAC_ADDR addr;
	int rc;

	rc = eth_mac_addr(dev, p);
	if (rc)
		return rc;
	if (netif_running(dev)) {
		addr.bottom = get_unaligned_le32(dev->dev_addr);
		addr.top = get_unaligned_le16(dev->dev_addr + 4);
		spin_lock_irqsave(&priv->lock, flags);
		gemac_set_laddrN(priv->EMAC_baseaddr, &addr, 1);
		spin_unlock_irqrestore(&priv->lock, flags);
		pfe_eth_class_register_port(priv);
	}

	return 0;
}

static const struct net_device_ops pfe_netdev_ops = {
	.ndo_open = pfe_eth_open,
	.ndo_stop = pfe_eth_close,
	.ndo_start_xmit = pfe_eth_send_packet,
	.ndo_tx_timeout = pfe_eth_tx_timeout,
	.ndo_set_mac_address = pfe_eth_set_mac_address,
	.ndo_validate_addr = eth_validate_addr,
	.ndo_set_rx_mode = pfe_eth_set_multi,
	.ndo_features_check = pfe_eth_features_check,
	.ndo_set_features = pfe_eth_set_features,
	.ndo_eth_ioctl = phy_do_ioctl,
};

static const char pfe_ethtool_stat_names[][ETH_GSTRING_LEN] = {
	"tx_sg_pkts",
	"tx_sg_frags",
	"tx_sg_linearized",
	"tx_tso_pkts",
	"tx_tso_segs",
	"tx_tso_sw_fallback",
	"tx_tso_busy",
	"tx_queue_stops",
	"tx_queue_wakes",
	"tx_busy_retries",
	"tx_timeouts",
	"tx_ring_avail",
	"hif_tx_avail",
	"hif_tx_irq_count",
	"hif_napi_sched",
	"hif_napi_poll",
	"hif_napi_packets",
	"hif_napi_descs",
	"hif_napi_full_budget",
	"hif_napi_client_full",
};

static int pfe_ethtool_get_sset_count(struct net_device *dev, int sset)
{
	if (sset != ETH_SS_STATS)
		return -EOPNOTSUPP;

	return ARRAY_SIZE(pfe_ethtool_stat_names);
}

static void pfe_ethtool_get_strings(struct net_device *dev, u32 stringset, u8 *data)
{
	if (stringset == ETH_SS_STATS)
		memcpy(data, pfe_ethtool_stat_names,
		       sizeof(pfe_ethtool_stat_names));
}

static void pfe_ethtool_get_stats(struct net_device *dev,
				  struct ethtool_stats *stats, u64 *data)
{
	struct pfe_eth_priv_s *priv = netdev_priv(dev);
	struct pfe_hif *hif = &priv->pfe->hif;
	int i = 0;

	data[i++] = priv->sw_stats.tx_sg_pkts;
	data[i++] = priv->sw_stats.tx_sg_frags;
	data[i++] = priv->sw_stats.tx_sg_linearized;
	data[i++] = priv->sw_stats.tx_tso_pkts;
	data[i++] = priv->sw_stats.tx_tso_segs;
	data[i++] = priv->sw_stats.tx_tso_sw_fallback;
	data[i++] = priv->sw_stats.tx_tso_busy;
	data[i++] = priv->sw_stats.tx_queue_stops;
	data[i++] = priv->sw_stats.tx_queue_wakes;
	data[i++] = priv->sw_stats.tx_busy_retries;
	data[i++] = priv->sw_stats.tx_timeouts;
	data[i++] = hif_lib_tx_avail(&priv->client);
	data[i++] = READ_ONCE(hif->TxAvail);
	data[i++] = READ_ONCE(hif->tx_irq_count);
	data[i++] = hif->napi_counters[NAPI_SCHED_COUNT];
	data[i++] = hif->napi_counters[NAPI_POLL_COUNT];
	data[i++] = hif->napi_counters[NAPI_PACKET_COUNT];
	data[i++] = hif->napi_counters[NAPI_DESC_COUNT];
	data[i++] = hif->napi_counters[NAPI_FULL_BUDGET_COUNT];
	data[i++] = hif->napi_counters[NAPI_CLIENT_FULL_COUNT];
}

static void pfe_eth_get_wol(struct net_device *dev, struct ethtool_wolinfo *wol)
{
	memset(wol, 0, sizeof(*wol));
	if (dev->phydev)
		phy_ethtool_get_wol(dev->phydev, wol);
}

static int pfe_eth_set_wol(struct net_device *dev, struct ethtool_wolinfo *wol)
{
	int err;

	if (!dev->phydev)
		return -EOPNOTSUPP;

	err = phy_ethtool_set_wol(dev->phydev, wol);
	if (!err)
		device_set_wakeup_enable(&dev->dev, wol->wolopts != 0);

	return err;
}

static const struct ethtool_ops pfe_ethtool_ops = {
	.get_link = ethtool_op_get_link,
	.get_link_ksettings = phy_ethtool_get_link_ksettings,
	.set_link_ksettings = phy_ethtool_set_link_ksettings,
	.get_wol = pfe_eth_get_wol,
	.set_wol = pfe_eth_set_wol,
	.get_sset_count = pfe_ethtool_get_sset_count,
	.get_strings = pfe_ethtool_get_strings,
	.get_ethtool_stats = pfe_ethtool_get_stats,
};

static void pfe_eth_extphy_clk_release(void *data)
{
	struct clk *clk = data;

	clk_disable_unprepare(clk);
	clk_put(clk);
}

static u8 pfe_boot_mac0[ETH_ALEN];
static bool pfe_boot_mac0_valid;

static char pfe_boot_mac_param[64];
module_param_string(mac_addr, pfe_boot_mac_param, sizeof(pfe_boot_mac_param), 0444);
MODULE_PARM_DESC(mac_addr, "Initial MAC address for GEM0");

static void pfe_parse_mac_str(const char *str)
{
	pfe_boot_mac0_valid = false;
	if (!str || !*str)
		return;
	if (mac_pton(str, pfe_boot_mac0) && is_valid_ether_addr(pfe_boot_mac0))
		pfe_boot_mac0_valid = true;
}

#ifndef MODULE
static int __init pfe_mac_addr_setup(char *str)
{
	pfe_parse_mac_str(str);
	return 1;
}
__setup("mac_addr=", pfe_mac_addr_setup);
#endif

static void pfe_init_boot_mac(void)
{
	/*
	 * Built-in: the __setup() hook above handles mac_addr= on the kernel
	 * command line. As a module there is no such hook and
	 * saved_command_line is not exported to modules, so the address must
	 * be passed as a module parameter:
	 *   modprobe fsl_ls1024a_pfe mac_addr=xx:xx:xx:xx:xx:xx
	 */
	if (pfe_boot_mac_param[0])
		pfe_parse_mac_str(pfe_boot_mac_param);
}

static struct device_node *pfe_find_gem0_node(struct device_node *pfe_np)
{
	struct device_node *np;

	for_each_available_child_of_node(pfe_np, np) {
		u32 id = 0;

		if (!of_device_is_compatible(np, "fsl,ls1024a-pfe-gem"))
			continue;
		if (!of_property_read_u32(np, "reg", &id) && id == PFE_GEM0_ID)
			return np;
	}

	return NULL;
}

static int pfe_eth_probe_gem0(struct pfe *pfe, struct device_node *np)
{
	struct pfe_eth_priv_s *priv;
	struct net_device *dev;
	int rc;

	if (pfe_gem0_netdev)
		return -EEXIST;

	dev = alloc_etherdev(sizeof(*priv));
	if (!dev)
		return -ENOMEM;

	SET_NETDEV_DEV(dev, pfe->dev);
	dev->netdev_ops = &pfe_netdev_ops;
	dev->ethtool_ops = &pfe_ethtool_ops;
	dev->watchdog_timeo = 5 * HZ;
	dev->min_mtu = ETH_MIN_MTU;
	dev->max_mtu = ETH_DATA_LEN;
	dev->needed_headroom = sizeof(struct hif_hdr);
	dev->pcpu_stat_type = NETDEV_PCPU_STAT_TSTATS;
	dev->priv_flags |= IFF_UNICAST_FLT;

	dev->hw_features = NETIF_F_RXCSUM | NETIF_F_IP_CSUM | NETIF_F_IPV6_CSUM |
			   NETIF_F_SG | NETIF_F_TSO | NETIF_F_TSO6;
	dev->features |= dev->hw_features | NETIF_F_GRO;
	dev->vlan_features = NETIF_F_SG | NETIF_F_TSO | NETIF_F_TSO6;

	priv = netdev_priv(dev);
	priv->pfe = pfe;
	priv->dev = dev;
	priv->of_node = of_node_get(np);
	priv->closing = true;
	spin_lock_init(&priv->lock);
	spin_lock_init(&priv->tx_clean_lock);

	priv->low_tmuQ = HIF_GEMAC_TMUQ_BASE;
	priv->high_tmuQ = HIF_GEMAC_TMUQ_BASE + 1;
	priv->EMAC_baseaddr = EMAC1_BASE_ADDR;
	priv->GPI_baseaddr = EGPI1_BASE_ADDR;

	if (of_get_phy_mode(np, &priv->phy_mode))
		priv->phy_mode = PHY_INTERFACE_MODE_MII;

	/*
	 * MAC address resolution: mac_addr= (module parameter / boot argument)
	 * if present, otherwise a random locally-administered address -- same
	 * behaviour as the original 6.18 driver.
	 */
	if (pfe_boot_mac0_valid)
		eth_hw_addr_set(dev, pfe_boot_mac0);
	else
		eth_hw_addr_random(dev);

	/*
	 * Bound what the stack may hand us: the PFE firmware segments per
	 * hif_tso_hdr, and the descriptor plan must fit PFE_TX_MAX_SG_DESCS.
	 */
	netif_set_tso_max_size(dev, PFE_TSO_MAX_SIZE);
	netif_set_tso_max_segs(dev, PFE_TSO_MAX_SEGS);

	pfe_gem0_netdev = dev;
	rc = register_netdev(dev);
	if (rc) {
		pfe_gem0_netdev = NULL;
		of_node_put(priv->of_node);
		free_netdev(dev);
		return rc;
	}

	return 0;
}

int pfe_eth_init(struct pfe *pfe)
{
	struct device_node *pfe_np = pfe->dev->of_node;
	struct device_node *gem0_np;
	struct clk *extphy_clk;
	int rc;

	pfe_init_boot_mac();

	pfe->clk_gem_tx = devm_clk_get_enabled(pfe->dev, "gemtx");
	if (IS_ERR(pfe->clk_gem_tx))
		return dev_err_probe(pfe->dev, PTR_ERR(pfe->clk_gem_tx),
				     "failed to get/enable gemtx clock\n");

	gem0_np = pfe_find_gem0_node(pfe_np);
	if (!gem0_np)
		return -ENODEV;

	/*
	 * Enable GEM0 extphy clock before registering MDIO so external PHYs
	 * have a stable reference clock during MDIO PHY ID probing.
	 */
	extphy_clk = of_clk_get_by_name(gem0_np, "extphy");
	if (!IS_ERR(extphy_clk)) {
		rc = clk_prepare_enable(extphy_clk);
		if (rc) {
			clk_put(extphy_clk);
			of_node_put(gem0_np);
			return rc;
		}
		rc = devm_add_action_or_reset(pfe->dev, pfe_eth_extphy_clk_release,
					      extphy_clk);
		if (rc) {
			of_node_put(gem0_np);
			return rc;
		}
	} else if (PTR_ERR(extphy_clk) == -EPROBE_DEFER) {
		of_node_put(gem0_np);
		return -EPROBE_DEFER;
	}

	rc = pfe_eth_mdio_init(pfe, pfe_np);
	if (rc) {
		of_node_put(gem0_np);
		return rc;
	}

	rc = pfe_eth_probe_gem0(pfe, gem0_np);
	of_node_put(gem0_np);
	if (rc) {
		pfe_eth_mdio_exit();
		return rc;
	}

	return 0;
}

void pfe_eth_exit(struct pfe *pfe)
{
	struct net_device *dev = pfe_gem0_netdev;
	struct pfe_eth_priv_s *priv;
	struct device_node *of_node;

	(void)pfe;
	if (dev) {
		priv = netdev_priv(dev);
		of_node = priv->of_node;
		unregister_netdev(dev);
		free_netdev(dev);
		of_node_put(of_node);
		pfe_gem0_netdev = NULL;
	}

	pfe_eth_mdio_exit();
}
