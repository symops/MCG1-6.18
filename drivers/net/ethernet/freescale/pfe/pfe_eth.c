// SPDX-License-Identifier: GPL-2.0
/*
 * PFE net_device / MDIO / PHY and zero-copy RX / SG TX driver for GEM0..GEM2
 * on NXP/Mindspeed LS1024A (Linux 6.18).
 *
 * Architecture notes:
 *  - All three GEM interfaces share a single HIF DMA TX/RX ring and a single
 *    centralized NAPI poll instance (struct pfe_hif.napi) demultiplexing
 *    received frames by hif_hdr.client_id.
 *  - RX uses page_pool fragments wrapped into sk_buffs via build_skb() +
 *    skb_mark_for_recycle() for zero-copy page recycling across NAPI polls.
 *  - TX maps linear headroom (with prepended 6-byte struct hif_hdr) plus
 *    paged skb frags directly into scatter-gather HIF descriptors, using BQL
 *    and HIF_TXPKT_INT on-demand unmasking when the shared ring runs low.
 */

#include <linux/atomic.h>
#include <linux/bitops.h>
#include <linux/brcmphy.h>
#include <linux/clk.h>
#include <linux/delay.h>
#include <linux/dma-mapping.h>
#include <linux/ethtool.h>
#include <linux/etherdevice.h>
#include <linux/init.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/mii.h>
#include <linux/moduleparam.h>
#include <linux/netdevice.h>
#include <linux/of.h>
#include <linux/of_mdio.h>
#include <linux/of_net.h>
#include <linux/phy.h>
#include <linux/skbuff.h>
#include <linux/string.h>
#include <linux/unaligned.h>
#include <net/page_pool/helpers.h>

#include <net/gso.h>
#include "pfe_eth.h"
#include "pfe_hw_lib.h"
#include "pfe_mod.h"

/*
 * TMU queue numbers this GEM's traffic is scheduled on: TMU queues 0-5
 * are reserved for other PFE-internal traffic classes in the vendor
 * design; each GEM gets a low/high priority queue pair starting at 6.
 */
#define HIF_GEMAC_TMUQ_BASE			6
#define PFE_PHY_SHD_RGMII_MODE_VENDOR_VAL	0x08c

struct pfe_gem_hw_cfg {
	int client_id;
	void __iomem *emac_base;
	void __iomem *gpi_base;
};

static const struct pfe_gem_hw_cfg pfe_gem_cfg[PFE_GEM_MAX] = {
	[0] = {
		.client_id = PFE_CL_GEM0,
		.emac_base = EMAC1_BASE_ADDR,
		.gpi_base  = EGPI1_BASE_ADDR,
	},
	[1] = {
		.client_id = PFE_CL_GEM1,
		.emac_base = EMAC2_BASE_ADDR,
		.gpi_base  = EGPI2_BASE_ADDR,
	},
	[2] = {
		.client_id = PFE_CL_GEM2,
		.emac_base = EMAC3_BASE_ADDR,
		.gpi_base  = EGPI3_BASE_ADDR,
	},
};

struct pfe_mdio_priv {
	void __iomem *EMAC_baseaddr;
	int mdc_div;
};

static struct pfe_mdio_priv pfe_mdio_priv;
static struct mii_bus *pfe_mii_bus;
static struct net_device *pfe_gem_netdev[PFE_GEM_MAX];

/*
 * Restore Broadcom BCM54612E shadow registers (LED1/LED3 link-speed mapping,
 * RGMII RX/TX clock skew, and interrupt mask) after phylib soft-reset.
 */
static void pfe_phy_restore_led_mode(struct phy_device *phydev)
{
	u16 leds1 = BCM54XX_SHD_LEDS1_LED1(BCM_LED_SRC_LINKSPD1) |
		    BCM54XX_SHD_LEDS1_LED3(BCM_LED_SRC_LINKSPD2);
	int rc;

	if (!phydev || (phydev->phy_id & PHY_ID_MASK) != PHY_ID_BCM54612E)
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

static int pfe_eth_mdio_reset(struct mii_bus *bus)
{
	(void)bus;
	return 0;
}

/*
 * Register the single shared MDIO bus wired through EMAC1 (GEM0).
 * Requires an explicit 'mdio' child node in Device Tree so sibling GEM nodes
 * are never scanned as MDIO devices.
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
	bus->reset = pfe_eth_mdio_reset;
	bus->priv = &pfe_mdio_priv;
	bus->phy_mask = 0;
	bus->parent = pfe->dev;

	pfe_mii_bus = bus;
	rc = phy_register_fixup_for_uid(PHY_ID_BCM54612E, PHY_ID_MASK,
					pfe_phy_bcm54612e_fixup);
	if (rc)
		dev_warn(pfe->dev, "failed to register BCM54612E PHY fixup: %d\n", rc);

	rc = of_mdiobus_register(bus, mdio_np);
	of_node_put(mdio_np);
	if (rc) {
		dev_err(pfe->dev, "of_mdiobus_register() failed: %d\n", rc);
		phy_unregister_fixup_for_uid(PHY_ID_BCM54612E, PHY_ID_MASK);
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
	phy_unregister_fixup_for_uid(PHY_ID_BCM54612E, PHY_ID_MASK);
	mdiobus_free(pfe_mii_bus);
	pfe_mii_bus = NULL;
}

/*
 * Synchronize EMAC speed, duplex, and RGMII TX clock rate with phylib state.
 * Note: clk_set_rate() may sleep, so clock reconfiguration is performed outside
 * the priv->lock spinlock.
 */
static void pfe_eth_adjust_link(struct net_device *dev)
{
	struct pfe_eth_priv_s *priv = netdev_priv(dev);
	struct phy_device *phydev = priv->phydev;
	unsigned long flags;
	bool status_change = false;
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
				gemac_enable(priv->EMAC_baseaddr);

			priv->oldduplex = phydev->duplex;
			priv->oldspeed = phydev->speed;
			priv->oldlink = 1;
			speed = phydev->speed;
			link = 1;
			status_change = true;
		}
	} else if (priv->oldlink) {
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

	if (link)
		pfe_phy_restore_led_mode(phydev);

	phy_print_status(phydev);
}

static int pfe_phy_init(struct net_device *dev)
{
	struct pfe_eth_priv_s *priv = netdev_priv(dev);
	struct phy_device *phydev;

	priv->oldlink = 0;
	priv->oldspeed = SPEED_UNKNOWN;
	priv->oldduplex = DUPLEX_UNKNOWN;

	phydev = of_phy_connect(dev, priv->of_node, &pfe_eth_adjust_link,
				0, priv->phy_mode);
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

static void pfe_eth_start(struct pfe_eth_priv_s *priv)
{
	gpi_enable(priv->GPI_baseaddr);
	gemac_enable(priv->EMAC_baseaddr);
}

static void pfe_eth_stop(struct pfe_eth_priv_s *priv)
{
	gemac_disable(priv->EMAC_baseaddr);
	gpi_disable(priv->GPI_baseaddr);
}

static void __pfe_eth_request_tx_irq_locked(struct pfe_eth_priv_s *priv)
{
	lockdep_assert_held(&priv->tx_clean_lock);
	if (!priv->tx_irq_requested) {
		pfe_hif_request_tx_irq(&priv->pfe->hif, priv->client.id);
		priv->tx_irq_requested = true;
	}
}

static void __pfe_eth_release_tx_irq_locked(struct pfe_eth_priv_s *priv)
{
	lockdep_assert_held(&priv->tx_clean_lock);
	if (priv->tx_irq_requested) {
		pfe_hif_release_tx_irq(&priv->pfe->hif, priv->client.id);
		priv->tx_irq_requested = false;
	}
}

static void __pfe_eth_maybe_wake_txq(struct pfe_eth_priv_s *priv)
{
	struct net_device *dev = priv->dev;
	struct netdev_queue *txq = netdev_get_tx_queue(dev, 0);

	lockdep_assert_held(&priv->tx_clean_lock);
	if (unlikely(priv->closing || !netif_running(dev)))
		return;

	if (unlikely(netif_queue_stopped(dev)) &&
	    hif_lib_tx_avail(&priv->client) >= priv->tx_wake_thres) {
		priv->tx_wake_thres = PFE_TX_WAKE_THRES;
		atomic64_inc(&priv->sw_stats.tx_queue_wakes);
		netif_wake_queue(dev);
	}

	if (priv->tx_irq_requested && !netif_xmit_stopped(txq))
		__pfe_eth_release_tx_irq_locked(priv);
}

static void __pfe_eth_complete_tx_locked(struct pfe_eth_priv_s *priv,
					 unsigned int pkts, unsigned int bytes)
{
	lockdep_assert_held(&priv->tx_clean_lock);
	if (pkts && likely(priv->tx_wake_thres))
		netdev_completed_queue(priv->dev, pkts, bytes);
	__pfe_eth_maybe_wake_txq(priv);
}

/*
 * Callback from pfe_tx_dispatch_batch() in NAPI poll context (no locks held).
 */
static void pfe_eth_tx_done(void *data, unsigned int pkts, unsigned int bytes)
{
	struct pfe_eth_priv_s *priv = data;

	spin_lock_bh(&priv->tx_clean_lock);
	if (unlikely(priv->closing || !netif_running(priv->dev))) {
		spin_unlock_bh(&priv->tx_clean_lock);
		return;
	}
	__pfe_eth_complete_tx_locked(priv, pkts, bytes);
	spin_unlock_bh(&priv->tx_clean_lock);
}

/*
 * Reclaim completed TX descriptors from the HIF ring and apply BQL/wake
 * updates for this port without holding tx_clean_lock across cross-client
 * dispatch.
 */
static void pfe_eth_reap_tx_and_post(struct pfe_eth_priv_s *priv, int reap_count,
				     unsigned int stop_thres, bool force_stop,
				     bool apply_stop_logic)
{
	struct pfe_hif *hif = &priv->pfe->hif;
	struct pfe_tx_done_batch batch;
	int cid = priv->client.id;

	spin_lock_bh(&priv->tx_clean_lock);
	if (unlikely(priv->closing || !netif_running(priv->dev))) {
		spin_unlock_bh(&priv->tx_clean_lock);
		return;
	}

	hif_tx_done_process(hif, reap_count, &batch);
	__pfe_eth_complete_tx_locked(priv, batch.pkts[cid], batch.bytes[cid]);

	if (apply_stop_logic) {
		unsigned int wake_thres = max_t(unsigned int, PFE_TX_WAKE_THRES,
						stop_thres);
		struct netdev_queue *txq = netdev_get_tx_queue(priv->dev, 0);
		unsigned int avail = hif_lib_tx_avail(&priv->client);

		if (unlikely(avail < stop_thres) ||
		    (force_stop && avail < wake_thres)) {
			priv->tx_wake_thres = wake_thres;
			if (!netif_queue_stopped(priv->dev)) {
				netif_stop_queue(priv->dev);
				atomic64_inc(&priv->sw_stats.tx_queue_stops);
			}
			__pfe_eth_request_tx_irq_locked(priv);

			/*
			 * Re-check after unmasking TX IRQ so a completion that
			 * raced with enabling the IRQ cannot leave the queue
			 * wedged until tx_timeout.
			 */
			if (hif_lib_tx_avail(&priv->client) < wake_thres) {
				struct pfe_tx_done_batch recheck;

				hif_tx_done_process(hif, TX_FREE_MAX_COUNT, &recheck);
				__pfe_eth_complete_tx_locked(priv,
							       recheck.pkts[cid],
							       recheck.bytes[cid]);
			}
			__pfe_eth_maybe_wake_txq(priv);
		} else if (unlikely(netif_xmit_stopped(txq))) {
			__pfe_eth_request_tx_irq_locked(priv);
		}
	}
	spin_unlock_bh(&priv->tx_clean_lock);

	/*
	 * This client's own counters were already applied above under
	 * tx_clean_lock; dispatch remaining reclaimed descriptors to peer ports.
	 */
	batch.pkts[cid] = 0;
	batch.bytes[cid] = 0;
	if (batch.total_reclaimed)
		pfe_tx_dispatch_batch(hif, &batch);
}

/*
 * Direct RX callback invoked from pfe_hif_rx_process() inside HIF NAPI poll.
 * Wraps the page_pool fragment via build_skb() + skb_mark_for_recycle() and
 * passes it to GRO.
 */
static void pfe_eth_rx_pkt(void *data, void *buf_addr, unsigned int len,
			   unsigned int offset, u32 client_ctrl)
{
	struct pfe_eth_priv_s *priv = data;
	struct net_device *dev = priv->dev;
	struct sk_buff *skb;

	BUILD_BUG_ON(PFE_PKT_HEADROOM + PFE_PKT_SIZE +
		     SKB_DATA_ALIGN(sizeof(struct skb_shared_info)) > PFE_BUF_SIZE);

	if (unlikely(READ_ONCE(priv->closing) || !netif_running(dev))) {
		page_pool_put_full_page(priv->pfe->hif.rx_pool,
					virt_to_head_page(buf_addr), true);
		dev_core_stats_rx_dropped_inc(dev);
		return;
	}

	skb = build_skb(buf_addr, PFE_BUF_SIZE);
	if (unlikely(!skb)) {
		page_pool_put_full_page(priv->pfe->hif.rx_pool,
					virt_to_head_page(buf_addr), true);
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
 * frames on GEM[id] with the interface index and primary MAC address.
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
	base = priv->pfe->class_phy_port_dmem + priv->id * PHY_PORT_STRUCT_SIZE;
	memcpy(mac_padded, priv->dev->dev_addr, ETH_ALEN);
	mac_padded[ETH_ALEN] = priv->id;
	for (id = CLASS0_ID; id <= CLASS_MAX_ID; id++) {
		pe_dmem_write(id, priv->id, base + PHY_PORT_ITF_INDEX_OFF, 1);
		pe_dmem_memcpy_to32(id, base + PHY_PORT_MAC_ADDR_OFF,
				    mac_padded, sizeof(mac_padded));
	}
}

static void pfe_eth_apply_rxcsum_feature(struct pfe_eth_priv_s *priv,
					 netdev_features_t features)
{
	unsigned long flags;

	spin_lock_irqsave(&priv->lock, flags);
	if (features & NETIF_F_RXCSUM)
		gemac_enable_rx_checksum_offload(priv->EMAC_baseaddr);
	else
		gemac_disable_rx_checksum_offload(priv->EMAC_baseaddr);
	spin_unlock_irqrestore(&priv->lock, flags);
}

static int pfe_eth_open(struct net_device *dev)
{
	struct pfe_eth_priv_s *priv = netdev_priv(dev);
	struct hif_client_s *client = &priv->client;
	MAC_ADDR addr;
	int rc;

	if (!is_valid_ether_addr(dev->dev_addr)) {
		netdev_err(dev, "invalid MAC address\n");
		return -EADDRNOTAVAIL;
	}

	memset(client, 0, sizeof(*client));
	client->id = pfe_gem_cfg[priv->id].client_id;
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
		netdev_err(dev, "hif_lib_client_register(%d) failed: %d\n", client->id, rc);
		goto err_register;
	}

	pfe_gemac_init(priv);
	pfe_eth_apply_rxcsum_feature(priv, dev->features);

	addr.bottom = get_unaligned_le32(dev->dev_addr);
	addr.top = get_unaligned_le16(dev->dev_addr + 4);
	gemac_set_laddrN(priv->EMAC_baseaddr, &addr, 1);
	pfe_eth_class_register_port(priv);

	if (pfe_phy_init(dev)) {
		netdev_info(dev, "no phy-handle in DT yet -- link will stay down\n");
		netif_carrier_off(dev);
	}

	pfe_eth_start(priv);
	if (priv->phydev)
		pfe_phy_restore_led_mode(priv->phydev);
	netif_start_queue(dev);

	return 0;

err_register:
	spin_lock_bh(&priv->tx_clean_lock);
	WRITE_ONCE(priv->closing, true);
	spin_unlock_bh(&priv->tx_clean_lock);
	return rc;
}

static int pfe_eth_close(struct net_device *dev)
{
	struct pfe_eth_priv_s *priv = netdev_priv(dev);
	int retries = 100;

	BUILD_BUG_ON(PFE_TX_STOP_THRES < PFE_TX_MAX_SG_DESCS);
	BUILD_BUG_ON(PFE_TX_WAKE_THRES < PFE_TX_STOP_THRES);

	spin_lock_bh(&priv->tx_clean_lock);
	WRITE_ONCE(priv->closing, true);
	__pfe_eth_release_tx_irq_locked(priv);
	spin_unlock_bh(&priv->tx_clean_lock);

	netif_tx_disable(dev);
	pfe_eth_stop(priv);

	if (priv->phydev)
		pfe_phy_exit(dev);

	/* Drain any in-flight TX descriptors owned by this port before unregistering. */
	while (hif_lib_tx_pending(&priv->client) && retries-- > 0) {
		struct pfe_tx_done_batch batch;

		hif_tx_done_process(&priv->pfe->hif, HIF_TX_DESC_NT, &batch);
		if (!hif_lib_tx_pending(&priv->client))
			break;
		usleep_range(100, 200);
	}
	if (unlikely(hif_lib_tx_pending(&priv->client)))
		netdev_warn(dev, "closing with %u pending TX descriptors\n",
			    hif_lib_tx_pending(&priv->client));

	/* Unregisters client, runs synchronize_rcu(), and calls napi_synchronize(). */
	hif_lib_client_unregister(&priv->client);

	spin_lock_bh(&priv->tx_clean_lock);
	priv->tx_wake_thres = 0;
	netdev_reset_queue(dev);
	spin_unlock_bh(&priv->tx_clean_lock);
	return 0;
}

static void pfe_eth_unmap_frag_segs(struct device *dma_dev,
				    const struct pfe_tx_sg_seg *segs,
				    unsigned int count)
{
	unsigned int i;

	for (i = 0; i < count; i++) {
		if (segs[i].map_type == PFE_TX_MAP_PAGE)
			dma_unmap_page(dma_dev, segs[i].dma, segs[i].len,
				       DMA_TO_DEVICE);
	}
}

/*
 * Reclaim completed TX descriptors when the shared HIF ring is temporarily
 * full. Sets *retry = true if enough descriptors became free and the queue is
 * still running; otherwise stops the queue and returns NETDEV_TX_BUSY (or drops
 * the packet if the queue remained active without sufficient free space).
 */
static netdev_tx_t pfe_eth_handle_tx_busy(struct pfe_eth_priv_s *priv,
					  struct sk_buff *skb,
					  struct device *dma_dev,
					  const struct pfe_tx_sg_seg *frag_segs,
					  unsigned int nr_frag_segs,
					  unsigned int req_descs,
					  bool *retry)
{
	*retry = false;
	pfe_eth_unmap_frag_segs(dma_dev, frag_segs, nr_frag_segs);
	atomic64_inc(&priv->sw_stats.tx_busy_retries);
	pfe_eth_reap_tx_and_post(priv, HIF_TX_DESC_NT,
				 max_t(unsigned int, PFE_TX_STOP_THRES, req_descs),
				 true, true);

	if (netif_queue_stopped(priv->dev))
		return NETDEV_TX_BUSY;

	if (hif_lib_tx_avail(&priv->client) >= req_descs) {
		*retry = true;
		return NETDEV_TX_OK;
	}

	/*
	 * Returning NETDEV_TX_BUSY with an active queue violates the netdev
	 * xmit contract; if enough descriptors were not reclaimed and the queue
	 * remained running, drop rather than returning BUSY.
	 */
	dev_kfree_skb_any(skb);
	dev_core_stats_tx_dropped_inc(priv->dev);
	return NETDEV_TX_OK;
}

static netdev_tx_t pfe_eth_send_packet(struct sk_buff *skb, struct net_device *dev)
{
	struct pfe_eth_priv_s *priv = netdev_priv(dev);
	struct device *dma_dev = priv->pfe->hif.dev;
	struct pfe_tx_sg_seg frag_segs[PFE_TX_MAX_SG_DESCS - 1];
	unsigned int nr_frag_segs = 0;
	unsigned int pkt_len = skb->len;
	unsigned int head_descs;
	unsigned int req_descs;
	bool retried = false;
	u32 ctrl = 0;
	int rc;

	BUILD_BUG_ON(ETH_FRAME_LEN + VLAN_HLEN + sizeof(struct hif_hdr) >
		     PFE_HIF_MAX_BD_LEN);

	if (skb->ip_summed == CHECKSUM_PARTIAL)
		ctrl = HIF_CTRL_TX_CHECKSUM;

retry_xmit:
	nr_frag_segs = 0;
	pkt_len = skb->len;
	head_descs = DIV_ROUND_UP(sizeof(struct hif_hdr) + skb_headlen(skb),
				  PFE_HIF_MAX_BD_LEN);
	req_descs = head_descs;

	if (skb_is_nonlinear(skb)) {
		bool need_linearize = skb_has_frag_list(skb);
		unsigned int nr_frags = skb_shinfo(skb)->nr_frags;
		unsigned int est_descs = head_descs;
		unsigned int i;

		for (i = 0; !need_linearize && i < nr_frags; i++) {
			unsigned int flen = skb_frag_size(&skb_shinfo(skb)->frags[i]);

			if (!flen)
				continue;
			est_descs += DIV_ROUND_UP(flen, PFE_HIF_MAX_BD_LEN);
			if (est_descs > PFE_TX_MAX_SG_DESCS)
				need_linearize = true;
		}
		if (need_linearize)
			req_descs = DIV_ROUND_UP(sizeof(struct hif_hdr) +
						 max_t(unsigned int, pkt_len, ETH_ZLEN),
						 PFE_HIF_MAX_BD_LEN);
		else
			req_descs = est_descs;

		if (unlikely(req_descs > PFE_TX_MAX_SG_DESCS)) {
			dev_kfree_skb_any(skb);
			dev_core_stats_tx_dropped_inc(dev);
			return NETDEV_TX_OK;
		}
		if (unlikely(hif_lib_tx_avail(&priv->client) < req_descs)) {
			bool can_retry = false;
			netdev_tx_t ret = pfe_eth_handle_tx_busy(priv, skb, dma_dev,
								 NULL, 0, req_descs,
								 &can_retry);
			if (can_retry && !retried) {
				retried = true;
				goto retry_xmit;
			}
			if (can_retry) {
				dev_kfree_skb_any(skb);
				dev_core_stats_tx_dropped_inc(dev);
				return NETDEV_TX_OK;
			}
			return ret;
		}
		if (need_linearize) {
			atomic64_inc(&priv->sw_stats.tx_sg_linearized);
			if (skb_linearize(skb)) {
				dev_kfree_skb_any(skb);
				dev_core_stats_tx_dropped_inc(dev);
				return NETDEV_TX_OK;
			}
		}
	} else {
		if (unlikely(req_descs > PFE_TX_MAX_SG_DESCS)) {
			dev_kfree_skb_any(skb);
			dev_core_stats_tx_dropped_inc(dev);
			return NETDEV_TX_OK;
		}
		if (unlikely(hif_lib_tx_avail(&priv->client) < req_descs)) {
			bool can_retry = false;
			netdev_tx_t ret = pfe_eth_handle_tx_busy(priv, skb, dma_dev,
								 NULL, 0, req_descs,
								 &can_retry);
			if (can_retry && !retried) {
				retried = true;
				goto retry_xmit;
			}
			if (can_retry) {
				dev_kfree_skb_any(skb);
				dev_core_stats_tx_dropped_inc(dev);
				return NETDEV_TX_OK;
			}
			return ret;
		}
	}

	if (eth_skb_pad(skb)) {
		dev_core_stats_tx_dropped_inc(dev);
		return NETDEV_TX_OK;
	}
	pkt_len = skb->len;

	if (skb_headlen(skb) < min_t(unsigned int, pkt_len, PFE_TX_MIN_HEADLEN) &&
	    !pskb_may_pull(skb, min_t(unsigned int, pkt_len, PFE_TX_MIN_HEADLEN))) {
		dev_kfree_skb_any(skb);
		dev_core_stats_tx_dropped_inc(dev);
		return NETDEV_TX_OK;
	}

	if (unlikely(skb_cow_head(skb, sizeof(struct hif_hdr)) < 0)) {
		dev_kfree_skb_any(skb);
		dev_core_stats_tx_dropped_inc(dev);
		return NETDEV_TX_OK;
	}

	head_descs = DIV_ROUND_UP(sizeof(struct hif_hdr) + skb_headlen(skb),
				  PFE_HIF_MAX_BD_LEN);
	if (unlikely(head_descs > PFE_TX_MAX_SG_DESCS)) {
		dev_kfree_skb_any(skb);
		dev_core_stats_tx_dropped_inc(dev);
		return NETDEV_TX_OK;
	}

	if (skb_is_nonlinear(skb)) {
		unsigned int nr_frags = skb_shinfo(skb)->nr_frags;
		unsigned int max_frag_segs = PFE_TX_MAX_SG_DESCS - head_descs;
		unsigned int i;

		for (i = 0; i < nr_frags; i++) {
			const skb_frag_t *frag = &skb_shinfo(skb)->frags[i];
			unsigned int flen = skb_frag_size(frag);
			unsigned int off = 0;

			while (flen > 0) {
				unsigned int chunk = min_t(unsigned int, flen,
							   PFE_HIF_MAX_BD_LEN);

				if (unlikely(nr_frag_segs >= max_frag_segs)) {
					pfe_eth_unmap_frag_segs(dma_dev, frag_segs,
								nr_frag_segs);
					dev_kfree_skb_any(skb);
					dev_core_stats_tx_dropped_inc(dev);
					return NETDEV_TX_OK;
				}
				frag_segs[nr_frag_segs].dma =
					skb_frag_dma_map(dma_dev, frag, off,
							 chunk, DMA_TO_DEVICE);
				if (unlikely(dma_mapping_error(dma_dev,
							       frag_segs[nr_frag_segs].dma))) {
					pfe_eth_unmap_frag_segs(dma_dev, frag_segs,
								nr_frag_segs);
					dev_kfree_skb_any(skb);
					dev_core_stats_tx_dropped_inc(dev);
					return NETDEV_TX_OK;
				}
				frag_segs[nr_frag_segs].len = chunk;
				frag_segs[nr_frag_segs].map_type = PFE_TX_MAP_PAGE;
				nr_frag_segs++;
				off += chunk;
				flen -= chunk;
			}
		}
	}

	rc = hif_lib_xmit_pkt_sg(&priv->client, PFE_ETH_TXQ,
				 skb->data, skb_headlen(skb),
				 frag_segs, nr_frag_segs, ctrl, skb, dev);
	if (unlikely(rc)) {
		if (rc == -EBUSY) {
			bool can_retry = false;
			netdev_tx_t ret = pfe_eth_handle_tx_busy(priv, skb, dma_dev,
								 frag_segs, nr_frag_segs,
								 head_descs + nr_frag_segs,
								 &can_retry);
			if (can_retry && !retried) {
				retried = true;
				goto retry_xmit;
			}
			if (can_retry) {
				dev_kfree_skb_any(skb);
				dev_core_stats_tx_dropped_inc(dev);
				return NETDEV_TX_OK;
			}
			return ret;
		}
		pfe_eth_unmap_frag_segs(dma_dev, frag_segs, nr_frag_segs);
		dev_kfree_skb_any(skb);
		dev_core_stats_tx_dropped_inc(dev);
		return NETDEV_TX_OK;
	}

	dev_sw_netstats_tx_add(dev, 1, pkt_len);
	if (nr_frag_segs) {
		atomic64_inc(&priv->sw_stats.tx_sg_pkts);
		atomic64_add(nr_frag_segs, &priv->sw_stats.tx_sg_frags);
	}

	pfe_eth_reap_tx_and_post(priv,
				 max_t(int, PFE_ETH_TX_FREE_MAX,
				       (int)(head_descs + nr_frag_segs)),
				 PFE_TX_STOP_THRES, false, true);
	return NETDEV_TX_OK;
}

static void pfe_eth_tx_timeout(struct net_device *dev, unsigned int txqueue)
{
	struct pfe_eth_priv_s *priv = netdev_priv(dev);
	struct pfe_hif *hif = &priv->pfe->hif;
	u32 ttc = READ_ONCE(hif->Txtoclean);
	u32 bd_ctrl = (hif->TxBase && ttc < hif->TxRingSize) ?
		      READ_ONCE(hif->TxBase[ttc].ctrl) : 0;

	atomic64_inc(&priv->sw_stats.tx_timeouts);
	netdev_warn(dev, "TX timeout (q=%u pending=%u | hif avail=%u send=%u clean=%u bd_ctrl=%#x)\n",
		    txqueue, hif_lib_tx_pending(&priv->client),
		    READ_ONCE(hif->TxAvail), READ_ONCE(hif->Txtosend), ttc, bd_ctrl);
	pfe_eth_reap_tx_and_post(priv, HIF_TX_DESC_NT, 0, false, false);
	spin_lock_bh(&hif->tx_lock);
	hif_tx_dma_start();
	spin_unlock_bh(&hif->tx_lock);
	spin_lock_bh(&priv->tx_clean_lock);
	if (!priv->closing && netif_running(dev)) {
		__pfe_eth_maybe_wake_txq(priv);
		if (hif_lib_tx_pending(&priv->client))
			__pfe_eth_request_tx_irq_locked(priv);
	}
	spin_unlock_bh(&priv->tx_clean_lock);
}

/*
 * Cadence GEMAC 64-bit MAC address hash function: XOR-folds the 48-bit
 * little-endian MAC address into a 6-bit hash bucket index (0..63).
 */
static unsigned int pfe_eth_get_hash(const u8 *addr)
{
	u64 val = get_unaligned_le48(addr);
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
	.ndo_set_features = pfe_eth_set_features,
	.ndo_eth_ioctl = phy_do_ioctl,
};

static const char pfe_ethtool_stat_names[][ETH_GSTRING_LEN] = {
	"tx_sg_pkts",
	"tx_sg_frags",
	"tx_sg_linearized",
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
	"hif_napi_client_drops",
};

static int pfe_ethtool_get_sset_count(struct net_device *dev, int sset)
{
	(void)dev;
	if (sset != ETH_SS_STATS)
		return -EOPNOTSUPP;
	return ARRAY_SIZE(pfe_ethtool_stat_names);
}

static void pfe_ethtool_get_strings(struct net_device *dev, u32 stringset, u8 *data)
{
	(void)dev;
	if (stringset == ETH_SS_STATS)
		memcpy(data, pfe_ethtool_stat_names, sizeof(pfe_ethtool_stat_names));
}

static void pfe_ethtool_get_stats(struct net_device *dev,
				  struct ethtool_stats *stats, u64 *data)
{
	struct pfe_eth_priv_s *priv = netdev_priv(dev);
	struct pfe_hif *hif = &priv->pfe->hif;
	int i = 0;

	(void)stats;
	data[i++] = atomic64_read(&priv->sw_stats.tx_sg_pkts);
	data[i++] = atomic64_read(&priv->sw_stats.tx_sg_frags);
	data[i++] = atomic64_read(&priv->sw_stats.tx_sg_linearized);
	data[i++] = atomic64_read(&priv->sw_stats.tx_queue_stops);
	data[i++] = atomic64_read(&priv->sw_stats.tx_queue_wakes);
	data[i++] = atomic64_read(&priv->sw_stats.tx_busy_retries);
	data[i++] = atomic64_read(&priv->sw_stats.tx_timeouts);
	data[i++] = hif_lib_tx_avail(&priv->client);
	data[i++] = READ_ONCE(hif->TxAvail);
	data[i++] = READ_ONCE(hif->tx_irq_count);
	data[i++] = READ_ONCE(hif->napi_counters[NAPI_SCHED_COUNT]);
	data[i++] = READ_ONCE(hif->napi_counters[NAPI_POLL_COUNT]);
	data[i++] = READ_ONCE(hif->napi_counters[NAPI_PACKET_COUNT]);
	data[i++] = READ_ONCE(hif->napi_counters[NAPI_DESC_COUNT]);
	data[i++] = READ_ONCE(hif->napi_counters[NAPI_FULL_BUDGET_COUNT]);
	data[i++] = READ_ONCE(hif->napi_counters[NAPI_CLIENT_DROP_COUNT]);
}

static const struct ethtool_ops pfe_ethtool_ops = {
	.get_link = ethtool_op_get_link,
	.get_link_ksettings = phy_ethtool_get_link_ksettings,
	.set_link_ksettings = phy_ethtool_set_link_ksettings,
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

static u8 pfe_boot_mac_addr[PFE_GEM_MAX][ETH_ALEN];
static bool pfe_boot_mac_valid[PFE_GEM_MAX];

static void pfe_parse_mac_str(const char *str)
{
	char buf[64];
	char *p = buf, *tok;
	int i;

	memset(pfe_boot_mac_valid, 0, sizeof(pfe_boot_mac_valid));
	if (!str || !*str)
		return;
	strscpy(buf, str, sizeof(buf));
	for (i = 0; i < PFE_GEM_MAX; i++) {
		tok = strsep(&p, ",");
		if (!tok)
			break;
		if (*tok && mac_pton(tok, pfe_boot_mac_addr[i]) &&
		    is_valid_ether_addr(pfe_boot_mac_addr[i]))
			pfe_boot_mac_valid[i] = true;
	}
}

#ifndef MODULE
static int __init pfe_mac_addr_setup(char *str)
{
	pfe_parse_mac_str(str);
	return 1;
}
__setup("mac_addr=", pfe_mac_addr_setup);
#else
static void pfe_parse_cmdline_mac(void)
{
	const char *p = saved_command_line;
	char buf[64];
	size_t len;

	if (!p)
		return;
	while ((p = strstr(p, "mac_addr=")) != NULL) {
		if (p == saved_command_line || *(p - 1) == ' ') {
			p += strlen("mac_addr=");
			len = strcspn(p, " \t\n");
			if (len > 0) {
				strscpy(buf, p, min(sizeof(buf), len + 1));
				pfe_parse_mac_str(buf);
			}
			return;
		}
		p += strlen("mac_addr=");
	}
}
#endif

static char pfe_boot_mac_param[64];
module_param_string(mac_addr, pfe_boot_mac_param, sizeof(pfe_boot_mac_param), 0444);
MODULE_PARM_DESC(mac_addr, "Comma-separated initial MAC addresses for GEM0..GEM2");

static int pfe_eth_probe_gem(struct pfe *pfe, struct device_node *np, unsigned int id)
{
	struct pfe_eth_priv_s *priv;
	struct net_device *dev;
	int rc;

	if (id >= PFE_GEM_MAX)
		return -EINVAL;
	if (pfe_gem_netdev[id]) {
		dev_err(pfe->dev, "%pOF: gem%u already registered\n", np, id);
		return -EEXIST;
	}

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
			   NETIF_F_SG;
	dev->features |= dev->hw_features | NETIF_F_GRO;

	priv = netdev_priv(dev);
	priv->pfe = pfe;
	priv->dev = dev;
	priv->id = id;
	priv->of_node = of_node_get(np);
	priv->mii_bus = pfe_mii_bus;
	priv->closing = true;
	spin_lock_init(&priv->lock);
	spin_lock_init(&priv->tx_clean_lock);

	priv->low_tmuQ = HIF_GEMAC_TMUQ_BASE + id * 2;
	priv->high_tmuQ = priv->low_tmuQ + 1;
	priv->EMAC_baseaddr = pfe_gem_cfg[id].emac_base;
	priv->GPI_baseaddr = pfe_gem_cfg[id].gpi_base;

	if (of_get_phy_mode(np, &priv->phy_mode))
		priv->phy_mode = PHY_INTERFACE_MODE_MII;

	/*
	 * MAC address resolution order:
	 *  1. Device Tree local-mac-address / mac-address / nvmem cell
	 *  2. U-Boot bootargs / module parameter mac_addr=aa:bb:...,...
	 *  3. Random locally-administered Ethernet address
	 */
	if (of_get_ethdev_address(np, dev)) {
		if (pfe_boot_mac_valid[id])
			eth_hw_addr_set(dev, pfe_boot_mac_addr[id]);
		else
			eth_hw_addr_random(dev);
	}

	pfe_gem_netdev[id] = dev;
	rc = register_netdev(dev);
	if (rc) {
		pfe_gem_netdev[id] = NULL;
		dev_err(pfe->dev, "register_netdev() failed for gem%u: %d\n", id, rc);
		of_node_put(priv->of_node);
		free_netdev(dev);
		return rc;
	}

	dev_info(pfe->dev, "gem%u registered as %s (phy-mode %s)\n",
		 id, dev->name, phy_modes(priv->phy_mode));

	return 0;
}

int pfe_eth_init(struct pfe *pfe)
{
	struct device_node *pfe_np = pfe->dev->of_node;
	struct device_node *np;
	int rc;

	if (pfe_boot_mac_param[0])
		pfe_parse_mac_str(pfe_boot_mac_param);
#ifdef MODULE
	else
		pfe_parse_cmdline_mac();
#endif

	pfe->clk_gem_tx = devm_clk_get_enabled(pfe->dev, "gemtx");
	if (IS_ERR(pfe->clk_gem_tx))
		return dev_err_probe(pfe->dev, PTR_ERR(pfe->clk_gem_tx),
				     "failed to get/enable gemtx clock\n");

	/*
	 * Enable per-GEM extphy clocks before registering the MDIO bus so
	 * external PHYs (e.g. BCM54612E) have a stable reference clock during
	 * MDIO PHY ID probing.
	 */
	for_each_available_child_of_node(pfe_np, np) {
		struct clk *extphy_clk;

		if (!of_device_is_compatible(np, "fsl,ls1024a-pfe-gem"))
			continue;
		extphy_clk = of_clk_get_by_name(np, "extphy");
		if (IS_ERR(extphy_clk)) {
			if (PTR_ERR(extphy_clk) == -EPROBE_DEFER) {
				of_node_put(np);
				return -EPROBE_DEFER;
			}
			dev_warn(pfe->dev, "%pOF: no extphy clock (rc=%ld) -- MDIO may stop working after boot\n",
				 np, PTR_ERR(extphy_clk));
			continue;
		}
		rc = clk_prepare_enable(extphy_clk);
		if (rc) {
			clk_put(extphy_clk);
			of_node_put(np);
			return rc;
		}
		rc = devm_add_action_or_reset(pfe->dev, pfe_eth_extphy_clk_release,
					      extphy_clk);
		if (rc) {
			of_node_put(np);
			return rc;
		}
	}

	rc = pfe_eth_mdio_init(pfe, pfe_np);
	if (rc)
		return rc;

	for_each_available_child_of_node(pfe_np, np) {
		u32 id;

		if (!of_device_is_compatible(np, "fsl,ls1024a-pfe-gem"))
			continue;
		if (of_property_read_u32(np, "reg", &id) || id >= PFE_GEM_MAX)
			continue;
		rc = pfe_eth_probe_gem(pfe, np, id);
		if (rc) {
			dev_err(pfe->dev, "failed to probe %pOF: %d\n", np, rc);
			of_node_put(np);
			pfe_eth_exit(pfe);
			return rc;
		}
	}

	return 0;
}

void pfe_eth_exit(struct pfe *pfe)
{
	unsigned int id;

	(void)pfe;
	for (id = 0; id < PFE_GEM_MAX; id++) {
		struct net_device *dev = pfe_gem_netdev[id];
		struct pfe_eth_priv_s *priv;
		struct device_node *of_node;

		if (!dev)
			continue;

		priv = netdev_priv(dev);
		of_node = priv->of_node;
		unregister_netdev(dev);
		free_netdev(dev);
		of_node_put(of_node);
		pfe_gem_netdev[id] = NULL;
	}

	pfe_eth_mdio_exit();
}
