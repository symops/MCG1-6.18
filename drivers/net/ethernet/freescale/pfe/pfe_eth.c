// SPDX-License-Identifier: GPL-2.0
/*
 * PFE Stage P7-P8: net_device/MDIO/PHY bring-up (P7) and a working
 * traffic path (P8) for GEM0. Ported from the 3.2.26 vendor tree's
 * pfe_ctrl/pfe_eth.c (kmodules/mspd-c2k/pfe/ in symops/MCG1-3.2.26,
 * 2846 lines) -- almost none of that file's size is ported here; see
 * pfe_eth.h's banner for what was structurally dropped.
 *
 * Stage P7 confirmed on real hardware: PHY address 0 (Broadcom
 * BCM54612E), MDIO bus and PHY connect both working (see
 * Documentation/arm/ls1024a-wdmycloud.rst). Getting there needed one
 * fix not obvious from the vendor source: each GEM has its own
 * "extphy" reference clock (LS1024A_CLK_EXTPHY0/1/2), separate from
 * the pfe node's shared "gemtx", that this port never requested --
 * without it, the kernel's own "disabling unused clocks" late-boot
 * step gates it off a couple seconds in, and every MDIO transaction
 * after that silently returns stale data instead of erroring (see
 * pfe_eth_probe_gem()).
 *
 * Stage P8 adds the actual Tx/Rx path:
 *
 *  - pfe_eth_send_packet() (.ndo_start_xmit) submits via
 *    hif_lib_xmit_pkt() (Stage P8, pfe_hif_lib.c) -- one full,
 *    non-fragmented packet per call, no QoS classification (everything
 *    goes on a single fixed queue, PFE_ETH_TXQ). No stop/wake-queue flow
 *    control either: the 1024-deep ring (EMAC_TXQ_DEPTH) is comfortably
 *    more than this baseline's DHCP+ping target needs, so a full ring
 *    just drops the packet instead.
 *  - TSO/TSO6 is software GSO only (pfe_eth_send_packet() re-segments
 *    with skb_gso_segment() before calling pfe_eth_send_one() per
 *    resulting packet) -- the firmware's own hardware TSO submission
 *    path (struct hif_tso_hdr) exists but its exact wire semantics
 *    aren't confirmed, so it's not wired up yet.
 *  - pfe_eth_rx_drain() consumes what hif_lib_client_register() (Stage
 *    P7) made this GEM reachable for, called directly from
 *    pfe_eth_event_handler() -- itself called synchronously from
 *    hif_lib_indicate_client() (Stage P5), which already runs inside
 *    the shared HIF-level NAPI poll (pfe_hif.c's struct pfe_hif.napi).
 *    No second NAPI layer needed: unlike the vendor's one-NAPI-triple-
 *    per-GEM design, this port centralized Rx polling at the HIF level
 *    back in Stage P5 (a single physical Rx DMA ring shared by every
 *    client, demultiplexed by client id), and the drain runs to
 *    completion inline, in the same softirq context the outer HIF poll
 *    is already in -- there's nothing to schedule.
 *  - No multi-descriptor (jumbo/LRO) Rx reassembly: PFE_PKT_SIZE (1544)
 *    covers any standard MTU + headers in one HIF descriptor, so this
 *    should never actually come up; pfe_eth_rx_drain() drops
 *    defensively rather than mishandle it if it ever does.
 * PFE net_device / MDIO / PHY and zero-copy RX / SG TX driver for GEM0..GEM2
 * on NXP/Mindspeed LS1024A (Linux 6.18).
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
#define HIF_GEMAC_TMUQ_BASE	6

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

/*
 * This SoC has exactly one PFE, and the MDIO management registers are
 * physically wired through GEM0/EMAC1's own register block regardless
 * of which GEM's PHY is being addressed (matches the vendor board file,
 * which only ever defines MDIO bus 0). Kept as file-static state for
 * the same reason g_pfe is (see pfe_mod.h) -- there's only ever one of
 * these on real hardware, and threading a pointer to it through every
 * per-GEM probe call for no benefit isn't worth it.
 */
struct pfe_mdio_priv {
	void __iomem *EMAC_baseaddr;
	int mdc_div;
};

static struct pfe_mdio_priv pfe_mdio_priv;
static struct mii_bus *pfe_mii_bus;
static struct net_device *pfe_gem_netdev[PFE_GEM_MAX];

#define PFE_PHY_SHD_RGMII_MODE_VENDOR_VAL	0x08c

/*
 * Restores this PHY's LED-adjacent shadow registers to their vendor-
 * matching values -- found by diffing raw register reads against the
 * 3.2.26 vendor kernel on the same board. Two prior fixes already
 * cover other real differences the same way: PHY_BRCM_RX_REFCLK_UNUSED
 * (see pfe_phy_bcm54612e_fixup() below) stops bcm54612e_config_init() from
 * diverting LED4 to a CLK125 clock output, and this function's own ECR
 * write undoes that same config_init()'s global interrupt/event mask
 * (0x1000 here vs 0x0 on the vendor kernel, which never touches it).
 *
 * LEDS1 (shadow 0x0d, LED1/LED3 -- the "Link" LED): the generic
 * Broadcom config_init() shared by every non-SFP chip this driver
 * matches (drivers/net/phy/broadcom.c, right after the switch on
 * phy_id) unconditionally reprograms this pin pair from its hardware-
 * strap default (BCM_LED_SRC_LINKSPD1/LINKSPD2, 0x10 -- matching the
 * vendor kernel exactly, which never touches this register at all)
 * into BCM_LED_SRC_MULTICOLOR1 (0xaa) plus a Multicolor expansion-
 * register LINK_ACT encoding -- its own comment there says this is
 * meant for a single physical bi-color LED sharing both pins. This
 * board instead has two separate single-color LEDs wired to LED1 and
 * LED3 (confirmed: the vendor kernel's LED is lit *steady*, matching a
 * plain link-speed indicator, not a blink-on-activity one), so forcing
 * the bi-color pairing breaks that. Restored to the vendor-matching
 * encoding here -- though on its own this wasn't sufficient to light
 * it; see the RGMII_MODE write below for what actually was.
 *
 * RGMII Mode Selector (shadow 0x0b) -- not one of mainline's named LED
 * registers, but this is the exact register the vendor's WD-specific
 * bcm54610_config_init() hack (shared by BCM54610/BCM54612 in that
 * tree) writes as a side effect of what its own comment describes as
 * "disable half-duplex" (the real half-duplex-disable part is two
 * separate writes to MII regs 4/9; this shadow-0x0b write is a third,
 * distinct action the same function performs that this port never
 * carried over -- dismissed early on as "not LED-related" based on the
 * register's generic name alone, without checking the actual value).
 * A full blind register sweep (every shadow reg 0x00-0x1f, every
 * expansion reg on the three pages any BCM54xx code in this driver
 * selects) diffed against the same sweep on the vendor kernel turned up
 * this as the one meaningful difference among them: this port reads
 * 0x009 here (hardware default, untouched) vs the vendor kernel's
 * 0x08c -- which exactly matches the DATA field the WD hack's own raw
 * MDIO writes encode (phy_write(0x1C, 0xAC8C) -- VAL=0x0b, DATA=0x08c).
 *
 * Caller must run this after pfe_eth_start()/phy_start(), not right
 * after connecting or inside a phylib scan fixup (phy_start()
 * unconditionally resumes the PHY, which re-runs config_init and undoes
 * this otherwise).
 */
static void pfe_phy_restore_led_mode(struct phy_device *phydev)
{
	u16 leds1 = BCM54XX_SHD_LEDS1_LED1(BCM_LED_SRC_LINKSPD1) |
		    BCM54XX_SHD_LEDS1_LED3(BCM_LED_SRC_LINKSPD2);
	int rc;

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

	write_data = 0x50020000 | ((mii_id & 0x1F) << 23) | ((regnum & 0x1F) << 18) | value;
	writel(write_data, mpriv->EMAC_baseaddr + EMAC_PHY_MANAGEMENT);

	return pfe_mdio_wait_idle(mpriv->EMAC_baseaddr);
}

static int pfe_eth_mdio_reset(struct mii_bus *bus)
{
	(void)bus;
	return 0;
}

static int pfe_eth_mdio_init(struct pfe *pfe, struct device_node *np)
{
	struct mii_bus *bus;
	int rc;

	pfe_mdio_priv.EMAC_baseaddr = EMAC1_BASE_ADDR;
	/*
	 * 96 is the only real data point found for this divisor: the GPL
	 * source drop's arch/arm/mach-comcerto/board-c2kevm.c has this
	 * exact value hand-edited into comcerto_mdio_pdata[0], alongside a
	 * comment identifying a Broadcom PHY on this bus -- a safe divisor
	 * setting a wide margin under any PHY's max MDC frequency.
	 */
	pfe_mdio_priv.mdc_div = 96;

	bus = mdiobus_alloc();
	if (!bus)
		return -ENOMEM;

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

	rc = of_mdiobus_register(bus, np);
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
	hif_tx_done_process(hif, reap_count, &batch);
	__pfe_eth_complete_tx_locked(priv, batch.pkts[cid], batch.bytes[cid]);
	if (apply_stop_logic) {
		unsigned int wake_thres = max_t(unsigned int, PFE_TX_WAKE_THRES,
						stop_thres);
		struct netdev_queue *txq = netdev_get_tx_queue(priv->dev, 0);
		unsigned int avail = hif_lib_tx_avail(&priv->client);

		if (unlikely(avail < stop_thres) ||
		    (force_stop && avail < wake_thres)) {
			if (!priv->closing && netif_running(priv->dev)) {
				priv->tx_wake_thres = wake_thres;
				if (!netif_queue_stopped(priv->dev)) {
					netif_stop_queue(priv->dev);
					atomic64_inc(&priv->sw_stats.tx_queue_stops);
				}
				__pfe_eth_request_tx_irq_locked(priv);
				if (hif_lib_tx_avail(&priv->client) >= wake_thres)
					__pfe_eth_maybe_wake_txq(priv);
			}
		} else if (unlikely(!priv->closing && netif_running(priv->dev) &&
				    netif_xmit_stopped(txq))) {
			__pfe_eth_request_tx_irq_locked(priv);
		}
	}
	spin_unlock_bh(&priv->tx_clean_lock);

	batch.pkts[cid] = 0;
	batch.bytes[cid] = 0;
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
 * Layout of the CLASS PE firmware's phy_port[] array (vendor tree's
 * pfe/pfe/c2000/common/types.h -- "struct itf { void *phys; u8 type;
 * u8 index; }" padded to 8 bytes, then "struct physical_port { struct
 * itf itf; u8 mac_addr[6]; u8 id; }" padded to 16 -- confirmed via
 * readelf -sW against our own firmware/ls1024a-pfe/class_c2000.elf:
 * phy_port @ 0x1610, size 80 = 5 * 16 (MAX_PHY_PORTS = GEM_PORTS(3) +
 * MAX_WIFI_VAPS(2) in that build)).
 */
#define PHY_PORT_STRUCT_SIZE	16
#define PHY_PORT_ITF_INDEX_OFF	5
#define PHY_PORT_MAC_ADDR_OFF	8

/*
 * Without this, the CLASS PE firmware never learns this port's MAC
 * address or interface index -- confirmed on real hardware to be
 * required for the firmware to forward any received frame to the host
 * at all: TX worked fine without it, but RX stayed at 0 packets
 * forever, even after minutes of real broadcast/DHCP traffic on the
 * wire.
 */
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

static int pfe_eth_open(struct net_device *dev)
{
	struct pfe_eth_priv_s *priv = netdev_priv(dev);
	struct hif_client_s *client = &priv->client;
	MAC_ADDR addr;
	int rc;

	memset(client, 0, sizeof(*client));
	client->id = pfe_gem_cfg[priv->id].client_id;
	client->tx_qn = EMAC_TXQ_CNT;
	client->rx_qn = EMAC_RXQ_CNT;
	client->tx_qsize = EMAC_TXQ_DEPTH;
	client->rx_qsize = EMAC_RXQ_DEPTH;
	client->priv = priv;
	client->pfe = priv->pfe;
	client->rx_pkt = pfe_eth_rx_pkt;
	client->tx_done = pfe_eth_tx_done;

	spin_lock_bh(&priv->tx_clean_lock);
	priv->closing = false;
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

	if (!is_valid_ether_addr(dev->dev_addr)) {
		netdev_err(dev, "invalid MAC address\n");
		rc = -EADDRNOTAVAIL;
		goto err_addr;
	}
	/*
	 * gemac_set_laddrN() takes a MAC_ADDR {u32 bottom; u32 top;} pair.
	 * The vendor driver gets there via (MAC_ADDR *)dev->dev_addr, which
	 * reads 2 bytes past the end of the 6-byte dev_addr[] array -- build
	 * the pair explicitly instead of copying that over-read.
	 */
	addr.bottom = get_unaligned_le32(dev->dev_addr);
	addr.top = get_unaligned_le16(dev->dev_addr + 4);
	gemac_set_laddrN(priv->EMAC_baseaddr, &addr, 1);
	pfe_eth_class_register_port(priv);

	if (pfe_phy_init(dev)) {
		netdev_info(dev, "no phy-handle in DT yet -- link will stay down\n");
		netif_carrier_off(dev);
	}

	pfe_eth_start(priv);
	/*
	 * Must run after pfe_eth_start(), not right after connecting or
	 * inside a phylib fixup: phy_start() unconditionally calls
	 * __phy_resume() -> bcm54xx_resume() -> bcm54xx_config_init(),
	 * which overwrites LEDS1/ECR/RGMII_MODE if written earlier.
	 */
	if (priv->phydev)
		pfe_phy_restore_led_mode(priv->phydev);
	netif_start_queue(dev);

	return 0;

err_addr:
	spin_lock_bh(&priv->tx_clean_lock);
	priv->closing = true;
	spin_unlock_bh(&priv->tx_clean_lock);
	hif_lib_client_unregister(client);
	return rc;

err_register:
	spin_lock_bh(&priv->tx_clean_lock);
	priv->closing = true;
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
	priv->closing = true;
	spin_unlock_bh(&priv->tx_clean_lock);
	netif_tx_disable(dev);
	pfe_eth_stop(priv);

	if (priv->phydev)
		pfe_phy_exit(dev);

	while (hif_lib_tx_pending(&priv->client) && retries-- > 0) {
		pfe_eth_reap_tx_and_post(priv, HIF_TX_DESC_NT, 0, false, false);
		if (!hif_lib_tx_pending(&priv->client))
			break;
		usleep_range(100, 200);
	}
	if (unlikely(hif_lib_tx_pending(&priv->client)))
		netdev_warn(dev, "closing with %u pending TX descriptors\n",
			    hif_lib_tx_pending(&priv->client));

	hif_lib_client_unregister(&priv->client);

	spin_lock_bh(&priv->tx_clean_lock);
	priv->tx_wake_thres = 0;
	__pfe_eth_release_tx_irq_locked(priv);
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
		if (!dma_mapping_error(dma_dev, segs[i].dma))
			dma_unmap_page(dma_dev, segs[i].dma, segs[i].len,
				       DMA_TO_DEVICE);
	}
}

static netdev_tx_t pfe_eth_send_packet(struct sk_buff *skb, struct net_device *dev)
{
	struct pfe_eth_priv_s *priv = netdev_priv(dev);
	struct device *dma_dev = priv->pfe->hif.dev;
	struct pfe_tx_sg_seg frag_segs[PFE_TX_MAX_SG_DESCS - 1];
	unsigned int nr_frag_segs = 0;
	unsigned int pkt_len = skb->len;
	unsigned int req_descs = 1;
	u32 ctrl = 0;
	int rc;

	BUILD_BUG_ON(ETH_FRAME_LEN + VLAN_HLEN + sizeof(struct hif_hdr) >
		     PFE_HIF_MAX_BD_LEN);

	if (skb->ip_summed == CHECKSUM_PARTIAL)
		ctrl = HIF_CTRL_TX_CHECKSUM;

	if (skb_is_nonlinear(skb)) {
		bool need_linearize = skb_has_frag_list(skb);
		unsigned int nr_frags = skb_shinfo(skb)->nr_frags;
		unsigned int est_descs = 1;
		unsigned int i;

		for (i = 0; !need_linearize && i < nr_frags; i++) {
			unsigned int flen = skb_frag_size(&skb_shinfo(skb)->frags[i]);

			if (!flen)
				continue;
			est_descs += DIV_ROUND_UP(flen, PFE_HIF_MAX_BD_LEN);
			if (est_descs > PFE_TX_MAX_SG_DESCS)
				need_linearize = true;
		}
		if (!need_linearize)
			req_descs = est_descs;
		if (unlikely(hif_lib_tx_avail(&priv->client) < req_descs)) {
			atomic64_inc(&priv->sw_stats.tx_busy_retries);
			pfe_eth_reap_tx_and_post(priv, HIF_TX_DESC_NT,
						 max_t(unsigned int, PFE_TX_STOP_THRES, req_descs),
						 true, true);
			return NETDEV_TX_BUSY;
		}
		if (need_linearize) {
			atomic64_inc(&priv->sw_stats.tx_sg_linearized);
			if (skb_linearize(skb)) {
				dev_kfree_skb_any(skb);
				dev_core_stats_tx_dropped_inc(dev);
				return NETDEV_TX_OK;
			}
		}
	} else if (unlikely(hif_lib_tx_avail(&priv->client) < req_descs)) {
		atomic64_inc(&priv->sw_stats.tx_busy_retries);
		pfe_eth_reap_tx_and_post(priv, HIF_TX_DESC_NT,
					 PFE_TX_STOP_THRES, true, true);
		return NETDEV_TX_BUSY;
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

	if (unlikely(sizeof(struct hif_hdr) + skb_headlen(skb) > PFE_HIF_MAX_BD_LEN)) {
		dev_kfree_skb_any(skb);
		dev_core_stats_tx_dropped_inc(dev);
		return NETDEV_TX_OK;
	}

	if (skb_is_nonlinear(skb)) {
		unsigned int nr_frags = skb_shinfo(skb)->nr_frags;
		unsigned int i;

		for (i = 0; i < nr_frags; i++) {
			const skb_frag_t *frag = &skb_shinfo(skb)->frags[i];
			unsigned int flen = skb_frag_size(frag);
			unsigned int off = 0;

			while (flen > 0) {
				unsigned int chunk = min_t(unsigned int, flen,
							   PFE_HIF_MAX_BD_LEN);

				if (unlikely(nr_frag_segs >= ARRAY_SIZE(frag_segs))) {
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
		pfe_eth_unmap_frag_segs(dma_dev, frag_segs, nr_frag_segs);
		if (rc == -EBUSY) {
			atomic64_inc(&priv->sw_stats.tx_busy_retries);
			pfe_eth_reap_tx_and_post(priv, HIF_TX_DESC_NT,
						 max_t(unsigned int, PFE_TX_STOP_THRES,
						       1 + nr_frag_segs),
						 true, true);
			return NETDEV_TX_BUSY;
		}
		dev_kfree_skb_any(skb);
		dev_core_stats_tx_dropped_inc(dev);
		return NETDEV_TX_OK;
	}

	dev_consume_skb_any(skb);
	dev_sw_netstats_tx_add(dev, 1, pkt_len);
	if (nr_frag_segs) {
		atomic64_inc(&priv->sw_stats.tx_sg_pkts);
		atomic64_add(nr_frag_segs, &priv->sw_stats.tx_sg_frags);
	}

	pfe_eth_reap_tx_and_post(priv,
				 max_t(int, PFE_ETH_TX_FREE_MAX, (int)(1 + nr_frag_segs)),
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
 * 6-bit CRC-free hash over a MAC address, ported unchanged from the
 * vendor's pfe_eth_get_hash(): XOR-folds each 6-bit group of the 48-bit
 * address together. The result selects one bit of the GEMAC's 64-bit
 * hash register (gemac_set_hash()) -- this is the hardware's multicast
 * (and overflow-unicast) address filter, not a general-purpose hash.
 */
static int pfe_eth_get_hash(const u8 *addr)
{
	u8 temp1, temp2, temp3, temp4, temp5, temp6, temp7, temp8;

	temp1 = addr[0] ^ addr[1] ^ addr[2] ^ addr[3] ^ addr[4] ^ addr[5];
	temp2 = ((temp1 & 0x01) << 5) | ((temp1 & 0x02) << 3) |
		((temp1 & 0x04) << 1) | ((temp1 & 0x08) >> 1) |
		((temp1 & 0x10) >> 3) | ((temp1 & 0x20) >> 5);
	temp3 = (temp2 & 0x3f);
	temp4 = (temp1 >> 6) & 0x03;
	temp5 = (temp4 << 4) | (temp4 << 2) | temp4;
	temp6 = temp3 ^ temp5;
	temp7 = ((temp6 & 0x01) << 5) | ((temp6 & 0x02) << 3) |
		((temp6 & 0x04) << 1) | ((temp6 & 0x08) >> 1) |
		((temp6 & 0x10) >> 3) | ((temp6 & 0x20) >> 5);
	temp8 = temp7 & 0x3f;
	return temp1 ^ temp2 ^ temp3 ^ temp4 ^ temp5 ^ temp6 ^ temp7 ^ temp8;
}

/*
 * .ndo_set_rx_mode -- ported from the vendor's pfe_eth_set_multi(). Without
 * this, the GEMAC's multicast filter stays in the disabled state
 * pfe_gemac_init() leaves it in at probe time and never gets enabled, no
 * matter what multicast groups the stack joins. IPv6 depends on this far
 * more than IPv4 does: Neighbor Discovery and Router Advertisement are
 * multicast-only (solicited-node ff02::1:ffXX:XXXX / MAC 33:33:ffXX:XXXX,
 * all-nodes ff02::1), so without a working hash filter, neighbor/router
 * resolution over IPv6 depends entirely on stale cache entries or timing
 * luck instead of actually working.
 */
static void pfe_eth_set_multi(struct net_device *dev)
{
	struct pfe_eth_priv_s *priv = netdev_priv(dev);
	struct netdev_hw_addr *ha;
	MAC_ADDR hash_addr;
	MAC_ADDR spec_addr;
	MAC_ADDR zero_addr = { .bottom = 0, .top = 0 };
	unsigned long flags;
	int programmed_uc = 0;
	int result, slot;

	spin_lock_irqsave(&priv->lock, flags);

	if (dev->flags & IFF_PROMISC)
		gemac_enable_copy_all(priv->EMAC_baseaddr);
	else
		gemac_disable_copy_all(priv->EMAC_baseaddr);

	if (dev->flags & IFF_ALLMULTI) {
		/* Hash-match every multicast address. */
		hash_addr.bottom = 0xFFFFFFFF;
		hash_addr.top = 0xFFFFFFFF;
		gemac_set_hash(priv->EMAC_baseaddr, &hash_addr);
		gemac_enable_multicast(priv->EMAC_baseaddr);
	} else if (netdev_mc_count(dev)) {
		hash_addr.bottom = 0;
		hash_addr.top = 0;

		netdev_for_each_mc_addr(ha, dev) {
			result = pfe_eth_get_hash(ha->addr);
			if (result < 0 || result >= EMAC_HASH_REG_BITS)
				continue;
			if (result < 32)
				hash_addr.bottom |= BIT(result);
			else
				hash_addr.top |= BIT(result - 32);
		}
		gemac_set_hash(priv->EMAC_baseaddr, &hash_addr);
		gemac_enable_multicast(priv->EMAC_baseaddr);
	} else {
		gemac_disable_multicast(priv->EMAC_baseaddr);
	}

	netdev_for_each_uc_addr(ha, dev) {
		if (programmed_uc >= EMAC_SPEC_ADDR_MAX - 1)
			break;
		spec_addr.bottom = get_unaligned_le32(ha->addr);
		spec_addr.top = get_unaligned_le16(ha->addr + 4);
		gemac_set_laddrN(priv->EMAC_baseaddr, &spec_addr, programmed_uc + 2);
		programmed_uc++;
	}

	for (slot = programmed_uc + 2; slot <= EMAC_SPEC_ADDR_MAX; slot++)
		gemac_set_laddrN(priv->EMAC_baseaddr, &zero_addr, slot);

	if (netdev_uc_count(dev) > EMAC_SPEC_ADDR_MAX - 1)
		gemac_enable_unicast(priv->EMAC_baseaddr);
	else
		gemac_disable_unicast(priv->EMAC_baseaddr);

	spin_unlock_irqrestore(&priv->lock, flags);
}

static int pfe_eth_set_features(struct net_device *dev, netdev_features_t features)
{
	struct pfe_eth_priv_s *priv = netdev_priv(dev);
	unsigned long flags;

	if (!netif_running(dev))
		return 0;
	spin_lock_irqsave(&priv->lock, flags);
	if (features & NETIF_F_RXCSUM)
		gemac_enable_rx_checksum_offload(priv->EMAC_baseaddr);
	else
		gemac_disable_rx_checksum_offload(priv->EMAC_baseaddr);
	spin_unlock_irqrestore(&priv->lock, flags);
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
	/* SIOCGMIIPHY/SIOCGMIIREG/SIOCSMIIREG -- phy_do_ioctl() dispatches
	 * to phy_mii_ioctl() when a phydev is attached. Wired up for raw
	 * MII register access (mii-tool and similar), not otherwise used
	 * by this driver.
	 */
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

/*
 * This board's barebox has no per-unit DT (its DTB is compiled into this
 * kernel image, not read from flash/OTP), so the real, per-unit hardware
 * MAC address(es) reach Linux the same way they did under the 3.2.26
 * vendor kernel's legacy ATAG boot path: a "mac_addr=" kernel command
 * line parameter (comma-separated, up to one per GEM), set by barebox's
 * boot script. Confirmed present on this board's real boot log:
 * "commandline: ... mac_addr=00:90:A9:D0:AA:4F ...".
 */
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
	struct clk *extphy_clk;
	int rc;

	if (id >= PFE_GEM_MAX)
		return -EINVAL;
	if (pfe_gem_netdev[id]) {
		dev_err(pfe->dev, "%pOF: gem%u already registered\n", np, id);
		return -EEXIST;
	}

	/*
	 * Each GEM has its own "extphy" reference clock line
	 * (LS1024A_CLK_EXTPHY0/1/2 in clk-ls1024a.c) distinct from the pfe
	 * node's shared "gemtx" -- confirmed on real hardware to be required
	 * for this GEM's PHY management (MDIO) to keep working at all. Without
	 * it, MDIO reads/writes still complete (the bus protocol handshake
	 * itself doesn't need it) but every read past the first ~1-2s of
	 * boot silently returns the last successfully-read value instead of
	 * the register actually requested -- traced to the kernel's own
	 * "clk: Disabling unused clocks" late boot step physically gating
	 * this line off. gem0 isn't its own struct device, so use
	 * of_clk_get_by_name() + clk_prepare_enable() with cleanup tied to
	 * pfe->dev via devm_add_action_or_reset().
	 */
	extphy_clk = of_clk_get_by_name(np, "extphy");
	if (IS_ERR(extphy_clk)) {
		if (PTR_ERR(extphy_clk) == -EPROBE_DEFER)
			return -EPROBE_DEFER;
		dev_warn(pfe->dev, "%pOF: no extphy clock (rc=%ld) -- MDIO may stop working after boot\n",
			 np, PTR_ERR(extphy_clk));
	} else {
		rc = clk_prepare_enable(extphy_clk);
		if (rc) {
			clk_put(extphy_clk);
			return rc;
		}
		rc = devm_add_action_or_reset(pfe->dev, pfe_eth_extphy_clk_release, extphy_clk);
		if (rc)
			return rc;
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
	/* Reserve room for struct hif_hdr ahead of skb->data. */
	dev->needed_headroom = sizeof(struct hif_hdr);
	dev->pcpu_stat_type = NETDEV_PCPU_STAT_TSTATS;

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

	if (of_get_ethdev_address(np, dev)) {
		if (pfe_boot_mac_valid[id])
			eth_hw_addr_set(dev, pfe_boot_mac_addr[id]);
		else
			eth_hw_addr_random(dev);
	}

	rc = register_netdev(dev);
	if (rc) {
		dev_err(pfe->dev, "register_netdev() failed for gem%u: %d\n", id, rc);
		of_node_put(priv->of_node);
		free_netdev(dev);
		return rc;
	}

	dev_info(pfe->dev, "gem%u registered as %s (phy-mode %s)\n",
		 id, dev->name, phy_modes(priv->phy_mode));

	pfe_gem_netdev[id] = dev;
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

	/*
	 * Enabled for the platform device's whole lifetime so late_initcall
	 * ("clk: Disabling unused clocks") does not gate "gemtx" off between
	 * probe and the first .ndo_open().
	 */
	pfe->clk_gem_tx = devm_clk_get_enabled(pfe->dev, "gemtx");
	if (IS_ERR(pfe->clk_gem_tx))
		return dev_err_probe(pfe->dev, PTR_ERR(pfe->clk_gem_tx),
				     "failed to get/enable gemtx clock\n");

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
