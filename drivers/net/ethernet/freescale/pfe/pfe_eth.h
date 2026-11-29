/* SPDX-License-Identifier: GPL-2.0 */
/*
 * net_device / MDIO / PHY and TX/RX data-path definitions for PFE GEM0..GEM2
 * on NXP/Mindspeed LS1024A (Linux 6.18).
 *
 * Ported from the 3.2.26 vendor tree's pfe_ctrl/pfe_eth.h, trimmed to match
 * the centralized HIF-level NAPI architecture:
 *  - Per-net_device lro/low/high NAPI instances from the 3.2.26 driver are
 *    dropped in favor of the single shared HIF NAPI poll (struct pfe_hif.napi)
 *    demultiplexing frames to registered clients.
 *  - Hardware TSO / per-queue QoS credit accounting remain out of scope;
 *    all traffic from a GEM port is submitted on PFE_ETH_TXQ (queue 0) with
 *    scatter-gather DMA and BQL + stop/wake-queue flow control.
 */
#ifndef _PFE_ETH_H_
#define _PFE_ETH_H_

#include <linux/atomic.h>
#include <linux/if_ether.h>
#include <linux/mii.h>
#include <linux/netdevice.h>
#include <linux/phy.h>
#include <linux/spinlock.h>
#include <linux/types.h>

#include "pfe_hif_lib.h"
#include "pfe_hw_lib.h"

#define EMAC_TXQ_CNT		16
#define EMAC_TXQ_DEPTH		HIF_TX_DESC_NT
#define EMAC_RXQ_CNT		3
#define EMAC_RXQ_DEPTH		HIF_RX_DESC_NT
#define PFE_GEM_MAX		3
#define EMAC_MDIO_TIMEOUT	1000

#ifndef PFE_ETH_TXQ
#define PFE_ETH_TXQ		0
#endif

#ifndef PFE_ETH_TX_FREE_MAX
#define PFE_ETH_TX_FREE_MAX	64
#endif

#ifndef PFE_TX_STOP_THRES
#define PFE_TX_STOP_THRES	32
#endif

#ifndef PFE_TX_WAKE_THRES
#define PFE_TX_WAKE_THRES	128
#endif

#ifndef PFE_TX_MIN_HEADLEN
#define PFE_TX_MIN_HEADLEN	ETH_HLEN
#endif

#ifndef EMAC_HASH_REG_BITS
#define EMAC_HASH_REG_BITS	64
#endif

#ifndef EMAC_SPEC_ADDR_MAX
#define EMAC_SPEC_ADDR_MAX	32
#endif

struct pfe_eth_sw_stats {
	atomic64_t tx_sg_pkts;
	atomic64_t tx_sg_frags;
	atomic64_t tx_sg_linearized;
	atomic64_t tx_queue_stops;
	atomic64_t tx_queue_wakes;
	atomic64_t tx_busy_retries;
	atomic64_t tx_timeouts;
};

struct pfe_eth_priv_s {
	struct pfe *pfe;
	struct hif_client_s client;

	/*
	 * TMU TX queue numbers this GEM's traffic is scheduled on: TMU queues
	 * 0-5 are reserved for PFE-internal traffic classes in the vendor
	 * design; each GEM gets a low/high priority pair starting at 6.
	 */
	int low_tmuQ;
	int high_tmuQ;
	struct net_device *dev;
	struct device_node *of_node;
	unsigned int id;

	spinlock_t lock;		/* protects oldspeed/oldduplex/oldlink & EMAC regs */
	spinlock_t tx_clean_lock;	/* protects TX completion/BQL/stop-wake state */
	unsigned int tx_wake_thres;
	bool tx_irq_requested;
	bool closing;

	void __iomem *EMAC_baseaddr;
	void __iomem *GPI_baseaddr;
	phy_interface_t phy_mode;
	struct phy_device *phydev;
	int oldspeed;
	int oldduplex;
	int oldlink;

	/* Shared across all GEMs on this PFE (wired through GEM0/EMAC1). */
	struct mii_bus *mii_bus;
	struct pfe_eth_sw_stats sw_stats;
};

int pfe_eth_init(struct pfe *pfe);
void pfe_eth_exit(struct pfe *pfe);

#endif /* _PFE_ETH_H_ */
