/* SPDX-License-Identifier: GPL-2.0 */
/*
 * net_device / MDIO / PHY and TX/RX data-path definitions for PFE GEM0..GEM2
 * (Linux 6.18).
 */
#ifndef _PFE_ETH_H_
#define _PFE_ETH_H_

#include <linux/atomic.h>
#include <linux/mii.h>
#include <linux/netdevice.h>
#include <linux/phy.h>
#include <linux/spinlock.h>
#include <linux/types.h>

#include "pfe_hif_lib.h"

#define PFE_GEM_MAX		3
#define EMAC_MDIO_TIMEOUT	1000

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

	struct net_device *dev;
	struct device_node *of_node;
	unsigned int id;

	spinlock_t lock;		/* protects oldspeed/oldduplex/oldlink */
	spinlock_t tx_clean_lock;	/* protects TX completion/BQL/stop-wake state */
	unsigned int tx_wake_thres;
	bool tx_irq_requested;
	bool closing;

	void __iomem *EMAC_baseaddr;
	void __iomem *GPI_baseaddr;

	struct phy_device *phydev;
	phy_interface_t phy_mode;
	int oldspeed;
	int oldduplex;
	int oldlink;

	struct mii_bus *mii_bus;
	struct pfe_eth_sw_stats sw_stats;
};

int pfe_eth_init(struct pfe *pfe);
void pfe_eth_exit(struct pfe *pfe);

#endif /* _PFE_ETH_H_ */
