/* SPDX-License-Identifier: GPL-2.0-or-later OR MIT */
/*
 * Qualcomm IPQ807x Ethernet driver: one driver for the PPE and its EDMA.
 */

#ifndef __IPQ807X_PPE_H
#define __IPQ807X_PPE_H

#include <linux/clk.h>
#include <linux/interrupt.h>
#include <linux/mutex.h>
#include <linux/netdevice.h>
#include <linux/spinlock.h>
#include <linux/phylink.h>
#include <linux/regmap.h>
#include <linux/reset.h>
#include <linux/types.h>
#include <linux/workqueue.h>
#include <net/devlink.h>

#include "ppe_regs.h"

struct psch_tdm_entry;
struct bm_tdm_entry;

struct psch_tdm_data {
	const struct psch_tdm_entry *entries;
	int num;
};

struct bm_tdm_data {
	const struct bm_tdm_entry *entries;
	int num;
};

/* Per-SoC parameters. They live in the driver, not in the device tree. */
struct ppe_soc_data {
	/* PPE ports: the CPU port 0, the six MAC ports and port 7 */
	u8 num_ports;
	u8 num_gmacs;
	/* Ports from this one on have a 10G MAC (XGMAC) next to their GMAC */
	u8 first_xgmac_port;
	u8 mru_mtu_ctrl_stride;
	u8 bm_phy_end;
	u8 bm_internal_start;
	u16 bm_group_buf;
	u16 bm_ceiling;
	u16 qm_total_buf;
	u16 qm_ceiling;
	u16 qm_green_max;
	const struct psch_tdm_data *psch_tdm;
	const struct bm_tdm_data *bm_tdm;

	/* EDMA register groups whose position differs between SoCs */
	u32 edma_txcmpl_base;
	u32 edma_tx_int_base;

	/* How many rings of each kind the EDMA has */
	u8 edma_num_txdesc_rings;
	u8 edma_num_txcmpl_rings;
	u8 edma_num_rxfill_rings;
	u8 edma_num_rxdesc_rings;

	/* The rings the host uses are the highest numbered ones of each kind:
	 * one RX ring and one RX fill ring for each CPU, up to this many, ...
	 */
	u8 edma_max_rx_groups;
	/* ... and for sending the TX rings from this number up: the lower
	 * ones are a firmware's or share a register with one of those. Every
	 * port has TX rings of its own, so many for a port with a 10G MAC
	 * and so many for the others. There are as many TX completion rings
	 * as the port with the most TX rings has.
	 */
	u8 edma_tx_ring_first;
	u8 edma_tx_rings_xgmac;
	u8 edma_tx_rings_gmac;
	/* The first of the PPE queues that carry packets for the host. They
	 * fill one entry of the EDMA's queue to ring table.
	 */
	u8 edma_host_queue_base;
	u16 max_mtu;

	bool edma_burst_enable;
	bool edma_axiw_enable;

	/* Frames shorter than this are padded before they go to the EDMA */
	u8 edma_tx_min_size;
	/* The error interrupts this EDMA has */
	u32 edma_misc_int_mask;
};

struct ppe_device;

struct ppe_mib_stat {
	u64 total;
	u64 last;
};

#define EDMA_MAX_RX_GROUPS	4
/* How many unicast queues a port has in the PPE on its way out */
#define PPE_PORT_UCAST_QUEUES	16
#define EDMA_MAX_TX_QUEUES	4
#define EDMA_NUM_TXDESC_RINGS	24

/* One front-panel port. This is the private data of the port's netdev. */
struct ppe_port {
	struct ppe_device *ppe_dev;
	struct net_device *netdev;
	struct device_node *np;
	int port_id;
	bool registered;

	struct phylink *phylink;
	struct phylink_config phylink_config;
	/* The speed the MAC was last brought up at; 0 before the first link */
	int mac_speed;
	/* How many TX queues the port has. Each one has a TX ring of its
	 * own: the hardware's ring tx_ring_base for queue 0 and the ones
	 * after it.
	 */
	u8 num_txq;
	u8 tx_ring_base;
	/* The TX completion ring queue 0 reports to; the queues after it
	 * report to the completion rings that follow
	 */
	u8 tx_cmpl_base;
	/* For each TX queue: how many packets were put into its TX ring, how
	 * often the queue was stopped because the ring was full, and how
	 * often it was woken again
	 */
	u64 tx_ring_packets[EDMA_MAX_TX_QUEUES];
	u64 tx_ring_stopped[EDMA_MAX_TX_QUEUES];
	/* Woken by the completion poll, and woken again at once by the
	 * sending side: each has one writer
	 */
	u64 tx_ring_woken[EDMA_MAX_TX_QUEUES];
	u64 tx_ring_rewoken[EDMA_MAX_TX_QUEUES];

	struct devlink_port devlink_port;
	bool devlink_registered;

	/* MAC counters: what has been added up so far and what each counter
	 * read the last time. The GMAC's and the XGMAC's counters are apart,
	 * and a port reset clears them, so after either the next reading is
	 * only taken as the new starting point.
	 */
	spinlock_t stats_lock;
	struct ppe_mib_stat *mib;
	bool mib_xgmac;
	bool mib_rebase;
	/* What the PPE dropped in each of the port's unicast queues: counters
	 * of 32 bits like the MAC's
	 */
	u32 qdrop_last[PPE_PORT_UCAST_QUEUES][PPE_QM_UNI_DROP_COUNTERS];
	u64 qdrop_total[PPE_PORT_UCAST_QUEUES];
	/* When the counters were last read, and how often two readings were
	 * so far apart that a counter of 32 bits may have gone round between
	 * them: what was added up for that time may be short
	 */
	unsigned long stats_read_at;
	bool stats_read_once;
	u64 stats_read_late;
	/* Which MAC the link is on */
	bool xgmac_in_use;

	struct clk *mac_clk;
	struct clk *rx_clk;
	struct clk *tx_clk;
	struct reset_control *rst;
};

/* One EDMA ring. Which of the fields below are used depends on the kind of
 * ring.
 */
struct edma_ring {
	struct ppe_device *ppe_dev;
	void *desc;
	dma_addr_t dma;
	u16 count;
	/* The ring's number in the hardware */
	u8 id;

	/* RX ring, RX fill ring and TX completion ring: the interrupt.
	 * RX ring and TX completion ring: the poll.
	 */
	int irq;
	bool irq_requested;
	char irq_name[16];
	struct napi_struct napi;

	/* RX fill ring: the page in each slot and where the pages come from.
	 * The slots are filled by the RX ring's poll only.
	 */
	struct page **page_store;
	struct page_pool *page_pool;

	/* RX ring: its fill ring, and a frame the hardware spread over
	 * several buffers of which not all have arrived yet
	 */
	struct edma_ring *fill;
	struct sk_buff *frame;
	bool frame_drop;
	u64 rx_packets;
	u64 rx_nobuf;
	u64 rx_frame_err;
	/* RX ring: how often a page came back that is not in the store, and
	 * how often the fill ring ran out of buffers
	 */
	u64 rx_bad_page;
	u64 rx_fill_empty;
	/* Fill ring: found without a single buffer and not refilled since */
	bool fill_empty;

	/* TX completion ring: how often a completion named no packet */
	u64 tx_no_packet;

	/* TX ring: the packet in each slot, and which TX queue of its port
	 * goes into it. A slot is filled under that TX queue's lock and
	 * emptied by the poll of the ring's completion ring.
	 */
	struct sk_buff **skb_store;
	u8 queue;
	/* TX ring: the port it belongs to */
	u8 port;
	/* TX ring: how far the driver has filled it, and how far the hardware
	 * had sent when the driver last asked. Both are the xmit side's.
	 */
	u16 prod;
	u16 cons;
};

/* The errors the EDMA reports with its error interrupt */
#define EDMA_MISC_NUM_ERRORS	9

/* What is handed to the health reporters with a report */
struct edma_hw_fault {
	u32 bits;
	u32 raw;
};

enum edma_ring_fault_kind {
	EDMA_RING_FAULT_BAD_PAGE,
	EDMA_RING_FAULT_NO_PACKET,
};

struct edma_ring_fault {
	u8 kind;
	u8 ring;
	u32 slot;
	u32 word[2];
};

/* Bits of edma.fault_flags */
enum {
	/* A fill ring is empty; it has to be reported; it has buffers again */
	EDMA_FAULT_FILL_EMPTY,
	EDMA_FAULT_FILL_REPORT,
	EDMA_FAULT_FILL_REFILLED,
};

struct edma {
	struct clk *sys_clk;
	struct clk *apb_clk;
	struct reset_control *rst;

	/* One RX ring with its fill ring for each CPU, at most
	 * EDMA_MAX_RX_GROUPS
	 */
	u8 num_rx;
	struct edma_ring rxdesc[EDMA_MAX_RX_GROUPS];
	struct edma_ring rxfill[EDMA_MAX_RX_GROUPS];

	/* TX rings by their number in the hardware; one the host does not
	 * use has no slots. TX completion rings by TX queue: completion ring
	 * n reports for the TX ring of every port's TX queue n.
	 */
	u8 num_txcmpl;
	struct edma_ring txdesc[EDMA_NUM_TXDESC_RINGS];
	struct edma_ring txcmpl[EDMA_MAX_TX_QUEUES];

	u32 rx_buffer_size;

	/* Never registered. They only carry the NAPI instances, the RX ones
	 * on one and the TX completion ones on the other, and give their
	 * threads a name.
	 */
	struct net_device *rx_napi_dev;
	struct net_device *tx_napi_dev;

	int misc_irq;
	/* The error interrupt. misc_lock guards the mask register, the copy
	 * of what is still unmasked in it, and what the handler leaves for
	 * the work to report.
	 */
	spinlock_t misc_lock;
	u32 misc_enabled;
	u32 misc_pending;
	u32 misc_raw;
	u64 misc_count[EDMA_MISC_NUM_ERRORS];
	/* How many error interrupts came with none of the unmasked errors set */
	u64 misc_unknown;

	/* Faults found by the polls, for the work to report */
	unsigned long fault_flags;
	/* Under misc_lock: a fault that has not been reported yet */
	bool ring_fault_pending;
	struct edma_ring_fault ring_fault;
	u8 fill_fault_ring;

	/* Reports to the health reporters: they may sleep */
	struct work_struct fault_work;
};

struct ppe_device {
	struct device *dev;
	struct regmap *regmap;
	const struct ppe_soc_data *soc;

	struct clk_bulk_data *clks;
	int num_clks;
	struct reset_control *rst;

	/* Serialises multi-register PPE table writes and read-modify-write
	 * sequences done from sleepable configuration paths.
	 */
	struct mutex config_lock;

	/* Indexed by PPE port number; NULL where the board has no port */
	struct ppe_port *ports[PPE_NUM_PORTS];
	/* How many CPUs get an RX ring and a PPE queue of their own */
	u8 num_rx_groups;
	/* How many TX rings a port with a 10G MAC has on this board: as many
	 * as the SoC allows where the rings go round, else as many as the
	 * other ports
	 */
	u8 tx_rings_xgmac;

	struct edma edma;
	struct delayed_work stats_work;

	struct devlink *devlink;
	/* What all ports carry as the switch they belong to: where the PPE's
	 * registers start
	 */
	struct netdev_phys_item_id switch_id;
	struct devlink_health_reporter *hw_reporter;
	struct devlink_health_reporter *ring_reporter;
	struct devlink_health_reporter *rxfill_reporter;
	/* Set once the devlink instance is registered: reports are only made
	 * from then on
	 */
	bool health_ready;
};

extern const struct psch_tdm_data hppe_psch_tdm_data;
extern const struct bm_tdm_data hppe_bm_tdm_data;

/* ppe_config.c */
void ppe_hw_config(struct ppe_device *ppe_dev);
unsigned int ppe_port_ucast_queue_base(int port_id);

/* ppe_port.c */
int ppe_port_clk_enable(struct ppe_port *port);
void ppe_port_clk_disable(struct ppe_port *port);
void ppe_port_mac_init(struct ppe_port *port);
int ppe_port_set_maxframe(struct ppe_port *port, int mtu);
int ppe_port_stats_alloc(struct ppe_port *port);
void ppe_port_stats_work(struct work_struct *work);
void ppe_port_get_stats64(struct ppe_port *port, struct rtnl_link_stats64 *s);
void ppe_port_get_pause_stats(struct ppe_port *port,
			      struct ethtool_pause_stats *s);
void ppe_port_get_eth_mac_stats(struct ppe_port *port,
				struct ethtool_eth_mac_stats *s);
void ppe_port_get_rmon_stats(struct ppe_port *port,
			     struct ethtool_rmon_stats *s,
			     const struct ethtool_rmon_hist_range **ranges);
int ppe_port_get_sset_count(struct ppe_port *port);
void ppe_port_get_strings(struct ppe_port *port, u8 *data);
void ppe_port_get_ethtool_stats(struct ppe_port *port, u64 *data);
int ppe_port_phylink_config(struct ppe_port *port);
extern const struct phylink_mac_ops ppe_port_phylink_mac_ops;

/* ppe_netdev.c */
int ppe_netdev_alloc_all(struct ppe_device *ppe_dev);
int ppe_netdev_register_all(struct ppe_device *ppe_dev);
void ppe_netdev_unregister_all(struct ppe_device *ppe_dev);
void ppe_netdev_destroy_all(struct ppe_device *ppe_dev);

/* ppe_devlink.c */
int ppe_devlink_alloc(struct ppe_device *ppe_dev);
int ppe_devlink_port_register(struct ppe_port *port);
void ppe_devlink_port_unregister(struct ppe_port *port);
int ppe_health_create(struct ppe_device *ppe_dev);
void ppe_health_destroy(struct ppe_device *ppe_dev);

/* ppe_ethtool.c */
extern const struct ethtool_ops ppe_ethtool_ops;

/* edma.c */
int edma_setup(struct ppe_device *ppe_dev);
void edma_teardown(struct ppe_device *ppe_dev);
int edma_ring_alloc(struct ppe_device *ppe_dev, struct edma_ring *ring,
		    int count);
void edma_ring_free(struct ppe_device *ppe_dev, struct edma_ring *ring);
void edma_qid2rid_write_host(struct ppe_device *ppe_dev);
void edma_misc_irq_enable(struct ppe_device *ppe_dev, bool enable);
int edma_misc_recover(struct ppe_device *ppe_dev);
const char *edma_misc_error_name(int i);
void edma_ring_fault_note(struct ppe_device *ppe_dev, u8 kind, u8 ring,
			  u32 slot, u32 word0, u32 word1);
void edma_fill_empty_note(struct ppe_device *ppe_dev, struct edma_ring *fill,
			  bool empty);

/* edma_rx.c */
int edma_rx_rings_alloc(struct ppe_device *ppe_dev);
void edma_rx_rings_free(struct ppe_device *ppe_dev);
void edma_rx_rings_configure(struct ppe_device *ppe_dev);
void edma_rx_irq_set(struct edma_ring *ring, bool enable);
irqreturn_t edma_rx_irq(int irq, void *ctx);
int edma_rx_poll(struct napi_struct *napi, int budget);

/* edma_tx.c */
struct edma_ring *edma_tx_ring_get(struct ppe_device *ppe_dev, int port_id,
				   int queue);
int edma_tx_rings_alloc(struct ppe_device *ppe_dev);
void edma_tx_rings_free(struct ppe_device *ppe_dev);
void edma_tx_rings_configure(struct ppe_device *ppe_dev);
void edma_tx_irq_set(struct edma_ring *ring, bool enable);
irqreturn_t edma_tx_irq(int irq, void *ctx);
int edma_tx_poll(struct napi_struct *napi, int budget);
void edma_tx_flush(struct ppe_device *ppe_dev, struct net_device *netdev,
		   unsigned int queue);
netdev_tx_t edma_xmit(struct ppe_device *ppe_dev, struct net_device *netdev,
		      struct sk_buff *skb);

#endif /* __IPQ807X_PPE_H */
