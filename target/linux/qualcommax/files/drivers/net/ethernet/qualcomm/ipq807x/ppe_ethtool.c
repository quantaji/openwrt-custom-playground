// SPDX-License-Identifier: GPL-2.0-or-later OR MIT
/*
 * ethtool operations of a PPE port. Everything about the link is phylink's.
 */

#include <linux/ethtool.h>
#include <linux/netdevice.h>
#include <linux/phylink.h>

#include "ppe.h"

static int ppe_ethtool_get_link_ksettings(struct net_device *netdev,
					  struct ethtool_link_ksettings *cmd)
{
	struct ppe_port *port = netdev_priv(netdev);

	return phylink_ethtool_ksettings_get(port->phylink, cmd);
}

static int ppe_ethtool_set_link_ksettings(struct net_device *netdev,
					  const struct ethtool_link_ksettings *cmd)
{
	struct ppe_port *port = netdev_priv(netdev);

	return phylink_ethtool_ksettings_set(port->phylink, cmd);
}

static int ppe_ethtool_nway_reset(struct net_device *netdev)
{
	struct ppe_port *port = netdev_priv(netdev);

	return phylink_ethtool_nway_reset(port->phylink);
}

static void ppe_ethtool_get_pauseparam(struct net_device *netdev,
				       struct ethtool_pauseparam *pause)
{
	struct ppe_port *port = netdev_priv(netdev);

	phylink_ethtool_get_pauseparam(port->phylink, pause);
}

static int ppe_ethtool_set_pauseparam(struct net_device *netdev,
				      struct ethtool_pauseparam *pause)
{
	struct ppe_port *port = netdev_priv(netdev);

	return phylink_ethtool_set_pauseparam(port->phylink, pause);
}

static int ppe_ethtool_get_sset_count(struct net_device *netdev, int sset)
{
	if (sset != ETH_SS_STATS)
		return -EOPNOTSUPP;

	return ppe_port_get_sset_count(netdev_priv(netdev));
}

static void ppe_ethtool_get_strings(struct net_device *netdev, u32 sset,
				    u8 *data)
{
	if (sset == ETH_SS_STATS)
		ppe_port_get_strings(netdev_priv(netdev), data);
}

static void ppe_ethtool_get_ethtool_stats(struct net_device *netdev,
					  struct ethtool_stats *stats,
					  u64 *data)
{
	ppe_port_get_ethtool_stats(netdev_priv(netdev), data);
}

static void ppe_ethtool_get_pause_stats(struct net_device *netdev,
					struct ethtool_pause_stats *stats)
{
	ppe_port_get_pause_stats(netdev_priv(netdev), stats);
}

static void ppe_ethtool_get_eth_mac_stats(struct net_device *netdev,
					  struct ethtool_eth_mac_stats *stats)
{
	ppe_port_get_eth_mac_stats(netdev_priv(netdev), stats);
}

static void
ppe_ethtool_get_rmon_stats(struct net_device *netdev,
			   struct ethtool_rmon_stats *stats,
			   const struct ethtool_rmon_hist_range **ranges)
{
	ppe_port_get_rmon_stats(netdev_priv(netdev), stats, ranges);
}

const struct ethtool_ops ppe_ethtool_ops = {
	.get_link		= ethtool_op_get_link,
	.get_link_ksettings	= ppe_ethtool_get_link_ksettings,
	.set_link_ksettings	= ppe_ethtool_set_link_ksettings,
	.nway_reset		= ppe_ethtool_nway_reset,
	.get_pauseparam		= ppe_ethtool_get_pauseparam,
	.set_pauseparam		= ppe_ethtool_set_pauseparam,
	.get_pause_stats	= ppe_ethtool_get_pause_stats,
	.get_eth_mac_stats	= ppe_ethtool_get_eth_mac_stats,
	.get_rmon_stats		= ppe_ethtool_get_rmon_stats,
	.get_sset_count		= ppe_ethtool_get_sset_count,
	.get_strings		= ppe_ethtool_get_strings,
	.get_ethtool_stats	= ppe_ethtool_get_ethtool_stats,
};
