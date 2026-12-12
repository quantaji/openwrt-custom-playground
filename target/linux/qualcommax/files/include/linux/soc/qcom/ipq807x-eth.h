/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * What the IPQ807x Ethernet driver does for the NSS firmware loader. The
 * queue to ring table and the CPU port's gate are registers of the Ethernet
 * hardware, so the Ethernet driver writes them; when to do it only the loader
 * knows.
 *
 * Every function takes the Ethernet switch's device, which must be bound to
 * its driver: the caller holds a device link to it.
 */

#ifndef __LINUX_SOC_QCOM_IPQ807X_ETH_H
#define __LINUX_SOC_QCOM_IPQ807X_ETH_H

#include <linux/types.h>

struct device;

int ipq807x_cpu_rx_gate(struct device *dev, bool open);
unsigned int ipq807x_qid2rid_host_entry(struct device *dev);
int ipq807x_qid2rid_read(struct device *dev, unsigned int entry, u32 *val);
int ipq807x_qid2rid_restore_host(struct device *dev);
int ipq807x_qid2rid_restore_all(struct device *dev);

#endif /* __LINUX_SOC_QCOM_IPQ807X_ETH_H */
