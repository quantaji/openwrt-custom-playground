// SPDX-License-Identifier: GPL-2.0-only
/*
 * Qualcomm NSS firmware loader: starts the packet processing cores of an
 * IPQ807x SoC with the NSS firmware and waits until each says it is up.
 *
 * Each core is a device of its own and comes up on its own. A core runs its
 * firmware once in a boot of the system: nothing tells the host that a core
 * it has put back into reset has really stopped, so a core that was released
 * is not started again and the module cannot be unloaded.
 *
 * The firmware of the core that is wired to the Ethernet switch rewrites the
 * EDMA's queue to ring table when it starts. Until the host's part of the
 * table is back, a frame for the host would go to a ring of the firmware
 * that holds no buffer, and that stops every RX ring. So the PPE is kept
 * from handing frames to the CPU port from before the core is released until
 * the table is right again.
 */

#include <linux/cleanup.h>
#include <linux/compiler.h>
#include <linux/clk.h>
#include <linux/completion.h>
#include <linux/dev_printk.h>
#include <linux/device.h>
#include <linux/dma-mapping.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/ioport.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/of.h>
#include <linux/of_platform.h>
#include <linux/of_reserved_mem.h>
#include <linux/platform_device.h>
#include <linux/property.h>
#include <linux/soc/qcom/ipq807x-eth.h>
#include <linux/types.h>

#include <asm/byteorder.h>

#include "nss.h"

/* How long the firmware gets to say that it is up */
#define NSS_READY_TIMEOUT_MS	5000
/* How long it then gets to clear the queue to ring table */
#define NSS_TABLE_TIMEOUT_US	1000000
#define NSS_TABLE_POLL_US	1000

static DEFINE_MUTEX(nss_slots_lock);
static struct nss_boot_slot nss_slots[NSS_MAX_CORES];

/* The slot of a device: the one it had before, or a free one */
static struct nss_boot_slot *nss_boot_slot_get(struct device *dev)
{
	struct nss_boot_slot *free = NULL;
	int i;

	guard(mutex)(&nss_slots_lock);

	for (i = 0; i < NSS_MAX_CORES; i++) {
		if (nss_slots[i].dev == dev)
			return &nss_slots[i];
		if (!nss_slots[i].dev && !free)
			free = &nss_slots[i];
	}

	if (free)
		free->dev = dev;

	return free;
}

/*
 * A core whose node points at the Ethernet switch has firmware that drives
 * rings of the switch's EDMA. Such a core needs the Ethernet driver bound
 * for as long as it is bound itself: the link is made before the driver's
 * data is looked at, so the switch cannot go away in between.
 */
static int nss_eth_get(struct nss_core *core)
{
	struct device *dev = core->dev;
	struct platform_device *eth;
	struct device_node *np;
	int ret = 0;

	np = of_parse_phandle(dev->of_node, "qcom,ppe", 0);
	if (!np)
		return 0;

	eth = of_find_device_by_node(np);
	of_node_put(np);
	if (!eth)
		return -EPROBE_DEFER;

	if (!device_link_add(dev, &eth->dev, DL_FLAG_AUTOREMOVE_CONSUMER))
		ret = dev_err_probe(dev, -EINVAL,
				    "cannot link to the Ethernet switch\n");
	else if (!platform_get_drvdata(eth))
		ret = -EPROBE_DEFER;
	else
		core->eth_dev = &eth->dev;

	put_device(&eth->dev);

	return ret;
}

/*
 * The firmware clears the queue to ring table after it has said that it is
 * up, entry by entry, and does not write the host's entry again. That entry
 * reading 0 says the firmware is past it: now it can be put back, and with
 * it right the frames for the host go to the host's rings again.
 */
static int nss_edma_settle(struct nss_core *core)
{
	struct device *eth = core->eth_dev;
	unsigned int entry = ipq807x_qid2rid_host_entry(eth);
	struct device *dev = core->dev;
	int ret, late;
	u32 val;

	late = read_poll_timeout(ipq807x_qid2rid_read, ret, ret || !val,
				 NSS_TABLE_POLL_US, NSS_TABLE_TIMEOUT_US,
				 false, eth, entry, &val);
	if (ret) {
		dev_err(dev, "cannot read the queue to ring table: %d\n", ret);
		return ret;
	}
	if (late) {
		dev_err(dev, "the firmware did not clear the queue to ring table\n");
		return late;
	}

	ret = ipq807x_qid2rid_restore_host(eth);
	if (ret) {
		dev_err(dev, "the host's entry of the queue to ring table read back wrong: %d\n",
			ret);
		return ret;
	}

	ret = ipq807x_cpu_rx_gate(eth, true);
	if (ret) {
		dev_err(dev, "cannot open the CPU port RX gate: %d\n", ret);
		return ret;
	}

	core->gate_closed_us = ktime_us_delta(ktime_get(),
					      core->gate_closed_at);

	return 0;
}

/*
 * A core that was released is stopped, at a failed start and when the
 * device is unbound. The host cannot tell whether the core really stopped.
 * What it can do is write the whole queue to ring table back and read it:
 * only if it reads right may frames go to the CPU port again. The memory the
 * firmware was given stays where it is and the clocks of the core stay on:
 * the core cannot be started again before a reboot anyway.
 */
static void nss_boot_undo(struct nss_core *core)
{
	struct device *dev = core->dev;
	int ret, gate;

	nss_ipc_stop(core, false);
	dev_info(dev, "reset written to the core, its memory and clocks are kept until reboot\n");

	if (core->eth_dev) {
		ret = ipq807x_qid2rid_restore_all(core->eth_dev);
		gate = ipq807x_cpu_rx_gate(core->eth_dev, !ret);
		if (ret && gate)
			dev_err(dev, "queue to ring table read back wrong after it was restored: %d, and the CPU port RX gate could not be closed: %d\n",
				ret, gate);
		else if (ret)
			dev_err(dev, "queue to ring table read back wrong after it was restored: %d, CPU port RX gate left closed, no Ethernet RX until reboot\n",
				ret);
		else if (gate)
			dev_err(dev, "queue to ring table restored and read back, but the CPU port RX gate could not be opened: %d, no Ethernet RX until reboot\n",
				gate);
		else
			dev_info(dev, "queue to ring table restored and read back, CPU port RX gate open\n");
	}

	free_irq(core->ready_irq, core);
	core->state = NSS_STATE_FAILED;
}

/*
 * Wait for the firmware to say that it is up. When the time is over the
 * interrupt is switched off first, so that what the handler wrote can be
 * read; an interrupt that came in that last moment still counts.
 */
static int nss_wait_ready(struct nss_core *core)
{
	unsigned long timeout = msecs_to_jiffies(NSS_READY_TIMEOUT_MS);
	struct device *dev = core->dev;
	u32 magic;

	if (wait_for_completion_timeout(&core->ready, timeout))
		return 0;

	disable_irq(core->ready_irq);
	if (try_wait_for_completion(&core->ready)) {
		/* The handler has switched it off as well */
		enable_irq(core->ready_irq);
		return 0;
	}

	magic = le32_to_cpu(READ_ONCE(core->if_map->magic));
	if (core->ready_irq_count)
		dev_err(dev, "firmware not up after %u ms: %u interrupts, the magic read %#x at the last one\n",
			NSS_READY_TIMEOUT_MS, core->ready_irq_count,
			core->ready_magic_seen);
	else if (magic == NSS_IF_MAGIC)
		dev_err(dev, "firmware not up after %u ms: the magic is written, no interrupt came\n",
			NSS_READY_TIMEOUT_MS);
	else
		dev_err(dev, "firmware not up after %u ms: the magic is %#x, no interrupt came\n",
			NSS_READY_TIMEOUT_MS, magic);

	return -ETIMEDOUT;
}

static int nss_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct nss_boot_slot *slot;
	struct nss_core *core;
	struct resource *imem;
	struct resource load;
	int ret;

	slot = nss_boot_slot_get(dev);
	if (!slot)
		return dev_err_probe(dev, -ENOSPC,
				     "more cores than the driver knows of\n");
	if (slot->released) {
		dev_err(dev, "this core was already released in this boot, reboot to use it again\n");
		return -EBUSY;
	}

	core = devm_kzalloc(dev, sizeof(*core), GFP_KERNEL);
	if (!core)
		return -ENOMEM;

	core->dev = dev;
	core->soc = device_get_match_data(dev);
	core->slot = slot;
	init_completion(&core->ready);
	platform_set_drvdata(pdev, core);

	core->regs = devm_platform_ioremap_resource(pdev, 0);
	if (IS_ERR(core->regs))
		return dev_err_probe(dev, PTR_ERR(core->regs),
				     "cannot map the core's registers\n");

	core->imem = devm_platform_get_and_ioremap_resource(pdev, 1, &imem);
	if (IS_ERR(core->imem))
		return dev_err_probe(dev, PTR_ERR(core->imem),
				     "cannot map the core's on-chip memory\n");
	core->imem_phys = imem->start;
	core->imem_size = resource_size(imem);

	ret = of_reserved_mem_region_to_resource(dev->of_node, 0, &load);
	if (ret)
		return dev_err_probe(dev, ret, "no memory region to load to\n");
	core->load_phys = load.start;
	core->load_size = resource_size(&load);
	core->load = devm_ioremap(dev, core->load_phys, core->load_size);
	if (!core->load)
		return dev_err_probe(dev, -ENOMEM,
				     "cannot map the load region\n");

	core->num_clks = devm_clk_bulk_get_all(dev, &core->clks);
	if (core->num_clks < 0)
		return dev_err_probe(dev, core->num_clks, "no clocks\n");

	ret = nss_core_get_resets(core);
	if (ret)
		return ret;

	core->ready_irq = platform_get_irq_byname(pdev, "empty-buffer-sos");
	if (core->ready_irq < 0)
		return core->ready_irq;

	ret = device_property_read_string(dev, "firmware-name",
					  &core->fw_name);
	if (ret)
		return dev_err_probe(dev, ret, "no firmware-name\n");

	/* The firmware takes addresses of 32 bits */
	ret = dma_set_mask_and_coherent(dev, DMA_BIT_MASK(32));
	if (ret)
		return ret;

	ret = nss_eth_get(core);
	if (ret)
		return ret;

	ret = nss_ipc_get(pdev, core);
	if (ret)
		return ret;

	ret = clk_bulk_prepare_enable(core->num_clks, core->clks);
	if (ret) {
		nss_ipc_unwind(core);
		return dev_err_probe(dev, ret, "cannot enable the clocks\n");
	}

	nss_core_assert_reset(core);

	ret = nss_fw_load(core);
	if (ret)
		goto err_clk;

	ret = nss_meminfo_setup(core);
	if (ret)
		goto err_mem;

	ret = nss_rings_setup(core);
	if (ret)
		goto err_mem;

	/*
	 * Nothing clears what the interrupt controller holds pending for an
	 * edge interrupt when it is requested or enabled. The core is held
	 * in reset here and raises nothing, so what is pending now is old:
	 * it is cleared, and every interrupt that comes after the core is
	 * released was raised by this start of the firmware.
	 */
	ret = request_irq(core->ready_irq, nss_ready_irq, IRQF_NO_AUTOEN,
			  dev_name(dev), core);
	if (ret) {
		dev_err(dev, "cannot request the interrupt: %d\n", ret);
		goto err_mem;
	}

	ret = irq_set_irqchip_state(core->ready_irq, IRQCHIP_STATE_PENDING,
				    false);
	if (ret) {
		dev_err(dev, "cannot clear the pending interrupt: %d\n", ret);
		goto err_irq;
	}

	ret = nss_ipc_clear(core);
	if (ret)
		goto err_irq;
	enable_irq(core->ready_irq);

	if (core->eth_dev) {
		ret = ipq807x_cpu_rx_gate(core->eth_dev, false);
		if (ret) {
			dev_err(dev, "cannot close the CPU port RX gate: %d\n", ret);
			goto err_irq;
		}
		core->gate_closed_at = ktime_get();
	}

	/* From here on there is no way back to a core that may be started */
	slot->released = true;
	core->state = NSS_STATE_RELEASED;
	core->released_at = ktime_get();
	nss_core_release(core);

	ret = nss_wait_ready(core);
	if (!ret && core->eth_dev)
		ret = nss_edma_settle(core);
	if (ret) {
		nss_boot_undo(core);
		return ret;
	}

	synchronize_irq(core->ready_irq);
	ret = nss_ipc_start(core);
	if (ret) {
		dev_err(dev, "通信建立失败 %d\n", ret);
		nss_boot_undo(core);
		return ret;
	}
	core->state = NSS_STATE_READY;

	if (core->eth_dev)
		dev_info(dev, "firmware %s (%zu bytes, version %s) up %lld us after release, CPU port RX gate closed for %lld us\n",
			 core->fw_name, core->fw_size, core->fw_version,
			 ktime_us_delta(core->ready_at, core->released_at),
			 core->gate_closed_us);
	else
		dev_info(dev, "firmware %s (%zu bytes, version %s) up %lld us after release\n",
			 core->fw_name, core->fw_size, core->fw_version,
			 ktime_us_delta(core->ready_at, core->released_at));

	return 0;

err_irq:
	free_irq(core->ready_irq, core);
err_mem:
	nss_mem_free(core);
err_clk:
	clk_bulk_disable_unprepare(core->num_clks, core->clks);
	nss_ipc_unwind(core);
	return ret;
}

/*
 * Only the driver core calls this, before the Ethernet switch a core is
 * linked to is unbound: the driver cannot be unbound by hand.
 */
static void nss_remove(struct platform_device *pdev)
{
	struct nss_core *core = platform_get_drvdata(pdev);

	if (core->state == NSS_STATE_RELEASED ||
	    core->state == NSS_STATE_READY)
		nss_boot_undo(core);
}

/* So that the next kernel finds the cores in reset */
static void nss_shutdown(struct platform_device *pdev)
{
	struct nss_core *core = platform_get_drvdata(pdev);

	if (core->state == NSS_STATE_RELEASED ||
	    core->state == NSS_STATE_READY)
		nss_ipc_stop(core, true);
}

static const struct nss_soc_data ipq8074_nss_data = {
	.core_amc	= 1,
	.core_bar	= 0x3c000000,
	.int_stat2_type	= 0xffff,
	.int_stat3_type	= 0xff,
	.ifetch_range	= 0xbf004001,

	.h2n_rings	= 11,
	.n2h_rings	= 5,
	.ring_size	= 128,
	.ring_slots	= 130,
};

static const struct of_device_id nss_of_match[] = {
	{ .compatible = "qcom,ipq8074-nss", .data = &ipq8074_nss_data },
	{},
};
MODULE_DEVICE_TABLE(of, nss_of_match);

static struct platform_driver nss_driver = {
	.driver = {
		.name = "qcom-nss",
		.of_match_table = nss_of_match,
		.suppress_bind_attrs = true,
	},
	.probe = nss_probe,
	.remove = nss_remove,
	.shutdown = nss_shutdown,
};

/* There is no exit: a core that has run cannot be started again */
static int __init nss_init(void)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(nss_slots); i++) {
		spin_lock_init(&nss_slots[i].lock);
		init_waitqueue_head(&nss_slots[i].idle);
	}
	return platform_driver_register(&nss_driver);
}
module_init(nss_init);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Qualcomm NSS firmware loader");
