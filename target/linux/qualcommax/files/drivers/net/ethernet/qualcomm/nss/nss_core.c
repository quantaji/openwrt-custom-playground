// SPDX-License-Identifier: GPL-2.0-only
/*
 * Qualcomm NSS firmware loader: a core's reset lines and registers, its
 * firmware image, and the interrupt with which the firmware says it is up.
 *
 * The order in which a core is released is the one of qca-nss-drv, the order
 * in which it is halted the reverse of it.
 */

#include <linux/array_size.h>
#include <linux/compiler.h>
#include <linux/completion.h>
#include <linux/ctype.h>
#include <linux/delay.h>
#include <linux/dev_printk.h>
#include <linux/device.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/firmware.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/reset.h>
#include <linux/string.h>
#include <linux/types.h>

#include <asm/byteorder.h>

#include "nss.h"

static const char * const nss_reset_names[NSS_NUM_RESETS] = {
	[NSS_RST_CLKRST_CLAMP]	= "clkrst-clamp",
	[NSS_RST_CORE_CLAMP]	= "core-clamp",
	[NSS_RST_AXI]		= "axi",
	[NSS_RST_AHB]		= "ahb",
	[NSS_RST_NC_AXI]	= "nc-axi",
};

int nss_core_get_resets(struct nss_core *core)
{
	struct device *dev = core->dev;
	const char *name;
	int i;

	for (i = 0; i < NSS_NUM_RESETS; i++) {
		name = nss_reset_names[i];
		core->rst[i] = devm_reset_control_get_exclusive(dev, name);
		if (IS_ERR(core->rst[i]))
			return dev_err_probe(dev, PTR_ERR(core->rst[i]),
					     "no %s reset line\n", name);
	}

	return 0;
}

/*
 * Put the core's lines of the clock controller into reset. This alone is
 * what is done before the image is copied: the core may still run what an
 * earlier kernel started if that kernel did not get to shut down, and its
 * own registers are not written while its buses may be held in reset.
 *
 * The clock controller writes its register and does not report whether the
 * core took it, so there is nothing to return.
 */
void nss_core_assert_reset(struct nss_core *core)
{
	reset_control_assert(core->rst[NSS_RST_CORE_CLAMP]);
	reset_control_assert(core->rst[NSS_RST_NC_AXI]);
	reset_control_assert(core->rst[NSS_RST_AHB]);
	reset_control_assert(core->rst[NSS_RST_AXI]);
	usleep_range(10, 20);
	reset_control_assert(core->rst[NSS_RST_CLKRST_CLAMP]);
}

void nss_core_release(struct nss_core *core)
{
	const struct nss_soc_data *soc = core->soc;

	reset_control_deassert(core->rst[NSS_RST_CLKRST_CLAMP]);
	/* The hardware wants this long after the clamp is let go */
	usleep_range(10, 20);
	reset_control_deassert(core->rst[NSS_RST_AXI]);
	reset_control_deassert(core->rst[NSS_RST_AHB]);
	reset_control_deassert(core->rst[NSS_RST_NC_AXI]);
	reset_control_deassert(core->rst[NSS_RST_CORE_CLAMP]);

	/* Keep the core from fetching while it is set up */
	writel(1, core->regs + NSS_REG_RESET_CTRL);

	writel(soc->core_amc, core->regs + NSS_REG_CORE_AMC);
	writel(soc->core_bar, core->regs + NSS_REG_CORE_BAR);
	writel(lower_32_bits(core->load_phys),
	       core->regs + NSS_REG_CORE_BOOT_ADDR);
	writel(soc->int_stat2_type, core->regs + NSS_REG_CORE_INT_STAT2_TYPE);
	writel(soc->int_stat3_type, core->regs + NSS_REG_CORE_INT_STAT3_TYPE);
	writel(soc->ifetch_range, core->regs + NSS_REG_CORE_IFETCH_RANGE);

	writel(0, core->regs + NSS_REG_RESET_CTRL);
}

/*
 * For a core that was released. Only its own reset control is written: with
 * the bus resets of a core that had run written as well, the other core did
 * not always start any more and frames did not always reach the CPU port.
 */
void nss_core_halt(struct nss_core *core)
{
	writel(1, core->regs + NSS_REG_RESET_CTRL);
}

/*
 * Copy the image to where the core starts, and find the version the image
 * names itself with.
 */
int nss_fw_load(struct nss_core *core)
{
	static const char tag[] = "Version: ";
	const size_t tag_len = sizeof(tag) - 1;
	struct device *dev = core->dev;
	const struct firmware *fw;
	size_t i, n = 0;
	int ret;

	ret = request_firmware_direct(&fw, core->fw_name, dev);
	if (ret) {
		dev_err(dev, "cannot get firmware %s: %d\n", core->fw_name,
			ret);
		return ret;
	}

	if (fw->size < NSS_MEMINFO_AREA_OFFSET + 2 * sizeof(u32) ||
	    fw->size > core->load_size) {
		dev_err(dev, "firmware %s has %zu bytes, the load region %zu\n",
			core->fw_name, fw->size, core->load_size);
		ret = -EINVAL;
		goto out;
	}

	memcpy_toio(core->load, fw->data, fw->size);
	core->fw_size = fw->size;

	strscpy(core->fw_version, "unknown");
	for (i = 0; i + tag_len < fw->size; i++)
		if (!memcmp(fw->data + i, tag, tag_len))
			break;
	if (i + tag_len < fw->size) {
		const u8 *c = fw->data + i + tag_len;

		while (c < fw->data + fw->size && isgraph(*c) &&
		       n < sizeof(core->fw_version) - 1)
			core->fw_version[n++] = *c++;
		core->fw_version[n] = '\0';
	}

	dev_info(dev, "loaded firmware %s, %zu bytes, version %s\n",
		 core->fw_name, core->fw_size, core->fw_version);

out:
	release_firmware(fw);
	return ret;
}

/*
 * The firmware writes the magic into the shared structure, then raises this
 * interrupt and keeps raising it while it has no buffers. One that finds no
 * magic is left to pass. The first one that does is taken for the firmware
 * being up. After the command handshake the same IRQ requests buffers.
 * Being up says nothing about the ring handlers: their numbers were seen in
 * the shared structure only after this interrupt, or not at all.
 */
irqreturn_t nss_ready_irq(int irq, void *data)
{
	struct nss_core *core = data;
	u32 magic;

	if (READ_ONCE(core->sos_mode)) {
		nss_sos(core);
		return IRQ_HANDLED;
	}
	magic = le32_to_cpu(READ_ONCE(core->if_map->magic));

	core->ready_irq_count++;
	core->ready_magic_seen = magic;

	if (magic == NSS_IF_MAGIC) {
		core->ready_at = ktime_get();
		disable_irq_nosync(irq);
		complete(&core->ready);
	}

	return IRQ_HANDLED;
}
