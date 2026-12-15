// SPDX-License-Identifier: GPL-2.0-only
/*
 * Qualcomm NSS firmware loader: the memory a core's firmware asks for, and
 * the rings between the host and the firmware.
 */

#include <linux/align.h>
#include <linux/array_size.h>
#include <linux/dev_printk.h>
#include <linux/device.h>
#include <linux/dma-mapping.h>
#include <linux/errno.h>
#include <linux/io.h>
#include <linux/kernel.h>
#include <linux/log2.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/types.h>

#include <asm/byteorder.h>

#include "nss.h"

/*
 * Host memory for the firmware. It is shared for good and both sides write
 * it, so it is coherent memory. The block is zeroed and goes on the list of
 * what the core's firmware was given.
 */
static void *nss_block_alloc(struct nss_core *core, size_t size,
			     dma_addr_t *dma)
{
	struct nss_boot_slot *slot = core->slot;
	struct nss_block *block;

	if (slot->num_blocks == ARRAY_SIZE(slot->blocks))
		return NULL;

	block = &slot->blocks[slot->num_blocks];
	block->cpu = dma_alloc_coherent(core->dev, size, &block->dma,
					GFP_KERNEL);
	if (!block->cpu)
		return NULL;

	if (!nss_ddr_fits(block->dma, size)) {
		dev_err(core->dev, "设备地址不在固件可访问的主机内存里 %pad\n", &block->dma);
		dma_free_coherent(core->dev, size, block->cpu, block->dma);
		return NULL;
	}
	block->size = size;
	slot->num_blocks++;
	*dma = block->dma;

	return block->cpu;
}

/* Only before the core is released: after that nothing is taken back */
void nss_mem_free(struct nss_core *core)
{
	struct nss_boot_slot *slot = core->slot;
	struct nss_block *block;

	while (slot->num_blocks) {
		block = &slot->blocks[--slot->num_blocks];
		dma_free_coherent(core->dev, block->size, block->cpu,
				  block->dma);
	}

	core->if_map = NULL;
}

/*
 * Clear the core's on-chip memory and give the firmware what its image asks
 * for. A request for a kind of memory this driver does not know fails the
 * probe: the firmware would start with memory that is not what it expects.
 */
int nss_meminfo_setup(struct nss_core *core)
{
	void __iomem *end = core->load + core->fw_size;
	u32 load = lower_32_bits(core->load_phys);
	struct device *dev = core->dev;
	struct nss_meminfo_request req;
	u32 map, size, align, addr;
	void __iomem *p;
	dma_addr_t dma;
	size_t start;
	void *cpu;
	u16 magic;

	memset_io(core->imem, 0, core->imem_size);
	core->imem_used = 0;

	p = core->load + NSS_MEMINFO_AREA_OFFSET;
	if ((u16)readl(p) != NSS_MEMINFO_AREA_MAGIC) {
		dev_err(dev, "the firmware has no memory request area\n");
		return -EINVAL;
	}

	map = readl(p + sizeof(u32));
	if (map < load || map - load > core->fw_size - sizeof(u32)) {
		dev_err(dev, "the memory request table is outside the image\n");
		return -EINVAL;
	}

	p = core->load + (map - load);
	if ((u16)readl(p) != NSS_MEMINFO_MAP_MAGIC) {
		dev_err(dev, "the memory request table has a wrong magic\n");
		return -EINVAL;
	}

	for (p += sizeof(u32); ; p += sizeof(req)) {
		if (p + sizeof(magic) > end)
			goto err_table;

		magic = readw(p);
		if (magic == NSS_MEMINFO_END_MAGIC)
			break;
		if (magic != NSS_MEMINFO_REQUEST_MAGIC ||
		    p + sizeof(req) > end)
			goto err_table;

		memcpy_fromio(&req, p, sizeof(req));
		req.name[NSS_MEMINFO_NAME_LEN - 1] = '\0';
		size = le32_to_cpu(req.size);
		align = le32_to_cpu(req.alignment);

		switch (le16_to_cpu(req.memtype_default)) {
		case NSS_MEMTYPE_IMEM:
			if (!is_power_of_2(align))
				goto err_table;

			start = ALIGN(core->imem_used, align);
			if (start > core->imem_size ||
			    size > core->imem_size - start) {
				dev_err(dev, "no on-chip memory left for %s\n",
					req.name);
				return -ENOMEM;
			}

			core->imem_used = start + size;
			addr = lower_32_bits(core->imem_phys) + start;
			break;
		case NSS_MEMTYPE_SDRAM:
			cpu = nss_block_alloc(core, size, &dma);
			if (!cpu) {
				dev_err(dev, "no memory for %s\n", req.name);
				return -ENOMEM;
			}

			if (!strcmp(req.name, NSS_MEMINFO_IF_MAP_NAME)) {
				if (size < sizeof(*core->if_map))
					goto err_table;
				core->if_map = cpu;
			}

			addr = lower_32_bits(dma);
			break;
		default:
			dev_err(dev, "%s wants memory of the unknown kind %u\n",
				req.name, le16_to_cpu(req.memtype_default));
			return -EINVAL;
		}

		/* The kind of memory that was given, as qca-nss-drv writes it */
		writew(le16_to_cpu(req.memtype_default),
		       p + offsetof(struct nss_meminfo_request, memtype_user));
		writel(addr, p + offsetof(struct nss_meminfo_request, addr));
	}

	if (!core->if_map) {
		dev_err(dev, "the firmware asks for no shared structure\n");
		return -EINVAL;
	}

	return 0;

err_table:
	dev_err(dev, "the memory request table is damaged\n");
	return -EINVAL;
}

/*
 * The rings between the host and the firmware, laid out as qca-nss-drv lays
 * them out: one block for each direction, each ring given room for
 * ring_slots entries of which the firmware is told ring_size. Nothing says
 * why there is room for more than the firmware is told; the firmware was
 * only ever run with it.
 */
int nss_rings_setup(struct nss_core *core)
{
	const struct nss_soc_data *soc = core->soc;
	size_t pitch = (size_t)soc->ring_slots * NSS_RING_DESC_SIZE;
	struct nss_if_mem_map *map = core->if_map;
	int i;

	core->n2h = nss_block_alloc(core, pitch * soc->n2h_rings, &core->n2h_ring_dma);
	core->h2n = nss_block_alloc(core, pitch * soc->h2n_rings, &core->h2n_ring_dma);
	if (!core->n2h || !core->h2n) {
		dev_err(core->dev, "no memory for the rings\n");
		return -ENOMEM;
	}

	map->n2h_rings = soc->n2h_rings;
	map->h2n_rings = soc->h2n_rings;

	for (i = 0; i < soc->n2h_rings; i++) {
		map->n2h_desc_if[i].size = cpu_to_le16(soc->ring_size);
		map->n2h_desc_if[i].desc_addr =
			cpu_to_le32(lower_32_bits(core->n2h_ring_dma) +
				    i * pitch);
	}

	for (i = 0; i < soc->h2n_rings; i++) {
		map->h2n_desc_if[i].size = cpu_to_le16(soc->ring_size);
		map->h2n_desc_if[i].desc_addr =
			cpu_to_le32(lower_32_bits(core->h2n_ring_dma) +
				    i * pitch);
	}

	return 0;
}
