/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Qualcomm NSS firmware loader: starts the packet processing cores of an
 * IPQ807x SoC with the NSS firmware.
 */

#ifndef __QCOM_NSS_H
#define __QCOM_NSS_H

#include <linux/build_bug.h>
#include <linux/completion.h>
#include <linux/interrupt.h>
#include <linux/ktime.h>
#include <linux/types.h>
#include <linux/spinlock.h>
#include <linux/wait.h>

struct clk_bulk_data;
struct device;
struct reset_control;
struct platform_device;
struct nss_ipc;
struct nss_records;

/* Registers of a core */
#define NSS_REG_RESET_CTRL		0x04
#define NSS_REG_CORE_BAR		0x08
#define NSS_REG_CORE_AMC		0x0c
#define NSS_REG_CORE_BOOT_ADDR		0x10
#define NSS_REG_CORE_INT_STAT2_TYPE	0x40
#define NSS_REG_CORE_INT_STAT3_TYPE	0x44
#define NSS_REG_CORE_IFETCH_RANGE	0x48

/* The reset lines of a core, in the order of nss_reset_names[] */
enum nss_reset {
	NSS_RST_CLKRST_CLAMP,
	NSS_RST_CORE_CLAMP,
	NSS_RST_AXI,
	NSS_RST_AHB,
	NSS_RST_NC_AXI,
	NSS_NUM_RESETS
};

/*
 * The firmware image carries a table of the memory it wants from the host.
 * A word at NSS_MEMINFO_AREA_OFFSET of the image holds a magic, the next one
 * the address of the table. The table is a word with a magic, then the
 * requests, then a magic that ends it. The host writes into each request
 * what kind of memory it gave and where it is.
 */
#define NSS_MEMINFO_AREA_OFFSET		8
#define NSS_MEMINFO_AREA_MAGIC		0x9526
#define NSS_MEMINFO_MAP_MAGIC		0x9527
#define NSS_MEMINFO_REQUEST_MAGIC	0x9528
#define NSS_MEMINFO_END_MAGIC		0x9529
#define NSS_MEMINFO_NAME_LEN		48

/* The request that asks for the structure the host and the firmware share */
#define NSS_MEMINFO_IF_MAP_NAME		"nss_if_mem_map_inst"

enum nss_memtype {
	/* The core's on-chip memory */
	NSS_MEMTYPE_IMEM,
	/* Memory of the host */
	NSS_MEMTYPE_SDRAM,
};

struct nss_meminfo_request {
	__le16 magic;
	char name[NSS_MEMINFO_NAME_LEN];
	__le16 memtype_default;
	__le16 memtype_user;
	__le16 unused;
	__le32 alignment;
	__le32 size;
	__le32 addr;
};

static_assert(sizeof(struct nss_meminfo_request) == 68);

/*
 * The structure the host and the firmware share. The host fills in where
 * the rings are before it releases the core; the firmware writes the magic
 * when it has taken the structure over.
 */
#define NSS_IF_MAGIC		0x4e52522e
#define NSS_IF_MAX_H2N_RINGS	16
#define NSS_IF_MAX_N2H_RINGS	15

/* A ring entry is this long in both directions */
#define NSS_RING_DESC_SIZE	32

struct nss_if_ring {
	__le32 desc_addr;
	__le16 size;
	__le16 padding;
};

struct nss_if_mem_map {
	struct nss_if_ring h2n_desc_if[NSS_IF_MAX_H2N_RINGS];
	struct nss_if_ring n2h_desc_if[NSS_IF_MAX_N2H_RINGS];
	__le32 magic;
	__le16 if_version;
	u8 h2n_rings;
	u8 n2h_rings;
	__le32 h2n_nss_index[NSS_IF_MAX_H2N_RINGS];
	__le32 n2h_nss_index[NSS_IF_MAX_N2H_RINGS];
	u8 num_phys_ports;
	u8 reserved1[3];
	__le32 h2n_hlos_index[NSS_IF_MAX_H2N_RINGS];
	__le32 n2h_hlos_index[NSS_IF_MAX_N2H_RINGS];
	__le32 reserved;
};

static_assert(sizeof(struct nss_if_mem_map) == 512);

/* Per-SoC parameters. They live in the driver, not in the device tree. */
struct nss_soc_data {
	/* What is written to a core's registers before it runs */
	u32 core_amc;
	u32 core_bar;
	u32 int_stat2_type;
	u32 int_stat3_type;
	u32 ifetch_range;

	/*
	 * The rings between the host and the firmware: how many there are in
	 * each direction, how many entries the firmware is told a ring has,
	 * and how many entries of room each ring is given
	 */
	u8 h2n_rings;
	u8 n2h_rings;
	u16 ring_size;
	u16 ring_slots;
};

/* Host memory that was handed to a core's firmware */
struct nss_block {
	void *cpu;
	dma_addr_t dma;
	size_t size;
};

#define NSS_MAX_CORES	2
#define NSS_MAX_BLOCKS	16

/*
 * What is remembered about a core for as long as the system runs, whether
 * its device is bound or not. A core that was released is not started again
 * before the next boot, and the host memory its firmware was given is never
 * taken back: nothing tells the host that the core has really stopped.
 */
struct nss_boot_slot {
	struct device *dev;
	bool released;
	spinlock_t lock;
	wait_queue_head_t idle;
	unsigned int callers;
	struct nss_ipc *binding;
	struct nss_records *records;
	struct nss_block blocks[NSS_MAX_BLOCKS];
	unsigned int num_blocks;
};

enum nss_state {
	NSS_STATE_OFF,
	NSS_STATE_RELEASED,
	NSS_STATE_READY,
	NSS_STATE_FAILED,
};

struct nss_core {
	struct device *dev;
	const struct nss_soc_data *soc;
	struct nss_boot_slot *slot;
	struct nss_ipc *ipc;

	void __iomem *regs;
	/* The core's on-chip memory, and how much of it has been given out */
	void __iomem *imem;
	phys_addr_t imem_phys;
	size_t imem_size;
	size_t imem_used;
	/* Where the firmware image goes: the core starts at its first word */
	void __iomem *load;
	phys_addr_t load_phys;
	size_t load_size;

	struct clk_bulk_data *clks;
	int num_clks;
	struct reset_control *rst[NSS_NUM_RESETS];

	const char *fw_name;
	size_t fw_size;
	char fw_version[48];

	struct nss_if_mem_map *if_map;
	/* The two blocks that hold the rings, firmware to host and back */
	void *n2h, *h2n;
	bool sos_mode;
	dma_addr_t n2h_ring_dma;
	dma_addr_t h2n_ring_dma;

	/*
	 * The interrupt with which the firmware says that it is up. The
	 * handler writes the count and the magic; the probe reads them after
	 * it has disabled the interrupt.
	 */
	int ready_irq;
	unsigned int ready_irq_count;
	u32 ready_magic_seen;
	struct completion ready;

	/* Only the probe, the removal and the shutdown write the state */
	enum nss_state state;
	ktime_t released_at;
	ktime_t ready_at;

	/*
	 * The Ethernet switch, for the core whose firmware drives rings of
	 * its EDMA; NULL for a core that has nothing to do with it
	 */
	struct device *eth_dev;
	/* When the CPU port's gate was closed, and for how long it stayed so */
	ktime_t gate_closed_at;
	s64 gate_closed_us;
};

/* nss_core.c */
int nss_core_get_resets(struct nss_core *core);
void nss_core_assert_reset(struct nss_core *core);
void nss_core_release(struct nss_core *core);
void nss_core_halt(struct nss_core *core);
int nss_fw_load(struct nss_core *core);
irqreturn_t nss_ready_irq(int irq, void *data);

/* nss_mem.c */
int nss_meminfo_setup(struct nss_core *core);
int nss_rings_setup(struct nss_core *core);
void nss_mem_free(struct nss_core *core);

/* 两核都能访问的主机内存，不含两份固件的保留区。 */
static inline bool nss_ddr_fits(dma_addr_t addr, size_t size)
{
	return addr >= 0x41000000 && addr <= U32_MAX && size &&
	       size - 1 <= U32_MAX - addr;
}

int nss_ipc_get(struct platform_device *pdev, struct nss_core *core);
void nss_ipc_unwind(struct nss_core *core);
int nss_ipc_clear(struct nss_core *core);
int nss_ipc_start(struct nss_core *core);
void nss_ipc_stop(struct nss_core *core, bool shutdown);
void nss_sos(struct nss_core *core);

#endif /* __QCOM_NSS_H */
