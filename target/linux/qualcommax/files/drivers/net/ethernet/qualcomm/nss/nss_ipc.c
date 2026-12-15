// SPDX-License-Identifier: GPL-2.0-only
/* NSS 11.4 主机通道。两个核各有独立的环、邮箱和缓冲记录。 */
#include <linux/bitfield.h>
#include <linux/dma-mapping.h>
#include <linux/irq.h>
#include <linux/mailbox_client.h>
#include <linux/netdevice.h>
#include <linux/platform_device.h>
#include <linux/unaligned.h>
#include <linux/xarray.h>
#include <net/devlink.h>

#include "nss.h"

#define NSS_BUF_SIZE	2048
#define NSS_MAX_CMD	32
#define NSS_IF_N2H	156
#define NSS_NO_COALESCE	4
#define NSS_GET_POOL	7
#define NSS_STATS	0
#define NSS_FIRST_LAST	(BIT(2) | BIT(3))
#define NSS_TIMEOUT_MS	3000

struct nss_tx {
	__le32 interface, buffer, qos;
	__le16 size, len, mss, offset, flags;
	u8 kind, reserved;
	__le64 id;
};

struct nss_rx {
	__le32 interface, buffer;
	__le16 size, len, offset, flags;
	u8 kind, response, priority, service;
	__le32 reserved;
	__le64 id;
};

struct nss_msg {
	__le16 version, len;
	__le32 interface, response, type, error, reserved;
	__le64 cb, app_data;
	u8 payload[];
};

static_assert(sizeof(struct nss_tx) == NSS_RING_DESC_SIZE);
static_assert(sizeof(struct nss_rx) == NSS_RING_DESC_SIZE);
static_assert(sizeof(struct nss_msg) == 40);

enum nss_phase { NSS_WAIT_READY, NSS_STARTING, NSS_ONLINE, NSS_DEAD, NSS_STOPPING };
enum nss_owner { NSS_FREE, NSS_PREPARING, NSS_FW, NSS_RETURNING, NSS_HOST };

struct nss_buffer {
	void *cpu;
	dma_addr_t dma;
	u32 id;
	enum nss_owner owner;
	bool command;
};

struct nss_result {
	u32 response, error;
	size_t size;
};

struct nss_request {
	struct nss_buffer buf;
	struct completion done;
	u32 interface, type;
	unsigned int offset, capacity;
	struct nss_result reply;
	bool caller, waiting;
	int status;
};

struct nss_stats {
	u64 sent, confirmed, rejected, bad, late, timeout, stopped, after_stop;
	u64 unavailable, busy, full, too_long, kick_fail, alloc_fail;
	u64 loan, returned, outstanding, claim_fail, bad_notify, notifications;
	u64 kinds[17], by_if[226];
	u64 syncs, h2n, n2h, sample_ns, opened_ns;
	u32 free, total, pool[3], wait_us[2];
};

struct nss_line {
	struct nss_ipc *ipc;
	struct napi_struct napi;
	spinlock_t lock;
	int irq;
	bool requested, allowed, masked;
};

/* 交出去的内存不随设备解绑而释放。 */
struct nss_records {
	struct xarray buffers;
	struct nss_request cmd[NSS_MAX_CMD];
};

struct nss_ipc {
	struct nss_core *core;
	struct nss_boot_slot *slot;
	enum nss_phase phase;
	struct nss_buffer *batch[127];
	struct nss_stats stats;
	struct nss_tx *tx[2];
	struct nss_rx *rx[2];
	u32 prod[2], cons[2];
	struct mbox_client client;
	struct mbox_chan *chan[2];
	struct net_device *dummy;
	struct nss_line line[3];
	int dead_irq;
	bool polling, dead_requested, dead_enabled, retry;
	atomic64_t sos;
	unsigned int callbacks;
	struct devlink *dl;
	struct devlink_health_reporter *health;
};

static const char * const nss_lines[] = {
	"empty-buffer-sos", "empty-buffer-queue", "data-queue-0",
};

static void nss_kick(struct nss_ipc *ipc, int ring)
{
	int ret;

	wmb();
	ret = mbox_send_message(ipc->chan[ring], NULL);
	if (ret >= 0)
		mbox_client_txdone(ipc->chan[ring], 0);
	else {
		ipc->stats.kick_fail++;
		dev_err_ratelimited(ipc->core->dev, "邮箱 %d 通知失败 %d\n", ring, ret);
	}
	if (!ring)
		ipc->retry = ret < 0;
}

static unsigned int nss_space(struct nss_ipc *ipc, int ring)
{
	struct nss_if_mem_map *map = ipc->core->if_map;
	u32 read = le32_to_cpu(READ_ONCE(map->h2n_nss_index[ring]));

	return (read - ipc->prod[ring] - 1) & (ipc->core->soc->ring_size - 1);
}

static void nss_publish(struct nss_ipc *ipc, int ring, unsigned int count)
{
	struct nss_if_mem_map *map = ipc->core->if_map;

	ipc->prod[ring] = (ipc->prod[ring] + count) & (ipc->core->soc->ring_size - 1);
	dma_wmb();
	WRITE_ONCE(map->h2n_hlos_index[ring], cpu_to_le32(ipc->prod[ring]));
	nss_kick(ipc, ring);
}

static int nss_map_block(struct nss_ipc *ipc, struct nss_buffer *buf, bool command)
{
	enum dma_data_direction dir = command ? DMA_BIDIRECTIONAL : DMA_FROM_DEVICE;
	struct device *dev = ipc->core->dev;

	buf->cpu = kzalloc(NSS_BUF_SIZE, command ? GFP_KERNEL : GFP_ATOMIC);
	if (!buf->cpu)
		return -ENOMEM;
	buf->dma = dma_map_single(dev, buf->cpu, NSS_BUF_SIZE, dir);
	if (dma_mapping_error(dev, buf->dma))
		goto fail;
	if (!nss_ddr_fits(buf->dma, NSS_BUF_SIZE)) {
		dma_unmap_single(dev, buf->dma, NSS_BUF_SIZE, dir);
		goto fail;
	}
	buf->command = command;
	if (command)
		dma_sync_single_for_cpu(dev, buf->dma, NSS_BUF_SIZE, dir);
	return 0;
fail:
	kfree(buf->cpu);
	buf->cpu = NULL;
	return -EIO;
}

/* 提交、停止、归还三条路径在同一把锁下决定这一条答复归谁。 */
static void nss_wake_all(struct nss_ipc *ipc)
{
	int i;

	for (i = 0; i < NSS_MAX_CMD; i++) {
		struct nss_request *req = &ipc->slot->records->cmd[i];

		if (!req->waiting)
			continue;
		req->waiting = false;
		req->status = -ECONNRESET;
		ipc->stats.stopped++;
		complete(&req->done);
	}
}

static int nss_cmd(struct nss_boot_slot *slot, bool internal, u32 interface, u32 type,
		   void *payload, size_t len, size_t capacity, struct nss_result *reply)
{
	enum nss_phase phase = internal ? NSS_STARTING : NSS_ONLINE;
	struct nss_request *req = NULL;
	struct nss_ipc *ipc;
	struct nss_msg *msg;
	struct device *dev;
	struct nss_tx *tx;
	unsigned long end, now;
	int i, ret;

	spin_lock_bh(&slot->lock);
	ipc = slot->binding;
	if (!ipc) {
		spin_unlock_bh(&slot->lock);
		return -ENODEV;
	}
	if (len > NSS_BUF_SIZE - sizeof(*msg)) {
		ipc->stats.too_long++;
		ret = -EMSGSIZE;
		goto out;
	}
	if (ipc->phase != phase) {
		ipc->stats.unavailable++;
		ret = -ENODEV;
		goto out;
	}
	for (i = 0; i < NSS_MAX_CMD; i++)
		if (slot->records->cmd[i].buf.owner == NSS_FREE) {
			req = &slot->records->cmd[i];
			break;
		}
	if (!req) {
		ipc->stats.busy++;
		ret = -EBUSY;
		goto out;
	}
	slot->callers++;
	dev = ipc->core->dev;
	req->buf.owner = NSS_PREPARING;
	spin_unlock_bh(&slot->lock);

	msg = req->buf.cpu;
	memset(msg, 0, NSS_BUF_SIZE);
	msg->version = cpu_to_le16(1);
	msg->len = cpu_to_le16(len);
	msg->interface = cpu_to_le32(interface);
	msg->type = cpu_to_le32(type);
	msg->response = cpu_to_le32(U32_MAX);
	memcpy(msg->payload, payload, len);
	dma_sync_single_for_device(dev, req->buf.dma, NSS_BUF_SIZE, DMA_BIDIRECTIONAL);
	reinit_completion(&req->done);
	spin_lock_bh(&slot->lock);
	if (ipc->phase != phase || !nss_space(ipc, 1)) {
		if (ipc->phase != phase) {
			ipc->stats.unavailable++;
			ret = -ENODEV;
		} else {
			ipc->stats.full++;
			ret = -ENOSPC;
		}
		spin_unlock_bh(&slot->lock);
		dma_sync_single_for_cpu(dev, req->buf.dma, NSS_BUF_SIZE, DMA_BIDIRECTIONAL);
		spin_lock_bh(&slot->lock);
		req->buf.owner = NSS_FREE;
		goto put;
	}
	req->interface = interface;
	req->type = type;
	req->capacity = capacity;
	req->caller = true;
	req->waiting = true;
	req->buf.owner = NSS_FW;
	dma_mb();
	tx = &ipc->tx[1][ipc->prod[1]];
	*tx = (struct nss_tx) {
		.buffer = cpu_to_le32(req->buf.dma),
		.size = cpu_to_le16(NSS_BUF_SIZE),
		.len = cpu_to_le16(sizeof(*msg) + len),
		.flags = cpu_to_le16(NSS_FIRST_LAST),
		.kind = 4,
		.id = cpu_to_le64(req->buf.id),
	};
	ipc->stats.sent++;
	end = jiffies + msecs_to_jiffies(NSS_TIMEOUT_MS);
	nss_publish(ipc, 1, 1);
	spin_unlock_bh(&slot->lock);

	now = jiffies;
	if (time_before(now, end))
		wait_for_completion_timeout(&req->done, end - now);
	spin_lock_bh(&slot->lock);
	if (req->waiting && ipc->phase == NSS_STOPPING) {
		req->waiting = false;
		req->status = -ECONNRESET;
		ipc->stats.stopped++;
	}
	if (req->waiting) {
		req->waiting = false;
		req->status = -ETIMEDOUT;
		ipc->stats.timeout++;
		dev_warn_ratelimited(dev, "接口 %u 命令 %u 等待到期，环写 %u 读 %u\n",
				     interface, type, ipc->prod[1],
				     le32_to_cpu(READ_ONCE(ipc->core->if_map->h2n_nss_index[1])));
	}
	ret = req->status;
	spin_unlock_bh(&slot->lock);
	if (!ret || ret == -EREMOTEIO) {
		*reply = req->reply;
		if (!ret)
			memcpy(payload, (u8 *)msg + req->offset + sizeof(*msg), reply->size);
	}
	spin_lock_bh(&slot->lock);
	req->caller = false;
	if (req->buf.owner == NSS_HOST)
		req->buf.owner = NSS_FREE;
put:
	if (!--slot->callers)
		wake_up_all(&slot->idle);
out:
	spin_unlock_bh(&slot->lock);
	return ret;
}

static void nss_refill(struct nss_ipc *ipc)
{
	struct device *dev = ipc->core->dev;
	struct nss_buffer *buf;
	int count, n, i, ret;

	spin_lock_bh(&ipc->slot->lock);
	n = ipc->phase == NSS_ONLINE ? nss_space(ipc, 0) : 0;
	spin_unlock_bh(&ipc->slot->lock);

	for (count = 0; count < n; count++) {
		buf = kzalloc_obj(*buf, GFP_ATOMIC);
		if (!buf)
			break;
		ret = nss_map_block(ipc, buf, false);
		if (ret) {
			kfree(buf);
			break;
		}
		spin_lock_bh(&ipc->slot->lock);
		buf->owner = NSS_PREPARING;
		ret = xa_alloc(&ipc->slot->records->buffers, &buf->id, buf,
			       XA_LIMIT(NSS_MAX_CMD + 1, U32_MAX), GFP_ATOMIC);
		spin_unlock_bh(&ipc->slot->lock);
		if (ret) {
			dma_unmap_single(dev, buf->dma, NSS_BUF_SIZE, DMA_FROM_DEVICE);
			kfree(buf->cpu);
			kfree(buf);
			break;
		}
		ipc->batch[count] = buf;
	}
	spin_lock_bh(&ipc->slot->lock);
	if (count != n)
		ipc->stats.alloc_fail++;
	if (ipc->phase != NSS_ONLINE) {
		for (i = 0; i < count; i++)
			xa_erase(&ipc->slot->records->buffers, ipc->batch[i]->id);
		spin_unlock_bh(&ipc->slot->lock);
		for (i = 0; i < count; i++) {
			buf = ipc->batch[i];
			dma_unmap_single(dev, buf->dma, NSS_BUF_SIZE, DMA_FROM_DEVICE);
			kfree(buf->cpu);
			kfree(buf);
		}
		return;
	}
	if (!count) {
		if (ipc->retry && nss_space(ipc, 0) != ipc->core->soc->ring_size - 1)
			nss_kick(ipc, 0);
		else
			ipc->retry = false;
		goto out;
	}
	dma_mb();
	for (i = 0; i < count; i++) {
		u32 index = (ipc->prod[0] + i) & (ipc->core->soc->ring_size - 1);

		buf = ipc->batch[i];
		ipc->tx[0][index] = (struct nss_tx) {
			.buffer = cpu_to_le32(buf->dma),
			.size = cpu_to_le16(NSS_BUF_SIZE),
			.id = cpu_to_le64(buf->id),
		};
		buf->owner = NSS_FW;
	}
	ipc->stats.loan += count;
	ipc->stats.outstanding += count;
	nss_publish(ipc, 0, count);
out:
	spin_unlock_bh(&ipc->slot->lock);
}

static struct nss_buffer *nss_buf_claim(struct nss_ipc *ipc, const struct nss_rx *rx)
{
	u64 id = le64_to_cpu(rx->id);
	unsigned int off = le16_to_cpu(rx->offset);
	struct nss_buffer *buf;

	guard(spinlock_bh)(&ipc->slot->lock);
	buf = xa_load(&ipc->slot->records->buffers, id);
	if (!buf || buf->owner != NSS_FW || buf->dma != le32_to_cpu(rx->buffer) ||
	    off > NSS_BUF_SIZE || le16_to_cpu(rx->len) > NSS_BUF_SIZE - off) {
		ipc->stats.claim_fail++;
		dev_warn_ratelimited(ipc->core->dev, "不能认领归还记录 %llu\n", id);
		return NULL;
	}
	buf->owner = NSS_RETURNING;
	if (!buf->command) {
		xa_erase(&ipc->slot->records->buffers, id);
		ipc->stats.returned++;
		ipc->stats.outstanding--;
	}
	return buf;
}

static void nss_msg_in(struct nss_ipc *ipc, struct nss_buffer *buf,
		       const struct nss_rx *rx, bool control)
{
	unsigned int offset = le16_to_cpu(rx->offset);
	unsigned int size = le16_to_cpu(rx->len);
	struct nss_stats *s = &ipc->stats;
	const u8 *p = (u8 *)buf->cpu + offset;
	u32 interface = 0, type = 0, response = U32_MAX;
	struct nss_request *req;
	unsigned int len = 0;
	bool valid = false;
	int status = -EBADMSG;

	if (control && size >= sizeof(struct nss_msg)) {
		len = get_unaligned_le16(p + 2);
		interface = get_unaligned_le32(p + 4);
		response = get_unaligned_le32(p + 8);
		type = get_unaligned_le32(p + 12);
		valid = get_unaligned_le16(p) == 1 && len <= size - sizeof(struct nss_msg);
	}
	if (!buf->command) {
		guard(spinlock_bh)(&ipc->slot->lock);
		if (!control)
			return;
		if (!valid || response != 5 ||
		    (interface == NSS_IF_N2H && !type && len != 132)) {
			s->bad_notify++;
			return;
		}
		s->notifications++;
		s->by_if[min_t(u32, interface, ARRAY_SIZE(s->by_if) - 1)]++;
		if (interface == NSS_IF_N2H && !type) {
			p += sizeof(struct nss_msg);
			s->free = get_unaligned_le32(p + 21 * 4);
			s->h2n += get_unaligned_le32(p + 22 * 4);
			s->n2h += get_unaligned_le32(p + 24 * 4);
			s->total = get_unaligned_le32(p + 30 * 4);
			s->syncs++;
			s->sample_ns = ktime_get_ns();
		}
		return;
	}
	req = container_of(buf, struct nss_request, buf);
	if (interface == req->interface && type == req->type) {
		if (response >= 1 && response <= 4 && (valid || size == sizeof(struct nss_msg)))
			status = -EREMOTEIO;
		else if (!response && valid && len <= req->capacity &&
			 (interface != NSS_IF_N2H || type != NSS_GET_POOL || len == 12))
			status = 0;
	}
	spin_lock_bh(&ipc->slot->lock);
	if (req->waiting && ipc->phase != NSS_STOPPING && ipc->phase != NSS_DEAD) {
		req->waiting = false;
		req->status = status;
		if (status != -EBADMSG) {
			req->reply.response = response;
			req->reply.error = get_unaligned_le32(p + 16);
			req->reply.size = status ? 0 : len;
			req->offset = offset;
		}
		if (!status)
			s->confirmed++;
		else if (status == -EREMOTEIO)
			s->rejected++;
		else {
			s->bad++;
			dev_warn_ratelimited(ipc->core->dev, "命令 %u 答复格式错误\n", req->type);
		}
		complete(&req->done);
	} else if (ipc->phase == NSS_STOPPING || ipc->phase == NSS_DEAD) {
		s->after_stop++;
	} else {
		s->late++;
	}
	buf->owner = req->caller ? NSS_HOST : NSS_FREE;
	spin_unlock_bh(&ipc->slot->lock);
}

static int nss_n2h_take(struct nss_ipc *ipc, int ring, int budget)
{
	struct nss_if_mem_map *map = ipc->core->if_map;
	u32 mask = ipc->core->soc->ring_size - 1;
	u32 prod = le32_to_cpu(READ_ONCE(map->n2h_nss_index[ring]));
	u32 pos = ipc->cons[ring];
	int done = 0;

	dma_rmb();
	while (pos != (prod & mask) && done < budget) {
		struct nss_rx rx = ipc->rx[ring][pos];
		bool control = ring == 1 && rx.kind == 6;
		struct nss_buffer *buf;

		pos = (pos + 1) & mask;
		done++;
		buf = nss_buf_claim(ipc, &rx);
		if (!buf)
			continue;
		if (buf->command)
			dma_sync_single_for_cpu(ipc->core->dev, buf->dma, NSS_BUF_SIZE,
						DMA_BIDIRECTIONAL);
		else
			dma_unmap_single(ipc->core->dev, buf->dma, NSS_BUF_SIZE,
					 DMA_FROM_DEVICE);
		if (!control && (ring || rx.kind != 1)) {
			spin_lock_bh(&ipc->slot->lock);
			ipc->stats.kinds[min_t(u8, rx.kind, 16)]++;
			spin_unlock_bh(&ipc->slot->lock);
		}
		nss_msg_in(ipc, buf, &rx, control);
		if (!buf->command) {
			kfree(buf->cpu);
			kfree(buf);
		}
	}
	if (done) {
		WRITE_ONCE(ipc->cons[ring], pos);
		dma_mb();
		WRITE_ONCE(map->n2h_hlos_index[ring], cpu_to_le32(pos));
	}
	return done;
}

/* 线的锁不嵌套提交锁，完成轮询后的补查也走这个入口。 */
static void nss_schedule(struct nss_line *line)
{
	guard(spinlock_irqsave)(&line->lock);
	if (line->allowed && napi_schedule_prep(&line->napi)) {
		if (!line->masked) {
			disable_irq_nosync(line->irq);
			line->masked = true;
		}
		__napi_schedule(&line->napi);
	}
}

static irqreturn_t nss_irq(int irq, void *arg)
{
	nss_schedule(arg);
	return IRQ_HANDLED;
}

void nss_sos(struct nss_core *core)
{
	atomic64_inc(&core->ipc->sos);
	nss_schedule(&core->ipc->line[0]);
}

/* 完成轮询后仍有一次访问。调用者直到重查结束才放回调引用。 */
static void nss_rearm(struct nss_line *line)
{
	struct nss_ipc *ipc = line->ipc;
	int ring = line - ipc->line - 1;

	scoped_guard(spinlock_irqsave, &line->lock) {
		if (!line->allowed)
			return;
		if (line->masked) {
			line->masked = false;
			enable_irq(line->irq);
		}
	}
	if (ring >= 0) {
		struct nss_if_mem_map *map = ipc->core->if_map;

		if (le32_to_cpu(READ_ONCE(map->n2h_nss_index[ring])) !=
		    READ_ONCE(ipc->cons[ring]))
			nss_schedule(line);
	}
}

static int nss_poll(struct napi_struct *napi, int budget)
{
	struct nss_line *line = container_of(napi, struct nss_line, napi);
	struct nss_ipc *ipc = line->ipc;
	int ring = line - ipc->line - 1;
	int done = 0;

	if (!budget)
		return 0;
	spin_lock_bh(&ipc->slot->lock);
	ipc->callbacks++;
	spin_unlock_bh(&ipc->slot->lock);
	if (ring < 0)
		nss_refill(ipc);
	else
		done = nss_n2h_take(ipc, ring, budget);

	if (done < budget && napi_complete_done(napi, done))
		nss_rearm(line);
	spin_lock_bh(&ipc->slot->lock);
	if (!--ipc->callbacks)
		wake_up_all(&ipc->slot->idle);
	spin_unlock_bh(&ipc->slot->lock);
	return done;
}

static void nss_line_set(struct nss_line *line, bool enable)
{
	guard(spinlock_irqsave)(&line->lock);
	line->allowed = enable;
	if (enable && line->masked) {
		line->masked = false;
		enable_irq(line->irq);
	} else if (!enable && !line->masked) {
		line->masked = true;
		disable_irq_nosync(line->irq);
	}
}

static irqreturn_t nss_fw_dead_irq(int irq, void *data)
{
	struct nss_ipc *ipc = data;

	spin_lock_bh(&ipc->slot->lock);
	if (ipc->phase == NSS_DEAD || ipc->phase == NSS_STOPPING) {
		spin_unlock_bh(&ipc->slot->lock);
		return IRQ_HANDLED;
	}
	ipc->phase = NSS_DEAD;
	nss_line_set(&ipc->line[0], false);
	nss_wake_all(ipc);
	spin_unlock_bh(&ipc->slot->lock);
	dev_err(ipc->core->dev, "固件报告转储完成\n");
	devlink_health_report(ipc->health, "firmware coredump complete", NULL);
	return IRQ_HANDLED;
}

static int nss_health_diagnose(struct devlink_health_reporter *reporter,
			       struct devlink_fmsg *msg, struct netlink_ext_ack *extack)
{
	struct nss_ipc *ipc = devlink_health_reporter_priv(reporter);
	struct nss_stats *s __free(kfree) = kmalloc_obj(*s);
	u64 sos;
	u32 held = 0, returning = 0, waiting = 0, occupied = 0;
	char name[24];
	int i, phase;

	if (!s)
		return -ENOMEM;
	spin_lock_bh(&ipc->slot->lock);
	*s = ipc->stats;
	sos = atomic64_read(&ipc->sos);
	phase = ipc->phase;
	for (i = 0; i < NSS_MAX_CMD; i++) {
		held += ipc->slot->records->cmd[i].buf.owner == NSS_FW;
		returning += ipc->slot->records->cmd[i].buf.owner == NSS_RETURNING;
		occupied += ipc->slot->records->cmd[i].buf.owner != NSS_FREE;
		waiting += ipc->slot->records->cmd[i].waiting;
	}
	spin_unlock_bh(&ipc->slot->lock);
	devlink_fmsg_u32_pair_put(msg, "phase", phase);
	devlink_fmsg_u64_pair_put(msg, "sos", sos);
	devlink_fmsg_u32_pair_put(msg, "held", held);
	devlink_fmsg_u32_pair_put(msg, "returning", returning);
	devlink_fmsg_u32_pair_put(msg, "waiting", waiting);
	devlink_fmsg_u32_pair_put(msg, "occupied", occupied);
	devlink_fmsg_u32_pair_put(msg, "ready_irq", ipc->core->ready_irq);
	devlink_fmsg_u32_pair_put(msg, "ready_magic", ipc->core->ready_magic_seen);
	devlink_fmsg_u64_pair_put(msg, "ready_ns", ktime_to_ns(ipc->core->ready_at));
	if (s->opened_ns) {
		devlink_fmsg_u64_pair_put(msg, "opened_ns", s->opened_ns);
		devlink_fmsg_u32_pair_put(msg, "pool", s->pool[0]);
		devlink_fmsg_u32_pair_put(msg, "low", s->pool[1]);
		devlink_fmsg_u32_pair_put(msg, "high", s->pool[2]);
		devlink_fmsg_u32_pair_put(msg, "first_us", s->wait_us[0]);
		devlink_fmsg_u32_pair_put(msg, "query_us", s->wait_us[1]);
	}
	devlink_fmsg_u64_pair_put(msg, "sent", s->sent);
	devlink_fmsg_u64_pair_put(msg, "confirmed", s->confirmed);
	devlink_fmsg_u64_pair_put(msg, "rejected", s->rejected);
	devlink_fmsg_u64_pair_put(msg, "bad", s->bad);
	devlink_fmsg_u64_pair_put(msg, "late", s->late);
	devlink_fmsg_u64_pair_put(msg, "timeout", s->timeout);
	devlink_fmsg_u64_pair_put(msg, "stopped", s->stopped);
	devlink_fmsg_u64_pair_put(msg, "after_stop", s->after_stop);
	devlink_fmsg_u64_pair_put(msg, "unavailable", s->unavailable);
	devlink_fmsg_u64_pair_put(msg, "busy", s->busy);
	devlink_fmsg_u64_pair_put(msg, "full", s->full);
	devlink_fmsg_u64_pair_put(msg, "too_long", s->too_long);
	devlink_fmsg_u64_pair_put(msg, "kick_fail", s->kick_fail);
	devlink_fmsg_u64_pair_put(msg, "alloc_fail", s->alloc_fail);
	devlink_fmsg_u64_pair_put(msg, "loan", s->loan);
	devlink_fmsg_u64_pair_put(msg, "returned", s->returned);
	devlink_fmsg_u64_pair_put(msg, "outstanding", s->outstanding);
	devlink_fmsg_u64_pair_put(msg, "claim_fail", s->claim_fail);
	devlink_fmsg_u64_pair_put(msg, "bad_notify", s->bad_notify);
	devlink_fmsg_u64_pair_put(msg, "notifications", s->notifications);
	devlink_fmsg_u64_pair_put(msg, "syncs", s->syncs);
	if (s->syncs) {
		devlink_fmsg_u64_pair_put(msg, "sample_ns", s->sample_ns);
		devlink_fmsg_u64_pair_put(msg, "h2n", s->h2n);
		devlink_fmsg_u64_pair_put(msg, "n2h", s->n2h);
		devlink_fmsg_u32_pair_put(msg, "total", s->total);
		devlink_fmsg_u32_pair_put(msg, "free", s->free);
	}
	for (i = 0; i < ARRAY_SIZE(s->by_if); i++) {
		if (!s->by_if[i])
			continue;
		snprintf(name, sizeof(name), "notify_%d", i);
		devlink_fmsg_u64_pair_put(msg, i == 225 ? "notify_other" : name, s->by_if[i]);
	}
	for (i = 0; i < ARRAY_SIZE(s->kinds); i++) {
		if (!s->kinds[i])
			continue;
		snprintf(name, sizeof(name), "kind_%d", i);
		devlink_fmsg_u64_pair_put(msg, i == 16 ? "kind_other" : name, s->kinds[i]);
	}
	return 0;
}

static const struct devlink_health_reporter_ops nss_health_ops = {
	.name = "firmware",
	.diagnose = nss_health_diagnose,
};

static const struct devlink_ops nss_dl_ops = {};

static int nss_devlink_register(struct nss_ipc *ipc)
{
	struct devlink_health_reporter *health;

	ipc->dl = devlink_alloc(&nss_dl_ops, 0, ipc->core->dev);
	if (!ipc->dl)
		return -ENOMEM;
	health = devlink_health_reporter_create(ipc->dl, &nss_health_ops, ipc);
	if (IS_ERR(health)) {
		devlink_free(ipc->dl);
		ipc->dl = NULL;
		return PTR_ERR(health);
	}
	ipc->health = health;
	devlink_register(ipc->dl);
	return 0;
}

static void nss_devlink_unregister(struct nss_ipc *ipc)
{
	if (!ipc->dl)
		return;
	devlink_unregister(ipc->dl);
	devlink_health_reporter_destroy(ipc->health);
	devlink_free(ipc->dl);
}

static void nss_ipc_put(struct nss_ipc *ipc)
{
	struct nss_core *core = ipc->core;
	int i;

	nss_devlink_unregister(ipc);
	if (ipc->dead_requested)
		free_irq(ipc->dead_irq, ipc);
	if (ipc->dummy) {
		for (i = 0; i < ARRAY_SIZE(ipc->line); i++) {
			struct nss_line *line = &ipc->line[i];

			if (line->requested)
				free_irq(line->irq, line);
			netif_napi_del(&line->napi);
		}
		free_netdev(ipc->dummy);
	}
	for (i = 0; i < ARRAY_SIZE(ipc->chan); i++)
		if (ipc->chan[i])
			mbox_free_channel(ipc->chan[i]);
	core->ipc = NULL;
	if (core->slot->released)
		goto free_binding;
	for (i = 0; i < NSS_MAX_CMD; i++) {
		struct nss_buffer *buf = &ipc->slot->records->cmd[i].buf;

		if (!buf->cpu)
			continue;
		dma_unmap_single(core->dev, buf->dma, NSS_BUF_SIZE, DMA_BIDIRECTIONAL);
		kfree(buf->cpu);
	}
	xa_destroy(&ipc->slot->records->buffers);
	kfree(ipc->slot->records);
	ipc->slot->records = NULL;
free_binding:
	kfree(ipc);
}

int nss_ipc_get(struct platform_device *pdev, struct nss_core *core)
{
	static const char * const names[] = { "empty-buffer-queue", "data-command-queue" };
	struct nss_ipc *ipc;
	int i, ret;

	ipc = kzalloc_obj(*ipc);
	if (!ipc)
		return -ENOMEM;
	ipc->slot = core->slot;
	ipc->slot->records = kzalloc_obj(*ipc->slot->records);
	if (!ipc->slot->records) {
		kfree(ipc);
		return -ENOMEM;
	}
	core->ipc = ipc;
	ipc->core = core;
	xa_init_flags(&ipc->slot->records->buffers, XA_FLAGS_ALLOC);
	ipc->client.dev = core->dev;
	ipc->client.knows_txdone = true;
	for (i = 0; i < ARRAY_SIZE(names); i++) {
		struct mbox_chan *chan;

		chan = mbox_request_channel_byname(&ipc->client, names[i]);
		if (IS_ERR(chan)) {
			ret = PTR_ERR(chan);
			goto fail;
		}
		ipc->chan[i] = chan;
	}
	ipc->dummy = alloc_netdev_dummy(0);
	if (!ipc->dummy) {
		ret = -ENOMEM;
		goto fail;
	}
	for (i = 0; i < ARRAY_SIZE(ipc->line); i++) {
		struct nss_line *line = &ipc->line[i];

		spin_lock_init(&line->lock);
		line->masked = true;
		line->ipc = ipc;
		netif_napi_add(ipc->dummy, &line->napi, nss_poll);
	}
	ipc->line[0].irq = core->ready_irq;
	for (i = 1; i < ARRAY_SIZE(ipc->line); i++) {
		struct nss_line *line = &ipc->line[i];

		ret = platform_get_irq_byname(pdev, nss_lines[i]);
		if (ret < 0)
			goto fail;
		line->irq = ret;
		ret = request_irq(line->irq, nss_irq, IRQF_NO_AUTOEN, nss_lines[i], line);
		if (ret)
			goto fail;
		line->requested = true;
	}
	ret = platform_get_irq_byname(pdev, "coredump-complete");
	if (ret < 0)
		goto fail;
	ipc->dead_irq = ret;
	ret = request_threaded_irq(ipc->dead_irq, NULL, nss_fw_dead_irq,
				   IRQF_ONESHOT | IRQF_NO_AUTOEN, "nss-coredump", ipc);
	if (ret)
		goto fail;
	ipc->dead_requested = true;
	for (i = 0; i < NSS_MAX_CMD; i++) {
		struct nss_request *req = &ipc->slot->records->cmd[i];

		init_completion(&req->done);
		ret = nss_map_block(ipc, &req->buf, true);
		if (ret)
			goto fail;
		req->buf.id = i + 1;
		ret = xa_insert(&ipc->slot->records->buffers, req->buf.id, &req->buf, GFP_KERNEL);
		if (ret)
			goto fail;
	}
	return 0;
fail:
	nss_ipc_put(ipc);
	return dev_err_probe(core->dev, ret, "不能建立通信资源\n");
}

int nss_ipc_clear(struct nss_core *core)
{
	struct nss_ipc *ipc = core->ipc;
	int i, ret;

	for (i = 1; i < ARRAY_SIZE(ipc->line); i++) {
		ret = irq_set_irqchip_state(ipc->line[i].irq, IRQCHIP_STATE_PENDING, false);
		if (ret)
			return ret;
	}
	return irq_set_irqchip_state(ipc->dead_irq, IRQCHIP_STATE_PENDING, false);
}

int nss_ipc_start(struct nss_core *core)
{
	struct nss_ipc *ipc = core->ipc;
	const u32 expected[][3] = { { 8704, 4352, 8704 }, { 2048, 1024, 2048 } };
	unsigned int pitch = core->soc->ring_slots * NSS_RING_DESC_SIZE;
	struct nss_result reply = {};
	u32 times[2], pool[3];
	__be32 data[3] = {};
	ktime_t start;
	int i, ret;

	ret = nss_devlink_register(ipc);
	if (ret)
		return ret;
	for (i = 0; i < 2; i++) {
		ipc->tx[i] = core->h2n + i * pitch;
		ipc->rx[i] = core->n2h + i * pitch;
	}
	spin_lock_bh(&ipc->slot->lock);
	ipc->phase = NSS_STARTING;
	ipc->slot->binding = ipc;
	spin_unlock_bh(&ipc->slot->lock);
	WRITE_ONCE(core->sos_mode, true);
	for (i = 0; i < ARRAY_SIZE(ipc->line); i++)
		napi_enable(&ipc->line[i].napi);
	ipc->polling = true;
	nss_line_set(&ipc->line[1], true);
	nss_line_set(&ipc->line[2], true);
	enable_irq(ipc->dead_irq);
	ipc->dead_enabled = true;

	start = ktime_get();
	ret = nss_cmd(core->slot, true, NSS_IF_N2H, NSS_NO_COALESCE, data, 4, 4, &reply);
	times[0] = ktime_us_delta(ktime_get(), start);
	if (ret) {
		if (ret == -EREMOTEIO)
			dev_err(core->dev, "关闭合并被拒绝，答复 %u，错误 %u，等待 %u us\n",
				reply.response, reply.error, times[0]);
		else
			dev_err(core->dev, "关闭合并未取得有效答复 %d，等待 %u us\n",
				ret, times[0]);
		return ret;
	}
	memset(data, 0, sizeof(data));
	reply = (struct nss_result) {};
	start = ktime_get();
	ret = nss_cmd(core->slot, true, NSS_IF_N2H, NSS_GET_POOL, data, 12, 12, &reply);
	times[1] = ktime_us_delta(ktime_get(), start);
	if (ret) {
		if (ret == -EREMOTEIO)
			dev_err(core->dev, "读取水位被拒绝，答复 %u，错误 %u，等待 %u us\n",
				reply.response, reply.error, times[1]);
		else
			dev_err(core->dev, "读取水位未取得有效答复 %d，等待 %u us\n",
				ret, times[1]);
		return ret;
	}
	for (i = 0; i < ARRAY_SIZE(pool); i++)
		pool[i] = be32_to_cpu(data[i]);
	dev_info(core->dev, "NSS pool %u %u %u, command times %u %u us\n",
		 pool[0], pool[1], pool[2], times[0], times[1]);
	if (memcmp(pool, expected[core->eth_dev ? 0 : 1], sizeof(pool)))
		return -EBADMSG;

	spin_lock_bh(&ipc->slot->lock);
	if (ipc->phase != NSS_STARTING) {
		spin_unlock_bh(&ipc->slot->lock);
		return -ECONNRESET;
	}
	memcpy(ipc->stats.pool, pool, sizeof(pool));
	memcpy(ipc->stats.wait_us, times, sizeof(times));
	ipc->stats.opened_ns = ktime_get_ns();
	ipc->phase = NSS_ONLINE;
	nss_line_set(&ipc->line[0], true);
	spin_unlock_bh(&ipc->slot->lock);
	return 0;
}

void nss_ipc_stop(struct nss_core *core, bool shutdown)
{
	struct nss_ipc *ipc = core->ipc;
	int i, pending = 0;

	spin_lock_bh(&ipc->slot->lock);
	ipc->slot->binding = NULL;
	ipc->phase = NSS_STOPPING;
	for (i = 0; i < ARRAY_SIZE(ipc->line); i++)
		nss_line_set(&ipc->line[i], false);
	spin_unlock_bh(&ipc->slot->lock);
	if (ipc->dead_enabled)
		disable_irq(ipc->dead_irq);
	for (i = 0; i < ARRAY_SIZE(ipc->line); i++)
		synchronize_irq(ipc->line[i].irq);
	if (ipc->polling)
		for (i = 0; i < ARRAY_SIZE(ipc->line); i++)
			napi_disable(&ipc->line[i].napi);
	wait_event(ipc->slot->idle, !READ_ONCE(ipc->callbacks));
	spin_lock_bh(&ipc->slot->lock);
	spin_unlock_bh(&ipc->slot->lock);
	nss_core_halt(core);
	spin_lock_bh(&ipc->slot->lock);
	nss_wake_all(ipc);
	spin_unlock_bh(&ipc->slot->lock);
	wait_event(ipc->slot->idle, !READ_ONCE(ipc->slot->callers));
	spin_lock_bh(&ipc->slot->lock);
	for (i = 0; i < NSS_MAX_CMD; i++)
		pending += ipc->slot->records->cmd[i].buf.owner == NSS_FW;
	dev_info(core->dev, "停止时未归还的空缓冲 %llu，命令 %d，已交出 %llu，已认领 %llu\n",
		 ipc->stats.outstanding, pending, ipc->stats.loan, ipc->stats.returned);
	spin_unlock_bh(&ipc->slot->lock);
	if (!shutdown)
		nss_ipc_put(ipc);
}

void nss_ipc_unwind(struct nss_core *core)
{
	nss_ipc_put(core->ipc);
}
