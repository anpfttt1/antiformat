// SPDX-License-Identifier: GPL-2.0
/*
 * antiformat - 块层兜底
 *
 * 挂在 block/blk-core.c 的 submit_bio_noacct() 入口（setup.sh --with-bio）。
 * LSM 只看得到用户态 open / ioctl，看不到已经打开的 fd、io_uring 直投、
 * kworker 刷盘。这一层补上。
 *
 * 默认只拦擦除类（DISCARD / SECURE_ERASE / WRITE_ZEROES），
 * 因为对 WRITE 返回 BLK_STS_IOERR 会让 f2fs 进 error 状态，
 * 等于把 /data 自己搞成只读。要拦普通写入需显式打开
 * CONFIG_AF_BIO_WRITE。
 */
#define pr_fmt(fmt) "antiformat: " fmt

#include <linux/kernel.h>
#include <linux/blkdev.h>
#include <linux/blk_types.h>
#include <linux/bio.h>

#include "af_internal.h"

static bool af_erase_op(unsigned int op)
{
	switch (op) {
#ifdef REQ_OP_DISCARD
	case REQ_OP_DISCARD:
#endif
#ifdef REQ_OP_SECURE_ERASE
	case REQ_OP_SECURE_ERASE:
#endif
#ifdef REQ_OP_WRITE_ZEROES
	case REQ_OP_WRITE_ZEROES:
#endif
		return true;
	default:
		return false;
	}
}

bool af_bio_denied(struct bio *bio)
{
	struct block_device *bdev;
	unsigned int op;
	dev_t dev;
	char lb[AF_NAME_LEN];

	if (READ_ONCE(af_mode) != AF_MODE_ENFORCE)
		return false;
	if (!bio || !bio->bi_bdev)
		return false;

	bdev = bio->bi_bdev;
	dev = bdev->bd_dev;
	op = bio_op(bio);

	if (af_erase_op(op)) {
		if (af_dev_erase_allowed(dev))
			return false;
		af_event("bio-erase", af_dev_label(dev, lb, sizeof(lb)), AF_DENY);
		return true;
	}

#ifdef CONFIG_AF_BIO_WRITE
	if (op == REQ_OP_WRITE) {
		unsigned long long off = (unsigned long long)bio->bi_iter.bi_sector
					 << SECTOR_SHIFT;
		unsigned int len = bio->bi_iter.bi_size;

		if (dev == af_misc_dev) {
			if (af_misc_range_ok(off, len))
				return false;
			af_event("bio-misc", "misc", AF_DENY);
			return true;
		}
		if (af_dev_allowed(dev))
			return false;
		af_event("bio-write", af_dev_label(dev, lb, sizeof(lb)), AF_DENY);
		return true;
	}
#endif

	return false;
}
EXPORT_SYMBOL_GPL(af_bio_denied);