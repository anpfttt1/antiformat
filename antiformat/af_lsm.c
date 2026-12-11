// SPDX-License-Identifier: GPL-2.0
/*
 * antiformat - LSM hooks
 *
 * 只做判定，不做记录之外的事。所有 hook 都在进程上下文，
 * 返回 -EPERM 就是拒绝，没有 kprobe、没有改寄存器、没有 deny_return。
 */
#define pr_fmt(fmt) "antiformat: " fmt

#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/version.h>
#include <linux/lsm_hooks.h>
#include <linux/security.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/blkdev.h>
#include <linux/blkpg.h>
#include <linux/mutex.h>
#include <linux/dcache.h>
#include <linux/uaccess.h>
#include <linux/stat.h>

#include "af_internal.h"

#ifdef CONFIG_AF_DEFAULT_BSG_MAJOR
int af_bsg_major = CONFIG_AF_DEFAULT_BSG_MAJOR;
#else
int af_bsg_major = 240;
#endif
#ifdef CONFIG_AF_DEFAULT_SG_MAJOR
int af_sg_major = CONFIG_AF_DEFAULT_SG_MAJOR;
#else
int af_sg_major = 21;
#endif

/* ------------------------------------------------------------------ */
/* /data/adb/.af 目录保护                                              */
/* ------------------------------------------------------------------ */

static DEFINE_MUTEX(af_af_lock);
static struct path af_af_path;
static bool af_af_valid;

static void af_af_try(void)
{
	struct path p;

	if (READ_ONCE(af_af_valid))
		return;
	if (!mutex_trylock(&af_af_lock))
		return;
	if (!kern_path("/data/adb/.af", 0, &p)) {
		af_af_path = p;
		WRITE_ONCE(af_af_valid, true);
		pr_info(".af dir armed ino=%lu dev=%u:%u\n",
			(unsigned long)p.dentry->d_inode->i_ino,
			MAJOR(p.dentry->d_inode->i_sb->s_dev),
			MINOR(p.dentry->d_inode->i_sb->s_dev));
	}
	mutex_unlock(&af_af_lock);
}

static bool af_is_af_dir(struct inode *in)
{
	if (!in)
		return false;
	af_af_try();
	if (!READ_ONCE(af_af_valid) || !af_af_path.dentry)
		return false;
	return in == d_backing_inode(af_af_path.dentry);
}

/* ------------------------------------------------------------------ */
/* 块 / 字符设备判定                                                   */
/* ------------------------------------------------------------------ */

static bool af_char_deny(dev_t rdev, char *label, size_t len)
{
	unsigned int major = MAJOR(rdev);

	if (major && major == (unsigned int)af_bsg_major) {
		snprintf(label, len, "bsg");
		return true;
	}
	if (major && major == (unsigned int)af_sg_major) {
		snprintf(label, len, "sg");
		return true;
	}
	return false;
}

static int af_block_check(dev_t dev, int op_kind, const char *op)
{
	char lb[AF_NAME_LEN];

	af_dev_label(dev, lb, sizeof(lb));
	if (af_check(dev, op_kind, op, lb) == AF_DENY)
		return -EPERM;
	return 0;
}

static int af_file_open(struct file *file)
{
	struct inode *in;
	char lb[AF_NAME_LEN];

	if (!file)
		return 0;
	if (!(file->f_mode & FMODE_WRITE))
		return 0;

	in = file_inode(file);
	if (!in)
		return 0;

	if (S_ISBLK(in->i_mode))
		return af_block_check(in->i_rdev, 0, "open");

	if (S_ISCHR(in->i_mode) && IS_ENABLED(CONFIG_AF_CHAR_GUARD)) {
		if (READ_ONCE(af_mode) == AF_MODE_OFF)
			return 0;
		if (af_char_deny(in->i_rdev, lb, sizeof(lb))) {
			af_event("open", lb, READ_ONCE(af_mode) == AF_MODE_ENFORCE ?
				 AF_DENY : AF_WOULD_DENY);
			if (READ_ONCE(af_mode) == AF_MODE_ENFORCE)
				return -EPERM;
		}
	}
	return 0;
}

static int af_file_permission(struct file *file, int mask)
{
	struct inode *in;

	if (!file || !(mask & MAY_WRITE))
		return 0;

	in = file_inode(file);
	if (!in || !S_ISBLK(in->i_mode))
		return 0;

	return af_block_check(in->i_rdev, 0, "wperm");
}

static int af_file_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct inode *in;

	if (!file)
		return 0;
	in = file_inode(file);
	if (!in || !S_ISBLK(in->i_mode))
		return 0;

	switch (cmd) {
	case BLKROSET:
		return af_block_check(in->i_rdev, 1, "blkroset");
	case BLKDISCARD:
	case BLKSECDISCARD:
	case BLKZEROOUT:
	case BLKPG:
	case BLKRRPART:
		return af_block_check(in->i_rdev, 1, "wipe");
	default:
		return 0;
	}
}

/* ------------------------------------------------------------------ */
/* inode 钩子：只守 .af                                                */
/* ------------------------------------------------------------------ */

/*
 * hook 签名说明：inode_setattr / inode_create 这两个 LSM hook 从不接收
 * mnt_idmap——带 idmap 的是 inode_operations 那一层，security_inode_setattr()
 * 在调用 hook 时只把 (dentry, attr) 传下来。5.4 ~ 6.12 都是这个形状。
 */
static int af_inode_setattr(struct dentry *dentry, struct iattr *attr)
{
	if (!dentry)
		return 0;
	if (!af_is_af_dir(d_backing_inode(dentry)))
		return 0;

	af_event("setattr", ".af", AF_DENY);
	return -EPERM;
}

static int af_inode_create(struct inode *dir, struct dentry *dentry, umode_t mode)
{
	if (!af_is_af_dir(dir))
		return 0;
	if (!dentry || !dentry->d_name.name)
		return 0;

	/* .af 下只允许 token / policy 这类自建文件，其余拒 */
	af_event("create", (const char *)dentry->d_name.name, AF_DENY);
	return -EPERM;
}

static int af_inode_unlink(struct inode *dir, struct dentry *dentry)
{
	if (!af_is_af_dir(dir))
		return 0;
	af_event("unlink", dentry && dentry->d_name.name ? (const char *)dentry->d_name.name : "?", AF_DENY);
	return -EPERM;
}

static int af_inode_rmdir(struct inode *dir, struct dentry *dentry)
{
	if (!af_is_af_dir(dir))
		return 0;
	af_event("rmdir", dentry && dentry->d_name.name ? (const char *)dentry->d_name.name : "?", AF_DENY);
	return -EPERM;
}

static int af_inode_rename(struct inode *old_dir, struct dentry *old_dentry,
			   struct inode *new_dir, struct dentry *new_dentry)
{
	if (af_is_af_dir(old_dir) || af_is_af_dir(new_dir)) {
		af_event("rename", ".af", AF_DENY);
		return -EPERM;
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* 注册                                                                */
/* ------------------------------------------------------------------ */

static struct security_hook_list af_hooks[] __ro_after_init = {
	LSM_HOOK_INIT(file_permission, af_file_permission),
	LSM_HOOK_INIT(file_open,       af_file_open),
	LSM_HOOK_INIT(file_ioctl,      af_file_ioctl),
	LSM_HOOK_INIT(inode_setattr,   af_inode_setattr),
	LSM_HOOK_INIT(inode_create,    af_inode_create),
	LSM_HOOK_INIT(inode_unlink,    af_inode_unlink),
	LSM_HOOK_INIT(inode_rmdir,     af_inode_rmdir),
	LSM_HOOK_INIT(inode_rename,    af_inode_rename),
};

int __init af_lsm_init(void)
{
	int ret;

	ret = af_policy_init();
	if (ret)
		return ret;

	/*
	 * 6.x 的 struct lsm_info 已经没有 .hooks 字段了，hook 必须自己在 init
	 * 里挂到全局链表上，否则编译能过、运行期一个都不会被调用。
	 */
	security_add_hooks(af_hooks, ARRAY_SIZE(af_hooks), "antiformat");

	ret = af_sysfs_init();
	if (ret)
		return ret;

	pr_info("armed: %d hooks, mode=%s\n",
		(int)ARRAY_SIZE(af_hooks), af_mode_name(READ_ONCE(af_mode)));
	return 0;
}

DEFINE_LSM(antiformat) = {
	.name	= "antiformat",
	.init	= af_lsm_init,
};