// SPDX-License-Identifier: GPL-2.0
/*
 * antiformat - securityfs 接口
 *
 * /sys/kernel/security/antiformat/
 *   status  0444   只读状态
 *   policy  0444   只读策略
 *   events  0440   只读事件
 *   token   0400   开机一次性 token
 *   claim   0200   写 token 换管理 slot
 *   mode    0600   0=off 1=dryrun 2=enforce（需 slot）
 *   allow   0600   白名单字符串（需 slot）
 *   char    0600   bsg=240,sg=21（需 slot）
 */
#define pr_fmt(fmt) "antiformat: " fmt

#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/fs.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <linux/blkdev.h>

#include "af_internal.h"

static struct dentry *af_root;

/* ---------------- 通用读写 ---------------- */

static ssize_t af_simple_read(char __user *ubuf, size_t count, loff_t *ppos,
			      const char *s, int len)
{
	return simple_read_from_buffer(ubuf, count, ppos, s, len);
}

static int af_copy_str(const char __user *ubuf, size_t count, char *dst, size_t dsz)
{
	char tmp[AF_STR_MAX];
	size_t n;

	if (count == 0 || count >= dsz || count >= sizeof(tmp))
		return -EINVAL;
	if (copy_from_user(tmp, ubuf, count))
		return -EFAULT;
	tmp[count] = 0;
	n = strcspn(tmp, "\r\n");
	tmp[n] = 0;
	if (!n)
		return -EINVAL;
	memcpy(dst, tmp, n + 1);
	return 0;
}

/* ---------------- status ---------------- */

static ssize_t af_status_read(struct file *f, char __user *ubuf, size_t count,
			      loff_t *ppos)
{
	char *b = kzalloc(1024, GFP_KERNEL);
	int n = 0;

	if (!b)
		return -ENOMEM;
	n += scnprintf(b + n, 1024 - n, "mode: %s\n",
		       af_mode_name(READ_ONCE(af_mode)));
	n += scnprintf(b + n, 1024 - n, "policy: %s\n",
		       af_policy_ready() ? "ready" : "resolving");
	n += scnprintf(b + n, 1024 - n, "allow: %s\n", af_allow_list());
	n += scnprintf(b + n, 1024 - n, "misc: %s off=%u len=%u\n",
		       af_misc_exc ? "on" : "off", af_misc_off, af_misc_len);
	n += scnprintf(b + n, 1024 - n, "char: bsg=%d sg=%d\n",
		       af_bsg_major, af_sg_major);
	n += scnprintf(b + n, 1024 - n, "owner: %s\n",
		       af_priv() ? "afd" : "none");
	{
		ssize_t ret = af_simple_read(ubuf, count, ppos, b, n);

		kfree(b);
		return ret;
	}
}

static const struct file_operations af_status_fops = {
	.owner = THIS_MODULE,
	.read  = af_status_read,
	.llseek = generic_file_llseek,
};

/* ---------------- policy ---------------- */

static ssize_t af_policy_read(struct file *f, char __user *ubuf, size_t count,
			      loff_t *ppos)
{
	char *b = kzalloc(1024, GFP_KERNEL);
	int n = 0, i;
	char lb[AF_NAME_LEN];

	if (!b)
		return -ENOMEM;
	n += scnprintf(b + n, 1024 - n, "# allow list: %s\n", af_allow_list());
	for (i = 0; i < AF_MAX_ALLOW && n < 900; i++) {
		dev_t d = 0;
		const char *nm = af_allow_name_at(i, &d);

		if (!nm)
			break;
		n += scnprintf(b + n, 1024 - n, "%-16s %s\n", nm,
			       d ? af_dev_label(d, lb, sizeof(lb)) : "unresolved");
	}
	{
		ssize_t ret = af_simple_read(ubuf, count, ppos, b, n);

		kfree(b);
		return ret;
	}
}

static const struct file_operations af_policy_fops = {
	.owner = THIS_MODULE,
	.read  = af_policy_read,
	.llseek = generic_file_llseek,
};

/* ---------------- events ---------------- */

static ssize_t af_events_read(struct file *f, char __user *ubuf, size_t count,
			      loff_t *ppos)
{
	char *b = kzalloc(8192, GFP_KERNEL);
	int n = 0, i;

	if (!b)
		return -ENOMEM;
	n += scnprintf(b + n, 8192 - n, "# ts op name pid comm verdict\n");
	for (i = 0; i < AF_EVENTS && n < 7800; i++) {
		const struct af_event *e = af_event_at(i);

		if (!e)
			continue;
		n += scnprintf(b + n, 8192 - n, "%llu %s %s %d %s %s\n",
			       e->ts, e->op, e->name, e->pid, e->comm,
			       e->verdict == AF_DENY ? "DENY" :
			       e->verdict == AF_WOULD_DENY ? "would" : "allow");
	}
	{
		ssize_t ret = af_simple_read(ubuf, count, ppos, b, n);

		kfree(b);
		return ret;
	}
}

static const struct file_operations af_events_fops = {
	.owner = THIS_MODULE,
	.read  = af_events_read,
	.llseek = generic_file_llseek,
};

/* ---------------- token / claim ---------------- */

static ssize_t af_token_read(struct file *f, char __user *ubuf, size_t count,
			     loff_t *ppos)
{
	char b[AF_TOKEN_LEN * 2 + 2];
	int i, n = 0;

	for (i = 0; i < AF_TOKEN_LEN; i++)
		n += scnprintf(b + n, sizeof(b) - n, "%02x", af_token_byte(i));
	n += scnprintf(b + n, sizeof(b) - n, "\n");
	return af_simple_read(ubuf, count, ppos, b, n);
}

static const struct file_operations af_token_fops = {
	.owner = THIS_MODULE,
	.read  = af_token_read,
	.llseek = generic_file_llseek,
};

static ssize_t af_claim_write(struct file *f, const char __user *ubuf,
			      size_t count, loff_t *ppos)
{
	char tmp[AF_STR_MAX];
	int slot = -1, ret;

	ret = af_copy_str(ubuf, count, tmp, sizeof(tmp));
	if (ret)
		return ret;
	ret = af_claim(tmp, strlen(tmp), &slot);
	if (ret)
		return ret;
	return count;
}

static const struct file_operations af_claim_fops = {
	.owner = THIS_MODULE,
	.write = af_claim_write,
	.llseek = noop_llseek,
};

/* ---------------- mode ---------------- */

static ssize_t af_mode_read(struct file *f, char __user *ubuf, size_t count,
			    loff_t *ppos)
{
	char b[16];
	int n = scnprintf(b, sizeof(b), "%d\n", READ_ONCE(af_mode));

	return af_simple_read(ubuf, count, ppos, b, n);
}

static ssize_t af_mode_write(struct file *f, const char __user *ubuf,
			     size_t count, loff_t *ppos)
{
	char tmp[AF_STR_MAX];
	int ret, m;

	if (!af_priv())
		return -EPERM;
	ret = af_copy_str(ubuf, count, tmp, sizeof(tmp));
	if (ret)
		return ret;

	if (!strcmp(tmp, "off"))
		m = AF_MODE_OFF;
	else if (!strcmp(tmp, "dryrun"))
		m = AF_MODE_DRYRUN;
	else if (!strcmp(tmp, "enforce"))
		m = AF_MODE_ENFORCE;
	else if (kstrtoint(tmp, 10, &m))
		return -EINVAL;

	ret = af_mode_set(m);
	return ret ? ret : count;
}

static const struct file_operations af_mode_ops = {
	.owner = THIS_MODULE,
	.read  = af_mode_read,
	.write = af_mode_write,
	.llseek = generic_file_llseek,
};

/* ---------------- allow ---------------- */

static ssize_t af_allow_read(struct file *f, char __user *ubuf, size_t count,
			     loff_t *ppos)
{
	char b[AF_STR_MAX + 2];
	int n = scnprintf(b, sizeof(b), "%s\n", af_allow_list());

	return af_simple_read(ubuf, count, ppos, b, n);
}

static ssize_t af_allow_write(struct file *f, const char __user *ubuf,
			      size_t count, loff_t *ppos)
{
	char tmp[AF_STR_MAX];
	int ret;

	if (!af_priv())
		return -EPERM;
	ret = af_copy_str(ubuf, count, tmp, sizeof(tmp));
	if (ret)
		return ret;
	ret = af_allow_set(tmp);
	return ret < 0 ? ret : count;
}

static const struct file_operations af_allow_ops = {
	.owner = THIS_MODULE,
	.read  = af_allow_read,
	.write = af_allow_write,
	.llseek = generic_file_llseek,
};

/* ---------------- char majors ---------------- */

static ssize_t af_char_read(struct file *f, char __user *ubuf, size_t count,
			    loff_t *ppos)
{
	char b[64];
	int n = scnprintf(b, sizeof(b), "bsg=%d sg=%d\n", af_bsg_major, af_sg_major);

	return af_simple_read(ubuf, count, ppos, b, n);
}

static ssize_t af_char_write(struct file *f, const char __user *ubuf,
			     size_t count, loff_t *ppos)
{
	char tmp[AF_STR_MAX];
	char *p;
	int ret, v;

	if (!af_priv())
		return -EPERM;
	ret = af_copy_str(ubuf, count, tmp, sizeof(tmp));
	if (ret)
		return ret;

	p = strstr(tmp, "bsg=");
	if (p && !kstrtoint(p + 4, 10, &v) && v > 0)
		af_bsg_major = v;
	p = strstr(tmp, "sg=");
	if (p && !kstrtoint(p + 3, 10, &v) && v > 0)
		af_sg_major = v;

	pr_info("char majors -> bsg=%d sg=%d\n", af_bsg_major, af_sg_major);
	return count;
}

static const struct file_operations af_char_ops = {
	.owner = THIS_MODULE,
	.read  = af_char_read,
	.write = af_char_write,
	.llseek = generic_file_llseek,
};

/* ---------------- init ---------------- */

static struct dentry *af_mk(const char *name, umode_t mode,
			    const struct file_operations *fops)
{
	struct dentry *d = securityfs_create_file(name, mode, af_root, NULL, fops);

	if (IS_ERR(d)) {
		pr_err("create %s failed: %ld\n", name, PTR_ERR(d));
		return NULL;
	}
	return d;
}

int __init af_sysfs_init(void)
{
	af_root = securityfs_create_dir("antiformat", NULL);
	if (IS_ERR(af_root)) {
		pr_err("securityfs dir failed: %ld\n", PTR_ERR(af_root));
		af_root = NULL;
		return -ENODEV;
	}

	if (!af_mk("status", 0444, &af_status_fops) ||
	    !af_mk("policy", 0444, &af_policy_fops) ||
	    !af_mk("events", 0440, &af_events_fops) ||
	    !af_mk("token",  0400, &af_token_fops) ||
	    !af_mk("claim",  0200, &af_claim_fops) ||
	    !af_mk("mode",   0600, &af_mode_ops) ||
	    !af_mk("allow",  0600, &af_allow_ops) ||
	    !af_mk("char",   0600, &af_char_ops)) {
		af_sysfs_exit();
		return -ENOMEM;
	}
	return 0;
}

void af_sysfs_exit(void)
{
	if (af_root) {
		securityfs_remove(af_root);
		af_root = NULL;
	}
}