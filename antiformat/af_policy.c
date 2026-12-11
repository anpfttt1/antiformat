// SPDX-License-Identifier: GPL-2.0
/*
 * antiformat - policy / state
 *
 * 设计要点：
 *  1) 内核不存任何设备号常量。白名单是分区名，开机后通过
 *     /dev/block/by-name/<name> 解析成 dev_t，再由 dev_t 做判定。
 *     这样换机型、换 A/B 槽、super 动态分区都不用改代码。
 *  2) 解析没完成之前（early boot）只拦擦除类操作，放行写打开，
 *     否则 init / fs_mgr 的裸开会被拦到开不了机。
 *  3) 解析完成（af_ready）之后才启用写打开拦截。
 */
#define pr_fmt(fmt) "antiformat: " fmt

#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/mutex.h>
#include <linux/jiffies.h>
#include <linux/namei.h>
#include <linux/blkdev.h>
#include <linux/fs.h>
#include <linux/sched.h>
#include <linux/pid.h>
#include <linux/cred.h>
#include <linux/random.h>
#include <linux/spinlock.h>

#include "af_internal.h"

#ifdef CONFIG_AF_ALLOW_LIST
#define AF_ALLOW_DEF	CONFIG_AF_ALLOW_LIST
#else
#define AF_ALLOW_DEF	"userdata,metadata,hybridswap"
#endif

#ifdef CONFIG_AF_MISC_OFF
#define AF_MOFF_DEF	CONFIG_AF_MISC_OFF
#else
#define AF_MOFF_DEF	0
#endif

#ifdef CONFIG_AF_MISC_LEN
#define AF_MLEN_DEF	CONFIG_AF_MISC_LEN
#else
#define AF_MLEN_DEF	2048
#endif

int af_mode = IS_ENABLED(CONFIG_AF_DEFAULT_ENFORCE) ? AF_MODE_ENFORCE : AF_MODE_DRYRUN;
bool af_misc_exc = IS_ENABLED(CONFIG_AF_MISC_EXC);
unsigned int af_misc_off = AF_MOFF_DEF;
unsigned int af_misc_len = AF_MLEN_DEF;

static char af_allow_str[AF_STR_MAX] = AF_ALLOW_DEF;
static char af_allow_nm[AF_MAX_ALLOW][AF_NAME_LEN];
static dev_t af_allow_dev[AF_MAX_ALLOW];
static int af_allow_nm_cnt;
static int af_allow_resolved;
static bool af_ready;
static dev_t af_misc_dev;
static DEFINE_MUTEX(af_pol_lock);
static unsigned long af_retry_at;

/* ------------------------------------------------------------------ */
/* token / slots                                                       */
/* ------------------------------------------------------------------ */

static u8 af_token[AF_TOKEN_LEN];
static bool af_token_ready;

struct af_slot {
	bool used;
	int tgid;
	u64 start_boottime;
	unsigned long expire;
};

static struct af_slot af_slots[AF_SLOTS];
static DEFINE_SPINLOCK(af_slot_lock);
static unsigned long af_claim_fail;

bool af_priv(void)
{
	unsigned long now = jiffies;
	bool ok = false;
	int i;

	spin_lock(&af_slot_lock);
	for (i = 0; i < AF_SLOTS; i++) {
		struct af_slot *s = &af_slots[i];

		if (!s->used)
			continue;
		if (time_after(now, s->expire)) {
			s->used = false;
			continue;
		}
		if (s->tgid == task_tgid_nr(current) &&
		    s->start_boottime == current->start_boottime) {
			ok = true;
			break;
		}
	}
	spin_unlock(&af_slot_lock);
	return ok;
}

static int af_hex2bin(const char *s, u8 *out, int max)
{
	int i, hi, lo;

	for (i = 0; i < max; i++) {
		char a = s[i * 2], b = s[i * 2 + 1];

		if (!a || !b)
			return i;
		hi = hex_to_bin(a);
		lo = hex_to_bin(b);
		if (hi < 0 || lo < 0)
			return -EINVAL;
		out[i] = (hi << 4) | lo;
	}
	return max;
}

int af_claim(const char *tok, int len, int *slot_out)
{
	u8 buf[AF_TOKEN_LEN];
	int i, ret;

	if (!af_token_ready)
		return -EAGAIN;
	if (len < AF_TOKEN_LEN * 2)
		return -EINVAL;
	/* 暴力尝试限速：1 秒内不允许超过 4 次失败 */
	if (time_before(jiffies, af_claim_fail))
		return -EBUSY;

	ret = af_hex2bin(tok, buf, AF_TOKEN_LEN);
	if (ret < 0) {
		af_claim_fail = jiffies + HZ;
		return ret;
	}
	if (memcmp(buf, af_token, AF_TOKEN_LEN)) {
		af_claim_fail = jiffies + HZ;
		pr_warn_ratelimited("claim rejected from pid %d (%s)\n",
				    task_tgid_nr(current), current->comm);
		return -EACCES;
	}

	spin_lock(&af_slot_lock);
	for (i = 0; i < AF_SLOTS; i++) {
		if (!af_slots[i].used)
			break;
	}
	if (i == AF_SLOTS) {
		/* 满了就顶掉最老的一个 */
		i = 0;
	}
	af_slots[i].used = true;
	af_slots[i].tgid = task_tgid_nr(current);
	af_slots[i].start_boottime = current->start_boottime;
	af_slots[i].expire = jiffies + 30 * 60 * HZ;
	spin_unlock(&af_slot_lock);

	if (slot_out)
		*slot_out = i;
	pr_info("admin slot %d claimed by pid %d (%s)\n",
		i, task_tgid_nr(current), current->comm);
	return 0;
}

/* ------------------------------------------------------------------ */
/* event ring                                                          */
/* ------------------------------------------------------------------ */

static struct af_event af_ring[AF_EVENTS];
static unsigned int af_ring_head;
static DEFINE_SPINLOCK(af_ring_lock);

void af_event(const char *op, const char *name, int verdict)
{
	struct af_event *e;

	spin_lock(&af_ring_lock);
	e = &af_ring[af_ring_head % AF_EVENTS];
	af_ring_head++;
	e->ts = ktime_get_seconds();
	strscpy(e->op, op ? op : "?", sizeof(e->op));
	strscpy(e->name, name ? name : "?", sizeof(e->name));
	e->pid = task_tgid_nr(current);
	strscpy(e->comm, current->comm, sizeof(e->comm));
	e->verdict = verdict;
	spin_unlock(&af_ring_lock);

	if (verdict == AF_DENY)
		pr_info_ratelimited("%s %s denied pid %d (%s)\n",
				    op, name ? name : "?", task_tgid_nr(current),
				    current->comm);
	else if (verdict == AF_WOULD_DENY)
		pr_info_ratelimited("%s %s WOULD deny pid %d (%s)\n",
				    op, name ? name : "?", task_tgid_nr(current),
				    current->comm);
}

const char *af_mode_name(int m)
{
	switch (m) {
	case AF_MODE_OFF:	return "off";
	case AF_MODE_ENFORCE:	return "enforce";
	default:		return "dryrun";
	}
}

int af_mode_set(int m)
{
	if (m < AF_MODE_OFF || m > AF_MODE_ENFORCE)
		return -EINVAL;
	WRITE_ONCE(af_mode, m);
	pr_info("mode -> %s\n", af_mode_name(m));
	return 0;
}

/* ------------------------------------------------------------------ */
/* policy resolve                                                      */
/* ------------------------------------------------------------------ */

static int af_parse_names(const char *s, char out[][AF_NAME_LEN], int max)
{
	const char *p = s, *q;
	int n = 0;

	while (p && *p && n < max) {
		while (*p == ',' || *p == ' ' || *p == '\t' || *p == '\n')
			p++;
		q = p;
		while (*q && *q != ',' && *q != ' ' && *q != '\n')
			q++;
		if (q > p) {
			size_t l = min_t(size_t, q - p, AF_NAME_LEN - 1);

			memcpy(out[n], p, l);
			out[n][l] = 0;
			n++;
		}
		p = q;
	}
	return n;
}

static int af_resolve_one(const char *name, dev_t *out)
{
	char pth[64];
	struct path p;
	struct inode *in;
	int ret;

	snprintf(pth, sizeof(pth), "/dev/block/by-name/%s", name);
	ret = kern_path(pth, 0, &p);
	if (ret)
		return ret;
	in = p.dentry ? d_backing_inode(p.dentry) : NULL;
	if (!in || !S_ISBLK(in->i_mode)) {
		path_put(&p);
		return -EINVAL;
	}
	*out = in->i_rdev;
	path_put(&p);
	return 0;
}

void af_policy_try_resolve(void)
{
	int i, ok = 0;

	if (READ_ONCE(af_ready))
		return;
	if (!mutex_trylock(&af_pol_lock))
		return;

	for (i = 0; i < af_allow_nm_cnt; i++) {
		dev_t d;

		if (!af_resolve_one(af_allow_nm[i], &d)) {
			af_allow_dev[i] = d;
			ok++;
		}
	}
	af_allow_resolved = ok;

	if (af_misc_exc && !af_misc_dev)
		af_resolve_one("misc", &af_misc_dev);

	if (ok && ok == af_allow_nm_cnt) {
		WRITE_ONCE(af_ready, true);
		pr_info("policy ready: %d/%d partitions resolved\n",
			ok, af_allow_nm_cnt);
		for (i = 0; i < af_allow_nm_cnt; i++)
			pr_info("  allow %-16s %u:%u\n", af_allow_nm[i],
				MAJOR(af_allow_dev[i]), MINOR(af_allow_dev[i]));
	}
	mutex_unlock(&af_pol_lock);
}

static void af_policy_maybe_retry(void)
{
	if (READ_ONCE(af_ready))
		return;
	if (time_before(jiffies, af_retry_at))
		return;
	af_retry_at = jiffies + 2 * HZ;
	af_policy_try_resolve();
}

bool af_policy_ready(void)
{
	return READ_ONCE(af_ready);
}

int af_allow_set(const char *s)
{
	int n, i;

	if (!s || !*s)
		return -EINVAL;
	n = af_parse_names(s, af_allow_nm, AF_MAX_ALLOW);
	if (!n)
		return -EINVAL;

	mutex_lock(&af_pol_lock);
	for (i = 0; i < n; i++)
		af_allow_dev[i] = 0;
	af_allow_nm_cnt = n;
	WRITE_ONCE(af_ready, false);
	strscpy(af_allow_str, s, sizeof(af_allow_str));
	mutex_unlock(&af_pol_lock);

	af_policy_try_resolve();
	pr_info("allow list -> %s\n", s);
	return n;
}

const char *af_allow_list(void)
{
	return af_allow_str;
}

const char *af_allow_name_at(int i, dev_t *dev)
{
	if (i < 0 || i >= af_allow_nm_cnt || i >= AF_MAX_ALLOW)
		return NULL;
	if (dev)
		*dev = af_allow_dev[i];
	return af_allow_nm[i];
}

const struct af_event *af_event_at(int i)
{
	if (i < 0 || i >= AF_EVENTS)
		return NULL;
	if (!af_ring[i].ts)
		return NULL;
	return &af_ring[i];
}

u8 af_token_byte(int i)
{
	if (i < 0 || i >= AF_TOKEN_LEN)
		return 0;
	return af_token[i];
}

bool af_dev_allowed(dev_t dev)
{
	int i;

	if (!dev)
		return false;
	for (i = 0; i < af_allow_nm_cnt; i++)
		if (af_allow_dev[i] && af_allow_dev[i] == dev)
			return true;
	return false;
}

bool af_dev_erase_allowed(dev_t dev)
{
	/* 擦除类操作只对白名单分区放行，misc 也不放行 */
	return af_dev_allowed(dev);
}

bool af_misc_range_ok(unsigned long long off, unsigned int len)
{
	unsigned long long end = off + len;
	unsigned long long lim = (unsigned long long)af_misc_off + af_misc_len;

	if (!af_misc_exc)
		return false;
	if (off < af_misc_off)
		return false;
	return end <= lim;
}

const char *af_dev_label(dev_t dev, char *buf, size_t len)
{
	int i;

	for (i = 0; i < af_allow_nm_cnt; i++)
		if (af_allow_dev[i] && af_allow_dev[i] == dev) {
			strscpy(buf, af_allow_nm[i], len);
			return buf;
		}
	if (af_misc_dev && dev == af_misc_dev) {
		strscpy(buf, "misc", len);
		return buf;
	}
	return format_dev_t(buf, dev);
}

/*
 * 判定入口。返回 AF_ALLOW / AF_DENY / AF_WOULD_DENY。
 *   op_kind: 0 = 写打开, 1 = 擦除/结构类 ioctl
 */
int af_check(dev_t dev, int op_kind, const char *op, const char *label)
{
	bool allowed;

	if (READ_ONCE(af_mode) == AF_MODE_OFF)
		return AF_ALLOW;

	if (dev == af_misc_dev) {
		/* misc：打开放行，区段限制在 bio 层做；此处 ioctl 一律拒 */
		if (op_kind == 0)
			return AF_ALLOW;
		allowed = false;
	} else if (op_kind == 1) {
		allowed = af_dev_erase_allowed(dev);
	} else {
		/*
		 * 写打开：解析没完成时放行（否则 early boot 的
		 * fsck / 加密初始化会被拦到开不了机），
		 * 解析完成后按白名单判。
		 */
		af_policy_maybe_retry();
		if (!af_policy_ready())
			return AF_ALLOW;
		allowed = af_dev_allowed(dev);
	}

	if (allowed)
		return AF_ALLOW;

	if (READ_ONCE(af_mode) == AF_MODE_DRYRUN) {
		af_event(op, label, AF_WOULD_DENY);
		return AF_WOULD_DENY;
	}
	af_event(op, label, AF_DENY);
	return AF_DENY;
}

int af_policy_init(void)
{
	int i;

	get_random_bytes(af_token, AF_TOKEN_LEN);
	af_token_ready = true;

	af_allow_nm_cnt = af_parse_names(af_allow_str, af_allow_nm, AF_MAX_ALLOW);
	if (!af_allow_nm_cnt) {
		pr_err("empty allow list, refusing to arm\n");
		return -EINVAL;
	}

	for (i = 0; i < AF_SLOTS; i++)
		af_slots[i].used = false;

	/* 先把 token 打出来给 afd 用；正式读取走 securityfs */
	pr_info("admin token: ");
	for (i = 0; i < AF_TOKEN_LEN; i++)
		pr_cont("%02x", af_token[i]);
	pr_cont("\n");

	af_policy_try_resolve();
	pr_info("mode=%s allow=%s misc=%s\n", af_mode_name(af_mode),
		af_allow_str, af_misc_exc ? "on" : "off");
	return 0;
}