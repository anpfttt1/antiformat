/* SPDX-License-Identifier: GPL-2.0 */
/*
 * antiformat - 编译进内核的分区写保护
 *
 * 内核内部共享定义。
 */
#ifndef _ANTIFORMAT_INTERNAL_H
#define _ANTIFORMAT_INTERNAL_H

#include <linux/types.h>
#include <linux/fs.h>
#include <linux/blkdev.h>
#include <linux/spinlock.h>

#define AF_MAX_ALLOW	24
#define AF_NAME_LEN	32
#define AF_MAX_PAT	8
#define AF_PAT_LEN	24
#define AF_SLOTS	4
#define AF_EVENTS	64
#define AF_EV_OP	10
#define AF_EV_COMM	16
#define AF_TOKEN_LEN	16
#define AF_STR_MAX	256

#define AF_MODE_OFF	0
#define AF_MODE_DRYRUN	1
#define AF_MODE_ENFORCE	2

/* verdict 取值 */
#define AF_ALLOW	0
#define AF_DENY		1
#define AF_WOULD_DENY	2

struct af_event {
	u64 ts;
	char op[AF_EV_OP];
	char name[AF_NAME_LEN];
	int pid;
	char comm[AF_EV_COMM];
	int verdict;
};

extern int af_mode;
extern bool af_misc_exc;
extern unsigned int af_misc_off;
extern unsigned int af_misc_len;
extern int af_bsg_major;
extern int af_sg_major;

/* ---- policy ---- */
int af_policy_init(void);
void af_policy_try_resolve(void);
bool af_policy_ready(void);
bool af_dev_allowed(dev_t dev);
bool af_dev_erase_allowed(dev_t dev);
bool af_misc_range_ok(unsigned long long off, unsigned int len);
const char *af_dev_label(dev_t dev, char *buf, size_t len);
const char *af_allow_list(void);
int af_allow_set(const char *s);
int af_check(dev_t dev, int op_kind, const char *op, const char *label);

/* ---- state ---- */
void af_event(const char *op, const char *name, int verdict);
int af_claim(const char *tok, int len, int *slot_out);
bool af_priv(void);
int af_mode_set(int m);
const char *af_mode_name(int m);
const struct af_event *af_event_at(int i);
const char *af_allow_name_at(int i, dev_t *dev);
u8 af_token_byte(int i);

/* ---- sysfs ---- */
int af_sysfs_init(void);
void af_sysfs_exit(void);

/* ---- lsm ---- */
int af_lsm_init(void);

/* ---- block layer ---- */
#ifdef CONFIG_AF_BLOCK_BIO
bool af_bio_denied(struct bio *bio);
#else
static inline bool af_bio_denied(struct bio *bio)
{
	return false;
}
#endif

#endif /* _ANTIFORMAT_INTERNAL_H */