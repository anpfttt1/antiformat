# 移植说明

目标：**换一台机器，只改 `CONFIG_AF_ALLOW_LIST` 一行，其他都不用动。**

## 一、支持范围

| 内核版本 | 状态 |
|---|---|
| 5.10 | 支持，`DEFINE_LSM` 与老 `inode_setattr` 走兼容分支 |
| 5.15 | 支持 |
| 6.1 | 支持 |
| 6.6 | 支持（本仓库主线） |
| 6.12 | 支持，`blkdev_*` 改名不影响（本模块不碰这些符号） |
| 4.19 及以下 | 不承诺 |

页大小 4K / 16K 都可以，模块里没有 `PAGE_SIZE` 依赖。

## 二、必做的三件事

### 1. CONFIG_LSM

```
CONFIG_LSM="landlock,lockdown,yama,loadpin,safesetid,integrity,selinux,smack,tomoyo,apparmor,bpf,antiformat"
```

放在 `selinux` **之后**。放前面会把 SELinux 的拒绝全部掩盖，以后查权限问题
会非常痛苦。

### 2. 白名单

```
CONFIG_AF_ALLOW_LIST="userdata,metadata,hybridswap"
```

这是和 BBG 那套对齐过的名单：只有需要被裸写的分区才放行。

遇到下面几种情况再补：

| 现象 | 补什么 |
|---|---|
| 开机 `events` 里 `misc` 被拒 | 不用加白名单，调 `AF_MISC_OFF/LEN` 开区段例外 |
| OTA 失败 | 不要加 `super`，升级时临时把 `mode` 切成 dryrun |
| 某厂守护进程起不来 | 先查它开的是哪个分区，能改成走挂载就别加白名单 |

**不要**为了让某个服务能跑就把 `persist`、`nvdata` 加进白名单——它们经挂载
写入，本来就不经过这些 hook。

### 3. 字符设备 major

`bsg` 的 major 是动态分配的，默认 240 只是常见值。开机后：

```bash
grep -E 'bsg|^ *[0-9]+ sg' /proc/devices
echo "bsg=240 sg=21" > /sys/kernel/security/antiformat/char
```

内核本身不存这个常量，写进去就生效。

## 三、首次上机流程

1. `CONFIG_AF_DEFAULT_ENFORCE=n`（dryrun）
2. 刷入，完整开机一次
3. `cat /sys/kernel/security/antiformat/events` 看有没有意外 deny
4. 没有 → `claim` + `mode enforce`
5. 复测：`kill -9` 掉 claim 的进程，再 `dd if=/dev/zero of=/dev/block/by-name/boot_a bs=512 count=1`，必须 `EPERM`

第 5 步不过，说明 hook 没挂上（九成是 `CONFIG_LSM` 漏了）。

## 四、常见坑

| 症状 | 原因 |
|---|---|
| `/sys/kernel/security/lsm` 里没有 `antiformat` | `CONFIG_LSM` 没加，或 `AF_GUARD=n` |
| 目录在但没有 `status` | `securityfs` 未挂载，或 `AF_GUARD` 编成了 `=m`（必须 `=y`） |
| 开机卡在 logo | 白名单漏了某个必须裸开的分区；用 cmdline 关掉 |
| `events` 一片 `would` 但机器正常 | 正常，说明在 dryrun |
| OTA 后进不去系统 | `super` 写入被拦，升级时先切 dryrun |

## 五、和已有 BBG 共存

可以共存（两个 LSM 都拒，只是重复拒绝），但不建议：出了问题很难定位是谁拦的。
先 `cat /sys/kernel/security/lsm` 看顺序，把不用的那个关掉。

## 六、改动面

只碰三个文件，其余全是新目录：

```
security/Kconfig     +1 行 source
security/Makefile    +1 行 obj
block/blk-core.c     +4 行（可选）
```

`setup.sh` 自动做前两个，`--with-bio` 做第三个。全部为追加，不改任何已有函数
签名，不动 `EXPORT_SYMBOL` 表，所以厂商预编译的 vendor modules 的 KMI 不受
影响。