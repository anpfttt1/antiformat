# 架构

## 一句话

判定全在内核，用户态只负责显示和登记。

## 为什么不在内核里写设备号

早期 ko 版本写的是 `MKDEV(259,79)`、`MKDEV(8,32)` 这些常量，换机型就失效，
甚至换一次分区布局就漂移。本模块的做法：

1. 白名单是**分区名**（`userdata`、`metadata`、`hybridswap`）
2. 开机后逐个 `kern_path("/dev/block/by-name/<name>")`，取 `inode->i_rdev`
3. 之后全部按 `dev_t` 判定

好处：A/B 槽、super 动态分区、不同厂商的 blk major 都不影响；不需要
`/proc/devices` 解析，不需要用户态喂数据。

代价：解析必须发生在 `/dev/block/by-name` 出现之后。这带来下面这条设计。

## 两阶段生效

| 阶段 | 写打开 | 擦除类 ioctl / 字符设备 |
|---|---|---|
| 解析未完成（early boot） | 放行 | 拒（dryrun 时只记） |
| 解析完成 | 按白名单 | 按白名单 |

early boot 放行写打开是必须的：`init` / `fs_mgr` 要对 `userdata` 做 f2fs 检查、
对 `metadata` 做加密初始化，这时候拦它等于开不了机。而擦除类操作在开机流程
里没人用，先拦不影响任何正常路径。

解析失败会每 2 秒重试一次，一旦三个名字全部命中就置 `af_ready` 并打印
`policy ready: 3/3 partitions resolved`。

## deny 的三态

`af_check()` 返回三种：`AF_ALLOW` / `AF_WOULD_DENY` / `AF_DENY`。
dryrun 模式只产出 `AF_WOULD_DENY` 并记事件，不返回 `-EPERM`。这是首次上机不
会把自己搞成 bootloop 的唯一保证。

## 权限：token + slot

内核开机生成 128 bit token，落在 `securityfs/antiformat/token`（0400）。任何
想改 `mode` / `allow` / `char` 的进程必须：

1. 读 token
2. 写 `claim`，内核分配一个 slot（tgid + `start_boottime`，30 分钟过期）
3. 之后的写操作按 slot 判身份

为什么不是“afd 进程在不在”：那个判据会让守护进程死掉时整个写闸锁死，是 ko
版本最痛的自锁来源。token 方案下，进程死了重新拉起来 claim 一次就行，防护
不受影响，也不需要重开机。

`start_boottime` 一起比对是为了堵 pid 复用。

## 为什么用 LSM 而不是 kprobe

| | kprobe ko | in-tree LSM |
|---|---|---|
| 参数来源 | 读 `pt_regs`，靠寄存器约定 | 直接拿结构体指针 |
| 返回拒绝 | 要改 `pc` 跳 `lr`，还得防 CFI | `return -EPERM` |
| 被还原 | ftrace / 关 kprobes 可绕 | 做不到 |
| 生命周期 | 可 `rmmod`、可 `disable` | 无 |
| 版本兼容 | 寄存器/结构体双份漂移 | 只有 hook 签名 |

`deny_return()` 那套改 pc 的写法在 3.48 一路踩坑（`lr` 校验、kprobe 单步
覆盖、`regs[0]` 被当指针解引用 panic），in-tree 之后全部不需要。

## 8 个 hook 的分工

| hook | 挡什么 |
|---|---|
| `file_open` | 裸开 `/dev/block/*`（`O_RDWR`），以及 bsg/sg 字符设备 |
| `file_permission` | `MAY_WRITE` 的二次确认路径 |
| `file_ioctl` | `BLKROSET` `BLKDISCARD` `BLKSECDISCARD` `BLKZEROOUT` `BLKPG` `BLKRRPART` |
| `inode_setattr` | `.af` 目录上的 `chattr` |
| `inode_create` | `.af` 下新建文件 |
| `inode_unlink` | `.af` 下删文件 |
| `inode_rmdir` | 删 `.af` 目录 |
| `inode_rename` | 改名进出 `.af` |

`.af` 的 inode 是懒解析的：开机时 `/data` 还没挂，第一次有进程碰到
`/data/adb` 下东西时才 `kern_path` 一次，之后缓存。

## 可选的两层

- `AF_CHAR_GUARD`：bsg/sg。bsg 走字符设备直接下 SCSI 命令，完全绕开块层，
  必须单独拦。major 动态，所以可运行期校准。
- `AF_BLOCK_BIO`：`submit_bio_noacct` 入口。默认只拦擦除类。
  **不要**默认打开 `AF_BIO_WRITE`：对 `REQ_OP_WRITE` 返回 `BLK_STS_IOERR` 会让
  f2fs 进 error 状态、进而把 `/data` 置只读，等于自己造砖。

## 明确不做

- 不做域白名单大表（BBG 那张），只留最小例外
- 不做运行期目录随机化
- 不做 HMAC 清单进内核——那是用户态的事，且不该影响判定
- 不做自动更新、远程拉包
- 不做 `CONFIG_MODULE_SIG_FORCE` 那一套