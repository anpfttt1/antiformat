# antiformat

编译进内核的分区写保护。BBG 那一类形态：一个 Kconfig 开关，没有 ko、没有
vermagic、没有模块生命周期，`rmmod` 和 ftrace 都动不了它。

```
Security options
 └─ Antiformat Partition Guard  (AF_GUARD)
```

## 它做什么

只做一件事：**除了白名单里的分区，谁都不能对块设备做破坏性操作**。

| 路径 | 行为 |
|---|---|
| `open("/dev/block/*", O_RDWR)` | 白名单外拒（解析完成后） |
| `inode_permission(MAY_WRITE)` | 同上 |
| `BLKDISCARD` / `BLKZEROOUT` / `BLKROSET` / `BLKPG` / `BLKRRPART` | 白名单外一律拒 |
| `bsg` / `sg` 字符设备写打开 | 拒 |
| `/data/adb/.af` 的 create / unlink / rename / setattr | 拒 |
| `submit_bio` 擦除类（可选） | 白名单外拒 |

白名单默认 `userdata,metadata,hybridswap`，就是恢复出厂、f2fs 检查、metadata
加密初始化需要裸写的那三个分区。`misc` 只放行 `bootloader_message` 那一段，
否则 A/B 槽标记写不进去会掉 recovery。

## 为什么不用设备号

内核里没有 `MKDEV(259,79)` 这种常量。开机时把白名单里的名字按
`/dev/block/by-name/<name>` 解析成 `dev_t`，再拿 `dev_t` 判定。

换机型、换 A/B 槽、super 动态分区，都不用改代码——这也是它能当“通用补丁”
发出去的原因。

## 安装

```bash
./setup.sh /path/to/kernel            # 只接 LSM
./setup.sh /path/to/kernel --with-bio # 再接 block 层兜底
```

改三个位置：

- `security/Kconfig` +1 行 `source`
- `security/Makefile` +1 行 `obj`
- `block/blk-core.c` +4 行（可选）

其余全是新文件，不动已有实现，不动任何 `EXPORT_SYMBOL`，所以厂商预编译的
vendor modules 不受 KMI 影响。

然后：

```bash
scripts/kconfig/merge_config.sh arch/arm64/configs/gki_defconfig configs/af.fragment
```

**`CONFIG_LSM` 必须含 `antiformat`，且放在 `selinux` 之后。** 漏了这条，模块
编进去了但一个 hook 都不会被调用。

## 上机验收

```bash
cat /sys/kernel/security/lsm                  # 有 antiformat
ls  /sys/kernel/security/antiformat           # status policy events token claim mode allow char
dmesg | grep antiformat                       # policy ready: 3/3 partitions resolved
```

首次开机默认 **dryrun**：只记日志、不拦。看 `events` 里有没有意外 deny，再切
enforce：

```bash
cat /sys/kernel/security/antiformat/token     # 拿 token
echo <token> > /sys/kernel/security/antiformat/claim
echo enforce > /sys/kernel/security/antiformat/mode
```

切 enforce 之后必须验一条：**kill 掉那个写了 token 的进程，再试 `dd` 写 boot**，
仍然要 `EPERM`。守护进程死了还拦得住，才说明判定真的在内核里。

## 文件

```
Kconfig           编译开关
Makefile          kbuild
af_internal.h     共享定义
af_policy.c       白名单解析、dev_t 判定、token/slot、事件环
af_lsm.c          8 个 LSM hook + 注册
af_sysfs.c        /sys/kernel/security/antiformat/*
af_blk.c          submit_bio 兜底（可选）
setup.sh          接进内核树
configs/          编译开关片段
docs/             移植与设计说明
```

## 已知边界

- 已经挂载的文件系统上的写入不走这些 hook（那是正常的，也不该拦）
- `chattr -i` 只在 `.af` 目录上拦，不是全局
- `AF_BIO_WRITE` 返回 `BLK_STS_IOERR` 会让 f2fs 进 error 状态，默认关闭
- 内核里没有任何“卸载”路径：配置写错就是 bootloop，备好 boot 镜像

## License

GPL-2.0