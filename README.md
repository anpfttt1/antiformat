# 6.6 系 in-tree 编译可用性验证

验证对象：`antiformat/`（分区写保护 LSM）编译进 **6.6.89 MT6991** 内核之后能不能用。

工作树只维护 `.github/workflows/fastbuild_6.6.89_mtk.yml` 这一个。其余 `fastbuild_6.6.*.yml` 是历史遗留，不跟。

## 三层门禁

1. **配置预检**（约 1 分钟，不编译）—— 断言三件事：`CONFIG_AF_GUARD=y` 真的落进 `out/.config`、`CONFIG_LSM` 串里含 `antiformat`、`security/Kconfig` 里 `source` 行真的插上了。任一不成立立刻失败，不浪费 25 分钟。
2. **整颗 Image** —— `fast_test` 默认开，关掉 `DEBUG_INFO` / `DEBUG_INFO_BTF`；要分析崩溃调用栈时把它关掉。
3. **真机判据** —— 刷完跑 `./verify.sh`：LSM 串含 antiformat、`dmesg` 有 `antiformat: armed`、`policy: ready`。
   加 `--func` 再验一次功能性：token→claim 握手、dryrun 放行并留记录、enforce 拒绝受保护分区、enforce 下 userdata 不被误伤。全程 `bs=1 count=0`，不写任何字节。

## 开关

| 输入 | 默认 | 作用 |
|---|---|---|
| `fast_test` | true | 关 debug info，编译快约 40%，产物不用于抓栈 |
| `ccache_update` | false | 强制刷新本分支的 ccache 缓存 |

antiformat 没有开关：每次构建都接进 `security/`，`CONFIG_AF_GUARD=y` + `CONFIG_AF_DEFAULT_ENFORCE=y`，**开机即拦**。要排查误拦只能在设备上临时切回 dryrun（`verify.sh --func` 就是这么做的），编译期不再提供关闭入口。

## 产物验证

```bash
./verify.sh                      # adb 已连设备且有 root
ADB="C:/Program Files (x86)/搞机助手/adb.exe" ./verify.sh
```

## 文件

- `antiformat/`：被测源码（in-tree LSM，判定全在内核）
- `verify.sh`：真机三条判据
- `lib/`、`*_patch/`、`zram.zip`：工具链与预置文件，原样保留

防格机那套的独立项目在 [Partition-Guard](https://github.com/anpfttt1/Partition-Guard)。