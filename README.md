# 6.6 系内核模块编译测试

这个仓库只做一件事：拿 6.6 系的设备内核树编内核模块，验证模块能不能过编译器、能不能过 vermagic。

- `.github/workflows/fastbuild_6.6.*.yml`：8 个设备分支，各自带模块开关
- `local/builder_*.sh`：对应的本地脚本
- `lib/`、`*_patch/`、`zram.zip`：工具链与预置文件，原样保留

用法：Actions → 选分支 → Run workflow。

不是发行内核，不对外提供成品。防格机那套已经搬到 [Partition-Guard](https://github.com/anpfttt1/Partition-Guard)，本仓库里的 `antiformat/` 只作为被测样本保留。