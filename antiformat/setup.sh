#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
#
# antiformat - 把 in-tree LSM 接进内核树
#
#   ./setup.sh /path/to/kernel            # 只接 LSM
#   ./setup.sh /path/to/kernel --with-bio # 再接 block 层兜底
#
# 只改动三个位置：
#   security/Kconfig   +1 行 source
#   security/Makefile  +1 行 obj
#   block/blk-core.c   +4 行（可选）
# 其余全是新文件，不动任何已有实现、不动任何 EXPORT_SYMBOL。

set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
TREE="${1:-}"
WITH_BIO=0

for a in "$@"; do
	[ "$a" = "--with-bio" ] && WITH_BIO=1
done

if [ -z "$TREE" ] || [ ! -d "$TREE/security" ] || [ ! -f "$TREE/Makefile" ]; then
	echo "用法: $0 <内核源码根目录> [--with-bio]" >&2
	exit 1
fi

TREE="$(cd "$TREE" && pwd)"
DEST="$TREE/security/antiformat"

echo "==> 目标内核树: $TREE"

# ---------- 1. 拷贝源码 ----------
mkdir -p "$DEST"
for f in Kconfig Makefile af_internal.h af_policy.c af_lsm.c af_sysfs.c af_blk.c; do
	cp -f "$SRC/$f" "$DEST/$f"
done
echo "==> 已拷贝 $(ls "$DEST" | wc -l) 个文件到 security/antiformat"

# ---------- 2. security/Kconfig ----------
if grep -q 'security/antiformat/Kconfig' "$TREE/security/Kconfig"; then
	echo "==> security/Kconfig 已接线，跳过"
else
	awk '
	{ line[NR] = $0 }
	END {
		last = NR
		while (last > 0 && line[last] ~ /^[ \t]*$/) last--
		for (i = 1; i <= NR; i++) {
			if (i == last && line[i] ~ /^[ \t]*endmenu/) {
				print "source \"security/antiformat/Kconfig\""
			}
			print line[i]
		}
	}' "$TREE/security/Kconfig" > "$TREE/security/Kconfig.afnew"
	mv -f "$TREE/security/Kconfig.afnew" "$TREE/security/Kconfig"
	echo "==> security/Kconfig 已插入 source"
fi

# ---------- 3. security/Makefile ----------
if grep -q 'antiformat/' "$TREE/security/Makefile"; then
	echo "==> security/Makefile 已接线，跳过"
else
	printf '\nobj-$(CONFIG_AF_GUARD) += antiformat/\n' >> "$TREE/security/Makefile"
	echo "==> security/Makefile 已插入 obj 行"
fi

# ---------- 4. block 层兜底（可选） ----------
if [ "$WITH_BIO" = "1" ]; then
	BLKCORE="$TREE/block/blk-core.c"
	if [ ! -f "$BLKCORE" ]; then
		echo "!! 找不到 block/blk-core.c，跳过 bio 层" >&2
	elif grep -q 'af_bio_denied' "$BLKCORE"; then
		echo "==> blk-core.c 已接线，跳过"
	else
		python3 - "$BLKCORE" <<'PY'
import io, sys, re
p = sys.argv[1]
s = io.open(p, encoding='utf-8', errors='surrogateescape').read()
hook = ('#ifdef CONFIG_AF_BLOCK_BIO\n'
        '\tif (af_bio_denied(bio))\n'
        '\t\treturn BLK_STS_IOERR;\n'
        '#endif\n')
m = re.search(r'(blk_status_t\s+submit_bio_noacct\s*\(struct bio \*bio\)\s*\{)', s)
if not m:
    print('!! submit_bio_noacct 未找到，手动插入', file=sys.stderr)
    sys.exit(1)
s = s[:m.end()] + '\n' + hook + s[m.end():]
io.open(p, 'w', encoding='utf-8', errors='surrogateescape').write(s)
print('==> blk-core.c submit_bio_noacct 已插入 4 行')
PY
	fi
fi

# ---------- 5. 检查 CONFIG_LSM ----------
CFG_HINT=0
for f in "$TREE"/arch/*/configs/*defconfig; do
	[ -f "$f" ] || continue
	if grep -q '^CONFIG_LSM=' "$f" && ! grep -q 'antiformat' "$f"; then
		echo "!! $f 的 CONFIG_LSM 不含 antiformat，需要加（见 configs/af.fragment）"
		CFG_HINT=1
	fi
done

cat <<'EOT'

==> 接线完成。还需要两步:

 1) 打开开关（二选一）:
      scripts/config --file <defconfig> -e AF_GUARD
    或
      scripts/kconfig/merge_config.sh <defconfig> configs/af.fragment

 2) 确认 CONFIG_LSM 里带 antiformat，例如:
      CONFIG_LSM="landlock,lockdown,yama,loadpin,safesetid,integrity,selinux,smack,tomoyo,apparmor,bpf,antiformat"
    位置放在 selinux 之后，别放前面（会掩盖 SELinux 的拒绝）。

 编完开机后检查:
      cat /sys/kernel/security/lsm        # 应该有 antiformat
      ls /sys/kernel/security/antiformat  # status policy events token claim mode allow char
      dmesg | grep antiformat
EOT

if [ "$CFG_HINT" = "1" ]; then
	echo
	echo "注意: 上面提示的 defconfig 需要补 CONFIG_LSM，否则 hook 会是死的。"
fi