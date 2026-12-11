#!/usr/bin/env bash
# 刷完机之后在电脑上跑：
#   ./verify.sh          只查「挂上了没有」——LSM 串 / dmesg armed / policy ready
#   ./verify.sh --func   再跑功能性验证——真去开受保护分区，看拦不拦
#
# 前提：adb 能连上设备；有 root（adbd 已是 root，或设备上有 su）。
# --func 全程只做 0 字节写（bs=1 count=0），不会真的擦任何分区。
# claim 是绑定「进程」的，所以功能性验证整个跑在设备上的一个 sh 进程里。

set -u
ADB="${ADB:-adb}"
FUNC=0
[ "${1:-}" = "--func" ] && FUNC=1

ok=0
bad=0
chk() {
	if [ "$2" = 1 ]; then
		printf 'PASS  %s\n' "$1"
		ok=$((ok + 1))
	else
		printf 'FAIL  %s  -> %s\n' "$1" "$3"
		bad=$((bad + 1))
	fi
}

ROOTUID="$($ADB shell id -u 2>/dev/null | tr -d '\r\n')"
SU=""
if [ "$ROOTUID" != "0" ]; then
	if $ADB shell "su -c true" >/dev/null 2>&1; then
		SU="su -c"
	else
		echo "!! 没有 root：读不了 securityfs，也没法做功能验证" >&2
		exit 2
	fi
fi
sh_do() {
	if [ -n "$SU" ]; then $ADB shell "$SU \"$1\"" 2>&1; else $ADB shell "$1" 2>&1; fi
}

echo "== 一、存在性 =="

LSM="$(sh_do 'cat /sys/kernel/security/lsm' | tr -d '\r')"
echo "$LSM" | tr ',' '\n' | grep -qx antiformat && r=1 || r=0
chk "LSM 串含 antiformat" "$r" "实际: ${LSM:-<读不到>}"

ARMED="$(sh_do 'dmesg' | tr -d '\r' | grep -m1 'antiformat: armed')"
[ -n "$ARMED" ] && r=1 || r=0
chk "dmesg 有 armed 行" "$r" "没抓到 antiformat: armed"
[ -n "$ARMED" ] && echo "      $ARMED"

ST="$(sh_do 'cat /sys/kernel/security/antiformat/status' | tr -d '\r')"
echo "$ST" | grep -q 'policy: ready' && r=1 || r=0
chk "policy 已解析完成" "$r" "$(echo "$ST" | tr '\n' ' ' | cut -c1-90)"

echo
echo "--- status ---"
[ -n "$ST" ] && echo "$ST" || echo "(读不到)"
echo "--- 白名单解析 ---"
sh_do 'cat /sys/kernel/security/antiformat/policy' | tr -d '\r'

if [ "$FUNC" = 0 ]; then
	echo
	echo "通过 $ok 项，失败 $bad 项（要测拦不拦，加 --func）"
	[ "$bad" = 0 ]
	exit $?
fi

echo
echo "== 二、功能性（只做 0 字节写）=="

TARGET=""
for n in persist md_sec nvdata misc; do
	if sh_do "test -e /dev/block/by-name/$n && echo yes" | grep -q yes; then
		TARGET="$n"
		break
	fi
done
[ -z "$TARGET" ] && { echo "!! 找不到可用于测试的分区" >&2; exit 2; }
echo "受保护目标: $TARGET    白名单目标: userdata"

REMOTE=$(cat <<EOF
#!/system/bin/sh
AF=/sys/kernel/security/antiformat
TARGET=$TARGET
say() { echo "PASS \$1"; }
nay() { echo "FAIL \$1 | \$2"; }

T=\$(cat \$AF/token 2>/dev/null)
if [ -z "\$T" ]; then
	nay "token -> claim 握手" "token 为空，securityfs 没建起来"
else
	printf %s "\$T" > \$AF/claim 2>/dev/null
	if echo dryrun > \$AF/mode 2>/dev/null; then
		say "token -> claim 握手"
	else
		nay "token -> claim 握手" "拿到 token 但写不进 mode"
	fi
fi

OUT=\$(dd if=/dev/zero of=/dev/block/by-name/\$TARGET bs=1 count=0 2>&1); RC=\$?
if [ \$RC -eq 0 ]; then say "dryrun 下放行（不误伤）"; else nay "dryrun 下放行（不误伤）" "\$OUT"; fi

if grep -q "\$TARGET" \$AF/events 2>/dev/null; then say "dryrun 留下 \$TARGET 的记录"; else nay "dryrun 留下 \$TARGET 的记录" "events 里没这条"; fi

echo enforce > \$AF/mode 2>/dev/null
OUT=\$(dd if=/dev/zero of=/dev/block/by-name/\$TARGET bs=1 count=0 2>&1); RC=\$?
if [ \$RC -ne 0 ]; then say "enforce 下拒绝写 \$TARGET"; else nay "enforce 下拒绝写 \$TARGET" "命令居然成功了"; fi

OUT=\$(dd if=/dev/zero of=/dev/block/by-name/userdata bs=1 count=0 2>&1); RC=\$?
if [ \$RC -eq 0 ]; then say "enforce 下 userdata 仍可写"; else nay "enforce 下 userdata 仍可写" "\$OUT"; fi

echo dryrun > \$AF/mode 2>/dev/null
echo "EVENTS:"
head -6 \$AF/events 2>/dev/null
EOF
)

TMP="$(mktemp)"
printf '%s\n' "$REMOTE" > "$TMP"
$ADB push "$TMP" /data/local/tmp/af_func.sh >/dev/null 2>&1 || { echo "!! push 失败" >&2; rm -f "$TMP"; exit 2; }
rm -f "$TMP"

RAW="$(sh_do 'sh /data/local/tmp/af_func.sh')"
sh_do 'rm -f /data/local/tmp/af_func.sh' >/dev/null

while IFS= read -r line; do
	line="$(printf '%s' "$line" | tr -d '\r')"
	case "$line" in
		PASS\ *) printf '%s\n' "$line"; ok=$((ok + 1)) ;;
		FAIL\ *) printf '%s\n' "$line"; bad=$((bad + 1)) ;;
		EVENTS:*) echo; echo "最近 6 条事件：" ;;
		*) [ -n "$line" ] && printf '      %s\n' "$line" ;;
	esac
done <<< "$RAW"

echo
echo "通过 $ok 项，失败 $bad 项"
[ "$bad" = 0 ]