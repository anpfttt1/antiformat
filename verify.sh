#!/usr/bin/env bash
# 刷完机之后在电脑上跑：./verify.sh
# 判据只有三条，全过才算「编译进内核后可用」。
# 前提：adb 能连上设备，并且有 root（adb root 或 su -c）。

set -u
ADB="${ADB:-adb}"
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

LSM="$($ADB shell cat /sys/kernel/security/lsm 2>/dev/null | tr -d '\r')"
echo "$LSM" | tr ',' '\n' | grep -qx antiformat && r=1 || r=0
chk "LSM 串含 antiformat" "$r" "实际: ${LSM:-<读不到>}"

ARMED="$($ADB shell dmesg 2>/dev/null | tr -d '\r' | grep -m1 'antiformat: armed')"
[ -n "$ARMED" ] && r=1 || r=0
chk "dmesg 有 armed 行" "$r" "没抓到 antiformat: armed"

ST="$($ADB shell cat /sys/kernel/security/antiformat/status 2>/dev/null | tr -d '\r')"
echo "$ST" | grep -q 'policy: ready' && r=1 || r=0
chk "policy 已解析完成" "$r" "$(echo "$ST" | tr '\n' ' ' | cut -c1-80)"

echo
echo "--- status ---"
[ -n "$ST" ] && echo "$ST" || echo "(读不到 /sys/kernel/security/antiformat/status)"

echo
echo "--- 白名单解析结果 ---"
$ADB shell cat /sys/kernel/security/antiformat/policy 2>/dev/null | tr -d '\r'

echo
echo "通过 $ok 项，失败 $bad 项"
[ "$bad" = 0 ]