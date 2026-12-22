#!/system/bin/sh
# 卸载：停引擎、清 iptables。数据目录保留（自定义规则不丢），
# 如需彻底清理手动删除 /data/adb/young_hosts。
MODDIR=${0%/*}
sh "$MODDIR/ctl.sh" stop >/dev/null 2>&1
exit 0
