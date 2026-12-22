#!/system/bin/sh
# 开机后启动：等 boot_completed（最多 120 秒），所有失败非致命，
# 绝不阻塞开机。iptables 只在这里下发，不用 post-fs-data。
MODDIR=${0%/*}
i=0
while [ $i -lt 120 ]; do
    [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ] && break
    sleep 1
    i=$((i + 1))
done
sh "$MODDIR/ctl.sh" start >/dev/null 2>&1
# 自动同步全量规则：后台延迟执行，不阻塞开机；
# 仅WiFi开关与24小时间隔在 ctl sync-auto 内判断，清单无变化不下载规则包。
( sleep 20; sh "$MODDIR/ctl.sh" sync-auto ) >/dev/null 2>&1 </dev/null &
exit 0
