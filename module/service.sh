#!/system/bin/sh
# 开机后启动：等 boot_completed（最多 120 秒）。
# 超时仍未开机完成则放弃本次自动启动（不下发 iptables、不启动引擎），
# 可在管理器里点 Action 手动启动。所有失败非致命，绝不阻塞开机。
# iptables 只在这里下发，不用 post-fs-data。
case "$0" in */*) MODDIR="${0%/*}" ;; *) MODDIR="." ;; esac
MODDIR="${ML_MODDIR:-$MODDIR}"
boot_timeout="${ML_BOOT_TIMEOUT:-120}"
case "$boot_timeout" in ''|*[!0-9]*) boot_timeout=120 ;; esac
i=0
booted=0
while [ $i -lt "$boot_timeout" ]; do
    if [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; then booted=1; break; fi
    sleep 1
    i=$((i + 1))
done
[ "$booted" = "1" ] || exit 0
sh "$MODDIR/ctl.sh" start >/dev/null 2>&1
# 自动同步全量规则：后台延迟执行，不阻塞开机；
# 仅WiFi开关与24小时间隔在 ctl sync-auto 内判断，清单验签后无变化不下载规则包。
( sleep 20; i=0; while [ $i -lt 4 ]; do sh "$MODDIR/ctl.sh" sync-auto && break; i=$((i+1)); sleep 900; done ) >/dev/null 2>&1 </dev/null &
exit 0
