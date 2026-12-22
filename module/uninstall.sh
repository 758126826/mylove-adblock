#!/system/bin/sh
# 卸载：停引擎、清 iptables 并确认。数据目录保留（自定义规则不丢），
# 如需彻底清理手动删除 /data/adb/young_hosts。
case "$0" in */*) MODDIR="${0%/*}" ;; *) MODDIR="." ;; esac
MODDIR="${ML_MODDIR:-$MODDIR}"
CHAIN="NET_DNS_Q"
sh "$MODDIR/ctl.sh" stop >/dev/null 2>&1
# 确认链已清；ctl 不可用时直接兜底清理
clean=1
for cmd in "${ML_IPTABLES:-iptables}" "${ML_IP6TABLES:-ip6tables}"; do
    command -v "$cmd" >/dev/null 2>&1 || continue
    if "$cmd" -t mangle -C OUTPUT -j "$CHAIN" 2>/dev/null; then
        i=0
        while "$cmd" -t mangle -C OUTPUT -j "$CHAIN" 2>/dev/null; do
            "$cmd" -t mangle -D OUTPUT -j "$CHAIN" 2>/dev/null || break
            i=$((i+1)); [ $i -ge 10 ] && break
        done
        "$cmd" -t mangle -F "$CHAIN" 2>/dev/null
        "$cmd" -t mangle -X "$CHAIN" 2>/dev/null
    fi
    if "$cmd" -t mangle -C OUTPUT -j "$CHAIN" 2>/dev/null; then clean=0; fi
done
if [ "$clean" = "1" ]; then
    echo "My Love 去广告已卸载，引擎已停、拦截规则已清除"
else
    echo "My Love 去广告卸载：拦截规则未能完全清除，重启后自动消失"
fi
exit 0
