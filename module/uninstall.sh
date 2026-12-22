#!/system/bin/sh
# 卸载：停引擎、清 iptables 并确认。数据目录保留（自定义规则不丢），
# 如需彻底清理手动删除 /data/adb/young_hosts。
case "$0" in */*) MODDIR="${0%/*}" ;; *) MODDIR="." ;; esac
MODDIR="${ML_MODDIR:-$MODDIR}"
CHAIN="NET_DNS_Q"
DATA="${ML_DATA:-/data/adb/young_hosts}"
PATH="/system/bin:/system/xbin:/vendor/bin:/sbin:/data/adb/ksu/bin:/data/adb/magisk:$PATH"
export PATH
# 先停自启 worker/后台循环，再停引擎清链
if [ -f "$DATA/.service_worker.lock.d/owner" ]; then
    read -r w_pid w_rest < "$DATA/.service_worker.lock.d/owner" 2>/dev/null
    case "$w_pid" in ''|*[!0-9]*) ;; *) kill "$w_pid" 2>/dev/null ;; esac
fi
sh "$MODDIR/ctl.sh" stop >/dev/null 2>&1
# ctl 停不掉时兜底杀 daemon（身份校验防 pid 复用）
epid=$(cat "$DATA/daemon.pid" 2>/dev/null | tr -d ' \r\n')
case "$epid" in
    ''|*[!0-9]*) ;;
    *) ecmd=$(tr '\0' ' ' < "/proc/$epid/cmdline" 2>/dev/null)
       case "$ecmd" in *young_hosts*|*dns_guard*) kill "$epid" 2>/dev/null ;; esac ;;
esac
# 隐私清理：删查询日志与图标缓存，保留配置/自定义规则
rm -f "$DATA/dns.log" "$DATA/dns.log.1" "$DATA/dns.log.2"
rm -rf "$DATA/apps_meta" "$DATA/apps_meta.old"
rm -f "$DATA/apps_cache.json" "$DATA/apps_cache.key"
# 确认链已清；ctl 不可用时直接兜底清理
clean=1
for cmd in "${ML_IPTABLES:-iptables}" "${ML_IP6TABLES:-ip6tables}"; do
    command -v "$cmd" >/dev/null 2>&1 || continue
    if "$cmd" -w 5 -t mangle -C OUTPUT -j "$CHAIN" 2>/dev/null || \
       "$cmd" -w 5 -t mangle -S "$CHAIN" >/dev/null 2>&1; then
        i=0
        while "$cmd" -w 5 -t mangle -C OUTPUT -j "$CHAIN" 2>/dev/null; do
            "$cmd" -w 5 -t mangle -D OUTPUT -j "$CHAIN" 2>/dev/null || break
            i=$((i+1)); [ $i -ge 10 ] && break
        done
        "$cmd" -w 5 -t mangle -F "$CHAIN" 2>/dev/null
        "$cmd" -w 5 -t mangle -X "$CHAIN" 2>/dev/null
    fi
    if "$cmd" -w 5 -t mangle -C OUTPUT -j "$CHAIN" 2>/dev/null; then clean=0; fi
done
if [ "$clean" = "1" ]; then
    echo "My Love 去广告已卸载，引擎已停、拦截规则已清除"
else
    echo "My Love 去广告卸载：拦截规则未能完全清除，重启后自动消失"
fi
exit 0
