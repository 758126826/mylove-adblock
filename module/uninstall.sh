#!/system/bin/sh
# 卸载：停引擎、清 iptables 并确认。数据目录保留（自定义规则不丢），
# 如需彻底清理手动删除 /data/adb/young_hosts。
case "$0" in */*) MODDIR="${0%/*}" ;; *) MODDIR="." ;; esac
MODDIR="${ML_MODDIR:-$MODDIR}"
CHAIN="NET_DNS_Q"
DATA="${ML_DATA:-/data/adb/young_hosts}"
PATH="/system/bin:/system/xbin:/vendor/bin:/sbin:/data/adb/ksu/bin:/data/adb/magisk:$PATH"
export PATH
proc_start() { awk '{print $22}' "/proc/$1/stat" 2>/dev/null; }
# 杀进程前身份核对（启动时刻相符或 cmdline 含特征串），防 PID
# 复用误杀无关进程（P2）。
kill_if_identity() { # pid start feature
    case "$1" in ''|*[!0-9]*|0|1) return 0 ;; esac
    kill -0 "$1" 2>/dev/null || return 0
    if [ -n "$2" ]; then
        cur_ps=$(proc_start "$1")
        if [ -n "$cur_ps" ] && [ "$cur_ps" != "$2" ]; then return 0; fi
    elif [ -n "$3" ] && [ -r "/proc/$1/cmdline" ]; then
        p_cmd=$(tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null)
        case "$p_cmd" in *"$3"*) ;; *) return 0 ;; esac
    fi
    # 先杀子进程（如同步循环的 sleep），再杀本体
    for d in /proc/[0-9]*/stat; do
        read -r _pid _comm _state _ppid _rest < "$d" 2>/dev/null
        [ "$_ppid" = "$1" ] && kill "$_pid" 2>/dev/null
    done
    kill "$1" 2>/dev/null
}
# 先停自启 worker/后台同步循环，再停引擎清链
: > "$DATA/.sync_loop.stop" 2>/dev/null
if [ -f "$DATA/.service_worker.lock.d/owner" ]; then
    read -r w_pid w_ts w_ps < "$DATA/.service_worker.lock.d/owner" 2>/dev/null
    kill_if_identity "$w_pid" "$w_ps" "service.sh"
fi
if [ -f "$DATA/.sync_loop.pid" ]; then
    read -r sl_pid sl_ts sl_ps < "$DATA/.sync_loop.pid" 2>/dev/null
    kill_if_identity "$sl_pid" "$sl_ps" "service.sh"
    rm -f "$DATA/.sync_loop.pid"
fi
rm -rf "$DATA/.service_worker.lock.d"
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
