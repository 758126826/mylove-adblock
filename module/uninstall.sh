#!/system/bin/sh
# 卸载：停引擎、清 iptables 并确认。数据目录保留（自定义规则不丢），
# 如需彻底清理手动删除 /data/adb/young_hosts。
case "$0" in */*) MODDIR="${0%/*}" ;; *) MODDIR="." ;; esac
MODDIR="${ML_MODDIR:-$MODDIR}"
CHAIN="NET_DNS_Q"
CHAIN_IN="NET_DNS_Q_IN"
DATA="${ML_DATA:-/data/adb/young_hosts}"
PATH="/system/bin:/system/xbin:/vendor/bin:/sbin:/data/adb/ksu/bin:/data/adb/magisk:$PATH"
export PATH
proc_start() { awk '{print $22}' "/proc/$1/stat" 2>/dev/null; }
# 杀进程前身份核对（启动时刻相符或 cmdline 含特征串），防 PID
# 复用误杀无关进程（P2）。
kill_if_identity() { # pid start feature
    target="$1"
    case "$target" in ''|*[!0-9]*|0|1) return 0 ;; esac
    kill -0 "$target" 2>/dev/null || return 0
    if [ -n "$2" ]; then
        cur_ps=$(proc_start "$target")
        # 启动时刻读不到就无法核对身份：宁可不杀（v3.3 收紧，
        # 旧版读不到照杀，进程刚退出+PID 复用窗口内会误杀）
        [ -n "$cur_ps" ] && [ "$cur_ps" = "$2" ] || return 0
    elif [ -n "$3" ] && [ -r "/proc/$target/cmdline" ]; then
        p_cmd=$(tr '\0' ' ' < "/proc/$target/cmdline" 2>/dev/null)
        case "$p_cmd" in *"$3"*) ;; *) return 0 ;; esac
    fi
    # 先杀子进程（如同步循环的 sleep），再杀本体。
    # stat 第 2 字段 comm 带括号且可含空格/括号，按空格切字段
    # 会错位：comm 形如 "a b <目标pid> c" 的无关进程曾被误认
    # 子进程杀掉（v3.3 已复现）。正确解析：取最后一个 ") " 之后
    # 的字段，依次是 state、ppid。引擎本体绝不顺带杀（双 fork
    # 后父进程是 init，正常不是同步循环子进程；再核对一道）。
    for d in /proc/[0-9]*/stat; do
        line=$(cat "$d" 2>/dev/null) || continue
        rest=${line##*) }
        [ "$rest" = "$line" ] && continue
        set -- $rest
        [ "${2:-}" = "$target" ] || continue
        cpid=${d#/proc/}; cpid=${cpid%/stat}
        case "$cpid" in ''|*[!0-9]*|0|1) continue ;; esac
        ccomm=$(cat "/proc/$cpid/comm" 2>/dev/null)
        case "$ccomm" in dns_guard|young_hosts) continue ;; esac
        kill "$cpid" 2>/dev/null
    done
    kill "$target" 2>/dev/null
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
# v3.5 悬浮标记助手一并停（身份核对防 PID 复用误杀）
if [ -f "$DATA/floatmark.pid" ]; then
    f_pid=$(cat "$DATA/floatmark.pid" 2>/dev/null | tr -d ' \r\n')
    kill_if_identity "$f_pid" "" "FloatMark"
    rm -f "$DATA/floatmark.pid"
fi
# v3.13 悬浮 watcher + 系统开关镜像一并清，不留残留
if [ -f "$DATA/float_watcher.pid" ]; then
    fw_pid=$(cat "$DATA/float_watcher.pid" 2>/dev/null | tr -d ' \r\n')
    kill_if_identity "$fw_pid" "" "float-watcher"
    rm -f "$DATA/float_watcher.pid"
fi
command -v settings >/dev/null 2>&1 && {
    settings delete global mylove_float_mark >/dev/null 2>&1
    settings delete global mylove_a11y_clean >/dev/null 2>&1
}
# v3.9 无障碍广告清理：先从系统名单移除再卸小应用，不留残留
sh "$MODDIR/ctl.sh" set-a11y 0 >/dev/null 2>&1
command -v pm >/dev/null 2>&1 && pm uninstall com.mylove.adclean >/dev/null 2>&1
sh "$MODDIR/ctl.sh" stop >/dev/null 2>&1
# ctl 停不掉时兜底杀 daemon（身份校验防 pid 复用）。身份收紧
# 同 ctl daemon_pid：comm 必须是 dns_guard/young_hosts 且 cmdline
# 带 --daemon（模块目录名 young_hosts 通配会误认 ctl 进程）。
# v3.3 引擎只认授权 TERM：先写 desired=off + 停止标记再杀，
# 否则兜底 TERM 会被引擎当外部误杀忽略。
epid=$(cat "$DATA/daemon.pid" 2>/dev/null | tr -d ' \r\n')
case "$epid" in
    ''|*[!0-9]*|0|1) ;;
    *) ecomm=$(cat "/proc/$epid/comm" 2>/dev/null)
       ecmd=$(tr '\0' ' ' < "/proc/$epid/cmdline" 2>/dev/null)
       case "$ecomm" in dns_guard|young_hosts)
           case " $ecmd " in *" --daemon "*)
               printf 'off\n' > "$DATA/.engine_desired" 2>/dev/null
               printf '%s %s %s\n' "$$" "$(date +%s)" "$epid" \
                   > "$DATA/.stop_requested" 2>/dev/null
               kill "$epid" 2>/dev/null ;;
           esac ;;
       esac ;;
esac
# 隐私清理：删查询日志与图标缓存，保留配置/自定义规则
rm -f "$DATA/dns.log" "$DATA/dns.log.1" "$DATA/dns.log.2"
rm -rf "$DATA/apps_meta" "$DATA/apps_meta.old"
rm -f "$DATA/apps_cache.json" "$DATA/apps_cache.key"
# v3.38 运行期状态/临时文件一并清掉（配置、名单、自定义规则、skip_rules_url 保留，重装可恢复）
rm -f "$DATA/.a11y_precheck" "$DATA/.a11y_heal_pause" "$DATA/.a11y_missing_hits" \
      "$DATA/.a11y_missing_ts" "$DATA/.a11y_sig_log_ts" "$DATA/.skip_rules_sig" \
      "$DATA"/.skip_rules_imp.* "$DATA"/.skip_rules_dl.* "$DATA"/.srurl.* \
      "$DATA"/.issue-payload.* "$DATA"/a11y_install.err 2>/dev/null
rm -rf "$DATA"/a11y_backup_* 2>/dev/null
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
    # v3.4 深度净化 INPUT 链一并清（旧版残留）
    i=0
    while "$cmd" -w 5 -t mangle -C INPUT -j "NET_DNS_Q_IN" 2>/dev/null; do
        "$cmd" -w 5 -t mangle -D INPUT -j "NET_DNS_Q_IN" 2>/dev/null || break
        i=$((i+1)); [ $i -ge 10 ] && break
    done
    "$cmd" -w 5 -t mangle -F "NET_DNS_Q_IN" 2>/dev/null
    "$cmd" -w 5 -t mangle -X "NET_DNS_Q_IN" 2>/dev/null
    if "$cmd" -w 5 -t mangle -C OUTPUT -j "$CHAIN" 2>/dev/null; then clean=0; fi
    if "$cmd" -w 5 -t mangle -C INPUT -j "NET_DNS_Q_IN" 2>/dev/null; then clean=0; fi
done
if [ "$clean" = "1" ]; then
    echo "My Love 去广告已卸载，引擎已停、拦截规则已清除"
else
    echo "My Love 去广告卸载：拦截规则未能完全清除，重启后自动消失"
fi
# 卸载带版本标记：回滚/重装时可核对数据版本一起回退
_ver=$(grep -E '^version=' "$MODDIR/module.prop" 2>/dev/null | head -n1 | cut -d= -f2)
printf '%s %s\n' "${_ver:-unknown}" "$(date +%s)" > "$DATA/.uninstall_version" 2>/dev/null
exit 0
