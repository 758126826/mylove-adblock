#!/system/bin/sh
# 开机后启动（late_start）：等 boot_completed 后启动引擎。
# 防无法开机：不用 post-fs-data、不阻塞开机、iptables 只在
# boot_completed 后由 ctl 下发、所有失败非致命 fail-open。
#
# v1.5 自启修复（真机 v1.4 重启后仍已暂停）：
# 1) 入口立即写 service.log：脚本到底有没有被执行、卡在哪一步，
#    诊断区截图即可判，不再无据可查。
# 2) 主体分离为后台 worker 后 service.sh 立即返回：ksud 对
#    service 脚本的执行时限/进程组回收杀不掉自启等待与重试
#    （旧版在脚本本体内等 boot_completed+重试，被杀即全灭且无日志）。
# 3) boot_completed 等待上限 120s -> 600s；ctl start 重试从
#    3 次约 15s 拉长到约 10 分钟退避（开机早期 iptables/NFQUEUE
#    未就绪时旧重试窗口太短）。
# 4) PATH 硬化：service 上下文 PATH 可能极简。
case "$0" in */*) MODDIR="${0%/*}" ;; *) MODDIR="." ;; esac
MODDIR="${ML_MODDIR:-$MODDIR}"
DATA="${ML_DATA:-/data/adb/young_hosts}"
PATH="/system/bin:/system/xbin:/vendor/bin:/sbin:$PATH"
export PATH
mkdir -p "$DATA" 2>/dev/null
BOOT_ID=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null | cut -c1-8)
slog() {
    printf '[%s boot=%s up=%ss] %s\n' "$(date '+%m-%d %H:%M:%S' 2>/dev/null)" \
        "${BOOT_ID:-?}" "$(cut -d' ' -f1 /proc/uptime 2>/dev/null | cut -d. -f1)" "$1" \
        >> "$DATA/service.log" 2>/dev/null
    size=$(wc -c < "$DATA/service.log" 2>/dev/null | tr -d ' ')
    case "$size" in ''|*[!0-9]*) size=0 ;; esac
    if [ "$size" -gt 8192 ]; then
        tail -c 4096 "$DATA/service.log" > "$DATA/service.log.tmp" 2>/dev/null \
            && mv -f "$DATA/service.log.tmp" "$DATA/service.log" 2>/dev/null
    fi
}

if [ "${ML_SERVICE_WORKER:-}" != "1" ]; then
    slog "service.sh 已执行（pid $$），分离自启 worker"
    # 双重分离：setsid 优先，否则子 shell 后台；stdin/out/err 全断开，
    # 父脚本退出不带走 worker。ML_SERVICE_SYNC=1 仅供本地测试内联跑。
    if [ "${ML_SERVICE_SYNC:-}" = "1" ]; then
        ML_SERVICE_WORKER=1
    elif command -v setsid >/dev/null 2>&1; then
        ML_SERVICE_WORKER=1 ML_MODDIR="$MODDIR" ML_DATA="$DATA" \
            setsid sh "$MODDIR/service.sh" >/dev/null 2>&1 </dev/null &
        exit 0
    else
        ( trap '' HUP
          ML_SERVICE_WORKER=1 ML_MODDIR="$MODDIR" ML_DATA="$DATA" \
              sh "$MODDIR/service.sh" >/dev/null 2>&1 </dev/null & )
        exit 0
    fi
fi

proc_start() { awk '{print $22}' "/proc/$1/stat" 2>/dev/null; }
# 进程身份：活着 + 启动时刻相符（防 PID 复用误判/误杀）；
# 无启动时刻记录时查 cmdline 含特征串。
pid_identity_ok() { # pid start feature
    case "$1" in ''|*[!0-9]*|0|1) return 1 ;; esac
    kill -0 "$1" 2>/dev/null || return 1
    if [ -n "$2" ]; then
        cur_ps=$(proc_start "$1")
        [ -z "$cur_ps" ] || [ "$cur_ps" = "$2" ] || return 1
        return 0
    fi
    if [ -n "$3" ] && [ -r "/proc/$1/cmdline" ]; then
        p_cmd=$(tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null)
        case "$p_cmd" in *"$3"*) return 0 ;; *) return 1 ;; esac
    fi
    return 0
}
# ---- worker 主体 ----
# 防重复 worker（service.sh 被重复执行时只跑一个）。
# owner 空/半写是赢家刚 mkdir 的窗口：宽限内退出不抢锁；
# owner pid 身份核对（启动时刻/cmdline）防 PID 复用误判。
wlock="$DATA/.service_worker.lock.d"
if ! mkdir "$wlock" 2>/dev/null; then
    read -r w_pid w_ts w_ps < "$wlock/owner" 2>/dev/null
    case "$w_pid" in
        ''|*[!0-9]*)
            lock_mtime=$(stat -c %Y "$wlock" 2>/dev/null)
            case "$lock_mtime" in ''|*[!0-9]*) lock_mtime=0 ;; esac
            if [ $(( $(date +%s) - lock_mtime )) -lt 10 ]; then
                slog "自启 worker 锁刚建立（owner 未写完），本次退出"
                exit 0
            fi
            rm -rf "$wlock" ;;
        *) if pid_identity_ok "$w_pid" "$w_ps" "service.sh"; then
               slog "已有自启 worker（pid $w_pid）在跑，本次退出"
               exit 0
           fi
           rm -rf "$wlock" ;;
    esac
    mkdir "$wlock" 2>/dev/null || exit 0
fi
printf '%s %s %s\n' "$$" "$(date +%s)" "$(proc_start $$)" > "$wlock/owner" 2>/dev/null
# 只清自己持有的锁（被回收后不删新持有者的锁）
trap 'read -r _op _or < "$wlock/owner" 2>/dev/null; [ "$_op" = "$$" ] && rm -rf "$wlock"' EXIT
boot_timeout="${ML_BOOT_TIMEOUT:-600}"
case "$boot_timeout" in ''|*[!0-9]*) boot_timeout=600 ;; esac
slog "worker 等待 boot_completed（上限 ${boot_timeout}s，当前=$(getprop sys.boot_completed 2>/dev/null)）"
i=0
booted=0
while [ $i -lt "$boot_timeout" ]; do
    if [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; then booted=1; break; fi
    sleep 2
    i=$((i + 2))
done
if [ "$booted" != "1" ]; then
    slog "boot_completed 等待超时（${boot_timeout}s），放弃本次自启"
    exit 0
fi
slog "boot_completed=1（等待约 ${i}s）"
# 默认开机自启（autostart=1，安装时写入）；用户在 WebUI 关掉才不自启
# （标记 .autostart_off，升级不覆盖）。
autostart=$(grep -E '^autostart=' "$DATA/config.conf" 2>/dev/null | tail -n 1 | cut -d= -f2 | tr -d '\r ')
slog "autostart=${autostart:-未设置} marker=$([ -f "$DATA/.autostart_off" ] && echo 有 || echo 无)"
# v3.4 bootloop 熔断：start 前写尝试标记，稳定运行 120s 后清除；
# 连续两次开机标记未清（疑似 start 后 panic/重启）则本次跳过自启，
# 防每次开机原样再崩。手动 WebUI 启动不受影响，成功稳定后自清。
boot_fuse=0
if [ -f "$DATA/.boot_attempt" ]; then
    read -r ba_boot ba_count < "$DATA/.boot_attempt" 2>/dev/null
    case "$ba_count" in ''|*[!0-9]*) ba_count=0 ;; esac
    if [ -n "$ba_boot" ] && [ "$ba_boot" != "$BOOT_ID" ]; then
        ba_count=$((ba_count + 1))
        slog "上次开机启动标记未清（第 ${ba_count} 次）"
        [ "$ba_count" -ge 2 ] && boot_fuse=1
    fi
fi
if [ "$boot_fuse" = "1" ]; then
    slog "bootloop 熔断：连续两次开机未稳定，本次跳过自启（WebUI 可手动启动）"
    printf '%s 0\n' "$BOOT_ID" > "$DATA/.boot_attempt" 2>/dev/null
    autostart=0; : > "$DATA/.boot_fuse" 2>/dev/null
else
    rm -f "$DATA/.boot_fuse" 2>/dev/null
    printf '%s %s\n' "$BOOT_ID" "${ba_count:-0}" > "$DATA/.boot_attempt" 2>/dev/null
    # 稳定判定（v3.7 防误伤）：120s 后引擎在跑或用户关自启才清标记；
    # 引擎没起来（start 失败已重试）也清——那不是 bootloop。
    ( sleep 120
      _epid=$(cat "$DATA/daemon.pid" 2>/dev/null | tr -d ' \r\n')
      case "$_epid" in ''|*[!0-9]*) rm -f "$DATA/.boot_attempt" ;;
          *) kill -0 "$_epid" 2>/dev/null && rm -f "$DATA/.boot_attempt" ;; esac
    ) >/dev/null 2>&1 </dev/null &
fi
if [ "$boot_fuse" = "1" ]; then
    slog "熔断跳过自启"
elif [ "$autostart" = "0" ]; then
    slog "autostart=0（用户已关闭），不自启"
    rm -f "$DATA/.boot_attempt"
else
    # 退避重试 5 次约 2.5 分钟：开机早期 netfilter/iptables 可能未就绪
    started=0
    attempt=1
    for delay in 0 5 15 40 90; do
        [ "$delay" -gt 0 ] && sleep "$delay"
        # 每次重试前复查：用户已手动停止/关自启/禁用/卸载模块时
        # 不许把引擎复活
        if [ -f "$MODDIR/disable" ] || [ -f "$MODDIR/remove" ]; then
            slog "模块已禁用/待卸载，停止自启重试"; started=1; break
        fi
        autostart=$(grep -E '^autostart=' "$DATA/config.conf" 2>/dev/null | tail -n 1 | cut -d= -f2 | tr -d '\r ')
        if [ "$autostart" = "0" ]; then
            slog "用户已关闭自启，停止自启重试"; started=1; break
        fi
        # desired 复查（P2）：首次尝试后 ctl start 已写 desired=on，
        # 重试等待期间用户手动停止会写 desired=off，绝不复活。
        # （开机首次尝试不查：上次关机前的手动停止不挡开机自启。）
        if [ "$attempt" -gt 1 ]; then
            desired=$(cat "$DATA/.engine_desired" 2>/dev/null | tr -d ' \r\n')
            if [ "$desired" = "off" ]; then
                slog "用户已手动停止（desired=off），停止自启重试"; started=1; break
            fi
        fi
        out=$(sh "$MODDIR/ctl.sh" start 2>&1)
        case "$out" in
            *'"ok":true'*) started=1; slog "自启成功（第${attempt}次）：$out"; break ;;
            *) slog "自启失败（第${attempt}次）：$out" ;;
        esac
        attempt=$((attempt + 1))
    done
    [ "$started" = "1" ] || slog "自启重试 5 次均失败，可在 WebUI 手动启动；原因见上与 engine.log"
fi
# v3.15 悬浮标记已取消：旧配置开着的开机清理残留按钮/watcher
if [ "$(grep -E '^float_mark=' "$DATA/config.conf" 2>/dev/null | tail -n 1 | cut -d= -f2 | tr -d '\r ')" = "1" ] && \
   [ ! -f "$MODDIR/disable" ] && [ ! -f "$MODDIR/remove" ]; then
    sh "$MODDIR/ctl.sh" set-float-mark 0 >/dev/null 2>&1
    slog "悬浮标记已取消，旧残留已清理（用一键抓取代替）"
fi
# v3.9 无障碍广告清理：用户开着就开机恢复（装小应用+写无障碍
# 名单；默认关不跑，失败不致命，WebUI 可手动重开）。
if [ "$(grep -E '^a11y_clean=' "$DATA/config.conf" 2>/dev/null | tail -n 1 | cut -d= -f2 | tr -d '\r ')" = "1" ] && \
   [ ! -f "$MODDIR/disable" ] && [ ! -f "$MODDIR/remove" ]; then
    sh "$MODDIR/ctl.sh" set-a11y 1 >/dev/null 2>&1
    slog "无障碍广告清理已按配置恢复（失败可在 WebUI 手动重开）"
fi
# v1.6：不再开机预热 app_process 图标缓存。官方 API 主路已真机
# 验证通（459 包），辅助程序断言崩溃 rc=134，自动跑只耗电刷日志。
# 兜底代码保留，ML_META_AUTOGEN=1 或手动 gen-apps-meta 才生成。
# 自动同步全量规则：后台低频复查（间隔 12 小时，v3.34 起；原 24 小时），
# 不阻塞开机；网络条件直接沿用"自动更新网络"(update_network：仅WiFi/
# 仅移动/不限) 与 12 小时间隔，都在 ctl sync-auto 内判断，跳过不算完成、
# 连回允许的网络后下轮（≤5 分钟）自动补上；手动同步不受这两项限制；
# 模块禁用/卸载即停。
# 后台同步循环记 pid（带启动时刻）：重复执行 service 不叠加，
# 卸载时按 pid 身份核对后清理，不残留后台唤醒（P2）。
sync_loop_alive=0
if [ -f "$DATA/.sync_loop.pid" ]; then
    read -r sl_pid sl_ts sl_ps < "$DATA/.sync_loop.pid" 2>/dev/null
    pid_identity_ok "$sl_pid" "$sl_ps" "service.sh" && sync_loop_alive=1
fi
if [ "$sync_loop_alive" = "1" ]; then
    slog "后台同步循环已在跑（pid $sl_pid），不叠加"
else
    # exec sh -c：循环进程 $$ 即自身 pid，退出只删自己的 pid 文件
    # （v3.7 防旧循环误删新循环记录）；脚本串含 service.sh 供身份核对。
    ( exec sh -c '
      MODDIR="$1"; DATA="$2"  # ml-sync-loop service.sh
      sleep 20
      while :; do
          [ -f "$MODDIR/disable" ] || [ -f "$MODDIR/remove" ] && break
          [ -f "$DATA/.sync_loop.stop" ] && break
          sh "$MODDIR/ctl.sh" housekeeping >/dev/null 2>&1
          sh "$MODDIR/ctl.sh" watchdog-check >/dev/null 2>&1
          sh "$MODDIR/ctl.sh" sync-auto >/dev/null 2>&1
          n=0
          while [ $n -lt 72 ]; do
              sleep 300; n=$((n + 1))
              # v3.10 每 5 分钟存活检查（只 kill -0，省电）：引擎被
              # 外部杀掉 5 分钟内自动拉起，不再永久躺平放行广告
              sh "$MODDIR/ctl.sh" watchdog-check >/dev/null 2>&1
              # v3.34：每 5 分钟做一次自动同步判定（12h 间隔与 update_network
              # 网络条件由 ctl 判；不满足即跳过不记完成，连回允许网络补更）
              sh "$MODDIR/ctl.sh" sync-auto >/dev/null 2>&1
              [ $((n % 12)) -eq 0 ] && sh "$MODDIR/ctl.sh" housekeeping >/dev/null 2>&1
              [ -f "$MODDIR/disable" ] || [ -f "$MODDIR/remove" ] && break 2
              [ -f "$DATA/.sync_loop.stop" ] && break 2
          done
      done
      read -r _slp _slr < "$DATA/.sync_loop.pid" 2>/dev/null
      [ "$_slp" = "$$" ] && rm -f "$DATA/.sync_loop.pid"
    ' sh "$MODDIR" "$DATA" ) >/dev/null 2>&1 </dev/null &
    printf '%s %s %s\n' "$!" "$(date +%s)" "$(proc_start $!)" > "$DATA/.sync_loop.pid" 2>/dev/null
    rm -f "$DATA/.sync_loop.stop"
    slog "后台同步循环已启动（pid $!，12 小时间隔，每 5 分钟判定）"
fi
exit 0
