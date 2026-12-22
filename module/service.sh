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
slog() {
    printf '[%s] %s\n' "$(date '+%m-%d %H:%M:%S' 2>/dev/null)" "$1" \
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

# ---- worker 主体 ----
# 防重复 worker（service.sh 被重复执行时只跑一个）
wlock="$DATA/.service_worker.lock.d"
if ! mkdir "$wlock" 2>/dev/null; then
    read -r w_pid w_rest < "$wlock/owner" 2>/dev/null
    case "$w_pid" in
        ''|*[!0-9]*) rm -rf "$wlock" ;;
        *) if kill -0 "$w_pid" 2>/dev/null; then
               slog "已有自启 worker（pid $w_pid）在跑，本次退出"
               exit 0
           fi
           rm -rf "$wlock" ;;
    esac
    mkdir "$wlock" 2>/dev/null || exit 0
fi
printf '%s %s\n' "$$" "$(date +%s)" > "$wlock/owner" 2>/dev/null
trap 'rm -rf "$wlock"' EXIT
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
if [ "$autostart" = "0" ] && [ -f "$DATA/.autostart_off" ]; then
    slog "autostart=0（用户已关闭），不自启"
else
    # 退避重试约 10 分钟：开机早期 netfilter/iptables 可能未就绪
    started=0
    attempt=1
    for delay in 0 5 10 20 40 60 90 120 120 120; do
        [ "$delay" -gt 0 ] && sleep "$delay"
        # 每次重试前复查：用户已手动停止/关自启/禁用/卸载模块时
        # 不许把引擎复活
        if [ -f "$MODDIR/disable" ] || [ -f "$MODDIR/remove" ]; then
            slog "模块已禁用/待卸载，停止自启重试"; started=1; break
        fi
        autostart=$(grep -E '^autostart=' "$DATA/config.conf" 2>/dev/null | tail -n 1 | cut -d= -f2 | tr -d '\r ')
        if [ "$autostart" = "0" ] && [ -f "$DATA/.autostart_off" ]; then
            slog "用户已关闭自启，停止自启重试"; started=1; break
        fi
        out=$(sh "$MODDIR/ctl.sh" start 2>&1)
        case "$out" in
            *'"ok":true'*) started=1; slog "自启成功（第${attempt}次）：$out"; break ;;
            *) slog "自启失败（第${attempt}次）：$out" ;;
        esac
        attempt=$((attempt + 1))
    done
    [ "$started" = "1" ] || slog "自启重试约10分钟均失败，可在 WebUI 手动启动；原因见上与 engine.log"
fi
# 应用名称/图标缓存预热（兜底路径）：get-apps 发现缓存失效会自动
# 后台生成；主路走 WebUI 官方 API，此预热只为兜底。不阻塞开机。
( sleep 25; sh "$MODDIR/ctl.sh" get-apps >/dev/null 2>&1 ) >/dev/null 2>&1 </dev/null &
# 自动同步全量规则：后台低频复查（每 6 小时），不阻塞开机；
# 网络模式（仅WiFi/仅流量/WiFi+流量）与24小时间隔在 ctl sync-auto
# 内判断，跳过不算完成、连 WiFi 后下轮自动补上；模块禁用/卸载即停。
( sleep 20
  while :; do
      [ -f "$MODDIR/disable" ] || [ -f "$MODDIR/remove" ] && break
      sh "$MODDIR/ctl.sh" sync-auto >/dev/null 2>&1
      sleep 21600
  done ) >/dev/null 2>&1 </dev/null &
exit 0
