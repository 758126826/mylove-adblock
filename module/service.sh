#!/system/bin/sh
# 开机后启动：等 boot_completed（最多 120 秒）。
# 超时仍未开机完成则放弃本次自动启动（不下发 iptables、不启动引擎），
# 可在管理器里点 Action 手动启动。所有失败非致命，绝不阻塞开机。
# iptables 只在这里下发，不用 post-fs-data。
# v1.4：自启结果写 service.log（只留最近约 8KB），启动失败自动重试，
# 解决真机「重启后仍已暂停、需手动点启动」且无据可查的问题。
case "$0" in */*) MODDIR="${0%/*}" ;; *) MODDIR="." ;; esac
MODDIR="${ML_MODDIR:-$MODDIR}"
DATA="${ML_DATA:-/data/adb/young_hosts}"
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
boot_timeout="${ML_BOOT_TIMEOUT:-120}"
case "$boot_timeout" in ''|*[!0-9]*) boot_timeout=120 ;; esac
i=0
booted=0
while [ $i -lt "$boot_timeout" ]; do
    if [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; then booted=1; break; fi
    sleep 1
    i=$((i + 1))
done
if [ "$booted" != "1" ]; then
    slog "boot_completed 等待超时（${boot_timeout}s），放弃本次自启"
    exit 0
fi
# 默认开机自启（autostart=1，安装时写入）；用户在 WebUI 关掉才不自启
# （标记 .autostart_off，升级不覆盖）。仍守防无法开机：
# boot_completed 后才下发 iptables，失败非致命 fail-open。
autostart=$(grep -E '^autostart=' "$DATA/config.conf" 2>/dev/null | tail -n 1 | cut -d= -f2 | tr -d '\r ')
if [ "$autostart" = "0" ] && [ -f "$DATA/.autostart_off" ]; then
    slog "autostart=0（用户已关闭），不自启"
else
    attempt=1
    started=0
    while [ $attempt -le 3 ]; do
        out=$(sh "$MODDIR/ctl.sh" start 2>&1)
        case "$out" in
            *'"ok":true'*) started=1; slog "自启成功（第${attempt}次）：$out"; break ;;
            *) slog "自启失败（第${attempt}次）：$out" ;;
        esac
        attempt=$((attempt + 1))
        [ $attempt -le 3 ] && sleep $((attempt * 5))
    done
    [ "$started" = "1" ] || slog "自启 3 次均失败，可在 WebUI 手动启动；原因见上"
fi
# 应用名称/图标缓存预热：get-apps 发现缓存失效会自动后台生成，
# 首次打开放行页即有真实图标名称；不阻塞开机。
( sleep 25; sh "$MODDIR/ctl.sh" get-apps >/dev/null 2>&1 ) >/dev/null 2>&1 </dev/null &
# 自动同步全量规则：后台延迟执行，不阻塞开机；
# 自动更新网络模式（仅WiFi/仅流量/WiFi+流量）与24小时间隔在 ctl sync-auto 内判断，清单验签后无变化不下载规则包。
( sleep 20; i=0; while [ $i -lt 4 ]; do sh "$MODDIR/ctl.sh" sync-auto && break; i=$((i+1)); sleep 900; done ) >/dev/null 2>&1 </dev/null &
exit 0
