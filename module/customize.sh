#!/system/bin/sh
# My Love 去广告安装脚本：只初始化/迁移数据目录，不改系统分区、不挂载 overlay。
# 升级迁移（P2-7）：新种子覆盖轻量档、配置补新键默认值、旧默认源表更新为
# 新默认（用户改过的源表保留，但确保带签名校验的清单源存在）、全量规则保留。

ui_print " "
ui_print "======================================"
ui_print "       My Love 去广告 v1.4"
ui_print "======================================"

ARCH=$(uname -m 2>/dev/null)
case "$ARCH" in
    aarch64|arm64)
        ui_print "- 架构检查通过: $ARCH"
        ;;
    *)
        ui_print "✗ 不支持的架构: $ARCH（本包仅 aarch64）"
        ui_print "✗ 安装中止，未修改任何系统文件"
        exit 1
        ;;
esac

chmod 755 "$MODPATH/young_hosts" "$MODPATH/ctl.sh" "$MODPATH/update_rules.sh" \
          "$MODPATH/service.sh" "$MODPATH/uninstall.sh" "$MODPATH/action.sh" 2>/dev/null

if ! "$MODPATH/young_hosts" --version >/dev/null 2>&1; then
    ui_print "✗ 引擎二进制无法运行（架构或系统不兼容），安装中止"
    exit 1
fi
ui_print "- 引擎自检通过: $("$MODPATH/young_hosts" --version 2>/dev/null)"

command -v iptables >/dev/null 2>&1 || ui_print "! 未找到 iptables，拦截功能可能不可用（不影响开机）"

DATA="${ML_DATA:-/data/adb/young_hosts}"
mkdir -p "$DATA" || { ui_print "✗ 无法创建数据目录 $DATA，安装中止"; exit 1; }
if [ ! -f "$DATA/config.conf" ]; then
    printf 'scope=global\nblock_quic=1\nlog=0\nresponse=zero\nqueue=42137\nprofile=light\nupdate_network=wifi\nblock_dot=0\ntcp_strict=0\nautostart=1\n' > "$DATA/config.conf"
fi
# 配置补新键默认值（已有值一律保留）
ensure_key() { grep -qE "^$1=" "$DATA/config.conf" 2>/dev/null || echo "$1=$2" >> "$DATA/config.conf"; }
ensure_key scope global
ensure_key block_quic 1
ensure_key log 0
ensure_key response zero
ensure_key queue 42137
# v1.3.1 迁移：旧 wifi_only 开->仅WiFi，关->WiFi+流量
if ! grep -qE '^update_network=' "$DATA/config.conf" 2>/dev/null; then
    if grep -qE '^wifi_only=0' "$DATA/config.conf" 2>/dev/null; then echo 'update_network=both' >> "$DATA/config.conf"
    else echo 'update_network=wifi' >> "$DATA/config.conf"; fi
fi
ensure_key block_dot 0
ensure_key tcp_strict 0
# v1.4 自启规则：新装/升级默认开机自启；只有用户在 WebUI 主动关过
# （.autostart_off 标记）才保留关闭。旧配置里残留的 autostart=0
# （无标记）一律改回 1，修真机「重启后仍已暂停」。
if [ -f "$DATA/.autostart_off" ]; then
    grep -qE '^autostart=' "$DATA/config.conf" 2>/dev/null || echo 'autostart=0' >> "$DATA/config.conf"
else
    tmp="$DATA/config.conf.tmp.$$"
    grep -vE '^autostart=' "$DATA/config.conf" 2>/dev/null > "$tmp"
    echo 'autostart=1' >> "$tmp"
    mv -f "$tmp" "$DATA/config.conf"
fi
# 双档规则：轻量=内置新种子（升级以新包为准），全量=保留旧数据不丢
cp -f "$MODPATH/seed_rules.txt" "$DATA/rules_light.txt"
if [ ! -f "$DATA/rules_full.txt" ]; then
    if [ -f "$DATA/rules.txt" ]; then cp -f "$DATA/rules.txt" "$DATA/rules_full.txt"
    else cp -f "$MODPATH/seed_rules.txt" "$DATA/rules_full.txt"; fi
fi
if ! grep -qE '^profile=' "$DATA/config.conf" 2>/dev/null; then
    n=$(awk '/^[[:space:]]*([#!]|@@|$)/ {next} {c++} END {print c+0}' "$DATA/rules_full.txt" 2>/dev/null)
    case "$n" in ''|*[!0-9]*) n=0 ;; esac
    if [ "$n" -gt 20000 ]; then echo 'profile=full' >> "$DATA/config.conf"
    else echo 'profile=light' >> "$DATA/config.conf"; fi
fi
# rules.txt 与当前档位保持一致（兼容旧版引擎/降级）
profile=$(grep -E '^profile=' "$DATA/config.conf" 2>/dev/null | tail -n 1 | cut -d= -f2 | tr -d '\r ')
if [ "$profile" = "full" ]; then cp -f "$DATA/rules_full.txt" "$DATA/rules.txt"
else cp -f "$DATA/rules_light.txt" "$DATA/rules.txt"; fi
[ -f "$DATA/custom_rules.txt" ] || printf '# 自定义规则：一行一个域名，@@ 开头为白名单，也支持 hosts 格式\n' > "$DATA/custom_rules.txt"
[ -f "$DATA/allow_apps.txt" ] || : > "$DATA/allow_apps.txt"
[ -f "$DATA/block_apps.txt" ] || : > "$DATA/block_apps.txt"
# 源表迁移：旧版默认源表直接换新默认；用户改过的保留，
# 但若没有清单源，补上带签名校验的默认清单源
OLD_SOURCES_SHA="a82fbe37865a6bb0214c06a76883dd6ddc7624823ec942aea352de0f631ed5e3"
if [ ! -f "$DATA/sources.conf" ]; then
    cp -f "$MODPATH/sources.conf" "$DATA/sources.conf"
else
    cur_sha=$(sha256sum "$DATA/sources.conf" 2>/dev/null | awk '{print $1}')
    if [ "$cur_sha" = "$OLD_SOURCES_SHA" ]; then
        cp -f "$MODPATH/sources.conf" "$DATA/sources.conf"
        ui_print "- 规则源已更新为 v1.3 默认（清单签名校验）"
    elif ! grep -qE '\|manifest[[:space:]]*$' "$DATA/sources.conf" 2>/dev/null; then
        grep -E '\|manifest$' "$MODPATH/sources.conf" >> "$DATA/sources.conf" 2>/dev/null
        ui_print "- 已为自定义规则源补上签名清单源"
    fi
fi
# 清掉旧就绪标志，避免升级后误判引擎已就绪
rm -f "$DATA/daemon.ready"
# 清掉 v1.2 遗留的锁残留（陈旧锁目录/占用记录/手动标记），
# 避免升级后误报"另一操作进行中"；flock 文件本身无害保留。
rm -rf "$DATA/.lock.d" "$DATA/.sync.lock.d"
rm -f "$DATA/.lock.owner" "$DATA/.sync.lock.owner" "$DATA/.manual_sync"
rm -rf "$DATA/.meta.lock.d"

ui_print "✅ 安装完成，重启后默认自动启动引擎（默认轻量规则，WebUI 可切全量）"
ui_print "👉 请先停用其它去广告模块，避免冲突"
ui_print "👉 异常救砖：开机第一屏后连按音量下键 3 次进安全模式禁用模块"
