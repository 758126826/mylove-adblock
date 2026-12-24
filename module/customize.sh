#!/system/bin/sh
# My Love 去广告安装脚本：只初始化/迁移数据目录，不改系统分区、不挂载 overlay。
# 升级迁移（P2-7）：新种子覆盖轻量档、配置补新键默认值、旧默认源表更新为
# 新默认（用户改过的源表保留，但确保带签名校验的清单源存在）、全量规则保留。

ui_print " "
ui_print "======================================"
ui_print "       My Love 去广告 v3.47"
ui_print "======================================"
ui_print "- 规则库地址默认填好，可直接更新跳过规则，也可删掉换别人的"
ui_print "- 同步规则一键更新轻量+全量+跳过规则，不用再分档位点"
ui_print "- 跳过名单默认空、自己勾选；同步后显示新增/删除/保留自定义"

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

install_fail() { ui_print "✗ 安装失败：$1，未报假成功；请检查存储空间后重刷"; exit 1; }
chmod 755 "$MODPATH/young_hosts" "$MODPATH/ctl.sh" "$MODPATH/update_rules.sh" \
          "$MODPATH/service.sh" "$MODPATH/uninstall.sh" 2>/dev/null \
    || install_fail "无法设置脚本执行权限"
# v2.7 移除管理器 ▶ 按钮：升级时清掉旧版残留 action.sh
rm -f "$MODPATH/action.sh"
chmod 644 "$MODPATH/module.prop" "$MODPATH/seed_rules.txt" "$MODPATH/sources.conf" \
          "$MODPATH/appmeta.dex" "$MODPATH/adclean.apk" "$MODPATH/skip_rules.json" "$MODPATH/adclean.version" "$MODPATH/webroot/index.html" "$MODPATH/webroot/icon.png" 2>/dev/null
chmod 755 "$MODPATH/webroot" 2>/dev/null

if ! "$MODPATH/young_hosts" --version >/dev/null 2>&1; then
    ui_print "✗ 引擎二进制无法运行（架构或系统不兼容），安装中止"
    exit 1
fi
ui_print "- 引擎自检通过: $("$MODPATH/young_hosts" --version 2>/dev/null)"

command -v iptables >/dev/null 2>&1 || ui_print "! 未找到 iptables，拦截功能可能不可用（不影响开机）"

DATA="${ML_DATA:-/data/adb/young_hosts}"
mkdir -p "$DATA" || { ui_print "✗ 无法创建数据目录 $DATA，安装中止"; exit 1; }
# 原子写：先写临时文件再 mv 替换，绝不原地截断规则文件
# （安装中断/断电时旧规则保持完整，P2）。
atomic_cp() { # src dst：失败如实中止，不报安装成功（v3.7）
    cp -f "$1" "$2.tmp.$$" 2>/dev/null && mv -f "$2.tmp.$$" "$2" 2>/dev/null \
        || { rm -f "$2.tmp.$$"; install_fail "写入 $2 失败"; }
}
write_or_fail() { # dst content
    printf '%s' "$2" > "$1.tmp.$$" 2>/dev/null && mv -f "$1.tmp.$$" "$1" 2>/dev/null \
        || { rm -f "$1.tmp.$$"; install_fail "写入 $1 失败"; }
}
if [ ! -f "$DATA/config.conf" ]; then
    write_or_fail "$DATA/config.conf" 'scope=global
block_quic=1
log=0
response=zero
queue=42137
profile=light
update_network=wifi
block_dot=0
tcp_strict=0
autostart=1
block_doh=1
mp_ad=1
deep_mode=0
float_mark=0
a11y_clean=0
a11y_speed=2
skip_rules_url=https://raw.githubusercontent.com/758126826/mylove-adblock/main/server/mylove-hosts/skip_rules.json
skip_rules_url_default_v347=1
skip_rules_sync=1
'
fi
[ -w "$DATA/config.conf" ] || install_fail "配置文件不可写"
# 配置补新键默认值（已有值一律保留）
ensure_key() { grep -qE "^$1=" "$DATA/config.conf" 2>/dev/null || echo "$1=$2" >> "$DATA/config.conf" || install_fail "补配置键 $1 失败"; }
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
ensure_key block_doh 1
ensure_key tcp_strict 0
ensure_key mp_ad 1
ensure_key deep_mode 0
ensure_key float_mark 0
# v3.15 悬浮标记已取消：升级强制关，残留开机清理
sed -i "s/^float_mark=.*/float_mark=0/" "$DATA/config.conf" 2>/dev/null
ensure_key a11y_clean 0
ensure_key a11y_speed 2
# v3.47 规则库地址默认填 Young 自己的规则库（对话框可见可删可换）；
# 只补一次，用户删空后不再自动填回（标记记选择）
if ! grep -qE '^skip_rules_url_default_v347=' "$DATA/config.conf" 2>/dev/null; then
    if ! grep -qE '^skip_rules_url=https?://' "$DATA/config.conf" 2>/dev/null; then
        _cfg_tmp="$DATA/config.conf.tmp.$$"
        grep -vE '^skip_rules_url=' "$DATA/config.conf" 2>/dev/null > "$_cfg_tmp"
        echo 'skip_rules_url=https://raw.githubusercontent.com/758126826/mylove-adblock/main/server/mylove-hosts/skip_rules.json' >> "$_cfg_tmp"
        mv -f "$_cfg_tmp" "$DATA/config.conf" || install_fail "写默认规则库地址失败"
    fi
    echo 'skip_rules_url_default_v347=1' >> "$DATA/config.conf"
fi
ensure_key skip_rules_sync 1
# 旧版已开着广告清理且没自定义过名单的，迁移旧内置名单保持
# 原行为（聊天类两个已剔除，绝不默认加入，防检测封号风险）。
if [ ! -f "$DATA/a11y_apps.txt" ] && grep -qE '^a11y_clean=1' "$DATA/config.conf" 2>/dev/null; then
    write_or_fail "$DATA/a11y_apps.txt" 'com.coolapk.market
com.zhihu.android
tv.danmaku.bili
com.qiyi.video
com.youku.phone
com.taobao.taobao
com.jingdong.app.mall
com.xunmeng.pinduoduo
com.ss.android.ugc.aweme
com.smile.gifmaker
com.netease.cloudmusic
com.baidu.searchbox
com.sina.weibo
com.xiaomi.market
'
    ui_print "- 广告清理名单已迁移旧版内置名单，可在选跳过应用里改"
fi
# v3.7 Young 定版：默认风格泡泡便当。一次性迁移（标记文件），
# 之后用户自己改的风格不再被覆盖。
if [ ! -f "$DATA/.ui_bento_default_v36" ]; then
    tmp="$DATA/config.conf.tmp.$$"
    grep -vE '^ui_style=' "$DATA/config.conf" 2>/dev/null > "$tmp"
    echo 'ui_style=bento' >> "$tmp" || install_fail "写默认风格失败"
    mv -f "$tmp" "$DATA/config.conf" || install_fail "写默认风格失败"
    : > "$DATA/.ui_bento_default_v36" 2>/dev/null
fi
# v1.4 自启规则：新装/升级默认开机自启；只有用户在 WebUI 主动关过
# （.autostart_off 标记）才保留关闭。旧配置里残留的 autostart=0
# （无标记）一律改回 1，修真机「重启后仍已暂停」。
# v3.7 自启口径统一：config.conf 为准，标记只作兼容同步；
# 升级不再把用户关掉的 autostart=0 强改回 1。
if [ -f "$DATA/.autostart_off" ]; then
    tmp="$DATA/config.conf.tmp.$$"
    grep -vE '^autostart=' "$DATA/config.conf" 2>/dev/null > "$tmp"
    echo 'autostart=0' >> "$tmp" || install_fail "写自启配置失败"
    mv -f "$tmp" "$DATA/config.conf" || install_fail "写自启配置失败"
elif ! grep -qE '^autostart=' "$DATA/config.conf" 2>/dev/null; then
    echo 'autostart=1' >> "$DATA/config.conf" || install_fail "写自启配置失败"
elif grep -qE '^autostart=0' "$DATA/config.conf" 2>/dev/null; then
    : > "$DATA/.autostart_off" 2>/dev/null
fi
# 双档规则：轻量云版已同步过则保留云版（v2.2），未同步用内置新种子；
# 全量=保留旧数据不丢
if [ -f "$DATA/manifest-light.state" ] && [ -f "$DATA/rules_light.txt" ]; then
    ui_print "- 保留已同步的轻量云规则"
else
    atomic_cp "$MODPATH/seed_rules.txt" "$DATA/rules_light.txt"
fi
if [ ! -f "$DATA/rules_full.txt" ]; then
    if [ -f "$DATA/rules.txt" ]; then atomic_cp "$DATA/rules.txt" "$DATA/rules_full.txt"
    else atomic_cp "$MODPATH/seed_rules.txt" "$DATA/rules_full.txt"; fi
fi
if ! grep -qE '^profile=' "$DATA/config.conf" 2>/dev/null; then
    n=$(awk '/^[[:space:]]*([#!]|@@|$)/ {next} {c++} END {print c+0}' "$DATA/rules_full.txt" 2>/dev/null)
    case "$n" in ''|*[!0-9]*) n=0 ;; esac
    if [ "$n" -gt 20000 ]; then echo 'profile=full' >> "$DATA/config.conf"
    else echo 'profile=light' >> "$DATA/config.conf"; fi
fi
# rules.txt 与当前档位保持一致（兼容旧版引擎/降级）
profile=$(grep -E '^profile=' "$DATA/config.conf" 2>/dev/null | tail -n 1 | cut -d= -f2 | tr -d '\r ')
if [ "$profile" = "full" ]; then atomic_cp "$DATA/rules_full.txt" "$DATA/rules.txt"
else atomic_cp "$DATA/rules_light.txt" "$DATA/rules.txt"; fi
[ -f "$DATA/custom_rules.txt" ] || write_or_fail "$DATA/custom_rules.txt" '# 自定义规则：一行一个域名，@@ 开头为白名单，也支持 hosts 格式
'
# 自定义白名单升 $important（压过上游 important 黑名单），原子替换
if awk '{ t=$0; sub(/^[[:space:]]+/,"",t); sub(/[[:space:]]+$/,"",t);
          if (t ~ /^@@/ && t !~ /\$/) print t "$important"; else print $0 }' \
        "$DATA/custom_rules.txt" > "$DATA/custom_rules.txt.tmp.$$" 2>/dev/null; then
    if cmp -s "$DATA/custom_rules.txt.tmp.$$" "$DATA/custom_rules.txt"; then
        rm -f "$DATA/custom_rules.txt.tmp.$$"
    else
        mv -f "$DATA/custom_rules.txt.tmp.$$" "$DATA/custom_rules.txt"
    fi
    : > "$DATA/.custom_important_v31" 2>/dev/null
else
    rm -f "$DATA/custom_rules.txt.tmp.$$"
fi
[ -f "$DATA/allow_apps.txt" ] || : > "$DATA/allow_apps.txt" || install_fail "创建放行名单失败"
[ -f "$DATA/block_apps.txt" ] || : > "$DATA/block_apps.txt" || install_fail "创建拦截名单失败"
[ -f "$DATA/deep_apps.txt" ] || : > "$DATA/deep_apps.txt" || install_fail "创建深度名单失败"
# 源表迁移：旧版默认源表直接换新默认；用户改过的保留，
# 但若没有清单源，补上带签名校验的默认清单源
OLD_SOURCES_SHA="a82fbe37865a6bb0214c06a76883dd6ddc7624823ec942aea352de0f631ed5e3"
if [ ! -f "$DATA/sources.conf" ]; then
    atomic_cp "$MODPATH/sources.conf" "$DATA/sources.conf"
else
    cur_sha=$(sha256sum "$DATA/sources.conf" 2>/dev/null | awk '{print $1}')
    if [ "$cur_sha" = "$OLD_SOURCES_SHA" ]; then
        atomic_cp "$MODPATH/sources.conf" "$DATA/sources.conf"
        ui_print "- 规则源已更新为 v1.3 默认（清单签名校验）"
    else
        if ! grep -qE '\|manifest[[:space:]]*$' "$DATA/sources.conf" 2>/dev/null; then
            grep -E '\|manifest$' "$MODPATH/sources.conf" >> "$DATA/sources.conf" 2>/dev/null
            ui_print "- 已为自定义规则源补上签名清单源"
        fi
        if ! grep -q '|manifest-light' "$DATA/sources.conf" 2>/dev/null; then
            grep -E '\|manifest-light$' "$MODPATH/sources.conf" >> "$DATA/sources.conf" 2>/dev/null
            ui_print "- 已补上轻量云规则源（双云规则）"
        fi
    fi
fi
# 清旧就绪标志/锁残留：仅引擎未运行时清。升级未重启时旧引擎还在跑，
# 删 ready 会让它再也 start 不起来且链被拆（v1.5 排查 P1）。
engine_running=0
epid=$(cat "$DATA/daemon.pid" 2>/dev/null | tr -d ' \r\n')
case "$epid" in
    ''|*[!0-9]*) ;;
    *) if kill -0 "$epid" 2>/dev/null; then
           ecmd=$(tr '\0' ' ' < "/proc/$epid/cmdline" 2>/dev/null)
           ecomm=$(cat "/proc/$epid/comm" 2>/dev/null)
           case "$ecomm" in dns_guard|young_hosts) case "$ecmd" in *--daemon*) engine_running=1 ;; esac ;; esac
       fi ;;
esac
if [ "$engine_running" = "0" ]; then
    rm -f "$DATA/daemon.ready"
    rm -rf "$DATA/.lock.d" "$DATA/.sync.lock.d"
    rm -f "$DATA/.lock.owner" "$DATA/.sync.lock.owner" "$DATA/.manual_sync"
    rm -rf "$DATA/.meta.lock.d" "$DATA/.service_worker.lock.d"
else
    ui_print "- 检测到旧引擎运行中，保留其状态；重启后新版生效"
fi
# v1.5：清初始化快速路径标记与状态缓存，升级后首跑全量迁移检查
rm -f "$DATA/.defaults_ok" "$DATA/.quic_cache" "$DATA/apps_cache.json" "$DATA/apps_cache.key"
# v3.35 升级兼容：清掉旧版扫描退避残留并按用户配置纠正运行时速度。
# 旧版（v3.34）在浏览器退出后仍会降档并长期卡在"快"，刷入新版前先把
# 运行时状态拉回配置值，用户不用等重启也不用手动点速度档。
rm -f "$DATA/.a11y_backoff" "$DATA/.a11y_backoff_obs" "$DATA/.a11y_backoff_cool" "$DATA/.a11y_stale_hits" 2>/dev/null
a11y_cfg=$(grep -E '^a11y_speed=' "$DATA/config.conf" 2>/dev/null | tail -n 1 | cut -d= -f2 | tr -d '\r ')
case "$a11y_cfg" in 0|1|2) ;; *) a11y_cfg=2 ;; esac
if command -v settings >/dev/null 2>&1; then
    settings put global mylove_a11y_speed "$a11y_cfg" >/dev/null 2>&1 && \
        ui_print "- 清理速度运行时值已按配置同步为 $a11y_cfg 档"
fi
rm -f "$DATA/a11y_install.err" 2>/dev/null
# 版本标记真接：记录本次装入版本，回滚时读它核对；卸载随数据目录全删不留残留
printf '%s %s\n' "$(grep -E '^version=' "$MODPATH/module.prop" 2>/dev/null | head -n1 | cut -d= -f2)" "$(date +%s)" > "$DATA/.installed_version" 2>/dev/null
rm -f "$DATA/.uninstall_version" 2>/dev/null
# .prev/.bak 是回退上一版规则的备份（P1-11），升级绝不删除

ui_print "✅ 安装完成，重启后默认自动启动引擎（默认轻量规则，WebUI 可切全量）"
ui_print "👉 请先停用其它去广告模块，避免冲突"
ui_print "👉 异常救砖：开机第一屏后连按音量下键 3 次进安全模式禁用模块"
