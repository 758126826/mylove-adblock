#!/system/bin/sh
# My Love 去广告安装脚本：只初始化数据目录，不改系统分区、不挂载 overlay。

ui_print " "
ui_print "======================================"
ui_print "       My Love 去广告 v1.0"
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

DATA=/data/adb/young_hosts
mkdir -p "$DATA" || { ui_print "✗ 无法创建数据目录 $DATA，安装中止"; exit 1; }
[ -f "$DATA/config.conf" ] || printf 'scope=global\nblock_quic=1\nlog=0\nresponse=zero\nqueue=42137\n' > "$DATA/config.conf"
[ -f "$DATA/rules.txt" ] || cp -f "$MODPATH/seed_rules.txt" "$DATA/rules.txt"
[ -f "$DATA/custom_rules.txt" ] || printf '# 自定义规则：一行一个域名，@@ 开头为白名单，也支持 hosts 格式\n' > "$DATA/custom_rules.txt"
[ -f "$DATA/allow_apps.txt" ] || : > "$DATA/allow_apps.txt"
[ -f "$DATA/block_apps.txt" ] || : > "$DATA/block_apps.txt"
[ -f "$DATA/sources.conf" ] || cp -f "$MODPATH/sources.conf" "$DATA/sources.conf"

ui_print "✅ 安装完成，重启后自动启动"
ui_print "👉 请先停用 YH Hosts 与旧去广告模块，避免冲突"
ui_print "👉 异常救砖：开机第一屏后连按音量下键 3 次进安全模式禁用模块"
