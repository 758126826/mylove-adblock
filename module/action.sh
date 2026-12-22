#!/system/bin/sh
# 管理器 Action 按钮：启停切换，按真实结果打印与退出码（P1-9）
case "$0" in */*) MODDIR="${0%/*}" ;; *) MODDIR="." ;; esac
MODDIR="${ML_MODDIR:-$MODDIR}"
if sh "$MODDIR/ctl.sh" status 2>/dev/null | grep -q '"running":true'; then
    if sh "$MODDIR/ctl.sh" stop; then
        echo "My Love 去广告已停止"
        exit 0
    fi
    echo "My Love 去广告停止失败，请查看上方原因"
    exit 1
else
    if sh "$MODDIR/ctl.sh" start; then
        echo "My Love 去广告已启动"
        exit 0
    fi
    echo "My Love 去广告启动失败，请查看上方原因"
    exit 1
fi
