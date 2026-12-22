#!/system/bin/sh
# 管理器 Action 按钮：启停切换
MODDIR=${0%/*}
if sh "$MODDIR/ctl.sh" status 2>/dev/null | grep -q '"running":true'; then
    sh "$MODDIR/ctl.sh" stop
    echo "My Love 去广告已停止"
else
    sh "$MODDIR/ctl.sh" start
    echo "My Love 去广告已启动"
fi
exit 0
