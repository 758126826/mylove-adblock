// My Love 去广告：无障碍广告清理（自写，GPL-3.0）。
// 默认关闭，用户在模块里手动打开后才启用本服务。
// 只对名单应用生效，只点三类按钮：启动页广告的「跳过」、
// 广告卡的「关闭/×」、关广告菜单里的「不感兴趣」。
// 不读聊天内容、不联网、不上传；点之前逐项核对文字，
// 含支付/确认/登录/下载等字样的一律不点，防误触。
// 原理上限（如实说明）：无障碍只能点按钮，不能把广告卡
// 从应用界面里删掉；没有关闭按钮的广告卡只能靠 DNS 断素材。
package com.mylove.adclean;

import android.accessibilityservice.AccessibilityService;
import android.graphics.Rect;
import android.util.Log;
import android.view.accessibility.AccessibilityEvent;
import android.view.accessibility.AccessibilityNodeInfo;
import android.accessibilityservice.GestureDescription;
import android.graphics.Path;

import java.util.ArrayDeque;
import java.util.HashSet;
import java.util.Set;

public class AdCleanService extends AccessibilityService {
    private static final String TAG = "MyLoveAdClean";

    // 只处理这些应用；名单外一律不看、不点。
    private static final Set<String> TARGETS = new HashSet<>();
    static {
        TARGETS.add("com.coolapk.market");      // 酷安
        TARGETS.add("com.tencent.mm");          // 微信
        TARGETS.add("com.tencent.mobileqq");    // QQ
        TARGETS.add("com.zhihu.android");       // 知乎
        TARGETS.add("tv.danmaku.bili");         // 哔哩哔哩
        TARGETS.add("com.qiyi.video");          // 爱奇艺
        TARGETS.add("com.youku.phone");         // 优酷
        TARGETS.add("com.taobao.taobao");       // 淘宝
        TARGETS.add("com.jingdong.app.mall");   // 京东
        TARGETS.add("com.xunmeng.pinduoduo");   // 拼多多
        TARGETS.add("com.ss.android.ugc.aweme");// 抖音
        TARGETS.add("com.smile.gifmaker");      // 快手
        TARGETS.add("com.netease.cloudmusic");  // 网易云音乐
        TARGETS.add("com.baidu.searchbox");     // 百度
        TARGETS.add("com.sina.weibo");          // 微博
        TARGETS.add("com.xiaomi.market");       // 小米应用商店
    }

    // 绝不点的字样：防误触支付/授权/下载等。
    private static final String[] NEVER = {
        "支付", "付款", "确认", "登录", "授权", "购买", "下单",
        "下载", "安装", "打开", "查看详情", "立即", "领取",
        "同意", "允许", "发送", "删除", "卸载", "充值"
    };

    private long lastScanMs = 0;
    private String lastSig = "";
    private long lastClickMs = 0;
    private int clicksThisMinute = 0;
    private long minuteStartMs = 0;

    @Override
    public void onServiceConnected() {
        Log.i(TAG, "广告清理已启用（只处理名单应用）");
    }

    @Override
    public void onInterrupt() { }

    @Override
    public void onAccessibilityEvent(AccessibilityEvent event) {
        try {
            if (event == null || event.getPackageName() == null) return;
            String pkg = event.getPackageName().toString();
            if (!TARGETS.contains(pkg)) return;
            long now = System.currentTimeMillis();
            if (now - lastScanMs < 300) return; // 节流，省电
            lastScanMs = now;
            AccessibilityNodeInfo root = getRootInActiveWindow();
            if (root == null) return;
            try {
                scan(root, pkg, now);
            } finally {
                root.recycle();
            }
        } catch (Throwable t) {
            Log.w(TAG, "处理失败（忽略）: " + t);
        }
    }

    private void scan(AccessibilityNodeInfo root, String pkg, long now) {
        // BFS 收集节点（上限 900 个，防大页面耗电）
        ArrayDeque<AccessibilityNodeInfo> q = new ArrayDeque<>();
        q.add(root);
        AccessibilityNodeInfo skipNode = null;
        AccessibilityNodeInfo dislikeNode = null;
        java.util.List<Rect> adLabels = new java.util.ArrayList<>();
        java.util.List<AccessibilityNodeInfo> closeNodes = new java.util.ArrayList<>();
        java.util.List<Rect> closeRects = new java.util.ArrayList<>();
        int seen = 0;
        while (!q.isEmpty() && seen < 900) {
            AccessibilityNodeInfo n = q.poll();
            seen++;
            String text = str(n.getText());
            String desc = str(n.getContentDescription());
            String label = !text.isEmpty() ? text : desc;

            if (skipNode == null && isSkip(label)) skipNode = n;
            if (dislikeNode == null && isDislike(label)) dislikeNode = n;
            if (isAdLabel(label)) {
                Rect r = new Rect();
                n.getBoundsInScreen(r);
                if (r.width() > 0 && r.width() < 400 && r.height() > 0) adLabels.add(r);
            }
            String vid = n.getViewIdResourceName();
            boolean idClose = vid != null && (vid.contains("tt_splash_skip")
                || vid.contains("splash_skip") || vid.contains("skip_btn"));
            if (idClose && skipNode == null) skipNode = n;
            if (isClose(label) || (vid != null && (vid.contains("ad_close")
                || vid.contains("close_ad") || vid.contains("tt_close")
                || vid.contains("ksad_close")))) {
                Rect r = new Rect();
                n.getBoundsInScreen(r);
                // 关闭按钮通常很小；大块区域不点，防误触
                if (r.width() > 0 && r.width() <= 220 && r.height() > 0
                        && r.height() <= 220) {
                    closeNodes.add(n); closeRects.add(r);
                }
            }
            for (int i = 0; i < n.getChildCount(); i++) {
                AccessibilityNodeInfo c = n.getChild(i);
                if (c != null) q.add(c);
            }
        }

        // 1) 启动页广告：点跳过（最优先）
        if (skipNode != null && clickNode(skipNode, pkg, "跳过", now)) return;
        // 2) 关广告菜单已弹出：点不感兴趣
        if (dislikeNode != null && clickNode(dislikeNode, pkg, "不感兴趣", now)) return;
        // 3) 广告卡：有「广告」标记且附近有小关闭按钮才点关闭，
        //    没有广告标记绝不乱点页面上的关闭按钮。
        // v3.11: 多张广告卡取离广告标记最近的关闭按钮
        AccessibilityNodeInfo best = null; int bestDy = Integer.MAX_VALUE;
        for (Rect lab : adLabels) for (int i = 0; i < closeNodes.size(); i++) {
            int dy = Math.abs(closeRects.get(i).centerY() - lab.centerY());
            if (dy < bestDy) { bestDy = dy; best = closeNodes.get(i); }
        }
        if (best != null && bestDy <= 900) clickNode(best, pkg, "关闭广告卡", now);
    }

    private boolean clickNode(AccessibilityNodeInfo n, String pkg,
                              String what, long now) {
        // 限速：同一按钮 2.5 秒内不重复点；每分钟最多 20 次
        Rect r = new Rect();
        n.getBoundsInScreen(r);
        String sig = pkg + "|" + what + "|" + r.centerX() + "," + r.centerY();
        if (sig.equals(lastSig) && now - lastClickMs < 2500) return false;
        if (now - minuteStartMs > 60000) {
            minuteStartMs = now;
            clicksThisMinute = 0;
        }
        if (clicksThisMinute >= 20) return false;

        AccessibilityNodeInfo cur = n;
        for (int depth = 0; depth < 5 && cur != null; depth++) {
            if (cur.isClickable() && cur.isEnabled() && cur.isVisibleToUser()) {
                boolean ok = cur.performAction(
                        AccessibilityNodeInfo.ACTION_CLICK);
                if (!ok) ok = tapAt(r.centerX(), r.centerY());
                if (ok) {
                    lastSig = sig;
                    lastClickMs = now;
                    clicksThisMinute++;
                    Log.i(TAG, "已点" + what + "（" + pkg + "）");
                    return true;
                }
                return false;
            }
            cur = cur.getParent();
        }
        // 祖先都不可点（穿山甲等 SDK 常见）：手势点中心兜底
        if (tapAt(r.centerX(), r.centerY())) {
            lastSig = sig; lastClickMs = now; clicksThisMinute++;
            Log.i(TAG, "已手势点" + what + "（" + pkg + "）");
            return true;
        }
        return false;
    }
    private boolean tapAt(int x, int y) {
        try {
            Path path = new Path(); path.moveTo(x, y);
            GestureDescription g = new GestureDescription.Builder()
                .addStroke(new GestureDescription.StrokeDescription(path, 0, 60))
                .build();
            return dispatchGesture(g, null, null);
        } catch (Throwable t) { return false; }
    }

    private static String str(CharSequence cs) {
        return cs == null ? "" : cs.toString().trim();
    }

    private static boolean never(String s) {
        for (String w : NEVER) if (s.contains(w)) return true;
        return false;
    }

    // 跳过：文字必须就是跳过类，带倒计时数字也算，如「跳过 3」
    static boolean isSkip(String s) {
        if (s.isEmpty() || s.length() > 10 || never(s)) return false;
        String t = s.replaceAll("[0-9０-９\\s秒|sS]", "");
        return t.equals("跳过") || t.equals("跳过广告")
                || s.equalsIgnoreCase("skip")
                || s.equalsIgnoreCase("skip ad")
                || s.equalsIgnoreCase("skip ads");
    }

    // 不感兴趣菜单项
    static boolean isDislike(String s) {
        if (s.isEmpty() || s.length() > 12 || never(s)) return false;
        return s.equals("不感兴趣") || s.equals("关闭此广告")
                || s.equals("不喜欢此广告") || s.equals("减少此类广告")
                || s.equals("屏蔽此广告");
    }

    // 广告标记：卡片上的小「广告/推广」字样
    static boolean isAdLabel(String s) {
        return s.equals("广告") || s.equals("推广") || s.startsWith("广告·")
                || s.startsWith("推广·") || s.equals("广告信息")
                || s.equals("广告·") || s.equals("·广告")
                || s.equalsIgnoreCase("ad") || s.equals("赞助");
    }

    // 关闭按钮：文字/说明就是关闭类或叉号
    static boolean isClose(String s) {
        if (s.isEmpty() || s.length() > 8 || never(s)) return false;
        return s.equals("关闭") || s.equals("关闭广告")
                || s.equals("×") || s.equals("✕") || s.equals("✖")
                || s.equals("╳") || s.equals("✗") || s.equals("关闭按钮")
                || s.equalsIgnoreCase("close");
    }
}
