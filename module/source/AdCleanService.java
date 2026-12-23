// My Love 去广告：无障碍广告清理（自写，GPL-3.0）。
// 默认关闭，用户在模块里手动打开后才启用本服务。
// 只对用户勾选的名单应用生效（原始名单为空，选哪个清哪个），
// 只点三类按钮：启动页广告的「跳过」、广告卡的「关闭/×」、
// 关广告菜单里的「不感兴趣」；浏览器名单内额外点弹窗广告关闭叉。
// 不读聊天内容、不联网、不上传；点之前逐项核对文字，
// 含支付/确认/登录/下载/密码/转账等字样的一律不点，防误触。
// 闪窗：广告卡先出现再被点掉，可能闪一下；默认极速档把闪窗
// 压到最短接近无感，但完全不闪做不到（只能点按钮不能删卡）。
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

import android.content.Intent;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.util.ArrayDeque;
import java.util.HashSet;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class AdCleanService extends AccessibilityService {
    private static final String TAG = "MyLoveAdClean";

    // 浏览器名单：勾选后额外点网页弹窗广告的关闭叉（小叉在右下/右侧）。
    private static final Set<String> BROWSERS = new HashSet<>();
    static {
        String[] b = {"com.android.chrome","org.mozilla.firefox","com.microsoft.emmx",
            "com.opera.browser","com.brave.browser","com.kiwibrowser.browser","mark.via",
            "com.UCMobile","com.tencent.mtt","com.baidu.browser.apps","com.quark.browser",
            "com.vivo.browser","com.heytap.browser","com.mi.globalbrowser",
            "com.sec.android.app.sbrowser","com.huawei.browser","com.sogou.activity.src"};
        for (String x : b) BROWSERS.add(x);
    }

    // 绝不点的字样：防误触支付/授权/下载等。
    private static final String[] NEVER = {
        "支付", "付款", "确认", "登录", "授权", "购买", "下单",
        "下载", "安装", "打开", "查看详情", "立即", "领取",
        "同意", "允许", "发送", "删除", "卸载", "充值",
        "密码", "验证码", "指纹", "人脸", "转账", "提现", "借款",
        "还款", "开户", "签约", "订购", "订阅", "续费", "注销",
        "格式化", "恢复出厂", "重启", "关机", "拨打", "呼叫",
        "接听", "挂断", "录音", "拍照", "录像", "定位", "通讯录",
        "剪贴板", "分享", "转发", "收藏", "关注", "点赞", "评论"
    };

    private long lastScanMs = 0;
    private String lastSig = "";
    private long lastClickMs = 0;
    private int clicksThisMinute = 0;
    private long minuteStartMs = 0;

    @Override
    public void onServiceConnected() {
        Log.i(TAG, "广告清理已启用（只处理用户勾选名单，原始为空）");
        // v3.15 悬浮标记已取消，本应用只做自动点跳过/关闭
    }

    @Override
    public boolean onUnbind(Intent intent) {
        return super.onUnbind(intent);
    }

    private boolean flag(String key, int def) {
        try {
            return Settings.Global.getInt(getContentResolver(), key, def) == 1;
        } catch (Throwable t) { return def == 1; }
    }
    // 广告清理开关镜像（ctl 写）；没写过=用户手动在系统里开的，按旧行为清理
    private Set<String> customTargets;
    private long customTargetsMtime = -1;
    private Set<String> targets() {
        // v3.16 原始名单为空：用户勾选保存后才生效，选哪个清哪个。
        // 文件存在（哪怕清空）以文件为准；没文件=空名单什么都不点。
        // 旧版已开清理的用户由安装脚本迁移旧内置名单到文件保持原行为。
        try {
            File f = new File(floatDir(), "a11y_apps.txt");
            if (f.exists()) {
                if (f.lastModified() != customTargetsMtime) {
                    customTargetsMtime = f.lastModified();
                    customTargets = new HashSet<>();
                    for (String line : readFile("a11y_apps.txt").split("\n")) {
                        line = line.trim();
                        if (!line.isEmpty()) customTargets.add(line);
                    }
                }
                if (customTargets != null) return customTargets;
            }
        } catch (Throwable ignored) { }
        return java.util.Collections.emptySet();
    }
    // 速度档：0稳 1快 2极速（原始默认极速，闪窗最短）
    private int speedCache = 2;
    private long speedCacheMs = 0;
    private int speed() {
        long now = System.currentTimeMillis();
        if (now - speedCacheMs < 2000) return speedCache;
        speedCacheMs = now;
        try {
            int v = Settings.Global.getInt(getContentResolver(),
                    "mylove_a11y_speed", 2);
            speedCache = (v >= 0 && v <= 2) ? v : 2;
        } catch (Throwable t) { speedCache = 2; }
        return speedCache;
    }
    private long throttleMs() { int v = speed(); return v == 0 ? 300 : v == 1 ? 120 : 50; }
    private long repeatGuardMs() { int v = speed(); return v == 0 ? 2500 : v == 1 ? 1500 : 1000; }
    private int maxClicksPerMinute() { int v = speed(); return v == 0 ? 20 : v == 1 ? 30 : 40; }
    private boolean cleanEnabled() { return flag("mylove_a11y_clean", 1); }

    private final Handler ui = new Handler(Looper.getMainLooper());
    private File floatDir() {
        File d = getExternalFilesDir(null);
        if (d == null) d = getFilesDir();
        return d;
    }
    private String readFile(String name) {
        try {
            File f = new File(floatDir(), name);
            FileInputStream in = new FileInputStream(f);
            byte[] buf = new byte[(int) Math.min(f.length(), 65536)];
            int n = in.read(buf); in.close();
            return n > 0 ? new String(buf, 0, n, "UTF-8") : "";
        } catch (Throwable t) { return ""; }
    }

    public void onInterrupt() { }

    @Override
    public void onAccessibilityEvent(AccessibilityEvent event) {
        try {
            if (event == null || event.getPackageName() == null) return;
            String pkg = event.getPackageName().toString();
            if (!cleanEnabled()) return;
            if (!targets().contains(pkg)) return;
            long now = System.currentTimeMillis();
            if (event.getEventType() == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) {
                // 启动页跳过按钮常延迟出现且不再发事件：按速度档补扫，
                // 极速档 200ms 起扫，闪窗压到最短接近人眼看不到
                final String p = pkg;
                long[] delays = speed() == 0 ? new long[]{900, 2200}
                        : speed() == 1 ? new long[]{350, 900, 1800}
                        : new long[]{200, 500, 1000, 1800};
                for (final long d : delays) {
                    ui.postDelayed(new Runnable() {
                        @Override public void run() { rescan(p); }
                    }, d);
                }
            }
            if (now - lastScanMs < throttleMs()) return; // 节流，省电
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

    private void rescan(String pkg) {
        if (!cleanEnabled()) return;
        try {
            AccessibilityNodeInfo root = getRootInActiveWindow();
            if (root == null) return;
            try {
                CharSequence rp = root.getPackageName();
                if (rp != null && pkg.equals(rp.toString()))
                    scan(root, pkg, System.currentTimeMillis());
            } finally { root.recycle(); }
        } catch (Throwable t) { Log.w(TAG, "补扫失败（忽略）: " + t); }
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
        AccessibilityNodeInfo sdkClose = null;
        AccessibilityNodeInfo browserClose = null;
        Rect rootRect = new Rect();
        root.getBoundsInScreen(rootRect);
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
            boolean sdkId = vid != null && (vid.contains("ad_close")
                || vid.contains("close_ad") || vid.contains("tt_close")
                || vid.contains("ksad_close") || vid.contains("gromore_close"));
            if (isClose(label) || sdkId) {
                Rect r = new Rect();
                n.getBoundsInScreen(r);
                // 关闭按钮通常很小；大块区域不点，防误触
                if (r.width() > 0 && r.width() <= 220 && r.height() > 0
                        && r.height() <= 220 && n.isVisibleToUser()) {
                    closeNodes.add(n); closeRects.add(r);
                    // SDK 广告关闭 id 本身就是广告证据，无广告标记也可点
                    if (sdkId && sdkClose == null) sdkClose = n;
                    // 浏览器弹窗广告：小叉在屏幕右侧中下部（弹窗右上角），
                    // 居中正常弹窗/顶部导航关闭不碰，防误点正常弹窗
                    if (browserClose == null && BROWSERS.contains(pkg)
                            && isClose(label) && r.width() <= 140 && r.height() <= 140
                            && rootRect.width() > 0
                            && r.centerX() > rootRect.left + rootRect.width() * 3 / 4
                            && r.centerY() > rootRect.top + rootRect.height() * 2 / 5) {
                        browserClose = n;
                    }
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
        if (best != null && bestDy <= 900) { clickNode(best, pkg, "关闭广告卡", now); return; }
        // 4) SDK 广告关闭控件（id 实锤是广告）无标记也可点
        if (sdkClose != null && clickNode(sdkClose, pkg, "关闭广告卡", now)) return;
        // 5) 浏览器弹窗广告关闭叉（用户勾选了该浏览器才进这里）
        if (browserClose != null) clickNode(browserClose, pkg, "关闭弹窗广告", now);
    }

    private boolean clickNode(AccessibilityNodeInfo n, String pkg,
                              String what, long now) {
        // 限速：同一按钮 2.5 秒内不重复点；每分钟最多 20 次
        Rect r = new Rect();
        n.getBoundsInScreen(r);
        if (r.width() <= 0 || r.height() <= 0 || r.width() > 500 || r.height() > 300)
            return false; // 大块区域不点，防误触
        String sig = pkg + "|" + what + "|" + r.centerX() + "," + r.centerY();
        if (sig.equals(lastSig) && now - lastClickMs < repeatGuardMs()) return false;
        if (now - minuteStartMs > 60000) {
            minuteStartMs = now;
            clicksThisMinute = 0;
        }
        if (clicksThisMinute >= maxClicksPerMinute()) return false;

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
                    Log.i(TAG, "已点" + what + "（" + pkg + "）"); recordClick(what, pkg);
                    return true;
                }
                return false;
            }
            cur = cur.getParent();
        }
        // 祖先都不可点（穿山甲等 SDK 常见）：手势点中心兜底
        if (tapAt(r.centerX(), r.centerY())) {
            lastSig = sig; lastClickMs = now; clicksThisMinute++;
            Log.i(TAG, "已手势点" + what + "（" + pkg + "）"); recordClick(what, pkg);
            return true;
        }
        return false;
    }
    private void recordClick(String what, String pkg) {
        // 点击记录落盘，诊断可查自动跳过/关闭到底点没点
        try {
            java.io.FileOutputStream o = new java.io.FileOutputStream(
                    new File(floatDir(), "a11y_clicks.txt"), true);
            o.write((System.currentTimeMillis() + " " + what + " " + pkg + "\n")
                    .getBytes("UTF-8"));
            o.close();
        } catch (Throwable ignored) { }
    }
    private boolean tapAt(int x, int y) {
        try {
            Path path = new Path(); path.moveTo(x, y);
            GestureDescription g = new GestureDescription.Builder()
                .addStroke(new GestureDescription.StrokeDescription(path, 0, 30))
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
        return t.equals("跳过") || t.equals("跳过广告") || t.equals("点击跳过")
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
                || s.equals("╳") || s.equals("✗") || s.equals("关闭按钮") || s.equals("关闭此广告")
                || s.equals("不再显示")
                || s.equalsIgnoreCase("close");
    }
}
