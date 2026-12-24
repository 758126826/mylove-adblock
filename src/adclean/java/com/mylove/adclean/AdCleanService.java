// My Love 去广告：无障碍广告清理（自写，GPL-3.0）。
// 默认关闭，用户在模块里手动打开后才启用本服务。
// 只对用户勾选的跳过名单应用生效（v3.47 名单默认空、用户自选，
// 聊天类绝不默认加入，保存过的名单为准），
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
import android.graphics.Bitmap;
import android.os.Build;
import android.util.Log;
import android.view.accessibility.AccessibilityEvent;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.accessibility.AccessibilityWindowInfo;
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
            "com.sec.android.app.sbrowser","com.sec.android.app.sbrowser.beta","com.huawei.browser","com.sogou.activity.src"};
        for (String x : b) BROWSERS.add(x);
    }

    // v3.25 浏览器特征识别兜底：不再只靠硬编码包名（新浏览器/
    // beta/dev 变体如三星浏览器 beta 旧版认不出，网页弹窗
    // 关闭逻辑不触发）。硬编码名单保留，另认：已知包名的
    // 变体后缀（.beta/.dev/.canary 等或子包名）、包名带
    // browser/chrome/firefox 等浏览器特征。只影响已勾选
    // 名单应用的网页关闭逻辑/补扫速度，误认危害低。
    static boolean isBrowser(String pkg) {
        if (pkg == null || pkg.isEmpty()) return false;
        if (BROWSERS.contains(pkg)) return true;
        String p = pkg.toLowerCase().replace('_', '.');
        for (String b : BROWSERS) {
            String bl = b.toLowerCase();
            if (p.startsWith(bl + ".")) return true;
        }
        return p.contains("browser") || p.contains("chrome")
                || p.contains("firefox") || p.contains("vivaldi")
                || p.contains("duckduckgo") || p.contains("ecosia")
                || p.contains("torbrowser") || p.contains("yandex")
                || p.contains("sogou.activity") || p.contains("quark")
                || p.contains("ucmobile") || p.contains("kiwi");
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
    // v3.48 不感兴趣菜单点失败冷却：同一菜单 60 秒内不重复乱点
    private String dislikeFailSig = "";
    private long dislikeFailMs = 0;
    // v3.48 上次开屏扫描记录（诊断定因：没扫到/没认/没点中/名单开关）
    private String lastSplashScan = "";
    // v3.22 启动页坐标兜底防重复；v3.24 改可限速重试：
    // 同一窗口最多兜底 3 次、间隔至少 700ms（首点可能落在
    // 按钮出现/动画前被吞，只点一次就放弃会整段漏掉）
    // v3.27 点位轮换不因窗口事件重置：旧签名带 windowId 与
    // 窗口变化时刻，启动页期间窗口事件一来计数清零、点位
    // 回到第一点反复点同一点。现只按应用+30 秒窗口续轮，
    // 同应用短时内点位接着往下试
    // v3.27 点中位置记忆：坐标兜底验证窗口真换了的点位
    // 按应用存本机（splash_points.txt，只存百分比坐标），
    // 下次同应用启动页优先试记忆点及其邻近点，少盲试；
    // 本轮失败点位靠轮换自然排除，不跨次拉黑（每次广告
    // 布局可能不同，跨次排除会把真胶囊位误杀）
    private java.util.Map<String, int[]> splashPointMem = null;
    private String splashFallbackPkg = "";
    private long splashFallbackStartMs = 0;
    private int splashFallbackCount = 0;
    // v3.42 本轮前台已跳过启动页标记（绑 foregroundSinceMs）：
    // 广告消失进首页后坐标兜底整轮停，防误点频道/菜单
    private String splashDonePkg = "";
    private long splashDoneFgMs = -1;
    private long splashDoneMs = 0; // v3.43 跳过成功时刻，连续开屏重新武装用
    private long splashFallbackMs = 0;
    // v3.45 视觉识别（只名单应用开屏 fallbackGate 内触发）：
    // 截图找右上深色胶囊中心，找不到退回坐标点位带。
    // 每轮前台最多截 2 次，只在开屏瞬间，不常驻识别。
    // v3.46 视觉学习：每应用成功跳过累计 5 次后停截图，
    // 只走已修正坐标/节点；名单里关掉再打开重置学习
    private java.util.Map<String, int[]> splashLearn = null; // pkg->{x,y,ok,done}
    private java.util.Set<String> prevTargets = null;
    private java.util.Set<String> pendingLearnReset =
            new java.util.HashSet<>();
    private int visualTryCount = 0;
    private long visualTryFgMs = -1;
    private int[] visualPoint = null; // {x%, y%}
    // v3.26 启动页节点树摘要落盘节流（同窗口最多每 1.5 秒一帧）
    private String splashDumpSig = "";
    private long splashDumpMs = 0;
    // v3.26 网页弹窗叉误点黑名单：点过没关掉/跳进广告的坐标
    // 30 秒内不再重试同一坐标+尺寸，防补扫反复点进广告；
    // 滑动/缩框后坐标或尺寸变了重新评估，不会滑动也不关
    private String webCloseBadSig = "";
    private long webCloseBadMs = 0;
    // v3.33 点击时记录的遮罩证据：验证遮罩窗口/遮罩节点是否消失
    private int webClickMaskWinId = -1;
    private int webClickMaskWinLayer = Integer.MIN_VALUE;
    private String webClickMaskNodeSig = "";
    private boolean webClickWinWasActive = false;
    // v3.31 浏览器弹窗叉成功位置记忆：只在 verify 确认成功后
    // 写入，按包名+窗口类型隔离，30 分钟过期；下次同包候选
    // 打分临近坐标加分（不直接盲按坐标，失败不污染）
    private static final long WEB_POS_TTL_MS = 30L * 60L * 1000L;
    private final java.util.Map<String, long[]> webClosePosMem =
            new java.util.HashMap<>();
    // v3.31 浏览器节点树单独节流落盘 browser_tree.txt
    private String browserDumpSig = "";
    private long browserDumpMs = 0;
    // v3.33 浏览器防误点（只对浏览器包名生效）：窗口内容变化后
    // 冷却 1.5s 再判断、失败节点签名拉黑 60s、多窗口诊断落盘节流
    private static final long BROWSER_CONTENT_COOLDOWN_MS = 1500L;
    private static final long WEB_BAD_SIG_TTL_MS = 60000L;
    private static final long BROWSER_WINDOWS_DUMP_MS = 5000L;
    private static final long WEB_ROUND_MIN_GAP_MS = 350L;
    private long browserContentChangedMs = 0;
    private long browserWindowsDumpMs = 0;
    private long lastWebClickMs = 0;
    private final java.util.Map<String, Long> webBadSigMem =
            new java.util.HashMap<>();
    // 浏览器遮罩阈值（v3.33 第二轮：60% 放宽到 40%，独立小浮层不再漏）
    private static final int WEB_MASK_MIN_AREA_PCT = 40;
    private static final int WEB_SMALL_MAX_PX = 72;
    // 屏幕坐标（相对窗口）：顶部 toolbar 下沿 221、底部导航上沿 2968
    private static final float WEB_TOP_BAR_Y = 221f;
    private static final float WEB_BOTTOM_BAR_Y = 2968f;

    // v3.17 服务存活心跳：每 2 分钟写一次时间戳，模块看护
    // 发现心跳停了（服务假死/被系统杀）会自动关开一次恢复，
    // 不用用户发现不工作再手动关开。
    private final Runnable heartbeat = new Runnable() {
        @Override public void run() {
            try {
                FileOutputStream o = new FileOutputStream(
                        new File(floatDir(), "a11y_alive.txt"));
                o.write(Long.toString(System.currentTimeMillis())
                        .getBytes("UTF-8"));
                o.close();
            } catch (Throwable ignored) { }
            ui.postDelayed(this, 120000);
        }
    };

    @Override
    public void onServiceConnected() {
        Log.i(TAG, "广告清理已启用（只处理跳过名单应用）");
        ui.removeCallbacks(heartbeat);
        ui.post(heartbeat);
        // v3.19 补扫常驻启动：不依赖窗口事件认前台（见 foregroundPoll）
        armForegroundPoll();
    }

    @Override
    public boolean onUnbind(Intent intent) {
        ui.removeCallbacks(heartbeat);
        ui.removeCallbacks(foregroundPoll);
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
        // v3.47 名单默认空、用户勾选保存后才生效；文件存在
        // （哪怕清空）以文件为准，没文件=空名单什么都不点。
        try {
            File f = new File(floatDir(), "a11y_apps.txt");
            if (f.exists()) {
                if (f.lastModified() != customTargetsMtime) {
                    customTargetsMtime = f.lastModified();
                    java.util.Set<String> old = customTargets;
                    customTargets = new HashSet<>();
                    for (String line : readFile("a11y_apps.txt").split("\n")) {
                        line = line.trim();
                        if (!line.isEmpty()) customTargets.add(line);
                    }
                    // v3.46 开关重置：名单里关掉记待重置，
                    // 再打开时清学习状态，下次开屏重新视觉验证
                    if (old != null) {
                        for (String q : old)
                            if (!customTargets.contains(q))
                                pendingLearnReset.add(q);
                        for (String q : customTargets)
                            if (!old.contains(q)
                                    && pendingLearnReset.remove(q))
                                resetSplashLearn(q);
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
    private long throttleMs() { int v = speed(); return v == 0 ? 300 : v == 1 ? 60 : 0; }
    // v3.17 重复点间隔缩短：旧极速档 1 秒内第二个广告被跳过没点
    // （酷安评论区连着两张广告卡只关一张）；间隔只防同一按钮连点，
    // 不同位置的广告互不影响，缩短后闪窗更短不会更明显。
    private long repeatGuardMs() { int v = speed(); return v == 0 ? 1500 : v == 1 ? 700 : 350; }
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

    // v3.17 浏览器弹窗不动不关根因：网页弹窗是 JS 注入的，
    // 不发窗口变化事件，内容变化事件在 WebView 里也不可靠，
    // 旧版只靠事件触发扫描，要等用户滑动才有新事件。
    // 修：浏览器在前台时每 600ms 主动补扫（切走即停），
    // 检测到弹窗关闭叉立刻点，尽量在人眼注意到之前关掉。
    private String foregroundPkg = "";
    private long lastWindowMs = 0;
    // v3.27 应用切到前台的时刻（与应用内窗口变化分开记）：
    // 图片查看器/全屏视频也是整屏少文字，靠它区分刚开启
    // 应用的启动页与应用内打开的全屏页，防盲点误伤
    private String foregroundSincePkg = "";
    private long foregroundSinceMs = 0;
    private void markSplashDone(String pkg) {
        splashDonePkg = pkg;
        splashDoneFgMs = foregroundSinceMs;
        splashDoneMs = now0();
        splashFallbackCount = 99;
    }
    private void noteForeground(String pkg) {
        if (!pkg.equals(foregroundSincePkg)) {
            foregroundSincePkg = pkg;
            foregroundSinceMs = now0();
        }
    }
    private long now0() { return System.currentTimeMillis(); }
    // v3.19 前台常驻补扫重写（浏览器弹窗滑动才关真根因）：
    // v3.18 靠 foregroundPkg 记忆判断扫哪个应用，但输入法/悬浮窗/
    // 分屏等窗口事件会把记忆覆盖成非名单应用，轮询随即空转，
    // 弹窗不动不关、滑动产生内容事件才关。现每轮直接看实际窗口：
    // 活动窗口+全部交互窗口里找名单应用（浏览器优先），找到就扫，
    // 不靠记忆；服务一连接就常驻，名单为空/开关关时 5 秒一查省电，
    // 名单应用在前台才高频（浏览器极速 250ms、其它 600ms）。
    private final Runnable foregroundPoll = new Runnable() {
        @Override public void run() {
            long delay = 5000;
            try {
                Set<String> tg = targets();
                if (!tg.isEmpty() && cleanEnabled()) {
                    String hit = pollScanOnce(tg);
                    delay = hit == null ? 2000
                            : isBrowser(hit)
                                ? (speed() == 2 ? 250 : speed() == 1 ? 400 : 800)
                                : (speed() == 2 ? (System.currentTimeMillis() - foregroundSinceMs < 6000 ? 120 : 600) : speed() == 1 ? 900 : 1500);
                }
            } catch (Throwable ignored) { }
            ui.postDelayed(this, delay);
        }
    };
    private void armForegroundPoll() {
        ui.removeCallbacks(foregroundPoll);
        ui.post(foregroundPoll);
    }
    // v3.28 窗口内容校验根治（真机实锤：节点树全是桌面
    // 最近任务界面、pkg 却标目标应用，坐标点全打在桌面上）：
    // 事件包名是目标应用、活动窗口却是桌面时，旧版拿桌面
    // 窗口按目标应用扫，右上角点的是桌面按钮。现扫描/兜底
    // 前必须校验：root 包名等于目标，且节点 id 包名分布不
    // 以桌面/系统界面为主；对不上整窗排除、不扫不点。
    private String lastRootPkg = "";
    private String lastIdDist = "";
    private static String pkgOf(AccessibilityNodeInfo n) {
        try {
            CharSequence p = n == null ? null : n.getPackageName();
            return p == null ? "" : p.toString();
        } catch (Throwable t) { return ""; }
    }
    static boolean isSystemWindowPkg(String p) {
        if (p == null || p.isEmpty()) return false;
        String s = p.toLowerCase();
        return s.contains(".launcher") || s.endsWith("launcher")
                || s.equals("com.android.systemui")
                || s.endsWith(".systemui")
                || s.contains("inputmethod")
                || s.equals("android");
    }
    static String idPkgOf(String vid) {
        if (vid == null) return "";
        int i = vid.indexOf(':');
        return i > 0 ? vid.substring(0, i) : "";
    }
    // 候选节点 id 包名与目标不一致不点（桌面/系统按钮混进
    // 目标窗口时靠这条挡；无 id 的自绘节点不受影响）
    static boolean idAllowedForPkg(String vid, String pkg) {
        String ip = idPkgOf(vid);
        return ip.isEmpty() || ip.equals(pkg) || ip.equals("android");
    }
    // v3.29 浏览器自身界面节点不点：地址栏/标签/菜单等原生
    // 控件的 id 包名就是浏览器自己，网页节点 id 多为空或
    // 网页侧命名。旧版只挡别包 id，浏览器原生控件（清除叉/
    // 标签关闭/刷新菜单）被当广告候选，点地址栏就被误关。
    static boolean isBrowserChromeId(String vid, String pkg) {
        return isBrowser(pkg) && pkg != null
                && pkg.equals(idPkgOf(vid));
    }
    // v3.29 浏览器工具栏区不靠单一位置认：有的浏览器地址栏
    // 在顶部、有的工具栏在底部。识别靠三条叠加：节点 id 是
    // 浏览器自身界面就不点（isBrowserChromeId，主判据）、
    // 候选必须落在网页内容区内（WebView  bounds，见
    // findWebViewRect）、顶部 15%/底部 10% 工具栏带兜底排除。
    // 网页弹窗叉在内容区中下部，不受影响
    static boolean inBrowserTopZone(Rect r, Rect root) {
        return root.height() > 0
                && r.centerY() < root.top + root.height() * 3 / 20;
    }
    static boolean inBrowserToolbarZone(Rect r, Rect root) {
        if (root.height() <= 0) return false;
        return r.centerY() < root.top + root.height() * 3 / 20
                || r.centerY() > root.top + root.height() * 9 / 10;
    }
    // 网页内容区：原生层级浅层找 WebView 节点 bounds。
    // 找不到返回 null（不拿它挡候选，靠 id/工具栏带判据）
    private Rect findWebViewRect(AccessibilityNodeInfo root) {
        ArrayDeque<AccessibilityNodeInfo> q = new ArrayDeque<>();
        q.add(root);
        int seen = 0;
        Rect best = null;
        while (!q.isEmpty() && seen < 300) {
            AccessibilityNodeInfo n = q.poll(); seen++;
            CharSequence cn = n.getClassName();
            if (cn != null && cn.toString().contains("WebView")
                    && n.isVisibleToUser()) {
                Rect r = new Rect(); n.getBoundsInScreen(r);
                if (r.width() > 0 && r.height() > 0
                        && (best == null
                            || r.width() * r.height()
                                > best.width() * best.height()))
                    best = r;
            }
            for (int i = 0; i < n.getChildCount(); i++) {
                AccessibilityNodeInfo c = n.getChild(i);
                if (c != null) q.add(c);
            }
            if (n != root) {
                try { n.recycle(); } catch (Throwable ignored) { }
            }
        }
        while (!q.isEmpty()) {
            AccessibilityNodeInfo n = q.poll();
            if (n != root) {
                try { n.recycle(); } catch (Throwable ignored) { }
            }
        }
        return best;
    }
    // 候选中心须在网页内容区内（边缘叉中心可略出界，
    // 放宽一个叉身位）；无内容区信息时不挡
    // v3.30 判定太严最优收口：v3.29 内容区+工具栏带双重
    // 排除叠加，右下弹窗叉常被挡（19:13 后无关闭记录、
    // 滑动改位置才关）。现分层：浏览器原生控件 id 仍一票
    // 否决（地址栏防护主判据）；候选在网页内容区内就放行
    // （内容区本身已避开地址栏/工具栏，不再叠加位置带）；
    // 只有拿不到内容区时才用顶/底工具栏带兜底排除
    static boolean browserCandidateBlocked(Rect r, Rect root,
            Rect web, int slackPx) {
        if (web != null) return !inWebContent(r, web, slackPx);
        return inBrowserToolbarZone(r, root);
    }
    // 内容区可信度：找到的 WebView 太小多半是页面内嵌小
    // 部件，拿它当整页内容区会把弹窗叉挡在区外；覆盖不到
    // 半屏宽/四成高就当没找到，改走工具栏带兜底
    static Rect saneWebRect(Rect web, Rect root) {
        if (web == null || root.width() <= 0 || root.height() <= 0)
            return null;
        return (web.width() * 2 >= root.width()
                && web.height() * 5 >= root.height() * 2)
                ? web : null;
    }
    static boolean inWebContent(Rect r, Rect web, int slackPx) {
        if (web == null) return true;
        return r.centerX() >= web.left - slackPx
                && r.centerX() <= web.right + slackPx
                && r.centerY() >= web.top - slackPx
                && r.centerY() <= web.bottom + slackPx;
    }
    // v3.29 非浏览器误点面排查：搜索框清除叉/输入框清除
    // 按钮常是小叉或带关闭说明，同屏恰有广告标记时旧配对
    // 可能误点它（清掉用户输入）。候选祖先链带 search/clear
    // 标识或可编辑容器的一律不收；广告卡关闭叉不在搜索
    // 容器里，不受影响
    private boolean hasSearchAncestor(AccessibilityNodeInfo n) {
        AccessibilityNodeInfo cur = n;
        for (int d = 0; d < 5 && cur != null; d++) {
            String vid = cur.getViewIdResourceName();
            if (vid != null) {
                String v = vid.toLowerCase();
                if (v.contains("search") || v.contains("clear")
                        || v.contains("edit_text")
                        || v.contains("input"))
                    return true;
            }
            if (cur.isEditable()) return true;
            cur = cur.getParent();
        }
        return false;
    }
    // 应用顶部工具栏/搜索区（顶部 8%）无文字图标不作广告
    // 叉候选：那是应用自身菜单/搜索图标，广告卡叉在内容区
    static boolean inAppTopZone(Rect r, Rect root) {
        return root.height() > 0
                && r.centerY() < root.top + root.height() * 2 / 25;
    }
    // v3.29 地址栏/输入框聚焦编辑时暂停浏览器扫描：用户正
    // 在输入网址/文字，此时任何自动点按都可能打断输入或
    // 误关页面；失焦后补扫自动恢复，弹窗叉照常关
    private boolean browserInputFocused(AccessibilityNodeInfo root,
            String pkg) {
        AccessibilityNodeInfo f = null;
        try {
            f = root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT);
            if (f == null || !f.isEditable() || !f.isVisibleToUser())
                return false;
            // v3.30 只认浏览器原生输入（地址栏 id 是浏览器
            // 自己）；网页里的搜索框聚焦不暂停整轮扫描，
            // 否则弹窗叉不动不关、滑动失焦才关
            if (pkg != null && pkg.equals(
                    idPkgOf(f.getViewIdResourceName()))) return true;
            Rect fr = new Rect(); f.getBoundsInScreen(fr);
            Rect rr = new Rect(); root.getBoundsInScreen(rr);
            return inBrowserToolbarZone(fr, rr)
                    && idPkgOf(f.getViewIdResourceName())
                        .equals(pkg == null ? "" : pkg);
        } catch (Throwable t) {
            return false;
        } finally {
            if (f != null) {
                try { f.recycle(); } catch (Throwable ignored) { }
            }
        }
    }
    private boolean windowContentOk(AccessibilityNodeInfo root,
            String pkg) {
        String rp = pkgOf(root);
        lastRootPkg = rp;
        if (root == null || pkg == null || !pkg.equals(rp)
                || isSystemWindowPkg(rp)) {
            lastIdDist = "reject:rootPkg=" + rp;
            return false;
        }
        int sys = 0, target = 0, other = 0, seen = 0;
        String firstSys = "";
        ArrayDeque<AccessibilityNodeInfo> q = new ArrayDeque<>();
        q.add(root);
        while (!q.isEmpty() && seen < 200) {
            AccessibilityNodeInfo n = q.poll();
            seen++;
            String ip = idPkgOf(n.getViewIdResourceName());
            if (!ip.isEmpty()) {
                if (ip.equals(pkg)) target++;
                // v3.31 整窗误挡修复：android:id/... 的框架包名
                // android 不是桌面/系统窗口信号，不计入 sys
                else if (ip.equals("android")) { }
                else if (isSystemWindowPkg(ip)) {
                    sys++;
                    if (firstSys.isEmpty()) firstSys = ip;
                } else other++;
            }
            for (int i = 0; i < n.getChildCount(); i++) {
                AccessibilityNodeInfo c = n.getChild(i);
                if (c != null) q.add(c);
            }
            if (n != root) {
                try { n.recycle(); } catch (Throwable ignored) { }
            }
        }
        while (!q.isEmpty()) {
            AccessibilityNodeInfo n = q.poll();
            if (n != root) {
                try { n.recycle(); } catch (Throwable ignored) { }
            }
        }
        lastIdDist = "idTarget=" + target + ",idSys=" + sys
                + ",idOther=" + other
                + (firstSys.isEmpty() ? "" : ",sysPkg=" + firstSys);
        return !(sys >= 2 && sys > target);
    }
    // 坐标兜底前确认前台真是目标应用：活动窗口是桌面/系统
    // 界面或别的应用时不盲点，等下一轮（防点打在桌面上）
    private boolean foregroundIsTarget(String pkg) {
        AccessibilityNodeInfo active = null;
        try {
            active = getRootInActiveWindow();
            if (active == null) return true;
            return windowContentOk(active, pkg);
        } catch (Throwable t) {
            return false;
        } finally {
            if (active != null) {
                try { active.recycle(); } catch (Throwable ignored) { }
            }
        }
    }
    // 扫一轮实际窗口，返回命中的名单包名（没命中 null）。
    // 输入法/系统界面窗口跳过，继续找其后面的名单应用窗口。
    private String pollScanOnce(Set<String> tg) {
        AccessibilityNodeInfo bestRoot = null;
        String bestPkg = null;
        java.util.List<AccessibilityNodeInfo> roots =
                new java.util.ArrayList<>();
        try {
            AccessibilityNodeInfo active = getRootInActiveWindow();
            if (active != null) roots.add(active);
            java.util.List<AccessibilityWindowInfo> wins = getWindows();
            if (wins != null) for (AccessibilityWindowInfo w : wins) {
                try {
                    AccessibilityNodeInfo r = w.getRoot();
                    if (r != null) roots.add(r);
                } catch (Throwable ignored) { }
            }
        } catch (Throwable ignored) { }
        // v3.28 活动窗口排第一（roots 首个），内容校验通过
        // 才算命中；桌面/系统窗口内容对不上整窗排除
        for (AccessibilityNodeInfo r : roots) {
            try {
                String p = pkgOf(r);
                if (tg.contains(p) && windowContentOk(r, p)
                        && (bestPkg == null
                            || (isBrowser(p)
                                && !isBrowser(bestPkg)))) {
                    bestRoot = r; bestPkg = p;
                }
            } catch (Throwable ignored) { }
        }
        if (bestRoot != null && isBrowser(bestPkg)
                && bestPkg.equals(foregroundPkg)) {
            // v3.33 浏览器列表轮询：枚举全部同包窗口扫一轮，
            // 不再只扫一个窗口；仍最多点一个
            if (!bestPkg.equals(foregroundPkg)) lastWindowMs = now0();
            foregroundPkg = bestPkg;
            noteForeground(bestPkg);
            scanBrowserAllWindows(bestPkg, bestRoot,
                    System.currentTimeMillis());
        } else if (bestRoot != null) {
            // v3.21 补扫发现前台换成名单应用也算刚开启：刷新启动页
            // 计时（旧版只靠窗口事件，事件漏了/服务后连上时
            // lastWindowMs 是旧值，启动页超 15 秒新鲜窗口不点跳过）
            if (!bestPkg.equals(foregroundPkg)) lastWindowMs = now0();
            foregroundPkg = bestPkg;
            noteForeground(bestPkg);
            // v3.26 启动页常是盖在首页上的独立窗口，只扫挑中的
            // 一个窗口可能扫到首页、漏掉启动页；名单应用的窗口
            // 都扫（最多 3 个，重复点有间隔守卫）
            java.util.Set<Integer> scannedWins = new java.util.HashSet<>();
            int scanned = 0;
            for (AccessibilityNodeInfo r : roots) {
                if (scanned >= 3) break;
                try {
                    String pp = pkgOf(r);
                    if (!tg.contains(pp)) continue;
                    if (!windowContentOk(r, pp)) continue;
                    if (!scannedWins.add(r.getWindowId())) continue;
                    scanned++;
                    scan(r, pp, System.currentTimeMillis());
                } catch (Throwable ignored) { }
            }
            if (scanned == 0) {
                try {
                    if (isBrowser(bestPkg))
                        scanBrowserAllWindows(bestPkg, bestRoot,
                                System.currentTimeMillis());
                    else
                        scan(bestRoot, bestPkg, System.currentTimeMillis());
                } catch (Throwable ignored) { }
            }
        }
        for (AccessibilityNodeInfo r : roots) {
            try { r.recycle(); } catch (Throwable ignored) { }
        }
        return bestPkg;
    }
    // 点掉一张后立刻补扫：连着的下一张广告不用等新事件
    // v3.31 补扫取消修复：旧版只留一个 pendingRescan，前面的
    // post 取消不掉；改成列表统一管理，新补扫取消全部旧的
    private final java.util.List<Runnable> pendingRescans =
            new java.util.ArrayList<>();
    private void scheduleRescans(final String pkg, long... delays) {
        for (Runnable r : pendingRescans) ui.removeCallbacks(r);
        pendingRescans.clear();
        for (final long d : delays) {
            Runnable r = new Runnable() {
                @Override public void run() {
                    pendingRescans.remove(this);
                    rescan(pkg);
                }
            };
            pendingRescans.add(r);
            ui.postDelayed(r, d);
        }
    }

    @Override
    public void onAccessibilityEvent(AccessibilityEvent event) {
        try {
            if (event == null || event.getPackageName() == null) return;
            String pkg = event.getPackageName().toString();
            if (!cleanEnabled()) return;
            if (!targets().contains(pkg)) return;
            if (event.getEventType() == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) {
                // v3.19 只认名单应用的窗口事件：输入法/系统界面/悬浮窗
                // 事件不再覆盖前台记录与启动页计时（旧版覆盖后补扫空转）
                if (!pkg.equals(foregroundPkg)) noteForeground(pkg);
                foregroundPkg = pkg;
                lastWindowMs = now0();
            }
            long now = System.currentTimeMillis();
            if (isBrowser(pkg) && event.getEventType()
                    == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) {
                browserContentChangedMs = now;
            }
            if (event.getEventType() == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) {
                // 启动页跳过按钮常延迟出现且不再发事件：按速度档补扫，
                // 极速档 200ms 起扫，闪窗压到最短接近人眼看不到
                final String p = pkg;
                long[] delays = speed() == 0 ? new long[]{600, 1500, 2500}
                        : speed() == 1 ? new long[]{120, 350, 800, 1600}
                        : new long[]{0, 40, 80, 180, 350, 700};
                for (final long d : delays) {
                    ui.postDelayed(new Runnable() {
                        @Override public void run() { rescan(p); }
                    }, d);
                }
            }
            boolean fresh = now - lastWindowMs < 15000;
            if (event.getEventType() == AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED) {
                if (isBrowser(pkg)) browserContentChangedMs = now;
                if (isBrowser(pkg) && speed() == 2) {
                    postFreshScan(pkg);
                    scheduleRescans(pkg, 150, 400);
                } else if (speed() == 2) {
                    // v3.42 内容变化即时扫（不限启动页时段）：
                    // 关广告后不感兴趣弹窗/评论广告出现即处理，
                    // 不等 350ms 防抖；合并成一轮防事件洪水耗电
                    postFreshScan(pkg);
                    scheduleRescans(pkg, 80, 250);
                } else if (fresh && speed() == 1) {
                    scheduleRescans(pkg, 60, 300, 800);
                } else {
                    // 广告常在页面稳定后才插入且不再发事件：防抖补扫两轮
                    scheduleRescans(pkg, 350, 900);
                }
            }
            // 新鲜窗口（启动页时段）绕过节流即时扫；平时节流省电
            if (!fresh && now - lastScanMs < throttleMs()) return;
            lastScanMs = now;
            AccessibilityNodeInfo root = getRootInActiveWindow();
            if (root == null) return;
            try {
                if (isBrowser(pkg) && pkg.equals(foregroundPkg)) {
                    // v3.33 浏览器枚举所有同包窗口分别扫（弹窗常
                    // 在独立窗口），每轮最多点一个
                    scanBrowserAllWindows(pkg, root, now);
                } else {
                    scan(root, pkg, now);
                }
            } finally {
                root.recycle();
            }
        } catch (Throwable t) {
            Log.w(TAG, "处理失败（忽略）: " + t);
        }
    }

    // v3.18 即时补扫合并：同一时刻只排一轮，事件再密不重复扫
    private boolean freshScanPending = false;
    private void postFreshScan(final String pkg) {
        if (freshScanPending) return;
        freshScanPending = true;
        ui.post(new Runnable() {
            @Override public void run() {
                freshScanPending = false;
                rescan(pkg);
            }
        });
    }

    private void rescan(String pkg) {
        if (!cleanEnabled()) return;
        try {
            AccessibilityNodeInfo root = getRootInActiveWindow();
            boolean hit = false;
            if (root != null) {
                try {
                    CharSequence rp = root.getPackageName();
                    if (rp != null && pkg.equals(rp.toString())) {
                        hit = true;
                        if (isBrowser(pkg) && pkg.equals(foregroundPkg))
                            scanBrowserAllWindows(pkg, root,
                                    System.currentTimeMillis());
                        else
                            scan(root, pkg, System.currentTimeMillis());
                    }
                } finally { root.recycle(); }
            }
            // v3.21 启动页常在独立窗口，活动窗口不是该应用时旧版
            // 补扫直接放弃、要等轮询；现回退扫全部实际窗口
            if (!hit) pollScanOnce(targets());
        } catch (Throwable t) { Log.w(TAG, "补扫失败（忽略）: " + t); }
    }


    // v3.35 自研开屏跳过规则引擎（自有格式 mylove-skip-rules/1）：
    // 按包名匹配，文字/描述/控件 id/位置支持包含/开头/结尾/全等，
    // & 多条件组合；只点跳过语义小按钮，危险词规则整条不执行，
    // 支付/银行/系统权限类应用不启用。规则文件 skip_rules.json
    // 由模块内置/用户更新/导入写入本机，服务不联网。
    // v3.39 危险词表扩词：动作层校验，点前看节点实际文案，命中一律不点
    private static final String[] RULE_DANGER = {
        "支付","付款","登录","下载","安装","授权","删除","确认支付",
        "立即下载","卸载","转账","提现","密码","验证码","同意","允许",
        "领取","开通","会员","续费","订购","购买","下单","确认","立即",
        "打开","查看详情","关注","分享","充值","借款","还款","开户",
        "签约","注销","发送","拨打","接听",
        "开通会员","立即领取","立即购买","下载安装","继续","确定",
        "稍后","去看看","详情","试用","体验","解锁","免费领取",
        "同意并继续"};
    // v3.39 keywords 绑动作：规则 action 只能是动作白名单之一，
    // 语义按动作映射，映射不到整条拒绝并报错（skip_rules_error.txt）
    private static final String[] RULE_ACTIONS = {
        "跳过","关闭广告卡","关闭弹窗广告","关闭网页弹窗","关闭应用浮层"};
    private static class SkipRule { String pkg; String match; int priority; String action; }
    // v3.39 norm 统一：复用下方 norm()（全角/去空白/×统一/小写）
    private String ruleActionOf(String obj, String dflt) {
        Matcher am = Pattern.compile(
            "\"action\"\\s*:\\s*\"([^\"]+)\"").matcher(obj);
        String a = am.find() ? am.group(1).trim() : dflt;
        for (String w : RULE_ACTIONS) if (w.equals(a)) return a;
        return null; // 不在白名单：映射不到
    }
    // v3.44 规则归一化保留运算符：norm() 面向页面文案会删掉
    // =/!/*/^/$，拿它比规则条件会把 text=x 变成 textx、把
    // id*=tv_close 变成 idtvclose，语义判断与条件匹配都失真。
    // normRule 只统一全角/×/大小写并去掉空白与无关标点，
    // 保留 = ! * ^ $ & . _ ,（bounds 小数与 id 下划线要用）。
    static String normRule(String s) {
        if (s == null) return "";
        StringBuilder b = new StringBuilder();
        for (char c : s.toCharArray()) {
            if (c >= '！' && c <= '～') c = (char) (c - 0xFEE0);
            if (c == '　') c = ' ';
            if (c == '×' || c == '✕') c = 'x';
            b.append(c);
        }
        return b.toString().toLowerCase()
            .replaceAll("[\\s，。、？！：；·…—「」『』【】《》〈〉“”‘’'\"()\\[\\]{}<>|/\\\\@#%+~`]", "");
    }
    // 无显式 action 时按关键词本身推断动作（纯顶层 keywords
    // 混放跳过与关闭词时逐条推断，不再整包按一个动作误拒）
    private String inferAction(String m) {
        String n = normRule(m);
        if (n.contains("关闭网页弹窗")) return "关闭网页弹窗";
        if (n.contains("不感兴趣") || n.contains("关闭应用浮层"))
            return "关闭应用浮层";
        if (n.contains("关闭弹窗")) return "关闭弹窗广告";
        if (n.contains("关闭广告") || n.contains("closead")
                || n.contains("adclose") || n.equals("close")
                || n.equals("x") || n.contains("=close")
                || n.contains("text=关闭") || n.contains("desc=关闭")
                || (n.contains("id*=") && (n.contains("close")
                    || n.contains("dismiss"))))
            return "关闭广告卡";
        if (n.contains("跳过") || n.contains("skip")) return "跳过";
        return null;
    }
    private boolean semanticForAction(String action, String m) {
        // ! 排除段不算语义证据（只有排除、没有正向条件整条拒）。
        StringBuilder pos = new StringBuilder();
        for (String cond : m.split("&")) {
            String c = cond.trim();
            if (c.startsWith("!") || c.contains("!=")) continue;
            if (pos.length() > 0) pos.append('&');
            pos.append(c);
        }
        if (pos.length() == 0) return false;
        String raw = normRule(pos.toString());
        String n = normRule(pos.toString());
        if ("跳过".equals(action))
            return n.contains("跳过") || n.contains("skip");
        return n.contains("关闭广告") || n.contains("关闭弹窗")
            || n.contains("关闭网页弹窗") || n.contains("关闭应用浮层")
            || n.contains("关闭广告卡") || n.contains("不感兴趣")
            || n.contains("关闭按钮") || n.contains("关闭此")
            || n.contains("closead") || n.contains("adclose")
            || n.contains("dismiss") || n.equals("close")
            || n.equals("x")
            || raw.contains("text=x") || raw.contains("desc=x")
            || raw.contains("text=×") || raw.contains("desc=×")
            || raw.endsWith("=close") || raw.contains("text=关闭")
            || raw.contains("desc=关闭")
            || raw.contains("id*=") && (raw.contains("close")
                || raw.contains("dismiss"));
    }
    private static int actionRank(String a) {
        // 候选优先级：跳过 > 关闭广告卡 > 关闭弹窗广告 >
        // 关闭网页弹窗 > 关闭应用浮层
        if ("跳过".equals(a)) return 50;
        if ("关闭广告卡".equals(a)) return 40;
        if ("关闭弹窗广告".equals(a)) return 30;
        if ("关闭网页弹窗".equals(a)) return 20;
        if ("关闭应用浮层".equals(a)) return 10;
        return 0;
    }
    private void ruleError(String msg) {
        try {
            Log.w(TAG, "规则拒绝: " + msg);
            FileOutputStream o = new FileOutputStream(
                new File(floatDir(), "skip_rules_error.txt"));
            o.write((msg + "\n").getBytes("UTF-8")); o.close();
        } catch (Throwable ignored) { }
    }
    // 正则预编译：扫描热路径不重复 compile
    private static final Pattern RULE_VERSION_RE = Pattern.compile(
        "\"version\"\\s*:\\s*\"([^\"]{1,40})\"");
    private static final Pattern RULE_OBJ_RE = Pattern.compile(
        "\\{[^{}]*\"(?:matches|keywords)\"\\s*:\\s*\\[[^\\]]*\\][^{}]*\\}");
    private static final Pattern RULE_PKG_RE = Pattern.compile(
        "\"(?:package|pkg|packageName)\"\\s*:\\s*\"([^\"]*)\"");
    private static final Pattern RULE_MATCHES_RE = Pattern.compile(
        "\"(?:matches|keywords)\"\\s*:\\s*\\[([^\\]]*)\\]");
    private static final Pattern RULE_STR_RE = Pattern.compile(
        "\"((?:\\\\.|[^\"\\\\])*)\"");
    private static final Pattern RULE_COND_RE = Pattern.compile(
        "^(text|desc|id|bounds)(\\*=|\\^=|\\$=|!=|=)(.+)$");
    private java.util.List<SkipRule> skipRulesCache = null;
    private String skipRulesCacheKey = "";
    private String skipRulesVersion = "builtin";
    private String lastRuleSig = ""; private long lastRuleClickMs = 0; // v3.37 同节点冷却
    private boolean sensitivePkg(String pkg) {
        String s = pkg == null ? "" : pkg.toLowerCase();
        return s.contains("bank") || s.contains("alipay")
            || s.contains("unionpay") || s.contains("wallet")
            || s.contains("permissioncontroller")
            || s.contains("packageinstaller")
            || s.equals("com.android.settings")
            || s.contains("systemui") || s.contains(".pay")
            || s.contains("icbc") || s.contains("ccb.")
            || s.contains("abchina") || s.contains("boc.cn")
            || s.contains("cmbchina");
    }
    // 危险词动作层：规则可含「跳过并领取」，点前看节点实际文案，
    // 含支付/登录/下载/安装/授权/删除等硬危险词一律不点（跳过开头也挡）
    private boolean actionDanger(String label, String desc) {
        String t = norm(label) + norm(desc);
        for (String w : RULE_DANGER) if (t.contains(norm(w))) return true;
        return false;
    }
    private String readRuleFile(String name) {
        try {
            File f = new File(floatDir(), name);
            if (!f.exists() || f.length() == 0 || f.length() > 65536) return "";
            FileInputStream in = new FileInputStream(f);
            byte[] buf = new byte[(int) f.length()];
            int n = 0, r;
            while ((r = in.read(buf, n, buf.length - n)) > 0) n += r;
            in.close();
            return new String(buf, 0, n, "UTF-8");
        } catch (Throwable e) { return ""; }
    }
    private java.util.List<SkipRule> skipRules() {
        // 缓存按 key 校验：两文件 mtime+长度任一变化才重读，
        // 扫描热路径每节点调用也不重复 stat 读文件（key 只 stat 两次/轮由调用方缓存列表）
        File f1 = new File(floatDir(), "skip_rules.json");
        File f2 = new File(floatDir(), "custom_a11y_rules.json");
        String key = (f1.exists() ? f1.lastModified() + ":" + f1.length() : "0")
            + "|" + (f2.exists() ? f2.lastModified() + ":" + f2.length() : "0");
        if (skipRulesCache != null && key.equals(skipRulesCacheKey))
            return skipRulesCache;
        skipRulesCacheKey = key;
        java.util.List<SkipRule> out = new java.util.ArrayList<>();
        java.util.HashSet<String> seenRule = new java.util.HashSet<>();
        try {
            String[] jsons = { readRuleFile("skip_rules.json"),
                               readRuleFile("custom_a11y_rules.json") };
            if (jsons[0].isEmpty() && jsons[1].isEmpty()) {
                jsons[0] = "{\"format\":\"mylove-skip-rules/1\",\"version\":\"builtin\",\"rules\":["
                    + "{\"package\":\"*\",\"action\":\"跳过\",\"keywords\":[\"跳过\",\"跳过广告\"]},"
                    + "{\"package\":\"*\",\"action\":\"关闭广告卡\",\"keywords\":[\"关闭广告\"]},"
                    + "{\"package\":\"*\",\"action\":\"关闭弹窗广告\",\"keywords\":[\"关闭弹窗广告\",\"关闭网页弹窗\"]},"
                    + "{\"package\":\"*\",\"action\":\"关闭应用浮层\",\"keywords\":[\"关闭应用浮层\",\"不感兴趣\",\"Close\"]}]}";
            }
            for (String json : jsons) {
                if (json.isEmpty()) continue;
                // 自有格式，或带 popup_rules 的自定义文件；按 key 取值与字段顺序无关
                if (!json.contains("\"mylove-skip-rules/1\"")
                        && !json.contains("\"popup_rules\"")
                        && !json.contains("\"keywords\"")) continue;
                Matcher vm = RULE_VERSION_RE.matcher(json);
                if (vm.find()) skipRulesVersion = vm.group(1);
                // 纯顶层数组 ["跳过","关闭广告"] 也生效：逐条推断动作
                String trimmed = json.trim();
                if (trimmed.startsWith("[")) {
                    Matcher sm0 = RULE_STR_RE.matcher(trimmed);
                    while (sm0.find() && out.size() < 2000) {
                        String m = sm0.group(1).replace("\\\"", "\"")
                            .replace("\\\\", "\\").trim();
                        if (m.isEmpty() || m.length() > 300) continue;
                        String act = inferAction(m);
                        if (act == null || !semanticForAction(act, m)) {
                            ruleError("顶层关键词映射不到动作，拒绝: " + m);
                            continue;
                        }
                        if (!seenRule.add("*|" + m.toLowerCase())) continue;
                        SkipRule sr = new SkipRule();
                        sr.pkg = "*"; sr.match = m; sr.action = act;
                        sr.priority = actionRank(act) + 1;
                        out.add(sr);
                    }
                    continue;
                }
                for (String obj : extractRuleObjects(json)) {
                    if (out.size() >= 2000) break;
                    String pkg = "*";
                    Matcher pm = RULE_PKG_RE.matcher(obj);
                    if (pm.find()) pkg = pm.group(1);
                    // matches 与 keywords 两个数组都解析（旧版只取
                    // 第一个，规则同时带两者时后一个被静默丢弃）
                    Matcher mm = RULE_MATCHES_RE.matcher(obj);
                    boolean anyArr = false;
                    while (mm.find() && out.size() < 2000) {
                    anyArr = true;
                    String explicitAct = ruleActionOf(obj, null);
                    if (obj.contains("\"action\"") && explicitAct == null) {
                        ruleError("action 不在白名单，整条拒绝: " + obj);
                        continue;
                    }
                    Matcher sm = RULE_STR_RE.matcher(mm.group(1));
                    while (sm.find() && out.size() < 2000) {
                        String m = sm.group(1).replace("\\\"", "\"")
                            .replace("\\\\", "\\").trim();
                        if (m.isEmpty() || m.length() > 300) continue;
                        // 无显式 action（纯顶层 keywords 等）逐条
                        // 按关键词推断，跳过/关闭混放互不误拒
                        String act = explicitAct != null
                            ? explicitAct : inferAction(m);
                        if (act == null) {
                            ruleError("关键词映射不到动作，拒绝: " + m);
                            continue;
                        }
                        if (!seenRule.add(pkg.toLowerCase() + "|" + act + "|" + m.toLowerCase())) continue; // 去重不分大小写
                        if (!semanticForAction(act, m)) {
                            ruleError("关键词与动作" + act
                                + "映射不到，拒绝: " + m);
                            continue;
                        }
                        SkipRule sr = new SkipRule();
                        sr.pkg = pkg; sr.match = m; sr.action = act;
                        // 候选优先级：精确包名 > 通配，多条件 > 单条件
                        sr.priority = actionRank(act)
                            + ("*".equals(pkg) ? 0 : 10)
                            + m.split("&").length;
                        out.add(sr);
                    }
                    }
                    if (!anyArr) continue;
                }
            }
            // v3.39 popup_rules 按 id/text 配对真解析：对象只有
            // package/id/text/desc 字段（无 matches 数组）也转成条件匹配，
            // 不再只存不用
            for (String json : jsons) {
                if (json.isEmpty() || !json.contains("\"popup_rules\"")) continue;
                for (String obj : extractRuleObjects(json)) {
                    if (out.size() >= 2000) break;
                    if (obj.contains("\"matches\"") || obj.contains("\"keywords\"")) continue;
                    String pkg = "*";
                    Matcher pm2 = RULE_PKG_RE.matcher(obj);
                    if (pm2.find()) pkg = pm2.group(1);
                    StringBuilder cond = new StringBuilder();
                    Matcher im = Pattern.compile("\"(?:id|viewId)\"\\s*:\\s*\"([^\"]+)\"").matcher(obj);
                    if (im.find()) cond.append("id*=").append(im.group(1).replace("&", "").trim());
                    Matcher tm = Pattern.compile("\"(?:text|label)\"\\s*:\\s*\"([^\"]+)\"").matcher(obj);
                    if (tm.find()) {
                        if (cond.length() > 0) cond.append('&');
                        cond.append("text*=").append(tm.group(1).replace("&", "").trim());
                    }
                    Matcher dm = Pattern.compile("\"(?:desc|description)\"\\s*:\\s*\"([^\"]+)\"").matcher(obj);
                    if (dm.find()) {
                        if (cond.length() > 0) cond.append('&');
                        cond.append("desc*=").append(dm.group(1).replace("&", "").trim());
                    }
                    String m = cond.toString();
                    if (m.isEmpty() || m.length() > 300) continue;
                    String act = ruleActionOf(obj, null);
                    if (act == null && !obj.contains("\"action\""))
                        act = inferAction(m);
                    if (act == null) act = "关闭弹窗广告";
                    if (!semanticForAction(act, m)) {
                        ruleError("popup_rules 动作映射不到，拒绝: " + m);
                        continue;
                    }
                    if (!seenRule.add(pkg.toLowerCase() + "|" + m.toLowerCase())) continue; // 去重不分大小写
                    SkipRule sr = new SkipRule();
                    sr.pkg = pkg; sr.match = m; sr.action = act;
                    sr.priority = actionRank(act)
                        + ("*".equals(pkg) ? 0 : 10)
                        + m.split("&").length;
                    out.add(sr);
                }
            }
            java.util.Collections.sort(out, new java.util.Comparator<SkipRule>() {
                @Override public int compare(SkipRule a, SkipRule b) {
                    return b.priority - a.priority;
                }
            });
        } catch (Throwable ignored) { }
        skipRulesCache = out;
        return out;
    }
    // v3.46 matches 口子：旧正则 \\{[^{}]*...\\} 遇嵌套对象/
    // 字符串内花括号整条规则静默漏解析。改花括号配平扫描
    // （跳过字符串内括号），收集含 matches/keywords 或
    // popup id/text 的对象，父对象与子对象重复靠 seenRule 去重
    static java.util.List<String> extractRuleObjects(String json) {
        java.util.List<String> out = new java.util.ArrayList<>();
        java.util.ArrayDeque<Integer> st = new java.util.ArrayDeque<>();
        boolean inq = false, esc = false;
        for (int i = 0; i < json.length(); i++) {
            char c = json.charAt(i);
            if (inq) {
                if (esc) esc = false;
                else if (c == '\\') esc = true;
                else if (c == '"') inq = false;
                continue;
            }
            if (c == '"') inq = true;
            else if (c == '{') st.push(i);
            else if (c == '}' && !st.isEmpty()) {
                int a = st.pop();
                if (i - a > 8192) continue;
                String obj = json.substring(a, i + 1);
                if (obj.contains("\"matches\"")
                        || obj.contains("\"keywords\"")
                        || obj.contains("\"popup_rules\"")
                        || (obj.contains("\"id\"")
                            && obj.contains("\"text\"")))
                    out.add(obj);
            }
        }
        return out;
    }
    private boolean condMatch(String actual, String op, String want) {
        actual = normRule(actual); want = normRule(want);
        if ("*=".equals(op)) return actual.contains(want);
        if ("^=".equals(op)) return actual.startsWith(want);
        if ("$=".equals(op)) return actual.endsWith(want);
        if ("!=".equals(op)) return !actual.equals(want);
        return actual.equals(want);
    }
    private boolean ruleMatchesNode(SkipRule sr, String pkg, String text,
            String desc, String vid, Rect r, Rect rootRect) {
        if (!"*".equals(sr.pkg) && !sr.pkg.equals(pkg)) return false;
        for (String cond : sr.match.split("&")) {
            cond = cond.trim();
            if (cond.isEmpty()) return false;
            // v3.40 ! 排除语法：跳过&!领取 = 含跳过且不含领取
            boolean neg = cond.startsWith("!");
            if (neg) cond = cond.substring(1).trim();
            if (cond.isEmpty()) return false;
            // 纯 keywords（无字段前缀）按全等匹配，收窄过宽词：
            // 「跳过」不再包含匹配整句，倒计时变体由原生 isSkip 认
            String field = "text", op = "=", want = cond;
            Matcher cm = RULE_COND_RE.matcher(cond);
            if (cm.matches()) {
                field = cm.group(1); op = cm.group(2); want = cm.group(3);
            } else if (neg) {
                // v3.44 ! 排除按包含判断：!领取 应排除「跳过并
                // 领取」整句，旧版全等取反只排除恰好等于领取
                op = "*=";
            }
            boolean ok;
            if ("desc".equals(field)) ok = condMatch(desc, op, want);
            else if ("id".equals(field))
                ok = condMatch(vid == null ? "" : vid, op, want);
            else if ("bounds".equals(field)) {
                String[] p = want.split(",");
                if (p.length != 4) return false;
                try {
                    // bounds 归一化：0~1 占根窗口比例，非绝对像素，
                    // 不同分辨率/密度同一规则通用，容差 4%
                    double rw = Math.max(1, rootRect.width());
                    double rh = Math.max(1, rootRect.height());
                    ok = Math.abs((r.left - rootRect.left) / rw
                            - Double.parseDouble(p[0].trim())) <= 0.04
                        && Math.abs((r.top - rootRect.top) / rh
                            - Double.parseDouble(p[1].trim())) <= 0.04
                        && Math.abs((r.right - rootRect.left) / rw
                            - Double.parseDouble(p[2].trim())) <= 0.04
                        && Math.abs((r.bottom - rootRect.top) / rh
                            - Double.parseDouble(p[3].trim())) <= 0.04;
                } catch (Throwable e) { return false; }
            } else ok = condMatch(text, op, want)
                    || condMatch(desc, op, want);
            if (neg) ok = !ok;
            if (!ok) return false;
        }
        return r.width() > 0 && r.width() <= 640 && r.height() > 0
            && r.height() <= 300 && rootRect.contains(r.centerX(), r.centerY());
    }
    private void noteRuleHit() {
        try {
            int hits = 0;
            String cur = readFile("skip_rule_hits.txt").trim();
            String[] p = cur.split("\\s+");
            if (p.length >= 2) hits = Integer.parseInt(p[1]);
            FileOutputStream o = new FileOutputStream(
                new File(floatDir(), "skip_rule_hits.txt"));
            o.write((skipRulesVersion + " " + (hits + 1) + " " + System.currentTimeMillis() + "\n")
                .getBytes("UTF-8"));
            o.close();
        } catch (Throwable ignored) { }
    }

    private void scan(AccessibilityNodeInfo root, String pkg, long now) {
        // v3.28 窗口内容校验：root 包名/节点 id 分布对不上
        // 目标应用整窗不扫（事件包名是目标、活动窗口是桌面
        // 时旧版把桌面树当目标树扫，点全打在桌面上）
        if (!windowContentOk(root, pkg)) return;
        // v3.33 浏览器走多窗口 + 严格防误点路径（refresh 在
        // scanBrowserOne 内做；应用内识别规则保持 v3.31 原样）
        if (isBrowser(pkg)) {
            scanBrowserAllWindows(pkg, root, now);
            return;
        }
        String scanRootPkg = lastRootPkg;
        String scanIdDist = lastIdDist;
        // BFS 收集节点（上限 1600 个：评论区长列表旧上限 900 会漏掉靠后的广告卡）
        ArrayDeque<AccessibilityNodeInfo> q = new ArrayDeque<>();
        q.add(root);
        AccessibilityNodeInfo skipNode = null;
        // v3.21 跳过候选收多个：启动页常有隐藏/未布局的占位跳过
        // 节点，旧版只认第一个，点不动就整轮放弃真按钮
        java.util.List<AccessibilityNodeInfo> skipNodes =
                new java.util.ArrayList<>();
        AccessibilityNodeInfo dislikeNode = null;
        // v3.44 跳过/关闭规则候选分开选：旧版只有一个 ruleNode
        // 且跳过优先级最高，正常页面里跳过规则命中会占住候选、
        // 关闭规则永远轮不到（门槛写反的真根因）；现关闭候选
        // 独立保留，跳过候选仍守启动页门槛防误点正常页面
        AccessibilityNodeInfo ruleNode = null; // 关闭类规则候选
        String ruleNodeAction = "关闭广告卡";
        int ruleNodeScore = -1;
        AccessibilityNodeInfo skipRuleNode = null; // 跳过类规则候选
        int skipRuleScore = -1;
        java.util.List<SkipRule> rulesOnce = sensitivePkg(pkg) ? null : skipRules(); // 每轮只取一次，不逐节点 stat
        AccessibilityNodeInfo promptNode = null;
        java.util.List<Rect> adLabels = new java.util.ArrayList<>();
        java.util.List<AccessibilityNodeInfo> closeNodes = new java.util.ArrayList<>();
        java.util.List<Rect> closeRects = new java.util.ArrayList<>();
        AccessibilityNodeInfo sdkClose = null;
        AccessibilityNodeInfo sdkCloseWeak = null; // v3.48 通用关闭 id，须广告证据才点
        int adMenuEvidence = 0; // v3.48 广告菜单证据（无法关闭/举报广告等）
        Rect overlayRect = null; // v3.48 浮层/弹窗卡片结构
        boolean strongDangerPresent = false;
        // v3.17 无文字小叉：酷安广告卡右上角 × 常无文字/说明，
        // 旧版只认带「关闭/×」字样的按钮，这类卡永远关不掉。
        java.util.List<AccessibilityNodeInfo> iconNodes = new java.util.ArrayList<>();
        java.util.List<Rect> iconRects = new java.util.ArrayList<>();
        // v3.18 网页弹窗 × 常是不可点的图片节点，旧版只收可点节点漏关
        // v3.22 右上角无文字小节点（启动页跳过胶囊常无文字/不可点）
        java.util.List<AccessibilityNodeInfo> cornerNodes = new java.util.ArrayList<>();
        java.util.List<Rect> cornerRects = new java.util.ArrayList<>();
        java.util.List<Boolean> cornerDigit = new java.util.ArrayList<>();
        java.util.List<Boolean> cornerClose = new java.util.ArrayList<>(); // v3.43 无倒计时关闭/× 角落候选
        java.util.List<AccessibilityNodeInfo> webIconNodes = new java.util.ArrayList<>();
        java.util.List<Rect> webIconRects = new java.util.ArrayList<>();
        Rect rootRect = new Rect();
        root.getBoundsInScreen(rootRect);
        boolean freshEarly = now - lastWindowMs < 15000;
        boolean triedEarlySkip = false;
        // v3.24 浏览器网页节点远多于应用界面，BFS 上限放大到
        // 4000 防弹窗叉排在后面被截掉；非浏览器保持 1600 防耗电
        int bfsCap = isBrowser(pkg) ? 4000 : 1600;
        // v3.24 无文字小叉尺寸门限按 dp 换算（旧版 24~140px
        // 写死，高密度屏上真叉可能超上限被漏、低密度误收大图标）
        float density = 2.0f;
        try {
            density = getResources().getDisplayMetrics().density;
            if (density <= 0) density = 2.0f;
        } catch (Throwable ignored) { }
        int webIconMinPx = Math.max(16, Math.round(8 * density));
        int webIconMaxPx = Math.round(48 * density);
        // v3.27 边缘叉 bounds 常伸出屏幕外（右边缘被裁），
        // 收集上限放宽到 64dp，点时只点可见部分内侧
        int webIconCollectMaxPx = Math.round(64 * density);
        Rect webRect = isBrowser(pkg)
                ? saneWebRect(findWebViewRect(root), rootRect) : null;
        int seen = 0;
        // v3.25 无广告证据兜底的防误点画像：启动页通常无滚动
        // 列表、无输入框、有一块接近整屏的广告图/网页；正常
        // 首页/引导列表页多有滚动或输入框，据此区分防误点
        int scrollableCount = 0;
        int editableCount = 0;
        int clickableCount = 0;
        int textCount = 0;
        boolean fullscreenNode = false;
        // v3.26 节点树摘要（脱敏：长文字只记长度，短标签/倒计时
        // 数字/控件 id/位置保留；只存本机，诊断可带出定因）
        StringBuilder treeDump = new StringBuilder();
        // v3.31 浏览器也落盘节点树（单独节流写 browser_tree.txt）
        boolean wantDump = freshEarly || isBrowser(pkg);
        while (!q.isEmpty() && seen < bfsCap) {
            AccessibilityNodeInfo n = q.poll();
            seen++;
            String text = str(n.getText());
            String desc = str(n.getContentDescription());
            String label = !text.isEmpty() ? text : desc;
            // v3.28 候选 id 包名与目标不一致不收不点
            boolean idOk = idAllowedForPkg(
                    n.getViewIdResourceName(), pkg)
                    && !isBrowserChromeId(
                        n.getViewIdResourceName(), pkg);
            if (n.isScrollable()) scrollableCount++;
            if (n.isEditable()) editableCount++;
            if (n.isClickable() && n.isVisibleToUser()) clickableCount++;
            if (n.isVisibleToUser() && !label.isEmpty()) textCount++;
            if (wantDump && seen <= 350) {
                Rect db = new Rect(); n.getBoundsInScreen(db);
                treeDump.append(seen).append(" t=").append(maskLabel(text))
                    .append(" d=").append(maskLabel(desc))
                    .append(" id=").append(n.getViewIdResourceName())
                    .append(" b=[").append(db.left).append(',').append(db.top)
                    .append(',').append(db.right).append(',').append(db.bottom)
                    .append("] clk=").append(n.isClickable() ? 1 : 0)
                    .append(" vis=").append(n.isVisibleToUser() ? 1 : 0)
                    .append(" scr=").append(n.isScrollable() ? 1 : 0)
                    .append(" edt=").append(n.isEditable() ? 1 : 0)
                    .append('\n');
            }
            if (!fullscreenNode && rootRect.width() > 0
                    && rootRect.height() > 0 && n != root) {
                Rect nr = new Rect(); n.getBoundsInScreen(nr);
                if (nr.width() >= rootRect.width() * 9 / 10
                        && nr.height() >= rootRect.height() * 7 / 10)
                    fullscreenNode = true;
            }

            boolean skipTopGuard = false;
            if (isBrowser(pkg)) {
                Rect sbr = new Rect(); n.getBoundsInScreen(sbr);
                skipTopGuard = inBrowserTopZone(sbr, rootRect);
            }
            if (idOk && !skipTopGuard
                    && (isSkip(label) || isSkip(desc)) && skipNodes.size() < 6) {
                skipNodes.add(n);
                if (skipNode == null) skipNode = n;
                // v3.18 0 延迟：启动页时段一找到跳过就点，
                // 不等整页节点扫完（长页面旧版要多等一轮 BFS）；
                // v3.21 每个候选都试，隐藏占位点不动不挡真按钮
                if (freshEarly && n.isVisibleToUser()) {
                    triedEarlySkip = true;
                    if (clickNode(n, pkg, "跳过", now)) { markSplashDone(pkg); return; }
                    // 倒计时未到/暂不可点：短间隔重试等它可点
                    scheduleRescans(pkg, 400, 900, 1600);
                }
            }

            // v3.35 规则引擎候选（非浏览器、非敏感应用、可见小按钮）
            if (rulesOnce != null && idOk && !isBrowser(pkg)
                    && n.isVisibleToUser() && !n.isEditable()
                    && !never(label) && label.length() <= 30
                    && !actionDanger(label, desc)) {
                Rect rr = new Rect(); n.getBoundsInScreen(rr);
                for (SkipRule sr : rulesOnce) {
                    // v3.40 候选优先级修复：旧版 priority<=已选分就
                    // break，可点/角落加分会让后面的高优先级规则
                    // 被提前截断；现逐条评估按动作优先级选最高
                    if (ruleMatchesNode(sr, pkg, text, desc,
                            n.getViewIdResourceName(), rr, rootRect)) {
                        int sc = sr.priority * 10 + (n.isClickable() ? 2 : 0)
                            + (rr.centerX() > rootRect.left + rootRect.width() * 3 / 5 ? 1 : 0);
                        String act2 = sr.action == null
                            ? "跳过" : sr.action;
                        if ("跳过".equals(act2)) {
                            if (sc > skipRuleScore) {
                                skipRuleScore = sc; skipRuleNode = n;
                            }
                        } else if (sc > ruleNodeScore) {
                            ruleNodeScore = sc; ruleNode = n;
                            ruleNodeAction = act2;
                        }
                    }
                }
            }
            if (idOk && dislikeNode == null && isDislike(label)) dislikeNode = n;
            // v3.21 评论区关广告后常弹提示（已减少此类广告/知道了），
            // 收集提示关闭按钮，刚点过广告才点它（见下方）
            if (idOk && promptNode == null && isPromptDismiss(label)
                    && n.isVisibleToUser()) {
                Rect pr = new Rect(); n.getBoundsInScreen(pr);
                if (pr.width() > 0 && pr.width() <= 420
                        && pr.height() > 0 && pr.height() <= 220)
                    promptNode = n;
            }
            if (idOk && (isAdLabel(label) || isShakeAdLabel(label))) {
                Rect r = new Rect();
                n.getBoundsInScreen(r);
                if (r.width() > 0 && r.width() < 400 && r.height() > 0) adLabels.add(r);
            }
            if (n.isVisibleToUser() && (isAdMenuLabel(label) || isAdMenuLabel(desc)))
                adMenuEvidence++;
            if (n.isVisibleToUser() && label.length() <= 30
                    && (label.contains("支付") || label.contains("付款")
                        || label.contains("登录") || label.contains("下载")
                        || label.contains("安装") || label.contains("授权")
                        || label.contains("密码") || label.contains("验证码")
                        || label.contains("充值") || label.contains("购买")))
                strongDangerPresent = true;
            if (n != root && n.isVisibleToUser() && rootRect.width() > 0
                    && rootRect.height() > 0) {
                Rect orr = new Rect(); n.getBoundsInScreen(orr);
                if (orr.width() >= rootRect.width() * 3 / 5
                        && orr.width() <= rootRect.width() * 49 / 50
                        && orr.height() >= rootRect.height() / 5
                        && orr.height() <= rootRect.height() * 23 / 25
                        && orr.left > rootRect.left
                        && orr.right < rootRect.right) {
                    if (overlayRect == null
                            || (long) orr.width() * orr.height()
                                < (long) overlayRect.width() * overlayRect.height())
                        overlayRect = orr;
                }
            }
            String vid = n.getViewIdResourceName();
            // v3.22 跳过控件 id 放宽：各广告 SDK 命名不一
            // （skip_ad/btn_skip/ad_skip/tt_splash_skip 等），
            // id 里带 skip 就算跳过候选（仍受新鲜窗口/角落校验）
            boolean idClose = idOk && vid != null
                && vid.toLowerCase().contains("skip");
            if (idClose && skipNodes.size() < 6
                    && !skipNodes.contains(n)) {
                skipNodes.add(n);
                if (skipNode == null) skipNode = n;
                if (freshEarly && n.isVisibleToUser()) {
                    triedEarlySkip = true;
                    if (clickNode(n, pkg, "跳过", now)) { markSplashDone(pkg); return; }
                    // 倒计时未到/暂不可点：短间隔重试等它可点
                    scheduleRescans(pkg, 400, 900, 1600);
                }
            }
            String vidLow = vid == null ? "" : vid.toLowerCase();
            boolean sdkId = idOk && vid != null && (vid.contains("ad_close")
                || vid.contains("close_ad") || vid.contains("tt_close")
                || vid.contains("ksad_close") || vid.contains("gromore_close"));
            boolean sdkWeakId = idOk && (vidLow.contains("close_btn")
                || vidLow.contains("btn_close") || vidLow.contains("iv_close")
                || vidLow.contains("tv_close") || vidLow.contains("close_icon")
                || vidLow.contains("icon_close") || vidLow.contains("adclose")
                || vidLow.contains("closead") || vidLow.contains("dismiss"));
            if (sdkWeakId && sdkCloseWeak == null && n.isVisibleToUser()) {
                Rect wr = new Rect(); n.getBoundsInScreen(wr);
                if (wr.width() > 0 && wr.width() <= 260 && wr.height() > 0
                        && wr.height() <= 260 && !inAppTopZone(wr, rootRect))
                    sdkCloseWeak = n;
            }
            if (idOk && (isClose(text) || isClose(desc) || sdkId)) {
                Rect r = new Rect();
                n.getBoundsInScreen(r);
                // 关闭按钮通常很小；大块区域不点，防误触
                if (r.width() > 0 && r.width() <= 220 && r.height() > 0
                        && r.height() <= 220 && n.isVisibleToUser()
                        && !hasSearchAncestor(n)
                        && (isBrowser(pkg)
                            ? !browserCandidateBlocked(r, rootRect,
                                webRect, webIconCollectMaxPx)
                            : !inAppTopZone(r, rootRect))) {
                    closeNodes.add(n); closeRects.add(r);
                    // SDK 广告关闭 id 本身就是广告证据，无广告标记也可点
                    if (sdkId && sdkClose == null) sdkClose = n;
                }
            }
            // v3.31 无文字兜底放开：描述不在关闭白名单里的短标签也进候选
            if (idOk && isBrowser(pkg) && n.isVisibleToUser()
                    && (label.isEmpty()
                        || (label.length() <= 24 && !never(label)))) {
                Rect r = new Rect();
                n.getBoundsInScreen(r);
                if (r.width() >= webIconMinPx && r.width() <= webIconCollectMaxPx
                        && r.height() >= webIconMinPx && r.height() <= webIconCollectMaxPx
                        && r.width() <= r.height() * 2
                        && r.height() <= r.width() * 2
                        && rootRect.width() > 0
                        && r.centerX() > rootRect.left + rootRect.width() * 7 / 8
                        && r.centerY() > rootRect.top + rootRect.height() * 2 / 5
                        && r.centerY() < rootRect.top + rootRect.height() * 23 / 25
                        && !browserCandidateBlocked(r, rootRect,
                            webRect, webIconCollectMaxPx)) {
                    // v3.26 不再命中即点：无文字小节点也可能是广告
                    // 图标/素材角，扫到第一个就点会误点进广告；
                    // 先收集，整页扫完挑最像叉的（最小、近方形、
                    // bounds 完整在屏内）再精准点
                    webIconNodes.add(n); webIconRects.add(r);
                }
            }
            // v3.26 右上角候选放宽：旧版只收无文字小节点，带
            // 倒计时数字（「3」「3s」）或短文字的跳过胶囊被漏掉；
            // 现短标签也收，纯数字倒计时标记优先
            if (idOk && (label.isEmpty() || (label.length() <= 8 && !never(label)))
                    && n.isVisibleToUser() && rootRect.width() > 0) {
                Rect r = new Rect();
                n.getBoundsInScreen(r);
                if (r.width() >= 24 && r.width() <= 560
                        && r.height() >= 24 && r.height() <= 300
                        && !isBrowser(pkg)
                        && r.centerX() > rootRect.left + rootRect.width() * 3 / 4
                        && r.centerY() < rootRect.top + rootRect.height() / 4
                        && r.centerY() > rootRect.top) {
                    cornerNodes.add(n); cornerRects.add(r);
                    cornerDigit.add(isCountdownDigit(label)
                            || isCountdownDigit(desc));
                    cornerClose.add(isClose(label) || isClose(desc));
                }
            }
            if (idOk && label.isEmpty() && n.isVisibleToUser()
                    && (n.isClickable() || sdkWeakId || hasClickableParent(n))) {
                Rect r = new Rect();
                n.getBoundsInScreen(r);
                if (r.width() >= 36 && r.width() <= 170
                        && r.height() >= 36 && r.height() <= 170
                        && rootRect.width() > 0
                        && !(isBrowser(pkg)
                            && browserCandidateBlocked(r, rootRect,
                                webRect, webIconCollectMaxPx))
                        && r.centerX() > rootRect.left + rootRect.width() * 3 / 4) {
                    iconNodes.add(n); iconRects.add(r);
                }
            }
            for (int i = 0; i < n.getChildCount(); i++) {
                AccessibilityNodeInfo c = n.getChild(i);
                if (c != null) q.add(c);
            }
        }

        // v3.42 关广告后菜单优先：不感兴趣弹窗一出现就点，
        // 不等启动页/广告卡判定排队（弹窗盖在评论页上）
        if (dislikeNode != null && adMenuEvidence > 0
                && clickDislikeMenu(dislikeNode, pkg, now, rootRect)) return;
        // 1) 启动页广告：点跳过。更正口径：跳过文字只在应用刚开启/
        // 切窗口 15 秒内（启动页广告时段）或同屏有广告标记（广告
        // 嫌疑）时才点，平时页面里的「跳过」不碰，防误点正常功能。
        boolean freshWindow = now - lastWindowMs < 15000;
        // v3.18 不点击原因补：从后台切回/热启动的启动页广告常超
        // 15 秒新鲜窗口且无广告标记，旧版不点跳过广告一直在。
        // 右上角小「跳过」（启动页典型位置）也算广告嫌疑可点；
        // 页面中间/大块的跳过仍不碰，防误点正常功能。
        boolean cornerSkip = false;
        for (AccessibilityNodeInfo sn : skipNodes) {
            if (rootRect.width() <= 0 || rootRect.height() <= 0) break;
            Rect sr = new Rect(); sn.getBoundsInScreen(sr);
            // v3.21 角落跳过放宽：右上/右下小胶囊都算启动页典型
            // 位置（不少启动页跳过在右下角，旧版只认右上漏点）
            if (sr.width() > 0 && sr.width() <= 420
                    && sr.height() > 0 && sr.height() <= 220
                    && sr.centerX() > rootRect.left + rootRect.width() * 3 / 5
                    && (sr.centerY() < rootRect.top + rootRect.height() / 3
                        || sr.centerY() > rootRect.top
                            + rootRect.height() * 3 / 4)) {
                cornerSkip = true; break;
            }
        }
        // v3.43 关闭类规则真移出启动页门槛：v3.40 注释说不受
        // 门槛限制，代码却仍在 freshWindow||广告标记||cornerSkip
        // 里面，应用内（非开屏、无广告标记）关闭永远不触发。
        // 现关闭类先于门槛执行；跳过类仍守门槛防误点。
        // v3.44 启动页不点击修复：关闭类规则先行会抢在跳过
        // 前面，启动页上命中的关闭节点点完就 return，跳过与
        // 坐标兜底整轮被跳过，广告只能等倒计时播完。启动页
        // 现场（新鲜窗口+有跳过/角落候选）先走跳过路径，
        // 关闭类规则在下方门槛内照常执行；非启动页（评论区
        // 等）关闭类仍先行，不受门槛限制。
        boolean splashCtx = freshWindow
                && (!skipNodes.isEmpty() || cornerSkip
                    || skipRuleNode != null);
        // 关闭类规则放行：不守启动页门槛，应用内评论区/弹窗
        // 关闭直接生效；启动页现场先让跳过走（下方），跳过
        // 没点掉再点关闭，不抢跳过也不被门槛拦住
        if (!splashCtx && ruleNode != null && ruleNode.isVisibleToUser()
                && !(isDislike(str(ruleNode.getText())) && adMenuEvidence == 0)) {
            Rect rb0 = new Rect(); ruleNode.getBoundsInScreen(rb0);
            String rsig0 = pkg + rb0.toShortString();
            if (!(rsig0.equals(lastRuleSig)
                    && now - lastRuleClickMs < 5000)
                    && clickNode(ruleNode, pkg, ruleNodeAction, now)) {
                lastRuleSig = rsig0; lastRuleClickMs = now;
                noteRuleHit(); return;
            }
        }
        // 跳过类守门槛：只在刚切窗口/同屏广告标记/角落典型
        // 位置时点，正常页面里的「跳过」不碰
        if (freshWindow || !adLabels.isEmpty() || cornerSkip) {
            for (AccessibilityNodeInfo sn : skipNodes)
                if (sn.isVisibleToUser()
                        && clickNode(sn, pkg, "跳过", now)) {
                    markSplashDone(pkg); return;
                }
            if (skipRuleNode != null && skipRuleNode.isVisibleToUser()) {
                Rect rb = new Rect(); skipRuleNode.getBoundsInScreen(rb);
                String rsig = pkg + rb.toShortString();
                if (!(rsig.equals(lastRuleSig) && now - lastRuleClickMs < 5000)
                        && clickNode(skipRuleNode, pkg, "跳过", now)) {
                    lastRuleSig = rsig; lastRuleClickMs = now;
                    noteRuleHit(); markSplashDone(pkg); return;
                }
            }
        }
        // 启动页现场跳过没点掉：关闭类规则兜底点，不等倒计时
        if (splashCtx && ruleNode != null && ruleNode.isVisibleToUser()
                && !(isDislike(str(ruleNode.getText())) && adMenuEvidence == 0)) {
            Rect rb1 = new Rect(); ruleNode.getBoundsInScreen(rb1);
            String rsig1 = pkg + rb1.toShortString();
            if (!(rsig1.equals(lastRuleSig)
                    && now - lastRuleClickMs < 5000)
                    && clickNode(ruleNode, pkg, ruleNodeAction, now)) {
                lastRuleSig = rsig1; lastRuleClickMs = now;
                noteRuleHit(); return;
            }
        }
        // v3.22 启动页根治兜底；v3.24 放宽过严条件堵漏；
        // v3.25 根治（真机实锤：小应用已升级、服务活着、
        // 名单含该应用，但点击记录零条跳过）：自绘启动页
        // 广告标记与跳过文字/id 都不暴露时，旧条件要求广告
        // 证据、兜底永不触发，只能等倒计时播完。现不再
        // 要求广告证据，改看页面画像：无输入框、可点节点
        // 很少（启动页只有广告+跳过，正常首页/列表页可点
        // 节点一大片）、有接近整屏大块或节点很少。自绘
        // 网页广告常自报可滚动，不拿可滚动一票否决。
        // 时机：刚开启 10 秒内；画像很强（整屏+可点极少+
        // 节点少）时热启动晚出现的启动页也兜底。右上角有
        // 小节点先点它、连小节点都没有坐标兜底（无证据且
        // 节点多时坐标不点，防文章页误点右上角菜单）。
        // 坐标兜底同一窗口最多 3 次、间隔 700ms。
        boolean adEvidence = !adLabels.isEmpty() || !skipNodes.isEmpty();
        // v3.26 画像修正（v3.25 真机仍没触发的挡点）：启动页常
        // 盖在已加载的首页之上，整棵树里可点节点一大片、还有
        // 搜索输入框，旧画像（无输入框+可点<=12）被首页拖垮；
        // 且倒计时数字节点不算角落候选、节点>=250 又禁坐标
        // 盲点，三重叠加兜底永不触发。现画像改看：有接近整屏
        // 大块 + 可见文字很少（启动页只有广告文案，首页/文章页
        // 文字一大片）+ 可点节点不过分多；输入框不再一票否决。
        boolean splashLike = (fullscreenNode && textCount <= 30
                    && clickableCount <= 40)
                || (seen < 150 && clickableCount <= 12 && editableCount == 0);
        boolean strongSplash = fullscreenNode && textCount <= 30
                && clickableCount <= 40;
        // v3.27 刚开启时段按应用切前台算，不按应用内窗口
        // 变化算：图片查看器/全屏视频在应用内打开时窗口也变、
        // 画像也像启动页，旧口径会盲点右上角误伤；切前台
        // 超过 6 秒的无证据全屏页不坐标盲点（有广告证据
        // 或认到跳过/角落节点时仍可点，那是真广告特征；
        // v3.29 窗口 12 秒收紧到 6 秒，启动页一般 3-5 秒，
        // 误触面减半）
        long fgAgeMs = pkg.equals(foregroundSincePkg)
                ? now - foregroundSinceMs : Long.MAX_VALUE;
        boolean freshSplash = freshWindow && fgAgeMs < 6000;
        // 热启动晚出现的启动页：切前台 30 秒内画像强也兜底，
        // 但无证据坐标盲点只限刚开启 6 秒内（见下方）
        boolean lateSplash = strongSplash && fgAgeMs < 30000;
        // v3.28 坐标/角落兜底前确认前台真是目标应用窗口：
        // 活动窗口是桌面/系统界面时不盲点，等下一轮
        boolean fgTarget = foregroundIsTarget(pkg);
        // v3.41 误点首页频道根因：广告消失进首页后，信息流广告
        // 标记仍算 adEvidence，坐标/角落兜底继续点右上角，
        // 点开频道编辑。兜底必须画像像启动页，单有广告标记不点。
        boolean splashDone = pkg.equals(splashDonePkg)
                && splashDoneFgMs == foregroundSinceMs;
        // v3.43 连续开屏重新武装：旧版跳过一次后 splashDone
        // 绑整个前台会话 + count=99，同包 30 秒内第二个开屏
        // 永远不兜底。现：已进过非启动页画像（首页/内容页）
        // 说明第一段广告已结束，清标记；或跳过后窗口又换了
        // 且画像仍像启动页（第二段开屏直接接上），也重新武装。
        // 首页本身 splashLike=false，重新武装不会在首页盲点。
        // v3.44 误判已跳过重新武装：点按后窗口变化（广告页
        // 自身切窗/倒计时层变化）会被误判跳过成功，兜底整轮
        // 停掉，广告还在却没人再点。广告证据/角落候选还在、
        // 画像仍像启动页且已过 2 秒，说明没真跳掉，重新武装
        // 继续兜底；首页画像不像启动页，不会盲点误伤。
        if (splashDone && (!splashLike
                || (lastWindowMs > splashDoneMs + 800
                    && now - splashDoneMs > 1200)
                || (splashLike && (adEvidence || !cornerNodes.isEmpty())
                    && now - splashDoneMs > 2000
                    && fgAgeMs < 30000))) {
            splashDone = false;
            splashDonePkg = "";
            splashDoneFgMs = -1;
            splashFallbackCount = 0;
            splashFallbackStartMs = now;
            splashFallbackPkg = pkg;
        }
        // v3.44 fallbackGate 证据分级（旧版 adEvidence 两分支
        // 同为 seen<1600 等于没分级）：有广告证据或角落倒计时/
        // 关闭候选才放宽到 1600 节点；无任何证据只在刚切前台
        // 6 秒内、画像强、节点少时坐标兜底，晚出现/节点多的
        // 无证据全屏页不盲点（防图片查看器/全屏视频误点）
        boolean cornerEvidence = false;
        for (int i = 0; i < cornerNodes.size(); i++) {
            if (Boolean.TRUE.equals(cornerDigit.get(i))
                    || (i < cornerClose.size()
                        && Boolean.TRUE.equals(cornerClose.get(i)))) {
                cornerEvidence = true; break;
            }
        }
        boolean fallbackGate = fgTarget && !isBrowser(pkg) && !splashDone
                && (freshSplash || lateSplash)
                && splashLike
                && ((adEvidence || cornerEvidence)
                    ? seen < 1600
                    : (freshSplash && strongSplash && seen < 800))
                && rootRect.width() > 0 && rootRect.height() > 0;
        if (freshWindow || splashLike || !skipNodes.isEmpty()
                || !adLabels.isEmpty()) {
            writeSplashScan(pkg, scanRootPkg, seen, adLabels.size(),
                    skipNodes.size(), cornerNodes.size(), fallbackGate,
                    visualPoint != null ? "found"
                        : splashLearnDone(pkg) ? "learn-done" : "pending",
                    fallbackGate ? "gate-open" : "gate-closed");
        }
        if (wantDump) {
            maybeDumpTree(pkg, root.getWindowId(), now, seen, textCount,
                    clickableCount, editableCount, scrollableCount,
                    fullscreenNode, adLabels.size(), skipNodes.size(),
                    cornerNodes.size(), adEvidence, splashLike,
                    strongSplash, fallbackGate, treeDump,
                    scanRootPkg, scanIdDist, fgTarget);
        }
        if (fallbackGate) {
            if (!pkg.equals(splashFallbackPkg)
                    || now - splashFallbackStartMs > 30000
                    || splashFallbackCount >= 99) {
                splashFallbackPkg = pkg;
                splashFallbackStartMs = now;
                splashFallbackCount = 0;
                splashFallbackMs = 0;
                visualPoint = null;
            }
            // v3.27 真机实锤：整屏单自绘节点、兜底触发点了
            // 3 次仍没跳掉——旧 4 点位太疏没点中胶囊。现点位
            // 带加密逐个试，次数放宽到 10、间隔 450ms（启动页
            // 只有几秒，间隔太长点位试不完）；点位只在右上
            // 胶囊带，避开广告主体，点后逐次验证窗口换没换，
            // 没换继续换下一点位
            boolean fbAllowed = splashFallbackCount < 10
                    && now - splashFallbackMs >= 200;
            if (fbAllowed) {
                // 已认到跳过节点但前面没点掉（不可见/不可点）：
                // 位置在角落典型区就手势点它中心
                // 同一节点最多试 2 次，点不掉就换坐标点位带，
                // 不在同一个无效位置上耗完整段启动页
                for (AccessibilityNodeInfo sn : skipNodes) {
                    if (splashFallbackCount >= 2) break;
                    Rect sr = new Rect(); sn.getBoundsInScreen(sr);
                    if (sr.width() > 0 && sr.width() <= 640
                            && sr.height() > 0 && sr.height() <= 300
                            && sr.centerX() > rootRect.left
                                + rootRect.width() * 3 / 5
                            && (sr.centerY() < rootRect.top
                                    + rootRect.height() / 3
                                || sr.centerY() > rootRect.top
                                    + rootRect.height() * 3 / 4)) {
                        if (tapAt(sr.centerX(), sr.centerY(), 70)) {
                            splashFallbackCount++;
                            splashFallbackMs = now;
                            lastClickMs = now;
                            Log.i(TAG, "已手势兜底点跳过节点");
                            appendFbLog("skipNode", splashFallbackCount,
                                    sr.centerX(), sr.centerY(), rootRect);
                            verifyFallback(pkg, lastWindowMs,
                                    "skipNode", splashFallbackCount,
                                    pctX(sr, rootRect), pctY(sr, rootRect));
                            scheduleRescans(pkg, 300, 800);
                            return;
                        }
                        break;
                    }
                }
                AccessibilityNodeInfo cornerBest = null;
                int cornerScore = Integer.MAX_VALUE;
                for (int i = 0; i < cornerNodes.size(); i++) {
                    Rect r = cornerRects.get(i);
                    if (r.centerX() > rootRect.left + rootRect.width() * 3 / 4
                            && r.centerY() < rootRect.top + rootRect.height() / 4
                            && r.width() <= 560 && r.height() <= 300) {
                        int score = Math.abs(r.centerX()
                                - (rootRect.left + rootRect.width() * 92 / 100))
                            + Math.abs(r.centerY()
                                - (rootRect.top + rootRect.height() * 9 / 100));
                        // v3.41 只点跳过节点防首页图标；v3.43 补
                        // 无倒计时的「关闭/×」角落节点（旧版只认
                        // 数字，这类开屏漏关）；无文字节点须有广告
                        // 证据才点。优先级：数字 > 关闭文案 > 无文字
                        boolean isDigit = Boolean.TRUE.equals(cornerDigit.get(i));
                        boolean isCloseLbl = i < cornerClose.size()
                                && Boolean.TRUE.equals(cornerClose.get(i));
                        if (!isDigit && !isCloseLbl && !adEvidence)
                            continue;
                        score -= isDigit ? 100000 : (isCloseLbl ? 50000 : 0);
                        if (score < cornerScore) {
                            cornerScore = score; cornerBest = cornerNodes.get(i);
                        }
                    }
                }
                // v3.25 右上角小节点兜底改手势点中心+窗口验证
                // 记记录（旧 clickNode 验证认跳过文字消失，
                // 无文字节点永远「消失」会记假成功）
                if (cornerBest != null && splashFallbackCount < 2) {
                    Rect cr = new Rect();
                    cornerBest.getBoundsInScreen(cr);
                    if (tapAt(cr.centerX(), cr.centerY(), 70)) {
                        splashFallbackCount++;
                        splashFallbackMs = now;
                        lastClickMs = now;
                        Log.i(TAG, "已兜底点右上角小节点");
                        appendFbLog("cornerNode", splashFallbackCount,
                                cr.centerX(), cr.centerY(), rootRect);
                        verifyFallback(pkg, lastWindowMs,
                                "cornerNode", splashFallbackCount,
                                pctX(cr, rootRect), pctY(cr, rootRect));
                        scheduleRescans(pkg, 300, 800);
                        return;
                    }
                }
                if (!adEvidence && fgAgeMs >= 6000) {
                    // 应用内全屏页（图片查看器/全屏视频）防护：
                    // 切前台已超 6 秒又无广告证据，不坐标盲点
                    // 右上角，防误点菜单/关闭；认到跳过或角落
                    // 节点时上面已点，那是真广告特征不受此限
                } else if (!splashLike && seen >= 250) {
                    // 画像不像启动页又节点多：右上角小节点已试过，
                    // 坐标盲点误点风险高，不点。画像强（整屏大块+
                    // 文字很少）时节点多也不禁盲点——v3.25 正是
                    // 被这条挡住（首页在启动页下面节点数超 250）
                } else {
                // v3.27 坐标带加密：真机整屏自绘、旧 4 点位
                // （92/9、90/6、94/12、91/15）点了没跳掉，胶囊
                // 中心不在这几个点上。现覆盖右上胶囊常见带
                // x 85~97%、y 5~16% 共 10 点逐个试，先试最常见
                // 的中上带再向四周扩；只在胶囊带内点，避开广告
                // 主体。手势 70ms（30ms 个别广告不认短触）
                // 视觉优先：有识别点先点它；没有先截一张找胶囊
                // （异步，下一轮补扫用），本轮不盲点等结果，
                // 最多等 2 次截图，之后坐标带照常兜底不拖延
                if (visualPoint != null && splashFallbackCount == 0) {
                    int vx = rootRect.left + rootRect.width() * visualPoint[0] / 100;
                    int vy = rootRect.top + rootRect.height() * visualPoint[1] / 100;
                    if (tapAt(vx, vy, 70)) {
                        splashFallbackCount++;
                        splashFallbackMs = now;
                        lastClickMs = now;
                        appendFbLog("visual " + visualPoint[0] + "%/" + visualPoint[1] + "%",
                                splashFallbackCount, vx, vy, rootRect);
                        verifyFallback(pkg, lastWindowMs, "visual",
                                splashFallbackCount, visualPoint[0], visualPoint[1]);
                        scheduleRescans(pkg, 300, 800);
                        return;
                    }
                }
                if (visualPoint == null && splashFallbackCount == 0
                        && !splashLearnDone(pkg)
                        && Build.VERSION.SDK_INT >= 30) {
                    if (visualTryFgMs != foregroundSinceMs) {
                        visualTryFgMs = foregroundSinceMs;
                        visualTryCount = 0;
                    }
                    if (visualTryCount < 2) {
                        visualTryCount++;
                        splashFallbackMs = now;
                        takeSplashScreenshot(pkg);
                        scheduleRescans(pkg, 250, 600);
                        return;
                    }
                }
                // v3.46 gate 证据：无广告/角落证据且视觉没找到
                // 胶囊时不坐标盲点（只靠画像强不算证据）
                if (!adEvidence && !cornerEvidence
                        && visualPoint == null) return;
                int[][] pts = {{92, 8}, {90, 7}, {94, 9}, {88, 8},
                        {96, 7}, {91, 11}, {93, 13}, {87, 11},
                        {95, 14}, {89, 15}, {92, 6}, {90, 10},
                        {94, 12}, {88, 13}, {96, 10}, {91, 5}};
                // 记忆点优先：上次点中的位置排第一，其邻近
                // 点（±2% 内）紧随，其余按原带序；自适应胶囊带
                int[] mem = splashPointMemory(pkg);
                if (mem != null) pts = orderPointsByMemory(pts, mem);
                int[] pt = pts[Math.min(splashFallbackCount, pts.length - 1)];
                int tx = rootRect.left + rootRect.width() * pt[0] / 100;
                int ty = rootRect.top + rootRect.height() * pt[1] / 100;
                if (tapAt(tx, ty, 70)) {
                    splashFallbackCount++;
                    splashFallbackMs = now;
                    lastClickMs = now;
                    Log.i(TAG, "已坐标兜底点跳过 " + pt[0] + "%/" + pt[1] + "%");
                    appendFbLog("coord " + pt[0] + "%/" + pt[1] + "%",
                            splashFallbackCount, tx, ty, rootRect);
                    verifyFallback(pkg, lastWindowMs,
                            "coord", splashFallbackCount, pt[0], pt[1]);
                    scheduleRescans(pkg, 300, 800);
                    return;
                }
                }
            }
        }
        // 2) 关广告菜单已弹出：点不感兴趣
        if (dislikeNode != null && adMenuEvidence > 0
                && clickDislikeMenu(dislikeNode, pkg, now, rootRect)) return;
        // 2b) v3.21 评论去广告后提示：刚点过跳过/关闭/不感兴趣
        // 10 秒内出现的「知道了」类提示按钮一并点掉，提示不挡
        // 页面；平时正常弹窗的知道了不碰（没刚点过广告不触发）
        if (promptNode != null && lastClickMs > 0
                && now - lastClickMs < 10000
                && clickNode(promptNode, pkg, "关闭提示", now)) return;
        // 3) 广告卡：有「广告」标记且附近有小关闭按钮才点关闭，
        //    没有广告标记绝不乱点页面上的关闭按钮。
        // v3.11: 多张广告卡取离广告标记最近的关闭按钮
        // v3.17 配对放宽：酷安广告卡「推广」标记在卡片底部、× 在
        // 卡片顶部，高卡两者相距常超旧上限 900px 被误判不配对。
        // 右侧小按钮（卡片右上角 × 的典型位置）放宽到整屏高度，
        // 非右侧仍限 900px 防乱点页面其它关闭按钮。
        AccessibilityNodeInfo best = null; int bestDy = Integer.MAX_VALUE;
        for (Rect lab : adLabels) for (int i = 0; i < closeNodes.size(); i++) {
            int dy = Math.abs(closeRects.get(i).centerY() - lab.centerY());
            boolean rightSide = rootRect.width() > 0 && closeRects.get(i).centerX()
                    > rootRect.left + rootRect.width() * 3 / 4;
            int limit = rightSide ? Math.max(900, rootRect.height()) : 900;
            if (dy <= limit && dy < bestDy) { bestDy = dy; best = closeNodes.get(i); }
        }
        if (best != null) { clickNode(best, pkg, "关闭广告卡", now); return; }
        // 无文字小叉：有广告标记才点，取标记上方最近的右侧小叉
        if (!adLabels.isEmpty()) {
            AccessibilityNodeInfo iconBest = null; int iconDy = Integer.MAX_VALUE;
            for (Rect lab : adLabels) for (int i = 0; i < iconNodes.size(); i++) {
                int dy = lab.centerY() - iconRects.get(i).centerY();
                if (dy >= -200 && dy <= Math.max(900, rootRect.height())
                        && Math.abs(dy) < iconDy) {
                    iconDy = Math.abs(dy); iconBest = iconNodes.get(i);
                }
            }
            if (iconBest != null && clickNode(iconBest, pkg, "关闭广告卡", now)) return;
        }
        // 4) SDK 广告关闭控件（id 实锤是广告）无标记也可点
        if (sdkClose != null && clickNode(sdkClose, pkg, "关闭广告卡", now)) return;
        // 4a) v3.39 关闭弹窗广告（与关闭应用浮层两个动作名都保留，
        // 优先级：跳过 > 关闭广告卡 > 关闭弹窗广告 > 关闭网页弹窗 >
        // 关闭应用浮层）：文案明说关闭广告/关闭弹窗的按钮，或有广告
        // 标记的对话框式页面（文字不多）右侧中部关闭叉，先按弹窗关
        if (!isBrowser(pkg)) {
            for (int i = 0; i < closeNodes.size(); i++) {
                String ct = str(closeNodes.get(i).getText())
                    + str(closeNodes.get(i).getContentDescription());
                Rect r = closeRects.get(i);
                boolean named = ct.contains("关闭广告")
                    || ct.contains("关闭弹窗");
                boolean dialogLike = !adLabels.isEmpty()
                    && textCount <= 60 && rootRect.width() > 0
                    && r.centerX() > rootRect.left
                        + rootRect.width() * 3 / 4
                    && r.centerY() > rootRect.top
                        + rootRect.height() * 3 / 20
                    && r.centerY() < rootRect.top
                        + rootRect.height() * 9 / 10;
                if ((named || dialogLike)
                        && clickNode(closeNodes.get(i), pkg,
                            "关闭弹窗广告", now)) return;
            }
        }
        // 4b) v3.29 应用内浮层叉（Young 方案）：先判定是不是
        // 正常 UI（搜索/输入清除、顶部工具栏图标已在收集时
        // 排除），不是正常 UI、且形态像浮层弹窗（整屏大块
        // 覆盖+可见文字很少+叉在右侧中部）就点，不必死等
        // 广告字样——黑屏/图片浮层广告常无广告标记。正常
        // 页面文字一大片不触发，图片查看器叉多在顶部已排除
        if (!isBrowser(pkg) && fullscreenNode && textCount <= 30
                && rootRect.width() > 0 && rootRect.height() > 0) {
            for (int i = 0; i < closeNodes.size(); i++) {
                Rect r = closeRects.get(i);
                if (r.centerX() > rootRect.left + rootRect.width() * 3 / 4
                        && r.centerY() > rootRect.top
                            + rootRect.height() * 3 / 20
                        && r.centerY() < rootRect.top
                            + rootRect.height() * 9 / 10
                        && clickNode(closeNodes.get(i), pkg,
                            "关闭应用浮层", now)) return;
            }
            for (int i = 0; i < iconNodes.size(); i++) {
                Rect r = iconRects.get(i);
                if (r.centerX() > rootRect.left + rootRect.width() * 7 / 8
                        && r.centerY() > rootRect.top
                            + rootRect.height() * 3 / 20
                        && r.centerY() < rootRect.top
                            + rootRect.height() * 9 / 10
                        && clickNode(iconNodes.get(i), pkg,
                            "关闭应用浮层", now)) return;
            }
        }
        // 4c) v3.48 应用内弹窗无文字叉补强：浮层卡片结构 +
        // 广告标记/通用关闭 id 作证据，叉须在浮层右上角；
        // 支付/登录/下载等危险文案同屏时绝不点。视觉与坐标
        // 兜底只用于开屏，应用内靠节点+规则（说明已写清）。
        if (!isBrowser(pkg) && overlayRect != null && textCount <= 80
                && !strongDangerPresent
                && (!adLabels.isEmpty() || sdkCloseWeak != null
                    || fullscreenNode)) {
            AccessibilityNodeInfo popBest = null; int popArea = Integer.MAX_VALUE;
            for (int i = 0; i < iconNodes.size(); i++) {
                Rect r = iconRects.get(i);
                if (r.centerX() > overlayRect.right - overlayRect.width() / 5
                        && r.centerX() <= overlayRect.right + 40
                        && r.centerY() >= overlayRect.top - 40
                        && r.centerY() < overlayRect.top + overlayRect.height() / 4
                        && r.width() * r.height() < popArea) {
                    popArea = r.width() * r.height(); popBest = iconNodes.get(i);
                }
            }
            if (popBest != null
                    && clickNode(popBest, pkg, "关闭弹窗广告", now)) return;
            if (sdkCloseWeak != null && !adLabels.isEmpty()
                    && clickNode(sdkCloseWeak, pkg, "关闭广告卡", now)) return;
        }
        // 5) 浏览器弹窗广告关闭叉（用户勾选了该浏览器才进这里）
        // v3.31 候选统一打分：不再「可见面积最小者胜」，按
        // 关闭文字命中/可点/右侧 1/4/下半屏/面积小/成功位置
        // 临近加分综合取最高分（见 scoreWebCandidate）
        if (isBrowser(pkg) && rootRect.height() > 0
                && rootRect.width() > 0) {
            AccessibilityNodeInfo webBest = null;
            int webBestScore = Integer.MIN_VALUE;
            int maxIconArea = webIconMaxPx * webIconMaxPx;
            // 5a) 带关闭文字/说明的右侧小叉
            for (int i = 0; i < closeNodes.size(); i++) {
                AccessibilityNodeInfo cn = closeNodes.get(i);
                Rect r = closeRects.get(i);
                boolean closeHit = isClose(str(cn.getText()))
                        || isClose(str(cn.getContentDescription()));
                if (!closeHit || r.width() <= 0 || r.height() <= 0
                        || r.width() > webIconMaxPx
                        || r.height() > webIconMaxPx
                        || r.centerX() <= rootRect.left
                            + rootRect.width() * 3 / 4
                        || r.centerY() <= rootRect.top
                            + rootRect.height() * 2 / 5) continue;
                int area = r.width() * r.height();
                int score = scoreWebCandidate(true, cn.isClickable(), r,
                        rootRect, area, maxIconArea,
                        webPosBonus(pkg, root, r));
                if (score > webBestScore) {
                    webBestScore = score; webBest = cn;
                }
            }
            // 5b) 可点无文字小控件（右侧 7/8 中下部）
            for (int i = 0; i < iconNodes.size(); i++) {
                AccessibilityNodeInfo cn = iconNodes.get(i);
                Rect r = iconRects.get(i);
                if (!cn.isVisibleToUser() || r.width() <= 0
                        || r.height() <= 0
                        || r.width() > webIconMaxPx
                        || r.height() > webIconMaxPx
                        || r.centerX() <= rootRect.left
                            + rootRect.width() * 7 / 8
                        || r.centerY() <= rootRect.top
                            + rootRect.height() * 2 / 5
                        || r.centerY() >= rootRect.top
                            + rootRect.height() * 23 / 25
                        || isBrowserChromeId(
                            cn.getViewIdResourceName(), pkg)) continue;
                boolean closeHit = isClose(str(cn.getText()))
                        || isClose(str(cn.getContentDescription()));
                int area = r.width() * r.height();
                int score = scoreWebCandidate(closeHit, true, r,
                        rootRect, area, maxIconArea,
                        webPosBonus(pkg, root, r));
                if (score > webBestScore) {
                    webBestScore = score; webBest = cn;
                }
            }
            // 5c) 不可点图片叉/短标签小节点（实时刷新最新位置）
            for (int i = 0; i < webIconNodes.size(); i++) {
                AccessibilityNodeInfo cn = webIconNodes.get(i);
                Rect r = freshBounds(cn);
                if (r == null || !cn.isVisibleToUser()) continue;
                if (r.width() < webIconMinPx
                        || r.width() > webIconCollectMaxPx
                        || r.height() < webIconMinPx
                        || r.height() > webIconCollectMaxPx
                        || r.centerX() <= rootRect.left
                            + rootRect.width() * 7 / 8
                        || r.centerY() <= rootRect.top
                            + rootRect.height() * 2 / 5
                        || r.centerY() >= rootRect.top
                            + rootRect.height() * 23 / 25) continue;
                Rect vis = visibleRect(r, rootRect);
                if (vis == null || vis.width() < webIconMinPx / 2
                        || vis.height() < webIconMinPx / 2) continue;
                boolean closeHit = isClose(str(cn.getText()))
                        || isClose(str(cn.getContentDescription()));
                int area = vis.width() * vis.height();
                int score = scoreWebCandidate(closeHit,
                        cn.isClickable(), r, rootRect, area,
                        maxIconArea, webPosBonus(pkg, root, r));
                if (score > webBestScore) {
                    webBestScore = score; webBest = cn;
                }
            }
            if (webBest != null) clickWebClose(webBest, pkg, now,
                    rootRect, density, root);
        }
    }

    // v3.17 点击失败重试：按钮刚出现还没可点/动画中点失败时，
    // 400ms 后补扫重试，同一位置最多重试 3 次防死循环。
    private String failSig = "";
    private int failCount = 0;
    private long failMs = 0;
    private void retryLater(String pkg, String sig) {
        long now = System.currentTimeMillis();
        if (!sig.equals(failSig) || now - failMs > 10000) {
            failSig = sig; failCount = 0;
        }
        failMs = now;
        if (++failCount <= 3) scheduleRescans(pkg, speed() == 2 ? 80 : speed() == 1 ? 180 : 400);
    }

    private boolean clickNode(AccessibilityNodeInfo n, String pkg,
                              String what, long now) {
        // 限速：同一按钮 2.5 秒内不重复点；每分钟最多 20 次
        Rect r = new Rect();
        n.getBoundsInScreen(r);
        // 大块区域不点防误触；跳过胶囊带倒计时常更宽，单独放宽
        // v3.42 不感兴趣是整行宽菜单（真机截图宽超 500px），
        // 旧上限直接拒点、弹窗一直留着；整行文案精确匹配才放宽
        int maxW = "跳过".equals(what) ? 640
                : ("不感兴趣".equals(what)
                    || "关闭提示".equals(what)) ? 2000 : 500;
        if (r.width() <= 0 || r.height() <= 0 || r.width() > maxW || r.height() > 300)
            return false;
        // v3.40 危险词校验覆盖全部动作（旧版只查跳过，
        // 关闭类动作点前不校验，含领取/开通等的按钮会被点）
        {
            CharSequence ct = n.getText(), cd = n.getContentDescription();
            if (actionDanger(ct == null ? "" : ct.toString(),
                    cd == null ? "" : cd.toString())) return false;
        }
        String sig = pkg + "|" + what + "|" + r.centerX() + "," + r.centerY();
        if (sig.equals(lastSig) && now - lastClickMs < repeatGuardMs()) return false;
        if (now - minuteStartMs > 60000) {
            minuteStartMs = now;
            clicksThisMinute = 0;
        }
        if (clicksThisMinute >= maxClicksPerMinute()) return false;

        // v3.17 定位校验防点偏进广告：点之前复核按钮仍可见、
        // 位置没漂移；祖先可点区域若是整张广告卡（大块）绝不点它
        // （点了就进广告），只点小按钮本身或精确手势点中心。
        if (!n.isVisibleToUser()) { retryLater(pkg, sig); return false; }
        Rect fresh = new Rect();
        n.getBoundsInScreen(fresh);
        if (Math.abs(fresh.centerX() - r.centerX()) > 24
                || Math.abs(fresh.centerY() - r.centerY()) > 24) {
            retryLater(pkg, sig); return false; // 位置漂移，等稳定再点
        }
        r = fresh;
        AccessibilityNodeInfo cur = n;
        for (int depth = 0; depth < 5 && cur != null; depth++) {
            Rect cr = new Rect();
            cur.getBoundsInScreen(cr);
            boolean smallTarget = cr.width()
                        <= ("不感兴趣".equals(what) ? 2000 : 320)
                    && cr.height() <= 320
                    && cr.contains(r.centerX(), r.centerY());
            if (smallTarget && cur.isClickable() && cur.isEnabled()
                    && cur.isVisibleToUser()) {
                boolean ok = cur.performAction(
                        AccessibilityNodeInfo.ACTION_CLICK);
                if (!ok) ok = tapAt(r.centerX(), r.centerY());
                if (!ok) { retryLater(pkg, sig); return false; }
                if (ok) {
                    lastSig = sig;
                    lastClickMs = now;
                    clicksThisMinute++;
                    Log.i(TAG, "已点" + what);
                    // v3.24 假成功堵漏：performAction 返回 true
                    // 不等于真跳过（个别广告忽略无障碍点击），
                    // 点后短时验证，没生效改手势点，不假收工
                    verifyClick(pkg, what, r.centerX(), r.centerY(), 0);
                    scheduleRescans(pkg, speed() == 2 ? 80 : 250, speed() == 2 ? 300 : 700);
                    return true;
                }
                return false;
            }
            cur = cur.getParent();
        }
        // 祖先都不可点（穿山甲等 SDK 常见）：手势点中心兜底
        if (!tapAt(r.centerX(), r.centerY())) { retryLater(pkg, sig); return false; }
        if (true) {
            lastSig = sig; lastClickMs = now; clicksThisMinute++;
            Log.i(TAG, "已手势点" + what);
            // 手势派发成功也不等于点中生效，同样短时验证重试
            verifyClick(pkg, what, r.centerX(), r.centerY(), 1);
            scheduleRescans(pkg, speed() == 2 ? 80 : 250, speed() == 2 ? 300 : 700);
            return true;
        }
        return false;
    }
    // v3.26 网页弹窗叉精准点：素材被断的黑屏弹窗卡位还在，
    // 叉在右下边缘，点偏一点就点中广告本体跳进广告页。
    // 规则：bounds 必须完整在屏内才手势点；只点节点本身
    // （绝不点祖先，祖先常是整块广告链接）；手势坐标钳制在
    // 节点 bounds 内且距屏幕边缘留安全边距，钳制后落到节点
    // 外就放弃不点；点后验证，跳页/没关掉的坐标拉黑不重试。
    static boolean boundsFullyInScreen(Rect r, Rect root) {
        return r.left >= root.left && r.top >= root.top
                && r.right <= root.right && r.bottom <= root.bottom
                && r.width() > 0 && r.height() > 0;
    }
    // 节点与屏幕的交集（可见部分）；完全在屏外返回 null。
    // v3.27 边缘叉 bounds 伸出屏幕时靠它算可见内侧落点
    static Rect visibleRect(Rect r, Rect root) {
        Rect v = new Rect(Math.max(r.left, root.left),
                Math.max(r.top, root.top),
                Math.min(r.right, root.right),
                Math.min(r.bottom, root.bottom));
        return (v.width() > 0 && v.height() > 0) ? v : null;
    }
    // 实时重读节点最新 bounds：黑屏缩框/框变大后位置尺寸都变，
    // refresh 拉最新状态再读，读不到返回 null 不拿旧位置点
    private Rect freshBounds(AccessibilityNodeInfo n) {
        try {
            if (n == null || !n.refresh()) return null;
            Rect r = new Rect(); n.getBoundsInScreen(r);
            return (r.width() > 0 && r.height() > 0) ? r : null;
        } catch (Throwable t) { return null; }
    }
    private boolean clickWebClose(AccessibilityNodeInfo n, String pkg,
            long now, Rect rootRect, float density,
            AccessibilityNodeInfo root) {
        // 点前实时复核：连读两次最新 bounds，框还在变（缩框/
        // 涨框动画中）就等下一轮补扫重新定位，稳定了才点
        Rect r = freshBounds(n);
        if (r == null || !n.isVisibleToUser()) return false;
        Rect r2 = freshBounds(n);
        if (r2 == null || !n.isVisibleToUser()) return false;
        if (!r.equals(r2)) {
            scheduleRescans(pkg, 120, 350);
            return false;
        }
        r = r2;
        // v3.31 节点签名 + 点击前窗口/根节点签名：验证按签名
        // 比对，并识别同包内跳页，避免把跳转记成关闭成功
        String clickedNodeSig = nodeSignature(n, r);
        if (webBadNode(n, r, now)) return false;
        int clickWinId = 0;
        String clickRootSig = "";
        String clickWinKey = "";
        try {
            clickWinId = root == null ? 0 : root.getWindowId();
            clickRootSig = rootNodeSignature(root);
            clickWinKey = webWinKey(pkg, root);
        } catch (Throwable ignored) { }
        // 拉黑签名带坐标+尺寸：滑动/缩框后位置或大小变了
        // 就是新签名重新评估，不会拉黑一次滑动也不关
        String sig = pkg + "|webclose|" + r.centerX() + "," + r.centerY()
                + "|" + r.width() + "x" + r.height();
        if (sig.equals(webCloseBadSig) && now - webCloseBadMs < 6000)
            return false;
        if (sig.equals(lastSig) && now - lastClickMs < repeatGuardMs())
            return false;
        int margin = Math.max(8, Math.round(8 * density));
        boolean ok = false;
        if (n.isClickable() && n.isEnabled()) {
            // 只点叉节点本身，不爬祖先（祖先可能是广告链接）
            ok = n.performAction(AccessibilityNodeInfo.ACTION_CLICK);
        }
        if (!ok) {
            // v3.27 边缘被裁不再放弃：落点取可见部分内侧——
            // 中心钳进可见交集并离屏幕边缘留安全边距，且必须
            // 仍落在叉节点 bounds 内；可见部分太小落不下才放弃
            Rect vis = visibleRect(r, rootRect);
            if (vis == null) return false;
            int cx = Math.max(vis.left + margin / 2,
                    Math.min(vis.right - margin, r.centerX()));
            int cy = Math.max(vis.top + margin / 2,
                    Math.min(vis.bottom - margin, r.centerY()));
            cx = Math.max(rootRect.left + 4,
                    Math.min(rootRect.right - 4, cx));
            cy = Math.max(rootRect.top + 4,
                    Math.min(rootRect.bottom - 4, cy));
            if (!r.contains(cx, cy) || !vis.contains(cx, cy))
                return false;
            ok = tapAt(cx, cy);
            if (!ok) return false;
            lastSig = sig; lastClickMs = now; clicksThisMinute++;
            verifyWebClose(pkg, cx, cy, r.width(), r.height(), sig,
                    clickedNodeSig, clickWinId, clickRootSig, clickWinKey);
            scheduleRescans(pkg, 650, 1100);
            return true;
        }
        lastSig = sig; lastClickMs = now; clicksThisMinute++;
        verifyWebClose(pkg, r.centerX(), r.centerY(),
                r.width(), r.height(), sig, clickedNodeSig,
                clickWinId, clickRootSig, clickWinKey);
        scheduleRescans(pkg, 650, 1100);
        return true;
    }
    // 点后验证：窗口换了/同包内跳页=未生效，记尝试记录并拉黑；
    // 按节点签名（id+text+desc+bounds）比对原叉还在=没关掉，
    // 记尝试记录；签名节点消失且未跳页=真关掉，记成功并
    // 写入位置记忆（失败不污染）
    private void verifyWebClose(final String pkg, final int cx,
            final int cy, final int w, final int h,
            final String sig, final String nodeSig,
            final int winId, final String rootSig, final String winKey) {
        ui.postDelayed(new Runnable() {
            @Override public void run() {
                try {
                    boolean jumped = !pkg.equals(foregroundPkg);
                    AccessibilityNodeInfo rr = null;
                    if (!jumped) {
                        try {
                            rr = getRootInActiveWindow();
                            if (rr != null) {
                                String rp = pkgOf(rr);
                                if (!pkg.equals(rp)) jumped = true;
                                else if (webClickWinWasActive
                                        && (rr.getWindowId() != winId
                                            || !rootNodeSignature(rr)
                                                .equals(rootSig)))
                                    jumped = true;
                            }
                        } catch (Throwable ignored) {
                        } finally {
                            if (rr != null) {
                                try { rr.recycle(); } catch (Throwable ignored) { }
                            }
                        }
                    }
                    long vnow = System.currentTimeMillis();
                    String badKey = (nodeSig == null || nodeSig.isEmpty())
                            ? sig : nodeSig;
                    if (jumped) {
                        webCloseBadSig = sig;
                        webCloseBadMs = vnow;
                        markWebBad(badKey, vnow);
                        Log.i(TAG, "网页叉点后跳页/同包内窗口变化，判为未生效并记记录");
                        recordClick("关闭网页弹窗未生效", pkg);
                        return;
                    }
                    if (webClickMaskStillPresent()) {
                        webCloseBadSig = sig;
                        webCloseBadMs = vnow;
                        markWebBad(badKey, vnow);
                        Log.i(TAG, "点后遮罩窗口/遮罩节点仍在，判为未生效");
                        recordClick("关闭网页弹窗未生效", pkg);
                        // 窗口内容变化后冷却重判，不立刻连点
                        browserContentChangedMs = vnow;
                        return;
                    }
                    if (presentSmallNodeAt(pkg, nodeSig)) {
                        webCloseBadSig = sig;
                        webCloseBadMs = vnow;
                        markWebBad(badKey, vnow);
                        Log.i(TAG, "网页叉签名节点仍在，拉黑60秒后补扫重试");
                        recordClick("关闭网页弹窗未生效", pkg);
                        scheduleRescans(pkg, 6500);
                        return;
                    }
                    recordClick("关闭网页弹窗", pkg);
                    saveWebPos(winKey, cx, cy);
                } catch (Throwable ignored) { }
            }
        }, 450);
    }
    // v3.33 验证遮罩消失：点击时记录的遮罩窗口若仍存在，
    // 或同窗遮罩节点（签名）仍在，都算没关掉
    private boolean webClickMaskStillPresent() {
        try {
            if (webClickMaskWinId != -1) {
                java.util.List<AccessibilityWindowInfo> wins = getWindows();
                if (wins != null) for (AccessibilityWindowInfo w : wins) {
                    try {
                        if (w.getId() == webClickMaskWinId) return true;
                    } catch (Throwable ignored) { }
                }
            }
            String ms = webClickMaskNodeSig;
            if (ms != null && !ms.isEmpty()) {
                AccessibilityNodeInfo root = getRootInActiveWindow();
                if (root == null) return false;
                try {
                    ArrayDeque<AccessibilityNodeInfo> q =
                            new ArrayDeque<>();
                    q.add(root);
                    int seen = 0;
                    while (!q.isEmpty() && seen < 4000) {
                        AccessibilityNodeInfo n = q.poll();
                        seen++;
                        try {
                            if (n.isVisibleToUser()) {
                                Rect r = new Rect();
                                n.getBoundsInScreen(r);
                                if (r.width() > 0 && r.height() > 0
                                        && ms.equals(nodeSignature(n, r)))
                                    return true;
                            }
                        } catch (Throwable ignored) { }
                        int cc = 0;
                        try { cc = n.getChildCount(); }
                        catch (Throwable ignored) { }
                        for (int i = 0; i < cc; i++) {
                            AccessibilityNodeInfo c = null;
                            try { c = n.getChild(i); }
                            catch (Throwable ignored) { }
                            if (c != null) q.add(c);
                        }
                    }
                    return false;
                } finally {
                    try { root.recycle(); } catch (Throwable ignored) { }
                }
            }
            return false;
        } catch (Throwable t) {
            return false;
        }
    }
    // v3.31 按节点签名比对原叉是否还在（不再按 60px 内任意
    // 小节点算还在，避免误判没关掉→拉黑）
    private boolean presentSmallNodeAt(String pkg, String nodeSig) {
        if (nodeSig == null || nodeSig.isEmpty()) return false;
        AccessibilityNodeInfo root = getRootInActiveWindow();
        if (root == null) return false;
        try {
            CharSequence rp = root.getPackageName();
            if (rp == null || !pkg.equals(rp.toString())) return false;
            ArrayDeque<AccessibilityNodeInfo> q = new ArrayDeque<>();
            q.add(root);
            int seen = 0;
            while (!q.isEmpty() && seen < 4000) {
                AccessibilityNodeInfo n = q.poll(); seen++;
                if (n.isVisibleToUser()) {
                    Rect r = new Rect(); n.getBoundsInScreen(r);
                    if (r.width() > 0 && r.height() > 0
                            && nodeSig.equals(nodeSignature(n, r)))
                        return true;
                }
                for (int i = 0; i < n.getChildCount(); i++) {
                    AccessibilityNodeInfo c = n.getChild(i);
                    if (c != null) q.add(c);
                }
            }
            return false;
        } catch (Throwable t) {
            return false;
        } finally {
            try { root.recycle(); } catch (Throwable ignored) { }
        }
    }
    // 节点签名：id + text + desc + bounds
    static String nodeSignature(AccessibilityNodeInfo n, Rect r) {
        String vid = "";
        try { vid = n.getViewIdResourceName(); } catch (Throwable ignored) { }
        if (vid == null) vid = "";
        return vid + "|" + str(n.getText()) + "|"
                + str(n.getContentDescription()) + "|"
                + r.left + "," + r.top + "," + r.right + "," + r.bottom;
    }
    static String rootNodeSignature(AccessibilityNodeInfo root) {
        if (root == null) return "";
        Rect r = new Rect();
        root.getBoundsInScreen(r);
        return nodeSignature(root, r);
    }
    // v3.31 浏览器候选打分：关闭文字 +40、可点 +20、右 1/4 +15、
    // 下半屏 +10、面积小加一点、成功位置临近 +25
    static int scoreWebCandidate(boolean closeHit, boolean clickable,
            Rect r, Rect root, int area, int maxIconArea, int posBonus) {
        int score = 0;
        if (closeHit) score += 40;
        if (clickable) score += 20;
        if (root != null && root.width() > 0
                && r.centerX() > root.left + root.width() * 3 / 4)
            score += 15;
        if (root != null && root.height() > 0
                && r.centerY() > root.top + root.height() / 2)
            score += 10;
        int unit = Math.max(1, maxIconArea);
        if (area <= unit / 4) score += 6;
        else if (area <= unit) score += 3;
        else score += 1;
        score += posBonus;
        return score;
    }
    // 位置记忆键：包名 + 窗口类型隔离
    private String webWinKey(String pkg, AccessibilityNodeInfo root) {
        int wt = 0;
        try {
            AccessibilityWindowInfo wi =
                    root == null ? null : root.getWindow();
            if (wi != null) wt = wi.getType();
        } catch (Throwable ignored) { }
        return pkg + "|" + wt;
    }
    private int webPosBonus(String pkg, AccessibilityNodeInfo root, Rect r) {
        try {
            String key = webWinKey(pkg, root);
            long[] m = webClosePosMem.get(key);
            if (m == null) return 0;
            long now = System.currentTimeMillis();
            if (now - m[2] > WEB_POS_TTL_MS) {
                webClosePosMem.remove(key);
                return 0;
            }
            if (Math.abs(r.centerX() - m[0]) <= 64
                    && Math.abs(r.centerY() - m[1]) <= 64) return 25;
        } catch (Throwable ignored) { }
        return 0;
    }
    private void saveWebPos(String key, int x, int y) {
        if (key == null || key.isEmpty()) return;
        webClosePosMem.put(key, new long[]{x, y,
                System.currentTimeMillis()});
    }
    // v3.24 点后验证：300ms 后看目标还在不在（同位置同类
    // 可见节点还在=没生效，窗口已换/节点消失=生效）。
    // stage0=无障碍点击后，没生效改手势点中心再验；
    // stage1=手势后，还在就再手势一次并补扫，不无限循环。
    // 点击记录验证后才落盘，不记假成功。
    private void verifyClick(final String pkg, final String what,
                             final int cx, final int cy, final int stage) {
        ui.postDelayed(new Runnable() {
            @Override public void run() {
                try {
                    if (!stillPresent(pkg, what, cx, cy)) {
                        recordClick(what, pkg);
                        return;
                    }
                    Log.i(TAG, "点击未生效，手势兜底：" + what);
                    tapAt(cx, cy);
                    lastClickMs = System.currentTimeMillis();
                    if (stage == 0) {
                        verifyClick(pkg, what, cx, cy, 1);
                    } else {
                        // v3.25 手势后目标还在=没生效，不记点击
                        // 记录（旧版照记假成功，自动判定会拿它
                        // 误拦正常域名）；只补扫等下一轮再试
                        Log.i(TAG, "点击仍未生效，不记记录：" + what);
                        // v3.44 点跳过没生效就清已跳过标记，
                        // 让坐标兜底接上，不假收工等倒计时
                        if ("跳过".equals(what)
                                && pkg.equals(splashDonePkg)) {
                            splashDonePkg = "";
                            splashDoneFgMs = -1;
                            splashFallbackCount = 0;
                        }
                        scheduleRescans(pkg, 300, 800);
                    }
                } catch (Throwable ignored) {
                    // 验证过程异常=生效与否未知，同样不记假成功
                }
            }
        }, 300);
    }
    // v3.25 兜底点按的记录验证：坐标/节点兜底没有明确目标
    // 可验消失，只认窗口真换了（广告页跳走）才记点击记录；
    // 窗口没换不记，防无广告时误点也记成功去误拦域名。
    // v3.45 视觉识别：无障碍截图（API30+），只在名单应用
    // 开屏 fallbackGate 内调用。分析右上区域深色胶囊：
    // 网格化找最大深色连通块，尺寸像跳过胶囊（宽 6~28%、
    // 高 1~6% 屏、密度高）才认，中心存 visualPoint。
    // 截图不落盘、不上传，分析完即回收。
    private void takeSplashScreenshot(final String pkg) {
        try {
            takeScreenshot(android.view.Display.DEFAULT_DISPLAY,
                new java.util.concurrent.Executor() {
                    public void execute(Runnable r) { r.run(); }
                },
                new TakeScreenshotCallback() {
                    public void onSuccess(ScreenshotResult result) {
                        try {
                            Bitmap bmp = Bitmap.wrapHardwareBuffer(
                                result.getHardwareBuffer(),
                                result.getColorSpace());
                            if (bmp != null) {
                                Bitmap sw = bmp.copy(
                                    Bitmap.Config.ARGB_8888, false);
                                bmp.recycle();
                                if (sw != null) {
                                    int[] pt = findCapsule(sw);
                                    sw.recycle();
                                    if (pt != null) visualPoint = pt;
                                }
                            }
                        } catch (Throwable t) { }
                        try { result.getHardwareBuffer().close(); }
                        catch (Throwable t) { }
                    }
                    public void onFailure(int errorCode) { }
                });
        } catch (Throwable t) { }
    }

    static int[] findCapsule(Bitmap bmp) {
        int w = bmp.getWidth(), h = bmp.getHeight();
        if (w <= 0 || h <= 0) return null;
        int x0 = w * 68 / 100, x1 = w - 4;
        int y0 = h * 3 / 100, y1 = h * 18 / 100;
        int step = Math.max(4, w / 360);
        int gw = (x1 - x0) / step, gh = (y1 - y0) / step;
        if (gw < 8 || gh < 4) return null;
        boolean[][] dark = new boolean[gh][gw];
        boolean[][] light = new boolean[gh][gw];
        for (int gy = 0; gy < gh; gy++) for (int gx = 0; gx < gw; gx++) {
            int px = bmp.getPixel(x0 + gx * step, y0 + gy * step);
            int r = (px >> 16) & 0xff, g = (px >> 8) & 0xff, b = px & 0xff;
            int lum = (r * 3 + g * 6 + b) / 10;
            dark[gy][gx] = lum < 95;
            light[gy][gx] = lum > 170;
        }
        boolean[][] seen = new boolean[gh][gw];
        int[] best = null; int bestArea = 0;
        int[][] dirs = {{1,0},{-1,0},{0,1},{0,-1}};
        for (int gy = 0; gy < gh; gy++) for (int gx = 0; gx < gw; gx++) {
            if (!dark[gy][gx] || seen[gy][gx]) continue;
            java.util.ArrayDeque<int[]> q = new java.util.ArrayDeque<>();
            q.add(new int[]{gx, gy}); seen[gy][gx] = true;
            int area = 0, minX = gx, maxX = gx, minY = gy, maxY = gy;
            while (!q.isEmpty()) {
                int[] c = q.poll(); area++;
                minX = Math.min(minX, c[0]); maxX = Math.max(maxX, c[0]);
                minY = Math.min(minY, c[1]); maxY = Math.max(maxY, c[1]);
                for (int[] d : dirs) {
                    int nx = c[0] + d[0], ny = c[1] + d[1];
                    if (nx >= 0 && nx < gw && ny >= 0 && ny < gh
                            && dark[ny][nx] && !seen[ny][nx]) {
                        seen[ny][nx] = true; q.add(new int[]{nx, ny});
                    }
                }
            }
            int bw = (maxX - minX + 1) * step, bh = (maxY - minY + 1) * step;
            double density = (double) area
                / ((maxX - minX + 1) * (maxY - minY + 1));
            // v3.46 视觉文字验证：胶囊内须有白色文字亮点
            // （跳过/倒计时笔画），纯深色块不认，防误点图片
            int lightIn = 0;
            for (int yy = minY; yy <= maxY; yy++)
                for (int xx = minX; xx <= maxX; xx++)
                    if (light[yy][xx]) lightIn++;
            double lightRatio = (double) lightIn
                / ((maxX - minX + 1) * (maxY - minY + 1));
            if (bw >= w * 6 / 100 && bw <= w * 28 / 100
                    && bh >= h / 100 && bh <= h * 6 / 100
                    && bw > bh * 2 && density > 0.55
                    && lightRatio > 0.02 && lightRatio < 0.5
                    && area > bestArea) {
                bestArea = area;
                best = new int[]{
                    (x0 + (minX + maxX + 1) * step / 2) * 100 / w,
                    (y0 + (minY + maxY + 1) * step / 2) * 100 / h};
            }
        }
        return best;
    }

    // v3.48 上次开屏扫描落盘 splash_scan.txt（脱敏，只记计数与结果）
    private void writeSplashScan(String pkg, String rootPkg, int seen,
            int adLabelCount, int skipCount, int cornerCount,
            boolean gate, String visual, String result) {
        try {
            lastSplashScan = "time=" + System.currentTimeMillis()
                + " pkg=" + pkg + " rootPkg=" + rootPkg
                + " seen=" + seen + " adLabels=" + adLabelCount
                + " skipNodes=" + skipCount + " cornerNodes=" + cornerCount
                + " fallbackGate=" + (gate ? 1 : 0)
                + " visual=" + visual + " result=" + result;
            FileOutputStream o = new FileOutputStream(
                    new File(floatDir(), "splash_scan.txt"));
            o.write((lastSplashScan + "\n").getBytes("UTF-8"));
            o.close();
        } catch (Throwable ignored) { }
    }
    private void updateSplashScanResult(String result) {
        if (lastSplashScan == null || lastSplashScan.isEmpty()) return;
        try {
            String base = lastSplashScan.replaceAll(" result=.*$", "");
            lastSplashScan = base + " result=" + result
                + " resultTime=" + System.currentTimeMillis();
            FileOutputStream o = new FileOutputStream(
                    new File(floatDir(), "splash_scan.txt"));
            o.write((lastSplashScan + "\n").getBytes("UTF-8"));
            o.close();
        } catch (Throwable ignored) { }
    }
    private void verifyFallback(final String pkg, final long tapWindowMs,
            final String kind, final int count,
            final int xp, final int yp) {
        ui.postDelayed(new Runnable() {
            @Override public void run() {
                boolean changed = lastWindowMs != tapWindowMs
                        || !pkg.equals(foregroundPkg);
                // v3.27 每次兜底点位的结果都追加进 splash_tree，
                // 真机一次看清哪个点位点中/全部落空
                appendFbResult(kind, count, changed);
                updateSplashScanResult(changed
                    ? "clicked-ok:" + kind : "clicked-fail:" + kind);
                if (changed) {
                    // v3.41 已跳过：本轮启动页兜底立即停，
                    // 防广告消失后继续点首页右上角误开频道等
                    markSplashDone(pkg);
                    // v3.46 验证成功：坐标/节点位置与记忆不一致
                    // 就修正为本次点中位置，累计 5 次停视觉
                    saveSplashPoint(pkg, xp, yp);
                    recordClick("跳过", pkg);
                } else {
                    Log.i(TAG, "兜底点后窗口未换，不记记录，换下一点位");
                }
            }
        }, 500);
    }
    // 点位按记忆排序：记忆点第一、邻近点（曼哈顿距离<=4）
    // 按距离排、其余保持原带序；记忆点不在带内也插入第一
    static int[][] orderPointsByMemory(int[][] pts, int[] mem) {
        java.util.List<int[]> out = new java.util.ArrayList<>();
        out.add(new int[]{mem[0], mem[1]});
        java.util.List<int[]> near = new java.util.ArrayList<>();
        java.util.List<int[]> rest = new java.util.ArrayList<>();
        for (int[] p : pts) {
            if (p[0] == mem[0] && p[1] == mem[1]) continue;
            int d = Math.abs(p[0] - mem[0]) + Math.abs(p[1] - mem[1]);
            if (d <= 4) near.add(p); else rest.add(p);
        }
        // 插入排序按距记忆点远近（不用 lambda，旧 d8 不支持）
        for (int i = 1; i < near.size(); i++) {
            int[] cur = near.get(i);
            int dc = Math.abs(cur[0] - mem[0]) + Math.abs(cur[1] - mem[1]);
            int j = i - 1;
            while (j >= 0 && Math.abs(near.get(j)[0] - mem[0])
                    + Math.abs(near.get(j)[1] - mem[1]) > dc) {
                near.set(j + 1, near.get(j)); j--;
            }
            near.set(j + 1, cur);
        }
        out.addAll(near); out.addAll(rest);
        return out.toArray(new int[0][]);
    }
    private int pctX(Rect r, Rect root) {
        return root.width() > 0
            ? (r.centerX() - root.left) * 100 / root.width() : -1;
    }
    private int pctY(Rect r, Rect root) {
        return root.height() > 0
            ? (r.centerY() - root.top) * 100 / root.height() : -1;
    }
    // v3.46 学习状态存 splash_points.txt：首行 #vc=<小应用版本>
    // 其后 pkg x y ok done（旧三字段兼容，ok/done 缺省 0）
    // v3.48 模块升级重置学习：版本不一致（含旧文件无版本头）时
    // ok/done 清零、坐标只作参考不再可信，升级后前几次开屏
    // 重新视觉验证，不因学满 5 次停截图后坐标失效而漏跳。
    // 名单关开重置（resetSplashLearn）保持不变。
    private int currentVc() {
        try {
            return getPackageManager()
                .getPackageInfo(getPackageName(), 0).versionCode;
        } catch (Throwable t) { return 0; }
    }
    private void loadSplashLearn() {
        if (splashLearn != null) return;
        splashLearn = new java.util.HashMap<>();
        splashPointMem = new java.util.HashMap<>();
        int fileVc = -1;
        try {
            for (String line : readFile("splash_points.txt").split("\n")) {
                String t = line.trim();
                if (t.startsWith("#vc=")) {
                    try { fileVc = Integer.parseInt(t.substring(4).trim()); }
                    catch (Throwable ignored) { }
                    continue;
                }
                String[] f = t.split(" ");
                if (f.length >= 3) {
                    int x = Integer.parseInt(f[1]);
                    int y = Integer.parseInt(f[2]);
                    int ok = f.length >= 4 ? Integer.parseInt(f[3]) : 0;
                    int done = f.length >= 5 ? Integer.parseInt(f[4]) : 0;
                    if (x >= 80 && x <= 99 && y >= 2 && y <= 25) {
                        splashLearn.put(f[0],
                            new int[]{x, y, ok, done});
                        splashPointMem.put(f[0], new int[]{x, y});
                    }
                }
            }
        } catch (Throwable t) { }
        int vc = currentVc();
        if (vc > 0 && fileVc != vc && !splashLearn.isEmpty()) {
            for (int[] v : splashLearn.values()) { v[2] = 0; v[3] = 0; }
            visualPoint = null;
            writeSplashLearn();
            Log.i(TAG, "模块升级重置视觉学习计数，重新视觉验证");
        }
    }
    private boolean splashLearnDone(String pkg) {
        loadSplashLearn();
        int[] v = splashLearn.get(pkg);
        return v != null && v[3] == 1;
    }
    private void resetSplashLearn(String pkg) {
        loadSplashLearn();
        splashLearn.remove(pkg);
        if (splashPointMem != null) splashPointMem.remove(pkg);
        visualPoint = null;
        writeSplashLearn();
        Log.i(TAG, "名单关开重置视觉学习：" + pkg);
    }
    private void writeSplashLearn() {
        try {
            StringBuilder sb = new StringBuilder();
            sb.append("#vc=").append(currentVc()).append('\n');
            for (java.util.Map.Entry<String, int[]> e
                    : splashLearn.entrySet()) {
                int[] v = e.getValue();
                sb.append(e.getKey()).append(' ').append(v[0])
                  .append(' ').append(v[1]).append(' ').append(v[2])
                  .append(' ').append(v[3]).append('\n');
                if (sb.length() > 8192) break;
            }
            FileOutputStream o = new FileOutputStream(
                    new File(floatDir(), "splash_points.txt"));
            o.write(sb.toString().getBytes("UTF-8"));
            o.close();
        } catch (Throwable ignored) { }
    }
    private int[] splashPointMemory(String pkg) {
        loadSplashLearn();
        return splashPointMem == null ? null : splashPointMem.get(pkg);
    }
    private void saveSplashPoint(String pkg, int xp, int yp) {
        loadSplashLearn();
        int[] v = splashLearn.get(pkg);
        if (v == null) v = new int[]{0, 0, 0, 0};
        if (xp >= 80 && xp <= 99 && yp >= 2 && yp <= 25) {
            // 位置不一致修正为本次验证点中的位置
            v[0] = xp; v[1] = yp;
            splashPointMem.put(pkg, new int[]{xp, yp});
        }
        if (v[2] < 5) v[2]++;
        if (v[2] >= 5) v[3] = 1; // 5 次成功取消视觉验证
        if (v[0] > 0) {
            splashLearn.put(pkg, v);
            writeSplashLearn();
        }
    }
    // 兜底点位流水追加 splash_tree.txt（只记点位/坐标/结果，
    // 无页面内容）；maybeDumpTree 覆盖写新帧时流水随之刷新
    private void appendFbLog(String kind, int count, int x, int y,
            Rect rootRect) {
        try {
            int xp = rootRect.width() > 0
                    ? (x - rootRect.left) * 100 / rootRect.width() : -1;
            int yp = rootRect.height() > 0
                    ? (y - rootRect.top) * 100 / rootRect.height() : -1;
            java.io.FileOutputStream o = new java.io.FileOutputStream(
                    new File(floatDir(), "splash_tree.txt"), true);
            o.write(("fbTap n=" + count + " kind=" + kind
                    + " x=" + x + " y=" + y
                    + " xp=" + xp + " yp=" + yp + "\n")
                    .getBytes("UTF-8"));
            o.close();
        } catch (Throwable ignored) { }
    }
    private void appendFbResult(String kind, int count, boolean changed) {
        try {
            java.io.FileOutputStream o = new java.io.FileOutputStream(
                    new File(floatDir(), "splash_tree.txt"), true);
            o.write(("fbResult n=" + count + " kind=" + kind
                    + " windowChanged=" + (changed ? 1 : 0) + "\n")
                    .getBytes("UTF-8"));
            o.close();
        } catch (Throwable ignored) { }
    }
    private boolean stillPresent(String pkg, String what, int cx, int cy) {
        AccessibilityNodeInfo root = getRootInActiveWindow();
        if (root == null) return false;
        try {
            CharSequence rp = root.getPackageName();
            if (rp == null || !pkg.equals(rp.toString())) return false;
            ArrayDeque<AccessibilityNodeInfo> q = new ArrayDeque<>();
            q.add(root);
            int seen = 0;
            int bfsCap = isBrowser(pkg) ? 4000 : 1600;
            while (!q.isEmpty() && seen < bfsCap) {
                AccessibilityNodeInfo n = q.poll();
                seen++;
                if (n.isVisibleToUser()) {
                    String text = str(n.getText());
                    String desc = str(n.getContentDescription());
                    String label = !text.isEmpty() ? text : desc;
                    boolean match = "跳过".equals(what)
                            ? (isSkip(label) || isSkip(desc))
                            : "不感兴趣".equals(what) ? isDislike(label)
                            : "关闭提示".equals(what)
                                ? isPromptDismiss(label)
                                : (isClose(text) || isClose(desc));
                    if (match) {
                        Rect r = new Rect(); n.getBoundsInScreen(r);
                        int maxW2 = "不感兴趣".equals(what) ? 2000 : 640;
                        if (r.width() > 0 && r.width() <= maxW2
                                && r.height() > 0 && r.height() <= 300
                                && r.contains(cx, cy)) return true;
                    }
                }
                for (int i = 0; i < n.getChildCount(); i++) {
                    AccessibilityNodeInfo c = n.getChild(i);
                    if (c != null) q.add(c);
                }
            }
            return false;
        } catch (Throwable t) {
            return false;
        } finally {
            try { root.recycle(); } catch (Throwable ignored) { }
        }
    }
    // v3.26 倒计时数字（「3」「3s」「3秒」）是跳过胶囊强特征
    static boolean isCountdownDigit(String s) {
        if (s == null) return false;
        String t = norm(s);
        return t.matches("[0-9]{1,2}") || t.matches("[0-9]{1,2}[sS秒]");
    }
    // 节点树摘要脱敏：短标签保留（跳过/广告/数字定因要用），
    // 长文字只记长度，不把正文/聊天内容落盘带出
    static String maskLabel(String s) {
        if (s == null || s.isEmpty()) return "''";
        String t = s.replace('\n', ' ').replace('\r', ' ');
        if (t.length() <= 12) return "'" + t + "'";
        return "'<len:" + t.length() + ">'";
    }
    // v3.26 启动页时段节点树摘要落盘（本机外部目录
    // splash_tree.txt，覆盖写、限量；诊断带出后一次定因：
    // 跳过节点到底有没有、画像指标卡在哪一条）
    private void maybeDumpTree(String pkg, int windowId, long now,
            int seen, int textCount, int clickableCount,
            int editableCount, int scrollableCount,
            boolean fullscreenNode, int adLabelCount, int skipCount,
            int cornerCount, boolean adEvidence, boolean splashLike,
            boolean strongSplash, boolean fallbackGate,
            StringBuilder treeDump, String rootPkg, String idDist,
            boolean fgTarget) {
        try {
            boolean browser = isBrowser(pkg);
            String sig = pkg + "|" + windowId + "|" + lastWindowMs;
            if (browser) {
                // v3.33 多窗口诊断：顺带更新 browser_windows.txt
                maybeDumpBrowserWindows(pkg, now);
                // 浏览器节点变化快：按时间节流采样，覆盖写 browser_tree.txt
                if (now - browserDumpMs < 3000) return;
                browserDumpSig = sig;
                browserDumpMs = now;
            } else {
                // v3.35 只保留启动页时段帧：首页/信息流帧不覆盖，
                // 诊断看到的才是开屏识别现场
                if (!splashLike && !adEvidence && skipCount == 0
                        && now - lastWindowMs > 6000) return;
                if (sig.equals(splashDumpSig) && now - splashDumpMs < 1500)
                    return;
                splashDumpSig = sig;
                splashDumpMs = now;
            }
            StringBuilder out = new StringBuilder();
            out.append("time=").append(now).append(" pkg=").append(pkg)
                .append(" rootPkg=").append(rootPkg)
                .append(" ").append(idDist)
                .append(" fgTarget=").append(fgTarget ? 1 : 0)
                .append(" window=").append(windowId)
                .append(" ageMs=").append(now - lastWindowMs)
                .append(" seen=").append(seen)
                .append(" text=").append(textCount)
                .append(" clickable=").append(clickableCount)
                .append(" editable=").append(editableCount)
                .append(" scrollable=").append(scrollableCount)
                .append(" fullscreen=").append(fullscreenNode ? 1 : 0)
                .append(" adLabels=").append(adLabelCount)
                .append(" skipNodes=").append(skipCount)
                .append(" cornerNodes=").append(cornerCount)
                .append(" adEvidence=").append(adEvidence ? 1 : 0)
                .append(" splashLike=").append(splashLike ? 1 : 0)
                .append(" strongSplash=").append(strongSplash ? 1 : 0)
                .append(" fallbackGate=").append(fallbackGate ? 1 : 0)
                .append(" fbCount=").append(splashFallbackCount)
                .append('\n').append(treeDump);
            if (out.length() > 65536) out.setLength(65536);
            FileOutputStream o = new FileOutputStream(
                    new File(floatDir(), browser
                            ? "browser_tree.txt" : "splash_tree.txt"));
            o.write(out.toString().getBytes("UTF-8"));
            o.close();
        } catch (Throwable ignored) { }
    }
    // v3.32 同一毫秒内同一动作+同一包名只落一条（多处校验回调会撞）
    private String clickRecWhat = null, clickRecPkg = null;
    private long clickRecMs = 0;
    private static final long CLICK_DEDUP_MS = 800;
    private synchronized void recordClick(String what, String pkg) {
        // 点击记录落盘，诊断可查自动跳过/关闭到底点没点
        try {
            long now = System.currentTimeMillis();
            if (what != null && what.equals(clickRecWhat)
                    && pkg != null && pkg.equals(clickRecPkg)
                    && now - clickRecMs >= 0 && now - clickRecMs <= CLICK_DEDUP_MS)
                return;
            clickRecWhat = what; clickRecPkg = pkg; clickRecMs = now;
            if ("跳过".equals(what)) updateSplashScanResult("clicked-ok:node");
            java.io.FileOutputStream o = new java.io.FileOutputStream(
                    new File(floatDir(), "a11y_clicks.txt"), true);
            o.write((now + " " + what + " " + pkg + "\n")
                    .getBytes("UTF-8"));
            o.close();
        } catch (Throwable ignored) { }
    }
    private boolean tapAt(int x, int y) { return tapAt(x, y, 30); }
    // v3.27 启动页兜底手势加长到 70ms：30ms 短触个别自绘
    // 广告不认（手动点按通常 60ms 以上），70ms 仍远低于
    // 长按阈值不会触发长按菜单；普通点击保持 30ms 不变
    private boolean tapAt(int x, int y, long durMs) {
        try {
            Path path = new Path(); path.moveTo(x, y);
            GestureDescription g = new GestureDescription.Builder()
                .addStroke(new GestureDescription.StrokeDescription(
                        path, 0, durMs))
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

    // v3.17 文字识别跳过（轻校验）：先归一化（全角转半角、去标点
    // 空格），再认跳过类文案变体；带倒计时/括号都算，如
    // 「跳过 3」「(3)跳过」「点击跳过广告」「Skip Ad」。
    // 轻校验：长度上限 + 绝不点字样过滤，防把正文里的跳过误点。
    static String norm(String s) {
        if (s == null) return "";
        StringBuilder b = new StringBuilder();
        for (char c : s.toCharArray()) {
            if (c >= '！' && c <= '～') c = (char) (c - 0xFEE0);
            if (c == '　') c = ' ';
            if (c == '×' || c == '✕') c = 'x';
            b.append(c);
        }
        // v3.40 归一化补标点：中英文标点全去掉，文案与规则
        // 关键词同一口径（「跳过！」「Close.」都能认）
        return b.toString().toLowerCase()
            .replaceAll("[\\s\\p{Punct}，。、？！：；·…—「」『』【】《》〈〉“”‘’]", "");
    }
    static boolean isSkip(String s) {
        if (s.isEmpty() || s.length() > 24 || never(s)) return false;
        String t = norm(s).replaceAll("[0-9秒sS]", "");
        String low = norm(s).toLowerCase();
        // v3.21 补倒计时文案：「3秒后跳过」「倒计时3秒跳过」旧版认不出
        if (t.equals("跳过") || t.equals("跳过广告") || t.equals("点击跳过")
                || t.equals("点击跳过广告") || t.equals("跳过此广告")
                || t.equals("后跳过") || t.equals("秒后跳过")
                || t.equals("倒计时跳过") || t.equals("倒计时后跳过")
                || t.equals("跳过倒计时")
                || low.equals("skip") || low.equals("skipad")
                || low.equals("skipads") || low.matches("skip[0-9]*"))
            return true;
        // v3.22 放宽：短文案里带「跳过」就算（如「广告5s·跳过」
        // 「跳过广告5秒后关闭」），整句正文（带句号逗号）不算；
        // 点不点仍受新鲜窗口/广告标记/角落位置三重校验
        // v3.40 收窄过宽词：不再「含跳过就算」，只认跳过在
        // 首尾的短文案（广告跳过/跳过广告5秒等），正文不误点
        String nn = norm(s);
        if (s.length() <= 16 && (nn.startsWith("跳过")
                || nn.endsWith("跳过") || nn.contains("跳过广告")
                || nn.contains("点击跳过") || nn.contains("摇一摇跳过")
                || nn.contains("跳过摇一摇")))
            return true;
        return low.length() <= 16 && (low.startsWith("skip")
                || low.endsWith("skip") || low.contains("skipad"));
    }

    // v3.21 关广告后提示的关闭文案（只在刚点过广告时点，见 scan）
    static boolean isPromptDismiss(String s) {
        if (s.isEmpty() || s.length() > 10 || never(s)) return false;
        String t = norm(s);
        // v3.40 去掉「好的/ok」通用词，防误点正常弹窗
        return t.equals("知道了") || t.equals("我知道了")
                || t.equals("了解了")
                || t.equals("关闭提示") || t.equals("不再提示")
                || t.equalsIgnoreCase("gotit");
    }

    // 不感兴趣菜单项
    static boolean isDislike(String s) {
        if (s.isEmpty() || s.length() > 12 || never(s)) return false;
        String t = norm(s);
        return t.equals("不感兴趣") || t.equals("关闭此广告")
                || t.equals("不喜欢此广告") || t.equals("减少此类广告")
                || t.equals("屏蔽此广告");
    }

    // v3.47 摇一摇广告特征：开屏摇一摇/扭一扭/滑动跳转文案
    // 本身就是广告证据（正常摇一摇功能页不会带跳转/查看/广告
    // 字样，且只在名单应用前台、配合跳过按钮才点，不点摇一摇
    // 区域本身）。认到后同屏跳过胶囊按广告标记放行点击。
    static boolean isShakeAdLabel(String s) {
        if (s == null || s.isEmpty() || s.length() > 40) return false;
        String t = norm(s);
        boolean shake = t.contains("摇一摇") || t.contains("摇动手机")
            || t.contains("扭一扭") || t.contains("滑动查看")
            || t.contains("上滑查看") || t.contains("点击查看详情");
        if (!shake) return false;
        return t.contains("广告") || t.contains("跳转")
            || t.contains("查看") || t.contains("详情")
            || t.contains("打开") || t.contains("摇一摇");
    }

    // 广告标记：卡片上的小「广告/推广」字样
    static boolean isAdLabel(String s) {
        String t = norm(s);
        return t.equals("广告") || t.equals("推广") || t.equals("广告信息")
                || t.equals("推广信息") || t.equals("广告推荐")
                || t.equals("广告内容") || t.equals("推广内容")
                || t.equals("商业推广") || t.equals("赞助广告")
                || t.equals("赞助") || t.equals("赞助内容")
                || t.equalsIgnoreCase("ad") || t.equalsIgnoreCase("sponsored")
                || t.equalsIgnoreCase("promoted");
    }

    // v3.48 广告菜单证据：关广告菜单特有行，正常内容菜单没有
    static boolean isAdMenuLabel(String s) {
        if (s == null || s.isEmpty() || s.length() > 16) return false;
        String t = norm(s);
        return t.equals("无法关闭") || t.equals("举报广告")
                || t.equals("诱导点击") || t.equals("疑似抄袭")
                || t.equals("低俗色情") || t.equals("违法违规")
                || t.equals("虚假欺诈") || t.equals("关闭此广告")
                || t.equals("屏蔽此广告") || t.equals("广告反馈")
                || t.equals("为什么看到此广告");
    }
    private boolean hasClickableParent(AccessibilityNodeInfo n) {
        AccessibilityNodeInfo cur = n == null ? null : n.getParent();
        for (int d = 0; d < 2 && cur != null; d++) {
            if (cur.isClickable() && cur.isEnabled() && cur.isVisibleToUser())
                return true;
            cur = cur.getParent();
        }
        return false;
    }
    // v3.48 不感兴趣整行点击：文字节点不可点时点整行父节点/
    // 行中心；须广告菜单证据（调用方已校验），点后验证菜单
    // 消失才记成功，失败同菜单冷却 60 秒不重复乱点。
    private boolean clickDislikeMenu(AccessibilityNodeInfo n, String pkg,
            long now, Rect rootRect) {
        Rect tr = new Rect(); n.getBoundsInScreen(tr);
        if (tr.width() <= 0 || tr.height() <= 0 || !n.isVisibleToUser())
            return false;
        if (actionDanger(str(n.getText()), str(n.getContentDescription())))
            return false;
        // 找整行：祖先中宽度占屏四成以上、高度像菜单行、含文字中心
        AccessibilityNodeInfo row = null; Rect rowRect = null;
        AccessibilityNodeInfo cur = n;
        for (int d = 0; d < 6 && cur != null; d++) {
            Rect cr = new Rect(); cur.getBoundsInScreen(cr);
            if (cr.width() >= rootRect.width() * 2 / 5
                    && cr.height() >= 48 && cr.height() <= 260
                    && cr.contains(tr.centerX(), tr.centerY())) {
                row = cur; rowRect = cr;
                if (cur.isClickable()) break;
            }
            cur = cur.getParent();
        }
        final int cx = rowRect != null ? rowRect.centerX() : tr.centerX();
        final int cy = rowRect != null ? rowRect.centerY() : tr.centerY();
        String sig = pkg + "|不感兴趣|" + cx + "," + cy;
        if (sig.equals(dislikeFailSig) && now - dislikeFailMs < 60000)
            return false;
        if (sig.equals(lastSig) && now - lastClickMs < repeatGuardMs())
            return false;
        if (now - minuteStartMs > 60000) {
            minuteStartMs = now; clicksThisMinute = 0;
        }
        if (clicksThisMinute >= maxClicksPerMinute()) return false;
        boolean ok = false;
        if (row != null && row.isClickable() && row.isEnabled())
            ok = row.performAction(AccessibilityNodeInfo.ACTION_CLICK);
        if (!ok) ok = tapAt(cx, cy, 70);
        if (!ok) return false;
        lastSig = sig; lastClickMs = now; clicksThisMinute++;
        Log.i(TAG, "已点不感兴趣菜单整行");
        verifyDislikeMenu(pkg, cx, cy, sig, 0);
        scheduleRescans(pkg, speed() == 2 ? 120 : 350);
        return true;
    }
    private void verifyDislikeMenu(final String pkg, final int cx,
            final int cy, final String sig, final int stage) {
        ui.postDelayed(new Runnable() {
            @Override public void run() {
                try {
                    if (!menuStillPresent(pkg)) {
                        recordClick("不感兴趣", pkg);
                        return;
                    }
                    if (stage == 0) {
                        tapAt(cx, cy, 70);
                        lastClickMs = System.currentTimeMillis();
                        verifyDislikeMenu(pkg, cx, cy, sig, 1);
                    } else {
                        dislikeFailSig = sig;
                        dislikeFailMs = System.currentTimeMillis();
                        Log.i(TAG, "不感兴趣菜单未消失，冷却60秒不重复点");
                    }
                } catch (Throwable ignored) { }
            }
        }, 350);
    }
    private boolean menuStillPresent(String pkg) {
        AccessibilityNodeInfo root = getRootInActiveWindow();
        if (root == null) return false;
        try {
            CharSequence rp = root.getPackageName();
            if (rp == null || !pkg.equals(rp.toString())) return false;
            ArrayDeque<AccessibilityNodeInfo> q = new ArrayDeque<>();
            q.add(root);
            int seen = 0;
            while (!q.isEmpty() && seen < 1600) {
                AccessibilityNodeInfo n = q.poll(); seen++;
                if (n.isVisibleToUser()) {
                    String label = str(n.getText());
                    if (label.isEmpty()) label = str(n.getContentDescription());
                    if (isDislike(label) || isAdMenuLabel(label)) return true;
                }
                for (int i = 0; i < n.getChildCount(); i++) {
                    AccessibilityNodeInfo c = n.getChild(i);
                    if (c != null) q.add(c);
                }
            }
            return false;
        } catch (Throwable t) {
            return false;
        } finally {
            try { root.recycle(); } catch (Throwable ignored) { }
        }
    }

    // ===== v3.33 浏览器多窗口扫描与严格防误点（只对浏览器包名） =====
    private static final class WebCand {
        AccessibilityNodeInfo n;
        Rect r;
        boolean clickable;
    }
    // 扫描浏览器全部同包窗口：活动根 + getWindows() 枚举；每轮最多点一个。
    // 返回是否已点到（或至少拿到了一个同包窗口根）
    private boolean scanBrowserAllWindows(String pkg,
            AccessibilityNodeInfo primary, long now) {
        if (pkg == null || !isBrowser(pkg)) return false;
        if (!pkg.equals(foregroundPkg)) return false;
        maybeDumpBrowserWindows(pkg, now);
        java.util.List<AccessibilityNodeInfo> roots =
                new java.util.ArrayList<>();
        java.util.List<Boolean> owned = new java.util.ArrayList<>();
        java.util.Set<Integer> ids = new java.util.HashSet<>();
        if (primary != null) {
            try {
                if (pkg.equals(pkgOf(primary))) {
                    int id = primary.getWindowId();
                    if (ids.add(Integer.valueOf(id))) {
                        roots.add(primary);
                        owned.add(Boolean.FALSE);
                    }
                }
            } catch (Throwable ignored) { }
        }
        try {
            java.util.List<AccessibilityWindowInfo> wins = getWindows();
            if (wins != null) for (AccessibilityWindowInfo w : wins) {
                try {
                    int id = w.getId();
                    if (ids.contains(Integer.valueOf(id))) continue;
                    AccessibilityNodeInfo r = w.getRoot();
                    if (r == null) continue;
                    if (!pkg.equals(pkgOf(r))) {
                        try { r.recycle(); } catch (Throwable ignored) { }
                        continue;
                    }
                    ids.add(Integer.valueOf(id));
                    roots.add(r);
                    owned.add(Boolean.TRUE);
                } catch (Throwable ignored) { }
            }
        } catch (Throwable ignored) { }
        boolean got = !roots.isEmpty();
        // 冷却：窗口内容刚变化 1.5s 内只诊断、不判断、不点
        boolean cooling = browserContentChangedMs > 0
                && now - browserContentChangedMs >= 0
                && now - browserContentChangedMs < BROWSER_CONTENT_COOLDOWN_MS;
        try {
            if (cooling) return got;
            for (int i = 0; i < roots.size(); i++) {
                try {
                    if (scanBrowserOne(roots.get(i), pkg, now)) break;
                } catch (Throwable ignored) { }
            }
        } finally {
            for (int i = 0; i < roots.size(); i++) {
                if (owned.get(i).booleanValue()) {
                    try { roots.get(i).recycle(); }
                    catch (Throwable ignored) { }
                }
            }
        }
        return got;
    }
    private boolean webCooling(long now) {
        return browserContentChangedMs > 0
                && now - browserContentChangedMs >= 0
                && now - browserContentChangedMs < BROWSER_CONTENT_COOLDOWN_MS;
    }
    private boolean scanBrowserOne(AccessibilityNodeInfo root, String pkg,
            long now) {
        if (root == null || webCooling(now)) return false;
        if (now - lastWebClickMs >= 0
                && now - lastWebClickMs < WEB_ROUND_MIN_GAP_MS) return false;
        if (!windowContentOk(root, pkg)) return false;
        try { root.refresh(); } catch (Throwable ignored) { }
        if (browserInputFocused(root, pkg)) return false;
        if (!pkg.equals(foregroundPkg)) return false;
        Rect rootRect = new Rect();
        root.getBoundsInScreen(rootRect);
        if (rootRect.width() <= 0 || rootRect.height() <= 0) return false;
        String scanRootPkg = lastRootPkg;
        String scanIdDist = lastIdDist;
        long screenArea = (long) rootRect.width() * rootRect.height();
        long maskMinArea = screenArea * WEB_MASK_MIN_AREA_PCT / 100L;
        // 窗口层级证据：候选窗口不是活动窗口且层号更高
        int activeId = -1, activeLayer = Integer.MIN_VALUE;
        int winId = 0, winLayer = Integer.MIN_VALUE;
        boolean winActive = false;
        try { winId = root.getWindowId(); } catch (Throwable ignored) { }
        try {
            java.util.List<AccessibilityWindowInfo> wins = getWindows();
            if (wins != null) for (AccessibilityWindowInfo w : wins) {
                try {
                    int id = w.getId();
                    if (w.isActive()) {
                        activeId = id; activeLayer = w.getLayer();
                    }
                    if (id == winId) {
                        winLayer = w.getLayer(); winActive = w.isActive();
                    }
                } catch (Throwable ignored) { }
            }
        } catch (Throwable ignored) { }
        if (activeId < 0) {
            AccessibilityNodeInfo ar = null;
            try {
                ar = getRootInActiveWindow();
                if (ar != null) activeId = ar.getWindowId();
            } catch (Throwable ignored) {
            } finally {
                if (ar != null) try { ar.recycle(); }
                catch (Throwable ignored) { }
            }
        }
        boolean maskWindow = !winActive && winId != activeId
                && (winLayer == Integer.MIN_VALUE
                    || activeLayer == Integer.MIN_VALUE
                    || winLayer > activeLayer);
        // BFS 全树（4000 上限），记录父链用于识别“包着 WebView 的
        // 布局容器”，这类容器不算浮层/遮罩证据
        java.util.List<AccessibilityNodeInfo> all =
                new java.util.ArrayList<>();
        java.util.List<Integer> parentIdx = new java.util.ArrayList<>();
        java.util.List<Boolean> inWebList = new java.util.ArrayList<>();
        java.util.List<Integer> coverIdx = new java.util.ArrayList<>();
        java.util.List<Rect> coverRects = new java.util.ArrayList<>();
        java.util.List<WebCand> cands = new java.util.ArrayList<>();
        ArrayDeque<Integer> q = new ArrayDeque<>();
        all.add(root); parentIdx.add(Integer.valueOf(-1));
        inWebList.add(Boolean.FALSE); q.add(Integer.valueOf(0));
        int seen = 0, textCount = 0, clickableCount = 0, editableCount = 0;
        int scrollableCount = 0, adLabelCount = 0, skipCount = 0;
        boolean fullscreenNode = false;
        StringBuilder treeDump = new StringBuilder();
        boolean wantTreeDump = now - browserDumpMs >= 3000;
        while (!q.isEmpty() && seen < 4000) {
            int idx = q.poll().intValue();
            AccessibilityNodeInfo n = all.get(idx);
            boolean parentInWeb = inWebList.get(idx).booleanValue();
            seen++;
            boolean visible = false;
            try { visible = n.isVisibleToUser(); } catch (Throwable ignored) { }
            String cls = "";
            String vid = "";
            try {
                CharSequence cn = n.getClassName();
                cls = cn == null ? "" : cn.toString();
            } catch (Throwable ignored) { }
            try {
                vid = n.getViewIdResourceName();
                if (vid == null) vid = "";
            } catch (Throwable ignored) { }
            boolean clsWeb = cls.contains("WebView");
            boolean insideWeb = parentInWeb || clsWeb;
            inWebList.add(Boolean.valueOf(insideWeb));
            String text = "", desc = "";
            try { text = str(n.getText()); } catch (Throwable ignored) { }
            try { desc = str(n.getContentDescription()); }
            catch (Throwable ignored) { }
            String label = !text.isEmpty() ? text : desc;
            boolean clickable = false, editable = false, scrollable = false;
            try { clickable = n.isClickable(); } catch (Throwable ignored) { }
            try { editable = n.isEditable(); } catch (Throwable ignored) { }
            try { scrollable = n.isScrollable(); } catch (Throwable ignored) { }
            if (clickable && visible) clickableCount++;
            if (editable) editableCount++;
            if (scrollable) scrollableCount++;
            if (visible && !label.isEmpty()) textCount++;
            if (isAdLabel(text) || isAdLabel(desc)) adLabelCount++;
            if (isSkip(label) || isSkip(desc)) skipCount++;
            Rect r = new Rect();
            if (visible) try { n.getBoundsInScreen(r); }
            catch (Throwable ignored) { }
            boolean hasRect = r.width() > 0 && r.height() > 0;
            if (wantTreeDump && treeDump.length() < 65536) {
                treeDump.append(seen).append(" t=").append(maskLabel(text))
                    .append(" d=").append(maskLabel(desc))
                    .append(" id=").append(vid)
                    .append(" b=[").append(r.left).append(',')
                    .append(r.top).append(',').append(r.right).append(',')
                    .append(r.bottom).append("] clk=")
                    .append(clickable ? 1 : 0)
                    .append(" vis=").append(visible ? 1 : 0)
                    .append(" scr=").append(scrollable ? 1 : 0)
                    .append(" edt=").append(editable ? 1 : 0).append('\n');
            }
            if (visible && hasRect && !fullscreenNode && n != root
                    && r.width() >= rootRect.width() * 9 / 10
                    && r.height() >= rootRect.height() * 7 / 10)
                fullscreenNode = true;
            boolean idOk = idAllowedForPkg(vid, pkg)
                    && !isBrowserChromeId(vid, pkg);
            // 遮罩证据候选：非 WebView 内/非可滚动/非输入框，
            // 面积 >= 屏幕 40%；后面再排除“包着 WebView 的容器”
            if (visible && hasRect && idx != 0 && !insideWeb
                    && !scrollable && !editable && !clsWeb
                    && (long) r.width() * r.height() >= maskMinArea
                    && !isCoverContainerClass(cls)) {
                coverIdx.add(Integer.valueOf(idx));
                coverRects.add(new Rect(r));
            }
            // 候选收集（严格正则 + 排除区 + 排除输入框/长文本/危险词）
            if (visible && hasRect && idOk
                    && !editable && !hasSearchAncestor(n)
                    && !inWebToolbarZone(r, rootRect)
                    && text.length() <= 30 && desc.length() <= 30
                    && label.length() <= 30
                    && !never(text) && !never(desc)) {
                boolean accept = false;
                if (isSingleXToken(label)) {
                    accept = isWebSingleX(label, r, rootRect);
                } else if (isCloseStrictWord(text)
                        || isCloseStrictWord(desc)) {
                    accept = true;
                }
                if (accept) {
                    WebCand wc = new WebCand();
                    wc.n = n; wc.r = r; wc.clickable = clickable;
                    cands.add(wc);
                }
            }
            int cc = 0;
            try { cc = n.getChildCount(); } catch (Throwable ignored) { }
            for (int i = 0; i < cc && all.size() < 6000; i++) {
                AccessibilityNodeInfo c = null;
                try { c = n.getChild(i); } catch (Throwable ignored) { }
                if (c == null) continue;
                int ci = all.size();
                all.add(c);
                parentIdx.add(Integer.valueOf(idx));
                inWebList.add(Boolean.valueOf(insideWeb));
                q.add(Integer.valueOf(ci));
            }
        }
        // 标记有 WebView 后代的节点（含自身是 WebView 的）
        boolean[] hasWeb = new boolean[all.size()];
        for (int i = all.size() - 1; i >= 0; i--) {
            boolean hw = hasWeb[i];
            if (!hw) {
                try {
                    CharSequence cn = all.get(i).getClassName();
                    hw = cn != null && cn.toString().contains("WebView");
                } catch (Throwable ignored) { }
            }
            hasWeb[i] = hw;
            if (hw) {
                int pi = parentIdx.get(i).intValue();
                if (pi >= 0 && pi < hasWeb.length) hasWeb[pi] = true;
            }
        }
        // 遮罩证据：窗口层级证据 或 至少一个真正浮层节点 >=40%
        boolean maskByNode = false;
        String maskNodeSig = "";
        for (int i = 0; i < coverIdx.size(); i++) {
            int ci = coverIdx.get(i).intValue();
            boolean inside = ci < inWebList.size()
                    && inWebList.get(ci).booleanValue();
            if (ci < hasWeb.length && hasWeb[ci]) continue;
            if (inside) continue;
            Rect cr = coverRects.get(i);
            if ((long) cr.width() * cr.height() >= maskMinArea) {
                maskByNode = true;
                try {
                    maskNodeSig = nodeSignature(all.get(ci), cr);
                } catch (Throwable ignored) { }
                break;
            }
        }
        boolean maskEvidence = maskWindow || maskByNode;
        maybeDumpTree(pkg, winId, now, seen, textCount, clickableCount,
                editableCount, scrollableCount, fullscreenNode,
                adLabelCount, skipCount, 0, maskEvidence, false,
                false, false, treeDump, scanRootPkg, scanIdDist,
                pkg.equals(foregroundPkg));
        if (!maskEvidence || cands.isEmpty()) return false;
        // 打分：isClose +40（此处均命中）、clickable +20、右 1/4 +15、
        // 下半屏 +10、面积小 +6/3/1、成功位置临近 +25
        int maxArea = 1;
        for (int i = 0; i < cands.size(); i++) {
            Rect r = cands.get(i).r;
            int a = r.width() * r.height();
            if (a > maxArea) maxArea = a;
        }
        WebCand best = null;
        int bestScore = Integer.MIN_VALUE;
        for (int i = 0; i < cands.size(); i++) {
            WebCand wc = cands.get(i);
            boolean bad = webBadNode(wc.n, wc.r, now);
            if (bad) continue;
            int area = wc.r.width() * wc.r.height();
            int sc = scoreWebCandidate(true, wc.clickable, wc.r,
                    rootRect, area, maxArea,
                    webPosBonus(pkg, root, wc.r));
            if (sc > bestScore) { bestScore = sc; best = wc; }
        }
        if (best == null) return false;
        webClickMaskWinId = maskWindow ? winId : -1;
        webClickMaskWinLayer = maskWindow ? winLayer : Integer.MIN_VALUE;
        webClickMaskNodeSig = maskByNode ? maskNodeSig : "";
        webClickWinWasActive = winActive || winId == activeId;
        boolean clicked = clickWebClose(best.n, pkg, now, rootRect,
                densityOf(), root);
        if (clicked) lastWebClickMs = now;
        return clicked;
    }
    private float densityOf() {
        try {
            float d = getResources().getDisplayMetrics().density;
            return d > 0 ? d : 2.0f;
        } catch (Throwable ignored) { return 2.0f; }
    }
    private static boolean isCoverContainerClass(String cls) {
        if (cls == null) return false;
        String c = cls.toLowerCase();
        return c.contains("recyclerview") || c.contains("listview")
                || c.contains("scrollview") || c.contains("viewpager")
                || c.contains("webview") || c.contains("horizontal");
    }
    // 单字符 ×/x/✕ 等 token（归一化小写后精确相等）
    static boolean isSingleXToken(String s) {
        if (s == null) return false;
        String t = norm(s.trim());
        if (t.isEmpty()) return false;
        String low = t.toLowerCase();
        return low.equals("x") || t.equals("×") || t.equals("✕")
                || t.equals("✖") || t.equals("╳") || t.equals("✗")
                || t.equals("✘") || t.equals("╲") || t.equals("╱");
    }
    // 浏览器关闭词严格精确匹配（不用 contains）；单字符走 isWebSingleX
    static boolean isCloseStrictWord(String s) {
        if (s == null) return false;
        String raw = s.trim();
        if (raw.isEmpty() || raw.length() > 24 || never(raw)) return false;
        String t = norm(raw).toLowerCase();
        return t.equals("关闭") || t.equals("關閉")
                || t.equals("close") || t.equals("dismiss")
                || t.equals("关闭广告") || t.equals("关闭此广告")
                || t.equals("关闭弹窗") || t.equals("关闭网页")
                || t.equals("关闭页面") || t.equals("点击关闭")
                || t.equals("跳过") || t.equals("skip")
                || t.equals("跳过广告") || t.equals("点击跳过")
                || t.equals("关闭提示") || t.equals("不再提示");
    }
    // 顶部 toolbar(y<221) / 底部导航(y>2968) 区排除（相对窗口）
    static boolean inWebToolbarZone(Rect r, Rect root) {
        if (r == null || root == null || root.height() <= 0) return true;
        float cy = r.exactCenterY() - root.top;
        return cy < WEB_TOP_BAR_Y || cy > WEB_BOTTOM_BAR_Y;
    }
    // 四角区：左右各 25% 宽，上下各 20% 高
    static boolean inWebAnyCorner(Rect r, Rect root) {
        if (r == null || root == null
                || root.width() <= 0 || root.height() <= 0) return false;
        float cx = r.exactCenterX() - root.left;
        float cy = r.exactCenterY() - root.top;
        float w = root.width(), h = root.height();
        if (cx < 0 || cx > w || cy < 0 || cy > h) return false;
        boolean side = cx <= w * 25f / 100f || cx >= w * 75f / 100f;
        boolean vert = cy <= h * 20f / 100f || cy >= h * 80f / 100f;
        return side && vert;
    }
    // 单字符 ×/x/✕：必须在四角之一、边长 <=72px、接近正方形
    // （长宽比 0.5~2），且不在顶部 toolbar / 底部导航区
    static boolean isWebSingleX(String s, Rect r, Rect root) {
        if (!isSingleXToken(s) || r == null || root == null) return false;
        if (r.width() <= 0 || r.height() <= 0) return false;
        if (r.width() > WEB_SMALL_MAX_PX
                || r.height() > WEB_SMALL_MAX_PX) return false;
        if (r.width() * 2 < r.height()
                || r.height() * 2 < r.width()) return false;
        if (inWebToolbarZone(r, root)) return false;
        return inWebAnyCorner(r, root);
    }
    private boolean webBadNode(AccessibilityNodeInfo n, Rect r, long now) {
        try {
            String sig = nodeSignature(n, r);
            Long ts = webBadSigMem.get(sig);
            if (ts == null) return false;
            if (now - ts.longValue() < WEB_BAD_SIG_TTL_MS
                    && now - ts.longValue() >= 0) return true;
            webBadSigMem.remove(sig);
            return false;
        } catch (Throwable t) { return false; }
    }
    private void markWebBad(String sig, long now) {
        if (sig == null || sig.isEmpty()) return;
        webBadSigMem.put(sig, Long.valueOf(now));
        // 顺带清掉过期项，防 map 无限涨
        try {
            java.util.Iterator<java.util.Map.Entry<String, Long>> it =
                    webBadSigMem.entrySet().iterator();
            while (it.hasNext()) {
                long ts = it.next().getValue().longValue();
                if (now - ts >= WEB_BAD_SIG_TTL_MS || now - ts < 0)
                    it.remove();
            }
        } catch (Throwable ignored) { }
    }
    // v3.33 多窗口诊断：浏览器前台时把 getWindows() 每个窗口的
    // 包名/type/layer/节点数/根节点摘要（脱敏）落盘 browser_windows.txt
    private void maybeDumpBrowserWindows(String pkg, long now) {
        if (pkg == null || !isBrowser(pkg)) return;
        if (browserWindowsDumpMs > 0 && now - browserWindowsDumpMs >= 0
                && now - browserWindowsDumpMs < BROWSER_WINDOWS_DUMP_MS)
            return;
        browserWindowsDumpMs = now;
        try {
            java.util.List<AccessibilityWindowInfo> wins = getWindows();
            StringBuilder out = new StringBuilder();
            out.append("time=").append(now).append(" pkg=").append(pkg)
                .append(" activeWindow=").append(foregroundPkg)
                .append(" winCount=")
                .append(wins == null ? 0 : wins.size()).append('\n');
            int wi = 0;
            if (wins != null) for (AccessibilityWindowInfo w : wins) {
                if (wi >= 20) break;
                int id = -1, type = -1, layer = -1;
                boolean active = false, focused = false;
                Rect wb = new Rect();
                try { id = w.getId(); type = w.getType();
                      layer = w.getLayer(); active = w.isActive();
                      focused = w.isFocused(); w.getBoundsInScreen(wb); }
                catch (Throwable ignored) { }
                AccessibilityNodeInfo r = null;
                try { r = w.getRoot(); } catch (Throwable ignored) { }
                String rp = r == null ? "" : pkgOf(r);
                int nodes = 0;
                StringBuilder lines = new StringBuilder();
                if (r != null) {
                    ArrayDeque<AccessibilityNodeInfo> q =
                            new ArrayDeque<>();
                    q.add(r);
                    while (!q.isEmpty() && nodes < 80) {
                        AccessibilityNodeInfo n = q.poll();
                        nodes++;
                        Rect b = new Rect();
                        try { n.getBoundsInScreen(b); }
                        catch (Throwable ignored) { }
                        String t = "", d = "", vid = "";
                        try { t = str(n.getText()); }
                        catch (Throwable ignored) { }
                        try { d = str(n.getContentDescription()); }
                        catch (Throwable ignored) { }
                        try {
                            vid = n.getViewIdResourceName();
                            if (vid == null) vid = "";
                        } catch (Throwable ignored) { }
                        lines.append("  n=").append(nodes)
                            .append(" t=").append(maskLabel(t))
                            .append(" d=").append(maskLabel(d))
                            .append(" id=").append(vid)
                            .append(" b=[").append(b.left).append(',')
                            .append(b.top).append(',').append(b.right)
                            .append(',').append(b.bottom).append(']')
                            .append('\n');
                        int cc = 0;
                        try { cc = n.getChildCount(); }
                        catch (Throwable ignored) { }
                        for (int i = 0; i < cc && q.size() < 200; i++) {
                            AccessibilityNodeInfo c = null;
                            try { c = n.getChild(i); }
                            catch (Throwable ignored) { }
                            if (c != null) q.add(c);
                        }
                    }
                    try { r.recycle(); } catch (Throwable ignored) { }
                }
                String rootText = "", rootDesc = "", rootId = "";
                out.append("win ").append(wi).append(" id=").append(id)
                    .append(" type=").append(type)
                    .append(" layer=").append(layer)
                    .append(" active=").append(active ? 1 : 0)
                    .append(" focused=").append(focused ? 1 : 0)
                    .append(" pkg=").append(rp)
                    .append(" nodes=").append(nodes)
                    .append(" rootPkgMatch=")
                    .append(pkg.equals(rp) ? 1 : 0)
                    .append(" bounds=[").append(wb.left).append(',')
                    .append(wb.top).append(',').append(wb.right)
                    .append(',').append(wb.bottom).append(']')
                    .append('\n').append(lines);
                wi++;
            }
            if (out.length() > 131072) out.setLength(131072);
            FileOutputStream o = new FileOutputStream(new File(
                    floatDir(), "browser_windows.txt"));
            o.write(out.toString().getBytes("UTF-8"));
            o.close();
        } catch (Throwable ignored) { }
    }
    // 关闭按钮：归一化后包含匹配关闭类文案或单字符叉号
    // v3.31 放宽：不再精确 equals；长度上限 12→24；norm 小写后
    // 含「关闭/close/dismiss」或单字符 x/×/✕ 等均认，仍经
    // never() 过滤（支付/下载/登录等绝不点）
    static boolean isClose(String s) {
        if (s == null) return false;
        String raw = s.trim();
        if (raw.isEmpty() || raw.length() > 24 || never(raw)) return false;
        String t = norm(raw);
        String low = t.toLowerCase();
        // norm 已把 ×/✕ 转成 x，原文单字叉与 norm 后 x 都认
        if (raw.equals("×") || raw.equals("✕") || raw.equals("✖")
                || raw.equals("╳") || raw.equals("✗") || raw.equals("✘")
                || low.equals("x")) return true;
        // v3.40 收窄过宽词：关闭/close 不再包含匹配，
        // 只认全等集合与带广告/弹窗限定的文案
        if (t.equals("关闭") || t.equals("关闭广告")
                || t.equals("关闭弹窗") || t.equals("关闭网页弹窗")
                || t.equals("关闭应用浮层") || t.equals("关闭广告卡")
                || t.equals("关闭此广告") || t.equals("关闭按钮")
                || t.equals("点击关闭") || t.equals("不感兴趣")
                || low.equals("close") || low.equals("closead")
                || low.equals("dismiss")) return true;
        return t.equals("不再显示");
    }
}
