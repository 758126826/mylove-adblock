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
        "剪贴板", "分享", "转发", "收藏", "关注", "点赞", "评论",
        "设置", "提醒"
    };

    private long lastScanMs = 0;
    private String lastSig = "";
    private long lastClickMs = 0;
    // v3.32 点击记录去重：同动作同包 100ms 内只记一条
    private String lastRecordKey = "";
    private long lastRecordMs = 0;
    private int clicksThisMinute = 0;
    private long minuteStartMs = 0;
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
    private long splashFallbackMs = 0;
    // v3.26 启动页节点树摘要落盘节流（同窗口最多每 1.5 秒一帧）
    private String splashDumpSig = "";
    private long splashDumpMs = 0;
    // v3.26 网页弹窗叉误点黑名单：点过没关掉/跳进广告的坐标
    // 30 秒内不再重试同一坐标+尺寸，防补扫反复点进广告；
    // 滑动/缩框后坐标或尺寸变了重新评估，不会滑动也不关
    private String webCloseBadSig = "";
    private long webCloseBadMs = 0;
    // v3.31 浏览器节点树采样节流（browser_tree.txt，5 秒一帧）
    private long browserDumpMs = 0;
    // v3.33 浏览器限制条件：窗口内容变化后冷却 1.5 秒再判断
    // 网页弹窗（加载/滚动中不点）；网页叉同一轮只点一次，
    // 点后验证遮罩消失才算成功，失败拉黑签名 60 秒
    private String browserContentPkg = "";
    private int browserContentWindow = -1;
    private long browserContentMs = 0;
    private long lastWebCloseAttemptMs = 0;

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
        Log.i(TAG, "广告清理已启用（只处理用户勾选名单，原始为空）");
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
                                : (speed() == 2 ? 600 : speed() == 1 ? 900 : 1500);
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
    // v3.33 浏览器限制条件（只对浏览器生效，防误点正常网页
    // 按钮）：关闭词精确匹配不再包含就中；单字符 x/× 与无
    // 文字小叉只认四角区域（宽 25%、高 20%）边长不超过
    // 72px 近方形；排除工具栏/底部导航区、可编辑与长文本；
    // 必须有遮罩证据才点（候选在非活动窗口，或同窗存在
    // 覆盖至少 40% 面积的大浮层），无遮罩一律不点
    static boolean isSingleWebX(String s) {
        if (s == null || s.isEmpty() || never(s)) return false;
        String t = norm(s);
        return t.equals("×") || t.equals("✕") || t.equals("✖")
                || t.equals("╳") || t.equals("✗")
                || t.equalsIgnoreCase("x");
    }
    static boolean isExactWebClose(String s) {
        if (s == null || s.isEmpty() || s.length() > 12 || never(s))
            return false;
        String t = norm(s);
        String low = t.toLowerCase();
        return isSingleWebX(s)
                || t.equals("关闭") || t.equals("关闭广告")
                || t.equals("关闭弹窗") || t.equals("关闭此广告")
                || t.equals("不再显示")
                || low.equals("close") || low.equals("closead")
                || low.equals("closeads") || low.equals("dismiss");
    }
    static boolean inWebCorner(Rect r, Rect root) {
        if (root.width() <= 0 || root.height() <= 0) return false;
        int cx = r.centerX(), cy = r.centerY();
        boolean sideX = cx <= root.left + root.width() / 4
                || cx >= root.left + root.width() * 3 / 4;
        boolean sideY = cy <= root.top + root.height() / 5
                || cy >= root.top + root.height() * 4 / 5;
        return sideX && sideY;
    }
    static boolean isWebXShape(Rect r, Rect root) {
        int w = r.width(), h = r.height();
        return w > 0 && w <= 72 && h > 0 && h <= 72
                && Math.abs(w - h) * 3 <= Math.max(w, h)
                && inWebCorner(r, root)
                && !inBrowserToolbarZone(r, root);
    }
    static boolean webMaskEvidence(boolean activeWindow,
            long overlayArea, long rootArea) {
        return !activeWindow
                || (rootArea > 0 && overlayArea * 5 >= rootArea * 2);
    }
    // 候选祖先里找大浮层遮罩：面积至少占整窗 40%，不是
    // 网页主体（WebView/可滚动容器）、不是浏览器自身界面、
    // 不是可编辑容器；整窗大小的通用容器多半是页面主体，
    // 只有带弹窗/遮罩类标识时才算浮层，防拿页面主体当遮罩
    private Rect overlayAncestor(AccessibilityNodeInfo n, Rect root,
            String pkg) {
        long rootArea = (long) root.width() * root.height();
        if (rootArea <= 0) return null;
        AccessibilityNodeInfo cur = n;
        for (int d = 0; d < 8 && cur != null; d++) {
            cur = cur.getParent();
            if (cur == null) break;
            if (!cur.isVisibleToUser() || cur.isEditable()
                    || cur.isScrollable()) continue;
            CharSequence cn = cur.getClassName();
            if (cn != null && cn.toString().contains("WebView"))
                continue;
            String vid = cur.getViewIdResourceName();
            if (isBrowserChromeId(vid, pkg)) continue;
            Rect r = new Rect(); cur.getBoundsInScreen(r);
            long area = (long) r.width() * r.height();
            if (!webMaskEvidence(true, area, rootArea)) continue;
            boolean fullPage = r.width() >= root.width() * 49 / 50
                    && r.height() >= root.height() * 49 / 50;
            if (fullPage) {
                String hint = ((vid == null ? "" : vid) + " "
                        + str(cur.getText()) + " "
                        + str(cur.getContentDescription()))
                        .toLowerCase();
                if (!hint.contains("mask") && !hint.contains("modal")
                        && !hint.contains("popup")
                        && !hint.contains("dialog")
                        && !hint.contains("overlay")
                        && !hint.contains("弹窗")
                        && !hint.contains("遮罩"))
                    continue;
            }
            return r;
        }
        return null;
    }
    private boolean isActiveWindow(AccessibilityNodeInfo root) {
        try {
            java.util.List<AccessibilityWindowInfo> wins = getWindows();
            if (wins != null) for (AccessibilityWindowInfo w : wins)
                if (w.getId() == root.getWindowId())
                    return w.isActive();
            AccessibilityNodeInfo active = getRootInActiveWindow();
            if (active == null) return true;
            try {
                return active.getWindowId() == root.getWindowId();
            } finally {
                try { active.recycle(); } catch (Throwable ignored) { }
            }
        } catch (Throwable t) { return true; }
    }
    // 浏览器候选是否过限制条件（遮罩证据另行判定）：
    // 精确关闭词小按钮，或四角小叉/无文字小叉形态；
    // 长文本、可编辑/搜索容器、工具栏与底部导航区不点
    private boolean webCandidateShapeOk(AccessibilityNodeInfo n,
            String text, String desc, Rect r, Rect root) {
        if (n.isEditable() || hasSearchAncestor(n)) return false;
        if (Math.max(text.length(), desc.length()) > 12) return false;
        if (inBrowserToolbarZone(r, root)) return false;
        boolean singleX = isSingleWebX(text) || isSingleWebX(desc);
        boolean noLabel = text.isEmpty() && desc.isEmpty();
        if (singleX || noLabel) return isWebXShape(r, root);
        if (isExactWebClose(text) || isExactWebClose(desc))
            return r.width() > 0 && r.width() <= 220
                    && r.height() > 0 && r.height() <= 220;
        return false;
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
                // v3.31 android:id 是框架通用 id，WebView 里很多，
                // 计入系统包会整窗误判不扫；只算 other
                else if (!ip.equals("android") && isSystemWindowPkg(ip)) {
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
        if (bestRoot != null) {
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
            // v3.32 网页内容可能不在活动窗口而在浏览器
            // 另一个窗口：浏览器名单窗口最多扫 6 个，
            // 节点在别窗也直接扫到（重复点有间隔守卫）
            int scanCap = isBrowser(bestPkg) ? 6 : 3;
            for (AccessibilityNodeInfo r : roots) {
                if (scanned >= scanCap) break;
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
                try { scan(bestRoot, bestPkg, System.currentTimeMillis()); }
                catch (Throwable ignored) { }
            }
        }
        for (AccessibilityNodeInfo r : roots) {
            try { r.recycle(); } catch (Throwable ignored) { }
        }
        return bestPkg;
    }
    // 点掉一张后立刻补扫：连着的下一张广告不用等新事件
    private final java.util.List<Runnable> pendingRescans =
            new java.util.ArrayList<>();
    private void scheduleRescans(final String pkg, long... delays) {
        // 防抖省电：新补扫顶掉旧的未执行补扫，事件再密也只跑一轮
        // v3.31 旧版只存最后一个 Runnable，前面的 post 取消不掉
        // 会叠加空扫；现存列表统一取消
        for (Runnable r : pendingRescans) ui.removeCallbacks(r);
        pendingRescans.clear();
        for (final long d : delays) {
            Runnable r = new Runnable() {
                @Override public void run() { rescan(pkg); }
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
            if (event.getEventType() == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) {
                // 启动页跳过按钮常延迟出现且不再发事件：按速度档补扫，
                // 极速档 200ms 起扫，闪窗压到最短接近人眼看不到
                final String p = pkg;
                long[] delays = speed() == 0 ? new long[]{600, 1500, 2500}
                        : speed() == 1 ? new long[]{120, 350, 800, 1600}
                        : new long[]{50, 120, 250, 500, 1000, 1800};
                for (final long d : delays) {
                    ui.postDelayed(new Runnable() {
                        @Override public void run() { rescan(p); }
                    }, d);
                }
            }
            boolean fresh = now - lastWindowMs < 15000;
            if (event.getEventType() == AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED) {
                if (isBrowser(pkg)) {
                    browserContentPkg = pkg;
                    browserContentWindow = event.getWindowId();
                    browserContentMs = now;
                }
                if (isBrowser(pkg) && speed() == 2) {
                    postFreshScan(pkg);
                    scheduleRescans(pkg, 150, 400);
                } else if (fresh && speed() == 2) {
                    // v3.18 启动页 0 延迟：跳过按钮一出现就扫，
                    // 不等旧版 350ms 防抖；合并成一轮防事件洪水耗电
                    postFreshScan(pkg);
                    scheduleRescans(pkg, 150, 400);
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
                scan(root, pkg, now);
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
                        scan(root, pkg, System.currentTimeMillis());
                    }
                } finally { root.recycle(); }
            }
            // v3.21 启动页常在独立窗口，活动窗口不是该应用时旧版
            // 补扫直接放弃、要等轮询；现回退扫全部实际窗口
            if (!hit) pollScanOnce(targets());
        } catch (Throwable t) { Log.w(TAG, "补扫失败（忽略）: " + t); }
    }

    private void scan(AccessibilityNodeInfo root, String pkg, long now) {
        // v3.31 扫前 refresh 拉最新节点状态（小补充，不加频）：
        // 网页弹窗刚注入时旧 root 可能还是注入前快照
        try { root.refresh(); } catch (Throwable ignored) { }
        // v3.28 窗口内容校验：root 包名/节点 id 分布对不上
        // 目标应用整窗不扫（事件包名是目标、活动窗口是桌面
        // 时旧版把桌面树当目标树扫，点全打在桌面上）
        if (!windowContentOk(root, pkg)) return;
        // v3.29 浏览器输入聚焦（点地址栏输网址）时整轮不扫不点
        if (isBrowser(pkg) && browserInputFocused(root, pkg)) return;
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
        AccessibilityNodeInfo promptNode = null;
        java.util.List<Rect> adLabels = new java.util.ArrayList<>();
        java.util.List<AccessibilityNodeInfo> closeNodes = new java.util.ArrayList<>();
        java.util.List<Rect> closeRects = new java.util.ArrayList<>();
        // v3.33 浏览器候选遮罩证据并行记录（浮层范围/是否过关）
        java.util.List<Rect> closeOverlays = new java.util.ArrayList<>();
        java.util.List<Boolean> closeWebOk = new java.util.ArrayList<>();
        AccessibilityNodeInfo sdkClose = null;
        int sdkCloseIdx = -1;
        AccessibilityNodeInfo browserClose = null;
        Rect browserCloseOverlay = null;
        // v3.17 无文字小叉：酷安广告卡右上角 × 常无文字/说明，
        // 旧版只认带「关闭/×」字样的按钮，这类卡永远关不掉。
        java.util.List<AccessibilityNodeInfo> iconNodes = new java.util.ArrayList<>();
        java.util.List<Rect> iconRects = new java.util.ArrayList<>();
        java.util.List<Rect> iconOverlays = new java.util.ArrayList<>();
        // v3.18 网页弹窗 × 常是不可点的图片节点，旧版只收可点节点漏关
        // v3.22 右上角无文字小节点（启动页跳过胶囊常无文字/不可点）
        java.util.List<AccessibilityNodeInfo> cornerNodes = new java.util.ArrayList<>();
        java.util.List<Rect> cornerRects = new java.util.ArrayList<>();
        java.util.List<Boolean> cornerDigit = new java.util.ArrayList<>();
        java.util.List<AccessibilityNodeInfo> webIconNodes = new java.util.ArrayList<>();
        java.util.List<Rect> webIconRects = new java.util.ArrayList<>();
        java.util.List<Integer> webIconScores = new java.util.ArrayList<>();
        java.util.List<Rect> webIconOverlays = new java.util.ArrayList<>();
        java.util.List<Boolean> webIconMaskOk = new java.util.ArrayList<>();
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
        // v3.31 网页叉位置记忆（Young 定案）：只作候选打分
        // 加分，不盲点右下角；按包+窗口类型（网页弹窗）记，
        // 30 分钟过期，验证真关掉才记
        int[] webMem = isBrowser(pkg) ? webCloseMemory(pkg, now) : null;
        // v3.33 遮罩证据与冷却：候选在非活动窗口本身算证据；
        // 窗口内容变化后 1.5 秒内不判断网页弹窗，等页面稳定
        boolean webActiveWindow = !isBrowser(pkg) || isActiveWindow(root);
        boolean webCooldown = isBrowser(pkg)
                && pkg.equals(browserContentPkg)
                && (browserContentWindow < 0
                    || browserContentWindow == root.getWindowId())
                && now - browserContentMs < 1500;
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
        boolean wantDump = freshEarly && !isBrowser(pkg);
        // v3.31 浏览器也采样节点树（节流 5 秒）：旧版浏览器路径
        // 不落盘，弹窗关不掉时诊断里没有任何节点信息可定因
        boolean wantBrowserDump = isBrowser(pkg)
                && now - browserDumpMs >= 5000;
        if (wantBrowserDump) browserDumpMs = now;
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
            if ((wantDump || wantBrowserDump) && seen <= 350) {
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
                    if (clickNode(n, pkg, "跳过", now)) return;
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
            if (idOk && isAdLabel(label)) {
                Rect r = new Rect();
                n.getBoundsInScreen(r);
                if (r.width() > 0 && r.width() < 400 && r.height() > 0) adLabels.add(r);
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
                    if (clickNode(n, pkg, "跳过", now)) return;
                }
            }
            boolean sdkId = idOk && vid != null && (vid.contains("ad_close")
                || vid.contains("close_ad") || vid.contains("tt_close")
                || vid.contains("ksad_close") || vid.contains("gromore_close"));
            if (idOk && (isClose(text) || isClose(desc) || sdkId)) {
                Rect r = new Rect();
                n.getBoundsInScreen(r);
                // 关闭按钮通常很小；大块区域不点，防误触
                // v3.31 包含匹配场景约束：长文案关闭类（如
                // 关闭此悬浮窗）只认小尺寸靠右的真叉，设置页
                // 整行「关闭通知」类不收（never 另排设置/提醒）
                boolean closeSceneOk = sdkId
                        || (r.width() <= 220 && r.height() <= 220
                            && (Math.max(text.length(), desc.length()) <= 4
                                || (rootRect.width() > 0
                                    && r.centerX() > rootRect.left
                                        + rootRect.width() / 2)));
                // v3.33 浏览器只收过限制条件的候选：精确关闭词
                // 或四角小叉形态，且有遮罩证据；包含匹配的长
                // 文案、无遮罩小叉不进候选，防误点正常网页按钮
                Rect closeOverlay = isBrowser(pkg)
                        ? overlayAncestor(n, rootRect, pkg) : null;
                boolean closeWebAllowed = !isBrowser(pkg)
                        || (webCandidateShapeOk(n, text, desc, r, rootRect)
                            && webMaskEvidence(webActiveWindow,
                                closeOverlay == null ? 0
                                    : (long) closeOverlay.width()
                                        * closeOverlay.height(),
                                (long) rootRect.width()
                                    * rootRect.height()));
                if (closeSceneOk && closeWebAllowed
                        && r.width() > 0 && r.width() <= 220 && r.height() > 0
                        && r.height() <= 220 && n.isVisibleToUser()
                        && !hasSearchAncestor(n)
                        && (isBrowser(pkg)
                            ? !browserCandidateBlocked(r, rootRect,
                                webRect, webIconCollectMaxPx)
                            : !inAppTopZone(r, rootRect))) {
                    closeNodes.add(n); closeRects.add(r);
                    closeOverlays.add(closeOverlay);
                    closeWebOk.add(closeWebAllowed);
                    // SDK 广告关闭 id 本身就是广告证据，无广告标记也可点
                    if (sdkId && sdkClose == null) {
                        sdkClose = n;
                        sdkCloseIdx = closeNodes.size() - 1;
                    }
                    // 浏览器弹窗广告：过限制条件（精确关闭词或
                    // 四角小叉+遮罩证据）才作候选，冷却期不点
                    if (browserClose == null && isBrowser(pkg)
                            && closeWebAllowed && !webCooldown) {
                        browserClose = n;
                        browserCloseOverlay = closeOverlay;
                        // v3.19 网页节点多，弹窗叉常排在 BFS 后面被
                        // 1600 上限截掉；过关候选一找到就点，
                        // 不等整页扫完（限制条件校验已做）
                        if (clickWebClose(browserClose, pkg, now,
                                rootRect, density, browserCloseOverlay,
                                true))
                            return;
                    }
                }
            }
            // v3.33 浏览器无文字/小叉兜底收紧：只认精确关闭词
            // 或四角小叉形态（边长不超过 72px 近方形），长文本、
            // 可编辑、工具栏/底部导航区不收；遮罩证据在收集时
            // 一并判定，无遮罩不点（见下方挑选）
            if (idOk && isBrowser(pkg) && n.isVisibleToUser()
                    && label.length() <= 12 && !never(label)) {
                Rect r = new Rect();
                n.getBoundsInScreen(r);
                if (r.width() >= webIconMinPx && r.width() <= webIconCollectMaxPx
                        && r.height() >= webIconMinPx && r.height() <= webIconCollectMaxPx
                        && rootRect.width() > 0
                        && webCandidateShapeOk(n, text, desc, r, rootRect)
                        && !browserCandidateBlocked(r, rootRect,
                            webRect, webIconCollectMaxPx)) {
                    // v3.26 不再命中即点：无文字小节点也可能是广告
                    // 图标/素材角，扫到第一个就点会误点进广告；
                    // 先收集，整页扫完挑最像叉的（最小、近方形、
                    // bounds 完整在屏内）再精准点
                    webIconNodes.add(n); webIconRects.add(r);
                    Rect webOverlay = overlayAncestor(n, rootRect, pkg);
                    webIconOverlays.add(webOverlay);
                    webIconMaskOk.add(webMaskEvidence(webActiveWindow,
                            webOverlay == null ? 0
                                : (long) webOverlay.width()
                                    * webOverlay.height(),
                            (long) rootRect.width() * rootRect.height()));
                    int sc = webIconScore(n, text, desc, r, rootRect);
                    if (webMem != null
                            && Math.abs(r.centerX() - webMem[0]) <= 96
                            && Math.abs(r.centerY() - webMem[1]) <= 96)
                        sc += 25;
                    webIconScores.add(sc);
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
                }
            }
            if (idOk && label.isEmpty() && n.isClickable() && n.isVisibleToUser()) {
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
                    iconOverlays.add(isBrowser(pkg)
                            ? overlayAncestor(n, rootRect, pkg) : null);
                }
            }
            for (int i = 0; i < n.getChildCount(); i++) {
                AccessibilityNodeInfo c = n.getChild(i);
                if (c != null) q.add(c);
            }
        }

        if (wantBrowserDump) {
            maybeDumpBrowser(pkg, root.getWindowId(), now, seen,
                    closeNodes.size() + webIconNodes.size()
                        + iconNodes.size(),
                    scanRootPkg, scanIdDist, treeDump);
        }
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
        if (freshWindow || !adLabels.isEmpty() || cornerSkip) {
            for (AccessibilityNodeInfo sn : skipNodes)
                if (sn.isVisibleToUser()
                        && clickNode(sn, pkg, "跳过", now)) return;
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
        boolean fallbackGate = fgTarget && !isBrowser(pkg)
                && (freshSplash || lateSplash)
                && (adEvidence || splashLike)
                && (adEvidence ? seen < 1600 : seen < 1600)
                && rootRect.width() > 0 && rootRect.height() > 0;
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
                    || now - splashFallbackStartMs > 30000) {
                splashFallbackPkg = pkg;
                splashFallbackStartMs = now;
                splashFallbackCount = 0;
                splashFallbackMs = 0;
            }
            // v3.27 真机实锤：整屏单自绘节点、兜底触发点了
            // 3 次仍没跳掉——旧 4 点位太疏没点中胶囊。现点位
            // 带加密逐个试，次数放宽到 10、间隔 450ms（启动页
            // 只有几秒，间隔太长点位试不完）；点位只在右上
            // 胶囊带，避开广告主体，点后逐次验证窗口换没换，
            // 没换继续换下一点位
            boolean fbAllowed = splashFallbackCount < 10
                    && now - splashFallbackMs >= 450;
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
                                    "skipNode", splashFallbackCount, -1, -1);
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
                        // 倒计时数字节点是跳过胶囊的强特征，优先点它
                        if (Boolean.TRUE.equals(cornerDigit.get(i)))
                            score -= 100000;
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
                                "cornerNode", splashFallbackCount, -1, -1);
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
                int[][] pts = {{92, 8}, {90, 7}, {94, 9}, {88, 8},
                        {96, 7}, {91, 11}, {93, 13}, {87, 11},
                        {95, 14}, {89, 15}};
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
        if (dislikeNode != null && clickNode(dislikeNode, pkg, "不感兴趣", now)) return;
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
        int bestIdx = -1;
        for (Rect lab : adLabels) for (int i = 0; i < closeNodes.size(); i++) {
            int dy = Math.abs(closeRects.get(i).centerY() - lab.centerY());
            boolean rightSide = rootRect.width() > 0 && closeRects.get(i).centerX()
                    > rootRect.left + rootRect.width() * 3 / 4;
            int limit = rightSide ? Math.max(900, rootRect.height()) : 900;
            if (dy <= limit && dy < bestDy) {
                bestDy = dy; best = closeNodes.get(i); bestIdx = i;
            }
        }
        if (best != null) {
            // v3.33 浏览器内广告卡关闭也走限制条件：无遮罩/
            // 冷却期不点，不绕过网页弹窗的防误点口径
            if (isBrowser(pkg)) {
                if (!webCooldown && bestIdx >= 0
                        && Boolean.TRUE.equals(closeWebOk.get(bestIdx))
                        && clickWebClose(best, pkg, now, rootRect, density,
                            closeOverlays.get(bestIdx), true)) return;
            } else { clickNode(best, pkg, "关闭广告卡", now); return; }
        }
        // 无文字小叉：有广告标记才点，取标记上方最近的右侧小叉
        if (!adLabels.isEmpty()) {
            AccessibilityNodeInfo iconBest = null; int iconDy = Integer.MAX_VALUE;
            int iconBestIdx = -1;
            for (Rect lab : adLabels) for (int i = 0; i < iconNodes.size(); i++) {
                int dy = lab.centerY() - iconRects.get(i).centerY();
                if (dy >= -200 && dy <= Math.max(900, rootRect.height())
                        && Math.abs(dy) < iconDy) {
                    iconDy = Math.abs(dy); iconBest = iconNodes.get(i);
                    iconBestIdx = i;
                }
            }
            if (iconBest != null) {
                if (isBrowser(pkg)) {
                    Rect ir = iconRects.get(iconBestIdx);
                    Rect io = iconOverlays.get(iconBestIdx);
                    if (!webCooldown && isWebXShape(ir, rootRect)
                            && webMaskEvidence(webActiveWindow,
                                io == null ? 0
                                    : (long) io.width() * io.height(),
                                (long) rootRect.width()
                                    * rootRect.height())
                            && clickWebClose(iconBest, pkg, now, rootRect,
                                density, io, true)) return;
                } else if (clickNode(iconBest, pkg, "关闭广告卡", now)) return;
            }
        }
        // 4) SDK 广告关闭控件（id 实锤是广告）无标记也可点
        if (sdkClose != null) {
            if (isBrowser(pkg)) {
                if (!webCooldown && sdkCloseIdx >= 0
                        && Boolean.TRUE.equals(closeWebOk.get(sdkCloseIdx))
                        && clickWebClose(sdkClose, pkg, now, rootRect,
                            density, closeOverlays.get(sdkCloseIdx), true))
                    return;
            } else if (clickNode(sdkClose, pkg, "关闭广告卡", now)) return;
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
        // 5) 浏览器弹窗广告关闭叉（用户勾选了该浏览器才进这里）
        // v3.29 区分口径：浏览器网页浮层叉（黑屏弹窗常无
        // 广告字样）靠形态+位置识别（右侧中下小叉/内容区内），
        // 不要求广告标记；应用内关闭叉才要求广告标记配对
        // 或广告控件 id 特征（上面 3/4 步），防误点应用自身按钮
        if (browserClose != null && !webCooldown
                && clickWebClose(browserClose, pkg, now,
                    rootRect, density, browserCloseOverlay, true)) return;
        // 网页弹窗 × 常无文字：四角小叉兜底（边长不超过 72px
        // 近方形+遮罩证据，避开工具栏与底部导航区）
        if (isBrowser(pkg) && rootRect.height() > 0 && !webCooldown) {
            for (int i = 0; i < iconNodes.size(); i++) {
                Rect r = iconRects.get(i);
                Rect io = iconOverlays.get(i);
                if (isWebXShape(r, rootRect)
                        && webMaskEvidence(webActiveWindow,
                            io == null ? 0
                                : (long) io.width() * io.height(),
                            (long) rootRect.width() * rootRect.height())) {
                    clickWebClose(iconNodes.get(i), pkg, now,
                            rootRect, density, io, true);
                    return;
                }
            }
            // 不可点图片叉：挑最小且近方形的一个精准点。
            // v3.27 真机回归：叉在右边缘被裁时 v3.26 直接放弃，
            // 滑动也不关。现被裁候选照样收，点时点可见部分
            // 内侧安全点（见 clickWebClose），只要求可见部分
            // 够大能落点。黑屏缩框/框变大时旧 bounds 已过期：
            // 每个候选点前实时刷新重读最新位置再挑
            // v3.31 打分制替代面积最小胜出：旧版右侧随便一个更小
            // 的装饰/角标就盖过真叉，点中假叉还被判没关掉拉黑。
            // 分数：关闭文案/可点/右侧/下半屏/近方形/面积小
            AccessibilityNodeInfo webBest = null;
            int webBestIdx = -1;
            int webScore = Integer.MIN_VALUE; int webArea = Integer.MAX_VALUE;
            for (int i = 0; i < webIconNodes.size(); i++) {
                if (!Boolean.TRUE.equals(webIconMaskOk.get(i))) continue;
                Rect r = freshBounds(webIconNodes.get(i));
                if (r == null || !webIconNodes.get(i).isVisibleToUser()
                        || r.width() < webIconMinPx
                        || r.width() > webIconCollectMaxPx
                        || r.height() < webIconMinPx
                        || r.height() > webIconCollectMaxPx
                        || !webCandidateShapeOk(webIconNodes.get(i),
                            str(webIconNodes.get(i).getText()),
                            str(webIconNodes.get(i)
                                .getContentDescription()), r, rootRect))
                    continue;
                Rect vis = visibleRect(r, rootRect);
                if (vis == null || vis.width() < webIconMinPx / 2
                        || vis.height() < webIconMinPx / 2) continue;
                int area = vis.width() * vis.height();
                int score = webIconScores.get(i);
                if (Math.abs(vis.width() - vis.height()) * 3
                        <= Math.max(vis.width(), vis.height()))
                    score += 10;
                if (score > webScore
                        || (score == webScore && area < webArea)) {
                    webScore = score; webArea = area;
                    webBest = webIconNodes.get(i); webBestIdx = i;
                }
            }
            if (webBest != null) clickWebClose(webBest, pkg, now,
                    rootRect, density,
                    webBestIdx >= 0 ? webIconOverlays.get(webBestIdx) : null,
                    true);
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
        int maxW = "跳过".equals(what) ? 640 : 500;
        if (r.width() <= 0 || r.height() <= 0 || r.width() > maxW || r.height() > 300)
            return false;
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
            boolean smallTarget = cr.width() <= 320 && cr.height() <= 320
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
            long now, Rect rootRect, float density, Rect overlay,
            boolean maskOk) {
        // v3.33 无遮罩证据不点；同一轮只点一次（多窗口扫描
        // 与补扫在 1.5 秒内不重复点网页叉，等验证结果）
        if (!maskOk) return false;
        if (now - lastWebCloseAttemptMs < 1500) return false;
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
        // 拉黑签名带坐标+尺寸：滑动/缩框后位置或大小变了
        // 就是新签名重新评估，不会拉黑一次滑动也不关
        String sig = pkg + "|webclose|" + r.centerX() + "," + r.centerY()
                + "|" + r.width() + "x" + r.height();
        if (sig.equals(webCloseBadSig) && now - webCloseBadMs < 60000)
            return false;
        if (sig.equals(lastSig) && now - lastClickMs < repeatGuardMs())
            return false;
        String nodeSig = nodeSignature(n, r);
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
            lastWebCloseAttemptMs = now;
            lastSig = sig; lastClickMs = now; clicksThisMinute++;
            verifyWebClose(pkg, cx, cy, r.width(), r.height(), sig,
                    nodeSig, overlay);
            scheduleRescans(pkg, 650, 1100);
            return true;
        }
        lastWebCloseAttemptMs = now;
        lastSig = sig; lastClickMs = now; clicksThisMinute++;
        verifyWebClose(pkg, r.centerX(), r.centerY(),
                r.width(), r.height(), sig, nodeSig, overlay);
        scheduleRescans(pkg, 650, 1100);
        return true;
    }
    // 点后验证：窗口换了=可能跳进广告页，不记记录且拉黑坐标；
    // 同位置小节点还在=没关掉，拉黑坐标不再重试；节点消失且
    // 窗口没换=真关掉，记点击记录
    private void verifyWebClose(final String pkg, final int cx,
            final int cy, final int w, final int h,
            final String sig, final String nodeSig,
            final Rect overlay) {
        ui.postDelayed(new Runnable() {
            @Override public void run() {
                try {
                    // v3.30 关掉弹窗本身也会触发窗口变化事件，
                    // 旧版拿窗口时刻变化当跳进广告页：不记
                    // 记录还拉黑坐标 30 秒，不动不关。现只有
                    // 前台换成别的包才算跳页；同浏览器内叉
                    // 节点消失就是真关掉，记记录
                    if (!pkg.equals(foregroundPkg)) {
                        webCloseBadSig = sig;
                        webCloseBadMs = System.currentTimeMillis();
                        Log.i(TAG, "网页叉点后跳页，拉黑坐标");
                        // v3.31 失败也记记录：旧版直接 return，
                        // 诊断看不到点过没，误判没触发
                        recordClick("尝试未生效网页弹窗", pkg);
                        return;
                    }
                    // v3.33 验证遮罩消失才算成功：叉节点消失但
                    // 大浮层还在同样判失败，拉黑签名 60 秒
                    if (presentSmallNodeAt(pkg, cx, cy, w, h, nodeSig)
                            || overlayStillPresent(pkg, overlay)) {
                        webCloseBadSig = sig;
                        webCloseBadMs = System.currentTimeMillis();
                        Log.i(TAG, "网页弹窗没关掉，拉黑签名 60 秒");
                        recordClick("尝试未生效网页弹窗", pkg);
                        scheduleRescans(pkg, 61000);
                        return;
                    }
                    saveWebClosePoint(pkg, cx, cy);
                    recordClick("关闭网页弹窗", pkg);
                } catch (Throwable ignored) { }
            }
        }, 450);
    }
    // 节点签名：id+文字+说明+尺寸；无标识的自绘叉签名为空，
    // 验证时退回位置+尺寸紧比对
    static String nodeSignature(AccessibilityNodeInfo n, Rect r) {
        String vid = n.getViewIdResourceName();
        String t = str(n.getText());
        String d = str(n.getContentDescription());
        if ((vid == null || vid.isEmpty()) && t.isEmpty() && d.isEmpty())
            return "";
        return (vid == null ? "" : vid) + "|" + t + "|" + d
                + "|" + r.width() + "x" + r.height();
    }
    // 全部窗口根节点（活动窗口+交互窗口，去重）：网页弹窗
    // 可能在非活动窗口，验证只看活动窗口会误判已关掉
    private java.util.List<AccessibilityNodeInfo> allWindowRoots(
            String pkg) {
        java.util.List<AccessibilityNodeInfo> roots =
                new java.util.ArrayList<>();
        java.util.Set<Integer> seenWin = new java.util.HashSet<>();
        try {
            AccessibilityNodeInfo active = getRootInActiveWindow();
            if (active != null) {
                if (pkg.equals(pkgOf(active))
                        && seenWin.add(active.getWindowId()))
                    roots.add(active);
                else {
                    try { active.recycle(); }
                    catch (Throwable ignored) { }
                }
            }
            java.util.List<AccessibilityWindowInfo> wins = getWindows();
            if (wins != null && roots.size() < 6)
                for (AccessibilityWindowInfo w : wins) {
                    if (roots.size() >= 6) break;
                    try {
                        AccessibilityNodeInfo r = w.getRoot();
                        if (r == null) continue;
                        if (pkg.equals(pkgOf(r))
                                && seenWin.add(r.getWindowId()))
                            roots.add(r);
                        else {
                            try { r.recycle(); }
                            catch (Throwable ignored) { }
                        }
                    } catch (Throwable ignored) { }
                }
        } catch (Throwable ignored) { }
        return roots;
    }
    private boolean overlayStillPresent(String pkg, Rect overlay) {
        if (overlay == null) return false;
        java.util.List<AccessibilityNodeInfo> roots =
                allWindowRoots(pkg);
        try {
            for (AccessibilityNodeInfo root : roots) {
                ArrayDeque<AccessibilityNodeInfo> q = new ArrayDeque<>();
                q.add(root);
                int seen = 0;
                while (!q.isEmpty() && seen < 4000) {
                    AccessibilityNodeInfo n = q.poll(); seen++;
                    if (n != root && n.isVisibleToUser()
                            && !n.isScrollable() && !n.isEditable()) {
                        CharSequence cn = n.getClassName();
                        if (cn == null
                                || !cn.toString().contains("WebView")) {
                            Rect r = new Rect();
                            n.getBoundsInScreen(r);
                            if (Math.abs(r.centerX()
                                        - overlay.centerX()) <= 24
                                    && Math.abs(r.centerY()
                                        - overlay.centerY()) <= 24
                                    && Math.abs(r.width()
                                        - overlay.width()) <= 24
                                    && Math.abs(r.height()
                                        - overlay.height()) <= 24)
                                return true;
                        }
                    }
                    for (int i = 0; i < n.getChildCount(); i++) {
                        AccessibilityNodeInfo c = n.getChild(i);
                        if (c != null) q.add(c);
                    }
                }
            }
            return false;
        } catch (Throwable t) {
            return false;
        } finally {
            for (AccessibilityNodeInfo r : roots) {
                try { r.recycle(); } catch (Throwable ignored) { }
            }
        }
    }
    private boolean presentSmallNodeAt(String pkg, int cx, int cy,
            int w, int h, String nodeSig) {
        java.util.List<AccessibilityNodeInfo> roots =
                allWindowRoots(pkg);
        if (roots.isEmpty()) return false;
        try {
            for (AccessibilityNodeInfo root : roots) {
            ArrayDeque<AccessibilityNodeInfo> q = new ArrayDeque<>();
            q.add(root);
            int seen = 0;
            while (!q.isEmpty() && seen < 4000) {
                AccessibilityNodeInfo n = q.poll(); seen++;
                if (n.isVisibleToUser()) {
                    Rect r = new Rect(); n.getBoundsInScreen(r);
                    // v3.31 签名比对：旧版同点 60px 内任意小
                    // 节点就算没关掉，关掉后底下页面小图标压
                    // 同点就误判失败+拉黑。有签名只认签名一致
                    // （id/文字/说明同、尺寸相近、位置相近）；
                    // 无签名自绘叉要求位置尺寸都紧贴才算还在
                    if (r.width() > 0 && r.height() > 0
                            && r.contains(cx, cy)) {
                    if (nodeSig != null && !nodeSig.isEmpty()) {
                        String cur = nodeSignature(n, r);
                        String[] a = nodeSig.split("\\|", -1);
                        String[] b = cur.split("\\|", -1);
                        if (a.length == 4 && b.length == 4
                                && a[0].equals(b[0]) && a[1].equals(b[1])
                                && a[2].equals(b[2])
                                && Math.abs(r.width() - w) <= 20
                                && Math.abs(r.height() - h) <= 20
                                && Math.abs(r.centerX() - cx) <= 20
                                && Math.abs(r.centerY() - cy) <= 20)
                            return true;
                    } else if (Math.abs(r.centerX() - cx) <= 24
                            && Math.abs(r.centerY() - cy) <= 24
                            && Math.abs(r.width() - w) <= Math.max(16, w / 3)
                            && Math.abs(r.height() - h) <= Math.max(16, h / 3)) {
                        return true;
                    }
                    }
                }
                for (int i = 0; i < n.getChildCount(); i++) {
                    AccessibilityNodeInfo c = n.getChild(i);
                    if (c != null) q.add(c);
                }
            }
            }
            return false;
        } catch (Throwable t) {
            return false;
        } finally {
            for (AccessibilityNodeInfo r : roots) {
                try { r.recycle(); } catch (Throwable ignored) { }
            }
        }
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
                if (changed) {
                    if (xp > 0 && yp > 0)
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
    private int[] splashPointMemory(String pkg) {
        try {
            if (splashPointMem == null) {
                splashPointMem = new java.util.HashMap<>();
                String txt = readFile("splash_points.txt");
                for (String line : txt.split("\n")) {
                    String[] f = line.trim().split(" ");
                    if (f.length == 3) {
                        int x = Integer.parseInt(f[1]);
                        int y = Integer.parseInt(f[2]);
                        if (x >= 80 && x <= 99 && y >= 2 && y <= 25)
                            splashPointMem.put(f[0], new int[]{x, y});
                    }
                }
            }
            return splashPointMem.get(pkg);
        } catch (Throwable t) { return null; }
    }
    private void saveSplashPoint(String pkg, int xp, int yp) {
        try {
            if (splashPointMem == null) splashPointMemory(pkg);
            if (splashPointMem == null)
                splashPointMem = new java.util.HashMap<>();
            splashPointMem.put(pkg, new int[]{xp, yp});
            StringBuilder sb = new StringBuilder();
            for (java.util.Map.Entry<String, int[]> e
                    : splashPointMem.entrySet()) {
                sb.append(e.getKey()).append(' ')
                  .append(e.getValue()[0]).append(' ')
                  .append(e.getValue()[1]).append('\n');
                if (sb.length() > 8192) break;
            }
            FileOutputStream o = new FileOutputStream(
                    new File(floatDir(), "splash_points.txt"));
            o.write(sb.toString().getBytes("UTF-8"));
            o.close();
        } catch (Throwable ignored) { }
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
                        if (r.width() > 0 && r.width() <= 640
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
            String sig = pkg + "|" + windowId + "|" + lastWindowMs;
            if (sig.equals(splashDumpSig) && now - splashDumpMs < 1500)
                return;
            splashDumpSig = sig;
            splashDumpMs = now;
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
                    new File(floatDir(), "splash_tree.txt"));
            o.write(out.toString().getBytes("UTF-8"));
            o.close();
        } catch (Throwable ignored) { }
    }
    // v3.31 网页叉候选打分：关闭文案最强，其次可点、右侧、
    // 下半屏、面积小；面积只加一点，不再最小者直接胜出
    static int webIconScore(AccessibilityNodeInfo n, String text,
            String desc, Rect r, Rect root) {
        int score = 0;
        if (isExactWebClose(text) || isExactWebClose(desc)) score += 40;
        if (n.isClickable()) score += 20;
        if (root.width() > 0 && r.centerX()
                > root.left + root.width() * 3 / 4) score += 15;
        if (root.height() > 0 && r.centerY()
                > root.top + root.height() / 2) score += 10;
        int area = Math.max(1, r.width() * r.height());
        score += Math.max(0, 12 - area / 2500);
        return score;
    }
    // v3.31 浏览器节点树采样落盘（脱敏同 splash_tree，
    // browser_tree.txt 覆盖写、5 秒节流；头行带 seen 与
    // 候选数，诊断直接看上次浏览器扫描情况）
    private void maybeDumpBrowser(String pkg, int windowId, long now,
            int seen, int candidates, String rootPkg, String idDist,
            StringBuilder treeDump) {
        try {
            StringBuilder out = new StringBuilder();
            out.append("time=").append(now).append(" pkg=").append(pkg)
                .append(" rootPkg=").append(rootPkg)
                .append(" ").append(idDist)
                .append(" window=").append(windowId)
                .append(" seen=").append(seen)
                .append(" candidates=").append(candidates)
                .append('\n').append(treeDump);
            if (out.length() > 65536) out.setLength(65536);
            // v3.31 异步写：采样落盘不占扫描线程，节流已在
            // 调用处（5 秒一帧），写失败静默不影响关闭逻辑
            final byte[] data = out.toString().getBytes("UTF-8");
            final File dst = new File(floatDir(), "browser_tree.txt");
            // v3.32 多窗口诊断独立文件 browser_windows.txt：
            // 活动窗口只有浏览器外壳（seen=46）时网页内容
            // 可能在另一个窗口，把所有窗口根节点倒出来定因
            StringBuilder win = new StringBuilder();
            win.append("time=").append(now).append(" pkg=").append(pkg)
               .append('\n').append(dumpAllWindows());
            if (win.length() > 131072) win.setLength(131072);
            final byte[] winData = win.toString().getBytes("UTF-8");
            final File winDst = new File(floatDir(), "browser_windows.txt");
            new Thread(new Runnable() {
                @Override public void run() {
                    try {
                        FileOutputStream o = new FileOutputStream(dst);
                        o.write(data); o.close();
                        FileOutputStream o2 = new FileOutputStream(winDst);
                        o2.write(winData); o2.close();
                    } catch (Throwable ignored) { }
                }
            }).start();
        } catch (Throwable ignored) { }
    }
    // v3.32 所有窗口节点树摘要（脱敏同上）：每窗头行带
    // 窗口 id/类型/层级/焦点/包名/范围与节点数，节点
    // 每窗最多 200 个、最多 6 窗，防诊断文件过大
    private StringBuilder dumpAllWindows() {
        StringBuilder sb = new StringBuilder();
        try {
            java.util.List<AccessibilityWindowInfo> wins = getWindows();
            if (wins == null) return sb.append("windows=null\n");
            sb.append("windows=").append(wins.size()).append('\n');
            int wi = 0;
            for (AccessibilityWindowInfo w : wins) {
                if (wi >= 6) break;
                wi++;
                AccessibilityNodeInfo r = null;
                try {
                    r = w.getRoot();
                    Rect wr = new Rect(); w.getBoundsInScreen(wr);
                    sb.append("win").append(wi)
                      .append(" id=").append(w.getId())
                      .append(" type=").append(w.getType())
                      .append(" layer=").append(w.getLayer())
                      .append(" focused=").append(w.isFocused() ? 1 : 0)
                      .append(" active=").append(w.isActive() ? 1 : 0)
                      .append(" pkg=").append(r == null ? "null" : pkgOf(r))
                      .append(" b=[").append(wr.left).append(',')
                      .append(wr.top).append(',').append(wr.right)
                      .append(',').append(wr.bottom).append("]\n");
                    if (r == null) continue;
                    java.util.ArrayDeque<AccessibilityNodeInfo> q =
                            new java.util.ArrayDeque<>();
                    q.add(r);
                    int nSeen = 0;
                    while (!q.isEmpty() && nSeen < 200) {
                        AccessibilityNodeInfo n = q.poll();
                        nSeen++;
                        Rect db = new Rect(); n.getBoundsInScreen(db);
                        sb.append(" w").append(wi).append('-').append(nSeen)
                          .append(" t=").append(maskLabel(str(n.getText())))
                          .append(" d=").append(maskLabel(
                                  str(n.getContentDescription())))
                          .append(" id=").append(n.getViewIdResourceName())
                          .append(" b=[").append(db.left).append(',')
                          .append(db.top).append(',').append(db.right)
                          .append(',').append(db.bottom).append("] clk=")
                          .append(n.isClickable() ? 1 : 0)
                          .append(" vis=").append(n.isVisibleToUser() ? 1 : 0)
                          .append('\n');
                        for (int i = 0; i < n.getChildCount(); i++) {
                            AccessibilityNodeInfo c = n.getChild(i);
                            if (c != null) q.add(c);
                        }
                    }
                    sb.append(" win").append(wi).append(" nodes>=")
                      .append(nSeen).append('\n');
                } catch (Throwable ignored) {
                } finally {
                    if (r != null) {
                        try { r.recycle(); } catch (Throwable ignored) { }
                    }
                }
            }
        } catch (Throwable ignored) { }
        return sb;
    }
    // 网页叉位置记忆文件：包名 窗口类型 x y 时间戳，
    // 只存坐标不存页面内容；30 分钟过期自动失效
    private int[] webCloseMemory(String pkg, long now) {
        try {
            for (String line : readFile("webclose_points.txt")
                    .split("\n")) {
                String[] f = line.trim().split(" ");
                if (f.length == 5 && f[0].equals(pkg)
                        && f[1].equals("webpopup")) {
                    long ts = Long.parseLong(f[4]);
                    if (now - ts > 30 * 60 * 1000L) return null;
                    return new int[]{Integer.parseInt(f[2]),
                            Integer.parseInt(f[3])};
                }
            }
        } catch (Throwable ignored) { }
        return null;
    }
    private void saveWebClosePoint(String pkg, int x, int y) {
        try {
            StringBuilder sb = new StringBuilder();
            for (String line : readFile("webclose_points.txt")
                    .split("\n")) {
                String[] f = line.trim().split(" ");
                if (f.length == 5 && !(f[0].equals(pkg)
                        && f[1].equals("webpopup")))
                    sb.append(line.trim()).append('\n');
            }
            sb.append(pkg).append(" webpopup ").append(x).append(' ')
              .append(y).append(' ')
              .append(System.currentTimeMillis()).append('\n');
            if (sb.length() > 8192) sb.setLength(8192);
            FileOutputStream o = new FileOutputStream(
                    new File(floatDir(), "webclose_points.txt"));
            o.write(sb.toString().getBytes("UTF-8"));
            o.close();
        } catch (Throwable ignored) { }
    }
    private synchronized void recordClick(String what, String pkg) {
        // 点击记录落盘，诊断可查自动跳过/关闭到底点没点
        // v3.32 去重：验证与兜底两条路径同毫秒各记一条，
        // 同动作同包 100ms 内重复只记第一条
        long nowMs = System.currentTimeMillis();
        String key = what + " " + pkg;
        if (key.equals(lastRecordKey) && nowMs - lastRecordMs < 100) return;
        lastRecordKey = key;
        lastRecordMs = nowMs;
        try {
            java.io.FileOutputStream o = new java.io.FileOutputStream(
                    new File(floatDir(), "a11y_clicks.txt"), true);
            o.write((nowMs + " " + what + " " + pkg + "\n")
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
        StringBuilder b = new StringBuilder();
        for (char c : s.toCharArray()) {
            if (c >= '！' && c <= '～') c = (char) (c - 0xFEE0);
            if (c == '　') c = ' ';
            b.append(c);
        }
        return b.toString().replaceAll("[\\s\\[\\]【】()（）·|/\\-—_]", "");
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
        if (s.length() <= 16 && norm(s).contains("跳过")
                && !s.contains("。") && !s.contains("，")
                && !s.contains("、") && !s.contains("？")
                && !s.contains("！"))
            return true;
        return low.length() <= 16 && low.contains("skip")
                && !low.contains(".") && !low.contains(",");
    }

    // v3.21 关广告后提示的关闭文案（只在刚点过广告时点，见 scan）
    static boolean isPromptDismiss(String s) {
        if (s.isEmpty() || s.length() > 10 || never(s)) return false;
        String t = norm(s);
        return t.equals("知道了") || t.equals("我知道了")
                || t.equals("好的") || t.equals("了解了")
                || t.equals("关闭提示") || t.equals("不再提示")
                || t.equalsIgnoreCase("gotit") || t.equalsIgnoreCase("ok");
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
        String t = norm(s);
        return t.equals("广告") || t.equals("推广") || t.equals("广告信息")
                || t.equals("推广信息") || t.equals("广告推荐")
                || t.equals("赞助") || t.equals("赞助内容")
                || t.equalsIgnoreCase("ad") || t.equalsIgnoreCase("sponsored")
                || t.equalsIgnoreCase("promoted");
    }

    // 关闭按钮：文字/说明就是关闭类或叉号
    static boolean isClose(String s) {
        // v3.31 包含匹配：旧版精确匹配+长度上限 12，
        // 「Close ad」「关闭此悬浮窗」这类带文字叉认不出，
        // 无字兜底又要求无标签，两条路都不进候选。现归一化
        // 后包含关闭/close/dismiss 即算，长度上限 24 挡整句
        // 正文，绝不点字样过滤保留
        if (s.isEmpty() || s.length() > 24 || never(s)) return false;
        String t = norm(s);
        String low = t.toLowerCase();
        return t.equals("×") || t.equals("✕") || t.equals("✖")
                || t.equals("╳") || t.equals("✗")
                || low.equals("x")
                || t.contains("关闭") || low.contains("close")
                || low.contains("dismiss")
                || t.equals("不再显示");
    }
}
