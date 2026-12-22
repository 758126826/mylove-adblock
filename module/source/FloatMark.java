// My Love 去广告：悬浮标记助手（自写，GPL-3.0）。
// 由 ctl.sh 以 app_process 以 root 常驻调用：
//   CLASSPATH=<moddir>/floatmark.dex app_process /system/bin mlmeta.FloatMark <ctl.sh路径> <data目录>
// 屏幕上加一个可拖动小按钮「标记广告」；点开后执行 ctl.sh mark-capture 180，
// 把 JSON candidates 里的域名列成按钮，点某个域名执行 ctl.sh mark-block <domain>
// 并显示结果；面板里有「关闭悬浮」退出。不注入、不挂载，只用 WindowManager 悬浮窗。
// 全部用反射调用 framework，避免编译期依赖 android.jar（仿 AppMeta.java）。
// 窗口类型先试 TYPE_APPLICATION_OVERLAY(2038)，失败依次回退
// TYPE_PHONE(2002)、TYPE_SYSTEM_ALERT(2003)；全部失败或任何异常都写
// <data>/floatmark.log 后干净退出，不崩循环、不反复重试。
package mlmeta;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.io.Writer;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class FloatMark {
    // WindowManager.LayoutParams 窗口类型与标志（数值写死，避免依赖 android.jar）
    static final int TYPE_APPLICATION_OVERLAY = 2038;
    static final int TYPE_PHONE = 2002;
    static final int TYPE_SYSTEM_ALERT = 2003;
    static final int TYPE_SYSTEM_OVERLAY = 2006;
    static final int TYPE_SYSTEM_ERROR = 2010;
    static final int TYPE_ACCESSIBILITY_OVERLAY = 2032;
    static final int FLAG_NOT_FOCUSABLE = 0x00000008;
    static final int FLAG_NOT_TOUCH_MODAL = 0x00000020;
    static final int FLAG_LAYOUT_IN_SCREEN = 0x00000100;
    static final int FORMAT_TRANSLUCENT = -3; // PixelFormat.TRANSLUCENT
    static final int GRAVITY_TOP_LEFT = 0x30 | 0x03;
    static final int MATCH_PARENT = -1;
    static final int WRAP_CONTENT = -2;
    // MotionEvent 动作
    static final int ACTION_DOWN = 0;
    static final int ACTION_UP = 1;
    static final int ACTION_MOVE = 2;
    static final int ACTION_CANCEL = 3;

    static String ctlPath;
    static File dataDir;
    static File logFile;
    static Object ctx;          // system Context
    static Object wm;           // WindowManager
    static Object handler;      // 主线程 Handler
    static float density = 2.0f;
    static int screenW = 1080;
    static int screenH = 1920;
    static int winType = 0;     // 实际加窗成功的类型
    static Object btnView;      // 小按钮
    static Object panelView;    // 展开面板
    static Object btnParams;    // WindowManager.LayoutParams
    static Object panelParams;
    static Object statusView;   // 面板状态文字
    static Object listLayout;   // 面板域名列表容器
    static boolean panelOpen = false;
    static boolean busy = false; // 正在执行 ctl 命令
    static long lastDragLogMs = 0;

    // ---------- 反射小工具（仿 AppMeta.java） ----------
    static Object call(Object obj, String name, Class<?>[] types, Object... args)
            throws Exception {
        Method m = obj.getClass().getMethod(name, types);
        m.setAccessible(true);
        try {
            return m.invoke(obj, args);
        } catch (InvocationTargetException e) {
            Throwable c = e.getCause();
            if (c instanceof Exception) throw (Exception) c;
            throw e;
        }
    }

    static Object callStatic(String cls, String name, Class<?>[] types, Object... args)
            throws Exception {
        Class<?> c = Class.forName(cls);
        Method m = c.getMethod(name, types);
        m.setAccessible(true);
        try {
            return m.invoke(null, args);
        } catch (InvocationTargetException e) {
            Throwable cause = e.getCause();
            if (cause instanceof Exception) throw (Exception) cause;
            throw e;
        }
    }

    static Object newObj(String cls, Class<?>[] types, Object... args) throws Exception {
        Constructor<?> ctor = Class.forName(cls).getConstructor(types);
        ctor.setAccessible(true);
        try {
            return ctor.newInstance(args);
        } catch (InvocationTargetException e) {
            Throwable c = e.getCause();
            if (c instanceof Exception) throw (Exception) c;
            throw e;
        }
    }

    static Object field(Object obj, String name) throws Exception {
        Field f = obj.getClass().getField(name);
        f.setAccessible(true);
        return f.get(obj);
    }

    static void setField(Object obj, String name, Object value) throws Exception {
        Field f = obj.getClass().getField(name);
        f.setAccessible(true);
        f.set(obj, value);
    }

    /** 可选美化调用：失败只记日志，不影响主流程。 */
    static void safeCall(Object obj, String name, Class<?>[] types, Object... args) {
        try {
            call(obj, name, types, args);
        } catch (Throwable t) {
            log("可选调用失败 " + name + ": " + t);
        }
    }

    // ---------- 日志：<data>/floatmark.log，追加写，永不抛异常 ----------
    static synchronized void log(String msg) {
        String line = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)
                .format(new Date()) + " " + msg + "\n";
        System.err.print("[FloatMark] " + line);
        if (logFile == null) return;
        Writer w = null;
        try {
            w = new OutputStreamWriter(new FileOutputStream(logFile, true), "UTF-8");
            w.write(line);
            w.flush();
        } catch (Throwable ignored) {
        } finally {
            if (w != null) try { w.close(); } catch (Throwable ignored) { }
        }
    }

    static void logErr(String msg, Throwable t) {
        StringWriter sw = new StringWriter();
        if (t != null) t.printStackTrace(new PrintWriter(sw));
        log(msg + (t == null ? "" : ": " + t + "\n" + sw.toString().trim()));
    }

    static int dp(int v) {
        return Math.max(1, Math.round(v * density));
    }

    // ---------- 控件构造（全反射） ----------
    static Object makeText(String text, float sizeSp, int color, int bg) throws Exception {
        Object tv = newObj("android.widget.TextView",
                new Class<?>[]{Class.forName("android.content.Context")}, ctx);
        call(tv, "setText", new Class<?>[]{CharSequence.class}, text);
        call(tv, "setTextSize", new Class<?>[]{float.class}, sizeSp);
        call(tv, "setTextColor", new Class<?>[]{int.class}, color);
        if (bg != 0) call(tv, "setBackgroundColor", new Class<?>[]{int.class}, bg);
        return tv;
    }

    static Object makeButton(String text, float sizeSp, int color, int bg) throws Exception {
        Object b = newObj("android.widget.Button",
                new Class<?>[]{Class.forName("android.content.Context")}, ctx);
        call(b, "setText", new Class<?>[]{CharSequence.class}, text);
        call(b, "setTextSize", new Class<?>[]{float.class}, sizeSp);
        call(b, "setTextColor", new Class<?>[]{int.class}, color);
        call(b, "setBackgroundColor", new Class<?>[]{int.class}, bg);
        safeCall(b, "setAllCaps", new Class<?>[]{boolean.class}, false);
        safeCall(b, "setMinWidth", new Class<?>[]{int.class}, 0);
        safeCall(b, "setMinimumWidth", new Class<?>[]{int.class}, 0);
        safeCall(b, "setMinHeight", new Class<?>[]{int.class}, 0);
        safeCall(b, "setMinimumHeight", new Class<?>[]{int.class}, 0);
        return b;
    }

    static Object linearParams(int w, int h) throws Exception {
        return newObj("android.widget.LinearLayout$LayoutParams",
                new Class<?>[]{int.class, int.class}, w, h);
    }

    static Object linearParamsW(int w, int h, float weight) throws Exception {
        return newObj("android.widget.LinearLayout$LayoutParams",
                new Class<?>[]{int.class, int.class, float.class}, w, h, weight);
    }

    static void addChild(Object parent, Object child, Object params) throws Exception {
        if (params == null) {
            call(parent, "addView",
                    new Class<?>[]{Class.forName("android.view.View")}, child);
        } else {
            call(parent, "addView",
                    new Class<?>[]{Class.forName("android.view.View"),
                            Class.forName("android.view.ViewGroup$LayoutParams")},
                    child, params);
        }
    }

    static void setPadding(Object v, int l, int t, int r, int b) throws Exception {
        call(v, "setPadding",
                new Class<?>[]{int.class, int.class, int.class, int.class},
                dp(l), dp(t), dp(r), dp(b));
    }

    static void setTextOf(Object v, String text) {
        try {
            call(v, "setText", new Class<?>[]{CharSequence.class}, text);
        } catch (Throwable t) {
            logErr("setText 失败", t);
        }
    }

    // 点击监听：动态代理实现 View.OnClickListener
    static void setClick(Object view, final Runnable action) throws Exception {
        Class<?> listenerCls = Class.forName("android.view.View$OnClickListener");
        Object listener = Proxy.newProxyInstance(
                FloatMark.class.getClassLoader(), new Class<?>[]{listenerCls},
                new InvocationHandler() {
                    public Object invoke(Object proxy, Method method, Object[] args) {
                        if ("onClick".equals(method.getName())) {
                            try {
                                action.run();
                            } catch (Throwable t) {
                                logErr("点击处理异常，退出", t);
                                shutdown(1);
                            }
                        }
                        return null;
                    }
                });
        call(view, "setOnClickListener", new Class<?>[]{listenerCls}, listener);
    }

    interface TouchCb {
        boolean onTouch(Object view, Object event) throws Exception;
    }

    // 触摸监听：动态代理实现 View.OnTouchListener（拖动用）
    static void setTouch(Object view, final TouchCb cb) throws Exception {
        Class<?> listenerCls = Class.forName("android.view.View$OnTouchListener");
        Object listener = Proxy.newProxyInstance(
                FloatMark.class.getClassLoader(), new Class<?>[]{listenerCls},
                new InvocationHandler() {
                    public Object invoke(Object proxy, Method method, Object[] args) {
                        if ("onTouch".equals(method.getName())
                                && args != null && args.length == 2) {
                            try {
                                return cb.onTouch(args[0], args[1]);
                            } catch (Throwable t) {
                                logErr("触摸处理异常，退出", t);
                                shutdown(1);
                            }
                        }
                        return false;
                    }
                });
        call(view, "setOnTouchListener", new Class<?>[]{listenerCls}, listener);
    }

    // ---------- 悬浮窗 ----------
    static Object makeWinParams(int w, int h, int type, int x, int y) throws Exception {
        Object p = newObj("android.view.WindowManager$LayoutParams",
                new Class<?>[]{int.class, int.class, int.class, int.class, int.class},
                w, h, type,
                FLAG_NOT_FOCUSABLE | FLAG_NOT_TOUCH_MODAL | FLAG_LAYOUT_IN_SCREEN,
                FORMAT_TRANSLUCENT);
        setField(p, "gravity", GRAVITY_TOP_LEFT);
        try { setField(p, "packageName", "android"); } catch (Throwable ignored) { }
        setField(p, "x", x);
        setField(p, "y", y);
        return p;
    }

    static void addWindow(Object view, Object params) throws Exception {
        call(wm, "addView",
                new Class<?>[]{Class.forName("android.view.View"),
                        Class.forName("android.view.ViewGroup$LayoutParams")},
                view, params);
    }

    static void removeWindow(Object view) {
        try {
            call(wm, "removeView",
                    new Class<?>[]{Class.forName("android.view.View")}, view);
        } catch (Throwable t) {
            logErr("removeView 失败（忽略）", t);
        }
    }

    static void updateWindow(Object view, Object params) {
        try {
            call(wm, "updateViewLayout",
                    new Class<?>[]{Class.forName("android.view.View"),
                            Class.forName("android.view.ViewGroup$LayoutParams")},
                    view, params);
        } catch (Throwable t) {
            long now = System.currentTimeMillis();
            if (now - lastDragLogMs > 5000) { // 拖动中失败不刷日志
                lastDragLogMs = now;
                logErr("updateViewLayout 失败", t);
            }
        }
    }

    static int clampX(int x) {
        return Math.max(0, Math.min(x, Math.max(0, screenW - dp(64))));
    }

    static int clampY(int y) {
        return Math.max(0, Math.min(y, Math.max(0, screenH - dp(64))));
    }

    /**
     * 给 view 装拖动：按住移动改 params 的 x/y；几乎没移动就当点击（tap 可为 null）。
     * paramsGetter 在每次按下时取当前 LayoutParams（小按钮/面板各一份）。
     */
    static void installDrag(Object view, final Object[] paramsHolder,
                            final Runnable tap) throws Exception {
        setTouch(view, new TouchCb() {
            float downRawX, downRawY;
            int startX, startY;
            boolean moved;

            public boolean onTouch(Object v, Object ev) throws Exception {
                int action = ((Number) call(ev, "getAction", new Class<?>[0])).intValue();
                float rawX = ((Number) call(ev, "getRawX", new Class<?>[0])).floatValue();
                float rawY = ((Number) call(ev, "getRawY", new Class<?>[0])).floatValue();
                Object params = paramsHolder[0];
                if (action == ACTION_DOWN) {
                    downRawX = rawX;
                    downRawY = rawY;
                    startX = ((Number) field(params, "x")).intValue();
                    startY = ((Number) field(params, "y")).intValue();
                    moved = false;
                    return true;
                } else if (action == ACTION_MOVE) {
                    int dx = Math.round(rawX - downRawX);
                    int dy = Math.round(rawY - downRawY);
                    if (Math.abs(dx) > dp(8) || Math.abs(dy) > dp(8)) moved = true;
                    if (moved) {
                        setField(params, "x", clampX(startX + dx));
                        setField(params, "y", clampY(startY + dy));
                        updateWindow(v, params);
                    }
                    return true;
                } else if (action == ACTION_UP || action == ACTION_CANCEL) {
                    if (!moved && action == ACTION_UP && tap != null) tap.run();
                    return true;
                }
                return false;
            }
        });
    }

    // ---------- 执行 ctl.sh ----------
    static class CtlResult {
        int exit = -1;
        String out = "";
        String error = null; // 进程级错误（启动失败/超时）
    }

    static CtlResult runCtl(String... args) {
        CtlResult r = new CtlResult();
        List<String> cmd = new ArrayList<String>();
        cmd.add(new File("/system/bin/sh").exists() ? "/system/bin/sh" : "sh");
        cmd.add(ctlPath);
        for (String a : args) cmd.add(a);
        Process proc = null;
        try {
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.redirectErrorStream(true);
            String path = pb.environment().get("PATH");
            if (path == null || !path.contains("/system/bin")) {
                pb.environment().put("PATH",
                        "/system/bin:/system/xbin:/vendor/bin:" + (path == null ? "" : path));
            }
            proc = pb.start();
            final Process p = proc;
            final StringBuilder sb = new StringBuilder();
            Thread reader = new Thread(new Runnable() {
                public void run() {
                    try {
                        BufferedReader br = new BufferedReader(new InputStreamReader(
                                p.getInputStream(), "UTF-8"));
                        char[] buf = new char[4096];
                        int n;
                        while ((n = br.read(buf)) > 0) {
                            synchronized (sb) {
                                if (sb.length() < 262144) sb.append(buf, 0, n);
                            }
                        }
                    } catch (Throwable ignored) {
                    }
                }
            });
            reader.setDaemon(true);
            reader.start();
            long deadline = System.currentTimeMillis() + 30000;
            while (true) {
                try {
                    r.exit = proc.exitValue();
                    break;
                } catch (IllegalThreadStateException still) {
                    if (System.currentTimeMillis() > deadline) {
                        proc.destroy();
                        r.error = "命令超时（30 秒）";
                        break;
                    }
                    Thread.sleep(100);
                }
            }
            reader.join(2000);
            synchronized (sb) {
                r.out = sb.toString();
            }
        } catch (Throwable t) {
            r.error = String.valueOf(t);
            logErr("执行 ctl 失败 " + cmd, t);
            if (proc != null) try { proc.destroy(); } catch (Throwable ignored) { }
        }
        return r;
    }

    static void postUi(Runnable r) {
        try {
            call(handler, "post", new Class<?>[]{Runnable.class}, r);
        } catch (Throwable t) {
            logErr("postUi 失败，退出", t);
            shutdown(1);
        }
    }

    // ---------- JSON 解析（容错：candidates 为对象数组或字符串数组） ----------
    static String unescapeJson(String s) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < s.length()) {
                char n = s.charAt(++i);
                switch (n) {
                    case 'n': sb.append('\n'); break;
                    case 't': sb.append('\t'); break;
                    case 'r': sb.append('\r'); break;
                    case 'u':
                        if (i + 4 < s.length()) {
                            try {
                                sb.append((char) Integer.parseInt(
                                        s.substring(i + 1, i + 5), 16));
                                i += 4;
                            } catch (NumberFormatException e) {
                                sb.append('u');
                            }
                        } else sb.append('u');
                        break;
                    default: sb.append(n); break;
                }
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    static String jsonString(String obj, String key) {
        Matcher m = Pattern.compile(
                "\"" + Pattern.quote(key) + "\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"")
                .matcher(obj);
        return m.find() ? unescapeJson(m.group(1)).trim() : null;
    }

    static int jsonInt(String obj, String key) {
        Matcher m = Pattern.compile(
                "\"" + Pattern.quote(key) + "\"\\s*:\\s*(-?\\d+)").matcher(obj);
        if (!m.find()) return -1;
        try {
            return Integer.parseInt(m.group(1));
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    /** 取 "key":[...] 的数组文本（处理字符串内括号）；找不到返回 null。 */
    static String extractArray(String json, String key) {
        int k = json.indexOf("\"" + key + "\"");
        if (k < 0) return null;
        int start = json.indexOf('[', k);
        if (start < 0) return null;
        int depth = 0;
        boolean inStr = false, esc = false;
        for (int i = start; i < json.length(); i++) {
            char c = json.charAt(i);
            if (inStr) {
                if (esc) esc = false;
                else if (c == '\\') esc = true;
                else if (c == '"') inStr = false;
            } else if (c == '"') inStr = true;
            else if (c == '[') depth++;
            else if (c == ']') {
                depth--;
                if (depth == 0) return json.substring(start, i + 1);
            }
        }
        return json.substring(start);
    }

    static final Pattern DOMAIN_RE = Pattern.compile(
            "^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$");

    static boolean isDomain(String s) {
        return s != null && s.length() >= 4 && s.length() <= 253
                && DOMAIN_RE.matcher(s).matches() && s.contains(".");
    }

    /**
     * 解析 mark-capture 输出，返回 [域名, 按钮显示文字] 列表（去重、最多 50 条）。
     * 兼容 candidates:[{"domain":..,"count":..,"app":..}] 与 candidates:["a.com"]；
     * 没有 candidates 时退回全文找 "domain" 字段。
     */
    static List<String[]> parseCandidates(String json) {
        List<String[]> out = new ArrayList<String[]>();
        if (json == null) return out;
        String scope = extractArray(json, "candidates");
        if (scope == null) scope = json;
        LinkedHashSet<String> seen = new LinkedHashSet<String>();

        // 对象形式：逐个 {...} 取 domain/host + count + app
        int i = 0;
        while (i < scope.length() && out.size() < 50) {
            int s = scope.indexOf('{', i);
            if (s < 0) break;
            int depth = 0, e = -1;
            boolean inStr = false, esc = false;
            for (int j = s; j < scope.length(); j++) {
                char c = scope.charAt(j);
                if (inStr) {
                    if (esc) esc = false;
                    else if (c == '\\') esc = true;
                    else if (c == '"') inStr = false;
                } else if (c == '"') inStr = true;
                else if (c == '{') depth++;
                else if (c == '}') {
                    depth--;
                    if (depth == 0) { e = j; break; }
                }
            }
            if (e < 0) break;
            String obj = scope.substring(s, e + 1);
            i = e + 1;
            String domain = jsonString(obj, "domain");
            if (!isDomain(domain)) domain = jsonString(obj, "host");
            if (!isDomain(domain)) continue;
            domain = domain.toLowerCase(Locale.US);
            if (!seen.add(domain)) continue;
            int count = jsonInt(obj, "count");
            if (count < 0) count = jsonInt(obj, "hits");
            if (count < 0) count = jsonInt(obj, "times");
            String app = jsonString(obj, "app");
            if (app == null) app = jsonString(obj, "appName");
            if (app == null) app = jsonString(obj, "label");
            if (app == null) app = jsonString(obj, "package");
            StringBuilder label = new StringBuilder(domain);
            if (count > 0) label.append("  ×").append(count);
            if (app != null && !app.isEmpty() && !app.equals(domain)) {
                label.append("  （").append(app).append("）");
            }
            out.add(new String[]{domain, label.toString()});
        }
        if (!out.isEmpty()) return out;

        // 字符串数组形式：candidates:["ads.example.com", ...]
        Matcher m = Pattern.compile("\"([A-Za-z0-9][A-Za-z0-9.-]*\\.[A-Za-z]{2,})\"")
                .matcher(scope);
        while (m.find() && out.size() < 50) {
            String domain = m.group(1).toLowerCase(Locale.US);
            if (isDomain(domain) && seen.add(domain)) {
                out.add(new String[]{domain, domain});
            }
        }
        return out;
    }

    /** 从 ctl 输出里提一句人话：message/msg/error 字段优先，否则原文截断。 */
    static String resultMessage(CtlResult r) {
        String msg = jsonString(r.out, "message");
        if (msg == null) msg = jsonString(r.out, "msg");
        if (msg == null) msg = jsonString(r.out, "error");
        if (msg != null && !msg.isEmpty()) return msg;
        if (r.error != null) return r.error;
        String raw = r.out == null ? "" : r.out.trim();
        if (raw.length() > 200) raw = raw.substring(0, 200) + "…";
        return raw;
    }

    static boolean resultOk(CtlResult r) {
        if (r.error != null || r.exit != 0) return false;
        String compact = r.out == null ? "" : r.out.replace(" ", "").replace("\t", "");
        return !compact.contains("\"ok\":false");
    }

    // ---------- 面板动作 ----------
    static void showPanel() {
        try {
            int bx = ((Number) field(btnParams, "x")).intValue();
            int by = ((Number) field(btnParams, "y")).intValue();
            int pw = ((Number) field(panelParams, "width")).intValue();
            setField(panelParams, "x", Math.max(0, Math.min(bx, screenW - pw)));
            setField(panelParams, "y", clampY(by));
            removeWindow(btnView);
            addWindow(panelView, panelParams);
            panelOpen = true;
            refreshCandidates();
        } catch (Throwable t) {
            logErr("展开面板失败，退出", t);
            shutdown(1);
        }
    }

    static void showButton() {
        try {
            int px = ((Number) field(panelParams, "x")).intValue();
            int py = ((Number) field(panelParams, "y")).intValue();
            setField(btnParams, "x", clampX(px));
            setField(btnParams, "y", clampY(py));
            removeWindow(panelView);
            addWindow(btnView, btnParams);
            panelOpen = false;
        } catch (Throwable t) {
            logErr("收起面板失败，退出", t);
            shutdown(1);
        }
    }

    static void refreshCandidates() {
        if (busy) {
            setTextOf(statusView, "正在处理上一条，请稍等…");
            return;
        }
        busy = true;
        setTextOf(statusView, "正在读取最近 180 秒出现的域名…");
        new Thread(new Runnable() {
            public void run() {
                final CtlResult r = runCtl("mark-capture", "180");
                postUi(new Runnable() {
                    public void run() {
                        busy = false;
                        try {
                            fillCandidates(r);
                        } catch (Throwable t) {
                            logErr("填充域名列表失败，退出", t);
                            shutdown(1);
                        }
                    }
                });
            }
        }).start();
    }

    static void fillCandidates(CtlResult r) throws Exception {
        call(listLayout, "removeAllViews", new Class<?>[0]);
        if (r.error != null) {
            setTextOf(statusView, "读取失败：" + r.error);
            log("mark-capture 失败 exit=" + r.exit + " err=" + r.error
                    + " out=" + abbrev(r.out));
            return;
        }
        List<String[]> cands = parseCandidates(r.out);
        if (cands.isEmpty()) {
            String msg = resultMessage(r);
            setTextOf(statusView, "最近 180 秒没有抓到可疑域名。先打开带广告的页面，"
                    + "等广告出来再点「刷新」。"
                    + (msg.isEmpty() || msg.startsWith("{") ? "" : "\n（" + msg + "）"));
            log("mark-capture 无候选 exit=" + r.exit + " out=" + abbrev(r.out));
            return;
        }
        setTextOf(statusView, "点某个域名就把它加入屏蔽名单（共 " + cands.size()
                + " 个，拿不准的不要点）：");
        for (final String[] c : cands) {
            final Object b = makeButton(c[1], 14, 0xFF222222, 0xFFFDEEF4);
            call(b, "setGravity", new Class<?>[]{int.class}, 0x03 | 0x10); // 左|垂直居中
            setPadding(b, 10, 8, 10, 8);
            Object lp = linearParams(MATCH_PARENT, WRAP_CONTENT);
            call(lp, "setMargins",
                    new Class<?>[]{int.class, int.class, int.class, int.class},
                    0, dp(3), 0, dp(3));
            setClick(b, new Runnable() {
                public void run() {
                    blockDomain(c[0], c[1], b);
                }
            });
            addChild(listLayout, b, lp);
        }
        log("mark-capture 候选 " + cands.size() + " 个");
    }

    static void blockDomain(final String domain, final String label, final Object button) {
        if (busy) {
            setTextOf(statusView, "正在处理上一条，请稍等…");
            return;
        }
        busy = true;
        setTextOf(statusView, "正在屏蔽 " + domain + " …");
        new Thread(new Runnable() {
            public void run() {
                final CtlResult r = runCtl("mark-block", domain);
                postUi(new Runnable() {
                    public void run() {
                        busy = false;
                        boolean ok = resultOk(r);
                        String msg = resultMessage(r);
                        setTextOf(statusView, (ok ? "已屏蔽 " : "屏蔽失败 ")
                                + domain + (msg.isEmpty() || msg.startsWith("{")
                                        ? "" : "：" + msg));
                        setTextOf(button, label + (ok ? "  ✓已屏蔽" : "  ✗失败"));
                        log("mark-block " + domain + " ok=" + ok + " exit=" + r.exit
                                + " out=" + abbrev(r.out));
                    }
                });
            }
        }).start();
    }

    static String abbrev(String s) {
        if (s == null) return "";
        s = s.replace('\n', ' ').trim();
        return s.length() > 300 ? s.substring(0, 300) + "…" : s;
    }

    static void shutdown(int code) {
        try {
            if (panelOpen && panelView != null) removeWindow(panelView);
            if (!panelOpen && btnView != null) removeWindow(btnView);
        } catch (Throwable ignored) {
        }
        try {
            if (dataDir != null) new File(dataDir, "floatmark.pid").delete();
        } catch (Throwable ignored) {
        }
        log("悬浮标记助手退出 code=" + code);
        System.exit(code);
    }

    // ---------- 界面搭建 ----------
    static void buildViews() throws Exception {
        Class<?> contextCls = Class.forName("android.content.Context");

        // 小按钮
        btnView = makeButton("标记广告", 14, 0xFF5B2333, 0xFFF7A8C4);
        setPadding(btnView, 14, 10, 14, 10);
        final Object[] btnHolder = new Object[1];
        installDrag(btnView, btnHolder, new Runnable() {
            public void run() {
                showPanel();
            }
        });

        // 面板
        panelView = newObj("android.widget.LinearLayout",
                new Class<?>[]{contextCls}, ctx);
        call(panelView, "setOrientation", new Class<?>[]{int.class}, 1); // VERTICAL
        call(panelView, "setBackgroundColor", new Class<?>[]{int.class}, 0xF7FFFFFF);
        setPadding(panelView, 12, 10, 12, 10);

        Object title = makeText("标记广告", 17, 0xFF5B2333, 0);
        try {
            Object bold = Class.forName("android.graphics.Typeface")
                    .getField("DEFAULT_BOLD").get(null);
            call(title, "setTypeface",
                    new Class<?>[]{Class.forName("android.graphics.Typeface")}, bold);
        } catch (Throwable t) {
            log("标题加粗失败（忽略）: " + t);
        }
        setPadding(title, 2, 2, 2, 4);
        addChild(panelView, title, linearParams(MATCH_PARENT, WRAP_CONTENT));
        final Object[] panelHolder = new Object[1];
        installDrag(title, panelHolder, null); // 按住标题拖面板

        Object hint = makeText("广告正在显示时点开这里，把广告域名加入屏蔽名单。",
                12, 0xFF666666, 0);
        setPadding(hint, 2, 0, 2, 6);
        addChild(panelView, hint, linearParams(MATCH_PARENT, WRAP_CONTENT));

        statusView = makeText("正在读取…", 13, 0xFF333333, 0);
        setPadding(statusView, 2, 0, 2, 6);
        addChild(panelView, statusView, linearParams(MATCH_PARENT, WRAP_CONTENT));

        Object scroll = newObj("android.widget.ScrollView",
                new Class<?>[]{contextCls}, ctx);
        listLayout = newObj("android.widget.LinearLayout",
                new Class<?>[]{contextCls}, ctx);
        call(listLayout, "setOrientation", new Class<?>[]{int.class}, 1);
        addChild(scroll, listLayout, null);
        addChild(panelView, scroll, linearParams(MATCH_PARENT, dp(340)));

        Object row = newObj("android.widget.LinearLayout",
                new Class<?>[]{contextCls}, ctx);
        call(row, "setOrientation", new Class<?>[]{int.class}, 0); // HORIZONTAL
        Object refresh = makeButton("刷新", 14, 0xFF5B2333, 0xFFF7A8C4);
        setPadding(refresh, 6, 8, 6, 8);
        setClick(refresh, new Runnable() {
            public void run() {
                refreshCandidates();
            }
        });
        Object collapse = makeButton("收起", 14, 0xFF333333, 0xFFEEEEEE);
        setPadding(collapse, 6, 8, 6, 8);
        setClick(collapse, new Runnable() {
            public void run() {
                showButton();
            }
        });
        Object close = makeButton("关闭悬浮", 14, 0xFF333333, 0xFFEEEEEE);
        setPadding(close, 6, 8, 6, 8);
        setClick(close, new Runnable() {
            public void run() {
                log("用户点「关闭悬浮」");
                shutdown(0);
            }
        });
        addChild(row, refresh, linearParamsW(0, WRAP_CONTENT, 1f));
        addChild(row, collapse, linearParamsW(0, WRAP_CONTENT, 1f));
        addChild(row, close, linearParamsW(0, WRAP_CONTENT, 1f));
        Object rowLp = linearParams(MATCH_PARENT, WRAP_CONTENT);
        call(rowLp, "setMargins",
                new Class<?>[]{int.class, int.class, int.class, int.class},
                0, dp(8), 0, 0);
        addChild(panelView, row, rowLp);

        // 初始位置：右侧中部；面板宽不超过屏幕
        int panelW = Math.min(dp(300), Math.max(dp(200), screenW - dp(16)));
        btnParams = makeWinParams(WRAP_CONTENT, WRAP_CONTENT, TYPE_APPLICATION_OVERLAY,
                clampX(screenW - dp(110)), clampY(screenH / 3));
        panelParams = makeWinParams(panelW, WRAP_CONTENT, TYPE_APPLICATION_OVERLAY,
                Math.max(0, screenW - panelW - dp(8)), clampY(screenH / 3));
        btnHolder[0] = btnParams;
        panelHolder[0] = panelParams;
    }

    public static void main(String[] args) {
        if (args.length < 2) {
            System.err.println("usage: FloatMark <ctl.sh路径> <data目录>");
            System.exit(2);
        }
        ctlPath = args[0];
        dataDir = new File(args[1]);
        try {
            if (!dataDir.isDirectory()) dataDir.mkdirs();
        } catch (Throwable ignored) {
        }
        logFile = new File(dataDir, "floatmark.log");

        Thread.setDefaultUncaughtExceptionHandler(
                new Thread.UncaughtExceptionHandler() {
                    public void uncaughtException(Thread t, Throwable e) {
                        logErr("未捕获异常（线程 " + t.getName() + "），干净退出", e);
                        System.exit(1);
                    }
                });

        try {
            log("悬浮标记助手启动 ctl=" + ctlPath + " data=" + dataDir.getPath());
            callStatic("android.os.Looper", "prepareMainLooper", new Class<?>[0]);
            Object at = callStatic("android.app.ActivityThread", "systemMain",
                    new Class<?>[0]);
            ctx = call(at, "getSystemContext", new Class<?>[0]);
            wm = call(ctx, "getSystemService", new Class<?>[]{String.class}, "window");
            if (wm == null) throw new IllegalStateException("拿不到 WindowManager");
            Object looper = callStatic("android.os.Looper", "getMainLooper",
                    new Class<?>[0]);
            handler = newObj("android.os.Handler",
                    new Class<?>[]{Class.forName("android.os.Looper")}, looper);
            try {
                Object res = call(ctx, "getResources", new Class<?>[0]);
                Object dm = call(res, "getDisplayMetrics", new Class<?>[0]);
                density = ((Number) field(dm, "density")).floatValue();
                screenW = ((Number) field(dm, "widthPixels")).intValue();
                screenH = ((Number) field(dm, "heightPixels")).intValue();
                if (density <= 0) density = 2.0f;
                if (screenW <= 0) screenW = 1080;
                if (screenH <= 0) screenH = 1920;
            } catch (Throwable t) {
                logErr("读屏幕参数失败，用默认值", t);
            }
            log("屏幕 " + screenW + "x" + screenH + " density=" + density);

            buildViews();

            // 加小按钮：2038 → 2002 → 2003 依次试，成功哪个用哪个
            int[] types = {TYPE_APPLICATION_OVERLAY, TYPE_SYSTEM_ERROR,
                    TYPE_SYSTEM_OVERLAY, TYPE_PHONE, TYPE_SYSTEM_ALERT,
                    TYPE_ACCESSIBILITY_OVERLAY};
            Throwable lastErr = null;
            for (int type : types) {
                try {
                    setField(btnParams, "type", type);
                    setField(panelParams, "type", type);
                    addWindow(btnView, btnParams);
                    winType = type;
                    break;
                } catch (Throwable t) {
                    lastErr = t;
                    logErr("窗口类型 " + type + " 加窗失败，试下一个", t);
                }
            }
            if (winType == 0) {
                logErr("三种窗口类型全部加窗失败，干净退出", lastErr);
                System.exit(1);
            }
            log("悬浮按钮已显示，窗口类型=" + winType);

            // 写 pid 文件，方便 ctl.sh 停掉本进程（删文件在 shutdown 里）
            try {
                Object pid = callStatic("android.os.Process", "myPid", new Class<?>[0]);
                Writer w = new OutputStreamWriter(new FileOutputStream(
                        new File(dataDir, "floatmark.pid")), "UTF-8");
                w.write(String.valueOf(pid) + "\n");
                w.close();
            } catch (Throwable t) {
                logErr("写 floatmark.pid 失败（忽略）", t);
            }

            callStatic("android.os.Looper", "loop", new Class<?>[0]);
            log("主 Looper 结束，退出");
            System.exit(0);
        } catch (Throwable t) {
            logErr("启动失败，干净退出", t);
            System.exit(1);
        }
    }
}
