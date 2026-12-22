// My Love 去广告：应用名称/图标批量提取辅助程序（自写，GPL-3.0）。
// 由 ctl.sh 以 app_process 短跑调用：
//   CLASSPATH=<moddir>/appmeta.dex app_process /system/bin mlmeta.AppMeta <输出目录>
// 只读 PackageManager，写出 apps_meta.tsv（包名/UID/系统标记/名称）
// 与 icons/<包名>.png（96x96）。不常驻、不注入、不挂载，跑完即退。
// 全部用反射调用 framework，避免编译期依赖 android.jar；
// 名称语言按 persist.sys.locale（缺省简体中文），保证「设置/电话」等中文名。
package mlmeta;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.List;
import java.util.Locale;

public class AppMeta {
    static Object call(Object obj, String name, Class<?>[] types, Object... args)
            throws Exception {
        Method m = obj.getClass().getMethod(name, types);
        m.setAccessible(true);
        return m.invoke(obj, args);
    }

    static Object callStatic(String cls, String name, Class<?>[] types, Object... args)
            throws Exception {
        Class<?> c = Class.forName(cls);
        Method m = c.getMethod(name, types);
        m.setAccessible(true);
        return m.invoke(null, args);
    }

    static Object field(Object obj, String name) throws Exception {
        Field f = obj.getClass().getField(name);
        f.setAccessible(true);
        return f.get(obj);
    }

    static String sysLocaleTag() {
        try {
            Object v = callStatic("android.os.SystemProperties", "get",
                    new Class<?>[]{String.class, String.class},
                    "persist.sys.locale", "");
            String s = String.valueOf(v).trim();
            if (!s.isEmpty()) return s.replace('_', '-');
        } catch (Throwable ignored) {
        }
        return "zh-CN";
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("usage: AppMeta <outdir>");
            System.exit(2);
        }
        File outDir = new File(args[0]);
        File iconDir = new File(outDir, "icons");
        if (!iconDir.mkdirs() && !iconDir.isDirectory()) {
            System.err.println("cannot mkdir " + iconDir);
            System.exit(1);
        }

        Locale locale = Locale.forLanguageTag(sysLocaleTag());
        Locale.setDefault(locale);

        callStatic("android.os.Looper", "prepareMainLooper", new Class<?>[0]);
        Object at = callStatic("android.app.ActivityThread", "systemMain",
                new Class<?>[0]);
        Object ctx = call(at, "getSystemContext", new Class<?>[0]);

        // 用目标 locale 的配置上下文取 PackageManager，保证 label 语言正确
        try {
            Object res = call(ctx, "getResources", new Class<?>[0]);
            Object baseCfg = call(res, "getConfiguration", new Class<?>[0]);
            Class<?> cfgCls = Class.forName("android.content.res.Configuration");
            Constructor<?> ctor = cfgCls.getConstructor(cfgCls);
            Object cfg = ctor.newInstance(baseCfg);
            call(cfg, "setLocale", new Class<?>[]{Locale.class}, locale);
            ctx = call(ctx, "createConfigurationContext",
                    new Class<?>[]{cfgCls}, cfg);
        } catch (Throwable t) {
            System.err.println("locale context failed, fallback: " + t);
        }
        Object pm = call(ctx, "getPackageManager", new Class<?>[0]);

        Class<?> aiCls = Class.forName("android.content.pm.ApplicationInfo");
        Class<?> pmCls = Class.forName("android.content.pm.PackageManager");
        Method loadLabel = aiCls.getMethod("loadLabel", pmCls);
        Method loadIcon = aiCls.getMethod("loadIcon", pmCls);

        @SuppressWarnings("unchecked")
        List<Object> apps = (List<Object>) call(pm, "getInstalledApplications",
                new Class<?>[]{int.class}, 0);

        Class<?> bitmapCls = Class.forName("android.graphics.Bitmap");
        Class<?> configCls = Class.forName("android.graphics.Bitmap$Config");
        Object argb = callStatic("android.graphics.Bitmap$Config", "valueOf",
                new Class<?>[]{String.class}, "ARGB_8888");
        Class<?> canvasCls = Class.forName("android.graphics.Canvas");
        Constructor<?> canvasCtor = canvasCls.getConstructor(bitmapCls);
        Class<?> compressCls = Class.forName("android.graphics.Bitmap$CompressFormat");
        Object png = callStatic("android.graphics.Bitmap$CompressFormat", "valueOf",
                new Class<?>[]{String.class}, "PNG");
        Method createBitmap = bitmapCls.getMethod("createBitmap",
                int.class, int.class, configCls);
        Method compress = bitmapCls.getMethod("compress",
                compressCls, int.class, java.io.OutputStream.class);
        Method recycle = bitmapCls.getMethod("recycle");

        final int SIZE = 96;
        int ok = 0, iconOk = 0;
        File tsv = new File(outDir, "apps_meta.tsv");
        Writer w = new OutputStreamWriter(new FileOutputStream(tsv), "UTF-8");
        for (Object ai : apps) {
            String pkg;
            int uid = 0, flags = 0;
            try {
                pkg = String.valueOf(field(ai, "packageName"));
                uid = ((Number) field(ai, "uid")).intValue();
                flags = ((Number) field(ai, "flags")).intValue();
            } catch (Throwable t) {
                continue;
            }
            if (!pkg.matches("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+"))
                continue;
            String label = "";
            try {
                Object l = loadLabel.invoke(ai, pm);
                if (l != null) label = String.valueOf(l);
            } catch (Throwable ignored) {
            }
            label = label.replace('\t', ' ').replace('\n', ' ')
                    .replace('\r', ' ').trim();
            boolean system = (flags & 1) != 0 || (flags & 128) != 0;
            w.write(pkg + "\t" + uid + "\t" + (system ? "1" : "0") + "\t"
                    + label + "\n");
            ok++;
            // 图标：渲染 Drawable 到 96x96 PNG；单个失败只跳过该图标
            try {
                Object drawable = loadIcon.invoke(ai, pm);
                if (drawable == null) continue;
                Object bmp = createBitmap.invoke(null, SIZE, SIZE, argb);
                try {
                    Object canvas = canvasCtor.newInstance(bmp);
                    call(drawable, "setBounds",
                            new Class<?>[]{int.class, int.class, int.class, int.class},
                            0, 0, SIZE, SIZE);
                    call(drawable, "draw", new Class<?>[]{canvasCls}, canvas);
                    File out = new File(iconDir, pkg + ".png");
                    FileOutputStream fos = new FileOutputStream(out);
                    try {
                        compress.invoke(bmp, png, 100, fos);
                    } finally {
                        fos.close();
                    }
                    if (out.length() > 0) iconOk++;
                    else out.delete();
                } finally {
                    recycle.invoke(bmp);
                }
            } catch (Throwable ignored) {
            }
        }
        w.flush();
        w.close();
        Writer done = new OutputStreamWriter(
                new FileOutputStream(new File(outDir, "meta.done")), "UTF-8");
        done.write("apps=" + ok + "\nicons=" + iconOk + "\n");
        done.close();
        System.out.println("apps=" + ok + " icons=" + iconOk);
        System.exit(ok > 0 ? 0 : 1);
    }
}
