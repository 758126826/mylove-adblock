package mlmeta;

import java.io.File;
import java.io.FileInputStream;

/**
 * 跳过规则 dry-run 校验入口（v3.49）。
 *
 * 由 ctl.sh 通过 appmeta.dex 以 app_process 短跑调用，只读规则
 * 文件并输出计数，不写文件、不联网、不改变当前规则。解析逻辑
 * 与小应用真加载共用 SkipRuleParser，预览数字即实际加载口径。
 *
 * 用法：
 *   SkipRuleCheck single <file>
 *   SkipRuleCheck combined <builtinFile|-> <customFile|->
 *   SkipRuleCheck preview <builtin|custom> <candidateFile> <otherFile|->
 */
public final class SkipRuleCheck {
    private SkipRuleCheck() { }

    private static String readRuleFile(String path) throws Exception {
        if (path == null || "-".equals(path)) return "";
        File f = new File(path);
        if (!f.isFile()) return "";
        if (f.length() > SkipRuleParser.MAX_RULE_FILE_BYTES)
            throw new IllegalArgumentException("too_large");
        FileInputStream in = new FileInputStream(f);
        try {
            byte[] buf = new byte[(int) f.length()];
            int n = 0, r;
            while ((r = in.read(buf, n, buf.length - n)) > 0) n += r;
            return new String(buf, 0, n, "UTF-8");
        } finally {
            in.close();
        }
    }

    private static void printStats(String prefix,
            SkipRuleParser.Stats st) {
        System.out.println(prefix + "_present=" + (st.present ? 1 : 0));
        System.out.println(prefix + "_format_ok="
            + (st.formatRecognized ? 1 : 0));
        System.out.println(prefix + "_fallback=" + (st.fallback ? 1 : 0));
        System.out.println(prefix + "_version=" + st.version);
        System.out.println(prefix + "_objects=" + st.objects);
        System.out.println(prefix + "_accepted_objects="
            + st.acceptedObjects);
        System.out.println(prefix + "_rejected_objects="
            + st.rejectedObjects);
        System.out.println(prefix + "_duplicate_objects="
            + st.duplicateObjects);
        System.out.println(prefix + "_entries=" + st.entries);
        System.out.println(prefix + "_accepted_entries="
            + st.acceptedEntries);
        System.out.println(prefix + "_unique_entries="
            + st.uniqueEntries);
        System.out.println(prefix + "_rejected_entries="
            + st.rejectedEntries);
        System.out.println(prefix + "_duplicates=" + st.duplicates);
        System.out.println(prefix + "_danger_entries=" + st.dangerEntries);
        System.out.println(prefix + "_format_errors=" + st.formatErrors);
        System.out.println(prefix + "_reasons=" + st.reasonsText());
    }

    public static void main(String[] args) {
        try {
            if (args.length < 2) {
                System.out.println("ok=0");
                System.out.println("error=usage");
                System.exit(2);
            }
            String mode = args[0];
            String builtinJson = "";
            String customJson = "";
            String candidateSlot = "none";
            if ("single".equals(mode)) {
                builtinJson = readRuleFile(args[1]);
                candidateSlot = "builtin";
            } else if ("combined".equals(mode) && args.length >= 3) {
                builtinJson = readRuleFile(args[1]);
                customJson = readRuleFile(args[2]);
            } else if ("preview".equals(mode) && args.length >= 4) {
                candidateSlot = args[1];
                if ("builtin".equals(candidateSlot)) {
                    builtinJson = readRuleFile(args[2]);
                    customJson = readRuleFile(args[3]);
                } else if ("custom".equals(candidateSlot)) {
                    customJson = readRuleFile(args[2]);
                    builtinJson = readRuleFile(args[3]);
                } else {
                    System.out.println("ok=0");
                    System.out.println("error=bad_slot");
                    System.exit(2);
                }
            } else {
                System.out.println("ok=0");
                System.out.println("error=usage");
                System.exit(2);
            }
            SkipRuleParser.Result r = SkipRuleParser.parseCombined(
                builtinJson, customJson, "combined".equals(mode));
            System.out.println("ok=1");
            System.out.println("candidate_slot=" + candidateSlot);
            System.out.println("version=" + r.version);
            printStats("builtin", r.builtin);
            printStats("custom", r.custom);
            if ("builtin".equals(candidateSlot))
                printStats("candidate", r.builtin);
            else if ("custom".equals(candidateSlot))
                printStats("candidate", r.custom);
            System.out.println("total_objects=" + r.totalObjects());
            System.out.println("total_entries=" + r.totalEntries());
            System.out.println("total_accepted_entries="
                + r.totalAcceptedEntries());
            System.out.println("total_unique_entries="
                + r.totalUniqueEntries());
            System.out.println("total_rejected_entries="
                + r.totalRejectedEntries());
            System.out.println("total_duplicates=" + r.totalDuplicates());
            System.out.println("total_danger_entries="
                + r.totalDangerEntries());
        } catch (IllegalArgumentException e) {
            System.out.println("ok=0");
            System.out.println("error=" + e.getMessage());
            System.exit(1);
        } catch (Throwable e) {
            System.out.println("ok=0");
            System.out.println("error=read_failed");
            System.exit(1);
        }
    }
}
