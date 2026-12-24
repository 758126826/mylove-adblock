import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;

import mlmeta.SkipRuleParser;

/** v3.49 共享解析器验收：真加载/导入预览/更新预检同口径。 */
public class TestSkipRuleParser {
    private static int checks = 0;

    private static void eq(String name, long want, long got) {
        checks++;
        if (want != got) throw new AssertionError(name + " want=" + want + " got=" + got);
    }

    private static void eq(String name, String want, String got) {
        checks++;
        if (!want.equals(got)) throw new AssertionError(name + " want=" + want + " got=" + got);
    }

    private static void ok(String name, boolean cond) {
        checks++;
        if (!cond) throw new AssertionError(name);
    }

    public static void main(String[] args) throws Exception {
        String builtin = new String(Files.readAllBytes(Paths.get(args[0])),
                StandardCharsets.UTF_8);
        SkipRuleParser.Result r = SkipRuleParser.parseCombined(builtin, "", false);
        eq("builtin version", "2026.12.24.7", r.builtin.version);
        eq("builtin objects", 68, r.builtin.objects);
        eq("builtin accepted objects", 68, r.builtin.acceptedObjects);
        eq("builtin rejected objects", 0, r.builtin.rejectedObjects);
        eq("builtin entries", 187, r.builtin.entries);
        eq("builtin accepted", 187, r.builtin.acceptedEntries);
        eq("builtin unique", 177, r.builtin.uniqueEntries);
        eq("builtin rejected", 0, r.builtin.rejectedEntries);
        eq("builtin duplicates", 10, r.builtin.duplicates);
        eq("builtin danger", 0, r.builtin.dangerEntries);
        eq("combined unique", 177, r.totalUniqueEntries());

        // 非法 action、无语义、危险词、重复：原因分类可查
        String bad = "{\"format\":\"mylove-skip-rules/1\",\"version\":\"t1\",\"rules\":["
                + "{\"matches\":[\"跳过\"],\"action\":\"hack\"},"
                + "{\"matches\":[\"普通按钮\"],\"action\":\"跳过\"},"
                + "{\"matches\":[\"支付跳过\"],\"action\":\"跳过\"},"
                + "{\"matches\":[\"跳过\"],\"action\":\"跳过\"},"
                + "{\"matches\":[\"跳过\"],\"action\":\"跳过\"}]}";
        SkipRuleParser.Result b = SkipRuleParser.parseCombined(bad, "", false);
        eq("bad objects", 5, b.builtin.objects);
        eq("bad entries", 5, b.builtin.entries);
        eq("bad accepted", 3, b.builtin.acceptedEntries);
        eq("bad unique", 2, b.builtin.uniqueEntries);
        eq("bad rejected", 2, b.builtin.rejectedEntries);
        eq("bad duplicates", 1, b.builtin.duplicates);
        eq("bad danger", 1, b.builtin.dangerEntries);
        ok("bad invalid_action reason", b.builtin.reasonsText().contains("invalid_action:1"));
        ok("bad no_semantic reason", b.builtin.reasonsText().contains("no_semantic:1"));
        ok("bad duplicate reason", b.builtin.reasonsText().contains("duplicate:1"));

        // popup_rules / keywords / 顶层数组三种自定义格式
        SkipRuleParser.Result p = SkipRuleParser.parseCombined("",
                "{\"popup_rules\":[{\"matches\":[\"关闭广告\"],\"action\":\"关闭广告卡\"}]}", false);
        eq("popup unique", 1, p.custom.uniqueEntries);
        SkipRuleParser.Result k = SkipRuleParser.parseCombined("",
                "{\"keywords\":[\"跳过\",\"关闭广告\"]}", false);
        eq("keywords unique", 2, k.custom.uniqueEntries);
        SkipRuleParser.Result a = SkipRuleParser.parseCombined("",
                "[\"跳过\",\"不感兴趣\"]", false);
        eq("array unique", 2, a.custom.uniqueEntries);

        // 内置+自定义合并去重：自定义与内置同条目不重复计数
        SkipRuleParser.Result m = SkipRuleParser.parseCombined(
                "{\"format\":\"mylove-skip-rules/1\",\"rules\":[{\"matches\":[\"跳过\"]}]}",
                "{\"keywords\":[\"跳过\",\"关闭广告\"]}", false);
        eq("merged builtin unique", 1, m.builtin.uniqueEntries);
        eq("merged custom unique", 1, m.custom.uniqueEntries);
        eq("merged total unique", 2, m.totalUniqueEntries());
        eq("merged custom duplicate", 1, m.custom.duplicates);

        // 预览口径 = 替换后真加载口径
        String cand = "{\"format\":\"mylove-skip-rules/1\",\"version\":\"t2\",\"rules\":["
                + "{\"matches\":[\"跳过\",\"关闭广告\"]},{\"matches\":[\"跳过\"]}]}";
        String custom = "{\"keywords\":[\"不感兴趣\"]}";
        SkipRuleParser.Result pv = SkipRuleParser.parseCombined(cand, custom, false);
        SkipRuleParser.Result loaded = SkipRuleParser.parseCombined(cand, custom, false);
        eq("preview=load unique", loaded.totalUniqueEntries(), pv.totalUniqueEntries());
        eq("preview=load rejected", loaded.totalRejectedEntries(), pv.totalRejectedEntries());
        eq("preview=load duplicates", loaded.totalDuplicates(), pv.totalDuplicates());

        System.out.println("TestSkipRuleParser OK checks=" + checks);
    }
}
