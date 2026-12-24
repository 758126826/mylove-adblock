package mlmeta;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 跳过规则共享解析器（v3.49）。
 *
 * 小应用真加载、ctl 导入预览、规则更新语义预检共用同一份逻辑，
 * 保证三处统计口径一致。action 合法性、语义映射、候选优先级、
 * popup_rules/keywords/顶层数组兼容沿用 v3.48；只额外产出统计，
 * 并排除 rules/popup_rules 容器对象被误当一条规则重复解析。
 * 统计只含计数与原因分类，不含规则原文。
 *
 * 口径：entries = acceptedEntries + rejectedEntries；
 * acceptedEntries 含重复条目，uniqueEntries 才是去重后真正
 * 可执行的条目数，duplicates 是 acceptedEntries 的子集。
 */
public final class SkipRuleParser {
    private SkipRuleParser() { }

    public static final String[] RULE_DANGER = {
        "支付","付款","登录","下载","安装","授权","删除","确认支付",
        "立即下载","卸载","转账","提现","密码","验证码","同意","允许",
        "领取","开通","会员","续费","订购","购买","下单","确认","立即",
        "打开","查看详情","关注","分享","充值","借款","还款","开户",
        "签约","注销","发送","拨打","接听",
        "开通会员","立即领取","立即购买","下载安装","继续","确定",
        "稍后","去看看","详情","试用","体验","解锁","免费领取",
        "同意并继续"};

    public static final String[] RULE_ACTIONS = {
        "跳过","关闭广告卡","关闭弹窗广告","关闭网页弹窗","关闭应用浮层"};

    public static final int MAX_RULE_ENTRIES = 2000;
    public static final int MAX_RULE_FILE_BYTES = 65536;

    private static final String FALLBACK_JSON =
        "{\"format\":\"mylove-skip-rules/1\",\"version\":\"builtin\",\"rules\":["
        + "{\"package\":\"*\",\"action\":\"跳过\",\"keywords\":[\"跳过\",\"跳过广告\"]},"
        + "{\"package\":\"*\",\"action\":\"关闭广告卡\",\"keywords\":[\"关闭广告\"]},"
        + "{\"package\":\"*\",\"action\":\"关闭弹窗广告\",\"keywords\":[\"关闭弹窗广告\",\"关闭网页弹窗\"]},"
        + "{\"package\":\"*\",\"action\":\"关闭应用浮层\",\"keywords\":[\"关闭应用浮层\",\"不感兴趣\",\"Close\"]}]}";

    public static final class Rule {
        public String pkg;
        public String match;
        public int priority;
        public String action;
    }

    public static final class Stats {
        public boolean present;
        public boolean formatRecognized;
        public boolean fallback;
        public String version = "";
        public int objects;
        public int acceptedObjects;
        public int rejectedObjects;
        public int duplicateObjects;
        public int entries;
        public int acceptedEntries;
        public int uniqueEntries;
        public int rejectedEntries;
        public int duplicates;
        public int dangerEntries;
        public int formatErrors;
        public final Map<String, Integer> reasons =
            new LinkedHashMap<String, Integer>();

        void reason(String name) {
            Integer old = reasons.get(name);
            reasons.put(name, old == null ? 1 : old.intValue() + 1);
        }

        public String reasonsText() {
            List<Map.Entry<String, Integer>> list =
                new ArrayList<Map.Entry<String, Integer>>(reasons.entrySet());
            Collections.sort(list,
                new Comparator<Map.Entry<String, Integer>>() {
                    @Override public int compare(
                            Map.Entry<String, Integer> a,
                            Map.Entry<String, Integer> b) {
                        int byCount = b.getValue().intValue()
                            - a.getValue().intValue();
                        return byCount != 0 ? byCount
                            : a.getKey().compareTo(b.getKey());
                    }
                });
            StringBuilder out = new StringBuilder();
            int n = Math.min(list.size(), 8);
            for (int i = 0; i < n; i++) {
                if (i > 0) out.append(',');
                out.append(list.get(i).getKey()).append(':')
                    .append(list.get(i).getValue().intValue());
            }
            return out.toString();
        }
    }

    public static final class Result {
        public final List<Rule> rules = new ArrayList<Rule>();
        public final Stats builtin = new Stats();
        public final Stats custom = new Stats();
        public String version = "builtin";

        public int totalAcceptedEntries() {
            return builtin.acceptedEntries + custom.acceptedEntries;
        }
        public int totalUniqueEntries() {
            return builtin.uniqueEntries + custom.uniqueEntries;
        }
        public int totalRejectedEntries() {
            return builtin.rejectedEntries + custom.rejectedEntries;
        }
        public int totalDuplicates() {
            return builtin.duplicates + custom.duplicates;
        }
        public int totalDangerEntries() {
            return builtin.dangerEntries + custom.dangerEntries;
        }
        public int totalEntries() {
            return builtin.entries + custom.entries;
        }
        public int totalObjects() {
            return builtin.objects + custom.objects;
        }
    }

    private static final Pattern RULE_VERSION_RE = Pattern.compile(
        "\"version\"\\s*:\\s*\"([^\"]{1,40})\"");
    private static final Pattern RULE_PKG_RE = Pattern.compile(
        "\"(?:package|pkg|packageName)\"\\s*:\\s*\"([^\"]*)\"");
    private static final Pattern RULE_MATCHES_RE = Pattern.compile(
        "\"(?:matches|keywords)\"\\s*:\\s*\\[([^\\]]*)\\]");
    private static final Pattern RULE_STR_RE = Pattern.compile(
        "\"((?:\\\\.|[^\"\\\\])*)\"");
    private static final Pattern RULE_ACTION_RE = Pattern.compile(
        "\"action\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern POPUP_ID_RE = Pattern.compile(
        "\"(?:id|viewId)\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern POPUP_TEXT_RE = Pattern.compile(
        "\"(?:text|label)\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern POPUP_DESC_RE = Pattern.compile(
        "\"(?:desc|description)\"\\s*:\\s*\"([^\"]+)\"");

    public static String normRule(String s) {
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

    public static String inferAction(String m) {
        String n = normRule(m);
        if (n.contains("关闭网页弹窗")) return "关闭网页弹窗";
        if (n.contains("不感兴趣") || n.contains("不喜欢此广告")
                || n.contains("关闭应用浮层"))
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

    public static boolean semanticForAction(String action, String m) {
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
        return n.contains("减少此类广告") || n.contains("屏蔽此广告")
            || n.contains("不喜欢此广告")
            || n.contains("关闭广告") || n.contains("关闭弹窗")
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

    public static boolean containsDanger(String m) {
        String n = normRule(m);
        for (String w : RULE_DANGER)
            if (n.contains(normRule(w))) return true;
        return false;
    }

    private static String ruleActionOf(String obj, String dflt) {
        Matcher am = RULE_ACTION_RE.matcher(obj);
        String a = am.find() ? am.group(1).trim() : dflt;
        for (String w : RULE_ACTIONS) if (w.equals(a)) return a;
        return null;
    }

    private static int actionRank(String a) {
        if ("跳过".equals(a)) return 50;
        if ("关闭广告卡".equals(a)) return 40;
        if ("关闭弹窗广告".equals(a)) return 30;
        if ("关闭网页弹窗".equals(a)) return 20;
        if ("关闭应用浮层".equals(a)) return 10;
        return 0;
    }

    public static List<String> extractRuleObjects(String json) {
        List<String> out = new ArrayList<String>();
        ArrayDeque<Integer> st = new ArrayDeque<Integer>();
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

    private static String cleanEntry(String raw) {
        return raw.replace("\\\"", "\"")
            .replace("\\\\", "\\").trim();
    }

    private static void finishObject(Stats st, int accepted,
            int rejected, int duplicates) {
        if (accepted > 0) st.acceptedObjects++;
        else if (rejected > 0) st.rejectedObjects++;
        else if (duplicates > 0) st.duplicateObjects++;
    }

    public static Result parseCombined(String builtinJson,
            String customJson, boolean fallbackIfBothEmpty) {
        Result result = new Result();
        String[] jsons = new String[] {
            builtinJson == null ? "" : builtinJson,
            customJson == null ? "" : customJson
        };
        Stats[] stats = new Stats[] { result.builtin, result.custom };
        if (jsons[0].isEmpty() && jsons[1].isEmpty()
                && fallbackIfBothEmpty) {
            jsons[0] = FALLBACK_JSON;
            result.builtin.fallback = true;
        }
        HashSet<String> seenRule = new HashSet<String>();

        for (int src = 0; src < jsons.length; src++) {
            String json = jsons[src];
            Stats st = stats[src];
            st.present = !json.isEmpty() && !st.fallback;
            if (json.isEmpty()) continue;
            if (!json.contains("\"mylove-skip-rules/1\"")
                    && !json.contains("\"popup_rules\"")
                    && !json.contains("\"keywords\"")
                    && !json.trim().startsWith("[")) {
                st.formatErrors++;
                st.reason("unsupported_format");
                continue;
            }
            st.formatRecognized = true;
            Matcher vm = RULE_VERSION_RE.matcher(json);
            if (vm.find()) {
                st.version = vm.group(1);
                result.version = st.version;
            }
            String trimmed = json.trim();
            if (trimmed.startsWith("[")) {
                Matcher sm0 = RULE_STR_RE.matcher(trimmed);
                while (sm0.find()) {
                    String m = cleanEntry(sm0.group(1));
                    st.objects++;
                    st.entries++;
                    if (containsDanger(m)) st.dangerEntries++;
                    int accepted = 0, rejected = 0, duplicates = 0;
                    if (m.isEmpty() || m.length() > 300) {
                        st.rejectedEntries++;
                        st.reason("invalid_entry");
                        rejected++;
                    } else if (result.rules.size() >= MAX_RULE_ENTRIES) {
                        st.rejectedEntries++;
                        st.reason("limit");
                        rejected++;
                    } else {
                        String act = inferAction(m);
                        if (act == null || !semanticForAction(act, m)) {
                            st.rejectedEntries++;
                            st.reason(act == null
                                ? "no_action" : "no_semantic");
                            rejected++;
                        } else {
                            st.acceptedEntries++;
                            accepted++;
                            if (!seenRule.add("*|" + m.toLowerCase())) {
                                st.duplicates++;
                                st.reason("duplicate");
                                duplicates++;
                            } else {
                                Rule sr = new Rule();
                                sr.pkg = "*"; sr.match = m; sr.action = act;
                                sr.priority = actionRank(act) + 1;
                                result.rules.add(sr);
                                st.uniqueEntries++;
                            }
                        }
                    }
                    finishObject(st, accepted, rejected, duplicates);
                }
                continue;
            }

            for (String obj : extractRuleObjects(json)) {
                // rules/popup_rules 容器本身不是一条规则，跳过防重复解析
                if (obj.contains("\"rules\"")
                        || obj.contains("\"popup_rules\"")) continue;
                Matcher mm = RULE_MATCHES_RE.matcher(obj);
                boolean anyArr = false;
                int accepted = 0, rejected = 0, duplicates = 0;
                String pkg = "*";
                Matcher pm = RULE_PKG_RE.matcher(obj);
                if (pm.find()) pkg = pm.group(1);
                while (mm.find()) {
                    anyArr = true;
                    String explicitAct = ruleActionOf(obj, null);
                    boolean invalidAction = obj.contains("\"action\"")
                        && explicitAct == null;
                    Matcher sm = RULE_STR_RE.matcher(mm.group(1));
                    boolean anyEntry = false;
                    while (sm.find()) {
                        anyEntry = true;
                        String m = cleanEntry(sm.group(1));
                        st.entries++;
                        if (containsDanger(m)) st.dangerEntries++;
                        if (invalidAction) {
                            st.rejectedEntries++;
                            st.reason("invalid_action");
                            rejected++;
                            continue;
                        }
                        if (m.isEmpty() || m.length() > 300) {
                            st.rejectedEntries++;
                            st.reason("invalid_entry");
                            rejected++;
                            continue;
                        }
                        if (result.rules.size() >= MAX_RULE_ENTRIES) {
                            st.rejectedEntries++;
                            st.reason("limit");
                            rejected++;
                            continue;
                        }
                        String act = explicitAct != null
                            ? explicitAct : inferAction(m);
                        if (act == null) {
                            st.rejectedEntries++;
                            st.reason("no_action");
                            rejected++;
                            continue;
                        }
                        if (!semanticForAction(act, m)) {
                            st.rejectedEntries++;
                            st.reason("no_semantic");
                            rejected++;
                            continue;
                        }
                        st.acceptedEntries++;
                        accepted++;
                        if (!seenRule.add(pkg.toLowerCase() + "|" + act
                                + "|" + m.toLowerCase())) {
                            st.duplicates++;
                            st.reason("duplicate");
                            duplicates++;
                            continue;
                        }
                        Rule sr = new Rule();
                        sr.pkg = pkg; sr.match = m; sr.action = act;
                        sr.priority = actionRank(act)
                            + ("*".equals(pkg) ? 0 : 10)
                            + m.split("&").length;
                        result.rules.add(sr);
                        st.uniqueEntries++;
                    }
                    if (!anyEntry) {
                        st.entries++;
                        st.rejectedEntries++;
                        st.reason(invalidAction
                            ? "invalid_action" : "invalid_entry");
                        rejected++;
                    }
                }
                if (!anyArr) continue;
                st.objects++;
                finishObject(st, accepted, rejected, duplicates);
            }
        }

        // popup_rules 第二遍：只处理没有 matches/keywords 数组的
        // 叶子对象，按 id/text/desc 合成条件；容器对象跳过。
        for (int src = 0; src < jsons.length; src++) {
            String json = jsons[src];
            Stats st = stats[src];
            if (json.isEmpty() || !st.formatRecognized
                    || !json.contains("\"popup_rules\"")) continue;
            for (String obj : extractRuleObjects(json)) {
                if (obj.contains("\"popup_rules\"")) continue;
                if (obj.contains("\"matches\"")
                        || obj.contains("\"keywords\"")) continue;
                st.objects++;
                st.entries++;
                int accepted = 0, rejected = 0, duplicates = 0;
                String pkg = "*";
                Matcher pm2 = RULE_PKG_RE.matcher(obj);
                if (pm2.find()) pkg = pm2.group(1);
                StringBuilder cond = new StringBuilder();
                Matcher im = POPUP_ID_RE.matcher(obj);
                if (im.find()) cond.append("id*=")
                    .append(im.group(1).replace("&", "").trim());
                Matcher tm = POPUP_TEXT_RE.matcher(obj);
                if (tm.find()) {
                    if (cond.length() > 0) cond.append('&');
                    cond.append("text*=")
                        .append(tm.group(1).replace("&", "").trim());
                }
                Matcher dm = POPUP_DESC_RE.matcher(obj);
                if (dm.find()) {
                    if (cond.length() > 0) cond.append('&');
                    cond.append("desc*=")
                        .append(dm.group(1).replace("&", "").trim());
                }
                String m = cond.toString();
                if (containsDanger(m)) st.dangerEntries++;
                if (m.isEmpty() || m.length() > 300) {
                    st.rejectedEntries++;
                    st.reason("invalid_entry");
                    rejected++;
                } else if (result.rules.size() >= MAX_RULE_ENTRIES) {
                    st.rejectedEntries++;
                    st.reason("limit");
                    rejected++;
                } else {
                    String act = ruleActionOf(obj, null);
                    if (act == null && !obj.contains("\"action\""))
                        act = inferAction(m);
                    if (act == null) act = "关闭弹窗广告";
                    if (!semanticForAction(act, m)) {
                        st.rejectedEntries++;
                        st.reason("no_semantic");
                        rejected++;
                    } else {
                        st.acceptedEntries++;
                        accepted++;
                        if (!seenRule.add(
                                pkg.toLowerCase() + "|" + m.toLowerCase())) {
                            st.duplicates++;
                            st.reason("duplicate");
                            duplicates++;
                        } else {
                            Rule sr = new Rule();
                            sr.pkg = pkg; sr.match = m; sr.action = act;
                            sr.priority = actionRank(act)
                                + ("*".equals(pkg) ? 0 : 10)
                                + m.split("&").length;
                            result.rules.add(sr);
                            st.uniqueEntries++;
                        }
                    }
                }
                finishObject(st, accepted, rejected, duplicates);
            }
        }

        Collections.sort(result.rules, new Comparator<Rule>() {
            @Override public int compare(Rule a, Rule b) {
                return b.priority - a.priority;
            }
        });
        return result;
    }
}
