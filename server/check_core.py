#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""My Love 核心域名发布门禁（P1-17）。

核心域名（data/core_domains.txt：微信/支付/银行/验证码/系统更新等
确证功能域名）不得被任一规则文件黑名单命中。判定与引擎一致：
后缀匹配，优先级 important 白 > important 黑 > 普通白 > 普通黑；
通配行（*）引擎不加载，按死规则忽略并单独报告。

用法：
  python3 server/check_core.py                # 默认查种子+双档云规则
  python3 server/check_core.py RULES...       # 查指定规则文件
  python3 server/check_core.py --core FILE RULES...
退出码：0 全过；1 有核心域名被拦；2 用法/文件错误。
发布管线（build_cloud_rules.py）签名之前必须先过本门禁。
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_RULES = [
    os.path.join(ROOT, "module", "seed_rules.txt"),
    os.path.join(ROOT, "server", "mylove-hosts", "rules-light.txt"),
    os.path.join(ROOT, "server", "mylove-hosts", "rules.txt"),
]
DEFAULT_CORE = os.path.join(ROOT, "data", "core_domains.txt")


def parse_rules(path):
    """返回 (black, black_imp, white, white_imp, wildcards)。"""
    black, black_imp, white, white_imp, wild = set(), set(), set(), set(), []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            s = line.strip()
            if not s or s[0] in "#!":
                continue
            if "*" in s:
                wild.append(s)
                continue
            is_white = s.startswith("@@")
            if is_white:
                s = s[2:]
            important = "$important" in s
            s = s.lstrip("|").split("^")[0].split("$")[0].strip().lower()
            # hosts 格式 0.0.0.0 domain
            parts = s.split()
            if len(parts) == 2 and parts[0].replace(".", "").isdigit():
                s = parts[1]
            if not s or "." not in s:
                continue
            if is_white:
                (white_imp if important else white).add(s)
            else:
                (black_imp if important else black).add(s)
    return black, black_imp, white, white_imp, wild


def suffix_hit(domain, rule_set):
    parts = domain.split(".")
    for i in range(len(parts) - 1):
        cand = ".".join(parts[i:])
        if cand in rule_set:
            return cand
    return None


def verdict(domain, sets):
    """返回 (blocked, matched_rule)。与引擎优先级一致。"""
    black, black_imp, white, white_imp, _ = sets
    if suffix_hit(domain, white_imp):
        return False, "@@||%s^$important" % suffix_hit(domain, white_imp)
    hit = suffix_hit(domain, black_imp)
    if hit:
        return True, "||%s^$important" % hit
    if suffix_hit(domain, white):
        return False, "@@%s" % suffix_hit(domain, white)
    hit = suffix_hit(domain, black)
    if hit:
        return True, hit
    return False, None


def load_core(path):
    core = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if s and not s.startswith("#"):
                core.append(s.lower())
    return core


def check(core, rule_paths, quiet=False):
    """返回被拦总数；逐文件打印结果。"""
    total_blocked = 0
    for path in rule_paths:
        sets = parse_rules(path)
        blocked = []
        for d in core:
            is_blocked, rule = verdict(d, sets)
            if is_blocked:
                blocked.append((d, rule))
        total_blocked += len(blocked)
        if not quiet:
            print("%s: core_checked=%d core_blocked=%d wildcards=%d"
                  % (path, len(core), len(blocked), len(sets[4])))
            for d, rule in blocked:
                print("  BLOCKED %s  <-  %s" % (d, rule))
            for w in sets[4]:
                print("  WILDCARD-DEAD %s（引擎不加载，应从生成端剔除）" % w)
    return total_blocked


def main(argv):
    core_path = DEFAULT_CORE
    rules = []
    i = 1
    while i < len(argv):
        if argv[i] == "--core" and i + 1 < len(argv):
            core_path = argv[i + 1]
            i += 2
        else:
            rules.append(argv[i])
            i += 1
    if not rules:
        rules = DEFAULT_RULES
    for p in [core_path] + rules:
        if not os.path.isfile(p):
            print("错误：文件不存在 %s" % p, file=sys.stderr)
            return 2
    core = load_core(core_path)
    if len(core) < 100:
        print("错误：核心清单只有 %d 条，疑似损坏，拒绝放行" % len(core),
              file=sys.stderr)
        return 2
    blocked = check(core, rules)
    if blocked:
        print("门禁失败：%d 处核心域名被拦，禁止签名发布" % blocked)
        return 1
    print("门禁通过：%d 条核心域名 × %d 个规则文件，全部放行"
          % (len(core), len(rules)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
