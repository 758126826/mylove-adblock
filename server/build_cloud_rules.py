#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""My Love 云规则生成管线（P1-16 入仓，可复现可审计）。

流程：上游/现行规则 + data/ 三类白名单 + PCDN 黑名单
  -> 剔除通配死规则（引擎不加载，计数必须与实际加载一致）
  -> 引擎 --merge-rules 合并去重后缀最小化
  -> 核心域名门禁（check_core.py，337 条全过才继续）
  -> gzip + manifest（双档）-> Ed25519 签名 -> 引擎验签复核
  -> 更新 server/merge_stats.txt（与清单版本同步，防再次过期）

私钥永不入仓：--key 指向仓外私钥文件（默认环境变量 ML_SIGN_KEY）。
支持格式：PEM PKCS#8 / 原始 32 字节种子 / 64 字节种子+公钥 /
hex / base64。签名为纯 Python Ed25519（RFC 8032），无第三方依赖；
签完用引擎 --verify-manifest 复核，验不过直接失败不产出。

用法示例（升 .10）：
  python3 server/build_cloud_rules.py --version 2026.12.22.10 \
      --key ~/workspace/young-hosts-private/<keyfile> \
      --engine build/young_hosts_x86
默认输入为现行 server/mylove-hosts/rules.txt 与 rules-light.txt
（增量修订）；全量重合并时用 --full-input/--light-input 传上游文件
（可重复）。--dry-run 只合并+门禁不写文件不签名。
"""
import argparse
import base64
import gzip
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(ROOT, "server", "mylove-hosts")
sys.path.insert(0, os.path.join(ROOT, "server"))
import check_core  # noqa: E402

WHITELISTS = ["data/captcha_whitelist.txt", "data/image_cdn_whitelist.txt",
              "data/functional_whitelist.txt", "data/pcdn_blacklist.txt"]

# ---------------- 纯 Python Ed25519 签名（RFC 8032） ----------------
_Q = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y):
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q)
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = (4 * pow(5, _Q - 2, _Q)) % _Q
_BX = _xrecover(_BY)
_B = [_BX % _Q, _BY % _Q, 1, (_BX * _BY) % _Q]  # 扩展坐标


def _edwards(P, Q):
    A = ((P[1] - P[0]) * (Q[1] - Q[0])) % _Q
    Bv = ((P[1] + P[0]) * (Q[1] + Q[0])) % _Q
    C = (2 * _D * P[3] * Q[3]) % _Q
    Dv = (2 * P[2] * Q[2]) % _Q
    E, F, G, H = (Bv - A) % _Q, (Dv - C) % _Q, (Dv + C) % _Q, (Bv + A) % _Q
    return [(E * F) % _Q, (G * H) % _Q, (F * G) % _Q, (E * H) % _Q]


def _scalarmult(P, e):
    if e == 0:
        return [0, 1, 1, 0]
    Q = _scalarmult(P, e // 2)
    Q = _edwards(Q, Q)
    if e & 1:
        Q = _edwards(Q, P)
    return Q


def _encode_point(P):
    inv_z = pow(P[2], _Q - 2, _Q)
    x = (P[0] * inv_z) % _Q
    y = (P[1] * inv_z) % _Q
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8))
                 for i in range(32))


def ed25519_sign(seed32, msg):
    h = hashlib.sha512(seed32).digest()
    a = 2 ** 254 + sum(2 ** i * ((h[i // 8] >> (i % 8)) & 1)
                       for i in range(3, 254))
    pub = _encode_point(_scalarmult(_B, a))
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(),
                       "little") % _L
    R = _encode_point(_scalarmult(_B, r))
    S = (r + int.from_bytes(hashlib.sha512(R + pub + msg).digest(),
                            "little") * a) % _L
    return R + S.to_bytes(32, "little")


def load_seed(key_path):
    """读私钥文件提取 32 字节种子；绝不打印内容。"""
    with open(key_path, "rb") as f:
        raw = f.read()
    text = raw.decode("utf-8", "ignore").strip()
    if "BEGIN" in text:  # PEM（PKCS#8 DER 尾部 32 字节即种子）
        b64 = "".join(l.strip() for l in text.splitlines()
                      if l.strip() and "-----" not in l)
        der = base64.b64decode(b64)
        if len(der) >= 32:
            return der[-32:]
    compact = re.sub(r"\s+", "", text)
    if re.fullmatch(r"[0-9a-fA-F]{64}", compact):
        return bytes.fromhex(compact)
    if re.fullmatch(r"[0-9a-fA-F]{128}", compact):
        return bytes.fromhex(compact)[:32]
    try:
        dec = base64.b64decode(compact, validate=True)
        if len(dec) in (32, 64):
            return dec[:32]
    except Exception:
        pass
    if len(raw) in (32, 64):
        return raw[:32]
    raise SystemExit("错误：私钥格式无法识别（支持 PEM/hex/base64/原始种子）")


# ---------------- 规则合并 ----------------

def strip_wildcards(src, dst):
    """剔除通配死规则行，返回剔除条数。"""
    removed = 0
    with open(src, encoding="utf-8", errors="replace") as f, \
            open(dst, "w", encoding="utf-8") as out:
        for line in f:
            s = line.strip()
            if s and not s.startswith(("#", "!", "@@")) and "*" in s:
                removed += 1
                continue
            out.write(line)
    return removed


def count_rules(path):
    black = white = 0
    blacks = set()
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            s = line.strip()
            if not s or s[0] in "#!":
                continue
            if s.startswith("@@"):
                white += 1
            else:
                black += 1
                blacks.add(s.lstrip("|").split("^")[0].split("$")[0])
    return black, white, blacks


def merge(engine, inputs, out_path, tmp):
    stats = os.path.join(tmp, "stats.txt")
    cmd = [engine, "--merge-rules", "--out", out_path,
           "--stats", stats] + inputs
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit("引擎合并失败：%s%s" % (r.stdout, r.stderr))
    return r.stdout.strip()


def build_profile(name, engine, inputs, prev_rules, tmp):
    cleaned = []
    wild_total = 0
    for i, src in enumerate(inputs):
        dst = os.path.join(tmp, "%s_in%d.txt" % (name, i))
        wild_total += strip_wildcards(src, dst)
        cleaned.append(dst)
    out_path = os.path.join(tmp, "rules-%s.txt" % name)
    print(merge(engine, cleaned, out_path, tmp))
    black, white, blacks = count_rules(out_path)
    prev_black, _, prev_blacks = count_rules(prev_rules)
    added = len(blacks - prev_blacks)
    removed = len(prev_blacks - blacks)
    print("%s: black=%d white=%d added=%d removed=%d wildcards_stripped=%d"
          % (name, black, white, added, removed, wild_total))
    return out_path, black, white, added, removed, wild_total


def fix_seed_counts(sources):
    """sources 文案中的种子条数与现行种子实数同步（防文档数字过期）。"""
    seed_black, _, _ = count_rules(os.path.join(ROOT, "module",
                                                "seed_rules.txt"))
    out = []
    for s in sources:
        s = re.sub(r"种子 \d+ 条", "种子 %d 条" % seed_black, s)
        out.append(s)
    return out


def main():
    ap = argparse.ArgumentParser(description="My Love 云规则生成管线")
    ap.add_argument("--version", required=True, help="清单版本，如 2026.12.22.10")
    ap.add_argument("--key", default=os.environ.get("ML_SIGN_KEY", ""),
                    help="仓外私钥文件路径（或环境变量 ML_SIGN_KEY）")
    ap.add_argument("--engine", default=os.path.join(ROOT, "build",
                                                     "young_hosts_x86"))
    ap.add_argument("--full-input", action="append", default=[])
    ap.add_argument("--light-input", action="append", default=[])
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--prev-version", default="",
                    help="覆盖 prev_version（重跑同一版修正文案时用）")
    ap.add_argument("--full-added", type=int, default=-1)
    ap.add_argument("--full-removed", type=int, default=-1)
    ap.add_argument("--light-added", type=int, default=-1)
    ap.add_argument("--light-removed", type=int, default=-1)
    args = ap.parse_args()

    if not os.path.isfile(args.engine):
        raise SystemExit("错误：引擎不存在 %s（先 build.sh 或 --engine 指定）"
                         % args.engine)
    full_inputs = args.full_input or [os.path.join(OUT_DIR, "rules.txt")]
    light_inputs = args.light_input or [os.path.join(OUT_DIR,
                                                     "rules-light.txt")]
    extra = [os.path.join(ROOT, p) for p in WHITELISTS]
    for p in full_inputs + light_inputs + extra:
        if not os.path.isfile(p):
            raise SystemExit("错误：输入不存在 %s" % p)

    prev = {}
    for name in ("manifest", "manifest-light"):
        with open(os.path.join(OUT_DIR, name + ".json"),
                  encoding="utf-8") as f:
            prev[name] = json.load(f)

    with tempfile.TemporaryDirectory() as tmp:
        full = build_profile("full", args.engine, full_inputs + extra,
                             os.path.join(OUT_DIR, "rules.txt"), tmp)
        light = build_profile("light", args.engine, light_inputs + extra,
                              os.path.join(OUT_DIR, "rules-light.txt"), tmp)
        # 核心门禁：种子 + 新双档，任一被拦禁止签名
        core = check_core.load_core(check_core.DEFAULT_CORE)
        blocked = check_core.check(
            core, [os.path.join(ROOT, "module", "seed_rules.txt"),
                   light[0], full[0]])
        if blocked:
            raise SystemExit("门禁失败：%d 处核心域名被拦，拒绝产出" % blocked)
        if args.dry_run:
            print("dry-run：合并+门禁通过，未写文件未签名")
            return 0
        if not args.key or not os.path.isfile(args.key):
            raise SystemExit("错误：缺私钥路径（--key 或 ML_SIGN_KEY），"
                             "私钥不入仓")
        seed = load_seed(args.key)
        now = int(time.time())
        profiles = [
            ("full", full, "rules.txt", "manifest.json", prev["manifest"],
             "My Love 去广告规则"),
            ("light", light, "rules-light.txt", "manifest-light.json",
             prev["manifest-light"], "My Love 去广告轻量云规则"),
        ]
        stats_lines = ["version=%s" % args.version,
                       "generated_at=%d" % now,
                       "core_checked=%d" % len(core), "core_blocked=0"]
        for name, res, rules_name, manifest_name, prev_m, title in profiles:
            src_path, black, white, added, removed, wild = res
            ov_a = getattr(args, name + "_added")
            ov_r = getattr(args, name + "_removed")
            if ov_a >= 0:
                added = ov_a
            if ov_r >= 0:
                removed = ov_r
            prev_ver = args.prev_version or prev_m.get("version", "")
            rules_out = os.path.join(OUT_DIR, rules_name)
            gz_out = rules_out + ".gz"
            with open(src_path, "rb") as f:
                data = f.read()
            with open(rules_out, "wb") as f:
                f.write(data)
            with open(gz_out, "wb") as f:
                f.write(gzip.compress(data, compresslevel=9, mtime=now))
            with open(gz_out, "rb") as f:
                sha = hashlib.sha256(f.read()).hexdigest()
            manifest = {
                "name": title,
                "version": args.version,
                "updated": now,
                "expires": now + 45 * 86400,
                "rules_file": rules_name + ".gz",
                "sha256": sha,
                "black": black,
                "white": white,
                "sources": fix_seed_counts(prev_m.get("sources", [])),
                "added": added,
                "removed": removed,
                "prev_version": prev_ver,
            }
            mpath = os.path.join(OUT_DIR, manifest_name)
            mbytes = (json.dumps(manifest, ensure_ascii=False, indent=2)
                      + "\n").encode("utf-8")
            with open(mpath, "wb") as f:
                f.write(mbytes)
            sig = base64.b64encode(ed25519_sign(seed, mbytes)) + b"\n"
            with open(mpath + ".sig", "wb") as f:
                f.write(sig)
            # 引擎验签复核（公钥硬编码在引擎内，权威判定）
            r = subprocess.run([args.engine, "--verify-manifest", mpath,
                                mpath + ".sig"],
                               capture_output=True, text=True)
            if r.returncode != 0:
                raise SystemExit("错误：%s 签名未通过引擎验签，"
                                 "私钥与引擎公钥不匹配，已产出文件不可部署"
                                 % manifest_name)
            print("%s: %s black=%d white=%d sha256=%s 验签通过"
                  % (name, args.version, black, white, sha[:16]))
            stats_lines += [
                "%s_black=%d" % (name, black),
                "%s_white=%d" % (name, white),
                "%s_added_vs_%s=%d" % (name, prev_ver, added),
                "%s_removed_vs_%s=%d" % (name, prev_ver, removed),
                "%s_wildcards_stripped=%d" % (name, wild),
                "%s_gz_bytes=%d" % (name, os.path.getsize(gz_out)),
            ]
        with open(os.path.join(ROOT, "server", "merge_stats.txt"), "w",
                  encoding="utf-8") as f:
            f.write("\n".join(stats_lines) + "\n")
        print("merge_stats.txt 已同步到 %s" % args.version)
    return 0


if __name__ == "__main__":
    sys.exit(main())
