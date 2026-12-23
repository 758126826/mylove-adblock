#!/bin/sh
# My Love 去广告（young_hosts）可复现构建：仓库内独立完成，不依赖仓库外路径。
#
# 工具链：zig 0.13.0（固定版本）。下载：https://ziglang.org/download/
#   取 zig-linux-x86_64-0.13.0 压缩包解压到 tools/zig/（使 tools/zig/zig 可执行），
#   或用 ZIG=/path/to/zig 指定。tools/ 已被 .gitignore 忽略，不入仓。
# 校验：默认校验 zig 二进制 sha256（下方实测值，linux-x86_64 官方包）。
#   其它平台/自编译 zig 哈希必然不同：用 ZIG_SHA256=<你的哈希> 覆盖，
#   或 SKIP_ZIG_HASH=1 跳过哈希（仍校验版本号必须为 0.13.0）。
# 种子规则：data/seed_source.txt（17129 条源清单，来源与许可证见 NOTICE）
#   加 data/ 三类白名单（$important）与 PCDN 黑名单，经引擎
#   --merge-rules 后缀最小化去重生成 module/seed_rules.txt
#   （黑 13211 条 / 白 30 条，v3.2 实数），条数不符直接报错，
#   防止种子被误改后静默出包。生成后跑核心域名门禁（种子档）。
set -e
cd "$(dirname "$0")"

ZIG_VERSION="0.13.0"
# 实测：zig-linux-x86_64-0.13.0 官方包内 zig 二进制的 sha256（2026-12-22 本地实测）
ZIG_SHA256_DEFAULT="7f9e3a661e909d5188d1b8b14f082b98a19c323a30d43bfdd1b2893ed37273e0"
SEED_SOURCE_COUNT=17129
SEED_EXPECTED_BLACK=13211
SEED_EXPECTED_WHITE=30

ZIG="${ZIG:-./tools/zig/zig}"
if [ ! -x "$ZIG" ]; then
    echo "错误：找不到 zig（$ZIG）。请下载 zig $ZIG_VERSION 解压到 tools/zig/，或设置 ZIG= 路径。" >&2
    echo "下载页：https://ziglang.org/download/" >&2
    exit 1
fi
ver="$("$ZIG" version)"
if [ "$ver" != "$ZIG_VERSION" ]; then
    echo "错误：zig 版本为 $ver，本项目固定使用 $ZIG_VERSION（保证构建可复现）。" >&2
    exit 1
fi
if [ "${SKIP_ZIG_HASH:-0}" != "1" ]; then
    want="${ZIG_SHA256:-$ZIG_SHA256_DEFAULT}"
    if command -v sha256sum >/dev/null 2>&1; then
        got="$(sha256sum "$ZIG" | awk '{print $1}')"
    else
        got="$(shasum -a 256 "$ZIG" | awk '{print $1}')"
    fi
    if [ "$got" != "$want" ]; then
        echo "错误：zig 二进制 sha256 不符。" >&2
        echo "  期望：$want" >&2
        echo "  实际：$got" >&2
        echo "若你用的是其它平台/自编译 zig，请设置 ZIG_SHA256=<实际哈希> 或 SKIP_ZIG_HASH=1。" >&2
        exit 1
    fi
    echo "zig $ver 校验通过（sha256 相符）"
else
    echo "警告：已跳过 zig 哈希校验（SKIP_ZIG_HASH=1），仅校验版本号 $ver" >&2
fi

mkdir -p build module module/source/vendor
cp src/engine.c module/source/engine.c
cp src/AppMeta.java module/source/AppMeta.java
cp src/FloatMark.java module/source/FloatMark.java
cp src/adclean/java/com/mylove/adclean/AdCleanService.java module/source/AdCleanService.java
# 应用名称/图标辅助程序 dex：有 JDK17+d8 时从源码重建，
# 否则用仓库内已提交的 module/appmeta.dex（源码在 src/AppMeta.java）。
if [ -n "${JAVA_HOME:-}" ] && [ -x "$JAVA_HOME/bin/javac" ] && [ -n "${D8_JAR:-}" ]; then
    mkdir -p build/appmeta-classes build/appmeta-dex
    "$JAVA_HOME/bin/javac" -encoding UTF-8 -source 8 -target 8 \
        -d build/appmeta-classes src/AppMeta.java
    "$JAVA_HOME/bin/java" -cp "$D8_JAR" com.android.tools.r8.D8 \
        --min-api 26 --output build/appmeta-dex \
        build/appmeta-classes/mlmeta/AppMeta.class
    cp build/appmeta-dex/classes.dex module/appmeta.dex
    echo "appmeta.dex 已从源码重建"
    mkdir -p build/floatmark-classes build/floatmark-dex
    "$JAVA_HOME/bin/javac" -encoding UTF-8 -source 8 -target 8 \
        -d build/floatmark-classes src/FloatMark.java
    "$JAVA_HOME/bin/java" -cp "$D8_JAR" com.android.tools.r8.D8 \
        --min-api 26 --output build/floatmark-dex \
        build/floatmark-classes/mlmeta/FloatMark.class \
        build/floatmark-classes/mlmeta/FloatMark\$*.class
    cp build/floatmark-dex/classes.dex module/floatmark.dex
    echo "floatmark.dex 已从源码重建"
elif [ -f module/appmeta.dex ] && [ -f module/floatmark.dex ]; then
    echo "appmeta.dex/floatmark.dex 使用仓库内已构建产物（设置 JAVA_HOME 与 D8_JAR 可重建）"
else
    echo "错误：缺 module/appmeta.dex 或 module/floatmark.dex 且无 JDK/d8 工具链" >&2
    exit 1
fi
# 无障碍广告清理小应用：有完整工具链+签名密钥时重建，
# 否则用仓库内已提交的 module/adclean.apk（源码 src/adclean/）。
if [ -x tools/android-14/aapt2 ] && [ -f tools/platform/android-34/android.jar ] && \
   [ -f "$HOME/workspace/young-hosts-private/adclean.keystore" ]; then
    sh src/adclean/build_apk.sh
elif [ -f module/adclean.apk ]; then
    echo "adclean.apk 使用仓库内已构建产物（工具链齐全时自动重建）"
else
    echo "错误：缺 module/adclean.apk 且无完整工具链" >&2; exit 1
fi
cp src/vendor/* module/source/vendor/ 2>/dev/null || true
cp LICENSE NOTICE module/ 2>/dev/null || true
ML_VER="$(grep -E '^version=' module/module.prop | cut -d= -f2 | sed 's/^v//')"
case "$ML_VER" in ''|*[!0-9.]*) echo "错误：module.prop version 异常：$ML_VER" >&2; exit 1 ;; esac
"$ZIG" cc -target aarch64-linux-musl -static -O2 -s -Wall -Wextra \
    -DML_VERSION="\"$ML_VER\"" -o module/young_hosts src/engine.c
chmod 755 module/young_hosts

# 种子规则：只用仓库内 data/seed_source.txt，克隆仓库即可独立构建
src_count="$(grep -vc -e '^#' -e '^$' data/seed_source.txt)"
if [ "$src_count" != "$SEED_SOURCE_COUNT" ]; then
    echo "错误：data/seed_source.txt 应为 $SEED_SOURCE_COUNT 条，实际 $src_count 条。" >&2
    exit 1
fi
CC="${CC:-cc}"
"$CC" -O2 -Wall -Wextra -DML_VERSION="\"$ML_VER\"" -o build/young_hosts_x86 src/engine.c
./build/young_hosts_x86 --merge-rules --out module/seed_rules.txt \
    --stats build/seed_stats.txt data/seed_source.txt data/captcha_whitelist.txt data/image_cdn_whitelist.txt data/functional_whitelist.txt data/pcdn_blacklist.txt
seed_black="$(grep -vc -e '^#' -e '^$' -e '^@@' module/seed_rules.txt)"
if [ "$seed_black" != "$SEED_EXPECTED_BLACK" ]; then
    echo "错误：种子去重后应为 $SEED_EXPECTED_BLACK 条，实际 $seed_black 条，拒绝出包。" >&2
    echo "若确属规则源更新，请同步修改 build.sh 的 SEED_* 常量与 NOTICE/说明文档。" >&2
    exit 1
fi
seed_white="$(grep -c '^@@' module/seed_rules.txt)"
if [ "$seed_white" != "$SEED_EXPECTED_WHITE" ]; then
    echo "错误：种子白名单应为 $SEED_EXPECTED_WHITE 条，实际 $seed_white 条，拒绝出包。" >&2
    exit 1
fi
echo "种子规则：源 $src_count 条 -> 后缀最小化黑 $seed_black 条 / 白 $seed_white 条"
# 核心域名门禁（种子档）：微信/支付/银行/验证码等不得被种子误拦
if command -v python3 >/dev/null 2>&1 && [ -f server/check_core.py ]; then
    python3 server/check_core.py module/seed_rules.txt || {
        echo "错误：核心域名门禁未过，拒绝出包" >&2; exit 1; }
fi
command -v file >/dev/null 2>&1 && file module/young_hosts || true
