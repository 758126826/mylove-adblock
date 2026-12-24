#!/bin/sh
# My Love 去广告：无障碍小应用 adclean.apk 构建脚本（v3.33）
# 需要：JDK17 javac、android.jar(API34)、aapt2、d8、zipalign、apksigner、签名 keystore。
# 工具路径可用环境变量覆盖：JAVA_HOME ANDROID_JAR AAPT2 D8 ZIPALIGN APKSIGNER
# 签名：ADCLEAN_KEYSTORE / ADCLEAN_KS_PASS / ADCLEAN_KEY_ALIAS（默认同仓库发布密钥）
set -e
cd "$(dirname "$0")"
SRC="$(pwd)"
ROOT="$(cd ../.. && pwd)"
OUT="${OUT_DIR:-$ROOT/build/adclean}"
MOD="${MODULE_DIR:-$ROOT/module}"
JAVA_HOME="${JAVA_HOME:-$ROOT/tools/jdk-17.0.21.1+2}"
ANDROID_JAR="${ANDROID_JAR:-$ROOT/tools/platform/android-34/android.jar}"
AAPT2="${AAPT2:-$ROOT/tools/android-14/aapt2}"
D8="${D8:-$ROOT/tools/android-14/d8}"
ZIPALIGN="${ZIPALIGN:-$ROOT/tools/android-14/zipalign}"
APKSIGNER="${APKSIGNER:-$ROOT/tools/android-14/apksigner}"
KS="${ADCLEAN_KEYSTORE:-$HOME/workspace/young-hosts-private/adclean.keystore}"
# 口令优先环境变量，其次私有目录 keypass 文件（只读入变量不打印）
if [ -n "${ADCLEAN_KS_PASS:-}" ]; then
    KSPASS="$ADCLEAN_KS_PASS"
elif [ -f "$HOME/workspace/young-hosts-private/adclean.keypass" ]; then
    KSPASS=$(tr -d '\r\n' < "$HOME/workspace/young-hosts-private/adclean.keypass")
else
    KSPASS="myloveadclean"
fi
ALIAS="${ADCLEAN_KEY_ALIAS:-adclean}"
[ -x "$JAVA_HOME/bin/javac" ] || { echo "缺 javac: $JAVA_HOME" >&2; exit 1; }
# d8/apksigner 包装脚本从 PATH 找 java；本机 PATH 可能没有 java，
# 且当前目录下有 java/ 源码目录会被误当命令。明确前置工具链 bin。
PATH="$JAVA_HOME/bin:$PATH"; export PATH
for f in "$ANDROID_JAR" "$AAPT2" "$D8" "$ZIPALIGN" "$APKSIGNER" "$KS"; do
    [ -e "$f" ] || { echo "缺构建依赖: $f" >&2; exit 1; }
done
rm -rf "$OUT"
mkdir -p "$OUT/classes" "$OUT/dex" "$OUT/res" "$OUT/apk" "$OUT/gen"
"$JAVA_HOME/bin/javac" -encoding UTF-8 -source 8 -target 8 \
    -bootclasspath "$ANDROID_JAR" -classpath "$ANDROID_JAR" \
    -d "$OUT/classes" java/com/mylove/adclean/AdCleanService.java \
    "$ROOT/src/mlmeta/SkipRuleParser.java"
"$AAPT2" compile --dir res -o "$OUT/res/res.zip"
"$AAPT2" link -I "$ANDROID_JAR" \
    --manifest AndroidManifest.xml \
    --compile-sdk-version-code 34 --compile-sdk-version-name 14 \
    --java "$OUT/gen" \
    -o "$OUT/apk/base.apk" "$OUT/res/res.zip"
# 必须把共享解析器 mlmeta/SkipRuleParser 一并打进 dex；只给
# AdCleanService 类会留下缺类引用，真机加载规则时直接失败。
"$D8" --min-api 26 --lib "$ANDROID_JAR" \
    --output "$OUT/dex" $(find "$OUT/classes" -name '*.class' | sort)
cp "$OUT/dex/classes.dex" "$OUT/apk/classes.dex"
cp "$OUT/apk/base.apk" "$OUT/apk/unsigned.apk"
( cd "$OUT/apk" && zip -q -j unsigned.apk classes.dex && "$ZIPALIGN" -f 4 unsigned.apk aligned.apk )
"$APKSIGNER" sign --ks "$KS" --ks-pass "pass:$KSPASS" \
    --key-pass "pass:$KSPASS" --ks-key-alias "$ALIAS" \
    --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true \
    --out "$OUT/adclean.apk" "$OUT/apk/aligned.apk"
"$APKSIGNER" verify --verbose "$OUT/adclean.apk"
if [ -n "$MOD" ]; then cp "$OUT/adclean.apk" "$MOD/adclean.apk"; fi
echo "adclean.apk 已生成：$OUT/adclean.apk"
