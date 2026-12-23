#!/bin/sh
# 构建无障碍广告清理小应用 module/adclean.apk。
# 需要 JDK17 + Android build-tools(aapt2/d8/zipalign/apksigner)
# + platform android.jar。工具放 tools/（不入仓）：
#   tools/jdk-*/  tools/android-14/  tools/platform/android-34/android.jar
# 签名密钥在 ~/workspace/young-hosts-private/（不入仓、不进包）；
# 丢密钥后新版 APK 装不上旧版（签名不一致），必须离线备份。
set -e
cd "$(dirname "$0")/../.."
ROOT=$(pwd)
JAVA_HOME="${JAVA_HOME:-$ROOT/tools/jdk-17.0.21.1+2}"
BT="${BT:-$ROOT/tools/android-14}"
ANDROID_JAR="${ANDROID_JAR:-$ROOT/tools/platform/android-34/android.jar}"
KS="${ADCLEAN_KEYSTORE:-$HOME/workspace/young-hosts-private/adclean.keystore}"
KSPW_FILE="${ADCLEAN_KEYPASS_FILE:-$HOME/workspace/young-hosts-private/adclean.keypass}"
for f in "$JAVA_HOME/bin/javac" "$BT/aapt2" "$BT/d8" "$BT/zipalign" \
         "$BT/apksigner" "$ANDROID_JAR" "$KS" "$KSPW_FILE"; do
    [ -e "$f" ] || { echo "错误：缺 $f" >&2; exit 1; }
done
PATH="$JAVA_HOME/bin:$PATH"; export PATH
WORK="$ROOT/build/adclean"
rm -rf "$WORK"; mkdir -p "$WORK/res" "$WORK/classes" "$WORK/dex"
"$BT/aapt2" compile --dir src/adclean/res -o "$WORK/res.zip"
"$BT/aapt2" link -I "$ANDROID_JAR" --manifest src/adclean/AndroidManifest.xml \
    -o "$WORK/unsigned.apk" "$WORK/res.zip"
"$JAVA_HOME/bin/javac" -encoding UTF-8 -source 8 -target 8 \
    -bootclasspath "$ANDROID_JAR" -d "$WORK/classes" \
    src/adclean/java/com/mylove/adclean/AdCleanService.java
"$BT/d8" --min-api 26 --lib "$ANDROID_JAR" --output "$WORK/dex" \
    "$WORK/classes/com/mylove/adclean/AdCleanService.class" \
    "$WORK"/classes/com/mylove/adclean/AdCleanService\$*.class
cd "$WORK/dex" && zip -q "$WORK/unsigned.apk" classes.dex && cd "$ROOT"
"$BT/zipalign" -f 4 "$WORK/unsigned.apk" "$WORK/aligned.apk"
PW=$(cat "$KSPW_FILE")
"$BT/apksigner" sign --ks "$KS" --ks-key-alias adclean \
    --ks-pass "pass:$PW" --key-pass "pass:$PW" \
    --out module/adclean.apk "$WORK/aligned.apk"
"$BT/apksigner" verify module/adclean.apk
echo "adclean.apk 构建完成：$(wc -c < module/adclean.apk) 字节"
