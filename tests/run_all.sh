#!/bin/sh
set -e
cd "$(dirname "$0")/.."
mkdir -p build
gcc -O2 -Wall -Wextra -o build/young_hosts_x86 src/engine.c
gcc -O2 -Wall -Wextra -o build/test_engine tests/test_engine.c
./build/test_engine
gcc -O2 -Wall -Wextra -o build/stress_engine tests/stress_engine.c -lpthread
./build/stress_engine server/mylove-hosts/rules.txt 120000
gcc -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -o build/fuzz_engine tests/fuzz_engine.c
ASAN_OPTIONS=detect_leaks=0 ./build/fuzz_engine 500000 module/seed_rules.txt
# v3.49 共享跳过规则解析器：真加载/预览/预检同口径
JAVA_BIN="${JAVA:-java}"; JAVAC_BIN="${JAVAC:-javac}"
if ! command -v "$JAVAC_BIN" >/dev/null 2>&1 && [ -x tools/jdk-17.0.21.1+2/bin/javac ]; then
    JAVAC_BIN=tools/jdk-17.0.21.1+2/bin/javac; JAVA_BIN=tools/jdk-17.0.21.1+2/bin/java
fi
mkdir -p build/skip-test-classes
LC_ALL=C.UTF-8 "$JAVAC_BIN" -encoding UTF-8 -cp build/skip-test-classes -d build/skip-test-classes \
    src/mlmeta/SkipRuleParser.java src/mlmeta/SkipRuleCheck.java \
    tests/TestSkipRuleParser.java
"$JAVA_BIN" -cp build/skip-test-classes TestSkipRuleParser module/skip_rules.json
# 防复发：adclean.apk 与 appmeta.dex 必须真正包含共享解析器类定义，
# 不能只有引用字符串（缺类真机加载规则会直接失败）。
if [ -x tools/android-14/dexdump ] && command -v unzip >/dev/null 2>&1; then
    rm -rf build/dex-check && mkdir -p build/dex-check
    unzip -q -o module/adclean.apk classes.dex -d build/dex-check
    tools/android-14/dexdump -f build/dex-check/classes.dex > build/dex-check/adclean.txt
    grep -q "Class descriptor  : 'Lmlmeta/SkipRuleParser;'" build/dex-check/adclean.txt
    grep -q "Class descriptor  : 'Lcom/mylove/adclean/AdCleanService;'" build/dex-check/adclean.txt
    tools/android-14/dexdump -f module/appmeta.dex > build/dex-check/appmeta.txt
    grep -q "Class descriptor  : 'Lmlmeta/SkipRuleParser;'" build/dex-check/appmeta.txt
    grep -q "Class descriptor  : 'Lmlmeta/SkipRuleCheck;'" build/dex-check/appmeta.txt
    grep -q "Class descriptor  : 'Lmlmeta/AppMeta;'" build/dex-check/appmeta.txt
    echo "dex class check OK: adclean/appmeta contain SkipRuleParser"
fi
ML_SKIP_TEST_CLASSES="$PWD/build/skip-test-classes" \
ML_APP_PROCESS="$PWD/tests/fake_app_process.sh" \
JAVA="$JAVA_BIN" sh tests/test_scripts.sh
sh tests/test_webui.sh
for f in module/customize.sh module/service.sh module/uninstall.sh module/ctl.sh module/update_rules.sh; do
    sh -n "$f" && echo "syntax OK $f"
done
echo "ALL TESTS PASSED"
