#!/bin/sh
# 测试替身：模拟 Android app_process 跑 mlmeta.SkipRuleCheck。
# ctl 调用形式：app_process /system/bin mlmeta.SkipRuleCheck 参数...
# 真机走 appmeta.dex；测试走 JVM 编译出的同一份共享解析器类。
shift 2
exec "${JAVA:-java}" -cp "${ML_SKIP_TEST_CLASSES:?ML_SKIP_TEST_CLASSES unset}" \
    mlmeta.SkipRuleCheck "$@"
