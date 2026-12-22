#!/bin/sh
set -e
cd "$(dirname "$0")/.."
gcc -O2 -Wall -Wextra -o build/test_engine tests/test_engine.c
./build/test_engine
sh tests/test_scripts.sh
for f in module/customize.sh module/service.sh module/uninstall.sh module/action.sh module/ctl.sh module/update_rules.sh; do
    sh -n "$f" && echo "syntax OK $f"
done
echo "ALL TESTS PASSED"
