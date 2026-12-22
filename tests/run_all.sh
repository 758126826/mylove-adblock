#!/bin/sh
set -e
cd "$(dirname "$0")/.."
mkdir -p build
gcc -O2 -Wall -Wextra -o build/young_hosts_x86 src/engine.c
gcc -O2 -Wall -Wextra -o build/test_engine tests/test_engine.c
./build/test_engine
gcc -O2 -Wall -Wextra -o build/stress_engine tests/stress_engine.c -lpthread
./build/stress_engine server/mylove-hosts/rules.txt 120000
sh tests/test_scripts.sh
sh tests/test_webui.sh
for f in module/customize.sh module/service.sh module/uninstall.sh module/action.sh module/ctl.sh module/update_rules.sh; do
    sh -n "$f" && echo "syntax OK $f"
done
echo "ALL TESTS PASSED"
