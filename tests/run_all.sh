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
sh tests/test_scripts.sh
sh tests/test_webui.sh
for f in module/customize.sh module/service.sh module/uninstall.sh module/action.sh module/ctl.sh module/update_rules.sh; do
    sh -n "$f" && echo "syntax OK $f"
done
echo "ALL TESTS PASSED"
