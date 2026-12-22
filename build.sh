#!/bin/sh
# Reproducible build: static aarch64 engine via zig cc (musl).
set -e
cd "$(dirname "$0")"
ZIG="${ZIG:-./tools/zig/zig}"
if [ ! -x "$ZIG" ]; then
    echo "zig not found at $ZIG; download zig 0.13.0 into tools/ or set ZIG=" >&2
    exit 1
fi
mkdir -p build module
"$ZIG" cc -target aarch64-linux-musl -static -O2 -s -Wall -Wextra \
    -o module/young_hosts src/engine.c
# seed rules: suffix-minimal dedupe of the 17129-domain source list
gcc -O2 -Wall -Wextra -o build/young_hosts_x86 src/engine.c
./build/young_hosts_x86 --merge-rules --out module/seed_rules.txt \
    --stats build/seed_stats.txt ../yh-hosts-merge/companion/custom_rules.txt
chmod 755 module/young_hosts
file module/young_hosts
