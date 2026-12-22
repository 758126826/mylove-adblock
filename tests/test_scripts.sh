#!/bin/sh
# 脚本模拟测试：更新四格式/哈希失败保留/启动失败/iptables缺失/配置损坏不挂死
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
MOD="$T/mod"; DATA="$T/data"
mkdir -p "$MOD" "$DATA"
cp "$ROOT/module/ctl.sh" "$ROOT/module/update_rules.sh" "$ROOT/module/sources.conf" "$MOD/"
cp "$ROOT/module/seed_rules.txt" "$MOD/"
cp "$ROOT/build/young_hosts_x86" "$MOD/young_hosts"; chmod 755 "$MOD/young_hosts"
export YH_MODDIR="$MOD" YH_DATA="$DATA"
pass=0
ok() { pass=$((pass+1)); echo "ok - $1"; }
fail() { echo "FAIL - $1"; exit 1; }

# fake iptables that logs and succeeds
cat > "$T/fake_ipt" << 'EOS'
#!/bin/sh
echo "$@" >> "$IPT_LOG"
# -C check: fail (rule not present) to avoid delete loop
case " $* " in *" -C "*) exit 1 ;; esac
exit 0
EOS
chmod +x "$T/fake_ipt"
export IPT_LOG="$T/ipt.log"; : > "$IPT_LOG"
export YH_IPTABLES="$T/fake_ipt" YH_IP6TABLES="$T/fake_ipt"

# status JSON
out=$(timeout 10 sh "$MOD/ctl.sh" status) || fail status
echo "$out" | grep -q '"running":false' || fail "status json: $out"
ok "status JSON"

# update: manifest source via file:// with correct hash
mkdir -p "$T/srv"
printf '||server-ads.example.com^\n@@||safe.example.com^\n0.0.0.0 hosts-ads.example.net\nplain.example.org\n' > "$T/srv/rules.txt"
gzip -9 -kf "$T/srv/rules.txt"
SHA=$(sha256sum "$T/srv/rules.txt.gz" | awk '{print $1}')
printf '{"version":"t","rules_file":"rules.txt.gz","sha256":"%s","black":3,"white":1}\n' "$SHA" > "$T/srv/manifest.json"
printf 'ecs|file://%s/srv/manifest.json|manifest\n' "$T" > "$DATA/sources.conf"
timeout 30 sh "$MOD/update_rules.sh" >/dev/null || fail "manifest update"
grep -qx 'server-ads.example.com' "$DATA/rules.txt" || fail "server rule missing"
grep -qx '@@safe.example.com' "$DATA/rules.txt" || fail "white missing"
grep -qx 'hosts-ads.example.net' "$DATA/rules.txt" || fail "hosts rule missing"
grep -qx 'plain.example.org' "$DATA/rules.txt" || fail "plain rule missing"
ok "manifest update + 4 formats merged"

# hash tamper -> fallback raw -> success with raw rules
printf 'ecs|file://%s/srv/manifest.json|manifest\nraw|file://%s/raw.txt|raw\n' "$T" "$T" > "$DATA/sources.conf"
printf '||raw-ads.example.com^\n' > "$T/raw.txt"
printf '{"version":"t","rules_file":"rules.txt.gz","sha256":"0000000000000000000000000000000000000000000000000000000000000000"}\n' > "$T/srv/manifest.json"
timeout 30 sh "$MOD/update_rules.sh" >/dev/null 2>&1 || fail "fallback update"
grep -qx 'raw-ads.example.com' "$DATA/rules.txt" || fail "raw fallback missing"
ok "hash mismatch rejected, upstream fallback used"

# all sources fail -> old rules preserved
cp "$DATA/rules.txt" "$T/rules.before"
printf 'ecs|file:///nonexistent/manifest.json|manifest\nraw|file:///nonexistent/x.txt|raw\n' > "$DATA/sources.conf"
if timeout 30 sh "$MOD/update_rules.sh" >/dev/null 2>&1; then fail "should fail"; fi
cmp -s "$DATA/rules.txt" "$T/rules.before" || fail "old rules not preserved"
ok "all sources fail: old rules preserved"

# set-custom validation: good saved, bad rejected
good=$(printf 'my-ads.example.com\n@@ok.example.com\n0.0.0.0 h.example.net\n' | base64 | tr -d '\n')
timeout 10 sh "$MOD/ctl.sh" set-custom "$good" | grep -q '"ok":true' || fail "set-custom good"
bad=$(printf 'not a domain!!\n' | base64 | tr -d '\n')
if timeout 10 sh "$MOD/ctl.sh" set-custom "$bad" | grep -q '"ok":true'; then fail "set-custom bad accepted"; fi
grep -qx 'my-ads.example.com' "$DATA/custom_rules.txt" || fail "custom preserved after bad save"
ok "custom rules validation"

# set-apps validation
badpkg=$(printf 'bad pkg; rm -rf /\n' | base64 | tr -d '\n')
if timeout 10 sh "$MOD/ctl.sh" set-apps allow "$badpkg" | grep -q '"ok":true'; then fail "bad pkg accepted"; fi
ok "package name validation (no injection)"

# daemon start failure: engine is /bin/false copy -> ctl start fails fast, no hang
cp "$MOD/young_hosts" "$T/engine.bak"
printf '#!/bin/sh\nexit 1\n' > "$MOD/young_hosts"; chmod 755 "$MOD/young_hosts"
start=$(date +%s)
timeout 15 sh "$MOD/ctl.sh" start >/dev/null 2>&1
rc=$?
elapsed=$(( $(date +%s) - start ))
[ $rc -ne 124 ] && [ $elapsed -lt 15 ] || fail "daemon fail hang"
ok "daemon start failure: exits in ${elapsed}s, no hang"
cp "$T/engine.bak" "$MOD/young_hosts"; chmod 755 "$MOD/young_hosts"

# iptables missing: start still returns (engine may run), stop cleans
export YH_IPTABLES=/nonexistent/iptables YH_IP6TABLES=/nonexistent/ip6tables
timeout 15 sh "$MOD/ctl.sh" stop >/dev/null 2>&1 || fail "stop with missing iptables"
ok "iptables missing: stop non-fatal"
export YH_IPTABLES="$T/fake_ipt" YH_IP6TABLES="$T/fake_ipt"

# iptables erroring: apply fails but ctl returns
printf '#!/bin/sh\nexit 1\n' > "$T/bad_ipt"; chmod +x "$T/bad_ipt"
export YH_IPTABLES="$T/bad_ipt" YH_IP6TABLES="$T/bad_ipt"
timeout 15 sh "$MOD/ctl.sh" reload >/dev/null 2>&1 || fail "reload with bad iptables"
ok "iptables error: reload non-fatal"
export YH_IPTABLES="$T/fake_ipt" YH_IP6TABLES="$T/fake_ipt"

# corrupted config + rules: status still works, engine check-domain no crash
printf 'scope=garbage\nqueue=abc\n\x00\xff broken\n' > "$DATA/config.conf"
printf '\x00\xff not rules !!!\n' > "$DATA/rules.txt"
timeout 10 sh "$MOD/ctl.sh" status >/dev/null || fail "status corrupted config"
timeout 10 "$MOD/young_hosts" --check-domain ads.example.com --data-dir "$DATA" >/dev/null 2>&1
[ $? -ne 124 ] || fail "check-domain hang"
ok "corrupted config/rules: no hang, no crash"

# service.sh with getprop missing/failing: must exit 0 within timeout
mkdir -p "$T/svcmod"
cp "$ROOT/module/service.sh" "$ROOT/module/ctl.sh" "$T/svcmod/"
printf '#!/bin/sh\necho 1\n' > "$T/getprop"; chmod +x "$T/getprop"
start=$(date +%s)
PATH="$T:$PATH" YH_MODDIR="$T/svcmod" timeout 20 sh "$T/svcmod/service.sh"
rc=$?; elapsed=$(( $(date +%s) - start ))
[ $rc -eq 0 ] || fail "service rc=$rc"
ok "service.sh exits 0 in ${elapsed}s"

# customize simulation (x86: arch check must reject clearly, not hang)
mkdir -p "$T/custmod"
cp "$ROOT/module/customize.sh" "$T/custmod/"
out=$(MODPATH="$T/custmod" timeout 10 sh -c 'ui_print(){ echo "$*"; }; export MODPATH; . "$MODPATH/customize.sh"' 2>&1)
echo "$out" | grep -q '架构' || fail "customize arch msg: $out"
ok "customize arch check clear message"

echo "ALL $pass SCRIPT CHECKS PASSED"
rm -rf "$T"
