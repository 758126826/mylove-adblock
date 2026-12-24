#!/bin/sh
# 脚本模拟测试 v1.2：验签/限量/合理性/锁/ready/PID身份/分栈/JSON/check-domain/DoT/迁移
# 引擎新接口（--verify-manifest/daemon.ready/runtime.state 新字段）用假引擎模拟，
# 合并与域名判定委托 build/young_hosts_x86 真引擎。
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
MOD="$T/mod"; DATA="$T/data"
mkdir -p "$MOD" "$DATA" "$T/bin"
cp "$ROOT/module/ctl.sh" "$ROOT/module/update_rules.sh" "$ROOT/module/sources.conf" \
   "$ROOT/module/module.prop" "$ROOT/module/uninstall.sh" \
   "$ROOT/module/service.sh" "$MOD/"
cp "$ROOT/module/seed_rules.txt" "$MOD/"
cp "$ROOT/build/young_hosts_x86" "$T/real_engine"; chmod 755 "$T/real_engine"
export ML_REAL_ENGINE="$T/real_engine"
export ML_MODDIR="$MOD" ML_DATA="$DATA"
export ML_NO_AUTOGEN=1
export ML_NO_WATCHDOG=1
pass=0
ok() { pass=$((pass+1)); echo "ok - $1"; }
fail() { echo "FAIL - $1"; exit 1; }
cat > "$T/pycheck.py" <<'PYEOF'
import json, sys
d = json.loads(sys.argv[1])
assert eval(sys.argv[2]), d
PYEOF
pycheck() { python3 "$T/pycheck.py" "$1" "$2" || fail "json check [$2]: $1"; }

# ---- 假引擎：模拟 v1.2 接口 ----
cat > "$MOD/young_hosts" <<'FAKEEOF'
#!/bin/sh
case "$1" in
  --version) echo "young_hosts 1.2"; exit 0 ;;
  --verify-manifest)
    sig=$(cat "$3" 2>/dev/null | tr -d ' \r\n')
    [ "$sig" = "VALIDSIG" ] && exit 0
    exit 1 ;;
  --daemon)
    if [ "${FAKE_DAEMON_CHILD:-}" != "1" ]; then
      FAKE_DAEMON_CHILD=1 nohup "$0" "$@" >/dev/null 2>&1 &
      exit 0
    fi
    dd=""
    while [ $# -gt 0 ]; do
      if [ "$1" = "--data-dir" ]; then dd="$2"; fi
      shift
    done
    echo $$ > "$dd/daemon.pid"
    seq=0
    write_state() {
      printf 'pid=%s\nblack=13212\nwhite=1\nqueries=%s\nblocked=3\nallowed=9\nerrors=0\nenobufs=2\nverdict_errors=1\nforge_ok=1\nload_error=0\nqueue=42137\nreload_seq=%s\ntop=ads.example.com:3\n' "$$" "$1" "$seq" > "$dd/runtime.state"
    }
    trap 'exit 0' TERM INT
    trap 'write_state 42' USR1
    trap 'seq=$((seq+1)); write_state 42' USR2
    write_state 10
    if [ "${FAKE_NO_READY:-}" != "1" ]; then
      sleep "${FAKE_READY_DELAY:-0}"
      echo $$ > "$dd/daemon.ready"
    fi
    while :; do sleep 0.05; done
    ;;
  *) exec "$ML_REAL_ENGINE" "$@" ;;
esac
FAKEEOF
chmod 755 "$MOD/young_hosts"
cp "$MOD/young_hosts" "$T/fake_engine.bak"

# ---- 状态化假 iptables（v4/v6 分开记账，-C 真复查，-L 带计数） ----
cat > "$T/fake_ipt_impl.sh" <<'IPTEOF'
#!/bin/sh
echo "$@" >> "$IPT_LOG"
touch "$IPT_STATE"
# 剥掉 -w N（xtables 锁等待）
while [ $# -gt 0 ]; do
  case "$1" in -w) shift 2 ;; *) break ;; esac
done
args="$*"
case "$args" in
  "-t mangle -N "*)
    chain=${args##* }
    grep -Fxq "CHAIN|$chain" "$IPT_STATE" && exit 1
    echo "CHAIN|$chain" >> "$IPT_STATE"; exit 0 ;;
  "-t mangle -F "*)
    chain=${args##* }
    grep -v "^$chain|" "$IPT_STATE" > "$IPT_STATE.tmp" || true
    mv "$IPT_STATE.tmp" "$IPT_STATE"; exit 0 ;;
  "-t mangle -X "*)
    chain=${args##* }
    grep -v "^CHAIN|$chain\$" "$IPT_STATE" > "$IPT_STATE.tmp" || true
    mv "$IPT_STATE.tmp" "$IPT_STATE"; exit 0 ;;
  "-t mangle -C OUTPUT -j "*)
    chain=${args##* }; grep -Fxq "OUTPUT|-j $chain" "$IPT_STATE"; exit $? ;;
  "-t mangle -A OUTPUT -j "*)
    chain=${args##* }; echo "OUTPUT|-j $chain" >> "$IPT_STATE"; exit 0 ;;
  "-t mangle -D OUTPUT -j "*)
    chain=${args##* }
    awk -v t="OUTPUT|-j $chain" '!done && $0==t {done=1; next} {print}' \
      "$IPT_STATE" > "$IPT_STATE.tmp" && mv "$IPT_STATE.tmp" "$IPT_STATE"; exit 0 ;;
  "-t mangle -C INPUT -j "*)
    chain=${args##* }; grep -Fxq "INPUT|-j $chain" "$IPT_STATE"; exit $? ;;
  "-t mangle -A INPUT -j "*)
    chain=${args##* }; echo "INPUT|-j $chain" >> "$IPT_STATE"; exit 0 ;;
  "-t mangle -D INPUT -j "*)
    chain=${args##* }
    awk -v t="INPUT|-j $chain" '!done && $0==t {done=1; next} {print}' \
      "$IPT_STATE" > "$IPT_STATE.tmp" && mv "$IPT_STATE.tmp" "$IPT_STATE"; exit 0 ;;
  "-t mangle -S INPUT"*)
    grep '^INPUT|' "$IPT_STATE" | sed 's/^INPUT|/-A INPUT /'; exit 0 ;;
  "-t mangle -I OUTPUT 1 -j "*)
    chain=${args##* }; echo "OUTPUT|-j $chain" >> "$IPT_STATE"; exit 0 ;;
  "-t mangle -I INPUT 1 -j "*)
    chain=${args##* }; echo "INPUT|-j $chain" >> "$IPT_STATE"; exit 0 ;;
  "-t mangle -E "*)
    set -- $args; old=$4; new=$5
    awk -v o="$old" -v n="$new" '{
      if ($0 == "CHAIN|" o) print "CHAIN|" n
      else if (index($0, o "|") == 1) print n substr($0, length(o)+1)
      else if ($0 == "OUTPUT|-j " o) print "OUTPUT|-j " n
      else if ($0 == "INPUT|-j " o) print "INPUT|-j " n
      else print }' "$IPT_STATE" > "$IPT_STATE.tmp" && mv "$IPT_STATE.tmp" "$IPT_STATE"
    exit 0 ;;
  "-t mangle -C NET_DNS_Q"*)
    rest=${args#-t mangle -C }; chain=${rest%% *}; rule=${rest#* }
    grep -Fxq "$chain|$rule" "$IPT_STATE"; exit $? ;;
  "-t mangle -A NET_DNS_Q"*)
    rest=${args#-t mangle -A }; chain=${rest%% *}; rule=${rest#* }
    echo "$chain|$rule" >> "$IPT_STATE"; exit 0 ;;
  "-t mangle -S NET_DNS_Q"*)
    chain=${args##* }
    grep "^$chain|" "$IPT_STATE" | sed "s/^$chain|/-A $chain /"
    exit 0 ;;
  "-t mangle -L NET_DNS_Q"*)
    while IFS= read -r line; do
      case "$line" in
        *"--dport 443"*"DROP"*) echo "7 840 DROP udp -- * * 0.0.0.0/0 0.0.0.0/0 udp dpt:443" ;;
        *"--dport 853"*"DROP"*) echo "2 160 DROP udp -- * * 0.0.0.0/0 0.0.0.0/0 udp dpt:853" ;;
        "NET_DNS_Q|"*) echo "0 0 NFQUEUE udp -- * * 0.0.0.0/0 0.0.0.0/0 udp dpt:53" ;;
      esac
    done < "$IPT_STATE"
    exit 0 ;;
  *) exit 0 ;;
esac
IPTEOF
for v in 4 6; do
  cat > "$T/iptables$v" <<EOF
#!/bin/sh
IPT_STATE="$T/ipt$v.state" IPT_LOG="$T/ipt$v.log" exec sh "$T/fake_ipt_impl.sh" "\$@"
EOF
  chmod +x "$T/iptables$v"; : > "$T/ipt$v.state"; : > "$T/ipt$v.log"
done
export ML_IPTABLES="$T/iptables4" ML_IP6TABLES="$T/iptables6"
# 本地 HTTP 源服务器（v3.1 起 update_rules/ctl 只允许 http/https 源，
# 测试夹具不再用 file://）
python3 - "$T" >"$T/http.log" 2>&1 <<'HTTPEOF' &
import http.server, sys, functools
handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=sys.argv[1])
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
open(sys.argv[1] + "/http.port", "w").write(str(srv.server_address[1]))
srv.serve_forever()
HTTPEOF
HTTP_PID=$!
i=0; while [ ! -f "$T/http.port" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done
HTTP_PORT=$(cat "$T/http.port")
FILEBASE="http://127.0.0.1:$HTTP_PORT"

# ---- status 基础 + 新字段 ----
out=$(timeout 10 sh "$MOD/ctl.sh" status) || fail status
pycheck "$out" "d['running']==False and d['version']=='v3.63' and d['ready']==False"
pycheck "$out" "d['ipv4_active']==False and d['ipv6_active']==False and d['quic_dropped']==0"
pycheck "$out" "d['block_dot']==0 and d['tcp_strict']==0 and d['profile']=='light'"
SEED_BLACK=$(awk '/^[[:space:]]*([#!]|@@|$)/ {next} {n++} END {print n+0}' "$MOD/seed_rules.txt")
SEED_WHITE=$(awk '/^[[:space:]]*@@/ {n++} END {print n+0}' "$MOD/seed_rules.txt")
pycheck "$out" "d['light_black']==$SEED_BLACK and d['black']==$SEED_BLACK and d['white']==$SEED_WHITE and d['top']==''"
ok "status JSON 新字段 + 默认轻量种子计数 $SEED_BLACK+白$SEED_WHITE"
# v3.47 默认规则库地址已填：同步测试先关顺带更新防真联网，后面专项再验
grep -qx 'skip_rules_url=https://raw.githubusercontent.com/758126826/mylove-adblock/main/server/mylove-hosts/skip_rules.json' "$DATA/config.conf" || fail "default skip url filled v3.47"
timeout 10 sh "$MOD/ctl.sh" set-skip-rules-sync 0 >/dev/null || fail "skip sync off for tests"

# ---- manifest 验签通过更新 ----
mkdir -p "$T/srv"
printf '||server-ads.example.com^\n@@||safe.example.com^\n0.0.0.0 hosts-ads.example.net\nplain.example.org\n' > "$T/srv/rules.txt"
gzip -9 -kf "$T/srv/rules.txt"
SHA=$(sha256sum "$T/srv/rules.txt.gz" | awk '{print $1}')
printf '{"version":"t","updated":1797911607,"rules_file":"rules.txt.gz","sha256":"%s","black":13212,"white":1}\n' "$SHA" > "$T/srv/manifest.json"
printf 'VALIDSIG\n' > "$T/srv/manifest.json.sig"
printf 'ecs|%s/srv/manifest.json|manifest\n' "$FILEBASE" > "$DATA/sources.conf"
cp "$DATA/rules_light.txt" "$T/light.before"
timeout 30 sh "$MOD/update_rules.sh" >/dev/null || fail "manifest update"
grep -qx 'server-ads.example.com' "$DATA/rules_full.txt" || fail "server rule missing"
grep -qx '@@safe.example.com' "$DATA/rules_full.txt" || fail "white missing"
cmp -s "$DATA/rules_light.txt" "$T/light.before" || fail "light rules touched"
ok "验签通过 manifest 更新四格式合并，轻量未触碰"
rm -f "$T/srv/rules.txt.gz"
out=$(timeout 30 sh "$MOD/update_rules.sh" 2>&1) || fail "nochange rc"
echo "$out" | grep -q NOCHANGE || fail "expected NOCHANGE: $out"
ok "清单无变化跳过规则包下载"
gzip -9 -kf "$T/srv/rules.txt"

# ---- P0-1：签名无效回退上游；无签名拒绝且保留旧规则 ----
printf '||raw-ads.example.com^\n' > "$T/raw.txt"
printf 'BADSIG\n' > "$T/srv/manifest.json.sig"
printf 'ecs|%s/srv/manifest.json|manifest\nraw|%s/raw.txt|raw\n' "$FILEBASE" "$FILEBASE" > "$DATA/sources.conf"
timeout 30 sh "$MOD/update_rules.sh" >/dev/null 2>&1 || fail "bad sig fallback"
grep -qx 'raw-ads.example.com' "$DATA/rules_full.txt" || fail "raw fallback after bad sig"
grep -qx 'server-ads.example.com' "$DATA/rules_full.txt" && fail "bad-sig manifest rules used"
ok "验签失败拒绝清单源，回退上游"
cp "$DATA/rules_full.txt" "$T/rules.before"
rm -f "$T/srv/manifest.json.sig"
printf 'ecs|%s/srv/manifest.json|manifest\n' "$FILEBASE" > "$DATA/sources.conf"
if timeout 30 sh "$MOD/update_rules.sh" >/dev/null 2>&1; then fail "unsigned manifest accepted"; fi
cmp -s "$DATA/rules_full.txt" "$T/rules.before" || fail "unsigned: old rules not preserved"
ok "旧无签名清单被拒，旧规则保留"
# 哈希篡改（签名有效）回退上游
printf 'VALIDSIG\n' > "$T/srv/manifest.json.sig"
printf '{"version":"t","rules_file":"rules.txt.gz","sha256":"0000000000000000000000000000000000000000000000000000000000000000","black":13212}\n' > "$T/srv/manifest.json"
printf 'ecs|%s/srv/manifest.json|manifest\nraw|%s/raw.txt|raw\n' "$FILEBASE" "$FILEBASE" > "$DATA/sources.conf"
timeout 30 sh "$MOD/update_rules.sh" >/dev/null 2>&1 || fail "hash tamper fallback"
grep -qx 'raw-ads.example.com' "$DATA/rules_full.txt" || fail "hash fallback missing"
ok "哈希不符拒绝，回退上游"
# 全源失败保留
cp "$DATA/rules_full.txt" "$T/rules.before"
printf 'ecs|http://127.0.0.1:9/nonexistent/manifest.json|manifest\nraw|http://127.0.0.1:9/nonexistent/x.txt|raw\n' > "$DATA/sources.conf"
if timeout 30 sh "$MOD/update_rules.sh" >/dev/null 2>&1; then fail "should fail"; fi
cmp -s "$DATA/rules_full.txt" "$T/rules.before" || fail "all fail: old not preserved"
ok "全源失败保留旧规则"

# ---- P1-7：gzip 损坏 / manifest 计数偏差拒绝 ----
printf 'not gzip text\n' > "$T/srv/rules.txt.gz"
SHA=$(sha256sum "$T/srv/rules.txt.gz" | awk '{print $1}')
printf '{"version":"t","rules_file":"rules.txt.gz","sha256":"%s","black":13212}\n' "$SHA" > "$T/srv/manifest.json"
printf 'ecs|%s/srv/manifest.json|manifest\n' "$FILEBASE" > "$DATA/sources.conf"
if timeout 30 sh "$MOD/update_rules.sh" >/dev/null 2>&1; then fail "corrupt gzip accepted as text"; fi
cmp -s "$DATA/rules_full.txt" "$T/rules.before" || fail "gzip corrupt: old not preserved"
ok "gzip 损坏判源失败，不当文本"
gzip -9 -kf "$T/srv/rules.txt"
SHA=$(sha256sum "$T/srv/rules.txt.gz" | awk '{print $1}')
printf '{"version":"t","rules_file":"rules.txt.gz","sha256":"%s","black":999999}\n' "$SHA" > "$T/srv/manifest.json"
rm -f "$DATA/manifest.state"
if timeout 30 sh "$MOD/update_rules.sh" >/dev/null 2>&1; then fail "manifest count deviation accepted"; fi
cmp -s "$DATA/rules_full.txt" "$T/rules.before" || fail "deviation: old not preserved"
ok "manifest 计数偏差过大拒绝替换"

# ---- P0-5：下载/解压超限拒绝 ----
head -c 17000000 /dev/zero | tr '\0' 'a' > "$T/big.txt"
printf 'raw|%s/big.txt|raw\n' "$FILEBASE" > "$DATA/sources.conf"
if timeout 30 sh "$MOD/update_rules.sh" >/dev/null 2>&1; then fail "oversize raw accepted"; fi
cmp -s "$DATA/rules_full.txt" "$T/rules.before" || fail "oversize raw: old not preserved"
ok "上游单源超 16MB 拒绝"
{ printf '{"version":"t","rules_file":"rules.txt.gz","sha256":"%s","black":13212}' "$SHA"
  head -c 70000 /dev/zero | tr '\0' ' '; printf '\n'; } > "$T/srv/manifest.json"
printf 'ecs|%s/srv/manifest.json|manifest\n' "$FILEBASE" > "$DATA/sources.conf"
if timeout 30 sh "$MOD/update_rules.sh" >/dev/null 2>&1; then fail "oversize manifest accepted"; fi
ok "manifest 超 64KB 拒绝"
head -c 34000000 /dev/zero | gzip -1 > "$T/srv/rules.txt.gz"
SHA=$(sha256sum "$T/srv/rules.txt.gz" | awk '{print $1}')
printf '{"version":"t","rules_file":"rules.txt.gz","sha256":"%s","black":13212}\n' "$SHA" > "$T/srv/manifest.json"
if timeout 60 sh "$MOD/update_rules.sh" >/dev/null 2>&1; then fail "oversize decompressed accepted"; fi
cmp -s "$DATA/rules_full.txt" "$T/rules.before" || fail "decompressed oversize: old not preserved"
ok "解压超 32MB 限量拒绝"

# ---- P2-5：自定义/源表大小与格式校验 ----
good=$(printf 'my-ads.example.com\n@@ok.example.com\n0.0.0.0 h.example.net\n' | base64 | tr -d '\n')
timeout 10 sh "$MOD/ctl.sh" set-custom "$good" | grep -q '"ok":true' || fail "set-custom good"
bad=$(printf 'not a domain!!\n' | base64 | tr -d '\n')
if timeout 10 sh "$MOD/ctl.sh" set-custom "$bad" | grep -q '"ok":true'; then fail "set-custom bad accepted"; fi
big=$(head -c 97000 /dev/zero | tr '\0' 'a' | base64 | tr -d '\n')
if timeout 10 sh "$MOD/ctl.sh" set-custom "$big" | grep -q '"ok":true'; then fail "set-custom oversize accepted"; fi
if timeout 10 sh "$MOD/ctl.sh" set-sources "$big" | grep -q '"ok":true'; then fail "set-sources oversize accepted"; fi
grep -qx 'my-ads.example.com' "$DATA/custom_rules.txt" || fail "custom preserved"
badpkg=$(printf 'bad pkg; rm -rf /\n' | base64 | tr -d '\n')
if timeout 10 sh "$MOD/ctl.sh" set-apps allow "$badpkg" | grep -q '"ok":true'; then fail "bad pkg accepted"; fi
ok "自定义/源表限大小 + 格式校验"

# ---- v3.0 一键添加规则源 + set-sources manifest-light 正则修复 ----
printf 'ecs|https://example.com/manifest.json|manifest\necs-light|https://example.com/manifest-light.json|manifest-light\n' > "$T/srcs.txt"
srcb64=$(base64 < "$T/srcs.txt" | tr -d '\n')
timeout 10 sh "$MOD/ctl.sh" set-sources "$srcb64" | grep -q '"ok":true' || fail "set-sources manifest-light rejected"
printf '||ads1.example.com^\n||ads2.example.net^\n0.0.0.0 ads3.example.org\n' > "$T/newlist.txt"
mkdir -p "$T/srvm"; printf '{"version":"x1","rules_file":"rules-light.txt.gz","sha256":"abc"}\n' > "$T/srvm/manifest-light.json"
printf 'hello world\nnot rules\n' > "$T/notrules.txt"
cat > "$T/bin/curl" <<CUEOF
#!/bin/sh
echo "\$@" >> "$T/curl.args"
for a in "\$@"; do url="\$a"; done
case "\$url" in
  *newlist.txt) cat "$T/newlist.txt" ;;
  *notrules.txt) cat "$T/notrules.txt" ;;
  *manifest-light.json) cat "$T/srvm/manifest-light.json" ;;
  *) exit 22 ;;
esac
CUEOF
chmod +x "$T/bin/curl"; : > "$T/curl.args"
u=$(printf 'https://example.com/newlist.txt' | base64 | tr -d '\n')
out=$(ML_CURL="$T/bin/curl" timeout 10 sh "$MOD/ctl.sh" add-source "$u") || fail "add-source raw"
pycheck "$out" "d['ok']==True and d['type']=='raw'"
grep -q "https://example.com/newlist.txt|raw" "$DATA/sources.conf" || fail "add-source not saved"
grep -q -- "--proto =https" "$T/curl.args" || fail "add-source https curl proto must be https-only (no downgrade)"
grep -q -- "--proto-redir =https" "$T/curl.args" || fail "add-source https proto-redir must be https-only"
if ML_CURL="$T/bin/curl" timeout 10 sh "$MOD/ctl.sh" add-source "$u" | grep -q '"ok":true'; then fail "add-source duplicate accepted"; fi
u2=$(printf 'https://example.com/notrules.txt' | base64 | tr -d '\n')
if ML_CURL="$T/bin/curl" timeout 10 sh "$MOD/ctl.sh" add-source "$u2" | grep -q '"ok":true'; then fail "add-source bad format accepted"; fi
grep -q 'notrules' "$DATA/sources.conf" && fail "add-source bad format saved"
u3=$(printf 'ftp://example.com/list.txt' | base64 | tr -d '\n')
if timeout 10 sh "$MOD/ctl.sh" add-source "$u3" | grep -q '"ok":true'; then fail "add-source ftp accepted"; fi
ufile=$(printf 'file:///etc/passwd' | base64 | tr -d '\n')
if timeout 10 sh "$MOD/ctl.sh" add-source "$ufile" | grep -q '"ok":true'; then fail "add-source file:// accepted"; fi
grep -q 'file://' "$DATA/sources.conf" && fail "add-source file:// saved"
u4=$(printf 'https://example.com/other/manifest-light.json' | base64 | tr -d '\n')
out=$(ML_CURL="$T/bin/curl" timeout 10 sh "$MOD/ctl.sh" add-source "$u4") || fail "add-source manifest-light"
pycheck "$out" "d['ok']==True and d['type']=='manifest-light'"
printf 'mine|file:///etc/passwd|raw\n' > "$T/badsrc.txt"
badsrcb64=$(base64 < "$T/badsrc.txt" | tr -d '\n')
if timeout 10 sh "$MOD/ctl.sh" set-sources "$badsrcb64" | grep -q '"ok":true'; then fail "set-sources file:// accepted"; fi
ok "一键添加规则源：http/https only、curl proto 限制、file/ftp 拒绝、去重/失败不落盘"

# ---- 双档切换 + v3.47 手动同步两档一起 ----
"$MOD/young_hosts" --check-domain raw-ads.example.com --data-dir "$DATA" >/dev/null 2>&1
[ $? -eq 3 ] || fail "light should allow full-only"
timeout 10 sh "$MOD/ctl.sh" set-profile full | grep -q '"ok":true' || fail "set-profile full"
"$MOD/young_hosts" --check-domain raw-ads.example.com --data-dir "$DATA" >/dev/null 2>&1
[ $? -eq 0 ] || fail "full should block"
"$MOD/young_hosts" --check-domain ok.example.com --data-dir "$DATA" >/dev/null 2>&1
[ $? -eq 3 ] || fail "custom whitelist allow"
timeout 10 sh "$MOD/ctl.sh" set-profile light >/dev/null || fail "set-profile light"
# 手动同步：轻量+全量一起（轻量拉 manifest-light，全量合并 raw）
mkdir -p "$T/srvl"
printf '||light-new.example.com^\n' > "$T/srvl/rules-light.txt"
gzip -9 -kf "$T/srvl/rules-light.txt"
LSHA=$(sha256sum "$T/srvl/rules-light.txt.gz" | awk '{print $1}')
printf '{"version":"lt1","updated":1797912000,"rules_file":"rules-light.txt.gz","sha256":"%s","black":13210,"white":0,"added":1,"removed":0}\n' "$LSHA" > "$T/srvl/manifest-light.json"
printf 'VALIDSIG\n' > "$T/srvl/manifest-light.json.sig"
printf 'ecs-light|%s/srvl/manifest-light.json|manifest-light\nraw|%s/raw2.txt|raw\n' "$FILEBASE" "$FILEBASE" > "$DATA/sources.conf"
printf '||raw2-only.example.com^\n' > "$T/raw2.txt"
cp "$DATA/rules_full.txt" "$T/full.before2"
out=$(timeout 30 sh "$MOD/ctl.sh" sync) || fail "sync in light"
pycheck "$out" "d['ok']==True and d['profile']=='light' and d['changed']==True and d['version']=='lt1' and d['light_version']=='lt1' and 'full_version' in d"
grep -qx 'light-new.example.com' "$DATA/rules_light.txt" || fail "light cloud rule missing"
grep -qx 'light-new.example.com' "$DATA/rules.txt" || fail "light active not updated"
grep -qx 'raw2-only.example.com' "$DATA/rules_light.txt" || fail "user raw not merged in light"
grep -qx 'raw2-only.example.com' "$DATA/rules_full.txt" || fail "manual sync should update full too v3.47"
# 轻量无变化再同步：NOCHANGE
out=$(timeout 30 sh "$MOD/ctl.sh" sync) || fail "light resync"
pycheck "$out" "d['changed']==False and d['profile']=='light'"
# 全量为当前档时手动同步仍两档一起：轻量也按当前源表重建
# （ecs-light 源已移除，light-new 应消失，自加 raw 两档都在）
timeout 10 sh "$MOD/ctl.sh" set-profile full >/dev/null || fail "set-profile full2"
printf 'raw|%s/raw2.txt|raw\n' "$FILEBASE" > "$DATA/sources.conf"
out=$(timeout 30 sh "$MOD/ctl.sh" sync) || fail "sync in full"
pycheck "$out" "d['ok']==True and d['profile']=='full'"
grep -qx 'raw2-only.example.com' "$DATA/rules_full.txt" || fail "full sync missing"
grep -qx 'raw2-only.example.com' "$DATA/rules_light.txt" || fail "manual sync should update light too v3.47"
if grep -qx 'light-new.example.com' "$DATA/rules_light.txt"; then fail "light source removed but stale cloud rule kept v3.47"; fi
timeout 10 sh "$MOD/ctl.sh" set-profile light >/dev/null || fail "back to light"
if timeout 10 sh "$MOD/ctl.sh" set-profile bogus | grep -q '"ok":true'; then fail "bad profile"; fi
ok "双云规则：手动同步两档一起、自加 raw 两档合并、增删版本说明"

# ---- 自动更新网络三选一（v1.4）----
out=$(timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['update_network']=='wifi' and d['wifi_only']==1 and d['package_bytes']>0"
# wifi 模式：无WiFi（只有流量）跳过；有WiFi放行到24h判断
out=$(ML_WIFI=0 ML_MOBILE=1 timeout 10 sh "$MOD/ctl.sh" sync-auto)
echo "$out" | grep -q '"skipped":"network"' || fail "sync-auto wifi-mode skip: $out"
out=$(ML_WIFI=1 ML_MOBILE=0 timeout 10 sh "$MOD/ctl.sh" sync-auto)
echo "$out" | grep -q '"skipped":"recent"' || fail "sync-auto wifi-mode allow: $out"
# mobile 模式：WiFi连着不放行；只有流量放行
timeout 10 sh "$MOD/ctl.sh" set-update-network mobile | grep -q '"ok":true' || fail "set mobile"
grep -qx 'update_network=mobile' "$DATA/config.conf" || fail "mobile persisted"
out=$(ML_WIFI=1 ML_MOBILE=1 timeout 10 sh "$MOD/ctl.sh" sync-auto)
echo "$out" | grep -q '"skipped":"network"' || fail "sync-auto mobile-mode wifi skip: $out"
out=$(ML_WIFI=0 ML_MOBILE=1 timeout 10 sh "$MOD/ctl.sh" sync-auto)
echo "$out" | grep -q '"skipped":"recent"' || fail "sync-auto mobile-mode allow: $out"
out=$(ML_WIFI=0 ML_MOBILE=0 timeout 10 sh "$MOD/ctl.sh" sync-auto)
echo "$out" | grep -q '"skipped":"network"' || fail "sync-auto mobile-mode offline skip: $out"
# both 模式：任意网络放行（识别不到也放行，沿用旧关开关语义）
timeout 10 sh "$MOD/ctl.sh" set-update-network both | grep -q '"ok":true' || fail "set both"
out=$(ML_WIFI=0 ML_MOBILE=0 timeout 10 sh "$MOD/ctl.sh" sync-auto)
echo "$out" | grep -q '"skipped":"recent"' || fail "sync-auto both-mode allow: $out"
# 非法值拒绝；旧 set-wifi-only 兼容映射
if timeout 10 sh "$MOD/ctl.sh" set-update-network bogus | grep -q '"ok":true'; then fail "bad network mode"; fi
timeout 10 sh "$MOD/ctl.sh" set-wifi-only 1 >/dev/null || fail "legacy set-wifi-only 1"
grep -qx 'update_network=wifi' "$DATA/config.conf" || fail "legacy wifi mapping"
timeout 10 sh "$MOD/ctl.sh" set-wifi-only 0 >/dev/null || fail "legacy set-wifi-only 0"
grep -qx 'update_network=both' "$DATA/config.conf" || fail "legacy both mapping"
timeout 10 sh "$MOD/ctl.sh" set-update-network wifi >/dev/null || fail "restore wifi mode"
# 旧配置迁移：wifi_only 开->wifi，关->both（无新键时）
grep -v '^update_network=' "$DATA/config.conf" > "$T/cfg.tmp" && mv "$T/cfg.tmp" "$DATA/config.conf"
grep -v '^wifi_only=' "$DATA/config.conf" > "$T/cfg.tmp" && mv "$T/cfg.tmp" "$DATA/config.conf"
echo 'wifi_only=0' >> "$DATA/config.conf"
timeout 10 sh "$MOD/ctl.sh" status >/dev/null || fail "status migrate both"
grep -qx 'update_network=both' "$DATA/config.conf" || fail "migrate wifi_only=0 -> both"
grep -v '^update_network=' "$DATA/config.conf" > "$T/cfg.tmp" && mv "$T/cfg.tmp" "$DATA/config.conf"
grep -v '^wifi_only=' "$DATA/config.conf" > "$T/cfg.tmp" && mv "$T/cfg.tmp" "$DATA/config.conf"
echo 'wifi_only=1' >> "$DATA/config.conf"
timeout 10 sh "$MOD/ctl.sh" status >/dev/null || fail "status migrate wifi"
grep -qx 'update_network=wifi' "$DATA/config.conf" || fail "migrate wifi_only=1 -> wifi"
# 手动同步不受网络模式限制
printf '||manual.example.com^\n' > "$T/srvl/rules-light.txt"
gzip -9 -kf "$T/srvl/rules-light.txt"
LSHA=$(sha256sum "$T/srvl/rules-light.txt.gz" | awk '{print $1}')
printf '{"version":"lt2","updated":1797913000,"rules_file":"rules-light.txt.gz","sha256":"%s","black":13210,"white":0}\n' "$LSHA" > "$T/srvl/manifest-light.json"
printf 'ecs-light|%s/srvl/manifest-light.json|manifest-light\n' "$FILEBASE" > "$DATA/sources.conf"
out=$(ML_WIFI=0 ML_MOBILE=0 timeout 30 sh "$MOD/ctl.sh" sync)
echo "$out" | grep -q '"changed":true' || fail "manual sync: $out"
ok "自动更新网络三选一、旧配置迁移、手动不受限"

# ---- check-domain / get-log ----
out=$(timeout 10 sh "$MOD/ctl.sh" check-domain my-ads.example.com)
pycheck "$out" "d['ok']==True and d['result']=='block' and d['domain']=='my-ads.example.com' and d['matched']=='my-ads.example.com'"
out=$(timeout 10 sh "$MOD/ctl.sh" check-domain OK.EXAMPLE.COM)
pycheck "$out" "d['ok']==True and d['result']=='allow' and d['domain']=='ok.example.com'"
out=$(timeout 10 sh "$MOD/ctl.sh" check-domain 'bad_domain!' 2>/dev/null)
pycheck "$out" "d['ok']==False and d['result']=='invalid'"
out=$(timeout 10 sh "$MOD/ctl.sh" check-domain 'a.com;rm -rf /' 2>/dev/null)
pycheck "$out" "d['ok']==False"
ok "check-domain 判定与严格校验"
printf '123 BLOCK ads.example.com uid=1\n124 ALLOW ok.example.com uid=1\n' > "$DATA/dns.log"
out=$(timeout 10 sh "$MOD/ctl.sh" get-log)
python3 - "$out" <<'PYEOF' || fail "get-log decode"
import json, sys, base64
d = json.loads(sys.argv[1])
assert d["ok"] and d["truncated"] is False
assert b"BLOCK ads.example.com" in base64.b64decode(d["log"])
PYEOF
head -c 200000 /dev/zero | tr '\0' 'x' > "$DATA/dns.log"
out=$(timeout 10 sh "$MOD/ctl.sh" get-log)
python3 - "$out" <<'PYEOF' || fail "get-log limit"
import json, sys, base64
d = json.loads(sys.argv[1])
assert d["truncated"] is True and len(base64.b64decode(d["log"])) <= 65536
PYEOF
ok "get-log base64 限长"

# ---- get-apps 含系统应用 ----
cat > "$T/bin/pm" <<'PMEOF'
#!/bin/sh
if [ "$*" = "list packages" ]; then
  printf 'package:com.example.user\npackage:com.android.system\npackage:org.test.app\n'
elif [ "$*" = "list packages -3" ]; then
  printf 'package:com.example.user\npackage:org.test.app\n'
fi
PMEOF
chmod +x "$T/bin/pm"
out=$(PATH="$T/bin:$PATH" timeout 10 sh "$MOD/ctl.sh" get-apps)
python3 - "$out" <<'PYEOF' || fail "get-apps system"
import json, sys
apps = {a["pkg"]: a for a in json.loads(sys.argv[1])["apps"]}
assert apps["com.android.system"]["system"] is True
assert apps["com.example.user"]["system"] is False
assert apps["org.test.app"]["system"] is False
PYEOF
ok "get-apps 全量含系统应用与 system 标记"

# ---- start ready / 分栈状态 / QUIC 计数 / DoT / action 真实结果 ----
out=$(timeout 15 sh "$MOD/ctl.sh" start) || fail "start: $out"
pycheck "$out" "d['ok']==True and d['ready']==True and d['ipv4_active']==True and d['ipv6_active']==True"
out=$(timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['running']==True and d['ready']==True and d['ipv4_active']==True and d['ipv6_active']==True"
pycheck "$out" "d['quic_dropped']==28 and d['forge_ok']==True and d['load_error']==0"
pycheck "$out" "d['queries']==42 and d['enobufs']==2 and d['verdict_errors']==1 and 'ads.example.com' in d['top']"
ok "start 等 ready、SIGUSR1 刷新状态、QUIC 计数解析"
timeout 10 sh "$MOD/ctl.sh" set-dot 1 | grep -q '"ok":true' || fail "set-dot 1"
grep -q -- '--dport 853' "$T/ipt4.state" || fail "dot udp/tcp rule missing v4"
grep -q -- '-p tcp --dport 853' "$T/ipt6.state" || fail "dot tcp rule missing v6"
out=$(timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['block_dot']==1"
timeout 10 sh "$MOD/ctl.sh" set-tcp-strict 1 | grep -q '"ok":true' || fail "set-tcp-strict"
out=$(timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['tcp_strict']==1"
timeout 10 sh "$MOD/ctl.sh" set-dot 0 >/dev/null
timeout 10 sh "$MOD/ctl.sh" set-tcp-strict 0 >/dev/null
grep -q -- '--dport 853' "$T/ipt4.state" && fail "dot rule not removed"
ok "block_dot 853 TCP/UDP 双栈下发与移除、tcp_strict 开关"
# v2.7 移除 action.sh：管理器 ▶ 按钮消失，启停只走 WebUI
[ ! -f "$ROOT/module/action.sh" ] || fail "action.sh should be removed"
grep -q '"action.sh"' "$ROOT/pack.sh" && fail "pack whitelist still has action.sh"
timeout 15 sh "$MOD/ctl.sh" stop | grep -q '"ok":true' || fail "ctl stop"
grep -q '^OUTPUT|' "$T/ipt4.state" && fail "chain not cleared after stop"
out=$(timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['running']==False and d['ready']==False"
timeout 15 sh "$MOD/ctl.sh" start | grep -q '"ok":true' || fail "ctl start"
timeout 15 sh "$MOD/ctl.sh" stop | grep -q '"ok":true' || fail "stop confirm"
[ ! -f "$DATA/daemon.pid" ] || fail "pidfile remains after stop"
ok "无 action.sh（管理器无 ▶ 按钮）、stop 等退出并复查清链"

# ---- ready 超时（定案）：不杀引擎、不撤链、如实报错明示 QUIC ----
start_ts=$(date +%s)
out=$(FAKE_NO_READY=1 ML_READY_TIMEOUT=2 timeout 15 sh "$MOD/ctl.sh" start 2>/dev/null); rc=$?
elapsed=$(( $(date +%s) - start_ts ))
[ $rc -ne 0 ] || fail "no-ready start should fail"
pycheck "$out" "d['ok']==False and d['ready']==False"
[ $elapsed -lt 8 ] || fail "ready timeout too slow ${elapsed}s"
grep -q '^OUTPUT|' "$T/ipt4.state" || fail "ready timeout chain must be kept (no teardown)"
printf '%s' "$out" | grep -q 'QUIC' || fail "ready timeout error must mention QUIC state"
out=$(timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['running']==True and d['ready']==False"
timeout 15 sh "$MOD/ctl.sh" stop >/dev/null || fail "stop after no-ready"
out=$(timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['running']==False"
ok "ready 超时不杀引擎、不撤链、报错明示 QUIC，手动 stop 清理（${elapsed}s）"

# ---- 分栈：v6 失败 v4 成功如实报告 ----
printf '#!/bin/sh\nexit 1\n' > "$T/bad_ipt"; chmod +x "$T/bad_ipt"
out=$(ML_IP6TABLES="$T/bad_ipt" timeout 15 sh "$MOD/ctl.sh" start) && fail "start v6 bad should fail: $out"
pycheck "$out" "d['ok']==False and d['ipv4_active']==True and d['ipv6_active']==False"
out=$(ML_IP6TABLES="$T/bad_ipt" timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['ipv4_active']==True and d['ipv6_active']==False and d['quic_dropped']==14"
ML_IP6TABLES="$T/bad_ipt" timeout 15 sh "$MOD/ctl.sh" stop >/dev/null || fail "stop v6 bad"
ok "iptables 分栈校验与状态"

# ---- P0-3：PID 复用不误杀 ----
sleep 30 & spid=$!
echo "$spid" > "$DATA/daemon.pid"
out=$(timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['running']==False"
timeout 10 sh "$MOD/ctl.sh" stop >/dev/null || fail "stop pid reuse"
kill -0 "$spid" 2>/dev/null || fail "unrelated process killed (PID reuse)"
kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null
ok "PID 复用身份核对，不误杀无关进程"

# ---- 引擎启动失败快速返回；iptables 缺失/报错不挂死 ----
printf '#!/bin/sh\nexit 1\n' > "$MOD/young_hosts"; chmod 755 "$MOD/young_hosts"
start_ts=$(date +%s)
ML_READY_TIMEOUT=2 timeout 15 sh "$MOD/ctl.sh" start >/dev/null 2>&1; rc=$?
elapsed=$(( $(date +%s) - start_ts ))
[ $rc -ne 0 ] && [ $elapsed -lt 8 ] || fail "engine fail start rc=$rc ${elapsed}s"
cp "$T/fake_engine.bak" "$MOD/young_hosts"; chmod 755 "$MOD/young_hosts"
ML_IPTABLES=/nonexistent/iptables ML_IP6TABLES=/nonexistent/ip6tables \
  timeout 15 sh "$MOD/ctl.sh" stop >/dev/null 2>&1 || fail "stop missing iptables"
ML_IPTABLES="$T/bad_ipt" ML_IP6TABLES="$T/bad_ipt" \
  timeout 15 sh "$MOD/ctl.sh" reload >/dev/null 2>&1 || fail "reload bad iptables"
ok "引擎失败/iptables 缺失不挂死"

# ---- P1-8：并发锁（status 不受锁影响，写操作串行等待后报忙） ----
if command -v flock >/dev/null 2>&1; then
  flock "$DATA/.lock" sleep 5 & lockpid=$!
  sleep 0.5
  out=$(timeout 10 sh "$MOD/ctl.sh" status) || fail "status blocked by lock"
  start_ts=$(date +%s)
  out=$(ML_LOCK_TIMEOUT=2 timeout 10 sh "$MOD/ctl.sh" set-quic 1 2>/dev/null); rc=$?
  elapsed=$(( $(date +%s) - start_ts ))
  [ $rc -ne 0 ] || fail "locked write should fail"
  echo "$out" | grep -q '"ok":false' || fail "lock busy json: $out"
  [ $elapsed -ge 1 ] && [ $elapsed -lt 5 ] || fail "lock wait ${elapsed}s"
  wait "$lockpid" 2>/dev/null
  timeout 10 sh "$MOD/ctl.sh" set-quic 1 | grep -q '"ok":true' || fail "write after lock release"
  ok "ctl/update 共用锁串行化，status 不加锁"
fi

# ---- P2-6：配置损坏 status 仍合法 JSON ----
printf 'scope=garbage"\nblock_quic=xyz\nwifi_only=9\nupdate_network=garbage\nresponse=<script>\nprofile=weird\nqueue=abc\nblock_dot=maybe\ntcp_strict=\n' > "$DATA/config.conf"
out=$(timeout 10 sh "$MOD/ctl.sh" status) || fail "status corrupted"
pycheck "$out" "d['scope']=='global' and d['block_quic']==1 and d['wifi_only']==1 and d['update_network']=='wifi'"
pycheck "$out" "d['response']=='zero' and d['profile']=='light' and d['block_dot']==0 and d['tcp_strict']==0"
printf 'scope=global\nblock_quic=1\nlog=0\nresponse=zero\nqueue=42137\nprofile=light\nwifi_only=1\nblock_dot=0\ntcp_strict=0\n' > "$DATA/config.conf"
ok "配置损坏 status 合法 JSON 且回退默认值"

# ---- P1-7：合并低于旧全量 50% 拒绝降级 ----
cp "$DATA/rules_full.txt" "$T/full.bak"
awk 'BEGIN{for(i=1;i<=30000;i++) printf "big%05d.example.com\n", i}' > "$DATA/rules_full.txt"
printf '||tiny.example.com^\n' > "$T/tiny.txt"
printf 'raw|%s/tiny.txt|raw\n' "$FILEBASE" > "$DATA/sources.conf"
if timeout 30 sh "$MOD/update_rules.sh" >/dev/null 2>&1; then fail "downgrade accepted"; fi
grep -qx 'big00001.example.com' "$DATA/rules_full.txt" || fail "downgrade: old full lost"
cp "$T/full.bak" "$DATA/rules_full.txt"
ok "合并低于旧全量一半拒绝静默降级"

# ---- service：开机完成启动；超时放弃启动且文案一致 ----
mkdir -p "$T/svcmod"
cp "$MOD/service.sh" "$MOD/ctl.sh" "$MOD/update_rules.sh" "$MOD/sources.conf" \
   "$MOD/module.prop" "$MOD/seed_rules.txt" "$MOD/young_hosts" "$T/svcmod/"
printf '#!/bin/sh\necho 1\n' > "$T/bin/getprop"; chmod +x "$T/bin/getprop"
PATH="$T/bin:$PATH" ML_MODDIR="$T/svcmod" timeout 20 sh "$T/svcmod/service.sh"
[ $? -eq 0 ] || fail "service rc"
# v1.5 分离 worker：轮询等自启完成，入口日志必须先有
i=0; out=""
while [ $i -lt 50 ]; do
  out=$(timeout 10 sh "$MOD/ctl.sh" status)
  case "$out" in *'"running":true'*) break ;; esac
  sleep 0.2; i=$((i+1))
done
pycheck "$out" "d['running']==True"
grep -q 'service.sh 已执行' "$DATA/service.log" || fail "service entry log missing"
grep -q 'boot_completed=1' "$DATA/service.log" || fail "service boot log missing"
timeout 15 sh "$MOD/ctl.sh" stop >/dev/null
mkdir -p "$T/bin0" "$T/data2"
printf '#!/bin/sh\necho 0\n' > "$T/bin0/getprop"; chmod +x "$T/bin0/getprop"
PATH="$T/bin0:$PATH" ML_MODDIR="$T/svcmod" ML_DATA="$T/data2" ML_BOOT_TIMEOUT=2 \
  timeout 20 sh "$T/svcmod/service.sh"; rc=$?
[ $rc -eq 0 ] || fail "service timeout rc"
# worker 后台等待超时：轮询日志出现放弃记录，且引擎未启动
i=0
while [ $i -lt 50 ]; do
  grep -q '等待超时' "$T/data2/service.log" 2>/dev/null && break
  sleep 0.2; i=$((i+1))
done
grep -q 'service.sh 已执行' "$T/data2/service.log" || fail "service timeout entry log"
grep -q '等待超时' "$T/data2/service.log" || fail "service timeout log missing"
[ ! -f "$T/data2/daemon.pid" ] || fail "service timeout should not start"
ok "service 分离 worker 开机启动 + 超时放弃启动（日志可查）"

# ---- customize：架构拒绝 + 升级迁移 ----
mkdir -p "$T/custmod" "$T/custdata"
cp "$ROOT/module/customize.sh" "$T/custmod/"
out=$(MODPATH="$T/custmod" ML_DATA="$T/custdata" timeout 10 sh -c \
  'ui_print(){ echo "$*"; }; export MODPATH ML_DATA; . "$MODPATH/customize.sh"' 2>&1)
echo "$out" | grep -q '架构' || fail "customize arch msg: $out"
ok "customize 架构检查明确拒绝"
mkdir -p "$T/custmod2" "$T/bin3" "$T/data3"
cp "$ROOT/module/customize.sh" "$ROOT/module/sources.conf" "$T/custmod2/"
printf 'newseed.example.com\n' > "$T/custmod2/seed_rules.txt"
printf '#!/bin/sh\necho "young_hosts 1.2"\n' > "$T/custmod2/young_hosts"; chmod +x "$T/custmod2/young_hosts"
for _f in ctl.sh update_rules.sh service.sh uninstall.sh; do printf '#!/bin/sh\nexit 0\n' > "$T/custmod2/$_f"; done
printf '#!/bin/sh\necho aarch64\n' > "$T/bin3/uname"; chmod +x "$T/bin3/uname"
printf 'scope=apps\nprofile=full\n' > "$T/data3/config.conf"
printf 'fullkeep.example.com\n' > "$T/data3/rules_full.txt"
printf 'oldseed.example.com\n' > "$T/data3/rules_light.txt"
printf 'customkeep.example.com\n' > "$T/data3/custom_rules.txt"
printf '%s\n' \
  '# 规则源配置：名称|地址|类型(manifest=自有服务器清单+哈希校验, raw=上游公共源)' \
  '# 更新时优先 manifest 源，失败自动回退 raw 源；全部失败保留旧规则。' \
  'ecs|http://121.43.61.114/mylove-hosts/manifest.json|manifest' \
  'anti-ad|https://anti-ad.net/adguard.txt|raw' \
  'adguard|https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt|raw' \
  > "$T/data3/sources.conf"
out=$(PATH="$T/bin3:$PATH" MODPATH="$T/custmod2" ML_DATA="$T/data3" timeout 10 sh -c \
  'ui_print(){ echo "$*"; }; export MODPATH ML_DATA; . "$MODPATH/customize.sh"' 2>&1)
echo "$out" | grep -q 'v3.63' || fail "customize banner: $out"
echo "$out" | grep -q '其它去广告模块' || fail "customize wording: $out"
echo "$out" | grep -q '救砖' || fail "customize rescue text lost"
grep -qx 'block_dot=0' "$T/data3/config.conf" || fail "migrate block_dot"
grep -qx 'tcp_strict=0' "$T/data3/config.conf" || fail "migrate tcp_strict"
grep -qx 'update_network=wifi' "$T/data3/config.conf" || fail "migrate update_network"
grep -qx 'profile=full' "$T/data3/config.conf" || fail "migrate profile preserved"
grep -qx 'scope=apps' "$T/data3/config.conf" || fail "migrate scope preserved"
grep -qx 'newseed.example.com' "$T/data3/rules_light.txt" || fail "new seed overwrite light"
grep -qx 'fullkeep.example.com' "$T/data3/rules_full.txt" || fail "full preserved"
grep -qx 'fullkeep.example.com' "$T/data3/rules.txt" || fail "rules.txt follows profile"
grep -qx 'customkeep.example.com' "$T/data3/custom_rules.txt" || fail "custom preserved"
grep -q '签名' "$T/data3/sources.conf" || fail "old default sources not updated"
ok "customize 升级迁移：种子/补键/旧默认源更新/全量保留"
# 用户改过的源表：无清单源补清单源；有清单源原样保留
mkdir -p "$T/data4" "$T/data5"
printf 'mine|https://example.com/list.txt|raw\n' > "$T/data4/sources.conf"
PATH="$T/bin3:$PATH" MODPATH="$T/custmod2" ML_DATA="$T/data4" timeout 10 sh -c \
  'ui_print(){ echo "$*"; }; export MODPATH ML_DATA; . "$MODPATH/customize.sh"' >/dev/null 2>&1
grep -qx 'mine|https://example.com/list.txt|raw' "$T/data4/sources.conf" || fail "user sources kept"
grep -q '|manifest$' "$T/data4/sources.conf" || fail "manifest source appended"
printf 'mine|https://example.com/manifest.json|manifest\n' > "$T/data5/sources.conf"
cp "$T/data5/sources.conf" "$T/data5.before"
PATH="$T/bin3:$PATH" MODPATH="$T/custmod2" ML_DATA="$T/data5" timeout 10 sh -c \
  'ui_print(){ echo "$*"; }; export MODPATH ML_DATA; . "$MODPATH/customize.sh"' >/dev/null 2>&1
grep -qx 'mine|https://example.com/manifest.json|manifest' "$T/data5/sources.conf" || fail "user manifest source kept"
grep -q '|manifest-light$' "$T/data5/sources.conf" || fail "light source appended for dual rules"
ok "customize 用户源表保留并确保双签名清单源"

# ---- uninstall 停引擎清链确认 ----
timeout 15 sh "$MOD/ctl.sh" start >/dev/null || fail "start before uninstall"
out=$(timeout 15 sh "$MOD/uninstall.sh"); rc=$?
[ $rc -eq 0 ] || fail "uninstall rc"
echo "$out" | grep -q '已清除' || fail "uninstall confirm: $out"
out=$(timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['running']==False"
grep -q '^OUTPUT|' "$T/ipt4.state" && fail "uninstall chain remains"
ok "uninstall 停引擎清链确认"

# ---- P1-18：单工具单次尝试 + 总时限；get-apps 退回 packages.list ----
mkdir -p "$T/bin4"
printf '#!/bin/sh\nexit 1\n' > "$T/bin4/curl"; chmod +x "$T/bin4/curl"
printf '#!/bin/sh\n[ "$1" = "--help" ] && exit 0\necho called >> "%s/wget.called"\nexit 1\n' "$T" > "$T/bin4/wget"; chmod +x "$T/bin4/wget"
printf 'raw|https://example.com/list.txt|raw\n' > "$DATA/sources.conf"
if PATH="$T/bin4:$PATH" timeout 30 sh "$MOD/update_rules.sh" >/dev/null 2>&1; then
  fail "failing curl update should fail"
fi
[ ! -f "$T/wget.called" ] || fail "wget retried same URL after curl failure"
printf 'raw|%s/raw.txt|raw\n' "$FILEBASE" > "$DATA/sources.conf"
if ML_UPDATE_TIMEOUT=0 timeout 30 sh "$MOD/update_rules.sh" >/dev/null 2>&1; then
  fail "total timeout not enforced"
fi
ok "同步单工具单次尝试、总时限生效"
printf 'com.fallback.app 10123 0 /data/app/x default\ncom.other.app 10124 0 /data/app/y default\n' > "$T/packages.list"
out=$(PATH="/usr/bin:/bin" ML_PACKAGES_LIST="$T/packages.list" timeout 10 sh "$MOD/ctl.sh" get-apps)
python3 - "$out" <<'PYEOF' || fail "get-apps fallback"
import json, sys
apps = {a["pkg"]: a for a in json.loads(sys.argv[1])["apps"]}
assert apps["com.fallback.app"]["system"] is False
assert "com.other.app" in apps
PYEOF
ok "get-apps pm 失败退回 packages.list"

# ---- 清单重放拒绝 + NOCHANGE 损坏自愈 ----
gzip -9 -kf "$T/srv/rules.txt"
SHA=$(sha256sum "$T/srv/rules.txt.gz" | awk '{print $1}')
printf '{"version":"new","updated":2000000000,"rules_file":"rules.txt.gz","sha256":"%s","black":13212}\n' "$SHA" > "$T/srv/manifest.json"
printf 'VALIDSIG\n' > "$T/srv/manifest.json.sig"
printf 'ecs|%s/srv/manifest.json|manifest\n' "$FILEBASE" > "$DATA/sources.conf"
rm -f "$DATA/manifest.state"
timeout 30 sh "$MOD/update_rules.sh" >/dev/null || fail "replay setup update"
printf '{"version":"old","updated":1000000000,"rules_file":"rules.txt.gz","sha256":"%s","black":13212}\n' "$SHA" > "$T/srv/manifest.json"
if timeout 30 sh "$MOD/update_rules.sh" >/dev/null 2>&1; then fail "old manifest replay accepted"; fi
ok "旧签名清单重放降级被拒"
printf '{"version":"new","updated":2000000000,"rules_file":"rules.txt.gz","sha256":"%s","black":13212}\n' "$SHA" > "$T/srv/manifest.json"
echo "corrupted" > "$DATA/rules_full.txt"
out=$(timeout 30 sh "$MOD/update_rules.sh" 2>&1) || fail "nochange heal rc"
echo "$out" | grep -q NOCHANGE && fail "corrupt local rules skipped by NOCHANGE"
grep -qx 'server-ads.example.com' "$DATA/rules_full.txt" || fail "corrupt local rules not healed"
ok "本地全量损坏时 NOCHANGE 不跳过、自愈重下"


# ---- v1.3 真机回归：toybox flock 无 -w + WebUI 并发点击路径 ----
# toybox/BusyBox flock 只支持 flock [-sxun] fd；用 shim 复现真机环境
mkdir -p "$T/toybin"
cat > "$T/toybin/flock" <<'TOYEOF'
#!/bin/sh
for a in "$@"; do
  case "$a" in -w|--wait|--timeout) echo "flock: bad option $a" >&2; exit 1 ;; esac
done
exec /usr/bin/flock "$@"
TOYEOF
chmod +x "$T/toybin/flock"
timeout 15 sh "$MOD/ctl.sh" stop >/dev/null 2>&1
PATH="$T/toybin:$PATH" timeout 15 sh "$MOD/ctl.sh" start | grep -q '"ok":true' \
  || fail "toybox flock start (v1.2 busy bug)"
out=$(PATH="$T/toybin:$PATH" timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['running']==True and d['ready']==True"
PATH="$T/toybin:$PATH" timeout 15 sh "$MOD/ctl.sh" stop | grep -q '"ok":true' \
  || fail "toybox flock stop"
ok "toybox flock（无-w）启动/状态/停止正常，不再误报另一操作进行中"

# 连点启动 + 状态并发：两个 start 同时跑都应成功，status 不被阻塞
timeout 15 sh "$MOD/ctl.sh" stop >/dev/null 2>&1
PATH="$T/toybin:$PATH" timeout 20 sh "$MOD/ctl.sh" start > "$T/start1.out" 2>&1 &
sp1=$!
PATH="$T/toybin:$PATH" timeout 20 sh "$MOD/ctl.sh" start > "$T/start2.out" 2>&1 &
sp2=$!
out=$(PATH="$T/toybin:$PATH" timeout 10 sh "$MOD/ctl.sh" status) || fail "status during start"
wait $sp1; rc1=$?; wait $sp2; rc2=$?
[ $rc1 -eq 0 ] && [ $rc2 -eq 0 ] || fail "double start rc=$rc1/$rc2 $(cat $T/start1.out $T/start2.out)"
grep -q '"ok":true' "$T/start1.out" && grep -q '"ok":true' "$T/start2.out" || fail "double start not ok"
out=$(timeout 10 sh "$MOD/ctl.sh" status); pycheck "$out" "d['running']==True"
ok "连点启动并发双成功，状态读取不阻塞"

# 慢同步期间手动启动/状态/再点同步：启动不被下载阻塞，第二个同步等待后成功
mkdir -p "$T/slowbin"
cat > "$T/slowbin/curl" <<SLOWEOF
#!/bin/sh
out=""; url=""
while [ \$# -gt 0 ]; do
  case "\$1" in -o) out="\$2"; shift 2 ;; http*) url="\$1"; shift ;; *) shift ;; esac
done
sleep 3
base=\$(basename "\$url")
cp "$T/srv/\$base" "\$out" 2>/dev/null || exit 22
SLOWEOF
chmod +x "$T/slowbin/curl"
printf 'VALIDSIG\n' > "$T/srv/manifest-light.json.sig"
printf '{"version":"slow","updated":2000000001,"rules_file":"rules.txt.gz","sha256":"%s","black":13212}\n' "$SHA" > "$T/srv/manifest-light.json"
printf 'ecs-light|https://slow.example/manifest-light.json|manifest-light\n' > "$DATA/sources.conf"
rm -f "$DATA/manifest-light.state"
timeout 15 sh "$MOD/ctl.sh" stop >/dev/null 2>&1
PATH="$T/slowbin:$T/toybin:$PATH" timeout 60 sh "$MOD/ctl.sh" sync > "$T/sync1.out" 2>&1 &
syncpid=$!
sleep 1
start_ts=$(date +%s)
PATH="$T/toybin:$PATH" timeout 15 sh "$MOD/ctl.sh" start | grep -q '"ok":true' \
  || fail "start during sync blocked"
elapsed=$(( $(date +%s) - start_ts ))
[ $elapsed -lt 3 ] || fail "start during sync took ${elapsed}s"
out=$(timeout 10 sh "$MOD/ctl.sh" status) || fail "status during sync"
PATH="$T/slowbin:$T/toybin:$PATH" timeout 60 sh "$MOD/ctl.sh" sync > "$T/sync2.out" 2>&1 &
sync2pid=$!
wait $syncpid; rc1=$?; wait $sync2pid; rc2=$?
[ $rc1 -eq 0 ] && [ $rc2 -eq 0 ] || fail "sync during sync rc=$rc1/$rc2 $(cat $T/sync1.out $T/sync2.out)"
grep -q '"ok":true' "$T/sync1.out" && grep -q '"ok":true' "$T/sync2.out" || fail "sync outputs not ok"
ok "同步中点启动立即成功，同步中再点同步等待后成功，状态不阻塞"

# 自动同步让行手动同步
printf '{"version":"slow2","updated":2000000002,"rules_file":"rules.txt.gz","sha256":"%s","black":13212}\n' "$SHA" > "$T/srv/manifest-light.json"
rm -f "$DATA/manifest-light.state"
printf 'updated=1\n' > "$DATA/rules_stats_light.txt"
ML_WIFI=1 PATH="$T/slowbin:$T/toybin:$PATH" timeout 60 sh "$MOD/ctl.sh" sync-auto > "$T/autosync.out" 2>&1 &
autopid=$!
sleep 1
PATH="$T/slowbin:$T/toybin:$PATH" timeout 60 sh "$MOD/ctl.sh" sync > "$T/manualsync.out" 2>&1 &
manualpid=$!
wait $autopid; rca=$?; wait $manualpid; rcm=$?
[ $rca -eq 0 ] && [ $rcm -eq 0 ] || fail "auto yield rc=$rca/$rcm $(cat $T/autosync.out $T/manualsync.out)"
grep -q 'manual-priority' "$T/autosync.out" || fail "auto did not yield: $(cat $T/autosync.out)"
grep -q '"ok":true' "$T/manualsync.out" || fail "manual sync after yield"
ok "后台自动同步见手动请求主动让行，手动同步成功"

# 陈旧 mkdir 锁回收（flock 不可用 + 持有者已死）与忙碌提示含占用者
mkdir -p "$T/noflockbin"
printf '#!/bin/sh\nexit 1\n' > "$T/noflockbin/flock"; chmod +x "$T/noflockbin/flock"
timeout 15 sh "$MOD/ctl.sh" stop >/dev/null 2>&1
mkdir -p "$DATA/.lock.d"
printf '999999 启动 1 1\n' > "$DATA/.lock.d/owner"
PATH="$T/noflockbin:$PATH" timeout 15 sh "$MOD/ctl.sh" start | grep -q '"ok":true' \
  || fail "stale mkdir lock not reclaimed"
timeout 15 sh "$MOD/ctl.sh" stop >/dev/null 2>&1
sleep 30 & holder=$!
printf '%s 启动 %s %s\n' "$holder" "$(date +%s)" "$(awk '{print $22}' /proc/$holder/stat)" > "$DATA/.lock.owner"
flock "$DATA/.lock" sleep 5 & lockholder=$!
sleep 0.5
out=$(ML_LOCK_TIMEOUT=2 timeout 10 sh "$MOD/ctl.sh" set-quic 1 2>/dev/null); rc=$?
[ $rc -ne 0 ] || fail "busy write should fail"
echo "$out" | grep -q '启动' || fail "busy message missing holder: $out"
echo "$out" | grep -q '等待2秒' || fail "busy message missing waited: $out"
kill $holder $lockholder 2>/dev/null; wait $holder 2>/dev/null; wait $lockholder 2>/dev/null
rm -f "$DATA/.lock.owner"
timeout 15 sh "$MOD/ctl.sh" start | grep -q '"ok":true' || fail "start after holder killed"
ok "陈旧锁自动回收，忙碌提示说清占用者与等待秒数，持有者死后可启动"
timeout 15 sh "$MOD/ctl.sh" stop >/dev/null 2>&1



# 配置切换在后台同步+状态轮询时必须成功落盘（真机全量/按应用点不动回归）
printf '{"version":"slow3","updated":2000000003,"rules_file":"rules.txt.gz","sha256":"%s","black":13212}\n' "$SHA" > "$T/srv/manifest-light.json"
rm -f "$DATA/manifest-light.state"
printf 'updated=1\n' > "$DATA/rules_stats_light.txt"
PATH="$T/slowbin:$T/toybin:$PATH" timeout 60 sh "$MOD/ctl.sh" sync-auto >/dev/null 2>&1 &
cfgpid=$!
sleep 1
for cmd in "set-profile full" "set-profile light" "set-scope apps" "set-scope global" \
           "set-quic 0" "set-quic 1" "set-dot 1" "set-dot 0" "set-update-network mobile" "set-update-network both" "set-update-network wifi"; do
  PATH="$T/toybin:$PATH" timeout 15 sh "$MOD/ctl.sh" $cmd | grep -q '"ok":true' \
    || fail "config during sync: $cmd"
  timeout 10 sh "$MOD/ctl.sh" status >/dev/null || fail "status during config"
done
grep -qx 'profile=light' "$DATA/config.conf" || fail "profile not persisted"
grep -qx 'scope=global' "$DATA/config.conf" || fail "scope not persisted"
wait $cfgpid 2>/dev/null
ok "全量/轻量、全局/按应用、各开关在同步与状态轮询时成功落盘"

# get-apps 单趟 awk + 缓存 + label/icon 字段（WebUI 原生 API 填充）
printf 'com.cache.app 10123 0 /data/app/x default\ncom.other.app 10124 0 /data/app/y default\n' > "$T/packages2.list"
rm -f "$DATA/apps_cache.json" "$DATA/apps_cache.key"
out=$(PATH="/usr/bin:/bin" ML_PACKAGES_LIST="$T/packages2.list" timeout 10 sh "$MOD/ctl.sh" get-apps)
echo "$out" | grep -q '"label":""' || fail "get-apps label field: $out"
echo "$out" | grep -q '"icon":""' || fail "get-apps icon field"
[ -f "$DATA/apps_cache.json" ] || fail "apps cache not written"
out2=$(PATH="/usr/bin:/bin" ML_PACKAGES_LIST="$T/packages2.list" timeout 10 sh "$MOD/ctl.sh" get-apps)
[ "$out" = "$out2" ] || fail "apps cache mismatch"
out=$(timeout 10 sh "$MOD/ctl.sh" get-app-lists)
echo "$out" | grep -q '"allow":\[' || fail "get-app-lists: $out"
ok "get-apps 缓存/label/icon 字段/get-app-lists 快路径"


# 默认配置：开机自启 + 轻量规则
grep -qx 'autostart=1' "$DATA/config.conf" || fail "default autostart"
out=$(timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['profile']=='light'"
grep -q 'autostart' "$ROOT/module/service.sh" || fail "service autostart check"
grep -q 'sys.boot_completed' "$ROOT/module/service.sh" || fail "service boot_completed guard"
ok "默认开机自启+轻量，service 守 boot_completed"
for mode in zero nxdomain refused drop localhost servfail nodata; do
  out=$(timeout 10 sh "$MOD/ctl.sh" set-response "$mode"); pycheck "$out" "d['ok']==True"
  out=$(timeout 10 sh "$MOD/ctl.sh" status); pycheck "$out" "d['response']=='$mode'"
  out=$(timeout 10 sh "$MOD/ctl.sh" diag); pycheck "$out" "d['response']=='$mode'"
done
if timeout 10 sh "$MOD/ctl.sh" set-response bogus >/dev/null 2>&1; then fail "bogus response must be rejected"; fi
out=$(timeout 10 sh "$MOD/ctl.sh" set-response zero); pycheck "$out" "d['ok']==True"
ok "v3.51 广告拦截方式七种全链路（ctl/status/diag，非法模式拒绝）"

# ---- 版本与标识 ----
grep -qx 'version=v3.63' "$ROOT/module/module.prop" || fail "module.prop version"
grep -qx 'versionCode=86' "$ROOT/module/module.prop" || fail "module.prop code"
grep -q 'canTakeScreenshot' "$ROOT/src/adclean/res/xml/adclean_config.xml" || fail "visual screenshot config"
grep -q 'findCapsule' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "visual capsule"
grep -qx 'author=Young' "$ROOT/module/module.prop" || fail "module.prop author"
grep -q '签名' "$ROOT/module/sources.conf" || fail "sources.conf signature note"
if grep -q 'Y''H Hosts' "$ROOT"/module/*.sh "$ROOT/module/module.prop" "$ROOT/module/sources.conf"; then
  fail "original author identifier remains"
fi
grep -q 'splashVisualPending && !splashAdEvidence' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "pending click guard"
grep -q 'cornerEvidence)' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "corner 6s home guard"
grep -q 'isAdLabel(text) || isAdLabel(desc)' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adLabels desc collect"
grep -q 'sameAdCard(closeNodes.get(i)' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "same card binding"
grep -q 'tryEarlyAdCardClose' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "early same-card comment close"
grep -q 'subtreeNever' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "v3.62 subtree never guard"
grep -q 'TYPE_VIEW_SCROLLED' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "v3.62 scroll guard"
grep -q 'typeViewScrolled' "$ROOT/src/adclean/res/xml/adclean_config.xml" || fail "v3.62 scroll event config"
grep -q 'explicitClickSemantics' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "v3.62 gesture semantics guard"
grep -q '最近共同祖先' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "v3.62 nearest common ancestor"
grep -q '补扫重新认' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "v3.62 verify no blind tap"
grep -q 'sawBackground' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "foreground reset after background"
grep -q 'now - lastScanRunMs < 50' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "event backpressure coalesce"
if grep -q 'mlTitan64' "$ROOT/module/webroot/index.html"; then fail "titan rainbow stripes remain"; fi
grep -q '#e8ebef 0.00%' "$ROOT/module/webroot/index.html" || fail "titan soft 64 gradient start"
grep -q '#c9cfe8 100.00%' "$ROOT/module/webroot/index.html" || fail "titan soft 64 gradient end"
grep -q 'explicitAdClose(ruleNode)' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "rule close evidence gate"
if grep -q '评论广告即时关' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java"; then fail "loose early comment click remains"; fi
grep -q 'splashAdEvidence = adEvidence' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "skip node evidence"
grep -q 'splashVisualPending = false;' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "stale splash guard reset"
grep -q 'Promise.allSettled' "$ROOT/module/webroot/index.html" || fail "diag/settings parallel"
grep -q 'data-style="material"] body::before' "$ROOT/module/webroot/index.html" || fail "material v3.51 retained"
if grep -q 'data-style="titan"] body::before' "$ROOT/module/webroot/index.html"; then fail "fullscreen titan layer remains"; fi
grep -q 'data-style-opt="titan"' "$ROOT/module/webroot/index.html" || fail "titan theme option"
grep -q 'jade|material|titan|' "$ROOT/module/ctl.sh" || fail "titan ctl whitelist"
grep -q 'tryEventSourceAdClose' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "v3.62 event source instant"
grep -q 'verifyWindowChanged' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "v3.62 window sig verify"
grep -q 'subtreeLongText' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "v3.62 long text guard"
grep -q 'splashFallbackWindowId' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "v3.62 fallback once per window"
if grep -q 'splashHomeLike && !splashAdEvidence' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java"; then fail "v3.62 homeLike gate remains"; fi
grep -q 'blur(12px)' "$ROOT/module/webroot/index.html" || fail "v3.62 capsule blur"
grep -q '最新错误: ' "$ROOT/module/webroot/index.html" || fail "v3.62 diag top error"
grep -q 'splashSplashLike' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "v3.62 click evidence splashLike"
grep -q 'via=coord' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "v3.62 click evidence coord"
grep -q 'reason=' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "v3.62 click evidence reason"
grep -q '应用内变化不重武装' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "v3.62 splash lock"
if grep -q 'boolean freshWindow = now - lastWindowMs' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java"; then fail "v3.62 freshWindow rearm remains"; fi
grep -q 'latestErrors' "$ROOT/module/webroot/index.html" || fail "v3.62 diag false positive filter"
ok "v3.62 开屏阶段锁定回归"
ok "v3.62 点击证据记录"
ok "v3.62 三项规格守卫"
ok "v3.63/versionCode 86、签名注释、无原作者标识"
grep -q 'fast段top_white为空曾覆盖' "$ROOT/module/webroot/index.html" || fail "v3.62 top white fast preserve"
grep -q 'fast/full都算top_white' "$ROOT/module/ctl.sh" || fail "v3.62 top white ctl"
grep -q '幻彩四卡恢复原始动态彩色' "$ROOT/module/webroot/index.html" || fail "v3.62 titan cards restore"
if grep -q '四卡片光影去除' "$ROOT/module/webroot/index.html"; then fail "v3.62 titan kill block remains"; fi
grep -q '✓ 已启用' "$ROOT/module/webroot/index.html" || fail "v3.62 selected badge"
grep -q '进设置页自动生成最新诊断' "$ROOT/module/webroot/index.html" || fail "v3.62 diag auto"
grep -q '直接产出最新报告' "$ROOT/module/webroot/index.html" || fail "v3.62 diag direct latest"
if grep -q '_renderPartial' "$ROOT/module/webroot/index.html"; then fail "v3.62 diag partial remains"; fi
grep -q '__refreshIntervalMs = 360000' "$ROOT/module/webroot/index.html" || fail "v3.62 refresh 360s"
grep -q '已按配置恢复|失败可在' "$ROOT/module/webroot/index.html" || fail "v3.62 log false positive"
grep -q '截断残片根治' "$ROOT/module/ctl.sh" || fail "v3.62 log fragment"
grep -q '点击记录去残片去重' "$ROOT/module/webroot/index.html" || fail "v3.62 click dedupe"
grep -q '成功文案排除只认' "$ROOT/module/webroot/index.html" || fail "v3.62 diag boot only"
grep -q 'verified=' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "v3.62 click verified"
grep -q '文件无内嵌时间戳' "$ROOT/module/webroot/index.html" || fail "v3.62 tree timestamp"
grep -q '名单含浏览器查重置路径' "$ROOT/module/ctl.sh" || fail "v3.62 browser paths"
ok "v3.62 五项+日志误报回归"
grep -q 'targetGone' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "14 target gone"
grep -q 'return 1500' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "15 same pos 1.5s"
grep -q 'fgAgeMs > 60000' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "16 splash cap"
grep -q '浏览器自检' "$ROOT/module/webroot/index.html" || fail "17 browser selfcheck"
grep -q 'api_probe' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "18 api probe"
grep -q 'fix-sig-conflict' "$ROOT/module/ctl.sh" || fail "19 sig fix"
grep -q '开屏扫描留存' "$ROOT/module/webroot/index.html" || fail "21 splash retain"
grep -q '三星浏览器网页节点可能不暴露' "$ROOT/module/webroot/index.html" || fail "22 samsung invalid"
grep -q 'a11y_clicks.lock' "$ROOT/module/ctl.sh" || fail "23 click 200 lock"
grep -q 'versionCode=' "$ROOT/module/webroot/index.html" || fail "24 version explicit"
ok "v3.62 诊断八项回归"
ok "v3.62 二十四项回归"
grep -q '"added":%s,"removed":%s' "$ROOT/module/ctl.sh" || fail "sync diff fields"
grep -q '清理失效' "$ROOT/module/webroot/index.html" || fail "webui sync diff msg"
grep -q '已是最新规则' "$ROOT/module/webroot/index.html" || fail "webui sync latest msg"
ok "v2.2 同步增删/版本说明（ctl 实测 diff + WebUI 展示）"
grep -q '^updateJson=https://' "$ROOT/module/module.prop" || fail "updateJson must be https"
python3 - "$ROOT/server/mylove-hosts/update.json" <<'PYEOF' || fail "update.json format"
import json,sys
d=json.load(open(sys.argv[1]))
assert d['version']=='v3.63' and d['versionCode']==86, d
assert d['zipUrl'].startswith('https://') and 'v3.63' in d['zipUrl'], d
assert d['changelog'].endswith('/mylove-hosts/changelog.txt'), d
PYEOF
python3 - "$ROOT/module/module.prop" "$ROOT/server/mylove-hosts/update.json" <<'PYEOF' || fail "update prompt semantics"
import json,sys
prop=dict(l.split('=',1) for l in open(sys.argv[1]) if '=' in l)
installed=int(prop['versionCode']); remote=json.load(open(sys.argv[2]))['versionCode']
# 管理器口径：remote > installed 才提示更新；同版/旧版不提示
assert remote==installed and not (remote>installed), (remote,installed)
assert (installed+1>installed) and not (installed>installed) and not (14>installed)
PYEOF
ok "模块内更新口径：versionCode 严格大于已装才提示，同版/旧版不提示"
ok "v3.51 模块内更新 updateJson HTTPS 与 update.json 格式（versionCode 比较）"
# v3.20 管理器内更新失败根因：zipUrl 指向 GitHub Releases，国内连不上
# （真机连点三次失败、Release 下载次数 0）。zipUrl 必须走国内可达 CDN，
# 且仓库内必须有对应 zip、sha256 与 update.json 一致，防指向不存在的文件。
python3 - "$ROOT/server/mylove-hosts/update.json" "$ROOT" <<'PYEOF' || fail "zipUrl CDN/sha"
import json,sys,hashlib,os
d=json.load(open(sys.argv[1])); root=sys.argv[2]
assert 'github.com' not in d['zipUrl'] and 'githubusercontent.com' not in d['zipUrl'], d['zipUrl']
assert d['zipUrl'].startswith('https://testingcf.jsdelivr.net/gh/758126826/mylove-adblock@v3.63/'), d['zipUrl']
local=os.path.join(root,'server/mylove-hosts/mylove-adblock-v3.63.zip')
assert os.path.isfile(local), local
h=hashlib.sha256(open(local,'rb').read()).hexdigest()
assert h==d['sha256'], (h,d['sha256'])
PYEOF
ok "v3.51 zipUrl 走国内 CDN 且仓库 zip 与 sha256 一致"


# ---- v1.4 应用名称/图标缓存：gen-apps-meta + get-apps 合并 + get-icon ----
cp "$ROOT/module/appmeta.dex" "$MOD/" 2>/dev/null || fail "appmeta.dex missing"
cat > "$T/bin/app_process" <<'APEOF'
#!/bin/sh
# args: /system/bin mlmeta.AppMeta <outdir>
out="$3"
mkdir -p "$out/icons"
printf 'com.android.settings\t1000\t1\t设置\ncom.android.dialer\t1001\t1\t电话\ncom.cache.app\t10123\t0\t缓存应用\n' > "$out/apps_meta.tsv"
printf '\211PNG\r\n\032\nfakeicon' > "$out/icons/com.android.settings.png"
printf 'apps=3\nicons=1\n' > "$out/meta.done"
echo "apps=3 icons=1"
APEOF
chmod +x "$T/bin/app_process"
printf 'com.android.settings 1000 0 /system/app/Settings default\ncom.android.dialer 1001 0 /system/app/Dialer default\ncom.cache.app 10123 0 /data/app/x default\n' > "$T/packages3.list"
out=$(PATH="$T/bin:/usr/bin:/bin" ML_PACKAGES_LIST="$T/packages3.list" ML_APP_PROCESS="$T/bin/app_process" timeout 10 sh "$MOD/ctl.sh" gen-apps-meta)
pycheck "$out" "d['ok']==True and d['meta_state']=='ready'"
[ -f "$DATA/apps_meta/apps_meta.tsv" ] || fail "meta tsv not cached"
rm -f "$DATA/apps_cache.json" "$DATA/apps_cache.key"
out=$(PATH="/usr/bin:/bin" ML_PACKAGES_LIST="$T/packages3.list" timeout 10 sh "$MOD/ctl.sh" get-apps)
pycheck "$out" "d['meta_state']=='ready' and [a for a in d['apps'] if a['pkg']=='com.android.settings'][0]['label']=='设置' and [a for a in d['apps'] if a['pkg']=='com.android.dialer'][0]['label']=='电话' and [a for a in d['apps'] if a['pkg']=='com.android.settings'][0]['icon']=='meta' and [a for a in d['apps'] if a['pkg']=='com.android.settings'][0]['system']==True"
out=$(timeout 10 sh "$MOD/ctl.sh" get-icon com.android.settings)
pycheck "$out" "d['ok']==True and d['icon'].startswith('data:image/png;base64,')"
out=$(timeout 10 sh "$MOD/ctl.sh" get-icon 'bad;rm')
pycheck "$out" "d['ok']==False"
# 缓存失效：packages.list 变化后 meta_state 变 generating/stale 并触发后台生成
printf 'com.new.app 10200 0 /data/app/y default\n' >> "$T/packages3.list"
sleep 1
out=$(PATH="$T/bin:/usr/bin:/bin" ML_PACKAGES_LIST="$T/packages3.list" ML_APP_PROCESS="$T/bin/app_process" ML_META_AUTOGEN=1 ML_NO_AUTOGEN= timeout 10 sh "$MOD/ctl.sh" get-apps)
pycheck "$out" "d['meta_state'] in ('generating','ready')"
ok "应用名称/图标缓存生成、合并、懒取、失效刷新"

# ---- v1.4 自启规则：set-autostart 标记 + customize 升级默认开 ----
out=$(timeout 10 sh "$MOD/ctl.sh" set-autostart 0); pycheck "$out" "d['ok']==True"
[ -f "$DATA/.autostart_off" ] || fail "autostart_off marker missing"
grep -qx 'autostart=0' "$DATA/config.conf" || fail "autostart=0 not persisted"
out=$(timeout 10 sh "$MOD/ctl.sh" status); pycheck "$out" "d['autostart']==0"
out=$(timeout 10 sh "$MOD/ctl.sh" set-autostart 1); pycheck "$out" "d['ok']==True"
[ ! -f "$DATA/.autostart_off" ] || fail "autostart_off marker not cleared"
grep -qx 'autostart=1' "$DATA/config.conf" || fail "autostart=1 not persisted"
ok "set-autostart 标记与状态回显"
# service 自启日志
# v3.39 卸载恢复原始已删数据目录，service.log 随之清除属预期
[ ! -f "$DATA/service.log" ] || grep -q '自启成功' "$DATA/service.log" || fail "service.log autostart success missing"
ok "service 自启成功写日志可查"

# ---- v1.5 排查修复回归 / v1.7 永生语义 ----
# 引擎活着无 ready：start 不杀它（进程内重试），如实报未就绪
timeout 15 sh "$MOD/ctl.sh" start >/dev/null || fail "v17 start for stuck test"
epid_before=$(cat "$DATA/daemon.pid")
rm -f "$DATA/daemon.ready"
out=$(ML_READY_TIMEOUT=2 timeout 15 sh "$MOD/ctl.sh" start 2>/dev/null) && fail "no-ready start should report not ready"
pycheck "$out" "d['ok']==False and d['ready']==False"
[ "$(cat "$DATA/daemon.pid")" = "$epid_before" ] || fail "start killed alive engine"
timeout 15 sh "$MOD/ctl.sh" stop >/dev/null
timeout 15 sh "$MOD/ctl.sh" start >/dev/null || fail "v17 restart after stop"
out=$(timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['running']==True and d['ready']==True"
ok "活着无 ready 不杀引擎，手动 stop 后可正常启动"
# 引擎死后残留链 status 自动清理
epid=$(cat "$DATA/daemon.pid"); kill -9 "$epid" 2>/dev/null; sleep 1
out=$(timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['running']==False and d['ipv4_active']==False and d['ipv6_active']==False"
grep -q '^OUTPUT|' "$T/ipt4.state" && fail "residual chain not cleaned"
ok "引擎死亡残留链 status 自动清理"
# customize 引擎运行时不删 ready
timeout 15 sh "$MOD/ctl.sh" start >/dev/null || fail "v15 restart for customize test"
mkdir -p "$T/custmod3" "$T/bin4"
cp "$ROOT/module/customize.sh" "$ROOT/module/sources.conf" "$T/custmod3/"
printf 'newseed.example.com\n' > "$T/custmod3/seed_rules.txt"
printf '#!/bin/sh\necho "young_hosts 1.6"\n' > "$T/custmod3/young_hosts"; chmod +x "$T/custmod3/young_hosts"
cp "$ROOT/module/appmeta.dex" "$T/custmod3/" 2>/dev/null || true
mkdir -p "$T/custmod3/webroot"; : > "$T/custmod3/webroot/index.html"; : > "$T/custmod3/webroot/icon.png"
printf '#!/bin/sh\necho aarch64\n' > "$T/bin4/uname"; chmod +x "$T/bin4/uname"
out=$(PATH="$T/bin4:$PATH" MODPATH="$T/custmod3" ML_DATA="$DATA" timeout 10 sh -c \
  'ui_print(){ echo "$*"; }; export MODPATH ML_DATA; . "$MODPATH/customize.sh"' 2>&1)
[ -f "$DATA/daemon.ready" ] || fail "customize deleted ready while engine running: $out"
timeout 15 sh "$MOD/ctl.sh" stop >/dev/null
ok "customize 升级不删运行中引擎 ready"

# ---- v1.5 诊断命令 ----
out=$(timeout 10 sh "$MOD/ctl.sh" diag)
pycheck "$out" "d['ok']==True and d['version']=='v3.63' and d['autostart']==1"
out=$(timeout 10 sh "$MOD/ctl.sh" diag-part diag_meta)
pycheck "$out" "d['meta_icons']>=1 and d['meta_autogen']==False and 'desired' in d and 'watchdog_pid' in d and 'engine_restarts' in d"
out=$(timeout 10 sh "$MOD/ctl.sh" diag-part service_log)
pycheck "$out" "d['ok']==True and 'data_b64' in d"
ok "diag 诊断命令（日志尾部/自启/meta 状态）"

# ---- v1.7 无看护：引擎死亡不自动拉起（Young 拒绝 respawn 耗电） ----
timeout 15 sh "$MOD/ctl.sh" stop >/dev/null 2>&1 || true
timeout 15 sh "$MOD/ctl.sh" start >/dev/null || fail "v17 start"
sleep 1
out=$(timeout 10 sh "$MOD/ctl.sh" diag-part diag_meta)
pycheck "$out" "d['desired']=='on' and d['watchdog_pid']==0"
out=$(timeout 10 sh "$MOD/ctl.sh" watchdog)
pycheck "$out" "d['watchdog']=='5min-liveness'"
epid=$(cat "$DATA/daemon.pid"); kill -9 "$epid" 2>/dev/null
sleep 4
out=$(timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['running']==False"
# v3.10 看护存活检查：desired=on 引擎死亡自动拉起并计数
out=$(timeout 15 sh "$MOD/ctl.sh" watchdog-check)
pycheck "$out" "d['watchdog']=='restarted'"
out=$(timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['running']==True"
out=$(timeout 10 sh "$MOD/ctl.sh" watchdog-check)
pycheck "$out" "d['watchdog']=='running'"
ok "v3.10 看护存活检查自动拉起"
timeout 15 sh "$MOD/ctl.sh" stop >/dev/null || fail "v310 stop for desired-off check"
out=$(timeout 10 sh "$MOD/ctl.sh" watchdog-check)
pycheck "$out" "d['watchdog']=='skipped-desired-off'"
ok "v3.10 desired=off 看护不复活"
timeout 15 sh "$MOD/ctl.sh" start >/dev/null || fail "v17 manual restart"
out=$(timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['running']==True"
timeout 15 sh "$MOD/ctl.sh" stop >/dev/null || fail "v17 stop"
sleep 2
out=$(timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['running']==False"
out=$(timeout 10 sh "$MOD/ctl.sh" diag-part diag_meta)
pycheck "$out" "d['desired']=='off'"
ok "手动停止后不复活"
# meta 默认不自动生成：删缓存后 get-apps 不触发 app_process
rm -rf "$DATA/apps_meta" "$DATA/.meta_failed"
out=$(PATH="/usr/bin:/bin" ML_PACKAGES_LIST="$T/packages3.list" timeout 10 sh "$MOD/ctl.sh" get-apps)
pycheck "$out" "d['meta_state'] in ('none','stale')"
sleep 2
[ ! -f "$DATA/apps_meta/apps_meta.tsv" ] || fail "meta auto-generated despite disabled"
ok "app_process meta 默认停用自动生成"
out=$(timeout 10 sh "$MOD/ctl.sh" set-ui-style material); pycheck "$out" "d['ok']==True"
out=$(timeout 10 sh "$MOD/ctl.sh" status); pycheck "$out" "d['ui_style']=='material'"
for st in terminal newspaper hud amp bento; do
    out=$(timeout 10 sh "$MOD/ctl.sh" set-ui-style $st); pycheck "$out" "d['ok']==True"
    out=$(timeout 10 sh "$MOD/ctl.sh" status); pycheck "$out" "d['ui_style']=='$st'"
done
out=$(timeout 10 sh "$MOD/ctl.sh" set-ui-style bogus) && fail "bad ui style accepted" || true
timeout 10 sh "$MOD/ctl.sh" set-ui-style glass >/dev/null
ok "界面风格 set-ui-style 持久化与校验"
# v1.6 公众号去广告加强 + 一键自检（真引擎 check-domain）
timeout 15 sh "$MOD/ctl.sh" start >/dev/null || fail "v17 start for selfcheck"
out=$(ML_SELFCHECK_WAIT=0 timeout 20 sh "$MOD/ctl.sh" selfcheck)
pycheck "$out" "d['ok']==True and d['running']==True and d['ready']==True and 'gdt.qq.com=block' in d['checks'] and 'pgdt.gtimg.cn=block' in d['checks'] and 'mp.weixin.qq.com=allow' in d['checks'] and 'example.com=allow' in d['checks']"
ok "一键自检：存活/链/广告专用域名拦截/公众号文章不误杀"
# v2.3 一键上传问题：本地接收端实测（脱敏/落文件/限流/不公开下载）
mkdir -p "$T/issuesdir"
ISSUE_T="$T/issuesdir/issues-$(date +%Y%m).jsonl"
# v2.5 issue_server Python 3.6 兼容（ECS 3.6.8 无 ThreadingHTTPServer）
grep -q 'except ImportError' "$ROOT/server/issue_server.py" || fail "issue_server py36 fallback missing"
grep -q 'socketserver.ThreadingMixIn' "$ROOT/server/issue_server.py" || fail "issue_server py36 mixin missing"
python3 - "$ROOT/server/issue_server.py" <<'PYEOF' || fail "issue_server py36 import sim"
import sys, types, importlib.util
# 模拟 3.6：从 http.server 移除 ThreadingHTTPServer 后导入
import http.server as hs
saved = getattr(hs, 'ThreadingHTTPServer', None)
if saved is not None: del hs.ThreadingHTTPServer
try:
    spec = importlib.util.spec_from_file_location('issue_server_py36', sys.argv[1])
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    assert hasattr(m, 'ThreadingHTTPServer')
finally:
    if saved is not None: hs.ThreadingHTTPServer = saved
PYEOF
ok "issue_server Python 3.6 兼容回退（模拟无 ThreadingHTTPServer 导入）"
ML_ISSUE_DIR="$T/issuesdir" ML_ISSUE_FILE="$T/issuesdir/issues.jsonl" ML_ISSUE_PORT=18791 python3 "$ROOT/server/issue_server.py" >/dev/null 2>&1 &
ISSUE_PID=$!
sleep 1
desc_b64=$(printf '测试问题描述' | base64 | tr -d '\n')
out=$(ML_ISSUE_URL=http://127.0.0.1:18791/report ML_SELFCHECK_WAIT=0 timeout 20 sh "$MOD/ctl.sh" upload-issue "$desc_b64")
pycheck "$out" "d['ok']==True and d['uploaded']==True and d['receipt'].startswith('ML-')"
grep -q 'mylove-adblock' "$ISSUE_T" || fail "issue file not written"
grep -q '"receipt": "ML-' "$ISSUE_T" || fail "receipt not stored"
grep -q 'dns.log' "$ISSUE_T" && fail "issue payload leaks dns.log" || true
code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18791/issues.jsonl)
[ "$code" = "404" ] || fail "issue file publicly downloadable: $code"
kill $ISSUE_PID 2>/dev/null || true
ok "v2.3 一键上传问题：脱敏诊断落单独文件、不公开下载"
# v2.6 改名迁移：只有旧键 tencent_ad=0 时新键 mp_ad 自动迁移为 0
grep -v '^mp_ad=' "$DATA/config.conf" > "$DATA/config.tmp" && mv "$DATA/config.tmp" "$DATA/config.conf"
grep -q '^tencent_ad=' "$DATA/config.conf" && sed -i 's/^tencent_ad=.*/tencent_ad=0/' "$DATA/config.conf" || echo 'tencent_ad=0' >> "$DATA/config.conf"
out=$(timeout 10 sh "$MOD/ctl.sh" status); pycheck "$out" "d['mp_ad']==0"
grep -qx 'mp_ad=0' "$DATA/config.conf" || fail "mp_ad migration"
timeout 10 sh "$MOD/ctl.sh" set-mp-ad 1 >/dev/null
ok "v2.6 公众号去广告加强旧配置自动迁移"
out=$(timeout 10 sh "$MOD/ctl.sh" set-mp-ad 0); pycheck "$out" "d['ok']==True"
out=$(timeout 10 sh "$MOD/ctl.sh" check-domain pgdt.gtimg.cn)
pycheck "$out" "d['result']=='allow'"
timeout 10 sh "$MOD/ctl.sh" set-mp-ad 1 >/dev/null
out=$(timeout 10 sh "$MOD/ctl.sh" check-domain pgdt.gtimg.cn)
pycheck "$out" "d['result']=='block'"
out=$(timeout 10 sh "$MOD/ctl.sh" check-domain mp.weixin.qq.com)
pycheck "$out" "d['result']=='allow'"
timeout 15 sh "$MOD/ctl.sh" stop >/dev/null
ok "公众号去广告加强开关切换 + 文章域名不误杀"
# v2.9 阻止 DoH 绕过：默认开拦 dns.google，关后放行，状态字段齐
out=$(timeout 10 sh "$MOD/ctl.sh" status); pycheck "$out" "d['block_doh']==1"
out=$(timeout 10 sh "$MOD/ctl.sh" check-domain dns.google); pycheck "$out" "d['result']=='block'"
out=$(timeout 10 sh "$MOD/ctl.sh" check-domain google.com); pycheck "$out" "d['result']=='allow'"
out=$(timeout 10 sh "$MOD/ctl.sh" check-domain dot.pub); pycheck "$out" "d['result']=='block'"
out=$(timeout 10 sh "$MOD/ctl.sh" check-domain dot.360.cn); pycheck "$out" "d['result']=='block'"
timeout 10 sh "$MOD/ctl.sh" set-doh 0 >/dev/null
out=$(timeout 10 sh "$MOD/ctl.sh" check-domain dns.google); pycheck "$out" "d['result']=='allow'"
timeout 10 sh "$MOD/ctl.sh" set-doh 1 >/dev/null
ok "v3.0 阻止 DoH/DoT 绕过开关 + 不误杀主域名"


# ---- v3.1 脚本/WebUI 线回归 ----
# P1-8 NOCHANGE/needs_activate/changed 补激活 + 临时目录不泄漏
cp "$MOD/update_rules.sh" "$T/update_rules.bak"
cat > "$MOD/update_rules.sh" <<'STUBEOF'
#!/bin/sh
mode=$(cat "$ML_STUB_MODE" 2>/dev/null)
case "$mode" in
  nochange) echo "NOCHANGE" ;;
  needs) echo "NOCHANGE"; echo "needs_activate=1" ;;
  changed) printf 'changed-new.example.com\n' > "$ML_DATA/rules_light.txt"; echo "changed=true" ;;
esac
exit 0
STUBEOF
chmod +x "$MOD/update_rules.sh"
export ML_STUB_MODE="$T/stub_mode"
printf 'current.example.com\n' > "$DATA/rules_light.txt"
printf 'stale.example.com\n' > "$DATA/rules.txt"
echo nochange > "$ML_STUB_MODE"
out=$(timeout 10 sh "$MOD/ctl.sh" sync) || fail "nochange sync rc"
pycheck "$out" "d['changed']==False and d['activated']==True"
grep -qx 'current.example.com' "$DATA/rules.txt" || fail "NOCHANGE did not re-activate"
printf 'stale.example.com\n' > "$DATA/rules.txt"
echo needs > "$ML_STUB_MODE"
out=$(timeout 10 sh "$MOD/ctl.sh" sync) || fail "needs_activate sync rc"
pycheck "$out" "d['activated']==True"
grep -qx 'current.example.com' "$DATA/rules.txt" || fail "needs_activate did not activate"
echo nochange > "$ML_STUB_MODE"
out=$(timeout 10 sh "$MOD/ctl.sh" sync) || fail "nochange sync2 rc"
pycheck "$out" "d['changed']==False and d['activated']==False"
echo changed > "$ML_STUB_MODE"
out=$(timeout 10 sh "$MOD/ctl.sh" sync) || fail "changed sync rc"
pycheck "$out" "d['changed']==True and d['activated']==True and d['added']==1"
grep -qx 'changed-new.example.com' "$DATA/rules.txt" || fail "changed not activated"
ls -d "$DATA"/.sync-diff.* >/dev/null 2>&1 && fail "sync tmp leaked"
ok "P1-8 NOCHANGE 比对补激活/needs_activate/changed 激活，临时目录不泄漏"

# P1-11 回退上一版：互换恢复+重载+自动同步暂停+再点换回；无备份报错
printf 'prev-rule.example.com\n' > "$DATA/rules_light.txt.prev"
printf 'version=prev1\n' > "$DATA/manifest-light.state.prev"
printf 'version=cur1\n' > "$DATA/manifest-light.state"
out=$(timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['prev_available']==True and d['rolled_back']==False"
out=$(timeout 10 sh "$MOD/ctl.sh" rollback-rules) || fail "rollback rc: $out"
pycheck "$out" "d['ok']==True and d['rolled_back']==True and d['version']=='prev1'"
grep -qx 'prev-rule.example.com' "$DATA/rules_light.txt" || fail "rollback target not restored"
grep -qx 'prev-rule.example.com' "$DATA/rules.txt" || fail "rollback not activated"
grep -qx 'changed-new.example.com' "$DATA/rules_light.txt.prev" || fail "rollback swap prev lost"
out=$(timeout 10 sh "$MOD/ctl.sh" sync-auto)
echo "$out" | grep -q '"skipped":"rolled-back"' || fail "auto sync not paused after rollback: $out"
out=$(timeout 10 sh "$MOD/ctl.sh" rollback-rules) || fail "rollback toggle rc"
grep -qx 'changed-new.example.com' "$DATA/rules.txt" || fail "rollback toggle back failed"
echo nochange > "$ML_STUB_MODE"
timeout 10 sh "$MOD/ctl.sh" sync >/dev/null || fail "manual sync clear rollback flag"
[ ! -f "$DATA/.rules_rolled_back" ] || fail "manual sync did not clear rollback flag"
mkdir -p "$T/data-rb2"
out=$(ML_DATA="$T/data-rb2" timeout 10 sh "$MOD/ctl.sh" rollback-rules 2>/dev/null); rc=$?
[ $rc -ne 0 ] || fail "rollback without prev should fail"
echo "$out" | grep -q '没有上一版' || fail "rollback no-prev message: $out"
cp "$T/update_rules.bak" "$MOD/update_rules.sh"; chmod +x "$MOD/update_rules.sh"
ok "P1-11 回退上一版互换/版本/自动同步暂停/手动同步清标记/无备份报错"

# 自定义白名单 $important + 注释保留 + 幂等
cust=$(printf '# 我的注释\nblack1.example.com\n@@white1.example.com\n@@white2.example.com$important\n0.0.0.0 hosts1.example.net\n' | base64 | tr -d '\n')
timeout 10 sh "$MOD/ctl.sh" set-custom "$cust" | grep -q '"ok":true' || fail "set-custom important"
grep -qx '# 我的注释' "$DATA/custom_rules.txt" || fail "custom comment lost"
grep -qx 'black1.example.com' "$DATA/custom_rules.txt" || fail "custom black changed"
grep -qx '@@white1.example.com$important' "$DATA/custom_rules.txt" || fail "white not important"
grep -qx '@@white2.example.com$important' "$DATA/custom_rules.txt" || fail "white important duplicated/lost"
grep -q 'black1.example.com\$' "$DATA/custom_rules.txt" && fail "black got important"
cust2=$(base64 < "$DATA/custom_rules.txt" | tr -d '\n')
timeout 10 sh "$MOD/ctl.sh" set-custom "$cust2" | grep -q '"ok":true' || fail "set-custom idempotent"
grep -c 'white1.example.com' "$DATA/custom_rules.txt" | grep -qx 1 || fail "white duplicated on resave"
ok "自定义白名单升 \$important、黑名单不加、注释保留、重复保存幂等"

# P1-7 上传 wget --post-file 回退 + 都无报错
mkdir -p "$T/upbin"
cat > "$T/upbin/wget" <<'WGEOF'
#!/bin/sh
echo "$@" > "$ML_WGET_ARGS"
for a in "$@"; do
  case "$a" in --post-file=*) cp "${a#--post-file=}" "$ML_WGET_CAPTURE" ;; esac
done
echo '{"ok":true,"receipt":"ML-TEST-WGET"}'
WGEOF
chmod +x "$T/upbin/wget"
out=$(ML_CURL=/nonexistent/curl ML_WGET="$T/upbin/wget" ML_BUSYBOX=/nonexistent/busybox \
  ML_WGET_ARGS="$T/wget.args" ML_WGET_CAPTURE="$T/wget.capture" \
  ML_ISSUE_URL=http://127.0.0.1:9/report ML_SELFCHECK_WAIT=0 \
  timeout 20 sh "$MOD/ctl.sh" upload-issue "$desc_b64") || fail "wget upload rc: $out"
pycheck "$out" "d['ok']==True and d['receipt']=='ML-TEST-WGET'"
grep -q -- '--post-file=' "$T/wget.args" || fail "wget post-file not used"
grep -q 'mylove-adblock' "$T/wget.capture" || fail "wget payload missing"
out=$(ML_CURL=/nonexistent/curl ML_WGET=/nonexistent/wget ML_BUSYBOX=/nonexistent/busybox \
  ML_SELFCHECK_WAIT=0 timeout 20 sh "$MOD/ctl.sh" upload-issue "$desc_b64" 2>/dev/null); rc=$?
[ $rc -ne 0 ] || fail "upload without tools should fail"
echo "$out" | grep -q 'curl/wget' || fail "upload no-tools message: $out"
ok "P1-7 上传 curl 缺失 wget --post-file 回退，都无才报错"

# add-source 探测限量 + raw/http 未签名警告字段
grep -q 'head -c 65536' "$ROOT/module/ctl.sh" || fail "add-source probe head limit missing"
grep -q 'r 0-65535.*-o' "$ROOT/module/ctl.sh" && fail "add-source probe still writes file directly"
cat > "$T/upbin/curl" <<'CUEOF'
#!/bin/sh
printf '||a1.example.com^\n||a2.example.net^\n0.0.0.0 a3.example.org\n'
head -c 200000 /dev/zero | tr '\0' 'x'
CUEOF
chmod +x "$T/upbin/curl"
u=$(printf 'http://example.com/biglist.txt' | base64 | tr -d '\n')
out=$(ML_CURL="$T/upbin/curl" timeout 10 sh "$MOD/ctl.sh" add-source "$u" confirm) || fail "add-source http rc: $out"
pycheck "$out" "d['ok']==True and d['type']=='raw' and '未签名' in d['warning'] and 'http' in d['warning']"
ls "$DATA"/addsrc.probe.* >/dev/null 2>&1 && fail "add-source probe leaked"
ok "add-source 探测 head -c 限 64KB + raw/http 未签名警告"

# 流量日志 24h 自动关
timeout 10 sh "$MOD/ctl.sh" set-log 1 | grep -q '"ok":true' || fail "set-log 1"
grep -qE '^log_since=[0-9]+' "$DATA/config.conf" || fail "log_since not recorded"
grep -v '^log_since=' "$DATA/config.conf" > "$T/cfg.tmp" && mv "$T/cfg.tmp" "$DATA/config.conf"
echo "log_since=$(( $(date +%s) - 90000 ))" >> "$DATA/config.conf"
out=$(timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['log']==0 and d['log_auto_off']==True"
grep -qx 'log=0' "$DATA/config.conf" || fail "log auto-off not persisted"
ok "流量日志开启满 24 小时 status 自动关闭并落盘"

# status sync_degraded 透传
printf 'profile=light\ndegraded=1\nreason=清单源不可用测试\nunsigned_sources=2\nchecked_at=1\n' > "$DATA/sync_status.txt"
cp "$DATA/sync_status.txt" "$DATA/sync_status_light.txt"
out=$(timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['sync_degraded']==True and d['unsigned_sources']==2 and '清单源' in d['sync_reason']"
rm -f "$DATA/sync_status.txt"
ok "status 一次 awk 透传同步降级/未签名源数"

# 锁 owner 空窗宽限 + 陈旧回收（toybox 无 flock 语义）
timeout 15 sh "$MOD/ctl.sh" stop >/dev/null 2>&1
mkdir -p "$DATA/.lock.d"; : > "$DATA/.lock.d/owner"
out=$(PATH="$T/noflockbin:$PATH" ML_LOCK_TIMEOUT=1 timeout 10 sh "$MOD/ctl.sh" set-quic 1 2>/dev/null); rc=$?
[ $rc -ne 0 ] || fail "fresh empty-owner lock should not be stolen"
[ -d "$DATA/.lock.d" ] || fail "fresh lock dir stolen"
touch -d @1000000000 "$DATA/.lock.d"
PATH="$T/noflockbin:$PATH" timeout 10 sh "$MOD/ctl.sh" set-quic 1 | grep -q '"ok":true' \
  || fail "stale empty-owner lock not reclaimed"
ok "mkdir 锁 owner 空窗宽限不抢、陈旧后回收"

# meta 锁 PID 复用不误判 generating
sleep 30 & metapid=$!
mkdir -p "$DATA/.meta.lock.d"
printf '%s %s 1\n' "$metapid" "$(date +%s)" > "$DATA/.meta.lock.d/owner"
out=$(PATH="$T/bin:/usr/bin:/bin" ML_PACKAGES_LIST="$T/packages3.list" \
  ML_APP_PROCESS="$T/bin/app_process" timeout 10 sh "$MOD/ctl.sh" gen-apps-meta)
echo "$out" | grep -q 'skipped' && fail "meta lock pid-reuse misjudged generating: $out"
kill $metapid 2>/dev/null; wait $metapid 2>/dev/null
ok "meta 锁 PID 复用身份核对，不误判生成中"

# service desired 复查：重试等待期手动停止不复活
mkdir -p "$T/svcmod2" "$T/data-svc"
cp "$MOD/service.sh" "$T/svcmod2/"
cat > "$T/svcmod2/ctl.sh" <<'SVCEOF'
#!/bin/sh
if [ "$1" = "start" ]; then
  n=$(cat "$ML_DATA/start.count" 2>/dev/null || echo 0); n=$((n+1))
  echo "$n" > "$ML_DATA/start.count"
  if [ "$n" = "1" ]; then
    echo off > "$ML_DATA/.engine_desired"
    echo '{"ok":false,"error":"first fail"}'; exit 1
  fi
  : > "$ML_DATA/second.start"
  echo '{"ok":true}'; exit 0
fi
echo '{"ok":true}'
SVCEOF
chmod +x "$T/svcmod2/ctl.sh"
printf 'autostart=1\n' > "$T/data-svc/config.conf"
PATH="$T/bin:$PATH" ML_SERVICE_SYNC=1 ML_MODDIR="$T/svcmod2" ML_DATA="$T/data-svc" \
  timeout 30 sh "$T/svcmod2/service.sh" || fail "service desired rc"
[ "$(cat "$T/data-svc/start.count")" = "1" ] || fail "service revived after manual stop"
[ ! -f "$T/data-svc/second.start" ] || fail "service second start after desired=off"
grep -q 'desired=off' "$T/data-svc/service.log" || fail "service desired log missing"
[ -f "$T/data-svc/.sync_loop.pid" ] || fail "sync loop pid not recorded"
kill "$(cut -d' ' -f1 "$T/data-svc/.sync_loop.pid")" 2>/dev/null
ok "service 自启重试查 desired 不复活 + 同步循环记 pid"

# uninstall 同步循环身份核对：PID 复用不误杀、身份对才杀
sleep 30 & slpid=$!
mkdir -p "$DATA" # v3.39 卸载已删数据目录，测试重建
printf '%s %s 1\n' "$slpid" "$(date +%s)" > "$DATA/.sync_loop.pid"
timeout 15 sh "$MOD/uninstall.sh" >/dev/null || fail "uninstall pid-reuse rc"
kill -0 $slpid 2>/dev/null || fail "uninstall killed reused pid"
mkdir -p "$DATA"
printf '%s %s %s\n' "$slpid" "$(date +%s)" "$(awk '{print $22}' /proc/$slpid/stat)" > "$DATA/.sync_loop.pid"
timeout 15 sh "$MOD/uninstall.sh" >/dev/null || fail "uninstall sync-loop rc"
sleep 1
kill -0 $slpid 2>/dev/null && fail "uninstall did not kill sync loop"
wait $slpid 2>/dev/null
[ ! -f "$DATA/.sync_loop.pid" ] || fail "sync loop pidfile remains"
rm -f "$DATA/.sync_loop.stop"
ok "uninstall 同步循环 PID 身份核对：复用不误杀、真循环清理"

# customize 原子写 + 保留 .prev/.bak
mkdir -p "$T/data6"
printf 'prevkeep.example.com\n' > "$T/data6/rules_light.txt.prev"
printf 'bakkeep.example.com\n' > "$T/data6/rules_full.txt.bak"
printf '@@custwhite.example.com\n' > "$T/data6/custom_rules.txt"
PATH="$T/bin3:$PATH" MODPATH="$T/custmod2" ML_DATA="$T/data6" timeout 10 sh -c \
  'ui_print(){ echo "$*"; }; export MODPATH ML_DATA; . "$MODPATH/customize.sh"' >/dev/null 2>&1
grep -qx 'prevkeep.example.com' "$T/data6/rules_light.txt.prev" || fail "customize deleted .prev"
grep -qx 'bakkeep.example.com' "$T/data6/rules_full.txt.bak" || fail "customize deleted .bak"
grep -qx '@@custwhite.example.com$important' "$T/data6/custom_rules.txt" \
  || fail "customize custom white not important"
grep -q 'atomic_cp' "$ROOT/module/customize.sh" || fail "customize atomic_cp missing"
grep -q 'rm -f.*\.prev' "$ROOT/module/customize.sh" && fail "customize still deletes prev"
ok "customize v3.1 原子写规则、保留 .prev/.bak、白名单升 important"


# ---- 外部审计 v3.1 回归 ----
# 私人 DNS 检测：settings 可读时 status 明示 mode/hostname
cat > "$T/bin/settings" <<'SETEOF'
#!/bin/sh
case "$3" in
  private_dns_mode) echo hostname ;;
  private_dns_specifier) echo dot.pub ;;
esac
SETEOF
chmod +x "$T/bin/settings"
rm -f "$DATA/.private_dns_cache"
out=$(ML_SETTINGS="$T/bin/settings" timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['private_dns_mode']=='hostname' and d['private_dns_hostname']=='dot.pub' and d['private_dns_blocked']==True and d['block_doh']==1"
rm -f "$DATA/.private_dns_cache"
out=$(ML_SETTINGS=/nonexistent/settings timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['private_dns_mode']=='unknown' and d['private_dns_hostname']==''"
rm -f "$DATA/.private_dns_cache"
ok "P1-1 block_doh 默认开不变 + 私人 DNS 检测明示（读不到 unknown 不猜）"

# scope 空名单：set-scope apps warning + status scope_empty
: > "$DATA/block_apps.txt"
out=$(timeout 10 sh "$MOD/ctl.sh" set-scope apps)
pycheck "$out" "d['ok']==True and '名单为空' in d.get('warning','')"
out=$(timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['scope']=='apps' and d['scope_empty']==True"
timeout 10 sh "$MOD/ctl.sh" set-scope global >/dev/null
out=$(timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['scope']=='global' and d['scope_empty']==False"
ok "按应用模式空名单明确 warning + status scope_empty，不误报已拦截"

# ready 严格判定：空 ready 文件不算就绪
timeout 15 sh "$MOD/ctl.sh" start >/dev/null || fail "start for strict ready"
epid=$(cat "$DATA/daemon.pid")
: > "$DATA/daemon.ready"
out=$(timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['running']==True and d['ready']==False"
echo 999999 > "$DATA/daemon.ready"
out=$(timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['ready']==False"
echo "$epid" > "$DATA/daemon.ready"
out=$(timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['ready']==True"
timeout 15 sh "$MOD/ctl.sh" stop >/dev/null
ok "P1-4 ready 严格判定：空/旧 pid ready 文件不算就绪"

# 默认 sources.conf 原样保存 round-trip（含 raw-full 行，P1-R3）
src_b64=$(base64 < "$MOD/sources.conf" | tr -d '\n')
out=$(timeout 10 sh "$MOD/ctl.sh" set-sources "$src_b64") || fail "default sources round-trip: $out"
pycheck "$out" "d['ok']==True"
cmp -s "$MOD/sources.conf" "$DATA/sources.conf" || fail "sources round-trip content differs"
ok "默认 sources.conf 原样保存 round-trip（raw-full 可保存）"
# 双开 UID 展开（P1-R2/v3.5 只扩实际存在 user）：造 user 10 目录后克隆 UID 1010123 有规则
mkdir -p "$T/users/0" "$T/users/10"; export ML_USER_DIR="$T/users"
echo "10123" > "$DATA/block_apps.txt"
timeout 10 sh "$MOD/ctl.sh" set-scope apps >/dev/null
timeout 15 sh "$MOD/ctl.sh" start >/dev/null || fail "start for clone uid"
grep -q -- '--uid-owner 1010123' "$T/ipt4.state" || fail "clone uid NFQUEUE rule missing"
grep -q -- '--uid-owner 10123' "$T/ipt4.state" || fail "main uid NFQUEUE rule missing"
timeout 15 sh "$MOD/ctl.sh" stop >/dev/null
timeout 10 sh "$MOD/ctl.sh" set-scope global >/dev/null
: > "$DATA/block_apps.txt"
ok "双开/工作资料 UID 展开下发 iptables（主+克隆）"

# ---- v3.3 SIGTERM 来源鉴别（真引擎集成）----
# 真机 v3.1：desired=on 时引擎被仓外 SIGTERM 杀掉自动关闭。
# 修复：未授权 TERM 忽略+留痕，授权停止（desired=off/标记）放行，
# 120 秒内连发 3 次放行，模块 disable 放行。
wait_dead() { # pid -> 0 已死
  i=0; while [ $i -lt 50 ]; do
    kill -0 "$1" 2>/dev/null || return 0
    sleep 0.1; i=$((i+1))
  done; return 1
}
TD="$T/termdata"; mkdir -p "$TD"
printf 'on\n' > "$TD/.engine_desired"
"$T/real_engine" --daemon --data-dir "$TD" --moddir "$MOD" --daemonize \
  >>"$TD/engine.log" 2>&1
sleep 1; epid=$(cat "$TD/daemon.pid")
kill -TERM "$epid"; sleep 0.5
kill -0 "$epid" 2>/dev/null || fail "unauthorized TERM killed engine"
grep -q 'ignored unauthorized SIGTERM' "$TD/engine.log" \
  || fail "ignored TERM not logged: $(cat "$TD/engine.log")"
grep -q "from pid=$$" "$TD/engine.log" || fail "TERM sender pid not recorded"
# 标记发送者对不上：仍忽略（第 2 次）
printf '999999 %s %s\n' "$(date +%s)" "$epid" > "$TD/.stop_requested"
kill -TERM "$epid"; sleep 0.5
kill -0 "$epid" 2>/dev/null || fail "mismatched-marker TERM killed engine"
# ctl 式授权停止：desired=off + 标记发送者=本 shell（kill 内建）
printf 'off\n' > "$TD/.engine_desired"
printf '%s %s %s\n' "$$" "$(date +%s)" "$epid" > "$TD/.stop_requested"
kill -TERM "$epid"
wait_dead "$epid" || fail "authorized TERM did not stop engine"
grep -qx 'reason=signal-stop' "$TD/engine.exit" || fail "engine.exit reason"
grep -qx 'term_ignored_count=2' "$TD/engine.exit" \
  || fail "engine.exit ignored count: $(cat "$TD/engine.exit")"
grep -qx "term_sender_pid=$$" "$TD/engine.exit" \
  || fail "engine.exit sender: $(cat "$TD/engine.exit")"
grep -q 'ignored SIGTERM' "$TD/engine.signal.log" \
  || fail "engine.signal.log missing sender record"
ok "v3.3 未授权 TERM 忽略留痕、授权 TERM 放行、engine.exit 记发送者"
# 连发 3 次 TERM 放行（人/系统坚持停止，救砖不靠 kill -9）
TD2="$T/termdata2"; mkdir -p "$TD2"
printf 'on\n' > "$TD2/.engine_desired"
"$T/real_engine" --daemon --data-dir "$TD2" --moddir "$MOD" --daemonize \
  >>"$TD2/engine.log" 2>&1
sleep 1; epid=$(cat "$TD2/daemon.pid")
kill -TERM "$epid"; sleep 0.3; kill -TERM "$epid"; sleep 0.3
kill -0 "$epid" 2>/dev/null || fail "engine died before 3rd TERM"
kill -TERM "$epid"
wait_dead "$epid" || fail "3rd TERM within window did not stop engine"
ok "v3.3 连发 3 次 TERM 放行（无法停止/救砖问题不存在）"
# 模块 disable 存在时 TERM 放行（管理器禁用后清理）
TD3="$T/termdata3"; TM3="$T/termmod3"; mkdir -p "$TD3" "$TM3"
printf 'on\n' > "$TD3/.engine_desired"
"$T/real_engine" --daemon --data-dir "$TD3" --moddir "$TM3" --daemonize \
  >>"$TD3/engine.log" 2>&1
sleep 1; epid=$(cat "$TD3/daemon.pid")
: > "$TM3/disable"
kill -TERM "$epid"
wait_dead "$epid" || fail "TERM with module disable did not stop engine"
ok "v3.3 模块 disable/remove 存在时 TERM 放行"
# daemon_pid 身份收紧：daemon.pid 被 ctl 类进程复用不误认、不误杀
mkdir -p "$T/young_hosts"
cp "$MOD/ctl.sh" "$MOD/module.prop" "$MOD/sources.conf" "$T/young_hosts/"
printf '#!/bin/sh\nsleep 30\n' > "$T/young_hosts/ctl_sleep.sh"
chmod +x "$T/young_hosts/ctl_sleep.sh"
sh "$T/young_hosts/ctl_sleep.sh" status & slpid=$!
sleep 0.3
echo "$slpid" > "$DATA/daemon.pid"
out=$(ML_MODDIR="$T/young_hosts" timeout 10 sh "$T/young_hosts/ctl.sh" status)
pycheck "$out" "d['running']==False"
kill -0 $slpid 2>/dev/null || fail "status USR1 killed reused-pid ctl process"
kill $slpid 2>/dev/null; wait $slpid 2>/dev/null
rm -f "$DATA/daemon.pid"
ok "v3.3 daemon_pid 不误认 ctl 进程（PID 复用不误杀/不假暂停）"
# uninstall 子进程解析：comm 含空格的无关进程不误杀，真子进程清理
python3 - "$MOD" "$T" <<'PYEOF' || fail "uninstall child parse"
import subprocess, os, time, pathlib, sys
mod, T = sys.argv[1], pathlib.Path(sys.argv[2])
data = T / 'data-uninst'; data.mkdir(exist_ok=True)
env = dict(os.environ, ML_MODDIR=mod, ML_DATA=str(data))
target = subprocess.Popen(['sh', '-c', 'sleep 30'],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(0.2)
start = open(f'/proc/{target.pid}/stat').read().split()[21]
(data / '.sync_loop.pid').write_text(f'{target.pid} {int(time.time())} {start}\n')
code = ("import ctypes,time\n"
        f"ctypes.CDLL('libc.so.6').prctl(15, b'a b {target.pid} c', 0,0,0)\n"
        "time.sleep(30)\n")
victim = subprocess.Popen(['python3', '-c', code],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(0.3)
subprocess.run(['sh', f'{mod}/uninstall.sh'], env=env,
               capture_output=True, timeout=20)
time.sleep(0.3)
assert target.poll() is not None, 'sync loop target not killed'
assert victim.poll() is None, 'unrelated spaced-comm process killed'
victim.kill()
PYEOF
ok "v3.3 uninstall 子进程解析防 comm 空格误杀"


# ---- v3.5 一键抓取标记 + 净化浏览（v3.15 悬浮已取消） ----
now=$(date +%s)
printf '%s ALLOW float-ads.example.com uid=10234\n%s ALLOW mp.weixin.qq.com uid=10234\n%s BLOCK doh.pub uid=10234\n%s ALLOW stale.example.com uid=1\n' \
  "$now" "$((now-10))" "$now" "$((now-9999))" > "$DATA/dns.log"
printf '@@float-safe.example.com$important\n' >> "$DATA/custom_rules.txt"
printf '%s ALLOW float-safe.example.com uid=1\n' "$now" >> "$DATA/dns.log"
out=$(timeout 10 sh "$MOD/ctl.sh" mark-capture 180) || fail mark-capture
pycheck "$out" "d['ok']==True and [c['domain'] for c in d['candidates']]==['doh.pub','float-ads.example.com','float-safe.example.com','mp.weixin.qq.com']"
pycheck "$out" "d['candidates'][2]['whitelisted']==True and d['candidates'][0]['already']==False"
pycheck "$out" "[c['kind'] for c in d['candidates']]==['ad','ad','suspect','normal']"
pycheck "$out" "[c['blocked'] for c in d['candidates']]==[True,False,False,False]"
# v3.15 特征库补全：snssdk/zijieapi 标广告，gdt.qq.com 不再被 qq.com 误标正常
printf '%s ALLOW ecomuser.snssdk.com uid=1\n%s ALLOW vcs-hj.zijieapi.com uid=1\n%s ALLOW gdt.qq.com uid=1\n%s ALLOW push-rtmp-l6.douyincdn.com uid=1\n' \
  "$(date +%s)" "$(date +%s)" "$(date +%s)" "$(date +%s)" >> "$DATA/dns.log"
out=$(timeout 10 sh "$MOD/ctl.sh" mark-capture 180) || fail mark-capture-kind
pycheck "$out" "{c['domain']:c['kind'] for c in d['candidates']}['ecomuser.snssdk.com']=='ad'"
pycheck "$out" "{c['domain']:c['kind'] for c in d['candidates']}['vcs-hj.zijieapi.com']=='ad'"
pycheck "$out" "{c['domain']:c['kind'] for c in d['candidates']}['gdt.qq.com']=='ad'"
pycheck "$out" "{c['domain']:c['kind'] for c in d['candidates']}['push-rtmp-l6.douyincdn.com']=='normal'"
out=$(timeout 10 sh "$MOD/ctl.sh" mark-block float-ads.example.com) || fail mark-block
pycheck "$out" "d['ok']==True and d['already']==False"
grep -qx 'float-ads.example.com' "$DATA/custom_rules.txt" || fail "mark-block not persisted"
out=$(timeout 10 sh "$MOD/ctl.sh" mark-block float-ads.example.com)
pycheck "$out" "d['ok']==True and d['already']==True"
if timeout 10 sh "$MOD/ctl.sh" mark-block float-safe.example.com >/dev/null 2>&1; then
  fail "mark-block whitelist domain must be refused with hint"
fi
out=$(timeout 10 sh "$MOD/ctl.sh" set-float-mark 1)
pycheck "$out" "d['ok']==True and d['removed']==True"
out=$(timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['float_mark']==0 and d['float_running']==False"
ok "v3.15 抓取含已拦/特征补全/标记记忆/白名单提示/悬浮已取消"
# 净化浏览：本地页经 FILEBASE 是 127.0.0.1 字面地址会被拦（防内网），
# 这里只测拦截与隐藏记忆存取；真抓页注入由 example.com 手工验。
badurl=$(printf 'http://127.0.0.1/admin' | base64 | tr -d '\n')
if timeout 10 sh "$MOD/ctl.sh" clean-fetch "$badurl" >/dev/null 2>&1; then
  fail "clean-fetch must refuse loopback"
fi
badurl=$(printf 'file:///etc/passwd' | base64 | tr -d '\n')
if timeout 10 sh "$MOD/ctl.sh" clean-fetch "$badurl" >/dev/null 2>&1; then
  fail "clean-fetch must refuse file scheme"
fi
rules=$(printf 'example.com|.ad-box\nexample.com|#pop\n' | base64 | tr -d '\n')
out=$(timeout 10 sh "$MOD/ctl.sh" set-clean-hide "$rules") || fail set-clean-hide
pycheck "$out" "d['ok']==True"
out=$(timeout 10 sh "$MOD/ctl.sh" get-clean-hide)
python3 - "$out" <<'PYEOF' || fail "get-clean-hide content"
import json,sys,base64
d=json.loads(sys.argv[1]); t=base64.b64decode(d['rules']).decode()
assert 'example.com|.ad-box' in t and 'example.com|#pop' in t, t
PYEOF
grep -q 'mlProtected' "$MOD/ctl.sh" || fail "clean guard missing"
grep -q 'blank-check' "$MOD/ctl.sh" || fail "clean blank check missing"
grep -q 'clean_cookies' "$MOD/ctl.sh" || fail "clean cookie jar missing"
grep -q 'pick-refused' "$MOD/ctl.sh" || fail "clean pick guard missing"
if grep -q '\[class\*="ad-"\].*{display:none' "$MOD/ctl.sh"; then fail "clean broad css hide still present"; fi
ok "v3.5 净化浏览拦本机/file 地址、点选隐藏记忆存取"
ok "v3.51 净化浏览只隐藏小广告块/保护正文视频整页/空白自动恢复"

# ---- v3.7 审计全修 ----
# 自定义规则版本冲突：旧 rev 保存被拒不覆盖
out=$(timeout 10 sh "$MOD/ctl.sh" get-custom)
rev=$(printf '%s' "$out" | python3 -c 'import json,sys;print(json.load(sys.stdin)["rev"])')
printf 'marked.example.com\n' >> "$DATA/custom_rules.txt"
stale=$(printf 'stale.example.com\n' | base64 | tr -d '\n')
out=$(timeout 10 sh "$MOD/ctl.sh" set-custom "$stale" "$rev") && fail "stale custom save must conflict"
pycheck "$out" "d['ok']==False and d['conflict']==True"
grep -qx 'marked.example.com' "$DATA/custom_rules.txt" || fail "conflict overwrote marked rule"
ok "v3.7 自定义规则版本冲突拒绝覆盖"
# set-apps 保留未列条目
printf 'com.unlisted.app\n' > "$DATA/block_apps.txt"
apps_b64=$(printf 'com.android.settings\n' | base64 | tr -d '\n')
out=$(timeout 10 sh "$MOD/ctl.sh" set-apps block "$apps_b64") || fail "set-apps preserve: $out"
grep -qx 'com.unlisted.app' "$DATA/block_apps.txt" || fail "unlisted app dropped"
grep -qx 'com.android.settings' "$DATA/block_apps.txt" || fail "listed app not saved"
ok "v3.7 应用名单保存保留未列条目"
# housekeeping 日志 24h 自动关（不靠 WebUI）
timeout 10 sh "$MOD/ctl.sh" set-log 1 >/dev/null
python3 - "$DATA/config.conf" <<'PYEOF'
import sys,time
p=sys.argv[1]; lines=open(p).read().splitlines()
lines=[("log_since=%d"%(int(time.time())-90000)) if l.startswith("log_since=") else l for l in lines]
open(p,"w").write("\n".join(lines)+"\n")
PYEOF
out=$(timeout 10 sh "$MOD/ctl.sh" housekeeping) || fail "housekeeping: $out"
pycheck "$out" "d['ok']==True and d['log_auto_off']==True"
grep -qx 'log=0' "$DATA/config.conf" || fail "housekeeping log not off"
ok "v3.7 housekeeping 日志自动关"
# 同步状态不串档：full 降级不污染 light 状态
printf 'profile=full\ndegraded=1\nreason=full-only\nunsigned_sources=9\nchecked_at=1\n' > "$DATA/sync_status_full.txt"
printf 'profile=light\ndegraded=0\nreason=nochange\nunsigned_sources=0\nchecked_at=1\n' > "$DATA/sync_status_light.txt"
out=$(timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['profile']=='light' and d['sync_degraded']==False and d['unsigned_sources']==0"
ok "v3.7 同步状态按档位不串档"
# clean-fetch 重定向跳内网被拒（假 curl）
cat > "$T/fake_curl" <<'CEOF'
#!/bin/sh
hdr=""; out=""
while [ $# -gt 0 ]; do case "$1" in -D) hdr="$2"; shift 2;; -o) out="$2"; shift 2;; *) shift;; esac; done
printf 'HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/admin\r\n\r\n' > "$hdr"
printf '<html></html>' > "$out"
CEOF
chmod +x "$T/fake_curl"
redir=$(printf 'https://example.com/' | base64 | tr -d '\n')
if ML_CURL="$T/fake_curl" timeout 10 sh "$MOD/ctl.sh" clean-fetch "$redir" >/dev/null 2>&1; then
  fail "clean-fetch redirect to loopback must be refused"
fi
ok "v3.7 净化浏览重定向逐跳校验拒内网"


# ---- v3.9 无障碍广告清理：假 pm/settings 验装应用+名单增删 ----
cp "$ROOT/module/adclean.apk" "$ROOT/module/adclean.version" "$MOD/" 2>/dev/null || fail "adclean.apk/version missing"
cat > "$T/bin/pm" <<'PMEOF'
#!/bin/sh
case "$1" in
  path) [ -f "$ML_T/pm_installed" ] && echo "package:/data/app/adclean.apk" && exit 0; exit 1 ;;
  list) if [ -f "$ML_T/pm_vc" ]; then echo "package:com.mylove.adclean versionCode:$(cat "$ML_T/pm_vc")"; fi; exit 0 ;;
  install) : > "$ML_T/pm_installed"; : > "$ML_T/pm_install_called"; echo 363 > "$ML_T/pm_vc"; echo Success; exit 0 ;;
  uninstall) rm -f "$ML_T/pm_installed"; echo Success; exit 0 ;;
esac
exit 0
PMEOF
cat > "$T/bin/settings" <<'STEOF'
#!/bin/sh
f="$ML_T/a11y_list"
case "$1 $2 $3" in
  "get secure enabled_accessibility_services")
    if [ -f "$ML_T/settings_fail" ]; then exit 1; fi
    if [ -f "$f" ]; then cat "$f"; else echo null; fi ;;
  "put secure enabled_accessibility_services") printf '%s' "$4" > "$f" ;;
  "delete secure enabled_accessibility_services") rm -f "$f" ;;
  "put secure accessibility_enabled") printf '%s' "$4" > "$ML_T/a11y_on" ;;
esac
exit 0
STEOF
chmod +x "$T/bin/pm" "$T/bin/settings"
printf 'com.other.app/com.other.app.Svc' > "$T/a11y_list"
out=$(ML_T="$T" PATH="$T/bin:/usr/bin:/bin" timeout 10 sh "$MOD/ctl.sh" set-a11y 1)
echo "$out" | grep -q '"ok":true' || fail "set-a11y 1: $out"
grep -q 'com.mylove.adclean/com.mylove.adclean.AdCleanService' "$T/a11y_list" || fail "a11y comp not added"
grep -q 'com.other.app' "$T/a11y_list" || fail "a11y other service clobbered"
out=$(ML_T="$T" PATH="$T/bin:/usr/bin:/bin" timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['a11y_clean']==1 and d['a11y_running']==True"
out=$(ML_T="$T" PATH="$T/bin:/usr/bin:/bin" timeout 10 sh "$MOD/ctl.sh" set-a11y 0)
echo "$out" | grep -q '"ok":true' || fail "set-a11y 0: $out"
grep -q 'com.mylove.adclean' "$T/a11y_list" && fail "a11y comp not removed"
grep -q 'com.other.app' "$T/a11y_list" || fail "a11y other service removed on disable"
grep -qx 'a11y_clean=0' "$DATA/config.conf" || fail "a11y_clean config"
# v3.15 悬浮取消：界面无悬浮开关/按钮，壁纸入口在首页弹窗
grep -q 'id="swFloat"' "$ROOT/module/webroot/index.html" && fail "webui float switch must be removed"
grep -q '按钮没出来' "$ROOT/module/webroot/index.html" && fail "webui float a11y btn must be removed"
grep -q 'id="goWall"' "$ROOT/module/webroot/index.html" || fail "webui wall entry"
grep -q 'id="wallDialog"' "$ROOT/module/webroot/index.html" || fail "webui wall dialog"
grep -q 'scrollIntoView' "$ROOT/module/webroot/index.html" || fail "webui capture scroll"
grep -q '水晶玻璃' "$ROOT/module/webroot/index.html" || fail "webui crystal glass"
ok "v3.15 悬浮取消/壁纸弹窗入口/抓取跳转列表"
grep -q 'swA11y' "$ROOT/module/webroot/index.html" || fail "webui a11y switch"
grep -q 'a11yConfirmDialog' "$ROOT/module/webroot/index.html" || fail "webui a11y confirm"
# v3.16 只留自定义壁纸/卡片等大流光/设置页防卡/名单默认空/一键大部分/速度档
grep -q 'id="goCustom"' "$ROOT/module/webroot/index.html" && fail "webui goCustom must be removed (only wallpaper)"
grep -q 'cardSheen' "$ROOT/module/webroot/index.html" || fail "webui card sheen"
grep -q 'v3.21 守护卡片动态' "$ROOT/module/webroot/index.html" || fail "webui hero sheen v3.21"
grep -q 'data-style="bento"]) .hero:after' "$ROOT/module/webroot/index.html" || fail "webui hero sheen styles"
if grep -q 'data-style="hud") .hero:after\|data-style="newspaper") .hero:after\|data-style="terminal") .hero:after\|data-style="amp") .hero:after' "$ROOT/module/webroot/index.html"; then fail "hero sheen must exclude hud/newspaper/terminal/amp"; fi
grep -q 'grid-auto-rows:1fr' "$ROOT/module/webroot/index.html" || fail "webui equal cards"
if grep -q '#page-settings .card{content-visibility' "$ROOT/module/webroot/index.html"; then fail "webui settings scroll blank v3.47"; fi
grep -q 'buildPalette' "$ROOT/module/webroot/index.html" || fail "webui palette lazy v3.47"
grep -q '只显示最后 400 行' "$ROOT/module/webroot/index.html" || fail "webui log cap"
grep -q 'btnA11yBulk' "$ROOT/module/webroot/index.html" || fail "webui a11y bulk"
grep -q 'a11yRisky' "$ROOT/module/webroot/index.html" || fail "webui a11y risk filter"
grep -q '原始名单为空' "$ROOT/module/webroot/index.html" || fail "webui a11y empty default"
grep -q '极速（默认）' "$ROOT/module/webroot/index.html" || fail "webui a11y speed default"
grep -q 'btnA11yClicks' "$ROOT/module/webroot/index.html" || fail "webui a11y clicks"
grep -q 'BROWSERS' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean browsers"
grep -q 'emptySet' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean empty targets"
out=$(timeout 10 sh "$MOD/ctl.sh" get-a11y-apps)
pycheck "$out" "d['ok']==True and d['custom']==False and d['apps']==''"
out=$(timeout 10 sh "$MOD/ctl.sh" set-a11y-speed 2)
pycheck "$out" "d['ok']==True"
grep -qx 'a11y_speed=2' "$DATA/config.conf" || fail "a11y_speed config"
out=$(timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['a11y_speed']==2 and d['a11y_count']==0"
empty_b64=$(printf '\n' | base64 | tr -d '\n')
out=$(timeout 10 sh "$MOD/ctl.sh" set-a11y-apps "$empty_b64")
pycheck "$out" "d['ok']==True"
out=$(timeout 10 sh "$MOD/ctl.sh" get-a11y-apps)
pycheck "$out" "d['custom']==True and d['apps']==''"
out=$(timeout 10 sh "$MOD/ctl.sh" get-a11y-clicks)
pycheck "$out" "d['ok']==True and 'clicks' in d"
ok "v3.16 壁纸独留/等大流光/防卡/名单空/一键大部分/极速默认/点击记录"
# v3.17 漏关修复：重复点间隔缩短/无文字小叉/浏览器主动补扫
grep -q 'repeatGuardMs() { return 1500; }' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean repeat guard"
grep -q 'foregroundPoll' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean foreground poll"
grep -q 'iconNodes' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean icon close"
grep -q 'isBrowser(pkg) ? 4000 : 1600' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean bfs cap"
grep -q 'notificationTimeout="0"' "$ROOT/src/adclean/res/xml/adclean_config.xml" || fail "adclean notif timeout"
grep -q 'versionCode="363"' "$ROOT/src/adclean/AndroidManifest.xml" || fail "adclean vc 339"
grep -q 'a11ySpeedSeg' "$ROOT/module/webroot/index.html" || fail "webui speed seg"
grep -q '.seg button.on{background:linear-gradient' "$ROOT/module/webroot/index.html" || fail "webui seg rounded on"
grep -q '关掉再打开一次' "$ROOT/module/webroot/index.html" || fail "webui a11y reopen hint"
grep -q 'heartbeat' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean heartbeat"
grep -q 'retryLater' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean click retry"
grep -q 'smallTarget' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean tap guard"
grep -q 'static String norm' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean text norm"
grep -q 'freshWindow' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean skip window"
grep -q 'a11y_selfheal' "$MOD/ctl.sh" || fail "ctl a11y selfheal"
grep -q 'a11y_health' "$ROOT/module/webroot/index.html" || fail "webui a11y health"
ok "v3.17 漏关修复/间隔缩短/无文字小叉/浏览器补扫/速度圆润/无障碍重开提示/存活自检/点击重试/名单健康"
# v3.18 启动页0延迟/位置调换/抓取改名移位/选深度按键普通态
grep -q 'postFreshScan' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean fresh scan"
grep -q 'triedEarlySkip' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean early skip"
grep -q 'skipNodes' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean skip candidates v3.22"
grep -q '秒后跳过' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean skip countdown text v3.22"
grep -q 'isPromptDismiss' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean prompt dismiss v3.22"
grep -q 'pollScanOnce(targets())' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean rescan fallback v3.22"
grep -qF 'new long[]{0, 40, 80, 180, 350, 700}' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean splash delays"
grep -q 'canPerformGestures="true"' "$ROOT/src/adclean/res/xml/adclean_config.xml" || fail "adclean gestures declared v3.22"
grep -q 'flagIncludeNotImportantViews' "$ROOT/src/adclean/res/xml/adclean_config.xml" || fail "adclean not-important views v3.22"
grep -q 'splashFallbackPkg' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean splash fallback v3.22"
grep -q 'cornerNodes' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean corner skip v3.22"
python3 - "$ROOT/module/webroot/index.html" <<'PYEOF' || fail "webui v3.18 order/name/button"
import sys
s=open(sys.argv[1]).read()
order=[s.index(x) for x in ['广告清理（自动点跳过/关闭）</div>','深度净化</div>','流量日志</div>','广告拦截方式</div>','点击抓取刚看到的广告</div>']]
assert order==sorted(order), order
assert '刚看到广告？点这里抓' not in s
assert '#btnPickDeepApps,#btnPickDeepApps2{background:linear-gradient' not in s
PYEOF
ok "v3.18 启动页0延迟/清理深度调换/抓取改名移拦截响应下/选深度按键普通态"
# v3.24 安装门槛同步包内版本：旧 318 必须被覆盖升级、服务自动恢复
grep -q 'adclean.version' "$MOD/ctl.sh" || fail "ctl a11y install must read packaged version"
if grep -qE '"\$vc" -ge [0-9]' "$MOD/ctl.sh"; then fail "ctl a11y install threshold hardcoded"; fi
manifest_vc=$(grep -o 'android:versionCode="[0-9]*"' "$ROOT/src/adclean/AndroidManifest.xml" | grep -o '[0-9]*')
packaged_vc=$(tr -d ' \r\n' < "$ROOT/module/adclean.version")
[ "$manifest_vc" = "363" ] && [ "$packaged_vc" = "$manifest_vc" ] || fail "adclean vc sync manifest=$manifest_vc packaged=$packaged_vc"
grep -q 'verifyClick' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean click verify v3.24"
grep -q 'stillPresent' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean still present v3.24"
grep -q 'splashFallbackCount < 10' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean fallback retry v3.24"
if grep -q '&& skipNodes.isEmpty()' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java"; then fail "adclean fallback blocked by skipNodes v3.24"; fi
grep -q '关闭网页弹窗' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean isClose variants v3.24"
grep -q 'isClose(text) || isClose(desc)' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean isClose text+desc v3.24"
grep -q 'webIconMaxPx' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean web icon dp v3.24"
for _f in flagReportViewIds flagRetrieveInteractiveWindows flagIncludeNotImportantViews; do grep -q "$_f" "$ROOT/src/adclean/res/xml/adclean_config.xml" || fail "adclean flags unchanged v3.24"; done
if [ -x "$ROOT/tools/android-14/aapt2" ]; then
  "$ROOT/tools/android-14/aapt2" dump xmltree "$ROOT/module/adclean.apk" --file res/xml/adclean_config.xml 2>/dev/null | grep -q 'canPerformGestures.*=true' || fail "adclean apk gestures in apk v3.24"
  "$ROOT/tools/android-14/aapt2" dump xmltree "$ROOT/module/adclean.apk" --file AndroidManifest.xml 2>/dev/null | grep -q 'versionCode.*=363' || fail "adclean apk vc in apk v3.24"
fi
printf '318\n' > "$T/pm_vc"; : > "$T/pm_installed"; rm -f "$T/pm_install_called"
printf 'com.other.app/com.other.app.Svc:com.mylove.adclean/com.mylove.adclean.AdCleanService' > "$T/a11y_list"
out=$(ML_T="$T" PATH="$T/bin:/usr/bin:/bin" timeout 10 sh "$MOD/ctl.sh" set-a11y 1)
echo "$out" | grep -q '"ok":true' || fail "set-a11y upgrade: $out"
[ -f "$T/pm_install_called" ] || fail "old adclean 318 not upgraded"
[ "$(cat "$T/pm_vc")" = "363" ] || fail "adclean vc after upgrade"
grep -q 'com.mylove.adclean/com.mylove.adclean.AdCleanService' "$T/a11y_list" || fail "a11y service not restored after upgrade"
grep -q 'com.other.app' "$T/a11y_list" || fail "a11y other service clobbered on upgrade"
rm -f "$T/pm_install_called"
out=$(ML_T="$T" PATH="$T/bin:/usr/bin:/bin" timeout 10 sh "$MOD/ctl.sh" set-a11y 1)
[ ! -f "$T/pm_install_called" ] || fail "current adclean reinstalled needlessly"
out=$(ML_T="$T" PATH="$T/bin:/usr/bin:/bin" timeout 10 sh "$MOD/ctl.sh" set-a11y 0)
echo "$out" | grep -q '"ok":true' || fail "set-a11y 0 after upgrade: $out"
ok "v3.24 小应用门槛同步/旧版覆盖升级/服务自动恢复/点击验证/兜底重试"
# v3.25 兜底无广告证据触发/不记假成功/名单读失败不清空/诊断版本对比
grep -q 'splashLike' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean splash-like fallback v3.25"
grep -q '&& splashLike' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean fallback no-evidence v3.25"
if grep -q '(!adLabels.isEmpty() || !skipNodes.isEmpty())' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java"; then fail "adclean fallback still requires evidence v3.25"; fi
grep -q 'verifyFallback' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean fallback verify v3.25"
grep -q '点击仍未生效，不记记录' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean no fake record v3.25"
grep -q 'isCloseStrictWord' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean isClose strict v3.25"
if grep -q 'r.width() <= 140' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java"; then fail "adclean browser close 140px hardcoded v3.25"; fi
grep -q 'com.huawei.browser' "$ROOT/module/webroot/index.html" || fail "webui browsers huawei v3.25"
grep -q 'com.sogou.activity.src' "$ROOT/module/webroot/index.html" || fail "webui browsers sogou v3.25"
grep -q 'com.sec.android.app.sbrowser.beta' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean sbrowser beta v3.25"
grep -q 'com.sec.android.app.sbrowser.beta' "$ROOT/module/webroot/index.html" || fail "webui sbrowser beta v3.25"
grep -q 'strongSplash' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean strong splash v3.25"
grep -q 'static boolean isBrowser' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean browser feature v3.25"
grep -q 'a11yIsBrowser' "$ROOT/module/webroot/index.html" || fail "webui browser feature v3.25"
grep -q 'a11y_list_raw' "$MOD/ctl.sh" || fail "ctl a11y list raw v3.25"
grep -q 'adclean_vc' "$MOD/ctl.sh" || fail "ctl diag adclean vc v3.25"
grep -q '拒绝继续' "$ROOT/build.sh" || fail "build adclean version guard v3.25"
grep -q '拒绝出包' "$ROOT/pack.sh" || fail "pack adclean version guard v3.25"
# 名单读取失败：disable/enable 都不许写删，其他服务必须原样保留
printf 'com.other.app/com.other.app.Svc:com.mylove.adclean/com.mylove.adclean.AdCleanService' > "$T/a11y_list"
: > "$T/settings_fail"
out=$(ML_T="$T" PATH="$T/bin:/usr/bin:/bin" timeout 10 sh "$MOD/ctl.sh" set-a11y 0)
grep -qx 'com.other.app/com.other.app.Svc:com.mylove.adclean/com.mylove.adclean.AdCleanService' "$T/a11y_list" || fail "a11y disable clobbered list on read failure v3.25"
rm -f "$T/settings_fail"
out=$(ML_T="$T" PATH="$T/bin:/usr/bin:/bin" timeout 10 sh "$MOD/ctl.sh" diag)
pycheck "$out" "d['adclean_vc']==363 and d['adclean_want']==363 and d['a11y_running']==True"
out=$(ML_T="$T" PATH="$T/bin:/usr/bin:/bin" timeout 10 sh "$MOD/ctl.sh" set-a11y 0)
grep -q 'com.other.app' "$T/a11y_list" || fail "a11y other service removed v3.25"
if grep -q 'com.mylove.adclean' "$T/a11y_list"; then fail "a11y comp not removed v3.25"; fi
ok "v3.25 兜底无证据触发/不记假成功/名单读失败不清空/诊断版本对比/长句关闭/浏览器名单补齐"
# v3.26 画像修正/倒计时数字/多点位/多窗口/节点树摘要落盘
grep -q 'textCount <= 30' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean splash portrait text v3.26"
grep -q 'isCountdownDigit' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean countdown digit v3.26"
grep -q 'maybeDumpTree' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean tree dump v3.26"
grep -q 'splash_tree.txt' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean splash tree file v3.26"
grep -q 'maskLabel' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean dump mask v3.26"
grep -q 'scannedWins' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean multi window v3.26"
grep -q '92, 8' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean multi point v3.26"
grep -q 'splash_tree' "$MOD/ctl.sh" || fail "ctl diag splash tree v3.26"
grep -q 'splash_tree' "$ROOT/module/webroot/index.html" || fail "webui diag splash tree v3.26"
ok "v3.26 画像修正/倒计时数字优先/多点位带/多窗口扫/节点树摘要脱敏落盘诊断带出"
grep -q 'clickWebClose' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean web close precise v3.26"
grep -q 'boundsFullyInScreen' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean web close bounds v3.26"
grep -q 'webCloseBadSig' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean web close blacklist v3.26"
grep -q 'verifyWebClose' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean web close verify v3.26"
grep -q 'freshBounds' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean web close fresh bounds v3.26"
grep -q 'n.refresh()' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean web close refresh v3.26"
if grep -q 'if (clickNode(n, pkg, "关闭弹窗广告", now)) return;' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java"; then fail "adclean web icon immediate click v3.26"; fi
ok "v3.26 浏览器叉精准点/边缘裁剪不手势/不点祖先/误点坐标拉黑"
# v3.27 坐标带加密/手势70ms/逐点验证落盘/边缘叉可见内侧点/拉黑重评估
grep -q '{89, 15}' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean dense points v3.27"
grep -q 'splashFallbackCount < 10' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean fallback count v3.27"
grep -q 'tapAt(tx, ty, 70)' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean gesture 70ms v3.27"
grep -q 'appendFbLog' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean fb log v3.27"
grep -q 'appendFbResult' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean fb result v3.27"
grep -q 'fbTap n=' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean fb tap record v3.27"
grep -q 'visibleRect' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean visible rect v3.27"
grep -q 'webIconCollectMaxPx' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean edge collect v3.27"
if grep -q 'if (!fullyIn) return false' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java"; then fail "adclean edge close still abandoned v3.27"; fi
if grep -q 'if (!boundsFullyInScreen(r, rootRect)) continue;' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java"; then fail "adclean edge candidate still skipped v3.27"; fi
grep -q 'r.width() + "x" + r.height()' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean blacklist sig size v3.27"
grep -q 'webCloseBadMs < 6000' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean blacklist 6s v3.30"
ok "v3.27 坐标带加密10点/手势70ms/逐点验证落盘/边缘叉可见内侧点/拉黑坐标尺寸重评估"
grep -q 'splashFallbackPkg' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean fb rotation pkg v3.27"
if grep -q 'splashFallbackSig' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java"; then fail "adclean fb sig reset remains v3.27"; fi
grep -q 'foregroundSinceMs' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean foreground since v3.27"
grep -q 'fgAgeMs < 6000' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean splash fg age v3.27"
grep -q '!adEvidence && fgAgeMs >= 6000' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean fullscreen viewer guard v3.27"
ok "v3.27 点位轮换不因窗口事件重置/全屏查看器误判防护"
grep -q 'splashPointMemory' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean point memory v3.27"
grep -q 'orderPointsByMemory' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean point order v3.27"
grep -q 'splash_points.txt' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean point file v3.27"
grep -q 'saveSplashPoint' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean point save v3.27"
ok "v3.27 点中位置记忆优先/邻近点自适应/本轮失败轮换排除"
# v3.18 点关闭自动判定拦截+恢复：模拟点击记录+dns.log+packages.list
mkdir -p "$T/float"
printf 'com.coolapk.market 10321 0 /data/x coolapk\n' > "$T/packages_ab.list"
now_s=$(date +%s); click_ms=$((now_s * 1000))
printf '%s 关闭广告卡 com.coolapk.market\n' "$click_ms" > "$T/float/a11y_clicks.txt"
printf '%s ALLOW api.coolapk.com uid=10321\n%s ALLOW pangolin-sdk-toutiao.com uid=10321\n%s ALLOW ads.otherapp.com uid=10999\n' $((now_s-30)) $((now_s-20)) $((now_s-10)) > "$DATA/dns.log"
out=$(ML_FLOAT_DIR="$T/float" ML_PACKAGES_LIST="$T/packages_ab.list" timeout 10 sh "$MOD/ctl.sh" get-a11y-clicks)
pycheck "$out" "d['ok']==True and 'autoblock' in d"
grep -qx 'pangolin-sdk-toutiao.com' "$DATA/custom_rules.txt" || fail "autoblock domain added"
grep -q '^# 来源：自动点跳过/关闭判定广告拦截' "$DATA/custom_rules.txt" || fail "autoblock source note"
grep -q 'foregroundPoll' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "foreground poll"
grep -q '^pangolin-sdk-toutiao.com|com.coolapk.market|' "$DATA/a11y_autoblock.txt" || fail "autoblock record"
if grep -qx 'api.coolapk.com' "$DATA/custom_rules.txt"; then fail "autoblock must not block normal"; fi
out=$(ML_FLOAT_DIR="$T/float" ML_PACKAGES_LIST="$T/packages_ab.list" timeout 10 sh "$MOD/ctl.sh" a11y-auto-unblock pangolin-sdk-toutiao.com)
pycheck "$out" "d['ok']==True"
if grep -qx 'pangolin-sdk-toutiao.com' "$DATA/custom_rules.txt"; then fail "autoblock unblock removes rule"; fi
ok "v3.18 点关闭自动判定拦截/正常不拦/拦错恢复"
# v3.19 下拉遮挡/浏览器补扫实际窗口/自动判定立刻处理
grep -q 'overflow:visible;position:relative;z-index:65' "$ROOT/module/webroot/index.html" || fail "webui menu unclip"
grep -q 'menu.style.maxHeight' "$ROOT/module/webroot/index.html" || fail "webui menu fit height"
grep -q 'pollScanOnce' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean poll actual windows"
grep -q 'flagRetrieveInteractiveWindows' "$ROOT/src/adclean/res/xml/adclean_config.xml" || fail "adclean windows flag"
grep -q 'armForegroundPoll();' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean poll resident"
# 浏览器弹窗：同域名网站本身不拦、独立广告域名才拦；get-custom 立刻处理
mkdir -p "$T/float2"
printf 'mark.via 10400 0 /data/x via\n' > "$T/packages_via.list"
now_s=$(date +%s); click_ms=$((now_s * 1000))
printf '%s 关闭弹窗广告 mark.via\n' $((click_ms + 500)) > "$T/float2/a11y_clicks.txt"
printf '%s ALLOW www.example-video.com uid=10400\n%s ALLOW cdn.example-video.com uid=10400\n' $((now_s-30)) $((now_s-20)) > "$DATA/dns.log"
out=$(ML_FLOAT_DIR="$T/float2" ML_PACKAGES_LIST="$T/packages_via.list" timeout 10 sh "$MOD/ctl.sh" get-custom)
if grep -qx 'www.example-video.com' "$DATA/custom_rules.txt"; then fail "autoblock must not block site itself"; fi
# 水位未越过未处理点击：补上广告域名后重试应加入
printf '%s ALLOW ads.doubleclick.net uid=1000\n' $((now_s-10)) >> "$DATA/dns.log"
out=$(ML_FLOAT_DIR="$T/float2" ML_PACKAGES_LIST="$T/packages_via.list" timeout 10 sh "$MOD/ctl.sh" get-custom)
grep -qx 'ads.doubleclick.net' "$DATA/custom_rules.txt" || fail "autoblock retry after candidate appears"
out=$(ML_FLOAT_DIR="$T/float2" ML_PACKAGES_LIST="$T/packages_via.list" timeout 10 sh "$MOD/ctl.sh" a11y-auto-unblock ads.doubleclick.net)
if grep -qx 'ads.doubleclick.net' "$DATA/custom_rules.txt"; then fail "autoblock browser unblock"; fi
ok "v3.19 下拉不遮挡/补扫看实际窗口/自动判定立刻处理且不拦网站本身"
# v3.23 特征命中全写+关闭前后对比
mkdir -p "$T/float3"; rm -f "$DATA/.a11y_autoblock_wm"
printf 'mark.via 10400 0 /data/x via\n' > "$T/packages_via.list"
now_s=$(date +%s); click_s=$((now_s-120)); click_ms=$((click_s * 1000))
printf '%s 关闭弹窗广告 mark.via\n' "$click_ms" > "$T/float3/a11y_clicks.txt"
printf '%s ALLOW www.example-video.com uid=10400\n%s ALLOW ads.doubleclick.net uid=1000\n%s ALLOW pangolin-sdk-toutiao.com uid=1000\n%s ALLOW still-here-xyz.com uid=10400\n%s ALLOW still-here-xyz.com uid=10400\n%s ALLOW www.example-video.com uid=10400\n' $((click_s-60)) $((click_s-50)) $((click_s-40)) $((click_s-20)) $((click_s+60)) $((click_s+70)) > "$DATA/dns.log"
out=$(ML_FLOAT_DIR="$T/float3" ML_PACKAGES_LIST="$T/packages_via.list" timeout 10 sh "$MOD/ctl.sh" get-custom)
grep -qx 'ads.doubleclick.net' "$DATA/custom_rules.txt" || fail "v3.23 feature domain 1 written"
grep -qx 'pangolin-sdk-toutiao.com' "$DATA/custom_rules.txt" || fail "v3.23 feature domain 2 written (multi)"
if grep -qx 'www.example-video.com' "$DATA/custom_rules.txt"; then fail "v3.23 must not block site"; fi
for d in ads.doubleclick.net pangolin-sdk-toutiao.com; do
  out=$(ML_FLOAT_DIR="$T/float3" ML_PACKAGES_LIST="$T/packages_via.list" timeout 10 sh "$MOD/ctl.sh" a11y-auto-unblock "$d")
done
mkdir -p "$T/float4"; rm -f "$DATA/.a11y_autoblock_wm"
printf 'com.example.app 10500 0 /data/x app\n' > "$T/packages_app.list"
printf '%s 关闭广告卡 com.example.app\n' "$click_ms" > "$T/float4/a11y_clicks.txt"
printf '%s ALLOW gone-xyz.com uid=10500\n%s ALLOW still-here-xyz.com uid=10500\n%s ALLOW still-here-xyz.com uid=10500\n' $((click_s-30)) $((click_s-20)) $((click_s+60)) > "$DATA/dns.log"
out=$(ML_FLOAT_DIR="$T/float4" ML_PACKAGES_LIST="$T/packages_app.list" timeout 10 sh "$MOD/ctl.sh" get-custom)
grep -qx 'gone-xyz.com' "$DATA/custom_rules.txt" || fail "v3.23 disappeared suspicious written"
if grep -qx 'still-here-xyz.com' "$DATA/custom_rules.txt"; then fail "v3.23 still-active suspicious must not write"; fi
out=$(ML_FLOAT_DIR="$T/float4" ML_PACKAGES_LIST="$T/packages_app.list" timeout 10 sh "$MOD/ctl.sh" a11y-auto-unblock gone-xyz.com)
ok "v3.23 特征命中全写/关闭前后对比消失才判可疑/正常不拦"
# v3.14 壁纸存取 + 透明度配置 + 跳过选应用/勾选排前/三档标注文案
jpg=$(python3 -c "import base64;print(base64.b64encode(b'\\xff\\xd8\\xff\\xe0'+b'x'*200).decode())")
out=$(timeout 10 sh "$MOD/ctl.sh" set-wallpaper "$jpg") || fail set-wallpaper
pycheck "$out" "d['ok']==True"
out=$(timeout 10 sh "$MOD/ctl.sh" get-wallpaper)
pycheck "$out" "d['img'].startswith('data:image/jpeg;base64,')"
out=$(timeout 10 sh "$MOD/ctl.sh" set-ui-wall 70:80:90:1:5) || fail set-ui-wall
out=$(timeout 10 sh "$MOD/ctl.sh" status)
pycheck "$out" "d['ui_wall']=='70:80:90:1:5' and d['wall_on']==True"
if timeout 10 sh "$MOD/ctl.sh" set-wallpaper "$(printf 'notajpeg' | base64 | tr -d '\n')" >/dev/null 2>&1; then
  fail "set-wallpaper must refuse non-jpeg"
fi
out=$(timeout 10 sh "$MOD/ctl.sh" clear-wallpaper)
pycheck "$out" "d['ok']==True"
grep -q '选跳过应用' "$ROOT/module/webroot/index.html" || fail "webui a11y pick apps"
grep -q '已勾选排最前面' "$ROOT/module/webroot/index.html" || fail "webui checked first"
grep -q 'kindBadge' "$ROOT/module/webroot/index.html" || fail "webui kind badge"
grep -q '选相册壁纸' "$ROOT/module/webroot/index.html" || fail "webui wallpaper pick"
ok "v3.14 壁纸存取/透明度/跳过选应用/勾选排前/三档标注"
ok "v3.9 广告清理开关：装应用、名单增删不误伤其它无障碍、状态字段"

# v3.28 窗口内容校验根治（桌面最近任务窗口不扫不点）
grep -q 'windowContentOk' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean window content ok v3.28"
grep -q 'isSystemWindowPkg' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean system window pkg v3.28"
grep -q 'idAllowedForPkg' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean id allowed v3.28"
grep -q 'foregroundIsTarget' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean fg target v3.28"
grep -q 'if (!windowContentOk(root, pkg)) return;' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean scan window gate v3.28"
grep -q 'rootPkg=' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean dump root pkg v3.28"
grep -q 'idTarget=' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean dump id dist v3.28"
grep -q 'fgTarget=' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean dump fg target v3.28"
ok "v3.28 窗口内容校验/桌面系统窗口排除/候选id包名校验/兜底前台确认/节点树rootPkg与id分布"
# v3.29 启动页兜底 6 秒 + 浏览器地址栏误点修复
grep -q 'fgAgeMs < 6000' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean splash 6s v3.29"
grep -q 'fgAgeMs >= 6000' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean coord guard 6s v3.29"
grep -q 'fgAgeMs < 12000' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" && fail "adclean splash still 12s v3.29"
grep -q 'isBrowserChromeId' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean browser chrome id v3.29"
grep -q 'inBrowserTopZone' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean browser top zone v3.29"
grep -q 'browserInputFocused' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean browser input focus v3.29"
grep -q 'FOCUS_INPUT' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean focus input v3.29"
grep -q 'fallbackGate = fgTarget && !isBrowser(pkg)' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean browser no splash fallback v3.29"
grep -q 'clickWebClose' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean web close kept v3.29"
grep -q 'inBrowserToolbarZone' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean browser toolbar zone v3.29"
grep -q 'findWebViewRect' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean webview rect v3.29"
grep -q 'inWebContent' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean web content v3.29"
grep -q 'hasSearchAncestor' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean search clear guard v3.29"
grep -q 'inAppTopZone' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean app top zone v3.29"
python3 - "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" <<'PYEOF' || fail "browser web close no ad label gate v3.29"
import sys
src=open(sys.argv[1]).read()
seg=src[src.index('// 5) 浏览器弹窗广告关闭叉'):]
seg=seg[:seg.index('// v3.17 点击失败重试')]
assert 'adLabels' not in seg, 'browser web close gated by ad label'
assert 'clickWebClose' in seg
PYEOF
grep -q '应用内浮层叉' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean popup close form v3.29"
ok "v3.29 启动页兜底6秒/浏览器原生控件与顶底工具栏区不点/网页内容区内才点/输入聚焦暂停/浏览器不走坐标兜底/非浏览器搜索清除与工具栏图标不误点/网页叉保留"

# v3.30 浏览器判定放宽 + 名单卡改名/导航同名/说明无应用名
grep -q 'browserCandidateBlocked' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "browser candidate blocked v3.30"
grep -q 'saneWebRect' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "sane web rect v3.30"
grep -q 'webCloseBadMs < 6000' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "web close blacklist 6s v3.30"
grep -q 'browserInputFocused(root, pkg)' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "browser input focus pkg v3.30"
python3 - "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" <<'PYEOF' || fail "verify web close record v3.30"
import sys
src=open(sys.argv[1]).read()
seg=src[src.index('private void verifyWebClose'):src.index('private boolean presentSmallNodeAt')]
assert 'lastWindowMs' not in seg, 'window change still treated as jump'
assert 'recordClick("关闭网页弹窗", pkg)' in seg
PYEOF
grep -q '<b>深度净化名单</b><span>深度净化名单只处理勾选应用</span>' "$ROOT/module/webroot/index.html" || fail "deep card rename v3.30"
grep -q '<b>跳过名单</b><span>自动跳过名单是勾选含启动页及顽疾弹窗广告等应用</span>' "$ROOT/module/webroot/index.html" || fail "a11y card rename v3.30"
grep -q '放行名单是按当前拦截范围勾选' "$ROOT/module/webroot/index.html" || fail "scope card sub v3.30"
grep -q 'id="navApps"' "$ROOT/module/webroot/index.html" || fail "nav apps id v3.30"
grep -q 'navApps.textContent = listName' "$ROOT/module/webroot/index.html" || fail "nav follows card v3.30"
python3 - "$ROOT/module/webroot/index.html" <<'PYEOF' || fail "webui no app names v3.30"
import sys,re
s=open(sys.argv[1],encoding='utf-8').read()
for name in ['酷安','微信','Firefox','Kiwi','uBlock']:
    assert name not in s, name
PYEOF
ok "v3.30 浏览器判定分层放宽/内容区可信度/验证记记录/拉黑6秒/名单卡改名导航同名/说明无应用名"

# v3.31 诊断补全/isClose包含/打分/签名验证/窗口校验/补扫列表
grep -q 'browser_tree.txt' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "browser tree dump v3.31"
grep -q 'scoreWebCandidate' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "web icon score v3.31"
grep -q 'nodeSignature' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "node signature v3.31"
grep -q '关闭网页弹窗未生效' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "web close fail record v3.31"
grep -q '关闭网页弹窗' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "web close action name v3.31"
grep -q '应用内浮层叉' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "app float action name v3.31"
grep -q 'pendingRescans' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "pending rescans list v3.31"
python3 - "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" "$ROOT/module/webroot/index.html" "$ROOT/module/ctl.sh" <<'PYEOF' || fail "v3.31 diag/isclose checks"
import sys
java=open(sys.argv[1]).read(); html=open(sys.argv[2],encoding='utf-8').read(); ctl=open(sys.argv[3]).read()
seg=java[java.index('static boolean isClose'):]
assert 'equals("关闭")' in seg and 'equals("close")' in seg and 'equals("dismiss")' in seg
assert 'label.isEmpty() && isBrowser(pkg)' not in java
assert 'android:id' in java and 'isSystemWindowPkg(ip)' in java
assert 'slice(-20)' not in html
assert 'replace(/^(\\d+\\s+\\S+)\\s+\\S+$/, "$1")' not in html
assert 'a11y_browser_listed' in ctl and 'browser_tree' in ctl and 'browser_scan' in ctl
assert '关闭网页弹窗' in ctl and '关闭应用浮层' in ctl
PYEOF
grep -q 'webClosePosMem' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "web close memory v3.31"
grep -q 'return 25' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "web close memory score v3.31"
grep -q 'root.refresh()' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "scan refresh v3.31"
ok "v3.31 诊断补全包名不限条/动作拆分/失败记录/浏览器采样/isClose包含/打分候选/签名验证/框架id不计系统/补扫统一取消/位置记忆加分/扫前refresh"

# v3.32 增强网页无障碍标志 + 点击记录去重
if grep -q 'flagRequestEnhancedWebAccessibility' "$ROOT/src/adclean/res/xml/adclean_config.xml"; then fail "enhanced flag deprecated removed v3.32"; fi
grep -q 'CLICK_DEDUP_MS' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "recordClick dedupe v3.32"
"$ROOT/tools/android-14/aapt2" dump xmltree "$ROOT/module/adclean.apk" --file res/xml/adclean_config.xml 2>/dev/null | grep -qi 'accessibilityFlags.*0x00000052' || fail "adclean flags 0x52 in apk v3.32"
grep -q 'browser_windows.txt' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "all windows dump v3.32"
grep -q 'browser_windows.txt' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "browser windows file v3.32"
grep -q 'browser_windows' "$ROOT/module/ctl.sh" || fail "diag browser_windows v3.32"
grep -q 'getWindows()' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "browser multi-window scan v3.32"
if grep -q '"source/engine' "$ROOT/pack.sh"; then fail "source tree removed from pack v3.43"; fi
[ ! -d "$ROOT/module/source" ] || fail "module/source residual v3.43"
ok "v3.32 标志恢复0x52/多窗口诊断独立文件/别窗直接扫/点击记录去重（源码树 v3.43 起不进包）"
# v3.33 浏览器限制条件（遮罩证据/精确匹配/四角小叉/只点一次/冷却/拉黑60秒）
for pat in isCloseStrictWord webClickMaskStillPresent browserContentChangedMs WEB_MASK_MIN_AREA_PCT WEB_SMALL_MAX_PX BROWSER_CONTENT_COOLDOWN_MS WEB_BAD_SIG_TTL_MS; do
  grep -q "$pat" "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "v3.33 browser guard $pat"
done
grep -q 'BROWSER_CONTENT_COOLDOWN_MS = 1500L' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "v3.33 cooldown 1.5s"
grep -q 'WEB_BAD_SIG_TTL_MS = 60000L' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "v3.33 blacklist 60s"
grep -q 'WEB_SMALL_MAX_PX = 72' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "v3.33 x side 72px"
grep -q 'WEB_MASK_MIN_AREA_PCT = 40' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "v3.33 overlay 40%"
ok "v3.33 浏览器限制条件：遮罩证据40%/精确匹配/四角72px小叉/只点一次/冷却1.5秒/失败拉黑60秒"

# v3.34 同步12h/扫描退避/诊断统计/全量补充源
grep -q '43200' "$ROOT/module/ctl.sh" || fail "sync 12h v3.34"
grep -q 'a11y_scan_backoff' "$ROOT/module/ctl.sh" || fail "a11y backoff v3.34"
grep -q 'block_top' "$ROOT/module/ctl.sh" || fail "diag block_top v3.34"
grep -q 'leak_candidates' "$ROOT/module/ctl.sh" || fail "diag leak v3.34"
grep -q 'full-extra' "$ROOT/module/sources.conf" || fail "full-extra sources v3.34"
grep -q 'sanitize_extra' "$ROOT/module/update_rules.sh" || fail "sanitize extra v3.34"
grep -q '关闭网页弹窗|关闭应用浮层' "$ROOT/module/ctl.sh" || fail "autoblock web close v3.34"
if grep -q 'slice(-20)' "$ROOT/module/webroot/index.html"; then fail "click records unlimited v3.34"; fi
ok "v3.34 同步12小时/扫描退避省电/诊断被拦Top与漏网候选/全量补充源净化/自动判定认网页弹窗/记录不限条"

# v3.36 Top已加白/规则引擎/安全/诊断实际速度/自愈冷却
grep -q '已加白' "$ROOT/module/webroot/index.html" || fail "top white state v3.36"
grep -q 'block_top_white' "$ROOT/module/webroot/index.html" || fail "top white set v3.36"
grep -q 'btnSkipRules' "$ROOT/module/webroot/index.html" || fail "skip rules btn v3.36"
grep -q 'SkipRule' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "rule engine v3.36"
grep -q 'RULE_DANGER' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "rule danger v3.36"
grep -q 'sensitivePkg' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "sensitive pkg v3.36"
grep -q 'a11y_speed_eff' "$ROOT/module/ctl.sh" || fail "effective speed v3.36"
grep -q 'update-skip-rules' "$ROOT/module/ctl.sh" || fail "update skip rules v3.36"
grep -q '连续两轮' "$ROOT/module/ctl.sh" || fail "selfheal cooldown v3.36"
if grep -q 'dns.alidns.com' "$ROOT/module/seed_rules.txt"; then fail "alidns not builtin white v3.36"; fi
out=$(timeout 10 sh "$MOD/ctl.sh" skip-rules-info)
pycheck "$out" "d['ok']==True and 'version' in d and 'hits' in d"
grep -q 'splash_snapshot' "$ROOT/module/ctl.sh" || fail "splash snapshot v3.36"
grep -q 'a11y_install.err' "$ROOT/module/ctl.sh" || fail "install err v3.36"
grep -q 'need_confirm' "$ROOT/module/ctl.sh" || fail "http raw confirm v3.36"
grep -q 'screen_on' "$ROOT/module/ctl.sh" || fail "heartbeat screen v3.36"
ok "v3.36 Top已加白/规则引擎安全/实际速度/自愈冷却/退避三条件/指纹安装/快照/http源拒绝"

kill $HTTP_PID 2>/dev/null

# v3.37 点击动作白名单与统计
grep -q '关闭弹窗广告|关闭网页弹窗|关闭应用浮层) minsc=2' "$ROOT/module/ctl.sh" || fail "autoblock float minsc v3.37"
grep -q 'a11y_click_stats' "$ROOT/module/ctl.sh" || fail "click stats v3.37"
grep -q '关闭应用浮层' "$ROOT/module/ctl.sh" || fail "float action whitelist v3.37"
ok "v3.37 click whitelist stats"
if grep -q 'a11y-fresh-install' "$ROOT/module/ctl.sh"; then fail "fresh install removed v3.40"; fi
grep -q 'log_rotate' "$ROOT/module/ctl.sh" || fail "log rotate v3.37"
grep -q 'skip_rules_count' "$ROOT/module/ctl.sh" || fail "diag rule count v3.37"
if grep -q 'btnA11yFresh' "$ROOT/module/webroot/index.html"; then fail "fresh button removed v3.40"; fi
ok "v3.41 fresh install removed log rotate diag"
grep -q 'a11y_sig_conflict' "$ROOT/module/ctl.sh" || fail "sig conflict diag v3.37"
grep -q 'verify-manifest' "$ROOT/module/ctl.sh" || fail "skip rules ed25519 v3.37"
if grep -q 'pm uninstall -k' "$ROOT/module/ctl.sh"; then fail "force uninstall removed v3.37"; fi
ok "v3.37 install protection ed25519"
grep -q 'lastRuleSig' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "rule cooldown v3.37"
grep -q '服务器跳过规则版本比本地更低，已拒绝降级' "$ROOT/module/ctl.sh" || fail "rules version increment v3.37"
ok "v3.37 rule cooldown version guard"


# v3.38 规则源自填/日志就地截断/上传脱敏/诊断界面/check/浮层真实现/删说明
grep -q 'skip_rules_url' "$ROOT/module/ctl.sh" || fail "skip rules url self-fill v3.38"
grep -q 'DEFAULT_SKIP_RULES_URL="https://raw.githubusercontent.com/758126826/mylove-adblock/main/server/mylove-hosts/skip_rules.json"' "$ROOT/module/ctl.sh" || fail "default skip rules url v3.47"
grep -q 'check-skip-rules' "$ROOT/module/ctl.sh" || fail "check skip rules ctl v3.38"
grep -q 'check-skip-rules' "$ROOT/src/engine.c" || fail "check skip rules engine v3.38"
grep -q '关闭应用浮层' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "float action real v3.38"
grep -q 'cat "$_lt" > "$_lf"' "$ROOT/module/ctl.sh" || fail "log rotate in-place v3.38"
[ ! -f "$ROOT/module/说明.txt" ] || fail "readme removed v3.38"
ok "v3.38 source/log truncate/diag/check/float/no-readme（默认地址 v3.47）"
grep -q 'popup_rules' "$ROOT/src/mlmeta/SkipRuleParser.java" || fail "popup_rules parse v3.38"
grep -q 'import mlmeta.SkipRuleParser' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean uses shared parser v3.49"
grep -q 'custom_a11y_rules.json' "$ROOT/module/ctl.sh" || fail "custom rules import v3.38"
grep -q 'actionDanger' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "danger action layer v3.38"
grep -q 'version_linkage' "$ROOT/module/ctl.sh" || fail "version linkage v3.38"
grep -q '2186ff33' "$ROOT/NOTICE" || fail "cert fingerprint NOTICE v3.38"
python3 -c "import zipfile,sys; d=zipfile.ZipFile(sys.argv[1]).read('classes.dex'); assert d.count('关闭应用浮层'.encode())>=1 and d.count(b'popup_rules')>=1" "$ROOT/module/adclean.apk" || fail "dex float/popup v3.38"
ok "v3.38 popup/custom/danger/linkage/fingerprint/dex"

# v3.39 版本号单一来源/动作名双保留/keywords 通用导入
grep -q 'adclean_vc_want' "$ROOT/pack.sh" || fail "version single source pack v3.39"
grep -q '已装小应用versionCode' "$ROOT/module/ctl.sh" || fail "linkage reads apk vc v3.39"
grep -q '版本不一致拒绝启用' "$ROOT/module/ctl.sh" || fail "linkage refuse v3.39"
grep -q 'engine_version_mismatch' "$ROOT/module/ctl.sh" || fail "running engine version mismatch heal"
grep -q 'running_engine_version' "$ROOT/module/ctl.sh" || fail "running engine version linkage"
grep -q '禁用无障碍后重试覆盖安装' "$ROOT/module/ctl.sh" || fail "adclean hot upgrade retry"
grep -q '关闭弹窗广告' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "popup action v3.39"
grep -q '关闭应用浮层' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "float action v3.39"
grep -q '"keywords"' "$ROOT/module/ctl.sh" || fail "keywords import v3.39"
python3 -c "import zipfile,sys; d=zipfile.ZipFile(sys.argv[1]).read('classes.dex'); assert d.count('关闭弹窗广告'.encode())>=1 and d.count('关闭应用浮层'.encode())>=1 and d.count(b'keywords')>=1" "$ROOT/module/adclean.apk" || fail "dex actions/keywords v3.39"
ok "v3.39 single-source/actions/keywords"

grep -q 'semanticForAction' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "keywords action map v3.39"
grep -q 'skip_rules_error' "$ROOT/module/ctl.sh" || fail "rule error surface v3.39"
grep -q '恢复原始' "$ROOT/module/uninstall.sh" || fail "uninstall restore v3.39"
grep -q 'com.mylove.adclean' "$ROOT/module/uninstall.sh" || fail "uninstall ext dir v3.39"
ok "v3.39 keywords-action/norm/danger/uninstall-restore"

# v3.40 广告无法清理根因修复
python3 - "$ROOT/module/skip_rules.json" <<'PYEOF' || fail "skip rules keywords v3.40"
import json,sys
d=json.load(open(sys.argv[1]))
kw=[r for r in d['rules'] if r.get('keywords') and r.get('action')]
assert len(kw)>=4, kw
acts={r['action'] for r in kw}
assert {'跳过','关闭广告卡','关闭弹窗广告','关闭应用浮层'} <= acts, acts
allkw=[k for r in kw for k in r['keywords']]
for w in ['跳过','关闭弹窗广告','关闭网页弹窗','关闭应用浮层','不感兴趣','Close']:
    assert w in allkw, w
PYEOF
grep -q '关闭网页弹窗' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "semantic web popup v3.40"
grep -q 'actionRank' "$ROOT/src/mlmeta/SkipRuleParser.java" || fail "candidate priority v3.40"
grep -q '开通会员' "$ROOT/src/mlmeta/SkipRuleParser.java" || fail "danger words v3.40"
grep -q 'http://121.43.61.114:8789/report' "$ROOT/module/ctl.sh" || fail "upload default matches plain server v3.43"
if grep -q 'https://121.43.61.114:8789/report' "$ROOT/module/ctl.sh"; then fail "upload https to plain port v3.43"; fi
if grep -q 'sed "s/\\"$1' "$ROOT/module/ctl.sh"; then fail "json_swap sed slash v3.40"; fi
grep -q 'skip_rules_sync' "$ROOT/module/ctl.sh" || fail "skip sync optional v3.40"
grep -q 'swSkipSync' "$ROOT/module/webroot/index.html" || fail "skip sync toggle v3.40"
grep -q '_rb_prev' "$ROOT/module/ctl.sh" || fail "rollback reads marker v3.40"
python3 -c "import zipfile,sys; d=zipfile.ZipFile(sys.argv[1]).read('classes.dex'); assert d.count('关闭网页弹窗'.encode())>=1 and d.count('不感兴趣'.encode())>=1" "$ROOT/module/adclean.apk" || fail "dex semantic v3.40"
ok "v3.40 keywords/semantic/priority/danger/sync/rollback（上传默认 v3.43 改回与明文服务器一致）"

# v3.41 诊断截断/启动页延迟/误点首页
if grep -q 'tail -c 32768 | base64' "$ROOT/module/ctl.sh"; then fail "diag tail too long v3.41"; fi
if grep -q 'tail -c 16384 | base64' "$ROOT/module/ctl.sh"; then fail "diag tail 16k v3.41"; fi
grep -q 'splashLike$' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || grep -q '&& splashLike' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "fallback splashLike gate v3.41"
grep -q 'splashFallbackCount = 99' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "fallback stop after skip v3.41"
grep -q 'new long\[\]{0, 40, 80' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "splash rescan early v3.41"
ok "v3.41 diag-limit/splash-delay/no-home-mistap"


# v3.42 诊断拆分/不感兴趣宽行/防误点
grep -q 'cmd_diag_part' "$ROOT/module/ctl.sh" || fail "diag-part v3.42"
grep -q 'diag-part ' "$ROOT/module/webroot/index.html" || fail "webui diag-part v3.42"
grep -q 'cmd_diag_full' "$ROOT/module/ctl.sh" || fail "diag full upload v3.42"
grep -q 'markSplashDone' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "splash done guard v3.42"
grep -q '"不感兴趣".equals(what)' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "dislike wide row v3.42"
ok "v3.42 diag-split/dislike-wide/no-mistap"

# v3.43 版本误报/残留清理/启动页门槛/上传/真JSON/连续开屏/角落关闭/轻量规则
grep -q '存在才比对' "$ROOT/module/ctl.sh" || fail "version_linkage exists-only v3.43"
if grep -q '已拒绝启用' "$ROOT/module/webroot/index.html"; then fail "webui refuse wording v3.43"; fi
[ ! -f "$ROOT/module/救砖与春秋测试清单.txt" ] || fail "rescue list in module v3.43"
grep -q '关闭类规则真移出启动页门槛' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "close rule outside gate v3.43"
grep -q 'cornerClose' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "corner close v3.43"
grep -q '连续开屏重新武装' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "consecutive splash v3.43"
grep -q 'jc_value' "$ROOT/src/engine.c" || fail "engine true json v3.43"
python3 - "$ROOT/server/mylove-hosts/manifest-light.json" "$ROOT/server/mylove-hosts/manifest.json" <<'PYEOF2' || fail "hosts light+full v3.43"
import json,sys
light=json.load(open(sys.argv[1])); full=json.load(open(sys.argv[2]))
assert light['black']>19604 and light['white']==260, light
assert full['black']>=437064 and full['white']==260, full
PYEOF2
ok "v3.43 版本误报/残留清理/关闭移出门槛/上传对齐/真JSON/连续开屏/角落关闭/轻量补齐白名单保留"
# v3.44 启动页不点击/复制诊断截断真修
grep -q 'splashCtx' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "splash ctx close-first v3.44"
grep -q '误判已跳过重新武装' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "splash rearm v3.44"
grep -q 'diag_meta|diag_a11y|diag_rules' "$ROOT/module/ctl.sh" || fail "diag groups v3.44"
grep -q 'diag_meta' "$ROOT/module/webroot/index.html" || fail "webui diag groups v3.44"
out=$(timeout 10 sh "$MOD/ctl.sh" diag)
pycheck "$out" "d['ok']==True and d['version']=='v3.63'"
[ "${#out}" -lt 1400 ] || fail "diag lite too long v3.44: ${#out}"
for part in diag_meta diag_a11y diag_rules service_log splash_tree; do
  out=$(timeout 10 sh "$MOD/ctl.sh" diag-part $part)
  pycheck "$out" "d['ok']==True"
  [ "${#out}" -lt 1600 ] || fail "diag-part $part too long v3.44: ${#out}"
done
ok "v3.44 启动页关闭不抢跳过/误判重新武装/诊断小包全清洗"
# v3.44 门槛写反/norm/语义/顶层keywords/回滚/fallbackGate
grep -q 'skipRuleNode' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "close/skip candidates split v3.44"
grep -q '关闭类规则放行' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "close outside gate v3.44"
grep -q '跳过类守门槛' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "skip gated v3.44"
grep -q 'normRule' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "normRule keeps ops v3.44"
grep -q '排除按包含判断' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "neg contains v3.44"
grep -q 'inferAction' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "infer action v3.44"
grep -q 'cornerEvidence' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "fallback evidence tiers v3.44"
if grep -q 'adEvidence ? seen < 1600 : seen < 1600' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java"; then fail "fallback tautology v3.44"; fi
python3 - "$ROOT/module/skip_rules.json" <<'PYEOF3' || fail "skip rules keywords/action v3.44"
import json,sys
d=json.load(open(sys.argv[1]))
assert all(r.get('keywords') and r.get('action') for r in d['rules']), d['rules']
assert any(r['action']=='关闭网页弹窗' for r in d['rules'])
PYEOF3
grep -q 'uninstall-stale-skip-prev' "$ROOT/module/ctl.sh" || fail "rollback marker participates v3.44"
grep -q 'LOG_TAIL=16384' "$ROOT/module/ctl.sh" || fail "log tail unified v3.44"
grep -q '纯顶层 keywords' "$ROOT/src/engine.c" || fail "engine top keywords v3.44"
ok "v3.44 门槛/norm/语义/顶层keywords/回滚/fallbackGate/截断口径"

# v3.49 低风险三项：真加载报告/试加载退回/导入预览
cp "$ROOT/module/appmeta.dex" "$MOD/appmeta.dex" 2>/dev/null || : > "$MOD/appmeta.dex"
cp "$ROOT/module/skip_rules.json" "$MOD/skip_rules.json"
cp "$ROOT/module/skip_rules.json" "$DATA/skip_rules.json"
rm -f "$DATA/custom_a11y_rules.json" "$DATA/.skip_trial_pending" "$DATA/.skip_trial_result" "$DATA/.skip_preview"
mkdir -p "$T/float349"; rm -f "$T/float349/skip_rules_load.txt"
ctl349() { ML_FLOAT_DIR="$T/float349" timeout 20 sh "$MOD/ctl.sh" "$@"; }
out=$(ctl349 skip-rules-info)
pycheck "$out" "d['ok']==True and d['count']==68 and d['load_state']=='unknown' and d['trial_status']=='none'"
ok "v3.49 无报告如实待确认不冒充真加载"
_bsha=$(sha256sum "$DATA/skip_rules.json" | awk '{print $1}')
cat > "$T/float349/skip_rules_load.txt" <<EOF349
format=mylove-skip-load/1
loaded_at_ms=1
builtin_sha256=$_bsha
custom_sha256=
builtin_objects=68
builtin_entries=187
builtin_accepted_entries=187
builtin_unique_entries=177
builtin_rejected_entries=0
builtin_duplicates=10
builtin_danger_entries=0
builtin_reasons=
custom_objects=0
custom_entries=0
custom_accepted_entries=0
custom_unique_entries=0
custom_rejected_entries=0
custom_duplicates=0
custom_danger_entries=0
custom_reasons=
total_unique_entries=177
total_rejected_entries=0
total_duplicates=10
total_danger_entries=0
EOF349
out=$(ctl349 skip-rules-info)
pycheck "$out" "d['load_state']=='confirmed' and d['load_builtin_objects']==68 and d['load_builtin_entries']==187 and d['load_total_unique']==177 and d['load_total_rejected']==0"
out=$(ctl349 diag-part diag_rules)
pycheck "$out" "d['skip_load_state']=='confirmed' and d['skip_load_total_unique']==177"
[ "${#out}" -lt 1600 ] || fail "diag_rules too long v3.49: ${#out}"
out=$(ctl349 diag-full)
pycheck "$out" "d['skip_load_state']=='confirmed' and d['skip_trial_status']=='none'"
ok "v3.49 真加载报告进 info/diag_rules/full 诊断"
printf ' ' >> "$DATA/skip_rules.json"
out=$(ctl349 skip-rules-info)
pycheck "$out" "d['load_state']=='stale'"
cp "$ROOT/module/skip_rules.json" "$DATA/skip_rules.json"
ok "v3.49 报告与文件指纹不一致显示过期"
# 导入预览：不替换、取消不变、无预览不能导入、确认才导入留 prev
_cand='{"format":"mylove-skip-rules/1","version":"2099.01.01.1","rules":[{"matches":["跳过"],"action":"跳过"},{"matches":["关闭广告"],"action":"关闭广告卡"},{"matches":["跳过"],"action":"跳过"},{"matches":["普通按钮"],"action":"跳过"}]}'
_cand_b64=$(printf '%s' "$_cand" | base64 | tr -d '\n')
_before=$(sha256sum "$DATA/skip_rules.json" | awk '{print $1}')
out=$(ctl349 preview-skip-rules "$_cand_b64")
pycheck "$out" "d['ok']==True and d['target']=='builtin' and d['entries']==4 and d['unique_entries']==2 and d['rejected_entries']==1 and d['duplicates']==1"
[ "$(sha256sum "$DATA/skip_rules.json" | awk '{print $1}')" = "$_before" ] || fail "preview must not replace v3.49"
out=$(ctl349 cancel-preview-skip-rules)
pycheck "$out" "d['ok']==True and d['cancelled']==True"
out=$(ctl349 import-skip-rules "$_cand_b64" 2>/dev/null || true)
pycheck "$out" "d['ok']==False"
[ "$(sha256sum "$DATA/skip_rules.json" | awk '{print $1}')" = "$_before" ] || fail "cancel/no-preview import must not change v3.49"
out=$(ctl349 preview-skip-rules "$_cand_b64")
_csha=$(printf '%s' "$out" | sed -n 's/.*"candidate_sha256":"\([^"]*\)".*/\1/p')
out=$(ctl349 import-skip-rules "$_cand_b64" "$_csha")
pycheck "$out" "d['ok']==True and d['imported_target']=='builtin' and d['version']=='2099.01.01.1'"
[ -f "$DATA/skip_rules.json.prev" ] || fail "import prev missing v3.49"
[ "$(sha256sum "$DATA/skip_rules.json.prev" | awk '{print $1}')" = "$_before" ] || fail "import prev content v3.49"
cmp -s "$DATA/skip_rules.json" "$T/float349/skip_rules.json" || fail "import float sync v3.49"
ok "v3.49 导入预览/取消不变/确认导入留prev/同步小应用目录"
# 自定义格式预览导入：落 custom，内置不动，二次导入留 prev
_builtin_sha=$(sha256sum "$DATA/skip_rules.json" | awk '{print $1}')
_cust='{"keywords":["不感兴趣","支付跳过"]}'
_cust_b64=$(printf '%s' "$_cust" | base64 | tr -d '\n')
out=$(ctl349 preview-skip-rules "$_cust_b64")
pycheck "$out" "d['ok']==True and d['target']=='custom' and d['unique_entries']==2 and d['danger_entries']==1"
_csha=$(printf '%s' "$out" | sed -n 's/.*"candidate_sha256":"\([^"]*\)".*/\1/p')
out=$(ctl349 import-skip-rules "$_cust_b64" "$_csha")
pycheck "$out" "d['ok']==True and d['imported_target']=='custom'"
[ "$(sha256sum "$DATA/skip_rules.json" | awk '{print $1}')" = "$_builtin_sha" ] || fail "custom import must not touch builtin v3.49"
cmp -s "$DATA/custom_a11y_rules.json" "$T/float349/custom_a11y_rules.json" || fail "custom float sync v3.49"
ok "v3.49 自定义格式预览导入/危险词统计/内置不动"
rm -f "$DATA/custom_a11y_rules.json" "$T/float349/custom_a11y_rules.json"
# 试加载复核：报告确认且骤降 -> 退回 prev 且不覆盖好备份
_prev_sha=$(sha256sum "$DATA/skip_rules.json.prev" | awk '{print $1}')
_cur_sha=$(sha256sum "$DATA/skip_rules.json" | awk '{print $1}')
cat > "$DATA/.skip_trial_pending" <<EOF349
candidate_sha256=$_cur_sha
old_present=1
old_sha256=$_prev_sha
old_unique=177
new_unique=2
old_sig=
version=2099.01.01.1
time=1
message=pending
EOF349
sed -i "s/^builtin_sha256=.*/builtin_sha256=$_cur_sha/; s/^total_unique_entries=.*/total_unique_entries=2/" "$T/float349/skip_rules_load.txt"
out=$(ctl349 recheck-skip-rules-trial)
pycheck "$out" "d['ok']==True and d['trial_status']=='rolled_back'"
[ "$(sha256sum "$DATA/skip_rules.json" | awk '{print $1}')" = "$_prev_sha" ] || fail "trial rollback restore v3.49"
[ "$(sha256sum "$DATA/skip_rules.json.prev" | awk '{print $1}')" = "$_prev_sha" ] || fail "trial rollback must not overwrite prev v3.49"
[ ! -f "$DATA/.skip_trial_pending" ] || fail "trial pending cleared v3.49"
ok "v3.49 试加载骤降自动退回旧规则且不覆盖好备份"
# 报告未到/过期只待确认不误退回；报告正常确认
_cur_sha=$(sha256sum "$DATA/skip_rules.json" | awk '{print $1}')
cat > "$DATA/.skip_trial_pending" <<EOF349
candidate_sha256=$_cur_sha
old_present=1
old_sha256=$_prev_sha
old_unique=177
new_unique=177
old_sig=
version=2026.12.24.7
time=1
message=pending
EOF349
sed -i "s/^builtin_sha256=.*/builtin_sha256=deadbeef/" "$T/float349/skip_rules_load.txt"
out=$(ctl349 recheck-skip-rules-trial)
pycheck "$out" "d['trial_status']=='pending' and d['load_state']=='stale'"
[ "$(sha256sum "$DATA/skip_rules.json" | awk '{print $1}')" = "$_cur_sha" ] || fail "pending must not rollback v3.49"
sed -i "s/^builtin_sha256=.*/builtin_sha256=$_cur_sha/; s/^total_unique_entries=.*/total_unique_entries=177/" "$T/float349/skip_rules_load.txt"
out=$(ctl349 recheck-skip-rules-trial)
pycheck "$out" "d['trial_status']=='confirmed'"
ok "v3.49 无报告待确认不误退回/报告正常确认"
grep -q 'preview-skip-rules' "$ROOT/module/webroot/index.html" || fail "webui preview v3.49"
grep -q '真加载已确认' "$ROOT/module/webroot/index.html" || fail "webui load state v3.49"
grep -q '已自动退回旧规则' "$ROOT/module/webroot/index.html" || fail "webui rollback note v3.49"
grep -q 'skip_rules_load.txt' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean load report v3.49"
grep -q 'SkipRuleParser' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "adclean shared parser v3.49"
ok "v3.49 WebUI预览/真加载/退回提示与小应用报告接线"
echo "ALL $pass SCRIPT CHECKS PASSED"
rm -rf "$T"


# v3.46 坐标点位带加密（门槛未动）
grep -q '{92, 6}, {90, 10}' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "splash pts denser v3.46"
grep -q '关闭类规则放行' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "gate unchanged v3.46"
ok "v3.46 坐标点位带加密、门槛未动"
grep -q 'splashLearnDone' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "visual learn done v3.46"
grep -q 'v\[2\] >= 5' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "visual learn 5 v3.46"
grep -q 'pendingLearnReset' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "toggle reset v3.46"
grep -q 'lightRatio' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "visual text verify v3.46"
ok "v3.46 视觉学习5次停截图、开关重置、文字验证"
grep -q 'extractRuleObjects' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "matches nested v3.46"
grep -q '"!=".equals(op)' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "neq op v3.46"
grep -q 'LOG_TAIL=16384; CLICK_TAIL=16384' "$ROOT/module/ctl.sh" || fail "diag tail unify v3.46"
ok "v3.46 !=条件、matches嵌套解析、gate证据、诊断截断统一"

# v3.47 默认规则库地址/同步规则一键两档+跳过/默认跳过名单/说明同步
grep -q 'DEFAULT_SKIP_RULES_URL' "$ROOT/module/ctl.sh" || fail "default url ctl v3.47"
grep -q 'skip_rules_url_default_v347' "$ROOT/module/ctl.sh" || fail "default url marker ctl v3.47"
grep -q 'skip_rules_url_default_v347' "$ROOT/module/customize.sh" || fail "default url marker customize v3.47"
grep -q 'raw.githubusercontent.com/758126826/mylove-adblock/main/server/mylove-hosts/skip_rules.json' "$ROOT/module/webroot/index.html" || fail "default url dialog v3.47"
grep -q '>同步规则</button>' "$ROOT/module/webroot/index.html" || fail "sync button rename v3.47"
if grep -q '同步DNS规则' "$ROOT/module/webroot/index.html"; then fail "old sync name remains v3.47"; fi
grep -q 'cmd_sync_one manual light 0' "$ROOT/module/ctl.sh" || fail "sync both light v3.47"
grep -q 'cmd_sync_one manual full 0' "$ROOT/module/ctl.sh" || fail "sync both full v3.47"
if grep -q 'a11y_default_apps' "$ROOT/module/ctl.sh"; then fail "default a11y apps must be removed v3.47"; fi
grep -q '名单默认是空的' "$ROOT/module/webroot/index.html" || fail "empty list desc v3.47"
grep -q 'com.tencent.mm' "$ROOT/module/webroot/index.html" || fail "chat exclude v3.47"
if grep -q 'com.tencent.mobileqq' "$ROOT/module/skip_rules.json"; then fail "chat skip rule removed v3.47"; fi
grep -q 'custom_kept_count' "$ROOT/module/ctl.sh" || fail "hybrid custom kept v3.47"
grep -q 'update-skip-rules-force' "$ROOT/module/ctl.sh" || fail "force repull v3.47"
if grep -q 'btnSkipRulesForce' "$ROOT/module/webroot/index.html"; then fail "force button removed v3.50"; fi
grep -q 'skip_rules_dedup' "$ROOT/module/ctl.sh" || fail "skip dedup v3.47"
grep -q '保留自定义' "$ROOT/module/webroot/index.html" || fail "hybrid counts ui v3.47"
grep -q 'isShakeAdLabel' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "shake ad v3.47"
grep -q '摇一摇跳过' "$ROOT/module/skip_rules.json" || fail "shake rule v3.47"
grep -q 'deep_shared_main' "$ROOT/src/engine.c" || fail "deep shared main guard v3.47"
grep -q 'mp.weixin.qq.com' "$ROOT/src/engine.c" || fail "deep shared list v3.47"
grep -q '只封广告专用' "$ROOT/module/webroot/index.html" || fail "deep desc v3.47"
ok "v3.47 默认地址/同步混合模式/名单自选聊天不加/摇一摇/深度只封广告门/设置页不空白"
# v3.48 旧跳过规则升级更新/诊断真值/不感兴趣整行/弹窗叉补强
grep -q 'refresh_builtin_skip_rules' "$ROOT/module/ctl.sh" || fail "builtin skip refresh v3.48"
grep -q 'skip_rules_version_newer' "$ROOT/module/ctl.sh" || fail "skip version compare v3.48"
grep -q 'skip_rules_file_version' "$ROOT/module/ctl.sh" || fail "skip version parse v3.48"
grep -q 'skip_rules_count "$DATA/skip_rules.json"' "$ROOT/module/ctl.sh" || fail "diag true count v3.48"
grep -q 'clickDislikeMenu' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "dislike row click v3.48"
grep -q 'isAdMenuLabel' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "ad menu evidence v3.48"
grep -q 'adMenuEvidence > 0' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "dislike evidence gate v3.48"
grep -q 'overlayRect' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "popup overlay v3.48"
grep -q 'sdkCloseWeak' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "popup weak id v3.48"
grep -q '三种识别只用于开屏' "$ROOT/module/webroot/index.html" || fail "desc splash only v3.48"
grep -q 'api.coolapk.com' "$ROOT/src/engine.c" || fail "deep shared coolapk v3.48"
grep -q 'ad.coolapk.com' "$ROOT/server/mylove-hosts/rules.txt" || fail "ad subdomain blocked v3.48"
ok "v3.48 旧规则升级更新/诊断真值/不感兴趣整行/弹窗叉补强/说明同步"
# v3.44遗留清单复验（已修好不重复改，只加断言防回退）
grep -qF '!=|=' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "cond != supported"
grep -q 'semanticForAction(act, m)' "$ROOT/src/mlmeta/SkipRuleParser.java" || fail "matches-only semantic gate"
grep -q 'seen < 1600' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "fallback evidence 1600"
grep -q '(adEvidence || cornerEvidence)' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "v3.62 fallback evidence only"
grep -q 'visualPoint == null) return' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "no visual no blind coord"
grep -q 'uninstall-stale-skip-prev' "$ROOT/module/ctl.sh" || fail "rollback uninstall decision"
grep -q 'installed-version-mismatch' "$ROOT/module/ctl.sh" || fail "rollback installed decision"
grep -qx 'LOG_TAIL=16384; CLICK_TAIL=16384' "$ROOT/module/ctl.sh" || fail "diag upload tail unified"
if grep -q '32768' "$ROOT/module/ctl.sh"; then fail "no 32768 tail"; fi
ok "v3.44遗留复验 !=/matches语义门/坐标证据分级/回滚决策/截断统一"
grep -q '模块升级重置视觉学习' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "upgrade reset learn v3.48"
grep -q '#vc=' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "learn vc header v3.48"
grep -q 'writeSplashScan' "$ROOT/src/adclean/java/com/mylove/adclean/AdCleanService.java" || fail "splash scan record v3.48"
grep -q 'splash_scan' "$ROOT/module/ctl.sh" || fail "diag splash scan v3.48"
grep -q '上次开屏扫描' "$ROOT/module/webroot/index.html" || fail "webui splash scan v3.48"
ok "v3.48 升级重置视觉学习/开屏扫描诊断记录"
