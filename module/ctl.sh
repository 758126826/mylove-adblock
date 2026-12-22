#!/system/bin/sh
# My Love 去广告控制接口：WebUI 与引擎的唯一接口，status 输出 JSON。
# 环境变量覆盖仅供本地测试：ML_MODDIR / ML_DATA / ML_IPTABLES / ML_IP6TABLES
case "$0" in */*) MODDIR="${0%/*}" ;; *) MODDIR="." ;; esac
MODDIR="${ML_MODDIR:-$MODDIR}"
DATA="${ML_DATA:-/data/adb/young_hosts}"
ENGINE="$MODDIR/young_hosts"
CHAIN="NET_DNS_Q"
IPT="${ML_IPTABLES:-iptables}"
IP6T="${ML_IP6TABLES:-ip6tables}"
PACKAGES_LIST="${ML_PACKAGES_LIST:-/data/system/packages.list}"
mkdir -p "$DATA" 2>/dev/null

# ---------- 并发锁（P1-8）：ctl 写操作与 update_rules 共用同一把锁 ----------
# status/get-*/check-domain/get-log 只读，不加锁。优先 flock，
# 无 flock 时用 mkdir 锁兜底（带 owner pid，死锁可回收）。
LOCK_JSON=1
lock_busy() {
    if [ "$LOCK_JSON" = "1" ]; then
        echo '{"ok":false,"error":"另一操作进行中，请稍后再试"}'
    else
        echo "busy: another operation in progress" >&2
    fi
    exit 1
}
lock_release() {
    if [ "${LOCK_MODE:-}" = "mkdir" ] && [ -n "${LOCKDIR:-}" ]; then
        owner=$(cat "$LOCKDIR/owner" 2>/dev/null)
        [ "$owner" = "$$" ] && rm -rf "$LOCKDIR"
    fi
}
lock_acquire() {
    [ "${ML_LOCK_HELD:-}" = "1" ] && return 0
    timeout_s="${ML_LOCK_TIMEOUT:-30}"
    case "$timeout_s" in ''|*[!0-9]*) timeout_s=30 ;; esac
    if command -v flock >/dev/null 2>&1; then
        if ( exec 9>>"$DATA/.lock" ) 2>/dev/null; then
            exec 9>>"$DATA/.lock"
            if flock -w "$timeout_s" 9 2>/dev/null; then
                LOCK_MODE=flock
                ML_LOCK_HELD=1; export ML_LOCK_HELD
                return 0
            fi
            # flock 存在但加锁失败/超时：直接报忙，不退到 mkdir 以免双锁竞态
            lock_busy
        fi
    fi
    LOCKDIR="$DATA/.lock.d"
    deadline=$(( $(date +%s) + timeout_s ))
    while :; do
        if mkdir "$LOCKDIR" 2>/dev/null; then
            echo $$ > "$LOCKDIR/owner" 2>/dev/null
            LOCK_MODE=mkdir
            ML_LOCK_HELD=1; export ML_LOCK_HELD
            trap 'lock_release' EXIT INT TERM
            return 0
        fi
        owner=$(cat "$LOCKDIR/owner" 2>/dev/null)
        case "$owner" in
            ''|*[!0-9]*) ;;
            *) kill -0 "$owner" 2>/dev/null || { rm -rf "$LOCKDIR"; continue; } ;;
        esac
        [ "$(date +%s)" -ge "$deadline" ] && lock_busy
        sleep 0.2 2>/dev/null || sleep 1
    done
}

# ---------- 配置读写与校验（P2-6：拼 JSON 前一律校验） ----------
trim() { printf '%s' "$1" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//'; }
cfg_get() {
    v=$(grep -E "^$1=" "$DATA/config.conf" 2>/dev/null | tail -n 1 | cut -d= -f2- | tr -d '\r')
    v=$(trim "$v")
    if [ -n "$v" ]; then printf '%s' "$v"; else printf '%s' "$2"; fi
}
cfg_set() {
    tmp="$DATA/config.conf.tmp.$$"
    grep -vE "^$1=" "$DATA/config.conf" 2>/dev/null > "$tmp"
    echo "$1=$2" >> "$tmp"
    mv -f "$tmp" "$DATA/config.conf"
    "$ENGINE" --fsync "$DATA/config.conf" "$DATA" 2>/dev/null
}
cfg_bool() { # key default -> 0|1
    v=$(cfg_get "$1" "$2")
    case "$v" in 0|1) echo "$v" ;; *) echo "$2" ;; esac
}
cfg_enum() { # key default allowed...
    key="$1"; def="$2"; shift 2
    v=$(cfg_get "$key" "$def")
    for a in "$@"; do [ "$v" = "$a" ] && { echo "$v"; return; }; done
    echo "$def"
}
bound_queue() {
    pid=$(daemon_pid)
    [ -n "$pid" ] || return 1
    v=$(state_raw queue)
    case "$v" in ''|*[!0-9]*) return 1 ;; esac
    [ "$v" -le 65535 ] || return 1
    echo "$v"
}
queue_num() {
    if bq=$(bound_queue); then echo "$bq"; return; fi
    v=$(cfg_get queue 42137)
    case "$v" in ''|*[!0-9]*) echo 42137; return ;; esac
    if [ "$v" -ge 0 ] && [ "$v" -le 65535 ]; then echo "$v"; else echo 42137; fi
}
json_escape() {
    printf '%s' "$1" | tr -d '\000-\010\013\014\016-\037\177' | sed 's/\\/\\\\/g; s/"/\\"/g; s/	/\\t/g'
}
# ---------- 引擎进程身份（P0-3：防 PID 复用误杀） ----------
daemon_pid() {
    pid=$(cat "$DATA/daemon.pid" 2>/dev/null | tr -d ' \r\n')
    case "$pid" in ''|*[!0-9]*|0|1) echo ""; return ;; esac
    kill -0 "$pid" 2>/dev/null || { echo ""; return; }
    if [ -r "/proc/$pid/cmdline" ]; then
        cmd=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null)
        case "$cmd" in *young_hosts*|*dns_guard*) echo "$pid"; return ;; esac
        comm=$(cat "/proc/$pid/comm" 2>/dev/null)
        case "$comm" in dns_guard|young_hosts*) echo "$pid"; return ;; esac
        echo ""; return
    fi
    # 无 /proc 可读时退回 kill -0（Android 正常有 /proc）
    echo "$pid"
}
# 包名 -> UID 列表（空格分隔），严格校验包名格式
resolve_uids() {
    file="$1"
    [ -f "$file" ] || return 0
    while IFS= read -r pkg || [ -n "$pkg" ]; do
        pkg=$(trim "$pkg")
        case "$pkg" in ''|'#'*) continue ;; esac
        if echo "$pkg" | grep -Eq '^[0-9]+$'; then echo "$pkg"; continue; fi
        echo "$pkg" | grep -Eq '^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$' || continue
        awk -v p="$pkg" '$1==p {print $2; exit}' "$PACKAGES_LIST" 2>/dev/null
    done < "$file"
}
# ---------- iptables：逐栈逐条校验（P1-4）、DoT 开关（P1-14） ----------
stack_active() {
    command -v "$1" >/dev/null 2>&1 || return 1
    "$1" -t mangle -C OUTPUT -j "$CHAIN" 2>/dev/null || return 1
    "$1" -t mangle -S "$CHAIN" 2>/dev/null | grep -q 'NFQUEUE'
}
ipt_remove() {
    rc=0
    for cmd in "$IPT" "$IP6T"; do
        command -v "$cmd" >/dev/null 2>&1 || continue
        i=0
        while "$cmd" -t mangle -C OUTPUT -j "$CHAIN" 2>/dev/null; do
            "$cmd" -t mangle -D OUTPUT -j "$CHAIN" 2>/dev/null || break
            i=$((i+1)); [ $i -ge 10 ] && break
        done
        "$cmd" -t mangle -F "$CHAIN" 2>/dev/null
        "$cmd" -t mangle -X "$CHAIN" 2>/dev/null
        if "$cmd" -t mangle -C OUTPUT -j "$CHAIN" 2>/dev/null; then rc=1; fi
    done
    return $rc
}
# rule_op op cmd proto dport uid target extra(已校验的固定字符串)
rule_op() {
    op="$1"; cmd="$2"; proto="$3"; dport="$4"; uid="$5"; target="$6"; extra="$7"
    set -- -t mangle "$op" "$CHAIN"
    [ -n "$proto" ] && set -- "$@" -p "$proto" --dport "$dport"
    [ -n "$uid" ] && set -- "$@" -m owner --uid-owner "$uid"
    # shellcheck disable=SC2086
    set -- "$@" -j "$target" $extra
    "$cmd" "$@" 2>/dev/null
}
add_rule() { # cmd proto dport uid target extra；下发后 -C 复查
    if rule_op -A "$@" && rule_op -C "$@"; then return 0; fi
    STACK_OK=0
    return 1
}
apply_stack() { # cmd -> 0 全条校验通过
    cmd="$1"
    command -v "$cmd" >/dev/null 2>&1 || return 1
    scope=$(cfg_enum scope global global apps)
    quic=$(cfg_bool block_quic 1)
    dot=$(cfg_bool block_dot 0)
    q=$(queue_num)
    nfq="--queue-num $q --queue-bypass"
    "$cmd" -t mangle -N "$CHAIN" 2>/dev/null || "$cmd" -t mangle -F "$CHAIN" 2>/dev/null || return 1
    STACK_OK=1
    if [ "$scope" = "apps" ]; then
        for uid in $(resolve_uids "$DATA/block_apps.txt"); do
            case "$uid" in ''|*[!0-9]*) continue ;; esac
            [ "$quic" = "1" ] && add_rule "$cmd" udp 443 "$uid" DROP ""
            if [ "$dot" = "1" ]; then
                add_rule "$cmd" udp 853 "$uid" DROP ""
                add_rule "$cmd" tcp 853 "$uid" DROP ""
            fi
            add_rule "$cmd" udp 53 "$uid" NFQUEUE "$nfq"
            add_rule "$cmd" tcp 53 "$uid" NFQUEUE "$nfq"
        done
    else
        for uid in $(resolve_uids "$DATA/allow_apps.txt"); do
            case "$uid" in ''|*[!0-9]*) continue ;; esac
            add_rule "$cmd" "" "" "$uid" RETURN ""
        done
        [ "$quic" = "1" ] && add_rule "$cmd" udp 443 "" DROP ""
        if [ "$dot" = "1" ]; then
            add_rule "$cmd" udp 853 "" DROP ""
            add_rule "$cmd" tcp 853 "" DROP ""
        fi
        add_rule "$cmd" udp 53 "" NFQUEUE "$nfq"
        add_rule "$cmd" tcp 53 "" NFQUEUE "$nfq"
    fi
    if ! "$cmd" -t mangle -C OUTPUT -j "$CHAIN" 2>/dev/null; then
        "$cmd" -t mangle -A OUTPUT -j "$CHAIN" 2>/dev/null || STACK_OK=0
    fi
    "$cmd" -t mangle -C OUTPUT -j "$CHAIN" 2>/dev/null || STACK_OK=0
    [ "$STACK_OK" = "1" ]
}
IPT4_OK=0; IPT6_OK=0
ipt_apply() {
    ipt_remove
    IPT4_OK=0; IPT6_OK=0
    apply_stack "$IPT" && IPT4_OK=1
    apply_stack "$IP6T" && IPT6_OK=1
    [ "$IPT4_OK" = "1" ] || [ "$IPT6_OK" = "1" ]
}
quic_dropped() { # P1-15：解析 iptables 计数器，失败为 0
    total=0
    for cmd in "$IPT" "$IP6T"; do
        command -v "$cmd" >/dev/null 2>&1 || continue
        n=$("$cmd" -t mangle -L "$CHAIN" -v -n -x 2>/dev/null | \
            awk '$3=="DROP" && /dpt:443/ {s+=$1} END {print s+0}')
        case "$n" in ''|*[!0-9]*) n=0 ;; esac
        total=$((total + n))
    done
    echo "$total"
}
count_black() {
    [ -f "$1" ] || { echo 0; return; }
    awk '/^[[:space:]]*([#!]|@@|$)/ {next} {n++} END {print n+0}' "$1" 2>/dev/null
}
count_white() {
    [ -f "$1" ] || { echo 0; return; }
    awk '/^[[:space:]]*@@/ {n++} END {print n+0}' "$1" 2>/dev/null
}
profile_get() { cfg_enum profile light light full; }
activate_profile() {
    case "$(profile_get)" in
        full) src="$DATA/rules_full.txt" ;;
        *)    src="$DATA/rules_light.txt" ;;
    esac
    [ -f "$src" ] || return 1
    cp -f "$src" "$DATA/rules.txt.tmp.$$" 2>/dev/null && mv -f "$DATA/rules.txt.tmp.$$" "$DATA/rules.txt" || return 1
    "$ENGINE" --fsync "$DATA/rules.txt" "$DATA" 2>/dev/null; return 0
}
ensure_key() { grep -qE "^$1=" "$DATA/config.conf" 2>/dev/null || echo "$1=$2" >> "$DATA/config.conf"; }
ensure_defaults_inner() {
    fresh=0
    if [ ! -f "$DATA/config.conf" ]; then
        fresh=1
        printf 'scope=global\nblock_quic=1\nlog=0\nresponse=zero\nqueue=42137\nprofile=light\nwifi_only=1\nblock_dot=0\ntcp_strict=0\n' > "$DATA/config.conf"
    fi
    if [ -f "$MODDIR/seed_rules.txt" ]; then
        cmp -s "$MODDIR/seed_rules.txt" "$DATA/rules_light.txt" 2>/dev/null || \
            cp -f "$MODDIR/seed_rules.txt" "$DATA/rules_light.txt" 2>/dev/null
    fi
    if [ ! -f "$DATA/rules_full.txt" ]; then
        if [ -f "$DATA/rules.txt" ]; then cp -f "$DATA/rules.txt" "$DATA/rules_full.txt" 2>/dev/null
        else cp -f "$MODDIR/seed_rules.txt" "$DATA/rules_full.txt" 2>/dev/null; fi
    fi
    if [ "$fresh" = "0" ] && ! grep -qE '^profile=' "$DATA/config.conf" 2>/dev/null; then
        n=$(count_black "$DATA/rules_full.txt"); case "$n" in ''|*[!0-9]*) n=0 ;; esac
        if [ "$n" -gt 20000 ]; then echo 'profile=full' >> "$DATA/config.conf"
        else echo 'profile=light' >> "$DATA/config.conf"; fi
    fi
    ensure_key scope global
    ensure_key block_quic 1
    ensure_key log 0
    ensure_key response zero
    ensure_key queue 42137
    ensure_key wifi_only 1
    ensure_key block_dot 0
    ensure_key tcp_strict 0
    [ -f "$DATA/rules.txt" ] || activate_profile
    [ -f "$DATA/custom_rules.txt" ] || printf '# 自定义规则：一行一个域名，@@ 开头为白名单，也支持 hosts 格式\n' > "$DATA/custom_rules.txt"
    [ -f "$DATA/allow_apps.txt" ] || : > "$DATA/allow_apps.txt"
    [ -f "$DATA/block_apps.txt" ] || : > "$DATA/block_apps.txt"
    [ -f "$DATA/sources.conf" ] || cp -f "$MODDIR/sources.conf" "$DATA/sources.conf" 2>/dev/null
}
ensure_defaults() {
    if [ "${ML_LOCK_HELD:-}" = "1" ]; then ensure_defaults_inner; return; fi
    if [ -f "$DATA/config.conf" ] && [ -f "$DATA/rules_light.txt" ] && [ -f "$DATA/rules.txt" ]; then
        ensure_defaults_inner; return
    fi
    lock_acquire; ensure_defaults_inner
}
state_raw() {
    grep -E "^$1=" "$DATA/runtime.state" 2>/dev/null | tail -n 1 | cut -d= -f2- | tr -d '\r\000-\010\013\014\016-\037\177' | head -c 512
}
state_get() { # 非负整数，损坏回退默认值
    v=$(state_raw "$1")
    case "$v" in ''|*[!0-9]*) echo "$2" ;; *) echo "$v" ;; esac
}
stats_get() {
    v=$(grep -E "^$1=" "$DATA/rules_stats.txt" 2>/dev/null | tail -n 1 | cut -d= -f2- | tr -d '\r')
    case "$v" in ''|*[!0-9]*) echo 0 ;; *) echo "$v" ;; esac
}
is_wifi() {
    case "${ML_WIFI:-}" in 1) return 0 ;; 0) return 1 ;; esac
    dumpsys connectivity 2>/dev/null | grep -qi 'WIFI.*CONNECTED' && return 0
    cmd wifi status 2>/dev/null | grep -qi 'connected to' && return 0
    ip -o addr show wlan0 2>/dev/null | grep -q ' inet ' && return 0
    return 1
}
sleep_tick() { sleep 0.1 2>/dev/null || sleep 1; }
bool_json() { if [ "$1" = "1" ]; then echo true; else echo false; fi; }

cmd_sync() {
    ensure_defaults
    out=$(ML_LOCK_HELD=1 sh "$MODDIR/update_rules.sh" 2>&1)
    rc=$?
    if [ $rc -ne 0 ]; then
        echo '{"ok":false,"error":"规则更新失败，已保留旧规则"}'; return 1
    fi
    changed=true
    case "$out" in *NOCHANGE*) changed=false ;; esac
    if [ "$changed" = "true" ] && [ "$(profile_get)" = "full" ]; then
        activate_profile
        if ! cmd_reload >/dev/null; then
            echo '{"ok":false,"error":"规则已更新但重载失败"}'; return 1
        fi
    fi
    printf '{"ok":true,"changed":%s}\n' "$changed"
}
cmd_status() {
    ensure_defaults
    pid=$(daemon_pid)
    running=false; [ -n "$pid" ] && running=true
    # P1-12：先 SIGUSR1 触发引擎写最新状态，再读
    if [ -n "$pid" ]; then
        before=$(stat -c %Y "$DATA/runtime.state" 2>/dev/null || echo 0)
        kill -USR1 "$pid" 2>/dev/null
        i=0; while [ $i -lt 10 ]; do
            sleep_tick; i=$((i+1))
            after=$(stat -c %Y "$DATA/runtime.state" 2>/dev/null || echo 0)
            [ "$after" != "$before" ] && break
        done
        pid=$(daemon_pid)
        [ -n "$pid" ] || running=false
    fi
    profile=$(profile_get)
    light_black=$(count_black "$DATA/rules_light.txt")
    full_black=$(count_black "$DATA/rules_full.txt")
    if [ -n "$pid" ] && [ -f "$DATA/runtime.state" ]; then
        black=$(state_get black 0); white=$(state_get white 0)
    else
        # 引擎未运行时按当前档位文件实数，黑白分开数（不再冒充）
        if [ "$profile" = "full" ]; then pf="$DATA/rules_full.txt"; else pf="$DATA/rules_light.txt"; fi
        black=$(( $(count_black "$pf") + $(count_black "$DATA/custom_rules.txt") ))
        white=$(( $(count_white "$pf") + $(count_white "$DATA/custom_rules.txt") ))
    fi
    allow_count=$(grep -c . "$DATA/allow_apps.txt" 2>/dev/null); case "$allow_count" in ''|*[!0-9]*) allow_count=0 ;; esac
    block_count=$(grep -c . "$DATA/block_apps.txt" 2>/dev/null); case "$block_count" in ''|*[!0-9]*) block_count=0 ;; esac
    version=$(grep -E '^version=' "$MODDIR/module.prop" 2>/dev/null | head -n 1 | cut -d= -f2- | tr -d '\r')
    version=$(trim "$version")
    echo "$version" | grep -Eq '^v[0-9]+(\.[0-9]+)*$' || version="unknown"
    ready=false
    if [ -n "$pid" ] && [ -f "$DATA/daemon.ready" ]; then
        rpid=$(cat "$DATA/daemon.ready" 2>/dev/null | tr -d ' \r\n')
        case "$rpid" in ''|*[!0-9]*) ready=true ;; *) [ "$rpid" = "$pid" ] && ready=true ;; esac
    fi
    ipv4_active=false; stack_active "$IPT" && ipv4_active=true
    ipv6_active=false; stack_active "$IP6T" && ipv6_active=true
    forge_ok=false; forge4=false; forge6=false; load_error=0; load_error_msg=""; top=""
    if [ -n "$pid" ]; then
        [ "$(state_raw forge_ok)" = "1" ] && forge_ok=true
        [ "$(state_raw forge4)" = "1" ] && forge4=true
        [ "$(state_raw forge6)" = "1" ] && forge6=true
        le=$(state_raw load_error)
        case "$le" in
            ''|0) load_error=0 ;;
            *[!0-9]*) load_error=1; load_error_msg="$le" ;;
            *) load_error="$le" ;;
        esac
        top=$(state_raw top)
    fi
    printf '{"running":%s,"pid":%s,"version":"%s","ready":%s,"ipv4_active":%s,"ipv6_active":%s,"quic_dropped":%s,"black":%s,"white":%s,"queries":%s,"blocked":%s,"allowed":%s,"errors":%s,"enobufs":%s,"verdict_errors":%s,"forge_ok":%s,"forge4":%s,"forge6":%s,"load_error":%s,"load_error_msg":"%s","top":"%s","scope":"%s","block_quic":%s,"block_dot":%s,"tcp_strict":%s,"log":%s,"response":"%s","updated":%s,"profile":"%s","light_black":%s,"full_black":%s,"allow_count":%s,"block_count":%s,"wifi_only":%s,"package_bytes":%s}\n' \
        "$running" "${pid:-0}" "$(json_escape "$version")" "$ready" \
        "$ipv4_active" "$ipv6_active" "$(quic_dropped)" "$black" "$white" \
        "$(state_get queries 0)" "$(state_get blocked 0)" "$(state_get allowed 0)" "$(state_get errors 0)" \
        "$(state_get enobufs 0)" "$(state_get verdict_errors 0)" "$forge_ok" "$forge4" "$forge6" "$load_error" \
        "$(json_escape "$load_error_msg")" "$(json_escape "$top")" \
        "$(cfg_enum scope global global apps)" "$(cfg_bool block_quic 1)" \
        "$(cfg_bool block_dot 0)" "$(cfg_bool tcp_strict 0)" "$(cfg_bool log 0)" \
        "$(cfg_enum response zero zero nxdomain)" "$(stats_get updated)" "$profile" \
        "$light_black" "$full_black" "$allow_count" "$block_count" \
        "$(cfg_bool wifi_only 1)" "$(stats_get package_bytes)"
}
cmd_start() {
    ensure_defaults
    chmod 755 "$ENGINE" 2>/dev/null
    pid=$(daemon_pid)
    started_here=0
    if [ -z "$pid" ]; then
        rm -f "$DATA/daemon.ready"
        # 9>&-：守护进程不能继承 flock 的 fd，否则锁永不释放
        "$ENGINE" --daemon --data-dir "$DATA" --daemonize 9>&- 2>/dev/null
        started_here=1
    fi
    # P1-9：等 daemon.ready 才算启动成功，超时明确失败并清理 iptables
    timeout_s="${ML_READY_TIMEOUT:-8}"
    case "$timeout_s" in ''|*[!0-9]*) timeout_s=8 ;; esac
    deadline=$(( $(date +%s) + timeout_s ))
    ready=0
    while :; do
        pid=$(daemon_pid)
        if [ -n "$pid" ] && [ -f "$DATA/daemon.ready" ]; then
            rpid=$(cat "$DATA/daemon.ready" 2>/dev/null | tr -d ' \r\n')
            case "$rpid" in ''|*[!0-9]*) ready=1 ;; *) [ "$rpid" = "$pid" ] && ready=1 ;; esac
            [ "$ready" = "1" ] && break
        fi
        [ "$(date +%s)" -ge "$deadline" ] && break
        sleep_tick
    done
    if [ "$ready" != "1" ]; then
        ipt_remove
        if [ "$started_here" = "1" ] && [ -n "$pid" ]; then
            kill "$pid" 2>/dev/null
        fi
        echo '{"ok":false,"ready":false,"error":"引擎启动未就绪，已清理拦截规则"}'
        return 1
    fi
    if ipt_apply; then
        printf '{"ok":true,"ready":true,"ipv4_active":%s,"ipv6_active":%s}\n' \
            "$(bool_json "$IPT4_OK")" "$(bool_json "$IPT6_OK")"
    else
        echo '{"ok":false,"ready":true,"ipv4_active":false,"ipv6_active":false,"error":"iptables 规则下发失败，引擎已运行但未拦截"}'
        return 1
    fi
}
cmd_stop() {
    ipt_remove
    pid=$(daemon_pid)
    if [ -n "$pid" ]; then
        kill "$pid" 2>/dev/null
        timeout_s="${ML_STOP_TIMEOUT:-5}"
        case "$timeout_s" in ''|*[!0-9]*) timeout_s=5 ;; esac
        deadline=$(( $(date +%s) + timeout_s ))
        while [ -n "$(daemon_pid)" ]; do
            [ "$(date +%s)" -ge "$deadline" ] && break
            sleep_tick
        done
        if [ -n "$(daemon_pid)" ]; then
            kill -9 "$(daemon_pid)" 2>/dev/null
            deadline=$(( $(date +%s) + 2 ))
            while [ -n "$(daemon_pid)" ]; do
                [ "$(date +%s)" -ge "$deadline" ] && break
                sleep_tick
            done
        fi
        if [ -n "$(daemon_pid)" ]; then
            echo '{"ok":false,"error":"引擎未能退出"}'; return 1
        fi
    fi
    rm -f "$DATA/daemon.ready" "$DATA/daemon.pid"
    # 复查链已清
    if ! ipt_remove; then
        echo '{"ok":false,"error":"iptables 链未能清除"}'; return 1
    fi
    echo '{"ok":true}'
}
cmd_reload() {
    ensure_defaults
    pid=$(daemon_pid)
    if [ -z "$pid" ]; then
        # 引擎未运行：只保存配置并清链，启动时再下发（避免停用时仍丢 QUIC/DoT）
        ipt_remove
        echo '{"ok":true,"running":false}'
        return 0
    fi
    cfgq=$(cfg_get queue 42137); case "$cfgq" in ''|*[!0-9]*) cfgq=42137 ;; esac
    bq=$(state_raw queue); case "$bq" in ''|*[!0-9]*) bq="$cfgq" ;; esac
    if [ "$cfgq" != "$bq" ]; then
        cmd_stop >/dev/null || { echo '{"ok":false,"error":"队列变更重启失败"}'; return 1; }
        cmd_start; return $?
    fi
    kill -HUP "$pid" 2>/dev/null || { echo '{"ok":false,"error":"重载信号发送失败"}'; return 1; }
    if ipt_apply; then
        printf '{"ok":true,"running":true,"ipv4_active":%s,"ipv6_active":%s}\n' \
            "$(bool_json "$IPT4_OK")" "$(bool_json "$IPT6_OK")"
    else
        echo '{"ok":false,"running":true,"ipv4_active":false,"ipv6_active":false,"error":"iptables 规则下发失败"}'
        return 1
    fi
}
validate_rules_file() {
    awk '
        /^[[:space:]]*$/ {next}
        /^[[:space:]]*[#!]/ {next}
        {
            line=$0
            sub(/^[[:space:]]+/, "", line); sub(/[[:space:]]+$/, "", line)
            if (line ~ /^(0\.0\.0\.0|127\.0\.0\.1|::1?)[[:space:]]+[A-Za-z0-9._-]+([[:space:]]+[A-Za-z0-9._-]+)*([[:space:]]+#.*)?$/) next
            sub(/^@@/, "", line); sub(/^\|\|/, "", line)
            sub(/[\^$].*$/, "", line)
            if (line ~ /^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)+\.?$/) next
            bad++
        }
        END { print bad+0 }
    ' "$1"
}
# P2-5：base64 解码并限大小（解码后 ≤96KB；shell 参数单串上限约128KB，
# base64 后约 128KB，再大 WebUI 也传不进来）
decode_limited() { # b64 outfile
    [ "${#1}" -gt 131072 ] && return 2
    printf '%s' "$1" | base64 -d > "$2" 2>/dev/null || return 1
    size=$(wc -c < "$2" | tr -d ' ')
    case "$size" in ''|*[!0-9]*) return 1 ;; esac
    [ "$size" -gt 98304 ] && return 2
    return 0
}
valid_domain() {
    d="$1"
    [ "${#d}" -ge 3 ] && [ "${#d}" -le 253 ] || return 1
    echo "$d" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+\.?$'
}
cmd_check_domain() {
    ensure_defaults
    dom=$(printf '%s' "$1" | tr 'A-Z' 'a-z')
    dom="${dom%.}"
    if ! valid_domain "$dom"; then
        printf '{"ok":false,"domain":"%s","result":"invalid","matched":""}\n' "$(json_escape "$1")"
        return 1
    fi
    out=$("$ENGINE" --check-domain "$dom" --data-dir "$DATA" 2>/dev/null)
    rc=$?
    first=$(printf '%s' "$out" | head -n 1)
    result=$(printf '%s' "$first" | awk '{print $1}' | cut -d: -f1)
    matched=$(printf '%s\n' "$out" | sed -n 's/^matched=//p' | head -n 1)
    [ -z "$matched" ] && matched=$(printf '%s' "$first" | awk '{print $2}')
    case "$rc" in
        0) result=block ;;
        3) result=allow ;;
        2) printf '{"ok":false,"domain":"%s","result":"invalid","matched":""}\n' "$(json_escape "$dom")"; return 1 ;;
        *) printf '{"ok":false,"domain":"%s","result":"error","matched":""}\n' "$(json_escape "$dom")"; return 1 ;;
    esac
    case "$matched" in *[!A-Za-z0-9._@-]*) matched="" ;; esac
    printf '{"ok":true,"domain":"%s","result":"%s","matched":"%s"}\n' \
        "$(json_escape "$dom")" "$result" "$(json_escape "$matched")"
}
cmd_get_log() {
    logf="$DATA/dns.log"
    if [ ! -f "$logf" ]; then
        echo '{"ok":true,"log":"","truncated":false}'; return 0
    fi
    total=$(wc -c < "$logf" | tr -d ' ')
    case "$total" in ''|*[!0-9]*) total=0 ;; esac
    truncated=false; [ "$total" -gt 65536 ] && truncated=true
    b64=$(tail -c 65536 "$logf" 2>/dev/null | base64 | tr -d '\n')
    printf '{"ok":true,"log":"%s","truncated":%s}\n' "$b64" "$truncated"
}

# 只读命令不加锁，写命令串行化
case "$1" in
    status|get-apps|get-custom|get-sources|check-domain|get-log) ;;
    *) lock_acquire ;;
esac

case "$1" in
    status) cmd_status ;;
    start) cmd_start ;;
    stop) cmd_stop ;;
    reload) cmd_reload ;;
    sync) cmd_sync ;;
    sync-auto)
        ensure_defaults
        if [ "$(cfg_bool wifi_only 1)" = "1" ] && ! is_wifi; then
            echo '{"ok":true,"skipped":"wifi"}'; exit 0
        fi
        updated=$(stats_get updated)
        now="${ML_NOW:-$(date +%s)}"
        case "$now" in ''|*[!0-9]*) now=$(date +%s) ;; esac
        if [ "$updated" -gt 0 ] && [ $((now - updated)) -lt 86400 ]; then
            echo '{"ok":true,"skipped":"recent"}'; exit 0
        fi
        cmd_sync
        ;;
    set-wifi-only)
        case "$2" in 0|1) ensure_defaults; cfg_set wifi_only "$2"; echo '{"ok":true}' ;; *) echo '{"ok":false}'; exit 1 ;; esac
        ;;
    set-profile)
        ensure_defaults
        case "$2" in
            light|full) ensure_defaults; oldp=$(profile_get); cfg_set profile "$2"; if ! activate_profile; then cfg_set profile "$oldp"; echo '{"ok":false,"error":"档位规则文件缺失"}'; exit 1; fi; cmd_reload ;;
            *) echo '{"ok":false,"error":"bad profile"}'; exit 1 ;;
        esac
        ;;
    set-scope)
        case "$2" in global|apps) ensure_defaults; cfg_set scope "$2"; cmd_reload ;; *) echo '{"ok":false,"error":"bad scope"}'; exit 1 ;; esac
        ;;
    set-quic)
        case "$2" in 0|1) ensure_defaults; cfg_set block_quic "$2"; cmd_reload ;; *) echo '{"ok":false}'; exit 1 ;; esac
        ;;
    set-dot)
        case "$2" in 0|1) ensure_defaults; cfg_set block_dot "$2"; cmd_reload ;; *) echo '{"ok":false}'; exit 1 ;; esac
        ;;
    set-tcp-strict)
        case "$2" in 0|1) ensure_defaults; cfg_set tcp_strict "$2"; cmd_reload ;; *) echo '{"ok":false}'; exit 1 ;; esac
        ;;
    set-log)
        case "$2" in 0|1) ensure_defaults; cfg_set log "$2"; cmd_reload ;; *) echo '{"ok":false}'; exit 1 ;; esac
        ;;
    set-response)
        case "$2" in zero|nxdomain) ensure_defaults; cfg_set response "$2"; cmd_reload ;; *) echo '{"ok":false}'; exit 1 ;; esac
        ;;
    check-domain) cmd_check_domain "$2" ;;
    get-log) cmd_get_log ;;
    clear-log) rm -f "$DATA/dns.log" "$DATA/dns.log.1" "$DATA/dns.log.2"; echo '{"ok":true}' ;;
    get-apps)
        ensure_defaults
        # 全量应用（含系统应用）+ system 标记；pm 失败退回 packages.list
        pkgs=""; user_pkgs=""; have_user=0
        if command -v pm >/dev/null 2>&1; then
            pkgs=$(pm list packages 2>/dev/null | sed -n 's/^package://p' | tr -d '\r')
            user_pkgs=$(pm list packages -3 2>/dev/null | sed -n 's/^package://p' | tr -d '\r')
            [ -n "$user_pkgs" ] && have_user=1
        fi
        if [ -z "$pkgs" ]; then
            pkgs=$(awk '{print $1}' "$PACKAGES_LIST" 2>/dev/null)
            have_user=0
        fi
        user_list=$(printf '%s' "$user_pkgs" | tr '\n' ' ')
        allow=$(tr '\n' ' ' < "$DATA/allow_apps.txt" 2>/dev/null)
        block=$(tr '\n' ' ' < "$DATA/block_apps.txt" 2>/dev/null)
        printf '{"apps":['
        first=1; seen=" "
        for p in $pkgs; do
            echo "$p" | grep -Eq '^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$' || continue
            case "$seen" in *" $p "*) continue ;; esac
            seen="$seen$p "
            a=false; b=false; sys=false
            case " $allow " in *" $p "*) a=true ;; esac
            case " $block " in *" $p "*) b=true ;; esac
            if [ "$have_user" = "1" ]; then
                case " $user_list " in *" $p "*) sys=false ;; *) sys=true ;; esac
            fi
            [ $first = 1 ] || printf ','
            first=0
            printf '{"pkg":"%s","allow":%s,"block":%s,"system":%s}' "$(json_escape "$p")" "$a" "$b" "$sys"
        done
        printf ']}\n'
        ;;
    set-apps)
        ensure_defaults
        case "$2" in allow) target="$DATA/allow_apps.txt" ;; block) target="$DATA/block_apps.txt" ;; *) echo '{"ok":false}'; exit 1 ;; esac
        tmp="$DATA/apps.tmp.$$"
        decode_limited "$3" "$tmp"; rc=$?
        if [ $rc -ne 0 ]; then rm -f "$tmp"; echo '{"ok":false,"error":"内容过大或解码失败"}'; exit 1; fi
        bad=$(grep -vE '^([A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+)?$' "$tmp" | grep -c .)
        if [ "$bad" != "0" ]; then rm -f "$tmp"; echo '{"ok":false,"error":"包名格式错误"}'; exit 1; fi
        grep -E '^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$' "$tmp" | sort -u > "$target.tmp" || true
        mv -f "$target.tmp" "$target"; rm -f "$tmp"
        cmd_reload
        ;;
    get-custom)
        ensure_defaults
        printf '{"custom":"%s"}\n' "$(base64 < "$DATA/custom_rules.txt" | tr -d '\n')"
        ;;
    set-custom)
        ensure_defaults
        tmp="$DATA/custom.tmp.$$"
        decode_limited "$2" "$tmp"; rc=$?
        if [ $rc -ne 0 ]; then rm -f "$tmp"; echo '{"ok":false,"error":"内容过大（上限96KB）或解码失败"}'; exit 1; fi
        bad=$(validate_rules_file "$tmp")
        if [ "$bad" != "0" ]; then rm -f "$tmp"; printf '{"ok":false,"error":"有 %s 行格式错误，未保存"}\n' "$bad"; exit 1; fi
        cp -f "$DATA/custom_rules.txt" "$DATA/custom_rules.txt.bak" 2>/dev/null
        mv -f "$tmp" "$DATA/custom_rules.txt"
        cmd_reload
        ;;
    get-sources)
        ensure_defaults
        printf '{"sources":"%s"}\n' "$(base64 < "$DATA/sources.conf" | tr -d '\n')"
        ;;
    set-sources)
        ensure_defaults
        tmp="$DATA/sources.tmp.$$"
        decode_limited "$2" "$tmp"; rc=$?
        if [ $rc -ne 0 ]; then rm -f "$tmp"; echo '{"ok":false,"error":"内容过大（上限96KB）或解码失败"}'; exit 1; fi
        bad=$(grep -vE '^([[:space:]]*#.*|[[:space:]]*|[A-Za-z0-9_-]+\|(https?|file)://[^|[:space:]]+\|(manifest|raw))$' "$tmp" | grep -c .)
        if [ "$bad" != "0" ]; then rm -f "$tmp"; printf '{"ok":false,"error":"有 %s 行格式错误，未保存"}\n' "$bad"; exit 1; fi
        mv -f "$tmp" "$DATA/sources.conf"
        echo '{"ok":true}'
        ;;
    *) echo '{"ok":false,"error":"unknown command"}'; exit 1 ;;
esac
