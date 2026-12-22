#!/system/bin/sh
# My Love 去广告控制接口：WebUI 与引擎的唯一接口，status 输出 JSON。
# 环境变量覆盖仅供本地测试：YH_MODDIR / YH_DATA / YH_IPTABLES / YH_IP6TABLES
case "$0" in */*) MODDIR="${0%/*}" ;; *) MODDIR="." ;; esac
MODDIR="${YH_MODDIR:-$MODDIR}"
DATA="${YH_DATA:-/data/adb/young_hosts}"
ENGINE="$MODDIR/young_hosts"
CHAIN="NET_DNS_Q"
IPT="${YH_IPTABLES:-iptables}"
IP6T="${YH_IP6TABLES:-ip6tables}"
mkdir -p "$DATA" 2>/dev/null

cfg_get() {
    v=$(grep -E "^$1=" "$DATA/config.conf" 2>/dev/null | tail -n 1 | cut -d= -f2)
    if [ -n "$v" ]; then echo "$v"; else echo "$2"; fi
}
cfg_set() {
    tmp="$DATA/config.conf.tmp.$$"
    grep -vE "^$1=" "$DATA/config.conf" 2>/dev/null > "$tmp"
    echo "$1=$2" >> "$tmp"
    mv -f "$tmp" "$DATA/config.conf"
}
queue_num() { cfg_get queue 42137; }
daemon_pid() {
    pid=$(cat "$DATA/daemon.pid" 2>/dev/null)
    case "$pid" in ''|*[!0-9]*) echo ""; return ;; esac
    if kill -0 "$pid" 2>/dev/null; then echo "$pid"; else echo ""; fi
}
# 包名 -> UID 列表（空格分隔），严格校验包名格式
resolve_uids() {
    file="$1"
    [ -f "$file" ] || return 0
    while IFS= read -r pkg || [ -n "$pkg" ]; do
        case "$pkg" in ''|'#'*) continue ;; esac
        if echo "$pkg" | grep -Eq '^[0-9]+$'; then echo "$pkg"; continue; fi
        echo "$pkg" | grep -Eq '^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$' || continue
        awk -v p="$pkg" '$1==p {print $2; exit}' /data/system/packages.list 2>/dev/null
    done < "$file"
}
ipt_remove() {
    for cmd in "$IPT" "$IP6T"; do
        command -v "$cmd" >/dev/null 2>&1 || continue
        while "$cmd" -t mangle -C OUTPUT -j "$CHAIN" 2>/dev/null; do
            "$cmd" -t mangle -D OUTPUT -j "$CHAIN" 2>/dev/null || break
        done
        "$cmd" -t mangle -F "$CHAIN" 2>/dev/null
        "$cmd" -t mangle -X "$CHAIN" 2>/dev/null
    done
    return 0
}
ipt_apply() {
    scope=$(cfg_get scope global)
    quic=$(cfg_get block_quic 1)
    q=$(queue_num)
    ipt_remove
    ok=0
    for cmd in "$IPT" "$IP6T"; do
        command -v "$cmd" >/dev/null 2>&1 || continue
        "$cmd" -t mangle -N "$CHAIN" 2>/dev/null || continue
        if [ "$scope" = "apps" ]; then
            for uid in $(resolve_uids "$DATA/block_apps.txt"); do
                [ "$quic" = "1" ] && "$cmd" -t mangle -A "$CHAIN" -p udp --dport 443 -m owner --uid-owner "$uid" -j DROP 2>/dev/null
                "$cmd" -t mangle -A "$CHAIN" -p udp --dport 53 -m owner --uid-owner "$uid" -j NFQUEUE --queue-num "$q" --queue-bypass 2>/dev/null
                "$cmd" -t mangle -A "$CHAIN" -p tcp --dport 53 -m owner --uid-owner "$uid" -j NFQUEUE --queue-num "$q" --queue-bypass 2>/dev/null
            done
        else
            for uid in $(resolve_uids "$DATA/allow_apps.txt"); do
                "$cmd" -t mangle -A "$CHAIN" -m owner --uid-owner "$uid" -j RETURN 2>/dev/null
            done
            [ "$quic" = "1" ] && "$cmd" -t mangle -A "$CHAIN" -p udp --dport 443 -j DROP 2>/dev/null
            "$cmd" -t mangle -A "$CHAIN" -p udp --dport 53 -j NFQUEUE --queue-num "$q" --queue-bypass 2>/dev/null
            "$cmd" -t mangle -A "$CHAIN" -p tcp --dport 53 -j NFQUEUE --queue-num "$q" --queue-bypass 2>/dev/null
        fi
        if "$cmd" -t mangle -A OUTPUT -j "$CHAIN" 2>/dev/null; then ok=1; fi
    done
    [ "$ok" = "1" ]
}
ensure_defaults() {
    [ -f "$DATA/config.conf" ] || printf 'scope=global\nblock_quic=1\nlog=0\nresponse=zero\nqueue=42137\n' > "$DATA/config.conf"
    [ -f "$DATA/rules.txt" ] || cp -f "$MODDIR/seed_rules.txt" "$DATA/rules.txt" 2>/dev/null
    [ -f "$DATA/custom_rules.txt" ] || printf '# 自定义规则：一行一个域名，@@ 开头为白名单，也支持 hosts 格式\n' > "$DATA/custom_rules.txt"
    [ -f "$DATA/allow_apps.txt" ] || : > "$DATA/allow_apps.txt"
    [ -f "$DATA/block_apps.txt" ] || : > "$DATA/block_apps.txt"
    [ -f "$DATA/sources.conf" ] || cp -f "$MODDIR/sources.conf" "$DATA/sources.conf" 2>/dev/null
}
json_escape() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }
state_get() {
    v=$(grep -E "^$1=" "$DATA/runtime.state" 2>/dev/null | tail -n 1 | cut -d= -f2)
    case "$v" in ''|*[!0-9-]*) echo "$2" ;; *) echo "$v" ;; esac
}
cmd_status() {
    ensure_defaults
    pid=$(daemon_pid)
    running=false; [ -n "$pid" ] && running=true
    black=$(state_get black 0); white=$(state_get white 0)
    if [ "$black" = "0" ] && [ -f "$DATA/rules.txt" ]; then
        black=$(grep -vc '^#' "$DATA/rules.txt" 2>/dev/null); white=0
    fi
    updated=$(grep -E '^updated=' "$DATA/rules_stats.txt" 2>/dev/null | cut -d= -f2)
    case "$updated" in ''|*[!0-9]*) updated=0 ;; esac
    printf '{"running":%s,"pid":%s,"black":%s,"white":%s,"queries":%s,"blocked":%s,"allowed":%s,"errors":%s,"scope":"%s","block_quic":%s,"log":%s,"response":"%s","updated":%s}\n' \
        "$running" "${pid:-0}" "$black" "$white" \
        "$(state_get queries 0)" "$(state_get blocked 0)" "$(state_get allowed 0)" "$(state_get errors 0)" \
        "$(cfg_get scope global)" "$(cfg_get block_quic 1)" "$(cfg_get log 0)" \
        "$(cfg_get response zero)" "$updated"
}
cmd_start() {
    ensure_defaults
    chmod 755 "$ENGINE" 2>/dev/null
    if [ -z "$(daemon_pid)" ]; then
        "$ENGINE" --daemon --data-dir "$DATA" --daemonize 2>/dev/null
        i=0
        while [ $i -lt 50 ] && [ -z "$(daemon_pid)" ]; do sleep 0.1 2>/dev/null || sleep 1; i=$((i+1)); done
    fi
    if [ -z "$(daemon_pid)" ]; then
        echo '{"ok":false,"error":"引擎启动失败"}'; return 1
    fi
    if ipt_apply; then
        echo '{"ok":true}'
    else
        echo '{"ok":false,"error":"iptables 规则下发失败，引擎已运行但未拦截"}'; return 1
    fi
}
cmd_stop() {
    ipt_remove
    pid=$(daemon_pid)
    [ -n "$pid" ] && kill "$pid" 2>/dev/null
    echo '{"ok":true}'
}
cmd_reload() {
    ensure_defaults
    pid=$(daemon_pid)
    [ -n "$pid" ] && kill -HUP "$pid" 2>/dev/null
    ipt_apply >/dev/null 2>&1
    echo '{"ok":true}'
}
# 校验域名规则行：纯域名 / @@域名 / ||域名^ / hosts 行 / 注释 / 空行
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
case "$1" in
    status) cmd_status ;;
    start) cmd_start ;;
    stop) cmd_stop ;;
    reload) cmd_reload ;;
    sync)
        ensure_defaults
        if sh "$MODDIR/update_rules.sh"; then cmd_reload >/dev/null; echo '{"ok":true}';
        else echo '{"ok":false,"error":"规则更新失败，已保留旧规则"}'; exit 1; fi
        ;;
    set-scope)
        case "$2" in global|apps) cfg_set scope "$2"; cmd_reload ;; *) echo '{"ok":false,"error":"bad scope"}'; exit 1 ;; esac
        ;;
    set-quic)
        case "$2" in 0|1) cfg_set block_quic "$2"; cmd_reload ;; *) echo '{"ok":false}'; exit 1 ;; esac
        ;;
    set-log)
        case "$2" in 0|1) cfg_set log "$2"; cmd_reload ;; *) echo '{"ok":false}'; exit 1 ;; esac
        ;;
    set-response)
        case "$2" in zero|nxdomain) cfg_set response "$2"; cmd_reload ;; *) echo '{"ok":false}'; exit 1 ;; esac
        ;;
    get-apps)
        # 输出用户应用包名 JSON 数组（pm 不可用时退回 packages.list）
        pkgs=$(pm list packages -3 2>/dev/null | sed 's/^package://')
        [ -z "$pkgs" ] && pkgs=$(awk '{print $1}' /data/system/packages.list 2>/dev/null)
        allow=$(cat "$DATA/allow_apps.txt" 2>/dev/null | tr '\n' ' ')
        block=$(cat "$DATA/block_apps.txt" 2>/dev/null | tr '\n' ' ')
        printf '{"apps":['
        first=1
        for p in $pkgs; do
            echo "$p" | grep -Eq '^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$' || continue
            a=false; b=false
            case " $allow " in *" $p "*) a=true ;; esac
            case " $block " in *" $p "*) b=true ;; esac
            [ $first = 1 ] || printf ','
            first=0
            printf '{"pkg":"%s","allow":%s,"block":%s}' "$(json_escape "$p")" "$a" "$b"
        done
        printf ']}\n'
        ;;
    set-apps)
        # $2 = allow|block, $3 = base64 包名列表
        case "$2" in allow) target="$DATA/allow_apps.txt" ;; block) target="$DATA/block_apps.txt" ;; *) echo '{"ok":false}'; exit 1 ;; esac
        tmp="$DATA/apps.tmp.$$"
        printf '%s' "$3" | base64 -d > "$tmp" 2>/dev/null || { rm -f "$tmp"; echo '{"ok":false,"error":"decode"}'; exit 1; }
        bad=$(grep -vE '^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$' "$tmp" | grep -c .)
        if [ "$bad" != "0" ]; then rm -f "$tmp"; echo '{"ok":false,"error":"包名格式错误"}'; exit 1; fi
        sort -u "$tmp" > "$target.tmp" && mv -f "$target.tmp" "$target"; rm -f "$tmp"
        cmd_reload
        ;;
    get-custom)
        ensure_defaults
        printf '{"custom":"%s"}\n' "$(base64 < "$DATA/custom_rules.txt" | tr -d '\n')"
        ;;
    set-custom)
        tmp="$DATA/custom.tmp.$$"
        printf '%s' "$2" | base64 -d > "$tmp" 2>/dev/null || { rm -f "$tmp"; echo '{"ok":false,"error":"decode"}'; exit 1; }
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
        tmp="$DATA/sources.tmp.$$"
        printf '%s' "$2" | base64 -d > "$tmp" 2>/dev/null || { rm -f "$tmp"; echo '{"ok":false,"error":"decode"}'; exit 1; }
        bad=$(grep -vE '^([[:space:]]*#.*|[[:space:]]*|[A-Za-z0-9_-]+\|(https?|file)://[^|[:space:]]+\|(manifest|raw))$' "$tmp" | grep -c .)
        if [ "$bad" != "0" ]; then rm -f "$tmp"; printf '{"ok":false,"error":"有 %s 行格式错误，未保存"}\n' "$bad"; exit 1; fi
        mv -f "$tmp" "$DATA/sources.conf"
        echo '{"ok":true}'
        ;;
    *) echo '{"ok":false,"error":"unknown command"}'; exit 1 ;;
esac
