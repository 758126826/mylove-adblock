#!/system/bin/sh
# 规则更新：优先自有服务器清单源，失败回退上游公共源。
# 安全（P0-1）：manifest 源必须下载 manifest.json + manifest.json.sig，
# 用引擎内置公钥验签（--verify-manifest），验签失败或无签名一律拒绝该源，
# 旧的无签名清单同样被拒。哈希只防传输损坏，签名才防篡改。
# 限量（P0-5）：manifest≤64KB、签名≤4KB、gz≤8MB、解压≤32MB、上游单源≤16MB。
# 合理性（P1-7）：合并黑名单低于旧全量 50%、或与 manifest 计数偏差过大，
# 拒绝替换；gzip 解压失败判源失败。任何失败保留旧规则，绝不清空。
# v2.2 双云规则：ML_PROFILE=light 只更新轻量云规则（manifest-light 源，
# 无 raw 回退防膨胀）；ML_PROFILE=full（默认）更新全量云规则。
# 同步只动当前档位文件，另一档位永不触碰；离线种子始终兜底合并。
case "$0" in */*) MODDIR="${0%/*}" ;; *) MODDIR="." ;; esac
MODDIR="${ML_MODDIR:-$MODDIR}"
DATA="${ML_DATA:-/data/adb/young_hosts}"
ENGINE="$MODDIR/young_hosts"
PATH="/system/bin:/system/xbin:/vendor/bin:/sbin:/data/adb/ksu/bin:/data/adb/magisk:$PATH"
export PATH
mkdir -p "$DATA" 2>/dev/null
PROFILE="${ML_PROFILE:-full}"
case "$PROFILE" in light|full) ;; *) PROFILE=full ;; esac
if [ "$PROFILE" = "light" ]; then
    TARGET="$DATA/rules_light.txt"; STATE="$DATA/manifest-light.state"
    STATS="$DATA/rules_stats_light.txt"; MANIFEST_TYPE="manifest-light"
else
    TARGET="$DATA/rules_full.txt"; STATE="$DATA/manifest.state"
    STATS="$DATA/rules_stats.txt"; MANIFEST_TYPE="manifest"
fi

# ---------- 并发锁（v1.3 修复真机根因） ----------
# 真机根因：Android toybox / BusyBox 的 flock 只支持 `flock [-sxun] fd`，
# 没有 GNU util-linux 的 `-w 超时` 参数。v1.2 用 `flock -w 30 9` 在真机上
# 每次都报用法错误，又被误判成"另一操作进行中"，且不退到 mkdir 兜底，
# 于是启动/同步/开机自启全部失败（模拟环境是 GNU flock，没测出来）。
# v1.3 改用三家都支持的 `flock -n fd` 非阻塞重试循环实现有界等待；
# flock 不可用时先探活再退到 mkdir 锁（带 owner pid+进程启动时刻，
# 持有者已死或 pid 被复用时自动回收陈旧锁）。
# 锁分两把：主锁（启动/停止/设置/规则替换，短临界区）与同步锁
# （下载合并全程，只防两个同步并发）。同步下载期间不占主锁，
# 手动启动不受后台自动同步阻塞；自动同步遇到手动同步请求主动让行。
# 只读命令（status/get-*/check-domain/get-log）不加锁、不阻塞写操作。
proc_start() { awk '{print $22}' "/proc/$1/stat" 2>/dev/null; }
lock_holder_label() { # ownerfile -> 持有者标签（进程已死/复用则空）
    [ -f "$1" ] || return 0
    read -r h_pid h_label h_ts h_ps < "$1" 2>/dev/null
    case "$h_pid" in ''|*[!0-9]*) return 0 ;; esac
    kill -0 "$h_pid" 2>/dev/null || return 0
    if [ -n "$h_ps" ]; then
        cur_ps=$(proc_start "$h_pid")
        [ -n "$cur_ps" ] && [ "$cur_ps" != "$h_ps" ] && return 0
    fi
    printf '%s(进程%s)' "${h_label:-操作}" "$h_pid"
}
LOCK_BUSY_LABEL=""
lock_busy() { # waited_seconds
    holder=$(lock_holder_label "$LOCK_BUSY_OWNER")
    if [ -n "$holder" ]; then
        msg="另一操作进行中：$holder，已等待${1:-0}秒，请稍后再试"
    else
        msg="另一操作进行中，已等待${1:-0}秒，请稍后再试"
    fi
    if [ "${LOCK_JSON:-1}" = "1" ]; then
        printf '{"ok":false,"error":"%s"}\n' "$msg"
    else
        echo "busy: $msg" >&2
    fi
    exit 1
}
flock_usable() {
    command -v flock >/dev/null 2>&1 || return 1
    # 探活：在无人持有的探活文件上试 -n，失败说明 flock 实现不可用
    ( exec 7>>"$DATA/.flock.probe.$$" 2>/dev/null && flock -n 7 2>/dev/null )
    probe_rc=$?
    rm -f "$DATA/.flock.probe.$$" 2>/dev/null
    return $probe_rc
}
# _lock_acquire KIND FD LOCKFILE TIMEOUT LABEL -> 0 成功 1 超时
_lock_acquire() {
    kind="$1"; fd="$2"; lockfile="$3"; timeout_s="$4"; label="$5"
    case "$timeout_s" in ''|*[!0-9]*) timeout_s=30 ;; esac
    eval "held_mode=\${${kind}_LOCK_MODE:-}"
    [ -n "$held_mode" ] && return 0
    ownerfile="$lockfile.owner"
    start_ts=$(date +%s)
    deadline=$((start_ts + timeout_s))
    if flock_usable; then
        eval "exec $fd>>\"$lockfile\"" 2>/dev/null || return 1
        while :; do
            if flock -n "$fd" 2>/dev/null; then
                printf '%s %s %s %s\n' "$$" "$label" "$(date +%s)" "$(proc_start $$)" > "$ownerfile" 2>/dev/null
                eval "${kind}_LOCK_MODE=flock"
                return 0
            fi
            [ "$(date +%s)" -ge "$deadline" ] && { LOCK_BUSY_OWNER="$ownerfile"; return 1; }
            sleep 0.2 2>/dev/null || sleep 1
        done
    fi
    lockdir="$lockfile.d"
    while :; do
        if mkdir "$lockdir" 2>/dev/null; then
            printf '%s %s %s %s\n' "$$" "$label" "$(date +%s)" "$(proc_start $$)" > "$lockdir/owner" 2>/dev/null
            printf '%s %s %s %s\n' "$$" "$label" "$(date +%s)" "$(proc_start $$)" > "$ownerfile" 2>/dev/null
            eval "${kind}_LOCK_MODE=mkdir"
            eval "${kind}_LOCKDIR=\"$lockdir\""
            return 0
        fi
        # 陈旧锁回收：持有者已死或 pid 已被复用（启动时刻不符）
        if [ -f "$lockdir/owner" ]; then
            read -r o_pid o_label o_ts o_ps < "$lockdir/owner" 2>/dev/null
            case "$o_pid" in
                ''|*[!0-9]*) rm -rf "$lockdir"; continue ;;
                *)
                    if ! kill -0 "$o_pid" 2>/dev/null; then rm -rf "$lockdir"; continue; fi
                    cur_ps=$(proc_start "$o_pid")
                    if [ -n "$o_ps" ] && [ -n "$cur_ps" ] && [ "$cur_ps" != "$o_ps" ]; then
                        rm -rf "$lockdir"; continue
                    fi
                    ;;
            esac
        fi
        [ "$(date +%s)" -ge "$deadline" ] && { LOCK_BUSY_OWNER="$ownerfile"; return 1; }
        sleep 0.2 2>/dev/null || sleep 1
    done
}
_lock_release() { # KIND FD LOCKFILE
    kind="$1"; fd="$2"; lockfile="$3"
    eval "mode=\${${kind}_LOCK_MODE:-}"
    [ -n "$mode" ] || return 0
    ownerfile="$lockfile.owner"
    read -r o_pid o_rest < "$ownerfile" 2>/dev/null
    [ "$o_pid" = "$$" ] && rm -f "$ownerfile" 2>/dev/null
    if [ "$mode" = "mkdir" ]; then
        eval "ld=\${${kind}_LOCKDIR:-}"
        if [ -n "$ld" ] && [ -f "$ld/owner" ]; then
            read -r d_pid d_rest < "$ld/owner" 2>/dev/null
            [ "$d_pid" = "$$" ] && rm -rf "$ld"
        fi
    else
        flock -u "$fd" 2>/dev/null
        eval "exec $fd>&-" 2>/dev/null
    fi
    eval "${kind}_LOCK_MODE="
}
lock_acquire_main() { # label [timeout]
    [ "${ML_LOCK_HELD:-}" = "1" ] && return 0
    _lock_acquire MAIN 9 "$DATA/.lock" "${2:-${ML_LOCK_TIMEOUT:-30}}" "${1:-操作}"
}
lock_release_main() { _lock_release MAIN 9 "$DATA/.lock"; }
lock_acquire_sync() { # label timeout
    _lock_acquire SYNC 8 "$DATA/.sync.lock" "${2:-30}" "${1:-同步规则}"
}
lock_release_sync() { _lock_release SYNC 8 "$DATA/.sync.lock"; }
# 手动同步请求标记：自动同步见此主动让行（手动优先）
manual_sync_requested() {
    [ -f "$DATA/.manual_sync" ] || return 1
    read -r m_pid m_rest < "$DATA/.manual_sync" 2>/dev/null
    case "$m_pid" in ''|*[!0-9]*) rm -f "$DATA/.manual_sync"; return 1 ;; esac
    kill -0 "$m_pid" 2>/dev/null || { rm -f "$DATA/.manual_sync"; return 1; }
    return 0
}


# 同步锁：只防两个同步并发。手动同步有界等待（默认120秒）；
# 自动同步不等锁、且见手动请求立即让行（退出码3=让行跳过）。
# 下载合并全程不占主锁，手动启动/停止/设置不受同步阻塞；
# 只在最后替换规则文件时短暂持主锁。
LOCK_JSON=0
if [ "${ML_SYNC_MANUAL:-0}" = "1" ]; then
    if ! lock_acquire_sync "同步规则" "${ML_SYNC_LOCK_TIMEOUT:-120}"; then
        lock_busy "${ML_SYNC_LOCK_TIMEOUT:-120}"
    fi
else
    if manual_sync_requested; then
        echo "update: 手动同步优先，自动同步让行" >&2; exit 3
    fi
    if ! lock_acquire_sync "自动同步" 0; then
        echo "update: 已有同步进行中，自动同步跳过" >&2; exit 3
    fi
fi
yield_if_manual() {
    [ "${ML_SYNC_MANUAL:-0}" = "1" ] && return 0
    if manual_sync_requested; then
        echo "update: 手动同步优先，自动同步让行" >&2
        exit 3
    fi
}
TMPDIR_U="$DATA/update.tmp.$$"
mkdir -p "$TMPDIR_U" || exit 1
trap 'rm -rf "$TMPDIR_U"; lock_release_main; lock_release_sync' EXIT INT TERM

# 总时限（P1-18）：单工具单次下载，不重复试同一 URL 两遍
START_TS=$(date +%s)
TOTAL_TIMEOUT="${ML_UPDATE_TIMEOUT:-180}"
case "$TOTAL_TIMEOUT" in ''|*[!0-9]*) TOTAL_TIMEOUT=180 ;; esac
remaining() {
    r=$(( START_TS + TOTAL_TIMEOUT - $(date +%s) ))
    [ "$r" -lt 0 ] && r=0
    echo "$r"
}
file_size() {
    s=$(wc -c < "$1" 2>/dev/null | tr -d ' ')
    case "$s" in ''|*[!0-9]*) echo -1 ;; *) echo "$s" ;; esac
}
# download url out max_bytes timeout_s：限量下载，超限删文件并失败
download() {
    url="$1"; out="$2"; max="$3"; tmo="$4"
    rem=$(remaining)
    [ "$rem" -le 0 ] && { echo "update: 总时限已到" >&2; return 1; }
    [ "$tmo" -gt "$rem" ] && tmo="$rem"
    case "$url" in
        file://*)
            src="${url#file://}"
            [ -f "$src" ] || return 1
            sz=$(file_size "$src")
            if [ "$sz" -lt 0 ] || [ "$sz" -gt "$max" ]; then
                echo "update: 文件超限拒绝 ($sz > $max)" >&2; return 1
            fi
            cp -f "$src" "$out" 2>/dev/null || return 1
            ;;
        http://*|https://*)
            # 只选一个工具试一次（P1-18），不再 curl 失败再 wget 同一 URL
            if command -v curl >/dev/null 2>&1; then
                curl -fsSL --max-filesize "$max" --connect-timeout 10 -m "$tmo" \
                    -o "$out" "$url" 8>&- 9>&- 2>/dev/null || { rm -f "$out"; return 1; }
            elif command -v wget >/dev/null 2>&1; then
                ( ulimit -f $((max/512+1)) 2>/dev/null; wget -q -T "$tmo" -O "$out" "$url" 8>&- 9>&- ) 2>/dev/null || { rm -f "$out"; return 1; }
            else
                ( ulimit -f $((max/512+1)) 2>/dev/null; busybox wget -q -T "$tmo" -O "$out" "$url" 8>&- 9>&- ) 2>/dev/null || { rm -f "$out"; return 1; }
            fi
            ;;
        *) return 1 ;;
    esac
    sz=$(file_size "$out")
    if [ "$sz" -lt 0 ] || [ "$sz" -gt "$max" ]; then
        echo "update: 下载超限拒绝 ($sz > $max)" >&2
        rm -f "$out"
        return 1
    fi
    [ "$sz" -gt 0 ] || return 1
    yield_if_manual
}
manifest_field() {
    grep -o "\"$1\"[[:space:]]*:[[:space:]]*\"[^\"]*\"" "$2" 2>/dev/null | head -n 1 | sed 's/.*:[[:space:]]*"//; s/"$//'
}
manifest_num() {
    v=$(grep -o "\"$1\"[[:space:]]*:[[:space:]]*[0-9]*" "$2" 2>/dev/null | head -n 1 | sed 's/.*:[[:space:]]*//')
    case "$v" in ''|*[!0-9]*) echo 0 ;; *) echo "$v" ;; esac
}
count_black() {
    [ -f "$1" ] || { echo 0; return; }
    awk '/^[[:space:]]*([#!]|@@|$)/ {next} {n++} END {print n+0}' "$1" 2>/dev/null
}
MANIFEST_SHA=""; SEED_SHA=""; MANIFEST_BLACK=0; PACKAGE_BYTES=0; MANIFEST_UPDATED=0; MANIFEST_VERSION=""; MANIFEST_ADDED=0; MANIFEST_REMOVED=0
try_manifest() {
    # 返回 0=已下载, 2=清单哈希无变化跳过下载, 1=失败
    url=$(printf '%s' "$1" | sed 's/[?#].*$//')
    manifest="$TMPDIR_U/manifest.json"
    sig="$TMPDIR_U/manifest.json.sig"
    download "$url" "$manifest" 65536 15 || return 1
    # P0-1：必须有签名并验签通过才信任清单内容
    if ! download "$url.sig" "$sig" 4096 15; then
        echo "update: 清单无签名，拒绝该源" >&2
        return 1
    fi
    if ! "$ENGINE" --verify-manifest "$manifest" "$sig" >/dev/null 2>&1; then
        echo "update: 清单验签失败，拒绝该源" >&2
        return 1
    fi
    rules_file=$(manifest_field rules_file "$manifest")
    sha=$(manifest_field sha256 "$manifest")
    MANIFEST_BLACK=$(manifest_num black "$manifest")
    MANIFEST_UPDATED=$(manifest_num updated "$manifest")
    MANIFEST_VERSION=$(manifest_field version "$manifest")
    MANIFEST_ADDED=$(manifest_num added "$manifest")
    MANIFEST_REMOVED=$(manifest_num removed "$manifest")
    stored_upd=$(grep -E '^updated=' "$STATE" 2>/dev/null | cut -d= -f2)
    case "$stored_upd" in ''|*[!0-9]*) stored_upd=0 ;; esac
    if [ "$stored_upd" -gt 0 ] && [ "$MANIFEST_UPDATED" -lt "$stored_upd" ]; then
        echo "update: 清单版本旧于已安装（重放降级），拒绝该源" >&2; return 1
    fi
    if [ "$MANIFEST_UPDATED" -le 0 ]; then
        echo "update: 清单缺 updated 时间戳，拒绝该源" >&2; return 1
    fi
    case "$rules_file" in ''|*/*|*..*) return 1 ;; esac
    case "$sha" in *[!0-9a-f]*|'') return 1 ;; esac
    [ "${#sha}" = "64" ] || return 1
    seed_sha=$(sha256sum "$MODDIR/seed_rules.txt" 2>/dev/null | awk '{print $1}')
    stored_sha=$(grep -E '^sha=' "$STATE" 2>/dev/null | cut -d= -f2)
    stored_seed=$(grep -E '^seed_sha=' "$STATE" 2>/dev/null | cut -d= -f2)
    stored_merged=$(grep -E '^merged_sha=' "$STATE" 2>/dev/null | cut -d= -f2)
    local_merged=$(sha256sum "$TARGET" 2>/dev/null | awk '{print $1}')
    if [ "$sha" = "$stored_sha" ] && [ "$seed_sha" = "$stored_seed" ] && [ -s "$TARGET" ] && [ -n "$stored_merged" ] && [ "$stored_merged" = "$local_merged" ]; then
        echo "update: 清单哈希无变化，跳过下载规则包"
        return 2
    fi
    base=$(echo "$url" | sed 's|/[^/]*$||')
    download "$base/$rules_file" "$TMPDIR_U/rules.gz" 8388608 60 || return 1
    actual=$(sha256sum "$TMPDIR_U/rules.gz" 2>/dev/null | awk '{print $1}')
    if [ "$actual" != "$sha" ]; then
        echo "update: sha256 校验失败，拒绝使用服务器规则" >&2
        return 1
    fi
    PACKAGE_BYTES=$(file_size "$TMPDIR_U/rules.gz")
    # P1-7：gzip 损坏判源失败，不再当文本用；P0-5：限量解压
    if ! gzip -t "$TMPDIR_U/rules.gz" 2>/dev/null; then
        echo "update: 规则包 gzip 损坏，拒绝该源" >&2
        return 1
    fi
    gzip -dc "$TMPDIR_U/rules.gz" 2>/dev/null | head -c 33554433 > "$TMPDIR_U/server_rules.txt"
    sz=$(file_size "$TMPDIR_U/server_rules.txt")
    if [ "$sz" -le 0 ] || [ "$sz" -gt 33554432 ]; then
        echo "update: 解压后超限或为空，拒绝该源" >&2
        return 1
    fi
    MANIFEST_SHA="$sha"
    SEED_SHA="$seed_sha"
    return 0
}

[ -f "$DATA/sources.conf" ] || cp -f "$MODDIR/sources.conf" "$DATA/sources.conf" 2>/dev/null
inputs=""
used_manifest=0
# 1) 自有服务器清单源优先（验签通过才用）
while IFS='|' read -r name url type || [ -n "$name" ]; do
    name=$(printf '%s' "$name" | tr -d '\r'); url=$(printf '%s' "$url" | tr -d '\r')
    type=$(printf '%s' "$type" | tr -d '\r')
    case "$name" in ''|'#'*) continue ;; esac
    [ "$type" = "$MANIFEST_TYPE" ] || continue
    try_manifest "$url"
    rc=$?
    if [ $rc -eq 2 ]; then
        echo "NOCHANGE"
        exit 0
    elif [ $rc -eq 0 ]; then
        inputs="$inputs $TMPDIR_U/server_rules.txt"
        used_manifest=1
        echo "update: 自有服务器规则验签通过 ($name)"
        break
    else
        echo "update: 自有服务器源不可用，回退上游 ($name)" >&2
    fi
done < "$DATA/sources.conf"
# 2) 全量档服务器没拿到才用上游公共源（单源 ≤16MB）；
#    轻量档绝不用 raw 全量上游回退（会把轻量撑成全量），失败保留旧轻量。
if [ -z "$inputs" ] && [ "$PROFILE" = "full" ]; then
    i=0; raw_total=0; raw_failed=0
    while IFS='|' read -r name url type || [ -n "$name" ]; do
        name=$(printf '%s' "$name" | tr -d '\r'); url=$(printf '%s' "$url" | tr -d '\r')
        type=$(printf '%s' "$type" | tr -d '\r')
        case "$name" in ''|'#'*) continue ;; esac
        [ "$type" = "raw" ] || continue
        raw_total=$((raw_total+1)); [ "$raw_total" -gt 8 ] && { echo "update: raw 源超过8个，忽略多余源" >&2; continue; }
        i=$((i+1))
        if download "$url" "$TMPDIR_U/upstream_$i.txt" 16777216 30; then
            inputs="$inputs $TMPDIR_U/upstream_$i.txt"
            sz=$(file_size "$TMPDIR_U/upstream_$i.txt")
            PACKAGE_BYTES=$((PACKAGE_BYTES + sz))
            echo "update: 上游源下载成功 ($name)"
        else
            raw_failed=$((raw_failed+1))
            echo "update: 上游源失败 ($name)" >&2
        fi
    done < "$DATA/sources.conf"
fi
if [ -z "$inputs" ]; then
    echo "update: 所有规则源失败，保留旧规则" >&2
    exit 1
fi
yield_if_manual
# 3) 与本地种子合并去重、后缀最小化；合理性校验通过才原子替换
# shellcheck disable=SC2086
if ! "$ENGINE" --merge-rules --out "$TMPDIR_U/merged.txt" \
        --stats "$TMPDIR_U/stats.txt" "$MODDIR/seed_rules.txt" $inputs; then
    echo "update: 合并失败，保留旧规则" >&2
    exit 1
fi
merged_black=$(grep -E '^final_black=' "$TMPDIR_U/stats.txt" 2>/dev/null | cut -d= -f2)
case "$merged_black" in ''|*[!0-9]*) merged_black=$(count_black "$TMPDIR_U/merged.txt") ;; esac
old_black=$(count_black "$TARGET")
if [ "$merged_black" -le 0 ]; then
    echo "update: 合并结果为空，保留旧规则" >&2
    exit 1
fi
if [ "${raw_failed:-0}" -gt 0 ] && [ "$old_black" -gt 20000 ] && [ $((merged_black * 100)) -lt $((old_black * 90)) ]; then
    echo "update: 上游源不全且合并 $merged_black 低于旧全量 $old_black 的90%，拒绝静默缩水" >&2; exit 1
fi
# P1-7：低于旧全量 50% 视为静默降级，拒绝
if [ "$old_black" -gt 0 ] && [ $((merged_black * 2)) -lt "$old_black" ]; then
    echo "update: 合并黑名单 $merged_black 低于旧全量 $old_black 的一半，拒绝替换" >&2
    exit 1
fi
# P1-7：与 manifest 计数偏差过大拒绝（本地合并另加种子，允许种子量上浮）
if [ "$used_manifest" = "1" ] && [ "$MANIFEST_BLACK" -gt 0 ]; then
    seed_black=$(count_black "$MODDIR/seed_rules.txt")
    low=$(( MANIFEST_BLACK * 80 / 100 ))
    high=$(( MANIFEST_BLACK + seed_black + (MANIFEST_BLACK + seed_black) / 10 + 100 ))
    if [ "$merged_black" -lt "$low" ] || [ "$merged_black" -gt "$high" ]; then
        echo "update: 合并黑名单 $merged_black 与清单计数 $MANIFEST_BLACK 偏差过大，拒绝替换" >&2
        exit 1
    fi
fi
yield_if_manual
if ! lock_acquire_main "同步规则" 30; then
    echo "update: 规则替换等待主锁超时，保留旧规则" >&2; exit 1
fi
mv -f "$TMPDIR_U/merged.txt" "$TARGET" || exit 1
"$ENGINE" --fsync "$TARGET" "$DATA" 2>/dev/null
[ -f "$TMPDIR_U/stats.txt" ] || printf 'final_black=%s\nupdated=%s\n' "$merged_black" "$(date +%s)" > "$TMPDIR_U/stats.txt"
grep -qE '^updated=' "$TMPDIR_U/stats.txt" 2>/dev/null || echo "updated=$(date +%s)" >> "$TMPDIR_U/stats.txt"
echo "package_bytes=$PACKAGE_BYTES" >> "$TMPDIR_U/stats.txt"
mv -f "$TMPDIR_U/stats.txt" "$STATS" 2>/dev/null
if [ -n "$MANIFEST_SHA" ]; then
    merged_sha=$(sha256sum "$TARGET" 2>/dev/null | awk '{print $1}')
    printf 'sha=%s\nseed_sha=%s\npackage_bytes=%s\nupdated=%s\nversion=%s\nmerged_sha=%s\nmerged_black=%s\nadded=%s\nremoved=%s\n' \
        "$MANIFEST_SHA" "$SEED_SHA" "$PACKAGE_BYTES" "$MANIFEST_UPDATED" "$MANIFEST_VERSION" "$merged_sha" "$merged_black" "$MANIFEST_ADDED" "$MANIFEST_REMOVED" > "$STATE.tmp.$$"
    mv -f "$STATE.tmp.$$" "$STATE"
    "$ENGINE" --fsync "$STATE" "$DATA" "$STATS" 2>/dev/null
fi
echo "update: $PROFILE 规则已更新（黑名单 $merged_black）"
exit 0
