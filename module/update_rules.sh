#!/system/bin/sh
# 规则更新：优先自有服务器清单源，失败回退上游公共源。
# 安全（P0-1）：manifest 源必须下载 manifest.json + manifest.json.sig，
# 用引擎内置公钥验签（--verify-manifest），验签失败或无签名一律拒绝该源，
# 旧的无签名清单同样被拒。哈希只防传输损坏，签名才防篡改。
# 限量（P0-5）：manifest≤64KB、签名≤4KB、gz≤8MB、解压≤32MB、上游单源≤16MB。
# 合理性（P1-7）：合并黑名单低于旧全量 50%、或与 manifest 计数偏差过大，
# 拒绝替换；gzip 解压失败判源失败。任何失败保留旧规则，绝不清空。
# 轻量档 rules_light.txt 是内置种子，同步永不触碰。
case "$0" in */*) MODDIR="${0%/*}" ;; *) MODDIR="." ;; esac
MODDIR="${ML_MODDIR:-$MODDIR}"
DATA="${ML_DATA:-/data/adb/young_hosts}"
ENGINE="$MODDIR/young_hosts"
mkdir -p "$DATA" 2>/dev/null

# ---------- 并发锁（P1-8）：与 ctl.sh 共用同一把锁 ----------
LOCK_JSON=0
lock_busy() { echo "update: another operation in progress" >&2; exit 1; }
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
lock_acquire

TMPDIR_U="$DATA/update.tmp.$$"
mkdir -p "$TMPDIR_U" || exit 1
# 注意：mkdir 锁的 trap 已设置时合并清理；flock 随进程退出自动释放
trap 'rm -rf "$TMPDIR_U"; lock_release' EXIT INT TERM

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
                    -o "$out" "$url" 2>/dev/null || { rm -f "$out"; return 1; }
            elif command -v wget >/dev/null 2>&1; then
                ( ulimit -f $((max/512+1)) 2>/dev/null; wget -q -T "$tmo" -O "$out" "$url" ) 2>/dev/null || { rm -f "$out"; return 1; }
            else
                ( ulimit -f $((max/512+1)) 2>/dev/null; busybox wget -q -T "$tmo" -O "$out" "$url" ) 2>/dev/null || { rm -f "$out"; return 1; }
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
    [ "$sz" -gt 0 ]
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
MANIFEST_SHA=""; SEED_SHA=""; MANIFEST_BLACK=0; PACKAGE_BYTES=0; MANIFEST_UPDATED=0; MANIFEST_VERSION=""
try_manifest() {
    # 返回 0=已下载, 2=清单哈希无变化跳过下载, 1=失败
    url="$1"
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
    stored_upd=$(grep -E '^updated=' "$DATA/manifest.state" 2>/dev/null | cut -d= -f2)
    case "$stored_upd" in ''|*[!0-9]*) stored_upd=0 ;; esac
    if [ "$MANIFEST_UPDATED" -gt 0 ] && [ "$MANIFEST_UPDATED" -lt "$stored_upd" ]; then
        echo "update: 清单版本旧于已安装（重放降级），拒绝该源" >&2; return 1
    fi
    case "$rules_file" in ''|*/*|*..*) return 1 ;; esac
    case "$sha" in *[!0-9a-f]*|'') return 1 ;; esac
    [ "${#sha}" = "64" ] || return 1
    seed_sha=$(sha256sum "$MODDIR/seed_rules.txt" 2>/dev/null | awk '{print $1}')
    stored_sha=$(grep -E '^sha=' "$DATA/manifest.state" 2>/dev/null | cut -d= -f2)
    stored_seed=$(grep -E '^seed_sha=' "$DATA/manifest.state" 2>/dev/null | cut -d= -f2)
    stored_merged=$(grep -E '^merged_sha=' "$DATA/manifest.state" 2>/dev/null | cut -d= -f2)
    local_merged=$(sha256sum "$DATA/rules_full.txt" 2>/dev/null | awk '{print $1}')
    if [ "$sha" = "$stored_sha" ] && [ "$seed_sha" = "$stored_seed" ] && [ -s "$DATA/rules_full.txt" ] && { [ -z "$stored_merged" ] || [ "$stored_merged" = "$local_merged" ]; }; then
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
    [ "$type" = "manifest" ] || continue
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
# 2) 服务器没拿到才用上游公共源（单源 ≤16MB）
if [ -z "$inputs" ]; then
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
# 3) 与本地种子合并去重、后缀最小化；合理性校验通过才原子替换
# shellcheck disable=SC2086
if ! "$ENGINE" --merge-rules --out "$TMPDIR_U/merged.txt" \
        --stats "$TMPDIR_U/stats.txt" "$MODDIR/seed_rules.txt" $inputs; then
    echo "update: 合并失败，保留旧规则" >&2
    exit 1
fi
merged_black=$(grep -E '^final_black=' "$TMPDIR_U/stats.txt" 2>/dev/null | cut -d= -f2)
case "$merged_black" in ''|*[!0-9]*) merged_black=$(count_black "$TMPDIR_U/merged.txt") ;; esac
old_black=$(count_black "$DATA/rules_full.txt")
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
cp -f "$DATA/rules_full.txt" "$DATA/rules_full.txt.bak" 2>/dev/null
mv -f "$TMPDIR_U/merged.txt" "$DATA/rules_full.txt" || exit 1
"$ENGINE" --fsync "$DATA/rules_full.txt" "$DATA" 2>/dev/null
[ -f "$TMPDIR_U/stats.txt" ] || printf 'final_black=%s\nupdated=%s\n' "$merged_black" "$(date +%s)" > "$TMPDIR_U/stats.txt"
grep -qE '^updated=' "$TMPDIR_U/stats.txt" 2>/dev/null || echo "updated=$(date +%s)" >> "$TMPDIR_U/stats.txt"
echo "package_bytes=$PACKAGE_BYTES" >> "$TMPDIR_U/stats.txt"
mv -f "$TMPDIR_U/stats.txt" "$DATA/rules_stats.txt" 2>/dev/null
if [ -n "$MANIFEST_SHA" ]; then
    merged_sha=$(sha256sum "$DATA/rules_full.txt" 2>/dev/null | awk '{print $1}')
    printf 'sha=%s\nseed_sha=%s\npackage_bytes=%s\nupdated=%s\nversion=%s\nmerged_sha=%s\nmerged_black=%s\n' \
        "$MANIFEST_SHA" "$SEED_SHA" "$PACKAGE_BYTES" "$MANIFEST_UPDATED" "$MANIFEST_VERSION" "$merged_sha" "$merged_black" > "$DATA/manifest.state.tmp.$$"
    mv -f "$DATA/manifest.state.tmp.$$" "$DATA/manifest.state"
    "$ENGINE" --fsync "$DATA/manifest.state" "$DATA" "$DATA/rules_stats.txt" 2>/dev/null
fi
echo "update: 规则已更新（黑名单 $merged_black）"
exit 0
