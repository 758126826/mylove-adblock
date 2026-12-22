#!/system/bin/sh
# 规则更新：优先自有服务器（清单+sha256 校验），失败回退上游公共源。
# 任何失败都保留旧规则，绝不清空。成功后原子替换 rules_full.txt（全量档）。
# 轻量档 rules_light.txt 是内置种子，同步永不触碰，零流量。
# 流量控制：先拉几百字节的 manifest 清单比对 sha256，
# 与上次成功同步相同且种子未变时直接跳过，不下载约 1.8MB 的规则包。
case "$0" in */*) MODDIR="${0%/*}" ;; *) MODDIR="." ;; esac
MODDIR="${YH_MODDIR:-$MODDIR}"
DATA="${YH_DATA:-/data/adb/young_hosts}"
ENGINE="$MODDIR/young_hosts"
mkdir -p "$DATA" 2>/dev/null
TMPDIR_U="$DATA/update.tmp.$$"
mkdir -p "$TMPDIR_U" || exit 1
trap 'rm -rf "$TMPDIR_U"' EXIT INT TERM

download() {
    # $1=url $2=out
    case "$1" in
        file://*) cp -f "${1#file://}" "$2" 2>/dev/null; return $? ;;
    esac
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -m 30 -o "$2" "$1" 2>/dev/null && return 0
    fi
    if command -v wget >/dev/null 2>&1; then
        wget -q -T 30 -O "$2" "$1" 2>/dev/null && return 0
    fi
    busybox wget -q -T 30 -O "$2" "$1" 2>/dev/null && return 0
    return 1
}
manifest_field() {
    grep -o "\"$1\"[[:space:]]*:[[:space:]]*\"[^\"]*\"" "$2" 2>/dev/null | head -n 1 | sed 's/.*:[[:space:]]*"//; s/"$//'
}
MANIFEST_SHA=""
PACKAGE_BYTES=0
try_manifest() {
    # 返回 0=已下载, 2=清单哈希无变化跳过下载, 1=失败
    url="$1"
    manifest="$TMPDIR_U/manifest.json"
    download "$url" "$manifest" || return 1
    rules_file=$(manifest_field rules_file "$manifest")
    sha=$(manifest_field sha256 "$manifest")
    case "$rules_file" in ''|*/*|*..*) return 1 ;; esac
    case "$sha" in *[!0-9a-f]*|'') return 1 ;; esac
    [ "${#sha}" = "64" ] || return 1
    seed_sha=$(sha256sum "$MODDIR/seed_rules.txt" 2>/dev/null | awk '{print $1}')
    stored_sha=$(grep -E '^sha=' "$DATA/manifest.state" 2>/dev/null | cut -d= -f2)
    stored_seed=$(grep -E '^seed_sha=' "$DATA/manifest.state" 2>/dev/null | cut -d= -f2)
    if [ "$sha" = "$stored_sha" ] && [ "$seed_sha" = "$stored_seed" ] && [ -s "$DATA/rules_full.txt" ]; then
        echo "update: 清单哈希无变化，跳过下载规则包"
        return 2
    fi
    base=$(echo "$url" | sed 's|/[^/]*$||')
    download "$base/$rules_file" "$TMPDIR_U/rules.gz" || return 1
    actual=$(sha256sum "$TMPDIR_U/rules.gz" 2>/dev/null | awk '{print $1}')
    if [ "$actual" != "$sha" ]; then
        echo "update: sha256 校验失败，拒绝使用服务器规则" >&2
        return 1
    fi
    PACKAGE_BYTES=$(wc -c < "$TMPDIR_U/rules.gz" | tr -d ' ')
    if ! gzip -dc "$TMPDIR_U/rules.gz" > "$TMPDIR_U/server_rules.txt" 2>/dev/null; then
        cp -f "$TMPDIR_U/rules.gz" "$TMPDIR_U/server_rules.txt" || return 1
    fi
    [ -s "$TMPDIR_U/server_rules.txt" ] || return 1
    MANIFEST_SHA="$sha"
    SEED_SHA="$seed_sha"
    return 0
}

[ -f "$DATA/sources.conf" ] || cp -f "$MODDIR/sources.conf" "$DATA/sources.conf" 2>/dev/null
inputs=""
# 1) 自有服务器清单源优先
while IFS='|' read -r name url type || [ -n "$name" ]; do
    case "$name" in ''|'#'*) continue ;; esac
    [ "$type" = "manifest" ] || continue
    try_manifest "$url"
    rc=$?
    if [ $rc -eq 2 ]; then
        echo "NOCHANGE"
        exit 0
    elif [ $rc -eq 0 ]; then
        inputs="$inputs $TMPDIR_U/server_rules.txt"
        echo "update: 自有服务器规则校验通过 ($name)"
        break
    else
        echo "update: 自有服务器源不可用，回退上游 ($name)" >&2
    fi
done < "$DATA/sources.conf"
# 2) 服务器没拿到才用上游公共源
if [ -z "$inputs" ]; then
    i=0
    while IFS='|' read -r name url type || [ -n "$name" ]; do
        case "$name" in ''|'#'*) continue ;; esac
        [ "$type" = "raw" ] || continue
        i=$((i+1))
        if download "$url" "$TMPDIR_U/upstream_$i.txt" && [ -s "$TMPDIR_U/upstream_$i.txt" ]; then
            inputs="$inputs $TMPDIR_U/upstream_$i.txt"
            sz=$(wc -c < "$TMPDIR_U/upstream_$i.txt" | tr -d ' ')
            PACKAGE_BYTES=$((PACKAGE_BYTES + sz))
            echo "update: 上游源下载成功 ($name)"
        else
            echo "update: 上游源失败 ($name)" >&2
        fi
    done < "$DATA/sources.conf"
fi
if [ -z "$inputs" ]; then
    echo "update: 所有规则源失败，保留旧规则" >&2
    exit 1
fi
# 3) 与本地种子（国内广告域名）合并去重、后缀最小化，原子替换
# shellcheck disable=SC2086
if "$ENGINE" --merge-rules --out "$TMPDIR_U/merged.txt" \
        --stats "$TMPDIR_U/stats.txt" "$MODDIR/seed_rules.txt" $inputs; then
    cp -f "$DATA/rules_full.txt" "$DATA/rules_full.txt.bak" 2>/dev/null
    mv -f "$TMPDIR_U/merged.txt" "$DATA/rules_full.txt" || exit 1
    echo "package_bytes=$PACKAGE_BYTES" >> "$TMPDIR_U/stats.txt"
    mv -f "$TMPDIR_U/stats.txt" "$DATA/rules_stats.txt" 2>/dev/null
    if [ -n "$MANIFEST_SHA" ]; then
        printf 'sha=%s\nseed_sha=%s\npackage_bytes=%s\n' \
            "$MANIFEST_SHA" "$SEED_SHA" "$PACKAGE_BYTES" > "$DATA/manifest.state"
    fi
    echo "update: 规则已更新"
    exit 0
fi
echo "update: 合并失败，保留旧规则" >&2
exit 1
