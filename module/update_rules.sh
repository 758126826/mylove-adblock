#!/system/bin/sh
# 规则更新（v3.1）：清单源全部合并去重（自加清单源真生效），
# 自加 raw 源两档都合并（未签名警告明示），默认上游 raw 仅全量档
# 清单全失败时回退且有 90% 防逼降级门槛；替换前留 .prev 备份。
# 安全（P0-1）：manifest 源必须下载 manifest.json + manifest.json.sig，
# 用引擎内置公钥验签（--verify-manifest），验签失败或无签名一律拒绝该源，
# 旧的无签名清单同样被拒。哈希只防传输损坏，签名才防篡改。
# 限量（P0-5）：manifest≤64KB、签名≤4KB、gz≤8MB、解压≤32MB、上游单源≤16MB。
# 合理性：合并低于旧规则 50%、清单计数偏差过大、回退低于旧规则
# 90%（曾同步成功时）一律拒绝替换；gzip 解压失败判源失败。
# 任何失败保留旧规则，绝不清空。防重放：清单更旧、或同时间戳
# 换内容，一律拒绝该源。清单过期只提示不拒绝。
# 双云规则：ML_PROFILE=light 只更新轻量档（manifest-light 源），
# ML_PROFILE=full（默认）更新全量档；默认上游 raw（raw-full）
# 只作全量回退，轻量档不用防膨胀；自加 raw 两档都合并。
# 同步只动当前档位文件，另一档位永不触碰；离线种子始终兜底合并。
# NOCHANGE 输出 needs_activate=1 表示档位文件与 rules.txt 不一致
# 待 ctl 补激活；降级状态写 sync_status.txt 明示。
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
    owner_wait=0
    while :; do
        if mkdir "$lockdir" 2>/dev/null; then
            printf '%s %s %s %s\n' "$$" "$label" "$(date +%s)" "$(proc_start $$)" > "$lockdir/owner" 2>/dev/null
            printf '%s %s %s %s\n' "$$" "$label" "$(date +%s)" "$(proc_start $$)" > "$ownerfile" 2>/dev/null
            eval "${kind}_LOCK_MODE=mkdir"
            eval "${kind}_LOCKDIR=\"$lockdir\""
            return 0
        fi
        # 陈旧锁回收：持有者已死或 pid 已被复用（启动时刻不符）
        if [ ! -f "$lockdir/owner" ]; then
            # owner 空窗：创建者 mkdir 后写 owner 前被杀会留无主锁；
            # 等满约5秒仍无 owner 则回收（正常写 owner 是毫秒级）
            owner_wait=$((owner_wait + 1))
            if [ "$owner_wait" -gt 25 ]; then
                rm -rf "$lockdir"; owner_wait=0; continue
            fi
        elif [ -f "$lockdir/owner" ]; then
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
    # PID 复用防护：标记超过10分钟视为陈旧（手动同步上限远小于此），
    # 避免 pid 被无关进程复用后自动同步被永久让行
    case "$m_rest" in ''|*[!0-9]*) ;;
        *) [ $(( $(date +%s) - m_rest )) -gt 600 ] && { rm -f "$DATA/.manual_sync"; return 1; } ;;
    esac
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
# v3.1：trap TERM/INT 必须真正退出（旧版 trap 后继续执行，被终止的
# 同步可能无锁继续替换规则）；EXIT 只做清理，清理幂等。
CHILD_PID=""
cleanup_tmp() {
    # 先杀正在跑的下载/合并子进程，防 TERM 后孤儿继续写文件
    [ -n "$CHILD_PID" ] && kill "$CHILD_PID" 2>/dev/null
    rm -rf "$TMPDIR_U" 2>/dev/null
    lock_release_main; lock_release_sync
}
# 前台子进程会让 sh 推迟 trap 到子进程结束（curl 最长 60s）；
# 后台+wait 时 trap 立即执行，TERM 真正秒退。
run_wait() {
    "$@" 8>&- 9>&- &
    CHILD_PID=$!
    wait "$CHILD_PID"
    rc=$?
    CHILD_PID=""
    return $rc
}
trap cleanup_tmp EXIT
trap 'cleanup_tmp; exit 143' TERM
trap 'cleanup_tmp; exit 130' INT
# 清理历史泄漏的临时目录（进程已死的 update.tmp.*，含规则清单副本）
for stale in "$DATA"/update.tmp.*; do
    [ -d "$stale" ] || continue
    stale_pid="${stale##*.}"
    case "$stale_pid" in ''|*[!0-9]*) continue ;; esac
    [ "$stale_pid" = "$$" ] && continue
    kill -0 "$stale_pid" 2>/dev/null || rm -rf "$stale" 2>/dev/null
done

# 总时限：单工具单次下载，不重复试同一 URL 两遍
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
# wget 变体探测（P1-5）：GNU wget 支持 --max-redirect/--tries，
# busybox/toybox wget 不支持，硬加会直接报错。启动时探一次。
WGET_MAXREDIR=""
if command -v wget >/dev/null 2>&1 && \
   wget --help 2>&1 | grep -q -- '--max-redirect'; then
    WGET_MAXREDIR="--max-redirect=5 --tries=1"
fi
BUSYBOX_WGET_MAXREDIR=""
if command -v busybox >/dev/null 2>&1 && \
   busybox wget --help 2>&1 | grep -q -- '--max-redirect'; then
    BUSYBOX_WGET_MAXREDIR="--max-redirect=5"
fi
# download url out max_bytes timeout_s：限量下载，超限删文件并失败。
# 协议白名单（P1-5）：源只接受 http/https。file:// 仅测试显式
# ML_ALLOW_FILE_SOURCES=1 时放行（模块脚本从不设置；手改
# sources.conf 塞 file:// 读本地文件在生产默认被拒）。
# curl：https 源 proto/redir 只许 https 防降级，http 源许 http,https；重定向最多 5 跳，
# 防 302 跳 file/ftp/gopher 等协议读本地文件或打内网其它服务。
# wget 回退：URL 先过 scheme 白名单（wget 本身不支持 file:），
# GNU/busybox 支持时限重定向 5 跳 + 只试 1 次（默认重试 20 次
# 会把单源超时放大 20 倍）；不支持的变体靠 -T 与总时限兜底。
download() {
    url="$1"; out="$2"; max="$3"; tmo="$4"
    rem=$(remaining)
    [ "$rem" -le 0 ] && { echo "update: 总时限已到" >&2; return 1; }
    [ "$tmo" -gt "$rem" ] && tmo="$rem"
    case "$url" in
        file://*)
            [ "${ML_ALLOW_FILE_SOURCES:-0}" = "1" ] || {
                echo "update: 拒绝非 http/https 源 ($url)" >&2; return 1; }
            src="${url#file://}"
            [ -f "$src" ] || return 1
            sz=$(file_size "$src")
            if [ "$sz" -lt 0 ] || [ "$sz" -gt "$max" ]; then
                echo "update: 文件超限拒绝 ($sz > $max)" >&2; return 1
            fi
            cp -f "$src" "$out" 2>/dev/null || return 1
            ;;
        http://*|https://*)
            if command -v curl >/dev/null 2>&1; then
                case "$url" in https://*) protos='=https' ;; *) protos='=http,https' ;; esac
                run_wait curl -fsSL --proto "$protos" \
                    --proto-redir "$protos" --max-redirs 5 \
                    --max-filesize "$max" --connect-timeout 10 -m "$tmo" \
                    -o "$out" "$url" 2>/dev/null || { rm -f "$out"; return 1; }
            elif command -v wget >/dev/null 2>&1; then
                # shellcheck disable=SC2086
                ( ulimit -f $((max/512+1)) 2>/dev/null; exec wget -q $WGET_MAXREDIR -T "$tmo" -O "$out" "$url" ) 2>/dev/null &
                CHILD_PID=$!; wait "$CHILD_PID" 8>&- 9>&-; dl_rc=$?; CHILD_PID=""
                [ $dl_rc -eq 0 ] || { rm -f "$out"; return 1; }
            else
                # shellcheck disable=SC2086
                ( ulimit -f $((max/512+1)) 2>/dev/null; exec busybox wget -q $BUSYBOX_WGET_MAXREDIR -T "$tmo" -O "$out" "$url" ) 2>/dev/null &
                CHILD_PID=$!; wait "$CHILD_PID" 8>&- 9>&-; dl_rc=$?; CHILD_PID=""
                [ $dl_rc -eq 0 ] || { rm -f "$out"; return 1; }
            fi
            ;;
        *) echo "update: 拒绝非 http/https 源 ($url)" >&2; return 1 ;;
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
state_get() { grep -E "^$1=" "$STATE" 2>/dev/null | tail -n 1 | cut -d= -f2-; }
# 同步状态明示（降级/部分失败/未签名源），供 ctl/WebUI 读取展示
write_sync_status() { # degraded reason：按档位分文件防串档（v3.7）
    for _sf in "$DATA/sync_status_${PROFILE}.txt" "$DATA/sync_status.txt"; do
        printf 'profile=%s\ndegraded=%s\nreason=%s\nunsigned_sources=%s\nchecked_at=%s\n' \
            "$PROFILE" "$1" "$2" "${UNSIGNED_SOURCES:-0}" "$(date +%s)" \
            > "$_sf.tmp.$$" 2>/dev/null && \
            mv -f "$_sf.tmp.$$" "$_sf" 2>/dev/null
    done
}
# NOCHANGE 时刷新检查时间：自动同步按 stats.updated 判 12h 间隔（原 24h），
# 不刷新会每 6 小时重复拉清单（P2）。
refresh_checked() {
    now_ts=$(date +%s)
    if [ -f "$STATE" ]; then
        grep -vE '^checked_at=' "$STATE" > "$STATE.tmp.$$" 2>/dev/null
        echo "checked_at=$now_ts" >> "$STATE.tmp.$$"
        mv -f "$STATE.tmp.$$" "$STATE" 2>/dev/null
    fi
    if [ -f "$STATS" ]; then
        grep -vE '^(updated|checked_at)=' "$STATS" > "$STATS.tmp.$$" 2>/dev/null
        printf 'updated=%s\nchecked_at=%s\n' "$now_ts" "$now_ts" >> "$STATS.tmp.$$"
        mv -f "$STATS.tmp.$$" "$STATS" 2>/dev/null
    fi
}
# P1-8：档位文件已更新但激活中断时，NOCHANGE 也要提示补激活，
# 否则界面显示新版本、引擎长期用旧 rules.txt 且永不自愈。
needs_activate_check() {
    active=$(grep -E '^profile=' "$DATA/config.conf" 2>/dev/null | tail -n 1 | cut -d= -f2)
    case "$active" in light|full) ;; *) active=light ;; esac
    [ "$active" = "$PROFILE" ] || return 0
    if [ -f "$TARGET" ] && ! cmp -s "$TARGET" "$DATA/rules.txt" 2>/dev/null; then
        echo "needs_activate=1"
    fi
}
emit_nochange() {
    refresh_checked
    echo "NOCHANGE"
    needs_activate_check
    exit 0
}

# v3.34 公共补充源净化（纯文本白名单解析，绝不执行内容）：
# 只接受三种行：hosts 行(0.0.0.0/127.0.0.1/:: + 域名)、||域名^[($important)]、
# 纯域名行。注释/白名单(@@)/带其他修饰符的规则跳过；域名必须是合法
# 多层域名（字母数字连字符，TLD 纯字母≥2 或 xn--，总长≤253、标签≤63），
# 命中保护域名（大厂常用主域及其子域）直接丢弃；通配符/路径/单标签全丢。
# 统计写到 $3（statf）；函数返回 1 表示整源拒绝（含 HTML/脚本/二进制，
# 或格式混杂 malformed>valid*30%、有效为 0）。
sanitize_extra() { # src out statf maxlines
    src="$1"; out="$2"; statf="$3"; maxl="$4"
    [ -s "$src" ] || { echo "written=0 rejected=empty" > "$statf"; return 1; }
    if head -c 4096 "$src" 2>/dev/null | grep -qiE '<script|<html|<!doctype|<body|<div|<iframe|<\?php|"rules_file"|"sha256"'; then
        echo "written=0 rejected=html" > "$statf"; return 1
    fi
    ctl=$(head -c 8192 "$src" 2>/dev/null | od -An -v -tu1 2>/dev/null | awk '{for(i=1;i<=NF;i++){v=$i+0; if(v<9 || (v>13 && v<32)) c++}} END{print c+0}')
    case "$ctl" in ''|*[!0-9]*) ctl=0 ;; esac
    if [ "$ctl" -gt 8 ]; then echo "written=0 rejected=binary" > "$statf"; return 1; fi
    if ! awk -v maxl="$maxl" -v prot="$EXTRA_PROTECTED" -v out="$out" -v statf="$statf" '
function prot_hit(d,   s, p) {
    s=d
    while (1) {
        if (s in prot_set) return 1
        p=index(s,"."); if (!p) return 0
        s=substr(s,p+1)
    }
}
BEGIN { st_close=""; n=split(prot, pa, ","); for (i=1;i<=n;i++) prot_set[pa[i]]=1 }
{
    line=$0; sub(/\r$/,"",line); sub(/^[ \t]+/,"",line); sub(/[ \t]+$/,"",line)
    if (line=="") next
    c=substr(line,1,1)
    if (c=="#" || c=="!" || c=="[" || c==";") { comment++; next }
    low=tolower(line)
    if (substr(low,1,2)=="@@") { modskip++; next }
    d=""
    if (low ~ /^(0\.0\.0\.0|127\.0\.0\.1|::)[ \t]/) {
        rest=low; sub(/^(0\.0\.0\.0|127\.0\.0\.1|::)[ \t]+/,"",rest); sub(/[ \t].*$/,"",rest); d=rest
    } else if (substr(low,1,2)=="||") {
        d=low; sub(/^\|\|/,"",d); sub(/\$.*$/,"",d); sub(/\^.*$/,"",d)
        if (d !~ /^[a-z0-9.-]+\.[a-z0-9-]+$/) { modskip++; next }
    } else if (low ~ /^[a-z0-9.-]+\.[a-z]/) {
        d=low
    } else { malformed++; next }
    sub(/\.+$/,"",d)
    if (d=="") { malformed++; next }
    if (length(d) > 253) { bad++; next }
    if (d !~ /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/) { bad++; next }
    nl=split(d,labs,".")
    if (nl < 2) { bad++; next }
    tld=labs[nl]
    if (length(tld) < 2) { bad++; next }
    if (tld !~ /^[a-z]+$/ && tld !~ /^xn--/) { bad++; next }
    ok=1
    for (k=1;k<=nl;k++) if (length(labs[k])>63) { ok=0; break }
    if (!ok) { bad++; next }
    if (prot_hit(d)) { protskip++; next }
    if (d in seen) { dup++; next }
    seen[d]=1
    if (written >= maxl) { over++; next }
    written++; print d > out
}
END {
    s=sprintf("written=%d valid=%d bad=%d malformed=%d modskip=%d protskip=%d dup=%d over=%d comment=%d", \
        written+0, written+over+0, bad+0, malformed+0, modskip+0, protskip+0, dup+0, over+0, comment+0)
    if (statf != "") print s > statf
    else print s
}
    ' "$src" 2>/dev/null; then
        echo "written=0 rejected=awk-error" > "$statf"; return 1
    fi
    st=$(cat "$statf" 2>/dev/null)
    w=$(printf '%s' "$st" | sed -n 's/.*written=\([0-9]*\).*/\1/p'); case "$w" in ''|*[!0-9]*) w=0 ;; esac
    val=$(printf '%s' "$st" | sed -n 's/.*valid=\([0-9]*\).*/\1/p'); case "$val" in ''|*[!0-9]*) val=0 ;; esac
    mal=$(printf '%s' "$st" | sed -n 's/.*malformed=\([0-9]*\).*/\1/p'); case "$mal" in ''|*[!0-9]*) mal=0 ;; esac
    if [ "$val" -le 0 ]; then echo "written=0 rejected=no-valid-lines" > "$statf"; return 1; fi
    if [ "$mal" -gt 0 ] && [ $((mal * 100)) -gt $((val * 30)) ]; then
        echo "written=0 rejected=mixed-format" > "$statf"; return 1
    fi
    return 0
}

CACHE_DIR="$DATA/manifest_cache"
mkdir -p "$CACHE_DIR" 2>/dev/null
PACKAGE_BYTES=0
UNSIGNED_SOURCES=0
# v3.34 full-extra：单源字节上限 8MB、单源最多 12 万条、全部补充源合计
# 最多 25 万条（按 sources.conf 里的顺序优先截断）。
EXTRA_OK=0; EXTRA_FAILED=0; EXTRA_RULES=0
EXTRA_BYTES_MAX=8388608; EXTRA_SRC_MAX=120000; EXTRA_TOTAL_MAX=250000
EXTRA_PROTECTED="qq.com,weixin.qq.com,wechat.com,tenpay.com,alipay.com,alipayobjects.com,taobao.com,tmall.com,alibaba.com,alicdn.com,aliyun.com,aliyuncs.com,baidu.com,bdstatic.com,bilibili.com,hdslb.com,douyin.com,douyincdn.com,bytedance.com,byteimg.com,pstatp.com,ixigua.com,kuaishou.com,jd.com,360buyimg.com,pinduoduo.com,yangkeduo.com,meituan.com,dianping.com,ele.me,didi.com,amap.com,weibo.com,sina.com.cn,weibo.cn,163.com,126.com,sohu.com,zhihu.com,douban.com,xiaohongshu.com,xhscdn.com,github.com,githubusercontent.com,google.com,googleapis.com,gstatic.com,youtube.com,apple.com,icloud.com,microsoft.com,live.com,office.com,xiaomi.com,mi.com,huawei.com,honor.com,samsung.com,oppo.com,vivo.com,oneplus.com,amazon.com,netflix.com,spotify.com,whatsapp.com,telegram.org,t.me,twitter.com,x.com,facebook.com,instagram.com,wikipedia.org,cloudflare.com,cloudflare-dns.com,akamai.net,fastly.net,jsdelivr.net,unpkg.com,bootcdn.com,staticfile.org,12306.cn,icbc.com.cn,ccb.com,abchina.com,boc.cn,cmbchina.com,unionpay.com,95516.com,dns.alidns.com,doh.pub,chinamobile.com,10086.cn,chinaunicom.com,189.cn,chinatelecom.com.cn"
# try_manifest NAME URL：清单源下载+验签+缓存。
# 返回 0=已下载新规则入缓存，2=无变化用缓存，1=失败。
# 结果经 TM_* 全局变量带回（cache 路径/sha/计数/版本）。
TM_CACHE=""; TM_SHA=""; TM_BLACK=0; TM_UPDATED=0; TM_VERSION=""
TM_ADDED=0; TM_REMOVED=0
try_manifest() {
    tm_name="$1"
    # P2：只剥 fragment（# 后不发服务器）；query 保留给清单与签名
    # （带 token 的清单 URL 剥掉 ? 会直接 403），.sig 插在 ? 之前；
    # rules_file 按清单目录相对解析，不带 query（token 多为路径绑定）。
    url=$(printf '%s' "$2" | sed 's/#.*$//')
    case "$url" in
        *'?'*) url_path="${url%%\?*}"; url_query="?${url#*\?}" ;;
        *) url_path="$url"; url_query="" ;;
    esac
    safe_name=$(printf '%s' "$tm_name" | tr -cd 'A-Za-z0-9_-')
    [ -n "$safe_name" ] || safe_name="src"
    url_tag=$(printf '%s' "$url" | cksum | awk '{print $1}')
    TM_CACHE="$CACHE_DIR/$safe_name-$url_tag-$PROFILE.txt"
    tm_meta="$TM_CACHE.meta"
    manifest="$TMPDIR_U/manifest.$safe_name.$url_tag.json"
    sig="$manifest.sig"
    download "$url_path$url_query" "$manifest" 65536 15 || return 1
    # P0-1：必须有签名并验签通过才信任清单内容
    if ! download "$url_path.sig$url_query" "$sig" 4096 15; then
        echo "update: 清单无签名，拒绝该源 ($tm_name)" >&2
        return 1
    fi
    if ! "$ENGINE" --verify-manifest "$manifest" "$sig" >/dev/null 2>&1; then
        echo "update: 清单验签失败，拒绝该源 ($tm_name)" >&2
        return 1
    fi
    rules_file=$(manifest_field rules_file "$manifest")
    sha=$(manifest_field sha256 "$manifest")
    TM_BLACK=$(manifest_num black "$manifest")
    TM_UPDATED=$(manifest_num updated "$manifest")
    TM_VERSION=$(manifest_field version "$manifest")
    TM_ADDED=$(manifest_num added "$manifest")
    TM_REMOVED=$(manifest_num removed "$manifest")
    tm_expires=$(manifest_num expires "$manifest")
    TM_SHA="$sha"
    if [ "$TM_UPDATED" -le 0 ]; then
        echo "update: 清单缺 updated 时间戳，拒绝该源 ($tm_name)" >&2
        return 1
    fi
    # rules_file 相对路径（P2）：允许子目录 sub/rules.txt.gz，
    # 拒绝绝对路径、scheme、反斜杠、% 编码、?/#、空段与 . / ..
    # 段（防清单把下载引到同站任意路径或穿越到上级目录）。
    case "$rules_file" in
        ''|/*|*//*|*/|*\\*|*%*|*'?'*|*'#'*|*:*|*[!A-Za-z0-9._/-]*)
            echo "update: 清单 rules_file 非法 ($rules_file)，拒绝该源 ($tm_name)" >&2
            return 1 ;;
    esac
    case "/$rules_file/" in
        */./*|*/../*)
            echo "update: 清单 rules_file 含穿越段 ($rules_file)，拒绝该源 ($tm_name)" >&2
            return 1 ;;
    esac
    case "$sha" in *[!0-9a-f]*|'') return 1 ;; esac
    [ "${#sha}" = "64" ] || return 1
    # 防重放：更旧拒绝；同时间戳换内容（sha 变而 updated 不增）也拒绝
    stored_upd=$(grep -E '^updated=' "$tm_meta" 2>/dev/null | cut -d= -f2)
    stored_sha=$(grep -E '^sha=' "$tm_meta" 2>/dev/null | cut -d= -f2)
    if [ -z "$stored_upd" ]; then
        # 旧版无 per-source 缓存记录：用全局 STATE 迁移判定
        stored_upd=$(state_get updated)
        stored_sha=$(state_get sha)
    fi
    case "$stored_upd" in ''|*[!0-9]*) stored_upd=0 ;; esac
    if [ "$stored_upd" -gt 0 ] && [ "$TM_UPDATED" -lt "$stored_upd" ]; then
        echo "update: 清单版本旧于已安装（重放降级），拒绝该源 ($tm_name)" >&2
        return 1
    fi
    if [ "$stored_upd" -gt 0 ] && [ "$TM_UPDATED" -eq "$stored_upd" ] && \
       [ -n "$stored_sha" ] && [ "$sha" != "$stored_sha" ]; then
        echo "update: 清单同时间戳内容变化（疑似重放换包），拒绝该源 ($tm_name)" >&2
        return 1
    fi
    # 清单过期提示（只提示不拒绝：签名有效时旧规则仍优于无规则）
    now_ts=$(date +%s)
    if [ "$tm_expires" -gt 0 ] && [ "$now_ts" -gt "$tm_expires" ]; then
        echo "update: 警告 清单已过期（$tm_name 版本 $TM_VERSION），服务器可能停更" >&2
    elif [ $((now_ts - TM_UPDATED)) -gt 3888000 ]; then
        echo "update: 警告 清单超过45天未更新（$tm_name 版本 $TM_VERSION）" >&2
    fi
    # 无变化且缓存完好：复用缓存参与合并，不重复下载规则包
    cache_sha=$(grep -E '^sha=' "$tm_meta" 2>/dev/null | cut -d= -f2)
    if [ "$sha" = "$cache_sha" ] && [ -s "$TM_CACHE" ]; then
        echo "update: 清单无变化，复用缓存 ($tm_name $TM_VERSION)"
        return 2
    fi
    base=$(printf '%s' "$url_path" | sed 's|/[^/]*$||')
    download "$base/$rules_file" "$TMPDIR_U/rules.$safe_name.gz" 8388608 60 || return 1
    actual=$(sha256sum "$TMPDIR_U/rules.$safe_name.gz" 2>/dev/null | awk '{print $1}')
    if [ "$actual" != "$sha" ]; then
        echo "update: sha256 校验失败，拒绝使用服务器规则 ($tm_name)" >&2
        return 1
    fi
    PACKAGE_BYTES=$((PACKAGE_BYTES + $(file_size "$TMPDIR_U/rules.$safe_name.gz")))
    if ! gzip -t "$TMPDIR_U/rules.$safe_name.gz" 2>/dev/null; then
        echo "update: 规则包 gzip 损坏，拒绝该源 ($tm_name)" >&2
        return 1
    fi
    gzip -dc "$TMPDIR_U/rules.$safe_name.gz" 2>/dev/null | head -c 33554433 > "$TMPDIR_U/server_rules.$safe_name.txt"
    sz=$(file_size "$TMPDIR_U/server_rules.$safe_name.txt")
    if [ "$sz" -le 0 ] || [ "$sz" -gt 33554432 ]; then
        echo "update: 解压后超限或为空，拒绝该源 ($tm_name)" >&2
        return 1
    fi
    cp -f "$TMPDIR_U/server_rules.$safe_name.txt" "$TM_CACHE.tmp.$$" && \
        mv -f "$TM_CACHE.tmp.$$" "$TM_CACHE" || return 1
    printf 'sha=%s\nupdated=%s\nversion=%s\n' "$sha" "$TM_UPDATED" "$TM_VERSION" \
        > "$tm_meta.tmp.$$" && mv -f "$tm_meta.tmp.$$" "$tm_meta"
    echo "update: 自有服务器规则验签通过 ($tm_name $TM_VERSION)"
    return 0
}
# 默认上游 raw 源（全量回退专用）：新 sources.conf 标 raw-full，
# 旧配置仍是 raw，按已知默认 URL 识别，避免轻量档被全量上游撑爆。
is_default_raw() {
    case "$1" in
        https://anti-ad.net/adguard.txt|\
        https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt)
            return 0 ;;
        *) return 1 ;;
    esac
}

[ -f "$DATA/sources.conf" ] || cp -f "$MODDIR/sources.conf" "$DATA/sources.conf" 2>/dev/null
inputs=""
manifest_ok=0; manifest_changed=0; manifest_failed=0
manifest_max_black=0; manifest_sources_sha=""
FIRST_SHA=""; FIRST_VERSION=""; FIRST_UPDATED=0; FIRST_ADDED=0; FIRST_REMOVED=0
# 1) 清单源：全部尝试并合并去重（v3.1 P1-6，自加清单源不再被
#    默认源遮蔽；任一成功即可，失败源明示但不拖垮其余源）
while IFS='|' read -r name url type || [ -n "$name" ]; do
    name=$(printf '%s' "$name" | tr -d '\r'); url=$(printf '%s' "$url" | tr -d '\r')
    type=$(printf '%s' "$type" | tr -d '\r')
    case "$name" in ''|'#'*) continue ;; esac
    [ "$type" = "$MANIFEST_TYPE" ] || continue
    case "$url" in
        http://*) echo "update: 清单源走 HTTP（$name），靠 Ed25519 签名防篡改" >&2 ;;
    esac
    try_manifest "$name" "$url"
    rc=$?
    if [ $rc -eq 0 ] || [ $rc -eq 2 ]; then
        inputs="$inputs $TM_CACHE"
        manifest_ok=$((manifest_ok + 1))
        [ $rc -eq 0 ] && manifest_changed=$((manifest_changed + 1))
        [ "$TM_BLACK" -gt "$manifest_max_black" ] && manifest_max_black="$TM_BLACK"
        manifest_sources_sha="$manifest_sources_sha $TM_SHA"
        if [ -z "$FIRST_SHA" ]; then
            FIRST_SHA="$TM_SHA"; FIRST_VERSION="$TM_VERSION"
            FIRST_UPDATED="$TM_UPDATED"; FIRST_ADDED="$TM_ADDED"
            FIRST_REMOVED="$TM_REMOVED"
        fi
    else
        manifest_failed=$((manifest_failed + 1))
        echo "update: 清单源不可用 ($name)" >&2
    fi
done < "$DATA/sources.conf"
# 2) 自加 raw 源：两档都真合并（P1-6）。未签名，源站可放行任意
#    广告域或整域误拦，明示警告并计入状态；每次同步都下载，
#    轻量档加 raw 源会增加流量（源文件大小即每次同步流量）。
user_raw_ok=0; raw_failed=0; raw_idx=0
while IFS='|' read -r name url type || [ -n "$name" ]; do
    name=$(printf '%s' "$name" | tr -d '\r'); url=$(printf '%s' "$url" | tr -d '\r')
    type=$(printf '%s' "$type" | tr -d '\r')
    case "$name" in ''|'#'*) continue ;; esac
    [ "$type" = "raw" ] || continue
    is_default_raw "$url" && continue
    raw_idx=$((raw_idx + 1))
    if [ "$raw_idx" -gt 8 ]; then
        echo "update: raw 源超过8个，忽略多余源 ($name)" >&2; raw_failed=$((raw_failed + 1)); continue
    fi
    UNSIGNED_SOURCES=$((UNSIGNED_SOURCES + 1))
    case "$url" in
        http://*) echo "update: 警告 未签名 HTTP 规则源 ($name)，内容可被中间人替换" >&2 ;;
        *) echo "update: 警告 未签名规则源 ($name)，请确认源站可信" >&2 ;;
    esac
    if download "$url" "$TMPDIR_U/user_raw_$raw_idx.txt" 16777216 30; then
        inputs="$inputs $TMPDIR_U/user_raw_$raw_idx.txt"
        user_raw_ok=$((user_raw_ok + 1))
        PACKAGE_BYTES=$((PACKAGE_BYTES + $(file_size "$TMPDIR_U/user_raw_$raw_idx.txt")))
        echo "update: 自加规则源下载成功 ($name)"
    else
        raw_failed=$((raw_failed + 1))
        echo "update: 自加规则源失败 ($name)" >&2
    fi
done < "$DATA/sources.conf"
# 3) 默认上游 raw：仅全量档且清单全失败时回退（防逼降级见下方
#    90% 门槛）；轻量档永不用默认全量上游，避免轻量撑成全量。
fallback=0
if [ "$manifest_ok" -eq 0 ] && [ "$PROFILE" = "full" ]; then
    fallback=1
    while IFS='|' read -r name url type || [ -n "$name" ]; do
        name=$(printf '%s' "$name" | tr -d '\r'); url=$(printf '%s' "$url" | tr -d '\r')
        type=$(printf '%s' "$type" | tr -d '\r')
        case "$name" in ''|'#'*) continue ;; esac
        if [ "$type" = "raw-full" ]; then
            :
        elif [ "$type" = "raw" ] && is_default_raw "$url"; then
            :
        else
            continue
        fi
        raw_idx=$((raw_idx + 1))
        [ "$raw_idx" -gt 16 ] && continue
        UNSIGNED_SOURCES=$((UNSIGNED_SOURCES + 1))
        if download "$url" "$TMPDIR_U/upstream_$raw_idx.txt" 16777216 30; then
            inputs="$inputs $TMPDIR_U/upstream_$raw_idx.txt"
            PACKAGE_BYTES=$((PACKAGE_BYTES + $(file_size "$TMPDIR_U/upstream_$raw_idx.txt")))
            echo "update: 上游回退源下载成功 ($name)"
        else
            raw_failed=$((raw_failed + 1))
            echo "update: 上游回退源失败 ($name)" >&2
        fi
    done < "$DATA/sources.conf"
fi
# 2.5) v3.34 全量档公共补充源（full-extra）：只在全量档且云清单源全部
#      失败（回退）时下载；逐源净化，只把纯域名黑名单并入合并输入，
#      绝不并入白名单；失败只记警告（计入 extra_failed，不触发缩水拒绝）。
if [ "$manifest_ok" -eq 0 ] && [ "$PROFILE" = "full" ]; then
    extra_seen=0
    while IFS='|' read -r name url type || [ -n "$name" ]; do
        name=$(printf '%s' "$name" | tr -d '\r'); url=$(printf '%s' "$url" | tr -d '\r')
        type=$(printf '%s' "$type" | tr -d '\r')
        case "$name" in ''|'#'*) continue ;; esac
        [ "$type" = "full-extra" ] || continue
        [ "$EXTRA_RULES" -ge "$EXTRA_TOTAL_MAX" ] && continue
        extra_seen=$((extra_seen + 1))
        [ "$extra_seen" -gt 16 ] && continue
        rem_lines=$((EXTRA_TOTAL_MAX - EXTRA_RULES))
        maxl="$EXTRA_SRC_MAX"; [ "$rem_lines" -lt "$maxl" ] && maxl="$rem_lines"
        if ! download "$url" "$TMPDIR_U/extra_raw.txt" "$EXTRA_BYTES_MAX" 45; then
            EXTRA_FAILED=$((EXTRA_FAILED + 1))
            echo "update: 公共补充源下载失败 ($name)" >&2
            continue
        fi
        if ! sanitize_extra "$TMPDIR_U/extra_raw.txt" "$TMPDIR_U/extra_$extra_seen.txt" "$TMPDIR_U/extra.stat" "$maxl"; then
            rs=$(sed -n 's/.*rejected=\([a-z-]*\).*/\1/p' "$TMPDIR_U/extra.stat" 2>/dev/null)
            EXTRA_FAILED=$((EXTRA_FAILED + 1))
            echo "update: 公共补充源被拒（${rs:-unknown}）($name)" >&2
            continue
        fi
        got=$(sed -n 's/.*written=\([0-9]*\).*/\1/p' "$TMPDIR_U/extra.stat" 2>/dev/null)
        case "$got" in ''|*[!0-9]*) got=0 ;; esac
        if [ "$got" -le 0 ]; then
            EXTRA_FAILED=$((EXTRA_FAILED + 1))
            echo "update: 公共补充源无可解析域名 ($name)" >&2
            continue
        fi
        EXTRA_OK=$((EXTRA_OK + 1)); EXTRA_RULES=$((EXTRA_RULES + got))
        UNSIGNED_SOURCES=$((UNSIGNED_SOURCES + 1))
        inputs="$inputs $TMPDIR_U/extra_$extra_seen.txt"
        PACKAGE_BYTES=$((PACKAGE_BYTES + $(file_size "$TMPDIR_U/extra_raw.txt")))
        echo "update: 公共补充源已净化并入 ($name)：$got 条"
    done < "$DATA/sources.conf"
fi
if [ -z "$inputs" ]; then
    echo "update: 所有规则源失败，保留旧规则" >&2
    write_sync_status 1 "all-sources-failed"
    exit 1
fi
seed_sha=$(sha256sum "$MODDIR/seed_rules.txt" 2>/dev/null | awk '{print $1}')
# NOCHANGE 快捷路径：清单全无变化、无自加 raw、种子未变、
# 档位文件与上次合并结果一致 -> 不合并、不下载，刷新检查时间。
if [ "$manifest_ok" -gt 0 ] && [ "$manifest_changed" -eq 0 ] && \
   [ "$user_raw_ok" -eq 0 ] && [ "$raw_failed" -eq 0 ] && [ "$manifest_failed" -eq 0 ]; then
    stored_seed=$(state_get seed_sha)
    stored_merged=$(state_get merged_sha)
    local_merged=$(sha256sum "$TARGET" 2>/dev/null | awk '{print $1}')
    if [ "$seed_sha" = "$stored_seed" ] && [ -s "$TARGET" ] && \
       [ -n "$stored_merged" ] && [ "$stored_merged" = "$local_merged" ]; then
        echo "update: 清单哈希无变化，跳过下载规则包"
        write_sync_status 0 "nochange"
        emit_nochange
    fi
fi
yield_if_manual
# 4) 与本地种子合并去重、后缀最小化；合理性校验通过才原子替换
# shellcheck disable=SC2086
# shellcheck disable=SC2086
if ! run_wait "$ENGINE" --merge-rules --out "$TMPDIR_U/merged.txt" \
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
degraded=0; degraded_reason=""
if [ "$manifest_ok" -eq 0 ]; then
    # P1-10 防逼降级：清单不可达时 raw 回退约缩水一半且丢云端
    # 白名单/PCDN。曾同步成功过（有 STATE）且回退低于旧规则
    # 90% 一律拒绝保留旧规则；仅从未同步成功才允许并明示降级。
    if [ "$old_black" -gt 0 ] && \
       [ $((merged_black * 100)) -lt $((old_black * 90)) ]; then
        echo "update: 清单不可达且回退合并 $merged_black 低于旧规则 $old_black 的90%，拒绝降级保留旧规则" >&2
        write_sync_status 1 "fallback-downgrade-rejected"
        exit 1
    fi
    degraded=1; degraded_reason="raw-fallback"
    [ "$EXTRA_OK" -gt 0 ] && degraded_reason="raw-fallback+extra"
    echo "DEGRADED ${degraded_reason}：清单源不可达，本次为未签名回退规则（补充源 ${EXTRA_OK} 个/${EXTRA_RULES} 条）" >&2
fi
if { [ "$raw_failed" -gt 0 ] || [ "$manifest_failed" -gt 0 ]; } && [ "$old_black" -gt 0 ] && [ $((merged_black * 100)) -lt $((old_black * 90)) ]; then
    echo "update: 规则源不全且合并 $merged_black 低于旧规则 $old_black 的90%，拒绝静默缩水" >&2
    write_sync_status 1 "partial-source-shrink-rejected"
    exit 1
fi
if { [ "$raw_failed" -gt 0 ] || [ "$manifest_failed" -gt 0 ]; } && [ "$degraded" -eq 0 ]; then
    degraded=1; degraded_reason="partial-source-failed"
    echo "DEGRADED partial-source-failed：部分规则源失败，本次合并可能不完整" >&2
fi
if [ "$old_black" -gt 0 ] && [ $((merged_black * 2)) -lt "$old_black" ]; then
    echo "update: 合并黑名单 $merged_black 低于旧规则 $old_black 的一半，拒绝替换" >&2
    write_sync_status 1 "shrink-rejected"
    exit 1
fi
# 与清单计数偏差校验：下限对最大清单；上限仅单清单且无自加 raw
# 时适用（多源合并本就大于单清单计数）。
if [ "$manifest_ok" -gt 0 ] && [ "$manifest_max_black" -gt 0 ]; then
    low=$(( manifest_max_black * 80 / 100 ))
    if [ "$merged_black" -lt "$low" ]; then
        echo "update: 合并黑名单 $merged_black 低于清单计数 $manifest_max_black 的80%，拒绝替换" >&2
        exit 1
    fi
    if [ "$manifest_ok" -eq 1 ] && [ "$user_raw_ok" -eq 0 ] && [ "$EXTRA_OK" -eq 0 ]; then
        seed_black=$(count_black "$MODDIR/seed_rules.txt")
        high=$(( manifest_max_black + seed_black + (manifest_max_black + seed_black) / 10 + 100 ))
        if [ "$merged_black" -gt "$high" ]; then
            echo "update: 合并黑名单 $merged_black 与清单计数 $manifest_max_black 偏差过大，拒绝替换" >&2
            exit 1
        fi
    fi
fi
merged_sha=$(sha256sum "$TMPDIR_U/merged.txt" 2>/dev/null | awk '{print $1}')
local_sha=$(sha256sum "$TARGET" 2>/dev/null | awk '{print $1}')
now_ts=$(date +%s)
# 合并结果与现行档位文件完全一致：更新状态后按 NOCHANGE 返回
# （自加 raw 源每次都下载，靠此避免无谓替换与 .prev  churn）
if [ -n "$merged_sha" ] && [ "$merged_sha" = "$local_sha" ] && [ -s "$TARGET" ]; then
    if [ "$manifest_ok" -gt 0 ]; then
        sources_sha=$(printf '%s' "$manifest_sources_sha" | sha256sum | awk '{print $1}')
        printf 'sha=%s\nseed_sha=%s\npackage_bytes=%s\nupdated=%s\nversion=%s\nmerged_sha=%s\nmerged_black=%s\nadded=%s\nremoved=%s\nchecked_at=%s\ndegraded=%s\nsources_sha=%s\n' \
            "$FIRST_SHA" "$seed_sha" "$PACKAGE_BYTES" "$FIRST_UPDATED" \
            "$FIRST_VERSION" "$merged_sha" "$merged_black" "$FIRST_ADDED" \
            "$FIRST_REMOVED" "$now_ts" "$degraded" "$sources_sha" \
            > "$STATE.tmp.$$" && mv -f "$STATE.tmp.$$" "$STATE"
    fi
    write_sync_status "$degraded" "${degraded_reason:-nochange}"
    echo "update: 合并结果无变化"
    emit_nochange
fi
yield_if_manual
if ! lock_acquire_main "同步规则" 30; then
    echo "update: 规则替换等待主锁超时，保留旧规则" >&2; exit 1
fi
# P1-11：替换前保留上一版备份（档位规则+状态+统计），供回滚；
# 防重放会拒绝更旧清单，回滚只能靠本地 .prev。
if [ -s "$TARGET" ]; then
    cp -f "$TARGET" "$TARGET.prev" 2>/dev/null
    [ -f "$STATE" ] && cp -f "$STATE" "$STATE.prev" 2>/dev/null
    [ -f "$STATS" ] && cp -f "$STATS" "$STATS.prev" 2>/dev/null
fi
mv -f "$TMPDIR_U/merged.txt" "$TARGET" || exit 1
"$ENGINE" --fsync "$TARGET" "$DATA" 2>/dev/null
[ -f "$TMPDIR_U/stats.txt" ] || printf 'final_black=%s\nupdated=%s\n' "$merged_black" "$now_ts" > "$TMPDIR_U/stats.txt"
grep -vE '^(updated|checked_at|package_bytes|degraded|unsigned_sources)=' \
    "$TMPDIR_U/stats.txt" > "$TMPDIR_U/stats.clean" 2>/dev/null && \
    mv -f "$TMPDIR_U/stats.clean" "$TMPDIR_U/stats.txt"
printf 'updated=%s\nchecked_at=%s\npackage_bytes=%s\ndegraded=%s\nunsigned_sources=%s\n' \
    "$now_ts" "$now_ts" "$PACKAGE_BYTES" "$degraded" "$UNSIGNED_SOURCES" \
    >> "$TMPDIR_U/stats.txt"
mv -f "$TMPDIR_U/stats.txt" "$STATS" 2>/dev/null
if [ "$manifest_ok" -gt 0 ]; then
    sources_sha=$(printf '%s' "$manifest_sources_sha" | sha256sum | awk '{print $1}')
    printf 'sha=%s\nseed_sha=%s\npackage_bytes=%s\nupdated=%s\nversion=%s\nmerged_sha=%s\nmerged_black=%s\nadded=%s\nremoved=%s\nchecked_at=%s\ndegraded=%s\nsources_sha=%s\n' \
        "$FIRST_SHA" "$seed_sha" "$PACKAGE_BYTES" "$FIRST_UPDATED" \
        "$FIRST_VERSION" "$merged_sha" "$merged_black" "$FIRST_ADDED" \
        "$FIRST_REMOVED" "$now_ts" "$degraded" "$sources_sha" \
        > "$STATE.tmp.$$" && mv -f "$STATE.tmp.$$" "$STATE"
    "$ENGINE" --fsync "$STATE" "$DATA" "$STATS" 2>/dev/null
fi
write_sync_status "$degraded" "${degraded_reason:-ok}"
echo "update: $PROFILE 规则已更新（黑名单 $merged_black）"
exit 0
