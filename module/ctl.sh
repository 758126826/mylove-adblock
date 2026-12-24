#!/system/bin/sh
# My Love 去广告控制接口：WebUI 与引擎的唯一接口，status 输出 JSON。
# 环境变量覆盖仅供本地测试：ML_MODDIR / ML_DATA / ML_IPTABLES / ML_IP6TABLES
case "$0" in */*) MODDIR="${0%/*}" ;; *) MODDIR="." ;; esac
MODDIR="${ML_MODDIR:-$MODDIR}"
# PATH 硬化：service 上下文 PATH 可能极简，裸命令（getprop/iptables 等）会找不到
PATH="/system/bin:/system/xbin:/vendor/bin:/sbin:/data/adb/ksu/bin:/data/adb/magisk:$PATH"
export PATH
DATA="${ML_DATA:-/data/adb/young_hosts}"
ENGINE="$MODDIR/young_hosts"
CHAIN="NET_DNS_Q"
CHAIN_IN="NET_DNS_Q_IN"
CHAIN_TMP="NET_DNS_Q_T"
CHAIN_IN_TMP="NET_DNS_Q_IN_T"
CUR_CHAIN="$CHAIN"; CUR_CHAIN_IN="$CHAIN_IN"; DEEP_IN_BUILT=0
# v3.3 深度净化（模式二，默认关、手动开、按应用）：SNI 只看 TCP 443
# 连接头几包（connbytes），DoH 只封已知 DoH 专用 IP 的 443，CNAME
# 靠 CONNMARK 标记深度应用的 DNS 查询、INPUT 链按 connmark 把应答
# 送同一 NFQUEUE。深度规则全部软失败（模块不支持只丢该项能力，
# 绝不拖垮 DNS 拦截主链）。
DEEP_MARK="0x4d4c0000/0xffff0000"
DOH_IPS4="8.8.8.8 8.8.4.4 1.1.1.1 1.0.0.1 9.9.9.9 149.112.112.112 94.140.14.14 94.140.15.15 208.67.222.222 208.67.220.220 223.5.5.5 223.6.6.6 1.12.12.12 120.53.53.53"
DOH_IPS6="2001:4860:4860::8888 2001:4860:4860::8844 2606:4700:4700::1111 2606:4700:4700::1001 2620:fe::fe 2620:fe::9 2a10:50c0::ad1:ff 2a10:50c0::ad2:ff"
IPT="${ML_IPTABLES:-iptables}"
IP6T="${ML_IP6TABLES:-ip6tables}"
PACKAGES_LIST="${ML_PACKAGES_LIST:-/data/system/packages.list}"
CURL_BIN="${ML_CURL:-curl}"
WGET_BIN="${ML_WGET:-wget}"
BUSYBOX_BIN="${ML_BUSYBOX:-busybox}"
SYNC_TMP=""; ADD_TMP1=""; ADD_TMP2=""
# v3.44 诊断/上传截断口径统一：日志查看与 truncated 标记同为
# LOG_TAIL；点击记录诊断 full 与 get-a11y-clicks 同为 CLICK_TAIL
#（diag-part 小包受桥上限单独更小，见 cmd_diag_part）
LOG_TAIL=16384; CLICK_TAIL=16384
# v3.47 跳过规则库默认地址（Young 自己的规则库，https + sha256 +
# Ed25519 验签）：对话框默认填好，用户可直接更新，也可删掉换别人的；
# 删掉后不再自动填回（skip_rules_url_default_v347 标记记用户选择）
DEFAULT_SKIP_RULES_URL="https://raw.githubusercontent.com/758126826/mylove-adblock/main/server/mylove-hosts/skip_rules.json"
mkdir -p "$DATA" 2>/dev/null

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
        # 陈旧锁回收：持有者已死或 pid 已被复用（启动时刻不符）。
        # owner 空/半写可能是赢家刚 mkdir 还没写完：宽限 5 秒不抢，
        # 否则双持有（P2 锁 owner 窗口竞态）。
        if [ -f "$lockdir/owner" ]; then
            read -r o_pid o_label o_ts o_ps < "$lockdir/owner" 2>/dev/null
            case "$o_pid" in
                ''|*[!0-9]*)
                    lock_mtime=$(stat -c %Y "$lockdir" 2>/dev/null)
                    case "$lock_mtime" in ''|*[!0-9]*) lock_mtime=0 ;; esac
                    if [ $(( $(date +%s) - lock_mtime )) -lt 5 ]; then
                        [ "$(date +%s)" -ge "$deadline" ] && { LOCK_BUSY_OWNER="$ownerfile"; return 1; }
                        sleep 0.2 2>/dev/null || sleep 1; continue
                    fi
                    mv "$lockdir" "$lockdir.stale.$$" 2>/dev/null && rm -rf "$lockdir.stale.$$"; continue ;;
                *)
                    if ! kill -0 "$o_pid" 2>/dev/null; then
                        mv "$lockdir" "$lockdir.stale.$$" 2>/dev/null && rm -rf "$lockdir.stale.$$"; continue
                    fi
                    cur_ps=$(proc_start "$o_pid")
                    if [ -n "$o_ps" ] && [ -n "$cur_ps" ] && [ "$cur_ps" != "$o_ps" ]; then
                        mv "$lockdir" "$lockdir.stale.$$" 2>/dev/null && rm -rf "$lockdir.stale.$$"; continue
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
    read -r m_pid m_ts m_ps < "$DATA/.manual_sync" 2>/dev/null
    case "$m_pid" in ''|*[!0-9]*) rm -f "$DATA/.manual_sync"; return 1 ;; esac
    kill -0 "$m_pid" 2>/dev/null || { rm -f "$DATA/.manual_sync"; return 1; }
    # PID 复用判活加强：启动时刻不符视为陈旧标记（旧格式无 m_ps 时
    # 退回 cmdline 身份核对，避免无关进程长期挡住自动同步）
    if [ -n "$m_ps" ]; then
        cur_ps=$(proc_start "$m_pid")
        if [ -n "$cur_ps" ] && [ "$cur_ps" != "$m_ps" ]; then
            rm -f "$DATA/.manual_sync"; return 1
        fi
    elif [ -r "/proc/$m_pid/cmdline" ]; then
        m_cmd=$(tr '\0' ' ' < "/proc/$m_pid/cmdline" 2>/dev/null)
        case "$m_cmd" in *ctl.sh*) ;; *) rm -f "$DATA/.manual_sync"; return 1 ;; esac
    fi
    return 0
}
# 进程身份：pid 活着 + 启动时刻相符（无记录时查 cmdline 含特征串）
pid_identity_ok() { # pid start feature
    case "$1" in ''|*[!0-9]*|0|1) return 1 ;; esac
    kill -0 "$1" 2>/dev/null || return 1
    if [ -n "$2" ]; then
        cur_ps=$(proc_start "$1")
        [ -z "$cur_ps" ] || [ "$cur_ps" = "$2" ] || return 1
        return 0
    fi
    if [ -n "$3" ] && [ -r "/proc/$1/cmdline" ]; then
        p_cmd=$(tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null)
        case "$p_cmd" in *"$3"*) return 0 ;; *) return 1 ;; esac
    fi
    return 0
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
    if [ "$v" -ge 1 ] && [ "$v" -le 65535 ]; then echo "$v"; else echo 42137; fi
}
json_escape() {
    printf '%s' "$1" | tr -d '\000-\010\013\014\016-\037\177' | sed 's/\\/\\\\/g; s/"/\\"/g; s/	/\\t/g'
}
json_swap_field() { # $1 字段名 $2 新值(base64)：stdin JSON 换字段值
    # v3.40 不用 sed 分隔符：base64 含 / 时旧写法报错打坏上传
    # JSON。改 awk 按子串定位替换，值里任何字符都不影响。
    awk -v f="$1" -v v="$2" '{
        key = "\"" f "\":\""
        i = index($0, key)
        if (i > 0) {
            rest = substr($0, i + length(key))
            j = index(rest, "\"")
            if (j > 0) $0 = substr($0, 1, i + length(key) - 1) v substr(rest, j)
        }
        print
    }'
}
# ---------- 引擎进程身份（P0-3：防 PID 复用误杀） ----------
daemon_pid() {
    pid=$(cat "$DATA/daemon.pid" 2>/dev/null | tr -d ' \r\n')
    case "$pid" in ''|*[!0-9]*|0|1) echo ""; return ;; esac
    kill -0 "$pid" 2>/dev/null || { echo ""; return; }
    if [ -r "/proc/$pid/cmdline" ]; then
        cmd=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null)
        comm=$(cat "/proc/$pid/comm" 2>/dev/null)
        # 身份收紧（v3.3）：模块目录名就是 young_hosts，旧版
        # *young_hosts* 通配会把 ctl.sh/service.sh/update_rules.sh
        # 进程误认引擎——daemon.pid 陈旧且 PID 被 ctl 进程复用时，
        # status 的 SIGUSR1 能杀掉无关 ctl 进程（已复现），start
        # 会误判引擎已在跑而不拉起（已暂停假象）。真引擎特征：
        # comm=dns_guard（prctl 改名后）或 young_hosts（改名前），
        # 且 cmdline 带 --daemon 参数。僵尸进程 cmdline 为空，
        # 不再误认存活（flock 已随退出释放，可正常重新拉起）。
        case "$comm" in dns_guard|young_hosts) ;; *) echo ""; return ;; esac
        case " $cmd " in *" --daemon "*) echo "$pid" ;; *) echo "" ;; esac
        return
    fi
    # 无 /proc 可读时退回 kill -0（Android 正常有 /proc）
    echo "$pid"
}
# ---------- 无看护（v1.7，Young 明确要求） ----------
# 不做意外死亡自动拉起（耗电）：引擎进程内永生设计（瞬时错误
# 进程内重建/退避重试、分配失败降级、绝不 exit），从源头不死。
# 升级时清掉 v1.6 遗留看护进程，避免旧看护继续轮询拉起。
desired_get() { cat "$DATA/.engine_desired" 2>/dev/null | tr -d ' \r\n'; }
desired_set() { printf '%s\n' "$1" > "$DATA/.engine_desired" 2>/dev/null; }
# v3.3 停止授权标记：引擎只认授权 SIGTERM（desired=off 或本标记
# 匹配），仓外进程误发的 TERM 被忽略并留痕，不再自动关闭。
# 内容 "<ctl pid> <epoch> <引擎 pid>"，引擎校验发送者=ctl pid、
# 目标=自身 pid、120 秒内有效。stop 前写、start 时清、引擎启动
# 时也清陈旧标记。kill 若是外部程序发送者对不上，desired=off
# 仍放行；最坏 ctl stop 5 秒后 kill -9 兜底，不会停不掉。
stop_marker_write() { # engine_pid
    printf '%s %s %s\n' "$$" "$(date +%s)" "$1" \
        > "$DATA/.stop_requested.tmp.$$" 2>/dev/null \
        && mv -f "$DATA/.stop_requested.tmp.$$" "$DATA/.stop_requested" 2>/dev/null
    rm -f "$DATA/.stop_requested.tmp.$$" 2>/dev/null
}
stop_marker_clear() { rm -f "$DATA/.stop_requested" 2>/dev/null; }
watchdog_pid() { echo ""; }
kill_legacy_watchdog() {
    wpid=$(cat "$DATA/watchdog.pid" 2>/dev/null | tr -d ' \r\n')
    case "$wpid" in ''|*[!0-9]*|0|1) ;;
        *) if [ -r "/proc/$wpid/cmdline" ]; then
               cmd=$(tr '\0' ' ' < "/proc/$wpid/cmdline" 2>/dev/null)
               comm=$(cat "/proc/$wpid/comm" 2>/dev/null)
               # 收紧（v3.3）：只认 "ctl.sh watchdog" 相邻参数且
               # 本体是 shell；旧 *ctl.sh*watchdog* 通配下，cmdline
               # 里同时出现两词的无关进程（PID 复用）会被误杀。
               # 引擎 cmdline 不含 ctl.sh，永远不会命中这里。
               case "$cmd" in *"ctl.sh watchdog"|*"ctl.sh watchdog "*)
                   case "$comm" in sh|bash|mksh|ash|'') kill "$wpid" 2>/dev/null ;; esac ;;
               esac
           fi ;;
    esac
    rm -f "$DATA/watchdog.pid" 2>/dev/null
    rm -rf "$DATA/.watchdog.lock.d" 2>/dev/null
}
launch_watchdog() { kill_legacy_watchdog; }
elog() {
    printf '[%s] %s\n' "$(date '+%m-%d %H:%M:%S' 2>/dev/null)" "$1" \
        >> "$DATA/engine.log" 2>/dev/null
}
cmd_watchdog() {
    # v3.10 低频看护：service 后台循环每 5 分钟调 watchdog-check
    # 存活检查（只 kill -0，省电）；本命令保留兼容，报看护状态。
    kill_legacy_watchdog
    echo '{"ok":true,"watchdog":"5min-liveness"}'
}
# v3.10 存活检查自动拉起：引擎被外部 SIGTERM 杀掉（真机 pid1384
# root 反复杀、desired=on）后无机制恢复=广告全放行。只在
# desired=on、模块未禁用、引擎确实不在时拉起；每小时最多 6 次
# 防崩溃循环耗电，超限留痕停拉（手动启动不受限）。
# ---------- v3.35 广告清理运行时：前台检测 / 速度读写 ----------
# 为什么重写（v3.34 的退避真机回归）：旧版只看 browser_tree.txt 首行签名，
# 而该文件只在"浏览器被扫描"时才重写；浏览器退出后文件仍在、内容不变，
# 于是任何 App 在前台待够 15 分钟都会被全局降到 1 档（日志里 12-23 23:29、
# 12-24 00:20/02:44/05:10/07:18 连降），跳过酷安开屏这类操作变慢。
# 现改为三重门：①当前焦点确实是浏览器且浏览器在清理名单里；②browser_tree.txt
# 最近 15 分钟更新过；③页面摘要连续 3 轮不变。三者同时成立才降一档（最低 1
# 档，永不降到 0），离开浏览器/页面变化/改速度/满 2 小时立刻恢复，恢复后
# 30 分钟冷却。降档与恢复都写 Settings.Global 并回读校验，写不进去就保持
# 原档、日志说明一次，绝不留下"看着降了其实没降"的状态。
# config.conf 里用户选的 a11y_speed 永不修改。
fg_pkg() { # 当前焦点包名；读不到输出空（调用方按"未知"处理，不猜）
    _fg=""
    if command -v dumpsys >/dev/null 2>&1; then
        # 1) 标准段：mCurrentFocus=Window{.. u0 包名/Activity}
        _fg=$(dumpsys window 2>/dev/null | grep -m 1 'mCurrentFocus=' | sed -n 's/.*[ {]\([A-Za-z0-9_.]*\)\/.*/\1/p')
        # 2) mFocusedApp：输入法/弹窗盖住窗口时更接近真实前台
        if [ -z "$_fg" ]; then
            _fg=$(dumpsys window 2>/dev/null | grep -m 1 'mFocusedApp=' | sed -n 's/.*[ {]\([A-Za-z0-9_.]*\)\/.*/\1/p')
        fi
        # 3) 精简 dumpsys：只有 windows 段
        if [ -z "$_fg" ]; then
            _fg=$(dumpsys window windows 2>/dev/null | grep -m 1 'mCurrentFocus=' | sed -n 's/.*[ {]\([A-Za-z0-9_.]*\)\/.*/\1/p')
        fi
        # 4) 屏蔽 window 段的 ROM：ActivityManager 的 resumed 记录
        if [ -z "$_fg" ]; then
            _fg=$(dumpsys activity activities 2>/dev/null | grep -m 1 -E 'mResumedActivity|topResumedActivity' | sed -n 's/.*[ {]\([A-Za-z0-9_.]*\)\/.*/\1/p')
        fi
        # 5) 兜底：dumpsys activity top 的 ACTIVITY 行
        if [ -z "$_fg" ]; then
            _fg=$(dumpsys activity top 2>/dev/null | grep -m 1 -E '^ *ACTIVITY ' | sed -n 's/^ *ACTIVITY *\([A-Za-z0-9_.]*\)\/.*/\1/p')
        fi
    fi
    case "$_fg" in *[!A-Za-z0-9_.]*|'') _fg="" ;; esac
    printf '%s\n' "$_fg"
}
browser_pkg() { # $1 → 0=浏览器（与小应用 isBrowser 同口径，另补常见厂商浏览器）
    case "$1" in
        com.android.chrome|com.chrome.beta|com.chrome.dev|com.chrome.canary|\
        com.microsoft.emmx|mark.via|mark.via.gp|com.tencent.mtt|com.UCMobile|\
        com.quark.browser|com.brave.browser|com.kiwibrowser.browser|\
        com.opera.browser|com.opera.mini.native|com.vivaldi.browser|\
        com.sec.android.app.sbrowser|com.sec.android.app.sbrowser.beta|\
        com.mi.globalbrowser|com.miui.browser|com.huawei.browser|com.heytap.browser|\
        com.vivo.browser|com.android.browser|com.baidu.browser.apps|com.sogou.activity.src|\
        org.mozilla.firefox|org.mozilla.firefox_beta|com.duckduckgo.mobile.android|\
        com.qwant.liberty|org.torproject.torbrowser|com.yandex.browser)
            return 0 ;;
    esac
    case "$1" in
        *browser*|*sbrowser*|*chrome*|*firefox*|*vivaldi*|*duckduckgo*|*ecosia*|*torbrowser*|\
        *yandex*|*sogou.activity*|*quark*|*ucmobile*) return 0 ;;
    esac
    return 1
}
screen_on() { # on|off|unknown（读不到按 unknown，调用方不据此改行为）
    if ! command -v dumpsys >/dev/null 2>&1; then echo unknown; return; fi
    _w=$(dumpsys power 2>/dev/null | sed -n 's/.*mWakefulness=\([A-Za-z]*\).*/\1/p' | head -n 1)
    case "$_w" in
        Awake|Waking) echo on ;;
        Asleep|Dozing) echo off ;;
        *) _s=$(dumpsys power 2>/dev/null | sed -n 's/.*mScreenOn=\(true\|false\).*/\1/p' | head -n 1)
           case "$_s" in true) echo on ;; false) echo off ;; *) echo unknown ;; esac ;;
    esac
}
file_age() { # $1 文件 → 秒（改不到输出空）
    [ -f "$1" ] || return 1
    _m=$(stat -c %Y "$1" 2>/dev/null)
    case "$_m" in ''|*[!0-9]*) _m=$(date -r "$1" +%s 2>/dev/null) ;; esac
    case "$_m" in ''|*[!0-9]*) return 1 ;; esac
    _n="${ML_NOW:-$(date +%s)}"; case "$_n" in ''|*[!0-9]*) _n=$(date +%s) ;; esac
    _age=$((_n - _m)); [ "$_age" -lt 0 ] && _age=0
    printf '%s\n' "$_age"
}
browser_tree_sig() { # 节点树首行的稳定指纹：只取计数/状态字段，剔除 time=/ageMs= 这类每轮都变的
    [ -f "$FLOAT_DIR/browser_tree.txt" ] || return 1
    head -n 1 "$FLOAT_DIR/browser_tree.txt" 2>/dev/null | tr -d '\r' | tr ' ' '\n' | \
        grep -E '^(pkg|root|rootPkg|win|window|type|layer|nodes|visible|clickable|editable|scrollable|texts|ad|adLabels|skip|corner|evidence|mask|fullscreen|splash|strong)=' | \
        tr '\n' ' ' | cut -c1-240
}
a11y_speed_eff() { # Settings.Global 里真正生效的速度；读不到输出空
    command -v settings >/dev/null 2>&1 || return 1
    _v=$(settings get global mylove_a11y_speed 2>/dev/null | tr -d ' \r\n')
    case "$_v" in 0|1|2) printf '%s\n' "$_v" ;; *) return 1 ;; esac
}
a11y_speed_write() { # $1 目标档：写完回读一致才算成功（写不进去就如实失败）
    case "$1" in 0|1|2) ;; *) return 1 ;; esac
    command -v settings >/dev/null 2>&1 || return 1
    [ "$(a11y_speed_eff)" = "$1" ] && return 0
    settings put global mylove_a11y_speed "$1" >/dev/null 2>&1 || return 1
    [ "$(a11y_speed_eff)" = "$1" ]
}
a11y_browser_foreground() { # 前台真浏览器 且 在清理名单里（不在名单里根本不会扫，节点树不会更新）
    _bfg=$(fg_pkg)
    [ -n "$_bfg" ] || return 1
    browser_pkg "$_bfg" || return 1
    [ -f "$DATA/a11y_apps.txt" ] || return 1
    grep -qixF "$_bfg" "$DATA/a11y_apps.txt" 2>/dev/null
}
a11y_backoff_release() { # $1 目标档；成功（或已是该值）回 0，写不进去回 1 且保留状态下轮再试
    _tgt="$1"
    if a11y_speed_write "$_tgt"; then
        rm -f "$DATA/.a11y_backoff" "$DATA/.a11y_backoff_obs"
        printf '%s\n' "$(date +%s)" > "$DATA/.a11y_backoff_cool" 2>/dev/null
        return 0
    fi
    printf '%s\n' "$(date +%s)" > "$DATA/.a11y_backoff_cool" 2>/dev/null
    return 1
}
a11y_scan_backoff() {
    st="$DATA/.a11y_backoff"; obs="$DATA/.a11y_backoff_obs"; cool="$DATA/.a11y_backoff_cool"
    cfgsp=$(cfg_enum a11y_speed 2 0 1 2)
    now="${ML_NOW:-$(date +%s)}"; case "$now" in ''|*[!0-9]*) now=$(date +%s) ;; esac
    # v3.35 漂移自愈：没有退避状态、但运行时速度和配置不一致（v3.34 降档后
    # 没恢复干净的用户、或在系统里手改过全局值），按配置纠正一次。
    if [ ! -f "$st" ]; then
        _eff=$(a11y_speed_eff 2>/dev/null)
        if [ -n "$_eff" ] && [ "$_eff" != "$cfgsp" ] && a11y_speed_write "$cfgsp"; then
            elog "运行时清理速度($_eff)与配置($cfgsp)不一致，已按配置纠正"
        fi
    fi
    if [ "$(cfg_bool a11y_clean 0)" != "1" ] || [ "$(a11y_running)" != "true" ]; then
        if [ -f "$st" ]; then
            if a11y_backoff_release "$cfgsp"; then
                elog "广告清理已关闭，清理速度恢复 $cfgsp 档"
            else
                elog "广告清理已关闭，但恢复 $cfgsp 档写入失败（Settings.Global 被拒），下轮重试"
            fi
        fi
        rm -f "$st" "$obs"
        return 0
    fi
    if [ -f "$st" ]; then
        # —— 已降档：任一恢复条件成立就恢复（离开浏览器是最常见的那条）——
        bo_lvl=0; bo_cfg=""; bo_since=0; bo_sig=""
        while IFS='=' read -r k v; do
            case "$k" in lvl) bo_lvl=$v ;; cfg) bo_cfg=$v ;; since) bo_since=$v ;; sig) bo_sig=$v ;; esac
        done < "$st" 2>/dev/null
        case "$bo_since" in ''|*[!0-9]*) bo_since=0 ;; esac
        bo_reason=""
        [ "$bo_cfg" != "$cfgsp" ] && bo_reason="用户改了清理速度"
        if [ -z "$bo_reason" ] && [ $((now - bo_since)) -gt 7200 ]; then
            bo_reason="退避已满 2 小时"
        fi
        if [ -z "$bo_reason" ] && ! a11y_browser_foreground; then
            bo_reason="浏览器已不在前台"
        fi
        if [ -z "$bo_reason" ]; then
            bo_age=$(file_age "$FLOAT_DIR/browser_tree.txt")
            case "$bo_age" in
                ''|*[!0-9]*) bo_reason="浏览器节点树取不到" ;;
                *) [ "$bo_age" -gt 900 ] && bo_reason="浏览器节点树 $((bo_age / 60)) 分钟没更新" ;;
            esac
        fi
        if [ -z "$bo_reason" ] && [ -n "$bo_sig" ]; then
            bo_cur=$(browser_tree_sig)
            [ -n "$bo_cur" ] && [ "$bo_cur" != "$bo_sig" ] && bo_reason="页面节点有变化"
        fi
        if [ -n "$bo_reason" ]; then
            if a11y_backoff_release "$cfgsp"; then
                elog "浏览器扫描退避结束（$bo_reason），清理速度恢复 $cfgsp 档"
            else
                elog "浏览器扫描退避结束（$bo_reason），但恢复 $cfgsp 档写入失败（Settings.Global 被拒），下轮重试"
            fi
        fi
        return 0
    fi
    # —— 未降档：冷却期内、或三重门不满足，一律不降 ——
    if [ -f "$cool" ]; then
        ct=$(cat "$cool" 2>/dev/null | tr -d ' \r\n')
        case "$ct" in ''|*[!0-9]*) ct=0 ;; esac
        if [ $((now - ct)) -lt 1800 ] && [ $((now - ct)) -ge 0 ]; then
            rm -f "$obs"; return 0
        fi
        rm -f "$cool"
    fi
    # 只允许极速(2)临时降到快(1)：稳(1)/稳(0)不再往下压，0 档已是省电档，
    # 再降只会让开屏跳过更慢（v3.34 全局降档的教训）
    case "$cfgsp" in 0|1) rm -f "$obs"; return 0 ;; esac
    a11y_browser_foreground || { rm -f "$obs"; return 0; }
    tr_age=$(file_age "$FLOAT_DIR/browser_tree.txt")
    case "$tr_age" in ''|*[!0-9]*) rm -f "$obs"; return 0 ;; esac
    [ "$tr_age" -le 900 ] || { rm -f "$obs"; return 0; }
    tr_sig=$(browser_tree_sig)
    [ -n "$tr_sig" ] || { rm -f "$obs"; return 0; }
    obs_sig=""; obs_same=0
    if [ -f "$obs" ]; then
        while IFS='=' read -r k v; do
            case "$k" in sig) obs_sig=$v ;; same) obs_same=$v ;; esac
        done < "$obs" 2>/dev/null
    fi
    case "$obs_same" in ''|*[!0-9]*) obs_same=0 ;; esac
    if [ -n "$obs_sig" ] && [ "$obs_sig" = "$tr_sig" ]; then obs_same=$((obs_same + 1)); else obs_same=0; fi
    if [ "$obs_same" -ge 2 ]; then   # 含本轮共 3 轮 ≈ 15 分钟
        bo_new=$((cfgsp - 1)); [ "$bo_new" -lt 1 ] && bo_new=1
        if a11y_speed_write "$bo_new"; then
            printf 'lvl=%s\ncfg=%s\nsince=%s\nsig=%s\n' "$((cfgsp - bo_new))" "$cfgsp" "$now" "$tr_sig" \
                > "$st.tmp.$$" 2>/dev/null && mv -f "$st.tmp.$$" "$st" 2>/dev/null
            rm -f "$obs"
            elog "浏览器页面连续 3 轮（约 15 分钟）无变化，清理速度临时降 $cfgsp→$bo_new 档（离开浏览器/页面变化/改速度/2 小时后自动恢复）"
        else
            rm -f "$obs"
            printf '%s\n' "$now" > "$cool" 2>/dev/null
            elog "浏览器页面长时间无变化，但写 Settings.Global 降档失败（权限受限），保持 $cfgsp 档"
        fi
        return 0
    fi
    printf 'sig=%s\nsame=%s\n' "$tr_sig" "$obs_same" > "$obs.tmp.$$" 2>/dev/null \
        && mv -f "$obs.tmp.$$" "$obs" 2>/dev/null
    return 0
}
# v3.35 启动页快照留存（尽力而为）：splash_tree.txt 由小应用"覆盖写"，
# 应用首页的节点树会把它顶掉，诊断里就只剩信息流（v3.34 起的老问题）。
# 这里在根侧留存"带启动页特征"的首份，
# 留住一次就能定因。看护 5 分钟一轮，抓不到就抓不到，绝不影响清理逻辑。
a11y_splash_snapshot() {
    [ -f "$FLOAT_DIR/splash_tree.txt" ] || return 0
    head1=$(head -n 1 "$FLOAT_DIR/splash_tree.txt" 2>/dev/null | tr -d '\r')
    [ -n "$head1" ] || return 0
    case "$head1" in *splashLike=1*|*strongSplash=1*|*fallbackGate=1*|*skipNodes=[1-9]*) ;; *) return 0 ;; esac
    sp=""; case "$head1" in *" pkg="*) sp=${head1#* pkg=}; sp=${sp%% *} ;; esac
    keep="$DATA/splash_snapshot.txt"; tagf="$DATA/.splash_snapshot_tag"
    tag=$(cat "$tagf" 2>/dev/null | tr -d ' \r\n')
    _snap_ver=$(grep -E '^version=' "$MODDIR/module.prop" 2>/dev/null | head -n1 | cut -d= -f2 | tr -d '\r ')
    case "$tag" in "$_snap_ver":*) ;; *) rm -f "$keep" "$tagf" 2>/dev/null; tag="" ;; esac # 版本变旧快照丢弃
    [ -n "$sp" ] && [ "$tag" = "$_snap_ver:$sp" ] && return 0
    cp "$FLOAT_DIR/splash_tree.txt" "$keep.tmp.$$" 2>/dev/null || return 0
    # 限量 64KB，防长节点树把 /data 撑爆
    sz=$(wc -c < "$keep.tmp.$$" 2>/dev/null | tr -d ' ')
    case "$sz" in ''|*[!0-9]*) sz=0 ;; esac
    [ "$sz" -gt 65536 ] && head -c 65536 "$keep.tmp.$$" > "$keep.tmp2.$$" 2>/dev/null && mv -f "$keep.tmp2.$$" "$keep.tmp.$$" 2>/dev/null
    _snap_sha=$(sha256sum "$keep.tmp.$$" 2>/dev/null | awk '{print $1}')
    mv -f "$keep.tmp.$$" "$keep" 2>/dev/null && printf '%s:%s:%s\n' "$_snap_ver" "${sp:-?}" "$_snap_sha" > "$tagf" 2>/dev/null
    return 0
}
log_rotate() { # v3.38 日志轮转脱敏：超512KB只留尾部，邮箱/手机号打码；就地截断不换 inode
    # v3.37 用 mv 换文件：守护进程/引擎/小应用手里的 O_APPEND fd 仍指向被换掉的旧 inode，
    # 之后写的日志全部落进看不见的旧 inode（stderr 丢、点击记录丢）。改为 tail 到 temp 后
    # cat temp > 原文件 就地覆写，inode 不变，所有持有 fd 的进程继续追加成功。
    for _lf in "$DATA/service.log" "$DATA/engine.log" "$DATA/meta.log" "$FLOAT_DIR/a11y_clicks.txt"; do
        [ -f "$_lf" ] || continue
        _sz=$(wc -c < "$_lf" 2>/dev/null | tr -d ' ')
        case "$_sz" in ''|*[!0-9]*) continue ;; esac
        if [ "$_sz" -gt 524288 ]; then
            _lt="$_lf.rot.$$"
            if tail -c 262144 "$_lf" 2>/dev/null | sed -E 's/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+/[邮箱]/g; s/1[3-9][0-9]{9}/[手机号]/g' > "$_lt" 2>/dev/null && [ -s "$_lt" ]; then
                if ! cat "$_lt" > "$_lf" 2>/dev/null; then
                    # 就地写失败（极少；文件系统异常）才退回换文件，至少不把日志撑爆
                    mv -f "$_lt" "$_lf" 2>/dev/null
                fi
            fi
            rm -f "$_lt" 2>/dev/null
        fi
    done
}
module_version() {
    grep -E '^version=' "$MODDIR/module.prop" 2>/dev/null | head -n1 | cut -d= -f2 | tr -d '\r '
}
running_engine_version() { # 运行中进程版本（runtime.state），非包内二进制版本
    _rp=$(daemon_pid); [ -n "$_rp" ] || return 0
    [ "$(state_raw pid)" = "$_rp" ] || return 0
    state_raw version
}
engine_version_mismatch() {
    _mv=$(module_version); _rv=$(running_engine_version)
    [ -n "$_rv" ] && [ -n "$_mv" ] && [ "v$_rv" != "$_mv" ]
}
cmd_watchdog_check() {
    ensure_defaults
    log_rotate
    a11y_autoblock_process
    a11y_selfheal
    a11y_splash_snapshot
    a11y_scan_backoff
    if [ -f "$MODDIR/disable" ] || [ -f "$MODDIR/remove" ]; then
        echo '{"ok":true,"watchdog":"skipped-disabled"}'; return 0
    fi
    if [ "$(desired_get)" != "on" ]; then
        echo '{"ok":true,"watchdog":"skipped-desired-off"}'; return 0
    fi
    pid=$(daemon_pid)
    if [ -n "$pid" ] && ! engine_version_mismatch; then
        echo '{"ok":true,"watchdog":"running"}'; return 0
    fi
    if [ -n "$pid" ]; then
        elog "运行中引擎版本 $(running_engine_version) 与模块 $(module_version) 不一致，热升级重启引擎"
        out=$(cmd_start)
        case "$out" in
            *'"ok":true'*) echo '{"ok":true,"watchdog":"restarted-upgrade"}' ;;
            *) elog "热升级重启引擎失败：$out"; echo '{"ok":false,"watchdog":"restart-upgrade-failed"}'; return 1 ;;
        esac
        return 0
    fi
    now=$(date +%s); case "$now" in ''|*[!0-9]*) now=0 ;; esac
    hist="$DATA/.watchdog_restarts"
    recent=0; kept=""
    if [ -f "$hist" ]; then
        while read -r ts; do
            case "$ts" in ''|*[!0-9]*) continue ;; esac
            if [ $((now - ts)) -lt 3600 ] && [ $((now - ts)) -ge 0 ]; then
                recent=$((recent + 1)); kept="$kept$ts
"
            fi
        done < "$hist"
    fi
    printf '%s' "$kept" > "$hist" 2>/dev/null
    if [ "$recent" -ge 6 ]; then
        elog "看护拉起超限（1小时内已拉 ${recent} 次），暂停自动拉起，可手动启动"
        echo '{"ok":false,"watchdog":"rate-limited"}'; return 1
    fi
    restarts=$(cat "$DATA/.engine_restarts" 2>/dev/null | tr -d ' \r\n')
    case "$restarts" in ''|*[!0-9]*) restarts=0 ;; esac
    printf '%s\n' $((restarts + 1)) > "$DATA/.engine_restarts" 2>/dev/null
    printf '%s\n' "$now" >> "$hist" 2>/dev/null
    elog "看护发现引擎不在（desired=on），自动拉起第 $((restarts + 1)) 次"
    out=$(cmd_start)
    case "$out" in
        *'"ok":true'*) echo '{"ok":true,"watchdog":"restarted"}' ;;
        *) elog "看护拉起失败：$out"; echo '{"ok":false,"watchdog":"restart-failed"}'; return 1 ;;
    esac
}
# 包名 -> UID 列表（空格分隔），严格校验包名格式
expand_uids() { # 主 UID -> 实际存在的 user 变体（v3.4 只扩 /data/user 实有，
    # 不再无条件 0,10-15 七倍下规则：开关重建 iptables 次数大降）
    users="0"
    user_dir="${ML_USER_DIR:-/data/user}"
    if [ -d "$user_dir" ]; then
        for d in "$user_dir"/*; do
            u=${d##*/}; case "$u" in ''|*[!0-9]*) continue ;; esac
            users="$users $u"
        done
    fi
    for uid in $(resolve_uids "$1"); do
        case "$uid" in ''|*[!0-9]*) continue ;; esac
        app=$((uid % 100000))
        for u in $users; do echo $((u * 100000 + app)); done
    done | sort -un
}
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
stack_active() { # cmd [queue]：任一轮换链被 OUTPUT 跳转且 UDP/TCP 53 NFQUEUE 队列号对
    command -v "$1" >/dev/null 2>&1 || return 1
    q="${2:-$(queue_num)}"
    for _ch in "$CHAIN" "$CHAIN_TMP"; do
        "$1" -w 5 -t mangle -C OUTPUT -j "$_ch" 2>/dev/null || continue
        rules=$("$1" -w 5 -t mangle -S "$_ch" 2>/dev/null)
        printf '%s\n' "$rules" | grep -E -- "-p udp .*--dport 53 .*NFQUEUE.*--queue-num $q( |$)" >/dev/null || continue
        printf '%s\n' "$rules" | grep -E -- "-p tcp .*--dport 53 .*NFQUEUE.*--queue-num $q( |$)" >/dev/null || continue
        return 0
    done
    return 1
}
file_rev() { # file -> 内容版本（sha256，缺工具退 mtime-size）
    [ -f "$1" ] || { echo none; return; }
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" 2>/dev/null | awk '{print $1}'
    else
        stat -c '%Y-%s' "$1" 2>/dev/null || echo unknown
    fi
}
# 清理深度 CNAME 的 INPUT 跳转与链（软清理：失败不改主链判定，
# status 的 stack_active 只看 OUTPUT 主链，不受影响）
remove_input_chain() { # cmd [chain]
    command -v "$1" >/dev/null 2>&1 || return 0
    _ic="${2:-$CHAIN_IN}"
    i=0
    while "$1" -w 5 -t mangle -C INPUT -j "$_ic" 2>/dev/null; do
        "$1" -w 5 -t mangle -D INPUT -j "$_ic" 2>/dev/null || break
        i=$((i+1)); [ $i -ge 10 ] && break
    done
    "$1" -w 5 -t mangle -F "$_ic" 2>/dev/null
    "$1" -w 5 -t mangle -X "$_ic" 2>/dev/null
    return 0
}
# 双链轮换（v3.8）：新链在未生效的另一条链上建好，插入跳转后删旧
# 跳转，全程无放行窗口。v3.7 靠 iptables -E 改名收尾，真机改名失败
# 时回滚把已生效的新链清空、旧链已删，守护显示运行却完全不拦截
# （酷安等广告全放行）。轮换不改名、不删旧链，失败旧链原样生效。
swap_chain() { # cmd parent old tmp：tmp 已建好，切跳转并删旧跳转
    "$1" -w 5 -t mangle -I "$2" 1 -j "$4" 2>/dev/null || return 1
    i=0
    while "$1" -w 5 -t mangle -C "$2" -j "$3" 2>/dev/null; do
        "$1" -w 5 -t mangle -D "$2" -j "$3" 2>/dev/null || break
        i=$((i+1)); [ $i -ge 10 ] && break
    done
    # 去重：新链跳转只留一条
    i=0
    while [ $i -lt 9 ]; do
        n=$("$1" -w 5 -t mangle -S "$2" 2>/dev/null | grep -cx -- "-A $2 -j $4")
        case "$n" in ''|*[!0-9]*) break ;; esac
        [ "$n" -le 1 ] && break
        "$1" -w 5 -t mangle -D "$2" -j "$4" 2>/dev/null || break
        i=$((i+1))
    done
    return 0
}
live_chain() { # cmd parent a b -> 当前被跳转的链名（无则空）
    if "$1" -w 5 -t mangle -C "$2" -j "$3" 2>/dev/null; then echo "$3";
    elif "$1" -w 5 -t mangle -C "$2" -j "$4" 2>/dev/null; then echo "$4"; fi
}
ipt_remove() {
    rm -f "$DATA/.quic_cache" 2>/dev/null
    rc=0
    for cmd in "$IPT" "$IP6T"; do
        command -v "$cmd" >/dev/null 2>&1 || continue
        i=0
        while "$cmd" -w 5 -t mangle -C OUTPUT -j "$CHAIN" 2>/dev/null; do
            "$cmd" -w 5 -t mangle -D OUTPUT -j "$CHAIN" 2>/dev/null || break
            i=$((i+1)); [ $i -ge 10 ] && break
        done
        "$cmd" -w 5 -t mangle -F "$CHAIN" 2>/dev/null
        "$cmd" -w 5 -t mangle -X "$CHAIN" 2>/dev/null
        if "$cmd" -w 5 -t mangle -C OUTPUT -j "$CHAIN" 2>/dev/null; then rc=1; fi
        remove_input_chain "$cmd"
        remove_input_chain "$cmd" "$CHAIN_IN_TMP"
        i=0
        while "$cmd" -w 5 -t mangle -C OUTPUT -j "$CHAIN_TMP" 2>/dev/null; do
            "$cmd" -w 5 -t mangle -D OUTPUT -j "$CHAIN_TMP" 2>/dev/null || break
            i=$((i+1)); [ $i -ge 10 ] && break
        done
        "$cmd" -w 5 -t mangle -F "$CHAIN_TMP" 2>/dev/null
        "$cmd" -w 5 -t mangle -X "$CHAIN_TMP" 2>/dev/null
    done
    return $rc
}
# rule_op op cmd proto dport uid target extra [chain] [dst] [prematch]
# v3.3 扩展 chain/dst/prematch（旧调用不传即主链、无目的地址、无额外
# match，完全兼容）。参数严格校验：chain 只许两条自有链；dst 只许
# 固定 DoH IP 名单；prematch 只许固定 connbytes/connmark 串；extra
# 只许 --queue-num N --queue-bypass 或 --set-mark $DEEP_MARK；
# uid/dport 只许纯数字。任一不合规直接拒绝，绝不拼进 iptables。
rule_op() {
    op="$1"; cmd="$2"; proto="$3"; dport="$4"; uid="$5"; target="$6"; extra="$7"
    chain="${8:-$CUR_CHAIN}"; dst="${9:-}"; prematch="${10:-}"
    case "$op" in -A|-C) ;; *) return 1 ;; esac
    case "$chain" in "$CHAIN"|"$CHAIN_IN"|"$CHAIN_TMP"|"$CHAIN_IN_TMP") ;; *) return 1 ;; esac
    case "$proto" in ''|udp|tcp) ;; *) return 1 ;; esac
    if [ -n "$proto" ]; then
        case "$dport" in ''|*[!0-9]*) return 1 ;; esac
    fi
    case "$uid" in *[!0-9]*) return 1 ;; esac
    case "$target" in NFQUEUE|DROP|RETURN|CONNMARK) ;; *) return 1 ;; esac
    case "$extra" in
        ''|"--set-mark $DEEP_MARK") ;;
        --queue-num\ *\ --queue-bypass)
            qn=${extra#--queue-num }; qn=${qn%% *}
            case "$qn" in ''|*[!0-9]*) return 1 ;; esac
            [ "$extra" = "--queue-num $qn --queue-bypass" ] || return 1 ;;
        *) return 1 ;;
    esac
    if [ -n "$dst" ]; then
        case " $DOH_IPS4 $DOH_IPS6 " in *" $dst "*) ;; *) return 1 ;; esac
    fi
    case "$prematch" in
        ''|"-m connbytes --connbytes 0:8 --connbytes-dir original --connbytes-mode packets"|"-p udp --sport 53 -m connmark --mark $DEEP_MARK"|"-p tcp --sport 53 -m connmark --mark $DEEP_MARK") ;;
        *) return 1 ;;
    esac
    set -- -w 5 -t mangle "$op" "$chain"
    [ -n "$proto" ] && set -- "$@" -p "$proto" --dport "$dport"
    # shellcheck disable=SC2086
    [ -n "$prematch" ] && set -- "$@" $prematch
    [ -n "$dst" ] && set -- "$@" -d "$dst"
    [ -n "$uid" ] && set -- "$@" -m owner --uid-owner "$uid"
    # shellcheck disable=SC2086
    set -- "$@" -j "$target" $extra
    "$cmd" "$@" 2>/dev/null
}
add_rule() { # cmd proto dport uid target extra [chain dst prematch]；下发后 -C 复查
    if rule_op -A "$@" && rule_op -C "$@"; then return 0; fi
    STACK_OK=0
    return 1
}
# 深度规则软失败版：connbytes/connmark 模块不可用只丢该项深度能力，
# 不置 STACK_OK=0、不触发整链回滚，DNS 拦截照常生效。
add_rule_soft() { rule_op -A "$@" && rule_op -C "$@"; }
# v3.3 深度净化规则下发（仅 deep_mode=1 且深度名单非空；逐 uid 含
# 双开/工作资料变体）。顺序（在主链内）：全局模式放行 RETURN 已在
# 本函数之前下发，放行应用先退出链、永不进深度处理（这里再按 uid
# 过滤一层防名单重叠）；深度段在通用 DNS NFQUEUE 之前，CONNMARK
# 先标记查询、再进 DNS 队列，引擎放行后应答带 connmark 进 INPUT
# 链查 CNAME。按应用模式深度名单独立：不在拦截名单的深度应用，
# 查询不进 DNS 队列但仍打标，应答照样查 CNAME。
apply_deep_rules() { # cmd family(4|6) scope nfq
    cmd="$1"; family="$2"; scope="$3"; nfq="$4"
    if [ "$(cfg_bool deep_mode 0)" != "1" ]; then
        DEEP_IN_BUILT=0; return 0
    fi
    deep_uids=$(expand_uids "$DATA/deep_apps.txt")
    if [ -z "$deep_uids" ]; then
        DEEP_IN_BUILT=0; return 0
    fi
    if [ "$scope" = "global" ]; then
        allow_uids=" $(expand_uids "$DATA/allow_apps.txt" | tr '\n' ' ')"
        filtered=""
        for uid in $deep_uids; do
            case "$allow_uids" in *" $uid "*) ;; *) filtered="$filtered $uid" ;; esac
        done
        deep_uids="$filtered"
        if [ -z "$deep_uids" ]; then
            DEEP_IN_BUILT=0; return 0
        fi
    fi
    if [ "$family" = "6" ]; then doh_ips="$DOH_IPS6"; else doh_ips="$DOH_IPS4"; fi
    # CNAME：INPUT 链（sport 53 + connmark -> 同一 NFQUEUE 队列）。
    # owner match 只在 OUTPUT 有效，INPUT 侧靠 connmark 归属。
    DEEP_IN_BUILT=0
    if "$cmd" -w 5 -t mangle -N "$CUR_CHAIN_IN" 2>/dev/null || \
       "$cmd" -w 5 -t mangle -F "$CUR_CHAIN_IN" 2>/dev/null; then
        add_rule_soft "$cmd" "" "" "" NFQUEUE "$nfq" "$CUR_CHAIN_IN" "" \
            "-p udp --sport 53 -m connmark --mark $DEEP_MARK"
        add_rule_soft "$cmd" "" "" "" NFQUEUE "$nfq" "$CUR_CHAIN_IN" "" \
            "-p tcp --sport 53 -m connmark --mark $DEEP_MARK"
        DEEP_IN_BUILT=1
    fi
    for uid in $deep_uids; do
        case "$uid" in ''|*[!0-9]*) continue ;; esac
        # CNAME 打标（CONNMARK 非终止目标，打标后继续走 DNS 队列）
        add_rule_soft "$cmd" udp 53 "$uid" CONNMARK "--set-mark $DEEP_MARK"
        add_rule_soft "$cmd" tcp 53 "$uid" CONNMARK "--set-mark $DEEP_MARK"
        # SNI：只看连接头 8 包（ClientHello 在头几包），绝不全流量
        # 进用户态；--queue-bypass 保证引擎不在时 fail-open 不断网。
        # 必须在 DoH IP DROP 之前：头几包先经引擎判定（命中 DoH IP
        # 时引擎计数 doh_ip_blocked 并 RST），否则 DROP 先行引擎
        # 看不到包、不计数也无 RST。
        add_rule_soft "$cmd" tcp 443 "$uid" NFQUEUE "$nfq" "$CUR_CHAIN" "" \
            "-m connbytes --connbytes 0:8 --connbytes-dir original --connbytes-mode packets"
        # DoH IP：只封已知 DoH 专用 IP 的 TCP 443；连接头几包已被
        # 上面队列看过，后续包（connbytes 超出范围）由 DROP 兜底，
        # 引擎不在时 queue-bypass 放行头几包、DROP 仍封住后续。
        for ip in $doh_ips; do
            add_rule_soft "$cmd" tcp 443 "$uid" DROP "" "$CUR_CHAIN" "$ip"
        done
    done
    return 0
}
apply_stack() { # cmd family(4|6) -> 0 全条校验通过（深度规则软失败不计）
    cmd="$1"; family="${2:-4}"
    command -v "$cmd" >/dev/null 2>&1 || return 1
    scope=$(cfg_enum scope global global apps)
    quic=$(cfg_bool block_quic 1)
    dot=$(cfg_bool block_dot 0)
    q=$(queue_num)
    nfq="--queue-num $q --queue-bypass"
    # 双链轮换：永远在未生效的那条链上建新规则，生效链全程不动
    LIVE_CHAIN=$(live_chain "$cmd" OUTPUT "$CHAIN" "$CHAIN_TMP")
    if [ "$LIVE_CHAIN" = "$CHAIN" ]; then BUILD_CHAIN="$CHAIN_TMP"; else BUILD_CHAIN="$CHAIN"; fi
    LIVE_IN=$(live_chain "$cmd" INPUT "$CHAIN_IN" "$CHAIN_IN_TMP")
    if [ "$LIVE_IN" = "$CHAIN_IN" ]; then BUILD_IN="$CHAIN_IN_TMP"; else BUILD_IN="$CHAIN_IN"; fi
    CUR_CHAIN="$BUILD_CHAIN"; CUR_CHAIN_IN="$BUILD_IN"; DEEP_IN_BUILT=0
    "$cmd" -w 5 -t mangle -N "$BUILD_CHAIN" 2>/dev/null || "$cmd" -w 5 -t mangle -F "$BUILD_CHAIN" 2>/dev/null || return 1
    STACK_OK=1
    # 全局模式放行 RETURN 先行：放行应用退出链，深度段在其后，
    # 放行应用永不被深度处理（apply_deep_rules 内再过滤一层）。
    if [ "$scope" != "apps" ]; then
        for uid in $(expand_uids "$DATA/allow_apps.txt"); do
            case "$uid" in ''|*[!0-9]*) continue ;; esac
            add_rule "$cmd" "" "" "$uid" RETURN ""
        done
    fi
    # 深度段在 DNS NFQUEUE 之前（CONNMARK 先打标再进队列）；
    # 未开启/名单空时顺带清理残留 INPUT 链。全部软失败。
    apply_deep_rules "$cmd" "$family" "$scope" "$nfq"
    if [ "$scope" = "apps" ]; then
        for uid in $(expand_uids "$DATA/block_apps.txt"); do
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
        [ "$quic" = "1" ] && add_rule "$cmd" udp 443 "" DROP ""
        if [ "$dot" = "1" ]; then
            add_rule "$cmd" udp 853 "" DROP ""
            add_rule "$cmd" tcp 853 "" DROP ""
        fi
        add_rule "$cmd" udp 53 "" NFQUEUE "$nfq"
        add_rule "$cmd" tcp 53 "" NFQUEUE "$nfq"
    fi
    if [ "$STACK_OK" != "1" ]; then
        # 新链建失败：只清未生效的建链，生效链原样保留
        "$cmd" -w 5 -t mangle -F "$BUILD_CHAIN" 2>/dev/null
        remove_input_chain "$cmd" "$BUILD_IN"
        return 1
    fi
    # 切跳转：旧链名传生效链（可能为空，此时只插入新跳转）
    if [ -n "$LIVE_CHAIN" ] && [ "$LIVE_CHAIN" != "$BUILD_CHAIN" ]; then
        swap_chain "$cmd" OUTPUT "$LIVE_CHAIN" "$BUILD_CHAIN" || return 1
    else
        "$cmd" -w 5 -t mangle -C OUTPUT -j "$BUILD_CHAIN" 2>/dev/null || \
            "$cmd" -w 5 -t mangle -I OUTPUT 1 -j "$BUILD_CHAIN" 2>/dev/null || return 1
    fi
    if [ "$DEEP_IN_BUILT" = "1" ]; then
        if [ -n "$LIVE_IN" ] && [ "$LIVE_IN" != "$BUILD_IN" ]; then
            swap_chain "$cmd" INPUT "$LIVE_IN" "$BUILD_IN" || remove_input_chain "$cmd" "$BUILD_IN"
        else
            "$cmd" -w 5 -t mangle -C INPUT -j "$BUILD_IN" 2>/dev/null || \
                "$cmd" -w 5 -t mangle -I INPUT 1 -j "$BUILD_IN" 2>/dev/null
        fi
    else
        remove_input_chain "$cmd"; remove_input_chain "$cmd" "$CHAIN_IN_TMP"
    fi
    # 切完复查：新链确实被跳转且规则齐全才报成功，杜绝假守护
    stack_active "$cmd" "$q" || return 1
    # 清旧链残留规则（双链轮换后旧链不再生效，清掉防误判/残留拦截）
    if [ -n "$LIVE_CHAIN" ] && [ "$LIVE_CHAIN" != "$BUILD_CHAIN" ]; then
        "$cmd" -w 5 -t mangle -F "$LIVE_CHAIN" 2>/dev/null
    fi
    return 0
}
IPT4_OK=0; IPT6_OK=0; IPT4_AVAIL=0; IPT6_AVAIL=0
ipt_apply() {
    rm -f "$DATA/.quic_cache" 2>/dev/null
    # 双链轮换（v3.8，免改名）：新链建好才切跳转，旧链全程生效无放行窗口。
    # 单栈判定：工具存在却下发失败 = 整体失败，不再单栈假成功；
    # 工具不存在记不可用（ipv*_active=false 明示），不拖垮另一栈。
    IPT4_OK=0; IPT6_OK=0; IPT4_AVAIL=0; IPT6_AVAIL=0
    command -v "$IPT" >/dev/null 2>&1 && IPT4_AVAIL=1
    command -v "$IP6T" >/dev/null 2>&1 && IPT6_AVAIL=1
    apply_stack "$IPT" 4 && IPT4_OK=1
    apply_stack "$IP6T" 6 && IPT6_OK=1
    if [ "$IPT4_AVAIL" = "1" ] && [ "$IPT4_OK" != "1" ]; then return 1; fi
    if [ "$IPT6_AVAIL" = "1" ] && [ "$IPT6_OK" != "1" ]; then return 1; fi
    [ "$IPT4_OK" = "1" ] || [ "$IPT6_OK" = "1" ]
}
quic_dropped() { # P1-15：解析 iptables 计数器，失败为 0；v1.5 缓存 10 秒防 status 慢
    cache="$DATA/.quic_cache"
    now=$(date +%s)
    if [ -f "$cache" ]; then
        read -r c_ts c_val < "$cache" 2>/dev/null
        case "$c_ts" in ''|*[!0-9]*) c_ts=0 ;; esac
        case "$c_val" in ''|*[!0-9]*) c_val="" ;; esac
        if [ -n "$c_val" ] && [ $((now - c_ts)) -lt 10 ] && [ $((now - c_ts)) -ge 0 ]; then
            echo "$c_val"; return
        fi
    fi
    total=0
    for cmd in "$IPT" "$IP6T"; do
        command -v "$cmd" >/dev/null 2>&1 || continue
        n=$(for _ch in "$CHAIN" "$CHAIN_TMP"; do "$cmd" -w 5 -t mangle -L "$_ch" -v -n -x 2>/dev/null; done | \
            awk '$3=="DROP" && /dpt:443/ {s+=$1} END {print s+0}')
        case "$n" in ''|*[!0-9]*) n=0 ;; esac
        total=$((total + n))
    done
    printf '%s %s\n' "$now" "$total" > "$cache" 2>/dev/null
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
# 规则条数缓存（v1.4 点击延迟修复）：status 每次对 237k 行全量文件
# 跑 awk 计数是真机点击后数秒延迟的来源之一。按文件 mtime+size 缓存，
# 文件不变直接读缓存数。
count_cached() { # file kind(black|white)
    f="$1"; kind="$2"
    [ -f "$f" ] || { echo 0; return; }
    key=$(stat -c '%Y-%s' "$f" 2>/dev/null)
    cache="$DATA/.count_cache"
    if [ -n "$key" ] && [ -f "$cache" ]; then
        hit=$(awk -v f="$f" -v k="$kind" -v key="$key" \
            '$1==f && $2==k && $3==key {print $4; exit}' "$cache" 2>/dev/null)
        case "$hit" in ''|*[!0-9]*) ;; *) echo "$hit"; return ;; esac
    fi
    if [ "$kind" = "white" ]; then n=$(count_white "$f"); else n=$(count_black "$f"); fi
    case "$n" in ''|*[!0-9]*) n=0 ;; esac
    if [ -n "$key" ]; then
        tmp="$cache.tmp.$$"
        { grep -vE "^$(printf '%s' "$f" | sed 's/[.[\*^$]/\\&/g') $kind " "$cache" 2>/dev/null
          printf '%s %s %s %s\n' "$f" "$kind" "$key" "$n"
        } > "$tmp" 2>/dev/null && mv -f "$tmp" "$cache" 2>/dev/null
    fi
    echo "$n"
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
# 自定义白名单升 $important（P1-12 配合）：用户一键加白必须压过
# 上游 $important 黑名单。只升 @@ 白名单行（已有 $ 选项不重复加），
# 黑名单/hosts/注释/空行原样保留。
custom_important_transform() { # infile outfile
    awk '
        {
            line=$0
            t=line; sub(/^[[:space:]]+/, "", t); sub(/[[:space:]]+$/, "", t)
            if (t ~ /^@@/ && t !~ /\$/) print t "$important"
            else print line
        }' "$1" > "$2" 2>/dev/null
}
migrate_custom_important() {
    [ -f "$DATA/.custom_important_v31" ] && return 0
    [ -f "$DATA/custom_rules.txt" ] || return 0
    # 只读命令不阻塞：抢不到主锁就跳过，下次再迁；已持锁时不重复加/释
    eval "held_mode=\${MAIN_LOCK_MODE:-}"
    if [ -z "$held_mode" ] && [ "${ML_LOCK_HELD:-}" != "1" ]; then
        lock_acquire_main "迁移自定义白名单" 0 || return 0
        mig_locked=1
    else
        mig_locked=0
    fi
    tmp="$DATA/custom_rules.txt.mig.$$"
    if custom_important_transform "$DATA/custom_rules.txt" "$tmp"; then
        if cmp -s "$tmp" "$DATA/custom_rules.txt"; then rm -f "$tmp"
        else mv -f "$tmp" "$DATA/custom_rules.txt"; fi
        : > "$DATA/.custom_important_v31" 2>/dev/null
    else
        rm -f "$tmp"
    fi
    [ "$mig_locked" = "1" ] && lock_release_main
    return 0
}
ensure_defaults_inner() {
    fresh=0
    if [ ! -f "$DATA/config.conf" ]; then
        fresh=1
        printf 'scope=global\nblock_quic=1\nlog=0\nresponse=zero\nqueue=42137\nprofile=light\nupdate_network=wifi\nblock_dot=0\nblock_doh=1\ntcp_strict=0\nautostart=1\ndeep_mode=0\nfloat_mark=0\na11y_clean=0\na11y_speed=2\n' > "$DATA/config.conf"
    fi
    if [ -f "$MODDIR/seed_rules.txt" ]; then
        # v2.2：轻量云规则已同步过（有 manifest-light.state）就保留云版，
        # 不再用内置种子覆盖；未同步过才用种子兜底。
        if [ ! -f "$DATA/manifest-light.state" ]; then
            cmp -s "$MODDIR/seed_rules.txt" "$DATA/rules_light.txt" 2>/dev/null || \
                cp -f "$MODDIR/seed_rules.txt" "$DATA/rules_light.txt" 2>/dev/null
        elif [ ! -f "$DATA/rules_light.txt" ]; then
            cp -f "$MODDIR/seed_rules.txt" "$DATA/rules_light.txt" 2>/dev/null
        fi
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
    # v1.3.1 迁移：旧 wifi_only 开->wifi，关->both；已有新键不覆盖
    if ! grep -qE '^update_network=' "$DATA/config.conf" 2>/dev/null; then
        if [ "$(cfg_bool wifi_only 1)" = "0" ]; then echo 'update_network=both' >> "$DATA/config.conf"
        else echo 'update_network=wifi' >> "$DATA/config.conf"; fi
    fi
    ensure_key block_dot 0
    ensure_key block_doh 1
    ensure_key tcp_strict 0
    ensure_key deep_mode 0
    ensure_key float_mark 0
    ensure_key a11y_clean 0
    ensure_key a11y_speed 2
    # v3.47：规则库地址默认填 Young 自己的规则库（对话框可见，
    # 可直接更新，也可删掉换别人的）；只补一次，标记记用户选择，
    # 用户删空后不再自动填回。旧版空值同样补上默认地址。
    if ! grep -qE '^skip_rules_url_default_v347=' "$DATA/config.conf" 2>/dev/null; then
        if [ -z "$(cfg_get skip_rules_url "")" ]; then
            cfg_set skip_rules_url "$DEFAULT_SKIP_RULES_URL"
        fi
        cfg_set skip_rules_url_default_v347 1
    fi
    ensure_key skip_rules_url "$DEFAULT_SKIP_RULES_URL"
    # v3.40 跳过规则并入同步可选（默认开；关掉则只手动更新规则库）
    ensure_key skip_rules_sync 1
    # v2.6 改名迁移：公众号去广告加强新键 mp_ad（旧 tencent_ad/wechat_ad 自动迁移）
    if ! grep -qE '^mp_ad=' "$DATA/config.conf" 2>/dev/null; then
        echo "mp_ad=$(cfg_bool tencent_ad "$(cfg_bool wechat_ad 1)")" >> "$DATA/config.conf"
    fi
    ensure_key autostart 1
    [ -f "$DATA/rules.txt" ] || activate_profile
    [ -f "$DATA/custom_rules.txt" ] || printf '# 自定义规则：一行一个域名，@@ 开头为白名单，也支持 hosts 格式\n' > "$DATA/custom_rules.txt"
    # v3.48 内置离线跳过规则升级更新：旧版只补缺，升级后
    # DATA 里无版本号的旧规则一直沿用，新规则永不生效（真机
    # 诊断版本空/条数旧）。现比较版本：DATA 更旧/无版本/已损坏
    # 才原子更新到包内新版（留 .prev）；用户从自填源更新到的
    # 更新版本不降级覆盖，custom 文件只读不碰。
    refresh_builtin_skip_rules
    skip_sync_float_rules
    [ -f "$DATA/allow_apps.txt" ] || : > "$DATA/allow_apps.txt"
    [ -f "$DATA/block_apps.txt" ] || : > "$DATA/block_apps.txt"
    [ -f "$DATA/deep_apps.txt" ] || : > "$DATA/deep_apps.txt"
    # v3.47 跳过名单不默认加入任何应用（Young 定版）：名单为空，
    # 交给用户自己勾选保存；保存过的名单（哪怕清空）永不覆盖。
    # 聊天类应用更不默认加入，防检测封号风险。
    [ -f "$DATA/sources.conf" ] || cp -f "$MODDIR/sources.conf" "$DATA/sources.conf" 2>/dev/null
    # v2.2 迁移：旧 sources.conf 缺轻量云源则补一行（不覆盖用户改动）
    if [ -f "$DATA/sources.conf" ] && ! grep -q '|manifest-light' "$DATA/sources.conf" 2>/dev/null; then
        echo 'ecs-light|http://121.43.61.114/mylove-hosts/manifest-light.json|manifest-light' >> "$DATA/sources.conf" 2>/dev/null
    fi
    # v3.34 迁移：旧 sources.conf 缺全量档公共补充源(full-extra)则补上默认那几行
    # （只补缺、不覆盖用户已有内容；只挂全量档，轻量档永不读取）
    if [ -f "$DATA/sources.conf" ] && ! grep -q '|full-extra' "$DATA/sources.conf" 2>/dev/null && \
       [ -f "$MODDIR/sources.conf" ]; then
        grep '|full-extra' "$MODDIR/sources.conf" >> "$DATA/sources.conf" 2>/dev/null
    fi
}
ensure_defaults() {
    # v1.3：初始化一律不加锁。只读命令不能被锁阻塞（真机上 status
    # 曾因初始化加锁与写操作同报"另一操作进行中"）；写命令在分发处
    # 已持主锁，同步路径的替换在 update_rules 内持主锁。初始化本身
    # 幂等（只补缺失文件/键），并发执行结果一致。
    # v1.5 快速路径：关键文件齐全时跳过逐键 grep（status 每次都跑
    # 十余次 grep+cmp 是点击延迟来源之一）。customize 升级时会删标记
    # 强制全量迁移检查；标记缺失或文件缺失才走完整初始化。
    migrate_custom_important
    if [ -f "$DATA/.defaults_ok" ] && [ -f "$DATA/config.conf" ] && \
       [ -f "$DATA/rules.txt" ] && [ -f "$DATA/rules_light.txt" ] && \
       [ -f "$DATA/rules_full.txt" ] && [ -f "$DATA/custom_rules.txt" ] && \
       [ -f "$DATA/allow_apps.txt" ] && [ -f "$DATA/block_apps.txt" ] && \
       [ -f "$DATA/deep_apps.txt" ] && \
       [ -f "$DATA/sources.conf" ] && \
       [ "$(grep -cE '^(update_network|autostart|profile|mp_ad|deep_mode)=' "$DATA/config.conf" 2>/dev/null)" -ge 5 ]; then
        return 0
    fi
    # 初始化竞态（v3.7）：mkdir 锁串行化 inner，抢不到等赢家写完
    # 标记；陈旧锁（>10s）原子改名回收。只读命令最长等约 2 秒，
    # 超时退回幂等 inner，绝不因初始化挂死 status。
    dlock="$DATA/.defaults.lock.d"; dtry=0; dgot=0
    while [ $dtry -lt 20 ]; do
        if mkdir "$dlock" 2>/dev/null; then dgot=1; break; fi
        [ -f "$DATA/.defaults_ok" ] && [ -f "$DATA/config.conf" ] && return 0
        lock_mtime=$(stat -c %Y "$dlock" 2>/dev/null)
        case "$lock_mtime" in ''|*[!0-9]*) lock_mtime=0 ;; esac
        if [ $(( $(date +%s) - lock_mtime )) -gt 10 ]; then
            mv "$dlock" "$dlock.stale.$$" 2>/dev/null && rm -rf "$dlock.stale.$$"
            continue
        fi
        sleep 0.1 2>/dev/null || sleep 1; dtry=$((dtry+1))
    done
    ensure_defaults_inner
    [ -f "$DATA/config.conf" ] && : > "$DATA/.defaults_ok" 2>/dev/null
    [ "$dgot" = "1" ] && rm -rf "$dlock"
}
state_raw() {
    grep -E "^$1=" "$DATA/runtime.state" 2>/dev/null | tail -n 1 | cut -d= -f2- | tr -d '\r\000-\010\013\014\016-\037\177' | head -c 512
}
state_get() { # 非负整数，损坏回退默认值
    v=$(state_raw "$1")
    case "$v" in ''|*[!0-9]*) echo "$2" ;; *) echo "$v" ;; esac
}
stats_file_for() { if [ "$1" = "light" ]; then echo "$DATA/rules_stats_light.txt"; else echo "$DATA/rules_stats.txt"; fi; }
stats_get() { # key [profile]
    v=$(grep -E "^$1=" "$(stats_file_for "${2:-full}")" 2>/dev/null | tail -n 1 | cut -d= -f2- | tr -d '\r')
    case "$v" in ''|*[!0-9]*) echo 0 ;; *) echo "$v" ;; esac
}
is_wifi() {
    case "${ML_WIFI:-}" in 1) return 0 ;; 0) return 1 ;; esac
    dumpsys connectivity 2>/dev/null | grep -qi 'WIFI.*CONNECTED' && return 0
    cmd wifi status 2>/dev/null | grep -qi 'connected to' && return 0
    ip -o addr show wlan0 2>/dev/null | grep -q ' inet ' && return 0
    return 1
}
is_mobile() {
    case "${ML_MOBILE:-}" in 1) return 0 ;; 0) return 1 ;; esac
    dumpsys connectivity 2>/dev/null | grep -qiE '(CELLULAR|MOBILE).*CONNECTED' && return 0
    ip -o addr show 2>/dev/null | grep -qE ' (rmnet|ccmni|pdp|wwan)[0-9]* .* inet ' && return 0
    return 1
}
update_network_get() {
    if grep -qE '^update_network=' "$DATA/config.conf" 2>/dev/null; then
        cfg_enum update_network wifi wifi mobile both
    elif [ "$(cfg_bool wifi_only 1)" = "0" ]; then echo both
    else echo wifi; fi
}
# 自动更新网络放行：wifi=只走WiFi；mobile=只走流量（WiFi连着时实际走WiFi，不放行）；
# both=任意网络（沿用旧 wifi_only=0 语义，识别不到也放行）
update_network_allowed() {
    case "$(update_network_get)" in
        wifi) is_wifi ;;
        mobile) is_mobile && ! is_wifi ;;
        *) return 0 ;;
    esac
}
sleep_tick() { sleep 0.1 2>/dev/null || sleep 1; }
bool_json() { if [ "$1" = "1" ]; then echo true; else echo false; fi; }

# ---------- 应用名称/图标缓存（v1.4） ----------
# v1.3 依赖 SukiSU WebUI 原生 API（listPackages/getPackagesInfo +
# ksu://icon），真机实测没取到，全部回退字母占位+包名。v1.4 改为
# app_process 框架辅助程序（appmeta.dex，反射 PackageManager）批量
# 生成名称表与图标 PNG，缓存只存 $DATA/apps_meta/；装卸应用后
# packages.list 变化使缓存失效，打开应用页或开机预热时后台短跑
# 重新生成，界面先显示已有/占位、生成完自动替换，绝不阻塞点击。
META_DIR="$DATA/apps_meta"
meta_key_now() {
    stat -c '%Y-%s' "$PACKAGES_LIST" 2>/dev/null
}
meta_state() { # ready|generating|stale|none
    if [ -f "$DATA/.meta.lock.d/owner" ]; then
        read -r m_pid m_ts m_ps < "$DATA/.meta.lock.d/owner" 2>/dev/null
        if pid_identity_ok "$m_pid" "$m_ps" "ctl.sh"; then
            echo generating; return
        fi
    fi
    if [ -f "$META_DIR/apps_meta.tsv" ] && [ -f "$META_DIR/meta.key" ]; then
        if [ "$(cat "$META_DIR/meta.key" 2>/dev/null)" = "$(meta_key_now)" ]; then
            echo ready; return
        fi
        echo stale; return
    fi
    echo none
}
meta_trigger() {
    # v1.6：默认停用 app_process 自动生成。真机实证官方 API 主路已通
    # （459 包、设置名称正确），辅助程序断言崩溃 rc=134，自动跑只
    # 耗电+刷崩溃日志。代码保留兜底：ML_META_AUTOGEN=1 或手动
    # gen-apps-meta 才跑。
    [ "${ML_META_AUTOGEN:-}" = "1" ] || return 0
    [ "${ML_NO_AUTOGEN:-}" = "1" ] && return 0
    # 失败退避：10 分钟内不重复 spawn app_process 费电卡界面
    if [ -f "$DATA/.meta_failed" ]; then
        read -r f_ts f_rest < "$DATA/.meta_failed" 2>/dev/null
        case "$f_ts" in ''|*[!0-9]*) f_ts=0 ;; esac
        [ $(( $(date +%s) - f_ts )) -lt 600 ] && return 0
    fi
    st=$(meta_state)
    [ "$st" = "ready" ] || [ "$st" = "generating" ] && return 0
    ( sh "$MODDIR/ctl.sh" gen-apps-meta >/dev/null 2>&1 </dev/null & ) 2>/dev/null
    return 0
}
cmd_gen_apps_meta() {
    ensure_defaults
    lockdir="$DATA/.meta.lock.d"
    if ! mkdir "$lockdir" 2>/dev/null; then
        # 已有生成在跑（或陈旧锁）：owner 未写完给宽限期，不当陈旧删
        # （删赢家锁会双跑嵌套目录）；持有者活着退出，死了回收。
        read -r m_pid m_ts m_ps < "$lockdir/owner" 2>/dev/null
        case "$m_pid" in
            ''|*[!0-9]*)
                lock_mtime=$(stat -c %Y "$lockdir" 2>/dev/null)
                case "$lock_mtime" in ''|*[!0-9]*) lock_mtime=0 ;; esac
                if [ $(( $(date +%s) - lock_mtime )) -lt 10 ]; then
                    echo '{"ok":true,"skipped":"generating"}'; return 0
                fi
                mv "$lockdir" "$lockdir.stale.$$" 2>/dev/null && rm -rf "$lockdir.stale.$$" ;;
            *) pid_identity_ok "$m_pid" "$m_ps" "ctl.sh" && { echo '{"ok":true,"skipped":"generating"}'; return 0; }
               mv "$lockdir" "$lockdir.stale.$$" 2>/dev/null && rm -rf "$lockdir.stale.$$" ;;
        esac
        mkdir "$lockdir" 2>/dev/null || { echo '{"ok":true,"skipped":"generating"}'; return 0; }
    fi
    printf '%s %s %s\n' "$$" "$(date +%s)" "$(proc_start $$)" > "$lockdir/owner" 2>/dev/null
    key_before=$(meta_key_now)
    tmpdir="$DATA/apps_meta.tmp.$$"
    rm -rf "$tmpdir"; mkdir -p "$tmpdir/icons" 2>/dev/null
    app_process_bin="${ML_APP_PROCESS:-app_process}"
    rc=1
    # v1.5：补齐 app_process 必需环境（ksud/manager shell 常缺
    # ANDROID_ROOT/ANDROID_DATA，缺了 app_process 直接失败零产出），
    # 输出留档 meta.log 供诊断区查看，不再丢弃。
    printf '[%s] gen-apps-meta dex=%s bin=%s\n' \
        "$(date '+%m-%d %H:%M:%S' 2>/dev/null)" \
        "$([ -f "$MODDIR/appmeta.dex" ] && echo ok || echo missing)" \
        "$(command -v "$app_process_bin" 2>/dev/null || echo missing)" \
        >> "$DATA/meta.log" 2>/dev/null
    if [ -f "$MODDIR/appmeta.dex" ] && command -v "$app_process_bin" >/dev/null 2>&1; then
        if command -v timeout >/dev/null 2>&1; then
            ANDROID_ROOT=/system ANDROID_DATA=/data \
            ANDROID_STORAGE=/storage EXTERNAL_STORAGE=/sdcard \
            CLASSPATH="$MODDIR/appmeta.dex" timeout 120 "$app_process_bin" \
                /system/bin mlmeta.AppMeta "$tmpdir" >> "$DATA/meta.log" 2>&1
            rc=$?
        else
            ANDROID_ROOT=/system ANDROID_DATA=/data \
            ANDROID_STORAGE=/storage EXTERNAL_STORAGE=/sdcard \
            CLASSPATH="$MODDIR/appmeta.dex" "$app_process_bin" \
                /system/bin mlmeta.AppMeta "$tmpdir" >> "$DATA/meta.log" 2>&1
            rc=$?
        fi
    fi
    printf '[%s] gen-apps-meta rc=%s\n' \
        "$(date '+%m-%d %H:%M:%S' 2>/dev/null)" "$rc" >> "$DATA/meta.log" 2>/dev/null
    # meta.log 只留尾部约 8KB
    msize=$(wc -c < "$DATA/meta.log" 2>/dev/null | tr -d ' ')
    case "$msize" in ''|*[!0-9]*) msize=0 ;; esac
    if [ "$msize" -gt 8192 ]; then
        tail -c 4096 "$DATA/meta.log" > "$DATA/meta.log.tmp" 2>/dev/null \
            && mv -f "$DATA/meta.log.tmp" "$DATA/meta.log" 2>/dev/null
    fi
    if [ $rc -eq 0 ] && [ -s "$tmpdir/apps_meta.tsv" ]; then
        printf '%s' "$key_before" > "$tmpdir/meta.key"
        rm -rf "$META_DIR.old"
        [ -d "$META_DIR" ] && mv -f "$META_DIR" "$META_DIR.old" 2>/dev/null
        if mv -f "$tmpdir" "$META_DIR" 2>/dev/null; then
            rm -rf "$META_DIR.old"
            rm -rf "$lockdir"
            rm -f "$DATA/.meta_failed"
            echo '{"ok":true,"meta_state":"ready"}'
            return 0
        fi
        [ -d "$META_DIR.old" ] && mv -f "$META_DIR.old" "$META_DIR" 2>/dev/null
    fi
    rm -rf "$tmpdir" "$lockdir"
    printf '%s\n' "$(date +%s)" > "$DATA/.meta_failed" 2>/dev/null
    echo '{"ok":false,"error":"应用名称/图标生成失败，已保留旧缓存"}'
    return 1
}

black_list() { # rules file -> sorted black domains (v2.1 同步增删实测)
    [ -f "$1" ] || return 0
    sed -e 's/\r$//' -e '/^[[:space:]]*\([#!]\|@@\|$\)/d' -e 's#^||##' -e 's#[\^$].*$##' "$1" 2>/dev/null | sort -u
}
manifest_state_get() { # key [profile]
    if [ "${2:-full}" = "light" ]; then sf="$DATA/manifest-light.state"; else sf="$DATA/manifest.state"; fi
    grep -E "^$1=" "$sf" 2>/dev/null | tail -n 1 | cut -d= -f2-; }

# v3.47 混合模式：基础库全量拉取→结构校验→去重→原子替换；
# 用户层（custom_rules.txt 白/黑名单、custom_a11y_rules.json、
# sources.conf 自填源、规则库地址）同步时只读不改，合并时排在
# 内置规则之后、优先级更高（引擎后加载 custom，白名单
# $important 压过黑名单；跳过规则自定义文件后解析同名去重
# 以先到为准、候选优先级更高）。更新后报新增/删除/保留自定义，
# 替换前留 .prev 备份可回滚（rollback-rules 真互换）。
custom_kept_count() {
    _ck=0
    if [ -f "$DATA/custom_rules.txt" ]; then
        _ck=$(( $(count_black "$DATA/custom_rules.txt") + $(count_white "$DATA/custom_rules.txt") ))
    fi
    if [ -f "$DATA/custom_a11y_rules.json" ]; then
        _ca=$(grep -o '"keywords"' "$DATA/custom_a11y_rules.json" 2>/dev/null | wc -l | tr -d ' ')
        case "$_ca" in ''|*[!0-9]*) _ca=0 ;; esac
        _ck=$(( _ck + _ca ))
    fi
    echo "$_ck"
}
skip_rules_count() { # file -> 规则条数（action 数，兜底 keywords 数组数）
    [ -f "$1" ] || { echo 0; return; }
    _sc=$(grep -o '"action"' "$1" 2>/dev/null | wc -l | tr -d ' ')
    case "$_sc" in ''|*[!0-9]*|0)
        _sc=$(grep -o '"keywords"' "$1" 2>/dev/null | wc -l | tr -d ' ') ;; esac
    case "$_sc" in ''|*[!0-9]*) _sc=0 ;; esac
    echo "$_sc"
}
skip_rule_words() { # file -> 排序去重的规则词（keywords/matches 内字符串）
    [ -f "$1" ] || return 0
    grep -oE '"(keywords|matches)"[[:space:]]*:[[:space:]]*\[[^]]*\]' "$1" 2>/dev/null | \
        grep -oE '"[^"]+"' | grep -vE '^"(keywords|matches)"$' | sort -u
}
sync_json_num() { printf '%s' "$1" | sed -n "s/.*\"$2\":\([0-9]*\).*/\1/p" | head -n 1; }
cmd_sync_one() { # $1=manual|auto $2=档位 $3=是否顺带更新跳过规则(0/1，默认1)
    ensure_defaults
    mode="${1:-manual}"
    sync_profile="${2:-$(profile_get)}"
    case "$sync_profile" in light|full) ;; *) sync_profile=$(profile_get) ;; esac
    if [ "$sync_profile" = "light" ]; then target="$DATA/rules_light.txt"; else target="$DATA/rules_full.txt"; fi
    sync_tmp="$DATA/.sync-diff.$$"; SYNC_TMP="$sync_tmp"; mkdir -p "$sync_tmp" 2>/dev/null
    black_list "$target" > "$sync_tmp/old.txt"
    old_black=$(wc -l < "$sync_tmp/old.txt" | tr -d ' '); old_version=$(manifest_state_get version "$sync_profile")
    if [ "$mode" = "manual" ]; then
        # 标记手动请求：后台自动同步见此让行，手动优先（带启动时刻防 PID 复用）
        printf '%s %s %s
' "$$" "$(date +%s)" "$(proc_start $$)" > "$DATA/.manual_sync" 2>/dev/null
    fi
    out=$(ML_PROFILE="$sync_profile" ML_SYNC_MANUAL=$([ "$mode" = "manual" ] && echo 1 || echo 0) sh "$MODDIR/update_rules.sh" 8>&- 9>&- 2>&1)
    rc=$?
    [ "$mode" = "manual" ] && rm -f "$DATA/.manual_sync"
    if [ $rc -eq 3 ]; then
        rm -rf "$sync_tmp"; SYNC_TMP=""
        echo '{"ok":true,"skipped":"manual-priority"}'; return 0
    fi
    if [ $rc -ne 0 ]; then
        rm -rf "$sync_tmp"; SYNC_TMP=""
        echo '{"ok":false,"error":"规则更新失败，已保留旧规则"}'; return 1
    fi
    # 与规则线约定：update_rules 输出 changed / needs_activate 任一
    # 即需激活；NOCHANGE 也比对档位文件与 rules.txt，不一致补激活
    # （P1-8：上次同步中断在替换后、激活前，旧规则不再长期残留）。
    changed=true
    case "$out" in *NOCHANGE*) changed=false ;; esac
    needs_activate=false
    case "$out" in *needs_activate*) needs_activate=true ;; esac
    case " $out " in *' changed '*|*'changed=true'*|*'changed: true'*) changed=true ;; esac
    activated=false
    if [ "$sync_profile" = "$(profile_get)" ]; then
        if [ "$changed" = "true" ] || [ "$needs_activate" = "true" ] || \
           ! cmp -s "$target" "$DATA/rules.txt" 2>/dev/null; then
            # 下载合并全程未占主锁，只在激活+重载时短暂加锁
            if ! lock_acquire_main "同步规则" 30; then
                rm -rf "$sync_tmp"; SYNC_TMP=""; lock_busy 30
            fi
            # 锁内复查（期间可能已被别的同步激活）
            if [ "$changed" = "true" ] || [ "$needs_activate" = "true" ] || \
               ! cmp -s "$target" "$DATA/rules.txt" 2>/dev/null; then
                activate_profile
                if ! cmd_reload >/dev/null; then
                    lock_release_main
                    rm -rf "$sync_tmp"; SYNC_TMP=""
                    echo '{"ok":false,"error":"规则已更新但重载失败"}'; return 1
                fi
                activated=true
            fi
            lock_release_main
        fi
    fi
    # 手动同步成功即回到云端最新，清回退标记（自动同步见标记跳过，
    # 防坏规则被自动同步重新装回，见 rollback-rules）
    [ "$mode" = "manual" ] && rm -f "$DATA/.rules_rolled_back"
    black_list "$target" > "$sync_tmp/new.txt"
    new_black=$(wc -l < "$sync_tmp/new.txt" | tr -d ' ')
    if [ "$changed" = "true" ]; then
        added=$(comm -13 "$sync_tmp/old.txt" "$sync_tmp/new.txt" 2>/dev/null | wc -l | tr -d ' ')
        removed=$(comm -23 "$sync_tmp/old.txt" "$sync_tmp/new.txt" 2>/dev/null | wc -l | tr -d ' ')
    else added=0; removed=0; fi
    rm -rf "$sync_tmp"; SYNC_TMP=""
    case "$added" in ''|*[!0-9]*) added=0 ;; esac
    case "$removed" in ''|*[!0-9]*) removed=0 ;; esac
    new_version=$(manifest_state_get version "$sync_profile")
    # v3.40 跳过规则并入同步（可选）：开关开且填了 https 源才
    # 跟着更新；失败/无新版不影响 DNS 同步结果，手动按钮保留。
    # v3.47 两档一起同步时跳过规则只在最后更新一次（$3=0 跳过）。
    skip_sync="off"; skip_added=0; skip_removed=0; skip_custom=0
    if [ "${3:-1}" = "1" ] && [ "$(cfg_bool skip_rules_sync 1)" = "1" ] && [ -n "$(cfg_get skip_rules_url "")" ]; then
        _skip_out=$(cmd_update_skip_rules 2>/dev/null); _skip_rc=$?
        _skip_trial=$(sync_json_str "$_skip_out" trial_status)
        if [ "$_skip_trial" = "rolled_back" ]; then
            skip_sync="rolled_back"
        elif [ "$_skip_rc" -eq 0 ] && [ "$_skip_trial" = "pending" ]; then
            skip_sync="pending"
            skip_added=$(sync_json_num "$_skip_out" added)
            skip_removed=$(sync_json_num "$_skip_out" removed)
            skip_custom=$(sync_json_num "$_skip_out" custom_kept)
        elif [ "$_skip_rc" -eq 0 ]; then
            skip_sync="updated"
            skip_added=$(sync_json_num "$_skip_out" added)
            skip_removed=$(sync_json_num "$_skip_out" removed)
            skip_custom=$(sync_json_num "$_skip_out" custom_kept)
        else skip_sync="kept"; fi
    fi
    case "$skip_added" in ''|*[!0-9]*) skip_added=0 ;; esac
    case "$skip_removed" in ''|*[!0-9]*) skip_removed=0 ;; esac
    case "$skip_custom" in ''|*[!0-9]*) skip_custom=0 ;; esac
    printf '{"ok":true,"profile":"%s","changed":%s,"activated":%s,"old_black":%s,"new_black":%s,"added":%s,"removed":%s,"custom_kept":%s,"old_version":"%s","version":"%s","skip_rules_sync":"%s","skip_added":%s,"skip_removed":%s,"skip_custom_kept":%s}\n' \
        "$sync_profile" "$changed" "$activated" "$old_black" "$new_black" "$added" "$removed" "$(custom_kept_count)" "$old_version" "$new_version" "$skip_sync" "$skip_added" "$skip_removed" "$skip_custom"
}
# v3.47「同步规则」一键全更：手动点同步（不指定档位）时轻量+
# 全量 DNS 规则一起同步，再顺带更新跳过规则（开关开时），用户
# 不用分清档位。指定档位（切换档位时）只同步该档；后台自动
# 同步仍只同步当前档位，省流量省电。任一档失败另一档照常尝试，
# 失败档保留旧规则，结果里如实报哪档失败。
sync_json_num() { printf '%s' "$1" | sed -n "s/.*\"$2\":\([0-9]*\).*/\1/p" | head -n 1; }
sync_json_bool() { printf '%s' "$1" | sed -n "s/.*\"$2\":\(true\|false\).*/\1/p" | head -n 1; }
sync_json_str() { printf '%s' "$1" | sed -n "s/.*\"$2\":\"\([^\"]*\)\".*/\1/p" | head -n 1; }
cmd_sync() { # $1=manual|auto $2=可选档位（空=手动两档一起）
    if [ "${1:-manual}" != "manual" ] || [ -n "${2:-}" ]; then
        cmd_sync_one "${1:-manual}" "$2" 1
        return $?
    fi
    ensure_defaults
    _cur=$(profile_get)
    # 某档在 sources.conf 里没有任何适用源（用户删了该档源）时
    # 跳过该档不报失败：没源可同步不是同步失败，保留该档旧规则
    if grep -qE '\|(manifest-light|raw)[[:space:]]*$' "$DATA/sources.conf" 2>/dev/null; then
        _out_light=$(cmd_sync_one manual light 0); _rc_light=$?
    else
        _out_light='{"ok":true,"profile":"light","changed":false,"activated":false,"old_black":0,"new_black":0,"added":0,"removed":0,"old_version":"","version":"","custom_kept":0,"skip_rules_sync":"off","skip_added":0,"skip_removed":0,"skip_custom_kept":0}'
        _rc_light=0
    fi
    if grep -qE '\|(manifest|raw|raw-full|full-extra)[[:space:]]*$' "$DATA/sources.conf" 2>/dev/null; then
        _out_full=$(cmd_sync_one manual full 0); _rc_full=$?
    else
        _out_full='{"ok":true,"profile":"full","changed":false,"activated":false,"old_black":0,"new_black":0,"added":0,"removed":0,"old_version":"","version":"","custom_kept":0,"skip_rules_sync":"off","skip_added":0,"skip_removed":0,"skip_custom_kept":0}'
        _rc_full=0
    fi
    case "$_out_light" in *'"ok":true'*) _ok_light=1 ;; *) _ok_light=0 ;; esac
    case "$_out_full" in *'"ok":true'*) _ok_full=1 ;; *) _ok_full=0 ;; esac
    [ "$_rc_light" -ne 0 ] && _ok_light=0
    [ "$_rc_full" -ne 0 ] && _ok_full=0
    skip_sync="off"; skip_added=0; skip_removed=0; skip_custom=0
    if [ "$(cfg_bool skip_rules_sync 1)" = "1" ] && [ -n "$(cfg_get skip_rules_url "")" ]; then
        _skip_out=$(cmd_update_skip_rules 2>/dev/null); _skip_rc=$?
        _skip_trial=$(sync_json_str "$_skip_out" trial_status)
        if [ "$_skip_trial" = "rolled_back" ]; then
            skip_sync="rolled_back"
        elif [ "$_skip_rc" -eq 0 ] && [ "$_skip_trial" = "pending" ]; then
            skip_sync="pending"
            skip_added=$(sync_json_num "$_skip_out" added)
            skip_removed=$(sync_json_num "$_skip_out" removed)
            skip_custom=$(sync_json_num "$_skip_out" custom_kept)
        elif [ "$_skip_rc" -eq 0 ]; then
            skip_sync="updated"
            skip_added=$(sync_json_num "$_skip_out" added)
            skip_removed=$(sync_json_num "$_skip_out" removed)
            skip_custom=$(sync_json_num "$_skip_out" custom_kept)
        else skip_sync="kept"; fi
    fi
    case "$skip_added" in ''|*[!0-9]*) skip_added=0 ;; esac
    case "$skip_removed" in ''|*[!0-9]*) skip_removed=0 ;; esac
    case "$skip_custom" in ''|*[!0-9]*) skip_custom=0 ;; esac
    if [ "$_cur" = "full" ]; then _main="$_out_full"; else _main="$_out_light"; fi
    _changed=$(sync_json_bool "$_main" changed); [ -n "$_changed" ] || _changed=false
    # 任一档有变化都算有变化（界面提示不误报已是最新）
    if [ "$(sync_json_bool "$_out_light" changed)" = "true" ] || \
       [ "$(sync_json_bool "$_out_full" changed)" = "true" ]; then _changed=true; fi
    _activated=$(sync_json_bool "$_main" activated); [ -n "$_activated" ] || _activated=false
    _old_black=$(sync_json_num "$_main" old_black); _new_black=$(sync_json_num "$_main" new_black)
    _added=$(sync_json_num "$_main" added); _removed=$(sync_json_num "$_main" removed)
    for _v in _old_black _new_black _added _removed; do
        eval "_x=\$$_v"; case "$_x" in ''|*[!0-9]*) eval "$_v=0" ;; esac
    done
    _old_version=$(sync_json_str "$_main" old_version)
    _version=$(sync_json_str "$_main" version)
    _light_version=$(sync_json_str "$_out_light" version)
    _full_version=$(sync_json_str "$_out_full" version)
    _light_black=$(sync_json_num "$_out_light" new_black); case "$_light_black" in ''|*[!0-9]*) _light_black=0 ;; esac
    _full_black=$(sync_json_num "$_out_full" new_black); case "$_full_black" in ''|*[!0-9]*) _full_black=0 ;; esac
    if [ "$_ok_light" = "1" ] && [ "$_ok_full" = "1" ]; then
        _l_add=$(sync_json_num "$_out_light" added); _l_rm=$(sync_json_num "$_out_light" removed)
        _f_add=$(sync_json_num "$_out_full" added); _f_rm=$(sync_json_num "$_out_full" removed)
        for _v in _l_add _l_rm _f_add _f_rm; do eval "_x=\$$_v"; case "$_x" in ''|*[!0-9]*) eval "$_v=0" ;; esac; done
        printf '{"ok":true,"profile":"%s","changed":%s,"activated":%s,"old_black":%s,"new_black":%s,"added":%s,"removed":%s,"custom_kept":%s,"old_version":"%s","version":"%s","light_version":"%s","full_version":"%s","light_black":%s,"full_black":%s,"light_added":%s,"light_removed":%s,"full_added":%s,"full_removed":%s,"skip_rules_sync":"%s","skip_added":%s,"skip_removed":%s,"skip_custom_kept":%s}\n' \
            "$_cur" "$_changed" "$_activated" "$_old_black" "$_new_black" "$_added" "$_removed" "$(custom_kept_count)" \
            "$_old_version" "$_version" "$_light_version" "$_full_version" "$_light_black" "$_full_black" "$_l_add" "$_l_rm" "$_f_add" "$_f_rm" "$skip_sync" "$skip_added" "$skip_removed" "$skip_custom"
        return 0
    fi
    _fail=""
    [ "$_ok_light" = "1" ] || _fail="轻量"
    if [ "$_ok_full" != "1" ]; then
        [ -n "$_fail" ] && _fail="$_fail和全量" || _fail="全量"
    fi
    _l_add=$(sync_json_num "$_out_light" added); _l_rm=$(sync_json_num "$_out_light" removed)
    _f_add=$(sync_json_num "$_out_full" added); _f_rm=$(sync_json_num "$_out_full" removed)
    for _v in _l_add _l_rm _f_add _f_rm; do eval "_x=\$$_v"; case "$_x" in ''|*[!0-9]*) eval "$_v=0" ;; esac; done
    printf '{"ok":false,"error":"%s规则同步失败，已保留旧规则（另一档与跳过规则已照常尝试）","profile":"%s","custom_kept":%s,"light_version":"%s","full_version":"%s","light_black":%s,"full_black":%s,"light_added":%s,"light_removed":%s,"full_added":%s,"full_removed":%s,"skip_rules_sync":"%s","skip_added":%s,"skip_removed":%s,"skip_custom_kept":%s}\n' \
        "$_fail" "$_cur" "$(custom_kept_count)" "$_light_version" "$_full_version" "$_light_black" "$_full_black" "$_l_add" "$_l_rm" "$_f_add" "$_f_rm" "$skip_sync" "$skip_added" "$skip_removed" "$skip_custom"
    return 1
}
# 回退上一版规则（P1-11）：规则线同步时保留 .prev 备份
# （rules_light.txt.prev / rules_full.txt.prev，及 manifest/stats 的
# .prev 若有）。回退与当前版互换（再点一次可换回），恢复后重载；
# 置 .rules_rolled_back 标记：自动同步跳过防坏规则装回，手动同步
# 成功后清标记回到云端最新。无 .prev 时如实报错不假装。
prev_available() {
    prof=$(profile_get)
    [ -f "$DATA/rules_${prof}.txt.prev" ] || [ -f "$DATA/rules.txt.prev" ]
}
cmd_rollback_rules() {
    ensure_defaults
    prof=$(profile_get)
    if [ "$prof" = "light" ]; then
        target="$DATA/rules_light.txt"; statef="$DATA/manifest-light.state"
        statsf="$DATA/rules_stats_light.txt"
    else
        target="$DATA/rules_full.txt"; statef="$DATA/manifest.state"
        statsf="$DATA/rules_stats.txt"
    fi
    prev=""
    if [ -f "$target.prev" ]; then prev="$target.prev"
    elif [ -f "$DATA/rules.txt.prev" ]; then prev="$DATA/rules.txt.prev"; fi
    if [ -z "$prev" ] || [ ! -s "$prev" ]; then
        echo '{"ok":false,"error":"没有上一版规则备份（同步过一次后才有），无法回退"}'
        return 1
    fi
    # 互换当前与上一版（原子 mv，任一步失败尽量还原）
    swap_tmp="$DATA/.rollback-swap.$$"
    rm -f "$swap_tmp"
    if [ -f "$target" ]; then
        cp -f "$target" "$swap_tmp" 2>/dev/null || {
            echo '{"ok":false,"error":"回退失败：无法备份当前规则，未改动"}'; return 1; }
    fi
    cp -f "$prev" "$target.tmp.$$" 2>/dev/null && mv -f "$target.tmp.$$" "$target" || {
        rm -f "$swap_tmp" "$target.tmp.$$"
        echo '{"ok":false,"error":"回退失败：写入上一版规则失败"}'; return 1; }
    if [ -f "$swap_tmp" ]; then mv -f "$swap_tmp" "$prev" 2>/dev/null; fi
    # v3.40 回滚真读标记：读上次回滚版本留痕，跳过规则与快照
    # 一起退回（skip_rules.json.prev 互换、旧快照丢弃重抓），
    # 不留半新半旧
    # v3.44 回滚标记真参与决策（旧版只读出来打印）：
    # .uninstall_version 残留=上次卸载中断，.prev 备份可能
    # 半删，不拿它互换跳过/自定义规则，只清标记如实报；
    # .installed_version 与当前模块版本不一致=数据来自旧版，
    # 快照丢弃重抓且回滚后把标记对齐当前版本；
    # .rollback_version 记录上次回滚版本，本次一并报出
    _rb_prev=$(cat "$DATA/.rollback_version" 2>/dev/null | head -n 1)
    _rb_uninst=$(cat "$DATA/.uninstall_version" 2>/dev/null | head -n 1)
    _rb_inst=$(cat "$DATA/.installed_version" 2>/dev/null | head -n 1)
    _rb_cur=$(grep -E '^version=' "$MODDIR/module.prop" 2>/dev/null | head -n1 | cut -d= -f2 | tr -d '\r ')
    _rb_prev_ver=$(printf '%s' "$_rb_prev" | awk '{print $1}')
    _rb_inst_ver=$(printf '%s' "$_rb_inst" | awk '{print $1}')
    _rb_note=""
    [ -n "$_rb_uninst" ] && _rb_note="uninstall-stale-skip-prev"
    if [ -n "$_rb_inst_ver" ] && [ "$_rb_inst_ver" != "$_rb_cur" ]; then
        _rb_note="${_rb_note:+$_rb_note,}installed-version-mismatch"
    fi
    if [ -z "$_rb_uninst" ] && [ -f "$DATA/skip_rules.json.prev" ]; then
        cp -f "$DATA/skip_rules.json" "$DATA/.skip_swap.$$" 2>/dev/null
        cp -f "$DATA/skip_rules.json.prev" "$DATA/skip_rules.json" 2>/dev/null
        [ -f "$DATA/.skip_swap.$$" ] && mv -f "$DATA/.skip_swap.$$" "$DATA/skip_rules.json.prev" 2>/dev/null
        mkdir -p "$FLOAT_DIR" 2>/dev/null
        cp -f "$DATA/skip_rules.json" "$FLOAT_DIR/skip_rules.json" 2>/dev/null
        chmod 666 "$FLOAT_DIR/skip_rules.json" 2>/dev/null
    fi
    # 快照与自定义规则不论跳过规则有没有上一版都一起退/丢弃重抓，
    # 不留新版本快照配旧规则（.uninstall_version 一并清，防卸载标记残留误导回滚）
    if [ -z "$_rb_uninst" ] && [ -f "$DATA/custom_a11y_rules.json.prev" ]; then
        cp -f "$DATA/custom_a11y_rules.json" "$DATA/.custom_swap.$$" 2>/dev/null
        cp -f "$DATA/custom_a11y_rules.json.prev" "$DATA/custom_a11y_rules.json" 2>/dev/null
        [ -f "$DATA/.custom_swap.$$" ] && mv -f "$DATA/.custom_swap.$$" "$DATA/custom_a11y_rules.json.prev" 2>/dev/null
        mkdir -p "$FLOAT_DIR" 2>/dev/null
        cp -f "$DATA/custom_a11y_rules.json" "$FLOAT_DIR/custom_a11y_rules.json" 2>/dev/null
        chmod 666 "$FLOAT_DIR/custom_a11y_rules.json" 2>/dev/null
    fi
    rm -f "$FLOAT_DIR/splash_tree.txt" "$FLOAT_DIR/browser_tree.txt" \
        "$FLOAT_DIR/browser_windows.txt" "$FLOAT_DIR/splash_snapshot.txt" \
        "$DATA/splash_snapshot.txt" 2>/dev/null
    [ -n "$_rb_uninst" ] && rm -f "$DATA/.uninstall_version" 2>/dev/null
    printf '%s %s prev=%s from_installed=%s note=%s\n' "$_rb_cur" "$(date +%s)" "${_rb_prev_ver:-none}" "${_rb_inst_ver:-none}" "${_rb_note:-none}" > "$DATA/.rollback_version" 2>/dev/null
    printf '%s %s\n' "$_rb_cur" "$(date +%s)" > "$DATA/.installed_version" 2>/dev/null
    # manifest/stats 的 .prev 一并互换（版本显示与防重放口径一致）
    for f in "$statef" "$statsf"; do
        if [ -f "$f.prev" ]; then
            if [ -f "$f" ]; then
                cp -f "$f" "$f.swap.$$" 2>/dev/null
                cp -f "$f.prev" "$f.tmp.$$" 2>/dev/null && mv -f "$f.tmp.$$" "$f"
                [ -f "$f.swap.$$" ] && mv -f "$f.swap.$$" "$f.prev"
            else
                cp -f "$f.prev" "$f" 2>/dev/null
            fi
        fi
    done
    printf '%s %s
' "$prof" "$(date +%s)" > "$DATA/.rules_rolled_back" 2>/dev/null
    if ! activate_profile; then
        echo '{"ok":false,"error":"上一版已恢复到档位文件，但激活失败，请点重新加载规则"}'
        return 1
    fi
    if ! cmd_reload >/dev/null; then
        echo '{"ok":false,"error":"上一版规则已恢复，但重载失败，重启引擎后生效"}'
        return 1
    fi
    printf '{"ok":true,"rolled_back":true,"profile":"%s","version":"%s","black":%s,"rollback_from":"%s","installed_version":"%s","rollback_note":"%s"}\n' \
        "$prof" "$(json_escape "$(manifest_state_get version "$prof")")" \
        "$(count_cached "$target" black)" \
        "$(json_escape "${_rb_prev_ver:-}")" \
        "$(json_escape "${_rb_inst_ver:-}")" \
        "$(json_escape "${_rb_note:-}")"
}
# 就绪严格判定（外部审计 P1-4）：进程身份对 + ready 文件内容
# 必须是该 pid（空文件/旧 pid 不算）+ runtime.state 的 pid 对且
# 规则已加载（black>0）。引擎 ready 本就在规则加载+NFQUEUE 绑定
# +epoll 成功后才写，ctl 不再放宽。
engine_ready() {
    pid=$(daemon_pid)
    [ -n "$pid" ] || return 1
    rpid=$(cat "$DATA/daemon.ready" 2>/dev/null | tr -d ' \r\n')
    [ "$rpid" = "$pid" ] || return 1
    [ "$(state_raw pid)" = "$pid" ] || return 1
    blk=$(state_raw black)
    case "$blk" in ''|*[!0-9]*|0) return 1 ;; esac
    return 0
}
# 私人 DNS 检测（P1-1）：block_doh 默认开不变（Young 原令+真机
# 验证），但私人 DNS 主机名在名单内会被拦。读 settings global
# private_dns_mode/specifier 明示风险；读不到（无 settings/权限）
# 只明示不猜。60 秒缓存防 status 高频调用 settings。
SETTINGS_BIN="${ML_SETTINGS:-settings}"
private_dns_info() { # -> "mode hostname"
    cache="$DATA/.private_dns_cache"
    now_s=$(date +%s)
    if [ -f "$cache" ]; then
        read -r c_ts c_mode c_host < "$cache" 2>/dev/null
        case "$c_ts" in ''|*[!0-9]*) c_ts=0 ;; esac
        if [ $((now_s - c_ts)) -lt 60 ] && [ $((now_s - c_ts)) -ge 0 ]; then
            printf '%s %s' "${c_mode:-unknown}" "${c_host:-}"; return
        fi
    fi
    mode="unknown"; host=""
    if command -v "$SETTINGS_BIN" >/dev/null 2>&1; then
        mode=$("$SETTINGS_BIN" get global private_dns_mode 2>/dev/null | tr -d '\r\n ')
        case "$mode" in
            off|opportunistic|hostname) ;;
            *) mode="unknown" ;;
        esac
        if [ "$mode" = "hostname" ]; then
            host=$("$SETTINGS_BIN" get global private_dns_specifier 2>/dev/null | tr -d '\r\n ' | tr 'A-Z' 'a-z')
            host=${host%.}
            valid_domain "$host" || host=""
        fi
    fi
    printf '%s %s %s\n' "$now_s" "$mode" "$host" > "$cache" 2>/dev/null
    printf '%s %s' "$mode" "$host"
}
# status 一次 awk 读完 config/runtime/双档 stats/manifest/module.prop
# 与应用名单计数（P2：旧版约 25 次 grep+cut，status 是最高频命令）。
# awk 只输出白名单键的赋值，值已剥控制字符与单引号，eval 安全；
# 数值/枚举在 shell 侧再校验，配置损坏仍回退默认值出合法 JSON。
status_fields() {
    files=""
    for f in "$DATA/config.conf" "$DATA/runtime.state" \
             "$DATA/rules_stats_light.txt" "$DATA/rules_stats.txt" \
             "$DATA/manifest-light.state" "$DATA/manifest.state" \
             "$MODDIR/module.prop" "$DATA/allow_apps.txt" "$DATA/a11y_apps.txt" \
             "$DATA/block_apps.txt" "$DATA/deep_apps.txt" \
             "$DATA/sync_status_light.txt" "$DATA/sync_status_full.txt" \
             "$DATA/sync_status.txt"; do
        [ -f "$f" ] && files="$files $f"
    done
    [ -n "$files" ] || return 0
    # shellcheck disable=SC2086
    awk '
        BEGIN { q = sprintf("%c", 39) }
        function clean(v) {
            out = ""; del = sprintf("%c", 127)
            for (i = 1; i <= length(v); i++) {
                c = substr(v, i, 1)
                if ((c >= " " || c == "\t") && c != del) out = out c
            }
            v = out
            gsub(q, "", v)
            if (substr(v, length(v)) == sprintf("%c", 13)) v = substr(v, 1, length(v) - 1)
            return v
        }
        function put(k, v) { val[k] = clean(v) }
        FILENAME ~ /allow_apps\.txt$/ { if ($0 ~ /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/) na++; next }
        FILENAME ~ /block_apps\.txt$/ { if ($0 ~ /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/) nb++; next }
        FILENAME ~ /deep_apps\.txt$/ { if ($0 ~ /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/) nd++; next }
        FILENAME ~ /a11y_apps\.txt$/ { if ($0 ~ /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/) nskip++; next }
        {
            eq = index($0, "="); if (!eq) next
            key = substr($0, 1, eq - 1); v = substr($0, eq + 1)
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", v)
            if (FILENAME ~ /config\.conf$/) {
                if (key ~ /^(scope|block_quic|block_dot|block_doh|tcp_strict|deep_mode|float_mark|a11y_clean|a11y_speed|log|log_since|response|profile|update_network|wifi_only|autostart|ui_style|ui_colors|ui_wall|mp_ad|tencent_ad|wechat_ad|queue)$/)
                    put("cfg_" key, v)
            } else if (FILENAME ~ /runtime\.state$/) {
                if (key ~ /^(pid|black|white|queries|blocked|allowed|errors|enobufs|verdict_errors|forge_ok|forge4|forge6|load_error|top|queue|started|deep_mode|deep_blocked|sni_blocked|cname_blocked|doh_ip_blocked|reload_seq)$/)
                    put("rt_" key, v)
            } else if (FILENAME ~ /rules_stats_light\.txt$/) {
                if (key ~ /^(updated|package_bytes)$/) put("sl_" key, v)
            } else if (FILENAME ~ /rules_stats\.txt$/) {
                if (key ~ /^(updated|package_bytes)$/) put("sf_" key, v)
            } else if (FILENAME ~ /manifest-light\.state$/) {
                if (key == "version") put("ml_version", v)
            } else if (FILENAME ~ /manifest\.state$/) {
                if (key == "version") put("mf_version", v)
            } else if (FILENAME ~ /sync_status_light\.txt$/) {
                if (key ~ /^(degraded|reason|unsigned_sources|checked_at)$/)
                    put("ssl_" key, v)
            } else if (FILENAME ~ /sync_status_full\.txt$/) {
                if (key ~ /^(degraded|reason|unsigned_sources|checked_at)$/)
                    put("ssf_" key, v)
            } else if (FILENAME ~ /sync_status\.txt$/) {
                if (key ~ /^(degraded|reason|unsigned_sources|checked_at|profile)$/)
                    put("ss_" key, v)
            } else if (FILENAME ~ /module\.prop$/) {
                if (key == "version" && !("prop_version" in val)) put("prop_version", v)
            }
        }
        END {
            for (k in val) { printf "%s=%s%s%s", k, q, val[k], q; print "" }
            printf "allow_count=%d\nblock_count=%d\ndeep_count=%d\na11y_count=%d\n", na + 0, nb + 0, nd + 0, nskip + 0
        }' $files 2>/dev/null
}
num_or() { case "$1" in ''|*[!0-9]*) echo "$2" ;; *) echo "$1" ;; esac; }
bool_or() { case "$1" in 0|1) echo "$1" ;; *) echo "$2" ;; esac; }
status_now_ms() {
    _n=$(date +%s%N 2>/dev/null)
    case "$_n" in ''|*[!0-9]*) echo $(( $(date +%s) * 1000 )) ;;
        *) echo $(( _n / 1000000 )) ;; esac
}
cmd_status() { # [fast|full] fast 只读快字段，慢项用上次全量缓存
    _status_phase="${1:-full}"; [ "$_status_phase" = "fast" ] || _status_phase=full
    _status_t0=$(status_now_ms)
    ensure_defaults
    if [ "$_status_phase" = "full" ]; then
        a11y_autoblock_process
        kill_legacy_watchdog
    fi
    pid=$(daemon_pid)
    running=false; [ -n "$pid" ] && running=true
    # P1-12：先 SIGUSR1 触发引擎写最新状态，再读。
    if [ "$_status_phase" = "full" ] && [ -n "$pid" ]; then
        before=$(cat "$DATA/runtime.state" 2>/dev/null)
        kill -USR1 "$pid" 2>/dev/null
        i=0; while [ $i -lt 4 ]; do
            sleep 0.05 2>/dev/null || sleep_tick; i=$((i+1))
            after=$(cat "$DATA/runtime.state" 2>/dev/null)
            [ "$after" != "$before" ] && break
        done
        pid=$(daemon_pid)
        [ -n "$pid" ] || running=false
    fi
    cfg_scope=""; cfg_block_quic=""; cfg_block_dot=""; cfg_block_doh=""
    cfg_tcp_strict=""; cfg_deep_mode=""; cfg_log=""; cfg_log_since=""; cfg_response=""
    cfg_profile=""; cfg_update_network=""; cfg_wifi_only=""; cfg_autostart=""
    cfg_ui_style=""; cfg_ui_colors=""; cfg_ui_wall=""; cfg_mp_ad=""; cfg_tencent_ad=""
    cfg_wechat_ad=""; rt_black=""; rt_white=""; rt_queries=""; rt_blocked=""
    rt_allowed=""; rt_errors=""; rt_enobufs=""; rt_verdict_errors=""
    rt_forge_ok=""; rt_forge4=""; rt_forge6=""; rt_load_error=""; rt_top=""; rt_pid=""
    rt_deep_mode=""; rt_deep_blocked=""; rt_sni_blocked=""; rt_queue=""; cfg_float_mark=""; cfg_a11y_clean=""; cfg_a11y_speed=""; a11y_count=0
    rt_cname_blocked=""; rt_doh_ip_blocked=""; deep_count=0
    sl_updated=""; sl_package_bytes=""; sf_updated=""; sf_package_bytes=""
    ml_version=""; mf_version=""; prop_version=""; allow_count=0; block_count=0
    ss_degraded=""; ss_reason=""; ss_unsigned_sources=""; ss_checked_at=""; ss_profile=""
    ssl_degraded=""; ssl_reason=""; ssl_unsigned_sources=""; ssf_degraded=""; ssf_reason=""; ssf_unsigned_sources=""
    eval "$(status_fields)"
    profile=light; [ "$cfg_profile" = "full" ] && profile=full
    scope=global; [ "$cfg_scope" = "apps" ] && scope=apps
    case "$cfg_response" in nxdomain|nodata|refused|drop|localhost|servfail) response="$cfg_response" ;; *) response=zero ;; esac
    case "$cfg_update_network" in
        wifi|mobile|both) update_network="$cfg_update_network" ;;
        *) if [ "$(bool_or "$cfg_wifi_only" 1)" = "0" ]; then update_network=both
           else update_network=wifi; fi ;;
    esac
    case "$cfg_ui_style" in
        jade|material|titan|miuix|aurora|glass|terminal|newspaper|hud|amp|bento) ui_style="$cfg_ui_style" ;;
        *) ui_style=titan ;;
    esac
    ui_colors=$(printf '%s' "$cfg_ui_colors" | grep -E '^((on|off|accent|ambient|btn)=(#[0-9a-fA-F]{6}|default),?)+$' || true)
    ui_wall=$(printf '%s' "$cfg_ui_wall" | grep -E '^[0-9]{1,3}:[0-9]{1,3}:[0-9]{1,3}(:[01](:[0-9]{1,2})?)?$' || true)
    wall_on=false; [ -s "$DATA/wallpaper.jpg" ] && wall_on=true
    mp_ad_raw="$cfg_mp_ad"
    [ -n "$mp_ad_raw" ] || mp_ad_raw="$cfg_tencent_ad"
    [ -n "$mp_ad_raw" ] || mp_ad_raw="$cfg_wechat_ad"
    mp_ad=$(bool_or "$mp_ad_raw" 1)
    log_val=$(bool_or "$cfg_log" 0)
    log_since=$(num_or "$cfg_log_since" 0)
    log_auto_off=false
    # 流量日志开启 24 小时自动关（P2 防忘关隐私）：到期在 status
    # 抢主锁关掉并通知引擎；旧配置无 log_since 时从首次发现起算。
    if [ "$log_val" = "1" ]; then
        now_s=$(date +%s)
        if [ "$log_since" -eq 0 ] || [ $((now_s - log_since)) -gt 86400 ]; then
            if lock_acquire_main "日志自动关闭" 0; then
                if [ "$log_since" -eq 0 ]; then
                    cfg_set log_since "$now_s"; log_since="$now_s"
                else
                    cfg_set log 0; cfg_set log_since 0
                    log_val=0; log_since=0; log_auto_off=true
                    [ -n "$pid" ] && kill -USR2 "$pid" 2>/dev/null
                fi
                lock_release_main
            fi
        fi
    fi
    if [ "$profile" = "light" ]; then
        updated=$(num_or "$sl_updated" 0); package_bytes=$(num_or "$sl_package_bytes" 0)
        rules_version="$ml_version"
    else
        updated=$(num_or "$sf_updated" 0); package_bytes=$(num_or "$sf_package_bytes" 0)
        rules_version="$mf_version"
    fi
    light_black=$(count_cached "$DATA/rules_light.txt" black)
    full_black=$(count_cached "$DATA/rules_full.txt" black)
    if [ -n "$pid" ] && [ -f "$DATA/runtime.state" ]; then
        black=$(num_or "$rt_black" 0); white=$(num_or "$rt_white" 0)
    else
        if [ "$profile" = "full" ]; then pf="$DATA/rules_full.txt"; else pf="$DATA/rules_light.txt"; fi
        black=$(( $(count_cached "$pf" black) + $(count_cached "$DATA/custom_rules.txt" black) ))
        white=$(( $(count_cached "$pf" white) + $(count_cached "$DATA/custom_rules.txt" white) ))
    fi
    version=$(trim "$prop_version")
    echo "$version" | grep -Eq '^v[0-9]+(\.[0-9]+)*$' || version="unknown"
    ready=false
    if [ -n "$pid" ]; then
        rpid=$(cat "$DATA/daemon.ready" 2>/dev/null | tr -d ' \r\n')
        if [ "$rpid" = "$pid" ] && [ "$rt_pid" = "$pid" ]; then
            case "$rt_black" in ''|*[!0-9]*|0) ;; *) ready=true ;; esac
        fi
    fi
    status_q=$(num_or "$rt_queue" 0); [ "$status_q" -gt 0 ] || status_q=$(queue_num)
    # 慢项短时缓存：全量写入，快段只读；配置变化由全量随即校准
    _slow_cache="$DATA/.status_slow_cache"
    ipv4_active=false; ipv6_active=false; _quic_cached=0
    _pdns_mode_cached=unknown; _pdns_host_cached=""; _pdns_blocked_cached=false
    _a11y_running_cached=false; _a11y_health_cached=unknown; _a11y_speed_cached=-1
    if [ -f "$_slow_cache" ]; then
        _sc_age=$(( $(date +%s) - $(stat -c %Y "$_slow_cache" 2>/dev/null || echo 0) ))
        if [ "$_sc_age" -ge 0 ] && [ "$_sc_age" -lt 300 ]; then
            eval "$(grep -E '^(ipv4_active|ipv6_active|_quic_cached|_pdns_mode_cached|_pdns_host_cached|_pdns_blocked_cached|_a11y_running_cached|_a11y_health_cached|_a11y_speed_cached)=' "$_slow_cache" 2>/dev/null)"
        fi
    fi
    if [ "$_status_phase" = "full" ]; then
        ipv4_active=false; stack_active "$IPT" "$status_q" && ipv4_active=true
        ipv6_active=false; stack_active "$IP6T" "$status_q" && ipv6_active=true
    fi
    if [ "$_status_phase" = "full" ] && [ -z "$pid" ] && { [ "$ipv4_active" = "true" ] || [ "$ipv6_active" = "true" ]; }; then
        if lock_acquire_main "清理残留链" 0; then
            if [ -z "$(daemon_pid)" ]; then
                ipt_remove
                ipv4_active=false; stack_active "$IPT" "$status_q" && ipv4_active=true
                ipv6_active=false; stack_active "$IP6T" "$status_q" && ipv6_active=true
            fi
            lock_release_main
        fi
    fi
    # v3.8 假守护修复：引擎在跑但双栈链都不生效时不许报 ready，
    # 界面显示启动中/未生效而非正在守护（酷安广告全放行根因之一）。
    if [ "$ready" = "true" ] && [ "$ipv4_active" != "true" ] && [ "$ipv6_active" != "true" ]; then
        ready=false
    fi
    forge_ok=false; forge4=false; forge6=false; load_error=0; load_error_msg=""; top=""
    if [ -n "$pid" ]; then
        [ "$rt_forge_ok" = "1" ] && forge_ok=true
        [ "$rt_forge4" = "1" ] && forge4=true
        [ "$rt_forge6" = "1" ] && forge6=true
        case "$rt_load_error" in
            ''|0) load_error=0 ;;
            *[!0-9]*) load_error=1; load_error_msg="$rt_load_error" ;;
            *) load_error="$rt_load_error" ;;
        esac
        top=$(printf '%s' "$rt_top" | head -c 512)
    fi
    # 同步状态按档位取（v3.7 防串档）：分档文件优先，旧单文件
    # 仅当其 profile 与当前档一致才用。
    if [ "$profile" = "light" ] && [ -n "$ssl_degraded$ssl_reason" ]; then
        ss_degraded="$ssl_degraded"; ss_reason="$ssl_reason"; ss_unsigned_sources="$ssl_unsigned_sources"
    elif [ "$profile" = "full" ] && [ -n "$ssf_degraded$ssf_reason" ]; then
        ss_degraded="$ssf_degraded"; ss_reason="$ssf_reason"; ss_unsigned_sources="$ssf_unsigned_sources"
    elif [ -n "$ss_profile" ] && [ "$ss_profile" != "$profile" ]; then
        ss_degraded=""; ss_reason=""; ss_unsigned_sources=""
    fi
    sync_degraded=false; [ "$ss_degraded" = "1" ] && sync_degraded=true
    scope_empty=false
    if [ "$scope" = "apps" ] && [ "$(num_or "$block_count" 0)" -eq 0 ]; then
        scope_empty=true
    fi
    if [ "$_status_phase" = "fast" ]; then
        pdns="$_pdns_mode_cached $_pdns_host_cached"
    else
        pdns=$(private_dns_info)
    fi
    pdns_mode=${pdns%% *}; pdns_host=${pdns#* }
    [ "$pdns_host" = "$pdns" ] && pdns_host=""
    case "$pdns_mode" in off|opportunistic|hostname) ;; *) pdns_mode=unknown ;; esac
    valid_domain "$pdns_host" || pdns_host=""
    pdns_blocked=false
    if [ "$pdns_mode" = "hostname" ] && [ -n "$pdns_host" ] && [ "$(bool_or "$cfg_block_doh" 1)" = "1" ]; then
        for d in dns.google dns64.dns.google cloudflare-dns.com mozilla.cloudflare-dns.com security.cloudflare-dns.com family.cloudflare-dns.com dns.quad9.net dns9.quad9.net dns10.quad9.net dns11.quad9.net dns12.quad9.net dns.adguard-dns.com family.adguard-dns.com unfiltered.adguard-dns.com doh.opendns.com doh.familyshield.opendns.com dns.nextdns.io doh.pub dns.alidns.com doh.360.cn doh.dns.sb doh.cleanbrowsing.org family-filter-dns.cleanbrowsing.org adult-filter-dns.cleanbrowsing.org dns.controld.com doh.mullvad.net dns.mullvad.net doh.libredns.gr doh.twnic.tw use-application-dns.net doh.iqiyi.com doh.ptqy.gitv.tv dot.pub dot.360.cn dot.sb 1dot1dot1dot1.cloudflare-dns.com tls.adguard-dns.com dot.dns.yandex.net dot.libredns.gr dot1.applied-privacy.net dot.ffmuc.net dns.digitale-gesellschaft.ch freedns.controld.com security-filter-dns.cleanbrowsing.org canadianshield.cira.ca dns.twnic.tw dot.dns.gcore.com dns.gcore.com dns.cmrg.net; do
            case "$pdns_host" in "$d"|*."$d") pdns_blocked=true; break ;; esac
        done
        # 已一键 @@ 放行（或父域白名单覆盖）则不再报被拦
        if [ "$pdns_blocked" = "true" ] && [ -f "$DATA/custom_rules.txt" ]; then
            h="$pdns_host"
            while [ -n "$h" ]; do
                if grep -qiE "^@@(\|\|)?$(printf '%s' "$h" | sed 's/\./\\./g')\^?(\\\$important)?$" "$DATA/custom_rules.txt" 2>/dev/null; then
                    pdns_blocked=false; break
                fi
                case "$h" in *.*) h=${h#*.} ;; *) break ;; esac
            done
        fi
    fi
    [ "$_status_phase" = "fast" ] && pdns_blocked="$_pdns_blocked_cached"
    prev_avail=false; prev_available && prev_avail=true
    rolled_back=false; [ -f "$DATA/.rules_rolled_back" ] && rolled_back=true
    # v3.35：Top 榜里已被白名单覆盖的域名（每次都现读 custom_rules.txt，
    # 不缓存；用户删掉白名单后下一轮刷新即恢复普通显示）
    top_white=""
    # v3.62 fast/full都算top_white：fast段空值曾覆盖已加白徽标
    if [ -n "$top" ]; then
        top_white=$(printf '%s\n' "$top" | tr ',' '\n' | white_cover_list)
    fi
    _quic_now="$_quic_cached"; _a11y_running_now="$_a11y_running_cached"
    _a11y_health_now="$_a11y_health_cached"; _a11y_speed_now="$_a11y_speed_cached"
    if [ "$_status_phase" = "full" ]; then
        _quic_now=$(quic_dropped); _a11y_running_now=$(a11y_running)
        _a11y_health_now=$(a11y_health); _a11y_speed_now=$(a11y_speed_eff 2>/dev/null || echo -1)
        printf 'ipv4_active=%s\nipv6_active=%s\n_quic_cached=%s\n_pdns_mode_cached=%s\n_pdns_host_cached=%s\n_pdns_blocked_cached=%s\n_a11y_running_cached=%s\n_a11y_health_cached=%s\n_a11y_speed_cached=%s\n' \
            "$ipv4_active" "$ipv6_active" "$_quic_now" "$pdns_mode" "$pdns_host" "$pdns_blocked" \
            "$_a11y_running_now" "$_a11y_health_now" "$_a11y_speed_now" > "$_slow_cache.tmp.$$" 2>/dev/null && \
            mv -f "$_slow_cache.tmp.$$" "$_slow_cache" 2>/dev/null
    fi
    _status_ms=$(( $(status_now_ms) - _status_t0 )); [ "$_status_ms" -ge 0 ] || _status_ms=0
    printf '%s %s\n' "$_status_phase" "$_status_ms" > "$DATA/.status_timing.$_status_phase" 2>/dev/null
    printf '{"running":%s,"pid":%s,"version":"%s","ready":%s,"ipv4_active":%s,"ipv6_active":%s,"quic_dropped":%s,"black":%s,"white":%s,"queries":%s,"blocked":%s,"allowed":%s,"errors":%s,"enobufs":%s,"verdict_errors":%s,"forge_ok":%s,"forge4":%s,"forge6":%s,"load_error":%s,"load_error_msg":"%s","top":"%s","scope":"%s","block_quic":%s,"block_dot":%s,"block_doh":%s,"tcp_strict":%s,"log":%s,"log_since":%s,"log_auto_off":%s,"response":"%s","updated":%s,"profile":"%s","light_black":%s,"full_black":%s,"allow_count":%s,"block_count":%s,"update_network":"%s","wifi_only":%s,"package_bytes":%s,"autostart":%s,"ui_style":"%s","ui_colors":"%s","ui_wall":"%s","wall_on":%s,"mp_ad":%s,"tencent_ad":%s,"wechat_ad":%s,"rules_version":"%s","prev_available":%s,"rolled_back":%s,"sync_degraded":%s,"sync_reason":"%s","unsigned_sources":%s,"private_dns_mode":"%s","private_dns_hostname":"%s","private_dns_blocked":%s,"scope_empty":%s,"deep_mode":%s,"deep_count":%s,"deep_blocked":%s,"sni_blocked":%s,"cname_blocked":%s,"doh_ip_blocked":%s,"float_mark":%s,"float_running":%s,"a11y_clean":%s,"a11y_running":%s,"a11y_count":%s,"a11y_speed":%s,"a11y_health":"%s","a11y_speed_eff":%s,"boot_ready_sec":%s,"top_white":"%s","status_phase":"%s","status_ms":%s}\n' \
        "$running" "${pid:-0}" "$(json_escape "$version")" "$ready" \
        "$ipv4_active" "$ipv6_active" "$_quic_now" "$black" "$white" \
        "$(num_or "$rt_queries" 0)" "$(num_or "$rt_blocked" 0)" "$(num_or "$rt_allowed" 0)" "$(num_or "$rt_errors" 0)" \
        "$(num_or "$rt_enobufs" 0)" "$(num_or "$rt_verdict_errors" 0)" "$forge_ok" "$forge4" "$forge6" "$load_error" \
        "$(json_escape "$load_error_msg")" "$(json_escape "$top")" \
        "$scope" "$(bool_or "$cfg_block_quic" 1)" \
        "$(bool_or "$cfg_block_dot" 0)" "$(bool_or "$cfg_block_doh" 1)" "$(bool_or "$cfg_tcp_strict" 0)" "$log_val" \
        "$log_since" "$log_auto_off" "$response" "$updated" "$profile" \
        "$light_black" "$full_black" "$(num_or "$allow_count" 0)" "$(num_or "$block_count" 0)" \
        "$update_network" \
        "$([ "$update_network" = "wifi" ] && echo 1 || echo 0)" "$package_bytes" \
        "$(bool_or "$cfg_autostart" 1)" "$ui_style" "$ui_colors" "$ui_wall" "$wall_on" \
        "$mp_ad" "$mp_ad" "$mp_ad" \
        "$(json_escape "$rules_version")" "$prev_avail" "$rolled_back" \
        "$sync_degraded" "$(json_escape "$(printf '%s' "$ss_reason" | head -c 200)")" \
        "$(num_or "$ss_unsigned_sources" 0)" "$pdns_mode" \
        "$(json_escape "$pdns_host")" "$pdns_blocked" "$scope_empty" \
        "$(bool_or "$cfg_deep_mode" 0)" "$(num_or "$deep_count" 0)" \
        "$(num_or "$rt_deep_blocked" 0)" "$(num_or "$rt_sni_blocked" 0)" \
        "$(num_or "$rt_cname_blocked" 0)" "$(num_or "$rt_doh_ip_blocked" 0)" \
        0 false \
        "$(bool_or "$cfg_a11y_clean" 0)" "$_a11y_running_now" "$(num_or "$a11y_count" 0)" \
        "$(case "$cfg_a11y_speed" in 0|1|2) echo "$cfg_a11y_speed" ;; *) echo 2 ;; esac)" "$_a11y_health_now" \
        "$_a11y_speed_now" "$(boot_ready_sec)" \
        "$(json_escape "$top_white")" "$_status_phase" "$_status_ms"
}
launch_engine() {
    rm -f "$DATA/daemon.ready"
    # 8>&- 9>&-：守护进程不能继承锁 fd，否则锁永不释放
    # v1.5：引擎 stderr 留档 engine.log（诊断区可见），不再丢弃无据可查
    printf '[%s] start engine\n' "$(date '+%m-%d %H:%M:%S' 2>/dev/null)" \
        >> "$DATA/engine.log" 2>/dev/null
    esize=$(wc -c < "$DATA/engine.log" 2>/dev/null | tr -d ' ')
    case "$esize" in ''|*[!0-9]*) esize=0 ;; esac
    if [ "$esize" -gt 8192 ]; then
        tail -c 4096 "$DATA/engine.log" > "$DATA/engine.log.tmp" 2>/dev/null \
            && mv -f "$DATA/engine.log.tmp" "$DATA/engine.log" 2>/dev/null
    fi
    "$ENGINE" --daemon --data-dir "$DATA" --moddir "$MODDIR" --daemonize 8>&- 9>&- \
        >> "$DATA/engine.log" 2>&1
}
wait_ready() { # timeout_s -> 0 ready（严格判定见 engine_ready）
    deadline=$(( $(date +%s) + $1 ))
    while :; do
        engine_ready && return 0
        [ "$(date +%s)" -ge "$deadline" ] && return 1
        sleep_tick
    done
}
cmd_start() {
    ensure_defaults
    kill_legacy_watchdog
    rm -f "$DATA/.boot_attempt" "$DATA/.boot_fuse" 2>/dev/null
    desired_set on
    stop_marker_clear
    chmod 755 "$ENGINE" 2>/dev/null
    pid=$(daemon_pid)
    # v3.56 热升级：旧引擎进程还在跑旧版本时必须重启到包内新版，
    # 否则模块已升、引擎日志仍旧版，版本联动只报错不自愈。
    if [ -n "$pid" ] && engine_version_mismatch; then
        elog "运行中引擎版本 $(running_engine_version) 与模块 $(module_version) 不一致，重启到新版"
        stop_marker_write "$pid"
        kill "$pid" 2>/dev/null
        _dl=$(( $(date +%s) + 5 ))
        while [ -n "$(daemon_pid)" ] && [ "$(date +%s)" -lt "$_dl" ]; do sleep_tick; done
        [ -n "$(daemon_pid)" ] && kill -9 "$(daemon_pid)" 2>/dev/null
        _dl=$(( $(date +%s) + 2 ))
        while [ -n "$(daemon_pid)" ] && [ "$(date +%s)" -lt "$_dl" ]; do sleep_tick; done
        stop_marker_clear
        rm -f "$DATA/daemon.ready" "$DATA/daemon.pid"
        pid=$(daemon_pid)
    fi
    # v1.7：引擎活着但未 ready 时绝不杀（它在进程内退避重试绑定
    # NFQUEUE）；旧版 TERM/KILL 假死自愈本身就是死亡来源之一。
    if [ -z "$pid" ]; then
        launch_engine
    fi
    # ready 收紧不撤链（两份审计定案）：先下链（NFQUEUE 带
    # --queue-bypass，引擎未绑定时 DNS fail-open 不断网；QUIC
    # DROP 先行生效），再等就绪判定；超时不撤链不杀引擎，
    # 保留进程内重试自愈路径，报错明示 QUIC 状态。
    timeout_s="${ML_READY_TIMEOUT:-15}"
    case "$timeout_s" in ''|*[!0-9]*) timeout_s=15 ;; esac
    ipt_apply; ipt_rc=$?
    if wait_ready "$timeout_s"; then
        if [ "$ipt_rc" = "0" ]; then
            printf '{"ok":true,"ready":true,"ipv4_active":%s,"ipv6_active":%s}
' \
                "$(bool_json "$IPT4_OK")" "$(bool_json "$IPT6_OK")"
        else
            printf '{"ok":false,"ready":true,"ipv4_active":%s,"ipv6_active":%s,"error":"iptables 规则下发失败（%s 未拦截），引擎已运行"}\n' \
                "$(bool_json "$IPT4_OK")" "$(bool_json "$IPT6_OK")" \
                "$([ "$IPT4_OK" = "1" ] && echo IPv6 || echo IPv4)"
            return 1
        fi
    else
        echo '{"ok":false,"ready":false,"error":"引擎未就绪（规则加载/队列绑定重试中），拦截链保留不撤、QUIC 仍被丢弃、DNS 经 queue-bypass 放行不断网；引擎重试成功后自动拦截，如需完全停止请手动停止"}'
        return 1
    fi
}
cmd_stop() {
    desired_set off
    kill_legacy_watchdog
    ipt_remove
    pid=$(daemon_pid)
    if [ -n "$pid" ]; then
        stop_marker_write "$pid"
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
    stop_marker_clear
    rm -f "$DATA/daemon.ready" "$DATA/daemon.pid"
    # 复查链已清
    if ! ipt_remove; then
        echo '{"ok":false,"error":"iptables 链未能清除"}'; return 1
    fi
    echo '{"ok":true}'
}
# 重载验证（v3.7）：发 SIGUSR2 后等 runtime.state reload_seq 递增
# 且 load_error!=1 才算生效，不再只发信号假成功。旧引擎无 seq
# 字段时退回等状态文件变化，超时如实失败。
signal_reload_verify() { # pid -> 0 生效 1 未确认
    before_seq=$(state_raw reload_seq); case "$before_seq" in ''|*[!0-9]*) before_seq=-1 ;; esac
    before_state=$(cat "$DATA/runtime.state" 2>/dev/null)
    kill -USR2 "$1" 2>/dev/null || return 1
    deadline=$(( $(date +%s) + 3 ))
    while :; do
        seq=$(state_raw reload_seq); case "$seq" in ''|*[!0-9]*) seq=-1 ;; esac
        if [ "$before_seq" -ge 0 ] && [ "$seq" -gt "$before_seq" ]; then
            [ "$(state_raw load_error)" = "1" ] && return 1
            return 0
        fi
        if [ "$before_seq" -lt 0 ] && [ "$(cat "$DATA/runtime.state" 2>/dev/null)" != "$before_state" ]; then
            [ "$(state_raw load_error)" = "1" ] && return 1
            return 0
        fi
        [ "$(date +%s)" -ge "$deadline" ] && return 1
        sleep_tick
    done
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
    signal_reload_verify "$pid" || { echo '{"ok":false,"error":"重载未确认生效（引擎未响应或新规则加载失败，旧规则保留）"}'; return 1; }
    if ipt_apply; then
        printf '{"ok":true,"running":true,"ipv4_active":%s,"ipv6_active":%s}\n' \
            "$(bool_json "$IPT4_OK")" "$(bool_json "$IPT6_OK")"
    else
        printf '{"ok":false,"running":true,"ipv4_active":%s,"ipv6_active":%s,"error":"iptables 规则下发失败：%s 未拦截，请看诊断"}\n' \
            "$(bool_json "$IPT4_OK")" "$(bool_json "$IPT6_OK")" \
            "$([ "$IPT4_OK" = "1" ] && echo IPv6 || echo IPv4)"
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
            if (line ~ /^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+\.?$/) next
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

# v3.35：Top 榜「已加白」判定 —— 与引擎 rules_match 同序同口径
# （@@$important > 黑$important > @@ > 黑，逐级后缀匹配：
#  白名单 example.com 覆盖 ad.example.com）。
# 每次调用都实时读 custom_rules.txt，不从缓存取，所以用户把白名单
# 删掉后下一轮刷新即恢复普通显示。stdin 进域名（一行一个，可带
# "域名:次数"），stdout 出被白名单覆盖的域名，逗号分隔一行。
white_cover_list() {
    cr="$DATA/custom_rules.txt"
    [ -f "$cr" ] || return 0
    awk '
        function norm(s,    imp, white) {
            sub(/\r$/, "", s)
            sub(/^[[:space:]]+/, "", s); sub(/[[:space:]]+$/, "", s)
            if (s == "" || s ~ /^[#!]/) return ""
            # hosts 行："0.0.0.0 ads.example.com" 取域名那一列
            if (s ~ /^(0\.0\.0\.0|127\.0\.0\.1|::1?)[[:space:]]/) {
                sub(/^[^[:space:]]+[[:space:]]+/, "", s)
                sub(/[[:space:]].*$/, "", s)
            } else {
                sub(/[[:space:]].*$/, "", s)   # 行尾注释
            }
            imp = (s ~ /\$important([;,]|$)/) ? 1 : 0
            sub(/\$[^[:space:]]*/, "", s)      # 去掉 $important/$badfilter 等修饰
            white = 0
            if (substr(s, 1, 2) == "@@") { white = 1; s = substr(s, 3) }
            sub(/^\|\|?/, "", s)
            sub(/\^.*$/, "", s)
            sub(/\.$/, "", s)
            s = tolower(s)
            if (s !~ /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+\.?$/) return ""
            if (white) return (imp ? "WI:" : "W:") s
            return (imp ? "BI:" : "B:") s
        }
        FILENAME == ARGV[1] {
            v = norm($0)
            if (v == "") next
            cp = index(v, ":"); k = substr(v, 1, cp - 1); d = substr(v, cp + 1)
            if (k == "WI") wi[d] = 1
            else if (k == "W") w[d] = 1
            else if (k == "BI") bi[d] = 1
            else b[d] = 1
            found = 1
            next
        }
        function suf(arr, d,    p) {
            p = d
            while (1) {
                if (p in arr) return 1
                i = index(p, ".")
                if (!i) return 0
                p = substr(p, i + 1)
            }
        }
        {
            d = tolower($0)
            sub(/\r$/, "", d)
            sub(/:.*$/, "", d)          # 允许 "域名:次数"
            sub(/^\./, "", d); sub(/\.$/, "", d)
            if (d == "" || d !~ /\./) next
            if (suf(wi, d)) { hit[d] = 1; next }   # 白$important 最高
            if (suf(bi, d)) next                   # 黑$important 压普通白
            if (suf(w, d)) hit[d] = 1
        }
        END {
            # 去重后按层数从多到少输出，父域排在子域后面，便于前端按需显示
            for (d in hit) { n++; dd[n] = d }
            for (i = 1; i <= n; i++) for (j = i + 1; j <= n; j++)
                if (dd[j] < dd[i]) { t = dd[i]; dd[i] = dd[j]; dd[j] = t }
            out = ""
            for (i = 1; i <= n; i++) out = out (i > 1 ? "," : "") dd[i]
            if (n) print out
        }
    ' "$cr" -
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
    matched=${matched%%\$*}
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
    truncated=false; [ "$total" -gt "$LOG_TAIL" ] && truncated=true
    b64=$(tail -c "$LOG_TAIL" "$logf" 2>/dev/null | base64 | tr -d '\n')
    printf '{"ok":true,"log":"%s","truncated":%s}\n' "$b64" "$truncated"
}

# ---------- v3.15 悬浮标记已取消（只保留一键抓取） ----------
# 旧版残留清理：关系统开关镜像、杀 watcher、删心跳；广告清理
# 没开着时一并撤无障碍名单（旧版悬浮单独拉起的服务）。
FLOAT_DIR="${ML_FLOAT_DIR:-/sdcard/Android/data/com.mylove.adclean/files}"
float_stop() {
    command -v settings >/dev/null 2>&1 && \
        settings put global mylove_float_mark 0 >/dev/null 2>&1
    command -v am >/dev/null 2>&1 && am broadcast \
        -a com.mylove.adclean.FLOAT_CHANGED --ez on false >/dev/null 2>&1
    wpid=$(cat "$DATA/float_watcher.pid" 2>/dev/null | tr -d ' \r\n')
    case "$wpid" in ''|*[!0-9]*|0|1) ;; *)
        if [ -r "/proc/$wpid/cmdline" ]; then
            case "$(tr '\0' ' ' < "/proc/$wpid/cmdline" 2>/dev/null)" in
                *float-watcher*) kill "$wpid" 2>/dev/null ;;
            esac
        fi ;;
    esac
    rm -f "$DATA/float_watcher.pid" "$FLOAT_DIR/alive.txt" \
        "$FLOAT_DIR/req.txt" "$FLOAT_DIR/resp.txt" 2>/dev/null
    if [ "$(cfg_bool a11y_clean 0)" != "1" ]; then a11y_disable; fi
    return 0
}

# ---------- v3.9 无障碍广告清理（默认关，手动开） ----------
# 独立小应用 adclean.apk（com.mylove.adclean）注册无障碍服务，
# 只在名单应用里点跳过/关闭/不感兴趣。模块开关负责装应用+
# 写系统无障碍名单；关开关即从名单移除，不影响其它无障碍服务。
A11Y_PKG="com.mylove.adclean"
A11Y_COMP="com.mylove.adclean/com.mylove.adclean.AdCleanService"
a11y_list() { # 当前已启用无障碍服务列表（冒号分隔），读不到为空
    command -v settings >/dev/null 2>&1 || { echo ""; return; }
    v=$(settings get secure enabled_accessibility_services 2>/dev/null)
    case "$v" in null|"") echo "" ;; *) echo "$v" ;; esac
}
# v3.25 区分「名单为空」与「读取失败」：失败回 __FAIL__，
# 写名单前先查，读不到绝不写/删（旧版读失败当空名单，
# disable 会删掉整个名单连累 TalkBack 等其他无障碍服务）
a11y_list_raw() {
    command -v settings >/dev/null 2>&1 || { echo "__FAIL__"; return; }
    v=$(settings get secure enabled_accessibility_services 2>/dev/null) || {
        echo "__FAIL__"; return; }
    case "$v" in null) echo "" ;; *) echo "$v" ;; esac
}
a11y_running() {
    case ":$(a11y_list):" in *":$A11Y_COMP:"*) echo true ;; *) echo false ;; esac
}
# v3.31 诊断：清理名单是否含浏览器（与 AdCleanService.isBrowser 同口径）
a11y_apps_has_browser() {
    # v3.62 名单含浏览器查重置路径：DATA 与 FLOAT 两处都查，
    # 任一处有浏览器即 true，防重置/同步漏拷误报「否」
    for _abf in "$DATA/a11y_apps.txt" "$FLOAT_DIR/a11y_apps.txt"; do
    [ -f "$_abf" ] || continue
    while IFS= read -r _abp; do
        _abp=$(printf '%s' "$_abp" | tr -d ' \r\n')
        case "$_abp" in ''|'#'*) continue ;; esac
        _ablp=$(printf '%s' "$_abp" | tr 'A-Z' 'a-z' | tr '_' '.')
        case "$_ablp" in
            com.microsoft.emmx|mark.via|com.tencent.mtt)
                echo true; return ;;
        esac
        case "$_ablp" in
            *browser*|*sbrowser*|*chrome*|*firefox*|*vivaldi*|*duckduckgo*|*ecosia*|*torbrowser*|*yandex*|*sogou.activity*|*quark*|*ucmobile*|*kiwi*)
                echo true; return ;;
        esac
    done < "$_abf"
    done
    echo false
}
# v3.35 安装校验：按 APK 内容指纹判断要不要装，不再只看 versionCode
a11y_apk_sha() { # $1 apk 路径 → sha256；算不出来输出空
    [ -f "$1" ] || return 1
    command -v sha256sum >/dev/null 2>&1 || return 1
    _sha=$(sha256sum "$1" 2>/dev/null | awk '{print $1}')
    case "$_sha" in ''|*[!0-9a-fA-F]*) return 1 ;; esac
    [ "${#_sha}" -eq 64 ] || return 1
    printf '%s\n' "$_sha"
}
a11y_installed_path() { # 已装 base.apk 路径（分包安装取第一条=base）
    command -v pm >/dev/null 2>&1 || return 1
    _ip=$(pm path "$A11Y_PKG" 2>/dev/null | sed -n 's/^package://p' | head -n 1 | tr -d ' \r')
    case "$_ip" in /*.apk) printf '%s\n' "$_ip" ;; *) return 1 ;; esac
}
a11y_install() {
    [ -f "$MODDIR/adclean.apk" ] || return 1
    command -v pm >/dev/null 2>&1 || return 1
    want=$(cat "$MODDIR/adclean.version" 2>/dev/null | tr -d ' \r\n')
    case "$want" in ''|*[!0-9]*) want=999999 ;; esac
    want_sha=$(a11y_apk_sha "$MODDIR/adclean.apk")
    got_sha=""; got_path=$(a11y_installed_path 2>/dev/null)
    [ -n "$got_path" ] && got_sha=$(a11y_apk_sha "$got_path")
    # v3.38 装前预检：读已装 base.apk 指纹 / 包记录状态，结论写 .a11y_precheck 给诊断用；
    # 只提示不卸载（签名冲突绝不自动卸，只有「包记录还在但 pm path 为空」的残尸才清记录）
    pre_state="none"; pre_vc=0
    if [ -n "$got_path" ]; then
        if [ -n "$want_sha" ] && [ -n "$got_sha" ]; then
            if [ "$want_sha" = "$got_sha" ]; then pre_state="same"; else pre_state="diff"; fi
        else
            pre_state="unknown"
        fi
        pre_vc=$(pm list packages --show-versioncode "$A11Y_PKG" 2>/dev/null | sed -n 's/.*versionCode:\([0-9]*\).*/\1/p' | head -n 1)
        case "$pre_vc" in ''|*[!0-9]*) pre_vc=0 ;; esac
    elif command -v pm >/dev/null 2>&1 && pm list packages "$A11Y_PKG" 2>/dev/null | grep -qx "package:$A11Y_PKG"; then
        pre_state="stale_record"
    fi
    printf '%s %s %s\n' "$pre_state" "${pre_vc:-0}" "$(date +%s)" > "$DATA/.a11y_precheck" 2>/dev/null
    # v3.35 真机坑修复：v3.24~v3.34 只比 versionCode（相等就 return 0），
    # 本机装着同版本号但内容不同的旧小应用时永远不会被覆盖（a11y_clicks
    # 里还有旧动作名「关闭应用浮层」，包内已是「关闭弹窗广告」，却没换）。
    # 现以模块内 adclean.apk 的 sha256 与已装 base.apk 的 sha256 比对：
    # 一致=什么都不做（省一次覆盖装，不打断无障碍服务）；不一致=覆盖装。
    # 取不到 sha（极老系统无 sha256sum / pm path 被限）才退回版本号比较。
    if [ -z "$got_path" ]; then
        : # 根本没装（pm path 空）：直接装，别走版本号兜底把自己挡掉
    elif [ -n "$want_sha" ] && [ -n "$got_sha" ]; then
        [ "$want_sha" = "$got_sha" ] && return 0
    else
        vc=$(pm list packages --show-versioncode "$A11Y_PKG" 2>/dev/null \
            | sed -n 's/.*versionCode:\([0-9]*\).*/\1/p' | head -n 1)
        case "$vc" in ''|*[!0-9]*) vc=0 ;; esac
        [ "$vc" -ge "$want" ] && return 0
    fi
    # v3.38 包记录残尸：包还在清单里但 base.apk 已不存在（系统更新/清理残留），先清记录再装
    if [ "$pre_state" = "stale_record" ]; then
        elog "小应用包记录残存但安装包已丢失，先清记录再安装"
        pm uninstall --user 0 "$A11Y_PKG" >/dev/null 2>&1 || true
    fi
    was_running=$(a11y_running)
    _out=$(pm install -r --user 0 "$MODDIR/adclean.apk" 2>&1) && _ok=1 || _ok=0
    # 模块包比已装版本旧（用户从新版回刷）时允许降级装，避免卡住不装
    case "$_out" in
        *VERSION_DOWNGRADE*|*downgrade*)
            _out=$(pm install -r -d --user 0 "$MODDIR/adclean.apk" 2>&1) && _ok=1 || _ok=0 ;;
    esac
    if [ "$_ok" != "1" ]; then
        # v3.37 安装保护：签名冲突绝不自动卸载（旧版卸了新版装不上会丢
        # 无障碍层）。只记冲突标记，诊断提示，不自动卸载。
        case "$_out" in
            *UPDATE_INCOMPATIBLE*|*update\ incompatible*|*"signatures do not match"*|*"签名"*|*INCONSISTENT_CERTIFICATES*)
                printf 'signature_conflict %s\n' "$(date +%s)" > "$DATA/.a11y_sig_conflict" 2>/dev/null
                # 冷却：同一冲突 1 小时内只记一次日志，看护每 5 分钟重试也不再刷屏
                _cs=$(cat "$DATA/.a11y_sig_log_ts" 2>/dev/null | tr -d ' \r\n'); case "$_cs" in ''|*[!0-9]*) _cs=0 ;; esac
                if [ $(( $(date +%s) - _cs )) -gt 3600 ]; then
                    printf '%s\n' "$(date +%s)" > "$DATA/.a11y_sig_log_ts" 2>/dev/null
                    elog "小应用签名冲突：已保留旧版未卸载（不自动卸），请手动卸载旧小应用后重开广告清理"
                fi ;;
        esac
    fi
    if [ "$_ok" != "1" ]; then
        # 安装失败留证据，诊断区能看到，不用连电脑抓 logcat
        printf '%s\n' "$_out" > "$DATA/a11y_install.err" 2>/dev/null
        elog "广告清理小应用安装失败：$(printf '%s' "$_out" | tr '\n' ' ' | cut -c1-160)"
        return 1
    fi
    got_path=$(a11y_installed_path 2>/dev/null) && got_sha=$(a11y_apk_sha "$got_path")
    if [ -n "$want_sha" ] && [ -n "$got_sha" ] && [ "$want_sha" != "$got_sha" ]; then
        printf '装完指纹仍不一致：模块 %s / 已装 %s\n' "$want_sha" "$got_sha" > "$DATA/a11y_install.err" 2>/dev/null
        elog "小应用装完指纹不一致（可能被系统拦了覆盖装），诊断可查"
        return 1
    fi
    rm -f "$DATA/a11y_install.err" "$DATA/.a11y_sig_conflict" 2>/dev/null
    # 覆盖装会让已启用的无障碍服务停掉，原本开着就关开一次重新拉起
    if [ "$was_running" = "true" ]; then
        a11y_disable; sleep 1; a11y_enable >/dev/null 2>&1 || true
    fi
    return 0
}
a11y_enable() {
    # v3.39 版本联动真拦截：单一来源推导对不上（adclean.version 不是
    # 模块 versionCode 推导值）拒绝启用并报错，不静默跑；已装旧版先走
    # 安装升级，全量一致性（含已装 APK/引擎/刷入横幅）在诊断显示
    _vl_code=$(grep -E '^versionCode=' "$MODDIR/module.prop" 2>/dev/null | head -n1 | cut -d= -f2 | tr -d '\r ')
    _vl_av=$(tr -d ' \r\n' < "$MODDIR/adclean.version" 2>/dev/null)
    case "$_vl_code" in ''|*[!0-9]*) elog "版本不一致拒绝启用广告清理：module.prop versionCode 异常"; return 1 ;; esac
    case "$_vl_av" in ''|*[!0-9]*) elog "版本不一致拒绝启用广告清理：adclean.version 异常"; return 1 ;; esac
    if [ "$_vl_av" != "$((_vl_code + 277))" ]; then
        elog "版本不一致拒绝启用广告清理：adclean.version=$_vl_av 与模块 versionCode=$_vl_code 推导不一致"
        return 1
    fi
    a11y_install || true
    # v3.56 热升级小应用仍旧版：无障碍服务占用时覆盖装可能失败，
    # 先禁用服务再重试安装一次，不直接拒绝启用让用户手动处理。
    if command -v pm >/dev/null 2>&1; then
        _vl_iv0=$(pm list packages --show-versioncode "$A11Y_PKG" 2>/dev/null | sed -n 's/.*versionCode:\([0-9]*\).*/\1/p' | head -n 1)
        case "$_vl_iv0" in ''|*[!0-9]*) ;;
            *) if [ "$_vl_iv0" != "$_vl_av" ]; then
                elog "小应用已装 $_vl_iv0 与包内 $_vl_av 不一致，禁用无障碍后重试覆盖安装"
                a11y_disable; sleep 1; a11y_install || true
            fi ;;
        esac
    fi
    # v3.40 版本不一致真拦截：装完已装 versionCode 与包内仍
    # 不一致（签名冲突装不上等）拒绝启用并报错，不静默跑旧版
    if command -v pm >/dev/null 2>&1; then
        _vl_iv=$(pm list packages --show-versioncode "$A11Y_PKG" 2>/dev/null | sed -n 's/.*versionCode:\([0-9]*\).*/\1/p' | head -n 1)
        case "$_vl_iv" in ''|*[!0-9]*) ;;
            *) if [ "$_vl_iv" != "$_vl_av" ]; then
                elog "版本不一致拒绝启用广告清理：已装 versionCode=$_vl_iv 与包内 $_vl_av 不一致"
                printf 'version_mismatch installed=%s want=%s %s\n' "$_vl_iv" "$_vl_av" "$(date +%s)" > "$DATA/.a11y_sig_conflict" 2>/dev/null
                return 1
            fi ;;
        esac
    fi
    command -v settings >/dev/null 2>&1 || return 1
    cur=$(a11y_list_raw)
    [ "$cur" = "__FAIL__" ] && return 1 # 读不到名单不写，防冲掉其他服务
    case ":$cur:" in
        *":$A11Y_COMP:"*) ;;
        *) if [ -n "$cur" ]; then cur="$cur:$A11Y_COMP"; else cur="$A11Y_COMP"; fi
           settings put secure enabled_accessibility_services "$cur" >/dev/null 2>&1 || return 1 ;;
    esac
    settings put secure accessibility_enabled 1 >/dev/null 2>&1
    [ "$(a11y_running)" = "true" ]
}
# v3.17 服务存活自检：名单里有但心跳停了=假死；不在名单=被系统撤了
a11y_health() { # ok|missing|stale|off
    [ "$(cfg_bool a11y_clean 0)" = "1" ] || { echo off; return; }
    [ "$(a11y_running)" = "true" ] || { echo missing; return; }
    alive=$(cat "$FLOAT_DIR/a11y_alive.txt" 2>/dev/null | tr -d ' \r\n')
    case "$alive" in ''|*[!0-9]*) echo ok; return ;; esac # 还没写过心跳不误判
    now_ms=$(( $(date +%s) * 1000 ))
    # v3.35 防误判：心跳是小应用主线程 Handler 每 2 分钟写一次，熄屏/深度
    # 休眠时会被系统冻结，过期属正常（v3.34 夜里 05:10、06:26 各误报一次
    # "假死"并关开无障碍）。阈值 7→10 分钟，且熄屏时不判假死。
    if [ $((now_ms - alive)) -gt 600000 ]; then
        [ "$(screen_on)" = "off" ] && { echo ok; return; }
        echo stale; return
    fi
    echo ok
}
a11y_selfheal() { # 看护调用（5 分钟一轮）：异常自动恢复，每小时最多关开一次防循环
    hs=$(a11y_health)
        case "$hs" in
        ok|off) rm -f "$DATA/.a11y_stale_hits" "$DATA/.a11y_heal_fails" "$DATA/.a11y_heal_pause" "$DATA/.a11y_missing_hits" "$DATA/.a11y_missing_ts"; return 0 ;;
        missing)
            # v3.38 名单被系统撤下：受熔断窗口约束，同一小时最多记一条日志、连续 3 次后暂停自愈 6 小时
            _mp=$(cat "$DATA/.a11y_heal_pause" 2>/dev/null | tr -d ' \r\n'); case "$_mp" in ''|*[!0-9]*) _mp=0 ;; esac
            if [ "$_mp" -gt 0 ] && [ $(( $(date +%s) - _mp )) -lt 21600 ]; then return 0; fi
            a11y_enable >/dev/null 2>&1
            _mh=$(cat "$DATA/.a11y_missing_hits" 2>/dev/null | tr -d ' \r\n'); case "$_mh" in ''|*[!0-9]*) _mh=0 ;; esac
            _mh=$((_mh + 1)); printf '%s\n' "$_mh" > "$DATA/.a11y_missing_hits" 2>/dev/null
            _mt=$(cat "$DATA/.a11y_missing_ts" 2>/dev/null | tr -d ' \r\n'); case "$_mt" in ''|*[!0-9]*) _mt=0 ;; esac
            if [ $(( $(date +%s) - _mt )) -gt 3600 ]; then
                printf '%s\n' "$(date +%s)" > "$DATA/.a11y_missing_ts" 2>/dev/null
                elog "广告清理不在无障碍名单，已自动重新启用"
            fi
            if [ "$_mh" -ge 3 ]; then
                printf '%s\n' "$(date +%s)" > "$DATA/.a11y_heal_pause" 2>/dev/null
                printf '0\n' > "$DATA/.a11y_missing_hits" 2>/dev/null
                elog "无障碍名单反复被系统撤下，暂停自愈 6 小时；请到 系统设置→无障碍 手动开启并放行后台运行"
            fi
            return 0 ;;
    esac
    # v3.35：连续两轮（≥5 分钟）都判过期才动手。单轮抖动（小应用刚被
    # 系统回收重建、GC 卡顿、刚熄屏）不再触发关开。
    hits=$(cat "$DATA/.a11y_stale_hits" 2>/dev/null | tr -d ' \r\n')
    case "$hits" in ''|*[!0-9]*) hits=0 ;; esac
    hits=$((hits + 1))
    printf '%s\n' "$hits" > "$DATA/.a11y_stale_hits" 2>/dev/null
    [ "$hits" -ge 2 ] || return 0
    rm -f "$DATA/.a11y_stale_hits"
    stamp="$DATA/.a11y_heal_ts"; last=$(cat "$stamp" 2>/dev/null | tr -d ' \r\n')
    case "$last" in ''|*[!0-9]*) last=0 ;; esac
    now=$(date +%s)
    # v3.35 熔断：连续 3 次自愈都救不回来（个别 ROM 会把无障碍服务彻底停掉、
    # 或小应用被系统清理策略针对），就别再每小时内反复关开——那只会在
    # 用户感知里变成"无障碍服务一遍遍重启"。停手 6 小时，只把状态写进
    # 诊断，让用户自己去系统设置里手动开一次（真修好了计数会自动清零）。
    fails=$(cat "$DATA/.a11y_heal_fails" 2>/dev/null | tr -d ' \r\n')
    case "$fails" in ''|*[!0-9]*) fails=0 ;; esac
    pause="$DATA/.a11y_heal_pause"; pts=$(cat "$pause" 2>/dev/null | tr -d ' \r\n')
    case "$pts" in ''|*[!0-9]*) pts=0 ;; esac
    if [ "$pts" -gt 0 ] && [ $((now - pts)) -lt 21600 ]; then return 0; fi
    if [ $((now - last)) -ge 3600 ]; then
        printf '%s\n' "$now" > "$stamp" 2>/dev/null
        elog "广告清理心跳停 10 分钟以上（屏幕亮着、连续两轮确认），自动关开一次恢复"
        a11y_disable; sleep 1; a11y_enable >/dev/null 2>&1
        if [ "$fails" -ge 2 ]; then
            printf '%s\n' "$now" > "$pause" 2>/dev/null
            printf '0\n' > "$DATA/.a11y_heal_fails" 2>/dev/null
            elog "连续 3 次自动恢复都无效，暂停自愈 6 小时（请到系统设置→无障碍手动关开一次「My Love 广告清理」）"
        else
            printf '%s\n' $((fails + 1)) > "$DATA/.a11y_heal_fails" 2>/dev/null
        fi
    fi
    return 0
}
a11y_disable() {
    command -v settings >/dev/null 2>&1 || return 0
    cur=$(a11y_list_raw)
    # v3.25 读失败/名单为空/名单里没有我们：什么都不写不删
    [ "$cur" = "__FAIL__" ] && return 0
    [ -n "$cur" ] || return 0
    case ":$cur:" in *":$A11Y_COMP:"*) ;; *) return 0 ;; esac
    new=""
    oldifs=$IFS; IFS=:
    for item in $cur; do
        [ -n "$item" ] && [ "$item" != "$A11Y_COMP" ] && new="${new:+$new:}$item"
    done
    IFS=$oldifs
    if [ -n "$new" ]; then
        settings put secure enabled_accessibility_services "$new" >/dev/null 2>&1
    else
        settings delete secure enabled_accessibility_services >/dev/null 2>&1
        settings put secure accessibility_enabled 0 >/dev/null 2>&1
    fi
    return 0
}
boot_ready_sec() { # 最近一次开机自启成功时刻（uptime 秒），无则 0
    v=$(grep '自启成功' "$DATA/service.log" 2>/dev/null | tail -n 1 | sed -n 's/.*up=\([0-9]*\)s.*/\1/p')
    case "$v" in ''|*[!0-9]*) echo 0 ;; *) echo "$v" ;; esac
}
# v3.18 点过关闭默认判定广告加入拦截、拦错可恢复：
# 广告清理点掉跳过/关闭后，按点击时间+应用 uid 在流量日志里找
# 点击前 3 分钟该应用放行的域名，广告特征优先、可疑次之、正常
# 不碰，每次点击最多自动拦 1 个并记账；拦错在点击记录里一键
# 恢复（删自定义黑名单行+删记账）。看护每 5 分钟与打开点击
# 记录时处理新点击，水位防重复处理。
a11y_pkg_uid() { # pkg -> uid
    [ -f "$PACKAGES_LIST" ] || return 0
    awk -v p="$1" '$1==p {print $2; exit}' "$PACKAGES_LIST" 2>/dev/null
}
a11y_autoblock_candidates() { # click_sec uid minscore -> domains(最多3行)
    # v3.23 最优判定：广告特征命中就写（不再只挑1个，关了多个
    # 弹窗每个特征域名都入自定义）；关闭前后对比：点击前出现、
    # 点击后消失的域名加权（广告关掉后不再请求），点击后还在
    # 请求的降权。窗口放宽到点击前10分钟（弹窗可能早加载），
    # 日志尾放宽到1MB防长日志把点击前记录挤掉。
    # uid 兜底：系统代查 DNS 时日志 uid 不是应用本身，非本应用
    # 只认广告特征域名（sc=2）防误拦别的应用。
    # minscore：浏览器弹窗传 2（只拦独立广告域名，绝不拦网站
    # 本身）；应用跳过/关闭传 1（可疑+消失也判定，拦错可恢复）。
    tail -c 1048576 "$DATA/dns.log" 2>/dev/null | awk \
      -v click="$1" -v uid="$2" -v minsc="${3:-1}" '
      $2=="ALLOW" && $1 ~ /^[0-9]+$/ {
        ts=$1+0; if (ts < click-600 || ts > click+180) next
        if (ts > maxts) maxts=ts
        u=$4; sub(/^uid=/,"",u); own=(u == uid)
        d=tolower($3); sub(/\.$/,"",d)
        if (d !~ /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/) next
        if (ts > click+3) { after[d]=1; next }
        if (ts > click+10) next
        if (d ~ /(snssdk|zijieapi|pangolin|anythink|topon|sigmob|mintegral|gromore|oceanengine|ksad|mobads|umeng|tanx|alimama|mmstat|cnzz|talkingdata|growingio|sensorsdata|doubleclick|googlesyndication|googleadservices|admob|inmobi|applovin|vungle|chartboost|ironsource|adcolony|unityads|tapjoy|fyber|startapp|mobvista|smaato|pubmatic|openx|criteo|taboola|outbrain|mgid|adroll|scorecardresearch|doubleverify|moatads|adsafeprotected|tradplus|leadbolt|airpush|doh\.pub|dot\.pub)/) sc=2
        else if (d ~ /(^|[.-])(ad|ads|adx|adservice|adlog|adstat|adcdn|adimg|adpush|adclick|admaster|adview|adsdk|adnetwork|track|tracking|analytics|gdt|pgdt|union|promo|banner|splash|dsp|ssp|rtb|cpro|eclick)([.-]|$)/) sc=2
        else if (d ~ /(douyincdn|douyinstatic|douyinpic|douyinvod|byteimg|pstatp|bytetos|bytescm|amemv|ixigua|kspkg|qq\.com|weixin|wechatpay|alipay|tenpay|unionpay|google\.com|googleapis|googleusercontent|gstatic|youtube|ytimg|ggpht|samsung|apple\.com|icloud|microsoft|aliyuncs|alicdn|taobao|tmall|jd\.com|pinduoduo|meituan|amap|baidu\.com|bilibili|hdslb|zhihu|weibo|coolapk|miui|xiaomi|huawei|oppo|vivo|honor|netease|cloudflare|akamai|fastly|xtracloud|ntp|cdn|img|pic|video|live|pull-|push-)/) sc=0
        else sc=1
        if (!own && sc<2) next
        if (sc<minsc) next
        if (!(d in bsc) || sc>bsc[d]) bsc[d]=sc
        if (own) bown[d]=1
        if (ts>bts[d]) bts[d]=ts
      }
      END {
        # 关闭后数据够不够判断消失：日志已覆盖点击后30秒才算
        judge=(maxts > click+30)
        n=0
        for (d in bsc) {
          gone=(judge && !(d in after)) ? 1 : 0
          # 可疑域名必须消失才写（特征命中不依赖消失，立刻写）
          if (bsc[d]<2 && judge && !gone) continue
          rank=bsc[d]*10 + (bown[d]?2:0) + gone*3
          # 插入排序取前3
          i=n
          while (i>0 && (rank>rk[i-1] || (rank==rk[i-1] && bts[d]>rt[i-1]))) {
            rk[i]=rk[i-1]; rt[i]=rt[i-1]; rd[i]=rd[i-1]; i--
          }
          rk[i]=rank; rt[i]=bts[d]; rd[i]=d; if (n<3) n++
        }
        for (i=0;i<n;i++) print rd[i]
      }'
}
a11y_autoblock_process() {
    [ -f "$FLOAT_DIR/a11y_clicks.txt" ] || return 0
    [ -f "$DATA/dns.log" ] || return 0
    wm=$(cat "$DATA/.a11y_autoblock_wm" 2>/dev/null | tr -d ' \r\n')
    case "$wm" in ''|*[!0-9]*) wm=0 ;; esac
    # v3.19 便宜门：没有新点击直接返回，status/get-custom 可放心
    # 每次调用（旧版只在看护 5 分钟/打开点击记录时处理，用户
    # 关完广告立刻去看自定义规则是空的，以为没加入）
    last_ts=$(tail -n 1 "$FLOAT_DIR/a11y_clicks.txt" 2>/dev/null | awk '{print $1}')
    case "$last_ts" in ''|*[!0-9]*) return 0 ;; esac
    [ "$last_ts" -le "$wm" ] && return 0
    added=0; maxwm=$wm; now_ms=$(( $(date +%s) * 1000 ))
    while read -r ts what pkg; do
        case "$ts" in ''|*[!0-9]*) continue ;; esac
        [ "$ts" -le "$wm" ] && continue
        case "$what" in 跳过|关闭广告卡|关闭弹窗广告|关闭网页弹窗|关闭应用浮层|不感兴趣) ;; *)
            [ "$ts" -gt "$maxwm" ] && maxwm=$ts; continue ;; esac
        case "$pkg" in *[!A-Za-z0-9_.]*|'')
            [ "$ts" -gt "$maxwm" ] && maxwm=$ts; continue ;; esac
        uid=$(a11y_pkg_uid "$pkg")
        case "$uid" in ''|*[!0-9]*) uid=0 ;; esac
        minsc=1; case "$what" in 关闭弹窗广告|关闭网页弹窗|关闭应用浮层) minsc=2 ;; esac
        doms=$(a11y_autoblock_candidates $((ts / 1000)) "$uid" "$minsc")
        if [ -z "$doms" ]; then
            # v3.19 水位不越过未处理点击：日志还没落盘/刚开日志时
            # 找不到候选，旧版水位照样前进永不重试；10 分钟内
            # 留待下轮，超时才放弃防一条坏记录堵死后面全部
            if [ $((now_ms - ts)) -lt 600000 ]; then break; fi
            [ "$ts" -gt "$maxwm" ] && maxwm=$ts; continue
        fi
        [ "$ts" -gt "$maxwm" ] && maxwm=$ts
        for dom in $doms; do
        valid_domain "$dom" || continue
        # 已在自定义黑/白名单（含父域）不重复加、不盖白名单
        skip=0; h="$dom"
        while [ -n "$h" ]; do
            eh=$(printf '%s' "$h" | sed 's/\./\\./g')
            if grep -qiE "^@@?(\|\|)?$eh\^?(\$important)?$" "$DATA/custom_rules.txt" 2>/dev/null; then skip=1; break; fi
            case "$h" in *.*) h=${h#*.} ;; *) break ;; esac
        done
        [ "$skip" = "1" ] && continue
        printf '# 来源：自动点跳过/关闭判定广告拦截（点%s）拦错在点击记录恢复\n%s\n' "$what" "$dom" >> "$DATA/custom_rules.txt" || continue
        printf '%s|%s|%s|%s\n' "$dom" "$pkg" "$ts" "$what" >> "$DATA/a11y_autoblock.txt"
        added=$((added + 1))
        elog "点${what}自动判定广告加入拦截：$dom（拦错可在点击记录恢复）"
        done
    done <<EOF
$(tail -n 100 "$FLOAT_DIR/a11y_clicks.txt" 2>/dev/null)
EOF
    printf '%s\n' "$maxwm" > "$DATA/.a11y_autoblock_wm" 2>/dev/null
    # 点击记录只留最近 200 条带锁防无限增长（水位已过的不再需要）
    if [ "$(wc -l < "$FLOAT_DIR/a11y_clicks.txt" 2>/dev/null | tr -d ' ')" -gt 200 ] 2>/dev/null; then
        ( flock -w 2 9 2>/dev/null || true; tail -n 200 "$FLOAT_DIR/a11y_clicks.txt" > "$FLOAT_DIR/a11y_clicks.tmp" ) 9>"$FLOAT_DIR/.a11y_clicks.lock" 2>/dev/null \
            && mv -f "$FLOAT_DIR/a11y_clicks.tmp" "$FLOAT_DIR/a11y_clicks.txt" 2>/dev/null
        chmod 666 "$FLOAT_DIR/a11y_clicks.txt" 2>/dev/null
    fi
    if [ "$added" -gt 0 ]; then
        "$ENGINE" --fsync "$DATA/custom_rules.txt" "$DATA" 2>/dev/null
        reload_engine_only >/dev/null 2>&1
    fi
    return 0
}
cmd_a11y_auto_unblock() { # domain -> 恢复自动判定拦截
    ensure_defaults
    dom=$(printf '%s' "$1" | tr 'A-Z' 'a-z'); dom="${dom%.}"
    valid_domain "$dom" || { echo '{"ok":false,"error":"域名格式不对"}'; return 1; }
    tmp="$DATA/custom_rules.tmp.$$"
    awk -v d="$dom" 'tolower($0)!=d' "$DATA/custom_rules.txt" > "$tmp" && mv -f "$tmp" "$DATA/custom_rules.txt"
    if [ -f "$DATA/a11y_autoblock.txt" ]; then
        tmp="$DATA/a11y_autoblock.tmp.$$"
        awk -F'|' -v d="$dom" '$1!=d' "$DATA/a11y_autoblock.txt" > "$tmp" && mv -f "$tmp" "$DATA/a11y_autoblock.txt"
    fi
    "$ENGINE" --fsync "$DATA/custom_rules.txt" "$DATA" 2>/dev/null
    reload_engine_only >/dev/null 2>&1
    printf '{"ok":true,"domain":"%s"}\n' "$dom"
}

cmd_mark_capture() { # [window_seconds] 最近连过域名候选（广告在前，含已拦截）
    ensure_defaults
    # v3.11: 日志没开自动打开（24h 自动关不变），不再抓空
    if [ "$(cfg_bool log 0)" != "1" ]; then
        cfg_set log 1; cfg_set log_since "$(date +%s)"
        reload_engine_only >/dev/null 2>&1
    fi
    win=$(num_or "$1" 600)
    [ "$win" -lt 30 ] && win=30
    [ "$win" -gt 600 ] && win=600
    now="${ML_NOW:-$(date +%s)}"
    case "$now" in ''|*[!0-9]*) now=$(date +%s) ;; esac
    log_on=$(cfg_bool log 0)
    if [ ! -f "$DATA/dns.log" ]; then
        printf '{"ok":true,"log_on":%s,"window":%s,"candidates":[]}\n' "$log_on" "$win"
        return 0
    fi
    # 先读自定义规则判已记忆/白名单，再扫日志尾部 ALLOW
    tail -c 262144 "$DATA/dns.log" 2>/dev/null | awk \
      -v now="$now" -v win="$win" -v log_on="$log_on" '
      FILENAME==ARGV[1] {
        line=tolower($0); sub(/^[[:space:]]+/,"",line)
        if (line ~ /^@@/) { d=line; sub(/^@@(\|\|)?/,"",d); sub(/\^.*$/,"",d); sub(/\$.*$/,"",d); white[d]=1 }
        else if (line ~ /^[a-z0-9]/) { d=line; sub(/^\|\|/,"",d); sub(/\^.*$/,"",d); sub(/\$.*$/,"",d); sub(/[[:space:]].*$/,"",d); black[d]=1 }
        next
      }
      ($2=="ALLOW" || $2=="BLOCK") && $1 ~ /^[0-9]+$/ {
        ts=$1+0; if (now-ts > win || ts > now+60) next
        d=tolower($3); sub(/\.$/,"",d)
        if (d !~ /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/) next
        uid=$4; sub(/^uid=/,"",uid); if (uid !~ /^[0-9]+$/) uid=0
        n++; ets[n]=ts; edom[n]=d; euid[n]=uid; eblk[n]=($2=="BLOCK")
      }
      END {
        printf "{\"ok\":true,\"log_on\":%s,\"window\":%s,\"candidates\":[", log_on, win
        # v3.11 可疑度：ad/ads/track/log/sdk/pangolin/anythink 等排前
        m=0
        for (i=n;i>=1;i--) {
          d=edom[i]; if (d in seen) continue; seen[d]=1
          # v3.15 三档标注：广告特征优先（旧版正常优先会把
          # gdt.qq.com 误标正常），补 snssdk/zijieapi/ksad 等；
          # 正常=已知内容CDN/大厂功能域名；其余=可疑（会误判，
          # 所以只标可疑不标确定）。
          if (d ~ /(snssdk|zijieapi|pangolin|anythink|topon|sigmob|mintegral|gromore|oceanengine|ksad|mobads|umeng|tanx|alimama|mmstat|cnzz|talkingdata|growingio|sensorsdata|doubleclick|googlesyndication|googleadservices|admob|inmobi|applovin|vungle|chartboost|ironsource|adcolony|unityads|tapjoy|fyber|startapp|mobvista|smaato|pubmatic|openx|criteo|taboola|outbrain|mgid|adroll|scorecardresearch|doubleverify|moatads|adsafeprotected|tradplus|leadbolt|airpush|doh\.pub|dot\.pub)/) { sc=2; kind="ad" }
          else if (d ~ /(^|[.-])(ad|ads|adx|adservice|adlog|adstat|adcdn|adimg|adpush|adclick|admaster|adview|adsdk|adnetwork|track|tracking|analytics|gdt|pgdt|union|promo|banner|splash|dsp|ssp|rtb|cpro|eclick)([.-]|$)/) { sc=2; kind="ad" }
          else if (d ~ /(douyincdn|douyinstatic|douyinpic|douyinvod|byteimg|pstatp|bytetos|bytescm|amemv|ixigua|kspkg|qq\.com|weixin|wechatpay|alipay|tenpay|unionpay|google\.com|googleapis|googleusercontent|gstatic|youtube|ytimg|ggpht|samsung|apple\.com|icloud|microsoft|aliyuncs|alicdn|taobao|tmall|jd\.com|pinduoduo|meituan|amap|baidu\.com|bilibili|hdslb|zhihu|weibo|coolapk|miui|xiaomi|huawei|oppo|vivo|honor|netease|cloudflare|akamai|fastly|xtracloud|ntp|cdn|img|pic|video|live|pull-|push-)/) { sc=0; kind="normal" }
          else { sc=1; kind="suspect" }
          m++; cdom[m]=d; cts[m]=ets[i]; cuid[m]=euid[i]; csc[m]=sc; ckind[m]=kind; cblk[m]=eblk[i]
        }
        for (a=1;a<=m;a++) for (b=a+1;b<=m;b++)
          if (csc[b]>csc[a] || (csc[b]==csc[a] && cts[b]>cts[a])) {
            t=cdom[a];cdom[a]=cdom[b];cdom[b]=t
            t=cts[a];cts[a]=cts[b];cts[b]=t
            t=cuid[a];cuid[a]=cuid[b];cuid[b]=t
            t=csc[a];csc[a]=csc[b];csc[b]=t
            t=ckind[a];ckind[a]=ckind[b];ckind[b]=t
            t=cblk[a];cblk[a]=cblk[b];cblk[b]=t }
        shown=0
        for (i=1;i<=m && shown<30;i++) {
          d=cdom[i]
          already=0; whitelisted=0; h=d
          while (1) { if (h in black) already=1; if (h in white) whitelisted=1
                      k=index(h,"."); if (!k) break; h=substr(h,k+1) }
          printf "%s{\"domain\":\"%s\",\"ago_sec\":%d,\"uid\":%d,\"kind\":\"%s\",\"blocked\":%s,\"already\":%s,\"whitelisted\":%s}",
            (shown?",":""), d, now-cts[i], cuid[i], ckind[i],
            cblk[i]?"true":"false",
            already?"true":"false", whitelisted?"true":"false"
          shown++
        }
        printf "]}\n"
      }' "$DATA/custom_rules.txt" -
}
cmd_mark_block() { # domain -> 写自定义黑名单记忆并立即重载
    ensure_defaults
    dom=$(printf '%s' "$1" | tr 'A-Z' 'a-z'); dom="${dom%.}"
    if ! valid_domain "$dom"; then
        echo '{"ok":false,"error":"域名格式不对"}'; return 1
    fi
    # 白名单覆盖先明示，不静默失效
    h="$dom"
    while [ -n "$h" ]; do
        if grep -qiE "^@@(\|\|)?$(printf '%s' "$h" | sed 's/\./\\./g')\^?(\\\$important)?$" "$DATA/custom_rules.txt" 2>/dev/null; then
            printf '{"ok":false,"error":"%s 在白名单里，先到自定义规则删掉 @@%s 那行再标记"}\n' "$dom" "$h"
            return 1
        fi
        case "$h" in *.*) h=${h#*.} ;; *) break ;; esac
    done
    h="$dom"
    while [ -n "$h" ]; do
        if grep -qiE "^(\|\|)?$(printf '%s' "$h" | sed 's/\./\\./g')\^?(\\\$important)?$" "$DATA/custom_rules.txt" 2>/dev/null; then
            printf '{"ok":true,"already":true,"domain":"%s"}\n' "$dom"; return 0
        fi
        case "$h" in *.*) h=${h#*.} ;; *) break ;; esac
    done
    printf '# 来源：日志抓取标记拦截\n%s\n' "$dom" >> "$DATA/custom_rules.txt" || {
        echo '{"ok":false,"error":"写入自定义规则失败"}'; return 1; }
    "$ENGINE" --fsync "$DATA/custom_rules.txt" "$DATA" 2>/dev/null
    reload_engine_only >/dev/null 2>&1
    printf '{"ok":true,"already":false,"domain":"%s"}\n' "$dom"
}

# ---------- v3.5 净化浏览 ----------
# 模块内打开网页：ctl 抓页面 -> 注入隐藏广告样式+防弹窗脚本 ->
# WebUI iframe 显示。只抓用户自己输入的 http/https 地址，拦本机/
# 局域网字面地址防误抓内网；上限 2MB、15 秒。登录态/视频站
# 可能不完整，已在界面明示。点选隐藏的记忆存 clean_hide.txt
# （一行 主机名|选择器），下次同站自动隐藏。
clean_url_host() { # url -> host or empty if private/invalid
    _h=$(printf '%s' "$1" | sed -E 's#^https?://([^/:?#@]+@)?([^/:?#]+).*#\2#' | tr 'A-Z' 'a-z')
    _h=${_h%.}; _h=${_h#[}; _h=${_h%]}
    case "$_h" in
        localhost|*.localhost|127.*|10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|0.*|169.254.*|::1|fe80:*|fc*:*|fd*:*|'') echo ""; return ;;
    esac
    valid_domain "$_h" || { echo ""; return; }
    printf '%s' "$_h"
}
cmd_clean_fetch() { # b64(url)
    ensure_defaults
    url=$(printf '%s' "$1" | base64 -d 2>/dev/null | tr -d '\r\n')
    case "$url" in
        http://*|https://*) ;;
        *) echo '{"ok":false,"error":"只支持 http/https 地址"}'; return 1 ;;
    esac
    host=$(clean_url_host "$url")
    [ -n "$host" ] || { echo '{"ok":false,"error":"不能打开本机/局域网地址或网址不对"}'; return 1; }
    tmp="$DATA/.clean_fetch.$$"; hdr="$DATA/.clean_hdr.$$"; jar="$DATA/.clean_cookies.$$"
    if command -v "$CURL_BIN" >/dev/null 2>&1; then
        # 重定向逐跳校验（v3.7 SSRF）：不自动跟随，每跳 Location
        # 重新验主机名，跳内网/本机一律拒绝；相对跳转拼回原站。
        hops=0
        while :; do
            "$CURL_BIN" -s --max-time 15 --max-filesize 2097152 --max-redirs 0 \
                --proto '=http,https' -b "$jar" -c "$jar" \
                -H 'Accept: text/html,application/xhtml+xml' -H 'Accept-Language: zh-CN,zh;q=0.9' \
                -A 'Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/120 Mobile Safari/537.36' \
                -D "$hdr" -o "$tmp" "$url" 2>/dev/null
            code=$(head -n 1 "$hdr" 2>/dev/null | awk '{print $2}')
            case "$code" in 301|302|303|307|308) ;; *) break ;; esac
            loc=$(grep -i '^location:' "$hdr" 2>/dev/null | head -n 1 | sed 's/^[Ll]ocation:[[:space:]]*//' | tr -d '\r\n')
            [ -n "$loc" ] || break
            hops=$((hops+1)); [ $hops -gt 5 ] && { rm -f "$tmp" "$hdr" "$jar"; echo '{"ok":false,"error":"跳转次数太多，已停止打开"}'; return 1; }
            case "$loc" in
                http://*|https://*) url="$loc" ;;
                //*) url="${url%%:*}:$loc" ;;
                /*) url="$(printf '%s' "$url" | sed -E 's#^(https?://[^/]+).*#\1#')$loc" ;;
                *) url="$(printf '%s' "$url" | sed -E 's#^(https?://.*/)[^/]*$#\1#')$loc" ;;
            esac
            host=$(clean_url_host "$url")
            [ -n "$host" ] || { rm -f "$tmp" "$hdr" "$jar"; echo '{"ok":false,"error":"该网页跳转到本机/局域网地址，已拒绝打开"}'; return 1; }
        done
        rm -f "$hdr" "$jar"
    elif command -v "$WGET_BIN" >/dev/null 2>&1; then
        # wget 无逐跳校验：禁重定向（不支持该参数时失败如实报错），限 2MB
        "$WGET_BIN" -q -T 15 --max-redirect=0 -O - "$url" 2>/dev/null | head -c 2097153 > "$tmp"
    else
        echo '{"ok":false,"error":"手机里没有 curl/wget，打不开网页"}'; return 1
    fi
    if [ ! -s "$tmp" ]; then
        rm -f "$tmp"; echo '{"ok":false,"error":"网页没打开，可能是网站拒绝或网络问题"}'; return 1
    fi
    sz=$(wc -c < "$tmp" | tr -d ' ')
    if [ "$sz" -gt 2097152 ]; then
        rm -f "$tmp"; echo '{"ok":false,"error":"网页太大（超过2MB），净化浏览打不开"}'; return 1
    fi
    hide_sels=""
    if [ -f "$DATA/clean_hide.txt" ]; then
        hide_sels=$(awk -F'|' -v h="$host" '$1==h && $2 ~ /^[A-Za-z0-9_#.:> \[\]=~^$*+()-]+$/ {printf "%s%s", (n++?",":""), $2}' "$DATA/clean_hide.txt" 2>/dev/null)
    fi
    [ -n "$hide_sels" ] || hide_sels=".ml-none-xyz"
    esc_url=$(printf '%s' "$url" | sed 's/&/\&amp;/g; s/"/\&quot;/g; s/</\&lt;/g')
    inject='<base href="'"$esc_url"'"><style id="ml-clean">.ml-none-xyz{display:none!important}</style><script>(function(){
try{var _t="__ml_t";localStorage.setItem(_t,"1");localStorage.removeItem(_t)}catch(e){var _m={},_s={getItem:function(k){return k in _m?_m[k]:null},setItem:function(k,v){_m[k]=String(v)},removeItem:function(k){delete _m[k]},clear:function(){_m={}},key:function(i){return Object.keys(_m)[i]||null}};Object.defineProperty(_s,"length",{get:function(){return Object.keys(_m).length}});try{Object.defineProperty(window,"localStorage",{value:_s})}catch(e2){}try{Object.defineProperty(window,"sessionStorage",{value:_s})}catch(e3){}}
window.open=function(){return null};
var mlPick=false,mlHidden=[],mlStop=false;
function mlProtected(el){
 if(!el||!el.tagName)return true;
 var tag=el.tagName;
 if(tag==="HTML"||tag==="BODY"||tag==="MAIN"||tag==="HEADER"||tag==="NAV"||tag==="FOOTER"||tag==="ARTICLE"||tag==="VIDEO"||tag==="IMG")return true;
 if(el.querySelector&&el.querySelector("video"))return true;
 var txt=(el.innerText||el.textContent||"").replace(/\s+/g," ").trim();
 if(txt.length>300)return true;
 if(el.querySelectorAll&&el.querySelectorAll("img").length>=3)return true;
 if(el.querySelectorAll&&el.querySelectorAll("a[href]").length>8)return true;
 var r=el.getBoundingClientRect?el.getBoundingClientRect():{width:0,height:0};
 var vw=window.innerWidth||360,vh=window.innerHeight||640;
 if(r.width>vw*0.85&&r.height>vh*0.6)return true;
 if(r.width*r.height>vw*vh*0.55)return true;
 return false;
}
function mlHide(){
 if(mlStop||!document.body)return;
 var sels="[class*=ad-],[class*=-ad],[id*=ad-],[class*=advert],[class*=banner-ad],[class*=popup],[class*=pop-up],ins.adsbygoogle,dialog,iframe[src*=doubleclick],iframe[src*=googlesyndication],'"$hide_sels"'";
 var list;try{list=document.querySelectorAll(sels)}catch(e){return}
 [].forEach.call(list,function(el){
  if(el.dataset&&el.dataset.mlHidden)return;
  if(mlProtected(el))return;
  if(el.dataset)el.dataset.mlHidden="1";
  mlHidden.push([el,el.style.display]);
  el.style.setProperty("display","none","important");
 });
}
function mlRestore(){
 mlStop=true;
 mlHidden.forEach(function(p){try{p[0].style.display=p[1]||"";if(p[0].dataset)delete p[0].dataset.mlHidden}catch(e){}});
 mlHidden=[];
}
window.addEventListener("message",function(e){
 if(!e.data)return;
 if(e.data.ml==="pick")mlPick=!!e.data.on;
 if(e.data.ml==="restore")mlRestore();
});
document.addEventListener("DOMContentLoaded",function(){mlHide();setTimeout(mlHide,800);setTimeout(mlHide,2000)});
setTimeout(mlHide,1200);
setTimeout(function(){
 var txt=document.body?(document.body.innerText||"").replace(/\s+/g," ").trim():"";
 var media=document.querySelectorAll("video,img,iframe").length;
 var visMedia=0;[].forEach.call(document.querySelectorAll("video,img"),function(m){var r=m.getBoundingClientRect();if(r.width>40&&r.height>40)visMedia++});
 parent.postMessage({ml:"blank-check",text:txt.length,media:media,visMedia:visMedia,hidden:mlHidden.length},"*");
},2800);
document.addEventListener("click",function(e){
 if(mlPick){
  e.preventDefault();e.stopPropagation();
  var el=e.target;
  if(mlProtected(el)){parent.postMessage({ml:"pick-refused"},"*");return}
  var sel;
  if(el.id)sel="#"+el.id;
  else{var c=[].slice.call(el.classList||[]).slice(0,2);sel=c.length?el.tagName.toLowerCase()+"."+c.join("."):el.tagName.toLowerCase()}
  el.style.setProperty("display","none","important");
  parent.postMessage({ml:"hide",selector:sel},"*");
  return;
 }
 var a=e.target.closest&&e.target.closest("a");
 if(a&&a.target==="_blank"){e.preventDefault();location.href=a.href}
},true);
})();</script>'
    out="$DATA/.clean_out.$$"
    if grep -qi '<head' "$tmp"; then
        awk -v inj="$inject" 'BEGIN{done=0} !done && /<head[^>]*>/i {sub(/<head[^>]*>/i, "&" inj); done=1} {print}' "$tmp" > "$out"
    else
        { printf '%s' "$inject"; cat "$tmp"; } > "$out"
    fi
    rm -f "$tmp"
    printf '{"ok":true,"host":"%s","url":"%s","html":"%s"}\n' "$host" "$(json_escape "$url")" \
        "$(base64 < "$out" | tr -d '\n')"
    rm -f "$out"
}
cmd_get_clean_hide() {
    ensure_defaults
    [ -f "$DATA/clean_hide.txt" ] || : > "$DATA/clean_hide.txt"
    printf '{"ok":true,"rules":"%s"}\n' "$(base64 < "$DATA/clean_hide.txt" | tr -d '\n')"
}
cmd_set_clean_hide() { # b64(主机名|选择器 每行一条)
    ensure_defaults
    tmp="$DATA/.clean_hide.$$"
    decode_limited "$1" "$tmp"; rc=$?
    if [ $rc -ne 0 ]; then rm -f "$tmp"; echo '{"ok":false,"error":"内容过大或解码失败"}'; return 1; fi
    bad=$(grep -vE '^([a-z0-9.-]+\|[^|]{1,200})?$' "$tmp" | grep -c .)
    if [ "$bad" != "0" ]; then rm -f "$tmp"; echo '{"ok":false,"error":"隐藏记忆格式错误，未保存"}'; return 1; fi
    sort -u "$tmp" | head -n 500 > "$DATA/clean_hide.txt.tmp" \
        && mv -f "$DATA/clean_hide.txt.tmp" "$DATA/clean_hide.txt"
    rm -f "$tmp"
    "$ENGINE" --fsync "$DATA/clean_hide.txt" "$DATA" 2>/dev/null
    echo '{"ok":true}'
}

cmd_selfcheck() {
    # 一键自检：引擎存活/链在位/计数增量/已知广告域名判定，
    # Young 点一次就知道规则在不在工作。
    ensure_defaults
    pid=$(daemon_pid)
    running=false; [ -n "$pid" ] && running=true
    ready=false
    if [ -n "$pid" ] && [ -f "$DATA/daemon.ready" ]; then
        rpid=$(cat "$DATA/daemon.ready" 2>/dev/null | tr -d ' \r\n')
        [ "$rpid" = "$pid" ] && ready=true
    fi
    ipv4=false; stack_active "$IPT" && ipv4=true
    ipv6=false; stack_active "$IP6T" && ipv6=true
    wpid_sc=$(watchdog_pid)
    q1=$(state_get queries 0); b1=$(state_get blocked 0)
    if [ -n "$pid" ]; then
        kill -USR1 "$pid" 2>/dev/null
        wait_s="${ML_SELFCHECK_WAIT:-2}"
        case "$wait_s" in ''|*[!0-9]*) wait_s=2 ;; esac
        sleep "$wait_s"
        kill -USR1 "$pid" 2>/dev/null
        sleep 1
    fi
    q2=$(state_get queries 0); b2=$(state_get blocked 0)
    checks=""
    for dom in gdt.qq.com pgdt.gtimg.cn pglstatp-toutiao.com mp.weixin.qq.com example.com; do
        out=$("$ENGINE" --check-domain "$dom" --data-dir "$DATA" 2>/dev/null)
        first=$(printf '%s' "$out" | head -n 1)
        case "$first" in block|allow) res="$first" ;; *) res="error" ;; esac
        checks="$checks$dom=$res;"
    done
    printf '{"ok":true,"running":%s,"pid":%s,"ready":%s,"ipv4_active":%s,"ipv6_active":%s,"desired":"%s","watchdog_pid":%s,"queries":%s,"blocked":%s,"queries_delta":%s,"blocked_delta":%s,"checks":"%s","profile":"%s","mp_ad":%s,"tencent_ad":%s,"wechat_ad":%s,"version_linkage":"%s"}\n' \
        "$running" "${pid:-0}" "$ready" "$ipv4" "$ipv6" "$(desired_get)" \
        "${wpid_sc:-0}" "$q2" "$b2" "$((q2 - q1))" "$((b2 - b1))" \
        "$checks" "$(profile_get)" "$(cfg_bool mp_ad "$(cfg_bool tencent_ad "$(cfg_bool wechat_ad 1)")")" "$(cfg_bool mp_ad "$(cfg_bool tencent_ad "$(cfg_bool wechat_ad 1)")")" "$(cfg_bool mp_ad "$(cfg_bool tencent_ad "$(cfg_bool wechat_ad 1)")")" "$(json_escape "$(version_linkage)")"
}

# v3.35 实际生效清理速度：读 Settings.Global 运行时值（退避降档后
# 与 config.conf 配置值不同），读不到/非法回退配置值，平稳降级
a11y_speed_effective() {
    v=""
    if command -v settings >/dev/null 2>&1; then
        v=$(settings get global mylove_a11y_speed 2>/dev/null | tr -d ' \r\n')
    fi
    case "$v" in 0|1|2) echo "$v" ;; *) cfg_enum a11y_speed 2 0 1 2 ;; esac
}
# v3.35 开屏跳过规则库：内置离线规则随包，更新仅用户点击触发；
# HTTPS 下载 + sha256 校验（无签名工具时哈希校验并如实说明），
# 校验失败保留旧规则；导入限大小/条数，单条错由小应用跳过
skip_rules_balanced() { # $1 文件：引号/花括号/方括号配对检查，失败把原因打到 stdout 并返回 1
    awk '
        { s = s $0 "\n" }
        END {
            n = length(s); d1 = 0; d2 = 0; inq = 0; esc = 0; bad = ""; st = ""
            for (i = 1; i <= n; i++) {
                ch = substr(s, i, 1)
                if (inq) {
                    if (esc) esc = 0
                    else if (ch == "\\") esc = 1
                    else if (ch == "\"") inq = 0
                    continue
                }
                if (ch == "\"") { inq = 1; continue }
                if (ch == "{") { d1++; st = st "{" }
                else if (ch == "}") { d1--; if (substr(st, length(st), 1) != "{") { if (bad == "") bad = "花括号与方括号交叉错位" } else st = substr(st, 1, length(st) - 1); if (d1 < 0 && bad == "") bad = "右花括号多出" }
                else if (ch == "[") { d2++; st = st "[" }
                else if (ch == "]") { d2--; if (substr(st, length(st), 1) != "[") { if (bad == "") bad = "方括号与花括号交叉错位" } else st = substr(st, 1, length(st) - 1); if (d2 < 0 && bad == "") bad = "右方括号多出" }
            }
            if (bad == "" && inq) bad = "字符串引号没有闭合"
            if (bad == "" && d1 != 0) bad = "花括号不配对（文件可能被截断）"
            if (bad == "" && d2 != 0) bad = "方括号不配对（文件可能被截断）"
            if (bad != "") { print bad; exit 1 }
        }' "$1" 2>/dev/null
}
skip_rules_validate() { # v3.38 $1 候选规则文件；0=合规。不合规时把原因写到 SKIP_RULES_ERR（同 shell 变量，勿在 $(...) 里调）
    SKIP_RULES_ERR=""
    _sv_src="$1"
    [ -f "$_sv_src" ] || { SKIP_RULES_ERR="规则文件不存在"; return 1; }
    _sv_sz=$(wc -c < "$_sv_src" 2>/dev/null | tr -d ' ')
    case "$_sv_sz" in ''|*[!0-9]*|0) SKIP_RULES_ERR="规则文件为空"; return 1 ;; esac
    [ "$_sv_sz" -gt 65536 ] && { SKIP_RULES_ERR="规则文件 ${_sv_sz} 字节，超过 64KB 上限"; return 2; }
    # v3.44 纯顶层 keywords 数组与多行美化 JSON 与引擎同口径放行
    _sv_top=$(head -c 64 "$_sv_src" 2>/dev/null | tr -d ' \t\r\n' | cut -c1)
    if [ "$_sv_top" != "[" ]; then
    if ! grep -q '"format"[[:space:]]*:[[:space:]]*"mylove-skip-rules/1"' "$_sv_src" 2>/dev/null \
        && ! grep -q '"popup_rules"[[:space:]]*:' "$_sv_src" 2>/dev/null \
        && ! grep -q '"keywords"[[:space:]]*:' "$_sv_src" 2>/dev/null; then
        SKIP_RULES_ERR="不是 mylove-skip-rules/1 格式（缺 format 字段；带 popup_rules/keywords 的自定义文件可导入）"; return 1; fi
    grep -qE '"(rules|popup_rules|keywords)"[[:space:]]*:[[:space:]]*\[' "$_sv_src" 2>/dev/null || { SKIP_RULES_ERR='缺 rules/popup_rules/keywords 数组'; return 1; }
    fi
    _sv_bal=$(skip_rules_balanced "$_sv_src") || { SKIP_RULES_ERR="JSON ${_sv_bal:-括号/引号不配对}"; return 1; }
    if grep -q '"format"[[:space:]]*:[[:space:]]*"mylove-skip-rules/1"' "$_sv_src" 2>/dev/null; then
        grep -qE '"version"[[:space:]]*:[[:space:]]*"[0-9A-Za-z._-]{1,40}"' "$_sv_src" 2>/dev/null || { SKIP_RULES_ERR='缺合法 version 字段（1~40 位字母数字._-）'; return 1; }
    fi
    _sv_cnt=$(grep -oE '"(matches|keywords)"[[:space:]]*:[[:space:]]*\[' "$_sv_src" 2>/dev/null | wc -l | tr -d ' ')
    case "$_sv_cnt" in ''|*[!0-9]*) _sv_cnt=0 ;; esac
    # v3.43 popup_rules 纯 id/text 规则没有 matches/keywords 数组也算可执行
    if [ "$_sv_cnt" -lt 1 ]; then
        if [ "$_sv_top" = "[" ]; then
            grep -q '"' "$_sv_src" 2>/dev/null \
                || { SKIP_RULES_ERR='顶层 keywords 数组为空'; return 1; }
            _sv_cnt=1; _sv_tot=1; _sv_arr=1
        else
            grep -qE '"popup_rules"[[:space:]]*:[[:space:]]*\[[[:space:]]*\{' "$_sv_src" 2>/dev/null \
                || { SKIP_RULES_ERR='缺少 matches 数组（没有可执行规则）'; return 1; }
        fi
    fi
    [ "$_sv_cnt" -gt 2000 ] && { SKIP_RULES_ERR="规则条数 ${_sv_cnt} 超过 2000 上限"; return 2; }
    # v3.46 matches 口子：只数带冒号数组的键，字符串里出现
    # matches 字样不误拒；数组内含 ] 的字符串靠括号配平+
    # 引擎真 JSON 复核，不再用 [^]]* 粗 grep 误杀/漏检
    _sv_tot=$(grep -oE '"(matches|keywords)"[[:space:]]*:' "$_sv_src" 2>/dev/null | wc -l | tr -d ' ')
    [ "$_sv_tot" = "$_sv_cnt" ] || { SKIP_RULES_ERR="有规则缺 matches 数组或写坏了（键 ${_sv_tot} 个，数组 ${_sv_cnt} 个）"; return 1; }
    tr -d '\n' < "$_sv_src" 2>/dev/null | grep -qE '"(matches|keywords)"[[:space:]]*:[[:space:]]*\[[[:space:]]*\]' && { SKIP_RULES_ERR='有规则 matches/keywords 是空数组'; return 1; }
    [ "$_sv_top" = "[" ] && tr -d ' \t\r\n' < "$_sv_src" 2>/dev/null | grep -qx '\[\]' && { SKIP_RULES_ERR='顶层 keywords 数组为空'; return 1; }
    _sv_ver=$(skip_rules_file_version "$_sv_src" | cut -d. -f1)
    case "$_sv_ver" in ''|*[!0-9]*) ;; *) [ "$_sv_ver" -lt 2026 ] && { SKIP_RULES_ERR="规则库版本字段过期（$_sv_ver），已拒绝"; return 1; } ;; esac
    return 0
}
skip_rules_ok_file() { # 诊断口径与导入一致：自有格式/popup/keywords/顶层数组都算 ok
    [ -f "$1" ] || return 0
    head -c 4096 "$1" 2>/dev/null | grep -qE 'mylove-skip-rules/1|"popup_rules"|"keywords"' && return 0
    [ "$(head -c 64 "$1" 2>/dev/null | tr -d ' \t\r\n' | cut -c1)" = "[" ]
}
skip_rules_dedup() { # src dst：自有格式精确重复规则对象去重（顺序不变）
    awk 'BEGIN{RS="\0"} { s=$0; out=""; rest=s
        while ((i=index(rest, "},{")) > 0) {
            piece=substr(rest,1,i); rest=substr(rest,i+2)
            if (!(piece in seen)) { seen[piece]=1; out=out piece "}," }
        }
        printf "%s%s", out, rest }' "$1" > "$2" 2>/dev/null
}
skip_rules_install_file() { # src -> 校验后原子替换 DATA 与小应用目录；失败不落盘，返回 1/2（原因在 SKIP_RULES_ERR）
    src="$1"
    skip_rules_validate "$src" || return $?
    # v3.47 混合模式去重：精确重复规则对象去掉后再校验，
    # 去重版不合规就用原文件（不因去重把好规则弄坏）
    if grep -q '"mylove-skip-rules/1"' "$src" 2>/dev/null; then
        _dd="$src.dedup.$$"
        if skip_rules_dedup "$src" "$_dd" && [ -s "$_dd" ] && \
           skip_rules_validate "$_dd" >/dev/null 2>&1; then
            cp -f "$_dd" "$src" 2>/dev/null
        fi
        rm -f "$_dd"
    fi
    # v3.38 引擎 --check-skip-rules 复核（坏文件不落盘）；引擎跑不起来时以 shell 校验为准
    if [ -x "$ENGINE" ]; then
        _ec=$("$ENGINE" --check-skip-rules "$src" 2>/dev/null); _erc=$?
        case "$_ec" in bad:*) SKIP_RULES_ERR="${_ec#bad: }"; return 1 ;; esac
        [ "$_erc" = 0 ] || case "$_ec" in ok*) ;; *) : ;; esac
    fi
    cp -f "$DATA/skip_rules.json" "$DATA/skip_rules.json.prev" 2>/dev/null
    cp -f "$src" "$DATA/skip_rules.json.tmp.$$" 2>/dev/null || { SKIP_RULES_ERR="写入临时文件失败（存储空间不足？）"; rm -f "$DATA/skip_rules.json.tmp.$$"; return 1; }
    mv -f "$DATA/skip_rules.json.tmp.$$" "$DATA/skip_rules.json" 2>/dev/null || { SKIP_RULES_ERR="替换规则文件失败"; rm -f "$DATA/skip_rules.json.tmp.$$"; return 1; }
    mkdir -p "$FLOAT_DIR" 2>/dev/null
    cp -f "$DATA/skip_rules.json" "$FLOAT_DIR/skip_rules.json" 2>/dev/null
    chmod 666 "$FLOAT_DIR/skip_rules.json" 2>/dev/null
    return 0
}
skip_rules_file_version() { # file -> 首个 version 字段（非贪婪，旧 sed .* 会抓到后面的 version）
    [ -f "$1" ] || return 0
    grep -oE '"version"[[:space:]]*:[[:space:]]*"[0-9A-Za-z._-]{1,40}"' "$1" 2>/dev/null | head -n 1 |         sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([0-9A-Za-z._-]*\)".*/\1/p'
}
skip_rules_version_newer() { # $1 是否严格新于 $2（点分数字比较；空=最旧）
    [ -n "$1" ] || return 1
    [ -n "$2" ] || return 0
    [ "$1" = "$2" ] && return 1
    awk -v a="$1" -v b="$2" 'BEGIN{
        na=split(a,A,"."); nb=split(b,B,"."); n=(na>nb?na:nb)
        for(i=1;i<=n;i++){ x=A[i]+0; y=B[i]+0
            if(x>y) exit 0; if(x<y) exit 1 }
        exit 1 }'
}
refresh_builtin_skip_rules() {
    [ -f "$MODDIR/skip_rules.json" ] || return 0
    _rb_builtin_ver=$(skip_rules_file_version "$MODDIR/skip_rules.json")
    if [ -f "$DATA/skip_rules.json" ]; then
        _rb_data_ver=$(skip_rules_file_version "$DATA/skip_rules.json")
        # DATA 已是同版或更新（用户自填源更新过）：不降级覆盖
        if [ -n "$_rb_data_ver" ] && ! skip_rules_version_newer "$_rb_builtin_ver" "$_rb_data_ver"; then
            # 同版但文件已损坏时仍用包内版修复
            skip_rules_validate "$DATA/skip_rules.json" >/dev/null 2>&1 && return 0
        fi
    fi
    # 校验失败不替换：先验包内版，坏了保留 DATA 旧规则
    skip_rules_validate "$MODDIR/skip_rules.json" >/dev/null 2>&1 || return 0
    _rb_tmp="$DATA/.skip_builtin.$$"
    cp -f "$MODDIR/skip_rules.json" "$_rb_tmp" 2>/dev/null || return 0
    # install_file 校验+去重+留 .prev+原子替换+同步小应用目录；
    # 传副本防去重改写包内原文件
    skip_rules_install_file "$_rb_tmp" >/dev/null 2>&1
    rm -f "$_rb_tmp"
    return 0
}
skip_rules_meta() { # 输出 version|hits（与 WebUI/诊断同口径）
    ver=$(skip_rules_file_version "$DATA/skip_rules.json")
    if [ -z "$ver" ]; then
        # DATA 无版本号（旧文件且刷新未成）：如实标注，不再空白/builtin 误导
        _bm=$(skip_rules_file_version "$MODDIR/skip_rules.json")
        if [ -n "$_bm" ]; then ver="$_bm（内置）"; else ver="内置"; fi
    fi
    hits=$(awk '{print $2}' "$FLOAT_DIR/skip_rule_hits.txt" 2>/dev/null | head -n 1)
    case "$hits" in ''|*[!0-9]*) hits=0 ;; esac
    printf '%s|%s' "$ver" "$hits"
}
# v3.49 低风险三项：规则真加载报告、更新试加载退回、导入预览。
# 解析统计由共享 SkipRuleParser 经 appmeta.dex 短跑产出，
# 与小应用真加载同一口径；报告只含计数/原因分类/文件指纹，
# 不含规则原文与个人信息。
skip_file_sha() { # file -> sha256 或空
    [ -f "$1" ] || return 0
    command -v sha256sum >/dev/null 2>&1 || return 0
    sha256sum "$1" 2>/dev/null | awk '{print $1}'
}
skip_kv_get() { # file key -> value（只取第一行，限长）
    [ -f "$1" ] || return 0
    awk -v k="$2" -F= '$1==k {sub(/^[^=]*=/,""); print substr($0,1,240); exit}' "$1" 2>/dev/null
}
skip_kv_text_get() { # text key -> value
    printf '%s\n' "$1" | awk -v k="$2" -F= '$1==k {sub(/^[^=]*=/,""); print substr($0,1,240); exit}'
}
skip_num_or0() {
    case "$1" in ''|*[!0-9-]*) echo 0 ;; *) echo "$1" ;; esac
}
skip_load_state() { # confirmed|stale|unknown
    _lr="$FLOAT_DIR/skip_rules_load.txt"
    [ -f "$_lr" ] || { echo unknown; return; }
    [ "$(skip_kv_get "$_lr" format)" = "mylove-skip-load/1" ] || { echo unknown; return; }
    _rb=$(skip_kv_get "$_lr" builtin_sha256)
    _rc=$(skip_kv_get "$_lr" custom_sha256)
    _db=$(skip_file_sha "$DATA/skip_rules.json")
    _dc=$(skip_file_sha "$DATA/custom_a11y_rules.json")
    # 无 sha256sum 时无法核对文件对应关系，如实未知不冒充确认
    if [ -z "$_db" ] && [ -f "$DATA/skip_rules.json" ]; then echo unknown; return; fi
    if [ -z "$_dc" ] && [ -f "$DATA/custom_a11y_rules.json" ]; then echo unknown; return; fi
    if [ "$_rb" = "$_db" ] && [ "$_rc" = "$_dc" ]; then echo confirmed
    else echo stale; fi
}
skip_trial_status() {
    if [ -f "$DATA/.skip_trial_pending" ]; then echo pending; return; fi
    _ts=$(skip_kv_get "$DATA/.skip_trial_result" status)
    case "$_ts" in confirmed|rolled_back|rejected|stale|error) echo "$_ts" ;;
        *) echo none ;; esac
}
skip_trial_message() {
    if [ -f "$DATA/.skip_trial_pending" ]; then
        skip_kv_get "$DATA/.skip_trial_pending" message; return
    fi
    skip_kv_get "$DATA/.skip_trial_result" message
}
skip_load_json_fields() { # full|compact -> JSON 片段（无外层花括号）
    _lr="$FLOAT_DIR/skip_rules_load.txt"
    _state=$(skip_load_state)
    _trial=$(skip_trial_status)
    _tmsg=$(skip_trial_message)
    if [ "$1" = "compact" ]; then
        printf '"skip_load_state":"%s","skip_load_total_unique":%s,"skip_load_total_rejected":%s,"skip_load_total_duplicates":%s,"skip_load_total_danger":%s,"skip_load_builtin_unique":%s,"skip_load_custom_unique":%s,"skip_trial_status":"%s"' \
            "$_state" \
            "$(skip_num_or0 "$(skip_kv_get "$_lr" total_unique_entries)")" \
            "$(skip_num_or0 "$(skip_kv_get "$_lr" total_rejected_entries)")" \
            "$(skip_num_or0 "$(skip_kv_get "$_lr" total_duplicates)")" \
            "$(skip_num_or0 "$(skip_kv_get "$_lr" total_danger_entries)")" \
            "$(skip_num_or0 "$(skip_kv_get "$_lr" builtin_unique_entries)")" \
            "$(skip_num_or0 "$(skip_kv_get "$_lr" custom_unique_entries)")" \
            "$_trial"
        return
    fi
    printf '"load_state":"%s","load_at_ms":%s,"load_builtin_objects":%s,"load_builtin_entries":%s,"load_builtin_accepted":%s,"load_builtin_unique":%s,"load_builtin_rejected":%s,"load_builtin_duplicates":%s,"load_builtin_danger":%s,"load_builtin_reasons":"%s","load_custom_objects":%s,"load_custom_entries":%s,"load_custom_accepted":%s,"load_custom_unique":%s,"load_custom_rejected":%s,"load_custom_duplicates":%s,"load_custom_danger":%s,"load_custom_reasons":"%s","load_total_unique":%s,"load_total_rejected":%s,"load_total_duplicates":%s,"load_total_danger":%s,"trial_status":"%s","trial_message":"%s"' \
        "$_state" \
        "$(skip_num_or0 "$(skip_kv_get "$_lr" loaded_at_ms)")" \
        "$(skip_num_or0 "$(skip_kv_get "$_lr" builtin_objects)")" \
        "$(skip_num_or0 "$(skip_kv_get "$_lr" builtin_entries)")" \
        "$(skip_num_or0 "$(skip_kv_get "$_lr" builtin_accepted_entries)")" \
        "$(skip_num_or0 "$(skip_kv_get "$_lr" builtin_unique_entries)")" \
        "$(skip_num_or0 "$(skip_kv_get "$_lr" builtin_rejected_entries)")" \
        "$(skip_num_or0 "$(skip_kv_get "$_lr" builtin_duplicates)")" \
        "$(skip_num_or0 "$(skip_kv_get "$_lr" builtin_danger_entries)")" \
        "$(json_escape "$(skip_kv_get "$_lr" builtin_reasons)")" \
        "$(skip_num_or0 "$(skip_kv_get "$_lr" custom_objects)")" \
        "$(skip_num_or0 "$(skip_kv_get "$_lr" custom_entries)")" \
        "$(skip_num_or0 "$(skip_kv_get "$_lr" custom_accepted_entries)")" \
        "$(skip_num_or0 "$(skip_kv_get "$_lr" custom_unique_entries)")" \
        "$(skip_num_or0 "$(skip_kv_get "$_lr" custom_rejected_entries)")" \
        "$(skip_num_or0 "$(skip_kv_get "$_lr" custom_duplicates)")" \
        "$(skip_num_or0 "$(skip_kv_get "$_lr" custom_danger_entries)")" \
        "$(json_escape "$(skip_kv_get "$_lr" custom_reasons)")" \
        "$(skip_num_or0 "$(skip_kv_get "$_lr" total_unique_entries)")" \
        "$(skip_num_or0 "$(skip_kv_get "$_lr" total_rejected_entries)")" \
        "$(skip_num_or0 "$(skip_kv_get "$_lr" total_duplicates)")" \
        "$(skip_num_or0 "$(skip_kv_get "$_lr" total_danger_entries)")" \
        "$_trial" "$(json_escape "$_tmsg")"
}
skip_parse_check() { # SkipRuleCheck 参数... -> key=value；失败 return 1
    [ -f "$MODDIR/appmeta.dex" ] || return 1
    _app_process_bin="${ML_APP_PROCESS:-app_process}"
    command -v "$_app_process_bin" >/dev/null 2>&1 || return 1
    if command -v timeout >/dev/null 2>&1; then
        _out=$(ANDROID_ROOT=/system ANDROID_DATA=/data \
            ANDROID_STORAGE=/storage EXTERNAL_STORAGE=/sdcard \
            CLASSPATH="$MODDIR/appmeta.dex" timeout 10 "$_app_process_bin" \
            /system/bin mlmeta.SkipRuleCheck "$@" 2>/dev/null)
    else
        _out=$(ANDROID_ROOT=/system ANDROID_DATA=/data \
            ANDROID_STORAGE=/storage EXTERNAL_STORAGE=/sdcard \
            CLASSPATH="$MODDIR/appmeta.dex" "$_app_process_bin" \
            /system/bin mlmeta.SkipRuleCheck "$@" 2>/dev/null)
    fi
    [ "$(skip_kv_text_get "$_out" ok)" = "1" ] || return 1
    printf '%s\n' "$_out"
}
skip_target_slot() { # file -> builtin|custom（与导入落点一致）
    if [ "$(head -c 64 "$1" 2>/dev/null | tr -d ' \t\r\n' | cut -c1)" = "[" ] \
        || grep -q '"popup_rules"[[:space:]]*:' "$1" 2>/dev/null \
        || { grep -q '"keywords"[[:space:]]*:' "$1" 2>/dev/null \
             && ! grep -q '"format"[[:space:]]*:[[:space:]]*"mylove-skip-rules/1"' "$1" 2>/dev/null; }; then
        echo custom
    else
        echo builtin
    fi
}
skip_validate_candidate() { # file -> 0 合规；原因在 SKIP_RULES_ERR
    skip_rules_validate "$1" || return $?
    if [ -x "$ENGINE" ]; then
        _ec=$("$ENGINE" --check-skip-rules "$1" 2>/dev/null)
        case "$_ec" in bad:*) SKIP_RULES_ERR="${_ec#bad: }"; return 1 ;; esac
    fi
    return 0
}
skip_dedup_candidate() { # src dst：自有格式精确重复对象去重后校验，失败用原文件
    cp -f "$1" "$2" 2>/dev/null || return 1
    if grep -q '"mylove-skip-rules/1"' "$1" 2>/dev/null; then
        _dd="$2.dedup.$$"
        if skip_rules_dedup "$1" "$_dd" && [ -s "$_dd" ] && \
           skip_rules_validate "$_dd" >/dev/null 2>&1; then
            cp -f "$_dd" "$2" 2>/dev/null
        fi
        rm -f "$_dd"
    fi
    return 0
}
skip_atomic_copy() { # src dst
    mkdir -p "$(dirname "$2")" 2>/dev/null
    cp -f "$1" "$2.tmp.$$" 2>/dev/null && mv -f "$2.tmp.$$" "$2" 2>/dev/null || {
        rm -f "$2.tmp.$$"; return 1; }
    chmod 666 "$2" 2>/dev/null
    return 0
}
skip_sync_float_rules() {
    mkdir -p "$FLOAT_DIR" 2>/dev/null
    if [ -f "$DATA/skip_rules.json" ]; then
        cmp -s "$DATA/skip_rules.json" "$FLOAT_DIR/skip_rules.json" 2>/dev/null || \
            skip_atomic_copy "$DATA/skip_rules.json" "$FLOAT_DIR/skip_rules.json"
    else
        rm -f "$FLOAT_DIR/skip_rules.json" 2>/dev/null
    fi
    # 自定义规则以 DATA 为准同步到小应用目录；DATA 没有就清掉
    # 小应用目录残留，避免真加载报告与当前规则对不上。
    if [ -f "$DATA/custom_a11y_rules.json" ]; then
        cmp -s "$DATA/custom_a11y_rules.json" "$FLOAT_DIR/custom_a11y_rules.json" 2>/dev/null || \
            skip_atomic_copy "$DATA/custom_a11y_rules.json" "$FLOAT_DIR/custom_a11y_rules.json"
    else
        rm -f "$FLOAT_DIR/custom_a11y_rules.json" 2>/dev/null
    fi
}
skip_trial_abnormal() { # old_unique new_unique
    case "$2" in ''|*[!0-9-]*) return 1 ;; esac
    [ "$2" -eq 0 ] && return 0
    case "$1" in ''|*[!0-9-]*) return 1 ;; esac
    [ "$1" -ge 20 ] && [ $(( $2 * 2 )) -lt "$1" ]
}
skip_trial_write_result() { # status message old_unique new_unique
    printf 'status=%s\nmessage=%s\nold_unique=%s\nnew_unique=%s\ntime=%s\n' \
        "$1" "$2" "${3:-}" "${4:-}" "$(date +%s)" \
        > "$DATA/.skip_trial_result.tmp.$$" 2>/dev/null && \
        mv -f "$DATA/.skip_trial_result.tmp.$$" "$DATA/.skip_trial_result" 2>/dev/null
}
# 复核待确认的试加载：报告与候选文件指纹对上才判定；
# 异常则从 .prev 恢复旧规则且不拿坏文件覆盖好备份。
# 结果写 SKIP_TRIAL_STATUS / SKIP_TRIAL_MESSAGE。
skip_trial_recheck_internal() {
    SKIP_TRIAL_STATUS=$(skip_trial_status)
    SKIP_TRIAL_MESSAGE=$(skip_trial_message)
    [ -f "$DATA/.skip_trial_pending" ] || return 0
    _pf="$DATA/.skip_trial_pending"
    _cand_sha=$(skip_kv_get "$_pf" candidate_sha256)
    _old_present=$(skip_kv_get "$_pf" old_present)
    _old_sha=$(skip_kv_get "$_pf" old_sha256)
    _old_unique=$(skip_kv_get "$_pf" old_unique)
    _old_sig=$(skip_kv_get "$_pf" old_sig)
    _cur_sha=$(skip_file_sha "$DATA/skip_rules.json")
    if [ -n "$_cand_sha" ] && [ "$_cur_sha" != "$_cand_sha" ]; then
        rm -f "$_pf"
        SKIP_TRIAL_STATUS=stale
        SKIP_TRIAL_MESSAGE="跳过规则已被其它操作更换，旧试加载记录已作废"
        skip_trial_write_result stale "$SKIP_TRIAL_MESSAGE" "$_old_unique" ""
        return 0
    fi
    if [ "$(skip_load_state)" != "confirmed" ]; then
        SKIP_TRIAL_STATUS=pending
        SKIP_TRIAL_MESSAGE="新跳过规则已更新，真加载待确认（打开广告清理或稍后刷新界面会自动复核）"
        return 0
    fi
    _new_unique=$(skip_num_or0 "$(skip_kv_get "$FLOAT_DIR/skip_rules_load.txt" total_unique_entries)")
    if skip_trial_abnormal "$_old_unique" "$_new_unique"; then
        _restored=0
        if [ "$_old_present" = "1" ]; then
            if [ -f "$DATA/skip_rules.json.prev" ] && \
               { [ -z "$_old_sha" ] || [ "$(skip_file_sha "$DATA/skip_rules.json.prev")" = "$_old_sha" ]; }; then
                skip_atomic_copy "$DATA/skip_rules.json.prev" "$DATA/skip_rules.json" && _restored=1
            fi
        else
            rm -f "$DATA/skip_rules.json" 2>/dev/null; _restored=1
        fi
        if [ "$_restored" = "1" ]; then
            skip_sync_float_rules
            if [ -n "$_old_sig" ]; then
                printf '%s\n' "$_old_sig" > "$DATA/.skip_rules_sig" 2>/dev/null
            else
                rm -f "$DATA/.skip_rules_sig" 2>/dev/null
            fi
            rm -f "$_pf"
            SKIP_TRIAL_STATUS=rolled_back
            SKIP_TRIAL_MESSAGE="新跳过规则试加载异常（可执行条目从 ${_old_unique:-未知} 变成 $_new_unique），已自动退回旧规则"
            skip_trial_write_result rolled_back "$SKIP_TRIAL_MESSAGE" "$_old_unique" "$_new_unique"
        else
            SKIP_TRIAL_STATUS=pending
            SKIP_TRIAL_MESSAGE="新跳过规则试加载异常，但旧规则备份对不上，未自动退回，请重新同步规则"
        fi
        return 0
    fi
    rm -f "$_pf"
    SKIP_TRIAL_STATUS=confirmed
    SKIP_TRIAL_MESSAGE="新跳过规则真加载已确认（可执行条目 $_new_unique 条）"
    skip_trial_write_result confirmed "$SKIP_TRIAL_MESSAGE" "$_old_unique" "$_new_unique"
    return 0
}
cmd_recheck_skip_rules_trial() {
    ensure_defaults
    skip_trial_recheck_internal
    printf '{"ok":true,"trial_status":"%s","trial_message":"%s","load_state":"%s"}\n' \
        "$SKIP_TRIAL_STATUS" "$(json_escape "$SKIP_TRIAL_MESSAGE")" "$(skip_load_state)"
}
skip_stats_json_from_kv() { # text prefix -> JSON 片段
    _txt="$1"; _pre="$2"
    printf '"objects":%s,"accepted_objects":%s,"rejected_objects":%s,"entries":%s,"accepted_entries":%s,"unique_entries":%s,"rejected_entries":%s,"duplicates":%s,"danger_entries":%s,"reasons":"%s"' \
        "$(skip_num_or0 "$(skip_kv_text_get "$_txt" "${_pre}_objects")")" \
        "$(skip_num_or0 "$(skip_kv_text_get "$_txt" "${_pre}_accepted_objects")")" \
        "$(skip_num_or0 "$(skip_kv_text_get "$_txt" "${_pre}_rejected_objects")")" \
        "$(skip_num_or0 "$(skip_kv_text_get "$_txt" "${_pre}_entries")")" \
        "$(skip_num_or0 "$(skip_kv_text_get "$_txt" "${_pre}_accepted_entries")")" \
        "$(skip_num_or0 "$(skip_kv_text_get "$_txt" "${_pre}_unique_entries")")" \
        "$(skip_num_or0 "$(skip_kv_text_get "$_txt" "${_pre}_rejected_entries")")" \
        "$(skip_num_or0 "$(skip_kv_text_get "$_txt" "${_pre}_duplicates")")" \
        "$(skip_num_or0 "$(skip_kv_text_get "$_txt" "${_pre}_danger_entries")")" \
        "$(json_escape "$(skip_kv_text_get "$_txt" "${_pre}_reasons")")"
}
cmd_preview_skip_rules() { # b64(json)：只预览不替换，确认导入时核对指纹
    ensure_defaults
    tmp="$DATA/.skip_rules_preview.$$"; rm -f "$tmp" "$tmp.parse"
    if ! decode_limited "$1" "$tmp"; then
        rm -f "$tmp"; printf '{"ok":false,"error":"导入文件过大（上限 64KB）或解码失败"}\n'; return 1
    fi
    _sz=$(wc -c < "$tmp" 2>/dev/null | tr -d ' ')
    case "$_sz" in ''|*[!0-9]*|0) rm -f "$tmp"; echo '{"ok":false,"error":"导入文件为空，未导入"}'; return 1 ;; esac
    if [ "$_sz" -gt 65536 ]; then
        rm -f "$tmp"; echo '{"ok":false,"error":"导入文件超过 64KB 上限，未导入"}'; return 1
    fi
    _target=$(skip_target_slot "$tmp")
    if ! skip_validate_candidate "$tmp"; then
        _verr="$SKIP_RULES_ERR"; rm -f "$tmp"
        printf '{"ok":false,"error":"规则文件不合规（%s），未导入，当前规则不变"}\n' "$(json_escape "${_verr:-格式不对}")"
        return 1
    fi
    # 内置格式导入时会精确去重，预览按去重后口径算，与真加载一致
    if [ "$_target" = "builtin" ]; then
        skip_dedup_candidate "$tmp" "$tmp.parse" || cp -f "$tmp" "$tmp.parse" 2>/dev/null
        _other="$DATA/custom_a11y_rules.json"
    else
        cp -f "$tmp" "$tmp.parse" 2>/dev/null
        _other="$DATA/skip_rules.json"
    fi
    [ -f "$_other" ] || _other="-"
    _stats=$(skip_parse_check preview "$_target" "$tmp.parse" "$_other")
    if [ $? -ne 0 ] || [ -z "$_stats" ]; then
        rm -f "$tmp" "$tmp.parse"
        echo '{"ok":false,"error":"规则预览失败（本机校验程序不可用），未导入，当前规则不变"}'
        return 1
    fi
    _sha=$(skip_file_sha "$tmp")
    printf 'sha256=%s\ntarget=%s\ntime=%s\n' "$_sha" "$_target" "$(date +%s)" \
        > "$DATA/.skip_preview.tmp.$$" 2>/dev/null && \
        mv -f "$DATA/.skip_preview.tmp.$$" "$DATA/.skip_preview" 2>/dev/null
    rm -f "$tmp" "$tmp.parse"
    printf '{"ok":true,"preview":true,"target":"%s","candidate_sha256":"%s","version":"%s",%s,"total_unique_entries":%s,"total_rejected_entries":%s,"total_duplicates":%s,"total_danger_entries":%s}\n' \
        "$_target" "$_sha" \
        "$(json_escape "$(skip_kv_text_get "$_stats" candidate_version)")" \
        "$(skip_stats_json_from_kv "$_stats" candidate)" \
        "$(skip_num_or0 "$(skip_kv_text_get "$_stats" total_unique_entries)")" \
        "$(skip_num_or0 "$(skip_kv_text_get "$_stats" total_rejected_entries)")" \
        "$(skip_num_or0 "$(skip_kv_text_get "$_stats" total_duplicates)")" \
        "$(skip_num_or0 "$(skip_kv_text_get "$_stats" total_danger_entries)")"
}
cmd_cancel_preview_skip_rules() {
    rm -f "$DATA/.skip_preview" 2>/dev/null
    echo '{"ok":true,"cancelled":true}'
}
cmd_skip_rules_info() {
    ensure_defaults
    meta=$(skip_rules_meta)
    _si_valid=true
    if [ -f "$DATA/skip_rules.json" ]; then
        skip_rules_validate "$DATA/skip_rules.json" >/dev/null 2>&1 || _si_valid=false
    fi
    _si_cnt=$(skip_rules_count "$DATA/skip_rules.json")
    _si_err=$(head -n 1 "$FLOAT_DIR/skip_rules_error.txt" 2>/dev/null | cut -c1-200)
    printf '{"ok":true,"version":"%s","hits":%s,"rules":%s,"count":%s,"custom":%s,"valid":%s,"url":"%s","rule_error":"%s","sync_with_dns":%s,%s}\n' \
        "${meta%%|*}" "${meta##*|}" "$_si_cnt" "$_si_cnt" \
        "$([ -f "$DATA/custom_a11y_rules.json" ] && echo true || echo false)" \
        "$_si_valid" "$(json_escape "$(cfg_get skip_rules_url "")")" "$(json_escape "$_si_err")" "$(cfg_bool skip_rules_sync 1)" \
        "$(skip_load_json_fields full)"
}
cmd_update_skip_rules() { # [url] 自动修复：同版同内容不动、同版内容变自动换、本地坏自动重拉、服务器更低不降级
    ensure_defaults
    force=0
    if [ "${1:-}" = "force" ]; then url="$(cfg_get skip_rules_url "")"
    else url="${1:-$(cfg_get skip_rules_url "")}"; fi
    url=$(printf '%s' "$url" | tr -d '\r\n' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
    want="${2:-}"
    if [ -z "$url" ]; then
        echo '{"ok":false,"error":"规则库地址是空的（默认地址已被删掉）：在「规则库地址」填入 https:// 地址（自动保存）再更新；留空就继续用内置离线规则"}'
        return 1
    fi
    case "$url" in
        https://*) ;;
        http://*) echo '{"ok":false,"error":"规则更新只允许 https:// 地址（http 明文源可被中间人替换，已默认拒绝）"}'; return 1 ;;
        *) echo '{"ok":false,"error":"规则库地址必须以 https:// 开头"}'; return 1 ;;
    esac
    case "$url" in *[[:space:]]*|*\"*|*\'*|*\\*) echo '{"ok":false,"error":"规则库地址含有非法字符，已拒绝"}'; return 1 ;; esac
    tmp="$DATA/.skip_rules_dl.$$"; rm -f "$tmp" "$tmp.sha" "$tmp.sig"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --max-time 30 --max-filesize 65537 -o "$tmp" "$url" 2>/dev/null || { rm -f "$tmp"; echo '{"ok":false,"error":"下载规则文件失败（源不可达/超时/超过 64KB），已保留旧规则"}'; return 1; }
    elif command -v wget >/dev/null 2>&1; then
        wget -q -T 30 -O "$tmp" "$url" 2>/dev/null || { rm -f "$tmp"; echo '{"ok":false,"error":"下载规则文件失败（源不可达/超时），已保留旧规则"}'; return 1; }
    else echo '{"ok":false,"error":"本机无 curl/wget，无法下载，已保留旧规则"}'; return 1; fi
    if [ -z "$want" ]; then
        if command -v curl >/dev/null 2>&1; then
            curl -fsSL --max-time 15 --max-filesize 4096 -o "$tmp.sha" "$url.sha256" 2>/dev/null
        elif command -v wget >/dev/null 2>&1; then
            wget -q -T 15 -O "$tmp.sha" "$url.sha256" 2>/dev/null
        fi
        want=$(awk 'NR==1{print $1}' "$tmp.sha" 2>/dev/null)
    fi
    case "$want" in ''|*[!0-9a-fA-F]*) rm -f "$tmp" "$tmp.sha"; echo '{"ok":false,"error":"拿不到 .sha256 校验值（源需同目录提供「规则文件.sha256」），已保留旧规则"}'; return 1 ;; esac
    got=""
    if command -v sha256sum >/dev/null 2>&1; then got=$(sha256sum "$tmp" 2>/dev/null | awk '{print $1}'); fi
    if [ -z "$got" ] || [ "$(printf '%s' "$got" | tr 'A-F' 'a-f')" != "$(printf '%s' "$want" | tr 'A-F' 'a-f')" ]; then
        rm -f "$tmp" "$tmp.sha"; echo '{"ok":false,"error":"sha256 校验不通过（文件与 .sha256 不符），已保留旧规则"}'; return 1
    fi
    # Ed25519 验签（引擎内置公钥）：签名不对拒绝，保留旧规则
    if command -v curl >/dev/null 2>&1; then curl -fsSL --max-time 15 --max-filesize 2048 -o "$tmp.sig" "$url.sig" 2>/dev/null
    elif command -v wget >/dev/null 2>&1; then wget -q -T 15 -O "$tmp.sig" "$url.sig" 2>/dev/null; fi
    if [ ! -s "$tmp.sig" ] || ! "$ENGINE" --verify-manifest "$tmp" "$tmp.sig" >/dev/null 2>&1; then
        rm -f "$tmp" "$tmp.sha" "$tmp.sig"; echo '{"ok":false,"error":"规则签名校验不通过（缺 .sig 或 Ed25519 验签失败），已保留旧规则"}'; return 1
    fi
    # v3.50 自动修复（删强制按钮）：版本/内容/签名/本地健康一起判。
    # 更高更新；同版同内容且本地健康不动；同版内容变自动替换；
    # 本地缺失/损坏/真加载异常自动重拉；服务器更低拒绝不降级，
    # 本地损坏时下限取最后成功版本与包内版本较高者。
    newver=$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$tmp" 2>/dev/null | head -n 1)
    oldver=$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$DATA/skip_rules.json" 2>/dev/null | head -n 1)
    newsig=$(sha256sum "$tmp.sig" 2>/dev/null | awk '{print $1}')
    oldsig=$(cat "$DATA/.skip_rules_sig" 2>/dev/null)
    _new_sha=$(skip_file_sha "$tmp"); _old_sha_now=$(skip_file_sha "$DATA/skip_rules.json")
    _local_healthy=1
    if [ ! -s "$DATA/skip_rules.json" ]; then _local_healthy=0
    elif ! skip_rules_validate "$DATA/skip_rules.json"; then _local_healthy=0
    elif [ "$(skip_load_state)" = "stale" ]; then _local_healthy=0
    elif [ -f "$DATA/.skip_trial_pending" ] && grep -q 'rolled_back\|rejected' "$DATA/.skip_trial_result" 2>/dev/null; then _local_healthy=0; fi
    _floor_ver="$oldver"
    _last_good_ver=$(skip_kv_get "$DATA/.skip_rules_last_good" version 2>/dev/null)
    _builtin_ver=$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$MODDIR/skip_rules.json" 2>/dev/null | head -n 1)
    for _cand_ver in "$_last_good_ver" "$_builtin_ver"; do
        if [ -n "$_cand_ver" ] && { [ -z "$_floor_ver" ] || [ "$(printf '%s\n%s\n' "$_floor_ver" "$_cand_ver" | sort -V | tail -n 1)" = "$_cand_ver" ]; }; then
            _floor_ver="$_cand_ver"
        fi
    done
    _repaired=false; _unchanged=false
    if [ -n "$newver" ] && [ -n "$_floor_ver" ] && [ "$newver" != "$_floor_ver" ] && \
       [ "$(printf '%s\n%s\n' "$_floor_ver" "$newver" | sort -V | tail -n 1)" != "$newver" ]; then
        rm -f "$tmp" "$tmp.sha" "$tmp.sig"
        echo '{"ok":false,"error":"服务器跳过规则版本比本地更低，已拒绝降级并保留本地规则"}'; return 1
    fi
    if [ "$_local_healthy" = "1" ] && [ -n "$_old_sha_now" ] && [ "$_new_sha" = "$_old_sha_now" ]; then
        rm -f "$tmp" "$tmp.sha" "$tmp.sig"
        _info=$(cmd_skip_rules_info)
        printf '%s,"added":0,"removed":0,"custom_kept":%s,"unchanged":true,"repaired":false}\n' \
            "${_info%\}}" "$(custom_kept_count)"
        return 0
    fi
    [ "$_local_healthy" = "0" ] && _repaired=true
    if skip_rules_validate "$tmp"; then
        _old_words="$DATA/.skip_old_words.$$"; _new_words="$DATA/.skip_new_words.$$"
        skip_rule_words "$DATA/skip_rules.json" > "$_old_words" 2>/dev/null
        skip_rule_words "$tmp" > "$_new_words" 2>/dev/null
        _s_add=$(comm -13 "$_old_words" "$_new_words" 2>/dev/null | wc -l | tr -d ' ')
        _s_rm=$(comm -23 "$_old_words" "$_new_words" 2>/dev/null | wc -l | tr -d ' ')
        rm -f "$_old_words" "$_new_words"
        case "$_s_add" in ''|*[!0-9]*) _s_add=0 ;; esac
        case "$_s_rm" in ''|*[!0-9]*) _s_rm=0 ;; esac
        # v3.49 更新试加载预检：共享解析器语义统计与真加载同口径。
        # 新版可执行为 0，或旧版不少于 20 且新版少于旧版一半，
        # 判定异常不替换；预检程序不可用不阻断，替换后报告复核。
        _trial_old_present=0; [ -f "$DATA/skip_rules.json" ] && _trial_old_present=1
        _trial_old_sha=$(skip_file_sha "$DATA/skip_rules.json")
        _trial_old_sig="$oldsig"
        _trial_old_unique=-1; _trial_new_unique=-1
        skip_dedup_candidate "$tmp" "$tmp.parse" || cp -f "$tmp" "$tmp.parse" 2>/dev/null
        _old_builtin="$DATA/skip_rules.json"; [ -f "$_old_builtin" ] || _old_builtin="-"
        _custom_file="$DATA/custom_a11y_rules.json"; [ -f "$_custom_file" ] || _custom_file="-"
        _old_stats=$(skip_parse_check combined "$_old_builtin" "$_custom_file")
        if [ $? -eq 0 ] && [ -n "$_old_stats" ]; then
            _trial_old_unique=$(skip_num_or0 "$(skip_kv_text_get "$_old_stats" total_unique_entries)")
        elif [ "$(skip_load_state)" = "confirmed" ]; then
            _trial_old_unique=$(skip_num_or0 "$(skip_kv_get "$FLOAT_DIR/skip_rules_load.txt" total_unique_entries)")
        fi
        _new_stats=$(skip_parse_check preview builtin "$tmp.parse" "$_custom_file")
        if [ $? -eq 0 ] && [ -n "$_new_stats" ]; then
            _trial_new_unique=$(skip_num_or0 "$(skip_kv_text_get "$_new_stats" total_unique_entries)")
        fi
        rm -f "$tmp.parse"
        if [ "$_trial_new_unique" -ge 0 ] && \
           skip_trial_abnormal "$_trial_old_unique" "$_trial_new_unique"; then
            _trial_msg="新跳过规则试加载异常（可执行条目从 $_trial_old_unique 变成 $_trial_new_unique），已保留旧规则，没有替换"
            skip_trial_write_result rejected "$_trial_msg" "$_trial_old_unique" "$_trial_new_unique"
            rm -f "$tmp" "$tmp.sha" "$tmp.sig"
            printf '{"ok":false,"error":"%s","trial_status":"rolled_back","trial_message":"%s"}\n' \
                "$(json_escape "$_trial_msg")" "$(json_escape "$_trial_msg")"
            return 1
        fi
        if skip_rules_install_file "$tmp"; then
            printf '%s\n' "$newsig" > "$DATA/.skip_rules_sig" 2>/dev/null
            rm -f "$tmp" "$tmp.sha" "$tmp.sig"
            # v3.49 替换后试加载复核：核对真加载报告与候选指纹，
            # 异常自动退回 .prev；无障碍未开/报告未到只记待确认。
            _trial_cand_sha=$(skip_file_sha "$DATA/skip_rules.json")
            printf 'candidate_sha256=%s\nold_present=%s\nold_sha256=%s\nold_unique=%s\nnew_unique=%s\nold_sig=%s\nversion=%s\ntime=%s\nmessage=%s\n' \
                "$_trial_cand_sha" "$_trial_old_present" "$_trial_old_sha" \
                "$_trial_old_unique" "$_trial_new_unique" "$_trial_old_sig" \
                "$newver" "$(date +%s)" \
                "新跳过规则已更新，真加载待确认（打开广告清理或稍后刷新界面会自动复核）" \
                > "$DATA/.skip_trial_pending.tmp.$$" 2>/dev/null && \
                mv -f "$DATA/.skip_trial_pending.tmp.$$" "$DATA/.skip_trial_pending" 2>/dev/null
            if [ "$(a11y_running)" = "true" ]; then
                _trial_wait="${ML_SKIP_TRIAL_WAIT_SEC:-7}"
                case "$_trial_wait" in ''|*[!0-9]*) _trial_wait=7 ;; esac
                [ "$_trial_wait" -gt 15 ] && _trial_wait=15
                _trial_i=0
                while [ "$_trial_i" -lt "$_trial_wait" ]; do
                    skip_trial_recheck_internal
                    [ "$SKIP_TRIAL_STATUS" != "pending" ] && break
                    sleep 1; _trial_i=$(( _trial_i + 1 ))
                done
                if [ "$SKIP_TRIAL_STATUS" = "pending" ]; then
                    skip_trial_recheck_internal
                fi
                if [ "$SKIP_TRIAL_STATUS" = "rolled_back" ]; then
                    printf '{"ok":false,"error":"%s","trial_status":"rolled_back","trial_message":"%s"}\n' \
                        "$(json_escape "$SKIP_TRIAL_MESSAGE")" "$(json_escape "$SKIP_TRIAL_MESSAGE")"
                    return 1
                fi
            fi
            _info=$(cmd_skip_rules_info)
            printf 'version=%s\nsha256=%s\nsig=%s\ntime=%s\n' "$newver" \
                "$(skip_file_sha "$DATA/skip_rules.json")" "$newsig" "$(date +%s)" \
                > "$DATA/.skip_rules_last_good.tmp.$$" 2>/dev/null && \
                mv -f "$DATA/.skip_rules_last_good.tmp.$$" "$DATA/.skip_rules_last_good" 2>/dev/null
            printf '%s,"added":%s,"removed":%s,"custom_kept":%s,"unchanged":false,"repaired":%s}\n' \
                "${_info%\}}" "$_s_add" "$_s_rm" "$(custom_kept_count)" "$_repaired"
        else
            rm -f "$tmp" "$tmp.sha" "$tmp.sig"; printf '{"ok":false,"error":"规则落盘失败（%s），已保留旧规则"}\n' "$SKIP_RULES_ERR"; return 1
        fi
    else
        _verr="$SKIP_RULES_ERR"
        rm -f "$tmp" "$tmp.sha" "$tmp.sig"
        printf '{"ok":false,"error":"规则文件不合规（%s），已拒绝并保留旧规则"}\n' "$_verr"; return 1
    fi
}
cmd_set_skip_rules_url() { # b64(url)：规则库地址（默认已填，可删可换；https 或留空=只用内置）
    ensure_defaults
    tmp="$DATA/.srurl.$$"
    if ! decode_limited "$1" "$tmp"; then rm -f "$tmp"; echo '{"ok":false,"error":"地址过长或解码失败"}'; return 1; fi
    val=$(tr -d '\r\n' < "$tmp" 2>/dev/null | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
    rm -f "$tmp"
    case "$val" in
        '') ;;
        https://*) ;;
        http://*) echo '{"ok":false,"error":"只接受 https:// 地址；http 明文源默认拒绝"}'; return 1 ;;
        *) echo '{"ok":false,"error":"地址必须以 https:// 开头；留空表示停用在线更新、只用内置离线规则"}'; return 1 ;;
    esac
    [ "${#val}" -gt 512 ] && { echo '{"ok":false,"error":"地址过长（上限 512 字节）"}'; return 1; }
    case "$val" in *[[:space:]]*|*\"*|*\'*) echo '{"ok":false,"error":"地址含有空白或引号，已拒绝"}'; return 1 ;; esac
    cfg_set skip_rules_url "$val"
    # v3.47 记用户选择：删空/换地址后默认地址不再自动填回
    cfg_set skip_rules_url_default_v347 1
    if [ "$(cfg_get skip_rules_url "")" = "$val" ]; then
        if [ -n "$val" ]; then printf '{"ok":true,"set":true}\n'; else printf '{"ok":true,"set":false}\n'; fi
    else
        echo '{"ok":false,"error":"写入 config.conf 失败"}'; return 1
    fi
}
cmd_import_skip_rules() { # b64(json) [candidate_sha256]
    # v3.49 手动导入先预览后确认：没有预览标记、指纹/落点对不上
    # 或预览过期，一律不导入，当前规则完全不变。
    ensure_defaults
    tmp="$DATA/.skip_rules_import.$$"; rm -f "$tmp"
    if ! decode_limited "$1" "$tmp"; then
        rm -f "$tmp"; printf '{"ok":false,"error":"导入文件过大（上限 64KB）或解码失败"}\n'; return 1
    fi
    _sz=$(wc -c < "$tmp" 2>/dev/null | tr -d ' ')
    case "$_sz" in ''|*[!0-9]*|0) rm -f "$tmp"; echo '{"ok":false,"error":"导入文件为空，未导入"}'; return 1 ;; esac
    if [ "$_sz" -gt 65536 ]; then
        rm -f "$tmp"; echo '{"ok":false,"error":"导入文件超过 64KB 上限，未导入"}'; return 1
    fi
    _target=$(skip_target_slot "$tmp")
    _sha=$(skip_file_sha "$tmp")
    _want_sha="${2:-}"
    _mark_sha=$(skip_kv_get "$DATA/.skip_preview" sha256)
    _mark_target=$(skip_kv_get "$DATA/.skip_preview" target)
    _mark_time=$(skip_kv_get "$DATA/.skip_preview" time)
    case "$_mark_time" in ''|*[!0-9]*) _mark_time=0 ;; esac
    if [ -z "$_sha" ] || [ "$_mark_sha" != "$_sha" ] || \
       [ "$_mark_target" != "$_target" ] || \
       { [ -n "$_want_sha" ] && [ "$_want_sha" != "$_sha" ]; } || \
       [ $(( $(date +%s) - _mark_time )) -gt 600 ]; then
        rm -f "$tmp"
        echo '{"ok":false,"error":"请先预览这个规则文件，确认后再导入；当前规则不变"}'
        return 1
    fi
    if ! skip_validate_candidate "$tmp"; then
        _verr="$SKIP_RULES_ERR"; rm -f "$tmp"
        printf '{"ok":false,"error":"规则文件不合规（%s），未导入，当前规则不变"}\n' "$(json_escape "${_verr:-格式不对}")"
        return 1
    fi
    if [ "$_target" = "custom" ]; then
        # 自定义格式落 custom_a11y_rules.json，留 .prev 备份，
        # 原子替换并同步小应用目录；内置规则不动。
        if [ -f "$DATA/custom_a11y_rules.json" ]; then
            cp -f "$DATA/custom_a11y_rules.json" "$DATA/custom_a11y_rules.json.prev" 2>/dev/null
        fi
        if ! skip_atomic_copy "$tmp" "$DATA/custom_a11y_rules.json"; then
            rm -f "$tmp"; echo '{"ok":false,"error":"自定义规则导入失败，当前规则不变"}'; return 1
        fi
        skip_sync_float_rules
    else
        if ! skip_rules_install_file "$tmp"; then
            rm -f "$tmp"; echo '{"ok":false,"error":"规则文件安装失败，当前规则不变"}'; return 1
        fi
        rm -f "$DATA/.skip_rules_sig" 2>/dev/null
    fi
    rm -f "$tmp" "$DATA/.skip_preview"
    info=$(cmd_skip_rules_info)
    printf '%s\n' "$info" | sed "s/}$/,\"imported_target\":\"$_target\"}/"
}
version_linkage() { # 输出 ok|bad:原因；版本号全联动：prop/adclean/engine（customize 装完被管理器删，存在才比对）
    _vp=$(grep -E '^version=' "$MODDIR/module.prop" 2>/dev/null | head -n1 | cut -d= -f2 | tr -d '\r ')
    _vc=$(grep -E '^versionCode=' "$MODDIR/module.prop" 2>/dev/null | head -n1 | cut -d= -f2 | tr -d '\r ')
    case "$_vp" in v[0-9]*) ;; *) echo "bad:module.prop版本号异常"; return;; esac
    case "$_vc" in ''|*[!0-9]*) echo "bad:versionCode异常"; return;; esac
    if [ -f "$MODDIR/customize.sh" ]; then
        grep -q "My Love 去广告 $_vp" "$MODDIR/customize.sh" 2>/dev/null || { echo "bad:customize版本与prop不一致"; return; }
    fi
    _av=$(tr -d ' \r\n' < "$MODDIR/adclean.version" 2>/dev/null)
    case "$_av" in ''|*[!0-9]*) echo "bad:adclean.version异常"; return;; esac
    # v3.39 单一来源：adclean.version 必须等于模块 versionCode 推导值
    [ "$_av" = "$((_vc + 277))" ] || { echo "bad:adclean.version=$_av与模块versionCode=$_vc推导不一致"; return; }
    # 实际读已装 APK 的 versionCode 比对（装了旧版/异版如实报，不静默）
    if command -v pm >/dev/null 2>&1; then
        _iv=$(pm list packages --show-versioncode "$A11Y_PKG" 2>/dev/null | sed -n 's/.*versionCode:\([0-9]*\).*/\1/p' | head -n 1)
        case "$_iv" in ''|*[!0-9]*) ;; *)
            [ "$_iv" = "$_av" ] || { echo "bad:已装小应用versionCode=$_iv与包内$_av不一致"; return; } ;; esac
    fi
    if [ -x "$ENGINE" ]; then
        _ev=$("$ENGINE" --version 2>/dev/null | awk '{print $2}')
        [ -n "$_ev" ] && [ "v$_ev" != "$_vp" ] && { echo "bad:引擎版本$_ev与模块$_vp不一致"; return; }
    fi
    _rv=$(running_engine_version)
    [ -n "$_rv" ] && [ "v$_rv" != "$_vp" ] && { echo "bad:运行中引擎版本$_rv与模块$_vp不一致"; return; }
    echo "ok"
}

cmd_diag() { cmd_diag_impl lite; }
cmd_diag_full() { cmd_diag_impl full; }
# v3.42 诊断真修拆分：v3.41 收紧后单行仍约52KB，真机桥仍截断
# 成非法 JSON。现 diag 只回小字段（<8KB），日志/节点树大字段
# 改 diag-part 逐个取（每包 <9KB），WebUI 分段拼回；上传走
# 内部 full 版不经桥，内容不减。
cmd_diag_part() {
    # v3.44 诊断真修：v3.42 拆分后单包仍有数 KB，真机桥
    # 仍截断成坏 JSON。现每包压到约 1.4KB 内：字段分组
    # diag_meta/diag_a11y/diag_rules 逐包取，日志文件每包
    # 只带尾部 1024 字节；上传走内部 full 版内容不减。
    case "$1" in
        diag_meta|diag_a11y|diag_rules)
            cmd_diag_impl "$1"; return ;;
    esac
    _f=""; _cap=1024
    case "$1" in
        service_log) _f="$DATA/service.log" ;;
        engine_log) _f="$DATA/engine.log" ;;
        meta_log) _f="$DATA/meta.log" ;;
        last_exit) _f="$DATA/engine.exit" ;;
        float_log) _f="$FLOAT_DIR/a11y_clicks.txt" ;;
        splash_tree) _f="$FLOAT_DIR/splash_tree.txt" ;;
        browser_tree) _f="$FLOAT_DIR/browser_tree.txt" ;;
        browser_windows) _f="$FLOAT_DIR/browser_windows.txt" ;;
        splash_snapshot) _f="$DATA/splash_snapshot.txt" ;;
        *) echo '{"ok":false,"error":"unknown diag part"}'; return 1 ;;
    esac
    _b=""; _total=0
    if [ -f "$_f" ]; then
        _total=$(wc -c < "$_f" 2>/dev/null | tr -d ' '); case "$_total" in ''|*[!0-9]*) _total=0 ;; esac
        # v3.62 截断残片根治：tail -c从行中间切会出「导不一致」
        # 这类残行，超限时丢掉第一行残片只留完整行。
        if [ "$_total" -gt "$_cap" ]; then
            _b=$(tail -c "$_cap" "$_f" 2>/dev/null | sed '1d' | base64 | tr -d '\n')
        else
            _b=$(tail -c "$_cap" "$_f" 2>/dev/null | base64 | tr -d '\n')
        fi
    fi
    _trunc=false; [ "$_total" -gt "$_cap" ] && _trunc=true
    _ret="$_total"; [ "$_ret" -gt "$_cap" ] && _ret="$_cap"
    _mtime=0; [ -f "$_f" ] && _mtime=$(stat -c %Y "$_f" 2>/dev/null || echo 0)
    case "$_mtime" in ''|*[!0-9]*) _mtime=0 ;; esac
    printf '{"ok":true,"part":"%s","data_b64":"%s","total_bytes":%s,"returned_bytes":%s,"truncated":%s,"mtime":%s}\n' "$1" "$_b" "$_total" "$_ret" "$_trunc" "$_mtime"
}
cmd_diag_impl() {
    _diag_mode="${1:-lite}"
    # v1.5 诊断区数据源：自启/引擎/meta 日志尾部 + 关键状态，
    # Young 截图即可定位自启与图标问题，不用再盲试。
    ensure_defaults
    tail_b64() {
        if [ "$_diag_mode" != "full" ]; then printf ''; return; fi
        if [ -f "$1" ]; then tail -c 2048 "$1" 2>/dev/null | base64 | tr -d '\n'
        else printf ''; fi
    }
    big_b64() { # $1=文件 $2=上限；lite 模式不带大字段
        if [ "$_diag_mode" != "full" ]; then printf ''; return; fi
        cat "$1" 2>/dev/null | tail -c "$2" | base64 | tr -d '\n'
    }
    pid=$(daemon_pid)
    icons_count=0
    if [ -d "$META_DIR/icons" ]; then
        icons_count=$(ls "$META_DIR/icons" 2>/dev/null | grep -c '\.png$')
        case "$icons_count" in ''|*[!0-9]*) icons_count=0 ;; esac
    fi
    meta_lines=0
    if [ -f "$META_DIR/apps_meta.tsv" ]; then
        meta_lines=$(grep -c . "$META_DIR/apps_meta.tsv" 2>/dev/null)
        case "$meta_lines" in ''|*[!0-9]*) meta_lines=0 ;; esac
    fi
    boot_completed=$(getprop sys.boot_completed 2>/dev/null | tr -d '\r\n')
    tools=""
    for t in curl wget busybox flock setsid timeout iptables ip6tables app_process getprop; do
        if command -v "$t" >/dev/null 2>&1; then tools="$tools $t=有"
        else tools="$tools $t=无"; fi
    done
    ready_ok=false
    if [ -n "$pid" ] && [ -f "$DATA/daemon.ready" ]; then
        rpid=$(cat "$DATA/daemon.ready" 2>/dev/null | tr -d ' \r\n')
        [ "$rpid" = "$pid" ] && ready_ok=true
    fi
    case "$boot_completed" in 0|1) ;; *) boot_completed="?" ;; esac
    version=$(grep -E '^version=' "$MODDIR/module.prop" 2>/dev/null | head -n 1 | cut -d= -f2- | tr -d '\r')
    version=$(trim "$version")
    echo "$version" | grep -Eq '^v[0-9]+(\.[0-9]+)*$' || version="unknown"
    # v3.25 诊断带广告清理小应用已装版本与包内应装版本对比，
    # 真机一眼分清小应用到底升级了没有
    adclean_vc=0; adclean_want=0
    if command -v pm >/dev/null 2>&1; then
        adclean_vc=$(pm list packages --show-versioncode "$A11Y_PKG" 2>/dev/null \
            | sed -n 's/.*versionCode:\([0-9]*\).*/\1/p' | head -n 1)
        case "$adclean_vc" in ''|*[!0-9]*) adclean_vc=0 ;; esac
    fi
    adclean_want=$(cat "$MODDIR/adclean.version" 2>/dev/null | tr -d ' \r\n')
    case "$adclean_want" in ''|*[!0-9]*) adclean_want=0 ;; esac
    wpid_now=$(watchdog_pid)
    restarts=$(cat "$DATA/.engine_restarts" 2>/dev/null | tr -d ' \r\n')
    case "$restarts" in ''|*[!0-9]*) restarts=0 ;; esac
    a11y_clean_now=$(cfg_bool a11y_clean 0)
    a11y_speed_cfg=$(cfg_enum a11y_speed 2 0 1 2)
    a11y_speed_now=$(a11y_speed_effective)
    skip_meta=$(skip_rules_meta); skip_ver="${skip_meta%%|*}"; skip_hits="${skip_meta##*|}"
    a11y_has_browser_now=$(a11y_apps_has_browser)
    # v3.33 修订：诊断补浏览器节点树/多窗口落盘摘要（browser_tree.txt /
    # browser_windows.txt 由小应用落盘），页面与诊断导出可见
    diag_browser_listed="$a11y_has_browser_now"
    diag_browser_scan=$(head -n 1 "$FLOAT_DIR/browser_tree.txt" 2>/dev/null | tr -d '\r' | cut -c1-300)
    diag_splash_scan=$(head -n 1 "$FLOAT_DIR/splash_scan.txt" 2>/dev/null | tr -d '\r' | cut -c1-400)
    diag_splash_timeline=$(tail -n 12 "$FLOAT_DIR/splash_timeline.txt" 2>/dev/null | tr -d '\r' | cut -c1-3000)
    diag_browser_tree_ok=false; [ -f "$FLOAT_DIR/browser_tree.txt" ] && diag_browser_tree_ok=true
    diag_browser_windows_ok=false; [ -f "$FLOAT_DIR/browser_windows.txt" ] && diag_browser_windows_ok=true
    # v3.34 诊断折进：被拦域名 Top8（流量日志开着时按最近 256KB 日志统计，
    # 日志关着时用引擎 runtime.state 的 top5）与漏网候选（日志里 ALLOW 过、
    # 但域名带广告特征又不在自定义黑白名单的域名，最多 8 个）。
    # 纯本地统计，不外传；上传问题时下面会剥离这两个字段。
    diag_block_top=""; diag_leak=""
    if [ -f "$DATA/dns.log" ] && [ "$(cfg_bool log 0)" = "1" ]; then
        diag_block_top=$(tail -c 262144 "$DATA/dns.log" 2>/dev/null | awk '
            $2=="BLOCK" && $1 ~ /^[0-9]+$/ {
                d=tolower($3); sub(/\.$/,"",d)
                if (d !~ /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/) next
                c[d]++
            }
            END { n=0; for (d in c) { n++; dd[n]=d; cc[n]=c[d] }
                  for (i=1;i<=n;i++) for (j=i+1;j<=n;j++)
                    if (cc[j]>cc[i] || (cc[j]==cc[i] && dd[j]<dd[i])) {
                      t=dd[i]; dd[i]=dd[j]; dd[j]=t; t=cc[i]; cc[i]=cc[j]; cc[j]=t }
                  out=""; for (i=1;i<=n && i<=8;i++) out=out (i>1?",":"") dd[i] ":" cc[i]
                  print out }')
        leak_cr="$DATA/custom_rules.txt"; [ -f "$leak_cr" ] || leak_cr="/dev/null"
        diag_leak=$(tail -c 262144 "$DATA/dns.log" 2>/dev/null | awk '
            FILENAME==ARGV[1] {
                line=tolower($0); sub(/^[[:space:]]+/,"",line)
                if (line ~ /^@@/) { d=line; sub(/^@@(\|\|)?/,"",d); sub(/\^.*$/,"",d); sub(/\$.*$/,"",d); white[d]=1 }
                else if (line ~ /^(\|\|)?[a-z0-9]/) { d=line; sub(/^\|\|/,"",d); sub(/\^.*$/,"",d); sub(/\$.*$/,"",d); sub(/[[:space:]].*$/,"",d); black[d]=1 }
                next
            }
            $2=="ALLOW" && $1 ~ /^[0-9]+$/ {
                d=tolower($3); sub(/\.$/,"",d)
                if (d !~ /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/) next
                s=d; skip=0
                while (1) {
                    if ((s in white) || (s in black)) { skip=1; break }
                    pos=index(s,"."); if (!pos) break; s=substr(s,pos+1)
                }
                if (skip) next
                if (d ~ /(snssdk|zijieapi|pangolin|anythink|topon|sigmob|mintegral|gromore|oceanengine|ksad|mobads|umeng|tanx|alimama|mmstat|cnzz|talkingdata|growingio|sensorsdata|doubleclick|googlesyndication|googleadservices|admob|applovin|unityads|vungle|chartboost|pangle|reklam|adcolony|inmobi|mtgglobals|dsp|ssp|rtb)/ || d ~ /(^|[.-])(ad|ads|adx|adservice|adlog|adstat|adcdn|adimg|adpush|adclick|adview|adsdk|adnetwork|track|tracking|analytics|gdt|promo|banner|splash|cpro|eclick)([.-]|$)/) {
                    c[d]++
                }
            }
            END { n=0; for (d in c) { n++; dd[n]=d; cc[n]=c[d] }
                  for (i=1;i<=n;i++) for (j=i+1;j<=n;j++)
                    if (cc[j]>cc[i] || (cc[j]==cc[i] && dd[j]<dd[i])) {
                      t=dd[i]; dd[i]=dd[j]; dd[j]=t; t=cc[i]; cc[i]=cc[j]; cc[j]=t }
                  out=""; for (i=1;i<=n && i<=8;i++) out=out (i>1?",":"") dd[i]
                  print out }' "$leak_cr" -)
    fi
    [ -n "$diag_block_top" ] || diag_block_top=$(grep -E '^top=' "$DATA/runtime.state" 2>/dev/null | tail -n 1 | cut -d= -f2- | tr -d '\r' | cut -c1-400)
    # v3.35：诊断里同样标出「已加白」（现读白名单，与首页 Top 同口径）
    diag_block_top_white=""
    [ -n "$diag_block_top" ] && diag_block_top_white=$(printf '%s\n' "$diag_block_top" | tr ',' '\n' | sed 's/:[0-9]*$//' | white_cover_list)
    if [ "$(cfg_bool log 0)" != "1" ]; then diag_leak=""; fi
    # v3.35 速度双字段：config.conf 是用户选的配置值，Settings.Global 才是
    # 小应用真正读到的（退避/手改/被拒写都会让两者不同，旧版只报配置值，
    # 用户被"2"误导以为没降速）
    diag_a11y_speed_eff=$(a11y_speed_eff 2>/dev/null)
    case "$diag_a11y_speed_eff" in 0|1|2) ;; *) diag_a11y_speed_eff=-1 ;; esac
    diag_a11y_fg=$(fg_pkg 2>/dev/null)
    diag_a11y_scr=$(screen_on 2>/dev/null)
    diag_a11y_apk_match=unknown
    if command -v sha256sum >/dev/null 2>&1; then
        _wsha=$(a11y_apk_sha "$MODDIR/adclean.apk" 2>/dev/null)
        _ipath=$(a11y_installed_path 2>/dev/null)
        _isha=""; [ -n "$_ipath" ] && _isha=$(a11y_apk_sha "$_ipath" 2>/dev/null)
        if [ -n "$_wsha" ] && [ -n "$_isha" ]; then
            if [ "$_wsha" = "$_isha" ]; then diag_a11y_apk_match=true; else diag_a11y_apk_match=false; fi
        fi
    fi
    diag_a11y_backoff=0
    if [ -f "$DATA/.a11y_backoff" ]; then
        bo_now=$(grep -E '^lvl=' "$DATA/.a11y_backoff" 2>/dev/null | tail -n 1 | cut -d= -f2 | tr -d ' \r')
        case "$bo_now" in ''|*[!0-9]*) ;; *) diag_a11y_backoff="$bo_now" ;; esac
    fi
    # v3.63 点击记录统计：只数最近30条（同bounds同action 1.5秒内去重，与WebUI一致）
    diag_click_stats="跳过 0 · 关闭广告卡 0 · 关闭弹窗广告 0 · 关闭网页弹窗 0 · 关闭应用浮层 0 · 不感兴趣 0"
    if [ -f "$FLOAT_DIR/a11y_clicks.txt" ]; then
        diag_click_stats=$(awk '$1 ~ /^[0-9]+$/ && NF>=2 {k=""; if(match($0,/bounds=[^ ]+/))k=substr($0,RSTART,RLENGTH); if(match($0,/action=[^ ]+/))k=k substr($0,RSTART,RLENGTH); if(k!="" && (k in seen) && $1-seen[k]<1500) next; if(k!="")seen[k]=$1; n++; a[n]=$2; sub(/-.*/,"",a[n])} END{st=n-29; if(st<1)st=1; for(i=st;i<=n;i++)c[a[i]]++; printf "跳过 %d · 关闭广告卡 %d · 关闭弹窗广告 %d · 关闭网页弹窗 %d · 关闭应用浮层 %d · 不感兴趣 %d", c["跳过"], c["关闭广告卡"], c["关闭弹窗广告"], c["关闭网页弹窗"], c["关闭应用浮层"], c["不感兴趣"]}' "$FLOAT_DIR/a11y_clicks.txt" 2>/dev/null)
        [ -n "$diag_click_stats" ] || diag_click_stats="跳过 0 · 关闭广告卡 0 · 关闭弹窗广告 0 · 关闭网页弹窗 0 · 关闭应用浮层 0 · 不感兴趣 0"
    fi
    # v3.44 字段全清洗：数值/布尔只许合法字面量，字符串
    # 全转义，任一字段坏掉都不再打坏整份 JSON
    _num() { case "$1" in ''|*[!0-9-]*) echo "${2:-0}" ;; *) echo "$1" ;; esac; }
    # v3.50 诊断同源：复制/完整/上传共用字段清单；每段标总长与截断
    diag_fields="core,response,a11y,scans,skip_rules,logs,trees,status_timing,version_linkage"
    _fsize() { wc -c < "$1" 2>/dev/null | tr -d ' '; }
    service_log_total=$(_fsize "$DATA/service.log"); case "$service_log_total" in ''|*[!0-9]*) service_log_total=0 ;; esac
    engine_log_total=$(_fsize "$DATA/engine.log"); case "$engine_log_total" in ''|*[!0-9]*) engine_log_total=0 ;; esac
    float_log_total=$(_fsize "$FLOAT_DIR/a11y_clicks.txt"); case "$float_log_total" in ''|*[!0-9]*) float_log_total=0 ;; esac
    service_log_truncated=false; [ "$service_log_total" -gt 1024 ] && service_log_truncated=true
    engine_log_truncated=false; [ "$engine_log_total" -gt 1024 ] && engine_log_truncated=true
    float_log_truncated=false; [ "$float_log_total" -gt 1024 ] && float_log_truncated=true
    diag_truncation="分段每包尾1024B；完整/上传同源，超限只带尾部并标总长"
    status_ms=$(awk '{print $2+0}' "$DATA/.status_timing.full" 2>/dev/null | head -n 1); case "$status_ms" in ''|*[!0-9]*) status_ms=0 ;; esac
    status_fast_ms=$(awk '{print $2+0}' "$DATA/.status_timing.fast" 2>/dev/null | head -n 1); case "$status_fast_ms" in ''|*[!0-9]*) status_fast_ms=0 ;; esac
    _bool() { case "$1" in true|false) echo "$1" ;; *) echo false ;; esac; }
    if [ "$_diag_mode" = "lite" ]; then
        printf '{"ok":true,"version":"%s","version_code":%s,"running":%s,"pid":%s,"ready":%s,"autostart":%s,"boot_completed":"%s","profile":"%s","scope":"%s","response":"%s","adclean_vc":%s,"adclean_want":%s,"a11y_running":%s,"a11y_clean":%s,"a11y_speed":%s,"version_linkage":"%s","diag_fields":"%s","diag_truncation":"%s","service_log_total":%s,"service_log_truncated":%s,"engine_log_total":%s,"engine_log_truncated":%s,"float_log_total":%s,"float_log_truncated":%s,"status_ms":%s,"status_fast_ms":%s}\n' \
            "$(json_escape "$version")" \
            "$(_num "$(grep -E '^versionCode=' "$MODDIR/module.prop" 2>/dev/null | head -n1 | cut -d= -f2 | tr -d '\r ')")" \
            "$([ -n "$pid" ] && echo true || echo false)" "$(_num "${pid:-0}")" \
            "$(_bool "$ready_ok")" "$(_num "$(cfg_bool autostart 1)")" \
            "$boot_completed" "$(profile_get)" \
            "$(cfg_enum scope global global apps)" "$(cfg_enum response zero zero nxdomain nodata refused drop localhost servfail)" \
            "$(_num "$adclean_vc")" "$(_num "$adclean_want")" \
            "$(_bool "$(a11y_running)")" "$(_num "$a11y_clean_now")" \
            "$(_num "$a11y_speed_now" 2)" \
            "$(json_escape "$(version_linkage)")" "$diag_fields" \
            "$(json_escape "$diag_truncation")" "$service_log_total" "$service_log_truncated" \
            "$engine_log_total" "$engine_log_truncated" "$float_log_total" "$float_log_truncated" \
            "$status_ms" "$status_fast_ms"
        return
    fi
    if [ "$_diag_mode" = "diag_meta" ]; then
        printf '{"ok":true,"autostart_off_marker":%s,"meta_state":"%s","meta_lines":%s,"meta_icons":%s,"tools":"%s","desired":"%s","watchdog_pid":%s,"engine_started":%s,"engine_restarts":%s,"meta_autogen":%s}\n' \
            "$([ -f "$DATA/.autostart_off" ] && echo true || echo false)" \
            "$(meta_state)" "$(_num "$meta_lines")" "$(_num "$icons_count")" \
            "$(json_escape "$tools")" "$(json_escape "$(desired_get)")" \
            "$(_num "${wpid_now:-0}")" "$(_num "$(state_get started 0)")" \
            "$(_num "$restarts")" \
            "$([ "${ML_META_AUTOGEN:-}" = "1" ] && echo true || echo false)"
        return
    fi
    if [ "$_diag_mode" = "diag_a11y" ]; then
        printf '{"ok":true,"a11y_has_browser":%s,"a11y_browser_listed":%s,"browser_scan":"%s","splash_scan":"%s","splash_timeline":"%s","browser_tree_ok":%s,"browser_windows_ok":%s,"a11y_backoff":%s,"a11y_speed_cfg":%s,"a11y_speed_eff":%s,"a11y_fg":"%s","a11y_screen":"%s","a11y_apk_match":"%s","a11y_heal_paused":%s,"a11y_install_err":%s,"a11y_click_stats":"%s","a11y_sig_conflict":%s,"a11y_precheck":"%s","a11y_pkg_registered":%s}\n' \
            "$(_bool "$a11y_has_browser_now")" "$(_bool "$diag_browser_listed")" \
            "$(json_escape "$diag_browser_scan")" \
            "$(json_escape "$diag_splash_scan")" \
            "$(json_escape "$diag_splash_timeline")" \
            "$(_bool "$diag_browser_tree_ok")" "$(_bool "$diag_browser_windows_ok")" \
            "$(_num "$diag_a11y_backoff")" "$(_num "$a11y_speed_cfg" 2)" \
            "$(_num "$diag_a11y_speed_eff" -1)" "$(json_escape "$diag_a11y_fg")" \
            "$(json_escape "$diag_a11y_scr")" "$(json_escape "$diag_a11y_apk_match")" \
            "$(_hp=$(cat "$DATA/.a11y_heal_pause" 2>/dev/null | tr -d ' \r\n'); case "$_hp" in ''|*[!0-9]*) echo false ;; *) [ $(( $(date +%s) - _hp )) -lt 21600 ] && echo true || echo false ;; esac)" \
            "$([ -f "$DATA/a11y_install.err" ] && echo true || echo false)" \
            "$(json_escape "$diag_click_stats")" \
            "$([ -f "$DATA/.a11y_sig_conflict" ] && echo true || echo false)" \
            "$(json_escape "$(awk '{print $1}' "$DATA/.a11y_precheck" 2>/dev/null | head -n 1)")" \
            "$(if command -v pm >/dev/null 2>&1 && pm list packages "$A11Y_PKG" 2>/dev/null | grep -qx "package:$A11Y_PKG"; then echo true; else echo false; fi)"
        return
    fi
    if [ "$_diag_mode" = "diag_rules" ]; then
        printf '{"ok":true,"skip_rules_version":"%s","skip_rule_hits":%s,"block_top":"%s","block_top_white":"%s","leak_candidates":"%s","skip_rules_count":%s,"skip_rule_last_hit":%s,"skip_rules_ok":%s,%s}\n' \
            "$(json_escape "$skip_ver")" "$(_num "$skip_hits")" \
            "$(json_escape "$diag_block_top")" \
            "$(json_escape "$diag_block_top_white")" \
            "$(json_escape "$diag_leak")" \
            "$(_num "$(skip_rules_count "$DATA/skip_rules.json")")" \
            "$(_num "$(awk '{print $3+0}' "$FLOAT_DIR/skip_rule_hits.txt" 2>/dev/null | head -n 1)")" \
            "$(skip_rules_ok_file "$DATA/skip_rules.json" && echo true || echo false)" \
            "$(skip_load_json_fields compact)"
        return
    fi
    printf '{"ok":true,"version":"%s","version_code":%s,"running":%s,"pid":%s,"ready":%s,"autostart":%s,"autostart_off_marker":%s,"boot_completed":"%s","profile":"%s","scope":"%s","response":"%s","meta_state":"%s","meta_lines":%s,"meta_icons":%s,"tools":"%s","service_log":"%s","engine_log":"%s","meta_log":"%s","float_log":"%s","desired":"%s","watchdog_pid":%s,"engine_started":%s,"engine_restarts":%s,"last_exit":"%s","meta_autogen":%s,"adclean_vc":%s,"adclean_want":%s,"a11y_running":%s,"a11y_clean":%s,"a11y_speed":%s,"a11y_has_browser":%s,"a11y_browser_listed":%s,"browser_scan":"%s","splash_scan":"%s","browser_tree_ok":%s,"browser_windows_ok":%s,"splash_tree":"%s","browser_tree":"%s","browser_windows":"%s","a11y_backoff":%s,"a11y_speed_cfg":%s,"a11y_speed_eff":%s,"a11y_fg":"%s","a11y_screen":"%s","a11y_apk_match":"%s","a11y_heal_paused":%s,"a11y_install_err":%s,"skip_rules_version":"%s","skip_rule_hits":%s,"block_top":"%s","block_top_white":"%s","leak_candidates":"%s","splash_snapshot":"%s","a11y_click_stats":"%s","skip_rules_count":%s,"skip_rule_last_hit":%s,"a11y_sig_conflict":%s,"skip_rules_ok":%s,"a11y_precheck":"%s","a11y_pkg_registered":%s,%s,"version_linkage":"%s","diag_fields":"%s","diag_truncation":"%s","service_log_total":%s,"service_log_truncated":%s,"engine_log_total":%s,"engine_log_truncated":%s,"float_log_total":%s,"float_log_truncated":%s,"status_ms":%s,"status_fast_ms":%s}\n' \
        "$(json_escape "$version")" \
        "$(_num "$(grep -E '^versionCode=' "$MODDIR/module.prop" 2>/dev/null | head -n1 | cut -d= -f2 | tr -d '\r ')")" \
        "$([ -n "$pid" ] && echo true || echo false)" "${pid:-0}" \
        "$ready_ok" \
        "$(cfg_bool autostart 1)" \
        "$([ -f "$DATA/.autostart_off" ] && echo true || echo false)" \
        "$boot_completed" "$(profile_get)" \
        "$(cfg_enum scope global global apps)" "$(cfg_enum response zero zero nxdomain nodata refused drop localhost servfail)" \
        "$(meta_state)" "$meta_lines" "$icons_count" "$(json_escape "$tools")" \
        "$(tail_b64 "$DATA/service.log")" \
        "$(tail_b64 "$DATA/engine.log")" \
        "$(tail_b64 "$DATA/meta.log")" \
        "$(big_b64 "$FLOAT_DIR/a11y_clicks.txt" 4096)" \
        "$(desired_get)" "${wpid_now:-0}" "$(state_get started 0)" \
        "$restarts" "$(tail_b64 "$DATA/engine.exit")" \
        "$([ "${ML_META_AUTOGEN:-}" = "1" ] && echo true || echo false)" \
        "$adclean_vc" "$adclean_want" "$(a11y_running)" \
        "$a11y_clean_now" "$a11y_speed_now" "$a11y_has_browser_now" \
        "$diag_browser_listed" "$(json_escape "$diag_browser_scan")" \
        "$(json_escape "$diag_splash_scan")" \
        "$diag_browser_tree_ok" "$diag_browser_windows_ok" \
        "$(big_b64 "$FLOAT_DIR/splash_tree.txt" 4096)" \
        "$(big_b64 "$FLOAT_DIR/browser_tree.txt" 6144)" \
        "$(big_b64 "$FLOAT_DIR/browser_windows.txt" 4096)" \
        "$diag_a11y_backoff" "$a11y_speed_cfg" "$diag_a11y_speed_eff" "$(json_escape "$diag_a11y_fg")" \
        "$diag_a11y_scr" "$diag_a11y_apk_match" \
        "$(_hp=$(cat "$DATA/.a11y_heal_pause" 2>/dev/null | tr -d ' \r\n'); case "$_hp" in ''|*[!0-9]*) echo false ;; *) [ $(( $(date +%s) - _hp )) -lt 21600 ] && echo true || echo false ;; esac)" \
        "$([ -f "$DATA/a11y_install.err" ] && echo true || echo false)" \
        "$(json_escape "$skip_ver")" "$skip_hits" \
        "$diag_block_top" "$(json_escape "$diag_block_top_white")" "$diag_leak" \
        "$(big_b64 "$DATA/splash_snapshot.txt" 6144)" \
        "$(json_escape "$diag_click_stats")" \
        "$(skip_rules_count "$DATA/skip_rules.json")" \
        "$(v=$(awk '{print $3+0}' "$FLOAT_DIR/skip_rule_hits.txt" 2>/dev/null | head -n 1); echo ${v:-0})" \
        "$([ -f "$DATA/.a11y_sig_conflict" ] && echo true || echo false)" \
        "$(skip_rules_ok_file "$DATA/skip_rules.json" && echo true || echo false)" \
        "$(awk '{print $1}' "$DATA/.a11y_precheck" 2>/dev/null | head -n 1)" \
        "$(if command -v pm >/dev/null 2>&1 && pm list packages "$A11Y_PKG" 2>/dev/null | grep -qx "package:$A11Y_PKG"; then echo true; else echo false; fi)" \
        "$(skip_load_json_fields compact)" \
        "$(json_escape "$(version_linkage)")" "$diag_fields" \
        "$(json_escape "$diag_truncation")" "$service_log_total" "$service_log_truncated" \
        "$engine_log_total" "$engine_log_truncated" "$float_log_total" "$float_log_truncated" \
        "$status_ms" "$status_fast_ms"
}


cmd_upload_issue() {
    # v2.3 一键上传问题：本地自检 + 脱敏诊断打包 POST 到自有服务器
    # 单独问题文件。脱敏：不带流量日志(dns.log)、不带 Top 域名、
    # 不带应用名单与个人信息；只含版本/引擎状态/退出原因/日志尾。
    ensure_defaults
    desc_b64="${1:-}"
    case "$desc_b64" in *[!A-Za-z0-9+/=]*) desc_b64="" ;; esac
    [ "${#desc_b64}" -gt 4096 ] && desc_b64=$(printf '%s' "$desc_b64" | cut -c1-4096)
    # v3.43 上传默认与服务器实际协议对齐：8789 是明文 HTTP
    # （暂无域名做 HTTPS，WebUI 已如实告知明文+记录IP+保留90天），
    # 旧默认 https 打到明文端口必失败。用户自填 ML_ISSUE_URL
    # 可用 https（自有加密接收端）或 http。
    url="${ML_ISSUE_URL:-http://121.43.61.114:8789/report}"
    case "$url" in
        https://*|http://*) ;;
        *) echo '{"ok":false,"error":"上传地址必须以 http:// 或 https:// 开头"}'; return 1 ;;
    esac
    # v3.34：被拦 Top / 漏网候选按脱敏约定不上传（剥掉字段）
    # v3.38：点击记录只留「时间+动作」并给包名打码；引擎日志整行剥掉「自动判定广告加入拦截：域名」（不上传任何域名）
    diag_json=$(cmd_diag_full | sed 's/,"block_top":"[^"]*"//; s/,"leak_candidates":"[^"]*"//')
    _flt_plain=$(awk '{ if (NF >= 3) print $1, $2, "[包名已脱敏]"; else print }' "$FLOAT_DIR/a11y_clicks.txt" 2>/dev/null | tail -c "$CLICK_TAIL")
    _flt_b64=$(printf '%s' "$_flt_plain" | base64 | tr -d '\n')
    _eng_b64=$(grep -v '自动判定广告加入拦截' "$DATA/engine.log" 2>/dev/null | tail -c 4096 | base64 | tr -d '\n')
    diag_json=$(printf '%s' "$diag_json" | json_swap_field float_log "$_flt_b64" | json_swap_field engine_log "$_eng_b64")
    self_json=$(ML_SELFCHECK_WAIT=0 cmd_selfcheck)
    payload=$(printf '{"app":"mylove-adblock","ts":%s,"desc_b64":"%s","diag":%s,"selfcheck":%s}' \
        "$(date +%s)" "$desc_b64" "$diag_json" "$self_json")
    # P1-7：stock Android toybox 无 curl。curl -> wget --post-file
    # -> busybox wget --post-file 逐级回退，都没有才如实报错。
    resp=""
    if command -v "$CURL_BIN" >/dev/null 2>&1; then
        resp=$(printf '%s' "$payload" | "$CURL_BIN" -s --proto '=http,https' --proto-redir '=http,https' --max-time 15 -X POST \
            -H 'Content-Type: application/json' --data-binary @- "$url" 2>/dev/null)
    fi
    if [ -z "$resp" ]; then
        payload_file="$DATA/.issue-payload.$$"
        ( umask 077; printf '%s' "$payload" > "$payload_file" ) 2>/dev/null
        if command -v "$WGET_BIN" >/dev/null 2>&1; then
            resp=$("$WGET_BIN" -q -T 15 -O - \
                --header='Content-Type: application/json' \
                --post-file="$payload_file" "$url" 2>/dev/null)
        fi
        if [ -z "$resp" ] && command -v "$BUSYBOX_BIN" >/dev/null 2>&1; then
            resp=$("$BUSYBOX_BIN" wget -q -T 15 -O - \
                --header='Content-Type: application/json' \
                --post-file="$payload_file" "$url" 2>/dev/null)
        fi
        rm -f "$payload_file"
    fi
    if [ -z "$resp" ] && ! command -v "$CURL_BIN" >/dev/null 2>&1 && \
       ! command -v "$WGET_BIN" >/dev/null 2>&1 && \
       ! command -v "$BUSYBOX_BIN" >/dev/null 2>&1; then
        echo '{"ok":false,"error":"本机无 curl/wget，无法上传，请复制诊断发我"}'
        return 1
    fi
    case "$resp" in
        *'"ok":true'*)
            receipt=$(printf '%s' "$resp" | sed -n 's/.*"receipt":"\([A-Za-z0-9-]*\)".*/\1/p' | cut -c1-32)
            case "$receipt" in ''|*[!A-Za-z0-9-]*) receipt="" ;; esac
            printf '{"ok":true,"uploaded":true,"receipt":"%s"}\n' "$receipt" ;;
        *) printf '{"ok":false,"error":"上传失败（服务器未响应或拒绝），请检查网络后重试，或复制诊断发我"}\n'; return 1 ;;
    esac
}


# 一键添加规则源（v3.0）：粘贴链接自动识别类型/名称，校验可达与格式，
# 去重后落盘。网络探测不占主锁，仅落盘时短暂持锁；失败不改现有源。
cmd_add_source() { # b64(url)
    ensure_defaults
    tmp="$DATA/addsrc.tmp.$$"; probe="$DATA/addsrc.probe.$$"
    ADD_TMP1="$tmp"; ADD_TMP2="$probe"
    decode_limited "$1" "$tmp"; rc=$?
    if [ $rc -ne 0 ]; then rm -f "$tmp"; echo '{"ok":false,"error":"链接解码失败"}'; return 1; fi
    url=$(tr -d '\r\n' < "$tmp" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
    rm -f "$tmp"
    case "$url" in
        http://*|https://*) ;;
        *) echo '{"ok":false,"error":"链接须以 http:// 或 https:// 开头（file:// 等本地路径不允许）"}'; return 1 ;;
    esac
    case "$url" in
        *'|'*|*' '*|*'"'*|*"'"*|*'\'*|*'`'*|*'$'*|*';'*)
            echo '{"ok":false,"error":"链接含非法字符"}'; return 1 ;;
    esac
    [ "${#url}" -le 2048 ] || { echo '{"ok":false,"error":"链接过长"}'; return 1; }
    if awk -F'|' -v u="$url" '$2==u{f=1} END{exit !f}' "$DATA/sources.conf" 2>/dev/null; then
        echo '{"ok":false,"error":"该规则源已存在，未重复添加"}'; return 1
    fi
    clean=${url%%\?*}; clean=${clean%%#*}
    case "$clean" in
        */manifest-light.json) type="manifest-light" ;;
        */manifest.json) type="manifest" ;;
        *) type="raw" ;;
    esac
    # v3.35：未签名的 http 明文 raw 源默认拒绝。理由：清单源有 Ed25519
    # 验签，篡改会被拒；raw 源没有任何签名，http 明文下中间人（公共
    # WiFi、运营商劫持）可以整份替换内容，而 raw 里的 @@ 白名单能放行
    # 任意域名、甚至把广告放出来。用户确实要用就得显式确认（WebUI 弹
    # 一次确认框，带 confirm=1 再提交），并在 sync 时继续保留警告。
    # 注意：只在"新加源"这一步拦，已有 sources.conf 里的老条目不动，
    # 避免升级后用户原有配置突然失效。
    if [ "$type" = "raw" ]; then
        case "$url" in
            http://*)
                if [ "$2" != "confirm" ]; then
                    echo '{"ok":false,"need_confirm":true,"error":"这是 http 明文且未签名的规则源，内容可能被中间人替换（其中的白名单可放行任意域名）。确定信任该地址再加。"}'
                    return 1
                fi
                ;;
        esac
    fi
    # 可达与格式探测：只取前 64KB
    rm -f "$probe"
    case "$url" in
        *)
            # 探测限量 64KB：一律管道 head -c 截断，绝不 -o 直写文件
            # （服务器忽略 Range 时全量写盘可写满 /data，P2）
            if command -v "$CURL_BIN" >/dev/null 2>&1; then
                case "$url" in https://*) protos='=https' ;; *) protos='=http,https' ;; esac
                "$CURL_BIN" -fsSL --proto "$protos" --proto-redir "$protos" --connect-timeout 8 -m 15 -r 0-65535 "$url" 2>/dev/null | head -c 65536 > "$probe"
                [ -s "$probe" ] || "$CURL_BIN" -fsSL --proto "$protos" --proto-redir "$protos" --connect-timeout 8 -m 15 "$url" 2>/dev/null | head -c 65536 > "$probe"
            elif command -v "$WGET_BIN" >/dev/null 2>&1; then
                "$WGET_BIN" -q -T 15 -O - "$url" 2>/dev/null | head -c 65536 > "$probe"
            elif command -v "$BUSYBOX_BIN" >/dev/null 2>&1; then
                "$BUSYBOX_BIN" wget -q -T 15 -O - "$url" 2>/dev/null | head -c 65536 > "$probe"
            fi ;;
    esac
    if [ ! -s "$probe" ]; then
        rm -f "$probe"
        echo '{"ok":false,"error":"链接打不开或内容为空，未添加"}'; return 1
    fi
    if [ "$type" = "raw" ]; then
        hits=$(grep -Ec '^(\|\||@@|0\.0\.0\.0[[:space:]]+|127\.0\.0\.1[[:space:]]+)?[A-Za-z0-9_*.-]+\.[A-Za-z]{2,}([[:space:]^$/]|$)' "$probe" 2>/dev/null)
        case "$hits" in ''|*[!0-9]*) hits=0 ;; esac
        if [ "$hits" -lt 3 ]; then
            rm -f "$probe"
            echo '{"ok":false,"error":"内容不像规则列表（域名行太少），未添加"}'; return 1
        fi
    else
        if ! grep -q '"version"' "$probe" || ! grep -qE '"(rules_file|sha256)"' "$probe"; then
            rm -f "$probe"
            echo '{"ok":false,"error":"清单格式不对（缺 version/rules_file），未添加"}'; return 1
        fi
    fi
    rm -f "$probe"; ADD_TMP1=""; ADD_TMP2=""
    host=$(printf '%s' "$url" | sed 's|^[a-z]*://||; s|[/:?#].*||')
    name=$(printf '%s' "$host" | tr -c 'A-Za-z0-9_-' '-' | sed 's/^-*//; s/-*$//' | cut -c1-24)
    [ -n "$name" ] || name="user-source"
    lock_acquire_main "添加规则源" 30 || lock_busy 30
    if awk -F'|' -v u="$url" '$2==u{f=1} END{exit !f}' "$DATA/sources.conf" 2>/dev/null; then
        echo '{"ok":false,"error":"该规则源已存在，未重复添加"}'; return 1
    fi
    base="$name"; i=2
    while awk -F'|' -v n="$name" '$1==n{f=1} END{exit !f}' "$DATA/sources.conf" 2>/dev/null; do
        name="$base-$i"; i=$((i+1))
    done
    printf '%s|%s|%s\n' "$name" "$url" "$type" >> "$DATA/sources.conf" || {
        echo '{"ok":false,"error":"写入失败，未添加"}'; return 1; }
    "$ENGINE" --fsync "$DATA/sources.conf" "$DATA" 2>/dev/null
    warn=""
    case "$type" in
        raw) warn="规则列表(raw)源未签名、无签名校验，其白名单可放行任意域名，只添加可信源" ;;
    esac
    case "$url" in
        http://*) warn="${warn:+$warn；}http 明文源可被中间人篡改（已按你的确认添加），优先换 https" ;;
    esac
    printf '{"ok":true,"name":"%s","type":"%s","warning":"%s"}\n' \
        "$name" "$type" "$(json_escape "$warn")"
}

# 配置已落盘但立即重载失败：如实报 warning，不假装没改成
# （WebUI 回滚界面会误导用户以为重启也不生效）
# v3.4 引擎类开关只发重载信号，不重建双栈 iptables（开关延迟主因之一）
reload_engine_only() {
    pid=$(daemon_pid)
    if [ -z "$pid" ]; then echo '{"ok":true,"running":false}'; return 0; fi
    if signal_reload_verify "$pid"; then
        echo '{"ok":true,"running":true}'
    else
        echo '{"ok":true,"saved":true,"warning":"已保存，但重载未确认生效，重启引擎后生效"}'
    fi
}
reload_or_warn() {
    out=$(cmd_reload)
    case "$out" in
        *'"ok":true'*) printf '%s\n' "$out" ;;
        *) echo '{"ok":true,"saved":true,"warning":"已保存，但立即生效失败，重启引擎后生效"}' ;;
    esac
}

# 只读与同步命令不占主锁（同步下载不阻塞手动启动，见锁说明）；
# 其余写命令持主锁串行化，有界等待后报明占用者。
case "$1" in
    status|get-apps|get-app-lists|get-custom|get-sources|check-domain|open-url|get-log|mark-capture|open-a11y-settings|clean-fetch|get-clean-hide|sync|sync-auto|get-icon|gen-apps-meta|diag|diag-full|diag-part|watchdog|selfcheck|upload-issue|add-source|housekeeping|get-a11y-apps|get-wallpaper|skip-rules-info|update-skip-rules|update-skip-rules-force) ;;
    start) lock_acquire_main "启动" || lock_busy "${ML_LOCK_TIMEOUT:-30}" ;;
    watchdog-check) lock_acquire_main "看护拉起" 5 || { echo '{"ok":true,"watchdog":"skipped-busy"}'; exit 0; } ;;
    stop) lock_acquire_main "停止" || lock_busy "${ML_LOCK_TIMEOUT:-30}" ;;
    reload) lock_acquire_main "重载" || lock_busy "${ML_LOCK_TIMEOUT:-30}" ;;
    *) lock_acquire_main "设置" || lock_busy "${ML_LOCK_TIMEOUT:-30}" ;;
esac
trap 'rm -rf "$SYNC_TMP" 2>/dev/null; rm -f "$ADD_TMP1" "$ADD_TMP2" 2>/dev/null; lock_release_main' EXIT

case "$1" in
    housekeeping)
        # 流量日志 24h 自动关（v3.7）：service 每小时调用，
        # 不再只靠打开 WebUI 的 status 才执行。
        ensure_defaults
        if [ "$(cfg_bool log 0)" = "1" ]; then
            ls_since=$(cfg_get log_since 0); case "$ls_since" in ''|*[!0-9]*) ls_since=0 ;; esac
            if [ "$ls_since" -gt 0 ] && [ $(( $(date +%s) - ls_since )) -gt 86400 ]; then
                if lock_acquire_main "日志自动关闭" 5; then
                    cfg_set log 0; cfg_set log_since 0
                    pid=$(daemon_pid); [ -n "$pid" ] && signal_reload_verify "$pid" >/dev/null 2>&1
                    lock_release_main
                    echo '{"ok":true,"log_auto_off":true}'; exit 0
                fi
            fi
        fi
        # v3.38 清理超 1 小时的遗留临时文件（*.tmp.* / .skip_rules_* / .issue-payload.* / *.rot.*），
        # 旧备份只留最近 3 份（/data 空间有限，旧备份不能无限堆）
        _now=$(date +%s)
        for _f in "$DATA"/*.tmp.* "$DATA"/*.tmp "$DATA"/.skip_rules_dl.* "$DATA"/.issue-payload.* "$DATA"/*.rot.* "$DATA"/.srurl.*; do
            [ -f "$_f" ] || continue
            _m=$(stat -c %Y "$_f" 2>/dev/null); case "$_m" in ''|*[!0-9]*) continue ;; esac
            [ $((_now - _m)) -gt 3600 ] && rm -f "$_f" 2>/dev/null
        done
        _nk=0
        for _dk in $(ls -1dt "$DATA"/a11y_backup_* 2>/dev/null); do
            [ -d "$_dk" ] || continue
            _nk=$((_nk + 1)); [ "$_nk" -gt 3 ] && rm -rf "$_dk" 2>/dev/null
        done
        echo '{"ok":true,"log_auto_off":false}' ;;
    status) cmd_status full ;;
    status-fast) cmd_status fast ;;
    diag) cmd_diag ;;
    diag-full) cmd_diag_full ;;
    diag-part) cmd_diag_part "$2" ;;
    skip-rules-info) cmd_skip_rules_info ;;
    set-skip-rules-sync)
        case "$2" in 0|1) ensure_defaults; cfg_set skip_rules_sync "$2"; echo '{"ok":true}' ;;
            *) echo '{"ok":false}'; exit 1 ;; esac ;;
    update-skip-rules) cmd_update_skip_rules "$2" "$3" ;;
    update-skip-rules-force) cmd_update_skip_rules ;; # 旧内部命令别名，走同一自动修复逻辑
    set-skip-rules-url) cmd_set_skip_rules_url "$2" ;;
    preview-skip-rules) cmd_preview_skip_rules "$2" ;;
    cancel-preview-skip-rules) cmd_cancel_preview_skip_rules ;;
    recheck-skip-rules-trial) cmd_recheck_skip_rules_trial ;;
    import-skip-rules) cmd_import_skip_rules "$2" "$3" ;;
    selfcheck) cmd_selfcheck ;;
    fix-sig-conflict)
        # v3.62 签名冲突一键修复：先备份名单/配置，卸旧装新后恢复，证书不换
        ensure_defaults
        _bk="$DATA/a11y_backup_$(date +%s)"; mkdir -p "$_bk" 2>/dev/null
        cp "$DATA/a11y_apps.txt" "$DATA/config.conf" "$_bk/" 2>/dev/null
        pm uninstall --user 0 "$A11Y_PKG" >/dev/null 2>&1 || true
        rm -f "$DATA/.a11y_sig_conflict" "$DATA/a11y_install.err" 2>/dev/null
        a11y_install >/dev/null 2>&1; a11y_enable >/dev/null 2>&1
        [ -f "$_bk/a11y_apps.txt" ] && cp "$_bk/a11y_apps.txt" "$DATA/a11y_apps.txt" 2>/dev/null
        [ -f "$DATA/a11y_apps.txt" ] && cp "$DATA/a11y_apps.txt" "$FLOAT_DIR/a11y_apps.txt" 2>/dev/null
        echo '{"ok":true,"backup":"saved","cert":"unchanged"}' ;;
    upload-issue) cmd_upload_issue "$2" ;;
    watchdog) cmd_watchdog ;;
    watchdog-check) cmd_watchdog_check ;;
    start) cmd_start ;;
    stop) cmd_stop ;;
    reload) cmd_reload ;;
    sync) cmd_sync manual "$2" ;;
    sync-auto)
        ensure_defaults
        if [ -f "$DATA/.rules_rolled_back" ]; then
            echo '{"ok":true,"skipped":"rolled-back"}'; exit 0
        fi
        if ! update_network_allowed; then
            printf '{"ok":true,"skipped":"network","update_network":"%s"}\n' "$(update_network_get)"; exit 0
        fi
        updated=$(stats_get updated "$(profile_get)")
        now="${ML_NOW:-$(date +%s)}"
        case "$now" in ''|*[!0-9]*) now=$(date +%s) ;; esac
        # v3.34：自动同步间隔 24h → 12h（43200 秒）；网络条件不新增硬编码，
        # 直接沿用页面"自动更新网络"配置(update_network: wifi/mobile/both)
        # ——即上方 update_network_allowed 判定；不满足跳过不记完成，
        # 连回允许的网络后下一轮（≤5 分钟）自动补上；手动同步不受限。
        sync_interval="${ML_SYNC_INTERVAL:-43200}"
        case "$sync_interval" in ''|*[!0-9]*) sync_interval=43200 ;; esac
        [ "$sync_interval" -lt 3600 ] && sync_interval=3600
        if [ "$updated" -gt 0 ] && [ $((now - updated)) -lt "$sync_interval" ]; then
            echo '{"ok":true,"skipped":"recent"}'; exit 0
        fi
        cmd_sync auto
        ;;
    set-update-network)
        case "$2" in
            wifi|mobile|both)
                ensure_defaults; cfg_set update_network "$2"
                # 同步旧键，降级旧版时语义接近（wifi->仅WiFi，其余->不限）
                if [ "$2" = "wifi" ]; then cfg_set wifi_only 1; else cfg_set wifi_only 0; fi
                echo '{"ok":true}' ;;
            *) echo '{"ok":false}'; exit 1 ;;
        esac
        ;;
    set-wifi-only)
        case "$2" in
            1) ensure_defaults; cfg_set update_network wifi; cfg_set wifi_only 1; echo '{"ok":true}' ;;
            0) ensure_defaults; cfg_set update_network both; cfg_set wifi_only 0; echo '{"ok":true}' ;;
            *) echo '{"ok":false}'; exit 1 ;;
        esac
        ;;
    set-profile)
        ensure_defaults
        case "$2" in
            light|full) ensure_defaults; oldp=$(profile_get); cfg_set profile "$2"; if ! activate_profile; then cfg_set profile "$oldp"; echo '{"ok":false,"error":"档位规则文件缺失"}'; exit 1; fi; reload_or_warn ;;
            *) echo '{"ok":false,"error":"bad profile"}'; exit 1 ;;
        esac
        ;;
    set-scope)
        case "$2" in
            global) ensure_defaults; cfg_set scope global; reload_or_warn ;;
            apps)
                ensure_defaults; cfg_set scope apps
                out=$(cmd_reload)
                case "$out" in
                    *'"ok":true'*)
                        if [ "$(grep -cE '^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$' "$DATA/block_apps.txt" 2>/dev/null)" = "0" ]; then
                            echo '{"ok":true,"saved":true,"warning":"已切按应用拦截，但拦截名单为空：当前全部应用旁路、不拦截，请到应用页勾选要拦截的应用"}'
                        else printf '%s\n' "$out"; fi ;;
                    *) echo '{"ok":true,"saved":true,"warning":"已保存，但立即生效失败，重启引擎后生效"}' ;;
                esac ;;
            *) echo '{"ok":false,"error":"bad scope"}'; exit 1 ;;
        esac
        ;;
    set-quic)
        case "$2" in 0|1) ensure_defaults; cfg_set block_quic "$2"; reload_or_warn ;; *) echo '{"ok":false}'; exit 1 ;; esac
        ;;
    set-dot)
        case "$2" in 0|1) ensure_defaults; cfg_set block_dot "$2"; reload_or_warn ;; *) echo '{"ok":false}'; exit 1 ;; esac
        ;;
    set-doh)
        case "$2" in 0|1) ensure_defaults; cfg_set block_doh "$2"; reload_engine_only ;; *) echo '{"ok":false}'; exit 1 ;; esac
        ;;
    set-tcp-strict)
        case "$2" in 0|1) ensure_defaults; cfg_set tcp_strict "$2"; reload_engine_only ;; *) echo '{"ok":false}'; exit 1 ;; esac
        ;;
    set-deep)
        case "$2" in
            1) ensure_defaults; cfg_set deep_mode 1
               out=$(cmd_reload)
               case "$out" in
                   *'"ok":true'*)
                       if [ "$(grep -cE '^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$' "$DATA/deep_apps.txt" 2>/dev/null)" = "0" ]; then
                           echo '{"ok":true,"saved":true,"warning":"深度净化已开启，但深度名单为空：当前不会处理任何应用，请到应用页切换到「深度净化名单」勾选要净化的应用并保存"}'
                       else printf '%s\n' "$out"; fi ;;
                   *) echo '{"ok":true,"saved":true,"warning":"已保存，但立即生效失败，重启引擎后生效"}' ;;
               esac ;;
            0) ensure_defaults; cfg_set deep_mode 0; reload_or_warn ;;
            *) echo '{"ok":false}'; exit 1 ;;
        esac
        ;;
    set-log)
        case "$2" in
            1) ensure_defaults; cfg_set log 1; cfg_set log_since "$(date +%s)"; reload_engine_only ;;
            0) ensure_defaults; cfg_set log 0; cfg_set log_since 0; reload_engine_only ;;
            *) echo '{"ok":false}'; exit 1 ;;
        esac
        ;;
    set-response)
        case "$2" in zero|nxdomain|nodata|refused|drop|localhost|servfail) ensure_defaults; cfg_set response "$2"; reload_engine_only ;; *) echo '{"ok":false}'; exit 1 ;; esac
        ;;
    open-url)
        # v3.4 浏览器净化一键直达：只许固定白名单地址，绝不拼用户输入
        case "$2" in
            ublock) url="https://addons.mozilla.org/zh-CN/android/addon/ublock-origin/" ;;
            *) echo '{"ok":false,"error":"bad url key"}'; exit 1 ;;
        esac
        if am start -a android.intent.action.VIEW -d "$url" >/dev/null 2>&1; then
            echo '{"ok":true}'
        else
            echo '{"ok":false,"error":"无法打开浏览器"}'; exit 1
        fi
        ;;
    check-domain) cmd_check_domain "$2" ;;
    mark-capture) cmd_mark_capture "$2" ;;
    open-a11y-settings)
        ensure_defaults; a11y_install >/dev/null 2>&1
        if am start -a android.settings.ACCESSIBILITY_SETTINGS >/dev/null 2>&1; then
            echo '{"ok":true}'
        else echo '{"ok":false,"error":"打不开系统无障碍设置"}'; exit 1; fi
        ;;
    mark-block) cmd_mark_block "$2" ;;
    get-a11y-apps)
        ensure_defaults
        # v3.47 名单默认空、用户自选；保存过（哪怕清空）以文件为准
        if [ -f "$DATA/a11y_apps.txt" ]; then
            printf '{"ok":true,"custom":true,"apps":"%s"}\n' "$(base64 < "$DATA/a11y_apps.txt" | tr -d '\n')"
        else echo '{"ok":true,"custom":false,"apps":""}'; fi
        ;;
    get-a11y-clicks)
        ensure_defaults
        a11y_autoblock_process
        clicks_b64=""; auto_b64=""
        [ -f "$FLOAT_DIR/a11y_clicks.txt" ] && clicks_b64=$(tail -c "$CLICK_TAIL" "$FLOAT_DIR/a11y_clicks.txt" 2>/dev/null | base64 | tr -d '\n')
        [ -f "$DATA/a11y_autoblock.txt" ] && auto_b64=$(tail -c 4096 "$DATA/a11y_autoblock.txt" 2>/dev/null | base64 | tr -d '\n')
        printf '{"ok":true,"clicks":"%s","autoblock":"%s"}\n' "$clicks_b64" "$auto_b64"
        ;;
    a11y-auto-unblock) cmd_a11y_auto_unblock "$2" ;;
    set-a11y-speed)
        case "$2" in 0|1|2)
            ensure_defaults; cfg_set a11y_speed "$2"
            # 用户手动改速度=明确意图：清退避与冷却，不让看护再压回去
            rm -f "$DATA/.a11y_backoff" "$DATA/.a11y_backoff_obs" "$DATA/.a11y_backoff_cool" "$DATA/a11y_install.err"
            # v3.35 回读校验：写不进去（个别 ROM 限制 settings 写 global）
            # 不再假装成功，直接告诉用户实际生效值是多少
            if a11y_speed_write "$2"; then
                echo '{"ok":true,"applied":'"$2"'}'
            else
                effv=$(a11y_speed_eff 2>/dev/null); case "$effv" in 0|1|2) ;; *) effv=-1 ;; esac
                if [ "$effv" = "-1" ]; then
                    echo '{"ok":true,"saved":true,"warning":"速度档已保存，但这台机器上读不到 Settings.Global（权限受限），实际生效速度未知"}'
                else
                    echo '{"ok":true,"saved":true,"warning":"速度档已保存，但系统拒绝写入运行时速度（实际仍是 '"$effv"' 档），重启模块后按配置生效"}'
                fi
            fi ;;
        *) echo '{"ok":false,"error":"速度档只能是 0/1/2"}'; exit 1 ;;
        esac
        ;;
    set-a11y-apps)
        ensure_defaults
        tmp="$DATA/a11y_apps.tmp.$$"
        decode_limited "$2" "$tmp"; rc=$?
        if [ $rc -ne 0 ]; then rm -f "$tmp"; echo '{"ok":false,"error":"内容过大或解码失败"}'; exit 1; fi
        bad=$(grep -vE '^([A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+)?$' "$tmp" | grep -c .)
        if [ "$bad" != "0" ]; then rm -f "$tmp"; echo '{"ok":false,"error":"包名格式错误，一行一个包名"}'; exit 1; fi
        grep -E '^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$' "$tmp" | sort -u > "$DATA/a11y_apps.txt" || true
        rm -f "$tmp"
        mkdir -p "$FLOAT_DIR" 2>/dev/null; chmod 777 "$FLOAT_DIR" 2>/dev/null
        cp "$DATA/a11y_apps.txt" "$FLOAT_DIR/a11y_apps.txt" 2>/dev/null
        chmod 666 "$FLOAT_DIR/a11y_apps.txt" 2>/dev/null
        echo '{"ok":true}'
        ;;
    clean-fetch) cmd_clean_fetch "$2" ;;
    get-clean-hide) cmd_get_clean_hide ;;
    set-clean-hide) cmd_set_clean_hide "$2" ;;
    set-float-mark)
        # v3.15 悬浮标记已取消：旧入口只做关闭清理，不再开启
        ensure_defaults; cfg_set float_mark 0; float_stop
        echo '{"ok":true,"removed":true}'
        ;;
    set-a11y)
        case "$2" in
            1) ensure_defaults; cfg_set a11y_clean 1; rm -f "$DATA/.a11y_backoff"
               if [ "$(cfg_bool log 0)" != "1" ]; then cfg_set log 1; cfg_set log_since "$(date +%s)"; reload_engine_only >/dev/null 2>&1; fi
               command -v settings >/dev/null 2>&1 && settings put global mylove_a11y_clean 1 >/dev/null 2>&1
               command -v settings >/dev/null 2>&1 && settings put global mylove_a11y_speed "$(cfg_enum a11y_speed 2 0 1 2)" >/dev/null 2>&1
               mkdir -p "$FLOAT_DIR" 2>/dev/null; chmod 777 "$FLOAT_DIR" 2>/dev/null
               if [ -f "$DATA/a11y_apps.txt" ]; then cp "$DATA/a11y_apps.txt" "$FLOAT_DIR/a11y_apps.txt" 2>/dev/null; chmod 666 "$FLOAT_DIR/a11y_apps.txt" 2>/dev/null
               else : > "$FLOAT_DIR/a11y_apps.txt" 2>/dev/null; chmod 666 "$FLOAT_DIR/a11y_apps.txt" 2>/dev/null; fi
               if a11y_enable; then echo '{"ok":true}'
               else echo '{"ok":true,"saved":true,"warning":"已保存，但广告清理没能启用（小应用安装或系统无障碍名单写入失败）；可到系统设置→无障碍里手动打开「My Love 广告清理」"}'; fi ;;
            0) ensure_defaults; cfg_set a11y_clean 0; rm -f "$DATA/.a11y_backoff"
               command -v settings >/dev/null 2>&1 && settings put global mylove_a11y_clean 0 >/dev/null 2>&1
               a11y_disable
               echo '{"ok":true}' ;;
            *) echo '{"ok":false}'; exit 1 ;;
        esac
        ;;
    get-log) cmd_get_log ;;
    clear-log)
        rm -f "$DATA/dns.log" "$DATA/dns.log.1" "$DATA/dns.log.2"
        pid=$(daemon_pid); [ -n "$pid" ] && kill -USR2 "$pid" 2>/dev/null
        echo '{"ok":true}' ;;
    get-app-lists)
        # 只返回放行/拦截/深度名单（快）：应用名/图标由 WebUI 原生 API 取
        ensure_defaults
        awk '
          FILENAME==ARGV[1] { if ($0 ~ /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/) allow[++na]=$0; next }
          FILENAME==ARGV[2] { if ($0 ~ /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/) block[++nb]=$0; next }
          { if ($0 ~ /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/) deep[++nd]=$0 }
          END {
            printf "{\"allow\":["
            for (i=1;i<=na;i++) printf "%s\"%s\"", (i>1?",":""), allow[i]
            printf "],\"block\":["
            for (i=1;i<=nb;i++) printf "%s\"%s\"", (i>1?",":""), block[i]
            printf "],\"deep\":["
            for (i=1;i<=nd;i++) printf "%s\"%s\"", (i>1?",":""), deep[i]
            printf "]}\n"
          }' "$DATA/allow_apps.txt" "$DATA/block_apps.txt" "$DATA/deep_apps.txt"
        ;;
    get-apps)
        ensure_defaults
        # 全量应用（含系统应用）+ 真实名称/图标标记（v1.4）。
        # 名称来自 app_process 辅助程序生成的 apps_meta.tsv；
        # icon="meta" 表示图标 PNG 已缓存，WebUI 可见时再取 base64 懒加载。
        # 缓存失效（装卸应用）时后台重新生成，本次先返回已有数据不阻塞。
        mstate=$(meta_state)
        case "$mstate" in
            stale|none)
                if [ "${ML_META_AUTOGEN:-}" = "1" ]; then meta_trigger; mstate=generating; fi ;;
        esac
        cache="$DATA/apps_cache.json"
        cache_key="$DATA/apps_cache.key"
        key=$(stat -c '%Y-%s' "$PACKAGES_LIST" "$DATA/allow_apps.txt" \
            "$DATA/block_apps.txt" "$DATA/deep_apps.txt" \
            "$META_DIR/apps_meta.tsv" 2>/dev/null | tr '\n' ' ')
        key="$key|$mstate"
        if [ -f "$cache" ] && [ "$(cat "$cache_key" 2>/dev/null)" = "$key" ]; then
            cat "$cache"
            exit 0
        fi
        pkgs_file="$DATA/.pkgs.tmp.$$"; user_file="$DATA/.userpkgs.tmp.$$"
        icons_file="$DATA/.icons.tmp.$$"; meta_file="$META_DIR/apps_meta.tsv"
        : > "$pkgs_file"; : > "$user_file"; : > "$icons_file"
        [ -f "$meta_file" ] || meta_file=/dev/null
        ls "$META_DIR/icons" 2>/dev/null | sed -n 's/\.png$//p' > "$icons_file"
        if command -v pm >/dev/null 2>&1; then
            pm list packages 2>/dev/null | sed -n 's/^package://p' | tr -d '\r' > "$pkgs_file"
            pm list packages -3 2>/dev/null | sed -n 's/^package://p' | tr -d '\r' > "$user_file"
        fi
        if [ ! -s "$pkgs_file" ]; then
            awk '{print $1}' "$PACKAGES_LIST" 2>/dev/null > "$pkgs_file"
            : > "$user_file"
        fi
        out=$(awk -v mstate="$mstate" '
          BEGIN { FS="\t" }
          FILENAME==ARGV[1] { if (NF>=4) { label[$1]=$4; msys[$1]=$3 } next }
          FILENAME==ARGV[2] { icon[$0]=1; next }
          FILENAME==ARGV[3] { user[$0]=1; have_user=1; next }
          FILENAME==ARGV[4] { allow[$0]=1; next }
          FILENAME==ARGV[5] { block[$0]=1; next }
          FILENAME==ARGV[6] { deep[$0]=1; next }
          {
            p=$0
            if (p !~ /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/) next
            if (seen[p]++) next
            if (p in msys) sys = (msys[p]=="1") ? "true" : "false"
            else sys = (have_user && !(p in user)) ? "true" : "false"
            lb = (p in label) ? label[p] : ""
            gsub(/\\/, "\\\\", lb); gsub(/"/, "\\\"", lb)
            gsub(/[\000-\010\013\014\016-\037\177]/, "", lb)
            printf "%s{\"pkg\":\"%s\",\"label\":\"%s\",\"icon\":\"%s\",\"allow\":%s,\"block\":%s,\"deep\":%s,\"system\":%s}",
              (n++ ? "," : "{\"apps\":["), p, lb,
              (p in icon) ? "meta" : "",
              (p in allow) ? "true" : "false",
              (p in block) ? "true" : "false",
              (p in deep) ? "true" : "false", sys
          }
          END {
            if (n) printf "],\"meta_state\":\"%s\"}\n", mstate
            else printf "{\"apps\":[],\"meta_state\":\"%s\"}\n", mstate
          }
        ' "$meta_file" "$icons_file" "$user_file" \
          "$DATA/allow_apps.txt" "$DATA/block_apps.txt" \
          "$DATA/deep_apps.txt" "$pkgs_file")
        rm -f "$pkgs_file" "$user_file" "$icons_file"
        printf '%s\n' "$out" > "$cache.tmp.$$" && mv -f "$cache.tmp.$$" "$cache" 2>/dev/null
        printf '%s' "$key" > "$cache_key" 2>/dev/null
        printf '%s\n' "$out"
        ;;
    gen-apps-meta) cmd_gen_apps_meta ;;
    get-icon)
        # 单个应用图标 base64（WebUI 只对可见项懒加载）
        pkg="$2"
        if ! echo "$pkg" | grep -Eq '^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$'; then
            echo '{"ok":false,"icon":""}'; exit 1
        fi
        iconf="$META_DIR/icons/$pkg.png"
        if [ -f "$iconf" ]; then
            printf '{"ok":true,"icon":"data:image/png;base64,%s"}\n' \
                "$(base64 < "$iconf" | tr -d '\n')"
        else
            echo '{"ok":false,"icon":""}'
        fi
        ;;
    set-ui-style)
        case "$2" in
            jade|material|titan|miuix|aurora|glass|terminal|newspaper|hud|amp|bento)
                ensure_defaults; cfg_set ui_style "$2"; echo '{"ok":true}' ;;
            *) echo '{"ok":false}'; exit 1 ;;
        esac
        ;;
    get-wallpaper)
        ensure_defaults
        if [ -s "$DATA/wallpaper.jpg" ]; then
            printf '{"ok":true,"img":"data:image/jpeg;base64,%s"}\n' \
                "$(base64 < "$DATA/wallpaper.jpg" | tr -d '\n')"
        else echo '{"ok":true,"img":""}'; fi
        ;;
    set-wallpaper)
        # v3.14 自定义壁纸：WebUI 选相册图压缩成 JPEG 后 b64 传来，
        # 只认 JPEG 魔数、限 1.5MB，存本机数据目录不上传。
        ensure_defaults
        tmp="$DATA/wallpaper.tmp.$$"
        decode_limited "$2" "$tmp"; rc=$?
        if [ $rc -ne 0 ]; then rm -f "$tmp"; echo '{"ok":false,"error":"图片过大或解码失败"}'; exit 1; fi
        sz=$(wc -c < "$tmp" | tr -d ' ')
        magic=$(head -c 3 "$tmp" | od -An -tx1 | tr -d ' \n')
        if [ "$sz" -lt 100 ] || [ "$sz" -gt 1572864 ] || [ "$magic" != "ffd8ff" ]; then
            rm -f "$tmp"; echo '{"ok":false,"error":"只支持 JPG 图片且不超过 1.5MB"}'; exit 1
        fi
        mv -f "$tmp" "$DATA/wallpaper.jpg" || { echo '{"ok":false,"error":"保存壁纸失败"}'; exit 1; }
        echo '{"ok":true}'
        ;;
    clear-wallpaper)
        ensure_defaults; rm -f "$DATA/wallpaper.jpg"; echo '{"ok":true}' ;;
    set-ui-wall)
        # 壁纸/卡片/按键透明度 0-100[:填充0/1[:模糊0-20]]，严格校验
        if echo "$2" | grep -Eq '^[0-9]{1,3}:[0-9]{1,3}:[0-9]{1,3}(:[01](:[0-9]{1,2})?)?$'; then
            ensure_defaults; cfg_set ui_wall "$2"; echo '{"ok":true}'
        else echo '{"ok":false}'; exit 1; fi
        ;;
    set-ui-colors)
        # v2.0 界面颜色持久化：on/off/accent/ambient/btn=#rrggbb|default 逗号分隔，严格校验
        if echo "$2" | grep -Eq '^((on|off|accent|ambient|btn)=(#[0-9a-fA-F]{6}|default),?)+$' \
           && [ "${#2}" -le 80 ]; then
            ensure_defaults; cfg_set ui_colors "$2"; echo '{"ok":true}'
        else echo '{"ok":false}'; exit 1; fi
        ;;
    set-mp-ad|set-tencent-ad|set-wechat-ad)
        case "$2" in 0|1) ensure_defaults; cfg_set mp_ad "$2"; cfg_set tencent_ad "$2"; cfg_set wechat_ad "$2"; reload_engine_only ;; *) echo '{"ok":false}'; exit 1 ;; esac
        ;;
    set-autostart)
        case "$2" in
            1) ensure_defaults; cfg_set autostart 1; rm -f "$DATA/.autostart_off"; echo '{"ok":true}' ;;
            0) ensure_defaults; cfg_set autostart 0; : > "$DATA/.autostart_off"; echo '{"ok":true}' ;;
            *) echo '{"ok":false}'; exit 1 ;;
        esac
        ;;
    set-apps)
        ensure_defaults
        case "$2" in allow) target="$DATA/allow_apps.txt" ;; block) target="$DATA/block_apps.txt" ;; deep) target="$DATA/deep_apps.txt" ;; *) echo '{"ok":false}'; exit 1 ;; esac
        tmp="$DATA/apps.tmp.$$"
        decode_limited "$3" "$tmp"; rc=$?
        if [ $rc -ne 0 ]; then rm -f "$tmp"; echo '{"ok":false,"error":"内容过大或解码失败"}'; exit 1; fi
        bad=$(grep -vE '^([A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+)?$' "$tmp" | grep -c .)
        if [ "$bad" != "0" ]; then rm -f "$tmp"; echo '{"ok":false,"error":"包名格式错误"}'; exit 1; fi
        grep -E '^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$' "$tmp" | sort -u > "$target.tmp" || true
        # 未列条目保留（v3.7）：名单里不在 packages.list 的包
        # （已卸载/双开/列表未取到）保存时不丢，界面没显示不等于删除。
        if [ -f "$target" ] && [ -f "$PACKAGES_LIST" ]; then
            awk 'NR==FNR {listed[$1]=1; next}
                 /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/ && !($0 in listed) {print}' \
                "$PACKAGES_LIST" "$target" >> "$target.tmp" 2>/dev/null
            sort -u "$target.tmp" > "$target.tmp2" && mv -f "$target.tmp2" "$target.tmp"
        elif [ -f "$target" ]; then
            # packages.list 读不到时分不清已列/未列，宁可保留不误删
            grep -E '^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$' "$target" >> "$target.tmp" 2>/dev/null
            sort -u "$target.tmp" > "$target.tmp2" && mv -f "$target.tmp2" "$target.tmp"
        fi
        mv -f "$target.tmp" "$target"; rm -f "$tmp"
        "$ENGINE" --fsync "$target" "$DATA" 2>/dev/null
        reload_or_warn
        ;;
    get-custom)
        ensure_defaults
        a11y_autoblock_process
        sz=$(wc -c < "$DATA/custom_rules.txt" 2>/dev/null | tr -d ' ')
        case "$sz" in ''|*[!0-9]*) sz=0 ;; esac
        if [ "$sz" -gt 98304 ]; then
            echo '{"ok":false,"error":"自定义规则文件过大（>96KB），请精简后重试"}'; exit 1
        fi
        printf '{"custom":"%s","rev":"%s"}\n' "$(base64 < "$DATA/custom_rules.txt" | tr -d '\n')" "$(file_rev "$DATA/custom_rules.txt")"
        ;;
    set-custom)
        ensure_defaults
        tmp="$DATA/custom.tmp.$$"
        decode_limited "$2" "$tmp"; rc=$?
        if [ $rc -ne 0 ]; then rm -f "$tmp"; echo '{"ok":false,"error":"内容过大（上限96KB）或解码失败"}'; exit 1; fi
        bad=$(validate_rules_file "$tmp")
        if [ "$bad" != "0" ]; then rm -f "$tmp"; printf '{"ok":false,"error":"有 %s 行格式错误，未保存"}\n' "$bad"; exit 1; fi
        # 版本冲突（v3.7）：编辑期间悬浮标记/快速添加改过文件，
        # 带旧 rev 保存一律拒绝并明示，绝不静默覆盖已存规则。
        if [ -n "$3" ] && [ "$3" != "$(file_rev "$DATA/custom_rules.txt")" ]; then
            rm -f "$tmp"
            printf '{"ok":false,"conflict":true,"rev":"%s","error":"自定义规则已被其它操作更新（如标记拦截），已重新读取，请确认后再保存"}\n' "$(file_rev "$DATA/custom_rules.txt")"
            exit 1
        fi
        # v3.18 每条非云规则注明来源：手动保存的规则若上一行不是
        # 来源注释，自动补「个人添加」（日志抓取/自动点已有注释保留）
        awk '
          /^# 来源：/ { print; src=1; next }
          /^[[:space:]]*#/ { print; next }
          /^[[:space:]]*$/ { print; next }
          { if (!src) print "# 来源：个人添加"; print; src=0 }
        ' "$tmp" > "$tmp.src" && mv -f "$tmp.src" "$tmp"
        # 白名单升 $important 后原子落盘（注释行保留，黑名单不加）
        if custom_important_transform "$tmp" "$tmp.imp"; then
            mv -f "$tmp.imp" "$tmp"
        else
            rm -f "$tmp" "$tmp.imp"
            echo '{"ok":false,"error":"保存失败，未改动原自定义规则"}'; exit 1
        fi
        mv -f "$tmp" "$DATA/custom_rules.txt"
        : > "$DATA/.custom_important_v31" 2>/dev/null
        "$ENGINE" --fsync "$DATA/custom_rules.txt" "$DATA" 2>/dev/null
        new_rev=$(file_rev "$DATA/custom_rules.txt")
        out=$(cmd_reload)
        case "$out" in
            *'"ok":true'*) printf '%s,"rev":"%s"}\n' "${out%\}}" "$new_rev" ;;
            *) printf '{"ok":true,"saved":true,"rev":"%s","warning":"已保存，但立即生效失败，重启引擎后生效"}\n' "$new_rev" ;;
        esac
        ;;
    add-source) cmd_add_source "$2" "$3" ;;
    rollback-rules) cmd_rollback_rules ;;
    get-sources)
        ensure_defaults
        sz=$(wc -c < "$DATA/sources.conf" 2>/dev/null | tr -d ' ')
        case "$sz" in ''|*[!0-9]*) sz=0 ;; esac
        if [ "$sz" -gt 98304 ]; then
            echo '{"ok":false,"error":"更新源文件过大（>96KB），请精简后重试"}'; exit 1
        fi
        printf '{"sources":"%s"}\n' "$(base64 < "$DATA/sources.conf" | tr -d '\n')"
        ;;
    set-sources)
        ensure_defaults
        tmp="$DATA/sources.tmp.$$"
        decode_limited "$2" "$tmp"; rc=$?
        if [ $rc -ne 0 ]; then rm -f "$tmp"; echo '{"ok":false,"error":"内容过大（上限96KB）或解码失败"}'; exit 1; fi
        bad=$(grep -vE '^([[:space:]]*#.*|[[:space:]]*|[A-Za-z0-9_-]+\|https?://[^|[:space:]]+\|(manifest|manifest-light|raw|raw-full|full-extra))$' "$tmp" | grep -c .)
        if [ "$bad" != "0" ]; then rm -f "$tmp"; printf '{"ok":false,"error":"有 %s 行格式错误，未保存"}\n' "$bad"; exit 1; fi
        # v3.35：手改来源列表这条路也认未签名 http：不拦（怕升级后用户
        # 原有配置一保存就报错），但把数量报回去，界面直接提示。
        n_http_raw=$(grep -E '^[[:space:]]*[A-Za-z0-9_-]+\|http://[^|[:space:]]+\|(raw|raw-full|full-extra)[[:space:]]*$' "$tmp" 2>/dev/null | grep -c .)
        case "$n_http_raw" in ''|*[!0-9]*) n_http_raw=0 ;; esac
        mv -f "$tmp" "$DATA/sources.conf"
        if [ "$n_http_raw" -gt 0 ]; then
            printf '{"ok":true,"warning":"有 %s 个未签名的 http 明文源，内容可能被中间人替换，建议换 https"}\n' "$n_http_raw"
        else
            echo '{"ok":true}'
        fi
        ;;
    *) echo '{"ok":false,"error":"unknown command"}'; exit 1 ;;
esac
