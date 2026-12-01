#!/usr/bin/env bash

# =========================================================
# NMU Tunnel V14.1.4 - WS-LTS QUIC优先、WARP精确分流与IPv4源站稳定出口版 (深度安全与生存性能加固版)
# - 优化：除去除回车符必需的单个 tr 外，字符净化全部改用纯 Bash 参数展开，移除 xargs 依赖 [3]
# - 修复：sing-box 开启 SNI/Host 嗅探，恢复 WARP domain_suffix 精确分流（xtunnel 服务端模式发出的是数字 IP）
# - 修复：WARP peers[].address / server 统一写入不带方括号的纯 IPv6，杜绝 sing-box 配置校验失败
# - 优化：配置环境读取逻辑支持正则捕获首等号切割，彻底防范 base64 或密钥含有等号 "=" 时的解析中断和数据损毁
# - 优化：pkill 采用精确名称匹配机制，消除安装脚本自身在特定路径下运行时被误杀自尽的隐患
# - 优化：增强 Systemd EnvironmentFile 敏感值转义，防止特殊密码导致 Systemd 加载词法错误
# - 优化：通过自适应检测 $BIN_DIR/xtunnel 的存在状态，防止追加分流域名时误覆盖自编译的读写分离安全内核
# - 修复：支持最新版双栈 (amd64/arm64) AES-256-GCM 极盾核心
# - 修复：重构 Systemd cloudflared/xtunnel 单元，以双美刀 $$ 屏蔽 Systemd 的越权提前展开
# - 修复：自适应用户创建与删除逻辑，自动探查系统 nologin 绝对路径（Debian/CentOS/Alpine）并优雅回落
# - 修复：将 Systemd 脚本执行引擎修改为全系统通用 /bin/sh，彻底消除极简系统下的路径缺失隐患
# - 修复：彻底剔除 chown 参数中由于书写偏差残存的空格，保障目录归属权分配顺利完成
# - 新增：前置 check 检测，不支持 Systemd (如 OpenRC/SysVinit) 的环境将友好终止安装
# - 新增：追加分流规则时自动锁定内部端口与密钥，实现真正无感、不弹窗的热追加
# - 新增：全局快捷命令 'nmu'，注册后在终端任意路径输入 nmu 即可秒开菜单
# - 新增：菜单防退出循环，所有操作结束后按任意键优雅返回主菜单
# - 新增：WS/H2/H3/Auto 服务端传输模式持久化、核心能力门控与在线切换
# - 新增：Cloudflared 尾程固定 QUIC，VPS 到 Cloudflare 边缘强制 UDP 传输
# - 修复：明确区分 Cloudflared QUIC 尾程与 xtunnel 应用层 H2/H3，防止伪 H3 配置
# - V14.1：Auto 改为服务端多协议接纳，不再在启动时永久锁死为单一 h2-prefer/ws
# - V14.1：源站监听统一升级为 WSS/TLS；Cloudflare Origin 使用 https://localhost + noTLSVerify=true，http2Origin=false（WS-LTS）
# - V14.1：旧核心不识别 auto 时自动传 ws 兼容值，但继续检测并展示服务端 WS/H2/H3 接纳能力
# =========================================================

## - V14.1.4：保留 cloudflared QUIC 尾程与 IPv4 Edge，不改变 WS-LTS、Wire、smux、Anycast 或 WARP 分流
## - V14.1.4：服务端最终目标域名默认使用 IPv4（-ips 4），规避 VPS Direct IPv6 已证实的 5 秒超时
## - V14.1.4：新增 set-server-egress-ip，可在 4、6、4,6、6,4 间单变量切换并仅重启 xtunnel

APP_NAME="nmu-tunnel"
SERVICE_USER="nmu-tunnel"
ETC_DIR="/etc/${APP_NAME}"
LIB_DIR="/var/lib/${APP_NAME}"
BIN_DIR="${LIB_DIR}/bin"
LOG_DIR="/var/log/${APP_NAME}"

SB_SERVICE="nmu-singbox.service"
XT_SERVICE="nmu-xtunnel.service"
CF_SERVICE="nmu-cloudflared.service"
STATE_FILE="${LIB_DIR}/install-state"
TXN_FILE="${LIB_DIR}/update-transaction"
STAGING_DIR="${LIB_DIR}/staging"
METRICS_DIR="${LIB_DIR}/metrics"
CREDENTIALS_DIR="${ETC_DIR}/credentials"
CONFIG_SCHEMA="4"
UNIT_SCHEMA="4"
SCRIPT_VERSION="14.1.4"

# --- 集中配置区：备份、更新锁、xtunnel 发布源与受信摘要目录 ---
BACKUP_DIR="${LIB_DIR}/backups"
UPDATE_LOCK="/run/lock/nmu-tunnel-update.lock"
UPDATE_LOCK_DIR="/run/lock/nmu-tunnel-update.lock.d"
UPDATE_LOCK_HELD=0
UPDATE_LOCK_OWNER_PID=""
UPDATE_LOCK_OWNER_START=""
XT_RELEASE_OWNER="nmu-glitch"
XT_RELEASE_REPO="my-tunnels"
XT_RELEASE_TAG="v1.0.1"
XT_RELEASE_BASE="https://github.com/${XT_RELEASE_OWNER}/${XT_RELEASE_REPO}/releases/download/${XT_RELEASE_TAG}"
XT_TRUST_DIR="${ETC_DIR}/trusted-digests"
SYSCTL_CONF="/etc/sysctl.d/99-nmu-tunnel.conf"

# 交互式“显式清空”哨兵：区别于“直接回车保留旧值”，避免空字符串在回填阶段被旧值覆盖。
NMU_CLEAR_SENTINEL="__NMU_CLEAR__"

# 全局临时路径登记表。err() 是 exit 1，函数内 trap RETURN 的清理永远不会执行，
# 因此所有 mktemp 产物都登记到这里，由 err() 与 EXIT trap 统一回收。
_CLEANUP_PATHS=()

say() { echo -e "\033[0;34m[NMU-V14.1.4]\033[0m $*"; }
ok() { echo -e "\033[0;32m[OK]\033[0m $*"; }
cleanup_tracked_paths() {
    # 幂等：err() 与 EXIT trap 可能先后触发，只清理一次。
    # 注意不在这里置 _CLEANUP_DONE，否则 err() 之后的 EXIT trap 会跳过 release_update_lock；
    # rm 对不存在路径是空操作，重复调用无副作用。
    [[ ${#_CLEANUP_PATHS[@]} -gt 0 ]] || return 0
    rm -rf -- "${_CLEANUP_PATHS[@]}" 2>/dev/null || true
    _CLEANUP_PATHS=()
}
register_cleanup_path() {
    [[ -n "${1:-}" ]] && _CLEANUP_PATHS+=("$1")
    return 0
}
err() { echo -e "\033[0;31m[ERROR]\033[0m $*"; cleanup_tracked_paths; exit 1; }

require_root() {
    [[ "$(id -u)" -ne 0 ]] && err "请使用 root 权限执行 (sudo $0)"
    if ! command -v systemctl >/dev/null 2>&1; then
        err "此脚本依赖 systemd 进程管理器。当前系统不支持 systemd（如原生 OpenRC 或 Docker 容器环境），无法运行。"
    fi
}

# 统一的 ${ETC_DIR}/env 读取器：用纯 Bash 正则按 key 提取值，去除首尾引号与转义，
# 替代各处重复的 awk -F= 解析。保留与原 awk 版本一致的“取最后一次匹配”语义
# （文件中若出现重复键，以最后一行为准），文件不可读或 key 不存在时输出空串。
env_get() {
    local key="$1" line value=""
    [[ -r "${ETC_DIR}/env" ]] || { printf '%s' ""; return 1; }
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ "$line" =~ ^([A-Za-z0-9_]+)=(.*)$ ]] || continue
        [[ "${BASH_REMATCH[1]}" == "$key" ]] || continue
        value="${BASH_REMATCH[2]}"
        value="${value//$'\r'/}"
        value="${value#\"}"; value="${value%\"}"
        value="${value//\\\"/\"}"; value="${value//\\\\/\\}"
    done < "${ETC_DIR}/env"
    printf '%s' "$value"
}

# --- 自动生成全局快捷键 'nmu' 命令 ---
create_shortcut() {
    if [[ "$(id -u)" -eq 0 ]]; then
        local script_path install_dir install_path tmp_path
        script_path="$(realpath "${BASH_SOURCE[0]}" 2>/dev/null || readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || true)"
        install_dir="/usr/local/lib/${APP_NAME}"
        install_path="${install_dir}/nmu-tunnel.sh"
        [[ -n "$script_path" && -f "$script_path" ]] || return 0
        case "$script_path" in
            /bin/bash|/bin/sh|/usr/bin/bash|/usr/bin/sh|/dev/fd/*|/proc/*) return 0 ;;
        esac
        install -d -m 0755 "$install_dir" /usr/local/bin 2>/dev/null || return 0
        if [[ "$script_path" != "$install_path" ]]; then
            tmp_path="$(mktemp "${install_dir}/.nmu-tunnel.XXXXXX")" || return 0
            if install -m 0755 -- "$script_path" "$tmp_path"; then
                mv -f -- "$tmp_path" "$install_path"
            else
                rm -f -- "$tmp_path"
                return 0
            fi
        fi
        ln -sfn -- "$install_path" /usr/local/bin/nmu 2>/dev/null || true
        hash -r 2>/dev/null || true
    fi
}

# --- 1. 系统并发与包管理器锁检测 ---
is_dpkg_locked() {
    local lock_files=("/var/lib/dpkg/lock-frontend" "/var/lib/dpkg/lock" "/var/lib/apt/lists/lock")
    for lock_file in "${lock_files[@]}"; do
        if [[ -f "$lock_file" ]]; then
            local inode
            inode=$(portable_file_inode "$lock_file" 2>/dev/null || true)
            if [[ -n "$inode" ]]; then
                if grep -q -E ":${inode}([[:space:]]|$)" /proc/locks 2>/dev/null; then
                    return 0
                fi
            fi
        fi
    done
    return 1
}

wait_for_apt() {
    if command -v apt-get >/dev/null 2>&1; then
        say "检查系统包管理器锁状态 (内核只读探测)..."
        local max_wait=300
        local wait_time=0
        while is_dpkg_locked; do
            if [ $wait_time -ge $max_wait ]; then
                err "包管理器锁检测超时，请手动排查占用进程。"
            fi
            say "检测到系统后台有更新程序运行，排队中 (已等待 ${wait_time}s)..."
            sleep 10
            wait_time=$((wait_time + 10))
        done
    fi
}

install_deps() {
    wait_for_apt
    say "同步环境依赖..."
    if command -v apt-get >/dev/null 2>&1; then
        # 提高容错性：部分三方源失效不应阻断基础包安装，警告并继续，极大提高弱网与受限网络下的存活率
        apt-get update -y || say "警告：软件源同步部分失败，尝试继续安装依赖..."
        apt-get install -y curl ca-certificates iproute2 file tar gzip psmisc || err "apt 安装依赖失败"
    elif command -v apk >/dev/null 2>&1; then
        apk add --no-cache curl ca-certificates iproute2 file tar gzip psmisc bash || err "apk 安装依赖失败"
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y curl ca-certificates iproute2 file tar gzip psmisc || err "dnf 安装依赖失败"
    elif command -v yum >/dev/null 2>&1; then
        yum install -y curl ca-certificates iproute2 file tar gzip psmisc || err "yum 安装依赖失败"
    elif command -v zypper >/dev/null 2>&1; then
        zypper install -y curl ca-certificates iproute2 file tar gzip psmisc || err "zypper 安装依赖失败"
    fi
}

# --- 2. 安全获取官方 WARP 原生凭证 ---
get_warp_profile() {
    say "正在向公网生成器获取官方 WARP 原生凭证..."
    local warpurl raw_pvk raw_wpv6 raw_res
    
    # 采用系统受信的 CA 证书链建立可信连接，防范中间人劫持
    # 仅允许 HTTPS 且强制 TLS>=1.2，拒绝明文与降级协商
    if command -v curl >/dev/null 2>&1; then
        warpurl=$(curl -sm6 --proto '=https' --tlsv1.2 https://warp.xijp.eu.org 2>/dev/null || true)
    elif command -v wget >/dev/null 2>&1; then
        warpurl=$(wget --https-only --tries=2 -qO- https://warp.xijp.eu.org 2>/dev/null || \
            wget --tries=2 -qO- https://warp.xijp.eu.org 2>/dev/null || true)
    fi
    warpurl=$(printf '%s' "$warpurl" | tr -d '\r' | tr -d '"')
    
    raw_pvk=$(echo "$warpurl" | grep -i "Private_key" | grep -oE "[A-Za-z0-9+/]{43}=" | head -n1 || true)
    raw_wpv6=$(echo "$warpurl" | grep -i "IPV6" | grep -oE "([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}" | head -n1 || true)
    if [[ -z "$raw_wpv6" ]]; then
        raw_wpv6=$(echo "$warpurl" | grep -i "IPV6" | grep -oE "([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}" | head -n1 || true)
    fi
    raw_res=$(echo "$warpurl" | grep -i "reserved" | grep -oE "\[[0-9]+,[[:space:]]*[0-9]+,[[:space:]]*[0-9]+\]" | head -n1 || true)

    # 纯 Bash 剪裁首尾空格，免除 xargs 调用可能引发的特殊字符碎断
    raw_pvk="${raw_pvk#"${raw_pvk%%[![:space:]]*}"}"; raw_pvk="${raw_pvk%"${raw_pvk##*[![:space:]]}"}"
    raw_wpv6="${raw_wpv6#"${raw_wpv6%%[![:space:]]*}"}"; raw_wpv6="${raw_wpv6%"${raw_wpv6##*[![:space:]]}"}"
    raw_res="${raw_res#"${raw_res%%[![:space:]]*}"}"; raw_res="${raw_res%"${raw_res##*[![:space:]]}"}"

    local pvk_valid=false
    local wpv6_valid=false
    local res_valid=false

    [[ "$raw_pvk" =~ ^[A-Za-z0-9+/]{43}=$ ]] && pvk_valid=true
    [[ "$raw_wpv6" =~ ^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$ ]] && wpv6_valid=true
    [[ "$raw_res" =~ ^\[[0-9]+,[[:space:]]*[0-9]+,[[:space:]]*[0-9]+\]$ ]] && res_valid=true

    local final_pvk final_wpv6 final_res
    
    if [ "$pvk_valid" = "true" ] && [ "$wpv6_valid" = "true" ] && [ "$res_valid" = "true" ]; then
        final_pvk="$raw_pvk"
        final_wpv6="$raw_wpv6"
        final_res="$raw_res"
        ok "成功拉取并验证动态 WARP 凭证。"
    else
        printf '\033[0;31m[SECURITY]\033[0m 警告: 远程 WARP 凭证获取/校验失败 (解析截断、格式不匹配或生成器不可达)。\n' >&2
        printf '\033[0;31m[SECURITY]\033[0m 即将启用脚本内置的预设凭证；预设凭证为公开值，仅适用于临时联调，不建议长期用于生产。\n' >&2
        printf '\033[0;31m[SECURITY]\033[0m 可在安装完成后手工写入 %s/warp_profile 覆盖 (WARP_PVK / WARP_RES / WARP_ENDPOINT / WARP_LOCAL_ADDR)。\n' "${ETC_DIR}" >&2
        final_pvk="52cuYFgCJXp0LAq7+nWJIbCXXgU9eGggOc+Hlfz5u6A="
        final_wpv6="2606:4700:110:8d8d:1845:c39f:2dd5:a03a"
        final_res="[215, 69, 233]"
    fi

    local has_v6=false
    # 多源探测：防范单一测试源在审查环境下因封锁或限速造成的检测漏判 [3]
    if curl -s6m3 https://icanhazip.com >/dev/null 2>&1 || curl -s6m3 https://6.ipw.cn >/dev/null 2>&1; then
        has_v6=true
    fi

    local endpoint="162.159.192.1"
    local local_address_json='["172.16.0.2/32"]'

    # sing-box 的 peers[].address / server 字段要求不带方括号的纯 IPv6 地址，
    # 带方括号会被配置校验直接拒绝（方括号仅用于 URL / SOCKS5 文本形式）。
    if [ "$has_v6" = "true" ]; then
        endpoint="2606:4700:d0::a29f:c001"
        local_address_json="[\"172.16.0.2/32\", \"${final_wpv6}/128\"]"
        say "检测到原生双栈环境，开启双栈内网代理，Endpoint 调整为 IPv6 节点。"
    else
        say "检测到单栈 (IPv4) 环境，主动剥离虚拟 IPv6 地址，消除半断网隐患。"
    fi

    mkdir -p "$ETC_DIR"
    # 以 mktemp 私有临时文件落盘后再收紧权限、原子 mv 覆盖，消除默认 umask 下
    # warp_profile（含私钥）短暂以宽松权限存在于磁盘上的暴露窗口。
    local warp_profile_tmp
    warp_profile_tmp="$(mktemp "${ETC_DIR}/.warp_profile.XXXXXX")" || err "无法创建 WARP 凭证临时文件"
    cat > "$warp_profile_tmp" <<EOF
WARP_PVK="${final_pvk}"
WARP_RES="${final_res}"
WARP_ENDPOINT="${endpoint}"
WARP_LOCAL_ADDR='${local_address_json}'
EOF
    chmod 0640 "$warp_profile_tmp"
    chown root:"$SERVICE_USER" "$warp_profile_tmp" 2>/dev/null || true
    mv -f -- "$warp_profile_tmp" "${ETC_DIR}/warp_profile"
    ok "WARP 凭证状态库建立完成。"
}

# --- 3. 进程原生切断器 & 动态版本探针 ---
kill_process_native() {
    # 优先只管理 NMU 自己的 systemd cgroup，避免误杀机器上的其他同名实例。
    local service pid
    for service in "$CF_SERVICE" "$XT_SERVICE" "$SB_SERVICE"; do
        systemctl stop "$service" >/dev/null 2>&1 || true
        pid="$(systemctl show -p MainPID --value "$service" 2>/dev/null || true)"
        if [[ "$pid" =~ ^[0-9]+$ && "$pid" -gt 1 ]] && kill -0 "$pid" 2>/dev/null; then
            kill -TERM "$pid" 2>/dev/null || true
            sleep 1
            kill -0 "$pid" 2>/dev/null && kill -KILL "$pid" 2>/dev/null || true
        fi
    done
}

get_local_sb_version() {
    if [[ -x "${BIN_DIR}/singbox" ]]; then
        local v
        v=$("${BIN_DIR}/singbox" version 2>/dev/null | awk '/sing-box version/{print $3}' | head -n1 || true)
        # 纯 Bash 去回车与首尾空白，风格与 get_warp_profile() 一致，免除 xargs 依赖
        v="${v//$'\r'/}"
        v="${v#"${v%%[![:space:]]*}"}"; v="${v%"${v##*[![:space:]]}"}"
        if [[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            echo "$v"
            return 0
        fi
    fi
    echo ""
    return 1
}

get_sb_version() {
    local redirect_url v
    # 优先用未认证也不计入 60 次/小时配额的重定向探测拿到最新稳定版标签，
    # 避免在同一 VPS 上与其他脚本/用户共享的 GitHub API 限流下频繁失败。
    redirect_url="$(curl -fsSLI --connect-timeout 4 --max-time 8 -o /dev/null -w '%{url_effective}' \
        "https://github.com/SagerNet/sing-box/releases/latest" 2>/dev/null || true)"
    v=$(printf '%s' "$redirect_url" | grep -oE '/tag/v[0-9]+\.[0-9]+\.[0-9]+' | sed -E 's#.*/tag/v##' | head -n1 || true)
    if [[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        echo "$v"
        return 0
    fi
    # 回退：重定向探测失败（网络问题或 GitHub 调整跳转形式）时，退回原有 API JSON 解析。
    local raw_json
    raw_json=$(curl -sL --connect-timeout 4 --max-time 8 -H "User-Agent: Mozilla/5.0" https://api.github.com/repos/SagerNet/sing-box/releases/latest 2>/dev/null || true)
    if [ -z "$raw_json" ]; then
        echo ""
        return
    fi
    v=$(echo "$raw_json" | grep '"tag_name":' | sed -E 's/.*"v?([^"]+)".*/\1/' | head -n1 || true)
    if [[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        echo "$v"
    else
        echo ""
    fi
}

create_env() {
    say "同步核心二进制组件..."
    
    systemctl stop "$CF_SERVICE" "$XT_SERVICE" "$SB_SERVICE" >/dev/null 2>&1 || true
    kill_process_native
    
    # 自动检索系统可用的无登录 shell，提升跨发行版（包括 Alpine / CentOS / Debian）下的环境兼容度
    local nologin_path="/bin/false"
    if [[ -f "/usr/sbin/nologin" ]]; then
        nologin_path="/usr/sbin/nologin"
    elif [[ -f "/sbin/nologin" ]]; then
        nologin_path="/sbin/nologin"
    fi

    # 将服务账号 HOME 与 root 持有的核心目录物理分离：
    # 先由 root 建立父目录，再注册账号，防止极简系统的 useradd/adduser
    # 因 Home 父路径不存在而中断；此阶段不创建最终 Home，避免 -m 与既有目录冲突。
    local service_home="${LIB_DIR}/home"
    mkdir -p "$ETC_DIR" "$LIB_DIR" "$BIN_DIR" "$LOG_DIR" || err "基础目录初始化失败"
    chmod 0750 "$ETC_DIR" "$LIB_DIR" "$BIN_DIR" "$LOG_DIR" || err "基础目录权限初始化失败"
    chown root:root "$ETC_DIR" "$LIB_DIR" "$BIN_DIR" "$LOG_DIR" || err "基础目录归属初始化失败"

    if ! id "$SERVICE_USER" >/dev/null 2>&1; then
        if command -v useradd >/dev/null 2>&1; then
            useradd -r -m -d "$service_home" -s "$nologin_path" "$SERVICE_USER" || err "用户创建失败"
        elif command -v adduser >/dev/null 2>&1; then
            adduser -S -h "$service_home" -s "$nologin_path" -D "$SERVICE_USER" || err "用户创建失败"
        else
            err "未找到可用的用户创建命令"
        fi
    elif command -v usermod >/dev/null 2>&1; then
        # 兼容旧安装：只更新 passwd 中的 HOME，不迁移或放宽核心目录权限。
        usermod -d "$service_home" "$SERVICE_USER" || err "服务账号 Home 更新失败"
    fi

    # 账号存在后再创建并收紧私有 Home；兼容 useradd -m、BusyBox adduser
    # 已自行创建 Home 或未创建 Home 的两种行为，且不会放宽核心父目录。
    mkdir -p "$service_home" || err "服务 Home 初始化失败"
    chown "$SERVICE_USER":"$SERVICE_USER" "$service_home" || err "服务 Home 归属初始化失败"
    chmod 0700 "$service_home" || err "服务 Home 权限初始化失败"

    local ARCH=""
    case "$(uname -m)" in
        x86_64|amd64) ARCH="amd64" ;;
        aarch64|arm64) ARCH="arm64" ;;
        *) err "不支持的 CPU 架构: $(uname -m)，仅支持 amd64/arm64" ;;
    esac
    
    # --- XTUNNEL 同步 ---
    # 最新 Go 核心由 GitHub Release 提供。每次安装都重新拉取同名资产，
    # 不再因旧二进制存在而跳过更新；/tmp 文件仍保留为人工离线覆盖入口。
    say "正在同步 xtunnel 最新核心..."
    local xt_tmp=""
    xt_tmp="$(mktemp "${BIN_DIR}/.xtunnel.${ARCH}.XXXXXX")" || err "无法创建 xtunnel 临时文件"
    register_cleanup_path "$xt_tmp"

    if [[ -f "/tmp/xtunnel" ]]; then
        install -m 0755 -- "/tmp/xtunnel" "$xt_tmp" || err "本地 xtunnel 导入失败"
    elif [[ -f "/tmp/xtunnel-linux-${ARCH}" ]]; then
        install -m 0755 -- "/tmp/xtunnel-linux-${ARCH}" "$xt_tmp" || err "本地架构核心导入失败"
    else
        local dl_url="${XT_RELEASE_BASE}/xtunnel-linux-${ARCH}"
        say "自 GitHub Release 拉取最新 AES-256-GCM 核心..."
        curl --fail --location --retry 3 --retry-all-errors --connect-timeout 8 --max-time 180 \
            --proto '=https' --tlsv1.2 -H "User-Agent: nmu-tunnel-installer/13.2" \
            "$dl_url" -o "$xt_tmp" || err "xtunnel 下载失败，可上传到 /tmp/xtunnel 后重试"

        # 固定 ${XT_RELEASE_TAG} 资产通过 GitHub Release API digest 校验，不请求不存在的 .sha256 旁车文件。
        verify_pinned_xtunnel_asset "$xt_tmp" "xtunnel-linux-${ARCH}"
    fi

    [[ -s "$xt_tmp" ]] || err "xtunnel 文件为空"
    verify_binary_elf_arch "$xt_tmp" "$ARCH" || err "xtunnel 不是有效的 ${ARCH} ELF 可执行文件"
    chmod 0755 "$xt_tmp"
    chown root:"$SERVICE_USER" "$xt_tmp"
    # 与 _do_update_xtunnel_core() 一致：首次安装同样要冒烟探测候选核心可运行且参数集正常。
    "$xt_tmp" -h 2>&1 | grep -q -- "-token" || "$xt_tmp" --help 2>&1 | grep -q -- "-token" || err "xtunnel 候选核心无法运行或参数集异常"
    mv -f -- "$xt_tmp" "${BIN_DIR}/xtunnel"
    ok "xtunnel 最新核心已完成原子替换。"

    # --- CLOUDFLARED 同步 ---
    say "正在同步 cloudflared 核心..."
    # 下载到私有 mktemp 文件并校验 ELF/架构后再原子替换；旧二进制在新版校验通过前保持不动。
    local cf_tmp=""
    cf_tmp="$(mktemp "${BIN_DIR}/.cloudflared.${ARCH}.XXXXXX")" || err "无法创建 cloudflared 临时文件"
    register_cleanup_path "$cf_tmp"
    curl -fL --retry 3 --connect-timeout 8 --max-time 180 --proto '=https' --tlsv1.2 \
        "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-${ARCH}" -o "$cf_tmp" \
        || { rm -f -- "$cf_tmp"; err "cloudflared 下载失败"; }
    chmod 0755 "$cf_tmp"
    verify_binary_elf_arch "$cf_tmp" "$ARCH" || { rm -f -- "$cf_tmp"; err "cloudflared ELF 或架构校验失败"; }
    "$cf_tmp" --version >/dev/null 2>&1 || { rm -f -- "$cf_tmp"; err "cloudflared 候选核心无法运行"; }
    chown root:"$SERVICE_USER" "$cf_tmp"
    mv -f -- "$cf_tmp" "${BIN_DIR}/cloudflared"
    
    # --- SING-BOX 版本协商与更新避免 ---
    local LOCAL_VER TARGET_VER
    LOCAL_VER=$(get_local_sb_version)
    
    if [[ -n "$LOCAL_VER" ]]; then
        TARGET_VER=$(get_sb_version)
        [[ -z "$TARGET_VER" ]] && TARGET_VER="$LOCAL_VER"
    else
        say "正在向 GitHub 检索 Sing-box 最新发行版..."
        TARGET_VER=$(get_sb_version)
        [[ -z "$TARGET_VER" ]] && TARGET_VER="1.11.4"
    fi

    local need_sb_update=true
    if [[ -x "${BIN_DIR}/singbox" ]] && [[ "$LOCAL_VER" = "$TARGET_VER" ]]; then
        need_sb_update=false
        say "本地已存版本 v${LOCAL_VER} 匹配目标版本 v${TARGET_VER}，跳过下载。"
    fi

    if [ "$need_sb_update" = "true" ]; then
        say "正在下载安装 Sing-box v${TARGET_VER}..."
        # 私有 mktemp 目录下载解压，校验通过后原子替换，旧二进制在此之前保持不动。
        local sb_work sb_bin
        sb_work="$(mktemp -d /tmp/nmu-sb-install.XXXXXX)" || err "无法创建 Sing-box 临时目录"
        register_cleanup_path "$sb_work"
        if curl -fL --retry 3 --connect-timeout 8 --max-time 180 --proto '=https' --tlsv1.2 \
            "https://github.com/SagerNet/sing-box/releases/download/v${TARGET_VER}/sing-box-${TARGET_VER}-linux-${ARCH}.tar.gz" -o "${sb_work}/sb.tar.gz"; then
            mkdir -p "${sb_work}/unpack"
            tar -zxf "${sb_work}/sb.tar.gz" -C "${sb_work}/unpack" || { rm -rf -- "$sb_work"; err "Sing-box 解压失败"; }
            sb_bin=$(find "${sb_work}/unpack" -type f -name "sing-box" | head -n1)
            if [[ -f "$sb_bin" ]]; then
                chmod 0755 "$sb_bin"
                verify_binary_elf_arch "$sb_bin" "$ARCH" || { rm -rf -- "$sb_work"; err "Sing-box ELF 或架构校验失败"; }
                "$sb_bin" version >/dev/null 2>&1 || { rm -rf -- "$sb_work"; err "Sing-box 候选核心无法运行"; }
                register_cleanup_path "${BIN_DIR}/singbox.new"
                install -m 0755 -- "$sb_bin" "${BIN_DIR}/singbox.new" && mv -f -- "${BIN_DIR}/singbox.new" "${BIN_DIR}/singbox" \
                    || { rm -rf -- "$sb_work"; err "Sing-box 安装失败"; }
            else
                rm -rf -- "$sb_work"
                err "解压包中未找到有效的 sing-box 二进制执行程序"
            fi
            rm -rf -- "$sb_work"
        else
            rm -rf -- "$sb_work"
            err "下载 Sing-box 失败"
        fi
    fi

    chmod 0755 "${BIN_DIR}/xtunnel" "${BIN_DIR}/cloudflared" "${BIN_DIR}/singbox" || err "组件赋权失败"
    chown root:"$SERVICE_USER" "${BIN_DIR}/xtunnel" "${BIN_DIR}/cloudflared" "${BIN_DIR}/singbox" || err "二进制归属设置失败"
    chmod 0750 "$LIB_DIR" "$BIN_DIR" || err "核心目录权限设置失败"
    chmod 0700 "${LIB_DIR}/home" || err "服务 Home 权限设置失败"
    chmod 0750 "$LOG_DIR" || err "日志目录权限设置失败"
    
    if command -v restorecon >/dev/null 2>&1; then
        say "检测到 SELinux 安全策略处于激活状态，重构二进制目录上下文标签..."
        restorecon -R "${BIN_DIR}" >/dev/null 2>&1 || true
    fi

    # 代码与二进制保持 root 所有；仅独立 Home 与日志目录授予服务账号写权限。
    chown root:"$SERVICE_USER" "$LIB_DIR" "$BIN_DIR" || err "核心目录归属分配失败"
    chown "$SERVICE_USER":"$SERVICE_USER" "${LIB_DIR}/home" "$LOG_DIR" || err "可写目录归属分配失败"
    
    # 👈 核心新增：自动触发系统层 UDP/QUIC 加速优化
    optimize_network_for_quic
}

# 🚀 核心新增：系统层 UDP/QUIC 极限加速与物理防火墙自适应放行函数
optimize_network_for_quic() {
    say "正在执行 QUIC / UDP 内核级传输加速与出站放行..."

    # 1. 扩容 Linux 内核 UDP/TCP 缓冲区并关闭空闲后慢启动。
    # 改为独立的 /etc/sysctl.d 配置：幂等覆盖，不再改写用户的 /etc/sysctl.conf，卸载时可干净移除。
    # 小内存 VPS（<1GB）若直接套用 64MB 上限，在并发连接较多时可能把物理内存挤爆导致 OOM，
    # 因此按 /proc/meminfo 的 MemTotal 收敛为 16MB，大于等于 1GB 的机器保持原 64MB 不变。
    mkdir -p "$(dirname "$SYSCTL_CONF")"
    local mem_total_kb=0 udp_buf_max=67108864
    mem_total_kb="$(awk '/^MemTotal:/{print $2; exit}' /proc/meminfo 2>/dev/null || echo 0)"
    [[ "$mem_total_kb" =~ ^[0-9]+$ ]] || mem_total_kb=0
    if (( mem_total_kb > 0 && mem_total_kb < 1048576 )); then
        udp_buf_max=16777216
        say "检测到物理内存小于 1GB (${mem_total_kb}kB)，UDP/TCP 缓冲区上限收敛为 16MB。"
    fi
    cat > "${SYSCTL_CONF}.tmp" <<EOF
# 由 NMU-Tunnel 生成，卸载时自动删除
net.core.rmem_max = ${udp_buf_max}
net.core.wmem_max = ${udp_buf_max}
net.ipv4.tcp_rmem = 4096 87380 ${udp_buf_max}
net.ipv4.tcp_wmem = 4096 65536 ${udp_buf_max}
net.ipv4.tcp_slow_start_after_idle = 0
EOF
    chmod 0644 "${SYSCTL_CONF}.tmp"; mv -f "${SYSCTL_CONF}.tmp" "$SYSCTL_CONF"
    sysctl --system >/dev/null 2>&1 || sysctl -p "$SYSCTL_CONF" >/dev/null 2>&1 || true
    ok "系统内核级 UDP 滑动缓冲区扩容（$(( udp_buf_max / 1048576 ))MB）与慢启动消除已就绪。"

    # 2. 仅放行必要的 QUIC 出站端口：UDP 443 用于标准 HTTP/3/WebTransport，
    # UDP 7844 用于 cloudflared QUIC。规则保持出站限定、幂等，不开放任何入站端口。
    # ufw/firewalld/原生 iptables 三者互斥：机器若已用 ufw 或 firewalld 管理防火墙，
    # 直接操作原生 iptables 会被其管理器在下次 reload/apply 时覆盖或冲突，因此改为 elif 链。
    local quic_port
    if command -v ufw >/dev/null 2>&1 && LC_ALL=C ufw status 2>/dev/null | grep -qx "Status: active"; then
        for quic_port in 443 7844; do
            ufw allow out "${quic_port}/udp" >/dev/null 2>&1 || err "UFW 放行 UDP ${quic_port} 失败"
        done
        ok "UFW 已放行 UDP 443/7844 出站通道。"
    elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then
        for quic_port in 443 7844; do
            firewall-cmd --permanent --direct --query-rule ipv4 filter OUTPUT 0 -p udp --dport "$quic_port" -j ACCEPT >/dev/null 2>&1 || \
                firewall-cmd --permanent --direct --add-rule ipv4 filter OUTPUT 0 -p udp --dport "$quic_port" -j ACCEPT >/dev/null 2>&1
            firewall-cmd --permanent --direct --query-rule ipv6 filter OUTPUT 0 -p udp --dport "$quic_port" -j ACCEPT >/dev/null 2>&1 || \
                firewall-cmd --permanent --direct --add-rule ipv6 filter OUTPUT 0 -p udp --dport "$quic_port" -j ACCEPT >/dev/null 2>&1
        done
        firewall-cmd --reload >/dev/null 2>&1 || err "Firewalld 重载失败"
        ok "Firewalld 已放行 UDP 443/7844 出站通道。"
    elif command -v iptables >/dev/null 2>&1; then
        for quic_port in 443 7844; do
            iptables -C OUTPUT -p udp --dport "$quic_port" -j ACCEPT >/dev/null 2>&1 || \
                iptables -I OUTPUT 1 -p udp --dport "$quic_port" -j ACCEPT
        done
        if [[ -f /proc/net/if_inet6 ]] && command -v ip6tables >/dev/null 2>&1; then
            for quic_port in 443 7844; do
                ip6tables -C OUTPUT -p udp --dport "$quic_port" -j ACCEPT >/dev/null 2>&1 || \
                    ip6tables -I OUTPUT 1 -p udp --dport "$quic_port" -j ACCEPT || true
            done
        fi
    fi
    ok "物理防火墙 QUIC 出站安全链配置完成。"
}

# --- 3.1 传输模式与 QUIC 尾程策略 ---
# 说明：CLOUDFLARED_PROTOCOL=quic 强制的是 VPS cloudflared 到 Cloudflare 边缘这一段使用 UDP/QUIC。
# xtunnel 的 ws/h2 是 Cloudflare/客户端到本机源站的应用层承载，两者不是同一个开关。
normalize_cloudflared_protocol() {
    local protocol="${1:-quic}"
    case "${protocol,,}" in
        quic|udp) printf '%s' "quic" ;;
        auto) printf '%s' "auto" ;;
        http2|h2) printf '%s' "http2" ;;
        *) return 1 ;;
    esac
}

normalize_cloudflared_edge_ip_version() {
    local version="${1:-4}"
    case "${version,,}" in
        4|ipv4) printf '%s' "4" ;;
        6|ipv6) printf '%s' "6" ;;
        auto|dual) printf '%s' "auto" ;;
        *) return 1 ;;
    esac
}

set_cloudflared_path() {
    require_root
    [[ -s "${ETC_DIR}/env" ]] || err "尚未安装或缺少 ${ETC_DIR}/env"
    local protocol edge_version tmp
    protocol="$(normalize_cloudflared_protocol "${1:-quic}")" || err "协议仅支持 quic、auto、http2"
    edge_version="$(normalize_cloudflared_edge_ip_version "${2:-4}")" || err "Edge IP 版本仅支持 4、auto、6"
    tmp="$(mktemp "${ETC_DIR}/.env.cf.XXXXXX")" || err "无法创建临时配置"
    awk -v protocol="$protocol" -v edge="$edge_version" '
        /^CLOUDFLARED_PROTOCOL=/{print "CLOUDFLARED_PROTOCOL=\"" protocol "\""; p=1; next}
        /^CLOUDFLARED_EDGE_IP_VERSION=/{print "CLOUDFLARED_EDGE_IP_VERSION=\"" edge "\""; e=1; next}
        {print}
        END{
            if(!p) print "CLOUDFLARED_PROTOCOL=\"" protocol "\""
            if(!e) print "CLOUDFLARED_EDGE_IP_VERSION=\"" edge "\""
        }
    ' "${ETC_DIR}/env" >"$tmp" || { rm -f "$tmp"; err "更新 Cloudflared 路径失败"; }
    chmod 0640 "$tmp"; chown root:"$SERVICE_USER" "$tmp" 2>/dev/null || true
    mv -f "$tmp" "${ETC_DIR}/env"
    write_units
    systemctl daemon-reload
    systemctl restart "$CF_SERVICE"
    ok "Cloudflared 已设置 protocol=$protocol, edge-ip-version=$edge_version"
}

normalize_server_egress_ip_strategy() {
    local strategy="${1:-4}"
    strategy="${strategy// /}"
    case "$strategy" in
        4|6|4,6|6,4) printf '%s' "$strategy" ;;
        *) return 1 ;;
    esac
}

set_server_egress_ip_strategy() {
    require_root
    [[ -s "${ETC_DIR}/env" ]] || err "尚未安装或缺少 ${ETC_DIR}/env"
    local requested normalized tmp
    requested="${1:-}"
    if [[ -z "${1:-}" && -t 0 ]]; then
        read -r -p "请输入服务端最终目标 IP 策略 [4|6|4,6|6,4，默认 4]: " requested
    fi
    requested="${requested:-4}"
    normalized="$(normalize_server_egress_ip_strategy "$requested")" || err "服务端目标 IP 策略仅支持 4、6、4,6、6,4"
    tmp="$(mktemp "${ETC_DIR}/.env.egress.XXXXXX")" || err "无法创建临时配置"
    awk -v strategy="$normalized" '
        /^SERVER_EGRESS_IP_STRATEGY=/{print "SERVER_EGRESS_IP_STRATEGY=\"" strategy "\""; done=1; next}
        {print}
        END{if(!done) print "SERVER_EGRESS_IP_STRATEGY=\"" strategy "\""}
    ' "${ETC_DIR}/env" >"$tmp" || { rm -f "$tmp"; err "更新服务端目标 IP 策略失败"; }
    chmod 0640 "$tmp"; chown root:"$SERVICE_USER" "$tmp" 2>/dev/null || true
    mv -f "$tmp" "${ETC_DIR}/env"
    write_units
    systemctl daemon-reload
    systemctl restart "$XT_SERVICE"
    ok "服务端最终目标 IP 策略已切换为 $normalized；Cloudflared QUIC 与 WARP 分流未改变。"
}

normalize_transport_mode() {
    local mode="${1:-auto}"
    case "${mode,,}" in
        ws|h1|websocket) printf '%s' "ws" ;;
        h2|http2) printf '%s' "h2" ;;
        h2-prefer|h2_prefer) printf '%s' "h2-prefer" ;;
        h3|http3|quic) printf '%s' "h3" ;;
        h3-prefer|h3_prefer) printf '%s' "h3-prefer" ;;
        auto) printf '%s' "auto" ;;
        *) return 1 ;;
    esac
}

xtunnel_help_text() {
    "${BIN_DIR}/xtunnel" -h 2>&1 || "${BIN_DIR}/xtunnel" --help 2>&1 || true
}

# 依次探测 --version、-version、-v，过滤掉误判为版本行的 Usage/帮助文本，
# 统一供 write_install_state() 与 check_core_updates_menu() 调用。
get_xtunnel_local_version() {
    [[ -x "${BIN_DIR}/xtunnel" ]] || { echo ""; return 1; }
    local out
    for flag in --version -version -v; do
        out="$("${BIN_DIR}/xtunnel" "$flag" 2>&1 | grep -vi '^usage' | head -n1 || true)"
        [[ -n "$out" ]] && { printf '%s' "$out"; return 0; }
    done
    echo ""
    return 1
}

# 只接受独立的 -ips 参数；旧核心不支持时不写入 ExecStart，避免服务因未知参数启动失败。
xtunnel_ips_supported() {
    local help="${1:-}"
    [[ -n "$help" ]] || help="$(xtunnel_help_text)"
    grep -Eq "(^|[[:space:]])-{1,2}ips([=[:space:]]|$)" <<<"$help"
}

# 只接受独立的通用 -transport 参数。-transport-h2-experimental、
# -transport-h3-native 和 -transport-datagram 不能被误判为 -transport。
xtunnel_generic_transport_supported() {
    local help="${1:-}"
    [[ -n "$help" ]] || help="$(xtunnel_help_text)"
    grep -Eq '^[[:space:]]*-transport([=[:space:]]|$)' <<<"$help"
}

xtunnel_mode_supported() {
    local mode="$1" help="${2:-}"
    [[ -n "$help" ]] || help="$(xtunnel_help_text)"
    case "$mode" in
        ws) return 0 ;;
        h2|h2-prefer)
            xtunnel_generic_transport_supported "$help" && grep -Eq '(^|[ ,|])h2(-prefer)?([ ,|]|$)' <<<"$help"
            ;;
        h3|h3-prefer)
            # 只有核心明确把 h3 暴露为生产 transport 值时才允许。
            # 单独存在 -transport-h3-native 实验探针不代表可承载生产业务。
            xtunnel_generic_transport_supported "$help" && grep -Eq '(^|[ ,|])h3(-prefer)?([ ,|]|$)' <<<"$help"
            ;;
        auto) return 0 ;;
        *) return 1 ;;
    esac
}

# 服务端 auto 与客户端“优选模式”不同：服务端不主动挑选唯一协议，而是在同一 TLS
# 入口并行接纳核心已实现的 WS/H2/H3。-transport 仅作为核心内部兼容偏好；旧核心
# 不认识 auto 时传 ws，仍不影响新版核心独立开放 H2/H3 服务端入口。
server_auto_admission_summary() {
    local help="${1:-}" modes="ws"
    [[ -n "$help" ]] || help="$(xtunnel_help_text)"
    xtunnel_mode_supported h2-prefer "$help" && modes="${modes},h2" || true
    xtunnel_mode_supported h3-prefer "$help" && modes="${modes},h3" || true
    printf '%s' "$modes"
}

resolve_server_transport_mode() {
    local requested="${1:-auto}" help="${2:-}" normalized
    normalized="$(normalize_transport_mode "$requested")" || return 1
    if [[ "$normalized" == "auto" ]]; then
        # 若核心原生声明 auto，直接交给核心；否则使用最安全的 ws 兼容值。
        # 新版 NMU 核心的服务端 WS/H2/H3 admission 与此偏好解耦。
        [[ -n "$help" ]] || help="$(xtunnel_help_text)"
        if xtunnel_generic_transport_supported "$help" && grep -Eq '(^|[ ,|])auto([ ,|]|$)' <<<"$help"; then
            printf '%s' "auto"
        else
            printf '%s' "ws"
        fi
        return 0
    fi
    resolve_transport_mode "$normalized"
}

resolve_transport_mode() {
    local requested normalized
    requested="${1:-auto}"
    normalized="$(normalize_transport_mode "$requested")" || err "不支持的传输模式: $requested"
    if [[ "$normalized" == "auto" ]]; then
        if xtunnel_mode_supported h3-prefer; then
            printf '%s' "h3-prefer"
        elif xtunnel_mode_supported h2-prefer; then
            printf '%s' "h2-prefer"
        else
            printf '%s' "ws"
        fi
        return 0
    fi
    if xtunnel_mode_supported "$normalized"; then
        printf '%s' "$normalized"
        return 0
    fi
    err "当前 xtunnel 核心未声明支持传输模式 $normalized。请先更新核心，或改用 auto/ws。"
}

set_transport_mode() {
    require_root
    [[ -s "${ETC_DIR}/env" ]] || err "尚未安装或缺少 ${ETC_DIR}/env"
    local requested="${1:-}" normalized tmp
    if [[ -z "$requested" && -t 0 ]]; then
        echo "可选模式: ws | h2-prefer | h2 | h3-prefer | h3 | auto"
        read -r -p "请输入传输模式 [auto]: " requested
    fi
    normalized="$(normalize_transport_mode "${requested:-auto}")" || err "传输模式无效"
    # 写入 env 前先校验当前核心能否启用该模式，避免写入后 write_units 失败留下坏配置。
    resolve_server_transport_mode "$normalized" >/dev/null 2>&1 || err "当前 xtunnel 核心不支持传输模式 ${normalized}，env 未被修改"
    tmp="$(mktemp "${ETC_DIR}/.env.transport.XXXXXX")" || err "无法创建临时配置"
    awk -v mode="$normalized" '
        BEGIN{done=0}
        /^TRANSPORT_MODE=/{print "TRANSPORT_MODE=\"" mode "\""; done=1; next}
        {print}
        END{if(!done) print "TRANSPORT_MODE=\"" mode "\""}
    ' "${ETC_DIR}/env" >"$tmp" || { rm -f "$tmp"; err "更新传输模式失败"; }
    chmod 0640 "$tmp"; chown root:"$SERVICE_USER" "$tmp" 2>/dev/null || true
    mv -f "$tmp" "${ETC_DIR}/env"
    write_units
    local effective
    effective="$(resolve_server_transport_mode "$normalized")"
    if [[ "$normalized" == "auto" ]]; then
        ok "Auto 已保存：服务端将按请求自动接纳 $(server_auto_admission_summary)，兼容启动参数=$effective"
    else
        ok "传输模式已保存: 请求=$normalized，启动参数=$effective"
    fi
    local cf_proto_now="quic"
    if [[ -r "${ETC_DIR}/env" ]]; then
        cf_proto_now="$(env_get CLOUDFLARED_PROTOCOL)"
        cf_proto_now="${cf_proto_now:-quic}"
    fi
    say "Cloudflared 尾程当前为 --protocol ${cf_proto_now}（可用 set-cloudflared-path 调整）。"
    if systemctl is-active --quiet "$XT_SERVICE" || systemctl is-active --quiet "$CF_SERVICE"; then
        systemctl restart "$XT_SERVICE" "$CF_SERVICE"
        ok "xtunnel 与 cloudflared 已重启。"
    fi
}

transport_status() {
    local configured="auto" effective="unknown" cf_proto="quic" cf_edge="4" server_egress="4"
    if [[ -r "${ETC_DIR}/env" ]]; then
        configured="$(env_get TRANSPORT_MODE)"
        cf_proto="$(env_get CLOUDFLARED_PROTOCOL)"
        cf_edge="$(env_get CLOUDFLARED_EDGE_IP_VERSION)"
        server_egress="$(env_get SERVER_EGRESS_IP_STRATEGY)"
    fi
    configured="${configured:-auto}"; cf_proto="${cf_proto:-quic}"; cf_edge="${cf_edge:-4}"; server_egress="${server_egress:-4}"
    if [[ -x "${BIN_DIR}/xtunnel" ]]; then effective="$(resolve_server_transport_mode "$configured" 2>/dev/null || echo unsupported)"; fi
    printf '配置传输模式: %s\n服务端启动参数: %s\n服务端自动接纳: %s\ncloudflared 尾程协议: %s / edge-ip-version=%s\n服务端最终目标 IP 策略: %s\n' "$configured" "$effective" "$(server_auto_admission_summary)" "$cf_proto" "$cf_edge" "$server_egress"
}

# 汇总展示当前配置与连接详情，供 TTY 菜单选项 19 与 CLI 子命令 `status` 共用。
# 凭据只做脱敏展示（是否已配置 + 末 4 位），绝不打印 TOKEN/SECRET/CF_TOKEN 明文。
show_config_summary_menu() {
    [[ -r "${ETC_DIR}/env" ]] || err "尚未安装或缺少 ${ETC_DIR}/env"
    local mask_token mask_secret mask_cf_token
    mask_token="$(env_get TOKEN)"; mask_secret="$(env_get SECRET)"; mask_cf_token="$(env_get CF_TOKEN)"
    mask_credential() {
        local v="$1"
        if [[ -z "$v" ]]; then printf '未配置'; elif (( ${#v} > 4 )); then printf '已配置 (****%s)' "${v: -4}"; else printf '已配置 (****)'; fi
    }
    local summary_ws_port summary_sb_port summary_metrics_port summary_transport summary_cf_protocol summary_cf_edge summary_egress summary_extra_domains summary_domain=""
    summary_ws_port="$(env_get WS_PORT)"
    summary_sb_port="$(env_get SB_PORT)"
    summary_metrics_port="$(env_get METRICS_PORT)"
    summary_transport="$(env_get TRANSPORT_MODE)"; summary_transport="${summary_transport:-auto}"
    summary_cf_protocol="$(env_get CLOUDFLARED_PROTOCOL)"; summary_cf_protocol="${summary_cf_protocol:-quic}"
    summary_cf_edge="$(env_get CLOUDFLARED_EDGE_IP_VERSION)"; summary_cf_edge="${summary_cf_edge:-4}"
    summary_egress="$(env_get SERVER_EGRESS_IP_STRATEGY)"; summary_egress="${summary_egress:-4}"
    summary_extra_domains="$(env_get EXTRA_DOMAINS)"
    if [[ -n "$summary_metrics_port" ]]; then
        local summary_metrics_data
        summary_metrics_data="$(curl -fsS --connect-timeout 2 --max-time 4 "http://127.0.0.1:${summary_metrics_port}/metrics" 2>/dev/null || true)"
        summary_domain="$(printf '%s' "$summary_metrics_data" | grep 'userHostname=' | sed -E 's/.*userHostname="https?:\/\/([^"]+)".*/\1/' | head -n1 || true)"
    fi
    echo "===================== 当前配置与连接详情 ====================="
    printf 'WS_PORT: %s\nSB_PORT: %s\nMETRICS_PORT: %s\n' "${summary_ws_port:-未配置}" "${summary_sb_port:-未配置}" "${summary_metrics_port:-未配置}"
    printf 'TRANSPORT_MODE: %s\nCLOUDFLARED_PROTOCOL: %s\nCLOUDFLARED_EDGE_IP_VERSION: %s\nSERVER_EGRESS_IP_STRATEGY: %s\n' "$summary_transport" "$summary_cf_protocol" "$summary_cf_edge" "$summary_egress"
    printf 'EXTRA_DOMAINS: %s\n' "${summary_extra_domains:-无}"
    printf 'TOKEN: %s\nSECRET: %s\nCF_TOKEN: %s\n' "$(mask_credential "$mask_token")" "$(mask_credential "$mask_secret")" "$(mask_credential "$mask_cf_token")"
    if [[ -n "$summary_domain" ]]; then
        printf '临时隧道域名: https://%s\n' "$summary_domain"
    else
        printf '临时隧道域名: 未探测到（固定域名模式或 cloudflared 未就绪，请检查 CF Dashboard）\n'
    fi
    echo "================================================================"
}

# --- 4. 配置文件生成与安全并流算法 ---
# 按 schema 渲染 sing-box 配置到 stdout。
# 依赖调用方 write_configs 的局部变量（Bash 动态作用域）：sb_port domains endpoint local_addr pvk res。
#
# 关键前提：xtunnel 以 -f socks5:// 作为服务端运行时自行解析目标域名并发出数字 IP 的 SOCKS5 请求，
# 因此 domain_suffix 规则永远不会命中。必须开启域名嗅探，由 sing-box 从 TLS SNI / HTTP Host
# 还原真实域名后再做 WARP 精确分流。两种 schema 的开启方式不同，不能混用：
#   sing-box >= 1.11 (endpoints)：route.rules 首条写 { "action": "sniff" }
#   sing-box <  1.11 (legacy)  ：socks inbound 写 sniff + sniff_override_destination
render_singbox_config() {
    local schema="$1" wg_block
    if [[ "$schema" == "endpoints" ]]; then
        wg_block=$(cat <<EOW
  "endpoints": [
    {
      "type": "wireguard",
      "tag": "warp",
      "address": ${local_addr},
      "private_key": "${pvk}",
      "mtu": 1360,
      "peers": [
        {
          "address": "${endpoint}",
          "port": 2408,
          "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
          "allowed_ips": ["0.0.0.0/0", "::/0"],
          "reserved": ${res}
        }
      ]
    }
  ],
EOW
)
        cat <<EOF
{
  "log": { "level": "warn", "timestamp": false },
  "inbounds": [
    { "type": "socks", "listen": "127.0.0.1", "listen_port": ${sb_port} }
  ],
  "outbounds": [
    { "type": "direct", "tag": "direct" }
  ],
${wg_block}
  "route": {
    "rules": [
      { "action": "sniff" },
      { "domain_suffix": [ ${domains} ], "outbound": "warp" }
    ],
    "final": "direct"
  }
}
EOF
    else
        cat <<EOF
{
  "log": { "level": "warn", "timestamp": false },
  "inbounds": [
    {
      "type": "socks",
      "listen": "127.0.0.1",
      "listen_port": ${sb_port},
      "sniff": true,
      "sniff_override_destination": true
    }
  ],
  "outbounds": [
    { "type": "direct", "tag": "direct" },
    {
      "type": "wireguard",
      "tag": "warp",
      "server": "${endpoint}",
      "server_port": 2408,
      "local_address": ${local_addr},
      "private_key": "${pvk}",
      "peer_public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
      "reserved": ${res},
      "mtu": 1360
    }
  ],
  "route": {
    "rules": [
      { "domain_suffix": [ ${domains} ], "outbound": "warp" }
    ],
    "final": "direct"
  }
}
EOF
    fi
}

# 生成本地尚未被监听的内部端口，避免与既有服务撞端口导致首次拉起时的就绪探测误判。
local_port_is_listening() {
    local port="$1" port_hex
    port_hex=$(printf '%04X' "$port")
    if command -v ss >/dev/null 2>&1; then
        ss -lntu 2>/dev/null | grep -E -q "(^|:)${port}[[:space:]]" && return 0
    elif command -v netstat >/dev/null 2>&1; then
        netstat -lntu 2>/dev/null | grep -E -q "(^|:)${port}[[:space:]]" && return 0
    fi
    grep -q -E "^[[:space:]]*[0-9]+:[[:space:]]+[0-9A-F]{8}:${port_hex}" /proc/net/tcp 2>/dev/null && return 0
    grep -q -E "^[[:space:]]*[0-9]+:[[:space:]]+[0-9A-F]{32}:${port_hex}" /proc/net/tcp6 2>/dev/null && return 0
    return 1
}

pick_free_local_port() {
    local low="$1" high="$2" attempt=0 port span
    span=$(( high - low + 1 ))
    while (( attempt < 20 )); do
        port=$(( low + RANDOM % span ))
        if ! local_port_is_listening "$port"; then
            printf '%s' "$port"
            return 0
        fi
        attempt=$(( attempt + 1 ))
    done
    # 连续 20 次均被占用时退回旧的纯随机行为，保持安装流程不中断。
    printf '%s' "$(( low + RANDOM % span ))"
}

write_configs() {
    say "配置写入中..."

    # 参数优先级：显式环境变量 > 已安装配置 > 交互输入/默认值。
    # 自动化升级未传参数时继承现有值，防止 Token、Secret、端口和域名被空值覆盖。
    local token="${TOKEN-}" ws_port="${WS_PORT-}" cf_token="${CF_TOKEN-}"
    local extra_domains="${EXTRA_DOMAINS-}" secret="${SECRET-}"
    local fallback_proxy="${FALLBACK_PROXY-}" transport_mode="${TRANSPORT_MODE-}" cf_protocol="${CLOUDFLARED_PROTOCOL-}" cf_edge_ip="${CLOUDFLARED_EDGE_IP_VERSION-}"
    local server_egress_ip_strategy="${SERVER_EGRESS_IP_STRATEGY-}"
    local env_token="" env_ws_port="" env_cf_token="" env_extra_domains="" env_secret="" env_fallback_proxy="" env_transport_mode="" env_cf_protocol="" env_cf_edge_ip="" env_server_egress_ip_strategy=""
    local sb_port="" m_port=""
    if [[ -f "${ETC_DIR}/env" ]]; then
        local line key value
        while IFS= read -r line || [[ -n "$line" ]]; do
            [[ "$line" =~ ^[[:space:]]*# ]] && continue
            [[ "$line" =~ ^[[:space:]]*$ ]] && continue
            if [[ "$line" =~ ^([A-Z0-9_]+)=(.*)$ ]]; then
                key="${BASH_REMATCH[1]}"; value="${BASH_REMATCH[2]}"
                value="${value//$'\r'/}"; value="${value#\"}"; value="${value%\"}"
                value="${value//\\\"/\"}"; value="${value//\\\\/\\}"
                case "$key" in
                    TOKEN) env_token="$value" ;;
                    WS_PORT) env_ws_port="$value" ;;
                    CF_TOKEN) env_cf_token="$value" ;;
                    EXTRA_DOMAINS) env_extra_domains="$value" ;;
                    SECRET) env_secret="$value" ;;
                    FALLBACK_PROXY) env_fallback_proxy="$value" ;;
                    TRANSPORT_MODE) env_transport_mode="$value" ;;
                    CLOUDFLARED_PROTOCOL) env_cf_protocol="$value" ;;
                    CLOUDFLARED_EDGE_IP_VERSION) env_cf_edge_ip="$value" ;;
                    SERVER_EGRESS_IP_STRATEGY) env_server_egress_ip_strategy="$value" ;;
                    SB_PORT) sb_port="$value" ;;
                    METRICS_PORT) m_port="$value" ;;
                esac
            fi
        done < "${ETC_DIR}/env"
    fi
    # 显式清空哨兵：交互层用 “-” 表达“清空并保持为空”，普通空字符串仍视为“未传值/继承旧值”。
    # 先记录清空意图，再归一化变量值，避免“输入 - 清空”被 env 旧值静默覆盖。
    local clear_cf_token=false clear_extra_domains=false clear_secret=false clear_transport_mode=false
    [[ "$cf_token" == "$NMU_CLEAR_SENTINEL" ]] && clear_cf_token=true
    [[ "$extra_domains" == "$NMU_CLEAR_SENTINEL" ]] && clear_extra_domains=true
    [[ "$secret" == "$NMU_CLEAR_SENTINEL" ]] && clear_secret=true
    [[ "$transport_mode" == "$NMU_CLEAR_SENTINEL" ]] && clear_transport_mode=true
    [[ "$cf_token" == "$NMU_CLEAR_SENTINEL" ]] && cf_token=""
    [[ "$extra_domains" == "$NMU_CLEAR_SENTINEL" ]] && extra_domains=""
    [[ "$secret" == "$NMU_CLEAR_SENTINEL" ]] && secret=""
    [[ "$transport_mode" == "$NMU_CLEAR_SENTINEL" ]] && transport_mode=""
    [[ -n "$token" ]] || token="$env_token"
    [[ -n "$ws_port" ]] || ws_port="$env_ws_port"
    [[ -n "$cf_token" || "$clear_cf_token" == "true" ]] || cf_token="$env_cf_token"
    [[ -n "$extra_domains" || "$clear_extra_domains" == "true" ]] || extra_domains="$env_extra_domains"
    [[ -n "$secret" || "$clear_secret" == "true" ]] || secret="$env_secret"
    [[ -n "$fallback_proxy" ]] || fallback_proxy="$env_fallback_proxy"
    [[ -n "$transport_mode" || "$clear_transport_mode" == "true" ]] || transport_mode="$env_transport_mode"
    [[ -n "$cf_protocol" ]] || cf_protocol="$env_cf_protocol"
    [[ -n "$cf_edge_ip" ]] || cf_edge_ip="$env_cf_edge_ip"
    [[ -n "$server_egress_ip_strategy" ]] || server_egress_ip_strategy="$env_server_egress_ip_strategy"
    transport_mode="${transport_mode:-auto}"
    cf_protocol="$(normalize_cloudflared_protocol "${cf_protocol:-quic}")" || err "CLOUDFLARED_PROTOCOL 无效"
    cf_edge_ip="$(normalize_cloudflared_edge_ip_version "${cf_edge_ip:-4}")" || err "CLOUDFLARED_EDGE_IP_VERSION 无效"
    server_egress_ip_strategy="$(normalize_server_egress_ip_strategy "${server_egress_ip_strategy:-4}")" || err "SERVER_EGRESS_IP_STRATEGY 无效"
    fallback_proxy=${fallback_proxy:-https://www.debian.org}

    if [[ -z "$token" ]]; then
        if [ -t 0 ]; then
            read -p "请输入隧道连接 Token: " token
            [[ -z "$token" ]] && err "Token 不能为空"
        else
            err "检测到无头 (Headless) 自动安装，请设置 TOKEN 环境变量。"
        fi
    fi

    if [[ -z "$ws_port" ]]; then
        if [ -t 0 ]; then
            read -p "本地监听端口 (默认 56908): " ws_port
        fi
        ws_port=${ws_port:-56908}
    fi

    if [[ -z "$cf_token" && "$clear_cf_token" != "true" ]]; then
        if [ -t 0 ]; then
            read -p "CF Tunnel Token (留空用临时域名): " cf_token
        fi
    fi

    if [[ -z "$env_transport_mode" && -z "${TRANSPORT_MODE-}" && "$clear_transport_mode" != "true" && -t 0 ]]; then
        echo "服务端传输模式: ws | h2-prefer | h2 | h3-prefer | h3 | auto"
        read -r -p "选择传输模式 [auto]: " transport_mode
        transport_mode="${transport_mode:-auto}"
    fi
    transport_mode="$(normalize_transport_mode "$transport_mode")" || err "TRANSPORT_MODE 无效"

    if [[ -z "$extra_domains" && "$clear_extra_domains" != "true" ]]; then
        if [ -t 0 ]; then
            read -p "追加分流域名 (逗号隔开，不改变默认分流): " extra_domains
        fi
    fi

    [[ "$token" != *$'\n'* && "$token" != *$'\r'* ]] || err "Token 不允许包含换行符"
    [[ "$secret" != *$'\n'* && "$secret" != *$'\r'* ]] || err "Secret 不允许包含换行符"
    if [[ -n "$secret" ]]; then
        (( ${#secret} >= 32 )) || err "最新核心要求 Secret 至少 32 字节"
        [[ "$secret" != "$token" ]] || err "Token 与 Secret 不能相同"
    fi
    [[ "$ws_port" =~ ^[0-9]+$ ]] && (( ws_port >= 1 && ws_port <= 65535 )) || err "WS_PORT 必须是 1-65535 的有效端口"
    [[ "$fallback_proxy" =~ ^https?://[^[:space:]]+$ ]] || err "伪装目标必须是合法的 http:// 或 https:// URL"

    # 内部端口已在函数入口从既有环境中恢复；首次安装时才生成新端口（最多 20 次避让已监听端口）。
    sb_port=${sb_port:-$(pick_free_local_port 40001 50000)}
    m_port=${m_port:-$(pick_free_local_port 30001 40000)}

    local pvk res endpoint local_addr
    local warp_profile_loaded=false
    if [ -f "${ETC_DIR}/warp_profile" ]; then
        # 按键值解析，不 source：避免配置文件内容被当作 shell 代码执行
        local wl wk wv
        while IFS= read -r wl || [[ -n "$wl" ]]; do
            wl="${wl//$'\r'/}"
            [[ "$wl" =~ ^[[:space:]]*(WARP_PVK|WARP_RES|WARP_ENDPOINT|WARP_LOCAL_ADDR)=(.*)$ ]] || continue
            wk="${BASH_REMATCH[1]}"; wv="${BASH_REMATCH[2]}"
            wv="${wv#\'}"; wv="${wv%\'}"; wv="${wv#\"}"; wv="${wv%\"}"
            case "$wk" in
                WARP_PVK) [[ "$wv" =~ ^[A-Za-z0-9+/=]{40,60}$ ]] && pvk="$wv" ;;
                WARP_RES) [[ "$wv" =~ ^\[[0-9,\ ]+\]$ ]] && res="$wv" ;;
                WARP_ENDPOINT)
                    # 剥离可能残留的方括号；sing-box 只接受纯 IPv6 文本
                    wv="${wv#[}"; wv="${wv%]}"
                    if [[ "$wv" =~ ^[A-Za-z0-9.:-]+$ ]]; then
                        endpoint="$wv"
                        warp_profile_loaded=true
                    fi
                    ;;
                WARP_LOCAL_ADDR) [[ "$wv" =~ ^\[[\"0-9a-fA-F:./,\ ]+\]$ ]] && local_addr="$wv" ;;
            esac
        done < "${ETC_DIR}/warp_profile"
    fi

    pvk=${pvk:-"52cuYFgCJXp0LAq7+nWJIbCXXgU9eGggOc+Hlfz5u6A="}
    res=${res:-"[215, 69, 233]"}
    endpoint=${endpoint:-"162.159.192.1"}
    # 禁止静默降级：只有 warp_profile 缺失、损坏或未取到 WARP_ENDPOINT 时才提示 IPv4 回落；
    # 单栈 IPv4 VPS 本就通过 warp_profile 正常写入 162.159.192.1，不应被误报为降级。
    if [[ "$warp_profile_loaded" != "true" && "$endpoint" != *:* ]]; then
        printf '\033[0;33m[WARNING]\033[0m 未取到可用 IPv6 WARP Endpoint，已回落到 IPv4 %s。\n' "$endpoint" >&2
        printf '\033[0;33m[WARNING]\033[0m 该回落路径依赖 VPS 本机 IPv4 直连 WARP，可能触发既有 IPv6 超时问题；请执行 nmu install 重新生成或手工修正 %s/warp_profile。\n' "${ETC_DIR}" >&2
    fi
    local_addr=${local_addr:-'["172.16.0.2/32"]'}

    # 对写入 EnvironmentFile 的敏感值进行双引号与反斜杠安全转义，防止 Systemd 加载词法断裂
    local esc_token esc_cf_token esc_extra_domains esc_secret esc_fallback_proxy
    esc_token="${token//\\/\\\\}"; esc_token="${esc_token//\"/\\\"}"
    esc_cf_token="${cf_token//\\/\\\\}"; esc_cf_token="${esc_cf_token//\"/\\\"}"
    esc_extra_domains="${extra_domains//\\/\\\\}"; esc_extra_domains="${esc_extra_domains//\"/\\\"}"
    esc_secret="${secret//\\/\\\\}"; esc_secret="${esc_secret//\"/\\\"}"
    esc_fallback_proxy="${fallback_proxy//\\/\\\\}"; esc_fallback_proxy="${esc_fallback_proxy//\"/\\\"}" # 👈 新增

    # 基础分流，不侵扰原有链路
    local base_domains=("netflix.com" "nflxvideo.net" "nflximg.net" "nflxso.net" "nflxext.com" "nflxsearch.net" "fast.com")
    local domain_array=() bd ad d
    for bd in "${base_domains[@]}"; do
        domain_array+=("\"$bd\"")
    done

    # 清洗追加分流
    if [[ -n "$extra_domains" ]]; then
        # 利用 Bash read 数组功能安全地按分隔符分裂字符串，免除 set -f 导致的全局会话通配符失效副作用 [3]
        local extra_array
        read -r -a extra_array <<< "${extra_domains//,/ }"
        for d in "${extra_array[@]}"; do
            # 纯 Bash 剥除外侧空格
            d="${d#"${d%%[![:space:]]*}"}"; d="${d%"${d##*[![:space:]]}"}"
            if [[ -n "$d" ]]; then
                # 严格域名校验，防止引号/反斜杠等字符注入 singbox.json
                [[ "$d" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$ ]] || err "追加分流域名不合法：${d}"
                d="${d,,}"
                local is_duplicate=false
                for bd in "${base_domains[@]}"; do
                    if [[ "$d" == "$bd" ]]; then
                        is_duplicate=true
                        break
                    fi
                done
                for ad in "${domain_array[@]}"; do
                    if [[ "\"$d\"" == "$ad" ]]; then
                        is_duplicate=true
                        break
                    fi
                done
                if [ "$is_duplicate" = "false" ]; then
                    domain_array+=("\"$d\"")
                fi
            fi
        done
    fi

    local domains
    domains=$(printf ",%s" "${domain_array[@]}")
    domains=${domains:1}

    # 环境变量保存：域名全部校验通过后才落盘，避免非法输入留下半更新状态
    local env_tmp
    env_tmp="$(mktemp "${ETC_DIR}/.env.XXXXXX")" || err "无法创建环境文件临时文件"
    cat > "$env_tmp" <<EOF
WS_PORT="${ws_port}"
SB_PORT="${sb_port}"
METRICS_PORT="${m_port}"
TOKEN="${esc_token}"
CF_TOKEN="${esc_cf_token}"
EXTRA_DOMAINS="${esc_extra_domains}"
SECRET="${esc_secret}"
FALLBACK_PROXY="${esc_fallback_proxy}"
TRANSPORT_MODE="${transport_mode}"
CLOUDFLARED_PROTOCOL="${cf_protocol}"
CLOUDFLARED_EDGE_IP_VERSION="${cf_edge_ip}"
SERVER_EGRESS_IP_STRATEGY="${server_egress_ip_strategy}"
EOF
    chmod 0640 "$env_tmp"; chown root:"$SERVICE_USER" "$env_tmp" 2>/dev/null || true
    mv -f "$env_tmp" "${ETC_DIR}/env"

    # sing-box 配置按核心版本自适应：>=1.11 使用 endpoints(wireguard)，更旧核心使用 legacy wireguard outbound。
    # 先写入临时文件并用 singbox check 校验，失败则尝试另一种 schema，全部通过后才原子替换正式配置。
    local sb_ver sb_major=0 sb_minor=0 schema_primary schema_alt
    sb_ver="$(get_local_sb_version 2>/dev/null || true)"
    if [[ "$sb_ver" =~ ^([0-9]+)\.([0-9]+) ]]; then sb_major="${BASH_REMATCH[1]}"; sb_minor="${BASH_REMATCH[2]}"; fi
    if (( sb_major > 1 || (sb_major == 1 && sb_minor >= 11) )); then
        schema_primary="endpoints"; schema_alt="legacy"
    else
        schema_primary="legacy"; schema_alt="endpoints"
    fi

    local sb_tmp schema check_output="" sb_ok=false
    sb_tmp="$(mktemp "${ETC_DIR}/.singbox.XXXXXX")" || err "无法创建 sing-box 临时配置"
    for schema in "$schema_primary" "$schema_alt"; do
        render_singbox_config "$schema" > "$sb_tmp"
        chmod 0640 "$sb_tmp"; chown root:"$SERVICE_USER" "$sb_tmp" 2>/dev/null || true
        say "正在进行配置文件语法哨兵级检测 (sing-box ${sb_ver:-未知}, schema=${schema})..."
        if check_output=$("${BIN_DIR}/singbox" check -c "$sb_tmp" 2>&1); then
            sb_ok=true
            break
        fi
    done
    if [[ "$sb_ok" != "true" ]]; then
        say "\033[0;31m配置文件语法校验失败，原始错误反馈如下：\033[0m"
        echo "$check_output"
        rm -f "$sb_tmp"
        err "Sing-box 语法检测未通过。安装终止。"
    fi
    mv -f "$sb_tmp" "${ETC_DIR}/singbox.json"
    ok "语法检测通过 (schema=${schema})。"

    chown -R root:"$SERVICE_USER" "$ETC_DIR"
    chmod 0750 "$ETC_DIR" # root 可写，服务组仅可读取并穿越目录
    # 文件 0640、目录 0750：避免对 credentials / trusted-digests 子目录误用 0640 导致服务组无法穿越
    local _p
    for _p in "${ETC_DIR}"/* "${ETC_DIR}"/.[!.]*; do
        [[ -e "$_p" ]] || continue
        if [[ -d "$_p" ]]; then
            chmod 0750 "$_p"; find "$_p" -type d -exec chmod 0750 {} + 2>/dev/null || true; find "$_p" -type f -exec chmod 0640 {} + 2>/dev/null || true
        else
            chmod 0640 "$_p"
        fi
    done
}

# --- 5. Systemd 级联单元部署 ---
write_units() {
    say "部署 Systemd 级联链路..."

    # 以已原子落盘的 EnvironmentFile 为唯一运行参数快照，避免函数局部变量、
    # sudo 环境清理或无人值守升级导致 unit 写入空 Token/端口。
    local unit_token="" unit_secret="" unit_fallback="" unit_ws_port="" unit_sb_port=""
    # 显式初始化循环局部量：EOF补偿条件与空行过滤只能引用 unit_line，
    # 同时避免空文件在 set -u 下首次 read 失败时触发未绑定变量。
    local unit_cf_token="" unit_metrics_port="" unit_line="" unit_key="" unit_value="" unit_cf_edge_ip="4"
    local unit_transport_mode="auto" unit_transport_effective="ws" unit_transport_arg="" unit_ips_arg="" unit_cf_protocol="quic" unit_server_egress_ip_strategy="4"
    # 单次写 unit 期间只拉起一次 xtunnel -h，缓存后交给下方各探测函数复用，
    # 避免 write_units() 一次调用内重复拉起多个 xtunnel 子进程。
    local xt_help
    xt_help="$(xtunnel_help_text)"
    [[ -s "${ETC_DIR}/env" ]] || err "环境文件不存在或为空，拒绝生成空参数 Systemd 单元"
    while IFS= read -r unit_line || [[ -n "$unit_line" ]]; do
        [[ "$unit_line" =~ ^[[:space:]]*# ]] && continue
        [[ "$unit_line" =~ ^[[:space:]]*$ ]] && continue
        if [[ "$unit_line" =~ ^([A-Z0-9_]+)=(.*)$ ]]; then
            unit_key="${BASH_REMATCH[1]}"; unit_value="${BASH_REMATCH[2]}"
            unit_value="${unit_value//$'\r'/}"
            unit_value="${unit_value#\"}"; unit_value="${unit_value%\"}"
            unit_value="${unit_value//\\\"/\"}"; unit_value="${unit_value//\\\\/\\}"
            case "$unit_key" in
                TOKEN) unit_token="$unit_value" ;; SECRET) unit_secret="$unit_value" ;;
                FALLBACK_PROXY) unit_fallback="$unit_value" ;; WS_PORT) unit_ws_port="$unit_value" ;;
                SB_PORT) unit_sb_port="$unit_value" ;; CF_TOKEN) unit_cf_token="$unit_value" ;;
                METRICS_PORT) unit_metrics_port="$unit_value" ;;
                TRANSPORT_MODE) unit_transport_mode="$unit_value" ;;
                CLOUDFLARED_PROTOCOL) unit_cf_protocol="$unit_value" ;;
                CLOUDFLARED_EDGE_IP_VERSION) unit_cf_edge_ip="$unit_value" ;;
                SERVER_EGRESS_IP_STRATEGY) unit_server_egress_ip_strategy="$unit_value" ;;
            esac
        fi
    done < "${ETC_DIR}/env"
    [[ -n "$unit_token" ]] || err "环境文件中的 TOKEN 为空，拒绝写入不可用 unit"
    [[ "$unit_ws_port" =~ ^[0-9]+$ ]] && (( unit_ws_port >= 1 && unit_ws_port <= 65535 )) || err "环境文件中的 WS_PORT 无效"
    [[ "$unit_sb_port" =~ ^[0-9]+$ ]] && (( unit_sb_port >= 1 && unit_sb_port <= 65535 )) || err "环境文件中的 SB_PORT 无效"
    [[ "$unit_metrics_port" =~ ^[0-9]+$ ]] && (( unit_metrics_port >= 1 && unit_metrics_port <= 65535 )) || err "环境文件中的 METRICS_PORT 无效"
    [[ -n "$unit_fallback" ]] || unit_fallback="https://www.debian.org"
    unit_cf_protocol="$(normalize_cloudflared_protocol "${unit_cf_protocol:-quic}")" || err "CLOUDFLARED_PROTOCOL 仅支持 quic、auto、http2"
    unit_cf_edge_ip="$(normalize_cloudflared_edge_ip_version "${unit_cf_edge_ip:-4}")" || err "CLOUDFLARED_EDGE_IP_VERSION 仅支持 4、auto、6"
    unit_server_egress_ip_strategy="$(normalize_server_egress_ip_strategy "${unit_server_egress_ip_strategy:-4}")" || err "SERVER_EGRESS_IP_STRATEGY 仅支持 4、6、4,6、6,4"
    unit_transport_mode="$(normalize_transport_mode "${unit_transport_mode:-auto}")" || err "环境文件中的 TRANSPORT_MODE 无效"
    unit_transport_effective="$(resolve_server_transport_mode "$unit_transport_mode" "$xt_help")" || err "当前核心无法启用 ${unit_transport_mode}"
    # V26 WS-LTS 仅暴露 -transport-h2-experimental 等能力探针，不支持通用
    # -transport。只有帮助文本存在独立 -transport 参数时才写入 ExecStart。
    if xtunnel_generic_transport_supported "$xt_help"; then
        unit_transport_arg=" -transport ${unit_transport_effective}"
    else
        unit_transport_arg=""
        unit_transport_effective="core-default-ws"
    fi
    if xtunnel_ips_supported "$xt_help"; then
        unit_ips_arg=" -ips \"${unit_server_egress_ip_strategy}\""
    else
        unit_ips_arg=""
        say "当前 xtunnel 核心不支持 -ips，已跳过该参数。"
    fi
    local unit_admission_modes
    unit_admission_modes="$(server_auto_admission_summary "$xt_help")"
    if [[ "$unit_transport_mode" == "auto" ]]; then
        say "服务端自动接纳: ${unit_admission_modes}；兼容启动参数=${unit_transport_effective}；Cloudflared 尾程=${unit_cf_protocol}"
    else
        say "应用层传输: 配置=${unit_transport_mode}，启动参数=${unit_transport_effective}；服务端可接纳=${unit_admission_modes}"
    fi
    [[ "$unit_fallback" =~ ^https?://[^[:space:]]+$ ]] || err "环境文件中的 FALLBACK_PROXY 无效"
    if [[ -n "$unit_secret" ]]; then
        (( ${#unit_secret} >= 32 )) || err "环境文件中的 SECRET 少于 32 字节"
        [[ "$unit_secret" != "$unit_token" ]] || err "环境文件中的 TOKEN 与 SECRET 不能相同"
    fi

    # 每个原始值只进入一次统一编码器，防止分字段重复处理造成 $$ 继续膨胀为 $$$。
    # 编码顺序固定：反斜杠、双引号、字面量 $、systemd % specifier。
    systemd_escape_exec_arg() {
        local value="$1"
        value="${value//\\/\\\\}"
        value="${value//\"/\\\"}"
        value="${value//\$/\$\$}"
        value="${value//%/%%}"
        printf '%s' "$value"
    }
    unit_token="$(systemd_escape_exec_arg "$unit_token")"
    unit_secret="$(systemd_escape_exec_arg "$unit_secret")"
    unit_fallback="$(systemd_escape_exec_arg "$unit_fallback")"
    # cf_token_raw 保留原始未转义值专供 EnvironmentFile 使用：该转义器只为 ExecStart
    # 命令行语境设计（转义 % systemd specifier 等），env 文件不应套用同一套转义规则。
    local unit_cf_token_raw="$unit_cf_token"
    unit_cf_token="$(systemd_escape_exec_arg "$unit_cf_token")"

    # 非毁灭性单向拉起链：sing-box -> xtunnel -> cloudflared。
    # 三个服务均独立 enable，仅用 After 约束开机顺序；串行就绪等待由 start_all 负责。
    # 不使用 Requires/PartOf/BindsTo，单层故障或热重载不会反向级联销毁。
    # 1. Singbox Unit
    cat > "/etc/systemd/system/${SB_SERVICE}.new" <<EOF
[Unit]
Description=NMU Singbox Base
After=network.target

[Service]
ExecStart=${BIN_DIR}/singbox run -c ${ETC_DIR}/singbox.json
# 由 systemd 向主进程发送 SIGHUP，实现配置原位重载；\$MAINPID 必须延迟到 unit 运行时展开。
ExecReload=/bin/kill -HUP \$MAINPID
User=${SERVICE_USER}
Group=${SERVICE_USER}
Environment=HOME=${LIB_DIR}/home
ReadWritePaths=${LIB_DIR}/home ${LOG_DIR}
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

    # 2. xtunnel Unit
    cat > "/etc/systemd/system/${XT_SERVICE}.new" <<EOF
[Unit]
Description=NMU xtunnel Core
After=network.target ${SB_SERVICE}

[Service]
# 不再加载 EnvironmentFile：所有运行参数已在下方 ExecStart 中以 CLI 参数显式给出，
# 额外注入 env 既冗余，又会让 Token/Secret 同时暴露给服务环境变量。
EOF
    # 分支必须依据刚从落盘 env 读取并校验过的局部快照，不能依赖可能被 sudo 清理、
    # 未导出或仍保留旧值的调用方变量 SECRET。拼接为 unit_secret_arg 后只写一次
    # ExecStart，避免两条几乎相同的 heredoc 分支随改动漂移出不一致。
    local unit_secret_arg=""
    [[ -n "$unit_secret" ]] && unit_secret_arg=" -secret \"${unit_secret}\""
    cat >> "/etc/systemd/system/${XT_SERVICE}.new" <<EOF
ExecStart=${BIN_DIR}/xtunnel -l wss://127.0.0.1:${unit_ws_port} -token "${unit_token}" -f socks5://127.0.0.1:${unit_sb_port}${unit_secret_arg} -fallback-proxy "${unit_fallback}"${unit_transport_arg}${unit_ips_arg} -quiet
EOF
    cat >> "/etc/systemd/system/${XT_SERVICE}.new" <<EOF
User=${SERVICE_USER}
Group=${SERVICE_USER}
Environment=HOME=${LIB_DIR}/home
ReadWritePaths=${LIB_DIR}/home ${LOG_DIR}
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

    # 3. cloudflared Unit
    cat > "/etc/systemd/system/${CF_SERVICE}.new" <<EOF
[Unit]
Description=NMU Cloudflared Exit
After=network.target ${XT_SERVICE}

[Service]
# 不加载 EnvironmentFile：连接参数全部由下方 ExecStart 的 CLI 参数给定。
# 原生直启 cloudflared，分支在生成 unit 时确定，不再保留常驻 Shell 包装。
EOF
    # 与模板中实际写入的局部快照保持同一作用域，避免 sudo 环境清理或旧全局值
    # 导致固定 Tunnel 与临时域名模式判断错位。
    if [[ -n "$unit_cf_token" ]]; then
        say "固定 Tunnel 提示：WS-LTS Origin 请在 Cloudflare 控制台保持 service=https://localhost:${unit_ws_port} 且 http2Origin=false。"
        # Token 不再出现在 ExecStart 命令行（可被同机其他用户通过 /proc/<pid>/cmdline 读取），
        # 改为落盘到仅 root 与服务账号可读的 0640 凭据文件，由 EnvironmentFile 注入。
        mkdir -p "$CREDENTIALS_DIR" || err "无法创建凭据目录"
        chmod 0750 "$CREDENTIALS_DIR" || true
        chown root:"$SERVICE_USER" "$CREDENTIALS_DIR" 2>/dev/null || true
        local cf_cred_tmp
        cf_cred_tmp="$(mktemp "${CREDENTIALS_DIR}/.cf-tunnel.env.XXXXXX")" || err "无法创建 Cloudflare Token 凭据临时文件"
        printf 'TUNNEL_TOKEN=%s\n' "${unit_cf_token_raw}" > "$cf_cred_tmp"
        chmod 0640 "$cf_cred_tmp"
        chown root:"$SERVICE_USER" "$cf_cred_tmp" 2>/dev/null || true
        mv -f -- "$cf_cred_tmp" "${CREDENTIALS_DIR}/cf-tunnel.env"
        cat >> "/etc/systemd/system/${CF_SERVICE}.new" <<EOF
EnvironmentFile=${CREDENTIALS_DIR}/cf-tunnel.env
ExecStart=${BIN_DIR}/cloudflared --no-autoupdate tunnel --protocol ${unit_cf_protocol} --edge-ip-version ${unit_cf_edge_ip} --metrics 127.0.0.1:${unit_metrics_port} run
EOF
    else
        # 未启用固定 Tunnel：清理可能残留的旧凭据文件，避免陈旧 Token 误留磁盘。
        rm -f -- "${CREDENTIALS_DIR}/cf-tunnel.env" 2>/dev/null || true
        cat >> "/etc/systemd/system/${CF_SERVICE}.new" <<EOF
ExecStart=${BIN_DIR}/cloudflared --no-autoupdate tunnel --protocol ${unit_cf_protocol} --edge-ip-version ${unit_cf_edge_ip} --url https://127.0.0.1:${unit_ws_port} --no-tls-verify --metrics 127.0.0.1:${unit_metrics_port}
EOF
    fi
    cat >> "/etc/systemd/system/${CF_SERVICE}.new" <<EOF
User=${SERVICE_USER}
Group=${SERVICE_USER}
Environment=HOME=${LIB_DIR}/home
ReadWritePaths=${LIB_DIR}/home ${LOG_DIR}
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

    # 原子替换：全部生成成功后才覆盖正式 unit
    local _u
    for _u in "${SB_SERVICE}" "${XT_SERVICE}" "${CF_SERVICE}"; do
        chmod 644 "/etc/systemd/system/${_u}.new"
        mv -f "/etc/systemd/system/${_u}.new" "/etc/systemd/system/${_u}"
    done
    systemctl daemon-reload
}

# --- 6. 本地端口就绪监测与串行引导拉起 ---
wait_for_local_port() {
    local port=$1
    local name=$2
    local max_wait=15
    local wait_time=0
    local port_hex
    port_hex=$(printf '%04X' "$port")
    while true; do
        local check_ok=false
        # 渐进式多路兼容性端口探针设计，解决无 ss/netstat 的超精简极简容器/Alpine 环境兼容死局
        if command -v ss >/dev/null 2>&1; then
            ss -lnt 2>/dev/null | grep -E -q "(^|:)${port}([[:space:]]|$)" && check_ok=true
        elif command -v netstat >/dev/null 2>&1; then
            netstat -lnt 2>/dev/null | grep -E -q "(^|:)${port}([[:space:]]|$)" && check_ok=true
        # 精确匹配 local_address 列首字段，防止匹配到远端出站的目标端口（rem_address 列）产生就绪状态抢跑
        elif grep -q -E "^[[:space:]]*[0-9]+:[[:space:]]+[0-9A-F]{8}:${port_hex}" /proc/net/tcp 2>/dev/null; then
            check_ok=true
        fi

        if [ "$check_ok" = "true" ]; then
            break
        fi

        if [ $wait_time -ge $max_wait ]; then
            err "本地套接字端口 ${port} (${name}) 绑定超时，组件启动可能异常。"
        fi
        sleep 1
        wait_time=$((wait_time + 1))
    done
    ok "本地套接字端口 ${port} (${name}) 绑定就绪。"
}

start_all() {
    say "正在激活隧道链路..."
    systemctl daemon-reload
    # 三个服务均独立开机自启，顺序由 After 约束。
    systemctl enable "$XT_SERVICE" "$CF_SERVICE" >/dev/null 2>&1 || true
    systemctl enable "$SB_SERVICE" >/dev/null 2>&1

    local ws_port sb_port metrics_port
    # 重构读取：采用纯 Bash 正则表达式提取首个等号前后的键值对，防御包含等号的 Token 与密钥，且过滤 CRLF 换行符
    if [ -f "${ETC_DIR}/env" ]; then
         while IFS= read -r line || [[ -n "$line" ]]; do
            [[ "$line" =~ ^[[:space:]]*# ]] && continue
            [[ "$line" =~ ^[[:space:]]*$ ]] && continue
            if [[ "$line" =~ ^([A-Z0-9_]+)=(.*)$ ]]; then
                local key="${BASH_REMATCH[1]}"
                local value="${BASH_REMATCH[2]}"
                value="${value//$'\r'/}"
                value="${value#\"}"
                value="${value%\"}"
                value="${value//\\\"/\"}"
                value="${value//\\\\/\\}"
                case "$key" in
                    WS_PORT) ws_port="$value" ;;
                    SB_PORT) sb_port="$value" ;;
                    METRICS_PORT) metrics_port="$value" ;;
                esac
            fi
        done < "${ETC_DIR}/env"
    fi
    ws_port=${ws_port:-56908}
    sb_port=${sb_port:-40001}

    # 强时序串行拉起控制
    say "正在拉起基础路由层 (Sing-box)..."
    systemctl start "$SB_SERVICE" || err "无法拉起 Sing-box 基础服务"
    wait_for_local_port "$sb_port" "Sing-box SOCKS5"

    say "正在拉起隧道核心桥接层 (xtunnel)..."
    systemctl start "$XT_SERVICE" || err "无法拉起 xtunnel 传输服务"
    wait_for_local_port "$ws_port" "xtunnel WebSocket"

    say "正在拉起公网出口层 (cloudflared)..."
    systemctl start "$CF_SERVICE" || err "无法拉起 cloudflared 出口服务"
    
    say "正在检测链路整体就绪状态..."
    sleep 5
    
    if ! systemctl is-active --quiet "$CF_SERVICE"; then
        say "\033[0;31m检测到链路物理终端异常，正在提取故障日志...\033[0m"
        journalctl -u "$SB_SERVICE" -u "$XT_SERVICE" -u "$CF_SERVICE" --no-pager -n 20
        err "链路激活失败。"
    fi

    ok "隧道链路已全面就绪。"
    
    if [[ -n "$metrics_port" ]]; then
        local metrics_data domain
        metrics_data=$(curl -s --connect-timeout 2 "http://127.0.0.1:${metrics_port}/metrics" 2>/dev/null || true)
        domain=$(echo "$metrics_data" | grep 'userHostname=' | sed -E 's/.*userHostname="https?:\/\/([^"]+)".*/\1/' | head -n1 || true)
        if [[ -n "$domain" ]]; then
            say "连接地址: https://$domain"
        else
            say "固定域名模式运行中，请检查 CF Dashboard。"
        fi
    fi
}

# --- 7. 交互功能业务块 ---
run_install_interactive() {
    require_root
    install_deps
    get_warp_profile
    create_env
    
    # 交互升级自动读取现有配置。直接回车保留原值，可选项输入单个 - 表示清空。
    local token="" ws_port="" cf_token="" extra_domains="" secret="" fallback_proxy=""
    local old_token="" old_ws_port="" old_cf_token="" old_extra_domains="" old_secret="" old_fallback_proxy=""
    if [[ -f "${ETC_DIR}/env" ]]; then
        local line key value
        while IFS= read -r line || [[ -n "$line" ]]; do
            if [[ "$line" =~ ^([A-Z0-9_]+)=(.*)$ ]]; then
                key="${BASH_REMATCH[1]}"; value="${BASH_REMATCH[2]}"
                value="${value//$'\r'/}"; value="${value#\"}"; value="${value%\"}"
                value="${value//\\\"/\"}"; value="${value//\\\\/\\}"
                case "$key" in
                    TOKEN) old_token="$value" ;; WS_PORT) old_ws_port="$value" ;;
                    CF_TOKEN) old_cf_token="$value" ;; EXTRA_DOMAINS) old_extra_domains="$value" ;;
                    SECRET) old_secret="$value" ;; FALLBACK_PROXY) old_fallback_proxy="$value" ;;
                esac
            fi
        done < "${ETC_DIR}/env"
    fi
    read -r -p "1. Token [回车保留现有值]: " token; token=${token:-$old_token}
    [[ -n "$token" ]] || err "Token 不能为空"
    read -r -p "2. 本地监听端口 [${old_ws_port:-56908}]: " ws_port; ws_port=${ws_port:-${old_ws_port:-56908}}
    read -r -p "3. CF Tunnel Token [回车保留，输入 - 清空]: " cf_token
    [[ "$cf_token" == "-" ]] && cf_token="$NMU_CLEAR_SENTINEL" || cf_token=${cf_token:-$old_cf_token}
    read -r -p "4. 追加分流域名 [回车保留，输入 - 清空]: " extra_domains
    [[ "$extra_domains" == "-" ]] && extra_domains="$NMU_CLEAR_SENTINEL" || extra_domains=${extra_domains:-$old_extra_domains}
    read -r -s -p "5. AES-256-GCM Secret [回车保留，输入 - 清空]: " secret; printf '\n'
    [[ "$secret" == "-" ]] && secret="$NMU_CLEAR_SENTINEL" || secret=${secret:-$old_secret}
    read -r -p "6. 伪装目标 [${old_fallback_proxy:-https://www.debian.org}]: " fallback_proxy
    fallback_proxy=${fallback_proxy:-${old_fallback_proxy:-https://www.debian.org}}

    TOKEN="$token"
    WS_PORT="$ws_port"
    CF_TOKEN="$cf_token"
    EXTRA_DOMAINS="$extra_domains"
    SECRET="$secret"
	FALLBACK_PROXY="$fallback_proxy" # 👈 新增传递

    write_configs
    write_units
    start_all
    write_install_state || true
    cleanup_maintenance_files
}

stop_services_menu() {
    say "正在关停服务..."
    systemctl stop "$CF_SERVICE" "$XT_SERVICE" "$SB_SERVICE" >/dev/null 2>&1 || true
    kill_process_native
    ok "服务已成功停止。"
}

view_logs_menu() {
    say "正在实时加载日志，按 Ctrl+C 退出..."
    journalctl -u "$SB_SERVICE" -u "$XT_SERVICE" -u "$CF_SERVICE" -f
}

uninstall_menu() {
    require_root
    say "正在卸载环境..."
    systemctl disable --now "$CF_SERVICE" "$XT_SERVICE" "$SB_SERVICE" || true
    kill_process_native
    rm -f /etc/systemd/system/nmu-*.service
    systemctl daemon-reload
    [[ "$ETC_DIR" == "/etc/$APP_NAME" && "$LIB_DIR" == "/var/lib/$APP_NAME" && "$LOG_DIR" == "/var/log/$APP_NAME" ]] || err "卸载路径安全校验失败"
    rm -rf --one-file-system -- "$ETC_DIR" "$LIB_DIR" "$LOG_DIR"
    # 清理快捷命令、脚本副本、更新锁与内核参数配置
    rm -f -- /usr/local/bin/nmu "$SYSCTL_CONF" /run/lock/nmu-tunnel-update.lock
    rm -rf --one-file-system -- /usr/local/lib/nmu-tunnel /run/lock/nmu-tunnel-update.lock.d
    sysctl --system >/dev/null 2>&1 || true
    
    if command -v userdel >/dev/null 2>&1; then
        userdel -r "$SERVICE_USER" || true
    elif command -v deluser >/dev/null 2>&1; then
        deluser "$SERVICE_USER" || true
    fi
    
    ok "服务已彻底卸载，相关物理文件已全部清理。"
}

# --- 8. 追加分流域名专用模块 (热追加并流算法) ---
append_split_domains_menu() {
    require_root
    if [ ! -f "${ETC_DIR}/env" ]; then
        err "未检测到已安装的 NMU-Tunnel 配置环境，请先选择选项 1 进行安装。"
    fi

    # 彻底解决局部命名遮蔽缺陷：采用纯 Bash 正则表达式提取第一个 "=" 键值，完美复原 Base64 加解密凭证，屏蔽换行符干扰
    local cur_ws_port="" cur_token="" cur_cf_token="" cur_extra_domains="" cur_secret="" cur_fallback_proxy="" # 👈 新增
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ "$line" =~ ^[[:space:]]*# ]] && continue
        [[ "$line" =~ ^[[:space:]]*$ ]] && continue
        if [[ "$line" =~ ^([A-Z0-9_]+)=(.*)$ ]]; then
            local key="${BASH_REMATCH[1]}"
            local value="${BASH_REMATCH[2]}"
            value="${value//$'\r'/}"
            value="${value#\"}"
            value="${value%\"}"
            value="${value//\\\"/\"}"
            value="${value//\\\\/\\}"
            case "$key" in
                WS_PORT) cur_ws_port="$value" ;;
                TOKEN) cur_token="$value" ;;
                CF_TOKEN) cur_cf_token="$value" ;;
                EXTRA_DOMAINS) cur_extra_domains="$value" ;;
                SECRET) cur_secret="$value" ;;
                FALLBACK_PROXY) cur_fallback_proxy="$value" ;; # 👈 新增
            esac
        fi
    done < "${ETC_DIR}/env"

    local current_extras="${cur_extra_domains}"
    say "当前已配置的追加分流域名: ${current_extras:-无}"
    read -p "请输入需要新增的追加分流域名 (多个用逗号隔开): " new_domains
    [[ -z "$new_domains" ]] && err "输入内容为空，未做任何更改。"

    # 合并新旧追加域名组：统一小写、去空格并去重，避免
    # “Netflix.com” 与 “netflix.com”、“a.com,a.com” 之类的重复规则堆积。
    local merged_extras="" dom merged_domains=()
    for dom in ${current_extras//,/ } ${new_domains//,/ }; do
        dom="${dom#"${dom%%[![:space:]]*}"}"
        dom="${dom%"${dom##*[![:space:]]}"}"
        dom="${dom,,}"
        [[ -n "$dom" ]] || continue
        case " ${merged_domains[*]-} " in
            *" ${dom} "*) continue ;;
        esac
        merged_domains+=("$dom")
    done
    [[ ${#merged_domains[@]} -gt 0 ]] || err "未解析到有效的追加域名。"
    local IFS=,
    merged_extras="${merged_domains[*]}"
    unset IFS

    # 将解析出的参数安全载入当前环境，避免因多余的分流添加导致重新弹窗询问连接口令
    TOKEN="$cur_token" \
    WS_PORT="$cur_ws_port" \
    CF_TOKEN="$cur_cf_token" \
    EXTRA_DOMAINS="$merged_extras" \
    SECRET="$cur_secret" \
    FALLBACK_PROXY="$cur_fallback_proxy" \
    write_configs

    # 仅刷新分流路由层，避免 xtunnel / cloudflared 级联重启。
    say "正在热加载 Sing-box 分流规则，保持隧道核心与公网出口在线..."
    # 分流规则只属于 sing-box。重载该层即可，xtunnel 与 cloudflared 保持连接不断流。
    if systemctl reload "$SB_SERVICE" 2>/dev/null; then
        ok "Sing-box 已完成原位 reload，隧道链路未重启。"
    else
        systemctl restart "$SB_SERVICE"
    fi
    
    ok "分流规则追加成功！新规则已即时生效。"
    say "当前最新合并追加域名列表: $merged_extras"
}


# --- 8.0 长期维护基础设施：状态、事务、诊断与清理 ---
ensure_lts_dirs() {
    mkdir -p "$ETC_DIR" "$LIB_DIR" "$BIN_DIR" "$LOG_DIR" "$BACKUP_DIR" "$STAGING_DIR" "$METRICS_DIR" "$CREDENTIALS_DIR" 2>/dev/null || true
    chmod 0750 "$ETC_DIR" "$LIB_DIR" "$BIN_DIR" "$LOG_DIR" "$BACKUP_DIR" "$STAGING_DIR" "$METRICS_DIR" "$CREDENTIALS_DIR" 2>/dev/null || true
}

write_install_state() {
    ensure_lts_dirs
    local tmp arch sbv cfv xtv
    arch="$(get_arch 2>/dev/null || uname -m)"
    sbv="$(get_local_sb_version 2>/dev/null || true)"
    cfv="$(get_cloudflared_local_version 2>/dev/null || true)"
    xtv="$(get_xtunnel_local_version 2>/dev/null || true)"
    tmp="$(mktemp "${LIB_DIR}/.install-state.XXXXXX")" || return 1
    cat >"$tmp" <<EOF
INSTALL_VERSION=${SCRIPT_VERSION}
CONFIG_SCHEMA=${CONFIG_SCHEMA}
UNIT_SCHEMA=${UNIT_SCHEMA}
ARCH=${arch}
XTUNNEL_VERSION=${xtv:-unknown}
SINGBOX_VERSION=${sbv:-unknown}
CLOUDFLARED_VERSION=${cfv:-unknown}
UPDATED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
EOF
    chmod 0640 "$tmp"; chown root:"$SERVICE_USER" "$tmp" 2>/dev/null || true
    mv -f "$tmp" "$STATE_FILE"
}

transaction_begin() {
    local component="$1" backup="$2" candidate="$3" tmp
    ensure_lts_dirs
    tmp="$(mktemp "${LIB_DIR}/.update-transaction.XXXXXX")" || err "无法创建更新事务"
    cat >"$tmp" <<EOF
COMPONENT=${component}
STATE=prepared
BACKUP=${backup}
CANDIDATE=${candidate}
STARTED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
EOF
    chmod 0600 "$tmp"; mv -f "$tmp" "$TXN_FILE"
}

transaction_state() {
    local state="$1" tmp
    [[ -f "$TXN_FILE" ]] || return 0
    tmp="$(mktemp "${LIB_DIR}/.update-transaction.XXXXXX")" || return 1
    awk -v state="$state" 'BEGIN{done=0} /^STATE=/{print "STATE=" state; done=1; next} {print} END{if(!done) print "STATE=" state}' "$TXN_FILE" >"$tmp"
    chmod 0600 "$tmp"; mv -f "$tmp" "$TXN_FILE"
}

transaction_commit() {
    transaction_state committed
    rm -f -- "$TXN_FILE"
    write_install_state || true
}

# 在“尚未替换旧二进制”阶段失败时调用：标记 aborted 并清除事务。
# 此时系统里仍是旧二进制，无需也不应回滚；若不标记，进程被强杀后
# recover_interrupted_transaction() 会把 prepared/stopped 也当作半完成更新而回滚。
transaction_abort() {
    transaction_state aborted
    rm -f -- "$TXN_FILE"
}

recover_interrupted_transaction() {
    [[ -f "$TXN_FILE" ]] || return 0
    # 若存在活跃的更新进程持有更新锁，说明事务正在被该进程正常推进，
    # 此处并发读取/回滚会与其竞争，直接让路，避免双写或误回滚。
    read_update_lock_owner || true
    if update_lock_owner_alive "$UPDATE_LOCK_OWNER_PID" "$UPDATE_LOCK_OWNER_START"; then
        return 0
    fi
    local component state backup target service
    component="$(awk -F= '$1=="COMPONENT"{print substr($0,index($0,"=")+1)}' "$TXN_FILE")"
    state="$(awk -F= '$1=="STATE"{print substr($0,index($0,"=")+1)}' "$TXN_FILE")"
    backup="$(awk -F= '$1=="BACKUP"{print substr($0,index($0,"=")+1)}' "$TXN_FILE")"
    [[ "$state" == "committed" ]] && { rm -f "$TXN_FILE"; return 0; }
    case "$component" in
        xtunnel) target="${BIN_DIR}/xtunnel"; service="$XT_SERVICE" ;;
        singbox) target="${BIN_DIR}/singbox"; service="$SB_SERVICE" ;;
        cloudflared) target="${BIN_DIR}/cloudflared"; service="$CF_SERVICE" ;;
        *) say "发现未知更新事务，保留 $TXN_FILE 供人工检查"; return 1 ;;
    esac
    say "检测到未完成的 ${component} 更新事务 (${state})，执行安全恢复..."
    if [[ -f "$backup" ]]; then
        systemctl stop "$service" >/dev/null 2>&1 || true
        install -m 0755 -- "$backup" "${target}.recovery" || err "事务恢复失败"
        chown root:"$SERVICE_USER" "${target}.recovery" 2>/dev/null || true
        mv -f "${target}.recovery" "$target"
        # 与 _do_rollback_core() 保持一致：还原二进制后按组件重建 unit/配置，
        # 避免旧核心与误留的新版 unit 参数或配置不匹配导致启动异常。
        case "$component" in
            xtunnel) write_units || true ;;
            singbox) write_configs </dev/null || true ;;
        esac
        systemctl daemon-reload
        systemctl start "$service" >/dev/null 2>&1 || true
    fi
    rm -f -- "$TXN_FILE"
}

# --- GNU coreutils 与 BSD/BusyBox 双栈探测：-c 与 -f 在两套实现下含义完全不同，
# 因此先按 GNU 取格式化值，格式不符时再退回 BSD 形式，避免把格式串当成路径。
portable_file_inode() {
    local path="$1" value
    value="$(stat -c '%i' -- "$path" 2>/dev/null || true)"
    [[ "$value" =~ ^[0-9]+$ ]] || value="$(stat -f '%i' -- "$path" 2>/dev/null || true)"
    [[ "$value" =~ ^[0-9]+$ ]] || return 1
    printf '%s' "$value"
}

portable_file_mode() {
    local path="$1" value
    value="$(stat -c '%a' -- "$path" 2>/dev/null || true)"
    [[ "$value" =~ ^[0-7]{3,4}$ ]] || value="$(stat -f '%Lp' -- "$path" 2>/dev/null || true)"
    [[ "$value" =~ ^[0-7]{3,4}$ ]] || return 1
    printf '%s' "$value"
}

portable_mtime_epoch() {
    local path="$1" value
    value="$(stat -c %Y -- "$path" 2>/dev/null || true)"
    if [[ ! "$value" =~ ^[0-9]+$ ]]; then
        value="$(stat -f %m -- "$path" 2>/dev/null || true)"
    fi
    [[ "$value" =~ ^[0-9]+$ ]] || return 1
    printf '%s' "$value"
}

cleanup_older_than() {
    local directory="$1" max_age="$2" mode="$3" entry mtime now
    [[ -d "$directory" ]] || return 0
    now="$(date +%s)"
    for entry in "$directory"/* "$directory"/.[!.]* "$directory"/..?*; do
        [[ -e "$entry" || -L "$entry" ]] || continue
        mtime="$(portable_mtime_epoch "$entry" || true)"
        [[ "$mtime" =~ ^[0-9]+$ ]] || continue
        (( now - mtime > max_age )) || continue
        case "$mode" in
            tree) rm -rf -- "$entry" ;;
            file) [[ -f "$entry" || -L "$entry" ]] && rm -f -- "$entry" ;;
        esac
    done
}

cleanup_maintenance_files() {
    ensure_lts_dirs
    # 完全不调用 find，兼容 BusyBox/Alpine。staging 清理目录树，metrics 只清理文件。
    cleanup_older_than "$STAGING_DIR" 86400 tree
    cleanup_older_than "$METRICS_DIR" 2592000 file
}

capture_runtime_baseline() {
    local label="$1" out="${METRICS_DIR}/${label}-$(date -u +%Y%m%dT%H%M%SZ).txt" metrics_port
    ensure_lts_dirs
    # 服务端模式的 xtunnel 不开放 56900/debug/status，只探测 cloudflared metrics 端口。
    metrics_port="$(env_get METRICS_PORT)"
    {
        echo "timestamp=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        echo "script_version=$SCRIPT_VERSION"
        systemctl is-active "$SB_SERVICE" "$XT_SERVICE" "$CF_SERVICE" 2>/dev/null || true
        if [[ -n "$metrics_port" ]]; then
            curl -fsS --connect-timeout 2 --max-time 4 "http://127.0.0.1:${metrics_port}/metrics" 2>/dev/null | head -n 20 || true
        fi
        free -m 2>/dev/null || true
        df -h "$LIB_DIR" 2>/dev/null || true
    } >"$out"
    chmod 0640 "$out" 2>/dev/null || true
}

full_chain_health_check() {
    local ws_port sb_port metrics_port
    ws_port="$(env_get WS_PORT)"
    sb_port="$(env_get SB_PORT)"
    metrics_port="$(env_get METRICS_PORT)"
    systemctl is-active --quiet "$SB_SERVICE" || return 1
    systemctl is-active --quiet "$XT_SERVICE" || return 1
    systemctl is-active --quiet "$CF_SERVICE" || return 1
    [[ -z "$sb_port" ]] || wait_for_local_port "$sb_port" "Sing-box" >/dev/null 2>&1 || return 1
    [[ -z "$ws_port" ]] || wait_for_local_port "$ws_port" "xtunnel" >/dev/null 2>&1 || return 1

    # 服务端模式的 xtunnel 不开放 127.0.0.1:56900/debug/status（仅客户端有），故不作为必检项；
    # 以 cloudflared metrics 的 /ready 或 /metrics 作为出口层探针。
    [[ -z "$metrics_port" ]] || curl -fsS --connect-timeout 2 --max-time 4 "http://127.0.0.1:${metrics_port}/metrics" >/dev/null 2>&1 || return 1
    return 0
}

doctor_menu() {
    require_root
    local failures=0 warnings=0
    pass(){ printf '\033[0;32m[PASS]\033[0m %s\n' "$*"; }
    warn_doctor(){ printf '\033[0;33m[WARN]\033[0m %s\n' "$*"; warnings=$((warnings+1)); }
    fail_doctor(){ printf '\033[0;31m[FAIL]\033[0m %s\n' "$*"; failures=$((failures+1)); }
    echo
    [[ -d "$ETC_DIR" && -d "$BIN_DIR" ]] && pass "目录结构存在" || fail_doctor "目录结构不完整"
    [[ -r "$ETC_DIR/env" ]] && pass "env 可读取" || fail_doctor "缺少 env"
    [[ -r "$ETC_DIR/singbox.json" ]] && pass "Sing-box 配置存在" || fail_doctor "缺少 singbox.json"
    for bin in xtunnel singbox cloudflared; do
        [[ -x "$BIN_DIR/$bin" ]] && pass "$bin 可执行" || fail_doctor "$bin 不可执行"
    done
    if [[ ! -x "$BIN_DIR/singbox" ]]; then warn_doctor "未找到 singbox 二进制，跳过配置校验"; elif "$BIN_DIR/singbox" check -c "$ETC_DIR/singbox.json" >/dev/null 2>&1; then pass "Sing-box 配置校验通过"; else fail_doctor "Sing-box 配置校验失败"; fi
    for svc in "$SB_SERVICE" "$XT_SERVICE" "$CF_SERVICE"; do
        systemctl cat "$svc" >/dev/null 2>&1 && pass "$svc 单元存在" || fail_doctor "$svc 单元缺失"
        systemctl is-active --quiet "$svc" && pass "$svc 正在运行" || warn_doctor "$svc 未运行"
    done
    local mode free_kb
    mode="$(portable_file_mode "$ETC_DIR/env" 2>/dev/null || echo unknown)"
    [[ "$mode" == "640" || "$mode" == "600" ]] && pass "env 权限安全 ($mode)" || warn_doctor "env 权限建议为 0640 或 0600，当前 $mode"
    free_kb="$(df -Pk "$LIB_DIR" 2>/dev/null | awk 'NR==2{print $4}')"
    [[ "$free_kb" =~ ^[0-9]+$ && "$free_kb" -gt 262144 ]] && pass "可用磁盘空间充足" || warn_doctor "可用磁盘空间低于 256 MiB"
    [[ -f "$TXN_FILE" ]] && warn_doctor "存在未完成更新事务" || pass "无残留更新事务"
    # 原先的 full_chain_health_check 一次性 return 0/1，故障时无法定位是三层链路
    # 中的哪一层出了问题；这里拆成端口监听与出口连通性三项，逐项输出定位。
    local doctor_ws_port doctor_sb_port doctor_metrics_port
    doctor_ws_port="$(env_get WS_PORT)"
    doctor_sb_port="$(env_get SB_PORT)"
    doctor_metrics_port="$(env_get METRICS_PORT)"
    if systemctl is-active --quiet "$SB_SERVICE" "$XT_SERVICE" "$CF_SERVICE"; then
        if [[ -n "$doctor_sb_port" ]] && local_port_is_listening "$doctor_sb_port"; then
            pass "SB_PORT(${doctor_sb_port}) 监听正常"
        else
            warn_doctor "SB_PORT(${doctor_sb_port:-未配置}) 未监听"
        fi
        if [[ -n "$doctor_ws_port" ]] && local_port_is_listening "$doctor_ws_port"; then
            pass "WS_PORT(${doctor_ws_port}) 监听正常"
        else
            warn_doctor "WS_PORT(${doctor_ws_port:-未配置}) 未监听"
        fi
        if [[ -z "$doctor_metrics_port" ]]; then
            warn_doctor "METRICS_PORT 未配置，跳过 cloudflared 出口连通性检测"
        elif curl -fsS --connect-timeout 2 --max-time 4 "http://127.0.0.1:${doctor_metrics_port}/metrics" >/dev/null 2>&1; then
            pass "METRICS_PORT(${doctor_metrics_port}) 出口连通正常"
        else
            warn_doctor "METRICS_PORT(${doctor_metrics_port}) 连通性检测失败"
        fi
    else
        warn_doctor "SB/xtunnel/cloudflared 三服务未全部运行，跳过端口与出口连通性分项检测"
    fi
    echo "诊断完成：FAIL=$failures WARN=$warnings"
    (( failures == 0 ))
}

start_existing_services() {
    require_root
    recover_interrupted_transaction || true
    systemctl start "$SB_SERVICE" || err "Sing-box 启动失败"
    systemctl start "$XT_SERVICE" || err "xtunnel 启动失败"
    systemctl start "$CF_SERVICE" || err "Cloudflared 启动失败"
    full_chain_health_check || say "警告：服务已启动，但完整链路健康检查未完全通过"
    ok "现有服务已启动，未执行安装、下载或配置重写。"
}

restart_existing_services() {
    require_root
    systemctl restart "$SB_SERVICE" || err "Sing-box 重启失败"
    systemctl restart "$XT_SERVICE" || err "xtunnel 重启失败"
    systemctl restart "$CF_SERVICE" || err "Cloudflared 重启失败"
    full_chain_health_check || say "警告：重启完成，但完整链路健康检查未完全通过"
}

migrate_config_schema() {
    require_root
    ensure_lts_dirs
    # 当前 V13.4 不改变 JSON 结构，只登记 Schema。未来迁移必须逐级新增。
    write_install_state || err "写入安装状态失败"
    ok "配置 Schema 已登记为 ${CONFIG_SCHEMA}，现有配置内容未改写。"
}

# --- 8.1 原位核心更新模块（不重建 WARP / 配置 / Systemd） ---

process_start_ticks() {
    local pid="$1" stat rest
    [[ "$pid" =~ ^[0-9]+$ && -r "/proc/$pid/stat" ]] || return 1
    stat="$(cat "/proc/$pid/stat" 2>/dev/null)" || return 1
    # comm 字段可能包含空格和括号，因此从最后一个 ") " 后再解析；starttime 是剩余字段第 20 项。
    rest="${stat##*) }"
    set -- $rest
    [[ $# -ge 20 ]] || return 1
    printf '%s' "$20"
}

update_lock_owner_alive() {
    local pid="$1" expected_start="$2" actual_start
    [[ "$pid" =~ ^[0-9]+$ ]] || return 1
    kill -0 "$pid" 2>/dev/null || return 1
    actual_start="$(process_start_ticks "$pid" 2>/dev/null || true)"
    [[ -n "$actual_start" && -n "$expected_start" && "$actual_start" == "$expected_start" ]]
}

read_update_lock_owner() {
    UPDATE_LOCK_OWNER_PID=""
    UPDATE_LOCK_OWNER_START=""
    [[ -r "$UPDATE_LOCK_DIR/owner" ]] || return 1
    while IFS='=' read -r key value; do
        case "$key" in
            pid) UPDATE_LOCK_OWNER_PID="$value" ;;
            start_ticks) UPDATE_LOCK_OWNER_START="$value" ;;
        esac
    done <"$UPDATE_LOCK_DIR/owner"
    [[ -n "$UPDATE_LOCK_OWNER_PID" ]]
}

release_update_lock() {
    [[ "$UPDATE_LOCK_HELD" -eq 1 ]] || return 0
    local owner_pid="" owner_start=""
    if [[ -r "$UPDATE_LOCK_DIR/owner" ]]; then
        owner_pid="$(awk -F= '$1=="pid"{print $2; exit}' "$UPDATE_LOCK_DIR/owner" 2>/dev/null || true)"
        owner_start="$(awk -F= '$1=="start_ticks"{print $2; exit}' "$UPDATE_LOCK_DIR/owner" 2>/dev/null || true)"
    fi
    # 只删除本进程创建的租约，绝不移除另一个真实更新任务的锁。
    if [[ "$owner_pid" == "$$" && "$owner_start" == "$(process_start_ticks $$ 2>/dev/null || true)" ]]; then
        rm -rf --one-file-system -- "$UPDATE_LOCK_DIR" 2>/dev/null || true
        rm -f -- "$UPDATE_LOCK" 2>/dev/null || true
    fi
    UPDATE_LOCK_HELD=0
}

with_update_lock() {
    mkdir -p /run/lock "$BACKUP_DIR" "$BIN_DIR" || err "无法创建更新目录"
    [[ "$UPDATE_LOCK_HELD" -eq 1 ]] && return 0

    local attempt owner_pid owner_start owner_cmd owner_since self_start
    self_start="$(process_start_ticks $$ 2>/dev/null || true)"
    [[ -n "$self_start" ]] || err "无法读取当前更新进程启动标识"

    for attempt in 1 2 3 4 5 6 7 8 9; do
        if mkdir -m 0700 "$UPDATE_LOCK_DIR" 2>/dev/null; then
            {
                printf 'pid=%s\n' "$$"
                printf 'start_ticks=%s\n' "$self_start"
                printf 'started=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
                printf 'command=%s\n' "${1:-update}"
            } >"$UPDATE_LOCK_DIR/owner"
            chmod 0600 "$UPDATE_LOCK_DIR/owner"
            printf 'pid=%s started=%s\n' "$$" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$UPDATE_LOCK"
            UPDATE_LOCK_HELD=1
            return 0
        fi

        read_update_lock_owner || true
        owner_pid="$UPDATE_LOCK_OWNER_PID"
        owner_start="$UPDATE_LOCK_OWNER_START"
        if ! update_lock_owner_alive "$owner_pid" "$owner_start"; then
            say "检测到断网或异常退出留下的失效更新锁，正在自动清理..."
            rm -rf --one-file-system -- "$UPDATE_LOCK_DIR" 2>/dev/null || true
            rm -f -- "$UPDATE_LOCK" 2>/dev/null || true
            continue
        fi
        [[ "$attempt" -lt 9 ]] && sleep 1
    done

    owner_cmd="$(awk -F= '$1=="command"{print substr($0,index($0,"=")+1); exit}' "$UPDATE_LOCK_DIR/owner" 2>/dev/null || true)"
    owner_since="$(awk -F= '$1=="started"{print $2; exit}' "$UPDATE_LOCK_DIR/owner" 2>/dev/null || true)"
    err "已有真实 NMU 更新任务正在运行（PID ${owner_pid:-未知}，开始于 ${owner_since:-未知}，任务 ${owner_cmd:-未知}）"
}

get_arch() {
    case "$(uname -m)" in
        x86_64|amd64) echo "amd64" ;;
        aarch64|arm64) echo "arm64" ;;
        *) err "不支持的 CPU 架构: $(uname -m)" ;;
    esac
}

check_elf_arch() {
    local file_path="$1" arch="$2" desc
    [[ -s "$file_path" ]] || return 1
    desc="$(file -b "$file_path" 2>/dev/null || true)"
    [[ "$desc" == *ELF* ]] || return 1
    if [[ "$arch" == "amd64" ]]; then
        [[ "$desc" == *x86-64* || "$desc" == *x86_64* ]]
    else
        [[ "$desc" == *aarch64* || "$desc" == *ARM\ aarch64* ]]
    fi
}

# 校验二进制确为目标架构的 ELF。优先 file(1)；精简系统缺少 file 时，
# 用 od 读取 ELF 头作纯 POSIX 兜底：magic=7f 45 4c 46，e_machine 在偏移 18 字节
# （3e 00=amd64，b7 00=arm64），无需安装任何额外依赖。
verify_binary_elf_arch() {
    local file_path="$1" arch="$2" desc bytes machine
    [[ -s "$file_path" ]] || return 1
    if command -v file >/dev/null 2>&1; then
        desc="$(file -b "$file_path" 2>/dev/null || true)"
        # file 给出任何判定时以它为准（含“非 ELF”的否定判定）。
        if [[ -n "$desc" ]]; then
            check_elf_arch "$file_path" "$arch"
            return $?
        fi
    fi
    command -v od >/dev/null 2>&1 || return 1
    bytes="$(od -An -tx1 -N 20 -- "$file_path" 2>/dev/null | tr -d ' \n' || true)"
    [[ "${bytes:0:8}" == "7f454c46" ]] || return 1
    machine="${bytes:36:4}"
    case "$arch" in
        amd64) [[ "$machine" == "3e00" ]] ;;
        arm64) [[ "$machine" == "b700" ]] ;;
        *) return 1 ;;
    esac
}


backup_binary() {
    local name="$1" path="$2" stamp="$3"
    [[ -f "$path" ]] || return 0
    cp -a -- "$path" "${BACKUP_DIR}/${name}.${stamp}" || err "备份 ${name} 失败"
}

list_binary_backups_newest() {
    local name="$1" file
    # 时间戳命名为 YYYYMMDDTHHMMSSZ，字典倒序即为新到旧。
    # 使用 shell glob 与 POSIX sort，避免 GNU find -printf。
    for file in "$BACKUP_DIR"/"${name}."*; do
        [[ -f "$file" ]] && printf '%s\n' "$file"
    done | LC_ALL=C sort -r
}

prune_binary_backups() {
    local name="$1" old index=0
    while IFS= read -r old; do
        [[ -n "$old" ]] || continue
        index=$((index + 1))
        (( index <= 5 )) && continue
        rm -f -- "$old"
    done < <(list_binary_backups_newest "$name")
}

restore_binary_backup() {
    local name="$1" target="$2" stamp="$3" backup="${BACKUP_DIR}/${name}.${stamp}"
    [[ -f "$backup" ]] || return 1
    install -m 0755 -- "$backup" "${target}.rollback" || return 1
    chown root:"$SERVICE_USER" "${target}.rollback" || return 1
    mv -f -- "${target}.rollback" "$target"
}

wait_service_healthy() {
    local service="$1" max_wait="${2:-20}" waited=0
    while (( waited < max_wait )); do
        systemctl is-active --quiet "$service" && return 0
        sleep 1
        waited=$((waited + 1))
    done
    return 1
}

get_cloudflared_local_version() {
    [[ -x "${BIN_DIR}/cloudflared" ]] || { echo ""; return 1; }
    "${BIN_DIR}/cloudflared" --version 2>/dev/null \
        | sed -nE 's/^cloudflared version ([^ ]+).*/\1/p' | head -n1
}

get_cloudflared_latest_version() {
    local raw_json v
    raw_json=$(curl -sL --connect-timeout 5 --max-time 15 \
        -H "Accept: application/vnd.github+json" \
        -H "User-Agent: nmu-tunnel-installer/13.3" \
        https://api.github.com/repos/cloudflare/cloudflared/releases/latest 2>/dev/null || true)
    v=$(printf '%s' "$raw_json" | grep -m1 '"tag_name":' \
        | sed -E 's/.*"tag_name"[[:space:]]*:[[:space:]]*"v?([^"]+)".*/\1/' || true)
    [[ "$v" =~ ^[0-9]{4}\.[0-9]+\.[0-9]+$ ]] && echo "$v" || echo ""
}

check_core_updates_menu() {
    require_root
    local sb_local sb_latest cf_local cf_latest xt_local
    sb_local="$(get_local_sb_version || true)"
    sb_latest="$(get_sb_version || true)"
    cf_local="$(get_cloudflared_local_version || true)"
    cf_latest="$(get_cloudflared_latest_version || true)"
    xt_local="$(get_xtunnel_local_version || true)"
    echo
    say "核心版本检测结果"
    printf '  xtunnel     : %s\n' "${xt_local:-已安装（核心未提供版本输出）}"
    printf '  sing-box    : 本地 %s / 最新稳定 %s\n' "${sb_local:-未安装}" "${sb_latest:-检测失败}"
    printf '  cloudflared : 本地 %s / 最新 %s\n' "${cf_local:-未安装}" "${cf_latest:-检测失败}"
}

github_release_asset_digest() {
    local asset="$1" raw digest
    raw="$(curl --fail --silent --show-error --location \
        --proto '=https' --tlsv1.2 --connect-timeout 8 --max-time 30 \
        -H 'Accept: application/vnd.github+json' \
        -H 'X-GitHub-Api-Version: 2022-11-28' \
        -H 'User-Agent: nmu-tunnel-updater/13.4.3' \
        "https://api.github.com/repos/${XT_RELEASE_OWNER}/${XT_RELEASE_REPO}/releases/tags/${XT_RELEASE_TAG}" 2>/dev/null)" || return 1
    # 只取与目标资产同一对象中的 digest。GitHub 当前格式为 sha256:<64 hex>。
    digest="$(printf '%s' "$raw" | tr '\n' ' ' | sed 's/}[[:space:]]*,[[:space:]]*{/}\n{/g' \
        | grep -F '"name":"'"$asset"'"' | head -n1 \
        | sed -nE 's/.*"digest"[[:space:]]*:[[:space:]]*"sha256:([0-9A-Fa-f]{64})".*/\1/p')"
    [[ "$digest" =~ ^[0-9A-Fa-f]{64}$ ]] || return 1
    printf '%s' "${digest,,}"
}

read_trusted_asset_digest() {
    local asset="$1" file="${XT_TRUST_DIR}/${XT_RELEASE_TAG}-${asset}.sha256" digest
    [[ -r "$file" ]] || return 1
    digest="$(awk 'NR==1{print $1}' "$file")"
    [[ "$digest" =~ ^[0-9A-Fa-f]{64}$ ]] || return 1
    printf '%s' "${digest,,}"
}

write_trusted_asset_digest() {
    local asset="$1" digest="$2" file tmp
    install -d -m 0750 "$XT_TRUST_DIR" || return 1
    file="${XT_TRUST_DIR}/${XT_RELEASE_TAG}-${asset}.sha256"
    tmp="$(mktemp "${XT_TRUST_DIR}/.digest.XXXXXX")" || return 1
    printf '%s  %s\n' "$digest" "$asset" >"$tmp"
    chmod 0640 "$tmp"
    chown root:"$SERVICE_USER" "$tmp" 2>/dev/null || true
    mv -f "$tmp" "$file"
}

verify_pinned_xtunnel_asset() {
    local file="$1" asset="$2" actual expected source=""
    actual="$(sha256sum "$file" | awk '{print $1}')"
    expected="$(github_release_asset_digest "$asset" || true)"
    if [[ -n "$expected" ]]; then
        source="GitHub Release API digest"
    else
        expected="$(read_trusted_asset_digest "$asset" || true)"
        [[ -n "$expected" ]] && source="本机受信摘要缓存"
    fi
    [[ -n "$expected" ]] || err "GitHub API 未返回资产 digest，且本机没有受信摘要。请先上传 /tmp/xtunnel 与 /tmp/xtunnel.sha256 进行一次离线信任导入。"
    [[ "${actual,,}" == "${expected,,}" ]] || err "xtunnel SHA-256 校验失败：${source} 与下载文件不一致"
    write_trusted_asset_digest "$asset" "$actual" || err "无法写入受信摘要缓存"
    say "xtunnel SHA-256 校验通过（${source}）"
}

_do_update_xtunnel_core() {
    require_root
    with_update_lock
    local arch tmp url expected actual stamp was_active=false
    arch="$(get_arch)"
    tmp="$(mktemp "${BIN_DIR}/.xtunnel.update.XXXXXX")" || err "无法创建 xtunnel 更新临时文件"
    register_cleanup_path "$tmp"

    if [[ -f "/tmp/xtunnel" ]]; then
        install -m 0755 -- /tmp/xtunnel "$tmp" || err "导入 /tmp/xtunnel 失败"
    elif [[ -f "/tmp/xtunnel-linux-${arch}" ]]; then
        install -m 0755 -- "/tmp/xtunnel-linux-${arch}" "$tmp" || err "导入本地架构核心失败"
    else
        url="${XT_RELEASE_BASE}/xtunnel-linux-${arch}"
        say "下载 xtunnel 核心，不重建其他环境..."
        curl --fail --location --retry 3 --retry-all-errors --connect-timeout 8 --max-time 180 \
            --proto '=https' --tlsv1.2 -H "User-Agent: nmu-tunnel-updater/13.3" \
            "$url" -o "$tmp" || err "xtunnel 下载失败"
        verify_pinned_xtunnel_asset "$tmp" "xtunnel-linux-${arch}"
    fi
    if [[ -f /tmp/xtunnel || -f "/tmp/xtunnel-linux-${arch}" ]]; then
        local local_sum_file="/tmp/xtunnel.sha256"
        [[ -f "$local_sum_file" ]] || local_sum_file="/tmp/xtunnel-linux-${arch}.sha256"
        [[ -f "$local_sum_file" ]] || err "本地 xtunnel 更新必须同时提供 /tmp/xtunnel.sha256 或对应架构的 .sha256"
        expected="$(awk 'NR==1{print $1}' "$local_sum_file")"
        actual="$(sha256sum "$tmp" | awk '{print $1}')"
        [[ "$expected" =~ ^[0-9A-Fa-f]{64}$ && "${expected,,}" == "${actual,,}" ]] || err "本地 xtunnel SHA-256 校验失败"
        write_trusted_asset_digest "xtunnel-linux-${arch}" "${actual,,}" || err "无法缓存本地受信摘要"
    fi
    verify_binary_elf_arch "$tmp" "$arch" || err "xtunnel ELF 或架构校验失败"
    chmod 0755 "$tmp" || err "赋予 xtunnel 临时文件执行权限失败"
    # 必须检测候选核心（而非旧二进制）：能运行且帮助文本包含 -token 参数
    "$tmp" -h 2>&1 | grep -q -- "-token" || "$tmp" --help 2>&1 | grep -q -- "-token" || err "xtunnel 候选核心无法运行或参数集异常"
    systemctl is-active --quiet "$XT_SERVICE" && was_active=true
    stamp="$(date -u +%Y%m%dT%H%M%SZ)"
    backup_binary xtunnel "${BIN_DIR}/xtunnel" "$stamp"
    transaction_begin xtunnel "${BACKUP_DIR}/xtunnel.${stamp}" "$tmp"
    capture_runtime_baseline before-xtunnel
    transaction_state stopped
    systemctl stop "$XT_SERVICE" || true
    install -m 0755 -- "$tmp" "${BIN_DIR}/xtunnel.new" || { transaction_abort; err "写入 xtunnel 新核心失败"; }
    chown root:"$SERVICE_USER" "${BIN_DIR}/xtunnel.new"
    mv -f -- "${BIN_DIR}/xtunnel.new" "${BIN_DIR}/xtunnel"
    transaction_state replaced
    restorecon "${BIN_DIR}/xtunnel" >/dev/null 2>&1 || true
    # 新核心能力（-transport/-ips）可能变化，按新核心重新生成 unit 后再启动；
    # write_units 本身失败也必须按失败回滚处理，不能让服务带着旧 unit 启动新核心。
    if ! write_units; then
        systemctl stop "$XT_SERVICE" || true
        restore_binary_backup xtunnel "${BIN_DIR}/xtunnel" "$stamp" || err "xtunnel 回滚失败（write_units 失败后）"
        write_units || true
        $was_active && systemctl start "$XT_SERVICE" || true
        rm -f -- "$TXN_FILE"
        err "生成 xtunnel unit 失败，已回滚旧核心"
    fi
    systemctl start "$XT_SERVICE" || true
    if ! wait_service_healthy "$XT_SERVICE" 25; then
        say "新 xtunnel 启动失败，自动回滚..."
        systemctl stop "$XT_SERVICE" || true
        restore_binary_backup xtunnel "${BIN_DIR}/xtunnel" "$stamp" || err "xtunnel 自动回滚失败"
        write_units || true
        $was_active && systemctl start "$XT_SERVICE" || true
        rm -f -- "$TXN_FILE"
        err "xtunnel 更新失败，已恢复旧核心"
    fi
    # 下游 cloudflared 不再随 xtunnel 联动停止；此处确认其仍在运行并必要时拉起
    if systemctl is-enabled --quiet "$CF_SERVICE" 2>/dev/null && ! systemctl is-active --quiet "$CF_SERVICE"; then
        systemctl start "$CF_SERVICE" || true
        wait_service_healthy "$CF_SERVICE" 25 || say "警告：cloudflared 更新后未恢复健康，请执行 nmu doctor"
    fi
    transaction_state verified
    capture_runtime_baseline after-xtunnel
    transaction_commit
    prune_binary_backups xtunnel
    ok "xtunnel 已原位更新，WARP、Sing-box、Cloudflared、env 和 Systemd 均未重建。"
}

_do_update_singbox_core() {
    require_root
    with_update_lock
    local arch local_ver target_ver tmp_dir archive candidate stamp was_active=false
    arch="$(get_arch)"
    local_ver="$(get_local_sb_version || true)"
    target_ver="$(get_sb_version || true)"
    [[ -n "$target_ver" ]] || err "无法获取 Sing-box 最新稳定版"
    if [[ "$local_ver" == "$target_ver" ]]; then ok "Sing-box 已是最新稳定版 v${target_ver}"; return 0; fi
    tmp_dir="$(mktemp -d /tmp/nmu-sb-update.XXXXXX)" || err "无法创建 Sing-box 临时目录"
    register_cleanup_path "$tmp_dir"
    archive="${tmp_dir}/sing-box.tar.gz"
    say "Sing-box: ${local_ver:-未安装} -> ${target_ver}"
    curl --fail --location --retry 3 --connect-timeout 8 --max-time 180 --proto '=https' --tlsv1.2 \
        "https://github.com/SagerNet/sing-box/releases/download/v${target_ver}/sing-box-${target_ver}-linux-${arch}.tar.gz" \
        -o "$archive" || err "Sing-box 下载失败"
    tar -tzf "$archive" | grep -Fx "sing-box-${target_ver}-linux-${arch}/sing-box" >/dev/null \
        || err "Sing-box 压缩包结构异常"
    candidate="${tmp_dir}/singbox"
    tar -xOzf "$archive" "sing-box-${target_ver}-linux-${arch}/sing-box" >"$candidate" || err "Sing-box 解压失败"
    chmod 0755 "$candidate"
    "$candidate" version >/dev/null 2>&1 || err "Sing-box 候选核心无法运行"
    systemctl is-active --quiet "$SB_SERVICE" && was_active=true
    stamp="$(date -u +%Y%m%dT%H%M%SZ)"
    backup_binary singbox "${BIN_DIR}/singbox" "$stamp"
    transaction_begin singbox "${BACKUP_DIR}/singbox.${stamp}" "$candidate"
    capture_runtime_baseline before-singbox
    transaction_state stopped
    systemctl stop "$SB_SERVICE" || true
    install -m 0755 -- "$candidate" "${BIN_DIR}/singbox.new" || { transaction_abort; err "写入 Sing-box 新核心失败"; }
    chown root:"$SERVICE_USER" "${BIN_DIR}/singbox.new"
    mv -f -- "${BIN_DIR}/singbox.new" "${BIN_DIR}/singbox"
    transaction_state replaced
    if ! "${BIN_DIR}/singbox" check -c "${ETC_DIR}/singbox.json"; then
        say "新 Sing-box 与现有配置不兼容，自动回滚..."
        restore_binary_backup singbox "${BIN_DIR}/singbox" "$stamp" || err "Sing-box 回滚失败"
        $was_active && systemctl start "$SB_SERVICE" || true
        rm -f -- "$TXN_FILE"
        err "Sing-box 更新失败，配置未改动"
    fi
    $was_active && systemctl start "$SB_SERVICE" || true
    if $was_active && ! wait_service_healthy "$SB_SERVICE" 20; then
        restore_binary_backup singbox "${BIN_DIR}/singbox" "$stamp" || err "Sing-box 回滚失败"
        systemctl start "$SB_SERVICE" || true
        rm -f -- "$TXN_FILE"
        err "Sing-box 新版启动失败，已回滚"
    fi
    transaction_state verified
    capture_runtime_baseline after-singbox
    transaction_commit
    prune_binary_backups singbox
    ok "Sing-box 已更新至 v${target_ver}，现有 WARP 与分流配置保持不变。"
}

_do_update_cloudflared_core() {
    require_root
    with_update_lock
    local arch local_ver target_ver tmp stamp was_active=false
    arch="$(get_arch)"
    local_ver="$(get_cloudflared_local_version || true)"
    target_ver="$(get_cloudflared_latest_version || true)"
    [[ -n "$target_ver" ]] || err "无法获取 Cloudflared 最新版"
    if [[ "$local_ver" == "$target_ver" ]]; then ok "Cloudflared 已是最新版 ${target_ver}"; return 0; fi
    tmp="$(mktemp "${BIN_DIR}/.cloudflared.update.XXXXXX")" || err "无法创建 Cloudflared 临时文件"
    register_cleanup_path "$tmp"
    say "Cloudflared: ${local_ver:-未安装} -> ${target_ver}"
    curl --fail --location --retry 3 --connect-timeout 8 --max-time 180 --proto '=https' --tlsv1.2 \
        "https://github.com/cloudflare/cloudflared/releases/download/${target_ver}/cloudflared-linux-${arch}" \
        -o "$tmp" || err "Cloudflared 下载失败"
    chmod 0755 "$tmp"
    verify_binary_elf_arch "$tmp" "$arch" || err "Cloudflared ELF 或架构校验失败"
    "$tmp" --version >/dev/null 2>&1 || err "Cloudflared 候选核心无法运行"
    systemctl is-active --quiet "$CF_SERVICE" && was_active=true
    stamp="$(date -u +%Y%m%dT%H%M%SZ)"
    backup_binary cloudflared "${BIN_DIR}/cloudflared" "$stamp"
    transaction_begin cloudflared "${BACKUP_DIR}/cloudflared.${stamp}" "$tmp"
    capture_runtime_baseline before-cloudflared
    transaction_state stopped
    systemctl stop "$CF_SERVICE" || true
    install -m 0755 -- "$tmp" "${BIN_DIR}/cloudflared.new" || { transaction_abort; err "写入 Cloudflared 新核心失败"; }
    chown root:"$SERVICE_USER" "${BIN_DIR}/cloudflared.new" || { transaction_abort; err "设置 Cloudflared 新核心归属失败"; }
    mv -f -- "${BIN_DIR}/cloudflared.new" "${BIN_DIR}/cloudflared" || { transaction_abort; err "替换 Cloudflared 核心失败"; }
    transaction_state replaced
    $was_active && systemctl start "$CF_SERVICE" || true
    if $was_active && ! wait_service_healthy "$CF_SERVICE" 25; then
        restore_binary_backup cloudflared "${BIN_DIR}/cloudflared" "$stamp" || err "Cloudflared 回滚失败"
        systemctl start "$CF_SERVICE" || true
        rm -f -- "$TXN_FILE"
        err "Cloudflared 新版启动失败，已回滚"
    fi
    transaction_state verified
    capture_runtime_baseline after-cloudflared
    transaction_commit
    prune_binary_backups cloudflared
    ok "Cloudflared 已更新至 ${target_ver}，Tunnel Token 与现有配置保持不变。"
}

# 包装：仅在更新期间持锁，返回即释放（避免交互菜单长期占用更新锁）
update_xtunnel_core() {
    require_root
    with_update_lock
    local rc=0
    _do_update_xtunnel_core || rc=$?
    release_update_lock
    return "$rc"
}

# 包装：仅在更新期间持锁，返回即释放（避免交互菜单长期占用更新锁）
update_singbox_core() {
    require_root
    with_update_lock
    local rc=0
    _do_update_singbox_core || rc=$?
    release_update_lock
    return "$rc"
}

# 包装：仅在更新期间持锁，返回即释放（避免交互菜单长期占用更新锁）
update_cloudflared_core() {
    require_root
    with_update_lock
    local rc=0
    _do_update_cloudflared_core || rc=$?
    release_update_lock
    return "$rc"
}

update_all_cores() {
    # 顺序执行并在单点失败时继续推进其余核心，最后汇总：避免第一个失败掩盖后续结果。
    local rc_xt=0 rc_sb=0 rc_cf=0 failed=""
    ( update_xtunnel_core ) || { rc_xt=$?; failed="${failed} xtunnel(${rc_xt})"; }
    ( update_singbox_core ) || { rc_sb=$?; failed="${failed} singbox(${rc_sb})"; }
    ( update_cloudflared_core ) || { rc_cf=$?; failed="${failed} cloudflared(${rc_cf})"; }
    if [[ -n "$failed" ]]; then
        err "核心更新存在失败项:${failed}；其余核心已按顺序处理完毕，请执行 nmu doctor 复核。"
    fi
    ok "三个核心更新流程执行完毕。"
}

_do_rollback_core() {
    local name="$1" target service latest
    case "$name" in
        xtunnel) target="${BIN_DIR}/xtunnel"; service="$XT_SERVICE" ;;
        singbox) target="${BIN_DIR}/singbox"; service="$SB_SERVICE" ;;
        cloudflared) target="${BIN_DIR}/cloudflared"; service="$CF_SERVICE" ;;
        *) err "不支持的组件" ;;
    esac
    latest="$(list_binary_backups_newest "$name" | sed -n '1p')"
    [[ -n "$latest" && -f "$latest" ]] || err "没有找到 ${name} 备份"
    systemctl stop "$service" || true
    install -m 0755 -- "$latest" "${target}.rollback" || err "回滚文件写入失败"
    chown root:"$SERVICE_USER" "${target}.rollback"
    mv -f -- "${target}.rollback" "$target"
    case "$name" in
        xtunnel)
            # 旧核心的 -ips/-transport 能力可能不同，按回滚后的核心重新生成 unit
            write_units || err "回滚后重新生成 unit 失败"
            ;;
        singbox)
            # 旧核心可能不识别 endpoints（或新核心不识别 legacy），用回滚后的二进制重新渲染并校验；
            # 重定向 stdin 以避免非交互场景下触发域名提问，已有 env 的 Token/Secret/端口/域名保持不变。
            write_configs </dev/null || err "回滚后重新生成 sing-box 配置失败"
            ;;
    esac
    systemctl daemon-reload
    systemctl start "$service" || err "回滚后服务启动失败"
    wait_service_healthy "$service" 20 || err "回滚后服务未恢复健康"
    if [[ "$name" == "xtunnel" ]] && systemctl is-enabled --quiet "$CF_SERVICE" 2>/dev/null && ! systemctl is-active --quiet "$CF_SERVICE"; then
        systemctl start "$CF_SERVICE" || true
        wait_service_healthy "$CF_SERVICE" 25 || say "警告：cloudflared 未恢复健康，请执行 nmu doctor"
    fi
    ok "${name} 已回滚到 $(basename "$latest")"
}

rollback_core_menu() {
    require_root
    local name="${1:-}" rc=0
    [[ -n "$name" ]] || read -p "回滚组件 [xtunnel/singbox/cloudflared]: " name
    with_update_lock rollback
    _do_rollback_core "$name" || rc=$?
    release_update_lock
    return "$rc"
}

# --- 9. 经典交互式 TTY 菜单 ---
menu() {
    create_shortcut # 每次进入菜单时自动尝试注册/刷新 'nmu' 快捷指令
    
    while true; do
        clear
        say "=================================================="
        say "         NMU-Tunnel 极盾 E2E 导航版 (V14.1.4)        "
        say "  [提示] 终端任意路径输入 'nmu' 即可直接唤醒此菜单   "
        say "=================================================="
        echo "  1. 首次安装 / 完整重建环境"
        echo "  2. 停止服务"
        echo "  3. 实时查看日志 (退出日志请按 Ctrl+C)"
        echo "  4. 完全物理卸载"
        echo "  5. 追加分流域名 (不破坏现有环境/即时生效)"
        echo "  6. 检测 xtunnel / Sing-box / Cloudflared 版本"
        echo "  7. 仅原位更新 xtunnel 核心"
        echo "  8. 仅更新 Sing-box 最新稳定版"
        echo "  9. 仅更新 Cloudflared 最新版"
        echo " 10. 依次更新三个核心 (不重建环境)"
        echo " 11. 回滚指定核心"
        echo " 12. 启动现有服务（不重建）"
        echo " 13. 重启现有服务（不重建）"
        echo " 14. 系统与链路 Doctor 自检"
        echo " 15. 登记/迁移配置 Schema"
        echo " 16. 设置 WS/H2/H3/Auto 传输模式"
        echo " 17. 查看传输与 QUIC 尾程状态"
        echo " 18. 切换服务端最终目标 IP 策略 (4/6/4,6/6,4)"
        echo " 19. 查看当前配置与连接详情"
        echo "  0. 退出"
        say "=================================================="
        local choice
        read -p "选择操作 [0-19]: " choice
        case "${choice:-1}" in
            1) 
                run_install_interactive 
                echo
                read -n 1 -s -r -p "按任意键返回主菜单..."
                ;;
            2) 
                stop_services_menu 
                echo
                read -n 1 -s -r -p "按任意键返回主菜单..."
                ;;
            3) 
                view_logs_menu 
                echo
                read -n 1 -s -r -p "按任意键返回主菜单..."
                ;;
            4) 
                uninstall_menu 
                echo
                read -n 1 -s -r -p "按任意键返回主菜单..."
                ;;
            5) 
                append_split_domains_menu 
                echo
                read -n 1 -s -r -p "按任意键返回主菜单..."
                ;;
            6) check_core_updates_menu; echo; read -n 1 -s -r -p "按任意键返回主菜单..." ;;
            7) update_xtunnel_core; echo; read -n 1 -s -r -p "按任意键返回主菜单..." ;;
            8) update_singbox_core; echo; read -n 1 -s -r -p "按任意键返回主菜单..." ;;
            9) update_cloudflared_core; echo; read -n 1 -s -r -p "按任意键返回主菜单..." ;;
            10) update_all_cores; echo; read -n 1 -s -r -p "按任意键返回主菜单..." ;;
            11) rollback_core_menu; echo; read -n 1 -s -r -p "按任意键返回主菜单..." ;;
            12) start_existing_services; echo; read -n 1 -s -r -p "按任意键返回主菜单..." ;;
            13) restart_existing_services; echo; read -n 1 -s -r -p "按任意键返回主菜单..." ;;
            14) doctor_menu || true; echo; read -n 1 -s -r -p "按任意键返回主菜单..." ;;
            15) migrate_config_schema; echo; read -n 1 -s -r -p "按任意键返回主菜单..." ;;
            16) set_transport_mode; echo; read -n 1 -s -r -p "按任意键返回主菜单..." ;;
            17) transport_status; echo; read -n 1 -s -r -p "按任意键返回主菜单..." ;;
            18) set_server_egress_ip_strategy; echo; read -n 1 -s -r -p "按任意键返回主菜单..." ;;
            19) show_config_summary_menu; echo; read -n 1 -s -r -p "按任意键返回主菜单..." ;;
            0) 
                exit 0 
                ;;
            *) 
                say "无效的选择，请重新输入。"
                sleep 1
                ;;
        esac
    done
}

# --- 运行入口 (自动识别无参数会话和有参数自动化流水线) ---
# 更新锁使用 PID + /proc starttime 租约，不会被 curl、systemctl、tar 等子进程继承。
# 正常退出、错误退出、Ctrl+C、SSH 断开或 systemd 终止时均尝试释放本进程租约。
trap 'cleanup_tracked_paths; release_update_lock' EXIT
trap 'cleanup_tracked_paths; release_update_lock; exit 130' INT
trap 'cleanup_tracked_paths; release_update_lock; exit 143' TERM HUP

recover_interrupted_transaction || true
cleanup_maintenance_files || true
if [[ $# -eq 0 ]]; then
    menu
else
    case "${1}" in
        install)
            require_root
            install_deps
            get_warp_profile
            create_env
            write_configs
            write_units
            start_all
            # 安装完成即落盘状态快照并清理过期维护文件；两者都属尽力而为，失败不得影响安装结果。
            write_install_state || true
            cleanup_maintenance_files || true
            create_shortcut
            ;;
        stop)
            require_root
            systemctl stop "$CF_SERVICE" "$XT_SERVICE" "$SB_SERVICE"
            ok "服务已安全关闭。"
            ;;
        logs)
            journalctl -u "$SB_SERVICE" -u "$XT_SERVICE" -u "$CF_SERVICE" -f
            ;;
        check-updates) check_core_updates_menu ;;
        update-xtunnel) update_xtunnel_core ;;
        update-singbox) update_singbox_core ;;
        update-cloudflared) update_cloudflared_core ;;
        update-all) update_all_cores ;;
        rollback-core) rollback_core_menu "${2:-}" ;;
        start) start_existing_services ;;
        restart) restart_existing_services ;;
        doctor) doctor_menu ;;
        migrate) migrate_config_schema ;;
        set-transport) set_transport_mode "${2:-auto}" ;;
        set-cloudflared-path) set_cloudflared_path "${2:-quic}" "${3:-4}" ;;
        set-server-egress-ip) set_server_egress_ip_strategy "${2:-4}" ;;
        transport-status) transport_status ;;
        status) show_config_summary_menu ;;
        uninstall)
            uninstall_menu
            ;;
        *)
            echo "用法: $0 {install|start|restart|stop|logs|doctor|migrate|set-transport|transport-status|status|set-cloudflared-path|set-server-egress-ip|check-updates|update-xtunnel|update-singbox|update-cloudflared|update-all|rollback-core|uninstall}"
            ;;
    esac
fi
