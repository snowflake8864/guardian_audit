#!/bin/bash
# ============================================================================
# gRPC 接口测试脚本 — 可手动选择要测试的接口
# 用法:
#   ./test_grpc.sh              # 交互式菜单选择
#   ./test_grpc.sh <编号>        # 直接测试指定接口 (1-34, 35/bpf, s1-s9, vf, vr, w1-w18)
#   ./test_grpc.sh bpf           # 查看 BPF 层真实策略（全部 5 类）
#   ./test_grpc.sh bpf <分类>    # 分类查看: switch|proc|file|extort|net|list|stats
#   ./test_grpc.sh all           # 测试全部只读接口 (1-34)
#   ./test_grpc.sh write         # 测试写接口（需离线模式）
#   ./test_grpc.sh stream        # 测试流式接口 (17, 18, s1-s6, vf, vr)
#   ./test_grpc.sh full          # 测试全部接口（读写+流）
#   ./test_grpc.sh listen [秒]   # 监听告警流
#   ./test_grpc.sh stop [口令]   # 通过 gRPC 让 MagicArmor_0 正常退出
# ============================================================================

GRPC_ADDR="${GRPC_ADDR:-127.0.0.1:50051}"
PROTO_DIR="$(dirname "$0")/../crates/grpc_gateway/src/proto"
PROTO_DIR="$(cd "$PROTO_DIR" 2>/dev/null && pwd || echo "$PROTO_DIR")"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

pass=0
fail=0

# ── helpers ────────────────────────────────────────────────────────────

check_online_status() {
    # 快速检查 agent 在线状态，返回 0=在线, 1=离线, 2=无法判断
    local output
    if output=$(grpcurl -plaintext -emit-defaults \
        -import-path "$PROTO_DIR" \
        -proto common.proto -proto agent_status.proto \
        -d '{}' -connect-timeout 2 -max-time 3 \
        "$GRPC_ADDR" agent_status.AgentStatusService/GetAgentStatus 2>&1); then
        if echo "$output" | grep -qi '"isOnline"[[:space:]]*:[[:space:]]*true'; then
            return 0  # 在线
        else
            return 1  # 离线
        fi
    fi
    return 2  # 无法判断
}

# 通过 gRPC 请求 Agent 正常退出：daemon_control.DaemonControlService/Shutdown。
# 调用需要口令；口令经 stdin 传给 grpcurl，不出现在 ps 里。
stop_agent() {
    local pass="${1:-}"
    if [ -z "$pass" ]; then
        if [ -t 0 ]; then
            read -r -s -p "输入口令: " pass
            echo
        else
            echo -e "${RED}缺少口令${NC}"
            echo "用法: $0 stop <口令>"
            return 1
        fi
    fi
    # 口令只允许数字/字母/空格/下划线/短横线，避免拼 JSON 时转义问题
    if [[ ! "$pass" =~ ^[A-Za-z0-9\ _-]+$ ]]; then
        echo -e "${RED}口令包含不支持的字符${NC}"
        return 1
    fi
    echo -e "${CYAN}通过 gRPC 请求 Agent 退出 (${GRPC_ADDR})...${NC}"
    local output
    if ! output=$(printf '{"password":"%s"}' "$pass" | grpcurl -plaintext \
        -import-path "$PROTO_DIR" \
        -proto common.proto -proto daemon_control.proto \
        -d @ -connect-timeout 2 -max-time 5 \
        "$GRPC_ADDR" daemon_control.DaemonControlService/Shutdown 2>&1); then
        echo -e "${RED}Shutdown 调用失败（口令错误或服务不可达）${NC}"
        echo "$output"
        return 1
    fi
    echo "$output"
    echo -e "${CYAN}等待进程退出...${NC}"
    local i
    for i in $(seq 1 20); do
        if ! pgrep -f '[M]agicArmor_0' >/dev/null 2>&1; then
            echo -e "${GREEN}Agent 已退出${NC}"
            return 0
        fi
        sleep 0.5
    done
    echo -e "${YELLOW}10 秒内未检测到进程退出（若进程名不是 MagicArmor_0，请手动确认）${NC}"
}

show_test_help() {
    local tid="$1"
    echo ""
    case "$tid" in
        # ── 只读接口 ──
        1|01)  echo -e "${CYAN}[1] AgentStatus${NC} — 获取 Agent 运行状态"
               echo "    包含: 在线状态、版本号、OS信息、防护天数、CPU/内存/磁盘、模块状态、deviceUid、hostName"
               echo "    用法: $0 1" ;;
        2|02)  echo -e "${CYAN}[2] Config${NC} — 获取 Agent 配置信息"
               echo "    返回当前心跳间隔(crontime)、设备标识等配置"
               echo "    用法: $0 2" ;;
        3|03)  echo -e "${CYAN}[3] ProcessPolicy${NC} — 获取进程黑白名单策略"
               echo "    参数: {\"isWhite\": 1} 白名单 / 0 黑名单"
               echo "    返回 hash_list 和 action 标志"
               echo "    用法: $0 3  (白名单)  | 手动: test_03b (黑名单)" ;;
        4|04)  echo -e "${CYAN}[4] PeripheralPolicy${NC} — 获取外设管控策略"
               echo "    参数: {\"isWhite\": 1} 白名单 / 0 黑名单"
               echo "    返回设备列表和 action 标志"
               echo "    用法: $0 4  (白名单)  | 手动: test_04b (黑名单)" ;;
        5|05)  echo -e "${CYAN}[5] IpBlockPolicy${NC} — 获取 IP 阻断策略"
               echo "    用法: $0 5" ;;
        6|06)  echo -e "${CYAN}[6] IpBlackPolicy${NC} — 获取 IP 黑名单策略"
               echo "    用法: $0 6" ;;
        7|07)  echo -e "${CYAN}[7] OutreachRules${NC} — 获取外联探测规则"
               echo "    用法: $0 7" ;;
        8|08)  echo -e "${CYAN}[8] DirPolicy${NC} — 获取目录防护策略"
               echo "    用法: $0 8" ;;
        9|09)  echo -e "${CYAN}[9] ExtortPolicy${NC} — 获取勒索软件防护策略"
               echo "    用法: $0 9" ;;
        10)    echo -e "${CYAN}[10] TrustDir${NC} — 获取信任目录列表"
               echo "    用法: $0 10" ;;
        11)    echo -e "${CYAN}[11] VirtualPort${NC} — 获取虚拟端口配置"
               echo "    用法: $0 11" ;;
        12)    echo -e "${CYAN}[12] BackupList${NC} — 获取 LVM 快照/备份列表"
               echo "    返回: backup_id, name, created_at, size_bytes"
               echo "    用法: $0 12" ;;
        13)    echo -e "${CYAN}[13] JumpStatus${NC} — 获取跳变机状态"
               echo "    用法: $0 13" ;;
        14)    echo -e "${CYAN}[14] ProcessList${NC} — 获取进程列表（支持按策略状态过滤）"
               echo "    参数: {\"limit\": N, \"sort_by\": \"pid\", \"filter_status\": 0-3}"
               echo "    filter_status: 0=全部(默认), 1=白名单, 2=黑名单, 3=未知"
               echo "    用法: $0 14 | 14b(白名单) | 14c(黑名单)" ;;
        15)    echo -e "${CYAN}[15] PortList${NC} — 获取端口列表"
               echo "    用法: $0 15" ;;
        16)    echo -e "${CYAN}[16] UsbDeviceList${NC} — 获取 USB 设备列表（支持 filter_status）"
               echo "    参数: {\"filter_status\": 0-3}, 0=全部, 1=白名单, 2=黑名单, 3=未知"
               echo "    用法: $0 16 | 16b(黑) | 16c(白) | 16d(未知)" ;;
        17)    echo -e "${CYAN}[17] PolicyWatch(流)${NC} — 订阅策略变更推送（流式）"
               echo "    服务端持续推送策略变更事件，需流式接收"
               echo "    用法: $0 17" ;;
        18)    echo -e "${CYAN}[18] Alert(流)${NC} — 订阅实时告警推送（流式）"
               echo "    服务端持续推送告警事件，type=0 订阅全部"
               echo "    用法: $0 18" ;;
        19)    echo -e "${CYAN}[19] 查询准入${NC} — 查询当前准入控制模式"
               echo "    返回: mode (0=OFF, 1=ON, 2=AUTO) 及生效状态"
               echo "    用法: $0 19" ;;
        20)    echo -e "${CYAN}[20] 准入-OFF${NC} — 关闭准入控制"
               echo "    用法: $0 20" ;;
        21)    echo -e "${CYAN}[21] 准入-ON${NC} — 开启准入控制"
               echo "    用法: $0 21" ;;
        22)    echo -e "${CYAN}[22] 准入-AUTO${NC} — 切换准入控制为自动模式"
               echo "    用法: $0 22" ;;
        23)    echo -e "${CYAN}[23] ExecutableList${NC} — 获取可执行文件列表（支持按策略状态过滤）"
               echo "    参数: {\"filter_status\": 0-3}, 0=全部, 1=白名单, 2=黑名单, 3=未知"
               echo "    用法: $0 23 | 23b(黑) | 23c(白) | 23d(未知)" ;;
        24)    echo -e "${CYAN}[24] VulnScan上报${NC} — 上报漏洞扫描结果"
               echo "    用法: $0 24" ;;
        25)    echo -e "${CYAN}[25] 历史告警(全部)${NC} — 查询所有历史告警"
               echo "    用法: $0 25  |  25b(仅外设)  | 25c(仅进程)  | 25d(按identifier)"
               echo "          25e(按handle_status_label)  | 25f(按时间范围)"
               echo "          25g(组合: 时间+类型+处置状态)" ;;
        26)    echo -e "${CYAN}[26] 历史告警(未处理)${NC} — 查询未处理的历史告警"
               echo "    用法: $0 26  |  26b(按identifier+未处理)" ;;
        27)    echo -e "${CYAN}[27] 告警处置(已处理)${NC} — 将告警标记为已处理"
               echo "    用法: $0 27" ;;
        28)    echo -e "${CYAN}[28] 告警处置(已忽略)${NC} — 将告警标记为已忽略"
               echo "    用法: $0 28  |  28b(批量已处理)";;
        29)    echo -e "${CYAN}[29] ProcessDefenseMode${NC} — 获取进程防护模式（读）"
               echo "    返回: mode (0=OFF, 1=MONITOR, 2=PROTECT)"
               echo "    用法: $0 29" ;;
        30)    echo -e "${CYAN}[30] PeripheralDefenseMode${NC} — 获取外设防护模式（读）"
               echo "    返回: mode (0=OFF, 1=MONITOR, 2=PROTECT)"
               echo "    用法: $0 30" ;;
        31)    echo -e "${CYAN}[31] PolicyQuery${NC} — 一次性查询全部策略（与 /opt/osec/policies/ 一致）"
               echo "    返回包含 config/process/dir/extort/ip_block/ip_black/"
               echo "          virtual_port/peripheral/outreach/trust_dir/backend 的完整 JSON"
               echo "    用法: $0 31" ;;
        32)    echo -e "${CYAN}[32] ProcRuleQuery${NC} — 查询进程是否在 eBPF 白/黑名单表(proc_rules)"
               echo "    参数: {\"path\": \"/bin/bash\"}  按路径查（相对路径会 canonicalize）"
               echo "           {\"dev\": 2050, \"inode\": 12345}  直接按 dev/inode 查"
               echo "    返回: found, action(0=白/1=黑/-1=未命中), mode, dev, inode, resolved_path, message"
               echo "    用法: $0 32  |  手动: $0 32 '{\"path\":\"/opt/osec/MagicArmor_0\"}'" ;;
        33)    echo -e "${CYAN}[33] PortKnock${NC} — 单包敲门(SPA)中继：转发到服务器 /v1/portknock"
               echo "    参数: {\"user_id\": \"zhangsan\", \"signed_random\": \"xxxx\"}"
               echo "    返回: success(code==000000), http_status, response(服务器透传 body)"
               echo "    ⚠️  需要 [GRPC] PORT_KNOCK=1 才注册该服务"
               echo "    用法: $0 33  |  手动: $0 33 '{\"user_id\":\"zhangsan\",\"signed_random\":\"xxxx\"}'" ;;
        34)    echo -e "${CYAN}[34] GetToken${NC} — 获取当前缓存的认证 Token"
               echo "    返回: token(字符串), is_valid(true=有效/false=未获取到)"
               echo "    无参数，始终可用（在线/离线均可调用）"
               echo "    用法: $0 34" ;;
        35|bpf) echo -e "${CYAN}[35/bpf] BPF策略总览${NC} — 直接读取内核 BPF map"
               echo "    分类展示: 开关/模式、进程规则、文件防篡改、自保护、勒索防护、网络管控"
               echo "    将 action/mode/ops/IP/端口翻译为中文，避免只看十六进制"
               echo "    依赖: bpftool + python3 + root/CAP_BPF"
               echo "    用法: $0 bpf  或  $0 35  (全部分类)"
               echo "    $0 bpf switch  开关/运行状态    $0 bpf proc   进程管控"
               echo "    $0 bpf file    文件防篡改/自保护 $0 bpf extort 勒索防护"
               echo "    $0 bpf net     网络管控          $0 bpf list   仅列 map 概要"
               echo "    $0 bpf stats   查看 debug_stats（含 FIB 失败/成功计数）"
               echo "    extort 分类额外输出: 开关摘要、规则编号翻译、inode→实际路径"
               echo "    (路径来源: 策略缓存 stat → /proc；BPF_DEEP_RESOLVE=1 才用 debugfs/find 深扫，BPF_NO_RESOLVE=1 全关)" ;;
        s1)    echo -e "${CYAN}[s1] VirusScan流${NC} — 病毒扫描双向流 (StreamControl)"
               echo "    双向流式接口，客户端发送扫描指令，服务端返回扫描结果"
               echo "    用法: $0 s1" ;;
        s2)    echo -e "${CYAN}[s2] 扫描心跳${NC} — Ping/Pong 探测扫描服务存活"
               echo "    用法: $0 s2" ;;
        s3)    echo -e "${CYAN}[s3] 停止扫描${NC} — 停止指定 scan_id 的扫描任务"
               echo "    可用环境变量 SCAN_ID 指定 scan_id，默认 test-scan"
               echo "    用法: SCAN_ID=<scan_id> $0 s3" ;;
        s4)    echo -e "${CYAN}[s4] 暂停扫描${NC} — 暂停指定 scan_id 的扫描任务"
               echo "    可用环境变量 SCAN_ID 指定 scan_id，默认 test-scan"
               echo "    用法: SCAN_ID=<scan_id> $0 s4" ;;
        s5)    echo -e "${CYAN}[s5] 恢复扫描${NC} — 恢复指定 scan_id 的扫描任务"
               echo "    可用环境变量 SCAN_ID 指定 scan_id，默认 test-scan"
               echo "    用法: SCAN_ID=<scan_id> $0 s5" ;;
        s6)    echo -e "${CYAN}[s6] 处置文件${NC} — 对扫描发现文件执行隔离/删除/恢复"
               echo "    用法: $0 s6" ;;
        s7)    echo -e "${CYAN}[s7] 隔离区列表(未还原)${NC} — ListQuarantine filter=\"\""
               echo "    用法: $0 s7" ;;
        s8)    echo -e "${CYAN}[s8] 隔离区列表(全部含已还原)${NC} — ListQuarantine filter=\"all\""
               echo "    用法: $0 s8" ;;
        s9)    echo -e "${CYAN}[s9] 隔离区列表(按病毒名)${NC} — ListQuarantine filter=\"virus:xxx\""
               echo "    用法: $0 s9" ;;
        vf)    echo -e "${CYAN}[vf] 病毒扫描完整流程${NC} — 启动→暂停→恢复→停止（自动使用真实 scan_id 串联）"
               echo "    扫描 /usr，验证 scan_id 获取、pause/resume/stop 均 success=true"
               echo "    用法: $0 vf" ;;
        vr)    echo -e "${CYAN}[vr] 病毒扫描递归完整性${NC} — 多级子目录文件都应被扫描"
               echo "    在 /tmp 创建含多级子目录的测试目录，验证 total_scanned 覆盖子目录文件"
               echo "    用法: $0 vr" ;;

        # ── 写接口 ──
        w1)    echo -e "${CYAN}[w1] UpdateConfig${NC} — 更新 Agent 配置（写）"
               echo "    参数: {\"crontime\": 120}"
               echo "    ⚠️  仅离线可用，在线返回 PERMISSION_DENIED"
               echo "    测试: 发送更新请求，验证在线/离线状态下的正确拒绝/允许" ;;
        w2)    echo -e "${CYAN}[w2] UpdateProcessPolicy${NC} — 更新进程黑白名单策略（写）"
               echo "    参数: {\"hash_list\": [\"abc123\"], \"action\": 1}  (0=移除,1=白,2=黑)"
               echo "    ⚠️  仅离线可用，在线返回 PERMISSION_DENIED" ;;
        w3)    echo -e "${CYAN}[w3] UpdatePeripheral${NC} — 更新外设策略（写）"
               echo "    参数: {\"devices\": [], \"action\": 1}  (0=移除,1=白,2=黑)"
               echo "    ⚠️  仅离线可用，在线返回 PERMISSION_DENIED" ;;
        w4)    echo -e "${CYAN}[w4] UpdateIpBlockPolicy${NC} — 更新 IP 阻断策略（写）"
               echo "    参数: {\"ip_list\": [\"10.0.0.1\"], \"is_white\": true}"
               echo "    ⚠️  仅离线可用，在线返回 PERMISSION_DENIED" ;;
        w5)    echo -e "${CYAN}[w5] SubmitTask${NC} — 下发任务（写）"
               echo "    参数: 任务类型、目标等"
               echo "    ⚠️  仅离线可用，在线返回 PERMISSION_DENIED" ;;
        w6)    echo -e "${CYAN}[w6] ExecuteIpJump${NC} — 执行 IP 跳变（写）"
               echo "    成功后自动刷新 jump.db"
               echo "    ⚠️  仅离线可用，在线返回 PERMISSION_DENIED" ;;
        w7)    echo -e "${CYAN}[w7] ExecutePwJump${NC} — 执行密码跳变（写）"
               echo "    成功后自动刷新 jump.db"
               echo "    ⚠️  仅离线可用，在线返回 PERMISSION_DENIED" ;;
        w8)    echo -e "${CYAN}[w8] CreateBackup${NC} — 创建 LVM 快照备份（写）"
               echo "    参数: {\"name\": \"backup_name\"}"
               echo "    实际调用 lvcreate 创建 LVM 快照"
               echo "    ⚠️  仅离线可用，在线返回 PERMISSION_DENIED" ;;
        w9)    echo -e "${CYAN}[w9] RestoreBackup${NC} — 还原 LVM 快照（写）"
               echo "    参数: {\"backup_id\": \"snap_suffix\"}"
               echo "    实际调用 lvconvert --merge 合并快照"
               echo "    ⚠️  仅离线可用，在线返回 PERMISSION_DENIED"
               echo "    注意: 如快照不存在则返回 NOT_FOUND" ;;
        w10)   echo -e "${CYAN}[w10] UpdateTrustDir${NC} — 更新信任目录（写）"
               echo "    ⚠️  仅离线可用，在线返回 PERMISSION_DENIED" ;;
        w11)   echo -e "${CYAN}[w11] UpdateVirtualPort${NC} — 更新虚拟端口（写）"
               echo "    ⚠️  仅离线可用，在线返回 PERMISSION_DENIED" ;;
        w12)   echo -e "${CYAN}[w12] UpdateDirPolicy${NC} — 更新目录防护策略（写）"
               echo "    ⚠️  仅离线可用，在线返回 PERMISSION_DENIED" ;;
        w13)   echo -e "${CYAN}[w13] UpdateExtortPolicy${NC} — 更新勒索防护策略（写）"
               echo "    ⚠️  仅离线可用，在线返回 PERMISSION_DENIED" ;;
        w14)   echo -e "${CYAN}[w14] UpdateProcessDefenseMode${NC} — 进程防护模式切换（写）"
               echo "    mode: 0=OFF(关闭)  1=MONITOR(只告警不阻止)  2=PROTECT(告警+阻止)"
               echo "    用法: $0 w14 {\"mode\": 0}  # 关闭"
               echo "          $0 w14 {\"mode\": 1}  # 监控"
               echo "          $0 w14 {\"mode\": 2}  # 保护"
               echo "    ⚠️  仅离线可用，在线返回 PERMISSION_DENIED" ;;
        w15)   echo -e "${CYAN}[w15] UpdatePeripheralDefenseMode${NC} — 外设防护模式切换（写）"
               echo "    mode: 0=OFF(关闭)  1=MONITOR(只告警不阻止)  2=PROTECT(告警+阻止)"
               echo "    用法: $0 w15 {\"mode\": 0}  # 关闭"
               echo "          $0 w15 {\"mode\": 1}  # 监控"
               echo "          $0 w15 {\"mode\": 2}  # 保护"
               echo "    ⚠️  仅离线可用，在线返回 PERMISSION_DENIED" ;;
          w16)   echo -e "${CYAN}[w16] TriggerLocalUpdate${NC} — 触发本地升级（自动扫描/指定包）"
              echo "    行为: 自动扫描 /opt/osec/upgrade/ 目录并触发升级，或指定 zipPath" 
              echo "    用法: $0 w16                # 自动扫描并触发本地升级"
              echo "          $0 w16 {\"zipPath\":\"/opt/osec/upgrade/update.zip\"}  # 指定升级包"
              echo "" ;;

          w17)   echo -e "${CYAN}[w17] DeleteBackup${NC} — 删除 LVM 快照（写）"
              echo "    参数: {\"backup_id\": \"snap_name_or_suffix\"}"
              echo "    实际调用 lvremove 删除 LVM 快照"
              echo "    ⚠️  仅离线可用，在线返回 PERMISSION_DENIED"
              echo "    注意: 如快照不存在则返回 NOT_FOUND"
              echo ""
              echo -e "    ${YELLOW}测试模式:${NC} w17        → 验证在线拒绝（固定 test_bak）"
              echo -e "    ${GREEN}执行模式:${NC} w17 {\"backup_id\":\"root_snap_6_20260626_155713\"} → 实际删除指定快照" ;;
          w18)   echo -e "${CYAN}[w18] TriggerLocalAntivirusEngineUpgrade${NC} — 本地杀毒引擎升级（测试用）"
              echo "    行为: 仅升级 vigilixav 引擎，跳过服务器下载/进度上报，完成后重启 osec.service"
              echo "    用法: $0 w18                # 自动扫描 /opt/osec/upgrade/ 下 *vigilixav*.zip"
              echo "          $0 w18 '{\"zipPath\":\"/path/to/ccw-linux-vigilixav-x86_64-Linux_V1.0.0.zip\"}'"
              echo "" ;;

        *)     echo -e "${RED}未知测试编号: $tid${NC}"
                echo "有效范围: 1-35, bpf, s1-s9, vf, vr, w1-w18"
               echo "输入 ? 查看完整菜单，输入 <编号> ? 查看单项说明" ;;
    esac
    echo ""
}

grpc_call() {
    local desc="$1" proto="$2" svc="$3" method="$4" data="${5:-{\}}" extra_protos="${6:-}" max_time="${7:-10}"
    local all_protos="common.proto $proto $extra_protos"
    local proto_args=""
    for p in $all_protos; do
        [ -n "$p" ] && proto_args="$proto_args -proto $p"
    done

    echo -ne "${CYAN}[TEST]${NC} $desc ... "
    local output
    if output=$(grpcurl -plaintext -emit-defaults \
        -import-path "$PROTO_DIR" \
        $proto_args \
        -d "$data" \
        -connect-timeout 3 -max-time "$max_time" \
        "$GRPC_ADDR" "$svc/$method" 2>&1); then
        echo -e "${GREEN}PASS${NC}"
        echo "$output" | sed 's/^/  /'
        ((pass++))
        return 0
    else
        echo -e "${RED}FAIL${NC}"
        echo "$output" | sed 's/^/  /'
        ((fail++))
        return 1
    fi
}

grpc_call_raw() {
    # Returns raw output for piping, no PASS/FAIL decoration
    local proto="$1" svc="$2" method="$3" data="${4:-{\}}" extra_protos="${5:-}"
    local all_protos="common.proto $proto $extra_protos"
    local proto_args=""
    for p in $all_protos; do
        [ -n "$p" ] && proto_args="$proto_args -proto $p"
    done
    grpcurl -plaintext -emit-defaults \
        -import-path "$PROTO_DIR" \
        $proto_args \
        -d "$data" \
        -connect-timeout 3 -max-time 10 \
        "$GRPC_ADDR" "$svc/$method" 2>&1
}

grpc_expect_perm_denied() {
    local desc="$1" proto="$2" svc="$3" method="$4" data="$5" extra_protos="${6:-}"
    local all_protos="common.proto $proto $extra_protos"
    local proto_args=""
    for p in $all_protos; do
        [ -n "$p" ] && proto_args="$proto_args -proto $p"
    done

    echo -ne "${CYAN}[TEST]${NC} $desc ... "
    local output
    if output=$(grpcurl -plaintext -emit-defaults \
        -import-path "$PROTO_DIR" \
        $proto_args \
        -d "$data" \
        -connect-timeout 3 -max-time 10 \
        "$GRPC_ADDR" "$svc/$method" 2>&1); then
        echo -e "${YELLOW}UNEXPECTED PASS${NC} (expected PERMISSION_DENIED)"
        ((fail++))
        return 1
    else
        if echo "$output" | grep -q "PermissionDenied\|在线模式下不允许"; then
            echo -e "${GREEN}PASS${NC} (正确拒绝)"
            ((pass++))
            return 0
        else
            echo -e "${RED}FAIL${NC} (错误类型不符)"
            echo "$output" | sed 's/^/  /'
            ((fail++))
            return 1
        fi
    fi
}

stream_test() {
    local desc="$1" proto="$2" svc="$3" method="$4" data="${5:-{\}}" duration="${6:-3}" extra_protos="${7:-}"
    local all_protos="common.proto $proto $extra_protos"
    local proto_args=""
    for p in $all_protos; do
        [ -n "$p" ] && proto_args="$proto_args -proto $p"
    done

    echo -ne "${CYAN}[TEST]${NC} $desc (流, ${duration}s) ... "
    local output exit_code
    output=$(timeout "$duration" grpcurl -plaintext -emit-defaults \
        -import-path "$PROTO_DIR" \
        $proto_args \
        -d "$data" \
        -connect-timeout 3 \
        "$GRPC_ADDR" "$svc/$method" 2>&1) && exit_code=0 || exit_code=$?
    if [ "$exit_code" = "124" ] || [ "$exit_code" = "0" ]; then
        if [ -n "$output" ]; then
            echo -e "${GREEN}PASS${NC} (收到事件)"
            echo "$output" | sed 's/^/  /'
        else
            echo -e "${GREEN}PASS${NC} (流保持 ${duration}s，无事件 — 正常)"
        fi
        ((pass++))
        return 0
    else
        echo -e "${RED}FAIL${NC} (exit=$exit_code)"
        echo "$output" | sed 's/^/  /'
        ((fail++))
        return 1
    fi
}

print_result() {
    echo ""
    echo -e "=============================================="
    echo -e "  结果: ${GREEN}${pass} 通过${NC} / ${RED}${fail} 失败${NC}"
    echo -e "=============================================="
}

# ── BPF 层策略查看 ──────────────────────────────────────────────────────
# 说明: gRPC 只能查“用户态策略 JSON”和单条进程规则；真正的策略在内核 BPF map 中。
#       本功能用 bpftool 读取真实 map，并按业务语义翻译成中文输出。
show_bpf_policies() {
    local category="${1:-all}"
    case "$category" in
        all|switch|proc|file|extort|net|list|stats) ;;
        *)
            echo -e "${RED}未知 BPF 分类: $category${NC}"
            echo "可用: all(全部) switch(开关/状态) proc(进程) file(文件/自保护) extort(勒索) net(网络) list(仅列map)"
            return 1
            ;;
    esac

    echo ""
    echo -e "${CYAN}===== BPF 层策略总览 [${category}] =====${NC}"

    local mode_json effective mode iface
    mode_json=$(grpc_call_raw backend.proto backend.BackendService GetBackendMode '{}' 2>/dev/null)
    if [ -n "$mode_json" ]; then
        effective=$(printf '%s' "$mode_json" | grep -oE '"effective"[[:space:]]*:[[:space:]]*"[^"]+"' | head -1 | sed -E 's/.*:[[:space:]]*"([^"]+)".*/\1/')
        mode=$(printf '%s' "$mode_json" | grep -oE '"mode"[[:space:]]*:[[:space:]]*"[^"]+"' | head -1 | sed -E 's/.*:[[:space:]]*"([^"]+)".*/\1/')
        iface=$(printf '%s' "$mode_json" | grep -oE '"interface"[[:space:]]*:[[:space:]]*"[^"]+"' | head -1 | sed -E 's/.*:[[:space:]]*"([^"]+)".*/\1/')
        echo -e "  后端: 配置=${mode:-未知} 生效=${effective:-未知} 网口=${iface:-无}"
        case "$effective" in
            ebpf|ebpf-fallback) ;;
            *) echo -e "  ${YELLOW}注意: 当前不是 eBPF 后端，以下展示的是内核中仍存在的 BPF map${NC}" ;;
        esac
    else
        echo -e "  ${YELLOW}注意: 未取到后端状态（gRPC 不可达或 BackendService 未注册）${NC}"
    fi

    if [ "$(id -u)" != "0" ]; then
        echo -e "  ${YELLOW}注意: 非 root 可能无法读取 BPF map，需要 CAP_BPF/CAP_SYS_ADMIN${NC}"
    fi
    if ! command -v bpftool >/dev/null 2>&1; then
        echo -e "  ${RED}错误: 未找到 bpftool，无法读取 BPF map${NC}"
        return 1
    fi
    if ! command -v python3 >/dev/null 2>&1; then
        echo -e "  ${RED}错误: 未找到 python3，无法格式化 BPF map${NC}"
        return 1
    fi

    BPFTOOL="$(command -v bpftool)" \
    BPF_VIEW_MAX_ROWS="${BPF_VIEW_MAX_ROWS:-200}" \
    BPF_VIEW_CATEGORY="$category" \
    BPF_VIEW_LIST_ONLY="$([ "$category" = list ] && echo 1 || echo 0)" \
    GRPC_ADDR="$GRPC_ADDR" \
    PROTO_DIR="$PROTO_DIR" \
    python3 - <<'PY'
import ipaddress
import json
import os
import struct
import subprocess
import sys

BPFTool = os.environ.get("BPFTOOL", "bpftool")
MAX_ROWS = int(os.environ.get("BPF_VIEW_MAX_ROWS", "200"))
CATEGORY = os.environ.get("BPF_VIEW_CATEGORY", "all")
LIST_ONLY = os.environ.get("BPF_VIEW_LIST_ONLY", "0") == "1"

WATCH = [
    ("运行状态 / 开关", ["feature_switches", "global_modes", "extort_switches",
                     "netlog_switch", "vir_port_meta", "saddr_block_meta",
                     "business_ports_meta", "server_ips_meta", "server_ips6_meta",
                     "file_name_policy_count"]),
    ("进程管控", ["proc_rules", "proc_rules_ino", "proc_patterns",
                "agent_pids", "protected_pids"]),
    ("文件防篡改 / 自保护", ["dir_policies", "file_policies", "file_name_policies",
                        "tamper_trusted", "self_protect_dirs"]),
    ("勒索防护", ["extort_switches", "extort_suffixes", "extort_dirs", "extort_trusted"]),
    ("网络管控", ["block_rules", "pkt_mod_rules", "vir_port_rules",
                "saddr_block_rules", "business_ports", "server_ips", "server_ips6"]),
]
WATCH_BY_TITLE = {title: names for title, names in WATCH}
CATEGORY_TITLE = {
    "switch": "运行状态 / 开关",
    "proc": "进程管控",
    "file": "文件防篡改 / 自保护",
    "extort": "勒索防护",
    "net": "网络管控",
}
if CATEGORY == "all":
    WATCH_VIEW = WATCH
elif CATEGORY in CATEGORY_TITLE:
    title = CATEGORY_TITLE[CATEGORY]
    WATCH_VIEW = [(title, WATCH_BY_TITLE[title])]
else:  # list 模式：只列 map 概要
    WATCH_VIEW = []

NAME_VIEW = WATCH if CATEGORY == "list" else WATCH_VIEW
ALL_NAMES = set(n for _, names in NAME_VIEW for n in names)
SHORT_TO_FULL = {n[:15]: n for n in ALL_NAMES}

ACTION = {0: "白/允许", 1: "黑/拒绝"}
MODE = {0: "继承", 1: "监控", 2: "保护"}
FILTER = {0: "无", 1: "后缀包含", 2: "后缀排除"}
OPS_BITS = [(1, "读"), (2, "写"), (4, "改"), (8, "建"), (16, "删"), (32, "改名"), (64, "执行")]
PROTO = {0: "ANY", 6: "TCP", 17: "UDP"}
DIR = {0: "双向", 1: "入", 2: "出"}


def run_bpf(args):
    try:
        p = subprocess.run([BPFTool] + args, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, text=True, timeout=10)
    except Exception as exc:
        return None, str(exc)
    if p.returncode != 0:
        return None, (p.stderr or p.stdout or "bpftool 执行失败").strip()
    try:
        return json.loads(p.stdout), None
    except Exception as exc:
        return None, "JSON 解析失败: %s" % exc


def scalar(x, default=0):
    if isinstance(x, bool):
        return int(x)
    if isinstance(x, int):
        return x
    if isinstance(x, str):
        s = x.strip()
        try:
            return int(s, 0)
        except ValueError:
            pass
        # bpftool 也可能输出十六进制字节串（如 "01000000"），按小端还原
        try:
            h = s.replace("0x", "").replace(":", "").replace(" ", "")
            if h and len(h) % 2 == 0:
                return int.from_bytes(bytes.fromhex(h), "little")
            return int(s, 16)
        except ValueError:
            return default
    if isinstance(x, dict):
        for key in ("value", "key", "data"):
            if key in x:
                return scalar(x[key], default)
    if isinstance(x, list) and x:
        return scalar(x[0], default)
    return default


def as_bytes(x):
    if isinstance(x, (bytes, bytearray)):
        return bytes(x)
    if isinstance(x, list):
        out = bytearray()
        for i in x:
            if isinstance(i, int):
                out.append(i & 0xFF)
            else:
                try:
                    out.append(int(str(i), 0) & 0xFF)
                except ValueError:
                    pass
        return bytes(out)
    if isinstance(x, str):
        try:
            return bytes.fromhex(x.replace("0x", "").replace(":", "").replace(" ", ""))
        except ValueError:
            return b""
    return scalar(x).to_bytes(4, "little", signed=False)


def key_int(k, kb, size=4):
    """bpftool 的 key 字节按小端存放，按宽度还原整数（不能只取首字节）"""
    if isinstance(k, dict):
        f = k.get("formatted")
        if isinstance(f, dict) and "key" in f:
            return scalar(f["key"])
        if "key" in k:
            return key_int(k["key"], as_bytes(k["key"]), size)
    if len(kb) >= size:
        return int.from_bytes(kb[:size], "little", signed=False)
    return scalar(k)


def gv(d, buf, name, off, fmt):
    if isinstance(d, dict):
        for key in (name, name.lstrip("_")):
            if key in d:
                return scalar(d[key])
    size = struct.calcsize(fmt)
    return struct.unpack_from(fmt, buf, off)[0] if len(buf) >= off + size else 0


def gb(d, buf, name, off, size):
    if isinstance(d, dict) and name in d:
        val = d[name]
        if isinstance(val, str):
            return val.encode("utf-8")
        return as_bytes(val)
    return buf[off:off + size]


def cstr(buf):
    return buf.split(b"\0", 1)[0].decode("utf-8", "replace")


def ip_host(n):
    try:
        return str(ipaddress.IPv4Address(n & 0xFFFFFFFF))
    except ValueError:
        return str(n)


def ip_net(n):
    try:
        return str(ipaddress.IPv4Address(struct.pack("<I", n & 0xFFFFFFFF)))
    except ValueError:
        return str(n)


def ops_str(mask):
    return "|".join(name for bit, name in OPS_BITS if mask & bit) or "-"


def dir_policy(vd, vb):
    ops = gv(vd, vb, "ops_mask", 0, "<B")
    action = gv(vd, vb, "action", 1, "<B")
    mode = gv(vd, vb, "mode", 2, "<B")
    recur = gv(vd, vb, "recursive", 3, "<B")
    ftype = gv(vd, vb, "filter_type", 4, "<B")
    scnt = min(gv(vd, vb, "suffix_count", 5, "<B"), 8)
    trust = gv(vd, vb, "trust_rule", 6, "<B") if len(vb) >= 104 else 0
    sb = gb(vd, vb, "suffixes", 8, 64)
    suffixes = ",".join(cstr(sb[i * 8:(i + 1) * 8]) for i in range(scnt)) or "-"
    exact = cstr(gb(vd, vb, "exact_filename", 72, 32)) if len(vb) >= 104 else "-"
    return {
        "ops": ops_str(ops), "action": ACTION.get(action, str(action)),
        "mode": MODE.get(mode, str(mode)), "recur": "是" if recur else "否",
        "filter": FILTER.get(ftype, str(ftype)), "trust": trust,
        "suffixes": suffixes, "exact": exact,
    }


# ── inode → 路径现场解析 ──
# BPF_NO_RESOLVE=1  完全关闭解析
# BPF_DEEP_RESOLVE=1 对仍找不到的 inode 再走 debugfs/find（很慢，默认不做）
PATH_MAP = {}
RESOLVE_PATHS = os.environ.get("BPF_NO_RESOLVE", "0") != "1"
DEEP_RESOLVE = os.environ.get("BPF_DEEP_RESOLVE", "0") == "1"
RESOLVE_DONE = False  # 是否尝试过解析（bpf all 等分类未解析时给出中性提示）
RESOLVE_STATS = {"policy": 0, "proc": 0, "debugfs": 0, "find": 0}
EXTORT_RULES = []  # 接口 9 的勒索规则: [(规则编号, 类型, 路径/后缀)]


def ggrpc_json(proto, service, method):
    """只读调用本脚本同款 grpcurl，返回解析后的 JSON；失败返回 None"""
    args = [
        "grpcurl", "-plaintext", "-emit-defaults",
        "-import-path", os.environ.get("PROTO_DIR", "."),
        "-proto", "common.proto", "-proto", proto,
        "-d", "{}", "-connect-timeout", "2", "-max-time", "5",
        os.environ.get("GRPC_ADDR", "127.0.0.1:50051"),
        "%s/%s" % (service, method),
    ]
    try:
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           text=True, timeout=7)
        if p.returncode != 0:
            return None
        return json.loads(p.stdout)
    except Exception:
        return None


def collect_policy_paths(need_extort=True):
    """返回 (普通目录路径列表, 勒索目录根路径列表)。勒索根路径只在接口 9 的 fileType 里。"""
    paths, ext_roots = [], []
    if need_extort:
        ext = ggrpc_json("extort_policy.proto", "extort_policy.ExtortPolicyService", "GetExtortPolicy")
        for i, r in enumerate((ext or {}).get("rules") or []):
            ft = r.get("fileType") or r.get("file_type") or ""
            typ = r.get("typ", 0)
            if ft:
                EXTORT_RULES.append((i, typ, ft))
                if ft.startswith("/"):  # 目录型勒索规则（后缀型不以 / 开头）
                    ext_roots.append(ft)
    allp = ggrpc_json("policy_query.proto", "policy_query.PolicyQueryService", "GetAllPolicies")
    if allp and isinstance(allp.get("json"), str):
        try:
            doc = json.loads(allp["json"])
            for sec in ("dir_policy", "trust_dir"):
                block = doc.get(sec) or {}
                for r in (block.get("rules") or block.get("dirs") or []):
                    if isinstance(r, dict) and r.get("dir"):
                        paths.append(r["dir"])
        except Exception:
            pass
    if not paths:  # 接口 31 不可用则逐个接口兜底
        for proto, svc, key in (
            ("dir_policy.proto", "dir_policy.DirPolicyService/GetDirPolicy", "rules"),
            ("trust_dir.proto", "trust_dir.TrustDirService/GetTrustDir", "dirs"),
        ):
            parts = svc.rsplit("/", 1)
            data = ggrpc_json(proto, parts[0], parts[1]) or {}
            for r in (data.get(key) or []):
                if isinstance(r, dict) and r.get("dir"):
                    paths.append(r["dir"])
    return paths, ext_roots


def dev_to_mm(dev):
    """dev 是内核 new_encode_dev 编码: (major<<8)|minor"""
    return "%d:%d" % ((dev >> 8) & 0xFFF, dev & 0xFF)


def collect_key_pairs(entries, dev_off, dev_fmt, ino_off, ino_fmt):
    out = []
    for item in entries or []:
        k = item.get("key")
        kd = k if isinstance(k, dict) else {}
        kb = as_bytes(k)
        out.append((gv(kd, kb, "dev", dev_off, dev_fmt),
                    gv(kd, kb, "inode", ino_off, ino_fmt)))
    return out


def resolve_inode_paths(pairs):
    """(dev,inode)→路径：用户态策略 stat → /proc → debugfs → find（逐级兜底）。"""
    global RESOLVE_DONE
    RESOLVE_DONE = True
    result = {}
    if not pairs or not RESOLVE_PATHS:
        return result

    def add(path, source):
        try:
            st = os.stat(path)
            key = (int(st.st_dev), int(st.st_ino))
            if key not in result:
                result[key] = path
                RESOLVE_STATS[source] += 1
        except Exception:
            pass

    def add_tree(root, source="policy", max_depth=12, budget=900):
        """勒索目录规则会把规则目录及已有子目录展开写入 extort_dirs，按同样方式有限展开。"""
        count = 0
        for cur, dirs, _files in os.walk(root):
            add(cur, source)
            count += 1
            if count >= budget:
                break
            rel = os.path.relpath(cur, root)
            depth = 0 if rel == "." else len(rel.split(os.sep))
            if depth >= max_depth:
                dirs[:] = []
        return count

    # 1) agent 用户态策略缓存里的路径：目录本身 + 一层子树（防篡改/勒索都会展开子目录）
    plain_paths, ext_roots = collect_policy_paths(CATEGORY == "extort")
    for path in plain_paths:
        add_tree(path, "policy", max_depth=6, budget=200)
    for root in ext_roots:
        add_tree(root, "policy")

    # 2) /proc 下进程 exe：覆盖 extort_trusted 里的信任进程（readlink 比 realpath 快）
    try:
        import glob
        for path in glob.glob("/proc/[0-9]*/exe"):
            try:
                add(os.readlink(path), "proc")
            except Exception:
                pass
    except Exception:
        pass

    # 3) 剩下的走文件系统扫描：默认关闭，debugfs ncheck 在大盘上可能耗时十几秒
    if not DEEP_RESOLVE:
        return result
    needed = [(int(d), int(i)) for d, i in pairs
              if (int(d), int(i)) not in result]
    if not needed:
        return result
    mounts = {}
    try:
        with open("/proc/self/mountinfo", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                p = line.split()
                if len(p) < 5 or "-" not in p:
                    continue
                sep = p.index("-")
                fstype = p[sep + 1] if sep + 1 < len(p) else ""
                source = p[sep + 2] if sep + 2 < len(p) else ""
                mounts.setdefault(p[2], []).append((p[4], fstype, source))
    except Exception:
        pass

    by_mm = {}
    for dev, ino in needed:
        by_mm.setdefault(dev_to_mm(dev), set()).add(ino)

    for mm, ino_set in by_mm.items():
        inos = sorted(ino_set)
        entries = mounts.get(mm, [])
        ext = [e for e in entries if e[1].startswith("ext") and e[2].startswith("/")]
        done = False
        if ext:
            root = next((e for e in ext if e[0] == "/"), ext[0])
            try:
                cmds = "".join("ncheck %d\n" % i for i in inos) + "quit\n"
                p = subprocess.run(["debugfs", root[2]], input=cmds,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   text=True, timeout=8)
                for line in p.stdout.splitlines():
                    parts = line.split(None, 1)
                    if len(parts) == 2 and parts[0].isdigit():
                        path = os.path.normpath(parts[1])
                        try:
                            st = os.stat(path)
                            key = (int(st.st_dev), int(st.st_ino))
                            if key not in result:
                                result[key] = path
                                RESOLVE_STATS["debugfs"] += 1
                        except Exception:
                            pass
                done = True
            except Exception:
                pass
        if not done:
            for mp, _ftype, _src in entries:
                args = ["find", mp, "-xdev", "("]
                for i, ino in enumerate(inos):
                    if i:
                        args.append("-o")
                    args += ["-inum", str(ino)]
                args += [")", "-print"]
                try:
                    p = subprocess.run(args, stdout=subprocess.PIPE,
                                       stderr=subprocess.DEVNULL, text=True, timeout=5)
                    for path in p.stdout.splitlines():
                        add(path, "find")
                except Exception:
                    pass
    return result


def show_path(dev, ino):
    key = (int(dev), int(ino))
    if key in PATH_MAP:
        return PATH_MAP[key]
    return "(未找到: 已删除或未收录)" if RESOLVE_DONE else "(路径未解析)"


def mask_rules(mask):
    ids = [str(i) for i in range(32) if mask & (1 << i)]
    return "规则 #" + ", #".join(ids) if ids else "无"


def tamper_rules(mask):
    """防篡改信任位图: bit N 对应 trust_rule=N+1（见 bpf: 1ULL << (trust_rule-1)）"""
    ids = [str(i + 1) for i in range(64) if mask & (1 << i)]
    return "信任规则 #" + ", #".join(ids) if ids else "无"


def decode(name, k, v):
    kd = k if isinstance(k, dict) else {}
    vd = v if isinstance(v, dict) else {}
    kb, vb = as_bytes(k), as_bytes(v)

    if name == "feature_switches":
        idx = key_int(k, kb, 4)
        label = {0: "file_agent", 1: "proc_agent", 2: "net_agent"}.get(idx, str(idx))
        return ["索引", "模块", "状态"], [idx, label, "启用" if scalar(v) else "关闭"]
    if name == "global_modes":
        idx = key_int(k, kb, 4)
        label = {0: "file_agent", 1: "proc_agent", 2: "net_agent"}.get(idx, str(idx))
        val = scalar(v)
        return ["索引", "模块", "模式"], [idx, label, "保护" if val else "监控"]
    if name == "extort_switches":
        idx = key_int(k, kb, 4)
        label = {0: "勒索总开关", 1: "拦截模式(0=仅告警,1=拦截)"}.get(idx, str(idx))
        val = scalar(v)
        return ["索引", "含义", "状态"], [idx, label, "开启" if val else "关闭"]
    if name == "netlog_switch":
        val = scalar(v)
        return ["位", "含义", "状态"], [
            "0/1", "对内通信/对外通信",
            ("对内:%s 对外:%s" % ("开" if val & 1 else "关", "开" if val & 2 else "关")),
        ]
    if name.endswith("_meta") or name == "file_name_policy_count":
        return ["项", "生效条数"], [name, scalar(v)]

    if name == "proc_rules":
        dev = gv(kd, kb, "dev", 0, "<I")
        ino = gv(kd, kb, "inode", 4, "<Q")
        am = gv(vd, vb, "action_mode", 0, "<B")
        return ["dev", "inode", "动作", "模式"], [
            dev, ino, ACTION.get(am & 1, str(am & 1)), MODE.get((am >> 1) & 3, str((am >> 1) & 3)),
        ]
    if name == "proc_rules_ino":
        ino = gv(kd, kb, "inode", 0, "<Q") if kb else scalar(k)
        am = gv(vd, vb, "action_mode", 0, "<B")
        size = gv(vd, vb, "size", 4, "<I")
        ph = gv(vd, vb, "prefix_hash", 8, "<Q")
        return ["inode", "动作", "模式", "文件大小", "前缀指纹"], [
            ino, ACTION.get(am & 1, str(am & 1)), MODE.get((am >> 1) & 3, str((am >> 1) & 3)), size, ph,
        ]
    if name == "proc_patterns":
        pat = cstr(gb(kd, kb, "pattern", 0, 32))
        act = gv(vd, vb, "action", 0, "<B")
        mode = gv(vd, vb, "mode", 1, "<B")
        return ["模式串", "动作", "模式"], [pat or "-", ACTION.get(act, str(act)), MODE.get(mode, str(mode))]
    if name in ("agent_pids", "protected_pids"):
        return ["PID", "状态"], [key_int(k, kb, 4), "允许/受保护" if scalar(v) else "无"]

    if name in ("dir_policies", "file_policies"):
        dev = gv(kd, kb, "dev", 0, "<Q")
        ino = gv(kd, kb, "inode", 8, "<Q")
        p = dir_policy(vd, vb)
        return ["dev:inode", "实际目录路径", "操作", "动作", "模式", "递归", "过滤", "后缀", "精确文件名"], [
            "%s:%s" % (dev, ino), show_path(dev, ino), p["ops"], p["action"],
            p["mode"], p["recur"], p["filter"], p["suffixes"], p["exact"],
        ]
    if name == "file_name_policies":
        dev = gv(kd, kb, "dir_dev", 0, "<Q")
        ino = gv(kd, kb, "dir_ino", 8, "<Q")
        fname = cstr(gb(kd, kb, "name", 16, 256))
        p = dir_policy(vd, vb)
        return ["父目录dev:inode", "实际目录路径", "文件名", "操作", "动作", "模式"], [
            "%s:%s" % (dev, ino), show_path(dev, ino), fname or "-",
            p["ops"], p["action"], p["mode"],
        ]
    if name == "self_protect_dirs":
        dev = gv(kd, kb, "dev", 0, "<Q")
        ino = gv(kd, kb, "inode", 8, "<Q")
        whole = gv(vd, vb, "whole_dir", 0, "<B")
        cnt = min(gv(vd, vb, "prefix_count", 1, "<B"), 2)
        pb = gb(vd, vb, "prefixes", 2, 32)
        pref = ",".join(cstr(pb[i * 16:(i + 1) * 16]) for i in range(cnt)) or "-"
        return ["dev:inode", "实际目录路径", "范围", "文件名前缀"], [
            "%s:%s" % (dev, ino), show_path(dev, ino), "整个目录" if whole else "按前缀", pref,
        ]
    if name == "tamper_trusted":
        dev = gv(kd, kb, "dev", 0, "<I")
        ino = gv(kd, kb, "inode", 4, "<Q")
        return ["进程 dev:inode", "实际程序路径", "信任的规则"], [
            "%s:%s" % (dev, ino), show_path(dev, ino), tamper_rules(scalar(v))]

    if name == "extort_suffixes":
        suf = cstr(gb(kd, kb, "suffix", 0, 16)) or cstr(gb(kd, kb, "addr", 0, 16)) or cstr(kb[:16])
        return ["受保护后缀", "规则编号"], [suf or "-", "规则 #%d" % scalar(v)]
    if name == "extort_dirs":
        dev = gv(kd, kb, "dev", 0, "<Q")
        ino = gv(kd, kb, "inode", 8, "<Q")
        return ["dev:inode", "实际目录路径", "规则编号"], [
            "%s:%s" % (dev, ino), show_path(dev, ino), "规则 #%d" % scalar(v)]
    if name == "extort_trusted":
        dev = gv(kd, kb, "dev", 0, "<I")
        ino = gv(kd, kb, "inode", 4, "<Q")
        mask = scalar(v)
        return ["进程文件 dev:inode", "实际程序路径", "允许的规则"], [
            "%s:%s" % (dev, ino), show_path(dev, ino), mask_rules(mask)]

    if name == "block_rules":
        return ["端口", "状态"], [key_int(k, kb, 4), "阻断" if scalar(v) else "放行"]
    if name == "saddr_block_rules":
        return ["源IP", "状态"], [ip_net(key_int(k, kb, 4)), "阻断" if scalar(v) else "放行"]
    if name == "business_ports":
        return ["业务端口", "状态"], [key_int(k, kb, 2), "有效" if scalar(v) else "无效"]
    if name == "server_ips":
        return ["服务器IP", "状态"], [ip_host(key_int(k, kb, 4)), "过滤" if scalar(v) else "无效"]
    if name == "server_ips6":
        addr = gb(kd, kb, "addr", 0, 16)
        try:
            text = str(ipaddress.IPv6Address(addr))
        except ValueError:
            text = addr.hex()
        return ["服务器IPv6", "状态"], [text, "过滤" if scalar(v) else "无效"]
    if name == "vir_port_rules":
        proto = gv(vd, vb, "protocol", 0, "<B")
        keep = gv(vd, vb, "keep_port", 1, "<B")
        start = gv(vd, vb, "start_port", 2, "<H")
        end = gv(vd, vb, "end_port", 4, "<H")
        redir = gv(vd, vb, "redirect_port", 6, "<H")
        dst = gv(vd, vb, "dst_ip", 8, "<I")
        ndst = gv(vd, vb, "new_dst_ip", 12, "<I")
        alarm = gv(vd, vb, "addr_type", 16, "<B")
        rule = "端口 %d-%d" % (start, end) if start else "未使用"
        if redir:
            rule += " -> %d" % redir
        if ndst:
            rule += " -> %s" % ip_net(ndst)
        return ["索引", "协议", "规则", "目的地址", "保持原端口", "告警级"], [
            key_int(k, kb, 4), PROTO.get(proto, str(proto)), rule,
            ip_net(dst) if dst else "任意", "是" if keep else "否", alarm,
        ]
    if name == "pkt_mod_rules":
        proto = gv(kd, kb, "protocol", 0, "<B")
        direc = gv(kd, kb, "direction", 1, "<B")
        dst = gv(kd, kb, "dst_ip", 4, "<I")
        sport = gv(kd, kb, "src_port", 8, "<H")
        dport = gv(kd, kb, "dst_port", 10, "<H")
        ecn = gv(vd, vb, "tcp_set_ecn_echo", 1, "<B")
        cwr = gv(vd, vb, "tcp_set_cwr", 2, "<B")
        pmod = gv(vd, vb, "port_mod_enable", 8, "<B")
        nsp = gv(vd, vb, "new_src_port", 9, "<H")
        ndp = gv(vd, vb, "new_dst_port", 11, "<H")
        imod = gv(vd, vb, "ip_mod_enable", 12, "<B")
        nip = gv(vd, vb, "new_dst_ip", 17, "<I")
        allow = gv(vd, vb, "allowed_ip", 21, "<I")
        mask = gv(vd, vb, "allowed_mask", 25, "<I")
        match = "%s:%d -> %s:%d" % (ip_net(dst), dport, "*", sport)
        mods = []
        if ecn:
            mods.append("ECN-Echo")
        if cwr:
            mods.append("CWR")
        if pmod:
            mods.append("端口改写 %d/%d" % (nsp, ndp))
        if imod:
            mods.append("IP改写 %s" % ip_net(nip))
        if allow or mask:
            mods.append("允许 %s/%s" % (ip_host(allow), ip_host(mask)))
        return ["协议/方向", "匹配", "改写动作"], [
            "%s/%s" % (PROTO.get(proto, str(proto)), DIR.get(direc, str(direc))),
            match, ",".join(mods) or "仅告警/零改写",
        ]

    return ["字段", "值"], [str(k) if not isinstance(k, (dict, list)) else json.dumps(k),
                           str(v) if not isinstance(v, (dict, list)) else json.dumps(v)]


def extort_summary(cache):
    sw = {}
    for item in cache.get("extort_switches", []) or []:
        kb = as_bytes(item.get("key"))
        sw[key_int(item.get("key"), kb, 4)] = scalar(item.get("value"))
    if sw:
        enabled = "开启" if sw.get(0) else "关闭"
        mode = "保护(拦截)" if sw.get(1) else "监控(仅告警)"
        action = "直接拦截(-EPERM)" if sw.get(1) else "只上报告警"
    else:
        enabled = mode = "未知(未找到 extort_switches)"
        action = "未知"
    suffixes = cache.get("extort_suffixes", []) or []
    dirs = cache.get("extort_dirs", []) or []
    trusted = cache.get("extort_trusted", []) or []
    rule_ids = sorted(set(scalar(i.get("value")) for i in suffixes + dirs))
    print("  一句话: 文件命中受保护后缀/目录，且操作进程不在信任名单 → %s。" % action)
    print("  开关: 勒索总开关=%s, 拦截模式=%s" % (enabled, mode))
    print("  规则: 后缀 %d 条, 受保护目录 %d 个, 信任进程 %d 个, 涉及规则 %s" % (
        len(suffixes), len(dirs), len(trusted),
        ", ".join("#%d" % i for i in rule_ids) or "无"))
    if EXTORT_RULES:
        print("  策略来源(接口 9): " + " | ".join(
            "#%d typ=%s %s" % (i, t, p) for i, t, p in EXTORT_RULES))
    print("  规则编号对应 gRPC 接口 9 (GetExtortPolicy) 中策略条目的顺序；")
    print("  路径解析命中: 策略 %d, 进程 %d, debugfs %d, find %d；未命中的是已删除对象或不在本命名空间。" % (
        RESOLVE_STATS["policy"], RESOLVE_STATS["proc"],
        RESOLVE_STATS["debugfs"], RESOLVE_STATS["find"]))
    print("  (路径由用户态脚本翻译，BPF map 只存 dev/inode；未找到可加 BPF_DEEP_RESOLVE=1 深扫-较慢，BPF_NO_RESOLVE=1 全关)")


def file_summary(cache):
    counts = []
    for label, key in (
        ("目录规则", "dir_policies"), ("文件规则", "file_policies"),
        ("文件名规则", "file_name_policies"), ("自保目录", "self_protect_dirs"),
        ("信任进程", "tamper_trusted"),
    ):
        counts.append("%s %d" % (label, len(cache.get(key, []) or [])))
    print("  规则规模: " + ", ".join(counts))
    print("  路径解析命中: 策略 %d, 进程 %d, debugfs %d, find %d；未命中的是已删除对象或进程已退出。" % (
        RESOLVE_STATS["policy"], RESOLVE_STATS["proc"],
        RESOLVE_STATS["debugfs"], RESOLVE_STATS["find"]))
    print("  (dev:inode 是内核对象号，路径由策略缓存现场翻译；未找到可加 BPF_DEEP_RESOLVE=1 深扫，BPF_NO_RESOLVE=1 全关)")


def print_entries(name, entries):
    if not entries:
        print("    (空表)")
        return
    # array 型 file_name_policies 默认有一个全 0 空项，不是真实规则
    if name == "file_name_policies":
        entries = [e for e in entries if any(as_bytes(e.get("key")))]
        if not entries:
            print("    (空表)")
            return
    header, _ = decode(name, entries[0].get("key"), entries[0].get("value"))
    rows = []
    for item in entries[:MAX_ROWS]:
        _, row = decode(name, item.get("key"), item.get("value"))
        rows.append([str(x) for x in row])
    widths = [max([len(header[i])] + [len(r[i]) for r in rows]) for i in range(len(header))]
    fmt = "    " + "  ".join(("%%-%ds" % w) for w in widths)
    print(fmt % tuple(header))
    print("    " + "  ".join("-" * w for w in widths))
    for row in rows:
        print(fmt % tuple(row))
    if len(entries) > MAX_ROWS:
        print("    ... 仅显示前 %d 条，共 %d 条（可调 BPF_VIEW_MAX_ROWS）" % (MAX_ROWS, len(entries)))


if CATEGORY == "stats":
    labels = {
        0: "入口总包数", 1: "保留", 2: "保留", 3: "保留",
        4: "未命中规则", 5: "命中改写规则", 6: "进入转发流程",
        7: "IP 改写(DNAT)", 8: "FIB 查路失败(邻居缺失等)",
        9: "FIB 成功(即将 XDP_TX)",
    }
    allmaps, err = run_bpf(["-j", "map", "list"])
    if err:
        print("  %s" % err)
    else:
        if not isinstance(allmaps, list):
            allmaps = allmaps.get("maps", []) if isinstance(allmaps, dict) else []
        sid = next((m.get("id") for m in allmaps if m.get("name") == "debug_stats"), None)
        if sid is None:
            print("  未找到 debug_stats map")
        else:
            dump, err = run_bpf(["-j", "map", "dump", "id", str(sid)])
            if err:
                print("  读取 debug_stats 失败: %s" % err)
            else:
                if isinstance(dump, dict):
                    dump = dump.get("values", [])
                print("  debug_stats (id=%s):" % sid)
                for item in dump or []:
                    f = item.get("formatted", {})
                    k = f.get("key", 0)
                    print("    [%2d] %-28s %s" % (k, labels.get(k, "未标注"), f.get("value", 0)))
    sys.exit(0)

maps, err = run_bpf(["-j", "map", "list"])
if err:
    print("  %s" % err)
    print("  需要 CAP_BPF/CAP_SYS_ADMIN；尝试 sudo 运行本脚本。")
else:
    if not isinstance(maps, list):
        maps = maps.get("maps", []) if isinstance(maps, dict) else []
    related = []
    for m in maps:
        raw = m.get("name", "") or ""
        full = SHORT_TO_FULL.get(raw[:15])
        if full:
            item = dict(m)
            item["name_full"] = full
            item["name_raw"] = raw
            related.append(item)
    # 勒索/文件分类要先汇总全部 map，才能给摘要并现场把 inode 解析成路径
    CACHE = {}
    if CATEGORY in ("extort", "file"):
        for _cat, _names in WATCH_VIEW:
            for m in related:
                if m.get("name_full") in _names:
                    _dumped, _err = run_bpf(["-j", "map", "dump", "id", str(m.get("id"))])
                    if not _err:
                        if isinstance(_dumped, dict):
                            _dumped = _dumped.get("values", [])
                        CACHE[m["name_full"]] = _dumped or []
        _pairs = []
        if CATEGORY == "extort":
            _pairs += collect_key_pairs(CACHE.get("extort_dirs"), 0, "<Q", 8, "<Q")
            _pairs += collect_key_pairs(CACHE.get("extort_trusted"), 0, "<I", 4, "<Q")
        else:
            for _n, _doff, _dfmt, _ioff, _ifmt in (
                ("dir_policies", 0, "<Q", 8, "<Q"),
                ("file_policies", 0, "<Q", 8, "<Q"),
                ("file_name_policies", 0, "<Q", 8, "<Q"),
                ("self_protect_dirs", 0, "<Q", 8, "<Q"),
                ("tamper_trusted", 0, "<I", 4, "<Q"),
            ):
                _pairs += collect_key_pairs(CACHE.get(_n), _doff, _dfmt, _ioff, _ifmt)
        PATH_MAP.update(resolve_inode_paths(_pairs))
    if CATEGORY != "list":
        print("  内核中匹配到 %d 个相关 BPF map" % len(related))
    if CATEGORY == "list":
        print("  内核中匹配到 %d 个相关 BPF map（仅概要，可用 bpf <分类> 查看内容）" % len(related))
        for m in related:
            print("  [%s] id=%s type=%s max_entries=%s" % (
                m.get("name_full", "?"), m.get("id", "?"),
                m.get("type", "?"), m.get("max_entries", "?")))
    for category, names in WATCH_VIEW:
        group = [m for m in related if m.get("name_full") in names]
        if CATEGORY == "all" and category == "勒索防护":
            group = [m for m in group if m.get("name_full") != "extort_switches"]
        if not group:
            continue
        print("\n  == %s ==" % category)
        if CATEGORY == "extort":
            extort_summary(CACHE)
        elif CATEGORY == "file":
            file_summary(CACHE)
        for m in group:
            name = m.get("name_full", "?")
            raw = m.get("name_raw", name)
            shown = "" if raw == name else " (内核名=%s)" % raw
            mid = m.get("id", "?")
            mtype = m.get("type", "?")
            maxe = m.get("max_entries", "?")
            print("\n  [%s]%s id=%s type=%s max_entries=%s" % (name, shown, mid, mtype, maxe))
            if CATEGORY in ("extort", "file") and name in CACHE:
                dumped, dump_err = CACHE[name], None
            else:
                dumped, dump_err = run_bpf(["-j", "map", "dump", "id", str(mid)])
            if dump_err:
                print("    读取失败: %s" % dump_err)
                continue
            if isinstance(dumped, dict):
                dumped = dumped.get("values", [])
            print_entries(name, dumped or [])
PY
}

# ── 只读接口测试 (1-33) ─────────────────────────────────────────────────

test_01() { grpc_call "Agent状态(含is_online/protection_days)" \
    agent_status.proto agent_status.AgentStatusService GetAgentStatus; }

test_02() { grpc_call "当前配置" \
    config.proto config.ConfigService GetConfig; }

test_03() { grpc_call "进程策略(白名单)" \
    process_policy.proto process_policy.ProcessPolicyService GetProcessPolicy \
    '{"is_white": 1}'; }

test_03b() { grpc_call "进程策略(黑名单)" \
    process_policy.proto process_policy.ProcessPolicyService GetProcessPolicy \
    '{"is_white": 0}'; }

test_04() { grpc_call "外设策略(白名单)" \
    peripheral_policy.proto peripheral_policy.PeripheralPolicyService GetPeripheralPolicy \
    '{"is_white": 1}'; }

test_04b() { grpc_call "外设策略(黑名单)" \
    peripheral_policy.proto peripheral_policy.PeripheralPolicyService GetPeripheralPolicy \
    '{"is_white": 0}'; }

test_05() { grpc_call "IP阻断策略" \
    ip_policy.proto ip_policy.IpPolicyService GetIpBlockPolicy; }

test_06() { grpc_call "IP黑名单" \
    ip_policy.proto ip_policy.IpPolicyService GetIpBlackPolicy; }

test_07() { grpc_call "外联检测规则" \
    outreach_detect.proto outreach_detect.OutreachDetectService GetOutreachRules; }

test_08() { grpc_call "目录保护策略" \
    dir_policy.proto dir_policy.DirPolicyService GetDirPolicy; }

test_09() { grpc_call "勒索保护策略" \
    extort_policy.proto extort_policy.ExtortPolicyService GetExtortPolicy; }

test_10() { grpc_call "信任目录" \
    trust_dir.proto trust_dir.TrustDirService GetTrustDir; }

test_11() { grpc_call "虚拟端口规则" \
    virtual_port.proto virtual_port.VirtualPortService GetVirtualPort; }

test_12() { grpc_call "备份列表" \
    backup.proto backup.BackupService GetBackupList; }

test_13() { grpc_call "跳变状态(读内存缓存,不请求服务器)" \
    jump.proto jump.JumpService GetJumpStatus; }

test_14() { grpc_call "进程列表(全部, 按PID排序)" \
    data_query.proto data_query.DataQueryService GetProcessList \
    '{"sort_by": "pid"}' \
    "peripheral_policy.proto"; }

test_14b() { grpc_call "进程列表(仅白名单)" \
    data_query.proto data_query.DataQueryService GetProcessList \
    '{"filter_status": 1}' \
    "peripheral_policy.proto"; }

test_14c() { grpc_call "进程列表(仅黑名单)" \
    data_query.proto data_query.DataQueryService GetProcessList \
    '{"filter_status": 2}' \
    "peripheral_policy.proto"; }

test_14d() { grpc_call "进程列表(仅未知)" \
    data_query.proto data_query.DataQueryService GetProcessList \
    '{"filter_status": 3}' \
    "peripheral_policy.proto"; }

test_15() { grpc_call "端口列表" \
    data_query.proto data_query.DataQueryService GetPortList \
    '{}' "peripheral_policy.proto"; }

test_16() { grpc_call "USB设备列表" \
    data_query.proto data_query.DataQueryService GetUsbDeviceList \
    '{}' "peripheral_policy.proto"; }

test_17() { stream_test "策略变更订阅" \
    policy_watch.proto policy_watch.PolicyWatchService SubscribePolicyChanges \
    '{}' 3; }

test_18() { stream_test "告警订阅(全部类型)" \
    alert.proto alert.AlertService SubscribeAlerts \
    '{"type": 0}' 3; }

test_19() { grpc_call "查询准入开关" \
    admission.proto admission.AdmissionService GetAdmissionSwitch \
    '{}' ''; }

# 准入设置: 20=关闭, 21=开启, 22=自动
test_20() { grpc_call "设置准入(关闭/OFF)" \
    admission.proto admission.AdmissionService UpdateAdmissionSwitch \
    '{"mode": 0}' ''; }

test_21() { grpc_call "设置准入(开启/ON)" \
    admission.proto admission.AdmissionService UpdateAdmissionSwitch \
    '{"mode": 1}' ''; }

test_22() { grpc_call "设置准入(自动/AUTO)" \
    admission.proto admission.AdmissionService UpdateAdmissionSwitch \
    '{"mode": 2}' ''; }

test_23() { grpc_call "可执行文件列表(全部, MD5去重)" \
    data_query.proto data_query.DataQueryService GetExecutableList \
    '{}' "peripheral_policy.proto" 60; }

test_23b() { grpc_call "可执行文件列表(仅黑名单)" \
    data_query.proto data_query.DataQueryService GetExecutableList \
    '{"filter_status": 2}' "peripheral_policy.proto" 60; }

test_23c() { grpc_call "可执行文件列表(仅白名单)" \
    data_query.proto data_query.DataQueryService GetExecutableList \
    '{"filter_status": 1}' "peripheral_policy.proto" 60; }

test_23d() { grpc_call "可执行文件列表(仅未知)" \
    data_query.proto data_query.DataQueryService GetExecutableList \
    '{"filter_status": 3}' "peripheral_policy.proto" 60; }

test_24() { grpc_call "漏洞扫描上报(测试数据)" \
    vuln_scan.proto vuln_scan.VulnScanService PutVulnScan \
    '{"start_at":"2026-06-02 09:00:00","end_at":"2026-06-02 09:01:00","vuln_total":1,"vuln_list":[{"title":"CVE-TEST","severity":"LOW","file_path":"/usr/bin/test"}]}'; }

# 历史告警日志查询(分页)：客户端初始化时调用一次补读历史，随后用 SubscribeAlerts 接收新告警
test_25() { grpc_call "历史告警日志(全部/分页)" \
    alert.proto alert.AlertService GetAlertLogs \
    '{"handle_status": -1, "page": 1, "page_size": 20}'; }

test_25b() { grpc_call "历史告警日志(仅外设)" \
    alert.proto alert.AlertService GetAlertLogs \
    '{"handle_status": -1, "alert_type": 3, "page": 1, "page_size": 20}'; }

test_25c() { grpc_call "历史告警日志(仅进程)" \
    alert.proto alert.AlertService GetAlertLogs \
    '{"handle_status": -1, "alert_type": 1, "page": 1, "page_size": 20}'; }

test_26() { grpc_call "历史告警日志(未处理)" \
    alert.proto alert.AlertService GetAlertLogs \
    '{"handle_status": 0, "page": 1, "page_size": 20}'; }

# 新增: 按 identifier 过滤 (进程md5/外设eid)
test_25d() { grpc_call "历史告警日志(按identifier)" \
    alert.proto alert.AlertService GetAlertLogs \
    '{"page": 1, "page_size": 20, "identifier": "d41d8cd98f00b204e9800998ecf8427e"}'; }

# 新增: 按 handle_status_label 过滤 ("未处理"/"已处理"/"已忽略")
test_25e() { grpc_call "历史告警日志(按handle_status_label)" \
    alert.proto alert.AlertService GetAlertLogs \
    '{"page": 1, "page_size": 20, "handle_status_label": "未处理"}'; }

# 新增: 按时间范围过滤 (Unix时间戳秒)
test_25f() { grpc_call "历史告警日志(按时间范围)" \
    alert.proto alert.AlertService GetAlertLogs \
    '{"page": 1, "page_size": 20, "start_time": 1751234567, "end_time": 1751834567}'; }

# 新增: 组合过滤 (时间 + 告警类型 + 处置状态)
test_25g() { grpc_call "历史告警日志(组合:时间+类型+状态)" \
    alert.proto alert.AlertService GetAlertLogs \
    '{"page": 1, "page_size": 20, "handle_status": 0, "alert_type": 3, "start_time": 1751234567}'; }

# 新增: 按identifier + 未处理状态组合
test_26b() { grpc_call "历史告警日志(identifier+未处理)" \
    alert.proto alert.AlertService GetAlertLogs \
    '{"page": 1, "page_size": 20, "handle_status": 0, "identifier": "d41d8cd98f00b204e9800998ecf8427e"}'; }

# 告警处置：标记为已处理(handle_status=1)
test_27() { grpc_call "告警处置(标记已处理)" \
    alert.proto alert.AlertService HandleAlert \
    '{"id": 1, "handle_status": 1, "handle_user": "admin"}'; }

# 告警处置：标记为已忽略(handle_status=2)
test_28() { grpc_call "告警处置(标记已忽略)" \
    alert.proto alert.AlertService HandleAlert \
    '{"id": 1, "handle_status": 2, "handle_user": "admin"}'; }

# 批量处置：标记为已处理
test_28b() { grpc_call "告警处置(批量已处理)" \
    alert.proto alert.AlertService BatchHandleAlerts \
    '{"ids": [1, 2, 3], "handle_status": 1, "handle_user": "admin"}'; }

# 防护模式读取：29=进程防护模式, 30=外设防护模式
test_29() { grpc_call "进程防护模式(读)" \
    protection_mode.proto protection_mode.ProcessDefenseService GetProcessDefenseMode \
    '{}'; }

test_30() { grpc_call "外设防护模式(读)" \
    protection_mode.proto protection_mode.PeripheralDefenseService GetPeripheralDefenseMode \
    '{}'; }

test_31() { grpc_call "全部策略(一次查所有,与/opt/osec/policies/一致)" \
    policy_query.proto policy_query.PolicyQueryService GetAllPolicies \
    '{}'; }

# 32: 进程规则查询（诊断用）— 查进程是否命中 eBPF proc_rules 白/黑名单表
# 默认查 /bin/bash；菜单里用 `32 {"path":"..."}` 或 `32 {"dev":..,"inode":..}` 自定义
test_32() { grpc_call "进程规则查询(默认 /bin/bash)" \
    proc_diag.proto proc_diag.ProcDiagService QueryProcessRule \
    '{"path": "/bin/bash"}'; }

# 33: 单包敲门（SPA）中继 — 转发第三方敲门请求到服务器 /v1/portknock
# 默认用测试参数；菜单里用 `33 {"user_id":"...","signed_random":"..."}` 自定义
test_33() { grpc_call "单包敲门(默认测试参数)" \
    port_knock.proto port_knock.PortKnockService PortKnock \
    '{"user_id": "test_user", "signed_random": "test_signature"}'; }

# 34: 获取认证 Token — 从内存缓存读取，始终可用
test_34() { grpc_call "获取认证Token(缓存)" \
    token.proto token.TokenService GetToken; }

# ── 流式接口测试 ────────────────────────────────────────────────────────

# 病毒扫描双向流 — 发送单个 ClientMessage，等待并校验对应 ServerMessage
virus_scan_stream_test() {
    local desc="$1" json="$2" marker="$3" duration="${4:-6}"
    echo -ne "${CYAN}[TEST]${NC} $desc ... "
    local output exit_code
    output=$(echo "$json" | timeout "$duration" grpcurl -plaintext -emit-defaults \
        -import-path "$PROTO_DIR" \
        -proto common.proto -proto virus_scan.proto \
        -d @ \
        -connect-timeout 3 \
        "$GRPC_ADDR" virus_scan.VirusScanService/StreamControl 2>&1) && exit_code=0 || exit_code=$?
    if echo "$output" | grep -q "$marker"; then
        echo -e "${GREEN}PASS${NC}"
        echo "$output" | sed 's/^/  /'
        ((pass++))
    else
        echo -e "${RED}FAIL${NC} (exit=$exit_code, 未收到预期响应: $marker)"
        echo "$output" | sed 's/^/  /'
        ((fail++))
    fi
}

# VirusScan/StreamControl 各命令：启动 / 心跳 / 停止 / 暂停 / 恢复 / 处置
test_s1() { virus_scan_stream_test "病毒扫描-启动扫描" \
    '{"start_scan":{"target":"/tmp","include_script":false,"full_disk":false}}' '"start_response"'; }
test_s2() { virus_scan_stream_test "病毒扫描-心跳(Ping/Pong)" \
    '{"ping":{"timestamp":1234567890}}' '"pong"'; }
test_s3() { virus_scan_stream_test "病毒扫描-停止扫描" \
    "{\"stop_scan\":{\"scan_id\":\"${SCAN_ID:-test-scan}\"}}" '"stop_response"'; }
test_s4() { virus_scan_stream_test "病毒扫描-暂停扫描" \
    "{\"pause_scan\":{\"scan_id\":\"${SCAN_ID:-test-scan}\"}}" '"pause_response"'; }
test_s5() { virus_scan_stream_test "病毒扫描-恢复扫描" \
    "{\"resume_scan\":{\"scan_id\":\"${SCAN_ID:-test-scan}\"}}" '"resume_response"'; }
test_s6() { virus_scan_stream_test "病毒扫描-处置文件" \
    '{"dispose_file":{"scan_id":"","file_path":"/tmp/test.txt","action":1}}' '"dispose_result"'; }

# 发送单个 VirusScan ClientMessage，返回原始输出（不判定 PASS/FAIL）
virus_scan_send() {
    local json="$1" duration="${2:-6}"
    printf '%s\n' "$json" | timeout "$duration" grpcurl -plaintext -emit-defaults \
        -import-path "$PROTO_DIR" \
        -proto common.proto -proto virus_scan.proto \
        -d @ \
        -connect-timeout 3 \
        "$GRPC_ADDR" virus_scan.VirusScanService/StreamControl 2>&1
}

# 从 start_scan 响应中提取 scan_id（兼容 snake_case / camelCase）
extract_scan_id() {
    grep -oE '"(scan_id|scanId)"[[:space:]]*:[[:space:]]*"[^"]+"' \
        | head -1 \
        | sed -E 's/.*:[[:space:]]*"([^"]+)"[[:space:]]*$/\1/'
}

# vf: 病毒扫描完整流程（启动→暂停→恢复→停止，使用真实 scan_id 串联）
test_virus_full_flow() {
    echo -e "${CYAN}[TEST]${NC} 病毒扫描完整流程（启动→暂停→恢复→停止）"
    local start_out scan_id out

    # 1. 启动扫描（/usr 足够大，扫描会持续运行，保证后续 pause/stop 命中运行态）
    start_out=$(virus_scan_send '{"start_scan":{"target":"/usr","include_script":false,"full_disk":false}}' 6)
    scan_id=$(echo "$start_out" | extract_scan_id)
    if [ -z "$scan_id" ] || ! echo "$start_out" | grep -q '"start_response"'; then
        echo -e "  ${RED}[1/4] 启动扫描 FAIL${NC}（未获取到 scan_id）"
        echo "$start_out" | sed 's/^/    /'
        ((fail++))
        return
    fi
    echo -e "  ${GREEN}[1/4] 启动扫描 PASS${NC} scan_id=$scan_id"
    ((pass++))

    # 2. 暂停
    out=$(virus_scan_send "{\"pause_scan\":{\"scan_id\":\"$scan_id\"}}" 4)
    if echo "$out" | grep -q '"pause_response"' && echo "$out" | grep -qE '"success"[[:space:]]*:[[:space:]]*true'; then
        echo -e "  ${GREEN}[2/4] 暂停扫描 PASS${NC}"
        ((pass++))
    else
        echo -e "  ${RED}[2/4] 暂停扫描 FAIL${NC}（可能扫描已完成或状态不匹配）"
        echo "$out" | sed 's/^/    /'
        ((fail++))
    fi

    # 3. 恢复
    out=$(virus_scan_send "{\"resume_scan\":{\"scan_id\":\"$scan_id\"}}" 4)
    if echo "$out" | grep -q '"resume_response"' && echo "$out" | grep -qE '"success"[[:space:]]*:[[:space:]]*true'; then
        echo -e "  ${GREEN}[3/4] 恢复扫描 PASS${NC}"
        ((pass++))
    else
        echo -e "  ${RED}[3/4] 恢复扫描 FAIL${NC}"
        echo "$out" | sed 's/^/    /'
        ((fail++))
    fi

    # 4. 停止
    out=$(virus_scan_send "{\"stop_scan\":{\"scan_id\":\"$scan_id\"}}" 4)
    if echo "$out" | grep -q '"stop_response"' && echo "$out" | grep -qE '"success"[[:space:]]*:[[:space:]]*true'; then
        echo -e "  ${GREEN}[4/4] 停止扫描 PASS${NC}"
        ((pass++))
    else
        echo -e "  ${RED}[4/4] 停止扫描 FAIL${NC}"
        echo "$out" | sed 's/^/    /'
        ((fail++))
    fi
}

# vr: 病毒扫描递归完整性验证（多级子目录文件都应被扫描到）
test_virus_recursion() {
    echo -e "${CYAN}[TEST]${NC} 病毒扫描递归完整性（多级子目录文件都应被扫描）"
    local test_dir="/tmp/virus_scan_recursion_$$"
    mkdir -p "$test_dir/sub1" "$test_dir/sub2/sub3"
    printf 'x' > "$test_dir/root1.txt"
    printf 'x' > "$test_dir/root2.txt"
    printf 'x' > "$test_dir/sub1/a.txt"
    printf 'x' > "$test_dir/sub2/b.txt"
    printf 'x' > "$test_dir/sub2/sub3/c.txt"

    local out completed_scanned
    out=$(virus_scan_send "{\"start_scan\":{\"target\":\"$test_dir\",\"include_script\":false,\"full_disk\":false}}" 60)
    rm -rf "$test_dir"

    if ! echo "$out" | grep -q '"completed"'; then
        echo -e "  ${RED}递归扫描 FAIL${NC}（未收到 ScanCompleted）"
        echo "$out" | sed 's/^/    /'
        ((fail++))
        return
    fi

    completed_scanned=$(echo "$out" | grep -oE '"(total_scanned|totalScanned)"[[:space:]]*:[[:space:]]*[0-9]+' | head -1 | grep -oE '[0-9]+')
    if [ -n "$completed_scanned" ] && [ "$completed_scanned" -ge 5 ]; then
        echo -e "  ${GREEN}递归扫描 PASS${NC} total_scanned=$completed_scanned（>=5，覆盖多级子目录）"
        ((pass++))
    else
        echo -e "  ${RED}递归扫描 FAIL${NC} total_scanned=${completed_scanned:-未捕获}，预期 >= 5"
        echo "$out" | sed 's/^/    /'
        ((fail++))
    fi
}

# VirusScan/ListQuarantine 隔离区查询（一元 RPC）
test_s7() { grpc_call "隔离区列表(未还原)" \
    virus_scan.proto virus_scan.VirusScanService ListQuarantine '{"filter":""}'; }
test_s8() { grpc_call "隔离区列表(全部含已还原)" \
    virus_scan.proto virus_scan.VirusScanService ListQuarantine '{"filter":"all"}'; }
test_s9() { grpc_call "隔离区列表(按病毒名)" \
    virus_scan.proto virus_scan.VirusScanService ListQuarantine '{"filter":"virus:Eicar-Signature"}'; }

# ── 写接口测试（在线应全部返回 PERMISSION_DENIED）─────────────────────

test_w1() { grpc_expect_perm_denied "更新配置（在线拒绝）" \
    config.proto config.ConfigService UpdateConfig \
    '{"crontime": 120}'; }

test_w2() { grpc_expect_perm_denied "更新进程策略（在线拒绝）" \
    process_policy.proto process_policy.ProcessPolicyService UpdateProcessPolicy \
    '{"hash_list": ["abc123"], "is_white": true}'; }

test_w3() { grpc_expect_perm_denied "更新外设策略（在线拒绝）" \
    peripheral_policy.proto peripheral_policy.PeripheralPolicyService UpdatePeripheralPolicy \
    '{"devices": [], "is_white": true}'; }

test_w4() { grpc_expect_perm_denied "更新IP阻断（在线拒绝）" \
    ip_policy.proto ip_policy.IpPolicyService UpdateIpBlockPolicy \
    '{"items": [{"ip": "10.0.0.1", "direction": 1, "duration": 3600, "is_ipv6": false}]}'; }

test_w5() { grpc_expect_perm_denied "下发任务（在线拒绝）" \
    task_local.proto task_local.LocalTaskService SubmitTask \
    '{"task_ids": [6, 19]}'; }

test_w6() { grpc_expect_perm_denied "IP跳变（在线拒绝;成功后自动刷新jump.db）" \
    jump.proto jump.JumpService ExecuteIpJump \
    '{"gateway":"192.168.1.1","source_ip":"10.0.0.5","target_ip":"10.0.0.6","mode":1}'; }

test_w7() { grpc_expect_perm_denied "密码跳变（在线拒绝;成功后自动刷新jump.db）" \
    jump.proto jump.JumpService ExecutePwJump \
    '{"new_password":"test123"}'; }

test_w8() { grpc_expect_perm_denied "创建备份（在线拒绝）" \
    backup.proto backup.BackupService CreateBackup \
    '{"name":"test_bak"}'; }

test_w9() { grpc_expect_perm_denied "还原备份（在线拒绝）" \
    backup.proto backup.BackupService RestoreBackup \
    '{"backup_id":"abc123"}'; }

test_w10() { grpc_expect_perm_denied "更新信任目录（在线拒绝）" \
    trust_dir.proto trust_dir.TrustDirService UpdateTrustDir \
    '{"dirs": [{"dir":"/opt","type":1,"is_extend":0}]}'; }

test_w11() { grpc_expect_perm_denied "更新虚拟端口（在线拒绝）" \
    virtual_port.proto virtual_port.VirtualPortService UpdateVirtualPort \
    '{"rules": [{"alarm_level":1,"dest_ip":"192.168.1.1","dest_port":"80","dest_port_type":0,"id":1,"protocol":"tcp","source_ip":"10.0.0.1","source_port_start":8080,"source_port_end":8080,"type":"tcp"}]}'; }

test_w12() { grpc_expect_perm_denied "更新目录保护策略（在线拒绝）" \
    dir_policy.proto dir_policy.DirPolicyService UpdateDirPolicy \
    '{"rules": [{"dir":"/opt","pid":0,"typ":1}]}'; }

test_w13() { grpc_expect_perm_denied "更新勒索保护策略（在线拒绝）" \
    extort_policy.proto extort_policy.ExtortPolicyService UpdateExtortPolicy \
    '{"rules": [{"file_type":"doc","typ":1}]}'; }

test_w14() { grpc_expect_perm_denied "进程防护模式（在线拒绝）" \
    protection_mode.proto protection_mode.ProcessDefenseService UpdateProcessDefenseMode \
    '{"mode": 2}'; }

test_w15() { grpc_expect_perm_denied "外设防护模式（在线拒绝）" \
    protection_mode.proto protection_mode.PeripheralDefenseService UpdatePeripheralDefenseMode \
    '{"mode": 2}'; }

test_w16() { grpc_call "TriggerLocalUpdate(自动扫描 /opt/osec/upgrade/)" \
    task_local.proto task_local.LocalTaskService TriggerLocalUpdate \
    '{"zipPath":""}'; }

test_w17() { grpc_expect_perm_denied "删除备份（在线拒绝）" \
    backup.proto backup.BackupService DeleteBackup \
    '{"backup_id":"test_bak"}'; }

test_w18() { grpc_call "TriggerLocalAntivirusEngineUpgrade(自动扫描 *vigilixav*.zip)" \
    task_local.proto task_local.LocalTaskService TriggerLocalAntivirusEngineUpgrade \
    '{"zipPath":""}'; }

# ── 写接口实际执行（离线模式下手动操作）───────────────────────────────
# 用法: exec_w17 '{"backup_id":"root_snap_6_20260626_155713"}'
# 菜单用法: w17 {"backup_id":"root_snap_6_20260626_155713"}
#
# 注意: 因为 bash ${1:-default} 中 default 含 {} 会导致解析错误，
# 所以改用变量 + set-default 模式。

_DEF_W1='{"crontime": 120}'
_DEF_W2='{"hash_list": ["abc123"], "action": 1}'
_DEF_W3='{"devices": [], "action": 1}'
_DEF_W4='{"items": [{"ip": "10.0.0.1", "direction": 1, "duration": 3600, "is_ipv6": false}]}'
_DEF_W5='{"task_ids": [6, 19]}'
_DEF_W6='{"gateway":"192.168.1.1","source_ip":"10.0.0.5","target_ip":"10.0.0.6","mode":1}'
_DEF_W7='{"new_password":"test123"}'
_DEF_W8='{"name":"test_bak"}'
_DEF_W9='{"backup_id":"abc123"}'
_DEF_W10='{"dirs": [{"dir":"/opt","type":1,"is_extend":0}]}'
_DEF_W11='{"rules": [{"alarm_level":1,"dest_ip":"192.168.1.1","dest_port":"80","dest_port_type":0,"id":1,"protocol":"tcp","source_ip":"10.0.0.1","source_port_start":8080,"source_port_end":8080,"type":"tcp"}]}'
_DEF_W12='{"rules": [{"dir":"/opt","pid":0,"typ":1}]}'
_DEF_W13='{"rules": [{"file_type":"doc","typ":1}]}'
_DEF_W14='{"mode": 2}'
_DEF_W15='{"mode": 2}'
_DEF_W16='{"zipPath":""}'
_DEF_W17='{"backup_id":"test_bak"}'
_DEF_W18='{"zipPath":""}'

exec_w1()  { grpc_call "更新配置"       config.proto         config.ConfigService                UpdateConfig               "${1:-$_DEF_W1}"; }
exec_w2()  { grpc_call "更新进程策略"    process_policy.proto process_policy.ProcessPolicyService  UpdateProcessPolicy         "${1:-$_DEF_W2}"; }
exec_w3()  { grpc_call "更新外设策略"    peripheral_policy.proto peripheral_policy.PeripheralPolicyService UpdatePeripheralPolicy "${1:-$_DEF_W3}"; }
exec_w4()  { grpc_call "更新IP阻断"     ip_policy.proto       ip_policy.IpPolicyService            UpdateIpBlockPolicy         "${1:-$_DEF_W4}"; }
exec_w5()  { grpc_call "下发任务"       task_local.proto      task_local.LocalTaskService          SubmitTask                  "${1:-$_DEF_W5}"; }
exec_w6()  { grpc_call "IP跳变"        jump.proto            jump.JumpService                     ExecuteIpJump               "${1:-$_DEF_W6}"; }
exec_w7()  { grpc_call "密码跳变"       jump.proto            jump.JumpService                     ExecutePwJump               "${1:-$_DEF_W7}"; }
exec_w8()  { grpc_call "创建备份"       backup.proto          backup.BackupService                 CreateBackup                "${1:-$_DEF_W8}"; }
exec_w9()  { grpc_call "还原备份"       backup.proto          backup.BackupService                 RestoreBackup               "${1:-$_DEF_W9}"; }
exec_w10() { grpc_call "更新信任目录"    trust_dir.proto       trust_dir.TrustDirService             UpdateTrustDir              "${1:-$_DEF_W10}"; }
exec_w11() { grpc_call "更新虚拟端口"    virtual_port.proto    virtual_port.VirtualPortService       UpdateVirtualPort           "${1:-$_DEF_W11}"; }
exec_w12() { grpc_call "更新目录保护策略" dir_policy.proto      dir_policy.DirPolicyService           UpdateDirPolicy             "${1:-$_DEF_W12}"; }
exec_w13() { grpc_call "更新勒索保护策略" extort_policy.proto   extort_policy.ExtortPolicyService     UpdateExtortPolicy          "${1:-$_DEF_W13}"; }
exec_w14() { grpc_call "进程防护模式"    protection_mode.proto protection_mode.ProcessDefenseService  UpdateProcessDefenseMode    "${1:-$_DEF_W14}"; }
exec_w15() { grpc_call "外设防护模式"    protection_mode.proto protection_mode.PeripheralDefenseService UpdatePeripheralDefenseMode "${1:-$_DEF_W15}"; }
exec_w16() { grpc_call "触发本地升级"     task_local.proto      task_local.LocalTaskService          TriggerLocalUpdate          "${1:-$_DEF_W16}"; }
exec_w17() { grpc_call "删除备份"       backup.proto          backup.BackupService                 DeleteBackup                "${1:-$_DEF_W17}"; }
exec_w18() { grpc_call "触发本地杀毒引擎升级" task_local.proto  task_local.LocalTaskService          TriggerLocalAntivirusEngineUpgrade "${1:-$_DEF_W18}"; }

# ── 菜单 ───────────────────────────────────────────────────────────────

show_menu() {
    echo ""
    echo -e "${CYAN}╔══════════════════════════════════════════════════════╗${NC}"
    echo -e "${CYAN}║${NC}        gRPC 接口测试脚本                               ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}        目标: ${GRPC_ADDR}                        ${CYAN}║${NC}"
    echo -e "${CYAN}╠══════════════════════════════════════════════════════╣${NC}"
    echo -e "${CYAN}║${NC}  ${YELLOW}只读接口（始终可用）${NC}                                  ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}   1) AgentStatus      9)  ExtortPolicy    17) PolicyWatch(流)${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}   2) Config          10)  TrustDir        18) Alert(流)       ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}   3) ProcessPolicy   11)  VirtualPort     19) 查询准入        ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}   4) PeripheralPolicy 12) BackupList      20) 准入-OFF        ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}   5) IpBlockPolicy   13)  JumpStatus      21) 准入-ON         ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}   6) IpBlackPolicy   14)  ProcessList     22) 准入-AUTO       ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}   7) OutreachRules   15)  PortList        23) ExecutableList  ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}   8) DirPolicy       16)  UsbDeviceList   24) VulnScan上报    ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}  25) 历史告警(全部)  26) 历史告警(未处理)                  ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}  25b)仅外设 25c)仅进程 25d)identifier 25e)label          ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}  25f)时间范围 25g)组合 26b)identifier+未处理             ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}  27) 告警处置(已处理) 28) 告警处置(已忽略)                  ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}  29) ProcessDefenseMode(读)  30) PeripheralDefenseMode(读)${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}  31) PolicyQuery(全部策略JSON)                               ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}  32) ProcRuleQuery(进程白/黑名单表查询)                      ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}  33) PortKnock(单包敲门SPA中继)                              ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}  34) GetToken(获取认证Token)                                 ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}  35) BPF策略总览(真实map,需root)  bpf <分类> 分类查看       ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}  s1) VirusScan流(StreamControl)                              ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}  s2) 扫描Ping   s3) 停止   s4) 暂停   s5) 恢复   s6) 处置   ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}  s7) 隔离区(未还原)  s8) 隔离区(全部)  s9) 隔离区(按病毒名) ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}  vf) 病毒扫描完整流程    vr) 病毒扫描递归完整性              ${CYAN}║${NC}"
    echo -e "${CYAN}╠══════════════════════════════════════════════════════╣${NC}"
    echo -e "${CYAN}║${NC}  ${RED}写接口（仅离线可用，在线应返回 PERMISSION_DENIED）${NC}       ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}   w1) UpdateConfig      w2) UpdateProcessPolicy             ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}   w3) UpdatePeripheral  w4) UpdateIpBlockPolicy             ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}   w5) SubmitTask        w6) ExecuteIpJump                   ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}   w7) ExecutePwJump     w8) CreateBackup                    ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}   w9) RestoreBackup    w10) UpdateTrustDir                  ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}  w11) UpdateVirtualPort w12) UpdateDirPolicy                ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}  w13) UpdateExtortPolicy w14) ProcessDefenseMode            ${CYAN}║${NC}"
        echo -e "${CYAN}║${NC}  w15) PeripheralDefenseMode  w16) TriggerLocalUpdate  w17) DeleteBackup                ${CYAN}║${NC}"
        echo -e "${CYAN}║${NC}  w18) TriggerLocalAntivirusEngineUpgrade (本地杀毒引擎升级)                           ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}                                                               ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}  ${GREEN}wN {json} 离线时实际执行写操作${NC}                                ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}  例: w17 {\"backup_id\":\"snap_name\"}  → 实际删除快照           ${CYAN}║${NC}"
    echo -e "${CYAN}╠══════════════════════════════════════════════════════╣${NC}"
    echo -e "${CYAN}║${NC}  ${GREEN}all${NC}    测试全部只读接口 (1-33)                          ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}  ${RED}write${NC}  测试全部写接口（验证在线拒绝）                    ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}  ${YELLOW}stream${NC} 测试全部流式接口 (17, 18, s1-s6, vf, vr)        ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}  ${YELLOW}full${NC}   测试全部接口（读写+流）                          ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}  ${YELLOW}listen [秒]${NC} 监听告警流（默认300秒，Ctrl+C停止）         ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}  ${YELLOW}stop${NC}   通过 gRPC 让 MagicArmor_0 退出（需口令）             ${CYAN}║${NC}"
    echo -e "${CYAN}║${NC}  q    退出                                              ${CYAN}║${NC}"
    echo -e "${CYAN}╚══════════════════════════════════════════════════════╝${NC}"
    echo ""
}

run_all_readonly() {
    for i in $(seq -w 1 34); do
        fn="test_$(printf '%02d' $((10#$i)))"
        type "$fn" &>/dev/null && "$fn"
    done
    test_03b   # 黑名单
    test_04b   # 外设-黑名单
    test_14b   # 进程列表-仅白名单
    test_14c   # 进程列表-仅黑名单
    test_14d   # 进程列表-仅未知
    test_23b   # 可执行文件列表-仅黑名单
    test_23c   # 可执行文件列表-仅白名单
    test_23d   # 可执行文件列表-仅未知
    test_25d   # 历史告警-按identifier
    test_25e   # 历史告警-按handle_status_label
    test_25f   # 历史告警-按时间范围
    test_25g   # 历史告警-组合过滤
    test_26b   # 历史告警-identifier+未处理
    test_s7; test_s8; test_s9   # 病毒扫描隔离区查询
}

run_all_write() {
    test_w1; test_w2; test_w3; test_w4; test_w5; test_w6; test_w7; test_w8
    test_w9; test_w10; test_w11; test_w12; test_w13; test_w14; test_w15; test_w17
}

run_all_stream() {
    test_17; test_18
    test_s1; test_s2
    test_virus_full_flow   # vf: 启动→暂停→恢复→停止（真实 scan_id 串联）
    test_virus_recursion   # vr: 多级子目录递归完整性
    test_s6
}

# ── main ───────────────────────────────────────────────────────────────

case "${1:-menu}" in
    menu|"")
        if ! command -v grpcurl >/dev/null 2>&1; then
            echo -e "${RED}错误: 未找到 grpcurl 客户端，无法执行 gRPC 测试${NC}"
            echo "请先安装 grpcurl（aarch64 机器用 linux_arm64 版本）"
            exit 1
        fi
        if ! grpcurl -plaintext -emit-defaults -import-path "$PROTO_DIR" \
            -proto common.proto -proto agent_status.proto \
            -d '{}' -connect-timeout 2 -max-time 3 \
            "$GRPC_ADDR" agent_status.AgentStatusService/GetAgentStatus >/dev/null 2>&1; then
            echo -e "${RED}错误: 无法连接 gRPC 服务 ($GRPC_ADDR)${NC}"
            echo "请确认 Agent 已启动且 gRPC 端口已监听"
            exit 1
        fi

        show_menu
        last_choice=""
        while true; do
            echo -ne "${CYAN}选择接口编号 > ${NC}"
            read -r choice

            # ── !! 重复上一条 / !N 历史命令 ──
            if [[ "$choice" == "!!" ]]; then
                if [ -z "$last_choice" ]; then
                    echo -e "${YELLOW}暂无上一条命令${NC}"
                    continue
                fi
                choice="$last_choice"
                echo -e "${CYAN}[!!]${NC} $choice"
            else
                last_choice="$choice"
            fi

            # ── 预检查: wN {...} 格式 → 实际执行写操作（非 PERMISSION_DENIED 测试）──
            if [[ "$choice" =~ ^(w[0-9]+)[[:space:]]+(\{.*\})$ ]]; then
                tid="${BASH_REMATCH[1]}"
                json="${BASH_REMATCH[2]}"
                if declare -f "exec_$tid" &>/dev/null; then
                    "exec_$tid" "$json"
                else
                    echo -e "${RED}未知执行命令: $tid${NC}"
                fi
                continue
            fi

            # ── 预检查: 14/23/json {...} → 自定义 filter_status ──
            if [[ "$choice" =~ ^(14|23|03|3|14b|14c|14d|23b|23c|23d|03b|04b)[[:space:]]+(\{.*\})$ ]]; then
                tid="${BASH_REMATCH[1]}"
                json="${BASH_REMATCH[2]}"
                case "$tid" in
                    14|14b|14c|14d)
                        grpc_call "进程列表(自定义)" data_query.proto data_query.DataQueryService GetProcessList "$json" "peripheral_policy.proto" ;;
                    23|23b|23c|23d)
                        grpc_call "可执行文件列表(自定义)" data_query.proto data_query.DataQueryService GetExecutableList "$json" "peripheral_policy.proto" 60 ;;
                    3|03|03b)
                        grpc_call "进程策略(自定义)" process_policy.proto process_policy.ProcessPolicyService GetProcessPolicy "$json" ;;
                    04b)
                        grpc_call "外设策略(自定义)" peripheral_policy.proto peripheral_policy.PeripheralPolicyService GetPeripheralPolicy "$json" ;;
                esac
                continue
            fi

            # ── 预检查: 32 {json} → 自定义进程规则查询 ──
            if [[ "$choice" =~ ^(32)[[:space:]]+(\{.*\})$ ]]; then
                json="${BASH_REMATCH[2]}"
                grpc_call "进程规则查询(自定义)" proc_diag.proto proc_diag.ProcDiagService QueryProcessRule "$json"
                continue
            fi

            # ── 预检查: 33 {json} → 自定义单包敲门 ──
            if [[ "$choice" =~ ^(33)[[:space:]]+(\{.*\})$ ]]; then
                json="${BASH_REMATCH[2]}"
                grpc_call "单包敲门(自定义)" port_knock.proto port_knock.PortKnockService PortKnock "$json"
                continue
            fi

            # ── 预检查: bpf <分类> → 分类查看 BPF map ──
            if [[ "$choice" =~ ^bpf[[:space:]]+(.+)$ ]]; then
                show_bpf_policies "${BASH_REMATCH[1]}"
                continue
            fi

            # ── 预检查: <编号> ? 格式 → 查看详细说明 ──
            if [[ "$choice" =~ ^(.+)\ ([\?]|help|h)$ ]]; then
                tid="${BASH_REMATCH[1]}"
                show_test_help "$tid"
                continue
            fi

            case "$choice" in
                1)  test_01 ;; 2)  test_02 ;; 3)  test_03 ;; 4)  test_04 ;;
                5)  test_05 ;; 6)  test_06 ;; 7)  test_07 ;; 8)  test_08 ;;
                9)  test_09 ;; 10) test_10 ;; 11) test_11 ;; 12) test_12 ;;
                13) test_13 ;; 14) test_14 ;; 15) test_15 ;; 16) test_16 ;;
                17) test_17 ;; 18) test_18 ;; 19) test_19 ;; 20) test_20 ;;
                21) test_21 ;; 22) test_22 ;; 23) test_23 ;; 24) test_24 ;;
                25) test_25 ;; 26) test_26 ;;
                27) test_27 ;; 28) test_28 ;; 28b) test_28b ;;
                29) test_29 ;; 30) test_30 ;; 31) test_31 ;; 32) test_32 ;; 33) test_33 ;; 34) test_34 ;;
                35|bpf) show_bpf_policies ;;
                s1) test_s1 ;; s2) test_s2 ;; s3) test_s3 ;; s4) test_s4 ;; s5) test_s5 ;; s6) test_s6 ;;
                s7) test_s7 ;; s8) test_s8 ;; s9) test_s9 ;;
                vf) test_virus_full_flow ;;
                vr) test_virus_recursion ;;
                03b) test_03b ;; 14b) test_14b ;; 14c) test_14c ;; 14d) test_14d ;;
                04b) test_04b ;;
                25b) test_25b ;; 25c) test_25c ;; 25d) test_25d ;; 25e) test_25e ;;
                25f) test_25f ;; 25g) test_25g ;; 26b) test_26b ;;
                23b) test_23b ;; 23c) test_23c ;; 23d) test_23d ;;
                w1)  test_w1  ;; w2)  test_w2  ;; w3)  test_w3  ;; w4)  test_w4  ;;
                w5)  test_w5  ;; w6)  test_w6  ;; w7)  test_w7  ;; w8)  test_w8  ;;
                w9)  test_w9  ;; w10) test_w10 ;; w11) test_w11 ;; w12) test_w12 ;;
                w13) test_w13 ;; w14) test_w14 ;; w15) test_w15 ;; w16) test_w16 ;; w17) test_w17 ;; w18) test_w18 ;;
                all)
                    echo -e "\n${GREEN}── 测试全部只读接口 (1-34) ──${NC}"
                    run_all_readonly
                    print_result
                    ;;
                write)
                    check_online_status
                    if [ $? -eq 0 ]; then
                        echo -e "\n${RED}── 测试全部写接口（在线模式，预期全部 PERMISSION_DENIED）──${NC}"
                    else
                        echo -e "\n${RED}── 测试全部写接口 ──${NC}"
                        echo -e "${YELLOW}⚠ 当前离线，写操作将通过 require_offline 检查，可能因其他原因失败${NC}"
                    fi
                    run_all_write
                    print_result
                    ;;
                stream)
                    echo -e "\n${YELLOW}── 测试全部流式接口 ──${NC}"
                    run_all_stream
                    print_result
                    ;;
                full)
                    echo -e "\n${GREEN}── 测试全部接口 ──${NC}"
                    run_all_readonly
                    run_all_stream
                    run_all_write
                    print_result
                    ;;
                listen|listen\ *)
                    secs=300
                    [[ "$choice" =~ listen[[:space:]]+([0-9]+) ]] && secs="${BASH_REMATCH[1]}"
                    echo -e "\n${YELLOW}── 监听告警流 ${secs}秒 (Ctrl+C 停止) ──${NC}"
                    timeout --foreground "$secs" grpcurl -plaintext -emit-defaults \
                        -import-path "$PROTO_DIR" \
                        -proto common.proto -proto alert.proto \
                        -d '{"type": 0}' \
                        "$GRPC_ADDR" alert.AlertService/SubscribeAlerts 2>&1 || true
                    echo -e "${GREEN}监听结束${NC}"
                    ;;
                \?|h|help)
                    echo ""
                    echo -e "${CYAN}── 只读接口 ──${NC}"
                    echo "   1) AgentStatus        2) Config"
                    echo "   3) ProcessPolicy      4) PeripheralPolicy"
                    echo "   5) IpBlockPolicy      6) IpBlackPolicy"
                    echo "   7) OutreachRules      8) DirPolicy"
                    echo "   9) ExtortPolicy      10) TrustDir"
                    echo "  11) VirtualPort        12) BackupList"
                    echo "  13) JumpStatus         14) ProcessList"
                    echo "  15) PortList           16) UsbDeviceList"
                    echo "  17) PolicyWatch(流)    18) Alert(流)"
                    echo "  19) 查询准入           20) 准入-OFF"
                    echo "  21) 准入-ON            22) 准入-AUTO"
                    echo "  23) ExecutableList     24) VulnScan上报"
                    echo "  25) 历史告警(全部)   25b) 仅外设  25c) 仅进程"
                    echo "  25d) 按identifier 25e) 按label 25f) 时间范围 25g) 组合"
                    echo "  26) 历史告警(未处理)  26b) identifier+未处理"
                    echo "  27) 告警处置(已处理)  28) 告警处置(已忽略)"
                    echo "  29) ProcessDefenseMode(读)  30) PeripheralDefenseMode(读)"
                    echo "  31) PolicyQuery(全部策略JSON)"
                    echo "  32) ProcRuleQuery(进程白/黑名单表查询)"
                    echo "  33) PortKnock(单包敲门SPA中继)"
                    echo "  34) GetToken(获取认证Token)"
                    echo "  35) BPF策略总览(真实map)  bpf <分类> 分类查看"
                    echo "  s1) VirusScan流(启动)  s2) Ping  s3) 停止  s4) 暂停  s5) 恢复  s6) 处置"
                    echo "  s7) 隔离区(未还原)  s8) 隔离区(全部)  s9) 隔离区(按病毒名)"
                    echo "  vf) 病毒扫描完整流程(启动→暂停→恢复→停止)  vr) 病毒扫描递归完整性"
                    echo ""
                    echo -e "${CYAN}── 扩展测试（filter_status / is_white 过滤）──${NC}"
                    echo "  03b) ProcessPolicy-黑名单    04b) PeripheralPolicy-黑名单"
                    echo "  14b) ProcessList-仅白名单    "
                    echo "  14c) ProcessList-仅黑名单     14d) ProcessList-仅未知"
                    echo "  23b) ExecutableList-黑名单    23c) ExecutableList-白名单"
                    echo "  23d) ExecutableList-未知"
                    echo ""
                    echo -e "${CYAN}── 写接口（仅离线可用，在线返回 PERMISSION_DENIED）──${NC}"
                    echo "   w1) UpdateConfig        w2) UpdateProcessPolicy"
                    echo "   w3) UpdatePeripheral    w4) UpdateIpBlockPolicy"
                    echo "   w5) SubmitTask          w6) ExecuteIpJump"
                    echo "   w7) ExecutePwJump       w8) CreateBackup"
                    echo "   w9) RestoreBackup      w10) UpdateTrustDir"
                    echo "  w11) UpdateVirtualPort  w12) UpdateDirPolicy"
                    echo "  w13) UpdateExtortPolicy w14) ProcessDefenseMode"
                    echo "  w15) PeripheralDefenseMode  w16) TriggerLocalUpdate  w17) DeleteBackup"
                    echo "  w18) TriggerLocalAntivirusEngineUpgrade (本地杀毒引擎升级)"
                    echo ""
                    echo -e "${CYAN}── 快捷命令 ──${NC}"
                    echo "  all    测试全部只读 (1-34)"
                    echo "  bpf <分类>  分类查看 BPF 层真实策略 (需 root)"
                    echo "    分类: switch 开关/状态  proc 进程  file 文件/自保护"
                    echo "          extort 勒索  net 网络  list 仅列 map 概要  stats FIB 计数"
                    echo "  write  测试全部写 (w1-w18, 需离线模式)"
                    echo "  stream 测试全部流式 (17, 18, s1-s6, vf, vr)"
                    echo "  full   测试全部 (读写+流)"
                    echo "  listen [秒]  监听告警流"
                    echo "  stop [口令]  通过 gRPC 让 MagicArmor_0 正常退出"
                    echo "  ?|h    显示此帮助    q    退出"
                    echo "  stat   快速查看在线状态"
                    echo ""
                    echo -e "${CYAN}── 查看详细说明 ──${NC}"
                    echo "  输入 \"<编号> ?\" 查看单个接口的详细说明"
                    echo "  例如: w17 ?   → 查看 DeleteBackup 的参数、行为、注意事项"
                    echo "        1 ?     → 查看 AgentStatus 返回内容说明"
                    echo "        w8 ?    → 查看 CreateBackup 详细说明"
                    echo ""
                    echo -e "${CYAN}── 实际执行写操作（离线模式）──${NC}"
                    echo "  输入 \"w<N> {json}\" 离线时实际执行写操作"
                    echo "  例如: w17 {\"backup_id\":\"root_snap_6_20260626_155713\"}"
                    echo "        w8  {\"name\":\"my_backup\"}"
                    echo ""
                    ;;
                stop) stop_agent ;;
                q|Q|quit|exit) echo "退出"; break ;;
                stat)
                    check_online_status
                    case $? in
                        0) echo -e "当前状态: ${GREEN}在线${NC} (写操作应被拒绝)" ;;
                        1) echo -e "当前状态: ${RED}离线${NC} (写操作允许通过, w1-w18 测试将失败)" ;;
                        2) echo -e "当前状态: ${YELLOW}无法判断${NC} (连接失败或状态未知)" ;;
                    esac
                    ;;
                *) echo -e "${RED}无效选择: $choice${NC} (输入 ? 查看帮助)" ;;
            esac
        done
        ;;

    # 直接调用模式
    all)
        run_all_readonly
        print_result
        ;;
    write)
        check_online_status
        if [ $? -eq 0 ]; then
            echo -e "\n${RED}── 测试写接口（在线模式，预期全部 PERMISSION_DENIED）──${NC}"
        else
            echo -e "\n${RED}── 测试写接口 ──${NC}"
            echo -e "${YELLOW}⚠ 当前离线，写操作将通过 require_offline 检查，可能因其他原因失败${NC}"
        fi
        run_all_write
        print_result
        ;;
    stream)
        run_all_stream
        print_result
        ;;
    full)
        check_online_status
        if [ $? -ne 0 ]; then
            echo -e "${YELLOW}⚠ 当前离线模式，w1-w18 写接口测试可能失败（非 PERMISSION_DENIED 错误）${NC}"
        fi
        run_all_readonly
        run_all_stream
        run_all_write
        print_result
        ;;
    listen)
        echo -e "${YELLOW}监听告警流 ${2:-300}秒 (Ctrl+C 停止)${NC}"
        timeout "${2:-300}" grpcurl -plaintext -emit-defaults \
            -import-path "$PROTO_DIR" \
            -proto common.proto -proto alert.proto \
            -d '{"type": 0}' \
            "$GRPC_ADDR" alert.AlertService/SubscribeAlerts 2>&1 || true
        echo -e "${GREEN}监听结束${NC}"
        ;;
    \?|help|-h|--help)
        echo "用法: $0 [选项]"
        echo ""
        echo "── 交互模式 ──"
        echo "  无参数           进入交互式菜单（推荐）"
        echo "  menu            同无参数"
        echo ""
        echo "  交互菜单内可用命令:"
        echo "    1-34, s1-s9    测试指定只读/流式接口"
        echo "    35 / bpf       查看 BPF 层真实策略全部 5 类（需 root + bpftool）"
        echo "    bpf <分类>     分类查看: switch|proc|file|extort|net|list|stats"
        echo "    vf, vr          病毒扫描完整流程 / 递归完整性"
        echo "    03b,14b/14c/14d,23b  filter_status 过滤测试"
        echo "    w1-w18          测试指定写接口"
        echo "    all/write/stream/full  批量测试"
        echo "    stat            快速查看 Agent 在线状态"
        echo "    listen [秒]     监听告警流"
        echo "    stop [口令]     通过 gRPC 让 MagicArmor_0 正常退出"
        echo "    <编号> ?        查看单个接口的详细说明"
        echo "    ?|h             显示菜单"
        echo "    q               退出"
        echo ""
        echo "── 命令行直接调用 ──"
        echo "  $0 1             直接测试 AgentStatus"
        echo "  $0 14c           直接测试 ProcessList(仅黑名单)"
        echo "  $0 23b           直接测试 ExecutableList(仅黑名单)"
        echo "  $0 s1            直接测试 VirusScan 双向流(启动)"
        echo "  $0 s2-s6         扫描心跳/停止/暂停/恢复/处置"
        echo "  $0 s7-s9         隔离区列表查询"
        echo "  $0 vf            病毒扫描完整流程（启动→暂停→恢复→停止）"
        echo "  $0 vr            病毒扫描递归完整性（多级子目录）"
        echo "  $0 w8            直接测试 CreateBackup"
        echo "  $0 bpf           查看 BPF 层策略全部 5 类（需 root）"
        echo "  $0 bpf switch    只看开关/运行状态"
        echo "  $0 bpf proc      只看进程管控      $0 bpf file    只看文件/自保护"
        echo "  $0 bpf extort    只看勒索防护      $0 bpf net     只看网络管控"
        echo "  $0 bpf list      只列相关 BPF map 概要，不 dump 内容"
        echo "  $0 bpf stats     查看 debug_stats（含 FIB 失败/成功计数）"
        echo "  $0 all           测试全部只读接口 (1-34)"
        echo "  $0 write         测试全部写接口 (w1-w18)"
        echo "  $0 stream        测试流式接口 (17, 18, s1-s6, vf, vr)"
        echo "  $0 full          测试全部接口（读写+流）"
        echo "  $0 listen [秒]   监听告警流（默认300秒）"
        echo "  $0 stop [口令]   通过 gRPC 让 MagicArmor_0 正常退出"
        echo ""
        echo "── 写接口说明 ──"
        echo "  w1-w18 测试仅在 Agent ${RED}在线${NC}时验证 PERMISSION_DENIED 拒绝（w16/w18 例外，直接触发本地升级）。"
        echo "  若 Agent 当前离线，写操作会通过 require_offline 检查，实际执行时"
        echo "  可能因参数无效/资源不存在等原因返回其他错误（非 PERMISSION_DENIED）。"
        echo "  使用 'stat' 命令或测试编号 1 查看当前在线状态。"
        echo ""
        echo "── 详细说明 ──"
        echo "  交互菜单中输入 '<编号> ?' 查看单个接口的参数、行为和注意事项。"
        echo "  例如: w16 ?  → DeleteBackup 详细说明"
        echo "        1 ?    → AgentStatus 返回内容说明"
        echo ""
        echo "环境变量:"
        echo "  GRPC_ADDR       目标地址（默认 127.0.0.1:50051）"
        echo "  PROTO_DIR       proto 文件目录（自动检测）"
        ;;

    s1) test_s1; print_result ;;
    s2) test_s2; print_result ;;
    s3) test_s3; print_result ;;
    s4) test_s4; print_result ;;
    s5) test_s5; print_result ;;
    s6) test_s6; print_result ;;
    s7) test_s7; print_result ;;
    s8) test_s8; print_result ;;
    s9) test_s9; print_result ;;
    vf) test_virus_full_flow; print_result ;;
    vr) test_virus_recursion; print_result ;;
    34) test_34; print_result ;;
    35|bpf) show_bpf_policies "${2:-all}" ;;
    stop) stop_agent "${2:-}" ;;
    32) if [ -n "$2" ]; then
            grpc_call "进程规则查询(自定义)" proc_diag.proto proc_diag.ProcDiagService QueryProcessRule "$2"
        else
            test_32
        fi
        print_result ;;
    33) if [ -n "$2" ]; then
            grpc_call "单包敲门(自定义)" port_knock.proto port_knock.PortKnockService PortKnock "$2"
        else
            test_33
        fi
        print_result ;;

    *)
        arg="$1"
        if [[ "$arg" =~ ^w[1-9]$|^w1[0-8]$ ]]; then
            if [ $# -ge 2 ]; then
                json="$2"
                shift 2
                while [ $# -gt 0 ]; do json="$json $1"; shift; done
                "exec_$arg" "$json"
            else
                "test_$arg"
            fi
        elif [[ "$arg" =~ ^[0-9]+$ ]] && [ "$arg" -ge 1 ] && [ "$arg" -le 35 ]; then
            "test_$(printf '%02d' "$arg")"
        else
            echo "无效参数: $1"
            echo "用法: $0 [?|help|all|write|stream|full|listen|<1-35>|bpf|bpf <分类>|s1-s9|vf|vr|w1-w18|menu]"
            echo "试试: $0 ?  查看完整帮助"
            exit 1
        fi
        print_result
        ;;
esac
