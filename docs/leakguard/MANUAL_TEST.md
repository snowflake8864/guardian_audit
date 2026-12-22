# LeakGuard 手动测试指南

当前版本（P1）只做 **采集 → 识别 → 风险/策略 → 审计**，不做实际阻断。

---

## 1. 无 root 自动化测试

在仓库根目录执行：

```bash
cargo test --offline -p lg-core -p lg-detect -p lg-policy -p lg-audit -p lg-backend -p leakguard-agent
cargo test --offline -p lg-backend --features legacy
cargo test --offline -p ebpf_backend --test dlp_bridge
cargo test --offline -p linux-agent --bin MagicArmor_0 dlp::tests
```

预期：全部通过（默认 39、legacy 13、dlp_bridge 5、main 1）。

> 说明：`cargo test -p ebpf_backend --lib` 目前会因仓库原有的 `backdoor.rs` 测试
> 引用不存在的 `civil_from_days` 而编译失败，与 DLP 无关；用上面的 `--test dlp_bridge` 验证 DLP 部分。

---

## 2. 无 root：手工验证“路径 → 读文件内容 → 识别 → 审计”

用 CLI 模拟一次文件事件，验证用户态确实按路径读取内容并检测、落审计链：

```bash
cd /home/zebra/workspace/rustprj/linux_agent_rust
TMP=$(mktemp -d)
mkdir -p "$TMP/data" "$TMP/policies"
cat > "$TMP/data/customer_list.txt" <<'EOF'
身份证: 11010519491231002X
银行卡: 4111 1111 1111 1111
邮箱: alice@example.com
-----BEGIN RSA PRIVATE KEY-----
EOF

cat > "$TMP/policies/sensitive.toml" <<'EOF'
[[policy]]
id = "sensitive-alert"
version = 1
priority = 100
match = { classifications = ["CN_ID_CARD", "BANK_CARD", "EMAIL", "PRIVATE_KEY"], min_confidence = 0.8 }
response = { level = "L1", action = "Alert", enforcement_mode = "reactive" }
EOF

cat > "$TMP/config.toml" <<EOF
[agent]
mode = "observe"
[detect]
max_file_bytes = 1048576
[policy]
dir = "$TMP/policies"
[audit]
path = "$TMP/audit.jsonl"
EOF

cargo run --offline -q -p leakguard-agent -- scan "$TMP/data" --config "$TMP/config.toml"
cargo run --offline -q -p leakguard-agent -- verify-audit "$TMP/audit.jsonl"
echo "--- audit ---"
cat "$TMP/audit.jsonl"
```

预期：
- 输出 4 条 `DETECT`：`CN_ID_CARD`(0.95)、`BANK_CARD`(0.90)、`EMAIL`(0.80)、`PRIVATE_KEY`(0.99)；
- `action=Alert`，`blocked` 不进审计（字段为 false）；
- `AUDIT_OK records=1 ...`；
- 审计里只有 `masked_value`（如 `************1111`）和 fingerprint，**没有完整身份证号/银行卡号**。

可选：篡改审计后校验应失败：

```bash
sed -i 's/\*\*\*\*1111/\*\*\*\*9999/' "$TMP/audit.jsonl"
cargo run --offline -q -p leakguard-agent -- verify-audit "$TMP/audit.jsonl"   # 应返回非 0
```

---

## 3. 真实 eBPF 模式冒烟测试（需要 root）

这个示例会临时加载 `bpf_arch/<arch>/file_agent.bpf.o`（只加载 file agent，不加载 net/proc），
挂载文件 LSM 监控钩子，给临时目录下发一条 monitor 目录策略，触发一次子进程 `cat` 打开测试文件，
然后验证：

```
file_agent ringbuf(FileEvent.path) → tap → LegacyBridge → 按路径读文件 → DetectionEngine
  → BANK_CARD 检测 → 审计哈希链校验
```

> ⚠️ 会在当前主机短暂挂载 file_agent LSM 钩子；退出进程时释放。
> 不要在运行生产 Agent 的主机上执行，建议在测试机/VM；需要内核支持 BPF LSM（`lsm=...bpf`）和 BTF。

先检查前置条件：

```bash
uname -r
test -e /sys/kernel/btf/vmlinux && echo BTF_OK
grep -o 'bpf' /sys/kernel/security/lsm | head -1
mount | grep bpffs || mount | grep 'bpf on /sys/fs/bpf'
ls bpf_arch/$(uname -m)/file_agent.bpf.o
```

编译并运行：

```bash
cd /home/zebra/workspace/rustprj/linux_agent_rust
cargo build --offline -p linux-agent --example dlp_ebpf_smoke
sudo ./target/debug/examples/dlp_ebpf_smoke
# 如果 BPF 对象不在默认路径，可指定：
# sudo LEAKGUARD_BPF_DIR=/path/to/bpf_arch/x86_64 ./target/debug/examples/dlp_ebpf_smoke
```

预期输出（关键行）：

```
[smoke] loading eBPF from .../bpf_arch/x86_64
[smoke] dir policy written for /tmp/leakguard-dlp-smoke-<pid>/watch
[smoke] triggered child process open: cat exit=true
[smoke] DLP event id=... channel=Fs op=Read path=Some("/tmp/.../customer_list.txt") source=Some("bpf")
[smoke] DETECT classes=["BANK_CARD", ...] risk=... action=Alert blocked=false
[smoke] AUDIT_OK records=1 head_hash=...
[smoke] raw sensitive values not present in audit (masked only)
[smoke] PASS
```

若失败，重点看：
- `EbpfCapability` 报错：内核无 BTF / 未挂 bpffs / `lsm=` 未包含 `bpf`；
- `EbpfBackend::new/init` 报错：BPF verifier、BTF 或 `file_agent.bpf.o` 与当前内核不匹配；
- `no DLP detection within 8s`：`cat` 打开未触发 ringbuf（检查策略是否写入成功、file_switch 是否开启、`is_agent_process()` 是否误伤）；
- 审计校验失败：确认审计路径可写。

---

## 4. 真实主程序（可选，谨慎）

完整 `MagicArmor_0` 会按 `/opt/osec/net_info.ini` 加载所有模块（含 XDP/TC、网络钩子）、
从 `/opt/osec/db` 加载现有策略并可能真实阻断。**不建议在开发/生产主机随手跑**。
建议仅在测试 VM 中，先备份 `/opt/osec/net_info.ini` 与 `/opt/osec/db`，再以调试版启动并观察日志：

```bash
cd /home/zebra/workspace/rustprj/linux_agent_rust
cargo build --offline -p linux-agent
# 先备份 /opt/osec/net_info.ini 和 DB
sudo LEAKGUARD_CONFIG=/etc/leakguard/config.toml ./target/debug/MagicArmor_0
# 另开终端触发受控文件事件，观察日志：
sudo tail -f /opt/osec/log/backend.log | grep -E 'LeakGuard|Dlp'
```

启动后应看到日志：
`[LeakGuard] backend effective=...`、`[LeakGuard] event consumer started`（或 runtime mode 行）；
事件触发后看到 `[LeakGuard] event=... classes=... action=... blocked=false ...`。
退出用 `Ctrl+C`/`SIGTERM`，应看到 `[LeakGuard] DLP 事件消费循环已停止`。

> 注意：只有在旧 Agent 的 file/proc/网络策略产生事件时，DLP tap 才能收到事件；
> 当前不支持 DLP 专用全量文件采集，也不会阻断。
