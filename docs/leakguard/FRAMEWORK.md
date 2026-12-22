# LeakGuard 框架设计（详细版）

> 目标：把 readme.txt 中的终端 DLP 设计，落成一个 **可迭代、可测试、可逐步增强** 的 Rust 产品。
> 原则：核心契约稳定，适配器可替换；先用户态跑通闭环，再逐层加强到内核与管理面。
> 当前状态：框架设计稿（未开始编码）。本文档随架构决策更新。

---

## 1. 产品定位与范围

### 1.1 一句话定位

LeakGuard 是运行在 Linux 终端上的 DLP 守护进程，对"文件、外设、网络、界面"四类通道做
**采集 → 归一化 → 识别 → 上下文/风险 → 策略裁决 → 响应 → 审计**，支持从"仅审计观察"平滑升级到"实时阻断"。

**采集后端总原则**：内核采集 **BPF/eBPF 优先、驱动兜底、用户态保底**；运行时不绑定单一技术。

### 1.2 交付形态

| 产物 | 说明 |
|---|---|
| `leakguard-agent` | 常驻 daemon：加载配置/策略，运行采集、分析、裁决、审计管线 |
| `leakguardctl` | 运维/调试 CLI：状态、策略热加载、模式切换、审计查询、后端/模型诊断 |
| `leakguard-bpf`（可选） | BPF/eBPF 采集后端：内核侧 BPF 程序 + Aya loader，首选采集方式 |
| `leakguard-driver`（可选） | 驱动采集后端：内核模块 + 用户态桥接，仅在 BPF 不可用时兜底 |
| 管理面（可选） | 策略下发、模型训练、审计汇聚、资产报表。先定义协议，不强制实现 |

### 1.3 运行模式（同一二进制，配置切换）

- `observe`（默认）：只采集、识别、记录，不阻断。用于基线、灰度、压测。
- `protect`：启用真实裁决与响应（先文件，再外设/网络）。
- `learn`：更重采集，产出资产清单与策略建议（需显式开启）。

> 产品化关键：默认不阻断。误报会直接打断业务，必须"先观察、再灰度、后阻断"。

### 1.4 设计原则

1. **分层决策**：内核做 O(1) 快筛/同步裁决；用户态做重分析与策略；管理面做训练与汇聚。
2. **同步裁决**：需要阻断的操作在钩子处等待用户态裁决，无"先放行再拦截"窗口。
3. **分级响应**：按"数据分级 × 通道风险 × 用户身份 × 置信度"输出 L1–L4。
4. **性能可控**：常驻采集轻量常开；重分析按需触发；超时/超限自动降级。
5. **审计完整**：记录裁决依据、策略/模型版本、哈希链防篡改。
6. **离线可用**：策略、目录、模型本地缓存；断网照常裁决，恢复后补传。
7. **诚实能力**：不虚报阻断成功，不宣称未实现的能力；能力边界写入文档与策略。

### 1.5 非功能性目标（初始预算，后续用基准校准）

| 项 | 预算 | 说明 |
|---|---|---|
| 内核快路径开销 | 纳秒~微秒级 | 仅 O(1) 查表/比较/固定小数运算 |
| 同步裁决往返 | 默认超时 100–500ms | 默认 fail-open 可配；批处理/缓存降低往返 |
| 常驻代理 CPU | ≤ 3%（稳态） | 超限自动降采样/降级 |
| 常驻内存 | 目标 ≤ 150MB（不含模型缓存）；可选本地 1.5B 4bit LLM 额外约 1.2GB（默认关闭、按需） | 可配上限 |
| 事件队列 | 有界 | 满则丢低优先级观测事件并告警 |
| 离线时长 | 无限期 | 使用本地策略/目录/模型版本运行 |
| 审计延迟 | 本地同步落缓冲，异步上报 | 事件不丢（缓冲上限内） |
| 误报控制 | 弱信号不单独阻断 | 置信度 + 上下文 + 灰度 + 审批兜底 |

### 1.6 术语

- **LSM**：Linux Security Module；BPF LSM 可挂 `file_open`、`socket_sendmsg` 等钩子。
- **EDM**：Exact Data Match，已知敏感数据指纹比对。
- **DPI**：深度包检测；内核只做浅层，完整 L7 在用户态。
- **Verdict**：内核同步裁决结果 `ALLOW / DENY`。
- **Effective backend**：运行时实际生效的采集后端（可能因回退与配置不同）。

---

## 2. 总体架构

### 2.1 分层架构

```
                ┌──────────────────────────────────────────────┐
  管理面(可选)  │  策略/目录/模型同步 · 审计汇聚 · 资产报表     │
                └───────────────┬──────────────────────────────┘
                                │ mTLS / 本地文件兜底
┌───────────────────────────────▼──────────────────────────────┐
│                      leakguard-agent (用户态)                 │
│                                                              │
│  Collector 适配器 ──▶ 归一化 ──▶ 识别/提取 ──▶ 上下文/关联    │
│  (fs/usb/net/ui)         ▲          │              │          │
│                          │          ▼              ▼          │
│                    统一 Event     Detection     风险分/理由   │
│                                                     │        │
│                                           策略引擎 ─┘        │
│                                                     │        │
│                         ┌───────────────────────────┤        │
│                         ▼                           ▼        │
│                    响应执行器                  审计(哈希链)   │
│                                                     │        │
│                                            异步上报/本地缓冲   │
└───────────────────────────────┬──────────────────────────────┘
                                │ ringbuf/map 或 驱动 ABI
┌───────────────────────────────▼──────────────────────────────┐
│  内核层采集后端 (统一接口，运行时择优)                        │
│  ① BPF/eBPF 优先：LSM 钩子 · kprobe/tracepoint · fanotify    │
│  ② 驱动兜底：内核模块挂相同钩子（BPF 不可用的内核/受限环境）  │
│  能力探测 → 选后端 → 失败自动降级（最终仅审计不阻断）          │
└──────────────────────────────────────────────────────────────┘
```

### 2.2 进程与线程模型

- **单进程多组件**（初期）：一个 `leakguard-agent` 进程，内部由 tokio 运行时驱动。
- **同步裁决路径**：独立 worker 池处理需要等待裁决的请求，有硬超时；不得被慢分析阻塞。
- **异步观测路径**：事件总线消费者池，允许批处理与降采样。
- **采集适配器**：每个通道独立任务/线程（阻塞式系统调用放 `spawn_blocking`），单通道故障不拖垮全局。
- **审计写入**：单写线程/任务串行化哈希链，避免并发破坏链顺序。
- **管理面同步**：独立后台任务，失败指数退避，不影响本地裁决。
- **特权分离（后续）**：加载 BPF/驱动的最小特权 helper 与主进程分离，加载后降权。

### 2.3 两条数据流

1. **异步观测流**：事件 → 归一化 → 识别 → 上下文/风险 → 策略 → 记录/告警/异步深度分析。用于资产可视、审计、模型反馈。
2. **同步裁决流**：采集点在操作执行前请求裁决，管线在超时内返回 `ALLOW/DENY/DEFER`。用于阻断。

两条流共用同一套事件模型、识别引擎、策略引擎；区别只在"谁在等结果"和**超时降级策略**。

### 2.4 采集后端策略：BPF 优先，驱动兜底

| 优先级 | 后端 | 覆盖能力 | 启用条件 |
|---|---|---|---|
| 1（首选） | **BPF / eBPF** | LSM 钩子、tracepoint/kprobe、fanotify permission、BPF map 同步等待 | 内核具备 BPF、BTF、所需 LSM 钩子、可睡眠能力，进程有相应 capability |
| 2（兜底） | **内核驱动** | 内核模块挂在相同 VFS/网络/设备路径，字符设备/ioctl/netlink 上报并支持同步裁决 | BPF 探测失败、缺所需钩子，或用户显式指定驱动 |
| 3（最终降级） | **用户态弱采集** | fanotify 非权限事件 / inotify / 轮询 / procfs 元数据 | 两者都不可用；**仅审计不阻断**并告警 |

**选择与切换规则**：
- 启动探测：内核版本、`/sys/kernel/btf/vmlinux`、`/sys/kernel/security/lsm`、已绑定钩子、所需 BPF 特性 → 生成能力表并记录日志/审计。
- **逐通道选择**：某通道 BPF 可用就用 BPF，否则驱动，否则用户态降级；允许混合。
- 固定优先级 `BPF → 驱动 → 用户态`；配置可强制指定（排障/回归），默认自动。
- 区分**配置后端**与**实际生效后端**（例如配置 driver 但回退 BPF → `effective=ebpf-fallback`）；策略分支、审计、指标均以生效后端为准，并同时记录 configured。
- 能力探测区分**硬性门槛**（缺 BTF/bpffs 等）与**非致命缺失**（缺 BPF LSM 只影响 LSM 钩子，XDP/TC/kprobe 仍可用）→ 精确到"能力/通道"降级。
- **挂载后自检**：attach 成功不代表钩子生效（如 `lsm=` 未含 bpf）；需核对 map/计数器/探测事件。
- 加载失败**安全回退**：卸载残留 → 尝试驱动 → 仍失败降级；绝不能拖垮文件系统。
- 驱动加载连续失败**计数熔断**，达到阈值后跳过；代理保活降级。
- 切换以重启/重载配置为主；生效后端可观测、可审计。

---

## 3. 核心领域模型（稳定契约，位于 `lg-core`）

### 3.1 Event

```rust
struct Event {
    id: EventId,
    ts: Timestamp,
    schema_version: u16,
    host: HostId,
    subject: Subject,      // user/uid/pid/tgid/exe/exe_hash/cgroup/session
    object: Object,        // file/device/socket/clipboard/image...
    operation: Operation,  // Open/Read/Write/Copy/Download/Upload/Print/Paste/Connect/Exec...
    channel: Channel,      // Fs/Usb/Network/Ui/Clipboard/Print
    content: ContentRef,   // 延迟引用：路径 / 内存区间 / 偏移 / MIME
    context: Context,      // parent_pid/ancestor/session/source/destination/process_class...
}
```

字段要求：
- `content` 是**引用**不是内联内容，避免事件总线被大文件撑爆；内容按需读取。
- `operation` 与 `channel` 分离：同一"写"可来自文件/网络/剪贴板，策略按通道差异化。
- 可序列化、带 `schema_version`；审计与跨进程协议复用同一 schema。
- 事件不可变；关联/富化结果放在派生结构（`EnrichedEvent` / `ObjectContext`）。

### 3.2 Detection 与敏感数据目录

```rust
struct Detection {
    data_types: Vec<DataType>,   // 如 CnIdCard / BankCard / Phone / Passport / Contract ...
    label: SensitivityLabel,     // Public / Internal / Confidential / Secret
    confidence: f32,             // 0.0-1.0，映射 High/Medium/Low 阈值
    masked_value: String,        // 落审计的脱敏值，如 ****1234
    fingerprint: Hash,           // 规范化值哈希：去重/关联/EDM
    evidence: Vec<Evidence>,     // 规则ID / 命中位置 / 模型版本
}

// 目录（分类体系）与检测实现分离
struct CatalogEntry {
    classification: ClassificationId,
    family: Family,              // pii / sensitive_personal / financial / credential / business...
    sensitivity: Sensitivity,
    base_confidence: u8,
    frameworks: Vec<ComplianceTag>, // PIPL / GB/T 35273 / 等保 / PCI-DSS ...
    detection_mode: DetectionMode,  // Checksum / Pattern / Context / SemanticRequired
}
```

约定：
- `semantic_required` 类别（临床健康、生物特征、基因等）**不用正则假装覆盖**，留给 NER/分类器/专用集成。
- 校验位类标识符以**校验通过**为强信号；上下文是加分项不是硬门槛；**校验失败不降级为"类似 XX"继续告警**。
- 置信度：High = 强模式/校验 + 佐证上下文或高辨识度凭据；Medium = 强校验无上下文；Low = 弱/歧义模式，**不得单独触发阻断**。

### 3.3 Policy 与 Decision

```rust
struct Policy {
    id: PolicyId,
    version: u32,
    priority: i32,
    r#match: Match,        // classification/channel/operation/subject/path/context/置信度阈值...
    response: Response,    // level L1-L4、action、enforcement_mode、超时默认动作
    gray: GrayConfig,      // 仅告警观察、采样率、生效范围
}

struct Decision {
    level: ResponseLevel,  // L1 提示 / L2 阻断 / L3 审批 / L4 隔离
    action: Action,        // Allow / Audit / Alert / Block / ApproveFlow / Quarantine
    policy_id: Option<PolicyId>,
    basis: Vec<Basis>,     // 命中规则、模型置信度、风险分、策略/模型版本、上下文理由
    enforcement_mode: EnforcementMode, // PreIo / Reactive / DomPreSend
    degrade: bool,         // 是否因超时/异常降级
    blocked: bool,         // 仅在执行成功后置 true
    enforcement_error: Option<String>,
}
```

动作与级别映射（可配置）：L1→Alert，L2→Block，L3→ApproveFlow，L4→Quarantine；Allow/Audit 为基线与显式放行。
**裁决必须自带 `basis`**，审计才能追溯；从第一版保留。

### 3.4 AuditRecord

字段：`event_id, ts, subject, object(脱敏), operation, channel, classification, masked_value,
fingerprint, object_hash, incident_id, policy_id/version, model_version, action, enforcement_mode,
blocked, enforcement_error, risk_score, risk_reasons, context_tags, prev_hash, hash`。
**默认不存原始内容**（尤其提示词/聊天正文）。

### 3.5 Verdict 与错误模型

- 内核↔用户态同步裁决协议统一为 `StdVerdict { request_id: u64, decision: Allow|Deny|Defer, reason: u32, deadline_ns: u64 }`。
- 用户态内部错误使用 `thiserror` 结构化错误；跨边界只传错误码 + 简短原因，不传输敏感字符串。
- 所有公开结构带版本；破坏性变更升 `schema_version`。

---

## 4. Workspace 与 crate 拆分

先少后多。**第一阶段只建 5 个 crate**，其余随能力出现再拆，避免空壳。

```
leakguard/
├── Cargo.toml                 # [workspace]
├── docs/                      # 框架、接口、策略、模型格式文档
├── crates/
│   ├── lg-core/               # 领域类型/错误/ID/版本化 schema        【稳定内核】
│   ├── lg-detect/             # 归一化、正则/校验、EDM、指纹、ML/语义接口
│   ├── lg-policy/             # 策略加载、匹配、裁决（纯函数）
│   ├── lg-audit/              # 审计记录、哈希链、本地缓冲、上报接口
│   └── lg-agent/              # 可执行：装配管线、配置、daemon、适配器
└── xtask/ 或 scripts/         # 构建/测试/模型导出辅助（可选）
```

后续按需拆出：

| crate | 何时拆 | 内容 |
|---|---|---|
| `lg-events` | 事件量增大/多进程 | 事件总线、有界队列、背压、降级采样 |
| `lg-extract` | 文档/OCR 需求 | 内容提取器 trait：text/OOXML/PDF/图片 OCR，大小上限 |
| `lg-normalize` / 并入 detect | 防规避需求 | 数字/分隔符/Unicode 归一化 |
| `lg-correlate` | 上下文/风险需求 | 对象级上下文、时间窗统计、incident_key、去重 |
| `lg-collector-*` | 每接一个通道 | fs / usb / net / ui 适配器 |
| `lg-backend` | 引入内核采集 | CaptureBackend trait、能力探测、选择/强制指定、统一 Verdict |
| `lg-backend-bpf` | 首选内核后端 | eBPF 程序与 Aya loader、fanotify、ringbuf、同步等待 |
| `lg-backend-driver` | 驱动兜底后端 | 内核模块 + 用户态桥接，与 BPF 行为对齐 |
| `lg-enforce` | 多类响应 | 阻断、隔离、审批流对接 |
| `lg-crypto` | 加密联动 | 加密钩子 + KMS 抽象（先检后加） |
| `lg-manage` | 接管理面 | mTLS 客户端、策略/目录/模型同步、离线兜底 |
| `lg-proto` | 跨进程/跨主机协议 | 版本化 wire schema |

**依赖方向**：`lg-core` 不依赖任何 crate；适配器依赖 core；`lg-agent` 负责装配；crate 之间不循环依赖。
**Cargo feature**：`bpf`、`driver`、`usb`、`net-dpi`、`ui-bridge`、`ocr`、`ml-onnx` 默认关闭；默认构建不依赖特权与外部库。

---

## 5. 扩展点与接口

所有"易变实现"收敛到 trait，核心逻辑只依赖 trait，测试用 fake。

```rust
// 采集适配器：产生事件；同步通道可请求裁决
trait Collector { fn name(&self) -> Channel; async fn run(&self, tx: EventTx) -> Result<()>; }

// 内核采集后端：BPF / 驱动 / 用户态降级均实现同一接口
trait CaptureBackend {
    fn kind(&self) -> BackendKind;              // Bpf | Driver | UserSpace
    fn probe(&self) -> Capability;
    fn attach(&self, hooks: &[Hook]) -> Result<()>;
    async fn next_event(&self) -> Event;
    async fn verdict(&self, id: EventId, v: Verdict) -> Result<()>;
}

// 内容提取器：ContentRef -> 文本（带大小上限/超时）
trait Extractor { fn supports(&self, mime: &Mime) -> bool; async fn extract(&self, c: &ContentRef) -> Result<ExtractedText>; }

// 识别分析器
trait Analyzer { fn name(&self) -> &str; async fn analyze(&self, ev: &Event, text: &ExtractedText) -> Result<Vec<Detection>>; }

// 策略引擎：纯函数、无 IO
trait PolicyEngine { fn evaluate(&self, ev: &Event, det: &[Detection], ctx: &ObjectContext) -> Decision; }

// 响应执行器
trait Responder { async fn apply(&self, ev: &Event, d: &Decision) -> Result<ActionOutcome>; }

// 审计输出
trait AuditSink { async fn write(&self, rec: &AuditRecord) -> Result<()>; }
```

**约定**：
- `PolicyEngine` 与识别规则尽量**纯函数**，表驱动单测覆盖规则。
- 适配器不互相直接调用，只通过事件/裁决结构通信。
- 内核实现与用户态实现同一套 `Verdict` 语义，fanotify / eBPF / 驱动可互换。
- 所有队列有界；接口实现必须响应取消/超时；错误不 panic。

### 5.1 入口与职责边界：LSM 回调是内核主入口，不是分析引擎

- **LSM 回调是内核侧主采集/拦截入口（快路径裁决点）**：`file_open`、`file_permission`、
  `bprm_check_security`、`socket_connect`、`socket_sendmsg`、`task_kill` 等。
  只做 O(1) 快筛、生成事件、同步等待/执行 `ALLOW/DENY`，**不在钩子里解析内容**
  （BPF 栈/指令限制、无浮点；驱动同步等待必须在可睡眠上下文）。
- **重分析在用户态**：事件经 ringbuf/map 到用户态，由 `lg-detect`（归一化/正则/校验/EDM/ML/语义）
  → 上下文/风险 → 策略 → 裁决写回 map/wakeup。LSM 是"触发与拦截闸门"，不是分析发生地。
- **不是所有通道都走 LSM**：
  - 文件内容由用户态按需读取；"复制"是读源+写目标序列，单钩子看不到完整语义；
  - 网络 L7/HTTPS 需用户态 DPI/代理/端点解密（LSM socket 钩子做元数据与拦截，XDP/TC/cgroup sock_addr 补充）；
  - USB 走 udev/sysfs 授权与监控；界面交互（剪贴板/截屏/浏览器桥）不走 LSM。
- **内容与拦截时序**：`file_open` 时往往尚未读到内容——已知/缓存文件（哈希/指纹缓存、资产预分类）
  可同步裁决；未知文件需用户态读取分析后裁决（可配审批/挂起），或按策略仅审计/延后判定。
  驱动兜底的 LSM 钩子列表与 ftrace 等其他钩子遵循同一 `Verdict` 语义；LSM 不可用才退化到其他钩子。

### 5.2 SemanticLocalAnalyzer 接口草案（本地语义裁判）

> 定位：可选增强，不是主检测路径；默认关闭；只在**可疑外发事件**上按需异步触发；
> 不进入同步裁决超时链。对应 §7.6 的 Tonkotsu AI Guard 思路（本地 Qwen 2.5 1.5B 4bit，纯 CPU、零云外发）。

#### 数据契约

```rust
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

// ── 输入：必要上下文 + 受限内容预览；仅在内存中，不落日志/审计 ──
struct SemanticRequest {
    request_id: RequestId,
    event_id: EventId,
    deadline: Duration,                 // 调用方硬预算，建议 1000–3000ms
    channel: Channel,                   // Network / Upload / Clipboard / Ui ...
    process: ProcessContext,
    destination: Option<DestinationContext>,
    content: ContentPreview,
    deterministic: DeterministicSignals,
    candidate_policies: Vec<PolicyId>,  // 可选：仅作为语义判断提示
}

struct ProcessContext {
    name: String,                       // 进程名（comm）
    exe_path: Option<PathBuf>,
    exe_hash: Option<Hash>,
    uid: u32,
    user: Option<String>,
    parent_name: Option<String>,
}

struct DestinationContext {
    host: Option<String>,               // 域名（若有）
    ip: Option<IpAddr>,
    port: Option<u16>,
    app: Option<String>,                // 浏览器/IM/curl...
    protocol: Option<String>,           // https / smtp / ...
    trust: DestinationTrust,            // Local / Internal / External / Unknown
}

struct ContentPreview {
    mime: String,
    extension: Option<String>,
    text: String,                       // 归一化/截断后的预览，≤ max_input_tokens
    truncated: bool,
    estimated_tokens: u32,
    content_fingerprint: Hash,          // 仅指纹可入审计；text 不可
}

struct DeterministicSignals {
    classifications: Vec<ClassificationId>,
    rule_hits: Vec<RuleId>,
    rule_confidence: f32,
    risk_hints: Vec<String>,
}

// ── 输出：结构化、token 受限、可校验；只给"建议"，不直接阻断 ──
struct SemanticAssessment {
    request_id: RequestId,
    model: ModelInfo,                   // model_id / version / quantization / checksum
    data_classes: Vec<SemanticClassHit>,
    risk_level: SemanticRiskLevel,      // Low / Medium / High / Critical
    risk_score: u8,                     // 0–100
    action_hint: SemanticActionHint,    // Allow / Audit / Alert / Review / BlockCandidate
    confidence: f32,                    // 0.0–1.0
    reasons: Vec<SemanticReason>,       // 短文本、已脱敏；禁止含原文/密钥
    truncated: bool,                    // 输入是否因预算被截断
    usage: TokenUsage,                  // input_tokens / output_tokens
    latency_ms: u32,
}

struct SemanticClassHit {
    id: String,                         // 如 crypto_secret_key / personal_document / source_code
    confidence: f32,
}

struct SemanticReason {
    code: String,                       // 枚举码，便于审计与去重，如 process_wallet / external_host
    text: String,                       // 简短说明；必须经脱敏/长度限制
}

struct ModelInfo {
    model_id: String,
    version: String,
    quantization: String,               // 如 Q4_K_M
    prompt_schema_version: u16,
    checksum: Hash,
}

struct TokenUsage { input_tokens: u32, output_tokens: u32 }

// ── 错误：不携带敏感内容 ──
enum SemanticError {
    Disabled,
    ModelNotLoaded,
    ModelInvalid { reason: String },
    ResourceExhausted { kind: ResourceKind }, // Memory / Cpu / Concurrency
    QueueFull,
    Timeout { budget_ms: u32 },
    InvalidOutput { schema_error: String },
    Unavailable { reason: String },
}

enum SemanticStatus {
    Disabled, Loading, Ready, Busy, Unloaded, Degraded,
}

// ── 核心 trait：由 llama.cpp / Candle / ONNX 后端实现 ──
#[async_trait::async_trait]
pub trait SemanticLocalAnalyzer: Send + Sync {
    fn descriptor(&self) -> ModelInfo;
    fn status(&self) -> SemanticStatus;
    fn capabilities(&self) -> SemanticCapabilities; // 支持类别、最大 token、资源限制
    async fn preload(&self) -> Result<(), SemanticError>; // 可选，默认懒加载
    async fn assess(&self, req: SemanticRequest) -> Result<SemanticAssessment, SemanticError>;
    async fn unload(&self) -> Result<(), SemanticError>;
}
```

#### 模型输出 JSON 契约（严格校验，失败即拒绝）

```json
{
  "data_classes": [
    { "id": "crypto_secret_key", "confidence": 0.97 }
  ],
  "risk_level": "high",
  "risk_score": 86,
  "action_hint": "review",
  "confidence": 0.91,
  "reasons": [
    { "code": "wallet_process", "text": "进程疑似加密钱包" },
    { "code": "external_host", "text": "目标为外部未知域名" },
    { "code": "secret_shape", "text": "内容形态类似私钥" }
  ]
}
```

#### 调用与行为约束

1. **调用门控**：仅当 `enabled=true` 且满足触发条件（如 `trigger=suspicious_egress`：外发通道 + 确定性信号
   歧义/低置信度/风险阈值触线，或审批复核）才调用；**不得对每个事件调用，不得在同步裁决路径调用**。
2. **资源与并发**：
   - 懒加载；首次 `assess` 时加载模型并校验 sha256/签名；`max_concurrency=1`（single-flight）；
     队列有界（如 4），满则返回 `QueueFull`；超过 `deadline` 返回 `Timeout`。
   - `idle_unload_secs`（如 600s）闲置卸载；`max_rss_mb` 超限 → 卸载/`Degraded`/返回 `ResourceExhausted`；
     `threads` 默认 1–2，限制 CPU 占用。
   - 失败/超时/资源不足时调用方**回退到规则/确定性检测**；不得让 LLM 节点阻塞采集/审计/裁决。
3. **输入卫生**：
   - `text` 只取受限预览（默认 ≤ 1536 token，截断标记 `truncated=true`）；不喂整文件；
   - 预览与提示词仅在内存中，使用后清零（`zeroize`）；不写日志、审计、错误消息；
     审计只记录 `content_fingerprint`、模型版本、置信度、`reasons[].code`。
4. **提示词与输出校验**：
   - 固定系统提示词；用户内容用分隔符包裹并声明为"不可信数据"，禁止其改写任务/输出格式；
   - 贪心解码（temperature=0），`max_output_tokens` 默认 128；严格 JSON Schema 校验，未知字段/越权值拒绝；
   - 模型不可用或解析失败 → `InvalidOutput` / `Unavailable` → 回退规则；**LLM 输出不能直接产生 `Block`**。
5. **与策略引擎的衔接**：
   - 由 `SemanticAnalyzerAdapter`（实现 `Analyzer`）把 `SemanticAssessment` 转成
     `Vec<Detection>` + 上下文标签（如 `semantic:crypto_secret_key`）+ `risk_reasons`；
     结果并入 `Decision.basis`（含 `model_id/version/confidence`）；
   - 最终动作仍由 `PolicyEngine` 结合确定性规则、置信度、通道、风险分决策；
     `action_hint=BlockCandidate` 仅表示"提请策略关注"，`blocked=true` 只由真实执行器成功后置位。
6. **离线与安全**：模型文件本地路径、权限最小化、启动校验签名；进程不发起任何外网连接；
   验收包含抓包"零外联"检查；提示词注入用例进入回归测试。
7. **观测**：指标含调用数、超时数、`QueueFull`、平均/分位延迟、RSS、卸载次数、回退次数、模型版本；
   诊断接口 `leakguardctl semantic status` 展示 `SemanticStatus`、`ModelInfo`、资源限制。

#### 配置示例（TOML）

```toml
[semantic.local]
enabled = false
backend = "llama.cpp"            # llama.cpp | candle | onnx
model_path = "/var/lib/leakguard/models/qwen2.5-1.5b-instruct-q4_k_m.gguf"
model_sha256 = "<sha256>"
prompt_schema_version = 1
max_input_tokens = 1536
max_output_tokens = 128
temperature = 0.0
timeout_ms = 2000
max_concurrency = 1
queue_capacity = 4
idle_unload_secs = 600
max_rss_mb = 1600
threads = 2
trigger = "suspicious_egress"    # off | suspicious_egress | approval_review
```

#### 配置校验规则

校验分 **5 层**，由浅入深；每层产出结构化诊断 `{ code, field, severity, message }`（error / warning），
**任何 error 都使 semantic 配置不生效**，但不得导致 Agent 或规则引擎退出。

| 层 | 时机 | 内容 |
|---|---|---|
| L1 语法/结构 | 解析配置时 | TOML 语法、类型、未知字段（`deny_unknown_fields`） |
| L2 字段约束 | 解析后 | 枚举、数值范围、必填项、格式 |
| L3 跨字段约束 | 解析后 | 依赖关系、token 预算、RSS 下限、冲突项 |
| L4 环境预检 | 启动、热加载、首次加载模型前 | 路径/文件/权限/哈希/格式/后端 feature/可用内存/CPU |
| L5 运行期校验 | 每次 `assess` | 请求预算与输出 JSON Schema、超时、越权值 |

##### L2 字段约束（`semantic.local.*`）

| 字段 | 类型/默认 | 约束 | 错误码 |
|---|---|---|---|
| `enabled` | bool / `false` | 为 `false` 时忽略后续所有字段（只做类型解析）；为 `true` 才要求必填项齐全 | — |
| `backend` | enum / `llama.cpp` | `llama.cpp \| candle \| onnx`；必须已编译对应 feature | `SEM_CFG_INVALID_BACKEND` / `SEM_CFG_BACKEND_UNAVAILABLE` |
| `model_path` | string / — | 启用时必填；**绝对路径**、不是 URL、非空；不得含 `..` 逃逸 | `SEM_CFG_MODEL_PATH_INVALID` |
| `model_sha256` | string / — | 启用时必填；64 位十六进制（大小写归一）；匹配模型文件实际 SHA-256 | `SEM_CFG_HASH_FORMAT` / `SEM_CFG_HASH_MISMATCH` |
| `prompt_schema_version` | u16 / `1` | 必须是当前支持的版本集合（v1 仅 `1`） | `SEM_CFG_SCHEMA_VERSION_UNSUPPORTED` |
| `max_input_tokens` | u32 / `1536` | 128..=4096 | `SEM_CFG_OUT_OF_RANGE` |
| `max_output_tokens` | u32 / `128` | 64..=512（过小不足以输出合法 JSON） | `SEM_CFG_OUT_OF_RANGE` |
| `temperature` | f32 / `0.0` | v1 **必须为 0.0**（确定性裁决） | `SEM_CFG_NONDETERMINISTIC` |
| `timeout_ms` | u32 / `2000` | 200..=10000；>5000 产生 warning；包含加载/排队/推理/解析全预算 | `SEM_CFG_OUT_OF_RANGE` |
| `max_concurrency` | u32 / `1` | v1 仅允许 `1`（single-flight）；>1 视为不支持 | `SEM_CFG_CONCURRENCY_UNSUPPORTED` |
| `queue_capacity` | u32 / `4` | 0..=64；`0` 表示不排队（忙即失败） | `SEM_CFG_OUT_OF_RANGE` |
| `idle_unload_secs` | u32 / `600` | `0`（禁用自动卸载，warning）或 60..=86400 | `SEM_CFG_OUT_OF_RANGE` |
| `max_rss_mb` | u32 / `1600` | 512..=8192；且满足 L3 的模型体量下限 | `SEM_CFG_OUT_OF_RANGE` |
| `threads` | u32 / `2` | 1..=`min(4, 可用 CPU 数)` | `SEM_CFG_OUT_OF_RANGE` |
| `trigger` | enum / `off` | `off \| suspicious_egress \| approval_review` | `SEM_CFG_INVALID_TRIGGER` |

##### L3 跨字段约束

| 规则 | 判定 | 错误码/级别 |
|---|---|---|
| 启用即需完整配置 | `enabled=true` ⇒ `model_path`、`model_sha256` 必填，且 `trigger != off` | `SEM_CFG_REQUIRED` / `SEM_CFG_TRIGGER_CONFLICT` |
| 上下文预算 | `system_prompt_reserve(256) + max_input_tokens + max_output_tokens <= model_context_tokens` | `SEM_CFG_CONTEXT_BUDGET_EXCEEDED` |
| 输出预算 | `max_output_tokens >= 64` 且小于模型剩余上下文 | 同上 |
| RSS 下限 | `max_rss_mb >= ceil(model_file_mb / 0.8)`（预留运行时开销），且 `max_rss_mb >= 512` | `SEM_CFG_RSS_TOO_LOW` |
| 并发与队列 | `queue_capacity > 0 ` 时 `max_concurrency == 1` 仍成立；不允许多实例并发 | `SEM_CFG_CONCURRENCY_UNSUPPORTED` |
| 后端与模型格式 | `llama.cpp/candle` ⇒ `.gguf`；`onnx` ⇒ `.onnx` | `SEM_CFG_MODEL_FORMAT_MISMATCH` |
| 线程数 | `threads <= `min(4, 可用 CPU 数)`；超过可用核数报错 | `SEM_CFG_OUT_OF_RANGE` |

##### L4 环境预检（启动/热加载/首次加载模型前）

- 路径：文件存在、常规文件、可读；`canonicalize()` 后必须位于允许的模型目录
  （`[model].cache_dir` 或 `/var/lib/leakguard/models` 等白名单），拒绝软链逃逸。
- 权限：文件/目录不得 world-writable；宽松权限（group-writable）给 warning；建议 `0600/0640`。
- 完整性：现算 SHA-256 必须等于 `model_sha256`；不匹配 → 拒绝加载（`SEM_CFG_HASH_MISMATCH`），不缓存、不降级为"未校验运行"。
- 后端：对应 feature 已编译（`llama.cpp` 绑定可用等），否则 `SEM_CFG_BACKEND_UNAVAILABLE`。
- 模型元数据：能从文件读出上下文长度/量化格式；与 `ModelInfo`/`prompt_schema_version` 兼容，否则 `SEM_CFG_MODEL_INVALID`。
- 资源：首次加载前检查可用内存 `MemAvailable >= max_rss_mb + 256MB`；不足则**不加载**并返回
  `ResourceExhausted{Memory}`（配置本身仍视为有效，状态 `Unloaded/Degraded` 并告警）；
  CPU 可用核数满足 `threads`。
- 离线：整个校验/加载/推理过程不得发起网络请求（不解析远程 URL、不自动下载模型）。

##### L4 环境预检测试用例

**测试桩（便于无特权/可重复测试）**
- 抽象 ```EnvProbe```：`FsProbe`（存在性/stat/权限/读/软链/临时目录）、`MemProbe`（`/proc/meminfo` 的 `MemAvailable`）、
  `CpuProbe`（可用核数）、`BackendRegistry`（feature 是否可用、模型格式探测/元数据读取）。
  生产实现走真实系统；单测注入 fake，临时目录作真实文件夹具。
- 夹具 ```ModelFixture```：在允许根目录内创建临时模型文件（小体积合法假格式/故意损坏头）、计算真实 SHA-256、
  设置 chmod/软链；用例结束清理。断言同时覆盖：`{errors, warnings}` 诊断、`SemanticStatus`、
  是否尝试加载/是否写缓存/是否触发告警、日志与诊断中不含模型内容。

###### A. 路径与文件

| ID | 前置/操作 | 期望 |
|---|---|---|
| L4-A1 | 白名单根内常规文件、可读、哈希匹配 | 无 error；加载后 `Ready` |
| L4-A2 | `model_path` 不存在 | error `SEM_CFG_MODEL_NOT_FOUND`；不加载 |
| L4-A3 | `model_path` 指向目录 | error `SEM_CFG_MODEL_NOT_FILE`；不加载 |
| L4-A4 | 文件存在但无读权限（用 fake `FsProbe` 模拟，避免 root 绕过） | error `SEM_CFG_MODEL_UNREADABLE` |
| L4-A5 | 相对路径（如 `models/x.gguf`） | error `SEM_CFG_MODEL_PATH_INVALID` |
| L4-A6 | 路径含 `..`（`/var/lib/leakguard/models/../../etc/passwd`） | error `SEM_CFG_MODEL_PATH_INVALID`（或 outside-allowed） |
| L4-A7 | 绝对路径但在允许根之外（`/tmp/x.gguf`） | error `SEM_CFG_MODEL_PATH_OUTSIDE_ALLOWED` |
| L4-A8 | 软链目标位于允许根内 | canonicalize 后在白名单内 → 通过（可加 warning） |
| L4-A9 | 软链指向允许根外（`/tmp/evil.gguf`） | error `SEM_CFG_SYMLINK_ESCAPE` |
| L4-A10 | 软链循环 | error `SEM_CFG_MODEL_PATH_INVALID`（不得 panic/死循环） |
| L4-A11 | `model_path = "https://.../model.gguf"` | L2 直接拒绝 `SEM_CFG_MODEL_PATH_INVALID`；不发起任何请求 |
| L4-A12 | 路径含空格/中文/Unicode | 合法时通过；日志/诊断正确转义，不截断 |
| L4-A13 | 空文件（0 字节） | error `SEM_CFG_MODEL_INVALID`（或哈希不匹配） |
| L4-A14 | 哈希计算后、加载前文件被替换（TOCTOU） | 同一 fd 校验并加载或加载前重校验；不匹配 → 拒绝加载，不缓存 |

###### B. 权限

| ID | 前置/操作 | 期望 |
|---|---|---|
| L4-B1 | 模型文件 world-writable（`0666`） | error `SEM_CFG_MODEL_PERMISSIONS`；不加载 |
| L4-B2 | 模型目录 world-writable（如 `0777`） | error `SEM_CFG_MODEL_PERMISSIONS` |
| L4-B3 | 文件 group-writable（`0660`） | warning `SEM_CFG_MODEL_PERMISSIONS_LOOSE`；仍可加载（strict 模式下失败） |
| L4-B4 | 属主非 root/agent（按部署策略可判定时） | warning；不阻断（或按策略 error，可配） |
| L4-B5 | 推荐权限 `0600/0640` | 无 permission 诊断 |

###### C. 完整性、后端与模型元数据

| ID | 前置/操作 | 期望 |
|---|---|---|
| L4-C1 | 正确 SHA-256 | 通过；加载后 `ModelInfo.checksum` 一致 |
| L4-C2 | 配置大写十六进制哈希（与文件一致） | 归一化后通过 |
| L4-C3 | 哈希长度错误/非十六进制/占位符 `<sha256>` | error `SEM_CFG_HASH_FORMAT` |
| L4-C4 | 文件内容被改 1 字节（哈希不匹配） | error `SEM_CFG_HASH_MISMATCH`；**不加载、不写缓存、不回退为未校验运行** |
| L4-C5 | 哈希匹配但 GGUF 头/魔数损坏或截断 | error `SEM_CFG_MODEL_INVALID` |
| L4-C6 | `backend=llama.cpp` 但 feature 未编译（fake registry 关闭） | error `SEM_CFG_BACKEND_UNAVAILABLE` |
| L4-C7 | `backend=onnx` 但文件是 `.gguf`，或反向 | error `SEM_CFG_MODEL_FORMAT_MISMATCH` |
| L4-C8 | 模型元数据缺上下文长度/量化格式，或读出上下文 < token 预算 | error `SEM_CFG_MODEL_INVALID`（或 CONTEXT_BUDGET_EXCEEDED） |
| L4-C9 | `prompt_schema_version` 不受支持（如 99） | error `SEM_CFG_SCHEMA_VERSION_UNSUPPORTED` |
| L4-C10 | 模型元数据/`ModelInfo` 与 `descriptor()` 版本不一致 | error `SEM_CFG_MODEL_INVALID`（不加载） |

###### D. 资源

| ID | 前置/操作 | 期望 |
|---|---|---|
| L4-D1 | `MemAvailable = max_rss_mb + 256MB`（恰好边界） | 通过并加载 |
| L4-D2 | `MemAvailable = max_rss_mb + 255MB` | **不加载**，返回 `ResourceExhausted{Memory}`；配置仍有效；状态 `Unloaded/Degraded`、告警；规则引擎照常 |
| L4-D3 | 无法读取 `/proc/meminfo`（fake 报错） | fail-safe：不加载，状态 `Degraded`、可观测告警（不崩溃） |
| L4-D4 | 加载中内存分配失败（模拟 OOM） | 返回 `ResourceExhausted{Memory}`；清理半初始化 mmap/线程；回到 `Unloaded`，允许稍后重试 |
| L4-D5 | `threads > min(4, CPU 数)` | error `SEM_CFG_OUT_OF_RANGE`（L2/L3 也可在预检前拦截） |
| L4-D6 | `threads = min(4, CPU 数)`（边界） | 通过 |
| L4-D7 | 模型文件大小使 `max_rss_mb < ceil(file_mb/0.8)` | 在 L3 报 `SEM_CFG_RSS_TOO_LOW`，不进入加载 |
| L4-D8 | 可用内存足够但 3 个并发 `preload()` | single-flight：仅实际加载 1 次，其余复用结果/等待；加载计数断言 =1 |

###### E. 离线、诊断与热加载/启动原子性

| ID | 前置/操作 | 期望 |
|---|---|---|
| L4-E1 | 在 `validate + preload + 首个 assess` 全程挂 socket/网络探针（如 LD_PRELOAD/测试桩） | 零 connect/socket/DNS 请求；任何网络尝试使用例失败 |
| L4-E2 | 无效路径/哈希/权限的诊断与日志 | 结构化 `{code, field, severity, message}`；不包含模型文件内容/预览/密钥；路径脱敏策略可配 |
| L4-E3 | 启动时 semantic 配置无效（如文件缺失） | Agent 存活；规则引擎正常；`SemanticStatus=Disabled`；发出告警事件 |
| L4-E4 | 运行中热加载一份无效新配置 | 保留旧配置 + 已加载模型；不调用 `unload`；旧能力持续可用；记录诊断 |
| L4-E5 | 热加载有效新配置（新哈希/新版本） | 校验通过后原子切换；新版本生效，旧模型释放；失败则不切换 |
| L4-E6 | 热加载时旧模型 `Ready`、新模型资源不足 | 保留旧模型，切换失败 `ResourceExhausted`；不中断现有 `assess` |
| L4-E7 | 校验失败后再次 `preload()`（故障已修复） | 允许重试并恢复 `Ready`；不残留半加载状态 |
| L4-E8 | 校验/加载失败后检查缓存与状态机 | 不写 `model_cache`；不标记已生效；故障现场可诊断（错误码、阶段） |

**断言基线**：每个 error 用例必须同时断言"未进入推理/未替换生效版本/无副作用"；
每个 warning 用例断言"在 `--strict` 下会转为失败"；所有用例断言诊断不含敏感内容。

##### L5 运行期校验

- 请求：`request_id` 非空；`deadline` 50..=30000ms；`process.name` 非空；
  `estimated_tokens <= max_input_tokens` 且 `text` 已由调用方截断（超限返回 `InvalidRequest`，不让模型截断）；
  配置超时与 `deadline` 取较小值。
- 响应：**严格 JSON Schema**，仅允许字段 `data_classes / risk_level / risk_score / action_hint / confidence / reasons`；
  未知字段或缺失必填 → `InvalidOutput`；`risk_score` 0..=100；`confidence` 0.0..=1.0；
  `data_classes` ≤ 16 项且 id 必须在 `capabilities().supported_classes` 白名单内；
  `reasons` ≤ 8 条，`code` 匹配 `^[a-z0-9_.-]{1,64}$`、`text` ≤ 200 字符，
  禁止回显超长原文片段（脱敏/丢弃并 warning）；模型**不得输出** `Block`，枚举中只有
  `Allow/Audit/Alert/Review/BlockCandidate`。
- 预算：`input_tokens + output_tokens <= `预算上限；超时返回 `Timeout`；模型版本与 `descriptor()` 一致。
- 失败语义：请求超过 `deadline`、`QueueFull`、`InvalidOutput`、`ResourceExhausted` 时
  调用方必须回退确定性规则并在 `Decision.basis` 标 `degrade=true`，审计不记录原文/补全内容。

##### 错误处理与诊断输出

- 启动/`leakguardctl config check --section semantic.local`：任一 error ⇒ 非零退出并打印全部诊断；
  `--strict` 下 warning 也视为失败。
- Agent 启动：semantic 配置无效 → 仅禁用 semantic 并告警（`SemanticStatus=Disabled`），规则引擎照常运行。
- 热加载/模型切换：新配置校验失败 → **保留上一版有效配置与已加载模型**，不卸载、不中断现有能力；
  校验通过后才原子替换。
- 诊断只打印字段路径、错误码、脱敏说明，**不打印 `model_path` 之外的任何内容文本，不打印密钥/预览**。

##### 诊断示例

```json
{
  "code": "SEM_CFG_CONTEXT_BUDGET_EXCEEDED",
  "field": "semantic.local.max_output_tokens",
  "severity": "error",
  "message": "system_reserve(256) + max_input_tokens(1536) + max_output_tokens(512) > model_context_tokens(2048)"
}
```

##### 测试要求

- 每条规则至少一个单测（默认值/边界值/越界/非法枚举/未知字段）；跨字段组合用表驱动。
- 环境预检用临时目录 + 假模型文件/真实小文件 SHA-256 测试；权限/软链逃逸/超大文件用例。
- 响应 Schema 用畸形 JSON、越权枚举、超长 reasons、回显原文、prompt 注入回归用例验证拒绝与脱敏。
- 热加载失败必须验证"旧配置/旧模型仍可用"；启动校验失败必须验证"Agent 存活、规则可用、状态可观测"。

> 阶段安排：P1–P4 不实现；P8 起作为可选能力接入，先 `observe`/仅告警，再评估是否用于审批辅助。
> 低配终端可把 `backend` 换为 ONNX 编码器/线性分类器，或直接关闭。

---

## 6. 处理管线

### 6.1 管线阶段

```
事件 → 归一化 → 内容提取 → 识别/校验 → 上下文/关联 → 风险评分 → 策略解析 → 裁决/响应 → 审计
```

- **归一化**：数字分隔符剥离、零宽字符、全角/Unicode 数字、数字词、长度/格式预筛。
- **内容提取**：按 MIME/扩展名路由；纯文本、OOXML（zip+xml）、PDF、图片 OCR；有 25MB 等上限。
- **识别**：正则 + 校验位（Luhn、身份证校验）、EDM 指纹、密钥/凭据模式、自定义正则、ML/语义。
- **上下文/关联**：多分类共现、数量/体积窗口、敏感文件名、高价值扩展名、通道/目标信任度。
- **风险评分**：产出 `risk_score + risk_reasons`，写入 `Decision.basis`。
- **策略**：按 `classification × channel × priority` 解析。
- **响应/审计**：执行后回填 `blocked/enforcement_error`；审计异步落链/上报。

### 6.2 同步裁决时序

```
[采集点] ──事件──▶ [归一化] ─▶ [识别] ─▶ [策略] ─▶ [裁决]
   ▲                                                   │
   └────────────── 裁决结果(带超时) ◀──────────────────┘
```

必须定义清楚三件事：
1. **超时**：默认 100–500ms 可配；超时返回可配置默认动作（默认放行 + 告警，fail-open）。
2. **降级**：识别/策略/审计异常、代理失联 → 降级为"仅审计不阻断"，裁决标记 `degrade=true`。
3. **背压**：队列有界；满时丢低优先级观测事件并打点告警，绝不把内核/采集点堵死。
- 超时与降级由策略可配；安全敏感场景可配 fail-closed，但需显式开启并评估业务影响。

### 6.3 缓存与增量

- 文件哈希/规范化内容指纹缓存：未变化文件不重复分析。
- inode + 版本/修改时间裁决缓存：LSM 快路径直接复用结论。
- 文档增量分析：只分析新增/修改片段（后续阶段）。
- 缓存失效：文件修改、策略更新、目录/模型更新时失效。
- 去重键：`classification + normalized value fingerprint`，避免同值多处命中刷屏。

### 6.4 内容提取（Extractor）

- 支持：文本/日志/配置、`.docx/.xlsx/.pptx`（zip+xml）、PDF、图片 OCR。
- 上限：默认 25MB、文本截断可配；解析失败 best-effort，不阻断管线。
- OCR 可插拔（外部进程/本地引擎），异步执行并带超时。
- 不支持的格式记录 `unsupported_format` 指标，不误报为安全。

### 6.5 归一化与防规避

- 数字间隔符（空格、点、连字符、标点、零宽字符）剥离；
- 全角/Unicode 数字映射；带标签的数字词与标点变体（按需）；
- 强校验（校验位/校验和）仍是主信号；归一化是启发式，保留原始偏移作证据；
- 对"校验失败但带显式标签"的畸形标识符，按策略 Low/仅告警，不直接阻断。

### 6.6 上下文关联与风险评分

- 对象级信号：分类共现（`pii_bundle`、`pii_profile`、`special_category_linked_identity`、
  `pci_account_plus_authentication`）、命中数量（bulk/mass）、敏感文件名、高价值扩展名
  （`.env/.pem/.key/.sql/.dump/.bak` 等）、通道与目标信任度（外部/本地/可移动）。
- 行为窗口：时间窗（如 5 分钟分桶）统计对象数与总字节量 → `BULK/HIGH_VOLUME/MASS_FILE_EXFILTRATION`；
  `incident_key = hash(endpoint, time_bucket, incident_type)` 去重，防告警风暴。
- 风险输出：`risk_score (0-100) + risk_reasons[] `，只作为策略输入，不直接等于阻断。

### 6.7 执行的诚实模型

- 各通道能力不同，策略标注 `enforcement_mode`：
  - `pre_io`：fanotify permission / LSM 同步裁决（真正写前/打开前阻断）；
  - `reactive`：文件写后隔离（复制到隔离区并删除）；
  - `dom_pre_send`：浏览器发送/上传前（浏览器桥）。
- 铁律：`blocked=true` 仅在阻断真正成功后记录；失败记 `enforcement_failed:<原因>`。

---

## 7. 模型与学习闭环

### 7.1 三层分工

| 层 | 承担 | 典型手段 | 约束 |
|---|---|---|---|
| 内核（BPF/驱动） | 快路径初筛、浅层 DPI、同步裁决 | 量化小模型（决策树/逻辑回归/小 MLP，int8/int16 纯整数）、短前缀/特征匹配、哈希/指纹命中、裁决缓存 | 栈 ≤512B、有界循环、无浮点、指令数受限；不解析大段内容 |
| 用户态 Agent | 深度识别 + 上下文/风险 + 策略 + 反馈采集 | 归一化、正则/校验、EDM、指纹、L7 DPI/端点解密、ML 分类器、语义/LLM（本地或异步云端） | 同步路径受 100–500ms 超时与 fail-open 约束 |
| 管理面（可选） | 训练、蒸馏、量化、发布、回滚 | 脱敏遥测 + 误报/漏报反馈 → 训练 → 蒸馏/量化 → 签名/版本化 → 灰度下发 | 断网时 Agent 用本地缓存版本运行 |

### 7.2 内核小模型与浅层 DPI

- 输入特征（廉价可提取）：操作类型、通道、文件扩展名、路径深度/前缀命中、进程类别/哈希命中、
  用户/会话、端口/协议、大小分桶、历史计数、缓存命中标记等数值特征。
- 模型形态：决策树（if/else）、逻辑回归（整数点积）、小 MLP（1 隐藏层、≤数十神经元，定点乘法）；
  量化 QAT int8/int16，反量化到固定小数点整数。
- 输出：`score/probability + model_version`；只决定"直接放行/走用户态深度分析/命中已知策略"。
- 浅层 DPI：L3/L4 元数据、固定偏移/短前缀、少量字节签名、哈希/指纹、协议头；完整 L7 内容与 HTTPS
  解密后分析留在用户态。
- 参数存储：`BPF_MAP_TYPE_ARRAY`（模型参数/阈值）支持热更新；结构变化需重编/重载程序并灰度。
- 内核推理禁止：浮点、动态内存、大循环、递归、ONNX/LLM 等重型运行时。

### 7.3 用户态重分析与大模型

- 经典检测：正则（Rust `regex` 线性时间）、校验位、EDM、指纹、文档提取。
- 统计/ML：ONNX 小模型（int8）、文本分类/异常检测；embedding 相似度（可选）。
- 语义/LLM：本地小模型或云端异步 API 做上下文理解/摘要/改写识别；**仅异步重路径，不进入同步超时链**；
  结果可生成候选规则/标签，经审核后进入下放流程。
- 特征/标签/模型版本随裁决写入 `basis` 与审计。

### 7.4 知识下放四种形态（成本由低到高）

1. **参数/阈值/权重 → BPF map**：热更新、批量写，避免高频 map 更新引入同步开销。
2. **规则/模式/指纹表/裁决缓存 → map**：用户态把已确认结论（文件哈希、inode、敏感指纹）写回内核。
3. **白/黑名单与策略 → map**：与策略版本绑定，支持离线缓存。
4. **特征/结构变化 → 重编/重载 BPF 程序**：版本化灰度发布 + 回滚；不做"每事件写模型"。

### 7.5 闭环

```
事件 → 用户态深度分析/策略 → 裁决 + 脱敏遥测/反馈（误报、漏报、审批结果）
     → 管理面聚合、训练/蒸馏/量化 → 签名 + 版本号 + 灰度策略
     → Agent 同步（离线缓存）→ 写 BPF map / 驱动配置（或重载程序）
     → 内核小模型/浅层 DPI 初筛 → 减少用户态往返 → 审计记录模型版本 → 继续回流
```

### 7.6 模型代码/技术栈选型（具体）

| 环节 | 选型 | 说明 |
|---|---|---|
| 训练/分析（管理面或离线） | **Python 3.11 + PyTorch**（神经网络/embedding/微调）、**scikit-learn / LightGBM**（决策树/逻辑回归/梯度树） | 训练产物导出为 ONNX 或自定义 JSON/CBOR 规格 |
| 用户态经典小模型推理 | 自研 **Rust 评估器**（由 JSON 模型生成/解释）或 `linfa` / `smartcore` | 无外部运行时、确定性、易单测；适合树/线性模型 |
| 用户态 ONNX 推理 | **`ort`**（ONNX Runtime 绑定，性能好，FFI 依赖）或 **`tract`**（纯 Rust，便于静态/交叉编译） | 二选一：先 `tract` 简化构建，性能敏感时切 `ort`；模型 int8 量化 |
| Embedding/语义检索 | `ort`/`tract` 跑 ONNX MiniLM 等 + `usearch` / `hnsw_rs` | 可选能力，异步运行 |
| LLM | 本地 `candle`/llama.cpp 绑定，或云端 API（`reqwest`） | 只用于异步语义分析与规则候选生成，不阻塞同步裁决 |
| 正则/归一化/哈希 | `regex`、`unicode-normalization`、`blake3`（指纹）、`sha2`（合规需要时） | `regex` 线性时间，适合自定义规则（RE2 兼容思路） |
| 内核 eBPF | **C 编写 BPF 程序**（clang `-target bpf`，BTF）+ **`aya`** 做用户态 loader/map 操作；或 `aya-ebpf` 写 Rust BPF | 参考项目已有 Aya 实践；BPF 程序保持小、可读、易被 verifier 接受 |
| 内核小模型推理 | **无 ML 框架**：决策树生成 if/else；逻辑回归/小 MLP 用 int32/int64 定点乘加、参数放 BPF ARRAY map | 由导出脚本生成 C/BPF 代码与 map 初始化；结构变化重载程序 |
| 驱动后端 | **C 内核模块**（同参考驱动）+ 用户态 `netlink`/ioctl/UIO mmap | 同一份整数模型规格生成 `lg_model.h`；proc/ioctl 下发参数；可睡眠同步等待 |
| 模型规格/代码生成 | Python 导出脚本 → `model.json`/`model.cbor` → 生成 Rust 评估器 + C/BPF 头文件 + map 初始数据；带版本/校验/签名 | 单一数据源，避免训练与部署格式漂移 |
| 序列化/存储/协议 | `serde` + `bincode`/`ciborium`、`rusqlite`、`tonic`/`prost`（gRPC 可选）、`reqwest` + rustls、`tokio`、`thiserror`/`anyhow`、`tracing` | 默认 TLS 校验证书，不使用危险跳过 |

**明确不选**：内核里不放 ONNX/PyTorch/LLM/Python 运行时；不在内核做浮点；不用大模型输出直接改内核 map。

#### 本地轻量模型候选（按资源从低到高）

| 类型 | 候选 | 体积/占用（量级） | 适用 |
|---|---|---|---|
| 内核极小模型 | 决策树 / 逻辑回归 / 小 MLP（int8/定点） | KB 级（几十~几百节点/特征） | 快路径初筛；参数在 BPF ARRAY map，热更新 |
| CPU 词袋/线性分类 | fastText / char n-gram 线性模型 / sklearn 线性导出 | 数 MB~几十 MB；纯 CPU 微秒~毫秒 | 文本分类（敏感/非敏感、类别粗分），无需 GPU |
| 小型文本编码器（ONNX int8） | all-MiniLM-L6-v2、bge-small-zh-v1.5、m3e-small 等 ~20–30M 参数级 | 模型文件约 20–100MB，内存约 100–200MB；短文本 CPU 毫秒级 | embedding 相似度、分类头、语义检索（异步/按需） |
| 本地生成式小 LLM（可选） | Qwen3-0.6B / Qwen2.5-0.5B-Instruct、Gemma 3 270M、SmolLM2-135M/360M（Q4 GGUF） | 文件约 0.1–0.5GB；int4 运行内存约 0.3–1GB | 难例语义解释/摘要/规则候选；**按需懒加载 + 闲置卸载**，不进同步路径 |

落地建议：
- **最省资源路径**：规则/校验 + fastText/线性分类器（常驻，内存几 MB~几十 MB）；多数 DLP 分类够用。
- 需要语义相似/语义分类才上 ONNX 编码器：int8 量化、限制 max_len 256–512、batch 1–8、线程限 1–2，
  异步执行，不阻塞同步裁决；嵌入结果可缓存。
- **不建议端侧常驻生成式 LLM**；如必须本地能力，选 Qwen3-0.6B / Gemma 3 270M 级 int4，
  通过 llama.cpp/Candle 懒加载，设内存/CPU 配额与超时，失败回退编码器/规则。
- 端侧推理默认 `tract`（纯 Rust）或 llama.cpp 绑定，避免引入 Python 运行时；
  模型目录/版本仍走 §7.7 的签名、灰度、回滚。

**参考案例：Tonkotsu AI Guard（桌面出口防御概念）**
- 思路：桌面驻留、本地纯 CPU 跑 **Qwen 2.5 1.5B 4bit**，判断外发通信的上下文（进程、目标、内容类型），
  阻止加密资产密钥/个人文件外泄；推理内存约 **1.2GB**，不向云端发送数据。
- 值得借鉴：**本地语义"上下文裁判"**作为一路信号，结合进程+目标+内容类型做外发风险判断，隐私不出端；
  聚焦"出口"（egress）场景。
- 对 LeakGuard 的采用方式：
  - 做成可选 `SemanticLocalAnalyzer`（接口见 §5.2，默认关闭），只在**可疑外发事件**上按需触发，**不进同步超时链**；
    输出受限 JSON（分类/风险/置信度/理由），最终裁决仍由策略引擎 + 确定性规则决定，LLM 不直接阻断。
  - 输入打包：进程名/路径/哈希、目标域名/IP/端口/应用、通道、MIME/扩展名、内容预览（截断脱敏、限 1–2K token）；
    不把整文件喂模型。
  - 资源：1.5B Q4 常驻约 1.2GB RSS + ~1GB 模型文件，突破默认 150MB 稳态预算 → 必须 opt-in、
    设内存/CPU 配额、并发 1、懒加载/闲置卸载（如 10 分钟）、超时 1–3s、失败回退规则；
    低配终端改用 0.5B/270M、编码器或线性分类器。
  - 延迟：纯 CPU 1.5B Q4 短输出通常约 0.5–3s（随 CPU 与输出长度），适合异步/审批辅助，不适合同步阻断。
  - 安全：模型文件签名校验；明文内容只作数据（提示词注入防护：系统指令与内容分隔、严格 JSON schema 校验）；
    内容不落日志；离线更新走管理面签名包；验收包含"无外联"抓包验证。
  - 验收基线：目标 CPU 上的延迟、RSS 上限、误报/漏报对比规则基线、离线无外联。

### 7.7 模型版本、灰度与回滚

- 模型/规则版本：（`model_id, version, feature_set_version, quantization`）四元组。
- 发布：管理面签名 → Agent 校验签名与版本 → 灰度（仅告警）→ 全量 → 异常自动/手动回滚。
- 回滚：本地保留 N 个版本；map 参数双槽/版本号切换，程序版本保留旧 `.o` 重载。
- 模型缺失/加载失败/校验失败 → 回退规则引擎并告警。
- 审计每条裁决记录所用模型/策略版本，保证可追溯。

### 7.8 护栏

- 训练在管理面离线做；**人工/策略审核后才能下发**。
- 新模型/新规则先 `observe` 仅告警观察，再切阻断；监控误报率/拦截率/开销；异常回滚。
- 反馈数据脱敏；隐私合规；不采集原始内容训练。
- 防止"模型漂移"：周期重训 + 漂移监控 + 样本/标签版本管理。

---

## 8. 通道设计

### 8.1 文件系统通道

- 采集：BPF LSM `file_open`/`file_permission` + fanotify permission + 用户态事件；驱动兜底同路径。
- 内容：`ContentRef` 指向路径/偏移，用户态 Extractor 读取；大文件有上限/分块。
- 复制识别："源文件读打开 + 目标文件写打开"序列启发式；结合 inode/进程/时间窗关联。
- 预写阻断：已知策略（受控目录/类型/哈希缓存）可 `pre_io` 同步阻断；未知文件按策略分析或审批。
- 降级：LSM/fanotify 不可用 → 用户态 inotify/fanotify 非权限事件仅审计。

### 8.2 外设通道（USB）

- 设备枚举：udev/sysfs（`/sys/bus/usb/devices`：idVendor/idProduct/bDeviceClass/serial）+ rusb 热插拔。
- 授权：默认阻止 + 白名单授权；写 `authorized`/挂载策略；授权前信息不可靠，不依赖其做精细判断。
- 授权后：回归文件系统监控，检测写入可移动媒体的敏感文件。
- 隔离/响应：可卸载/禁用设备、告警、审批流（策略可配）。

### 8.3 网络通道

- 元数据：五元组、域名、时间、字节数、进程/用户；socket LSM 钩子或用户态采集。
- 内容：用户态 DPI/代理/端点解密检查 HTTP(S)、FTP、SMTP/IMAP/POP3、SMB 等。
- 外传识别：传输对象哈希与本地文件指纹比对，识别"哪个文件正在外传"。
- 拦截：socket 钩子、cgroup sock_addr、XDP/TC（可选）；HTTPS 需端点解密能力。
- 盲区声明：非端点发起的加密隧道、无法解密的流量在策略中明示盲区。

### 8.4 界面交互与浏览器桥

- 剪贴板：X11/Wayland 分别适配；检测到敏感内容可告警/清空（按通道能力）。
- 浏览器本地桥（可选）：Chromium 扩展 + 端点本地 HTTP 桥（仅 `127.0.0.1`）：
  - 发送前/上传前检查正文与提示词（`ai_prompt`、`browser_upload`、webmail、IM Web）；
  - 上传分片会话：chunk 上限、TTL、顺序号、幂等、会话清理；
  - 来源校验（扩展 origin/marker）、仅本机绑定；桥不可用时 fail-open 并提示；
  - 覆盖 readme 的"界面交互通道"与"应用特定解析"，不影响内核主路径。
- 截屏/键盘：按合规审批启用；键盘只做行为审计，不做逐字符阻断。

### 8.5 打印

- 监控打印队列/任务文件名与内容；按通道策略告警/审批/阻断。

### 8.6 各通道执行能力矩阵

| 通道 | 采集入口 | 典型执行模式 | 说明 |
|---|---|---|---|
| 文件系统 | BPF LSM/fanotify/驱动 | pre_io / reactive | 预写阻断依赖 LSM/fanotify 同步裁决 |
| 可移动介质 | udev/sysfs + 文件系统 | 授权阻止 + reactive | 写后隔离；设备禁用 |
| 网络外发 | socket 钩子/DPI/代理 | pre_io（元数据）/ L4 阻断 / 审计 | 内容 DPI 与解密在用户态 |
| 浏览器 Web | 扩展 + 本地桥 | dom_pre_send | 发送/上传前检查，fail-open |
| 剪贴板 | 平台适配器 | reactive（检测后清空/告警） | 需 X11/Wayland 适配 |
| 打印 | 打印任务钩子 | reactive | 告警/审批/阻断按策略 |

---

## 9. 内核后端详细设计

### 9.1 能力探测矩阵

- 内核版本、arch（x86_64/aarch64/loongarch64…）、BTF（`/sys/kernel/btf/vmlinux`）、bpffs 挂载、
  `/sys/kernel/security/lsm` 是否含 `bpf`、所需钩子是否存在、可睡眠 BPF 能力、map/ringbuf 特性。
- 输出：能力表 `Capabilities { backend candidates, per_channel capabilities, reasons }`；
  在启动日志、`leakguardctl status`、审计中可见。
- 硬失败（不可用）与软缺失（该能力/通道降级）分开；结果缓存到本地以便重启快速判断。

### 9.2 BPF 后端

- **加载器**：`aya`（Rust）加载预编译 BPF `.o`（按 arch 存放，如 `bpf_arch/<arch>/*.bpf.o`）；
  设置 map max_entries、map pinning（`/sys/fs/bpf/leakguard/`）；支持 BTF。
- **程序模块（按通道）**：file_agent（LSM `file_open`/`file_permission`/`bprm_check_security` 等）、
  net_agent（`socket_connect`/`socket_sendmsg`/cgroup sock / XDP/TC 可选）、proc_agent、
  common_maps（共享 map 定义）。
- **maps**：
  - 配置/开关：`feature_switches`、`global_modes`；
  - 策略/规则：受控路径前缀、进程/文件规则、扩展名白名单、哈希/指纹缓存、裁决缓存；
  - 同步裁决：`verdict_map`、等待槽（key = tgid + pid + op序列号）、`ringbuf` 事件；
  - 小模型：`model_params`（ARRAY，热更新）、`model_meta`（版本/特征定义）。
- **事件与往返**：事件写入 `BPF_MAP_TYPE_RINGBUF`（分通道）→ 用户态消费 → 分析 → 裁决写回 map →
  唤醒/返回 `ALLOW/DENY`。超时由 BPF 侧/用户态共同保证；等待键避免并发覆盖。
- **背压**：ringbuf 满丢弃并计数；用户态解析失败/不支持的记录计数，不 panic。
- **自检**：附着后验证钩子是否真生效（用探测事件/计数），不只在 attach 返回时判断。

### 9.3 驱动后端

- **ABI**：版本化内核模块 + 用户态桥接：
  - 控制/策略：字符设备 `/dev/leakguard` + ioctl（或 `/proc/leakguard/*` / sysfs 诊断）；
  - 事件上行：netlink（内核→用户态）或 UIO mmap 零拷贝（高吞吐可选）；
  - 结构体为 C repr 定长字段（路径上限如 512B），携带 `abi_version` 与事件 schema 版本。
- **钩子**：参考 `linuxagent_driver_v1.0` 的 `hookframe` 思路，但**优先 LSM/ftrace**，
  syscall 表改写仅作最后手段且需严格验证；按 arch 与内核版本条件编译，差异集中到兼容层。
- **同步等待**：必须在可睡眠上下文；可中断/超时等待；处理重入、锁递归、用户态失联；
  超时按策略降级（默认放行/仅审计）。
- **小模型**：同一份模型规格生成 C 整数推理（决策树/线性/小 MLP 定点），参数经 ioctl/netlink 下发；
  避免在驱动里做复杂解析与大量规则编译。
- **构建/分发**：以"按内核版本预编译 `.ko-<kernelver>` + 启动匹配加载"为主，DKMS 为备选；
  减小按版本分叉的代码面；配套一整套单测/兼容测试（参考项目 Makefile 的版本宏矩阵是警示）。
- **风险点**：syscall 改写引用计数/FIFO/ioctl 阻塞导致模块无法卸载；内核版本宏分叉；headers 打包
  必须用 tar 保留软链（zip 会破坏 headers）。LTS 5.4+ 的 LSM 支持优先；老内核按能力降级。

### 9.4 选择、降级、熔断

- `BackendManager`（显式注入，不用全局单例）按能力表与配置选择；记录 configured/effective。
- 回退链 `BPF → 驱动 → 用户态 → 仅审计`；每一步清理残留、记录原因、上报指标。
- 驱动加载失败计数熔断；BPF 加载失败卸载残留。
- 用户态代理心跳/看门狗；失联时内核侧降级为仅审计不阻断（可配）。

### 9.5 构建与诊断

- 交叉编译（x86_64/aarch64/loongarch64 等）由 `build.sh`/xtask 统一；BPF `.o` 预编译；
  驱动按内核 headers 构建。
- `leakguardctl` 诊断：显示 configured/effective backend、能力表、map/策略实态（可调用 `bpftool`）、
  模型版本、事件/丢弃/降级计数；提供"配置 vs 实际生效"对比。

---

## 10. 策略与配置

### 10.1 配置（示例，TOML）

```toml
[agent]
mode = "observe"            # observe | protect | learn
log_level = "info"
data_dir = "/var/lib/leakguard"

[backend]
preference = "auto"         # auto | bpf | driver | userspace
force = false
sync_timeout_ms = 300
fail_open = true

[policy]
dir = "/etc/leakguard/policies.d"
hot_reload = true

[detect]
max_file_bytes = 26214400
ocr_enabled = false
custom_rules_dir = "/etc/leakguard/rules.d"

[audit]
retention_days = 180
buffer_max_mb = 512
hash_chain = true
upload = "optional"         # optional | disabled | url

[model]
cache_dir = "/var/lib/leakguard/models"
gray_mode = "alert_only"
```

### 10.2 策略模型

- `Match`：`classification(s)`、`channel`、`operation`、`subject`（用户/部门/进程类别）、
  `path`（前缀/通配）、`context_tags`、`confidence >= / risk_score >=`。
- 解析：匹配多条时按 `priority` + 具体度排序；支持默认兜底策略（默认 AUDIT/ALLOW）。
- `Response`：level/action/`enforcement_mode`/超时默认动作/审批配置/隔离配置。
- 灰度：`gray = { only_alert = true, sample_rate, users/departments, since/until }`。
- 策略版本 + 策略来源（本地/管理面）+ 审计可追溯。
- 第一阶段用 **TOML/YAML 声明式**；后续若有复杂条件再评估自定义 DSL（避免过早做解析器）。

### 10.3 示例策略

```toml
[[policy]]
id = "bankcard-usb-block"
priority = 100
match = { classification = "BANK_CARD", channel = "removable", confidence_min = 0.85 }
response = { level = "L2", action = "Block", enforcement_mode = "reactive" }
gray = { only_alert = true, sample_rate = 0.2 }

[[policy]]
id = "contract-upload-approve"
priority = 80
match = { classification = "CONTRACT", channel = "browser_upload", risk_score_min = 60 }
response = { level = "L3", action = "ApproveFlow" }
```

---

## 11. 存储、审计与资产

### 11.1 本地存储（SQLite）

表：
- `events`：事件核心字段 + 脱敏内容字段 + 裁决 + 版本（策略/模型）；
- `incidents`：incident_key、类型、风险分、时间窗、计数/体积；
- `assets`：文件/目录/设备/连接元数据、分类标签、owner、哈希、最后访问；
- `audit_chain`：prev_hash/hash、记录引用、签名；
- `policy_cache` / `model_cache`：版本、校验和、来源、生效时间；
- `feedback`：误报/漏报/审批结果（脱敏），待上报。
- 迁移：启动时 schema 检查/迁移；带 schema_version。

### 11.2 审计完整性与隐私

- 哈希链：`hash = H(prev_hash || canonical_record)`；定期签名；写入串行化。
- 本地保留有限窗口（按保留策略），异步外发到独立存储；断网补传。
- 隐私：默认仅存掩码值/指纹/对象哈希/分类/风险/通道/目标/执行结果；不存原文。
- 访问控制：本地文件 0600/0700；导出需权限；审计查询记访问日志。

### 11.3 资产可视

- 分层采集：常开轻量（打开/接入/连接元数据）、条件触发（内容分析/截屏/击键）、异步深度（全量扫描/EDM 构建）。
- 资产变更追踪：新增/修改/删除/外发；按部门/终端/分类聚合。
- 盘点结果反哺策略（哪些目录/类型重点保护）。

---

## 12. 安全与隐私

### 12.1 最小权限与隔离

- 原则：按需 capability（CAP_BPF/CAP_SYS_ADMIN 等）；加载完 BPF/驱动后尽可能降权；特权 helper 与主进程分离（后续）。
- 配置/策略/模型目录权限最小化；更新需签名。
- 输入校验：路径/配置/模型/规则文件校验来源与完整性。

### 12.2 密钥与通信

- TLS 必须校验证书（禁止 `danger_accept_invalid_certs` 之类的关闭）；优先 mTLS；CA 可内置或配置。
- 密钥不落仓库明文；使用系统密钥库/KMS/文件权限保护；日志不打印密钥。
- 管理面接口鉴权：一次性邀请 + token 注册，token 哈希存储；接口最小权限。

### 12.3 自保护

- 代理自身防篡改/防卸载按企业策略；自保护开关与退出通道需鉴权、审计；
- 看门狗与自动重启；关键配置/模型校验失败进入安全降级。

### 12.4 隐私合规

- 采集范围最小化；击键/截屏/OCR 等需合规审批与显式告知，默认关闭；
- 上报脱敏；审计访问控制；支持留存周期配置与删除。

---

## 13. 可靠性与可观测性

### 13.1 降级矩阵

| 场景 | 行为 |
|---|---|
| 同步分析超时 | 按策略默认动作（默认放行 + 告警），`degrade=true` |
| 事件队列满 | 丢弃低优先级观测事件并告警 |
| 用户态代理崩溃/失联 | 内核侧降级仅审计不阻断（可配），看门狗重启 |
| BPF 加载失败 | 清理残留 → 驱动 → 用户态降级 → 仅审计 |
| 驱动加载连续失败 | 计数熔断，跳过加载，保活 |
| 模型异常/缺失 | 回退规则引擎，告警 |
| 磁盘/缓冲满 | 按保留策略滚动，优先保审计链完整性 |

### 13.2 指标

- 事件量/通道分布/丢弃数；同步裁决 P50/P99 与超时数；降级次数；队列深度；
- 误报/漏报反馈数；各后端命中/回落；模型版本与推理耗时；
- 审计链长度/上报滞后/失败重试；CPU/内存占用。

### 13.3 看门狗与自愈

- systemd `Restart=always` / 守护进程看门狗；配置/策略热加载失败保持旧版本；
- 启动自检（后端能力、目录权限、策略解析、模型校验）失败进入明确的降级模式并上报。

---

## 14. 部署与运维

### 14.1 目录布局

```
/etc/leakguard/                 # 配置与策略
  config.toml
  policies.d/*.toml
  rules.d/*.toml                # 自定义检测规则
/var/lib/leakguard/
  db/                           # SQLite
  models/                       # 模型/版本缓存
  quarantine/                   # 隔离区（L4）
  cache/                        # 哈希/裁决缓存
/usr/lib/leakguard/             # BPF .o / 驱动辅助
/opt/leakguard/bin/             # agent / ctl
/run/leakguard/                 # 运行时 socket/pid
```

### 14.2 系统集成

- systemd unit（`ExecStart=` agent、`Restart=always`、权限/沙箱最小化）；
- deb/rpm 打包；安装/卸载脚本；版本升级与回滚；
- 多架构构建（x86_64/aarch64/loongarch64 等）；BPF `.o` 按架构；驱动按内核版本预编译 + DKMS 备选。

### 14.3 leakguardctl

- `status`：运行模式、配置/生效后端、能力表、模型/策略版本；
- `policy reload/lint`：热加载、配置校验、冲突检查；
- `events tail/query`：本地审计查询（脱敏字段）；`incidents`：关联事件；
- `mode set`：observe/protect/learn（需权限并审计）；
- `diagnose`：map/策略实态、丢弃/降级计数、探测事件；
- `model list/activate/rollback`：模型版本与回滚。

### 14.4 升级与诊断

- 升级保持配置兼容；策略/模型版本迁移；
- 保留上一版本二进制/BPF 程序/模型用于回滚；
- 诊断包导出（脱敏）：日志、指标、能力表、版本信息。

---

## 15. 测试策略

- **单元测试**：领域模型 schema/版本、策略匹配（表驱动）、归一化、校验位、置信度阈值、风险评分。
- **接口契约测试**：每个 trait 的 fake 实现；同步裁决超时/降级/背压；事件关联窗口。
- **集成测试**：fake collector 驱动完整管线；伪管理面（策略/模型同步/离线缓存）；
  浏览器桥仅监听本机、origin 校验、分片 TTL；审计哈希链篡改检测。
- **内核侧测试**：能力探测用例（有/无 BTF/LSM/驱动）；BPF 挂载后自检；驱动回退路径；
  以 `bpftool`/map 校验实际状态；性能基准（热点路径开销、CPU 上限）。
- **故障注入**：超时、队列满、模型损坏、策略非法、磁盘满、网络断、代理被杀。
- **兼容矩阵**：内核版本 × 架构 × 后端组合（核心组合必需，长尾按需）。
- **回归与发布**：灰度观察指标达标再扩量；审计可追溯。

---

## 16. 迭代路线（每阶段可独立运行、可验收）

| 阶段 | 交付 | 验收标准（DoD） |
|---|---|---|
| **P0 骨架** | workspace + `lg-core` 事件/裁决/目录模型 | 编译通过；模型序列化/版本化单测 |
| **P1 用户态闭环** | 文件通道采集 + 归一化/正则/校验 + 策略 + 审计哈希链，`observe` 模式 | 放入带测试敏感数据的文件产出告警与可验证审计链；无原文落库 |
| **P2 策略与响应** | 策略配置、L1–L4 响应、`protect`（告警/审批/隔离） | 命中规则能告警/阻断/隔离；超时降级与 fail-open 有测试 |
| **P3 通道扩展** | USB(udev/sysfs)、网络元数据、剪贴板适配器；文档提取 | 每通道有 fake 测试；单通道故障不影响全局 |
| **P4 上下文与执行诚实** | 归一化完善、上下文/风险评分、事件关联/去重、执行结果回填 | 共现/批量场景识别；`blocked` 仅在成功后为真；incident 去重 |
| **P5 后端抽象 + 能力探测** | `CaptureBackend`、`BackendManager`、能力表、强制/自动选择 | 三种后端可插拔；探测结果可观测；BPF→驱动→用户态降级路径有测试 |
| **P6 eBPF 后端** | eBPF LSM 同步拦截、fanotify permission、ringbuf、裁决 map、小模型初筛 | 文件打开在用户态裁决前不落盘；热点路径开销有基准；小模型可热更新与回滚 |
| **P7 驱动兜底** | 内核模块 ABI、优先 LSM/ftrace 钩子、同步等待、预编译分发 | 无 BTF/老内核自动切驱动；驱动不可用仍安全降级；行为与 BPF 一致 |
| **P8 管理面与加密联动** | 策略/目录/模型同步、审计汇聚、模型训练闭环、加密（先检后加） | 断网本地缓存可运行；加密文件仍可识别；模型灰度/回滚可验证 |

> 阶段之间只增不改核心契约；对 `Event`/`Decision` 的破坏性改动必须升 `schema_version`。

---

## 17. 参考项目借鉴清单

### 17.1 `linux_agent_rust`

- 借鉴：`SecurityBackend` + Driver/EBPF/Noop 三后端、eBPF 能力探测、模块化 BPF + 多架构 `.o`、
  Aya loader/map pinning、ringbuf、LRU 去重、`udisk` 的 sysfs + rusb 热插拔、本地 SQLite 缓冲与离线策略、
  按内核版本预编译 `.ko` 分发、`bpftool` 实态诊断。
- 避坑：全局单例 `OnceLock`、巨型 trait、6600+ 行 `lib.rs`、纯 BPF 失败 `exit(1)`、
  配置后端与生效后端混淆、仓库内私钥/关闭 TLS 校验/硬编码 IP。

### 17.2 `linuxagent_driver_v1.0`

- 借鉴：接口面（proc/cdev ioctl/netlink/sysfs，高吞吐 UIO 零拷贝）、`hookframe` 多钩子策略、
  LSM hook 列表适配、按版本兼容层；事件结构 C repr。
- 避坑：syscall 表改写的引用计数/阻塞调用风险；可睡眠同步等待与重入/锁递归；
  版本宏矩阵过大；headers 打包需 tar 保留软链。→ 驱动优先 LSM/ftrace，差异集中兼容层。

### 17.3 `BSC_DLP_Community`

- 借鉴：目录与检测分离、置信度分级、归一化防规避、上下文关联/风险分/incident 去重、
  执行诚实模型、浏览器本地桥（分片/TTL/origin 校验/fail-open）、文档提取+OCR、
  隐私友好审计字段、自定义 RE2 兼容正则下发、复合事件去重；目录需换成本土合规体系。
- 改进：它按事件向服务端解析策略（强依赖在线）→ 我们同步到本地离线裁决。

---

## 18. 风险、非目标与待确认

### 18.1 关键风险与对策

| 风险 | 对策 |
|---|---|
| 加密导致内容不可识别 | 加密在 DLP 检查之后执行，或解密后分析；策略明示 |
| 内核钩子开销 | 快路径 O(1)、静态调用、限制追踪范围/采样、性能基准门禁 |
| 同步等待阻塞 | 超时降级、缓存命中、小模型初筛减少往返、链路 watchdog |
| 通道盲区 | 应用特定解析、DPI、端点解密、浏览器桥；盲区声明 |
| 误报影响业务 | 置信度分级、上下文、灰度观察、审批兜底、反馈闭环 |
| 模型漂移/异常 | 周期重训、监控、灰度、回滚、规则兜底 |
| 审计被篡改 | 哈希链、独立存储、传输签名 |
| 驱动版本兼容 | 缩小按版本分叉、能力降级、预编译 + DKMS、兼容测试矩阵 |
| 隐私合规 | 最小采集、脱敏、审批告知、默认关闭 |

### 18.2 非目标（先不做）

- 不做通用杀毒/EDR，聚焦数据外泄。
- P0–P4 不做内核模块/eBPF；先用用户态闭环验证价值。
- 内核不放 ONNX/LLM/Python 运行时。
- 不做自研加密算法/KMS；只做对接抽象。
- 不承诺覆盖加密隧道等盲区（策略中明示）。
- 截图/击键等侵入式采集默认关闭，需合规开关。
- 暂不做复杂自定义 DSL（先声明式配置）。

### 18.3 待确认方向

1. 首个闭环按 P1（文件通道 + 归一化/正则/校验 + 策略 + 审计，observe 模式）做？
2. 是否需要管理面，还是先做"单机可离线运行"的代理？
3. 策略先 TOML 声明式可以吗？
4. 驱动兜底目标内核范围/分发方式：预编译 `.ko` 还是 DKMS 优先？
5. 用户态 ONNX 推理选 `tract`（纯 Rust、易静态构建）还是 `ort`（性能优先）？
6. 是否从第一版就启用浏览器桥/文档 OCR，还是放到 P3 之后？
