# 支柱 4：对齐阶段（Alignment Gates）、熔断协议与 CI 门禁集成

本文档定义 `oahcom/AiMemoryBrain` 全自动开发体系的第四支柱：**确定性对齐闸口（Alignment Gates）**、**漂移熔断协议（Drift Circuit-Breaker）** 与 **Fail-Closed 自动化校验门禁**。核心目标是在高并发多 Agent 工程推进过程中，将“规范漂移、跨模块回归、公共 Trait 失控改动、端到端集成滞后”拦截在合并与扩散之前。

配套机器可读配置与校验器：
- 配置文件：`autodev/alignment/alignment_gates.json`
- 校验脚本：`autodev/scripts/verify_alignment_gates.py`
- 单元测试：`autodev/tests/test_verify_alignment_gates.py`
- CI 门禁：`.github/workflows/autodev-gate.yml`

## 1. 全自动开发生命周期状态机

调度器（Orchestrator）在任意时刻必须且只能处于以下 4 个确定性状态之一，所有状态转移均遵循 **Fail-Closed** 原则（缺少观测字段、配置损坏或决策冲突时，优先向更安全的冻结/熔断态收敛）：

```mermaid
stateDiagram-v2
    [*] --> CONCURRENT_EXECUTION
    CONCURRENT_EXECUTION --> ALIGNMENT_FREEZE : "Wave Exit / Vertical Slice Due"
    ALIGNMENT_FREEZE --> CONCURRENT_EXECUTION : "Reconciliation Green & 0 Breakers"
    CONCURRENT_EXECUTION --> SPEC_BUMP_WINDOW : "Upstream Arch Tag Published"
    ALIGNMENT_FREEZE --> SPEC_BUMP_WINDOW : "Upstream Arch Tag During Freeze"
    SPEC_BUMP_WINDOW --> ALIGNMENT_FREEZE : "Cross-Crate Reconciliation Required"
    SPEC_BUMP_WINDOW --> CONCURRENT_EXECUTION : "Non-Breaking Spec Bump Verified"
    CONCURRENT_EXECUTION --> CIRCUIT_BREAKER_HALT : "Drift Threshold Exceeded"
    ALIGNMENT_FREEZE --> CIRCUIT_BREAKER_HALT : "Drift Detected in Alignment"
    SPEC_BUMP_WINDOW --> CIRCUIT_BREAKER_HALT : "Spec Bump Contract Breakage"
    CIRCUIT_BREAKER_HALT --> ALIGNMENT_FREEZE : "Postmortem & L0 Recovery Approved"
    CIRCUIT_BREAKER_HALT --> SPEC_BUMP_WINDOW : "Upstream Spec Fix Tag Approved"
```

### 状态语义与安全红线

| 状态 | 英文标识 | 允许动作 | 禁止动作 |
| :--- | :--- | :--- | :--- |
| 正常并发态 | `CONCURRENT_EXECUTION` | 在当前 Wave 允许并发域内派发任务与执行常规 PR 合并 | 跨 Wave 抢跑、修改已冻结公共 Trait |
| 对齐冻结态 | `ALIGNMENT_FREEZE` | 执行 Wave 出口对账、垂直切片端到端验证与定点修复 | 派发下一 Wave 新功能任务、扩张接口面 |
| 规范升版窗口 | `SPEC_BUMP_WINDOW` | 差量影响面分析、更新 `spec_lock`、受影响模块回归验证 | 在受影响 crate 上继续派发旧规范任务 |
| 熔断停机态 | `CIRCUIT_BREAKER_HALT` | 冻结工作树、保留证据快照、根因复盘与规范修订 | **严禁直接跳回 `CONCURRENT_EXECUTION`** |

**核心安全不变式**：`CIRCUIT_BREAKER_HALT` 绝对禁止直接转移到 `CONCURRENT_EXECUTION`。任何熔断恢复都必须先取得人工/L0 显式批准（`recovery_approved == true`），并强制经过 `ALIGNMENT_FREEZE` 或 `SPEC_BUMP_WINDOW` 完成全量对账后，方可重新放行并发。

## 2. 四类确定性对齐闸口

### 2.1 Wave Exit Alignment（`GATE-WAVE-EXIT`）

- **触发条件**：当前 Wave（Wave 0~4）内计划工作项全部达到合入/待合入状态，调度器在开启下一 Wave 前置位 `wave_exit_pending == true`。
- **冻结范围**：暂停下一 Wave 并发任务派发；冻结当前 Wave 新引入的公共 Trait 与跨 crate schema；仅允许针对出口对账清单的定点收敛修复。
- **通用出口对账必查项**：
  1. 校验 `spec_lock` 与上游 `oahcom/AiMemoryBrainArchitecture` 锁定 Tag 一致；
  2. 校验 crate 分层依赖且零越层导入；
  3. 在精确集成 HEAD 上运行 workspace 单元测试、集成测试与 Conformance 套件；
  4. 执行当前 Wave 强制垂直切片端到端验证（如适用）；
  5. **周期性熵减 GC（Doc-Gardening / Orphan-Clause & Dead-Code Sweep）**：清理过期文档与漂移注释、扫描并消除孤儿规范条款（Orphan-Clause）及失效/死代码（Dead-Code），确保仓库知识面与实现面持续零熵增。
- **恢复并发出口条件**：当前 Wave 专项对账清单 100% 通过、独立冷启动 Review `0 P0 / 0 P1`、对应强制垂直切片全绿、Conformance 跨模块回归为 `0`，且周期性熵减 GC 清单归零。

#### Wave 0 ~ Wave 4 出口专项对账清单

| Wave | 阶段主题 | 强制垂直切片 | 专项对账内容 | 出口冻结产出 |
| :--- | :--- | :--- | :--- | :--- |
| **Wave 0** | 基座、Spec Lock 与治理基线 | 无 | `verify_spec_lock.py` 校验上游架构 Tag/SHA；错误分类、规范 ID、Epoch 核心类型与 crate 分层边界锁死；`build-and-test.yml` 与 `autodev-gate.yml` 全绿；完成基线周期性熵减 GC（Doc-Gardening / Orphan-Clause & Dead-Code Sweep） | 锁定基础类型与分层边界 |
| **Wave 1** | Local-First 存储与 UCD 规范化 | **VS-1** | 本地优先写/读持久性与 WAL/崩溃恢复不变式；UCD 规范化输出确定性字节与摘要；VS-1 端到端回放全绿；执行 Wave 1 周期性熵减 GC（Doc-Gardening / Orphan-Clause & Dead-Code Sweep） | 冻结存储与 UCD 公共 Trait |
| **Wave 2** | Context 编译与 MVCC ReadFence | **VS-2** | 相同快照与预算下 Context 编译完全确定性；MVCC `ReadFence` 单调快照隔离无幻读；VS-1 与 VS-2 联合全绿；执行 Wave 2 周期性熵减 GC（Doc-Gardening / Orphan-Clause & Dead-Code Sweep） | 冻结编译管线与 ReadFence Trait |
| **Wave 3** | BMCP 交付与 AppliedAttestation | **VS-3** | BMCP 线协议、幂等键与重放保护通过 Conformance；`AppliedAttestation` 精确绑定摘要、Epoch 与目标态；VS-1~VS-3 全绿；执行 Wave 3 周期性熵减 GC（Doc-Gardening / Orphan-Clause & Dead-Code Sweep） | 冻结 BMCP 传输与证明 Trait |
| **Wave 4** | Forget Fence、PermissionEpoch 与安全恢复 | **VS-4** | `Forget Fence` 不可复活保证；`PermissionEpoch` 单调撤销即时失效旧句柄；崩溃重启安全恢复；全量跨模块 Conformance 与 VS-1~VS-4 全绿；执行全仓周期性熵减 GC（Doc-Gardening / Orphan-Clause & Dead-Code Sweep） | 发布候选集成 HEAD 全量封板 |

### 2.2 Vertical Slice Alignment（`GATE-VERTICAL-SLICE`）

为防止“各模块单测全绿但端到端无法贯通”的假进度，定义 4 条严格递进的端到端垂直切片（`VS-1 -> VS-2 -> VS-3 -> VS-4`）：

1. **VS-1（Wave 1）：Local-first 写入/读取/UCD 规范化**
   - 端到端链路：原始输入 -> UCD 规范化与内容摘要 -> Local-first 持久化写入 -> 重启后确定性读取。
   - 核心不变式：等价 Unicode 输入生成完全一致的规范字节与摘要；本地提交不依赖远端协调即可崩溃安全可读。
2. **VS-2（Wave 2，依赖 VS-1）：Context 编译与 MVCC ReadFence**
   - 端到端链路：规范化存储快照 -> 固定 `ReadFence` 绑定 -> 预算受限 Context 编译输出。
   - 核心不变式：并发新写入不污染既定 `ReadFence` 快照；`ReadFence` 纪元单调递增，拒绝回退读取。
3. **VS-3（Wave 3，依赖 VS-2）：BMCP 交付与 AppliedAttestation**
   - 端到端链路：编译后 Context -> BMCP 封包与幂等交付 -> 生成并验证 `AppliedAttestation`。
   - 核心不变式：重复交付严格幂等；篡改负载或 Epoch 不匹配的证明必须 Fail-Closed 拒绝。
4. **VS-4（Wave 4，依赖 VS-3）：Forget Fence / PermissionEpoch 撤销与安全恢复**
   - 端到端链路：写入/编译/交付 -> 触发 `Forget Fence` 或提升 `PermissionEpoch` -> 崩溃重启恢复 -> 校验零复活与旧句柄拒绝。
   - 核心不变式：已遗忘记录不得在缓存、索引或日志重放中复活；旧 `PermissionEpoch` 句柄在读取、编译与交付路径均被立即拒收。

- **触发条件**：存在前置 Wave 逾期未完成切片（`slice.wave < current_wave`），或当前 Wave 出口/显式切片对齐就绪（`wave_exit_pending == true` 或 `vertical_slice_ready == true`）。
- **冻结范围**：冻结参与该切片的所有跨 crate 功能扩张，仅允许跨边界契约对齐与端到端测试收敛。
- **恢复并发出口条件**：目标切片真实跨边界端到端验证通过，且所有前置切片零回归。

### 2.3 Spec-Bump Alignment（`GATE-SPEC-BUMP`）

- **触发条件**：上游架构仓 `oahcom/AiMemoryBrainArchitecture` 发布新 Tag 且调度器检测到 `spec_bump_pending == true`。
- **差量影响面分级与局部冻结窗口**：
  - `PATCH_NON_BREAKING`（注释/澄清/无契约变化）：仅冻结元数据更新，重钉 `spec_lock` 并通过校验后可直接恢复 `CONCURRENT_EXECUTION`。
  - `MINOR_ADDITIVE`（向后兼容新增字段/能力）：仅对受影响 crate 实施局部冻结，重跑受影响垂直切片后恢复。
  - `MAJOR_CONTRACT_CHANGE`（公共 Trait、线协议或核心不变式变更）：升级为全局冻结，必须转入 `ALIGNMENT_FREEZE` 完成全量受影响切片与 Conformance 对账。
- **必跑对账清单**：计算新旧 Tag 精确 diff -> 标注影响分级 -> 更新 `spec_lock` 并运行 `verify_spec_lock.py` -> 重跑受影响垂直切片与 Conformance 套件。

### 2.4 Drift Circuit-Breaker（`GATE-CIRCUIT-BREAKER`）

熔断闸口拥有最高决策优先级：一旦任一定量阈值被击穿，立即压制所有普通对齐与并发放行信号，输出 `TRIP_CIRCUIT_BREAKER` 并切入 `CIRCUIT_BREAKER_HALT`。

| 熔断维度 | 状态快照字段 | 机器阈值（`alignment_gates.json`） | 触发条件 |
| :--- | :--- | :--- | :--- |
| 同类规范缺口连续触发 | `spec_gap_streak` | `max_spec_gap_streak = 3` | `>= 3` |
| 已冻结公共 Trait 被迫回改 | `frozen_trait_modified` / `frozen_trait_modifications` | `max_frozen_trait_modifications = 0` | `true` 或 `> 0` |
| Conformance 跨模块回归 | `conformance_regression_count` | `max_conformance_regressions = 0` | `> 0` |
| 独立冷启动 Review 连续 P0/P1 | `cold_start_p0_p1_streak` | `max_cold_start_p0_p1_streak = 2` | `>= 2` |
| Coder-Reviewer 往返超轮次 | `review_pingpong_rounds` | `max_review_pingpong_rounds = 3` | `> 3` |
| 确定性门禁 Hook 连续拦截 | `hook_intercept_streak` | `max_hook_intercept_streak = 2` | `>= 2` |

- **冻结范围**：全局停止自动派单与合入队列；锁定所有在途工作树禁止继续变更；完整归档现场 diff、失败日志与 Review 证据。
- **恢复出口条件**：完成根因分类（实现漂移 vs. 上游规范缺口）-> 若属上游规范缺口须先在 `oahcom/AiMemoryBrainArchitecture` 合入修正 Tag -> 取得人工/L0 `recovery_approved == true` -> 先进入 `ALIGNMENT_FREEZE` 或 `SPEC_BUMP_WINDOW` 完成全量对账，方可恢复并发。

## 3. Fail-Closed 校验器用法

校验器 `autodev/scripts/verify_alignment_gates.py` 仅依赖 Python 3.12 标准库，支持以下两个入口模式：

```bash
# 1. 校验配置文件的状态机完备性、4 类闸口、4 条垂直切片与熔断阈值
python3 autodev/scripts/verify_alignment_gates.py --check-config

# 2. 评估调度器运行时快照，输出确定性决策（ALLOW_CONCURRENT / ENTER_ALIGNMENT / TRIP_CIRCUIT_BREAKER）
python3 autodev/scripts/verify_alignment_gates.py --evaluate-state /path/to/state.json
```

运行时快照 `state.json` 最小字段示例：

```json
{
  "current_wave": 2,
  "wave_exit_pending": false,
  "spec_bump_pending": false,
  "pending_slices": ["VS-2", "VS-3", "VS-4"],
  "spec_gap_streak": 0,
  "frozen_trait_modified": false,
  "conformance_regression_count": 0,
  "cold_start_p0_p1_streak": 0,
  "review_pingpong_rounds": 0,
  "hook_intercept_streak": 0
}
```

任何必填字段缺失、类型错误（如将布尔值误传为整数）、未知切片 ID 或非法 Wave 编号都会触发 Fail-Closed 拒绝并返回非零退出码。
