# 支柱 1：架构到实现防漂移体系（Spec-Lock & Traceability Engine）

> **适用仓库**：`oahcom/AiMemoryBrain`（下游实现仓）
> **锁定上游**：`oahcom/AiMemoryBrainArchitecture` @ `b8a19a0b06ae1704bb2fb061dcde3bf07daa7159`（Tag: `v2026.12.08`）
> **下游基线**：`origin/main` (`c4277be`)
> **生效原则**：单向权威流（Unidirectional Authority Flow）与默认失败关闭（Fail-Closed）

---

## 1. 问题定义：为什么自动研发体系极易发生“规范—实现漂移”

在双仓分离（规范仓 `AiMemoryBrainArchitecture` + 实现仓 `AiMemoryBrain`）且引入多 Agent 自动研发的工程模式下，代码偏离架构设计通常源于四类结构性失控：

1. **上游基线浮动**：实现仓直接“跟随”规范仓动态 `main`，不同 PR 在不同时间点看到不同版本的协议与条款，导致实现彼此冲突且无法复现。
2. **自然语言猜测**：研发人员或 Agent 直接从大段自然语言文档中“理解”字段名、边界条件和错误语义，产生隐式假设、口径分叉和未声明兜底逻辑。
3. **未冻结条款偷渡（Scope Smuggling）**：将上游尚处于 `OPEN`、`CANDIDATE` 甚至明确禁止的 `PHASE2_FORBIDDEN` 能力提前写进 Phase-1 实现代码，污染协议边界。
4. **遇矛盾自行脑补**：当两条规范相互冲突或 Schema 缺失约束时，实现侧擅自做“兼容处理”或静默降级，把本应在上游裁决的架构缺陷掩埋成长期技术债。

支柱 1 的核心目标，是用**可机检的锁文件（`SPEC_LOCK.json`）+ 条款追溯注册表（`clause_registry.json`）+ 熔断上报契约（`SPEC_GAP_REPORT`）+ 纯标准库 Fail-Closed 校验器（`verify_spec_lock.py`）**，将架构约束从“口头纪律”升级为“提交即拦截的硬门禁”。

---

## 2. 单向权威流与 `SPEC_LOCK` 钉扎机制

### 2.1 单向权威流拓扑

```text
oahcom/AiMemoryBrainArchitecture (唯一规范权威源 / Single Source of Truth)
        │
        │  [1] 仅通过显式 Spec-Bump PR 同步 40 位 Commit SHA + Tag + 文件 SHA-256
        ▼
oahcom/AiMemoryBrain / spec-lock/SPEC_LOCK.json (受保护只读钉扎点)
        │
        │  [2] 条款绑定与状态裁剪 (仅 FROZEN_PHASE1 允许进入实现)
        ▼
oahcom/AiMemoryBrain / spec-lock/clause_registry.json
        │
        │  [3] 强存在性校验 + 单测覆盖绑定
        ▼
AiMemoryBrain/src/**  &  AiMemoryBrain/tests/**
        │
        │  [4] 若发现上游矛盾 / 缺口，严禁本地修改规范，触发 Fail-Closed 熔断
        ▼
SPEC_GAP_REPORT (JSON) ──► 回流上游架构仓裁决 ──► 下一轮 Spec-Bump
```

### 2.2 `SPEC_LOCK.json` 钉扎要素

`spec-lock/SPEC_LOCK.json`（受 `spec-lock/spec_lock.schema.json` 约束）必须同时锁定三层不可变锚点：

1. **仓库与提交锚点**：锁定 `upstream_repo.commit_sha`（完整 40 位小写十六进制 SHA，当前为 `b8a19a0b06ae1704bb2fb061dcde3bf07daa7159`）与发布标签 `tag`（当前为 `v2026.12.08`）。
2. **治理与路线图文件摘要**：钉死 `ARCHITECTURE_ROADMAP.md`、`Cargo.toml`、`.governance/GOV-DOC-001-inheritance.json`、`.governance/supersession-index.json` 的精确 SHA-256，防止继承图或替代索引被绕过。
3. **核心 BMCP 协议 Schema 摘要**：钉死 `08-bmcp-protocol/schemas/` 下 7 个关键稳定 Schema（包括 `applied-ack-1.1.1-jf10-prepared-gid`、`applied-delivery-evidence-1.0.0`、`coc-jf10-unified-1.2.17`、`i-owner-snapshot-attestation-1.0.0`、`recovery-cutoff-1.0.5`、`recovery-join-1.0.2`、`storage-prepared-participant-proof-1.0.0`）的真实 SHA-256。
4. **权威策略硬锁（`authority_policy`）**：强制恒为 `unidirectional_flow: true`、`fail_closed: true`、`allow_implicit_spec_bump: false`，且明确声明受保护路径 `["spec-lock/SPEC_LOCK.json", "spec-lock/spec_lock.schema.json"]`。

---

## 3. 机器可读契约如何取代自然语言猜测

本体系将“看文档写代码”替换为三层机器可读契约：

| 契约层级 | 文件路径 | 取代的自然语言模糊点 | 机检手段 |
| :--- | :--- | :--- | :--- |
| **基线钉扎契约** | `spec-lock/SPEC_LOCK.json` + `spec_lock.schema.json` | “参考最新架构文档” | 40 位 SHA、64 位文件 SHA-256、受保护路径 diff 拦截 |
| **条款追溯契约** | `spec-lock/clause_registry.json` | “这个功能好像在 Phase 1 / 好像写了测试” | `authority_status` 状态机校验 + 本地代码/测试/夹具真实存在性校验 + 上游 pinned ref 交叉核验 |
| **缺口熔断契约** | `autodev/schemas/spec_gap_report.schema.json` | “规范有歧义，我先按经验兼容一下” | 强制结构化上报冲突来源、受影响路径与禁止的 workaround |

任何 Agent 在启动开发前，必须先读取 `SPEC_LOCK.json` 与 `clause_registry.json`，确认目标 `clause_id` 的权威状态为 `FROZEN_PHASE1`，再依据其 `upstream_pinned_refs` 指向的精确 Schema/规范版本实现；严禁凭记忆或自然语言推测字段格式。

---

## 4. 条款权威状态分级与防偷渡实现机制

### 4.1 四级权威状态矩阵

`spec-lock/clause_registry.json` 中的每条规范条款必须归属以下四种 `authority_status` 之一，并与 `implementation_status` 构成严格状态机：

| `authority_status` | 语义定义 | 允许的 `implementation_status` | 允许挂载 `code_paths` / `test_paths`？ | 触发违规时的门禁错误码 |
| :--- | :--- | :--- | :--- | :--- |
| **`FROZEN_PHASE1`** | 已在上游冻结、准予 Phase-1 工程落地的正式条款 | `implemented`, `in_progress`, `planned`, `blocked` | 允许；若为 `implemented`，**必须**同时非空且真实存在 | `IMPLEMENTED_WITHOUT_EVIDENCE` / `DANGLING_LOCAL_PATH` |
| **`CANDIDATE`** | 候选提案或待评审草案，尚未完成 Phase-1 冻结 | `planned`, `blocked` | 严禁进入 `implemented` 或 `in_progress` | `SMUGGLED_CLAUSE_IMPLEMENTATION` / `UNFROZEN_CLAUSE_IN_PROGRESS` |
| **`OPEN`** | 上游存在未决问题、缺口或待裁决分歧的条款 | `blocked`, `planned` | 严禁进入 `implemented` 或 `in_progress`，遇到须报 `SPEC_GAP_REPORT` | `SMUGGLED_CLAUSE_IMPLEMENTATION` / `UNFROZEN_CLAUSE_IN_PROGRESS` |
| **`PHASE2_FORBIDDEN`** | 明确划归 Phase-2、Phase-1 红线禁止实现的能力 | `forbidden`, `blocked` | **绝对禁止**挂载任何 `code_paths` 或 `test_paths` | `SMUGGLED_CLAUSE_IMPLEMENTATION` / `PHASE2_FORBIDDEN_VIOLATION` / `PHASE2_FORBIDDEN_HAS_CODE` |

### 4.2 防偷渡四重拦截

`autodev/scripts/verify_spec_lock.py` 在本地与 CI 中以 Fail-Closed 模式执行四重拦截：

1. **状态机偷渡拦截**：禁止任何 `OPEN`、`CANDIDATE`、`PHASE2_FORBIDDEN` 条款被标记为 `implemented`（且 `OPEN`/`CANDIDATE` 不得为 `in_progress`，`PHASE2_FORBIDDEN` 不得挂载任何代码或测试路径）。
2. **虚假完成度拦截**：任何 `implemented` 条款必须同时绑定至少一个真实存在的 `code_paths` 与至少一个真实存在的 `test_paths`，杜绝“只写声明不写测试”或“悬空假路径”。
3. **路径穿越拦截**：所有本地路径禁止绝对路径与 `..` 越界，必须落在 `--repo-root` 内部且为常规文件。
4. **上游引用完整性拦截**：`clause_registry.json` 的 `upstream_commit_sha` 必须与 `SPEC_LOCK.json` 的 `upstream_repo.commit_sha` 逐字符一致，且每条条款引用的 `upstream_pinned_refs` 必须全部存在于 `SPEC_LOCK.json` 的 `pinned_files` 集合中。

---

## 5. 规范矛盾时的 Fail-Closed 熔断上报（`SPEC_GAP_REPORT`）

### 5.1 触发条件

当开发者或自动研发 Agent 在实现过程中遇到以下任一情况，**必须立即停止实现（Fail-Closed）**，严禁自行做兼容、静默忽略或猜测默认行为：

- `SPEC_CONTRADICTION`：两份上游规范或 Schema 之间存在直接语义冲突。
- `MISSING_SCHEMA_CONTRACT`：条款要求某种线协议/数据结构，但 `SPEC_LOCK.json` 中缺失对应 Schema 契约。
- `AMBIGUOUS_NORMATIVE_CLAUSE`：边界条件、错误码或状态迁移存在多义性，无法确定唯一实现。
- `UNPINNED_UPSTREAM_REF`：实现需要引用未被 `SPEC_LOCK.json` 钉扎的上游文件。
- `PHASE_BOUNDARY_CONFLICT`：Phase-1 实现强依赖被标记为 `PHASE2_FORBIDDEN` 或 `CANDIDATE` 的能力。
- `TEST_VECTOR_MISMATCH`：上游声明的规范语义与标准测试向量（如 `d-normalization-vectors.json`）冲突。

### 5.2 熔断动作与校验闭环

1. 触发方生成符合 `autodev/schemas/spec_gap_report.schema.json` 的 JSON 报告，必须显式填写：
   - 绑定的 `spec_lock_commit_sha` 与 `spec_lock_tag`；
   - `conflicting_sources`（精确到仓库、路径、条款号与摘录/哈希）；
   - `fail_closed_action`（`HALT_IMPLEMENTATION` / `BLOCK_PR_MERGE` / `ESCALATE_TO_UPSTREAM_ARCH`）；
   - `prohibited_workarounds`（明确列出被禁止的本地“临时绕过手段”）。
2. 运行 `python3 autodev/scripts/verify_spec_lock.py --repo-root . --gap-report <report.json>` 校验报告合法性及与当前 `SPEC_LOCK.json` 基线的一致性。
3. 将 `SPEC_GAP_REPORT` 提交至上游 `oahcom/AiMemoryBrainArchitecture` 裁决，上游合入新规范并打新 Tag 后，下游通过独立 **Spec-Bump PR** 解除阻塞。

---

## 6. Spec-Bump 独立升级协议

为防止普通业务 PR 顺手篡改规范锁文件来“绕过门禁”，所有涉及上游基线升级的变更必须遵守 **Spec-Bump 独立升级协议**：

1. **普通 PR 严禁触碰锁文件**：CI 在任意非 Spec-Bump PR 上执行：
   ```bash
   python3 autodev/scripts/verify_spec_lock.py --repo-root . --base-sha "$BASE_SHA" --head-sha "$HEAD_SHA"
   ```
   只要 `git diff --name-only <base> <head>` 包含 `spec-lock/SPEC_LOCK.json` 或 `spec-lock/spec_lock.schema.json`，校验器立即返回非零退出码（`UNAUTHORIZED_SPEC_LOCK_CHANGE`）。
2. **专用 Spec-Bump PR 准入条件**：
   - 必须在独立分支（如 `spec-bump/vYYYY.MM.DD`）提交，且 CI 仅在明确核准 Spec-Bump 流程后传入 `--allow-spec-bump`。
   - 必须同步更新 `upstream_repo.commit_sha`、`upstream_repo.tag`、受影响 `pinned_files[].sha256`、`clause_registry.json` 的 `upstream_commit_sha`，并在 `spec_bump_history` 末尾追加新记录（其 `to_commit_sha` 必须等于最新的 `upstream_repo.commit_sha`）。
   - 任何新晋升为 `FROZEN_PHASE1` 的条款或被废弃的条款，必须在同一 Spec-Bump PR 中完成 `clause_registry.json` 同步核对。

---

## 7. 现有测试资产平滑纳入条款注册表

`oahcom/AiMemoryBrain` 已具备高质量的既有规范一致性测试资产，支柱 1 采取**零破坏、增量接管**策略，不修改既有 Rust 测试代码与 `Cargo.toml` / `Cargo.lock`，直接通过 `spec-lock/clause_registry.json` 建立端到端追溯映射：

| 条款 ID | 权威状态 | 实现状态 | 绑定的真实源码路径 | 绑定的真实测试路径 | 绑定的真实夹具路径 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `F1-DHW-001` | `FROZEN_PHASE1` | `implemented` | `AiMemoryBrain/src/d_predicates.rs` | `AiMemoryBrain/tests/f1_scenario_clause_mapping.rs`<br>`AiMemoryBrain/tests/f1_scenarios.rs` | `AiMemoryBrain/tests/scenarios/f1-dual-high-water-scenarios.yaml` |
| `D-NORM-001` | `FROZEN_PHASE1` | `implemented` | `AiMemoryBrain/src/normalization.rs`<br>`AiMemoryBrain/src/ucd.rs` | `AiMemoryBrain/tests/d_normalization_vectors.rs`<br>`AiMemoryBrain/tests/normalization_conformance.rs` | `AiMemoryBrain/tests/vectors/d-normalization-vectors.json` |
| `D-PRED-001` | `FROZEN_PHASE1` | `implemented` | `AiMemoryBrain/src/d_predicates.rs` | `AiMemoryBrain/tests/f1_scenarios.rs`<br>`AiMemoryBrain/tests/f1_scenario_clause_mapping.rs` | `AiMemoryBrain/tests/scenarios/f1-dual-high-water-scenarios.yaml` |

### 后续演进路径

1. **阶段 A（当前已落地）**：将 `f1_scenario_clause_mapping.rs` 与 `d_normalization_vectors.rs` 等既有文件作为 `FROZEN_PHASE1` 的基线证据纳入 `clause_registry.json`，由 `verify_spec_lock.py` 强制守护其存在性与基线一致性。
2. **阶段 B（BMCP 落地）**：当 `BMCP-JF10-001` 与 `BMCP-REC-001` 进入开发时，将对应 Rust 编解码模块与基于钉扎 Schema 的一致性测试路径写入 `clause_registry.json`，方可把 `implementation_status` 从 `planned` 推进至 `implemented`。
3. **阶段 C（自动矩阵联动）**：在后续支柱中，可将 `f1_scenario_clause_mapping.rs` 内部的细粒度子条款 ID 导出为 JSON 清单，与 `clause_registry.json` 做双向覆盖率比对，实现“条款级 100% 不可遗漏”。

---

## 8. 工程加固红线：防 Reward Hacking 与防 Spec Decay

### 8.1 测试资产与编码权物理隔离（防 Reward Hacking）

在多 Agent 自动研发闭环中，若负责业务编码的 Agent 同时拥有修改验收门禁与契约测试的权限，极易出现“改测试迎合错误实现”的 **Reward Hacking**。因此必须实施**测试资产与编码权的物理隔离**：

- **受保护契约资产目录**：`spec-lock/`、`tests/contracts/`、`tests/snapshots/public-api.txt` 均纳入高权限治理边界。
- **普通实现 PR 禁改红线**：任何常规功能/修复 PR **严禁静默弱化、绕过或删除**上述路径下的锁文件、契约测试或公共 API 快照；若确需调整公开接口或契约测试，必须由独立评审角色通过专项 Spec-Bump / Contract-Change PR 显式审批，并附带上游条款或 `SPEC_GAP_REPORT` 依据。
- **独立门禁执行**：CI 在校验实现 PR 时，应优先以基线分支的受保护测试快照与 `verify_spec_lock.py --base-sha <base> --head-sha <head>` 双重校验，防止“边改代码边降级门禁”。

### 8.2 长期 What（规范不变量）与临时 How（执行计划）分离（防 Spec Decay）

自动研发过程中产生的临时任务拆解、排错笔记或一次性执行计划若长期滞留在代码仓工作树中，会随代码演进而迅速过时，反向误导后续 Agent，形成 **Spec Decay（规范腐化）**：

- **长期 What（持久入库、受 `SPEC_LOCK` 管控）**：仅将长期有效的规范不变量、机器可读 Schema（`spec-lock/*.json`、`autodev/schemas/*.json`）及架构级防漂移约束保留在主干仓库中，并随 Spec-Bump 同步刷新。
- **临时 How（短暂存在、任务结束即清理）**：单次迭代的执行计划、临时排障草稿与工作项中间产物必须隔离在临时工作区或外部工单/PR 评论中，**禁止提交至代码仓主干工作树**，确保仓库内每一份留存文档均为当前生效的单一事实来源。
