# 支柱 3：架构开发顺序、14-Crate 依赖 DAG 与并发互斥调度模型

## 1. 背景与约束基线

本设计面向 `oahcom/AiMemoryBrain`（基线提交 `c4277bea9ea63f03f9bb1588f73ea55b390b2daf`）向 `oahcom/AiMemoryBrainArchitecture` 14-Crate 完整架构演进的自主开发（AutoDev）控制面。所有波次规划、并发调度与机械校验必须严格遵守以下既有工程红线：

1. **既有 `--locked` CI 零破坏**：`.github/workflows/build-and-test.yml` 在 `working-directory: AiMemoryBrain` 下执行 `cargo build --locked --lib`、`cargo build --locked --tests`、`cargo test --locked`，并对 `src/d_predicates.rs`、`tests/f1_scenario_clause_mapping.rs`、`Cargo.lock` 计算 SHA-256 证据摘要。
2. **治理门禁脚本零破坏**：`.github/workflows/governance-gate.yml` 运行 `AiMemoryBrain/scripts/governance_gate.py`，其硬性校验：
   - 脚本路径满足 `Path(__file__).resolve().parents[1].parent == GIT_ROOT`（即 `AiMemoryBrain/` 目录不可移动或更名）；
   - `AiMemoryBrain/governance/decisions/DEC-RD-2026-11-20-001.md` 在任意 PR 的 `base..head` 之间字节级不可变（G-04）；
   - `git diff --check` 零空白/补丁格式错误。
3. **单一真源与 Fail-Closed 校验**：本支柱的机器可读真源位于 `autodev/topology/wave_dag.json` 与 `autodev/topology/mutex_domains.json`，并由纯 Python 3.12 标准库脚本 `autodev/scripts/verify_wave_topology.py` 强制执行。任何未声明依赖、跨波次逆依赖、成环、未冻结依赖、写路径重叠或互斥域冲突均直接返回非零退出码拦截。

---

## 2. 从单 Crate 平滑迁移至 14-Crate Workspace 的演进策略

当前仓库中 `AiMemoryBrain/Cargo.toml` 定义单一包 `d_unicode_validator`（`edition = "2024"`、`rust-version = "1.85"`、精确锁死版本依赖及独立 `AiMemoryBrain/Cargo.lock`）。若直接将 `AiMemoryBrain/Cargo.toml` 改写为虚拟 `[workspace]` 或迁移 `src/`，会立即触发以下破坏：
- `working-directory: AiMemoryBrain` 下的 `cargo build --locked --lib` 失效；
- `sha256sum src/d_predicates.rs tests/f1_scenario_clause_mapping.rs Cargo.lock` 路径断裂或锁文件漂移；
- `governance_gate.py` 基线文件定位与 G-04 校验失败。

因此采用**三阶段双轨平滑演进策略**，将现有 `d_unicode_validator` 锚定为 Wave 0 成员：

### 阶段 A：仓库根虚拟 Workspace 并行接入（Wave 0 准入期）
- **保留 `AiMemoryBrain/` 原地不动**：不修改 `AiMemoryBrain/Cargo.toml`、`AiMemoryBrain/Cargo.lock`、`AiMemoryBrain/src/**`、`AiMemoryBrain/tests/**` 与 `AiMemoryBrain/governance/**`。
- **在仓库根目录引入独立 `Cargo.toml` + `crates/*`**：
  - 根 `Cargo.toml` 声明 `[workspace]`，`resolver = "2"`，初始 `members = ["crates/memory-domain", "crates/bmcp-protocol"]`，并在 `[workspace]` 中通过 `exclude = ["AiMemoryBrain"]` 显式隔离 `AiMemoryBrain/`，使 `AiMemoryBrain/Cargo.lock` 与根 `Cargo.lock` 在迁移早期互不干扰。
  - 新增独立 CI job（如 `workspace-build-and-test`）在仓库根执行 `cargo test --workspace --locked`，而既有 `build-and-test.yml` 继续在 `AiMemoryBrain/` 目录以原命令零改动运行。
- **`d_unicode_validator` 挂接方式**：在 `wave_dag.json` 中以 `role: "legacy_anchor"` 归入 Wave 0（依赖 `[]`），其 D-contract Unicode 15.1.0 规范化与 `receipt.rs` 证据能力通过稳定接口或只读协议契约对接 `inv-applied-attestation`。

### 阶段 B：逐波次成员注册与双锁受控演进（Wave 1 ~ Wave 4）
- 每完成一个 Wave 的 crate 开发与测试，由单一持有 `L2` 锁（`l2-workspace-cargo-lock`）的集成任务将新 crate 注册进根 `Cargo.toml` 的 `members` 列表，并同步更新根 `Cargo.lock`。
- `crates/` 下各 crate 统一继承根 `[workspace.package]`（`edition = "2024"`、`rust-version = "1.85"`、`license = "Apache-2.0"`）与 `[workspace.dependencies]`，避免传递依赖版本分叉。

### 阶段 C：统一 Workspace 收敛（Wave 4 完成后，可选治理审批）
- 当 14 个新 crate 在根 Workspace 全量绿灯且通过 BMCP 一致性套件后，如需将 `d_unicode_validator` 正式纳入根 Workspace `members`，须通过独立架构决策记录（新 `DEC-*` 文件，绝不修改 `DEC-RD-2026-11-20-001.md`）同步升级 `build-and-test.yml` 的工作目录与 `Cargo.lock` 摘要路径，确保单一原子提交内 `--locked` 与 `governance_gate.py` 同时绿灯。

---

## 3. 14-Crate + `d_unicode_validator` 分层 DAG 与波次门禁

全量依赖图满足严格分层约束：对任意单元 $u$ 及其直接依赖 $d \in \text{deps}(u)$，必然满足 $\text{wave}(d) < \text{wave}(u)$。因此同波次内任意两个 crate 之间不存在直接或传递依赖。

| Wave | 单元（Crate / Anchor） | 路径 | 直接内部依赖 | 并行组 | 最大安全并发 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Wave 0 | `d_unicode_validator` | `AiMemoryBrain` | `[]` | `wave0-foundation` | 3 |
| Wave 0 | `memory-domain` | `crates/memory-domain` | `[]` | `wave0-foundation` | 3 |
| Wave 0 | `bmcp-protocol` | `crates/bmcp-protocol` | `[]` | `wave0-foundation` | 3 |
| Wave 1 | `memory-authorization` | `crates/memory-authorization` | `memory-domain` | `wave1-subsystems` | 4 |
| Wave 1 | `memory-storage` | `crates/memory-storage` | `memory-domain` | `wave1-subsystems` | 4 |
| Wave 1 | `memory-event-store` | `crates/memory-event-store` | `memory-domain` | `wave1-subsystems` | 4 |
| Wave 1 | `memory-context` | `crates/memory-context` | `memory-domain` | `wave1-subsystems` | 4 |
| Wave 2 | `memory-store` | `crates/memory-store` | `memory-domain`, `memory-storage`, `memory-event-store` | `wave2-adapters` | 3 |
| Wave 2 | `memory-storage-sqlite` | `crates/memory-storage-sqlite` | `memory-authorization`, `memory-domain`, `memory-event-store`, `memory-storage` | `wave2-adapters` | 3 |
| Wave 2 | `agent-integration` | `crates/agent-integration` | `memory-context`, `memory-domain` | `wave2-adapters` | 3 |
| Wave 3 | `memory-event-store-sqlite` | `crates/memory-event-store-sqlite` | `memory-domain`, `memory-event-store`, `memory-storage-sqlite` | `wave3-engines` | 3 |
| Wave 3 | `memory-runtime` | `crates/memory-runtime` | `memory-authorization`, `memory-domain`, `memory-store` | `wave3-engines` | 3 |
| Wave 3 | `memory-compiler` | `crates/memory-compiler` | `memory-domain`, `memory-context`, `memory-event-store`, `memory-store` | `wave3-engines` | 3 |
| Wave 4 | `bmcp-server` | `crates/bmcp-server` | `bmcp-protocol`, `memory-domain`, `memory-storage-sqlite`, `memory-store` | `wave4-assembly` | 2 |
| Wave 4 | `brain-cli` | `crates/brain-cli` | 11 个内部 crate（Wave 0..3 非 BMCP 全集） | `wave4-assembly` | 2 |

注：`brain-cli` 的 11 个内部依赖为 `memory-domain`、`memory-authorization`、`memory-storage`、`memory-event-store`、`memory-context`、`memory-store`、`memory-storage-sqlite`、`agent-integration`、`memory-event-store-sqlite`、`memory-runtime`、`memory-compiler`。

### 3.1 各波次准入、并发单元、冻结产物与出口标准

#### Wave 0：基础契约与协议原语（Foundation Contracts & Protocol Primitives）
- **准入条件**：基线提交 `c4277be` 在 `build-and-test.yml` 与 `governance-gate.yml` 全绿；`DEC-RD-2026-11-20-001.md` 只读保护激活；`verify_wave_topology.py --check-dag` 退出码 0。
- **内部可并发单元**：`d_unicode_validator`（既有锚点维护/对齐）、`memory-domain`、`bmcp-protocol`（无共享写路径且不争抢同一 L3 锁时可 3 路并发）。
- **冻结产物**：`memory-domain` 核心领域类型/错误枚举/核心 Trait、`bmcp-protocol` 线协议信封与编解码契约、`d_unicode_validator` 既有 `--locked` 测试与 SHA-256 证据摘要。
- **出口标准**：Wave 0 全部单元测试与契约向量绿灯；公共 Trait 表面打标 `wave-0-api-freeze`；无遗留未合入的 L1 公共接口变更。

#### Wave 1：核心子系统与 Trait 边界（Core Subsystems & Trait Boundaries）
- **准入条件**：Wave 0 已冻结；`memory-domain` 上无活跃 L1 写锁。
- **内部可并发单元**：`memory-authorization`、`memory-storage`、`memory-event-store`、`memory-context`（理论 4 路并发；若同时修改 `inv-forget-fence` 则 `memory-storage` 与 `memory-event-store` 须串行）。
- **冻结产物**：权限与 `PermissionEpoch` 契约、存储与 MVCC 快照 Trait、事件日志与 `AppliedAttestation` Trait、上下文窗口与溯源图模型。
- **出口标准**：4 个子系统 crate 各自独立通过单元与契约测试；核心不变量 Trait 签名冻结；`verify_wave_topology.py --check-dag` 保持零违例。

#### Wave 2：组合存储、SQLite 后端与 Agent 集成（Composite Store, SQLite Backend & Agent Integration）
- **准入条件**：Wave 0 与 Wave 1 全部冻结；无活跃的跨存储/事件/权限 L3 锁冲突。
- **内部可并发单元**：`memory-store`、`memory-storage-sqlite`、`agent-integration`（理论 3 路并发；`agent-integration` 无 L3 冲突，可稳定与其余任一后端并行）。
- **冻结产物**：`memory-store` 事务读写/遗忘编排 API、`memory-storage-sqlite` 确定性 Schema/迁移与 MVCC 适配器、`agent-integration` 生命周期与上下文绑定钩子。
- **出口标准**：`memory-store` 与 `memory-storage-sqlite` 集成测试及 Forget Fence / MVCC ReadFence 测试向量全绿；Wave 2 API 冻结。

#### Wave 3：运行时、编译器与 SQLite 事件存储（Runtime, Compiler & SQLite Event Store）
- **准入条件**：Wave 0 ~ Wave 2 全部冻结；`memory-storage-sqlite` Schema 与 `memory-store` 公共 Trait 锁定。
- **内部可并发单元**：`memory-event-store-sqlite`、`memory-runtime`、`memory-compiler`（理论 3 路并发；若涉及 `inv-mvcc-read-fence` 或 `inv-forget-fence`，前两者串行，仍可与 `memory-compiler` 并行）。
- **冻结产物**：持久化 SQLite 事件重放与 `AppliedAttestation` 存证、运行时执行循环与 epoch/read-fence 协调器、确定性上下文编译与裁剪管线。
- **出口标准**：端到端重放、权限世代切换拦截与编译确定性测试全绿；Wave 3 API 冻结。

#### Wave 4：服务与 CLI 装配层（Service & CLI Assembly Tier）
- **准入条件**：Wave 0 ~ Wave 3 全部冻结；根 `Cargo.toml` / `Cargo.lock` 已在 L2 单写锁下完成统一同步。
- **内部可并发单元**：`bmcp-server` 与 `brain-cli`（2 路并发，二者无相互依赖，仅在触碰根 `Cargo.toml`/`Cargo.lock` 时串行）。
- **冻结产物**：通过 BMCP 一致性套件的 `bmcp-server` 二进制、装配全部 11 个核心内部 crate 的 `brain-cli` 二进制。
- **出口标准**：全 Workspace `cargo test --locked`、BMCP 一致性测试、`governance_gate.py` 与既有 `AiMemoryBrain` SHA-256 证据校验全部通过。

---

## 4. 三级互斥锁模型（3-Level Mutex Model）

仅靠 DAG 波次隔离不足以防止并行 Agent 产生语义撕裂或构建文件冲突。本系统采用三级递增粒度的互斥锁模型（定义于 `autodev/topology/mutex_domains.json`）：

### 4.1 Level 1：`L1_CRATE_PUBLIC_TRAIT`（Crate 公共 Trait / 契约写锁）
- **保护范围**：每个 crate 的 `Cargo.toml`、`src/lib.rs`、`src/traits/**`、`src/types/**`、`src/schema/**`、`src/codec/**`、`src/handler/**`（以及 `d_unicode_validator` 的 `d_predicates.rs`、`authority.rs`、`receipt.rs`）。
- **锁语义**：
  1. 同一 crate 的 L1 域同时只允许 1 个写者（`max_writers = 1`）。
  2. **下游级联阻断（Upstream Trait Mutation Rule）**：若任务 A 持有 crate $X$ 的 L1 写锁（通过路径命中或 `touches_public_trait = true`），则所有传递依赖 $X$ 的下游 crate $Y$（$X \in \text{deps}^+(Y)$）在任务 A 冻结前均禁止并发执行，防止下游基于过期 Trait 签名生成无效实现。

### 4.2 Level 2：`L2_GLOBAL_SHARED_FILE`（共享全局文件单写锁与只读硬锁）
- **保护范围**：
  - `l2-workspace-cargo-lock`：`Cargo.toml`、`Cargo.lock`、`AiMemoryBrain/Cargo.toml`、`AiMemoryBrain/Cargo.lock`（`max_writers = 1`）；
  - `l2-spec-lock-and-topology`：`SPEC_LOCK.json`、`AiMemoryBrain/SPEC_LOCK.json`、`autodev/topology/**`（`max_writers = 1`）；
  - `l2-ci-and-governance-scripts`：`.github/workflows/**`、`AiMemoryBrain/scripts/governance_gate.py`（`max_writers = 1`）；
  - `l2-immutable-governance-records`：`AiMemoryBrain/governance/decisions/DEC-RD-2026-11-20-001.md`（`read_only = true`，`max_writers = 0`，任意写任务直接 Fail-Closed 拒绝）。
- **工程实践**：各功能开发任务在独立 worktree 中严禁顺手改写根 `Cargo.toml` / `Cargo.lock`；由波次收敛阶段的单一 Integrator 任务独占 `l2-workspace-cargo-lock` 完成成员注册与锁文件更新。

### 4.3 Level 3：`L3_CROSS_CUTTING_INVARIANT`（横切不变量单主线锁）
横切不变量跨越多个 crate，若两个并发任务在不同 crate 中同时演进同一不变量的语义或状态机，即使文件路径完全不相交，合入后仍会导致系统级一致性破坏。因此强制单主线（`max_writers = 1`）：
- `inv-forget-fence`（**Forget Fence**）：覆盖 `memory-domain`、`memory-storage`、`memory-event-store`、`memory-store`、`memory-storage-sqlite`、`memory-event-store-sqlite`、`memory-runtime`、`bmcp-server`。
- `inv-permission-epoch`（**PermissionEpoch**）：覆盖 `memory-domain`、`memory-authorization`、`memory-storage-sqlite`、`memory-runtime`、`bmcp-server`。
- `inv-mvcc-read-fence`（**MVCC ReadFence**）：覆盖 `memory-domain`、`memory-storage`、`memory-store`、`memory-storage-sqlite`、`memory-event-store-sqlite`、`memory-runtime`。
- `inv-applied-attestation`（**AppliedAttestation**）：覆盖 `d_unicode_validator`、`memory-domain`、`bmcp-protocol`、`memory-event-store`、`memory-store`、`memory-event-store-sqlite`、`memory-compiler`、`bmcp-server`。

校验器支持规范 ID 与别名归一化（如 `ForgetFence` -> `inv-forget-fence`），并对未在 `mutex_domains.json` 注册的不变量标签执行 Fail-Closed 拒绝（`UNKNOWN_INVARIANT_TAG`），杜绝拼写误差绕过锁检。

---

## 5. 最大安全并发度计算与防冲突调度算法

### 5.1 最大安全并发度公式

设波次 $w$ 的 crate 集合为 $C_w$，当前待调度任务集合为 $T_w$。对于任意两个任务 $t_i, t_j \in T_w$，定义冲突边 $(t_i, t_j) \in E_{\text{conflict}}$ 当且仅当满足以下任一条件：
1. 依赖冲突：$\text{crate}(t_i)$ 与 $\text{crate}(t_j)$ 存在直接或传递依赖关系；
2. 写路径重叠：$\exists p_a \in \text{paths}(t_i), p_b \in \text{paths}(t_j)$ 使得 $\text{overlap}(p_a, p_b) = \text{true}$；
3. L1 冲突：$L1(t_i) \cap L1(t_j) \neq \emptyset$，或一方修改另一方的上游传递依赖公共 Trait；
4. L2 冲突：$L2(t_i) \cap L2(t_j) \neq \emptyset$；
5. L3 冲突：$L3(t_i) \cap L3(t_j) \neq \emptyset$。

则波次 $w$ 的**理论最大并发度**受限于该波次独立 crate 数：
$$P_{\max}^{\text{theory}}(w) = |C_w| \in \{3, 4, 3, 3, 2\}$$

在给定当前任务批次冲突图 $G_w = (T_w, E_{\text{conflict}})$ 下，**实际最大安全并发度**等于冲突图的最大独立集大小与波次上限的较小值：
$$P_{\max}^{\text{safe}}(w) = \min\Big(|C_w|,\ \alpha(G_w)\Big)$$

典型场景估算：
- **纯特性/实现阶段（无共享 L2 文件、无同一 L3 不变量争抢）**：Wave 0 为 3、Wave 1 为 4、Wave 2 为 3、Wave 3 为 3、Wave 4 为 2，全流程峰值并发度为 **4**（Wave 1）。
- **横切不变量演进阶段（例如全栈推进 `inv-forget-fence`）**：命中该 L3 锁的任务收缩为 1 路单主线，其余不触碰 `inv-forget-fence` 的同波次 crate（如 Wave 1 的 `memory-authorization` + `memory-context`，Wave 2 的 `agent-integration`，Wave 3 的 `memory-compiler`）仍可安全并发，总并发度保持在 2 ~ 3 路。
- **波次收口整合阶段（触碰根 `Cargo.toml`/`Cargo.lock`）**：命中 `l2-workspace-cargo-lock` 的集成任务严格收敛为 **1** 路。

### 5.2 确定性防冲突调度算法

调度器在每轮派发前执行以下 5 步确定性准入循环：

1. **静态拓扑预检（Fail-Closed）**：运行 `python3 autodev/scripts/verify_wave_topology.py --check-dag`。若退出码非 0，立即中止所有派发。
2. **波次就绪过滤（Dependency Freeze Gate）**：从待执行队列中筛出满足 $\forall d \in \text{deps}(\text{crate}(t)),\ d \in \text{FrozenCrates} \lor \text{wave}(d) \in \text{FrozenWaves}$ 的就绪任务集 $R$，并剔除任何触碰只读域（`read_only = true`）的非法任务。
3. **关键路径优先排序**：按 `(wave 升序, 下游扇出度 desc, 是否持有 L3/L2 锁 desc, task_id 升序)` 对 $R$ 排序，确保高扇出核心 crate（如 `memory-domain`、`memory-store`、`memory-storage-sqlite`）与单主线不变量优先推进，最小化尾延迟。
4. **贪心互斥装箱（Conflict-Free Batch Assembly）**：初始化空批次 $B = \emptyset$，维护已占用的 `paths`、`L1`、`L2`、`L3` 集合及波次计数。依次考察排序后的候选任务 $t \in R$：若 $B \cup \{t\}$ 不超过对应波次 `max_safe_concurrency` 且与 $B$ 中任务无任何路径/L1/L2/L3/依赖冲突，则加入 $B$；否则留待下一调度周期。
5. **机械终审放行**：将候选批次 $B$ 序列化为 `tasks.json`，执行 `python3 autodev/scripts/verify_wave_topology.py --check-concurrency tasks.json`。仅当退出码为 `0` 时，调度器才为 $B$ 中每个任务分配独立 git worktree 并启动并发执行。

---

## 6. 校验工具与自动化测试入口

```bash
# 1. 验证 14-Crate + d_unicode_validator DAG 无环、严格分层与互斥域完备性
python3 autodev/scripts/verify_wave_topology.py --check-dag

# 2. 验证一组拟并发任务是否允许安全并发（冲突时返回非 0 并精确报告冲突码）
python3 autodev/scripts/verify_wave_topology.py --check-concurrency <tasks.json>

# 3. 运行全量单元测试套件
python3 -m unittest discover -s autodev/tests -p 'test_verify_wave_topology.py' -v
```

---

## 7. 拒绝运行时分布式抢锁与并发 Worktree 运行态隔离规范

### 7.1 为何坚持静态路径互斥 + DAG 波次调度，明确拒绝运行时分布式抢锁
业界多 Agent 并发工程实践（如早期基于共享锁表、分布式文件租约或运行时乐观抢锁的多智能体集群）已反复暴露出严重退化教训：当多个 Agent 在运行期动态争抢共享代码/锁文件租约时，会出现**锁抖动（Lock Thrashing）、长尾持有阻塞、跨任务死锁与 rebase 重试风暴**，导致有效吞吐随并发度上升反而断崖式崩塌，甚至劣于单线程串行执行。

因此，本体系从架构上明确拒绝运行时分布式抢锁，坚持**派发前静态准入（Static Pre-Dispatch Admission）**：
- **零运行期争抢**：所有依赖冻结状态、写路径不相交性以及 L1/L2/L3 互斥域冲突，必须在任务启动前由 `verify_wave_topology.py --check-concurrency` 一次性静态裁决；未通过准入的任务直接留在队列等待下一批次，绝不进入运行期抢锁。
- **失败闭环且可复现**：静态准入把不确定性前移到毫秒级 JSON 校验，避免多 Agent 消耗大量 Token 后在合入或运行期因锁冲突作废。

### 7.2 每并发 Worktree 的独立运行态、端口与 SQLite 路径隔离
即便静态写路径完全不相交，并发 Agent 若共享同一宿主机的运行时临时目录、网络端口或 SQLite 文件，仍会触发隐蔽的测试偶发失败（Flaky Tests）与锁表（`SQLITE_BUSY`）。调度器为批次内每个并发任务强制注入独立运行态隔离边界：
1. **独立临时目录与构建隔离**：每个 worktree 绑定专属 `TMPDIR`（如 `/tmp/amb-wt-<task_id>/`）与独立测试夹具根目录，任务结束后由调度器自动回收，严禁读写全局 `/tmp` 固定文件名。
2. **端口零碰撞分配**：凡涉及 `bmcp-server` 或集成网络监听的测试，默认使用 `127.0.0.1:0`（OS 动态分配空闲端口）；确需显式端口时，由调度器按 worktree 槽位号 $k \in [0, 3]$ 分配互不相交的静态端口段（如 `39000 + 100*k` 至 `39099 + 100*k`）。
3. **SQLite 数据库与 WAL/SHM 路径隔离**：`memory-storage-sqlite` 与 `memory-event-store-sqlite` 的所有测试数据库文件（含 `-wal` / `-shm` 伴随文件）必须创建于任务专属 `TMPDIR` 或内存模式（`:memory:`），严禁指向仓库内共享路径或跨 worktree 复用同一 `.db` 文件。
