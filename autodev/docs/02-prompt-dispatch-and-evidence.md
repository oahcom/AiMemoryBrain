# 支柱 2：AI 全自动派单提示词与双盲交付证据契约（Prompt Dispatch & Evidence Contract）

> **适用范围**：`oahcom/AiMemoryBrain` 全自动研发流水线（AutoDev Pipeline）
> **契约版本**：`1.0.0`
> **关联产物**：
> - 模板：`autodev/prompts/{worker_crate_impl,worker_conformance_test,reviewer_cold_start,spec_bump_reconciler}.md`
> - 契约 Schema：`autodev/schemas/{dispatch_envelope,delivery_evidence}.schema.json`
> - Fail-Closed 校验器：`autodev/scripts/verify_dispatch_contract.py`
> - 单元测试：`autodev/tests/test_verify_dispatch_contract.py`

---

## 1. 为什么全自动 AI 编码必须采用“6 段封闭派单契约”而非自然语言任务单

在人工研发中，自然语言 Issue 依赖工程师的组织记忆、隐式边界感与实时沟通来填补语义空白。但在全自动 AI 编码场景下，自然语言任务单会系统性诱发五类工程失效：

1. **规范漂移（Spec Drift）**：模型在未绑定固定 40 位 `spec_sha` 时，会混用训练记忆、历史分支或草稿文档中的过时定义，导致实现与现行权威规范脱节。
2. **范围蔓延与越界修改（Scope Creep & Boundary Violation）**：自然语言描述的“顺手修一下”会诱使 AI 修改共享 `Cargo.toml`、`Cargo.lock`、跨 Crate 接口或治理决策文档，引发并发 Wave 的合并冲突与架构污染。
3. **上下文污染（Context Pollution）**：模型一旦读取了 `Draft`、`Superseded` 或 `Phase 2` 远期规划文档，便会将未冻结的未来特性或已废弃语义混入当前实现。
4. **自嗨式交付（Self-Congratulatory Hallucination）**：缺少强制证据契约时，AI 倾向于先写大段实现代码、再写迎合实现的弱测试，甚至在命令失败或未运行的情况下口头宣称“测试已通过”。
5. **单引擎盲区共振（Single-Engine Blind-Spot Resonance）**：如果由同一模型会话或透传了 Worker 推理链（CoT）的 Reviewer 审阅代码，Reviewer 会被 Worker 的合理化解释说服，重复相同假设而漏掉 P0/P1 缺陷。

为此，AutoDev 流水线废除自由格式自然语言派单，强制所有 AI 任务（实现、测试、冷启动审阅、规范升版对齐）统一通过 **“6 段封闭派单契约（6-Block Closed Dispatch Contract）”** 注入：

| 区块编号 | 规范区块标题 | 核心控制目标 | 机器校验锚点 |
| :--- | :--- | :--- | :--- |
| Block 1 | `## 1. 派单身份与规范锁（Dispatch Identity & Spec Lock）` | 冻结 40 位 `spec_sha`、`base_commit_sha`、`wave_id`、`task_id` 与目标 `clause_ids` | `dispatch_envelope.schema.json` + 正则 40 位 hex 校验 |
| Block 2 | `## 2. 上下文白名单与黑名单（Context Allowlist & Denylist）` | 声明唯一可读输入与严禁读取的污染源（Draft/Superseded/Phase 2） | Allowlist/Denylist 交叉污染 Fail-Closed 拦截 |
| Block 3 | `## 3. 独占写边界与跨文件互斥（Exclusive Write Boundary & Mutex）` | 声明最小权限 `allowed_write_globs`、Deny-Wins `forbidden_paths` 与跨任务互斥资源 | Glob 越界与不可变红线文件双重拦截 |
| Block 4 | `## 4. Contract-First 执行流水线（Contract-First Execution Pipeline）` | 强制“条款绑定失败测试 -> 最小实现 -> 真实命令验证 -> 证据产出”闭环 | `clause_verification` + `required_commands` 退出码校验 |
| Block 5 | `## 5. 歧义熔断与停机协议（Ambiguity Circuit Breaker & SPEC_GAP_REPORT）` | 遇规范矛盾或边界不可满足时立即停机，严禁猜测并输出结构化缺口报告 | `verdict == "SPEC_GAP_REPORT"` 必填 `spec_gap_report` |
| Block 6 | `## 6. 交付证据契约与禁止事项（Delivery Evidence Contract & Hard Prohibitions）` | 强制输出符合 `delivery_evidence.schema.json` 的机器证据并列出硬性红线 | `verify_dispatch_contract.py` 全量 Fail-Closed 校验 |

所有 4 份 Prompt 模板均通过 `{{VAR_NAME}}` 占位符由调度器渲染，并在模板头部显式声明 `<!-- TEMPLATE_VARS: ... -->`，确保 `verify_dispatch_contract.py --self-check-templates` 能静态检测模板缺失、区块漂移、未声明变量及未使用的死变量。

---

## 2. 输入上下文白名单 / 黑名单机制（防上下文污染）

AI 编程最隐蔽的缺陷来源不是语法错误，而是**读错了规范版本**。派单信封通过双向集合强制收敛上下文：

### 2.1 白名单（`context_allowlist`）——最小充分原则
调度器仅允许向 Worker/Reviewer 暴露以下四类受控输入：
- 绑定在 `spec_sha` 上的权威规范文档片段及精确 `clause_ids` 条款正文；
- 当前 Crate 的既有契约接口定义与目标源码文件；
- 派单信封中明确列出的前置依赖 Schema / Fixture；
- （仅限 `reviewer_cold_start`）待审 `git diff` 与由调度器独立采集的真实 `command_results`。

### 2.2 黑名单（`context_denylist`）——污染源硬隔离
以下路径与语义类别默认进入全局黑名单，**任何 Allowlist 项一旦命中 Denylist 模式，校验器直接 Fail-Closed 拒绝派单**：
- **草稿与提案**：`**/draft/**`、`**/*draft*`、`**/rfc/**`、`**/wip/**`
- **已废弃/被替代文档**：`**/superseded/**`、`**/deprecated/**`、`**/archive/**`、`**/*superseded*`
- **远期阶段文档**：`**/phase2/**`、`**/phase-2/**`、`**/phase_2/**`、`**/roadmap/**`、`**/future/**`
- **跨仓库污染源**：`/home/ubuntu/AiMemoryBrainArchitecture` 或任何指向外部架构仓的相对穿越路径（`..`）
- **历史会话推理残留**：过往 Worker 的对话日志、CoT 推理摘要、未经验证的 PR 评论草稿

### 2.3 跨波次 / 跨任务强制硬上下文重置（Hard Context Reset）
全自动流水线严禁通过超长多任务会话“续命”——随着上下文窗口膨胀，历史任务的中间试错、旧分支假设与已淘汰草稿会持续污染新波次决策。因此强制执行**硬上下文重置原则**：
- 每跨越一个 `wave_id` 或 `task_id` 边界，调度器必须启动全新冷启动会话（清空全部历史对话与隐式记忆）；
- 跨任务状态传递**唯一合法载体**为结构化交接信封（`dispatch_envelope.json` + 上游冻结的 `delivery_evidence.json` 与 40 位 `base_commit_sha` / `spec_sha`）；
- 任何需要依赖“刚才聊过的上下文”才能理解的任务单，均视为契约不完整，禁止派发。

---

## 3. 独占写边界与跨文件互斥声明

多 Worker 并发推进不同 Wave / 子任务时，必须将写权限收缩到“最小独占集合”，避免静默覆盖与合并地狱。

### 3.1 Deny-Wins 路径裁决规则
1. **路径归一化与穿越拦截**：所有 `allowed_write_globs`、`forbidden_paths`、`changed_files` 均必须是仓库内相对路径；任何以 `/` 开头或包含 `..` 路径段的条目直接判违规。
2. **不可变系统红线（Built-in Immutable Redlines）**：无论派单信封如何声明，校验器始终强制拦截以下高危路径的写入：
   - `governance/decisions/DEC-RD-2026-11-20-001.md`
   - `Cargo.toml`
   - `Cargo.lock`
   - 任何包含 `AiMemoryBrainArchitecture` 的路径
3. **交集拦截**：
   - 派单准入阶段（`--validate-envelope`）：若 `allowed_write_globs` 中任意模式命中 `forbidden_paths` 或内置红线，直接拒绝派单。
   - 交付验收阶段（`--validate-evidence --envelope`）：`delivery_evidence.changed_files` 中的每一个文件，必须**同时满足**“命中至少一个 `allowed_write_globs`”且“不命中任何 `forbidden_paths` 或内置红线”。
4. **只读角色零写权限**：`reviewer_cold_start` 角色强制要求 `allowed_write_globs == []` 且 `changed_files == []`。

### 3.2 跨文件互斥（`mutex_resources`）
调度器在同一次 `wave_id` 并发派单前，除校验两份信封的 `allowed_write_globs` 互不相交外，还对 `mutex_resources`（如公共 trait 定义、共享测试 fixture 目录、schema 注册表）执行互斥锁检查：同一资源在同一时间窗口内只允许一个活跃 Worker 持有写锁，并在独立 `git worktree` 中隔离执行。

### 3.3 Anti-Reward-Hacking：验收测试物理隔离
为防止实现 Worker 通过篡改验收基线、放宽契约测试或改写 API 快照来“刷绿灯（Reward Hacking）”，系统对只读验收基线路径实施物理写隔离：
- **只读验收基线路径集合**：`spec-lock/**`、`tests/contracts/**`、`tests/snapshots/public-api.txt`；
- **默认 Fail-Closed 拦截**：`worker_crate_impl` 角色在任何情况下均禁止修改上述路径，一旦出现在 `allowed_write_globs` 或 `changed_files` 中，校验器立即触发 `ANTI_REWARD_HACKING_VIOLATION` 阻断；
- **唯一受控豁免**：仅当派单信封显式声明 `allow_contract_test_edit: true` **且** `role` 为 `worker_conformance_test` 或 `spec_bump_reconciler` 时，才允许在对应白名单内更新验收基线。

---

## 4. Contract-First 反自嗨机制

为杜绝“先写实现再补水测试”的自嗨行为，所有代码与测试类 Worker 必须遵循四阶段 Contract-First 流水线：

```mermaid
flowchart LR
    A["1. 规范锁与条款绑定\n(SPEC_LOCK + clause_ids)"] --> B["2. 先行失败测试\n(Red Baseline)"]
    B --> C["3. 最小边界内实现\n(Minimal Impl in Globs)"]
    C --> D["4. 真实命令验证\n(Exit Code == 0)"]
    D --> E["5. 机器证据输出\n(delivery_evidence.json)"]
    A -. "发现规范冲突/缺口" .-> F["歧义熔断\nSPEC_GAP_REPORT"]
    B -. "依赖越界/契约矛盾" .-> F
```

1. **阶段 1（红灯锚定）**：针对 `clause_ids` 中的每一条规范条款，先定位或编写对应的 Conformance / Unit Test，并确认在实现前测试处于明确失败（Red）或缺失状态。
2. **阶段 2（最小实现）**：仅在 `allowed_write_globs` 内编写满足条款的最小代码；禁止顺手重构无关模块、禁止擅自新增未在条款中声明的 Public API（任何公开 API 变更必须在 `public_api_changes` 中逐项登记并绑定 `clause_id`）。
3. **阶段 3（真实命令验证）**：逐条执行 `required_commands`，完整记录 `command`、`exit_code`、`duration_ms` 与输出摘要哈希 `stdout_sha256`。
4. **阶段 4（证据硬约束）**：
   - 只要 `command_results` 中存在任意 `exit_code != 0`，校验器严禁 `verdict == "PASS"`；
   - 若存在任意 `clause_id` 未在 `clause_verification` 中标记为 `SATISFIED` 或缺少 `test_refs`，校验器严禁 `verdict == "PASS"`；
   - 严禁通过跳过测试、注释断言、放宽编译器 lint 或伪造退出码来换取绿灯。

---

## 5. 歧义熔断机制（`SPEC_GAP_REPORT`）

在全自动流水线中，“宁可明确停机，绝不私自脑补”是最高稳定性原则。当 Worker 或 Reconciler 遇到以下任一情况时，**必须立即触发歧义熔断**：

- **条款互搏**：同一 `spec_sha` 下两条条款对同一输入/错误码/状态转移给出互斥要求；
- **语义留白**：边界条件（如空输入、超时、并发竞争、溢出、序列化兼容）在规范中未定义且直接影响 Public API 或持久化格式；
- **写边界不可解**：完成目标条款在技术上必须修改 `forbidden_paths`（例如必须升级 `Cargo.toml` 依赖或改动跨 Crate 核心 trait）；
- **上游契约缺失**：依赖的前置条款或类型在 `base_commit_sha` 中尚未落地。

**熔断后的强制动作**：
1. 立即停止修改代码（若已产生未提交改动则回滚至干净状态，`changed_files` 置空或仅保留只读诊断）；
2. 将 `delivery_evidence.verdict` 设为 `"SPEC_GAP_REPORT"`；
3. 填充结构化 `spec_gap_report` 字段（`gap_id`、`conflicting_clauses`、`summary`、`blocking_reason`、`proposed_resolutions`）；
4. 交由上游编排器暂停该任务分支，路由至架构仲裁或 `spec_bump_reconciler` 流程，绝不带病合入。

---

## 6. 双盲独立冷启动 Reviewer 隔离与双引擎交叉协同策略

### 6.1 双盲独立冷启动隔离（Double-Blind Cold-Start Isolation）
审阅环节极易受到锚定效应（Anchoring Bias）影响。AutoDev 强制 `reviewer_cold_start` 满足以下隔离契约：

- **禁止透传（Hard Strip）**：调度器在构造 Reviewer 上下文时，严禁传入 Worker 的思考过程（CoT）、自我总结、辩护词、历史聊天记录或开发日志；派单信封中必须显式置 `double_blind.enabled = true` 且 `double_blind.strip_worker_reasoning = true`。
- **最小审阅输入集**：Reviewer 仅接收四类客观事实：
  1. `SPEC_LOCK`（40 位 `spec_sha` 及规范原文）；
  2. 目标 `clause_ids` 与写边界声明（`allowed_write_globs` / `forbidden_paths`）；
  3. 原始 `git diff`（绑定精确 40 位 `commit_sha`）；
  4. 由调度器独立执行并采集的真实 `command_results`（含原始退出码与日志摘要）。
- **结论硬约束**：只要 `review_findings` 中存在任意 `P0` 或 `P1` 级缺陷，校验器强制拦截 `verdict == "PASS"`，要求必须输出 `FAIL`（或因规范缺陷输出 `SPEC_GAP_REPORT`）。

### 6.2 双引擎交叉协同防跑偏策略（Dual-Engine Cross-Collaboration）
单一模型引擎独立完成“设计 -> 编码 -> 写测试 -> 审阅”全流程时，会出现系统性偏差（例如过度防御性样板代码、对同一类边界条件的集体忽视、或测试与实现共享同一错误心智模型）。因此流水线引入**异构双引擎交叉制衡**：

| 流水线角色 | 推荐引擎分配策略 | 防跑偏机制 |
| :--- | :--- | :--- |
| `worker_crate_impl`（实现） | Engine A（如 ChatGPT / Codex）或 Engine B（如 Gemini） | 仅能看见 `SPEC_LOCK` 与白名单源码，受 `allowed_write_globs` 硬约束 |
| `worker_conformance_test`（一致性测试） | **优先分配与实现异构的另一引擎** | 直接依据 `SPEC_LOCK` + `clause_ids` 编写黑盒/契约测试，打破“实现者自测盲区” |
| `reviewer_cold_start`（双盲冷启动审阅） | **强制与实现引擎异构**（必要时双引擎交叉各 1 轮） | 零推理链透传，仅凭规范与 diff 独立审计；须连续达成 `0 P0 / 0 P1` 方可放行 |
| `spec_bump_reconciler`（规范升版对齐） | 主引擎产出差异矩阵 + 异构引擎冷启动复核 | 对比 `old_spec_sha -> new_spec_sha` 精确拆解受影响条款与回归面，杜绝静默破坏 |

---

## 7. 机器契约与校验器落地说明

### 7.1 核心文件职责映射
- **`autodev/schemas/dispatch_envelope.schema.json`**：定义调度器下发给任意角色的派单信封标准结构（40 位 `spec_sha`、`base_commit_sha`、`wave_id`、`clause_ids`、`context_allowlist`、`context_denylist`、`allowed_write_globs`、`forbidden_paths`、`required_commands`、`double_blind` 等）。
- **`autodev/schemas/delivery_evidence.schema.json`**：定义角色完成任务后返回的交付证据标准结构（`spec_sha`、`commit_sha`、`clause_ids`、`changed_files`、`command_results`、`public_api_changes`、`clause_verification`、`verdict`、`spec_gap_report`、`review_findings` 等）。
- **`autodev/scripts/evidence_provenance.py`**：纯标准库叶节点，集中处理规范化 JSON、digest/HMAC、worktree 完整性、Execute→Sign 安全交接、verdict 因果重算与 envelope 绑定；不导入任何仓库内部模块。
- **`autodev/scripts/verify_dispatch_contract.py`**：小型门面，保留契约策略、校验编排、CLI 与原公共 API/re-export；同目录模块通过脚本文件自身的解析路径加载，兼容 `python3 -I`。
  - `python3 autodev/scripts/verify_dispatch_contract.py --self-check-templates`
  - `python3 autodev/scripts/verify_dispatch_contract.py --validate-envelope <envelope.json>`
  - `python3 autodev/scripts/verify_dispatch_contract.py --validate-evidence <evidence.json> [--envelope <envelope.json>]`

### 7.2 典型拦截场景（Fail-Closed 门禁）
1. **模板漂移**：4 份 Prompt 模板缺少任意 6 大契约区块、变量声明与正文 `{{VAR}}` 不一致、或冷启动模板缺失双盲隔离要求 -> 退出码非 0。
2. **规范锁缺失或伪造**：`spec_sha` 缺失、长度非 40 位或含非法字符；`clause_ids` 为空 -> 退出码非 0。
3. **写边界越界**：派单信封 `allowed_write_globs` 触碰 `forbidden_paths` / 内置不可变文件；或交付证据 `changed_files` 超出 `allowed_write_globs`、包含 `..` 路径穿越、或修改禁止路径 -> 退出码非 0。
4. **伪造绿灯**：`command_results` 中任意命令 `exit_code != 0`，或缺失必需命令，或存在未满足条款 / `P0`/`P1` 审阅缺陷，却宣称 `verdict: "PASS"` -> 退出码非 0。
5. **上下文污染**：`context_allowlist` 命中 `context_denylist` 或包含 `draft` / `superseded` / `phase2` 路径 -> 退出码非 0。


## 8. HMAC Key Custody and Two-Phase Trusted Runner Boundary

The evidence HMAC key is a custody-only secret. It MUST be held exclusively by a trusted orchestrator / CI signing context and MUST never be present in an execution-stage process, worker sandbox, required-command process, prompt context, or worker-controlled environment. **Execution and signing MUST run in two distinct OS processes, and the execution process MUST exit completely before the signing process is started.** CI implementations MUST use separate steps with a fresh process environment (preferably separate isolated containers/jobs when worker-controlled code can affect the runner).

### 8.1 Phase A — keyless execution (`--phase execute`)

`collect_delivery_evidence.py --phase execute` (the default phase) MUST run with no `AUTODEV_EVIDENCE_HMAC*` variable and no configured `--hmac-key-env` variable in either `os.environ` or Linux `/proc/self/environ`. It checks both sources before starting **any** subprocess, including Git metadata commands. If any signing-key variable is detected, it MUST stop with `HMAC_KEY_IN_EXECUTION_PROCESS_FORBIDDEN`. It then validates the envelope, executes only allowlisted required commands with `shell=False`, and binds the report to the resolved Git commit, tree and changed-file list. Its output is an unsigned intermediate report with `collector_mode: "unsealed_execution"`; this report is not trusted evidence and MUST NOT be accepted as a signed Trusted Runner result.

The dispatch envelope input and intermediate report MUST both be outside the worker checkout; the intermediate report MUST be stored in an orchestrator-owned, worker-unwritable artifact location and transferred immutably to Phase B. It MUST NOT be written into the worker-controlled checkout/worktree or any directory that required commands can modify. The signing job/step must terminate all execution-stage descendants before starting the signer; use a separate isolated container/job when the runner cannot guarantee descendant cleanup or same-UID process isolation.

Example (run with all signing-key variables removed from the step environment and an orchestrator-owned output path):

```sh
PYTHONDONTWRITEBYTECODE=1 python3 autodev/scripts/collect_delivery_evidence.py \
  --phase execute --repo-root . --base-sha "$BASE_SHA" --head-sha "$HEAD_SHA" \
  --envelope "$TRUSTED_ARTIFACT_DIR/dispatch_envelope.json" --output "$TRUSTED_ARTIFACT_DIR/execution_report.json"
```

### 8.2 Phase B — isolated signing (`--phase sign`)

Only after Phase A has exited, the trusted orchestrator starts a new OS process with the signing key injected. `--phase sign` MUST receive `--envelope` and exactly one handoff source: `--input -` (stdin/anonymous pipe), `--input-fd N` (`N >= 3`, regular file or FIFO), or `--input <path>`. File input is opened with `O_NOFOLLOW`, must be a regular file outside the repository, owned by the current user, and not group/world writable. The signer validates task/unit identity, canonical `envelope_sha256`, every required command and its allowlist status, `worktree_integrity`, and recomputes the verdict from command exit codes plus clause statuses; any declared/recomputed verdict mismatch fails with `VERDICT_MISMATCH`. It then computes the canonical `evidence_digest` and emits `evidence_mac` using HMAC-SHA256. The signer MUST NOT start any subprocess or execute any worker-supplied command; it performs only envelope/report file I/O, in-memory validation/serialization and HMAC computation. Execute supports `--output -` to stream JSON to stdout; path output is outside the checkout, created/replaced atomically with `O_NOFOLLOW` protections and mode `0600`. Signer output is a protected external file (not stdout). Missing key is Fail-Closed by default. `--allow-unsigned` is permitted only for isolated tests/development and produces `unsealed_execution`, never `trusted_runner` evidence.

```sh
# A separate CI step / fresh process, after the execution step has fully exited.
PYTHONDONTWRITEBYTECODE=1 python3 autodev/scripts/collect_delivery_evidence.py \
  --phase sign --input "$TRUSTED_ARTIFACT_DIR/execution_report.json" \
  --envelope "$TRUSTED_ARTIFACT_DIR/dispatch_envelope.json" --output "$TRUSTED_ARTIFACT_DIR/delivery_evidence.json"
```

The signed evidence is then checked by `verify_dispatch_contract.py` with the same HMAC key available only to the trusted verification/orchestration context. The signer process must not be the parent of any worker command. In particular, never combine execution and signing in one long-lived collector process: deleting a key from a child environment does not erase it from the collector's `/proc/$PPID/environ` image.

### 8.3 Command execution boundary

Required commands use one shared `validate_command_string()` policy and one `validate_repo_relative_path()` path checker. `cargo` is limited to `test`, `check`, `clippy`, `fmt`, `metadata`, `tree`, and `verify-project`; `fmt` requires `--check`, manifest/target paths must remain repository-relative, and config/unstable/no-run/list switches are denied. `python3 -m unittest discover` start/top-level directories must be repository-relative and help-only execution is denied; only exact validation scripts are otherwise allowed. `pytest` rejects plugin/configuration injection, collection/setup-only/help switches, and non-repository positional/ignore paths. `git` rejects `-C`, namespace/help/version, `diff --no-index`, and absolute/traversal pathspecs. Shell metacharacters and the enumerated forbidden option families are rejected before execution.


## 9. Default-deny evidence consumption and immutable worktree binding

Evidence consumers accept only `collector_mode: "trusted_runner"` with a valid HMAC-SHA256 by default; `--require-provenance-mac` remains a compatibility flag. Offline drafts require an explicit consumer-side `--allow-unsigned-local` (or API `allow_unsigned_local=True`) and are limited to `manual`, `local_draft`, or `unsigned_*` modes. `unsealed_execution` is always rejected, and a `trusted_runner` report always requires a valid HMAC even when the local-draft switch is present.

Phase A requires `git status --porcelain --untracked-files=all` to be empty and records `HEAD` plus `HEAD^{tree}` before execution. It repeats both checks after all required commands and fails with `WORKTREE_MUTATED_DURING_EXECUTION` if any tracked/untracked change or commit/tree drift occurred. `git_binding.head_sha` / `git_binding.tree_sha`, `worktree_integrity`, and `envelope_sha256` are included in the canonical digest and HMAC. The signer and consumer require the pre/post worktree SHAs to equal that immutable Git binding and verify the exact dispatch envelope. `evidence_provenance.py` is protected automatically by the `autodev/scripts/` entry in `control_plane_prefixes`. Store the intermediate report outside the checkout. `cargo fmt` is permitted only with `--check`; pytest plugin/configuration injection flags are denied.
