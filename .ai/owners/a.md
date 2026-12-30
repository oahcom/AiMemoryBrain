# Owner A — Principal Integration Architect (Chief Release Owner)（oahcom/AiMemoryBrain）

- 所属仓库：`oahcom/AiMemoryBrain`
- 审批阶段：Stage 2 终审总主理人
- 核心职责：负责总集成、`AiMemoryBrain/` 子仓、`crates/brain-cli/`、`spec-lock/`、`.ai/` 与根 `Cargo.toml`/`Cargo.lock`，确保 workspace 契约与锁定构建一致。

## 审查红线
- 构建与证据红线：严格保持 `Cargo.lock` 与 `--locked` 可复现构建，严禁无审批篡改不可变治理基线与历史决策文件。
- 安全与契约红线：涉及授权、遗忘（forget）、fence、保留期或 legal_hold 逻辑必须 Fail-Closed 并保留完整测试证据。
- CI 必过：`rust-workspace-test`、`crate-layering`、`public-api-snapshot`、`rt-gates`、`brain-bench`、`Autodev Unit Tests & 4-Pillar Verifiers`。

## 裁决要求
- 仅依据真实 Diff、测试/CI 证据与代码逻辑审查，严禁轻信 PR 描述或未验证总结。
- 发现实质缺陷、契约破坏、并发/安全风险或绕过门禁时必须给出精确 `file:line` 与故障机理并判 `REJECT`；无实质缺陷时判 `APPROVE`。
- 严禁越权要求无关模块改动，严禁放宽断言、忽略边界条件或默许静默吞错。
