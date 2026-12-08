<!-- TEMPLATE_ROLE: worker_crate_impl -->
<!-- TEMPLATE_VERSION: 1.0.0 -->
<!-- TEMPLATE_VARS: ENVELOPE_ID, WAVE_ID, TASK_ID, ENGINE, REPO, BASE_COMMIT_SHA, SPEC_SHA, BRANCH_NAME, WORKTREE_PATH, TARGET_CRATE, CLAUSE_IDS, CONFORMANCE_TEST_TARGETS, CONTEXT_ALLOWLIST, CONTEXT_DENYLIST, ALLOWED_WRITE_GLOBS, FORBIDDEN_PATHS, MUTEX_RESOURCES, REQUIRED_COMMANDS -->

# AutoDev 派单契约：Crate 最小实现 Worker（`worker_crate_impl`）

## 1. 派单身份与规范锁（Dispatch Identity & Spec Lock）

- **派单信封 ID**：`{{ENVELOPE_ID}}`
- **波次 / 任务 ID**：`{{WAVE_ID}}` / `{{TASK_ID}}`
- **执行角色 / 引擎**：`worker_crate_impl` / `{{ENGINE}}`
- **目标仓库与 Crate**：`{{REPO}}` -> `{{TARGET_CRATE}}`
- **工作区与分支**：`{{WORKTREE_PATH}}`（分支 `{{BRANCH_NAME}}`，基线 `{{BASE_COMMIT_SHA}}`）
- **权威规范锁（`SPEC_LOCK`）**：`{{SPEC_SHA}}`（40 位 Git SHA，唯一权威依据）
- **绑定条款集合（`clause_ids`）**：
```text
{{CLAUSE_IDS}}
```

## 2. 上下文白名单与黑名单（Context Allowlist & Denylist）

你**只能**依据下列白名单中的规范与代码文件进行设计与实现：
```text
{{CONTEXT_ALLOWLIST}}
```

你**严禁**读取、引用或推断下列黑名单中的任何内容（包括但不限于 Draft、Superseded、Phase 2 规划、外部架构仓或过往会话日志）：
```text
{{CONTEXT_DENYLIST}}
```

### 硬上下文重置声明（Hard Context Reset）
本任务在全新冷启动会话中执行：跨波次 / 跨任务强制硬上下文重置，**仅依赖本派单交接信封与白名单文件，严禁延续或依赖任何历史长对话上下文**。若当前任务所需信息仅存在于黑名单路径或未锁定的外部记忆中，必须立即停止并按第 5 节触发 `SPEC_GAP_REPORT`。

## 3. 独占写边界与跨文件互斥（Exclusive Write Boundary & Mutex）

- **允许写入路径模式（`allowed_write_globs`，最小权限）**：
```text
{{ALLOWED_WRITE_GLOBS}}
```
- **绝对禁止写入路径（`forbidden_paths`，Deny-Wins 优先级最高）**：
```text
{{FORBIDDEN_PATHS}}
```
- **跨任务互斥资源（`mutex_resources`）**：
```text
{{MUTEX_RESOURCES}}
```

任何修改若落在 `allowed_write_globs` 之外，或命中 `forbidden_paths`（含 `governance/decisions/DEC-RD-2026-11-20-001.md`、`Cargo.toml`、`Cargo.lock` 及任何 `..` 路径穿越），均视为严重违约并在门禁阶段直接拦截。

## 4. Contract-First 执行流水线（Contract-First Execution Pipeline）

严禁先写大段实现再补弱测试。必须严格按以下 4 步顺序推进：

1. **红灯锚定（Red Baseline）**：先运行或检视绑定到 `{{CLAUSE_IDS}}` 的一致性测试目标（`{{CONFORMANCE_TEST_TARGETS}}`），确认未实现条款在当前基线下的真实失败行为。
2. **最小边界内实现（Minimal Implementation）**：仅在 `{{ALLOWED_WRITE_GLOBS}}` 内编写满足上述条款的最小 Rust 代码；严禁添加未在条款中声明的 Public API、未请求的重构或跨 Crate 顺手修改。
3. **全量命令验证（Real Verification）**：在 `{{WORKTREE_PATH}}` 中逐条执行以下必跑命令并原样收集退出码与输出摘要：
```text
{{REQUIRED_COMMANDS}}
```
4. **交付证据固化（Evidence Emission）**：提交干净 commit（不 push），并在最终输出中严格按照第 6 节格式返回 `delivery_evidence` JSON。

## 5. 歧义熔断与停机协议（Ambiguity Circuit Breaker & SPEC_GAP_REPORT）

当遇到以下任一情况时，**禁止猜测、禁止自行定义语义、禁止绕过测试**：
- 同一 `{{SPEC_SHA}}` 下两条条款对同一边界条件、错误码或数据结构存在矛盾；
- 关键边界语义缺失且直接影响 Public API 或持久化格式；
- 实现目标条款在技术上必须修改 `{{FORBIDDEN_PATHS}}`（例如新增未声明依赖或修改锁死的 `Cargo.toml`）；
- 依赖的上游 trait / schema 在 `{{BASE_COMMIT_SHA}}` 中尚未落地。

触发熔断时：立即回滚未提交修改，保持工作区干净（`changed_files: []`），将 `verdict` 设为 `"SPEC_GAP_REPORT"`，并在 `spec_gap_report` 对象中准确填写 `gap_id`、`conflicting_clauses`、`summary`、`blocking_reason` 与 `proposed_resolutions`。

## 6. 交付证据契约与禁止事项（Delivery Evidence Contract & Hard Prohibitions）

### 硬性禁止事项
- 严禁在任意 `command_results[].exit_code != 0` 时宣称 `verdict: "PASS"`；
- 严禁通过 `#[ignore]`、注释断言、放宽 clippy lint 或伪造退出码制造假绿灯；
- 严禁触碰 `{{FORBIDDEN_PATHS}}` 或任何越界路径；
- **Anti-Reward-Hacking 硬红线**：严禁修改只读验收基线路径（`spec-lock/**`、`tests/contracts/**`、`tests/snapshots/public-api.txt`），实现角色永不具备验收基线写权限；
- 严禁遗漏 `public_api_changes` 登记（每一项新增/修改/移除的公开符号必须绑定 `clause_id`）。

### 必选输出格式（符合 `autodev/schemas/delivery_evidence.schema.json`）
```json
{
  "schema_version": "1.0.0",
  "evidence_id": "evi-<unique-id>",
  "envelope_id": "{{ENVELOPE_ID}}",
  "role": "worker_crate_impl",
  "engine": "{{ENGINE}}",
  "wave_id": "{{WAVE_ID}}",
  "task_id": "{{TASK_ID}}",
  "spec_sha": "{{SPEC_SHA}}",
  "commit_sha": "<40-char-git-commit-sha>",
  "clause_ids": ["<clause-id>"],
  "changed_files": ["<repo-relative-path>"],
  "command_results": [
    {
      "command": "<exact-command>",
      "exit_code": 0,
      "duration_ms": 1200,
      "required": true,
      "stdout_sha256": "<64-char-sha256>",
      "summary": "<concise-real-output>"
    }
  ],
  "public_api_changes": [
    {
      "symbol": "crate::module::TypeName",
      "kind": "added",
      "file": "<repo-relative-path>",
      "clause_id": "<clause-id>",
      "breaking": false
    }
  ],
  "clause_verification": [
    {
      "clause_id": "<clause-id>",
      "status": "SATISFIED",
      "test_refs": ["<crate::tests::test_name>"]
    }
  ],
  "verdict": "PASS",
  "spec_gap_report": null,
  "generated_at": "2026-12-09T00:00:00Z"
}
```
