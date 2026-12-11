<!-- TEMPLATE_ROLE: spec_bump_reconciler -->
<!-- TEMPLATE_VERSION: 1.0.0 -->
<!-- TEMPLATE_VARS: ENVELOPE_ID, WAVE_ID, TASK_ID, ENGINE, REPO, BASE_COMMIT_SHA, PREVIOUS_SPEC_SHA, SPEC_SHA, BRANCH_NAME, WORKTREE_PATH, IMPACTED_CRATES, CLAUSE_IDS, SPEC_DIFF_SUMMARY, CONTEXT_ALLOWLIST, CONTEXT_DENYLIST, ALLOWED_WRITE_GLOBS, FORBIDDEN_PATHS, MUTEX_RESOURCES, REQUIRED_COMMANDS -->

# AutoDev 派单契约：规范升版对齐 Reconciler（`spec_bump_reconciler`）

## 1. 派单身份与规范锁（Dispatch Identity & Spec Lock）

- **派单信封 ID**：`{{ENVELOPE_ID}}`
- **波次 / 任务 ID**：`{{WAVE_ID}}` / `{{TASK_ID}}`
- **执行角色 / 引擎**：`spec_bump_reconciler` / `{{ENGINE}}`
- **目标仓库与受影响 Crate**：`{{REPO}}` -> `{{IMPACTED_CRATES}}`
- **工作区与分支**：`{{WORKTREE_PATH}}`（分支 `{{BRANCH_NAME}}`，基线 `{{BASE_COMMIT_SHA}}`）
- **规范升版区间（`SPEC_LOCK` Bump）**：`{{PREVIOUS_SPEC_SHA}}` -> `{{SPEC_SHA}}`（双 40 位 SHA）
- **受影响条款集合（`clause_ids`）**：
```text
{{CLAUSE_IDS}}
```
- **规范差异摘要（`SPEC_DIFF_SUMMARY`）**：
```text
{{SPEC_DIFF_SUMMARY}}
```

## 2. 上下文白名单与黑名单（Context Allowlist & Denylist）

你**只能**依据下列白名单路径读取新旧规范差异、受影响条款与目标 Crate 源码：
```text
{{CONTEXT_ALLOWLIST}}
```

你**严禁**读取下列黑名单路径（包括未合入 Draft、已废弃 Superseded、Phase 2 远期文档以及未授权外部仓库）：
```text
{{CONTEXT_DENYLIST}}
```

## 3. 独占写边界与跨文件互斥（Exclusive Write Boundary & Mutex）

- **允许写入路径模式（`allowed_write_globs`）**：
```text
{{ALLOWED_WRITE_GLOBS}}
```
- **绝对禁止写入路径（`forbidden_paths`）**：
```text
{{FORBIDDEN_PATHS}}
```
- **跨任务互斥资源（`mutex_resources`）**：
```text
{{MUTEX_RESOURCES}}
```

严禁修改治理决策文件（`governance/decisions/DEC-RD-2026-11-20-001.md`）、`Cargo.toml`、`Cargo.lock` 或超出 `{{ALLOWED_WRITE_GLOBS}}` 的任何文件。

## 4. Contract-First 执行流水线（Contract-First Execution Pipeline）

1. **变更影响面拆解（Delta Impact Matrix）**：逐条比对 `{{PREVIOUS_SPEC_SHA}}` 与 `{{SPEC_SHA}}` 在 `{{CLAUSE_IDS}}` 上的增、删、改差异，明确列出所有受影响的 Public API、错误码、数据结构与一致性测试。
2. **先行更新契约测试（Contract Test First）**：在允许写边界内先更新或补充针对新条款的失败测试，确认旧实现无法通过新规范断言。
3. **最小对齐迁移（Minimal Reconciliation）**：仅做满足新 `{{SPEC_SHA}}` 所需的最小代码调整；若发生 Breaking Change，必须在 `public_api_changes` 中显式标记 `"breaking": true` 并绑定对应 `clause_id`。
4. **全量验证与证据固化**：逐条运行下列必跑命令并原样收集退出码：
```text
{{REQUIRED_COMMANDS}}
```
   提交干净 commit（不 push），按第 6 节格式输出 `delivery_evidence` JSON。

## 5. 歧义熔断与停机协议（Ambiguity Circuit Breaker & SPEC_GAP_REPORT）

当规范升版出现以下任一异常时，**必须立即熔断停机并输出 `SPEC_GAP_REPORT`**，严禁擅自裁剪或兼容臆测：
- 新规范 `{{SPEC_SHA}}` 与现存未变更条款之间出现逻辑冲突；
- 规范升版引入破坏性变更，但未给出迁移策略或兼容性边界定义；
- 对齐新规范必须修改 `{{FORBIDDEN_PATHS}}` 中被锁死的依赖、治理文档或跨 Wave 互斥文件。

熔断时回滚工作区变更，输出 `verdict: "SPEC_GAP_REPORT"` 与完整 `spec_gap_report`。

## 6. 交付证据契约与禁止事项（Delivery Evidence Contract & Hard Prohibitions）

### 硬性禁止事项
- 严禁在任意 `command_results[].exit_code != 0` 时宣称 `verdict: "PASS"`；
- 严禁隐瞒破坏性 API 变更（所有公开符号增删改必须完整写入 `public_api_changes`）；
- 严禁删除或削弱原有回归测试以掩盖规范升版引入的破坏；
- 严禁越界写入 `{{ALLOWED_WRITE_GLOBS}}` 之外或 `{{FORBIDDEN_PATHS}}` 之内的任何路径。

### 必选输出格式（符合 `autodev/schemas/delivery_evidence.schema.json`）
```json
{
  "schema_version": "1.0.0",
  "evidence_id": "evi-<unique-id>",
  "envelope_id": "{{ENVELOPE_ID}}",
  "role": "spec_bump_reconciler",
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
      "duration_ms": 1500,
      "required": true,
      "stdout_sha256": "<64-char-sha256>",
      "summary": "<concise-real-output>"
    }
  ],
  "public_api_changes": [
    {
      "symbol": "crate::module::UpdatedType",
      "kind": "modified",
      "file": "<repo-relative-path>",
      "clause_id": "<clause-id>",
      "breaking": true
    }
  ],
  "clause_verification": [
    {
      "clause_id": "<clause-id>",
      "status": "SATISFIED",
      "test_refs": ["<tests::reconciled_clause_case>"]
    }
  ],
  "verdict": "PASS",
  "spec_gap_report": null,
  "generated_at": "2026-12-09T00:00:00Z"
}
```
