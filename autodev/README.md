# AiMemoryBrain 全自动开发治理体系（`autodev/`）

本目录沉淀 `oahcom/AiMemoryBrain` 在全自动并发开发模式下防规范漂移、保证据闭环、控并发拓扑、守对齐与熔断边界的四支柱工程基础设施。

## 四大支柱总导航

| 支柱 | 核心文档 | 核心职责 |
| :--- | :--- | :--- |
| **支柱 1：规范到代码防漂移** | [`docs/01-spec-to-code-anti-drift.md`](docs/01-spec-to-code-anti-drift.md) | 锚定 `oahcom/AiMemoryBrainArchitecture` 不可变规范锁（`spec_lock`）、契约映射与反漂移边界检查 |
| **支柱 2：Prompt 调度与证据链** | [`docs/02-prompt-dispatch-and-evidence.md`](docs/02-prompt-dispatch-and-evidence.md) | 标准化任务派发契约、`SPEC_GAP_REPORT` 上报与可审计执行证据链校验 |
| **支柱 3：Wave 拓扑与并发控制** | [`docs/03-wave-topology-and-concurrency.md`](docs/03-wave-topology-and-concurrency.md) | Wave 0~4 依赖 DAG、写入路径互斥域与并发度上限控制 |
| **支柱 4：对齐闸口、熔断与 CI 门禁** | [`docs/04-alignment-gates-and-circuit-breakers.md`](docs/04-alignment-gates-and-circuit-breakers.md) | 四态生命周期状态机、4 类确定性对齐闸口、VS-1~VS-4 垂直切片、定量漂移熔断器与 PR CI 联合门禁 |

## 目录结构约定

- `autodev/docs/`：四支柱深度架构与协议设计文档（`01`~`04`）。
- `autodev/alignment/alignment_gates.json`：支柱 4 状态机、四类闸口、VS-1~VS-4 垂直切片与熔断阈值的机器可读配置。
- `autodev/scripts/verify_*.py`：纯 Python 3.12 标准库实现的 Fail-Closed 校验脚本集合。
- `autodev/tests/`：`unittest` 自动化测试套件，覆盖所有 `verify_*.py` 校验器。
- `.github/workflows/autodev-gate.yml`：PR 与主干触发的联合 CI 门禁工作流。

## 校验器与测试入口命令

在仓库根目录执行以下命令（仅需 Python 3.12 标准库，无第三方依赖）：

```bash
# 运行 autodev 全量单元测试
python3 -m unittest discover -s autodev/tests -p 'test_*.py' -v

# 支柱 1：规范锁与防漂移校验（PR 场景传 --base-sha / --head-sha；push/dispatch 仅传 --repo-root .）
python3 autodev/scripts/verify_spec_lock.py --repo-root . --base-sha "$BASE_SHA" --head-sha "$HEAD_SHA"
python3 autodev/scripts/verify_spec_lock.py --repo-root .

# 支柱 2：调度契约与模板自检
python3 autodev/scripts/verify_dispatch_contract.py --self-check-templates

# 支柱 3：Wave 拓扑与 DAG 校验
python3 autodev/scripts/verify_wave_topology.py --check-dag

# 支柱 4：对齐闸口与熔断配置完备性校验
python3 autodev/scripts/verify_alignment_gates.py --check-config

# 支柱 4：运行时调度状态快照决策评估
python3 autodev/scripts/verify_alignment_gates.py --evaluate-state <path/to/state.json>
```

## CI 门禁集成

`.github/workflows/autodev-gate.yml` 在每次 `pull_request`、`push`（`main`）及手动 `workflow_dispatch` 时运行：
1. 执行 `autodev/tests/` 全量 `unittest`；
2. 非首次引导 PR 从 `BASE_SHA` 提取不可变 Spec-Lock/控制面校验脚本执行审查，HEAD 版本仍执行全量 unittest；首次引导仅在基线提交确实不存在 `spec-lock/SPEC_LOCK.json` 时使用 HEAD 校验脚本。Spec-Bump 与 Control-Plane Change 使用独立标签和授权参数，均须配合 CODEOWNERS/Rulesets 人工审批；并执行 Dispatch、Wave DAG、Alignment 三项校验；
3. 任一测试或校验器返回非零退出码即阻断合入。


## Spec-Lock 验证等级

`python3 autodev/scripts/verify_spec_lock.py --repo-root .` 未提供 `--upstream-repo-root` 时只验证本地 Spec-Lock 结构、条款与引用路径，成功输出明确标记 `PASS [STRUCTURAL_ONLY: UPSTREAM_CONTENT_UNVERIFIED]`；**不得将其解释为上游文件字节哈希已核验**。只有同时提供只读上游仓库并启用 `--require-upstream-verify` 的运行，才验证上游 tag/commit 与 Git 对象内 pinned file 字节摘要。
