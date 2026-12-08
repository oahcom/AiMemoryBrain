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
2. 联合执行全部 4 个 `autodev/scripts/verify_*.py` Fail-Closed 校验器（PR 场景向 `verify_spec_lock.py` 传入 `--repo-root . --base-sha "$BASE_SHA" --head-sha "$HEAD_SHA"`，push/dispatch 仅传 `--repo-root .`；并分别执行 `verify_dispatch_contract.py --self-check-templates`、`verify_wave_topology.py --check-dag` 与 `verify_alignment_gates.py --check-config`）；
3. 任一测试或校验器返回非零退出码即阻断合入。
