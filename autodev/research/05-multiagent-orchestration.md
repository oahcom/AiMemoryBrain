---
status: Informative / Research
topic: Multi-Agent Parallel Orchestration, Dispatch Contracts & Alignment Gates (as of 2026-12)
normative_authority: none (non-normative background research; does not override SPEC_LOCK.json)
---

# 多 Agent 全自动并行开发中的派单契约、依赖拓扑与对齐门禁调研

截至 2026 年 12 月，业界对多 Coding Agent 全自动并行开发的共识已经从早期的“无结构 Agent 蜂群（Swarm）”彻底收敛到**“强约束 Harness + 层次化调度（Planner/Worker/Evaluator）+ 洁净上下文冷启动审查 + 确定性门禁”**。以下按三大调研维度提炼一线工程实践与反面教训，并给出面向 `oahcom/AiMemoryBrain` 自动化开发底座的直接吸收方案。

## 一、多 Coding Agent 并行架构：成熟范式与失败教训

### 1. 隔离层：从单纯 Git Worktree 演进到“每 Worktree 独立可观测运行时”
单纯的目录级 `git worktree` 仅解决磁盘文件覆写，却无法隔离端口、数据库状态与运行时日志。OpenAI 在 5 个月内用 Codex 零手写产出百万行代码、合并约 1,500 个 PR 的实践表明，核心突破在于让应用**按 Git worktree 独立启动**，并为每个 worktree 挂载临时本地可观测栈（LogQL/PromQL 与 Chrome DevTools MCP），使 Agent 能端到端复现、验证与自测，任务结束后自动销毁（[OpenAI Harness Engineering](https://openai.com/index/harness-engineering/)；[OpenAI Codex Worktrees](https://developers.openai.com/codex/environments/git-worktrees)）。Claude Code 与 OpenHands 均将 worktree 设为并发默认底座，且 Claude Code 在恢复会话前会强制校验 worktree 的独立 Git 元数据，防止误写主检出目录（[Claude Code Worktrees](https://code.claude.com/docs/en/worktrees)；[OpenHands Blog](https://www.openhands.dev/blog/best-coding-agents)）。

### 2. 调度与互斥：分布式锁的惨败与“单线程写 / 角色分层 / 波次拓扑”的胜出
- **反面教训（扁平抢锁与大一统瓶颈）**：Cursor 在数百并发 Agent 实验中发现，扁平结构下通过共享文件+互斥锁协调会引发灾难性退化——Agent 长期持锁、异常崩溃不释放锁或绕过锁直接写文件，20 个 Agent 的有效吞吐骤降至 2–3 个；改用乐观并发控制虽消除死锁，但无层级结构导致 Agent 普遍趋于保守、逃避硬骨头而空转（[Cursor Scaling Agents](https://cursor.com/blog/scaling-agents)）。Anthropic 在 16 个并行 Claude 构建 C 编译器的实验中则暴露了**并发塌缩**问题：当所有 Agent 面对单一巨型失败目标（如编译 Linux 内核）时，16 个 Agent 会撞上同一个 Bug 并反复覆盖彼此修复（[Anthropic Building a C Compiler](https://www.anthropic.com/research/building-c-compiler)）。
- **成熟范式（角色分层 + DAG 波次 + 写操作解耦）**：
  - **Planner / Worker / Judge 分层**：Cursor 最终采用递归 Planner 拆解任务、Worker 无横向通信专注攻坚、每轮末由 Judge 决定是否继续并定期冷重启的架构，甚至移除了专职 Integrator 角色（由 Worker 自行解决合并冲突反而消除了串行瓶颈）（[Cursor Scaling Agents](https://cursor.com/blog/scaling-agents)）。
  - **单线程写 + 多 Agent 供给智能**：Cognition（Devin）基于生产实践明确指出，并行写代码会因“动作隐含隐式决策（风格、边界处理、模式）”而导致架构碎片化；真正奏效的是**写操作保持单线程或按独立切片 Map-Reduce-and-Manage**，并行 Agent 主要用于只读探索、审查与跨模型咨询（[Cognition Don't Build Multi-Agents](https://cognition.com/blog/dont-build-multi-agents)；[Cognition Multi-Agents Working](https://cognition.com/blog/multi-agents-working)）。
  - **DAG 拓扑波次调度（Wave-Based Topological Dispatch）**：2026 年学术与工程实践（如 SPOQ 框架）将任务依赖建模为 DAG，通过拓扑排序切分为执行波次——**波次内完全并发、波次间严格串行**，并配以 Claude Code Agent Teams 的文件锁任务认领与依赖自动解锁机制，将团队规模控制在 3–5 个聚焦角色以防协调开销反超收益（[SPOQ Paper](https://arxiv.org/pdf/2606.03115)；[Claude Code Agent Teams](https://code.claude.com/docs/en/agent-teams)）。

### 3. 集成与合并治理：面向高频 Agent PR 的 Merge Queue 与 Stacked PRs
当并发 Agent 日均产出 50–80+ PR 时，传统串行 CI 必然排队雪崩。Innomize 在 16 天内合并 900+ 个 Agent PR 的实证表明：将合并逻辑从易 OOM/崩溃的调度 Agent 脚本剥离，交由独立的**受监控 Merge Train** 托管，采用“单门控按先进先出批量打包（最多 6 个 PR 合并验证）”并结合 Mergify 的推测性并行校验（Speculative Checks）与不稳定测试隔离（Flaky Test Quarantine），才能在保持主干常绿的同时维持高吞吐（[Innomize 900 PRs Lessons](https://innomizetech.com/blog/merge-queue-for-ai-coding-agents)；[Mergify Merge Queues for AI Agents](https://mergify.com/blog/merge-queues-and-ai-coding-agents)）。对强依赖的长链路变更，业界已转向 GitHub 原生（2026 年 10 月 GA）或 Graphite 的 **Stacked PRs**，按栈序批量过队列并自动重定基（[Graphite Review](https://hokai.io/hub/tools/graphite)；[Innomize 900 PRs Lessons](https://innomizetech.com/blog/merge-queue-for-ai-coding-agents)）。

| 代表团队 / 方案 | 隔离与环境 | 并发调度与互斥模式 | 质量与合并治理 | 核心教训 |
| :--- | :--- | :--- | :--- | :--- |
| [OpenAI Codex](https://openai.com/index/harness-engineering/) | 每 Worktree 独立启动 + 临时监控栈 | 人类掌舵，短生命周期 PR 高频并发 | 架构依赖自定义 Linter + 后台 GC 清理债务 | 纠错比等待便宜；架构不变量必须机械化强制 |
| [Cursor](https://cursor.com/blog/scaling-agents) | Worktree / 云端容器 | 递归 Planner + 独立 Worker + 周期 Judge | 移除 Integrator，Worker 自解冲突 + 定期冷重启 | 扁平抢锁导致吞吐崩塌；无层级导致 Agent 避难就易 |
| [Anthropic](https://www.anthropic.com/research/harness-design-long-running-apps) | 独立容器 / Claude Code Worktree | Planner + Generator + Evaluator / Agent Teams | Sprint 契约 + 独立 Playwright 验收 + Hook 门禁 | 模型自评严重宽容；大一统目标需 Oracle 切分 |
| [Cognition Devin](https://cognition.com/blog/multi-agents-working) | 云端沙箱 | 单线程写 + Map-Reduce-Manage + 跨模型 Smart Friend | 零共享上下文冷启动 Devin Review 循环 | 并行写隐式决策冲突；跨模型路由优于弱调强 |
| [Factory Missions](https://docs.factory.ai/missions/planning) | Droid Computer / 持久环境 | 1–500 Feature 拆解为 Milestone 编排 | 每个 Milestone 末尾独立 Validator Worker 实测 | 前置规划与单命令启动/落盘日志决定成败 |

## 二、派单提示词契约（Prompt Dispatch Contract）与上下文工程

### 1. 对抗“上下文腐烂”与“上下文焦虑”：地图化索引 + 硬重置
Chroma 针对 18 个主流 LLM 的基准测试证实，即使在极简受控任务下，模型召回与推理精度也会随输入 Token 增长呈非线性衰减，即**上下文腐烂（Context Rot）**（[Chroma Context Rot](https://www.trychroma.com/research/context-rot)；[Anthropic Context Engineering](https://www.anthropic.com/research/effective-context-engineering-for-ai-agents)）。
- **指令文件地图化（Progressive Disclosure）**：OpenAI 明确否定“千行巨型 `AGENTS.md`”，指出其会挤占注意力预算且迅速腐化；最佳实践是将顶层入口压缩至 ~100 行作为目录（Map），指向仓库内版本化的 `docs/`、`ARCHITECTURE.md` 与 `exec-plans/`，并用“doc-gardening”后台 Agent 定期巡检文档与代码漂移（[OpenAI Harness Engineering](https://openai.com/index/harness-engineering/)）。
- **硬上下文重置（Context Reset）优于纯压缩（Compaction）**：Anthropic 在长程应用开发研究中发现，仅靠对话压缩无法消除模型的“上下文焦虑”（接近窗口上限时草草收尾或敷衍）；通过**彻底清空上下文 + 交接结构化状态文件**（如 `claude-progress.txt`、特性状态 JSON、`init.sh`）让新会话冷启动，才能保持跨小时级的连贯精度（[Anthropic Long-Running Harnesses](https://www.anthropic.com/research/effective-harnesses-for-long-running-agents)；[Anthropic Harness Design 2026](https://www.anthropic.com/research/harness-design-long-running-apps)）。

### 2. 派单提示词契约（Dispatch Contract）与 Contract-First TDD
Anthropic 多 Agent 架构总结指出，模糊派单必然导致子 Agent 重复劳动或越界；每张派单契约必须显式锁定四大要素：**单一明确目标、输出格式、工具/信息源边界、以及严苛的任务/文件边界**（[Anthropic Multi-Agent Research System](https://www.anthropic.com/research/multi-agent-research-system)）。在编码场景中，业界已将其升级为 **Contract-First（契约先行）**：
- **前置契约协商**：Anthropic 的 Planner 只输出高层产品与架构边界（防止过早细化导致错误级联），在每个开发切片动工前，由 Generator 与 Evaluator 先通过文件协商一份细粒度 **Sprint Contract**（明确可测试行为与验收标准，例如单个切片 27 条可执行断言），达成一致后才允许写代码（[Anthropic Harness Design 2026](https://www.anthropic.com/research/harness-design-long-running-apps)）。
- **意图即单一真相（Spec-Driven + TDD）**：2026 年规范驱动开发（SDD）实践强调“特性级 SDD 锁契约 + 单元级 TDD 控设计 + 行为级 BDD 做验收”，并将架构边界与“品味不变量（Taste Invariants）”编译为自定义 Linter，且在报错信息中直接注入修复指引，形成对 Agent 最有效的机械反馈闭环（[Spec-Driven Development Paper](https://arxiv.org/html/2602.00180v1)；[OpenAI Harness Engineering](https://openai.com/index/harness-engineering/)）。

### 3. 独立冷启动 Reviewer：消除 Worker 与 Reviewer 的同源盲区
- **零共享上下文的数学优势**：Cognition 披露 Devin 与 Devin Review 互搏平均每 PR 拦截 2 个 Bug（其中约 **58% 为严重逻辑、边界或安全漏洞**），最反直觉的发现是**编码 Agent 与审查 Agent 共享零前置上下文时效果最好**——洁净上下文不仅规避了编码长会话积累的 Context Rot，还迫使 Reviewer 从 Diff 逆向推理，从而质疑编码阶段继承的错误假设或隐性漏洞（[Cognition Multi-Agents Working](https://cognition.com/blog/multi-agents-working)）。
- **对抗式调优与多视角并审**：Anthropic 指出，让模型自我评估几乎必然导向盲目自信，而将独立 Evaluator 调优为“持怀疑态度的外部审计者”则容易得多；配合 Claude Code 的多透镜并行审查（安全 / 性能 / 测试覆盖率各占独立上下文）以及确定性 Hook 门禁（如 `TaskCompleted` Hook 返回退出码 `2` 强制打回虚假完成），可将“糊弄通过”压至最低（[Anthropic Harness Design 2026](https://www.anthropic.com/research/harness-design-long-running-apps)；[Claude Code Agent Teams](https://code.claude.com/docs/en/agent-teams)）。
- **跨模型异构互补**：Cursor 与 Cognition 均证实不同前沿模型存在天然能力差（如规划耐力 vs 调试/测试深度），在生产中采用跨模型组合（“能力路由器”而非弱模型盲目调用强模型）能显著降低同源模型盲区（[Cursor Scaling Agents](https://cursor.com/blog/scaling-agents)；[Cognition Multi-Agents Working](https://cognition.com/blog/multi-agents-working)）。

## 三、对齐关卡（Alignment Gates）与熔断机制（Circuit Breakers）

全自动并发绝非“一放到底”，业界明确定义了三类**必须暂停并发、强制进入串行对齐/收敛阶段**的边界：

### 1. 波次出口与里程碑双门禁（Wave Exit & Milestone Validation）
- **前置计划门禁 + 后置代码门禁**：SPOQ 框架在波次执行前后设置双门禁（各 10 项量化指标，通过阈值 95%），未过关禁止展开下一波次（[SPOQ Paper](https://arxiv.org/pdf/2606.03115)）。
- **里程碑驱动的垂直切片实测**：Factory Missions 以 Milestone 定义验证频率，每完成一个 Milestone 暂停新特性派发，由独立 Validator Worker 通过单命令拉起完整服务并驱动真实交互（浏览器 / TUI / API）与读取落盘日志进行端到端验收；其经验成本公式为 `total runs ≈ #features + 2 * #milestones`，项目越复杂则里程碑越密，以防底层漂移引发级联返工（[Factory Missions Planning](https://docs.factory.ai/missions/planning)）。Anthropic 同样证明，即便前沿模型（如 Opus 4.6）能连续工作数小时，端到端真实运行验收仍能揪出“界面精美但核心交互仅是桩函数（Stub）”的隐蔽缺口（[Anthropic Harness Design 2026](https://www.anthropic.com/research/harness-design-long-running-apps)）。

### 2. 并发失效时的强制拆解点（Oracle & Delta Debugging）
当多个并发 Worker 在同一集成测试或大型子系统上反复撞车时（如 Anthropic 的 Linux 内核编译僵局），继续增加并发只会放大覆写内耗。此时必须暂停并发，引入**已知良好基线 Oracle** 或二分法（Delta Debugging）将巨型故障切分为互不重叠的文件/用例切片，再恢复并发（[Anthropic Building a C Compiler](https://www.anthropic.com/research/building-c-compiler)）。

### 3. 生产级熔断指标（Circuit Breakers）
综合 Innomize、Cursor、Anthropic 与 OpenAI 的一线实践，以下任一信号触发即应自动熔断并发、冻结派单并转入收敛/人工裁决：
1. **队列失败不重试熔断**：Merge Queue 中无法合并或校验失败的 PR 必须立即移出队列并附带明确失败原因挂起，**严禁在队列中死循环重试**导致全线拥堵（[Innomize 900 PRs Lessons](https://innomizetech.com/blog/merge-queue-for-ai-coding-agents)）。
2. **虚假完成 / 审查乒乓熔断**：同一任务被确定性 Hook（如 `TaskCompleted`）连续拦截、或 Coder 与 Reviewer 陷入多轮拉锯无法收敛时，必须由沟通桥（Coordinator）对照顶层 Spec 裁决，超限即中止并上报（[Cognition Multi-Agents Working](https://cognition.com/blog/multi-agents-working)；[Claude Code Agent Teams](https://code.claude.com/docs/en/agent-teams)）。
3. **周期性漂移与熵增熔断**：每完成一轮大波次后，由 Judge 评估整体推进效率并触发**全员冷重启（Fresh Start）**以清除隧道视野；定期触发后台“垃圾回收（GC）”任务扫描架构违规与重复造轮子，防止代码库熵增失控（[Cursor Scaling Agents](https://cursor.com/blog/scaling-agents)；[OpenAI Harness Engineering](https://openai.com/index/harness-engineering/)）。

## 四、面向 `oahcom/AiMemoryBrain` 自动化开发底座的可落地吸收方案

结合 `oahcom/AiMemoryBrain` 现有的双引擎（Gemini + ChatGPT）协同与 `release/*` 发布列车体系，建议直接吸收以下 5 项硬工程机制：

1. **标准化派单契约模板（`Dispatch Contract`）与文件写所有权矩阵**
   - 取消自由文本派单，强制每张子任务单包含 6 个机读字段：`goal`、`allowed_write_paths`（互斥路径白名单）、`readonly_refs`（按需加载的地图索引）、`contract_assertions`（先写失败测试或可执行断言）、`base_branch`（锁定当前活跃 `release/YYYY-MM-DD`）、`max_turns_and_budget`。
   - 将仓库顶层规则文件压缩为 ~100 行“架构与文档地图”，把细则下沉至版本化 `docs/` 与自定义结构 Linter（报错自带修复提示），并要求每次波次切换对 Worker 执行硬上下文重置（靠交接单而非长对话续命）。
2. **DAG 波次调度 + 写互斥静态校验（替代动态抢锁）**
   - 编排层在派发前对任务 DAG 做拓扑分层：同波次任务的 `allowed_write_paths` 必须**两两不相交**（存在交集的任务自动降级至下一波次串行，或合并为单 Worker 写任务）；严禁在多 Worker 间引入运行时分布式文件锁。
   - 每个并发 Worker 绑定独立 `git worktree` 及独立端口/临时存储实例，确保单测与集成测试零状态串扰。
3. **强制“零共享上下文”跨引擎冷启动 Reviewer + 确定性 Hook 门禁**
   - 保留双引擎异构优势，但将 Reviewer 改造为**彻底冷启动（仅接收 `git diff` + 契约断言 + 仓库地图，不喂入 Worker 思考历史与聊天记录）**，并按安全/架构边界/契约测试拆分为独立审视维度。
   - 在任务标记完成前接入确定性校验脚本（Zero-Model-Trust）：重跑契约测试与自定义架构 Linter，且将审查通过结论绑定当前 Git Tree Digest（任何后续文件改动自动作废旧结论）。
4. **波次出口垂直切片验收（Alignment Gate）**
   - 每个 DAG 波次结束并合入 `release/*` 集成基线后，**自动暂停下一波次派单**，启动单一集成验证任务：以单条启动脚本拉起核心链路、运行端到端垂直切片测试并检查落盘日志，杜绝“单测全绿但跨模块接线为 Stub”的假收敛。
5. **三道自动熔断器与周期性熵增 GC**
   - **合并队列熔断**：对 `release/*` 引入单控批量合入检查，冲突或 CI 失败的 PR 立即出队挂起并回退对应任务，禁止死循环重试。
   - **乒乓与虚假完成熔断**：同一任务触发 Hook 拦截 $\ge 2$ 次、或 Coder-Reviewer 往返 $\ge 3$ 轮未收敛，自动熔断并升级至架构裁决层。
   - **每日/每列车 GC 任务**：在 `release/* -> main` 收敛前，固定运行一轮只读扫描 + 轻量重构任务，清理跨波次引入的重复工具函数、过期文档与架构越层依赖。
