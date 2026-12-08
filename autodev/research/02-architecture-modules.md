---
status: Informative / Research
topic: Layer 2 — AI Memory Architecture Modules & Cross-Module Contracts (as of 2026-12)
normative_authority: none (non-normative background research; does not override SPEC_LOCK.json)
---

# AI 记忆系统的架构模块拆分与跨模块契约深度调研（截至 2026 年 12 月）

> **调研基准时间**：2026-12-09 ｜ **对照架构域**：`AiMemoryBrain`（Domain、Canonical Storage、Event Store、Compiler/Context、Runtime/Retrieval、Authorization、Forget/Recovery、BMCP/MCP Interop）

2025 至 2026 年间，AI 智能体记忆工程完成了从“向量库 + 对话摘要外挂”向**受治理、可重放、双时间态的知识基底（Knowledge Substrate）与上下文编译器（Context Compiler）**的范式跃迁。学术界与工业界的核心共识已经明确：单纯拉大 LLM 上下文窗口无法解决成本/延迟飙升、注意力衰减（Lost in the Middle）以及多主体隐私越权问题；决定生产级记忆系统上限的不再是“能否存下更多文本”，而是**各子域之间的强契约边界、写时并发与冲突消解语义、检索下推的零泄漏抑制，以及跨衍生索引的强一致遗忘屏障**。

## 1. 记忆分层架构：Canonical Memory vs Working Context vs Applied Context

### 1.1 业界与学术前沿演进

2025 年底至 2026 年，主流框架全面摒弃了“把原始聊天记录直接追加进 Prompt”的扁平设计，转向**存储层与呈现层彻底解耦**的三层范式：

- **上下文即“编译视图”（Context as a Compiled View）**：[Anthropic 在《Effective Context Engineering for AI Agents》](https://www.anthropic.com/research/effective-context-engineering-for-ai-agents)中将上下文工程定义为“在每次推理采样时策展最优 Token 集合”；[Google ADK 团队在生产级多智能体架构实践](https://developers.googleblog.com/architecting-efficient-context-aware-multi-agent-framework-for-production/)中进一步明确，上下文不应被视为字符串缓冲区，而是从底层持久化状态中**按需编译生成的视图**，从而抵御长链路任务中的成本爆炸、信号衰减与物理窗口溢出。
- **OS 分级内存与多存储解耦**：[Letta（原 MemGPT）](https://renue.co.jp/posts/ai-agent-memory-mem0-zep-letta-langmem-locomo-benchmark-2026) 将状态显式划分为常驻输入窗口的 `Core Memory`、保存完整交互历史的 `Recall Memory` 和按需检索的 `Archival Memory`，并强调物理存储层级与认知类型（Episodic/Semantic/Procedural）并非一一对应；[Mem0](https://mem0.ai/blog/benchmarked-openai-memory-vs-langmem-vs-memgpt-vs-mem0-for-long-term-memory-here-s-how-they-stacked-up) 则通过 `User / Session / Agent` 三层作用域与 Vector + Graph（Mem0g）+ KV 混合存储，在单次查询将召回上下文压缩在约 7K tokens 内。
- **证据基底与索引视图分离**：2026 年 5 月发表的 [Eywa（arXiv:2605.30771）](https://arxiv.org/html/2605.30771v1) 提出**溯源锚定的证据分离（Provenance-Grounded Evidence Separation）**：原始源证据（Source Evidence）作为权威基底不可损毁地持久化，而抽取出的结构化事实仅作为该证据之上的**可验证、可修订衍生索引（Revisable Indexes）**，且检索链路保持 LLM-Free，将“回答策略（Answer Policy）”与“召回记忆上下文”分离返回。
- **推理边界已应用证明（Applied Context）的必要性**：[SodaMem（arXiv:2608.08055）](https://arxiv.org/html/2608.08055v1) 将检索规划器（Planner）与最终阅读器（Reader）分离，强制输出带引用锚点的回答；[Time and Space / STC（arXiv:2611.16492）](https://arxiv.org/html/2611.16492v1) 提出每个关系必须锚定至不可变源记录，且回答必须在这些记录上闭合（closed over those records），以便事后审计“模型推理时到底看到了哪一版快照与哪几条证据”。

### 1.2 对应 `AiMemoryBrain` 的三层解耦契约

| 记忆分层 | 映射模块域 | 生命周期与可变性 | 跨层核心契约 |
| :--- | :--- | :--- | :--- |
| **Canonical Memory（规范记忆）** | `Domain` + `Canonical Storage` + `Event Store` | 跨会话持久化；原始证据与事件流仅追加，实体/声明按双时间版本化 | 唯一权威真相源（SSOT）；严禁耦合任何特定 LLM 的 Prompt 模板或 Token 切分 |
| **Working Context（任务上下文）** | `Compiler/Context` + `Runtime/Retrieval` | 仅存活于单次任务/推理轮次；可丢弃、可按固定快照重编译 | 纯函数式编译产物，必须绑定明确的 `SnapshotVersion`、`PermissionEpoch` 与 `TokenBudget` |
| **Applied Context（推理边界已应用证明）** | `Compiler/Context` → `Event Store`（审计回写） | 推理调用发出的瞬间冻结并不可变归档 | 记录实际送入模型的记忆 ID 集合、版本号、截断/抑制摘要及策略哈希，用于事后溯源与合规取证 |

## 2. 时间线与冲突消解架构：双时间图谱、MVCC 与溯源闭环

### 2.1 业界与学术前沿演进

长期记忆评测表明，冲突消解是当前系统最脆弱的环节。ICLR 2026 收录的 [BEAM 基准（arXiv:2510.27246）](https://mnemoverse.com/docs/research/evaluation/ai-memory-benchmarks-field-guide)（最高 1000 万 Token 规模）与 [MemoryAgentBench（arXiv:2507.05257）](https://arxiv.org/html/2609.33013) 揭示，面对多轮状态反转与矛盾更新，纯长上下文模型在矛盾消解指标上的得分低至 `0.000–0.050`（见 [Runtime Agent Memory 综述分析](https://medium.com/@alnrott/runtime-agent-memory-what-the-evidence-actually-supports-b72ca14e9a54)）。2025–2026 年的突破集中在三条技术主线：

1. **双时间知识图谱（Bi-Temporal Knowledge Graph）**：[Zep / Graphiti（arXiv:2501.13956）](https://arxiv.org/html/2501.13956v1) 为每条事实边维护两条独立时间轴——**有效时间（Valid Time，事实在现实世界成立的区间）**与**记录/摄取时间（Transaction/Ingestion Time，系统获知该事实的时间）**。当新事实与旧事实冲突时，系统不执行物理覆盖，而是关闭旧边的有效时间终点（Edge Invalidation）并保留历史记录，使智能体既能回答“当前真相”，也能进行任意历史时间点回溯（Point-in-Time Query）。
2. **将冲突消解形式化为“写时并发控制”（Write-Time Concurrency Control）**：2026 年 6 月香港科技大学提出的 [TOKI（arXiv:2606.06240）](https://arxiv.org/html/2606.06240v1) 直击生产系统痛点——现有 4 种主流冲突启发式（Last-Writer-Wins、证据加权合并、等待用户确认、规则策略）均未声明隔离级别，导致在并发写入与 LLM 裁决路径上普遍暴露三类异常：**重放不一致（Replay Inconsistency）**、**信念漂移偏斜（Belief-Drift Skew）**与**审计擦除（Audit Erasure）**。TOKI 将这 4 类启发式统一建模为**双行模式（Dual-Row Schema）上的双时间算子代数**，要求每个算子附带显式隔离前置条件与溯源注解（落败事实必须保留在审计行），并严格证明：**只要写路径包含 LLM 裁决器，就必须在可串行化裁决表上对裁决输入/输出进行键控日志记录（Keyed Logging），否则不可能实现确定性重放一致性**。
3. **Claim / Fact / Evidence 类型化溯源图谱**：[SodaMem（arXiv:2608.08055）](https://arxiv.org/html/2608.08055v1) 将多会话内容摄取为带类型、谓词、时间与有效性的 `FactEvent` 节点，并以强类型关系边（`SUPERSEDES`、`CONTRADICTS`、`UPDATES`、`DERIVED_FROM`）连接证据与演化链路；[STC（arXiv:2611.16492）](https://arxiv.org/html/2611.16492v1) 进一步提出“保歧义消解状态机（Ambiguity-Preserving Resolution State Machine）”，当互斥事实缺乏足够证据自动裁决时，显式保留冲突态并升级为人工或策略裁决，杜绝静默覆写。

### 2.2 对应 `AiMemoryBrain` 的落盘契约设计

- **Event Store + MVCC Snapshot 隔离**：所有写操作以不可变事件写入 `Event Store` 并推进单调递增的 `CommitVersion`；`Canonical Storage` 对外暴露基于 MVCC 的只读快照读接口（`as_of_tx_time` 与 `as_of_valid_time` 双参数），保证单次 Context Compilation 期间所有多路查询看到完全一致的时间切片，彻底消除幻读与信念漂移。
- **双轴分离 + 显式冲突图元**：`Domain` 模型强制区分 `Evidence`（不可变原始输入/工具回执）、`Claim`（带置信度与来源锚点的待裁决断言）和 `Fact`（经双时间区间标定的规范状态）。冲突消解只允许追加 `SUPERSEDES / CONTRADICTS` 边并关闭旧 `valid_to`，绝不允许 `UPDATE/DELETE` 抹除历史行。
- **确定性重放契约**：任何由 LLM 触发的归并或冲突裁决，必须在 `Event Store` 中同时记录 `JudgeDecisionEvent`（含输入快照哈希、模型版本、裁决结果），确保从 Event Store 重建 `Canonical Storage` 与衍生索引时 100% 确定性，无需在重放期重新调用 LLM。

## 3. Context Compilation 与 Retrieval 架构：动态预算编排与防侧信道抑制

### 3.1 业界与学术前沿演进

- **多路混合检索与无 LLM 召回**：[Zep/Graphiti](https://www.getzep.com/research/) 与 [SodaMem](https://arxiv.org/html/2608.08055v1) 均已收敛至“语义向量（广度）+ BM25 全文（精确实体/术语）+ 图谱跳数/连接密度（多跳深度）”的多路融合召回架构，并在检索层坚持低延迟、无 LLM 介入（LLM-Free Retrieval），把 Token 预算留给推理层。
- **权限下推前置过滤（Pre-Filtering）与侧信道防泄漏**：2026 年的 RAG 安全工程实践明确指出，**后置过滤（Post-Filtering）存在严重的隐私侧信道与召回坍塌缺陷**。[LangProtect 的文档级 RAG 授权指南（2026 年 11 月）](https://www.langprotect.com/blog/rag-document-level-authorization) 总结了四条生产级铁律：
  1. **权限谓词必须下推至检索引擎内部（Pre-Filtering）**：将服务端校验后的 `tenant_id` 与展开后的 `allowed_principals` 直接写入查询过滤器，使未授权分块**根本不参与相似度打分**；若主体集合为空则强制 **Fail-Closed（返回空集）**。
  2. **全检索路径同构过滤**：向量索引、BM25 全文索引、图遍历路径以及任何 Fallback 检索器，必须共享同一份由中心授权上下文生成的过滤谓词，防止单路漏网。
  3. **Reranker 之前必须完成过滤与遗忘抑制**：将未过滤候选集发送给重排模型（尤其是外部 API Reranker）本身即构成数据披露，且重排分数的相对排名偏移会形成侧信道信息泄漏。
  4. **高选择率下的召回基准测试**：在向量索引中，当过滤条件排除绝大部分数据时（如严苛的多租户/个人隐私过滤），ANN 图索引可能退化导致召回率骤降，必须以真实租户选择率做压测与索引分区。
- **多主体治理的乘法约束**：2026 年 6 月发布的 [GateMem 基准（arXiv:2606.18829）](https://arxiv.org/html/2606.18829v1) 在医疗、办公、教育、家庭四个多主体共享记忆场景（91 个长程多方 Episode、2218 个隐蔽检查点）中提出**记忆治理评分（Memory Governance Score）**：
  $$\text{MGS} = U \cdot (1 - A) \cdot (1 - F)$$
  其中 $U$ 为合法授权查询的效用，$A$ 为越权泄漏率，$F$ 为主动遗忘失败率。该乘法公式表明，任何单维短板都会导致系统总分归零；同时 [MemRiskBench（arXiv:2609.14976）](https://arxiv.org/html/2609.14976) 也验证了跨作用域运行时泄漏的普遍性。

### 3.2 对应 `AiMemoryBrain` 的编译与检索契约

- **确定性四阶段 Compilation Pipeline**：
  1. `Scope & Epoch Binding`：锁定 `SnapshotVersion`、`PermissionEpoch` 与 `ForgetWatermark`。
  2. `Pre-Filtered Multi-Path Retrieval`：图 + 向量 + BM25 + 规则过滤四路并行，每路均强制携带租户、主客体 ACL 与 `not_tombstoned` 下推谓词。
  3. `Suppression & Rerank`：在进入任何 Reranker 前执行二次强校验（对照内存级 Forget Barrier 与最新 PermissionEpoch），剔除失效条目且**不向调用方暴露“因无权限/已遗忘被过滤的精确计数”**（防存在性侧信道探测）。
  4. `Token-Budgeted Packing & Proof Emission`：按硬性优先级槽位（系统不变量 > 强约束规则 > 高相关性现行 Fact > 必要 Evidence 摘录）动态裁剪打包，并原子签发 `AppliedContextProof`（记录编译产物摘要、入选/裁剪原因码与血缘 ID）。

## 4. 治理、遗忘与互操作模块：级联遗忘屏障、PermissionEpoch 与 MCP 2025–2026 演进

### 4.1 跨衍生存储的级联遗忘屏障（Forget Barrier / Tombstone / Crypto-Shredding）

事件溯源的“不可变追加”特性与 GDPR 第 17 条“被遗忘权”之间存在天然张力。2026 年的工程最佳实践形成了**“三层协同遗忘”**标准范式：

- **Event Store 层采用加密粉碎（Crypto-Shredding）**：如 [Chain Solutions 不可变账本 GDPR 实践（2026 年 12 月）](https://chainsolutions.io/solutions/gdpr-crypto-shredding-immutable-ledger.html) 与 [Journey Dynamics 加密粉碎设计文档](https://github.com/redbadger/journey_dynamics/blob/main/docs/CRYPTO_SHREDDING_DESIGN.md) 所述，所有敏感字段与主体 PII 在入库时使用按主体/对象粒度的 AEAD 数据加密密钥（DEK）加密；执行遗忘时，物理销毁密钥库中的对应 DEK，使历史密文在数学上永久不可恢复，同时保全事件流的拓扑结构与哈希链审计完整性。
- **衍生索引与向量库采用“同步墓碑抑制 + 异步物理压实”**：如 [Ingenire 对 GDPR LLM RAG 架构陷阱的分析（2026 年 4 月）](https://ingenire.com/blog/gdpr-llm-rag-architecture-traps) 所指，向量数据库（如 Qdrant）与全文索引的段合并（Compaction）是异步的，不能依赖异步删除保证即时生效。必须先在同步写路径写入**不可绕过的 Forget Barrier / Tombstone 标记**（使所有查询、缓存与快照重建立刻屏蔽该对象），随后由后台垃圾回收器批量清理向量点、触发索引段压实，并级联失效相关 Semantic Cache 与 KV 缓存。
- **恢复边界（Recovery vs Forget）**：`Forget/Recovery` 必须明确区分**可逆撤销（Soft Suppress / Quarantine）**与**不可逆合规遗忘（Hard Forget / Crypto-Shred）**；一旦触发 Hard Forget，所有快照恢复与事件重放作业必须读取 `ForgetLedger`（仅存不可逆哈希指纹与 DEK 销毁回执），严禁从冷备快照把已遗忘数据“复活”进在线系统。

### 4.2 多租户 PermissionEpoch 撤销传播与一致性水位

在分布式检索与缓存体系中，权限撤销的异步延迟会导致经典的 **New Enemy Problem**（用户被撤销权限后，仍借助过期缓存读到文档更新后的新内容）。

- 借鉴 Google Zanzibar 的 **Zookie** 与 [SpiceDB 的 ZedToken 机制](https://authzed.com/docs/spicedb/concepts/consistency)（原理详解见 [AuthZed 一致性架构分析](https://authzed.com/blog/consistency-is-the-key-to-performance-and-safety)），每次权限变更或策略撤销必须推进租户/作用域级别的 `PermissionEpoch`（单调一致性水位令牌）。
- 记忆写入、索引更新与上下文编译请求必须携带最小一致性水位（`min_permission_epoch`）：当缓存或衍生视图的 epoch 落后于当前撤销水位时，强制绕过缓存回源校验或拒绝服务（Fail-Closed），从而在保证常规读性能的同时，将权限撤销传播窗口压缩至毫秒级确定性屏障。
- 在 ReBAC 引擎（如 [OpenFGA](https://event.ospn.jp/slides/osc2026-spring/Auth0-OSC-2026-Tokyo-Spring.pdf) / SpiceDB）落地时，对于百万级对象集合不可直接将全量 `document_id` 列表塞入向量查询过滤条件，应采用“对象侧存主体/租户标签 + 读侧展开用户所属组集合 + 最终候选集二次 ReBAC 核验”的两段式架构。

### 4.3 MCP（2025–2026 规范演进）作为记忆协议层的接口与认证模式

[Model Context Protocol（MCP）](https://modelcontextprotocol.info/specification/) 在 2025 年底移交至 Linux Foundation 旗下 Agentic AI Foundation 后，于 2025–2026 年经历了四次关键版本演进，直接决定了 `BMCP/MCP Interop` 模块的接口形态：

- **`2025-03-26`**：引入 OAuth 2.1 授权框架、以 **Streamable HTTP** 取代旧版 HTTP+SSE，增加工具只读/破坏性注解（Tool Annotations）。
- **`2025-06-18`**：将受保护的 MCP Server 明确定义为 **OAuth Resource Server**，强制引入 **RFC 8707 Resource Indicators**（防止令牌跨服务重放），新增结构化工具输出（Structured Tool Output）、Resource Links 与 Elicitation，并移除 JSON-RPC 批处理。
- **`2025-11-25`**：支持 OpenID Connect Discovery、**OAuth Client ID Metadata Documents**、渐进式 Scope 授权（Incremental Scope Consent）与实验性 Tasks。
- **`2026-07-28`（截至 2026 年 12 月最新正式版，见 [官方 Changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog) 与 [深度解析](https://zenn.dev/sktt_panda/articles/mcp-2026-07-28-stateless-oauth-spec)）**：
  - **协议层全面无状态化（Stateless Core）**：彻底废除 `initialize` 握手与 `Mcp-Session-Id` 协议级会话，改为单请求携带版本与能力元数据（`_meta`）并强制提供 `server/discover`，使远程记忆服务可直接挂载于标准无状态负载均衡器后水平扩展。
  - **Multi Round-Trip Requests（MRTR）**：以 `input_required` 重试模式取代长连接下的服务端主动中断请求，适配无状态 HTTP 链路。
  - **Tasks 独立为官方扩展（Tasks Extension）**：长耗时记忆归并、批量遗忘或重索引任务不再占用同步连接，由服务端返回任务句柄，客户端通过 `tasks/get`、`tasks/update`、`tasks/cancel` 驱动（原 `tasks/list` 已废除）。
  - **企业级 OAuth 2.1 强化**：见 [MCP Authorization 规范](https://modelcontextprotocol.io/specification/draft/basic/authorization)，强制要求 RFC 9207 `iss` 校验、RFC 9728 Protected Resource Metadata、Client ID Metadata Documents（逐步取代 DCR）以及稳定版 **Enterprise-Managed Authorization（EMA）**（[规范解读](https://www.wetch.co.jp/ai/2026/07/14/mcp%E4%BB%95%E6%A7%98%E3%81%8C7%E6%9C%8828%E6%97%A5%E3%81%AB%E5%A4%A7%E6%94%B9%E8%A8%82%EF%BC%9A%E3%82%B9%E3%83%86%E3%83%BC%E3%83%88%E3%83%AC%E3%82%B9%E5%8C%96%E3%83%BBtasks%E6%8B%A1%E5%BC%B5%E3%83%BB/)），并明确 STDIO 传输不走 HTTP OAuth 流程。

因此，`BMCP/MCP Interop` 必须将记忆协议层设计为**严格无状态的 OAuth 2.1 Resource Server**：任何“会话态/工作上下文”必须通过显式业务资源 URI 或编译快照句柄在应用层管理，绝不依赖已废除的 `Mcp-Session-Id`；同时将高耗时遗忘/归并操作通过 Tasks Extension 异步暴露，并利用 RFC 8707 Audience 绑定与 Scope 细分将外部工具调用严格映射至内部 `Authorization` 的 `PermissionEpoch`。

## 5. 进入代码开发前必须锁死的模块架构边界与反模式

下表对照 `AiMemoryBrain` 的八大核心模块域，提炼进入编码阶段前必须以接口契约与 CI 门禁锁死的**不可违背边界**与**禁止踩踏的反模式**：

| 模块域 | 必须锁死的架构边界（Invariant / Contract） | 严禁出现的反模式（Anti-Pattern） |
| :--- | :--- | :--- |
| **Domain** | 强制区分 `Evidence`、`Claim`、`Fact`、`ProceduralSkill`；每条状态必须携带双时间区间（`valid_from/to`、`tx_from/to`）、租户/主体归属与不可变源证据引用 | 将对话摘要直接当规范事实覆盖存储；把“存储层级”与“认知记忆类型”硬绑定为 1:1 关系 |
| **Canonical Storage** | 仅暴露基于 `SnapshotVersion` 的 MVCC 一致性读与双时间算子写；冲突写必须保留落败审计行与显式关系边（`SUPERSEDES/CONTRADICTS`） | 直接 `UPDATE` 覆写旧事实导致历史丢失；在读路径让 LLM 临时猜测多条无序片段中哪条是最新真相 |
| **Event Store** | 唯一写前事实日志（Append-Only）；所有 LLM 归并/冲突裁决必须落盘 `JudgeDecisionEvent` 实现确定性重放；敏感载荷强制按主体 DEK 执行 AEAD 加密 | 在事件重放时重新调用非确定性 LLM；为了合规删除而直接修改/截断历史事件流破坏哈希链 |
| **Compiler/Context** | 无状态纯编译管道，输入必须锁定 `(SnapshotVersion, PermissionEpoch, TokenBudget)`；输出必须同步签发不可变 `AppliedContextProof` | 在编译层夹带隐藏副作用写入记忆；把未经预算裁剪的原始工具输出或全量对话日志直接拼接进 Prompt |
| **Runtime/Retrieval** | 向量、BM25、图遍历与 Fallback 全路径共享同构 Pre-Filtering 谓词；严格 LLM-Free 低延迟召回；所有候选在进入 Reranker 前已完成权限与遗忘过滤 | 采用 Post-Filtering（先召回再过滤）；将未过滤候选集发送给外部 Reranker；向调用方泄露“被过滤条数”造成存在性侧信道 |
| **Authorization** | 以单调递增 `PermissionEpoch`（类 Zookie/ZedToken）驱动撤销一致性水位；支持多租户隔离与 ReBAC 校验；主体缺失或水位校验失败时强制 Fail-Closed | 依赖固定 TTL 缓存导致权限撤销后出现 New Enemy 越权；仅在 API 网关做粗粒度鉴权而放任内部检索层裸奔 |
| **Forget/Recovery** | 同步 `ForgetBarrier` 立即阻断所有读/检索/缓存；异步级联 DEK 销毁（Crypto-Shredding）+ 衍生索引段压实；冷备恢复必须过 `ForgetLedger` 防复活校验 | 仅删除主库记录而遗漏向量段、图边或 Semantic Cache；从历史快照恢复时将已依法遗忘的数据重新灌回在线库 |
| **BMCP/MCP Interop** | 严格对齐 MCP `2026-07-28` 无状态核心（`server/discover` + `_meta`）与 OAuth 2.1 Resource Server（RFC 8707/9207/9728 + EMA）；长耗时操作走 Tasks Extension | 依赖已废除的 `Mcp-Session-Id` 维持粘性会话状态；允许 MCP 透传宽泛 Token 绕过内部 `PermissionEpoch` 与租户边界 |

### 跨模块端到端验证门禁（Coding Pre-Flight Checklist）

1. **写时并发与重放门禁（对齐 TOKI）**：在 CI 中引入并发冲突写入与 Event Store 全量重放测试，验证“零重放漂移、零审计擦除”。
2. **多主体治理乘法门禁（对齐 GateMem）**：构建多租户/多主体测试集，联合考核合法效用 $U$、越权泄漏 $A$（必须为 0）与主动遗忘失败率 $F$（Hard Forget 屏障生效后必须为 0），避免“高召回掩盖高泄漏”。
3. **高选择率检索与侧信道门禁**：在 99% 文档被权限或墓碑过滤的极端选择率下压测混合检索召回率与延迟，并验证未授权/已遗忘实体在响应耗时、排序偏移与错误码上均无侧信道差异。

## 6. 核心参考来源

- **记忆分层与上下文编译**：[Anthropic — Effective Context Engineering for AI Agents (2025-09)](https://www.anthropic.com/research/effective-context-engineering-for-ai-agents) ｜ [Google Developers Blog — Architecting Efficient Context-Aware Multi-Agent Framework for Production (ADK, 2025-12)](https://developers.googleblog.com/architecting-efficient-context-aware-multi-agent-framework-for-production/) ｜ [Mem0 — Long-Term Memory Architecture & Benchmarks (2026-08)](https://mem0.ai/blog/benchmarked-openai-memory-vs-langmem-vs-memgpt-vs-mem0-for-long-term-memory-here-s-how-they-stacked-up) ｜ [AI Agent Memory 2026 Comparison: Mem0 / Zep / Letta / LangMem](https://renue.co.jp/posts/ai-agent-memory-mem0-zep-letta-langmem-locomo-benchmark-2026)
- **双时间图谱、写时并发与溯源**：[Zep / Graphiti — A Temporal Knowledge Graph Architecture for Agent Memory (arXiv:2501.13956)](https://arxiv.org/html/2501.13956v1) ｜ [TOKI — A Bitemporal Operator Algebra for Contradiction Resolution in LLM-Agent Persistent Memory (arXiv:2606.06240)](https://arxiv.org/html/2606.06240v1) ｜ [Eywa — Provenance-Grounded Long-Term Memory for AI Agents (arXiv:2605.30771)](https://arxiv.org/html/2605.30771v1) ｜ [SodaMem — Evidence-Grounded Temporal Graph Memory for LLM Agents (arXiv:2608.08055)](https://arxiv.org/html/2608.08055v1) ｜ [Time and Space — A Dual-Axis, Evidence-Grounded Context Substrate for Personal Agents (arXiv:2611.16492)](https://arxiv.org/html/2611.16492v1)
- **多主体治理、授权一致性与预过滤防泄漏**：[GateMem — Benchmarking Memory Governance in Multi-Principal Shared-Memory Agents (arXiv:2606.18829)](https://arxiv.org/html/2606.18829v1) ｜ [MemRiskBench — Trace-Aware Risk-Preserving Evaluation for Long-Horizon LLM Agents (arXiv:2609.14976)](https://arxiv.org/html/2609.14976) ｜ [LangProtect — How to Implement Document-Level Authorization in RAG to Prevent Data Leakage (2026-11)](https://www.langprotect.com/blog/rag-document-level-authorization) ｜ [AuthZed / SpiceDB — Consistency & ZedToken (Zanzibar Zookie)](https://authzed.com/docs/spicedb/concepts/consistency) ｜ [Mnemoverse — AI Memory Benchmarks Field Guide (BEAM / MemoryAgentBench, 2026-06)](https://mnemoverse.com/docs/research/evaluation/ai-memory-benchmarks-field-guide)
- **级联遗忘与加密粉碎**：[Chain Solutions — How Crypto-Shredding Supports GDPR Erasure Obligations in an Immutable Ledger (2026-12)](https://chainsolutions.io/solutions/gdpr-crypto-shredding-immutable-ledger.html) ｜ [Journey Dynamics — GDPR Crypto-Shredding Event Sourcing Design](https://github.com/redbadger/journey_dynamics/blob/main/docs/CRYPTO_SHREDDING_DESIGN.md) ｜ [Ingenire — GDPR LLM RAG Architecture Traps & Tombstone Compaction (2026-04)](https://ingenire.com/blog/gdpr-llm-rag-architecture-traps)
- **MCP 2025–2026 规范演进**：[Model Context Protocol Specification Version History](https://modelcontextprotocol.info/specification/) ｜ [MCP 2026-07-28 Official Changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog) ｜ [MCP Authorization Specification (OAuth 2.1 / RFC 8707 / RFC 9207 / RFC 9728)](https://modelcontextprotocol.io/specification/draft/basic/authorization) ｜ [MCP 2026-07-28 Stateless Core & OAuth Analysis](https://zenn.dev/sktt_panda/articles/mcp-2026-07-28-stateless-oauth-spec)
