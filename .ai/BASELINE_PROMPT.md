# BASELINE_PROMPT — oahcom/AiMemoryBrain

- Repository: `oahcom/AiMemoryBrain`
- Default Branch: `main`
- Stack: Rust 2024 edition (`AiMemoryBrain/Cargo.toml`, `d_unicode_validator` / `d-ucd-validate`, `rust-version = 1.85`, CI toolchain `1.95.0`) + Python 3.12 governance gate (`AiMemoryBrain/scripts/governance_gate.py`)
- Baseline Date: `2026-12-05`
- Authority Sources: `AiMemoryBrain/Cargo.toml`, `AiMemoryBrain/governance/README.md`, `AiMemoryBrain/scripts/governance_gate.py`, `.github/workflows/build-and-test.yml`, `.github/workflows/governance-gate.yml`

## 1. 定位与边界

本仓库承载 D-contract Unicode 15.1.0 校验器（`d_unicode_validator` 库与 `d-ucd-validate` 二进制）及其构建期证据工具与治理决策记录。

- 仓库顶层业务目录位于子目录 `AiMemoryBrain/` 下（含 `src/`、`tests/`、`ucd/`、`governance/`、`reviews/`、`scripts/`、`Cargo.toml`、`Cargo.lock`）。
- `publish = false`，采用锁定依赖（`Cargo.lock` + 精确版本依赖如 `clap =4.5.53`、`serde =1.0.228`、`sha2 =0.10.9`、`unicode-normalization =0.1.24`）确保构建可复现。
- 与 `AiMemoryBrainArchitecture` 区分：本仓库是独立治理门禁下的具体校验器实现与证据仓，而非 14-crate 总架构工作区。

## 2. 分支与发布规则

- 所有变更在独立工作分支开发，通过 PR 合入 `main`。
- PR 触发两项必过工作流：`.github/workflows/build-and-test.yml`（`Rust build and test`）与 `.github/workflows/governance-gate.yml`（`Governance structural checks`）。
- 治理基线文档（`governance/N01-reuse-first-principle.md`、`governance/N06-risk-tiered-decision-depth.md`、`governance/decisions/DEC-RD-2026-11-20-001.md`）受 `governance_gate.py` 跨提交树（`BASE_SHA..HEAD_SHA`）严格保护。

## 3. 审查与验收红线

- Rust 锁定构建与全量测试（工作目录 `AiMemoryBrain/`）：
  - `cargo build --locked --lib`
  - `cargo build --locked --tests`
  - `cargo test --locked`
- 证据完整性：CI 记录目标提交、工具链版本，并对 `src/d_predicates.rs`、`tests/f1_scenario_clause_mapping.rs`、`Cargo.lock` 计算 SHA-256 摘要随 `ci-evidence/` 归档（保留 90 天）。
- 治理门禁（Fail-Closed）：在 `AiMemoryBrain/` 下以有效 `BASE_SHA` 与 `HEAD_SHA` 运行 `python3 scripts/governance_gate.py`，校验脚本位置与 Git 根目录契约、基线文件完整性与治理决策记录合规性。

## 4. 禁止事项

- 严禁破坏 `Cargo.lock` 锁定构建（不得绕过 `--locked` 或随意升级精确钉死的依赖版本）。
- 严禁篡改、删除或覆盖受 `governance_gate.py` 保护的不可变治理基线与历史决策文件（修正须通过新增 amendment 文档）。
- 严禁跳过 `build-and-test.yml` 或 `governance-gate.yml` 强行合入 `main`。
- 严禁在未保留 SHA-256 与测试证据的情况下宣称 UCD 15.1.0 校验语义变更已验收。
