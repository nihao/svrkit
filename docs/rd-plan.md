# `svrkit` 研发实施计划与交付验收记录

> **【版本与归档说明】**
> 本文第 0 节记录 **`0.4.0`（20 子包 + 认知人体工程学收敛与 G1–G6 机械门禁）** 及 `0.3.0` 的架构边界与验收记录；`0.3.0 → 0.4.0` 迁移对照见 [docs/migration/0.3-to-0.4.md](migration/0.3-to-0.4.md)。
> 第 1 节至第 4 节完整保留 **`0.2` 阶段（2026-12-24 验收）** 的研发实施计划、工作包交付明细与历史验收记录，仅供追溯参考。现行 `0.4` 使用与架构规范请以 [README.md](../README.md) 与 [docs/architecture.md](architecture.md) 为准。

---

## 0. `0.4.0` 架构边界与认知人体工程学里程碑

### 0.1 `0.4.0` 架构与认知收敛边界

- **工作区分组目录（20 个子包）**：子包按严格层号偏序 `L0 base < L1 security < L2 {web, storage} < L3 {ai, ext}` 归入 `crates/base/{core,config,runtime}`、`crates/security/{auth,iam}`、`crates/web/{http,axum,server,openapi,testing,http-client}`、`crates/storage/{postgres,sqlite,object-store}`、`crates/ai/{llm,mcp-gateway}` 与 `crates/ext/{ledger,notify,payment,workflow}`（分组目录下不设 `Cargo.toml`，根保留门面 `svrkit` 与 `xtask`）。
- **`0.4.0` 认知人体工程学收敛（W0–W4）**：
  - **W0 结构门禁（`xtask/src/ergonomics.rs`）**：新增 `G1`（禁 `pub mod pure`）、`G2`（`lib.rs` 薄门面）、`G3`（跨包同名公开类型拦截）、`G4`（Feature 与 README/`src/lib.rs` 文档同步）、`G5`（SQLite/PG Store 方法对称）、`G6`（错误向 `ApplicationError` 收敛覆盖），6 项 allowlist 均已清零。
  - **W1 安全与正确性**：`svrkit-http-client` 引入零 Tokio 的 `svrkit-http` 原生支持 `TransportConfig::with_outbound_policy(OutboundUrlPolicy)` 与 `OidcHttpClient::with_outbound_url_policy`；上提共享 `svrkit_core::IdempotentExecution<R>`，PostgreSQL 幂等 `Mismatch` 从 `Err` 统一收敛为非错误 `Ok(IdempotencyOutcome::Mismatch)` 并移除 `PgIdempotencyError::Mismatch`；补齐全部 22 个存储/扩展/AI/客户端错误的 `From<E> for ApplicationError`。
  - **W2 门面净化与去重**：4 个 `ext` 包私有化 `mod pure;`；`config`/`runtime`/`auth`/`iam`/`server`/`testing` 完成 `lib.rs` 薄门面化；`svrkit-core` 根去除 `money`/`outbox` 与低频常量平铺；统一 `svrkit_core::BoxFuture<'a, T>`；移除 `notify` 重复 Webhook 验签封装与 `llm` 重复 SSE 常量导出；消除 `TemplateError` / `IdempotencyReceipt` / `AppliedMigration` 跨包重名。
  - **W3 双后端对称**：补齐 `PgPaymentStore::{load_payment_by_trade_no, load_refund_by_no}` 与 `PgLedgerStore::load_hold`；所有 SQLite/PG Store 统一 `schema_ddl(&self)`；`SqliteConfig` 规范为 `SqlitePoolConfig`。

- **协议层、框架集成与运行宿主三分**：`svrkit-http`（`http`）为零 Tokio / 零 Axum 纯同步 HTTP 协议层；Axum 0.8 集成归 `svrkit-axum`（`axum`，提供 `RouterBuilder::new`/`bare`、`HttpDefaults`、`RouteGroup` 与 `health_router`）；运行宿主收敛为 `svrkit-server`（`server`，`default = ["server"]`，提供 `Server::serve`/`run`、绑定 listener 后接收请求前自动首刷与周期调度、双阶段停机），且不反向依赖 `svrkit-axum`。
- **测试与宿主、鉴权解耦**：`svrkit-testing`（`testing`）不依赖 `svrkit-server`，默认不启用 `auth`（仅在显式 `auth` 特性下联动 `svrkit-axum/auth`），提供共享可控时钟的 `TestContext`（含 `TestContext::readiness()`）与 `TestClient`。
- **协议纯洁性与持久化隔离**：`svrkit-core` 移除 HTTP 状态码、Problem Details、`IdempotencyMismatchPolicy` 与 `SQLSTATE`；HTTP 错误与 `409`/`422` 幂等冲突投影归 `svrkit-http` / `svrkit-axum`；`svrkit-sqlite`（`sqlite`）与 `svrkit-postgres`（`postgres`，含 `sqlstate`）只负责持久化契约并机械禁止引入 HTTP 策略。
- **纯 IAM 决策、任务执行授权与弱依赖适配器边界**：零 Tokio 纯决策包 `svrkit-iam`（`default = []`，可选 `access` 含 `execution`/`audit`、`identity` 含 `account`、`password`）提供账户生命周期状态机、有限期任务执行租约与无敏感审计记录；根包 5 个非默认 Feature 通过 Cargo 弱依赖按需联动 `svrkit-axum::iam`（`IamErrorPolicy`/提取器/`IdentityAuthLayer`）、`svrkit-sqlite::iam`（显式 DDL/CAS/RFC 9700 刷新轮换）与 `svrkit-postgres::iam`（`PgIamStore`、`pg_catalog` 安全 SQL 与 `iam_authz_audit_events`），单独启用 `iam` 仍零 Tokio/SQL，默认 `server` 仍零 IAM；`iam-oidc` 仅实现 `oauth2` 5 `AsyncHttpClient` 供上游 `openidconnect` 使用，**绝非 IdP**。`mcp-gateway` 明确认证/审计后端故障 `500`/`503` Fail-Closed 脱敏且 `SecurityAuditSink` 仅用于观测（强一致持久化审计不归 sink）。
- **适配器拆包、选型纪律与 Feature 净化**：拆分为 `svrkit-http-client`（`http-client`/`http-client-router`/`oidc`）与 `svrkit-llm`（`llm`）、`svrkit-object-store`（`s3-presign`/`object-store`）、`svrkit-mcp-gateway`（`mcp-gateway`），新增 `openapi-axum` 装配期审计路由；`telemetry` 与 `rustls-ring` 彻底分离；禁用 10 个 `0.2` 旧 Feature 别名；根 [src/prelude.rs](../src/prelude.rs) 受 `<= 15` 符号预算机械门禁约束。依赖策略遵循成熟库优先（`uuid`/`secrecy`/`zeroize`/`tokio-util`/`jiff`/`argon2`/`oauth2`）与模块/Feature 优先，保留 S3 SigV4 与有界限流以满足零 Tokio/可控时钟/RFC 9457 契约，暂不引入 Cedar（`tproject` 规范已明确退役）与 Apalis（SQLx `0.9` 与当前 PG `0.8` + `rusqlite` 不兼容）。

### 0.2 `0.3.0` 本仓实时验收记录（2026-12-25，16 子包 + 架构与安全重构后）

- **关联现行 `0.3` 文档**：[README.md](../README.md)｜[架构设计规范](architecture.md)｜[DOP / FCIS 工程指南](dop-fcis-guide.md)｜[`sport` 迁移指南](migration/sport.md)｜[`tproject` 迁移指南](migration/tproject.md)
- **验收范围与边界界定**：下表记录当前 **16 子包** 在完成 IAM/OIDC 集成及 Wave 0–4 安全/并发/结构加固（`PgIamStore` 锁内 `check_session_standing` 与 `accounts -> sessions` 确定性锁序、`RateLimiter` $O(1)$ LRU、`LocalFsStorage`/`S3Storage` 阻塞卸载与就绪舱壁隔离、`retry.rs` 去白盒复制、`xtask` `pure/**`/`model/**` 纯度及 `<= 1400` 生产 SLOC 棘轮门禁）后的实时执行结果；本机无本地 PostgreSQL/Docker 实例，6 项真实 PG 集成测试为 `skipped`，**不视为真实 PostgreSQL 数据库已验收**，仍须在含一次性 PG 的 CI/开发环境中执行第 `0.3` 节第 5 条命令。

| 检查项（16 子包最新实测） | 执行命令 / 条件 | 结果 | 统计说明 |
| :--- | :--- | :--- | :--- |
| **一键架构与全矩阵门禁** | `cargo run --frozen -p xtask -- verify` | **exit 0** | 架构 DAG、纯核/子目录 AST、`<= 1400` SLOC 棘轮、依赖隔离、`fmt`、`clippy -D warnings`、全特性 `--lib` check 均通过 |
| **工作区全特性测试** | `workspace --all-features`（`libs`/`bins`/`tests`） | **417 passed / 6 ignored** | 6 个 ignored 为真实 PG 集成测试（`SVRKIT_TEST_PG_URL unset`，显式 `skipped`） |
| **文档测试（doctests）** | `--doc --workspace --all-features` | **26 passed** | 含 `README.md` 示例校验 |
| **示例内置测试** | 3 个可编译示例 | **12 passed** | `minimal` **3**、`modular-fcis-api` **6**、`streaming-sse` **3** |
| **独立复跑契约套件** | `integration` / `compatibility` / `iam_contracts`（`--all-features`） | **14 / 26 / 7 passed** | `compatibility` 为 `sport=11`、`tproject=15`；`iam_contracts` 覆盖全部 7 个 IAM 契约套件（属上述 `workspace` 子集） |
| **独立 Feature 矩阵** | `xtask verify` 逐项先 `check --lib` 后 `test` | **全绿** | 根 Feature 矩阵 **43 组** + 子包矩阵 **29 组**全通过 |
| **Rustdoc 零警告检查** | `RUSTDOCFLAGS='-D warnings' cargo doc --frozen --no-deps --workspace --all-features` | **exit 0** | 全工作区公开文档与链接零警告 |
| **文本卫生与棘轮检查** | `git diff --check` & `review_scan.py ratchet` | **exit 0** | 无尾部空白/冲突标记；`sloc_over_limit = 0`、`bare_suppression_comments = 0` |

### 0.3 可复验标准命令

```bash
# 1. 0.3 一键架构不变量与全矩阵门禁（含 iam_contracts 与全部 IAM/OIDC 隔离规则）
cargo run --frozen -p xtask -- verify

# 2. 全工作区 rustdoc 零警告与 README doctests（含仅 server,testing 组合）
RUSTDOCFLAGS='-D warnings' cargo doc --frozen --no-deps --workspace --all-features
cargo test --frozen -p svrkit --doc --all-features
cargo test --frozen -p svrkit --doc --no-default-features --features server,testing

# 3. IAM 契约与 OIDC 传输专项测试
cargo test --frozen -p svrkit --test iam_contracts --all-features
cargo test --frozen -p svrkit-iam --no-default-features --features access,identity,password
cargo test --frozen -p svrkit-http-client --no-default-features --features oidc

# 4. 单独复核零 Tokio / 默认特性 / IAM / OIDC / 测试隔离（排除 dev-dependencies）
cargo tree -p svrkit --no-default-features -e normal
cargo tree -p svrkit --no-default-features --features http -e normal
cargo tree -p svrkit --no-default-features --features iam -e normal
cargo tree -p svrkit --no-default-features --features iam-oidc -e normal
cargo tree -p svrkit -e normal
cargo tree -p svrkit --no-default-features --features testing -e normal

# 5. 条件真实 PostgreSQL 集成测试（必须仅指向专用一次性测试库，严禁共享/生产库）
SVRKIT_TEST_PG_URL="postgres://postgres:postgres@127.0.0.1:5432/svrkit_disposable_test" \
  cargo test --frozen -p svrkit-postgres --test postgres -- --ignored
```

---

## 以下为 `0.2` 历史交付与验收归档（2026-12-24）

- **历史状态（`0.2`）**：`WP-0A` / `WP-0B` ~ `WP-7` 已完成仓库内代码、文档、示例与契约测试交付，并通过主会话独立验收（**2026-12-24**）。
- **架构原则**：**小型稳定纯核 + 每组件独立纯决策 + 可选适配器 + 应用组合根**（DOP / FCIS 与 `3+1` 切片为推荐落地实践，不强造空心样板）。
- **角色分工**：
  - **Composer 2.5**：只读探索（源码、符号与契约基线盘点，不修改文件）。
  - **Neon High**：按工作包 `Owned Paths` 编码与模块测试（先纯核单测，后薄外壳与模块集成测试）。
  - **主会话（Orchestrator）**：跨包契约协调、共享根文件（`Cargo.toml`、`src/lib.rs`、`src/prelude.rs`）合入与最终独立验收。
- **关联文档**（通用架构、教程与迁移细节见各专项文档，本文不重复展开）：
  - 概览与 Feature 选型：[README](../README.md)
  - 依赖 DAG、`SK-AR-01..08`、洋葱层与安全默认：[架构设计规范](architecture.md)
  - L1/L2/L3 弹性 FCIS 与 `3+1` 切片示例：[DOP / FCIS 工程指南](dop-fcis-guide.md)
  - 下游渐进替换对照表：[`sport` 迁移指南](migration/sport.md)｜[`tproject` 迁移指南](migration/tproject.md)

---

## 1. 阶段交付总览与 `0.2.0` 兼容映射

### 1.1 默认 / 可选组件分阶段交付表

> 依赖箭头约定：**`A → B`** 表示 crate `A` 在 `[dependencies]`（**normal 生产依赖**）中直接依赖工作区 crate `B`；`cargo tree -e normal` 用于区分生产依赖与 `[dev-dependencies]`。所有可选适配器均**不依赖 `svrkit-host`**。

| 阶段 | 组件 / Crate | 属性 | 根 Feature | 直接 normal 依赖（`A → B`） | 核心职责 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **WP-0A/0B** | `svrkit`（根门面）+ `xtask` | 默认基线 | `default = ["http", "host"]` | 仅聚合子包，无外部 normal 依赖 | Workspace 拆分、保留 `0.2.0` API 与未提交 `config` 改动、机械门禁 |
| **WP-1** | `svrkit-core` | 默认基线（零 Tokio） | 常驻（含 `--no-default-features`） | 无工作区依赖 | 小型稳定纯核：时间值、`TypedId`、`ApplicationError`/`ProblemPolicy`、分页、幂等/重试、成熟密码库封装 |
| **WP-1** | `svrkit-auth` | 可选纯核（零 Tokio） | `auth` | `→ core` | CSRF 双提交、HMAC `SignedTokenCodec`、不透明会话与 RFC 9700 刷新重放吊销 |
| **WP-0B** | `svrkit-config` | 默认基线（零 Tokio） | 常驻 + 可选 `toml`, `dotenv` | 无工作区依赖 | 保留原未提交 `config` 改动：`TomlConfigLoader`、AST `${ENV}` 插值、`SecretString`、`RuntimeEnv`、`ConfigIssues` |
| **WP-2** | `svrkit-runtime` | 默认同步 / 可选异步 | 同步常驻；`runtime` 启 `tokio` | 无工作区依赖 | 同步 `clock`/`cancel`/`ReadinessState`；异步 `Lifecycle`、`TaskSupervisor`、`ReadinessRegistry`、`CpuPool`/`run_cpu` |
| **WP-3** | `svrkit-http` | 默认组件 | `http`（默认） | `→ core, runtime[tokio], auth(opt)` | `protocol/` 纯核、`RouteGroup`/`AppBuilder`、`ParsedJson`、RFC 9110/5987、有界 SSE、`security` |
| **WP-4** | `svrkit-host` | 默认组件 | `host`（默认）+ 可选 `telemetry*`/`rustls-ring` | `→ core, config, runtime[tokio], http` | `ServerHost` 双阶段排空、`/health/{live,ready}`、重导出 `runtime::Readiness*`、组合根显式遥测辅助 |
| **WP-4** | `svrkit-testing` | 可选测试支持 | `test-support`（建议 dev-dep） | `→ core, runtime[tokio], http, host` | `TestContext` 共享时钟、`TestHost` 全动词、`CookieJar`/CSRF、SSE 帧与 Problem 断言 |
| **WP-5A** | `svrkit-openapi` | 可选适配器 | `openapi`, `openapi-{utoipa,schemars,scalar}` | `→ core` | 零框架 JSON-AST OpenAPI 3.1 审计与安全闭合、Canonical JSON、可选框架与 Scalar 适配 |
| **WP-5B** | `svrkit-client` | 可选适配器 | `client`（别名 `ai-client`）, `client-router` | `→ config, runtime[tokio]` | `parse_clean_url`、OpenAI/Gemini 协议纯核、`JsonTransport`（`reqwest` & `from_router`）、兼容 `AiClient` |
| **WP-6A** | `svrkit-storage` | 可选适配器 | `s3-presign`（零 Tokio）, `storage` | `→ core, runtime[tokio](opt: backend)` | SigV4（`GET`/`PUT`/`HEAD`/`DELETE`）纯核、`LocalFsStorage`/`S3Storage`、读写舱壁与 Range 读 |
| **WP-6B** | `svrkit-db-sqlite` | 可选适配器 | `db-sqlite` | `→ core, runtime[tokio]` | 1 写 N 读 WAL 池、`WriteLockWaitStats`、SHA-256 迁移器、事务内状态+JSON 幂等外壳 |
| **WP-6B** | `svrkit-db-postgres` | 可选适配器 | `db-postgres` | `→ core, runtime[tokio]` | 硬化 `PgPool`、角色/迁移校验、`assert_unnest_bounds!`、`advisory_lock` 幂等、Fail-Closed 事务重试 |
| **WP-6C** | `svrkit-mcp` | 可选适配器 | `mcp` | `→ core, http` | Streamable HTTP 安全网关、RFC 9728 元数据、`McpErrorPolicy`、`rmcp::ErrorData` 脱敏映射 |
| **WP-7** | 文档 / 示例 / 兼容套件 | 仓库交付物 | 全矩阵 | — | `README`、`docs/*`、3 个可编译示例、`tests/compatibility/main.rs`、`xtask` 全矩阵升级 |

### 1.2 原 `0.2.0` 公开模块与 Feature 向后兼容对照

| 原 `0.2.0` 路径 / Feature | 现归属子包 / Feature | 兼容说明 |
| :--- | :--- | :--- |
| `svrkit::config`、`toml`、`dotenv` | `svrkit-config`（根重导出 `config`） | 拆包前未提交的 `src/config/{loader,template}.rs` 等改动已完整迁移保留，符号零破坏 |
| `svrkit::crypto`、`error`、`idempotency` | `svrkit-core`（根重导出同名模块） | 密码/编码底层换用成熟纯 Rust 库（`sha2`/`hmac`/`subtle`/`base64`），原签名与向量不变；保留 `sanitize_server_problem_fields`、`ErrorChain`、`evaluate_stored_idempotency` |
| `svrkit::cancel`、`clock`、`host::Readiness*` | `svrkit-runtime`（`host` 重导出 `Readiness*`） | `--no-default-features` 下 `cancel`/`clock`/`ReadinessState` 零 Tokio；`host` 路径保持 `0.2.0` 兼容 |
| `svrkit::http`、`default = ["http", "host"]` | `svrkit-http`、`svrkit-host` | 保留 `problem_json_response`、`HttpStack`、`ObservationConfig`、`AppBuilder`、`with_liveness_route`/`with_readiness_route`、`with_on_shutdown` |
| `svrkit::ai_client`、`ai-client` | `svrkit-client`（`ai-client = ["client"]`） | 保留旧 `AiClientError` **9 变体**及 `AiClient::new`/`post_json`/`extract_first_choice_*` 兼容；多协议与流式新 API 独立返回 `AiCallError`（`Transport` \| `Protocol`） |
| `svrkit::s3_presign`、`s3-presign` | `svrkit-storage`（纯同步子集） | 新增显式 UNIX 秒纯函数 `presign_put_url_unix` / `format_amz_timestamps_unix`，保留原 `SystemTime` 外壳签名 |
| `svrkit::testing`、`test-support` | `svrkit-testing` | 保留 `TestHost::new`/`with_clock` 兼容，新增共享时钟 `TestContext` 与全动词/SSE/CookieJar 能力 |

---

## 2. 架构门禁与关键语义验收关注点

### 2.1 `SK-AR-01..08` 门禁划分（完整细则见 [architecture.md](architecture.md)）

- **机械门禁（`xtask verify` + 编译器 + Clippy）**：
  - `SK-AR-01`（`cargo metadata` 单向无环 DAG + 可选适配器禁依 `host` + 根包不拉外部 normal 依赖）；
  - `SK-AR-02`（`Cargo.toml` + `syn` AST 校验纯核零异步/I/O/系统时钟/env；辅以 `cargo tree -e normal` 核验生产依赖隔离）；
  - `SK-AR-06`（编译期 `const assert!` 校验 `size_of::<ApplicationError>() == size_of::<usize>()` + `CorruptFact` 短路单测）；
  - `SK-AR-07`（`syn` AST 仅扫描库生产源码 `src/**` 与 `crates/**/src/**`，不对 `tests/compatibility/**` 与 `docs/**` 禁产品名）；
  - `SK-AR-08`（全工作区 `#![forbid(unsafe_code)]` + `clippy --all-targets --all-features -- -D warnings`）。
- **人工架构评审（不可仅由脚本替代）**：
  - `SK-AR-03`（跨项目差异采用值类型 `*Policy`/`*Spec` 而非滥用 `dyn Trait`）；
  - `SK-AR-04` / `SK-AR-05`（边界强类型化、DB 锁内禁止 `.await` `run_cpu` 或出站网络 I/O）；
  - 组合根单例归属（库代码绝不静默安装全局 `tracing` subscriber 或全局 `rustls::crypto::CryptoProvider`）。

### 2.2 已落实的关键语义修正与验收要点

1. **出站 URL 校验边界修正（`svrkit-client`）**：`parse_clean_url` **仅做基础 URL 语法卫生校验**（严格 `http`/`https`、非空 Host、禁账密/Query/Fragment），**不等于出站授权，不单独构成完整 SSRF 防护**；Host/IP/出口白名单策略必须由应用侧强制执行。
2. **`ProblemAlias` 脱敏后单次映射（`svrkit-core`）**：未知 `5xx` 经 Fail-Closed 脱敏为 `INTERNAL_ERROR` 后，`ProblemPolicy::with_aliases` 仅对脱敏后的公开码执行**至多一次顺序映射**（忽略空白、不链式递归、绝不还原被脱敏细节）；新日志默认走 Fail-Closed `SafeDiagnostic` 并保留 `0.2` `ErrorChain` 兼容。
3. **提取器与条件请求边界（`svrkit-http`）**：
   - `ParsedJson<Raw, Domain>` 仅将域校验/转换错误映射为 `422`（语法/结构错误 `400`、媒体类型 `415`、超体 `413`）；
   - `RequiredIdempotencyKey` 先去首尾 HTTP OWS，缺失返回 **`400 IDEMPOTENCY_KEY_REQUIRED`**（重复头返 `400 DUPLICATE_IDEMPOTENCY_KEY`），参数冲突按 `IdempotencyMismatchPolicy` 返 `422` 或旧 `409`；
   - `IfMatchVersion` 缺失返回 **`428 PRECONDITION_REQUIRED`**（不匹配返 `412`）；
   - 同时提供 `conditional_immutable_response` 与 **`conditional_cookie_response`**（Cookie 鉴权资源 `304` 保持 `private, no-cache` + `Vary: Cookie` + 真实 `Content-Length`，`HEAD` 短路不读体）；`405 Method Not Allowed` 携带 RFC 9110 `Allow` 头。
4. **`McpErrorPolicy` 与真实鉴权边界（`svrkit-mcp`）**：默认 `McpErrorPolicy::default()` 保持标准 `rmcp` 错误码与 `5xx`/`CorruptFact` `data: None` 脱敏，并允许消费端按策略定制映射/包装而不改变安全防线；**网关绝不以 `Authorization: Bearer` 头存在性代替鉴权**，调用方必须注入真实 `BearerVerifier`（`BearerAuthPolicy::Verified`）或显式 `BearerAuthPolicy::DelegatedToUpstream`。
5. **流式、并发与真实 PG 事务重试关注点**：
   - `CpuPool`/`run_cpu` 协作取消不强杀 OS 线程，**`OwnedSemaphorePermit` 由实际 `spawn_blocking` 闭包持有直至退出**；
   - SSE 强制有界背压（`Block`/`DropNewest`/`DisconnectSlowSubscriber`）、生产者与订阅分离（`SequencedSseHub` 断连不误杀生产者）、可控时钟 `ManualSseClock`；`RouteGroup` `ConcurrencyBudget` 覆盖完整响应体生命周期；
   - 事务重试仅限只读或显式可重放事务的 `RetryClass::Transient`，`CorruptFact` 短路 `Permanent`，提交未知失败归类 `RetryClass::UnknownOutcome` 严禁盲重试；
   - **真实 PostgreSQL 17.11 集成验收中发现并已修正**：批量幂等 SQL 修正为多列 `ROWS FROM (pg_catalog.unnest(...))` 形式，以及 `PgSessionConfig` 分离并各自安全钳制 `statement_timeout` 与 `lock_timeout`。

---

## 3. 工作包交付与可复验验收记录（`WP-0A` ~ `WP-7`）

### `WP-0A`：基线锁定与只读盘点

- **角色 / 依赖**：Composer 2.5（只读探索）→ 主会话签认｜前置：无
- **Owned Paths**：无（只读）
- **已实现交付**：锁定 `0.2.0` 拆包前公开符号表、Feature 矩阵、未提交 `config` 改动迁移清单及拆包前测试基线（`--all-features` **60 unit + 8 integration**；`--no-default-features` **19 unit + 1 integration**）。
- **已验证范围**：基线数量与公开导出核对完毕，未修改任何源码。

### `WP-0B`：Workspace 拆包、无损迁移与 `xtask` 机械门禁

- **角色 / 依赖**：Neon High（编码 + 测试）→ 主会话合入验收｜前置：`WP-0A`
- **Owned Paths**：`Cargo.toml`、`clippy.toml`、`xtask/**`、`crates/{core,auth,config,runtime,http,host,testing,client,storage}/**`、`src/**`、`tests/integration.rs`
- **已实现交付**：建立 Cargo Workspace 与 9 个首批子包（后续 `WP-5A`/`WP-6B`/`WP-6C` 补齐至 13 子包 + `xtask`）；无损迁移未提交 `config` 改动至 `svrkit-config`、同步 `clock`/`cancel` 及 `Readiness*` 至 `svrkit-runtime`、旧 `ai_client`/`s3_presign` 过渡安放至 `svrkit-client`/`svrkit-storage`；构建 `xtask` 实现 `SK-AR-01`/`02`/`07`/`08` 与 `cargo tree -e normal` 隔离校验。
- **可复验 AC**：`cargo run --locked -p xtask -- verify` 退出码 `0`；原有 8 个 `tests/integration.rs` 回归全绿；`cargo tree -p svrkit --no-default-features -e normal` 零 Tokio。

### `WP-1`：`svrkit-core` 小型稳定内核与独立纯 `svrkit-auth`

- **角色 / 依赖**：Neon High｜前置：`WP-0B`｜根导出由主会话合入
- **Owned Paths**：`crates/core/**`、`crates/auth/**`
- **已实现交付与关键符号**：
  - `svrkit-core`：成熟密码/编码库封装（`sha256*`/`hmac_sha256`/`constant_time_eq`/`base64*`）；`EpochMicros`/`EpochMs`/`EpochSecs`、`TypedId<Tag>` + `define_id_type!`、`IdempotencyKey`/`IdempotencyScope`/`IdempotencyPolicy`、`PureOrigin`；指针大小 `ApplicationError`、`CorruptFact`、`ValidationErrors`、`ProblemPolicy` + `ProblemAlias` + `render_problem`、`SafeDiagnostic`、`PageLimit`/`GridPage`/`encode_bounded_json_cursor`；`IdempotencyMismatchPolicy::{Rejected422, Conflict409}`、`RetryClass::{Transient, Permanent, UnknownOutcome}`、`CommitPhase`、`classify_sqlstate_in_phase`。
  - `svrkit-auth`：`derive_csrf_token`/`verify_csrf_token`、`SignedTokenCodec`、`evaluate_access_session`、`decide_refresh_rotation`（RFC 9700 `RefreshDecision::{Rotated, RejectUnauthorized, RevokeFamilyAndReject}`）。
- **已验证范围与可复验 AC**：编译期断言 `size_of::<ApplicationError>() == size_of::<usize>()` 与 `size_of::<Result<(), ApplicationError>>() == size_of::<usize>()`；覆盖 `sport`/`tproject` Problem 黄金快照（小写镜像 `code`、`detail`/`title` 回退、`corrupt_fact` 脱敏、`ProblemAlias` 单次映射、显式 `type`/`requestId`）、RFC 9700 家族重放吊销及 `UnknownOutcome`/`CorruptFact` 分类；`cargo test -p svrkit-core -p svrkit-auth` 全绿。

### `WP-2`：`svrkit-runtime` 同步/双模取消、分级监督、多源就绪与 CPU 舱壁

- **角色 / 依赖**：Neon High（与 `WP-5A` 并行）｜前置：`WP-1`
- **Owned Paths**：`crates/runtime/**`
- **已实现交付与关键符号**：同步零 Tokio 常驻 `EpochClock`、`CancelToken`、`CancelOnDrop`、`ReadinessState`；`tokio` 特性下启用 `CancelToken::cancelled()`、`Lifecycle`、`ShutdownSignal`、`TaskSupervisor`（`spawn_critical` / `spawn_one_shot` + `OneShotFailurePolicy` / `spawn_periodic` + `PeriodicTask`）、多探针并发 `ReadinessRegistry`（兼容 `Readiness`/`ReadinessMonitor`/`ReadinessSnapshot`）、`CpuPool`/`run_cpu`/`try_run_cpu`/`CpuControl`（`OwnedSemaphorePermit` 移入 `spawn_blocking` 闭包持有，传播 `tracing::Span` 与 `Dispatch`）。
- **已验证范围与可复验 AC**：验证 `spawn_one_shot` 正常返回不触发 `early_exit`、`spawn_critical` 异常退出触发 `early_exit`、Drop `run_cpu` Future 后协作置位取消且 permit 直到闭包退出才归还、`ReadinessRegistry` 多探针超时/失败/过期/停机判定；`cargo test -p svrkit-runtime --no-default-features`（零 Tokio）与 `--all-features` 全绿。

### `WP-3`：`svrkit-http` 纯协议核、请求生命周期、路由组策略、SSE 与安全边界

- **角色 / 依赖**：Neon High｜前置：`WP-1`、`WP-2`
- **Owned Paths**：`crates/http/**`
- **已实现交付与关键符号**：按 `protocol/`、`routing/`、`request/`、`response/`、`middleware/`、`security/`、`admission.rs` 组织。
  - `protocol/`：RFC 9110 强/弱 ETag 与 `*`/列表解析比较（`parse_if_match_version`、`evaluate_if_match`、`evaluate_if_none_match`）、RFC 5987 `format_content_disposition_attachment`；
  - `request/`：Problem-JSON 化 `Json`/`Query`/`Path`、`ParsedJson<Raw, Domain>`（仅域校验错 `422`）、`OptionalIdempotencyKey`/`RequiredIdempotencyKey`（缺必填 `400 IDEMPOTENCY_KEY_REQUIRED`）、`IfMatchVersion`（缺失 `428`）/`IfMatchVersionAllowZero`、`PreconditionHeaders`；
  - `response/`：`ApiError`、`ProblemPolicyLayer`、`ReplyWithEtag<T>`、`conditional_immutable_response`、`conditional_cookie_response`、`attachment_response`、有界背压 SSE（`SseConfig`/`SseBackpressure`/`ManualSseClock`/`spawn_sse_response`/`SequencedSseHub`/`spawn_sequenced_sse_response`）；
  - `routing/` & `middleware/` & `security/`：泛型 `ServerModule<S>`/`RouteGroup<S>`/`AppBuilder<S>`、`HttpStack` + `ObservationConfig` 单 `http.request` Span、`with_problem_fallbacks`（`404` + RFC 9110 `405 Allow`）、`HttpMetricsCollector`、Keyed Token-Bucket `RateLimiter`、`SecurityHeadersConfig`、`__Host-` Cookie 与双凭证冲突拒绝、`Origin` + Double-Submit CSRF（`auth` 特性）、`concealed_not_found()`、`SecurityAuditSink`。
- **已验证范围与可复验 AC**：覆盖全部状态码契约（`400`/`404`/`405+Allow`/`408`/`412`/`413`/`415`/`422`/`428`/`429`）、异构 `RouteGroup` 隔离与单 Span 断言（`crates/http/tests/span_count.rs`）、RFC 9110 与 `conditional_cookie_response`、SSE 背压/断连解耦/可控时钟；`cargo test -p svrkit-http --no-default-features` 与 `--all-features` 全绿。

### `WP-4`：`svrkit-host` 组合根编排与 `svrkit-testing` 全功能测试宿主

- **角色 / 依赖**：Neon High（与 `WP-6C` 并行）｜前置：`WP-2`、`WP-3`｜根 `src/prelude.rs` 由主会话合入
- **Owned Paths**：`crates/host/**`、`crates/testing/**`
- **已实现交付与关键符号**：
  - `svrkit-host`：`ServerHost` / `HostBuild` 双阶段排空（`with_before_drain` / `with_after_drain` 及兼容别名 `with_on_shutdown`）、标准 `health_router`（`/health/live` `200 SERVICE_LIVE`、`/health/ready` `200 SERVICE_READY` / 脱敏 `503 SERVICE_NOT_READY`）、重导出 `runtime::Readiness*`；可选 `telemetry-tracing`（`try_init_tracing`）与 `rustls-ring`（`ensure_rustls_ring_provider`）仅由应用 `main` 显式调用。
  - `svrkit-testing`：`TestContext`（共享可推进 `EpochClock`、`HostContext`、`HttpMetricsCollector`）、`TestHost` 全动词、`CookieJar`、`TestCsrfConfig`、条件头与 `assert_problem`/`sse_frames`。
- **已验证范围与可复验 AC**：覆盖活跃 SSE 长连接下 `before_drain` 防排空死锁（`crates/host/tests/host_lifecycle.rs`）、独立进程校验 Ring 与其他 `CryptoProvider` 安装语义（`telemetry_ring_install.rs` / `telemetry_other_provider.rs`）、`TestContext::advance_clock` 同步推进应用与观测时钟；`cargo test -p svrkit-host -p svrkit-testing --all-features` 全绿。

### `WP-5A`：`svrkit-openapi` JSON-AST 契约治理与可选框架适配

- **角色 / 依赖**：Neon High（与 `WP-2` 并行）｜前置：`WP-1`
- **Owned Paths**：`crates/openapi/**`
- **已实现交付与关键符号**：零框架 JSON-AST 纯审计核（OpenAPI `3.1.x`、本地 `$ref` 可达性与孤儿 Schema、路径 kebab-case 策略、`{param}` 参数对称性、`operationId` 唯一性、`audit_security_closure` 完整支持顶层 `security` 继承/操作级覆盖/`[]` 匿名/`{}` 可选认证、Canonical JSON、`verify_or_export_openapi`）；可选特性 `utoipa`（`UtoipaMerger`）、`schemars` 归一化、`scalar`（不依赖 `host`）。
- **已验证范围与可复验 AC**：`crates/openapi/tests/audit_kernel.rs` 与 `adapters.rs` 覆盖全部诊断与安全语义分支；`cargo test -p svrkit-openapi --no-default-features` 与 `--all-features` 全绿。

### `WP-5B`：`svrkit-client` S2S 传输与流式 AI 客户端

- **角色 / 依赖**：Neon High（与 `WP-3`/`WP-6A`/`WP-6B` 并行）｜前置：`WP-1`、`WP-2`
- **Owned Paths**：`crates/client/**`
- **已实现交付与关键符号**：纯 URL 语法卫生校验 `parse_clean_url`（明确不等于完整 SSRF 防护）、OpenAI Chat Completions 与 Gemini `:generateContent` 请求/响应/SSE `data:` 纯解析器；`JsonTransport`（显式局部 `rustls` Ring + `webpki-roots`、禁重定向/自动重试、三级超时 `first_byte_timeout`/`chunk_idle_timeout`/`total_wall_timeout`、`max_response_bytes`、`CancelToken`、密钥脱敏；可选 `router` 特性支持 `from_router`/`from_handler` 零端口替身）；旧 `AiClientError`（9 变体）0.2 兼容与新 `AiCallError` 独立。
- **已验证范围与可复验 AC**：`crates/client/tests/compat_02.rs` 与内存路由测试覆盖 GET/POST/SSE 分块流/超时/取消/无全局 `CryptoProvider` 构造（**未连真实外部 AI 上游**）；`cargo test -p svrkit-client --no-default-features` 与 `--all-features` 全绿。

### `WP-6A`：`svrkit-storage` SigV4 纯核与对象存储外壳

- **角色 / 依赖**：Neon High（与 `WP-3`/`WP-5B`/`WP-6B` 并行）｜前置：`WP-1`、`WP-2`
- **Owned Paths**：`crates/storage/**`
- **已实现交付与关键符号**：零 Tokio SigV4 纯核（`PUT`/`GET`/`HEAD`/`DELETE` 预签名与请求头签名、显式 UNIX 秒、安全路径段、`content_addressed_key`、兼容 `0.2` `s3_presign`）；`backend` 特性提供 `ObjectStorage`（`LocalFsStorage` 原子临时文件写入与过期清理、`S3Storage`、读写 `Semaphore` 舱壁、SHA-256 校验、`get_range`、就绪探针，不依赖 `host`）。
- **已验证范围与可复验 AC**：覆盖标准 SigV4 向量、`LocalFs` 摘要校验与 `get_range` 越界（**未连真实 AWS S3/R2 远端**）；`cargo test -p svrkit-storage --no-default-features`（零 Tokio）与 `--all-features` 全绿。

### `WP-6B`：`svrkit-db-sqlite` 与 `svrkit-db-postgres` 数据库适配器

- **角色 / 依赖**：Neon High（与 `WP-3`/`WP-5B`/`WP-6A` 并行）｜前置：`WP-1`、`WP-2`
- **Owned Paths**：`crates/db-sqlite/**`、`crates/db-postgres/**`
- **已实现交付与关键符号**：
  - `svrkit-db-sqlite`：1 写 N 读 WAL 池（`PRAGMA query_only = ON`）与 `:memory:` 模式、`WriteLockWaitStats`、SHA-256 `_schema_migrations`（篡改报 `CorruptFact`）、事务内状态+JSON 幂等外壳、显式 `classify_rusqlite_error`。
  - `svrkit-db-postgres`：`PgPoolConfig::hardened`（`search_path = pg_catalog` + 分离并钳制 `statement_timeout`/`lock_timeout`/`idle_in_transaction_session_timeout` + `after_release` 脏事务淘汰）、`verify_runtime_role`、迁移清点、`assert_unnest_bounds!`、`PgIdempotencyStore`（`pg_advisory_xact_lock` + 多列 `ROWS FROM (pg_catalog.unnest(...))` 批量收据）、孤儿规则合规的 `classify_sqlx_error_in_phase`/`PgSqlxError` 与 `retry_read_only_tx`/`retry_idempotent_tx`（`UnknownOutcome` 不盲重试、`CorruptFact` 短路 `Permanent`）。
- **已验证范围与可复验 AC**：`crates/db-sqlite/tests/sqlite_integration.rs` 验证 WAL 并发读不阻塞写与防误写；`crates/db-postgres` 单测覆盖 SQL 钳制/分类/边界断言，且默认 ignored 的 5 个真实 PG 集成测试（`crates/db-postgres/tests/postgres.rs`）已在专用一次性 PostgreSQL 17.11 实例上实跑 `5/5` 通过（并据此修正多列 `ROWS FROM` 与分离语句/锁超时）。

### `WP-6C`：`svrkit-mcp` Streamable HTTP MCP 安全网关

- **角色 / 依赖**：Neon High（与 `WP-4` 并行）｜前置：`WP-1`、`WP-3`
- **Owned Paths**：`crates/mcp/**`
- **已实现交付与关键符号**：无状态 `McpGatewayLayer`（`Host`/`:authority` 与 `Origin` 白名单 `403`、禁 `Cookie` `401 + WWW-Authenticate`、含 chunked 的 `64 KiB` 体限 `413`、无条件 `no-store`）、显式 `BearerAuthPolicy::{Verified(Arc<dyn BearerVerifier>), DelegatedToUpstream}`、RFC 9728 `protected_resource_metadata_router`、`McpErrorPolicy` 与 `map_application_error_to_jsonrpc_with_policy`（映射真实 `rmcp::ErrorData`）。
- **已验证范围与可复验 AC**：`crates/mcp/tests/mcp_gateway.rs` 覆盖全部安全拒止与脱敏路径（**未连真实外部 OAuth 身份服务**）；`cargo tree -p svrkit-mcp -e normal` 不含 `svrkit-host`，默认 `svrkit` 不含 `rmcp`。

### `WP-7`：文档体系、可编译示例与受覆盖契约兼容终验

- **角色 / 依赖**：Neon High（文档/示例/兼容套件/xtask 升级）→ 主会话（合并根导出与独立终验）｜前置：`WP-0` ~ `WP-6`
- **Owned Paths**：`README.md`、`docs/{architecture,dop-fcis-guide}.md`、`docs/migration/{sport,tproject}.md`、`examples/**`、`tests/compatibility/**`、`xtask/**`
- **已实现交付**：
  - 完整文档：`README.md`、`docs/architecture.md`、`docs/dop-fcis-guide.md`、`docs/migration/{sport,tproject}.md`；
  - 3 个可编译带内置测试示例：`examples/minimal`（3 tests）、`examples/modular-fcis-api`（4 tests）、`examples/streaming-sse`（2 tests）；
  - Cargo 自动发现的双端受覆盖契约测试 `tests/compatibility/main.rs`（`sport_contracts.rs` **9** tests + `tproject_contracts.rs` **14** tests = **23** tests）；
  - `xtask/src/matrix.rs` 升级为先 `cargo check --lib` 再 `cargo test` 的完整动态矩阵 + doctest 数量断言 + `SVRKIT_TEST_PG_URL` 显式状态报告。
- **已验证范围与可复验 AC**：见第 4 节主会话独立验收证据。

---

## 4. 主会话独立验收证据与范围边界（2026-12-24）

### 4.1 验收环境与量化结果

- **验收环境**：Cargo `1.100.1` / `aarch64-apple-darwin`（`--locked`）
- **拆包前基线（`WP-0A`）**：`--all-features` **60** unit + **8** integration；`--no-default-features` **19** unit + **1** integration。
- **主会话独立验收记录（2026-12-24）**：

| 检查项 | 执行命令 / 条件 | 结果 | 关键统计说明 |
| :--- | :--- | :--- | :--- |
| **一键架构与全矩阵门禁** | `cargo run --locked -p xtask -- verify` | **exit 0** | 覆盖 DAG、`syn` AST、`cargo tree -e normal`、fmt、`clippy --all-targets --all-features -- -D warnings` 与完整测试矩阵 |
| **工作区全特性测试** | 上述 `xtask verify` 内执行（lib/bins/tests） | **319 passed** | 包含原 `tests/integration.rs` **8** 个与 `tests/compatibility` **23** 个（`sport` **9** + `tproject` **14**）为其子集，**不重复相加** |
| **独立 Feature 编译/测试矩阵** | `xtask verify` 逐项先 `check --lib` 后 `test` | **全绿** | 根包 **27 组**（无默认 1 + 默认 1 + 22 单开 + 2 组合 `toml,dotenv` 与 `http,auth` + 全开 1）+ 子包 **7 组**（基础 3 纯核组 + 6 个可选特性子包逐项 `--no-default-features`） |
| **文档测试（doctests）** | `--doc --workspace --all-features` | **20 passed** | 含 `README.md` 示例校验（高于门槛 `>= 10`） |
| **示例内置测试** | 3 个可编译示例 | **9 passed** | `minimal` **3** / `modular-fcis-api` **4** / `streaming-sse` **2** |
| **真实 PostgreSQL 集成测试** | 一次性 **PostgreSQL 17.11** 实例 + `SVRKIT_TEST_PG_URL` | **ran (passed) 5/5** | 覆盖默认 ignored 的 5 个 PG 集成测试；干净环境未设该变量时保持 ignored 并显式报告 `skipped` |
| **Rustdoc 零警告检查** | `RUSTDOCFLAGS='-D warnings' cargo doc --no-deps --workspace --all-features --locked` | **exit 0** | 全工作区公开文档与 intra-doc 链接零警告 |

### 4.2 可复验标准命令

```bash
# 1. 全仓架构不变量、依赖隔离 (-e normal)、fmt、clippy 与 27+7 独立矩阵一键验收
cargo run --locked -p xtask -- verify

# 2. 全工作区 Rustdoc 零警告校验
RUSTDOCFLAGS='-D warnings' cargo doc --no-deps --workspace --all-features --locked

# 3. 单独复核生产依赖隔离（排除 [dev-dependencies]）
cargo tree -p svrkit --no-default-features -e normal
cargo tree -p svrkit -e normal

# 4. 条件真实 PostgreSQL 集成测试（仅限专用一次性测试实例，禁止指向共享/生产库）
SVRKIT_TEST_PG_URL="postgres://postgres:postgres@127.0.0.1:5432/svrkit_disposable_test" \
  cargo test --locked -p svrkit-db-postgres --test postgres -- --ignored
```

### 4.3 未覆盖范围与接入前约束声明

1. **受覆盖契约 ≠ 外仓已完成迁移**：`tests/compatibility` 仅证明本仓库已覆盖声明的 23 项 `sport`/`tproject` 契约向量，**不宣称**两个外部业务仓已完成代码迁移或现网 100% 等价；外仓替换后仍须执行各自的下游端到端回归测试。
2. **外部云与身份服务未实连**：本仓库验收未连接真实 AWS S3 / Cloudflare R2、真实 OpenAI / Gemini 上游或真实外部 OAuth 身份提供方（均通过标准向量、内存路由或本地文件系统验证）。
3. **条件 PG 测试纪律**：未配置 `SVRKIT_TEST_PG_URL` 的干净环境中，5 个 PG 集成测试会显式报告 `skipped (SVRKIT_TEST_PG_URL unset)`；若需实跑，必须指向可销毁的专用一次性数据库实例。
4. **调用方安全落地责任**：接入 `svrkit-mcp` 时必须在服务端提供真实 `BearerVerifier` 或上游认证层；接入 `svrkit-client` 时必须在应用侧补充 Host/IP 出口授权策略；全局 `tracing` 与 `rustls` Provider 仅在应用二进制 `main` 中显式决定。
