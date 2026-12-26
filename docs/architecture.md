# `svrkit` (`0.4.0`) 架构设计规范

本文档定义 `svrkit` `0.4.0` 工作区的实际直接依赖图、架构不变量（`SK-AR-01..08` 与 `G1–G6` 认知结构门禁）、能力归属规则（`R0–R4`）、机制与策略边界、HTTP 请求与服务宿主生命周期、超时/取消与资源所有权语义、真实安全保证及验证边界。

> **Version Migration（`0.3.0 → 0.4.0`）**：`0.4.0` 收敛了出站授权策略、双后端幂等/Store 对称性、错误向 `ApplicationError` 的统一转换及门面卫生；完整破坏性变更与弃用对照见 [docs/migration/0.3-to-0.4.md](migration/0.3-to-0.4.md)。

---

## 1. Workspace 拓扑与实际直接依赖 DAG

工作区包含 **20 个子包**，按职责归入 `crates/{base,security,web,storage,ai,ext}/<pkg>`（分组目录不设 `Cargo.toml`，目录层级严格偏序：`L0 base < L1 security < L2 {web, storage} < L3 {ai, ext}`，仅显式白名单放行 `object-store → http-client` 单向边），另于根目录保留门面 `svrkit` 与验证器 `xtask`。约定：**`A → B`** 表示 crate `A` 在 `[dependencies]`（**normal 生产依赖**，对应 `cargo tree -e normal`）中实际直接依赖工作区 crate `B`；`(opt: <feature>)` 表示仅在对应 Feature 启用时拉入。白名单与目录层号偏序由 [xtask/src/dag.rs](../xtask/src/dag.rs) 与根 [Cargo.toml](../Cargo.toml) 共同锁定。

```text
# L0 crates/base/（3 个常驻子包：底座与零 Tokio 纯决策核，默认零 Tokio）
svrkit-core        (crates/base/core)              无工作区依赖；协议无关纯核，统一 Secret/SecretString、EpochMs、Money/分摊原语、Outbox 纯决策、无 HTTP/Problem/SQLSTATE
svrkit-config      (crates/base/config)            → svrkit-core；opt: toml, dotenv
svrkit-runtime     (crates/base/runtime)           → svrkit-core（typed EpochClock::now() -> EpochMs）；opt: tokio 启异步监督/阻塞池/OutboxWorker

# L1 crates/security/（2 个子包：零 Tokio 协议无关认证/授权纯决策核；传输/中间件安全适配归各协议域，基础 Secret/crypto 留 base/core）
svrkit-auth        (crates/security/auth)          → svrkit-core（零 Tokio 纯认证决策核）
svrkit-iam         (crates/security/iam)           → svrkit-core (opt: access/identity/password), svrkit-auth (opt: identity)（default = []；零 Tokio；opt: password → argon2）

# L2 crates/web/（6 个子包：纯 HTTP 协议/SSE、Axum 集成、运行宿主、测试、OpenAPI 与出站客户端）
svrkit-http        (crates/web/http)               → svrkit-core（零 Tokio / 零 Axum 纯同步 HTTP 协议层，含 `sse`、`outbound` URL 策略与入站 `webhook` 验签核）
svrkit-axum        (crates/web/axum)               → svrkit-core, svrkit-http, svrkit-runtime[tokio], svrkit-auth (opt: auth), svrkit-iam (opt: iam-access/iam-identity/iam)
svrkit-server      (crates/web/server)             → svrkit-runtime[tokio], svrkit-config (opt: telemetry)（不依赖 svrkit-axum）
svrkit-testing     (crates/web/testing)            → svrkit-axum, svrkit-http, svrkit-runtime[tokio]（不依赖 svrkit-server）
svrkit-openapi     (crates/web/openapi)            → svrkit-core（opt: fs/axum/scalar/utoipa/schemars）
svrkit-http-client (crates/web/http-client)        → svrkit-core, svrkit-http, svrkit-runtime[tokio]（原生支持 OutboundUrlPolicy；无 svrkit-config；opt: router → axum/tower; opt: oidc → oauth2 5）

# L2 crates/storage/（3 个子包：SQL 持久化与对象存储，全部零 HTTP/Axum/server 及零领域扩展依赖）
svrkit-postgres    (crates/storage/postgres)       → svrkit-core, svrkit-runtime[tokio], svrkit-auth/svrkit-iam (opt: iam-*)（sqlx 0.8；含 Outbox `SKIP LOCKED`）
svrkit-sqlite      (crates/storage/sqlite)         → svrkit-core, svrkit-runtime[tokio], svrkit-auth/svrkit-iam (opt: iam-*)（rusqlite WAL；含 Outbox）
svrkit-object-store(crates/storage/object-store)   → svrkit-core, svrkit-runtime[tokio] (opt: backend), svrkit-http-client (opt: backend)（默认零 Tokio SigV4）

# L3 crates/ai/（2 个子包：多协议 LLM 客户端与 MCP 网关，全部禁止依赖 svrkit-server）
svrkit-llm         (crates/ai/llm)                 → svrkit-core, svrkit-http, svrkit-http-client, svrkit-runtime[tokio]（无 svrkit-config，零 Axum）
svrkit-mcp-gateway (crates/ai/mcp-gateway)         → svrkit-core, svrkit-http, svrkit-axum

# L3 crates/ext/（4 个领域中立扩展子包：默认零 Tokio 纯核，按需通过可选 Feature 向下依赖 storage/web，横向零耦合）
svrkit-ledger      (crates/ext/ledger)             → svrkit-core；默认零 Tokio（复式分录守恒/冲正/Hold-Capture-Release）；opt: sqlite → svrkit-sqlite；opt: postgres → svrkit-postgres
svrkit-notify      (crates/ext/notify)             → svrkit-core, svrkit-http；默认零 Tokio（消息/模板/签名/路由，复用 `svrkit-http` 出站 URL 策略与 Webhook HMAC）；opt: http → svrkit-http-client, svrkit-runtime[tokio]
svrkit-payment     (crates/ext/payment)            → svrkit-core；默认零 Tokio（PaymentIntent/RefundIntent 三阶段无锁状态机/乱序收敛/对账/4 方法 AsyncPaymentGateway Port）；opt: sqlite → svrkit-sqlite；opt: postgres → svrkit-postgres
svrkit-workflow    (crates/ext/workflow)           → svrkit-core；默认零 Tokio（pure FSM 与多模式审批核）；opt: sqlite → svrkit-sqlite；opt: postgres → svrkit-postgres

# 根门面（仅聚合工作区子包，无外部 normal 依赖；default = ["server"]）
svrkit             → svrkit-core, svrkit-config, svrkit-runtime (default-features = false)
                   + 17 个可选子包: auth / http / axum / server / testing / http-client /
                     iam / ledger / notify / payment / workflow / llm / object-store / openapi / sqlite / postgres / mcp-gateway
```

### 根门面 5 个 IAM Feature 组合边界（均无默认启用，弱依赖按需联动）

- `iam-access` → `svrkit-iam/access`（`access` / `execution` / `audit`；弱依赖对称联动 `svrkit-axum?/iam-access`、`svrkit-sqlite?/iam-access`、`svrkit-postgres?/iam-access`；单独启用零 Tokio、不含 `svrkit-auth`/`argon2`/`oauth2`）
- `iam-identity` → `svrkit-iam/identity`（`identity` / `account`；弱依赖对称联动 `svrkit-axum?/iam-identity`、`svrkit-sqlite?/iam-identity`、`svrkit-postgres?/iam-identity`；单独启用零 Tokio、不含 `argon2`/`oauth2`）
- `iam` → `["iam-access", "iam-identity"]`（单独启用零 Tokio，**不含 `iam-password` 与 `iam-oidc`**；与 `axum`/`sqlite`/`postgres` 组合时自动启用对应 IAM 适配器）
- `iam-password` → `svrkit-iam/password`（零 Tokio，不含 `svrkit-auth` 与隐式 OS RNG）
- `iam-oidc` → `["iam-identity", "http-client", "svrkit-http-client/oidc"]`（仅拉入有界出站 HTTP + `oauth2` 5 传输，不含 `server`/`axum`/`db`/`llm`/`iam-password`）

### 关键依赖隔离事实（由 [xtask/src/matrix.rs](../xtask/src/matrix.rs) `cargo tree -e normal` 机械检验）

1. **零 Tokio 同步子集**：`svrkit --no-default-features`、`svrkit-core`、`svrkit-auth`、`svrkit-http`、`svrkit-iam`（含 `access`/`identity`/`password` 及其任意组合）、`svrkit-config --no-default-features`、`svrkit-runtime --no-default-features`、`svrkit-object-store --no-default-features`、`svrkit-openapi --no-default-features`，以及根包单开 `http`、`http,auth`、`iam-access`、`iam-identity`、`iam`、`iam-password`、`iam,iam-password`、`toml,dotenv`、`s3-presign`、`auth`、`openapi` 均不拉入 `tokio`/`axum`/`tower`/`reqwest`/`oauth2`/`rusqlite`/`sqlx`/`rmcp`/`rustls`/`tracing-subscriber`；且全部纯 IAM 组合禁止拉入 `getrandom`/`rand`。
2. **宿主与测试/适配器双向解耦**：除根包 `svrkit` 外，**所有 15 个非宿主子包（含 `svrkit-testing`、`svrkit-axum` 与 `svrkit-iam`）均禁止 normal 依赖 `svrkit-server`**；同时 `svrkit-server` 本身仅依赖 `axum`、`svrkit-runtime[tokio]` 及可选 `svrkit-config`（`telemetry`），不反向依赖 `svrkit-axum`。
3. **垂直边界隔离**：
   - `telemetry`（仅 `tracing-subscriber` + `svrkit-config`）与 `rustls-ring`（仅 `rustls`）互不拉入；
   - `http-client` / `http-client-router` 不拉入 `svrkit-llm` 或 `oauth2`；`llm` 不拉入 `axum` 或 `oauth2`；`svrkit-http-client/oidc` 与 `router` 互斥隔离；`iam-oidc` 不拉入 `server`/`axum`/`sqlite`/`postgres`/`llm`/`iam-password`；
   - `sqlite` 与 `postgres` 彼此隔离且零 HTTP/Axum/客户端依赖；
   - `svrkit-axum` 仅在非默认 `auth` 特性下可选依赖 `svrkit-auth`；`svrkit-testing`（及根 `testing` 特性）默认不启用 `auth` / `svrkit-auth`，仅在显式启用 `auth` 特性时联动 `svrkit-axum/auth`；
   - `openapi-axum` / `openapi-scalar` 仅直接依赖 `axum`，不依赖 `svrkit-server` 或 `svrkit-axum`。
4. **Rust 孤儿规则约束**：适配器严禁为第三方类型直接实现 `svrkit-core` 的 Trait，统一通过显式纯映射函数（如 `classify_sqlx_error_in_phase`、`classify_rusqlite_error_in_phase`、`map_application_error_to_jsonrpc_with_policy`）或本地 Newtype（如 `ApiError`、`PgSqlxError`、`PgError`）桥接。

### 选型原则：成熟库优先、模块/Feature 优先与边界取舍

- **`SK-AR-01` 机械约束**：[xtask/src/dag.rs](../xtask/src/dag.rs) 通过允许边白名单拒绝未登记新包；根门面 `svrkit` 仅允许 `svrkit-core`、`svrkit-config`、`svrkit-runtime` 三个常驻 normal 依赖，其余 15 个子包均须声明为 `optional`；仅根包可 normal 依赖 `svrkit-server`。
- **模块 / Feature 优先（人工准则）**：新增能力默认先落现有包内 **module**；单一能力引入的可选依赖先通过 **feature** 隔离（如 `svrkit-object-store/backend`、`svrkit-http-client/oidc`、`svrkit-iam/{access,identity,password}`、`svrkit-openapi/*`）。仅当具备独立使用场景、module/feature 不足以表达隔离，且可用 `cargo tree -e normal` 或独立构建证明边界时，才经人工评审拆出新 package。
- **成熟库优先与实际选用**：优先复用经过审计的成熟生态 crate，避免重复实现密码学、敏感内存零化、取消唤醒、历法与 OAuth 传输契约：
  - `uuid`（`svrkit-axum` 生成 RFC 9562 UUIDv7 correlation ID；`svrkit-postgres` 幂等 `resource_id`）
  - `secrecy`（`svrkit-core` 统一提供 `Secret<T>` / `SecretString` 脱敏零化且禁 `Serialize`，由 `svrkit-config` 与 `svrkit-iam/password` 直接复用）
  - `zeroize`（`svrkit-auth` `Zeroizing` 清理 CSRF / `SignedTokenCodec` 敏感缓冲，叠加 `argon2/zeroize` 与 `secrecy` 内部零化）
  - `tokio-util`（`svrkit-runtime/tokio` `CancellationToken` 无丢唤醒异步等待，外层保留零 Tokio 原子快路径）
  - `jiff`（`default-features = false`，`svrkit-object-store` 零系统时钟/无 tzdb 的确定性 UTC 历法格式化）
  - `argon2`（`default-features = false, features = ["alloc", "password-hash", "zeroize"]`，`svrkit-iam/password` Argon2id `v=19` 与常量时间比较）
  - `oauth2`（`5`，`default-features = false`，`svrkit-http-client/oidc` 实现 `AsyncHttpClient` 供上游 `openidconnect` 调用）
  - （基础加密编码继续由 `sha2`、`hmac`、`subtle`、`base64`、`percent-encoding` 承担。）
- **保留少量内建实现的具体契约差异**：
  - **S3 SigV4 签名（`svrkit-object-store` 默认 `s3-presign`）**：要求零 Tokio、零隐式 `SystemTime::now()`（显式 UNIX 秒 + `jiff` 无 tzdb 格式化）、同时覆盖 `GET`/`PUT`/`HEAD`/`DELETE` 预签名与请求头签名、内置安全路径段/字节范围校验及零重量级云 SDK 依赖，与异步 SDK 契约不同。
  - **有界 Keyed Token-Bucket 限流（`svrkit-axum::middleware::rate_limit`）**：要求共享可控 `EpochClock`（支持测试固定/推进时钟）、硬上限 `max_keys` 与空闲/LRU 驱逐防高基数内存膨胀，并直接输出 RFC 9457 `429 RATE_LIMITED` + `Retry-After` + 可选 `X-RateLimit-*` 头，与通用限流库契约存在差异。
- **明确暂不引入的外部框架（不虚构产品能力）**：
  - **Cedar**：`tproject` 规范已明确将 Cedar 退役；当前通用授权决策由零 I/O 的 `svrkit-iam/access` 精确 scope/action/委托交集/OAuth 上限核承担，不引入额外策略语言运行时。
  - **Apalis**：其生态依赖 `sqlx 0.9` 等与当前工作区 PostgreSQL `sqlx 0.8` + SQLite `rusqlite`（非 SQLx SQLite）栈不兼容；工作区暂不引入统一持久化任务队列框架，不虚构未落地的队列调度能力。

---

## 2. 架构不变量（`SK-AR-01` .. `SK-AR-08`）与 0.3 机械边界门禁

| 编号 / 门禁 | 规则定义 | 类型 | 实际验证入口 |
| :--- | :--- | :--- | :--- |
| **`SK-AR-01`** | **单向无环 DAG、目录层号偏序与 Feature 门控**：严格执行允许边白名单（20 子包 + 根 + `xtask`）与 `L0 base < L1 security < L2 {web, storage} < L3 {ai, ext}` 目录层号偏序（仅放行 `object-store → http-client` 单向跨组边，`ext` 间横向零依赖）；全部适配器、`svrkit-iam` 与 `svrkit-testing` 禁止 normal 依赖 `svrkit-server`；`svrkit-testing` 默认与 `auth` 隔离；`svrkit-iam` / `svrkit-ledger` / `svrkit-notify` / `svrkit-payment` / `svrkit-workflow` 默认空特性且不默认拉入异步或数据库依赖；根包 `default = ["server"]` 不启用可选适配器/IAM/扩展/遥测/TLS/配置解析器；禁止全部 **10 个** `0.2` 已移除 Feature 别名回流。 | 机械门禁 | [xtask/src/dag.rs](../xtask/src/dag.rs) + [xtask/src/matrix.rs](../xtask/src/matrix.rs) |
| **`SK-AR-02`** | **纯核与纯协议零副作用**：`crates/base/core/src/**`、`crates/security/{auth,iam}/src/**`、`crates/web/http/src/**`、`crates/web/http-client/src/{url,retry}.rs`、`crates/ai/llm/src/{chat,sse}.rs`、`crates/storage/postgres/src/sqlstate.rs` 及所有 `**/protocol/**`、`**/pure/**`（含 `crates/ext/*/src/pure/**`）、`**/pure.rs`、`**/model.rs` 生产源码禁止引用异步/I/O/隐式 RNG crate（含 `oauth2`/`getrandom`/`rand`）、`std::{fs,net,env}`、`SystemTime::now`/`Instant::now`。 | 机械门禁 | [xtask/src/dag.rs](../xtask/src/dag.rs) + [xtask/src/audit.rs](../xtask/src/audit.rs) |
| **Core 协议纯洁性** | `crates/base/core/src/**` 禁止公开任何 HTTP 状态码（`status_code`/`with_status_override`）、RFC 9457 Problem（`ProblemDetails`/`ProblemPolicy`/`render_problem`）、`IdempotencyMismatchPolicy`、`classify_http_status`、`SQLSTATE`、`WebOrigin` 或 `EntityTag` 符号。 | 机械门禁 | [xtask/src/audit.rs](../xtask/src/audit.rs)（`verify_core_protocol_purity`） |
| **DB HTTP 隔离** | `crates/storage/{sqlite,postgres}/src/**` 与 `crates/ext/*/src/{sqlite,postgres}.rs` 禁止依赖或引用 `svrkit-http`/`svrkit-axum`/`axum` 及 `IdempotencyMismatchPolicy`/`Conflict409`/`Rejected422`/`Problem*`。 | 机械门禁 | [xtask/src/dag.rs](../xtask/src/dag.rs) + [xtask/src/audit.rs](../xtask/src/audit.rs)（`verify_db_http_isolation`） |
| **Prelude 符号预算** | 根 [src/prelude.rs](../src/prelude.rs) 公开导出符号数 `<= 15`，且严禁 `pub use ...::*` glob 重导出。 | 机械门禁 | [xtask/src/audit.rs](../xtask/src/audit.rs)（`verify_prelude_budget`） |
| **`SK-AR-03`** | **数据策略优于 `dyn Trait`**：跨项目差异以值类型建模（`ProblemPolicy`、`IdempotencyPolicy`、`IdempotencyMismatchPolicy`、`HttpDefaults`、`CsrfPolicy`、`OpenApiAuditPolicy`、`PgSessionConfig`、`McpErrorPolicy`）；仅在真实 I/O 或多后端边界使用 Trait（`ObjectStorage`/`AsyncObjectStorage`、`ObservationHook`、`BearerVerifier`/`AsyncBearerVerifier`、`IdentityAuthenticator`/`AsyncIdentityAuthenticator`、`SecurityAuditSink`），并以 Rust 2024 原生 RPITIT `Async*` 扩展 Trait + 毯式实现兼顾零 `Box::pin` 样板与 `Arc<dyn ...>` 兼容。 | 人工评审 | 公共 API 评审 |
| **`SK-AR-04`** | **Parse, Don't Validate**：边界输入在入口解析为不可构造非法状态的强类型值（`TypedId`、`IdempotencyKey`、`IdempotencyScope`、`WebOrigin`、`HttpBaseUrl`、`ObjectKey`、`QualifiedTable`、`ParsedJson<Raw, Domain>`）。 | 机械门禁 + 人工评审 | 边界单测 + API 评审 |
| **`SK-AR-05`** | **薄命令式外壳**：Handler、中间件与 DB 适配器仅编排「加载事实 → 纯决策 → 落副作用」；严禁持有数据库连接或 SQLite 写锁期间 `.await` `BlockingExecutor` 或出站网络 I/O。 | 人工评审 + 集成测试 | 代码评审 + 并发阻塞测试 |
| **`SK-AR-06`** | **指针大小错误与 Fail-Closed 损坏短路**：`size_of::<ApplicationError>() == size_of::<usize>()` 且 `size_of::<Result<(), ApplicationError>>() == size_of::<usize>()`；任何链上携带 `DataIntegrityError` 的错误强制归类 `ErrorExposure::CorruptFact`，重试首行短路 `RetryClass::Permanent`，对外映射为脱敏 `500 corrupt_fact` 且不可降级。 | 机械门禁 | [crates/base/core/src/error.rs](../crates/base/core/src/error.rs) 编译期 `const assert!` + 单测 |
| **`SK-AR-07`** | **库源码领域中立**：`src/**` 与 `crates/**/src/**` 生产源码（跳过 `#[cfg(test)]` 与文档注释）禁止出现下游产品词；`docs/**` 与 `tests/compatibility/**` 不受此限。 | 机械门禁 | [xtask/src/audit.rs](../xtask/src/audit.rs)（`verify_product_neutrality`） |
| **`SK-AR-08`** | **零 Unsafe 与严苛静态门禁**：全工作区 `#![forbid(unsafe_code)]`，Clippy `deny` `allow_attributes`、`unwrap_used`、`print_stdout`、`print_stderr`、`dbg_macro`、`todo`、`unimplemented`（见根 [Cargo.toml](../Cargo.toml)）。 | 机械门禁 | `cargo clippy --workspace --all-targets --all-features -- -D warnings` |
| **`G1–G6` 认知结构门禁** | **统一门面与双端对称机械约束**：`G1` 禁止 `pub mod pure` 外泄；`G2` 强制各库 `src/lib.rs` 纯门面化（零函数/类型实现，测试外置 `mod tests;`）；`G3` 禁止跨包非弃用同名公开类型定义；`G4` 强制根 `[features]` 与 `README.md` 选型表及 `src/lib.rs` 文档同步；`G5` 强制 `Sqlite<Domain>Store` / `Pg<Domain>Store` 公开方法对称；`G6` 强制 `storage`/`ext`/`ai`/`http-client` 业务错误实现 `From<E> for ApplicationError`。 | 机械门禁 | [xtask/src/ergonomics.rs](../xtask/src/ergonomics.rs)（allowlist 均已清零） |

---

## 2.1 认知人体工程学统一规范（`R0–R4`）与能力归属地图

- **`R0` 单一适配器归属规则**：持久化/协议适配器置于**能合法同时可见纯核与驱动的最低层 crate**——L3 扩展（`ledger`/`payment`/`workflow`）通过可选 `sqlite`/`postgres` Feature 向下集成存储；L0/L1 纯核（`iam`/`outbox`/`idempotency`）的存储适配器保留在 L2 存储包 `<domain>` 模块中，严禁 L1 反向依赖 L2。
- **`R1` 能力归属地图**：

| 能力 | 纯核（零 Tokio） | 异步运行时 | HTTP / 协议适配 | SQLite 适配器 | PostgreSQL 适配器 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Idempotency** | `svrkit::core::idempotency` | — | `svrkit::http::idempotency` / `axum::request` | `svrkit::sqlite::SqliteIdempotencyStore` | `svrkit::postgres::PgIdempotencyStore` |
| **Outbox** | `svrkit::core::outbox` | `svrkit::runtime::outbox::OutboxWorker` | — | `svrkit::sqlite::SqliteOutboxStore` | `svrkit::postgres::PgOutboxStore` |
| **IAM** | `svrkit::iam` | — | `svrkit::axum::iam` / `http_client::oidc` | `svrkit::sqlite::SqliteIamStore` | `svrkit::postgres::PgIamStore` |
| **Ledger** | `svrkit::ledger` | — | — | `svrkit::ledger::SqliteLedgerStore` | `svrkit::ledger::PgLedgerStore` |
| **Payment** | `svrkit::payment` | — | `svrkit::payment::gateway` | `svrkit::payment::SqlitePaymentStore` | `svrkit::payment::PgPaymentStore` |
| **Workflow** | `svrkit::workflow::{fsm,approval}` | — | — | `svrkit::workflow::SqliteWorkflowStore` | `svrkit::workflow::PgWorkflowStore` |
| **Webhook** | `svrkit::http::webhook` | — | `svrkit::axum::webhook` | — | — |
| **SSE** | `svrkit::http::sse` | — | `svrkit::axum::response` / `svrkit::llm::sse` | — | — |

- **`R2` 命名分类学（约束新代码与重名清理）**：`*Policy`（纯值裁决规则）、`*Config`（组件初始化装配，如 `SqlitePoolConfig`/`PgPoolConfig`）、`*Options`（单次调用覆盖）、`*Request`（动作入参）、`*Outcome`/`*Execution`（多业务分支正常结果）；跨包同名公开类型必须带领域前缀；SQL 适配器统一 `Sqlite<Domain>Store` / `Pg<Domain>Store`。
- **`R3` 一等错误收敛**：面向外壳的领域/存储/客户端 `*Error` 统一实现 `From<E> for ApplicationError`（校验→`BadRequest`/`Validation`、冲突→`Conflict`、`DataIntegrityError`→`CorruptFact`、上游超时/不可用→`GatewayTimeout`/`Unavailable`/`BadGateway`、其余→`Internal` Fail-Closed）。
- **`R4` Store 对称契约**：所有 `Sqlite*Store` / `Pg*Store` 统一暴露实例方法 `schema_ddl(&self)`；业务分支（如幂等 `Mismatch`）统一走 `Ok(Outcome)`，`Err` 仅表示系统故障或数据损坏。

---

## 3. 机制与策略边界（Mechanism vs Policy）

| 维度 | 框架机制（Mechanism） | 项目策略（Policy，值类型注入） |
| :--- | :--- | :--- |
| **语义错误与 HTTP 投影** | `svrkit-core` 维护协议无关 `ErrorKind`、`ErrorExposure`、`DataIntegrityError` 与 Fail-Closed `SafeDiagnostic`；`svrkit-http` 负责 RFC 9457 JSON 渲染、未知 `5xx` 脱敏与 `CorruptFact` 锁 `500`；`svrkit-axum` 提供 `ApiError` 局部 Newtype | `ProblemPolicy`（`urn_prefix`、`include_request_id`、`include_legacy_error_mirror`、`fallback_5xx_title`、`with_aliases(&'static [ProblemAlias])` 脱敏后至多一次映射）、`ApiError::with_status`/`with_problem_type`（仅 4xx 可覆盖）、`DiagnosticRedactor` |
| **幂等契约与持久化分离** | `svrkit-core` 提供 SHA-256 摘要与纯 `IdempotencyOutcome`（`New`/`Replay`/`Mismatch`）；`svrkit-sqlite` / `svrkit-postgres` 仅执行事务内原子锁与收据读写，**不感知 HTTP 状态码**；`svrkit-http` 将 `Mismatch` 投影为 HTTP 错误 | `IdempotencyPolicy`（必填/可选、最大长度与字符集）、`svrkit_http::IdempotencyMismatchPolicy`（`Rejected422` 默认 vs `Conflict409`）、存储表与业务收据负载 |
| **HTTP 协议、默认栈与安全** | `svrkit-http` 提供 RFC 9110 ETag / `304`/`412`、RFC 5987 附件头、`WebOrigin`、`__Host-` Cookie；`svrkit-axum` 提供 `RouterBuilder`（`new` 推荐默认 / `bare` 原生无默认）、`RouteGroup` 隔离与有界 SSE 背压 | `HttpDefaults`（体限、头超时、CORS、基础安全头、`trace`）、`RouteGroup` 组级覆盖（含传 `None` 关闭）、`SecurityHeadersConfig`（含可选 HSTS/CSP）、`Origin`/`Host` 白名单、`concealed_not_found()` |
| **OpenAPI 契约治理** | `svrkit-openapi` 零框架 JSON-AST 3.1 审计、本地 `$ref`/孤儿 Schema/路径参数对称性/安全闭合解析、Canonical JSON；`openapi-export`（`fs` 特性）提供快照文件导出/比对；`openapi-axum` 在路由装配期即审计并预序列化，带 `no-store` + `nosniff` | `OpenApiAuditPolicy`（含 kebab-case 策略）、`PublicOpenApiPath` 白名单、`ScalarConfig`、快照文件路径 |
| **进程全局单例** | `svrkit-server` 提供显式、幂等初始化函数，库代码永不隐式抢占 | **仅应用二进制 `fn main`** 决定是否开启 `telemetry`（`try_init_tracing`）与/或 `rustls-ring`（`ensure_rustls_ring_provider`） |

---

## 4. 全链路 Lifecycle

### 4.1 HTTP 请求洋葱层与策略优先级（[crates/web/axum/src/routing/mod.rs](../crates/web/axum/src/routing/mod.rs)）

`RouterBuilder::new()` 默认启用 `HttpDefaults::default()`（1 MiB 请求体上限、15s `408` 头超时、`SecurityHeadersConfig::default()`、单 `http.request` Span）与统一 `404`/`405` Problem Details 回退；`RouterBuilder::bare()` 关闭全部推荐中间件与隐式回退（Axum 原生 2 MiB 提取器默认上限不受影响，除非通过 `with_defaults` 或 `RouteGroup::with_max_body_bytes` 显式覆盖）。

`RouterBuilder::build_with_state` 按**最外层 → 最内层**装配：

```text
客户端请求
  │
  ▼ 1. ObservationConfig（外层唯一 `http.request` Span、x-correlation-id / x-request-id、
  │    CURRENT_PROBLEM_POLICY & CURRENT_DIAGNOSTIC_REDACTOR 作用域、ObservationHook / HttpMetricsCollector）
  │    ——未配 ObservationConfig 时，按需挂载独立 ProblemPolicyLayer 与单 `http.request` Span
  ▼ 2. SecurityHeadersLayer（显式 with_security_headers / without_security_headers 优先于 HttpDefaults::security_headers）
  ▼ 3. CorsLayer（来自 HttpDefaults::cors）
  ▼ 4. RateLimitLayer（有界 Keyed Token-Bucket，超限返 429 + Retry-After）
  ▼ 5. with_problem_fallbacks（404 ROUTE_NOT_FOUND / 405 METHOD_NOT_ALLOWED + RFC 9110 Allow，保留非空自定义 fallback）
  ▼ 6. 全局 IdempotencyPolicyLayer（可被 RouteGroup::with_idempotency_policy 覆盖）
  ▼ 7. 未分组路由 & RouteGroup 隔离层（仅作用于所属组）：
  │      请求头超时 (408)
  │        → 响应体全生命周期 ConcurrencyBudget (503)
  │        → 请求体上限 (413，组级 Some/None 覆盖全局 HttpDefaults)
  │        → 组级 IdempotencyPolicyLayer
  │        → 组级自定义 `.layer(...)`（如 OriginGuard / CsrfOriginGuard / McpGatewayLayer）
  ▼ 8. 提取器边界：Json / Query / Path (400/413/415)、ParsedJson (仅域校验失败 422)、
  │    IfMatchVersion (缺失 428 / 不匹配 412)、RequiredIdempotencyKey (去首尾 OWS，缺必填 400 IDEMPOTENCY_KEY_REQUIRED，重复头 400 DUPLICATE_IDEMPOTENCY_KEY)
  ▼ 9. 业务外壳：加载事实 → 纯核决策 → 落库/副作用
  ▼ 10. 响应：ApiError（RFC 9457 + 脱敏后 ProblemAlias + ProblemObservation 扩展）/ ReplyWithEtag / conditional_*_response / 有界 SSE
  │
响应返回（至多 1 个 `http.request` Span，协调 HttpDefaults::trace 与 ObservationConfig）
```

### 4.2 服务宿主装配与双阶段停机生命周期（[crates/web/server/src/lib.rs](../crates/web/server/src/lib.rs)）

`Server::new(addr).serve(router)` 为无自定义后台任务的最短入口；`Server::run` / `run_with_shutdown` / `serve_with_shutdown` 执行完整生命周期：

```text
1. 预分配 StartupContext { lifecycle, shutdown, readiness }（readiness 共享同一 ShutdownSignal 与间隔配置）
2. 执行 build(ctx) -> Result<ServerParts<E>, E>
   └─ 若 build 失败：立即调用 lifecycle.begin_shutdown() 通知后台句柄退出并返回 ServerError::Build(err)
3. 自动探针调度（当 !readiness.is_empty()）：
   ├─ 绑定 listener 后、开始接收请求前自动执行一次可被 shutdown / supervisor.early_exit 立即中止的 readiness.refresh_all()
   └─ 进入服务后自动调用 readiness.spawn_refresh(&mut supervisor)（等待完整刷新周期再首跳，避免启动重复探针）
      （未注册探针时不派生刷新任务）
4. 收到 OS 信号 (SIGTERM/SIGINT) 或 TaskSupervisor::early_exit（关键任务提前退出/panic）：
   ├─▶ 阶段 0：立即 lifecycle.begin_shutdown()
   │          └─ ReadinessRegistry 立即切换为 ShuttingDown，/health/ready 返 503 SERVICE_NOT_READY
   ├─▶ 阶段 1（drain_timeout 预算内，默认 30s）：
   │          ├─ 并发执行 before_drain 钩子（先宿主级、后 ServerParts 级，按序且至多一次，用于关闭 SSE Hub/长连接）
   │          └─ 同时等待 Axum 优雅排空在途 HTTP 连接（超时返 ServerError::Serve(ServeError::DrainTimeout)）
   └─▶ 阶段 2（cleanup_timeout 预算内，默认等于 drain_timeout）：
              ├─ 先按序执行 after_drain 钩子（先 ServerParts 级、后宿主级）
              ├─ 再执行 supervisor.join_all() 等待后台任务收尾
              └─ 若超时则 supervisor.abort_all() 并返回 ServerError::CleanupTimeout
```

总最坏停机上界显式有界：`drain_timeout + cleanup_timeout`。若由 `early_exit` 触发停机且任务返回错误，即使发生在慢启动探针期间，也会先中止探针、清理钩子并向上暴露根因 `ServerError::Task`。

---

## 5. 超时、取消、背压与许可所有权

| 机制 | 实际覆盖范围 | 取消 / 超时 / 所有权语义 |
| :--- | :--- | :--- |
| **`HttpDefaults` / `RouteGroup` `request_timeout`** | **仅覆盖请求进入至响应头返回**（`next.run(req)`） | 超时返 `408 REQUEST_TIMEOUT` Problem JSON；**不覆盖**流式响应头发出后的 body 传输（SSE/流式组应显式设 `.with_request_timeout(None)`） |
| **`RouteGroup` `ConcurrencyBudget`** | **覆盖整个响应体生命周期**（直至 body EOF、错误或 Drop） | 满载立拒或等待 `acquire_timeout` 后返 `503`，防止 SSE/大下载无限占槽 |
| **有界 SSE（`SseConfig`）** | 响应头发出后的事件流 | 显式 `capacity` + 三选一背压（`Block` / `DropNewest` / `DisconnectSlowSubscriber`）；`spawn_sse_response` 断连立即触发 `CancellationToken`；`spawn_sequenced_sse_response` 订阅断连**不误杀** `SequencedSseHub` 生产者；心跳/空闲支持 `SseClock::Tokio` 或确定性 `ManualSseClock`；自动写 `Cache-Control: no-store` 与 `x-accel-buffering: no` |
| **阻塞计算舱壁（`BlockingExecutor`）** | 有界 `Semaphore` 排队 + `spawn_blocking`（见 [crates/base/runtime/src/blocking.rs](../crates/base/runtime/src/blocking.rs)） | **协作式取消，不强杀 OS 线程**：Future Drop、触发 `CancellationToken` 或超 `deadline` 时 `CancelOnDrop` 立即置位，由闭包调用 `BlockingContext::checkpoint()` 主动退出；**`OwnedSemaphorePermit` 移入 `spawn_blocking` 闭包**，直到闭包真正返回或 panic 展开才释放；自动传播 `tracing::Dispatch` 与 `Span` |
| **出站传输（`JsonTransport`）** | `get` / `post_json` / `post_json_stream` | 三级独立超时：`first_byte_timeout`、`chunk_idle_timeout`、`total_wall_timeout`，叠加 `max_response_bytes` 与 `CancellationToken` 抢占取消 |

---

## 6. 资源所有权、安全默认与真实边界

### 6.1 错误与诊断安全默认

- **Fail-Closed `5xx` 脱敏**：[crates/web/http/src/problem.rs](../crates/web/http/src/problem.rs) 对除 `ErrorExposure::CorruptFact`（锁定 `500 corrupt_fact` + `"Data integrity error"`）与 `ErrorExposure::ServiceNotReady`（`503 SERVICE_NOT_READY` + 静态标题）外的所有内部错误一律剥离原 `code`/`title`/`detail`/`hint`/`invalidParams`/自定义 `type`/`.source()`，降级为 `INTERNAL_ERROR` + `policy.fallback_5xx_title`，且任何 `ProblemRenderOptions` 均不得将内部错误降级到 `500` 以下。
- **脱敏后单次别名**：`ProblemPolicy::with_aliases(&'static [ProblemAlias])` 仅在脱敏后对公开码执行至多一次顺序映射（忽略空白、不链式递归），绝不还原被脱敏细节。
- **统一 Fail-Closed 日志**：移除 `0.2` 的 `ErrorChain`，统一使用 `SafeDiagnostic` / `format_safe_diagnostic`：无匹配 `DiagnosticRedactor` 时，`DataIntegrityError` 输出结构化 `corrupt_fact(entity.field)`，`ApplicationError` 回退输出 `redacted_application_error(kind=...)`，其余普通错误回退输出静态 `"redacted_diagnostic"`，绝不打印原始底层错误文本。

### 6.2 HTTP 与认证安全默认

- `HttpDefaults::default()`：1 MiB 请求体上限、15s `408` 头超时、开启单 Span 追踪、`SecurityHeadersConfig::default()`（`nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`；HSTS/CSP 按需开启）、默认不启 CORS（通过 `CorsPolicy` 显式配置白名单）。
- `svrkit::axum::security`：校验 `__Host-` Cookie 属性（`Secure; Path=/`、禁 `Domain`）、拒绝 `Authorization` 与会话 Cookie 双凭证冲突（`401 CONFLICTING_CREDENTIALS`）、非安全方法 `Origin` 白名单 + Double-Submit CSRF（`auth` 特性）、`concealed_not_found()` 隐藏越权与不存在差异。
- 条件响应：`conditional_immutable_response` 与 `conditional_cookie_response`（Cookie 资源 `304` 保持 `private, no-cache` + `Vary: Cookie` + `Content-Length`，`HEAD` 短路不读体）。

### 6.3 持久化契约、所有权与 PG 一次性库纪律

- **`svrkit-sqlite`**：文件模式 `1` 专用 `IMMEDIATE` 写连接（带微秒级 `WriteLockWaitStats`）+ `N` 只读 WAL 连接（`PRAGMA query_only = ON`）；`:memory:` 测试模式同样在读路径强制 `query_only`。提供 `SqliteIdempotencyStore` 与对称 `iam-access`/`iam-identity` 门控的 `SqliteIamStore`；仅在 `SqlitePool::migrate` 时管理 `_schema_migrations`（历史迁移 SQL 篡改报 `DataIntegrityError`）；幂等表（`idempotency_receipts`）DDL 由应用通过 `SqliteIdempotencyStore::schema_ddl` / `SqliteIdempotencyStore::migration` 显式纳入。
- **`svrkit-postgres`**：`PgPoolConfig::hardened` 强制连接初始化执行 `SET search_path = pg_catalog` 及分别安全钳制的 `statement_timeout`、`lock_timeout`、`idle_in_transaction_session_timeout`，并在 `after_release` 检查淘汰脏事务连接；提供最小权限角色校验（`verify_runtime_role`）、迁移清点就绪检查（`verify_migration_inventory`）、`assert_unnest_bounds!`、`PgIdempotencyStore`（`pg_advisory_xact_lock` + 规范排序防死锁 + `ROWS FROM (pg_catalog.unnest(...))` 批量收据）及独立纯模块 `sqlstate::classify_sqlstate*`。
- **三态重试分类与事务重试**：`svrkit-sqlite` 提供失败关闭的重试分类而非自动重试；`svrkit-postgres` 的事务重试辅助仅允许只读或显式可重放事务对 `RetryClass::Transient` 重试。两者均将 `DataIntegrityError` 首行短路为 `RetryClass::Permanent`；**提交期不确定失败归类为 `RetryClass::UnknownOutcome`，严禁盲目重试**，必须通过幂等收据或业务对账恢复。
- **PG 一次性测试库纪律**：[crates/storage/postgres/tests/postgres.rs](../crates/storage/postgres/tests/postgres.rs) 中的 6 个真实库测试均标记 `#[ignore = "requires SVRKIT_TEST_PG_URL"]`，会创建并清理临时 schema 与角色，**必须仅指向专门的一次性测试数据库**并通过 `SVRKIT_TEST_PG_URL=... cargo test --locked -p svrkit-postgres --all-features --test postgres -- --ignored` 运行；未设变量时在验收中显式记为 `skipped (SVRKIT_TEST_PG_URL unset)`。

### 6.4 出站传输、OIDC、LLM、对象存储与 MCP 安全边界

- **`svrkit-http-client` & `svrkit-llm`**：真实 `reqwest` 传输层自带局部 `rustls` Ring + `webpki-roots`（不依赖进程全局 `CryptoProvider`）、默认禁重定向、禁自动重试、支持 `no_proxy` 且错误脱敏密钥与上游响应体；契约测试统一通过 `JsonTransport::from_router`（`router` 特性）驱动真实内存 `axum::Router` 完成。**明确边界：`HttpBaseUrl::parse` 仅校验基础 URL 语法卫生，不等于出站授权，也不单独构成完整 SSRF 防护**（不拦截私网/回环 IP、不做 DNS 解析或防重绑定），业务或网络出口层必须独立实施 Host/IP/CIDR 白名单。
- **`svrkit-http-client/oidc`（根 `iam-oidc`）工程边界**：[crates/web/http-client/src/oidc.rs](../crates/web/http-client/src/oidc.rs) 提供有界原始 HTTP 传输 `OidcHttpClient`，实现 `oauth2` 5 的 `AsyncHttpClient` Trait 供上游 `openidconnect` / `oauth2` 客户端执行发现、JWKS 与换票请求，**绝非 IdP（不签发令牌、不维护登录/会话状态机、不验证 JWT/JWKS 签名）**。默认强制局部 `rustls` Ring、禁重定向/禁重试/禁环境代理、`1s` 连接超时、`2s` 总超时、逐块 `64 KiB` 响应体上限、严格 `https://` 且禁 userinfo/fragment（仅显式测试标志允许 `http://127.0.0.1`），错误结构化脱敏且原样透传 2xx/非 2xx 响应；出口白名单由调用方通过 `with_outbound_policy` 或网络出口层补齐。
- **`svrkit-object-store`**：默认 `s3-presign` 为零 Tokio 显式时间戳 SigV4 纯核；`object-store`（`backend` 特性）提供带读写并发舱壁与 SHA-256 校验的 `LocalFsStorage`（原子临时文件写入）与 `S3Storage`（复用 `svrkit-http-client` 硬化客户端，二者均通过 Rust 2024 原生 `AsyncObjectStorage` 实现并毯式兼容 `Arc<dyn ObjectStorage>`）。
- **`svrkit-mcp-gateway`**：[crates/ai/mcp-gateway/src/gateway.rs](../crates/ai/mcp-gateway/src/gateway.rs) 强制 `Host`/`:authority` 与 `Origin` 白名单（`403`）、拒绝任意 `Cookie`（`401` + `WWW-Authenticate: Bearer resource_metadata="..."`）、含 chunked 的 `64 KiB` 体限（`413`）、无条件 `Cache-Control: no-store`，同步拒止路径走零堆分配 `svrkit_axum::middleware::ResponseFuture::immediate`，并将 `ApplicationError` Fail-Closed 映射为真实 `rmcp::ErrorData`（内部/`ServiceNotReady`/`DataIntegrityError` 强制脱敏）。**明确边界**：
  - 网关绝不以 `Authorization: Bearer` 存在性冒充鉴权，必须注入 `BearerAuthPolicy::Verified(Arc<dyn BearerVerifier>)`（或通过 `BearerAuthPolicy::verified(...)` 传入 `AsyncBearerVerifier` 实现）或显式 `BearerAuthPolicy::DelegatedToUpstream`；
  - **后端故障 `500`/`503` 脱敏**：认证存储或强一致持久化审计库不可用时，`BearerVerifier` 应返回 `BearerAuthError::ServiceUnavailable`（`503`）；内部异常返回 `BearerAuthError::Internal`（`500`）——两者均无明细字段，由网关按 RFC 9457 `5xx` Fail-Closed 脱敏、强制 `no-store` 且不下发 `WWW-Authenticate` 挑战，避免误映射为 `401`/`403`；
  - **强一致审计不归 sink**：`SecurityAuditSink` 仅用于观测性（observation-only）拒止事件记录；**强一致持久化安全审计**归属外部 `BearerVerifier`（审计写入失败返回 `ServiceUnavailable` 以 `503` 失败关闭）或应用业务事务层。
- **组合根全局单例**：`telemetry`（`svrkit::server::telemetry::try_init_tracing`）与 `rustls-ring`（`svrkit::server::tls::ensure_rustls_ring_provider`）完全独立、幂等且仅在二进制 `fn main` 显式调用；`ensure_rustls_ring_provider` 准确区分 `InstalledRing` / `AlreadyInstalledRing` / `AlreadyInstalledOther`。

### 6.5 IAM 纯决策与 Argon2 密码哈希边界（[crates/security/iam/src/lib.rs](../crates/security/iam/src/lib.rs)）

- **用户事实与产品资格边界**：`svrkit-iam` 全部决策函数仅消费上游服务端权威加载的可信事实（`IdentityFact`、`AccessSessionRecord`、`Principal`、`PrincipalSnapshot`、`Grant`、`DelegationFact`）与显式 `EpochMs`；`Principal` 刻意不实现 `Deserialize`，严禁直接从客户端头或请求体构造；账户状态、租户/产品资格及角色/资源层级展开均由上游服务端加载并传入。
- **`Scope` 精确匹配**：`Scope::Global` 仅匹配 `Scope::Global`，绝不隐式覆盖具体资源 `Scope::Resource { kind, id }`；`GrantSource::Relation` 仅在 `Scope::Resource` 上合法。
- **OAuth action 上限**：`PrincipalSource::OAuthToken` 必须提供 `oauth_allowed_actions: Some(...)` 且包含目标 `action`（`None` 与 `Some(&[])` 一律拒止）；其他主体传入 `Some(...)` 时亦严格收窄允许动作。
- **受托授权重新加载与非提权交集**：`DelegationFact` 必须携带委托人权威重新加载的 `delegator_snapshot`（禁止复用静态快照）；有效权限为 `delegator_snapshot`、`actor_snapshot`、`delegation.scope`/`allowed_actions` 与 OAuth 上限的严格交集，绝不提权，任一方禁用/吊销或窗口失效均失败关闭。
- **密码哈希（`iam-password`）阻塞舱壁与显式安全盐**：`hash_password` / `verify_password` 仅接受与产出 Argon2id `v=19` PHC，经 `VerifyBounds` 在计算前校验内存/迭代/并发/盐长（`16..=48` 字节）/输出长（`16..=64` 字节）防参数膨胀 DoS，明文与 PHC 均由 `secrecy::SecretString` 保护。纯核禁用隐式 RNG，调用方必须在异步服务中**将计算卸载至阻塞舱壁**（如 `BlockingExecutor` / `spawn_blocking`）、在上游使用 CSPRNG 生成**显式安全盐**经 `salt_from_bytes` 传入，并自行实现升级重算、限流锁定与缺省账户耗时均衡。

---

## 7. 验证范围与真实保证声明

1. **仓内门禁覆盖范围**：`cargo run --locked -p xtask -- verify`（见 [xtask/src/main.rs](../xtask/src/main.rs)）机械验证工作区 DAG、纯核 AST、Core 协议纯洁性、DB HTTP 隔离、15 符号 Prelude 预算、产品中立性、`cargo tree -e normal` 依赖隔离、`fmt`/`clippy`、全特性测试、文档测试、示例测试、契约套件与独立 Feature 矩阵；**上述检查仅验证框架自身语义不变量，不代替下游业务仓的真实端到端迁移验收**。
2. **未实连外部基础设施**：仓内测试不连接真实 AWS S3 / R2、真实 OpenAI / Gemini 上游或真实外部 OAuth 身份提供方；真实 PostgreSQL 集成测试仅在显式提供一次性 `SVRKIT_TEST_PG_URL` 时执行。
3. **验证记录归属**：`0.3.0` 本仓验证证据及 `0.2` 历史归档见 [docs/rd-plan.md](rd-plan.md)；各次验证仅反映该次实际执行的命令与环境状态（例如未设 `SVRKIT_TEST_PG_URL` 时真实 PG 测试为 `skipped`）。
