# `svrkit` (`0.9.0`) 架构设计规范

本文档定义 `svrkit` `0.9.0` 纯虚拟工作区的 **8 库包扁平拓扑**（`crates/<name>`）、三层角色 DAG（`core` → `capability` → `testing`）、包内模块单向依赖门禁、One Canonical Way、双分类 `*Config`/`*Policy` 规则、原生 PostgreSQL/SQLite 存储不变量，以及机械守门人 `xtask` 的验证边界。

> 关联文档：版本升级对照见 [docs/migration/0.8-to-0.9.md](migration/0.8-to-0.9.md)，外部机制组合契约见 [docs/extending.md](extending.md)，全仓权威术语与命名契约见 [docs/glossary.md](glossary.md)。

---

## 1. 扁平拓扑与三层角色 DAG

工作区包含 **12 个成员**：**8 个核心/能力/测试库包**（7 个可发布包 + `publish = false` 的 `svrkit-testing`）、**2 个基准示例**（`examples/pg-service`、`examples/sqlite-service`）与 **2 个工具包**（可跨项目复用的共享门禁引擎 `svrkit-arch-gate` 与 `svrkit` 专属守门人 `xtask`）。每个成员在 `Cargo.toml` 的 `[package.metadata.svrkit]` 显式声明 `role`（`core` | `capability` | `testing` | `example` | `tooling`）与纯洁性边界。

| 角色层级 | 依赖方向硬规则（由 [xtask/src/arch.rs](../xtask/src/arch.rs) 门禁锁定） | 包含成员 |
| :--- | :--- | :--- |
| **`core`** | 只能依赖 `core`；默认空特性零 Tokio、零网络 I/O、零 `getrandom`、零 HTTP/SQL 协议符号 | `svrkit-core`（`crates/core`） |
| **`capability`** | 可依赖 `core` 及其他 `capability`（无环）；严禁依赖 `testing`/`example`/`tooling`；`svrkit-db` 严禁依赖任何 HTTP/Axum/Web 包 | 核心：`svrkit-web`、`svrkit-db`、`svrkit-authn`、`svrkit-http-client`；边缘：`svrkit-openapi`、`svrkit-object-store` |
| **`testing`** | `publish = false`；严禁依赖 `example`/`tooling` | `svrkit-testing`（`crates/testing`） |
| **`example`** | `publish = false`；标准服务只引入 `<= 5` 个 `svrkit-*` 依赖（当前两个基准示例均为 5 个，含 `svrkit-openapi`） | `pg-service`、`sqlite-service` |
| **`tooling`** | `publish = false`；不反向暴露给运行期库包 | `svrkit-arch-gate`（`crates/arch-gate`）、`xtask` |

### 1.1 `0.9.0` 直接依赖 DAG

约定：**`A → B`** 表示 crate `A` 在 `[dependencies]`（normal 生产依赖）中直接依赖工作区 crate `B`；`(opt: <feature>)` 表示按 Feature 按需启用。

```text
svrkit-core         (crates/core)         无工作区依赖；默认零 Tokio 纯核（crypto+Sha256Hasher/ID/Clock+civil_date/Principal/Secret/ApplicationError+重试快照/CanonicalJson/幂等与迁移纯契约/只读配置校验）；opt: dotenv, toml, rt (含 BlockingError SafeDiagnosticError / OsIdGenerator::try_new), telemetry, utoipa, schemars
svrkit-web          (crates/web)          → svrkit-core[rt,telemetry]；包内严格单向 DAG：protocol -> layer -> response -> extract -> routing -> server（零 middleware::from_fn、零 task_local!、零 Box::pin）；opt: utoipa, schemars
svrkit-db           (crates/db)           → svrkit-core[rt]；单包多后端（无运行时抹平）：shared/{idempotency,migration,outbox}(含 lease_generation fencing) + pg/(opt: postgres，含纯离线 audit_chain) + sqlite/(opt: sqlite，含双池 ping)；每后端单一领域错误
svrkit-authn        (crates/authn)        → svrkit-core, svrkit-web(opt: web)；默认零 Tokio（SignedTokenCodec/Principal 纯核）；opt: identity (RFC 7519/8707 + RFC 9700 Session), password (Argon2id), runtime (PasswordService), web (SignedTokenAuthenticator::try_new / OpaqueSessionAuthenticator::try_new，支持 CookieOnly/BearerOrCookie 可选鉴权)
svrkit-http-client  (crates/http-client)  → svrkit-core[rt]；防 DNS-Rebinding + 逐跳重定向守卫 HttpClient（含 send_stream_raw 与 connect_timeout 四级超时）、HttpBaseUrl、OutboundUrlPolicy、status retry、SingleflightTokenCache；opt: oidc
svrkit-testing      (crates/testing)      → svrkit-core[rt], svrkit-web, svrkit-http-client, svrkit-db(opt: sqlite)；零端口内存 TestContext(runtime_scope/shutdown_and_close)/TestClient(peer_ip/connect_info)、http_client_from_router、run_cancel_matrix
svrkit-openapi      (crates/openapi)      → svrkit-core；边缘包：OpenAPI 3.1/3.2 AST 审计、安全闭合校验（openapi_audited_router / scalar_audited_docs_router）、Canonical JSON、离线 Scalar；opt: fs, axum, scalar, utoipa, schemars
svrkit-object-store (crates/object-store) → svrkit-core, svrkit-http-client(opt: s3)；边缘包：默认零 Tokio SigV4/ByteRange/ObjectKey，正交 local-fs / s3（真流式 get_stream）
```

---

## 2. 包内模块单向门禁

`svrkit-web` 与 `svrkit-db` 按共同闭包原则（CCP）保持内聚，同时通过 [xtask/src/ast.rs](../xtask/src/ast.rs) 的**包内模块方向门禁**锁定内部依赖层次：

### 2.1 `svrkit-web` 单向模块 DAG

```text
protocol (纯零 I/O：RFC 9457 / headers / auth_header / origin / csrf / etag / sse / webhook)
   ▲
layer (Tower 0.5 中间件：RequestContextLayer / 双池并发 / 64 分片 GCRA / CSRF / CORS / security_headers / proxy / extension / Metrics；零 axum 耦合)
   ▲
response (Axum 0.8：ApiError / Reply::from_idempotent_receipt / SequencedSseHub)
   ▲
extract (Axum 0.8：零 Box::pin AuthLayer / serde(Json/ParsedJson/Query/Path) / client_ip / request_context / RequiredIdempotencyKey / VerifiedWebhook)
   ▲
routing (Axum 0.8：RouterPolicyExt / HttpPolicyConfig{origin_guard, csrf_guard} / HealthRoutes / Problem 回退与限流装配)
   ▲
server (hyper-util H1 Slowloris + H2 Rapid Reset + Server::with_clock + ServerConfig + RuntimeScope 四阶段 LIFO 优雅停机)
```

- `protocol` 严禁引用 `layer`/`response`/`extract`/`routing`/`server` 或 `tokio`/`axum`/`tower`/`hyper`；
- `layer` 严禁引用 `response`/`extract`/`routing`/`server` 或 `axum`；
- `response` 严禁引用 `extract`/`routing`/`server`；`extract` 严禁引用 `routing`/`server`；`routing` 严禁引用 `server`；
- `svrkit-web` 全包生产代码严禁 `axum::middleware::from_fn` / `from_fn_with_state`（`No-Middleware-FromFn` 门禁，统一零 `Box::pin` Tower `Layer`/`Service`）；
- 内部管道胶水（如 `DiagnosticErrorExtension`、`RequestTimedOut`）收紧为 `pub(crate)`；
- **单一导入路径门禁**：同一公开类型不得通过多条重复 `pub use` 暴露；禁止保留旧版本别名。

### 2.2 `svrkit-db` 双后端隔离与零抹平门禁

```text
shared/ (幂等纯驱动、迁移公共契约、Outbox 并发租约 fencing Worker/Model/Typed；零 sqlx 后端类型)
   ▲                                          ▲
pg/ (feature = "postgres"，含纯离线 audit_chain)  sqlite/ (feature = "sqlite"，含双池 ping)
```

- **DB-No-Erasure 门禁**：`crates/db/src/shared/` 严禁引用 `crate::pg`、`crate::sqlite`、`sqlx::Postgres`、`sqlx::Sqlite`，且严禁引入跨后端运行时动态抹平包装（如 `DbQuery`/`DbTx`/`DbRow`）；
- `crates/db/src/pg/` 与 `crates/db/src/sqlite/` 严禁互相引用；`pg/audit_chain.rs` 保持无数据库 I/O 纯审计哈希链核（受 `pure_modules` 门禁保护），`PgAuditRepo::load_chain_segment` 负责有界分页加载；
- `svrkit-db` 全包严禁出现任何 HTTP/Axum/Web 符号，且仅拥有基础设施表（`_schema_migrations`、`idempotency_receipts`、`outbox_jobs`、`audit_log_entries`）；
- PostgreSQL 侧保持 `CatalogOnly`（`SET search_path = pg_catalog`）与全限定 `"{schema}".<table>` AST 卫生检查；SQLite 侧保持 1 `IMMEDIATE` 写池 + N `query_only` 读池 WAL 架构及 `SqlitePoolHandle::ping` 双池探活。

---

## 3. 错误抽象与重试链穿透

`ApplicationError` 保持严格的 **8 字节指针大小**（`Box<ApplicationErrorInner>`）与 Fail-Closed RFC 9457 渲染语义。全仓错误按两级管理：**L1 领域聚合错误**（每能力包或 DB 后端核心领域错误，如 `PgError`/`SqliteError`/`TransportError`/`OidcHttpError`/`StorageError`/`PasswordServiceError`/`ServerError`）与 **L2 原子值对象解析错误**（如 `IdFormatError`/`PgIdentifierError`/`EtagError`）。

- `ApplicationErrorInner` 内嵌 `retry_snapshot: Option<[RetryClass; 2]>`，覆盖 `CommitPhase::{BeforeCommit, DuringCommit}`；
- `ApplicationError::internal_with_diagnostic(err)` 与 `ApplicationError::with_diagnostic_source(err)` 在构造时捕获实现 `SafeDiagnosticError` 错误的两阶段重试分类（对任意 `ErrorKind` 均优先采信快照，例如 PostgreSQL `40001`/`40P01`、SQLite `SQLITE_BUSY`/`SQLITE_LOCKED` 判为 `Transient`，上游 `4xx`/重定向保持 `Permanent`，提交阶段 I/O 断连判为 `UnknownOutcome`）；
- `DataIntegrityError`（数据库/持久化事实损坏）在错误链任意深度短路为 `RetryClass::Permanent`；
- `From<PgError>`、`From<SqliteError>`、`From<TransportError>`、`From<OidcHttpError>`、`From<StorageError>`、`From<PasswordServiceError>` 均完整保留两阶段重试快照（受 `xtask` `L1-Domain-Error` 门禁锁定），使 `idempotent_write_tx` 闭包与 HTTP Handler 全程使用 `?` 传播 `ApplicationError`，彻底消灭手写聚合 `*TxError` 枚举。

---

## 4. One Canonical Way 与双分类 `*Config`

### 4.1 唯一标准写法

| 关注点 | 唯一推荐写法 |
| :--- | :--- |
| 启动 | `Server::from_config(&cfg)?.init_tracing()?.run(\|rt\| ...)` |
| 资源托管 | `rt.manage(name, timeout, res, probe, close)` |
| 事务 | `&mut PgTx` / `&mut SqliteTx`（实现 `PgTxEnv` / `SqliteTxEnv`） |
| 鉴权 | `svrkit_web::Authenticator` + `Router::with_auth` + `AuthClaims<T>` |
| 幂等 | `RequiredIdempotencyKey` + `Json<Cmd>` + `idempotent_write_tx` + `Reply::from_idempotent_receipt` |

### 4.2 双分类 `*Config` / `*Policy` 门禁

- **扁平运行配置包（`*Config`）**（如 `TelemetryConfig`、`IdempotentTxConfig`、`BlockingExecutorConfig`、`ServerConfig`、`HttpPolicyConfig`、`RequestContextConfig`、`HttpClientConfig`、`OidcHttpConfig`、`AuthnConfig`、`PgPoolConfig`、`SqlitePoolConfig`、`OutboxWorkerConfig`、`ScalarConfig`）：强制 100% 公开字段 + `#[non_exhaustive]` + `impl Default` 且禁止 `pub fn with_*` 机械 builder，通过 `Default::default()` 与字段赋值或 serde 反序列化 + `validate()` 使用；`ObjectStoreConfig` 采用带标签枚举（`#[serde(tag = "backend")]`）；
- **安全/语法不变量值对象（`*Policy` 与解析值对象）**（如 `Id<Tag>`、`PgSchema`、`WebOrigin`、`SignedTokenCodec`、`OutboundUrlPolicy`、`RateLimitPolicy`、`OriginGuardPolicy`、`CsrfOriginGuardPolicy`、`WebhookVerifyPolicy`）：强制 100% 私有字段 + 解析构造（Parse, don't validate）。

---

## 5. 机械守门人 `xtask`

`cargo run --locked -p xtask -- verify` 一键执行全部硬门禁：

1. **角色 DAG 与依赖集中化**（[xtask/src/arch.rs](../xtask/src/arch.rs)）：校验三层角色拓扑、无环依赖、100% `[workspace.dependencies]` 集中版本、README 版本同步与 Markdown 相对链接完整性；
2. **AST 结构与纯洁性审计**（[xtask/src/ast.rs](../xtask/src/ast.rs)）：
   - `SK-AR-02` 纯核边界（零 Tokio/I/O/隐式时钟）、`svrkit-db` 零 HTTP 耦合、全仓零 `tokio::task_local!`、零 `*_for_tests` 后门、零公开 `Result<_, String>`；
   - PostgreSQL `<schema>.` 全限定表名卫生检查与基础设施 DDL 白名单；
   - **G2 薄 `mod.rs`**（仅允许 `//!`、`mod`、`pub use`/`use`）与 **G7 单一模块布局**（禁 `<topic>.rs` + `<topic>/` 并存）；
   - **双分类 `*Config` / `*Policy` 与 `Config-Validate` 门禁**（全部 `*Config` 必实现 `ValidateConfig`）、**`L1-Domain-Error` 门禁**（L1 领域错误必实现 `SafeDiagnosticError` + `From<_> for ApplicationError`）、**包内模块方向门禁**（`svrkit-web` 六层严格单向 DAG + `No-Middleware-FromFn` / `svrkit-db` 后端隔离）、**`DB-No-Erasure` 门禁**、**跨模块/跨包 `Single-Import-Path` 与重复 `pub const` 门禁**、生产代码 `<= 1,100` SLOC 与非测试文件 `<= 1,200` 物理行上限；
3. **`cargo tree` 隔离校验**：验证 `svrkit-core --no-default-features`（零 Tokio/I/O/`getrandom`/`dotenvy`）、`svrkit-core --no-default-features --features toml,dotenv`（零网络/Tokio/`getrandom`）、`svrkit-authn --no-default-features`（零 Tokio）、边缘包 `svrkit-object-store --no-default-features` 与 `svrkit-openapi --no-default-features`（零 Tokio/`reqwest`/`hyper`/`axum`），以及 `svrkit-db --all-features`（零 `axum`/`svrkit-web` 依赖）；
4. **`cargo fmt --check`、`cargo clippy --all-targets --all-features -- -D warnings`、全量单测/集成测试与 Doctest（含 `README.md` 与 `docs/extending.md` 代码块编译真值校验）**，并在环境可用时自动执行 `cargo hack` / `cargo deny`；当注入 `SVRKIT_TEST_PG_URL` 时，`PG_GATE_TARGETS` 依次在 `CatalogOnly` 模式下运行 `svrkit-db`（`pg_core`、`pg_outbox`）与基准示例 `pg-service` 端到端集成契约测试。
