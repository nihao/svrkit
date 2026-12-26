# `svrkit` (`0.5.0`) 架构设计规范

本文档定义 `svrkit` `0.5.0` 工作区的四级角色拓扑（`kernel / infra / mech / host`）、依赖与归属规则（`R1–R5`）、架构不变量（`SK-AR-01..08` 与 `G1–G7` 认知结构门禁）、异步端口双轨范式、机制与策略边界、HTTP 请求与服务宿主生命周期、超时/取消与资源所有权语义、真实安全保证及验证边界。

> **Version Migration（`0.4.0 → 0.5.0`）**：`0.5.0` 统一全仓薄门面同构、编译期领域状态不变量、`<Port>`/`Dyn<Port>` 双轨范式与秒级静态门禁 `xtask check-arch`（零 `#[deprecated]` 残留）；完整升级映射见 [docs/migration/0.4-to-0.5.md](migration/0.4-to-0.5.md)（历史 `0.3 → 0.4` 见 [docs/migration/0.3-to-0.4.md](migration/0.3-to-0.4.md)）。

---

## 1. 四级角色拓扑与依赖规则（`R1–R5`）

工作区包含 **19 个库子包**，按 `[package.metadata.svrkit].role` 显式声明角色并归入 `crates/{kernel,infra,mech,host}/<pkg>`（分组目录不设 `Cargo.toml`），另于根目录保留门面 `svrkit`（`role = "host"`）、验证器 `xtask` 与不发布下游契约包 `compat/`（`svrkit-compat`）。

| 规则 | 强约束定义（由 [xtask/src/roles.rs](../xtask/src/roles.rs) 机械门禁锁定） |
| :--- | :--- |
| **`R1`** | **`kernel` 只依赖 `kernel`**：`svrkit-core`、`svrkit-http`、`svrkit-config`（默认）、`svrkit-runtime`（默认）零 Tokio、零网络 I/O。 |
| **`R2`** | **`infra` 只依赖 `kernel`（允许 `object-store → http-client` 基础设施组合），禁止依赖任何 `mechanism`**。基础设施包对领域完全无知。 |
| **`R3`** | **`mechanism` 默认只依赖 `kernel`**；对 `infra` 的依赖只能出现在显式适配器 Feature 下（如 `sqlite`、`postgres`、`axum`、`http`、`http-client`）。 |
| **`R4`** | **`mechanism` 之间零直接依赖**：同层机制完全正交解耦，跨机制协同（如 MCP 网关注入 IAM 校验器）由应用组合根通过端口装配。 |
| **`R5`** | **驱动包 DDL 白名单**：`svrkit-sqlite` 与 `svrkit-postgres` 源码中的 `CREATE TABLE` 仅允许出现基础设施表（`_schema_migrations`、`idempotency_receipts`、`outbox_jobs`），领域表一律归属各自机制包的参考 SQL 适配器。 |

### 1.1 工作区实际直接依赖 DAG

约定：**`A → B`** 表示 crate `A` 在 `[dependencies]`（**normal 生产依赖**，对应 `cargo tree -e normal`）中直接依赖工作区 crate `B`；`(opt: <feature>)` 表示仅在对应 Feature 启用时拉入。

```text
# crates/kernel/（4 个子包：零 I/O 纯协议与运行时内核）
svrkit-core        (crates/kernel/core)         无工作区依赖；协议无关纯核，EpochMs/EpochSecs/EpochMicros(私有字段)、零 I/O Clock Trait、Secret/SecretString、ApplicationError/CorruptFact、Idempotency/Pagination/Crypto；opt: money, outbox
svrkit-http        (crates/kernel/http)         → svrkit-core；零 Tokio / 零 Axum 纯同步 HTTP 协议层：Problem Details、IdempotencyMismatchPolicy、auth_header、WebOrigin/__Host- Cookie、CSRF、HttpBaseUrl、OutboundUrlPolicy、ETag、Disposition、Webhook HMAC、SSE
svrkit-config      (crates/kernel/config)       → svrkit-core；配置校验、env_policy 与脱敏；opt: toml, dotenv
svrkit-runtime     (crates/kernel/runtime)      → svrkit-core；默认零 Tokio（EpochClock impl Clock / CancellationToken / readiness::state）；opt: tokio, outbox (OutboxStore + DynOutboxStore), telemetry(TracingConfig::new(LogFormat), 零 config 依赖), rustls-ring

# crates/infra/（6 个子包：零领域基础设施适配基座，R2 禁依赖 mechanism）
svrkit-axum        (crates/infra/axum)          → svrkit-core, svrkit-http, svrkit-runtime[tokio]（包根重导出 RouterBuilder/HttpDefaults/RouteGroup/ApiError/ReplyWithEtag::from_idempotent/health_router/SSE/限流/安全头/Webhook）
svrkit-http-client (crates/infra/http-client)   → svrkit-core, svrkit-http, svrkit-runtime[tokio]（有界 HTTP/JSON + OutboundUrlPolicy，不暴露 reqwest；opt: router, oidc）
svrkit-openapi     (crates/infra/openapi)       → svrkit-core（JSON-AST 3.1 审计、Canonical JSON、安全闭合；opt: fs, axum, scalar, utoipa, schemars）
svrkit-sqlite      (crates/infra/sqlite)        → svrkit-core, svrkit-runtime[tokio]（WAL 池、迁移器、idempotency_receipts；opt: outbox 含 SqliteOutboxPoolStore）
svrkit-postgres    (crates/infra/postgres)      → svrkit-core, svrkit-runtime[tokio]（硬化 sqlx 0.8 池、sqlstate、idempotency_receipts；opt: outbox 含 PgOutboxPoolStore）
svrkit-object-store(crates/infra/object-store)  → svrkit-core, svrkit-runtime[tokio] (opt: backend), svrkit-http-client (opt: backend)（默认零 Tokio EpochSecs SigV4；backend 含 ObjectStorage + DynObjectStorage）

# crates/mech/（7 个子包：正交机制切片；默认零 I/O 纯核 + port.rs，适配器归机制自身，R4 零互依）
svrkit-iam         (crates/mech/iam)            → svrkit-core（principal/credential/identity/access/audit + port.rs + engine.rs[core::Clock]；default = []；opt: access, identity, password, testing, sqlite, postgres, tower[IdentityAuthenticator + DynIdentityAuthenticator], axum）
svrkit-ledger      (crates/mech/ledger)         → svrkit-core[money]（复式账本/冲正/Hold 私有字段不变量 + port.rs；default = []；opt: testing, sqlite, postgres）
svrkit-payment     (crates/mech/payment)        → svrkit-core[money]（支付/退款状态机私有字段不变量/对账 + PaymentGateway/DynPaymentGateway + PaymentStore；default = []；opt: testing, sqlite, postgres）
svrkit-workflow    (crates/mech/workflow)       → svrkit-core（FSM/审批核 + port.rs；default = []；opt: testing, sqlite, postgres）
svrkit-notify      (crates/mech/notify)         → svrkit-core, svrkit-http（message/template/signing + NotificationChannel/DynNotificationChannel + ChannelRouter；default = []；opt: http）
svrkit-llm         (crates/mech/llm)            → svrkit-core, svrkit-http（chat + codec/{traits,openai,gemini} + port.rs；default = []；opt: http-client）
svrkit-mcp-gateway (crates/mech/mcp-gateway)    → svrkit-core, svrkit-http（policy/{host,origin,error} + metadata + BearerVerifier/DynBearerVerifier；default = []；opt: axum 含静态泛型 McpGatewayLayer<V>）

# crates/host/（2 个子包 + 根门面 svrkit：组合根、宿主与内存测试）
svrkit-server      (crates/host/server)         → svrkit-runtime[tokio]（监听、自动探针首刷/轮询、双阶段优雅停机；不依赖 svrkit-axum）
svrkit-testing     (crates/host/testing)        → svrkit-axum, svrkit-http, svrkit-runtime[tokio]（零 svrkit-server 内存测试夹具）
svrkit             (root)                       → svrkit-core, svrkit-config, svrkit-runtime + 16 个可选子包（default = ["server"]）
```

### 1.2 `svrkit-iam` 统一机制切片（`svrkit-auth` 已解散归位）

`0.4.0` 解散独立 `svrkit-auth`（CSRF 迁入 `svrkit-http::csrf`，凭证/会话与 RFC 9700 刷新轮换并入 `svrkit-iam`），`0.5.0` 进一步消除 `proto/` 中间桶并按领域职责平铺至 `src/`，引擎时钟统一使用 `svrkit_core::Clock`：

```text
crates/mech/iam/src/
├── principal.rs    # 始终编译，零 I/O 主体模型
├── credential/     # 签名令牌、不透明令牌哈希、password[feature]
├── identity/       # [identity] 绑定、会话评估、RFC 9700 刷新轮换、账户、外部身份关联
├── access/         # [access] Scope/Grant、委托、OAuth 权限上限、执行租约
├── audit.rs        # 始终编译，零 I/O 授权审计事件模型
├── port.rs         # AccountStore / SessionStore / GrantStore / AuditSink（原子操作，RPITIT + Send）
├── engine.rs       # 运行时无关编排：加载 → 裁决 → 持久化（显式注入 svrkit_core::Clock）
├── testing/        # [testing] MemoryIamStore + 共享 contract::run_* 契约套件
├── sqlite/         # [sqlite] SqliteIamStore + SqliteIamPoolStore（实现端口并运行共享契约）
├── postgres/       # [postgres] PgIamStore + PgIamPoolStore（实现端口并运行共享契约）
├── tower.rs        # [tower] IdentityAuthenticator + DynIdentityAuthenticator + AuthenticateLayer<A, F>
└── axum.rs         # [axum] 提取器 + IamErrorPolicy + Axum 集成
```

根门面 IAM Feature 组合边界（全部非默认，由 `svrkit-iam?/{axum,sqlite,postgres}` 正向按需启用）：
- `iam-access` → `svrkit-iam/access`（`access`/`execution`/`audit`；单独启用零 Tokio、零 `argon2`）
- `iam-identity` → `svrkit-iam/identity`（`identity`/`account`/`credential`；单独启用零 Tokio、零 `argon2`）
- `iam` → `["iam-access", "iam-identity"]`（零 Tokio，不含 `iam-password`）
- `iam-password` → `svrkit-iam/password`（零 Tokio Argon2id `v=19`，禁隐式 RNG）
- `http-client-oidc` → `["http-client", "svrkit-http-client/oidc"]`（取代旧 `iam-oidc`，纯 `oauth2` 5 出站传输，零 `svrkit-iam` 依赖）

### 1.3 机制端口双轨范式与参考 SQL 适配器契约

1. **外部 I/O 异步端口双轨范式**：全部可动态擦除的外部异步端口（`OutboxStore`/`DynOutboxStore`、`ObjectStorage`/`DynObjectStorage`、`NotificationChannel`/`DynNotificationChannel`、`PaymentGateway`/`DynPaymentGateway`、`BearerVerifier`/`DynBearerVerifier`、`IdentityAuthenticator`/`DynIdentityAuthenticator`）统一以静态 RPITIT `<Port>` 为主 Trait（泛型热路径零堆分配），动态分发包装统一命名为 `Dyn<Port>`（`BoxFuture` + `impl<T: <Port>> Dyn<Port> for T`）。
2. **持久化机制端口与 SQL 适配器**：每个需要持久化的机制（`iam`、`ledger`、`payment`、`workflow`）均提供：
   - **`port.rs`**：按原子领域操作建模的 RPITIT + `Send` 端口（不向调用方泄漏底层事务句柄，天然取消安全）；
   - **`testing` 特性**：零 I/O 内存参考实现（`Memory*Store`）与后端无关共享契约函数（`testing::contract::run_*`）；
   - **参考 SQL 适配器（`sqlite` / `postgres`）**：事务原语 `Sqlite<Domain>Store` / `Pg<Domain>Store`（接收调用方事务句柄支持跨机制单事务原子提交，提供显式 `schema_ddl(&self)` 与 `migration(version)`）与连接池端口适配器 `Sqlite<Domain>PoolStore` / `Pg<Domain>PoolStore`（与内存参考实现运行同一套共享契约测试）。

### 1.4 关键依赖隔离事实（由 [xtask/src/matrix.rs](../xtask/src/matrix.rs) `cargo tree -e normal` 机械检验）

1. **零 Tokio 同步子集**：`svrkit --no-default-features`、`svrkit-core`、`svrkit-http`、`svrkit-config --no-default-features`、`svrkit-runtime --no-default-features`、`svrkit-object-store --no-default-features`、`svrkit-openapi --no-default-features`、`svrkit-iam`（含 `access`/`identity`/`password`）、`svrkit-ledger`/`svrkit-payment`/`svrkit-workflow`/`svrkit-notify`/`svrkit-llm`（默认空特性）均不拉入 `tokio`/`axum`/`tower`/`reqwest`/`oauth2`/`rusqlite`/`sqlx`/`rustls`/`tracing-subscriber`；纯 IAM 组合额外禁止 `getrandom`/`rand`。
2. **宿主与适配器解耦**：除根包 `svrkit` 外，所有子包均禁止 normal 依赖 `svrkit-server`；`svrkit-server` 不依赖 `svrkit-axum`。
3. **进程初始化与传输正交**：`telemetry` 与 `rustls-ring` 位于 `svrkit-runtime`，互不拉入且均不依赖 `svrkit-server`/`svrkit-axum`/`svrkit-config`（`llm,telemetry` 不拉入入站服务器）；`http-client-oidc` 不拉入 `svrkit-iam`/`server`/`axum`/`db`/`llm`。
4. **Rust 孤儿规则约束**：适配器严禁为第三方类型直接实现 `svrkit-core` Trait，统一通过显式纯映射函数或本地 Newtype（如 `ApiError`、`PgSqlxError`、`PgError`）桥接。

---

## 2. 架构不变量（`SK-AR-01` .. `SK-AR-08`）与机械门禁

| 编号 / 门禁 | 规则定义 | 类型 | 实际验证入口 |
| :--- | :--- | :--- | :--- |
| **`R1–R5` 角色门禁** | 基于 `[package.metadata.svrkit].role` 校验角色 DAG（`R1–R4`）、驱动包 DDL 白名单（`R5`）、持久化机制端口/契约文件覆盖率与 `README.md` 版本号同步。 | 机械门禁 | [xtask/src/roles.rs](../xtask/src/roles.rs) |
| **`SK-AR-01`** | **无环 DAG 与 Feature 门控**：无环拓扑校验、适配器与 `svrkit-testing` 禁依赖 `svrkit-server`、机制包默认空特性、根包仅 3 个常驻依赖（`core`/`config`/`runtime`）、禁止已移除旧 Feature 别名回流。 | 机械门禁 | [xtask/src/dag.rs](../xtask/src/dag.rs) + [xtask/src/matrix.rs](../xtask/src/matrix.rs) |
| **`SK-AR-02`** | **纯核与纯协议零副作用（Fail-Closed 元数据驱动）**：所有库包须在 `Cargo.toml` 的 `[package.metadata.svrkit]` 显式声明 `pure = true`、`pure_default = true` + `io_modules` 或 `pure = false` + `pure_modules`；受控纯核生产源码禁止引用异步/I/O/隐式 RNG crate、`std::{fs,net,env}`、`SystemTime`/`Instant`。 | 机械门禁 | [xtask/src/dag.rs](../xtask/src/dag.rs) + [xtask/src/audit/purity.rs](../xtask/src/audit/purity.rs) |
| **Core 协议纯洁性** | `crates/kernel/core/src/**` 禁止公开任何 HTTP 状态码、RFC 9457 Problem、`IdempotencyMismatchPolicy`、`classify_http_status`、`SQLSTATE`、`WebOrigin` 或 `EntityTag` 符号。 | 机械门禁 | [xtask/src/audit/mod.rs](../xtask/src/audit/mod.rs) |
| **DB HTTP 隔离** | `crates/infra/{sqlite,postgres}/src/**` 与 `crates/mech/*/src/{sqlite,postgres}*` 禁止依赖或引用 `svrkit-http`/`svrkit-axum`/`axum` 及 HTTP/Problem 策略符号。 | 机械门禁 | [xtask/src/audit/mod.rs](../xtask/src/audit/mod.rs) |
| **Prelude 符号预算** | 根 [src/prelude.rs](../src/prelude.rs) 公开导出符号数 `<= 15`，禁止 glob 重导出。 | 机械门禁 | [xtask/src/audit/mod.rs](../xtask/src/audit/mod.rs) |
| **单文件 SLOC 护栏** | 单个生产 `.rs` 文件去注释/测试后 AST 代码行数 `<= 1400`。 | 机械门禁 | [xtask/src/audit/mod.rs](../xtask/src/audit/mod.rs) + [xtask/src/sloc.rs](../xtask/src/sloc.rs) |
| **`SK-AR-03`** | **数据策略与静态泛型优先**：跨项目差异以值类型建模；热路径中间件（`iam::tower::AuthenticateLayer<A, F>`、`mcp_gateway::McpGatewayLayer<V = ErasedBearerVerifier>`）优先静态泛型单态化，仅在调用方主动擦除类型时退化为 `Arc<dyn ...>`。 | 人工评审 | 公共 API 评审 |
| **`SK-AR-04`** | **Parse, Don't Validate**：边界数据与领域聚合状态隐藏内部字段并在构造/水合期校验不变量（`EpochMs`/`EpochSecs`/`EpochMicros`、`TypedId`、`IdempotencyKey`、`HttpBaseUrl`、`WebOrigin`、`ObjectKey`、`QualifiedTable`、`AccessSessionRecord::try_new`、`Grant::try_new`、`LedgerAccount`/`LedgerHold`/`PostedJournal`/`PaymentIntent`/`RefundIntent::try_from_persisted`、`ParsedJson`）。 | 机械门禁 + 人工评审 | 边界单测 + API 评审 |
| **`SK-AR-05`** | **薄命令式外壳**：Handler、中间件与 DB 适配器仅编排「加载事实 → 纯决策 → 落副作用」；严禁持 DB 连接或 SQLite 写锁跨 `.await`。 | 人工评审 + 集成测试 | 代码评审 + 并发/取消安全测试 |
| **`SK-AR-06`** | **指针大小错误与 CorruptFact Fail-Closed**：`size_of::<ApplicationError>() == size_of::<usize>()`；携带 `DataIntegrityError` 的错误强制 `ErrorExposure::CorruptFact`、`RetryClass::Permanent`，对外锁 `500 corrupt_fact` 脱敏且不可降级。 | 机械门禁 | [crates/kernel/core/src/error.rs](../crates/kernel/core/src/error.rs) |
| **`SK-AR-07`** | **库源码领域中立**：`src/**` 与 `crates/**/src/**` 生产源码禁止下游产品词；下游契约归入不发布的 `compat/`。 | 机械门禁 | [xtask/src/audit/mod.rs](../xtask/src/audit/mod.rs) |
| **`SK-AR-08`** | **零 Unsafe 与严苛静态门禁**：MSRV Rust `1.101`、`#![forbid(unsafe_code)]`、Clippy `deny` `unwrap_used`/`expect_used`/`indexing_slicing`/`panic`/`async_fn_in_trait`/`await_holding_lock`/`allow_attributes`。 | 机械门禁 | `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings` |
| **`G1–G7` 认知结构门禁** | `G1` 禁 `pub mod pure`；`G2` 全部 `src/lib.rs` 与 `src/**/mod.rs` 纯薄门面（零实现、零内联 `mod tests`）并禁 `<topic>.rs` + `<topic>/` 并存；`G3` 禁跨包同名公开类型；`G4` 根 Features 与 README/`src/lib.rs` 同步；`G5` SQLite/PG Store 方法对称；`G6` 业务错误均实现 `From<E> for ApplicationError`；`G7` 禁 `pure`/`proto`/`protocol` 模块名。 | 机械门禁 | [xtask/src/ergonomics.rs](../xtask/src/ergonomics.rs) |
| **文档完整性审计** | 校验 `README.md` 与 `docs/**/*.md` 相对链接、`crates/...` 路径与根 `--features` 引用零漂移。 | 机械门禁 | [xtask/src/audit/docs.rs](../xtask/src/audit/docs.rs) |

### 2.1 能力归属总览

| 能力 | 内核 / 纯核（零 Tokio） | 运行时 / 协议适配 | SQLite 参考实现 | PostgreSQL 参考实现 |
| :--- | :--- | :--- | :--- | :--- |
| **Idempotency** | `svrkit::core::idempotency` | `svrkit::http::idempotency` / `axum::request` | `svrkit::sqlite::SqliteIdempotencyStore` | `svrkit::postgres::PgIdempotencyStore` |
| **Outbox** | `svrkit::core::outbox` (`outbox`) | `svrkit::runtime::outbox::{OutboxStore,DynOutboxStore,OutboxWorker}` | `svrkit::sqlite::{SqliteOutboxStore,SqliteOutboxPoolStore}` | `svrkit::postgres::{PgOutboxStore,PgOutboxPoolStore}` |
| **IAM** | `svrkit::iam::{principal,credential,identity,access,audit,port,engine}` | `svrkit::iam::{tower,axum}` | `svrkit::iam::sqlite::{SqliteIamStore,SqliteIamPoolStore}` | `svrkit::iam::postgres::{PgIamStore,PgIamPoolStore}` |
| **Ledger** | `svrkit::ledger::{journal,hold,port}` | — | `svrkit::ledger::{SqliteLedgerStore,SqliteLedgerPoolStore}` | `svrkit::ledger::{PgLedgerStore,PgLedgerPoolStore}` |
| **Payment** | `svrkit::payment::{intent,reconcile,port}` | — | `svrkit::payment::{SqlitePaymentStore,SqlitePaymentPoolStore}` | `svrkit::payment::{PgPaymentStore,PgPaymentPoolStore}` |
| **Workflow** | `svrkit::workflow::{fsm,approval,port}` | — | `svrkit::workflow::{SqliteWorkflowStore,SqliteWorkflowPoolStore}` | `svrkit::workflow::{PgWorkflowStore,PgWorkflowPoolStore}` |
| **Notify** | `svrkit::notify::{message,template,signing,port}` | `svrkit::notify::providers` (`notify-http`) | — | — |
| **LLM** | `svrkit::llm::{chat,codec,port}` | `svrkit::llm::LlmClient` (`http-client`) | — | — |
| **CSRF / Webhook / SSE / URL** | `svrkit::http::{csrf,webhook,sse,url,outbound}` | `svrkit::axum::{security,webhook,response}` | — | — |

---

## 3. 机制与策略边界（Mechanism vs Policy）

| 维度 | 框架机制（Mechanism） | 项目策略（Policy，值类型注入） |
| :--- | :--- | :--- |
| **语义错误与 HTTP 投影** | `svrkit-core` 维护协议无关 `ErrorKind`/`ErrorExposure`/`DataIntegrityError` 与 `SafeDiagnostic`；`svrkit-http` 负责 RFC 9457 渲染与 `5xx`/`CorruptFact` 脱敏；`svrkit-axum` 提供 `ApiError` | `ProblemPolicy`、`ApiError::with_status`/`with_problem_type`（仅 4xx 可覆盖）、`DiagnosticRedactor` |
| **幂等契约与持久化分离** | `svrkit-core` 提供 SHA-256 摘要与 `IdempotencyOutcome` / `IdempotentExecution`；驱动包仅执行 `idempotency_receipts` 原子锁与收据读写，不感知 HTTP；`svrkit-http` 投影 `409`/`422` | `IdempotencyPolicy`、`svrkit_http::IdempotencyMismatchPolicy` |
| **HTTP 协议、默认栈与安全** | `svrkit-http` 提供 ETag、`Content-Disposition`、`WebOrigin`、`__Host-` Cookie、CSRF、`HttpBaseUrl`、`OutboundUrlPolicy`；`svrkit-axum` 提供 `RouterBuilder`（`new`/`bare`）、`RouteGroup` 与有界 SSE | `HttpDefaults`（1 MiB 体限、512 全局并发护栏、15s 头超时、CORS、安全头、`trace`）、`RouteGroup` 组级覆盖、`SecurityHeadersConfig` |
| **OpenAPI 契约治理** | `svrkit-openapi` 零框架 JSON-AST 3.1 审计、安全闭合校验、Canonical JSON、快照导出与装配期审计路由 | `OpenApiAuditPolicy`、`PublicOpenApiPath`、`ScalarConfig` |
| **进程全局单例** | `svrkit-runtime` 提供显式、幂等初始化函数（与 `svrkit-server` 彻底解耦），库代码永不隐式抢占 | **仅应用二进制 `fn main`** 决定调用 `svrkit::runtime::telemetry::try_init_tracing` 与 `svrkit::runtime::tls::ensure_rustls_ring_provider` |

---

## 4. 全链路 Lifecycle

### 4.1 HTTP 请求洋葱层与策略优先级（[crates/infra/axum/src/routing/builder.rs](../crates/infra/axum/src/routing/builder.rs)）

`RouterBuilder::new()` 默认启用 `HttpDefaults::default()`（`1 MiB` 请求体上限、`512` 全局最大在途并发、`15s` `408` 头超时、`SecurityHeadersConfig::default()`、单 `http.request` Span）与统一 `404`/`405` Problem Details 回退；`RouterBuilder::bare()` 关闭全部推荐中间件与隐式回退。

`RouterBuilder::build_with_state` 按**最外层 → 最内层**装配：

```text
客户端请求
  │
  ▼ 1. ObservationConfig（外层唯一 `http.request` Span、x-correlation-id / x-request-id、
  │    CURRENT_PROBLEM_POLICY & CURRENT_DIAGNOSTIC_REDACTOR 作用域、ObservationHook / HttpMetricsCollector）
  │    ——未配 ObservationConfig 时，按需挂载独立 ProblemPolicyLayer 与单 `http.request` Span
  ▼ 2. SecurityHeadersLayer（显式 with_security_headers / without_security_headers 优先于 HttpDefaults::security_headers）
  ▼ 3. CorsLayer（来自 HttpDefaults::cors）
  ▼ 4. 全局并发护栏（HttpDefaults::max_in_flight，默认 Some(512)，立即拒绝返 503 SERVICE_NOT_READY + Retry-After: 1；
  │    RAII permit 随响应体生命周期或 Future drop 释放；GET/HEAD /health/live 与 /health/ready 探针豁免）
  ▼ 5. RateLimitLayer（有界 Keyed Token-Bucket，超限返 429 + Retry-After）
  ▼ 6. with_problem_fallbacks（404 ROUTE_NOT_FOUND / 405 METHOD_NOT_ALLOWED + RFC 9110 Allow，保留非空自定义 fallback）
  ▼ 7. 全局 IdempotencyPolicyLayer（可被 RouteGroup::with_idempotency_policy 覆盖）
  ▼ 8. 未分组路由 & RouteGroup 隔离层（仅作用于所属组）：
  │      响应体全生命周期 ConcurrencyBudget (503 + Retry-After: 1；确定性外置于头超时，避免排队窗口与 408 竞争)
  │        → 请求头超时 (408；触发时标记立即释放外层并发许可)
  │        → 请求体上限 (413，组级 Some/None 覆盖全局 HttpDefaults)
  │        → 组级 IdempotencyPolicyLayer
  │        → 组级自定义 `.layer(...)`（如 OriginGuard / CsrfOriginGuard / AuthenticateLayer / McpGatewayLayer）
  ▼ 9. 提取器边界：Json / Query / Path / ParsedJson / IfMatchVersion / RequiredIdempotencyKey
  ▼ 10. 业务外壳：加载事实 → 纯核决策 → 落库/副作用 → ApiError / ReplyWithEtag / 有界 SSE
  │
响应返回（至多 1 个 `http.request` Span）
```

### 4.2 服务宿主装配与双阶段停机生命周期（[crates/host/server/src/lib.rs](../crates/host/server/src/lib.rs)）

`Server::new(addr).serve(router)` 为无自定义后台任务的最短入口；`Server::run` / `run_with_shutdown` / `serve_with_shutdown` 执行完整生命周期：

```text
1. 预分配 StartupContext { lifecycle, shutdown, readiness }
2. 执行 build(ctx) -> Result<ServerParts<E>, E>（失败时立即 begin_shutdown()）
3. 自动探针调度（!readiness.is_empty() 时绑定 listener 后接收请求前执行可中止首刷，并自动派生周期刷新）
4. 收到 OS 信号 (SIGTERM/SIGINT) 或 TaskSupervisor::early_exit：
   ├─▶ 阶段 0：lifecycle.begin_shutdown() → /health/ready 立即返 503 SERVICE_NOT_READY
   ├─▶ 阶段 1（drain_timeout，默认 30s）：并发执行 before_drain 钩子 + Axum 优雅排空在途 HTTP 连接
   └─▶ 阶段 2（cleanup_timeout，默认等于 drain_timeout）：按序执行 after_drain 钩子 → supervisor.join_all()（超时则 abort_all()）
```

总最坏停机上界显式有界：`drain_timeout + cleanup_timeout`。

---

## 5. 超时、取消、背压与许可所有权

| 机制 | 实际覆盖范围 | 取消 / 超时 / 所有权语义 |
| :--- | :--- | :--- |
| **全局 `HttpDefaults::max_in_flight`** | 除 `/health/live`、`/health/ready` 外的全部入站请求（默认 `Some(512)`） | 立即拒绝返 `503 SERVICE_NOT_READY` + `Retry-After: 1`；RAII `AdmittedSlot` 绑定响应体，中途 Drop / 空体 / 超时立即释放 |
| **`RouteGroup` `ConcurrencyBudget`** | 覆盖整个响应体生命周期（外置于 `header_timeout`） | 排队超 `acquire_timeout` 确定性返 `503 + Retry-After: 1`；入组后内层 `408` 触发时立即释放槽位 |
| **`HttpDefaults` / `RouteGroup` `request_timeout`** | **仅覆盖请求进入至响应头返回**（`next.run(req)`） | 超时返 `408 REQUEST_TIMEOUT` Problem JSON；流式组应显式设 `.with_request_timeout(None)` 并由 `SseConfig` 控制空闲超时 |
| **有界 SSE（`SseConfig`）** | 响应头发出后的事件流 | 显式 `capacity` + `Block`/`DropNewest`/`DisconnectSlowSubscriber`；直连断连立即取消生产者，广播 Hub 断连不误杀生产者 |
| **阻塞计算舱壁（`BlockingExecutor`）** | 有界 `Semaphore` + `spawn_blocking`（[crates/kernel/runtime/src/blocking.rs](../crates/kernel/runtime/src/blocking.rs)） | `OwnedSemaphorePermit` 移入 `spawn_blocking` 闭包直至返回/panic 才释放；协作取消经 `BlockingContext::checkpoint()` 退出 |
| **出站传输（`JsonTransport`）** | `get` / `post_json` / `post_json_stream` | 三级独立超时（`first_byte_timeout` / `chunk_idle_timeout` / `total_wall_timeout`）+ `max_response_bytes` + `CancellationToken` |

---

## 6. 资源所有权、安全默认与真实边界

### 6.1 错误与诊断安全默认

- **Fail-Closed `5xx` 脱敏**：[crates/kernel/http/src/problem.rs](../crates/kernel/http/src/problem.rs) 对除 `ErrorExposure::CorruptFact`（锁定 `500 corrupt_fact`）与 `ErrorExposure::ServiceNotReady`（`503 SERVICE_NOT_READY`）外的所有内部错误一律降级为 `INTERNAL_ERROR` + `policy.fallback_5xx_title`，绝不泄露内部明细或 `.source()`。
- **统一 Fail-Closed 日志**：`SafeDiagnostic` / `format_safe_diagnostic` 无匹配 `DiagnosticRedactor` 时默认脱敏输出，绝不打印底层错误原文。

### 6.2 HTTP 与认证安全默认

- `HttpDefaults::default()`：`1 MiB` 体限、`512` 全局并发上限（探针豁免）、`15s` `408` 头超时、单 Span 追踪、`SecurityHeadersConfig::default()`、默认不启 CORS。
- `svrkit::axum::security`：校验 `__Host-` Cookie、拒 `Authorization` 与 Cookie 双凭证冲突、Origin 白名单 + Double-Submit CSRF（依赖 `svrkit-http::csrf`，零领域包依赖）、`concealed_not_found()`。

### 6.3 持久化契约、所有权与 PG 一次性库纪律

- **`svrkit-sqlite`**（[crates/infra/sqlite/src/lib.rs](../crates/infra/sqlite/src/lib.rs)）：文件模式 `1` 专用 `IMMEDIATE` 写连接 + `N` 只读 WAL 连接（`PRAGMA query_only = ON`）；仅包含 `_schema_migrations`、`idempotency_receipts` 与可选 `outbox_jobs`（`outbox` 特性），幂等表 DDL 由应用通过 `SqliteIdempotencyStore::new().schema_ddl()` / `.migration(version)` 显式纳入。
- **`svrkit-postgres`**（[crates/infra/postgres/src/lib.rs](../crates/infra/postgres/src/lib.rs)）：`PgPoolConfig::hardened` 强制 `SET search_path = pg_catalog` 与连接超时钳制；仅包含基础设施表及 `sqlstate` 纯分类与只读/幂等事务重试辅助。
- **三态重试分类**：`DataIntegrityError` 首行短路为 `RetryClass::Permanent`；提交期不确定失败归类 `RetryClass::UnknownOutcome`，严禁盲重试。
- **PG 一次性测试库纪律**：`xtask verify` 在注入 `SVRKIT_TEST_PG_URL` 时通过表驱动 `PG_GATE_TARGETS` 覆盖全部 5 个 PG 契约目标：`svrkit-postgres --all-features`、`svrkit-iam --features identity,access,postgres,testing`、`svrkit-ledger --features postgres,testing`、`svrkit-payment --features postgres,testing`、`svrkit-workflow --features postgres,testing`。所有测试必须仅指向专用一次性测试数据库；未设变量时显式记为 `skipped (SVRKIT_TEST_PG_URL unset)`。

### 6.4 出站传输、OIDC、LLM、对象存储与 MCP 安全边界

- **`svrkit-http::url::HttpBaseUrl` & `svrkit-http-client`**：`HttpBaseUrl::parse` 仅校验基础 URL 语法卫生，不构成 SSRF 防护；必须配合 `TransportConfig::with_outbound_policy(OutboundUrlPolicy)` 或出口层白名单。
- **`svrkit-http-client/oidc`（根 `http-client-oidc`）**：[crates/infra/http-client/src/oidc.rs](../crates/infra/http-client/src/oidc.rs) 提供有界 `OidcHttpClient` 实现 `oauth2` 5 `AsyncHttpClient` 供上游 `openidconnect` 使用，**绝非 IdP**，且零 `svrkit-iam` 依赖。
- **`svrkit-object-store`**：默认 `s3-presign` 为零 Tokio 显式时间戳 SigV4 纯核；`object-store` 启用 `LocalFsStorage`（原子临时文件 RAII 清理）与 `S3Storage`。
- **`svrkit-mcp-gateway`**：[crates/mech/mcp-gateway/src/gateway.rs](../crates/mech/mcp-gateway/src/gateway.rs) 强制 `Host`/`:authority`、`Origin`、禁 `Cookie`、`64 KiB` 体限（含 chunked）、`Cache-Control: no-store` 与 `rmcp::ErrorData` Fail-Closed 脱敏；默认 `McpGatewayLayer::new(config)` 支持动态 `BearerAuthPolicy`（`Arc<dyn DynBearerVerifier>`），亦可通过 `McpGatewayLayer::with_verifier` / `with_mcp_gateway_verifier` 静态分发具体 `BearerVerifier` 消除热路径虚表与 `Box::pin`。

### 6.5 IAM 不可变不变量与密码哈希边界（[crates/mech/iam/src/lib.rs](../crates/mech/iam/src/lib.rs)）

- **构造期不变量**：`EpochMs`、`AccessSessionRecord`、`ActiveAccessSession`、`RefreshSessionRecord` 隐藏内部字段并统一使用 `EpochMs` 与 `try_new` 校验；`Grant::try_new` 在构造期拒绝 `Scope::Global` 上的 `GrantSource::Relation`；借用视图（`IdentityFact`、`Grant`、`PrincipalSnapshot`、`DelegationFact`、`AccessRequest`）均标记 `#[non_exhaustive]` 并提供构造器。
- **精确权限与密码舱壁**：`Scope::Global` 不隐式覆盖 `Scope::Resource`；委托评估严格取 `delegator_snapshot` ∩ `actor_snapshot` ∩ `delegation` ∩ `oauth_allowed_actions`；`iam-password`（Argon2id `v=19`）禁用隐式 RNG，异步服务须卸载至阻塞舱壁并由上游 CSPRNG 提供 `16..=48` 字节盐。

---

## 7. 验证范围与真实保证声明

1. **仓内门禁覆盖范围**：`cargo run --locked -p xtask -- check-arch`（`< 2s` 静态架构回路）与 `cargo run --locked -p xtask -- verify`（[xtask/src/main.rs](../xtask/src/main.rs)）机械验证 `R1–R5` 角色门禁、机制端口/契约覆盖、无环 DAG、Fail-Closed 声明式纯核 AST、协议纯洁性、DB HTTP 隔离、15 符号 Prelude 预算、1400 行单文件 SLOC、产品中立性、`G1–G7` 门禁、Markdown 文档链接/路径/Feature 审计、`cargo tree -e normal` 隔离、`fmt`/`clippy`、全特性测试、doctest、示例与精选 Feature 矩阵；**上述检查仅验证框架自身语义不变量，不代替下游业务仓的端到端验收**。
2. **未实连外部基础设施**：仓内测试不连接真实 S3 / LLM / OAuth 上游；真实 PostgreSQL 契约测试仅在显式提供一次性 `SVRKIT_TEST_PG_URL` 时执行。
3. **验证记录归属**：`0.5.0` 与 `0.4.0` 实施计划与验收记录见 [docs/rd-plan.md](rd-plan.md)。
