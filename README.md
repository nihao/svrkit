# `svrkit` (`0.7.0`)

安全、轻量、可渐进组合的 Rust HTTP 服务端基础套件与平台底座（Edition 2024，MSRV `1.101`，`#![forbid(unsafe_code)]`）。

> **Breaking Release（`0.7.0`）**：`0.7.0` 正式演进为**纯虚拟工作区（Pure Virtual Workspace）**——移除根门面 `svrkit` 与单包 `svrkit-db`，收口为 **25 个窄职责库包**（24 个可发布窄包 + `svrkit-testing`）、**2 个独立基准应用示例**（`examples/enterprise-pg-platform`、`examples/lightweight-sqlite-service`）与 **`< 1,200` LOC** 的机械架构守门人 `xtask`。核心升级：独立硬化引擎 `svrkit-pg` / `svrkit-sqlite` / `svrkit-outbox` 与 `PgTxEnv` / `SqliteTxEnv` 能力反转、瘦身组合套件 `svrkit-kit-pg` / `svrkit-kit-sqlite`、零 `task_local!` / 零 `Box::pin` 的 `svrkit-tower` + 原生 `axum::Router` `RouterPolicyExt`、64 分片纯整数单调时钟 GCRA 限流、双池并发护栏（短请求 vs 长流）、`hyper-util` H1 Slowloris / H2 Rapid Reset 与四阶段 LIFO 优雅停机（含 `on_close` 与启动失败回滚）、只读零 `setenv` 配置引擎（`load_toml`）、命名空间迁移、`AsyncFnMut` 主体隔离幂等重试与 SHA-256 哈希链审计账本。完整升级映射见 [docs/migration/0.6-to-0.7.md](docs/migration/0.6-to-0.7.md)（历史见 [0.5 → 0.6](docs/migration/0.5-to-0.6.md)）。

`svrkit` 采用 **五目录角色拓扑（`crates/{kernel,infra,mech,providers,host}/*`，角色门禁 `R1–R7`）**：

- **零 Tokio 纯核边界（`R1`）**：`svrkit-core`、`svrkit-http`、`svrkit-config`（默认）、`svrkit-runtime`（默认）以及 7 个 `crates/mech/*` 默认空特性均零 Tokio、零网络 I/O、零隐式 RNG；
- **基础设施零领域耦合（`R2` / `R5`）**：`svrkit-pg`、`svrkit-sqlite`、`svrkit-outbox`、`svrkit-tower`、`svrkit-axum`、`svrkit-http-client`、`svrkit-object-store`、`svrkit-openapi` 对机制层完全无知；DB 引擎仅保留基础设施表（`_schema_migrations`、`idempotency_receipts`、`audit_log_entries`），Outbox 独立收敛于 `svrkit-outbox`；
- **机制正交切片与能力反转（`R3` / `R4`）**：`iam`、`ledger`、`payment`、`workflow`、`notify`、`llm`、`mcp-gateway` 同层零互依；PostgreSQL/SQLite 适配器以 `impl<T: PgTxEnv> Pg*TxExt for T` / `impl<T: SqliteTxEnv> Sqlite*TxExt for T` 接入业务单事务，消除冗余本地 `*Store`/`*PoolStore` 样板；
- **外部厂商下沉与瘦身宿主（`R6` / `R7`）**：第三方厂商协议收归 `crates/providers/{notify-channels,wechat}`；`svrkit-kit-pg` 与 `svrkit-kit-sqlite` 零捆绑机制/厂商包，由应用按需正交装配。

---

## 架构分层与工作区目录（25 库包 + 2 示例 + `xtask`）

| 层级目录 | 角色（`R1–R7`） | 包含包（发布属性） | 核心职责与依赖边界 |
| :--- | :--- | :--- | :--- |
| `crates/kernel/*` | `kernel`（`R1`） | `svrkit-core`、`svrkit-config`、`svrkit-runtime`、`svrkit-http`（4） | 零 I/O 内核：`Id<Tag>`/`SymbolId`、`EpochMs`/`Clock`、`Secret`、`ApplicationError`、`aead`/`money`、RFC 9457 Problem、CSRF/ETag/SigV4/SSE/OutboundUrlPolicy、只读零 `setenv` TOML/dotenv + 标量插值 + `ValidateConfig`、同步取消/就绪状态与可选 `tokio`/`telemetry` |
| `crates/infra/*` | `infra`（`R2`/`R5`） | `svrkit-pg`、`svrkit-sqlite`、`svrkit-outbox`、`svrkit-object-store`、`svrkit-http-client`、`svrkit-tower`、`svrkit-axum`、`svrkit-openapi`（8） | 零领域基础设施：`PgPoolHandle`/`PgTxEnv`/`PgAuditTxExt`、`SqlitePoolHandle`/`SqliteTxEnv`、独立并发心跳 `OutboxWorker`（`OutboxWakeup` + 只读空闲探针 + PG/SQLite 适配）、本地/S3 对象存储、防 DNS-Rebinding `HttpClient`、`RequestContextLayer`/GCRA/双池并发/CSRF、原生 `RouterPolicyExt`/Fail-Safe `ApiError`/`Authenticator`/`ClientIp`/`Idempotent<T>`/零拷贝 `SequencedSseHub`、OpenAPI 3.1 审计与离线 Scalar |
| `crates/mech/*` | `mechanism`（`R3`/`R4`） | `svrkit-iam`、`svrkit-ledger`、`svrkit-payment`、`svrkit-workflow`、`svrkit-notify`、`svrkit-llm`、`svrkit-mcp-gateway`（7） | 同层零耦合纯决策核（`default = []` 零 Tokio）：`(iss, aud)` IAM & 权限格/SoD、复式记账、支付状态机、FSM 审批流、多通道通知模型、多协议 LLM 编解码、无状态 MCP 安全网关与 `AiRiskTier`；按 Feature 启用 `postgres`/`sqlite`/`axum`/`tower`/`rmcp` 等适配器 |
| `crates/providers/*` | `provider`（`R6`） | `svrkit-notify-channels`、`svrkit-wechat`（2） | 外部厂商网络适配器：Slack/飞书/企微/钉钉/Resend/Postmark/签名 Webhook，以及微信小程序（零 `unsafe` AES-128-CBC + `SingleflightTokenCache`）与微信支付 v3（`ring` 验签 + `AEAD_AES_256_GCM`） |
| `crates/host/*` | `host`（`R7`） | `svrkit-server`、`svrkit-kit-pg`、`svrkit-kit-sqlite`、`svrkit-testing`（4，其中 `svrkit-testing` `publish = false`） | `hyper-util` H1 Slowloris + H2 Rapid Reset 宿主、内聚 `ServerConfig`/`init_tracing` 与四阶段 LIFO 停机；瘦身 PG/SQLite 组合套件（零 `mech`/`provider` 依赖）；零端口内存测试夹具与取消安全矩阵 |
| `examples/*` | `example` | `enterprise-pg-platform`、`lightweight-sqlite-service`（2，`publish = false`） | 完整可运行的企业级 PG 多机制单事务平台基准与单节点 SQLite + `OutboxWorker` 基准服务 |
| `xtask` | `tooling` | `xtask`（1，`< 1,200` LOC，`publish = false`） | 秒级 `R1–R7` DAG、AST 纯核/PG `<schema>.` 卫生/SLOC/领域中立、文档链接、`cargo tree` 隔离与全量验证门禁 |

完整依赖 DAG、`R1–R7` 角色门禁、黄金端口法则与安全边界见 [docs/architecture.md](docs/architecture.md)、[Cargo.toml](Cargo.toml) 与 [xtask/src/arch.rs](xtask/src/arch.rs)。

---

## 快速上手

`0.7.0` 不再提供根目录巨型门面 `svrkit`，下游应用直接按需引入 `svrkit-kit-pg` 或 `svrkit-kit-sqlite`（及所需正交机制包）。

### 1. 企业级 PostgreSQL 服务（`svrkit-kit-pg`：`PgServiceApp` + `PgTxContext`）

完整可运行示例见 [examples/enterprise-pg-platform/src/main.rs](examples/enterprise-pg-platform/src/main.rs)。

```toml
[dependencies]
axum = "0.8"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
svrkit-axum = "0.7.0"
svrkit-core = { version = "0.7.0", features = ["money"] }
svrkit-http = "0.7.0"
svrkit-kit-pg = "0.7.0"
svrkit-ledger = { version = "0.7.0", features = ["postgres"] }
svrkit-pg = "0.7.0"
svrkit-runtime = { version = "0.7.0", features = ["tokio", "telemetry"] }
svrkit-workflow = { version = "0.7.0", features = ["postgres"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread", "signal"] }

[dev-dependencies]
svrkit-testing = "0.7.0"
```

```rust,no_run
use std::net::SocketAddr;

use axum::extract::{Extension, State};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{Value, json};
use svrkit_axum::observation::RequestContext;
use svrkit_kit_pg::prelude::*;
use svrkit_pg::{AuditEntryDraft, PgAuditTxExt as _, PgTxIsolation};
use svrkit_runtime::telemetry::{LogFormat, TelemetryConfig, try_init_tracing};

#[derive(Clone)]
struct AppState {
    pool: PgPoolHandle,
}

struct OrdersModule;

impl PgAppModule<AppState> for OrdersModule {
    fn name(&self) -> &'static str {
        "orders"
    }

    fn migrations(&self, schema: &PgSchema) -> Result<Vec<PgMigration>, PgError> {
        Ok(vec![svrkit_pg::audit_migration(schema, 10)?])
    }

    fn register_routes(&self, router: Router<AppState>) -> Router<AppState> {
        router.route("/v1/orders", post(create_order))
    }
}

async fn create_order(
    State(state): State<AppState>,
    Extension(req_ctx): Extension<RequestContext>,
) -> Result<Json<Value>, ApiError> {
    let mut tx = PgTxContext::begin_for_request(
        &state.pool,
        PgTxIsolation::ReadCommitted,
        Some(&req_ctx),
        None,
    )
    .await
    .map_err(ApplicationError::from)
    .into_api()?;

    // 所有机制通过 PgTxEnv 能力反转共享同一 PostgreSQL 事务（如 tx.workflow() / tx.ledger() / tx.audit()）
    let entry = tx
        .audit()
        .append(&AuditEntryDraft::new("order.created", "orders", "ord-1", json!({})))
        .await
        .map_err(ApplicationError::from)
        .into_api()?;
    tx.commit().await.map_err(ApplicationError::from).into_api()?;

    Ok(Json(json!({ "audit_seq": entry.seq() })))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = try_init_tracing(&TelemetryConfig::new(LogFormat::Json))?;

    let schema = PgSchema::parse("app")?;
    let pool = PgPoolHandle::connect(&std::env::var("DATABASE_URL")?, PgPoolConfig::new(schema)).await?;
    let state = AppState { pool: pool.clone() };
    let addr: SocketAddr = "127.0.0.1:8080".parse()?;

    PgServiceApp::new("orders-api", "0.7.0", pool)
        .with_module(OrdersModule)
        .serve(addr, state)
        .await?;
    Ok(())
}
```

### 2. 轻量单节点 SQLite 服务（`svrkit-kit-sqlite`：`SqliteServiceApp` + `SqliteTxContext`）

完整可运行示例见 [examples/lightweight-sqlite-service/src/main.rs](examples/lightweight-sqlite-service/src/main.rs)。

```toml
[dependencies]
axum = "0.8"
serde_json = "1"
sqlx = { version = "0.8", features = ["sqlite"] }
svrkit-axum = "0.7.0"
svrkit-core = "0.7.0"
svrkit-kit-sqlite = "0.7.0"
svrkit-outbox = { version = "0.7.0", features = ["sqlite"] }
svrkit-runtime = { version = "0.7.0", features = ["tokio", "telemetry"] }
svrkit-sqlite = "0.7.0"
tokio = { version = "1", features = ["macros", "rt-multi-thread", "signal"] }

[dev-dependencies]
svrkit-testing = "0.7.0"
```

```rust,no_run
use std::net::SocketAddr;

use axum::extract::{Extension, State};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{Value, json};
use svrkit_axum::observation::RequestContext;
use svrkit_kit_sqlite::prelude::*;
use svrkit_outbox::{OutboxJobSpec, OutboxTopic, SqliteOutboxTxExt as _};

#[derive(Clone)]
struct AppState {
    pool: SqlitePoolHandle,
}

struct TasksModule;

impl SqliteAppModule<AppState> for TasksModule {
    fn name(&self) -> &'static str {
        "tasks"
    }

    fn migrations(&self) -> Vec<SqliteMigration> {
        vec![SqliteMigration::new(
            10,
            "create_tasks",
            "CREATE TABLE IF NOT EXISTS tasks (task_id TEXT PRIMARY KEY, title TEXT NOT NULL);",
        )]
    }

    fn register_routes(&self, router: Router<AppState>) -> Router<AppState> {
        router.route("/v1/tasks", post(create_task))
    }
}

async fn create_task(
    State(state): State<AppState>,
    Extension(req_ctx): Extension<RequestContext>,
) -> Result<Json<Value>, ApiError> {
    let mut tx = SqliteTxContext::begin_for_request(&state.pool, Some(&req_ctx), None)
        .await
        .map_err(ApplicationError::from)
        .into_api()?;

    sqlx::query("INSERT INTO tasks (task_id, title) VALUES (?1, ?2)")
        .bind("task-1")
        .bind("ship 0.7.0")
        .execute(&mut *tx)
        .await
        .map_err(|err| ApplicationError::internal_with_source(err))
        .into_api()?;

    // 通过 SqliteTxEnv 能力反转在同一个 BEGIN IMMEDIATE 事务内原子入队 Outbox
    let topic = OutboxTopic::parse("tasks.created").map_err(ApplicationError::from).into_api()?;
    let job = tx
        .outbox()
        .enqueue(&OutboxJobSpec::new(topic, json!({ "task_id": "task-1" })))
        .await
        .map_err(ApplicationError::from)
        .into_api()?;
    tx.commit().await.map_err(ApplicationError::from).into_api()?;

    Ok(Json(json!({ "outbox_job_id": job.id().to_string() })))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pool = SqlitePoolHandle::open_in_memory(SqlitePoolConfig::default()).await?;
    let state = AppState { pool: pool.clone() };
    let addr: SocketAddr = "127.0.0.1:8081".parse()?;

    SqliteServiceApp::new("tasks-edge", "0.7.0", pool)
        .with_module(TasksModule)
        .serve(addr, state)
        .await?;
    Ok(())
}
```

---

## 验证与门禁命令

```bash
# 1. 秒级静态架构门禁（R1-R7 DAG、.workspace = true、AST 纯核/PG 卫生/SLOC/产品中立、文档链接、cargo tree 隔离）
cargo run --locked -p xtask -- check-arch

# 2. 全量验证流水线（check-arch + rustfmt + clippy -D warnings + workspace 全特性测试 + doctests）
cargo run --locked -p xtask -- verify

# 3. 零警告 Rustdoc 全仓门禁
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --workspace --all-features

# 4. 校验纯核零 Tokio / 零网络 I/O 边界
cargo tree --locked -p svrkit-core --all-features -e normal
cargo tree --locked -p svrkit-http --all-features -e normal
cargo tree --locked -p svrkit-iam --no-default-features -e normal
cargo tree --locked -p svrkit-pg --all-features -e normal

# 5. 条件 PostgreSQL 真实实例契约测试（仅限专用一次性测试库，严禁指向共享或生产库）
SVRKIT_TEST_PG_URL="postgres://postgres:postgres@127.0.0.1:5432/svrkit_disposable_test" \
  cargo run --locked -p xtask -- verify
```

未设置 `SVRKIT_TEST_PG_URL` 时，`xtask verify` 会显式报告 `skipped (SVRKIT_TEST_PG_URL unset)`。

---

## 系统真实保证与安全边界

- **进程全局单例不静默抢占**：库代码从不隐式安装全局 `tracing` subscriber 或全局 `rustls::crypto::CryptoProvider`；仅在二进制 `fn main` 显式调用 `svrkit_runtime::telemetry::try_init_tracing` 与 `svrkit_runtime::tls::ensure_rustls_ring_provider`。
- **零 `task_local!` 与 Fail-Safe HTTP 错误边界**：`svrkit_tower::RequestContextLayer` 通过 `Request::extensions` 传播 `RequestContext`；`svrkit_axum::ApiError` 即使在裸 `axum::Router` 上也立即按 RFC 9457 脱敏渲染，并通过 `Arc<dyn SafeDiagnosticError>` 将 `5xx` 诊断上抛给外层单次脱敏日志；任何携带 `DataIntegrityError` 的错误强制锁定 `500 DATA_INTEGRITY_VIOLATION` 且不可降级。
- **出站 URL 与防 DNS-Rebinding 边界**：`svrkit_http::HttpBaseUrl::parse` 仅校验语法卫生，须在 `svrkit_http_client::HttpClientConfig::with_outbound_policy(OutboundUrlPolicy)` 中显式挂载出口策略，强制执行 DNS 解析后 Socket IP 复核、逐跳重定向策略复核与防 `https -> http` 降级（默认 `no_proxy = true`、禁重定向）。
- **传输层与宿主防护**：`svrkit_server::Server` 基于 `hyper-util` 硬化 HTTP/1.1 Slowloris 头读超时（`15s`）与 HTTP/2 Rapid Reset 复位帧限额，并通过 `StartupFatal` 与两阶段（`drain_timeout + cleanup_timeout`）优雅停机确保有界退出。
- **事务提交与损坏短路**：`DataIntegrityError` 首行短路为 `RetryClass::Permanent`；`DuringCommit` 阶段网络/连接断开归类为 `RetryClass::UnknownOutcome`（`PgError::UnknownCommitOutcome` / `SqliteError::UnknownCommitOutcome`），严禁盲重试。

---

## 深入阅读

- [架构设计、五目录 `R1–R7` 角色 DAG、黄金端口法则与生命周期规范](docs/architecture.md)
- [`0.6.0` → `0.7.0` 完整迁移指南](docs/migration/0.6-to-0.7.md)（历史 [`0.5.0` → `0.6.0`](docs/migration/0.5-to-0.6.md)、[`0.4.0` → `0.5.0`](docs/migration/0.4-to-0.5.md)、[`0.3.0` → `0.4.0`](docs/migration/0.3-to-0.4.md)）
- [DOP / FCIS 弹性分层与 `3+1` 切片工程指南](docs/dop-fcis-guide.md)
- [研发交付计划与验收记录](docs/rd-plan.md)
- [`tproject` 下游适配指南（`0.7.0`）](docs/downstream/tproject.md)｜[`sport` 下游适配指南（`0.7.0`）](docs/downstream/sport.md)
