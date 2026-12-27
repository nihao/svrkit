# `svrkit` (`0.8.0`)

安全、轻量、按内聚能力组合的 Rust HTTP 服务端基础底座（Edition 2024，MSRV `1.101`，`#![forbid(unsafe_code)]`）。

> **Breaking Release（`0.8.0`）**：`0.8.0` 将领域机制与厂商适配器（`crates/mech/*`、`crates/providers/*`）整体抽离至独立生态仓 `svrkit-mech`，工作区收敛为 **8 个内聚核心/边缘库包**（扁平目录 `crates/<name>`，核心 6 包 + 边缘 2 包）、**2 个基准示例**（[examples/pg-service](examples/pg-service/src/main.rs)、[examples/sqlite-service](examples/sqlite-service/src/main.rs)）与机械守门人 `xtask`。核心升级：
> - **标准服务仅需 4 个依赖**：`svrkit-core` + `svrkit-web` + `svrkit-db` + `svrkit-authn`；
> - **`ApplicationError` 重试链穿透**：`From<PgError>` / `From<SqliteError>` 经重试快照保留 `40001` / `SQLITE_BUSY` / `UnknownOutcome` 分类，业务写事务与 Handler 全程 `?` 到底，零手写聚合 `*TxError` 枚举；
> - **One Canonical Way**：统一 `Server::from_config(&cfg)?.init_tracing()?.run(|rt| ...)`、`rt.manage(...)`、原生 `&mut PgTx`/`&mut SqliteTx`、零 `Box::pin` 的 `svrkit_web::Authenticator` 与 Canonical JSON 幂等链路；
> - **双分类 `*Config`**：扁平运行配置采用 `#[non_exhaustive]` + 公开字段 + `Default` + `ValidateConfig`，安全值对象保持私有字段 + 解析构造。
>
> 完整迁移对照见 [docs/migration/0.7-to-0.8.md](docs/migration/0.7-to-0.8.md)，外部机制扩展契约见 [docs/extending.md](docs/extending.md)。

---

## 工作区拓扑（8 库包 + 2 示例 + `xtask`）

工作区采用三层角色 DAG（`core` → `capability` → `testing`），由 [xtask/src/arch.rs](xtask/src/arch.rs) 与 [xtask/src/ast.rs](xtask/src/ast.rs) 强制门禁：

| 包名（目录） | 角色 | 核心职责与可选 Feature |
| :--- | :--- | :--- |
| `svrkit-core`（`crates/core`） | `core` | 默认零 Tokio 纯核：`Id<Tag>`/`SymbolId`/`IdGenerator`、`EpochMs`/`Clock`、`PrincipalId`、`Secret`/`SecretString`、指针大小 `ApplicationError`（含重试快照）、`CanonicalJson`、幂等/迁移纯契约、只读零 `setenv` 配置校验；可选 `rt`（`Lifecycle`/`ReadinessRegistry`/`TaskSupervisor`/`BlockingExecutor`/`OsIdGenerator`）、`telemetry`、`toml`、`utoipa`、`schemars` |
| `svrkit-web`（`crates/web`） | `capability` | 一站式硬化 Web 服务端引擎，包内严格单向 DAG `protocol` → `layer` → `extract`/`response`/`routing` → `server`：RFC 9457 `ApiError`、零 `task_local!`/零 `Box::pin` `RequestContextLayer`、双池并发预算、64 分片纯整数 GCRA 限流、CSRF/Origin、静态泛型 `Authenticator`、`RouterPolicyExt`、零拷贝 `SequencedSseHub`、`hyper-util` H1 Slowloris + H2 Rapid Reset 宿主与四阶段 LIFO `RuntimeScope` |
| `svrkit-db`（`crates/db`） | `capability` | 单包多后端硬化存储（零运行时抹平）：`shared/{idempotency,migration,outbox}` + `#[cfg(feature = "postgres")] pg/`（`CatalogOnly` `search_path = pg_catalog`、`<schema>.` 全限定、`PgTxEnv`、审计哈希链、Outbox）+ `#[cfg(feature = "sqlite")] sqlite/`（1W+NR WAL、`SqliteTxEnv`、Outbox）；每后端单一领域错误（`PgError` / `SqliteError`） |
| `svrkit-authn`（`crates/authn`） | `capability` | 通用认证原语：多密钥 `kid` `SignedTokenCodec`、RFC 7519/8707 `(iss, aud)` 绑定、RFC 9700 刷新轮换纯核、Argon2id（`password` Feature）与 `svrkit_web::Authenticator` 一等实现（`web` Feature） |
| `svrkit-http-client`（`crates/http-client`） | `capability` | 防 DNS-Rebinding（解析后 IP 复核）与逐跳重定向守卫的出站 `HttpClient`、三级超时、默认 `no_proxy = true`、`HttpBaseUrl`、`OutboundUrlPolicy`、`SingleflightTokenCache`；可选 `oidc` |
| `svrkit-testing`（`crates/testing`） | `testing` | `publish = false`：零端口内存 `TestContext`/`TestClient`、`http_client_from_router`、`run_cancel_matrix` 取消安全矩阵；可选 `sqlite` |
| `svrkit-openapi`（`crates/openapi`） | `capability`（边缘） | OpenAPI 3.1 JSON-AST 审计、安全闭合校验、Canonical JSON 导出；可选 `fs`/`axum`/`scalar`/`utoipa`/`schemars` |
| `svrkit-object-store`（`crates/object-store`） | `capability`（边缘） | 默认零 Tokio SigV4 / `ByteRange` / 键校验；可选正交 `local-fs` 与 `s3` 后端 |

完整架构图与模块方向门禁见 [docs/architecture.md](docs/architecture.md)。

---

## One Canonical Way（唯一标准写法）

| 关注点 | `0.8.0` 唯一推荐写法 |
| :--- | :--- |
| 服务启动 | `Server::from_config(&cfg)?.init_tracing()?.run(\|rt\| ...)` |
| 资源托管 | `rt.manage("postgres", timeout, pool, \|p\| async move { p.ping().await }, \|p\| async move { p.close().await })` |
| 事务环境 | 直接使用 `&mut PgTx` / `&mut SqliteTx`（实现 `PgTxEnv` / `SqliteTxEnv`） |
| 错误传播 | 事务闭包与 Handler 统一 `ApplicationError`（`?` 穿透重试分类）→ `ApiError` |
| HTTP 鉴权 | `Router::with_auth(SignedTokenAuthenticator::new(codec, cfg))` + `AuthenticatedPrincipal` / `AuthClaims<T>` |
| 幂等写入 | `RequiredIdempotencyKey` + `Json<Cmd>` + `idempotent_write_tx`（Canonical JSON，默认 422）+ `Reply::from_idempotent` |

---

## 快速上手

### 1. PostgreSQL 服务（仅 4 个 `svrkit-*` 依赖）

完整可运行基准见 [examples/pg-service/src/main.rs](examples/pg-service/src/main.rs)。

```toml
[dependencies]
axum = "0.8"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
sqlx = { version = "0.8", features = ["runtime-tokio", "postgres", "uuid", "json"] }
svrkit-core = { version = "0.8.0", features = ["rt", "telemetry"] }
svrkit-web = "0.8.0"
svrkit-db = { version = "0.8.0", features = ["postgres"] }
svrkit-authn = { version = "0.8.0", features = ["web"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread", "signal"] }
```

```rust,no_run
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use svrkit_authn::SignedTokenCodec;
use svrkit_authn::identity::OwnedIdentityBinding;
use svrkit_authn::web::{AuthenticatedPrincipal, AuthnConfig, SignedTokenAuthenticator};
use svrkit_core::{
    ApplicationError, IdempotencyPolicy, IdempotencyPrincipal, IdempotencyReceipt,
    IdempotentTxConfig,
};
use svrkit_db::pg::{
    AuditEntryDraft, IdempotentTxRequest, PgAuditTxExt as _, PgError, PgOutboxTxExt as _,
    PgPoolConfig, PgPoolHandle, PgSchema, PgTxEnv as _, apply_migrations, audit_migration,
    idempotency_migration, idempotent_write_tx, pg_outbox_migration,
};
use svrkit_db::{OutboxJobSpec, OutboxTopic};
use svrkit_web::{
    ApiError, BoxError, HttpPolicyConfig, IdempotencyMismatchPolicy, Reply, RequiredIdempotencyKey,
    RouterPolicyExt as _, Server, ServerConfig, ServerParts,
};

#[derive(Clone)]
struct AppState {
    pool: PgPoolHandle,
}

#[derive(Deserialize, Serialize)]
struct CreateOrder {
    sku: String,
}

#[derive(Deserialize, Serialize)]
struct OrderCreated {
    order_id: String,
    audit_seq: i64,
}

async fn create_order(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    RequiredIdempotencyKey(idem_key): RequiredIdempotencyKey,
    Json(cmd): Json<CreateOrder>,
) -> Result<Reply<OrderCreated>, ApiError> {
    let tx_req = IdempotentTxRequest::new(
        state.pool.default_schema(),
        IdempotencyPrincipal::Authenticated(principal.id()),
        "orders.create",
        &cmd,
    )
    .with_idempotency_key(Some(&idem_key))
    .with_config(IdempotentTxConfig::default());
    let sku = cmd.sku.clone();
    let exec = idempotent_write_tx(&state.pool, &tx_req, async move |tx| {
        let now = tx.clock().now_ms();
        let order_id = tx.id_generator().next_uuid_v7(now).to_string();
        let topic = OutboxTopic::parse("orders.created").map_err(PgError::from)?;
        let spec = OutboxJobSpec::new(topic, json!({ "order_id": &order_id, "sku": &sku }), now);
        tx.outbox().enqueue(&spec).await?;
        let draft = AuditEntryDraft::new("orders", "order.created", "order", &order_id, json!({}))?;
        let audit = tx.audit().append(&draft).await?;
        Ok::<_, ApplicationError>(IdempotencyReceipt::with_code(
            201,
            OrderCreated { order_id, audit_seq: audit.seq },
        ))
    })
    .await?;
    Reply::from_idempotent(exec, IdempotencyMismatchPolicy::Rejected422, |r| {
        Reply::new(StatusCode::from_u16(r.code).unwrap_or(StatusCode::CREATED), r.payload)
    })
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let schema = PgSchema::parse("app")?;
    let database_url = std::env::var("DATABASE_URL")?;
    let server = Server::from_config(&ServerConfig::new("127.0.0.1:8080"))?.init_tracing()?;
    server
        .run(move |rt| async move {
            let pool = rt.manage(
                "postgres",
                Duration::from_secs(2),
                PgPoolHandle::connect(&database_url, PgPoolConfig::hardened(16, schema.clone()))
                    .await?,
                |p| async move { p.ping().await },
                |p| async move { p.close().await },
            )?;
            apply_migrations(
                &pool,
                &schema,
                &[
                    idempotency_migration(&schema, 1)?,
                    pg_outbox_migration(&schema, 2)?,
                    audit_migration(&schema, 3)?,
                ],
            )
            .await?;
            let codec = SignedTokenCodec::new("ORD1", b"dev-only-32-byte-pg-secret-key!!".to_vec())?;
            let auth = AuthnConfig::new(OwnedIdentityBinding::new("https://auth.example.com", "pg-service"));
            let router = Router::new()
                .route("/v1/orders", post(create_order))
                .with_auth(SignedTokenAuthenticator::new(codec, auth))
                .with_state(AppState { pool })
                .with_health_routes("pg-service", "0.8.0", &rt.readiness)
                .with_http_policy(
                    HttpPolicyConfig::default()
                        .with_idempotency_policy(IdempotencyPolicy::REQUIRED_160_SAFE),
                );
            Ok(ServerParts::new(router, rt.supervisor::<BoxError>()))
        })
        .await?;
    Ok(())
}
```

### 2. 单节点 SQLite 内存测试（可运行示例）

完整服务示例见 [examples/sqlite-service/src/main.rs](examples/sqlite-service/src/main.rs)。

```rust
# tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
use svrkit_core::runtime::EpochClock;
use svrkit_core::{
    ApplicationError, EpochMs, IdempotencyKey, IdempotencyPolicy, IdempotencyPrincipal,
    IdempotencyReceipt, IdempotentExecution, IdempotentTxConfig,
};
use svrkit_db::sqlite::{
    IdempotentTxRequest, SqliteError, SqliteOutboxTxExt as _, SqlitePoolConfig, SqlitePoolHandle,
    SqliteTxEnv as _, apply_migrations, idempotency_migration, idempotent_write_tx,
    sqlite_outbox_migration,
};
use svrkit_db::{OutboxJobSpec, OutboxTopic};

let clock = EpochClock::fixed(EpochMs::from_millis(1_760_000_000_000));
let pool = SqlitePoolHandle::connect(SqlitePoolConfig::in_memory().with_clock(clock))
    .await
    .unwrap();
apply_migrations(&pool, &[idempotency_migration(1), sqlite_outbox_migration(2)])
    .await
    .unwrap();

let payload = serde_json::json!({ "title": "Ship 0.8.0" });
let idem_key = IdempotencyKey::parse("idem-key-1", IdempotencyPolicy::REQUIRED_160_SAFE).unwrap();
let req = IdempotentTxRequest::new(
    IdempotencyPrincipal::SystemScope("cli"),
    "tasks.create",
    &payload,
)
.with_idempotency_key(Some(&idem_key))
.with_config(IdempotentTxConfig::default());

let exec = idempotent_write_tx(&pool, &req, async move |tx| {
    let topic = OutboxTopic::parse("tasks.created").map_err(SqliteError::from)?;
    let spec = OutboxJobSpec::new(topic, serde_json::json!({ "ok": true }), tx.clock().now_ms());
    let (job_id, _) = tx.outbox().enqueue(&spec).await?;
    Ok::<_, ApplicationError>(IdempotencyReceipt::with_code(201, job_id))
})
.await
.unwrap();

assert!(matches!(exec, IdempotentExecution::Executed(_)));
pool.close().await;
# });
```

---

## 验证门禁

```bash
cargo run --locked -p xtask -- verify
# 含真实 PostgreSQL 集成测试（CatalogOnly search_path = pg_catalog）：
SVRKIT_TEST_PG_URL=postgres://user:pass@127.0.0.1:5432/svrkit_test \
  cargo run --locked -p xtask -- verify
```

---

## 文档导航

- 架构设计与模块方向门禁：[docs/architecture.md](docs/architecture.md)
- 外部机制与下游扩展指南：[docs/extending.md](docs/extending.md)
- DOP / FCIS 工程实践：[docs/dop-fcis-guide.md](docs/dop-fcis-guide.md)
- 迁移指南：[0.7 → 0.8](docs/migration/0.7-to-0.8.md) | [0.6 → 0.7](docs/migration/0.6-to-0.7.md) | [0.5 → 0.6](docs/migration/0.5-to-0.6.md)
- 下游适配参考：[sport](docs/downstream/sport.md) | [tproject](docs/downstream/tproject.md)
