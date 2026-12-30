# `svrkit` `0.9.0` 外部机制与下游扩展指南

`svrkit` `0.9.0` 聚焦纯粹的服务端基础底座，领域机制与第三方厂商适配器（如 IAM 权限格、复式记账、支付、审批流、通知渠道、LLM、MCP 网关等）均在外部独立仓演进。本指南说明外部机制包或下游业务仓如何基于 `0.9.0` 稳定的 6 条扩展接缝进行零样板正交组合。

---

## 1. 稳定扩展接缝一览

| 接缝 | 定义位置 | 典型用途 |
| :--- | :--- | :--- |
| `PgTxEnv` / `SqliteTxEnv` | `svrkit_db::{pg,sqlite}` | 外部机制通过 blanket `impl<T: PgTxEnv + ?Sized> Pg<Domain>TxExt for T` 共享业务单物理事务 |
| `NamespacedMigration` | `svrkit_core::migration` | 每个外部机制拥有独立的 `(namespace, version)` 迁移轨道与自有 DDL（基础设施不拥有业务表） |
| `OutboxStore` / `PgOutboxTxExt` / `SqliteOutboxTxExt` | `svrkit_db` | 在同一 ACID 事务内写入领域状态并投递事务发件箱事件，交由并发 `OutboxWorker` 异步投递 |
| `ApplicationError::internal_with_diagnostic` + `SafeDiagnosticError` | `svrkit_core` | 外部领域/存储错误转为 `ApplicationError` 时保留 `RetryClass`（`BeforeCommit` / `DuringCommit`）与脱敏诊断，消除自定义聚合 `*TxError` |
| `svrkit_web::Authenticator` + `RouterPolicyExt::with_auth` | `svrkit_web` | 接入自定义认证策略（如 OIDC、mTLS、API Key、多租户 Session），零 `Box::pin` 挂载到原生 `axum::Router` |
| `HttpClient` + `OutboundUrlPolicy` + `SingleflightTokenCache` | `svrkit_http_client` | 构建外部厂商网络适配器（IM、支付、大模型等），自动具备防 DNS-Rebinding 与逐跳重定向保护 |

这些接缝均受 [crates/db/tests/extension_seams.rs](../crates/db/tests/extension_seams.rs) 的契约测试与逐 `.await` 取消安全测试保护。

---

## 2. 配方一：通过 `PgTxEnv` 能力反转编写外部机制包

外部机制包（例如 `my-ledger`）在自身 `postgres` Feature 下无需声明独立连接池或 `*Store` / `*PoolStore` 包装层，只需针对 `PgTxEnv` 提供 blanket 扩展 Trait，并将自身 DDL 声明为独立命名空间迁移：

```rust,no_run
use svrkit_core::{ApplicationError, NamespacedMigration};
use svrkit_db::pg::{PgError, PgSchema, PgTxEnv};

/// 机制自身拥有独立命名空间与 DDL（强制 schema 全限定，兼容 CatalogOnly）。
pub fn ledger_migration(schema: &PgSchema) -> Result<NamespacedMigration, PgError> {
    let table = schema.qualify_table("ledger_entries")?;
    Ok(NamespacedMigration::namespaced(
        "my_ledger",
        1,
        "create_ledger_entries",
        format!(
            "CREATE TABLE IF NOT EXISTS {table} (\
                 entry_id TEXT PRIMARY KEY, \
                 amount_cents BIGINT NOT NULL, \
                 created_at_ms BIGINT NOT NULL\
             );"
        ),
    ))
}

/// Blanket Extension：任何实现 PgTxEnv 的事务（包括 PgTx）自动获得 `tx.ledger()`。
pub trait PgLedgerTxExt: PgTxEnv {
    fn ledger(&mut self) -> PgLedgerRepo<'_, Self> {
        PgLedgerRepo { env: self }
    }
}

impl<T: PgTxEnv + ?Sized> PgLedgerTxExt for T {}

pub struct PgLedgerRepo<'a, E: PgTxEnv + ?Sized> {
    env: &'a mut E,
}

impl<E: PgTxEnv + ?Sized> PgLedgerRepo<'_, E> {
    pub async fn record(&mut self, amount_cents: i64) -> Result<String, ApplicationError> {
        let now = self.env.clock().now_ms();
        let id = self.env.id_generator().next_uuid_v7(now).to_string();
        let table = self.env.default_schema().qualify_table("ledger_entries")?;
        let sql = format!(
            "INSERT INTO {table} (entry_id, amount_cents, created_at_ms) VALUES ($1, $2, $3)"
        );
        sqlx::query(&sql)
            .bind(&id)
            .bind(amount_cents)
            .bind(now.as_millis())
            .execute(self.env.conn())
            .await
            .map_err(PgError::Database)?;
        Ok(id)
    }
}
```

### 在业务 `idempotent_write_tx` 闭包中原子组合

业务侧同时使用多个外部机制与底座基础设施时，全部调用共享同一物理事务与同一 `ApplicationError`：

```rust,ignore
let exec = svrkit_db::pg::idempotent_write_tx(&pool, &tx_req, async move |tx| {
    let entry_id = tx.ledger().record(10_000).await?;
    tx.outbox().enqueue_typed(&ledger_event).await?;
    tx.audit().append(&audit_draft).await?;
    Ok::<_, ApplicationError>(IdempotencyReceipt::with_code(201, entry_id))
})
.await?;
Reply::from_idempotent_receipt(exec, mismatch_policy)
```

若发生 PostgreSQL `40001` 序列化冲突或 `40P01` 死锁，`PgError` 转换为 `ApplicationError` 时会通过重试快照保留 `RetryClass::Transient`，`idempotent_write_tx` 自动回滚并安全重试；若故障发生在 `COMMIT` 阶段，则保留 `RetryClass::UnknownOutcome`，阻断盲目重试以防止双写。

---

## 3. 配方二：自定义错误保留重试分类

当外部包有自身领域错误（如 `LedgerError`）并需要穿透 `ApplicationError` 进入重试判定时，实现 `SafeDiagnosticError` 并在 `From<MyError> for ApplicationError` 中调用 `ApplicationError::internal_with_diagnostic`（或对特定 `ErrorKind` 调用 `.with_diagnostic_source(err)`）：

```rust,no_run
use std::fmt;
use svrkit_core::{ApplicationError, CommitPhase, RetryClass, SafeDiagnosticError};

#[derive(Debug)]
struct MyStorageError;

impl fmt::Display for MyStorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("storage transient failure")
    }
}

impl std::error::Error for MyStorageError {}

impl SafeDiagnosticError for MyStorageError {
    fn retry_class(&self, phase: CommitPhase) -> RetryClass {
        match phase {
            CommitPhase::BeforeCommit => RetryClass::Transient,
            CommitPhase::DuringCommit => RetryClass::UnknownOutcome,
        }
    }
}

impl From<MyStorageError> for ApplicationError {
    fn from(err: MyStorageError) -> Self {
        ApplicationError::internal_with_diagnostic(err)
    }
}
```

`ApplicationError::internal_with_diagnostic` / `with_diagnostic_source` 在堆分配内部结构中直接快照 `(BeforeCommit, DuringCommit)` 两阶段 `RetryClass`，保持 `ApplicationError` 严格的 8 字节指针大小与 Fail-Closed 对外脱敏。

---

## 4. 配方三：自定义 `svrkit_web::Authenticator`

外部认证源（如 API Key、外部 IdP 校验器、多租户 Session 存储）直接实现 `svrkit_web::Authenticator`（通过关联类型 `type Future` 避免装箱），即可通过 `RouterPolicyExt::with_auth` 零 `Box::pin` 挂载，并在 Handler 中用 `AuthClaims<MyPrincipal>` 提取：

```rust,no_run
use std::future::{Ready, ready};
use http::request::Parts;
use svrkit_web::{ApiError, Authenticator};

#[derive(Clone)]
pub struct ApiKeyAuth;

#[derive(Clone, Debug)]
pub struct ApiClient {
    pub client_id: String,
}

impl Authenticator for ApiKeyAuth {
    type Claims = ApiClient;
    type Future = Ready<Result<Self::Claims, ApiError>>;

    fn authenticate(&self, parts: &Parts) -> Self::Future {
        let key = parts
            .headers
            .get("x-api-key")
            .and_then(|v| v.to_str().ok());
        ready(match key {
            Some("valid-key") => Ok(ApiClient {
                client_id: "partner-1".to_owned(),
            }),
            _ => Err(ApiError::unauthenticated("UNAUTHENTICATED", "Invalid API key")),
        })
    }

    fn has_credentials(&self, parts: &Parts) -> bool {
        parts.headers.contains_key("x-api-key")
    }

    fn subject_id(claims: &Self::Claims) -> Option<&str> {
        Some(&claims.client_id)
    }
}
```

重写 `has_credentials` 可让 `RouterPolicyExt::with_optional_auth` 精准识别非 `Authorization` 凭据头（如自定义 `x-api-key` 或 `Cookie`），在无凭据时放行匿名流量、在携带无效凭据时故障关闭返回 `401`。

---

## 5. 配方四：基于 `HttpClient` 构建外部厂商适配器

所有出站第三方调用必须绑定显式 `OutboundUrlPolicy`（白名单主机 + 强制 HTTPS + DNS 解析后私有/环回/IMDS IP 阻断 + 默认 `no_proxy = true` + 禁用开放重定向）：

```rust,no_run
use std::time::Duration;
use svrkit_http_client::{HttpClient, HttpClientConfig, OutboundUrlPolicy};

pub fn build_partner_http_client() -> Result<HttpClient, svrkit_http_client::TransportError> {
    let mut cfg = HttpClientConfig::default();
    cfg.connect_timeout = Duration::from_secs(3);
    cfg.first_byte_timeout = Duration::from_secs(5);
    cfg.total_wall_timeout = Duration::from_secs(15);
    cfg.outbound_policy = Some(OutboundUrlPolicy::new().allow_host("api.partner.example"));
    HttpClient::new(cfg)
}
```

对大对象或增量流式响应（包括保留非 `2xx` 响应体交由协议层解析），调用 `HttpClient::send_stream_raw`；对需要 `access_token` 续期的外部厂商，组合 `svrkit_http_client::SingleflightTokenCache` 实现毫秒级防惊群单飞刷新。
