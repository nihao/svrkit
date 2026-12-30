# `tproject` 服务端边缘适配与迁移指南（`svrkit` `0.9.0`）

> **Archived**：本文档为特定下游仓库的阶段性接入参考，已归档以保持 `svrkit` 底座文档的产品中立性（`SK-AR-07`）。通用扩展接缝见 [外部机制与下游扩展指南](../../extending.md)，最新迁移指南见 [0.8 → 0.9 迁移指南](../../migration/0.8-to-0.9.md)。

本文档面向 `tproject` 仓库，给出对齐至 `svrkit` `0.9.0`（8 包纯粹服务端底座）的依赖映射与核心边缘适配模式。领域机制与 MCP/LLM 适配包已抽离至独立生态仓 `bizkit`，其组合接缝见 [外部机制与下游扩展指南](../../extending.md)，最新变更见 [0.8 → 0.9 迁移指南](../../migration/0.8-to-0.9.md)（`0.7 → 0.8` 历史归档见 [0.7 → 0.8 迁移指南](../migration/0.7-to-0.8.md)）。

> **核心原则：零领域层耦合。**
> `crates/foundation/{primitives,document,spreadsheet}`、`crates/erp/*`、`crates/epm/*`、`crates/datahub/*` 及业务域 crate **全部保持零 `svrkit` 依赖**；仅在 `crates/platform/*`、`crates/foundation/security` 适配点与 `apps/server` 组合根直连所需核心/边缘包。

---

## 1. `0.9.0` 依赖映射

| `tproject` 现有模块 / 职责 | `svrkit` `0.9.0` 对应包与核心类型 | 说明 |
| :--- | :--- | :--- |
| 纯核、配置与运行时 | `svrkit-core`（`rt`, `telemetry`, `toml`） | `Id<Tag>`、`Clock`、`ApplicationError`（内置重试快照）、`load_toml`、`ValidateConfig`、`ReadinessRegistry` |
| HTTP 治理、路由与宿主（`apps/server`, `transport`） | `svrkit-web` | `Server::from_config(&cfg)?.init_tracing()?.run(\|rt\| ...)`、`rt.manage(...)`、`RouterPolicyExt`、`HttpPolicyConfig`、`ApiError`、`SequencedSseHub`、零 `Box::pin` `Authenticator` |
| PostgreSQL 引擎、幂等、Outbox 与审计（`database`） | `svrkit-db`（`postgres`） | `CatalogOnly` `search_path = pg_catalog`、全限定 `"{schema}".<table>`、`PgTx`/`PgTxEnv`、`idempotent_write_tx`、`PgOutboxTxExt`、`PgAuditTxExt`、`verify_runtime_role`；参考基准 [pg-service](../../../examples/pg-service/src/main.rs) |
| 令牌认证与会话纯核（`security/identity`） | `svrkit-authn`（`password`, `web`）+ `svrkit-http-client`（`oidc`） | 标准 RFC 7519/8707 `(issuer, audience)` 绑定 + `evaluate_identity_with_claims` 自定义谓词；`SignedTokenAuthenticator` 一等接入 `Router::with_auth` |
| 出站 HTTP 与对象存储（`storage/object`, `s2s`） | `svrkit-http-client` + `svrkit-object-store`（边缘，`local-fs`/`s3`） | 显式 `OutboundUrlPolicy` 防 DNS-Rebinding + 逐跳重定向守卫，默认 `no_proxy = true` |
| OpenAPI 3.1 与离线 Scalar（`transport/openapi`） | `svrkit-openapi`（边缘，`axum`, `scalar`, `utoipa`）+ `svrkit-core/utoipa` + `svrkit-web/utoipa` | `OpenApiAuditPolicy::strict` + `audit_security_closure` + 离线 CSP 安全 Scalar |
| 权限格/SoD、复式记账、审批流、通知、LLM、MCP 网关 | `bizkit` 独立仓 | `0.8.0` 已整体移出底座；可先锁定 `svrkit` `v0.7.0`，待底座升级完成后按 [docs/extending.md](../../extending.md) 与 `bizkit` 迁移指南分步迁移 |
| 零端口集成与取消安全测试 | `svrkit-testing`（仅 `[dev-dependencies]`） | `TestContext`、`TestClient`、`http_client_from_router`、`run_cancel_matrix` |

---

## 2. 关键边缘适配配方（`0.9.0`）

### 2.1 `(issuer, audience)` 绑定 + `(application, environment)` 自定义 Claims 谓词

`svrkit-authn` 将 `IdentityBinding` 保持为标准二元组 `(issuer, audience)`，`tproject` 特有的 `(application, environment)` 通过 `evaluate_identity_with_claims` 零开销闭包注入：

```rust,ignore
use svrkit_authn::identity::{
    IdentityBinding, IdentityFact, IdentityRejectReason, VerifiedIdentity,
    evaluate_identity_with_claims,
};
use svrkit_core::EpochMs;

pub struct DeploymentClaims<'a> {
    pub application: &'a str,
    pub environment: &'a str,
}

pub fn verify_tproject_identity(
    fact: &IdentityFact<'_>,
    expected_iss: &str,
    expected_aud: &str,
    claims: &DeploymentClaims<'_>,
    expected_app: &str,
    expected_env: &str,
    now: EpochMs,
) -> Result<VerifiedIdentity, IdentityRejectReason> {
    let binding = IdentityBinding::new(expected_iss, expected_aud);
    evaluate_identity_with_claims(fact, binding, now, claims, |c| {
        if c.application == expected_app && c.environment == expected_env {
            Ok(())
        } else {
            Err(IdentityRejectReason::CustomClaimRejected)
        }
    })
}
```

### 2.2 原生 `utoipa-axum` `OpenApiRouter` + `RouterPolicyExt`

```rust,ignore
use svrkit_core::runtime::ReadinessRegistry;
use svrkit_openapi::{
    OpenApiAuditPolicy, PublicOpenApiPath, ScalarConfig, audit_openapi_31_with_policy,
    audit_security_closure, scalar_docs_router_with_policy,
};
use svrkit_web::{
    HttpPolicyConfig, ProblemPolicy, RequestContextConfig, RouterPolicyExt as _,
};
use utoipa_axum::router::OpenApiRouter;

pub fn build_router<S: Clone + Send + Sync + 'static>(
    api_router: OpenApiRouter<S>,
    state: S,
    readiness: &ReadinessRegistry,
) -> Result<axum::Router, Box<dyn std::error::Error>> {
    let (router, openapi) = api_router.split_for_parts();
    let mut doc = serde_json::to_value(openapi)?;
    if let Some(obj) = doc.as_object_mut() {
        obj.insert("openapi".to_owned(), serde_json::json!("3.1.0"));
    }
    audit_openapi_31_with_policy(&doc, &OpenApiAuditPolicy::strict())?;
    audit_security_closure(&doc, &[PublicOpenApiPath::try_new("GET", "/health/live")?])?;

    let mut req_ctx = RequestContextConfig::default();
    req_ctx.problem_policy = ProblemPolicy::new("urn:bytron:problem:");
    let mut policy = HttpPolicyConfig::default();
    policy.request_context = Some(req_ctx);
    let docs_router = scalar_docs_router_with_policy(
        "/docs",
        "/openapi.json",
        &doc,
        &OpenApiAuditPolicy::strict(),
        ScalarConfig::default(),
    )?;

    Ok(router
        .with_state(state)
        .merge(docs_router)
        .with_health_routes("tproject-server", "0.9.0", readiness)
        .with_http_policy(policy))
}
```

### 2.3 单事务原子组合（原生 `&mut PgTx` + `ApplicationError` `?`）

移除 `0.7.0` 的 `PgServiceApp`、`PgTxContext` 与自定义 `*TxError` 枚举；所有内部与外部机制均通过 `PgTxEnv` blanket extension 共享同一物理事务：

```rust,ignore
let exec = svrkit_db::pg::idempotent_write_tx(&pool, &tx_req, async move |tx| {
    // 业务 SQL + Outbox + 审计 + 外部机制（如 tx.ledger() / tx.workflow()）共享同一 ACID 事务
    tx.outbox().enqueue(&outbox_spec).await?;
    tx.audit().append(&audit_draft).await?;
    Ok::<_, svrkit_core::ApplicationError>(IdempotencyReceipt::with_code(201, resp))
})
.await?;
```
