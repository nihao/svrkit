# `tproject` 服务端边缘适配与迁移指南（`svrkit` `0.7.0`）

本文档面向 `tproject` 仓库，给出在 `svrkit` `0.7.0` 纯虚拟工作区架构下的按需窄子包选型、边缘适配模式、脱敏与行为差异及渐进落地步骤。分层实践与反例见 [DOP / FCIS 工程指南](../dop-fcis-guide.md)，完整 `0.6 → 0.7` 变更见 [0.6 → 0.7 迁移指南](../migration/0.6-to-0.7.md)。

> **核心原则：零领域层耦合。**
> `crates/foundation/{primitives,document,spreadsheet}`、`crates/erp/*`、`crates/epm/*`、`crates/datahub/*` 及业务域 crate **全部保持零 `svrkit` 依赖**；仅在 `crates/platform/{transport,database,storage,agent::llm}`、`crates/foundation/security` 适配点与 `apps/server` 组合根直连所需窄子包。

---

## 1. `0.7.0` 窄子包依赖映射（移除根门面 `svrkit` 与 `svrkit-db`）

| `tproject` 现有模块 / 职责 | `svrkit` `0.7.0` 窄子包与核心类型 | 说明 |
| :--- | :--- | :--- |
| 宿主组装与 PG 事务上下文（`apps/server`） | `svrkit-kit-pg`（`PgServiceApp`, `PgAppModule`, `PgTxContext`）+ `svrkit-server`（`Server`, `ServerConfig`） | 瘦身套件零捆绑机制/厂商包；`hyper-util` H1 Slowloris + H2 Rapid Reset + `StartupFatal` + 双阶段停机 |
| HTTP 治理与原生路由（`transport`） | `svrkit-tower`（`RequestContextLayer`, `ConcurrencyLimitBodyLayer`, `ShardedGcraRateLimitLayer`, `CsrfOriginGuardLayer`）+ `svrkit-axum`（`RouterPolicyExt`, `HttpPolicyConfig`, Fail-Safe `ApiError`, `SequencedSseHub`） | 彻底移除 `RouterBuilder`/`RouteGroup` 与 `task_local!`；直接扩展原生 `axum::Router` 与 `utoipa_axum::OpenApiRouter` |
| OpenAPI 3.1 与离线 Scalar（`transport/openapi`） | `svrkit-openapi`（`axum`, `scalar`, `utoipa`）+ `svrkit-core/utoipa` + `svrkit-http/utoipa` | 装配期 `OpenApiAuditPolicy::strict` + `audit_security_closure` + 离线 CSP 安全 Scalar（零外部 CDN） |
| PostgreSQL 引擎、幂等、Outbox 与审计（`database`） | `svrkit-pg`（`PgPoolHandle`, `PgSchema`, `PgTxEnv`, `idempotent_write_tx`, `PgOutboxTxExt`, `PgAuditTxExt`, `verify_runtime_role`） | 默认 `CatalogOnly`（`search_path = pg_catalog`）、全限定 `"{schema}".<table>`、主体隔离 `AsyncFnMut` 重试、双部分索引心跳 Outbox、SHA-256 哈希链审计账本 |
| 认证绑定、权限格与 OIDC 传输（`security/identity`） | `svrkit-iam`（`identity`, `access`, `tower`, `axum`, `postgres`）+ `svrkit-http-client`（`oidc`） | 标准 RFC 7519/8707 `(issuer, audience)` 绑定 + `evaluate_identity_with_claims` 自定义谓词；`OidcHttpClient` 仅承载有界传输、绝非 IdP |
| MCP 安全网关与风险护栏（`transport/mcp`） | `svrkit-mcp-gateway`（`axum`, `rmcp`, `utoipa`） | 标准 JSON-RPC 2.0 `-32700..-32000` 错误码、`AiRiskTier::HumanOnlyCommit` 阻断、递归 `additionalProperties: false` 工具 Schema 归一化 |
| 对象存储与出站 HTTP / LLM（`storage/object`, `s2s`, `agent/llm`） | `svrkit-object-store`（`local-fs`, `s3`）+ `svrkit-http-client`（`HttpClient`, `HttpClientConfig`）+ `svrkit-llm`（`http-client`） | 显式 `OutboundUrlPolicy` 强制解析后 Socket IP 复核（防 DNS-Rebinding）与逐跳重定向校验；默认 `no_proxy = true` |
| 复式记账 / 审批流 / 通知（可选机制） | `svrkit-ledger/postgres`、`svrkit-workflow/postgres`、`svrkit-notify/postgres`、`svrkit-notify-channels` | 通过 `PgTxEnv` Blanket Extension 共享同一 `PgTxContext` 事务 |
| 零端口集成与取消安全测试 | `svrkit-testing`（仅 `[dev-dependencies]`） | `TestContext`、`TestClient`、`http_client_from_router`、`run_cancel_matrix` |

---

## 2. 关键边缘适配配方（`0.7.0`）

### 2.1 `(issuer, audience)` 绑定 + `(application, environment)` 自定义 Claims 谓词

`svrkit-iam` `0.7.0` 将 `IdentityBinding` 收口为 RFC 7519 / RFC 8707 标准二元组 `(issuer, audience)`。`tproject` 特有的部署上下文 `(application, environment)` 在 `crates/foundation/security/src/identity/claims.rs` 中通过 `evaluate_identity_with_claims` 以 10 行零开销闭包注入：

```rust,ignore
use svrkit_core::EpochMs;
use svrkit_iam::identity::{
    IdentityBinding, IdentityFact, IdentityRejectReason, VerifiedIdentity,
    evaluate_identity_with_claims,
};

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

`RouterPolicyExt` 直接实现于 `axum::Router<S>`，与 `utoipa_axum::router::OpenApiRouter` 无缝组合且零 `task_local!`：

```rust,ignore
use axum::extract::Extension;
use svrkit_axum::{HttpPolicyConfig, RequestContext, RequestContextConfig, RouterPolicyExt as _};
use svrkit_http::ProblemPolicy;
use svrkit_openapi::{
    OpenApiAuditPolicy, PublicOpenApiPath, ScalarConfig, audit_openapi_31_with_policy,
    audit_security_closure, scalar_docs_router_with_policy,
};
use svrkit_runtime::ReadinessRegistry;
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
    audit_security_closure(&doc, &[PublicOpenApiPath::new("GET", "/health/live")?])?;

    let policy = HttpPolicyConfig::default().with_request_context(
        RequestContextConfig::default()
            .with_problem_policy(ProblemPolicy::new("urn:bytron:problem:")),
    );
    let docs_router = scalar_docs_router_with_policy(
        doc,
        ScalarConfig::default(),
        OpenApiAuditPolicy::strict(),
    )?;

    Ok(router
        .with_state(state)
        .merge(docs_router)
        .with_health_routes("tproject-server", "0.7.0", readiness)
        .with_http_policy(policy))
}
```

Handler 中统一使用 `Extension(req_ctx): Extension<RequestContext>` 读取 `req_ctx.correlation_id()`，不再依赖 `task_local!`。

### 2.3 标准 MCP JSON-RPC `-32xxx` 与 `AiRiskTier::HumanOnlyCommit`

`0.7.0` `svrkit-mcp-gateway` 严格遵循 JSON-RPC 2.0 §5 错误码规范（`-32700..-32000` 并始终携带 `"id"` 字段）与 RFC 9457 HTTP 传输拒绝，并内置四级风险注册表 `ToolRiskRegistry`，在网关层确定性拦截自治 `tools/call` 对 `AiRiskTier::HumanOnlyCommit` 工具的调用（返回 `-32003` / `HUMAN_CONFIRMATION_REQUIRED`）：

```rust,ignore
use svrkit_mcp_gateway::{
    AiRiskTier, BearerAuthPolicy, McpGatewayConfig, OriginPolicy, ToolRiskRegistry,
    with_mcp_gateway_verifier,
};

let risks = ToolRiskRegistry::new()
    .with_tool("erp.invoice.read", AiRiskTier::ReadOnly)
    .with_tool("erp.draft.update", AiRiskTier::ReversibleWrite)
    .with_tool("erp.journal.post", AiRiskTier::HighImpactWrite)
    .with_tool("erp.payment.disburse", AiRiskTier::HumanOnlyCommit);

let cfg = McpGatewayConfig::new(
    &allowed_hosts,
    OriginPolicy::allow_list(allowed_origins),
    protected_resource_metadata,
    BearerAuthPolicy::DelegatedToUpstream,
)?
.with_tool_risk_registry(risks);

let mcp_router = with_mcp_gateway_verifier(raw_mcp_router, cfg, my_static_bearer_verifier);
```

### 2.4 `PgTxContext` 跨机制单事务 ACID 组合

参考完整可运行基准示例 [examples/enterprise-pg-platform/src/main.rs](../../examples/enterprise-pg-platform/src/main.rs)。通过 `PgTxEnv` 能力反转，业务 Handler 在单一 `idempotent_write_tx` 事务中原子执行审批流、复式记账、通知发件箱与哈希链审计写库，无需任何本地 `*Store`/`*PoolStore` 包装：

```rust,ignore
use svrkit_kit_pg::prelude::*;
use svrkit_ledger::PgLedgerTxExt as _;
use svrkit_notify::PgNotifyOutboxExt as _;
use svrkit_pg::{AuditEntryDraft, IdempotentTxConfig, IdempotentTxRequest, PgAuditTxExt as _, idempotent_write_tx};
use svrkit_workflow::PgWorkflowTxExt as _;

let outcome = idempotent_write_tx(&pool, &idemp_req, &IdempotentTxConfig::default(), |pg_tx| async move {
    let mut tx = PgTxContext::new(pg_tx);
    let wf = tx.workflow().create_approval_instance(&approval_policy, &subject).await?;
    let journal = tx.ledger().post_journal(&journal_draft).await?;
    let outbox_job = tx.enqueue_notification(&notify_topic, &notification_msg).await?;
    let audit = tx.audit().append(&AuditEntryDraft::new("disbursement.created", "order", "ord-1", payload)).await?;
    Ok((tx.into_inner(), receipt))
})
.await?;
```

---

## 3. 脱敏与行为差异注意事项

1. **`500 DATA_INTEGRITY_VIOLATION` 替代 `corrupt_fact`**：任何携带 `DataIntegrityError` 的错误均锁定 `500` 与公开码 `"DATA_INTEGRITY_VIOLATION"`（静态标题 `"Data integrity error"`），不可通过 `ProblemRenderOptions` 降级。
2. **Fail-Safe `5xx` 脱敏与零泄漏日志**：`ApiError` 在裸路由下也立即脱敏，仅放行 `DataIntegrityError`（`500 DATA_INTEGRITY_VIOLATION`）与 `ApplicationError::service_not_ready`（`503 SERVICE_NOT_READY`）；外层 `RequestContextLayer` 读取响应扩展中的 `Arc<dyn SafeDiagnosticError>` 进行单次脱敏日志。
3. **三态重试与 `CatalogOnly`**：`PgPoolConfig` 强制 `search_path = pg_catalog`，`tproject` 自有 SQL 均须显式带 `"{schema}".<table>` 前缀；`DuringCommit` 失败返回 `PgError::UnknownCommitOutcome`（`RetryClass::UnknownOutcome`），严禁盲重试。
4. **未覆盖业务范围**：`primitives` 本体论原语、`crates/erp/*`、`crates/epm/*`、`crates/datahub/*`、Agent 编排与业务工具目录（`mcp::spec`）及 `apps/worker` / `apps/cli` 保持留在 `tproject` 仓库。

---

## 4. 渐进验证清单

1. 检查 `cargo tree` 确认 `crates/erp/*`、`crates/epm/*`、`crates/datahub/*` 与 `primitives` 零 `svrkit-*` 依赖。
2. 在**专用一次性测试 PostgreSQL 实例**上执行 `svrkit-pg` 与业务迁移/幂等/审计契约回归：
   ```bash
   SVRKIT_TEST_PG_URL="postgres://postgres:postgres@127.0.0.1:5432/svrkit_disposable_test" \
     cargo run --locked -p xtask -- verify
   ```
3. 运行 `tproject` 既有 OpenAPI 安全闭合与快照漂移校验，确认无 `5xx` 脱敏回退。
