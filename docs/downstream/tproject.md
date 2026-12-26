# `tproject` 服务端渐进迁移指南（`svrkit` 0.5）

本文档面向 `tproject` 仓库，给出从平台层自研基础设施渐进替换为 `svrkit` 0.5 的模块/类型对应表、脱敏与行为差异、未覆盖边界、分阶段替换顺序及每步独立回滚策略。分层实践与反例见 [`docs/dop-fcis-guide.md`](../dop-fcis-guide.md)。

> **核心原则：不要求任何领域层依赖 `svrkit`。**
> `crates/foundation/{primitives,document,spreadsheet}`、`crates/erp/*`、`crates/epm/*`、`crates/datahub/*` 及 `crates/platform/{access,lineage,metrics,settings,workflow}` 等业务/领域 crate **全部保持零 `svrkit` 依赖**；仅在 `crates/platform/{transport,database,storage,agent::llm}`、`crates/foundation/security` 适配点及 `apps/server` 组合根按需替换。

### 基线、主仓现状与隔离验证范围界定

- **旧基线**：早期迁移草稿将安全认证与对象存储概括写为单文件 `crates/foundation/security/src/identity.rs` 与 `crates/platform/storage/src/object.rs`。
- **原始主仓现状**：当前真实目录结构为 `crates/foundation/security/src/identity/{claims,csrf}.rs`、`crates/platform/storage/src/object/`（目录模块），以及 `crates/platform/{transport,database,agent}` 与 `apps/server`；另按 `tproject` 架构规范，Cedar 已明确退役（故 `svrkit` 亦不引入 Cedar）。
- **本次独立消费者隔离验证范围（非已部署迁移）**：在独立消费者隔离验证副本中，除常规平台层对齐外，已针对新切片完成接入验证，覆盖：
  - **请求头处理**（单值头、Bearer 与幂等键提取对齐 `svrkit::axum::{headers, request}`）；
  - **CSRF 校验**（`crates/foundation/security/src/identity/csrf.rs` 对接 `svrkit::http::csrf::{CsrfPolicy, derive_csrf_token, verify_csrf_token}` 与 `svrkit::axum::security::CsrfOriginGuardLayer`）；
  - **三元组 `IdentityBinding`**（`crates/foundation/security/src/identity/claims.rs` 对接 `svrkit::iam::identity::IdentityBinding` `(issuer, application, environment)` 失败关闭校验与 `evaluate_identity`）；
  - **OIDC 出站传输桥接**（通过 `svrkit::http_client::oidc::OidcHttpClient` 实现 `oauth2` 5 `AsyncHttpClient` 供上游 `openidconnect` 调用，仅承载有界 HTTP 传输、绝非 IdP，出口白名单由业务侧装配）。
  - **重要边界**：上述验证仅在独立消费者隔离验证副本内完成，**不代表 `tproject` 原始主仓已合入代码或已完成部署迁移**。

---

## 1. 公开模块与类型对应表

### 1.1 协议投影（`svrkit::http`）、Axum 管线（`svrkit::axum`）、Server 宿主（`svrkit::server`）、SSE 与 OpenAPI

| `tproject` 现有模块 / 类型 | `svrkit` 0.5 对应模块 / 类型 | 所需 Feature | 说明 |
| :--- | :--- | :--- | :--- |
| `crates/platform/transport/src/problem.rs`：`Problem`, `ApiError`, `InvalidParameter`, `ProblemObservation`, `DiagnosticRedactor`, `ErrorChain` | `svrkit::core::{ApplicationError, DataIntegrityError, InvalidParameter, DiagnosticRedactor, SafeDiagnostic}` + `svrkit::http::{ProblemDetails, ProblemPolicy, ProblemAlias, ProblemInvalidParam, render_problem}` + `svrkit::axum::response::{ApiError, ProblemObservation}` | `http`, `axum`（默认 `server` 已含） | `core` 错误独立于 HTTP；通过 `ProblemPolicy::new("urn:bytron:problem:")` + `with_aliases` 投影（见第 2 节）；注意 `5xx` 收紧、0.3 移除旧 `ErrorChain` 与 `utoipa::ToSchema` 镜像差异 |
| `crates/platform/transport/src/extract.rs`：Problem 化 `Json`/`Query`/`Path`、必填 `Idempotency-Key`（160 字节） | `svrkit::axum::request::{Json, Query, Path, ParsedJson, RequiredIdempotencyKey}` + `svrkit::core::IdempotencyPolicy::REQUIRED_160_SAFE` | `axum` | 缺必填 `Idempotency-Key` 直接返 **`400 IDEMPOTENCY_KEY_REQUIRED`**（已去首尾 OWS；`If-Match` 缺失仍返 `428`）；`ParsedJson` 仅域校验失败返 `422` |
| `crates/platform/transport/src/conditional.rs` & `precondition.rs`：`IfMatchVersion`, `IfMatchVersionAllowZero`, `PreconditionHeaders`, `ReplyWithEtag`, `version_etag`, `conditional_immutable_response` | `svrkit::axum::request::{IfMatchVersion, IfMatchVersionAllowZero, PreconditionHeaders}` + `svrkit::axum::response::{ReplyWithEtag, conditional_immutable_response, conditional_cookie_response, attachment_response}` + `svrkit::http::etag::{evaluate_if_match, evaluate_if_none_match, format_version_etag}` | `axum` | `conditional_cookie_response` 支持 `Cache-Control: private, no-cache` + `Vary: Cookie` + `304`/`HEAD` 保留真实 `Content-Length` 且不触发读体闭包 |
| `crates/platform/transport/src/headers.rs`、`cors.rs`、`observation.rs`、`host.rs`、`admission.rs` | `svrkit::axum::{headers, cors, observation, admission::{ConcurrencyBudget, AdmittedSlot, ResponseSlot, BoundedJsonWriter, json_bytes_response}, routing::{RouterBuilder, RouteGroup}, stack::HttpDefaults, health::health_router}` + `svrkit::server::{Server, StartupContext, ServerParts}` | `server`（默认） | `RouterBuilder::new()` 启用推荐默认管线（`bare()` 退出）；`admission` 已内置 `BoundedJsonWriter` 与 `AdmittedSlot::retain_*` 许可绑定缓冲（无需在应用侧重复实现）；`Server` 自动管理 `ctx.readiness`（启动单次刷新 + 周期刷新），支持双阶段 `before_drain` / `after_drain` 排空与 `RouteGroup` 异构限额 |
| `crates/platform/transport/src/sse.rs`：有界 SSE 流与取消令牌 | `svrkit::axum::response::{SseConfig, SseBackpressure, SseFrame, SequencedSseHub, spawn_sse_response, spawn_sequenced_sse_response, ManualSseClock}` + `svrkit::runtime::CancellationToken` | `axum` | 强制有界背压、生产者/订阅者解耦、可控时钟心跳、`no-store` + `x-accel-buffering: no` |
| `crates/platform/transport/src/openapi/{mod,validate,security}.rs`：`merge_owned`, `validate_openapi`, `assert_all_local_refs_resolve`, `assert_openapi_security_closure`, `PublicOpenApiPath`, Scalar UI | `svrkit::openapi::{UtoipaMerger, merge_utoipa_documents, audit_openapi_31_with_policy, audit_security_closure, PublicOpenApiPath, verify_or_export_openapi, scalar_docs_router}` | `openapi-utoipa`, `openapi-scalar` | 正确处理顶层 `security` 继承、Operation 覆盖、`security: []` 与含 `{}` 可选匿名语义 |

### 1.2 Database（PostgreSQL）、阻塞执行器舱壁与幂等

| `tproject` 现有模块 / 类型 | `svrkit` 0.5 对应模块 / 类型 | 所需 Feature | 说明 |
| :--- | :--- | :--- | :--- |
| `crates/platform/database/src/connection/{pool,roles,migrations,sql}.rs`：硬化 `PgPool`、角色校验、迁移校验、批量 `UNNEST` 边界检查 | `svrkit::postgres::{PgPoolConfig, PgSessionConfig, connect_pool, connect_pool_with_role_check, verify_runtime_role, RuntimeRolePolicy, DbPrivilegePolicy, TablePrivilegeRule, TablePrivileges, verify_migration_inventory, database_readiness_probe, register_database_readiness_probe, assert_unnest_bounds!}` | `postgres` | 强制 `search_path = pg_catalog`、`statement_timeout`/`lock_timeout`/`idle_in_transaction_session_timeout` 与 `after_release` 脏事务检查；`RuntimeRolePolicy`（别名 `DbPrivilegePolicy`）支持声明式 `TablePrivilegeRule` / `with_insert_update_tables`（`SELECT+INSERT+UPDATE` 禁 `DELETE`）；`register_database_readiness_probe` 可直接注册到 `ctx.readiness`（使用 `PgIamStore` 时须将 `iam_accounts` / `iam_sessions` 纳入 `mutable_tables` 或 `TablePrivileges::MUTABLE`） |
| `crates/platform/database/src/idempotency.rs`：`IdempotencyScope`, `pg_advisory_xact_lock` 单条与批量收据存储 | `svrkit::core::IdempotencyScope` + `svrkit::postgres::{PgIdempotencyStore, IdempotencyRequest, IdempotencyReceipt, IdempotencyReplay, NewIdempotencyReceipt, PgIdempotencyError}` + `svrkit::http::IdempotencyMismatchPolicy` | `postgres`, `http` | 锁与 `SELECT` 分立两条语句保证 `READ COMMITTED` 新鲜快照，批量按规范序加锁防死锁；**PG 适配器只做存取与协议无关裁决**（`PgIdempotencyError::Mismatch`/`Corrupt`），HTTP 422/409 由边缘 `IdempotencyMismatchPolicy` 投影 |
| `crates/platform/database/src/retry.rs`：`RetryClass`, `ClassifyRetry`, `is_temporary`, SQLSTATE 分类 | `svrkit::core::{RetryClass, ClassifyRetry, CommitPhase}` + `svrkit::postgres::{classify_sqlstate_in_phase, classify_sqlx_error, classify_sqlx_error_in_phase, PgSqlxError, retry_read_only_tx, retry_idempotent_tx, retry_transaction}` | `postgres` | **注意**：遵循孤儿规则，不直接 `impl ClassifyRetry for sqlx::Error`，改用 `classify_sqlx_error` / `PgSqlxError`；支持三态 `RetryClass::UnknownOutcome` |
| `crates/platform/database/src/admission.rs`：CPU 并发信号量舱壁 | `svrkit::runtime::{BlockingExecutor, BlockingExecutorConfig, BlockingContext, BlockingOptions, BlockingError}` | `runtime`（`axum`/`server` 已含） | `OwnedSemaphorePermit` 移入 `spawn_blocking` 闭包持有至退出/panic，防过载；支持 `BlockingContext::checkpoint()` 协作取消与排队统计 |

### 1.3 Config、Object Store、出站 HTTP / LLM 客户端

| `tproject` 现有模块 / 类型 | `svrkit` 0.5 对应模块 / 类型 | 所需 Feature | 说明 |
| :--- | :--- | :--- | :--- |
| `apps/server/src/bootstrap/{mod,identity_env,datahub_env}.rs`：环境变量解析、校验聚合、日志与 TLS 初始化 | `svrkit::config::{TomlConfigLoader, SecretString, RuntimeEnv, ConfigIssues, parse_optional_env, parse_required_env, parse_bool_env, require_http_url, require_host_port}` + `svrkit::runtime::telemetry::try_init_tracing` + `svrkit::runtime::tls::ensure_rustls_ring_provider` | `toml`, `dotenv`, `telemetry`, `rustls-ring` | `try_init_tracing` / `ensure_rustls_ring_provider` 仅由二进制 `main` 显式调用，库代码不抢占全局单例 |
| `crates/platform/storage/src/object/`：`ArtifactObjectStore`, `ArtifactBackendConfig`, `S3ObjectStoreConfig`, `S3AddressingStyle`, 读写并发信号量 | `svrkit::object_store::{ObjectStorage, DynObjectStorage, ListObjectsOptions, ListObjectsPage, ListedObject, ObjectPrefix, LocalFsStorage, LocalFsConfig, S3Storage, S3StorageConfig, S3AddressingStyle, StorageConcurrency, content_addressed_key, get_content_addressed, put_content_addressed, register_storage_readiness}` | `object-store` | 提供原子临时文件写入、SHA-256 校验读写、`get_range`、分页前缀列举 `list_prefix`（含 `last_modified` 供孤儿 GC 消费）、读写信号量舱壁与 `ReadinessRegistry` 探针 |
| `crates/platform/transport/src/s2s.rs`：`JsonTransport`, `JsonTransportError`, `JsonRequestOptions`, URL 清理 | `svrkit::http_client::{JsonTransport, TransportConfig, RequestOptions, TransportError, HttpBaseUrl}` | `http-client`, `http-client-router` | 自带局部 `rustls` Ring + `webpki-roots`、禁重定向/自动重试、`from_router` 零端口真实 `axum::Router` 契约测试；**`HttpBaseUrl::parse` 仅校验 URL 语法卫生，不等于出站授权 / SSRF 防护** |
| `crates/platform/agent/src/llm/{openai,gemini}.rs` 协议编解码与 SSE `data:` 行解析 | `svrkit::llm::{LlmClient, LlmProvider, LlmWireCodec, OpenAiChatCodec, GeminiCodec, LlmError, LlmEventStream, ReasoningEffort, ThinkingConfig, ThinkingLevel, ToolChoice, TokenUsage, build_openai_chat_request, parse_openai_chat_response, parse_openai_sse_data, build_gemini_generate_content_request, parse_gemini_generate_content_response, parse_gemini_sse_data, ToolCallAccumulator}` | `llm`（自动启用 `http-client`） | 支持可插拔 `LlmWireCodec`、OpenAI `reasoning_effort`、Gemini `thinkingConfig`、`thoughtSignature` 往返、`ToolChoice`（含收口轮 `None`）、`cached_tokens`/`reasoning_tokens` 及 Vertex AI `/publishers/google/models/{m}:*` 路径与 Bearer 鉴权；Grounding / Masking / Tool Turn 编排留在 `crates/platform/agent` |

### 1.4 认证契约、IAM 三元组绑定、OIDC 传输桥接与 MCP 网关

| `tproject` 现有模块 / 类型 | `svrkit` 0.5 对应模块 / 类型 | 所需 Feature | 说明 |
| :--- | :--- | :--- | :--- |
| `crates/foundation/security/src/identity/csrf.rs`（`web_csrf_token`, `verify_web_csrf`, `WEB_SESSION_COOKIE_NAME`, `CSRF_HEADER_NAME`）+ `transport/src/csrf.rs` | `svrkit::http::csrf::{CsrfPolicy, derive_csrf_token, verify_csrf_token}` + `svrkit::axum::security::{CsrfOriginGuardConfig, CsrfOriginGuardLayer, CsrfEnforcementMode, OriginGuardConfig, CredentialConflictPolicy, extract_host_cookie, set_host_cookie_header, clear_host_cookie_header, concealed_not_found, SecurityAuditSink}` | `axum`, `http` | 支持 `AlwaysRequireSessionCookie` 与 `WhenSessionCookiePresent` 双模，常量时间验签 + `Origin` 白名单 + 双凭证冲突拒绝 |
| `crates/foundation/security/src/identity/claims.rs`：部署上下文绑定（`(issuer, application, environment)`）与会话生命周期校验 | `svrkit::iam::identity::{IdentityBinding, IdentityFact, IdentityRejectReason, evaluate_identity}` | `iam-identity`（零 Tokio） | 三元组 `IdentityBinding::verify_against` 失败关闭校验并内置会话与撤销水位；仅消费上游可信事实，不解析 JWT/JWKS |
| 上游 OIDC 客户端出站 HTTP 传输（发现 / JWKS / 换票） | `svrkit::http_client::oidc::{OidcHttpClient, OidcHttpConfig, OidcHttpError, validate_oidc_url}` | `http-client-oidc`（含 `http-client` + `oauth2` 5，零 `iam` 依赖） | 实现 `oauth2` 5 `AsyncHttpClient` 供上游 `openidconnect` 使用，默认局部 `rustls` Ring、`1s`/`2s`/`64 KiB` 逐块上限、禁重定向/重试/代理；**绝非 IdP**，出口白名单由 `with_outbound_policy` 或网络层实施 |
| `crates/platform/transport/src/mcp/mod.rs`：`McpSecurityConfig`, `protected_resource_metadata`, `MAX_MCP_BODY_BYTES`, JSON-RPC 错误脱敏 | `svrkit::mcp_gateway::{McpGatewayConfig, McpGatewayLayer, McpErrorPolicy, with_mcp_gateway, BearerAuthPolicy, BearerAuthError, BearerVerifier, DynBearerVerifier, ProtectedResourceMetadataBuilder, protected_resource_metadata_router, map_application_error_to_jsonrpc_with_policy}` | `mcp-gateway` | 默认走标准 `rmcp` 码与 RFC 9457 拒绝；消费端可显式配置 `McpErrorPolicy`（见第 2 节）；后端或审计库故障返回 `BearerAuthError::{ServiceUnavailable, Internal}` 按 `503`/`500` 脱敏且 `no-store`；`SecurityAuditSink` 仅观测型，强一致审计归 `database::audit` / `BearerVerifier` |

> **0.2 → 0.3 命名速览（仅对照参考）**：`db-postgres`/`db_postgres` → `postgres`；`storage` → `object-store`/`object_store`；`client`/`client-router` → `http-client`/`http-client-router`（`http_client`）+ `llm`；`mcp` → `mcp-gateway`/`mcp_gateway`；`CpuPool`/`CpuControl`/`CancelToken` → `BlockingExecutor`/`BlockingContext`/`CancellationToken`；`AppBuilder`/`HttpStack`/`ServerHost` → `RouterBuilder`/`HttpDefaults`/`Server`；`ProblemDocument` → `ProblemDetails`；`parse_clean_url` → `HttpBaseUrl::parse`；`test-support`/`TestHost` → `testing`/`TestClient`。

---

## 2. 兼容配置、脱敏收紧与未涵盖差异

### 2.1 推荐兼容配置（消费端显式装配）

缺必填 `Idempotency-Key` 在 `svrkit` 中已默认返回 `400 IDEMPOTENCY_KEY_REQUIRED`（`If-Match` 缺失仍返 `428 PRECONDITION_REQUIRED`），其余历史公开码通过脱敏后 `ProblemAlias` 与显式 `McpErrorPolicy` 对齐：

```rust
use svrkit::http::{ProblemAlias, ProblemPolicy};
use svrkit::mcp_gateway::McpErrorPolicy;

const TPROJECT_ALIASES: &[ProblemAlias] = &[
    ProblemAlias::new("PRECONDITION_REQUIRED", "IF_MATCH_REQUIRED", "If-Match header is required"),
    ProblemAlias::new("DUPLICATE_IDEMPOTENCY_KEY", "INVALID_IDEMPOTENCY_KEY", "Invalid Idempotency-Key"),
    ProblemAlias::new("ORIGIN_NOT_ALLOWED", "CSRF_VALIDATION_FAILED", "CSRF validation failed"),
    ProblemAlias::new("CSRF_INVALID", "CSRF_VALIDATION_FAILED", "CSRF validation failed"),
];

pub fn tproject_problem_policy() -> ProblemPolicy {
    ProblemPolicy::new("urn:bytron:problem:").with_aliases(TPROJECT_ALIASES)
}

// 默认 McpErrorPolicy::default() 走标准 rmcp 码；消费端按需显式切换 1001/1002 与自定义拒绝形：
pub fn tproject_mcp_error_policy() -> McpErrorPolicy {
    McpErrorPolicy::new()
        .with_error_codes(1001, 1002)
        .with_public_message("MCP request rejected")
        .with_title_in_data(true)
        .with_cookie_rejection(
            "UNAUTHENTICATED",
            "Cookie authentication is not allowed",
            Some("about:blank"),
        )
        .with_origin_rejection_jsonrpc("ORIGIN_FORBIDDEN", "Request origin is not allowed")
}
```

### 2.2 未涵盖的脱敏与行为差异

1. **所有非白名单 `5xx` 统一 Fail-Closed 收紧**：`tproject` 现状仅脱敏 `500 Internal`，而 `502`/`503`/`504` 透传原 `code`/`title`/`agent_hint`；`svrkit::http::render_problem` 对除 `DataIntegrityError`（`500 corrupt_fact`）与 `ApplicationError::service_not_ready`（`503 SERVICE_NOT_READY`）外的所有 `5xx` 均强制脱敏为 `INTERNAL_ERROR` + `fallback_5xx_title`，剥离 `detail`/`hint`/自定义 `type`（含 `about:blank`）。`4xx` 保留自定义 `type` 与 `requestId`。
2. **默认 Fail-Closed 日志脱敏**：0.3 已移除旧兼容 `ErrorChain`，统一采用 `svrkit::core::SafeDiagnostic`（`DiagnosticRedactor` 未命中时输出 `"redacted_diagnostic"`，`DataIntegrityError` 仅记录 `corrupt_fact(entity.field)`）。
3. **三态重试 `UnknownOutcome` 与孤儿规则**：`RetryClass::UnknownOutcome` 表示提交期不确定失败，严禁盲重试；因孤儿规则不直接 `impl ClassifyRetry for sqlx::Error`，改用 `svrkit::postgres::{classify_sqlx_error, classify_sqlx_error_in_phase, PgSqlxError}`。
4. **OpenAPI Schema、SSE 错误帧与分离后的 LLM 错误**：`ProblemDetails` 不派生 `utoipa::ToSchema` / `IntoResponses` 且无 `to_sse_problem_json()`，需在 `transport` 边缘保留薄镜像/辅助；多协议与流式 LLM 独立于 `svrkit::llm` 并统一返回 `LlmError`。
5. **幂等表模式对齐与验收边界**：`PgIdempotencyStore` 约定主键 `(scope_kind, scope_key, resource_kind, idempotency_key)` 与 8 列结构（含 32 字节 `command_digest`、`resource_id uuid`、`receipt_payload jsonb`），仅返回协议无关结果，由 HTTP 边缘 `IdempotencyMismatchPolicy` 投影。`svrkit` 兼容性套件仅覆盖受声明契约子集，**不代表外部 `tproject` 仓库已完成迁移或真实端到端回归**。

---

## 3. 未覆盖范围（保持留在 `tproject` 仓库）

以下模块属于 `tproject` 专有业务平台或领域模型，`svrkit` 不替代：

- **领域原语与时间库**：`primitives` 中的 `OntologyCatalog`、`DomainOntologyDescriptor`、`ScopeKey`、`NamespaceKey`、`ContentDigest`、`SimulationAttestation` 及 `jiff::Timestamp` 体系。
- **权限与审计业务层**：`security::access`（`AccessCatalog`、`effective_grant`、`evaluate_conflicts`）、`crates/platform/access` 运行时、以及 `crates/platform/database/src/audit/*` 审计写/查/导出业务表。
- **业务对象元数据与缓存**：`crates/platform/storage` 中的 `artifact` 业务表读写、`VerifiedArtifactCache` 内存缓存、`gc` 孤儿清理、`snapshot` 类型化快照与 `staging` 上传策略（仅底层的 `LocalFs`/`S3` 对象读写与并发舱壁可下沉至 `svrkit::object_store`）。
- **Agent 业务编排与 MCP 业务工具**：`crates/platform/agent` 的 `orchestrator`、`registry`、`model`、`routine`、`llm::{grounding,masking,synthesis,tool_turn}` 与 `transport::mcp::spec` 业务工具目录和 `assert_mcp_parity`。
- **所有业务域与 Worker**：`crates/erp/*`、`crates/epm/*`、`crates/datahub/*`、`crates/platform/{settings,workflow,lineage,metrics}`、`apps/worker`、`apps/cli`。

---

## 4. 渐进替换顺序与独立回滚方案

推荐按「从外围独立适配器向核心 HTTP/DB 骨架推进」的顺序分 6 步落地，每步保持对外模块路径稳定、支持单 PR 回滚；SSE 排空、阻塞舱壁与 `Server` 启动编排可参考 [`examples/streaming-sse/main.rs`](../../examples/streaming-sse/main.rs) 与 [`examples/minimal/main.rs`](../../examples/minimal/main.rs)。

| 阶段 | 替换目标 | 具体做法 | 独立回滚方式 |
| :--- | :--- | :--- | :--- |
| **Phase 1：OpenAPI 审计与出站 HTTP / LLM 传输** | `transport/src/openapi/{validate,security}.rs`、`transport/src/s2s.rs`、`agent/src/llm/{openai,gemini}.rs` 协议层 | 启用 `openapi-utoipa,openapi-scalar,http-client,http-client-router,llm`；先替换纯校验函数、出站 `JsonTransport` 与 `LlmClient`/协议编解码，保留 `transport::s2s` 既有错误映射适配层；**明确出口白名单仍留在调用方** | 恢复原文件实现，调用方与数据库零变动 |
| **Phase 2：对象存储底层驱动** | `crates/platform/storage/src/object/` | 启用 `object-store`，将 `ArtifactObjectStore` 底层 `LocalFs`/`S3` 读写委托给 `svrkit::object_store::{LocalFsStorage, S3Storage}`，保留上层 `artifact`/`cache`/`gc`/`snapshot` 不动 | 还原 `object/` 内部后端委托，表结构与上层 API 不变 |
| **Phase 3：请求头、CSRF、三元组 `IdentityBinding`、OIDC 桥接与 MCP 网关** | `identity/{claims,csrf}.rs`、`transport/src/{headers,csrf,mcp/mod}.rs`、上游 OIDC 传输 | 启用 `iam-identity,http-client-oidc,mcp-gateway`（仅用三元组时单开 `iam-identity`）；`identity/csrf.rs` 与 `transport/src/csrf.rs` 接入 `svrkit::http::csrf` + `CsrfOriginGuardLayer`；`identity/claims.rs` 对接三元组 `IdentityBinding`；上游 `openidconnect` 传输切换 `OidcHttpClient`（装配出口白名单）；MCP 路由接入 `McpGatewayLayer` 并注入真实 `BearerVerifier`（后端/审计故障返回 `ServiceUnavailable`/`Internal`，保持 `mcp::spec` 与 `database::audit` 不动） | 逐文件回退 `identity/{claims,csrf}.rs`、OIDC 传输桥接与 `mcp/mod.rs` 委托 |
| **Phase 4：PostgreSQL 基础设施与阻塞舱壁** | `crates/platform/database/src/{connection,idempotency,retry,admission}.rs` | 启用 `postgres`（与 `runtime`）；依次以 `PgPoolConfig::hardened`、`verify_runtime_role`、`verify_migration_inventory`、`assert_unnest_bounds!`、`PgIdempotencyStore`、`retry_idempotent_tx` 与 `BlockingExecutor` 替换内部实现，保留 `database::audit` 与外部签名；边缘层按 `IdempotencyMismatchPolicy` 映射冲突并适配 `UnknownOutcome` | 逐子模块回退内部委托，无 schema 破坏 |
| **Phase 5：HTTP 提取器、条件请求、SSE 与错误管线** | `crates/platform/transport/src/{problem,extract,conditional,precondition,sse,observation}.rs` | 启用 `axum`（含 `http`）；按第 2 节完成 `5xx` 脱敏与 `utoipa::ToSchema` 镜像对齐后，切换 `ParsedJson`、`IfMatchVersion`、`ReplyWithEtag`、`conditional_immutable_response`、`SseConfig`/`SequencedSseHub` 与单 Span `ObservationConfig` | 保留 `transport` crate 导出路径，回滚内部转发即可 |
| **Phase 6：Bootstrap、Server 宿主与测试宿主** | `apps/server/src/bootstrap/*`、`main.rs` 与集成测试工具 | 启用默认 `server` + `telemetry,rustls-ring,toml,dotenv` 及 dev-only `testing`（`TestContext`/`TestClient`）；在 `main` 显式调用 `try_init_tracing` / `ensure_rustls_ring_provider`，向 `ctx.readiness` 注册 DB/存储探针由 `Server` 自动管理刷新，并用 `before_drain` 主动收尾 SSE Hub、`after_drain` 在 `supervisor.join_all()` 前协同清理后台任务 | 还原 `bootstrap/mod.rs` 与 `main.rs` 停机编排 |

### 每阶段必跑验证

1. 在 `tproject` 仓库运行现有单元/集成测试与 OpenAPI 安全闭合/快照漂移校验。
2. 针对 `svrkit-postgres` 底层行为，在**专门一次性测试 PostgreSQL 实例**上执行：
   ```bash
   SVRKIT_TEST_PG_URL="postgres://postgres:postgres@127.0.0.1:5432/svrkit_disposable_test" \
     cargo test -p svrkit-postgres --test postgres -- --ignored
   ```
   （严禁指向共享或生产库；若未运行须显式标注 `skipped (SVRKIT_TEST_PG_URL unset)`。）
3. 检查 `cargo tree` 确认 `crates/erp/*`、`crates/epm/*`、`crates/datahub/*` 与 `primitives` 均未产生对 `svrkit` 的依赖。
