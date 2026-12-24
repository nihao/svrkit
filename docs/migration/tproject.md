# `tproject` 服务端渐进迁移指南

本文档面向 `tproject` 仓库，给出从平台层自研基础设施渐进替换为 `svrkit` 的模块/类型对应表、脱敏与行为差异、未覆盖边界、分阶段替换顺序及每步独立回滚策略。

> **核心原则：不要求任何领域层依赖 `svrkit`。**
> `crates/foundation/{primitives,document,spreadsheet}`、`crates/erp/*`、`crates/epm/*`、`crates/datahub/*` 及 `crates/platform/{access,lineage,metrics,settings,workflow}` 等业务/领域 crate **全部保持零 `svrkit` 依赖**；仅在 `crates/platform/{transport,database,storage,agent::llm}`、`crates/foundation/security` 适配点及 `apps/server` 组合根按需替换。

---

## 1. 公开模块与类型对应表

### 1.1 Transport、HTTP 协议、SSE 与 OpenAPI

| `tproject` 现有模块 / 类型 | `svrkit` 对应模块 / 类型 | 所需 Feature | 说明 |
| :--- | :--- | :--- | :--- |
| `crates/platform/transport/src/problem.rs`：`Problem`, `ApiError`, `InvalidParameter`, `ProblemObservation`, `DiagnosticRedactor`, `ErrorChain` | `svrkit::error::{ProblemDocument, ProblemPolicy, ProblemAlias, InvalidParameter, DiagnosticRedactor, ErrorChain, SafeDiagnostic}` + `svrkit::http::response::{ApiError, ProblemObservation}` | `http` | 配置 `ProblemPolicy::new("urn:bytron:problem:")` 并按需加 `with_aliases`（见第 2 节）；注意 `5xx` 安全收紧与 `utoipa::ToSchema` 镜像差异 |
| `crates/platform/transport/src/extract.rs`：Problem 化 `Json`/`Query`/`Path`、必填 `Idempotency-Key`（160 字节） | `svrkit::http::request::{Json, Query, Path, ParsedJson, RequiredIdempotencyKey}` + `IdempotencyPolicy::REQUIRED_160_SAFE` | `http` | 缺必填 `Idempotency-Key` 直接返 **`400 IDEMPOTENCY_KEY_REQUIRED`**（已去首尾 OWS；`If-Match` 缺失仍返 `428`）；`ParsedJson` 仅域校验失败返 `422` |
| `crates/platform/transport/src/conditional.rs` & `precondition.rs`：`IfMatchVersion`, `IfMatchVersionAllowZero`, `PreconditionHeaders`, `ReplyWithEtag`, `version_etag`, `conditional_immutable_response` | `svrkit::http::request::{IfMatchVersion, IfMatchVersionAllowZero, PreconditionHeaders}` + `svrkit::http::response::{ReplyWithEtag, conditional_immutable_response, conditional_cookie_response, attachment_response}` + `svrkit::http::protocol::{evaluate_if_match, evaluate_if_none_match, format_version_etag}` | `http` | `conditional_cookie_response` 支持 `Cache-Control: private, no-cache` + `Vary: Cookie` + `304`/`HEAD` 保留真实 `Content-Length` 且不触发读体闭包 |
| `crates/platform/transport/src/headers.rs`、`cors.rs`、`observation.rs`、`host.rs`、`admission.rs` | `svrkit::http::{headers, cors, observation, admission, routing::{AppBuilder, RouteGroup}, stack::HttpStack}` + `svrkit::host::{ServerHost, HostContext, HostBuild, health_router}` | `host` | 支持双阶段 `before_drain` / `after_drain` 排空与 `RouteGroup` 异构限额（如上传组 vs REST 组 vs SSE 组） |
| `crates/platform/transport/src/sse.rs`：有界 SSE 流与 `CancelToken` | `svrkit::http::response::{SseConfig, SseBackpressure, SseFrame, SequencedSseHub, spawn_sse_response, spawn_sequenced_sse_response, ManualSseClock}` + `svrkit::CancelToken` | `http` | 强制有界背压、生产者/订阅者解耦、可控时钟心跳、`no-store` + `x-accel-buffering: no` |
| `crates/platform/transport/src/openapi/{mod,validate,security}.rs`：`merge_owned`, `validate_openapi`, `assert_all_local_refs_resolve`, `assert_openapi_security_closure`, `PublicOpenApiPath`, Scalar UI | `svrkit::openapi::{UtoipaMerger, merge_utoipa_documents, audit_openapi_31_with_policy, audit_security_closure, PublicOpenApiPath, verify_or_export_openapi, scalar_docs_router}` | `openapi-utoipa`, `openapi-scalar` | 正确处理顶层 `security` 继承、Operation 覆盖、`security: []` 与含 `{}` 可选匿名语义 |

### 1.2 Database（PostgreSQL）、CPU 舱壁与幂等

| `tproject` 现有模块 / 类型 | `svrkit` 对应模块 / 类型 | 所需 Feature | 说明 |
| :--- | :--- | :--- | :--- |
| `crates/platform/database/src/connection/{pool,roles,migrations,sql}.rs`：硬化 `PgPool`、角色校验、迁移校验、批量 `UNNEST` 边界检查 | `svrkit::db_postgres::{PgPoolConfig, PgSessionConfig, connect_pool, connect_pool_with_role_check, verify_runtime_role, RuntimeRolePolicy, verify_migration_inventory, database_readiness_probe, assert_unnest_bounds!}` | `db-postgres` | 强制 `search_path = pg_catalog`、`statement_timeout`/`lock_timeout`/`idle_in_transaction_session_timeout` 与 `after_release` 脏事务检查 |
| `crates/platform/database/src/idempotency.rs`：`IdempotencyScope`, `pg_advisory_xact_lock` 单条与批量收据存储 | `svrkit::core::IdempotencyScope` + `svrkit::db_postgres::{PgIdempotencyStore, IdempotencyRequest, BatchIdempotencyRequest, IdempotencyReceipt, NewIdempotencyReceipt}` | `db-postgres` | 锁与 `SELECT` 分立两条语句保证 `READ COMMITTED` 新鲜快照，批量按规范序加锁防死锁 |
| `crates/platform/database/src/retry.rs`：`RetryClass`, `ClassifyRetry`, `is_temporary`, SQLSTATE 分类 | `svrkit::core::{RetryClass, ClassifyRetry, CommitPhase, classify_sqlstate_in_phase}` + `svrkit::db_postgres::{classify_sqlx_error, classify_sqlx_error_in_phase, PgSqlxError, retry_read_only_tx, retry_idempotent_tx, retry_transaction}` | `db-postgres` | **注意**：遵循孤儿规则，不直接 `impl ClassifyRetry for sqlx::Error`，改用 `classify_sqlx_error` / `PgSqlxError`；新增 `RetryClass::UnknownOutcome` |
| `crates/platform/database/src/admission.rs`：CPU 并发信号量舱壁 | `svrkit::runtime::blocking::{CpuPool, CpuPoolConfig, CpuControl, run_cpu, run_cpu_with, try_run_cpu}` | `runtime`（`http` 已含） | `OwnedSemaphorePermit` 移入 `spawn_blocking` 闭包持有至退出/panic，防过载；支持 `CpuControl::checkpoint()` 协作取消与排队微秒统计 |

### 1.3 Config、Storage、S2S / LLM 客户端

| `tproject` 现有模块 / 类型 | `svrkit` 对应模块 / 类型 | 所需 Feature | 说明 |
| :--- | :--- | :--- | :--- |
| `apps/server/src/bootstrap/{mod,identity_env,datahub_env}.rs`：环境变量解析、校验聚合、日志与 TLS 初始化 | `svrkit::config::{TomlConfigLoader, SecretString, RuntimeEnv, ConfigIssues, parse_optional_env, parse_required_env, parse_bool_env, require_http_url, require_host_port}` + `svrkit::host::telemetry::{try_init_tracing, ensure_rustls_ring_provider}` | `toml`, `dotenv`, `telemetry` | `try_init_tracing` / `ensure_rustls_ring_provider` 仅由二进制 `main` 显式调用，库代码不抢占全局单例 |
| `crates/platform/storage/src/object.rs`：`ArtifactObjectStore`, `ArtifactBackendConfig`, `S3ObjectStoreConfig`, `S3AddressingStyle`, 读写并发信号量 | `svrkit::storage::{ObjectStorage, LocalFsStorage, LocalFsConfig, S3Storage, S3StorageConfig, S3AddressingStyle, StorageConcurrency, content_addressed_key, get_content_addressed, put_content_addressed, register_storage_readiness}` | `storage` | 提供原子临时文件写入、SHA-256 校验读写、`get_range`、读写信号量舱壁与 `ReadinessRegistry` 探针 |
| `crates/platform/transport/src/s2s.rs`：`JsonTransport`, `JsonTransportError`, `JsonRequestOptions`, URL 清理 | `svrkit::client::{JsonTransport, TransportConfig, RequestOptions, TransportError, parse_clean_url, MockResponse}` | `client`, `client-router` | 自带局部 `rustls` Ring + `webpki-roots`、禁重定向/自动重试、`from_router`/`from_handler` 零端口替身；**注意：`parse_clean_url` 仅校验 URL 语法，不等于出站授权** |
| `crates/platform/agent/src/llm/{openai,gemini}.rs` 协议编解码与 SSE `data:` 行解析 | `svrkit::client::{AiClient, AiCallError, build_openai_chat_request, parse_openai_chat_response, parse_openai_sse_data, build_gemini_generate_content_request, parse_gemini_generate_content_response, parse_gemini_sse_data, ToolCallAccumulator}` + 兼容 `AiClientError` | `client` | 新多协议/流式 `complete`/`stream_complete` 返回结构化 `AiCallError`（旧 `post_json` 保留 `AiClientError`）；Grounding / Masking / Tool Turn 编排留在 `crates/platform/agent` |

### 1.4 认证契约与 MCP 网关

| `tproject` 现有模块 / 类型 | `svrkit` 对应模块 / 类型 | 所需 Feature | 说明 |
| :--- | :--- | :--- | :--- |
| `crates/foundation/security/src/identity.rs`：`web_csrf_token`, `verify_web_csrf`, `WEB_SESSION_COOKIE_NAME`, `CSRF_HEADER_NAME` + `transport/src/csrf.rs` | `svrkit::auth::{CsrfPolicy, derive_csrf_token, verify_csrf_token}` + `svrkit::http::security::{CsrfOriginGuardConfig, CsrfOriginGuardLayer, OriginGuardConfig, CredentialConflictPolicy, extract_host_cookie, set_host_cookie_header, clear_host_cookie_header, concealed_not_found, SecurityAuditSink}` | `http`, `auth` | 支持 `AlwaysRequireSessionCookie` 与 `WhenSessionCookiePresent` 双模，常量时间验签 + `Origin` 白名单 + 双凭证冲突拒绝 |
| `crates/platform/transport/src/mcp/mod.rs`：`McpSecurityConfig`, `protected_resource_metadata`, `MAX_MCP_BODY_BYTES`, JSON-RPC 错误脱敏 | `svrkit::mcp::{McpGatewayConfig, McpGatewayLayer, McpErrorPolicy, with_mcp_gateway, BearerAuthPolicy, BearerVerifier, ProtectedResourceMetadataBuilder, protected_resource_metadata_router, map_application_error_to_jsonrpc_with_policy}` | `mcp` | 默认走标准 `rmcp` 码与 RFC 9457 拒绝；消费端可显式配置 `McpErrorPolicy`（见第 2 节）；真实鉴权必须由 `BearerVerifier` 或 `DelegatedToUpstream` 上层处理 |

---

## 2. 兼容配置、脱敏收紧与未涵盖差异

### 2.1 推荐兼容配置（消费端显式装配）

缺必填 `Idempotency-Key` 在 `svrkit` 中已默认返回 `400 IDEMPOTENCY_KEY_REQUIRED`（`If-Match` 缺失仍返 `428 PRECONDITION_REQUIRED`），其余历史公开码通过脱敏后 `ProblemAlias` 与显式 `McpErrorPolicy` 对齐：

```rust
use svrkit::error::{ProblemAlias, ProblemPolicy};
use svrkit::mcp::McpErrorPolicy;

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
        .with_cookie_rejection("UNAUTHENTICATED", "Cookie authentication is not allowed", Some("about:blank"))
        .with_origin_rejection_jsonrpc("ORIGIN_NOT_ALLOWED", "Request origin is not allowed")
}
```

### 2.2 未涵盖的脱敏与行为差异

1. **所有非白名单 `5xx` 统一 Fail-Closed 收紧**：`tproject` 现状仅脱敏 `500 Internal`，而 `502`/`503`/`504` 透传原 `code`/`title`/`agent_hint`；`svrkit::render_problem` 对除 `CorruptFact`（`500 corrupt_fact`）与 `ApplicationError::service_not_ready`（`503 SERVICE_NOT_READY`）外的所有 `5xx` 均强制脱敏为 `INTERNAL_ERROR` + `fallback_5xx_title`，剥离 `detail`/`hint`/自定义 `type`（含 `about:blank`）。`4xx` 保留自定义 `type` 与 `requestId`。
2. **旧诊断适配与 Fail-Closed 日志**：`svrkit` 保留兼容版 `ErrorChain`（`DiagnosticRedactor` 未命中时回退 `.source()` 链），新代码推荐切至默认 Fail-Closed 的 `SafeDiagnostic`（未命中时输出 `"redacted_diagnostic"`）。
3. **三态重试 `UnknownOutcome` 与孤儿规则**：`svrkit` 新增 `RetryClass::UnknownOutcome`（提交期不确定失败严禁盲重试）；因孤儿规则不直接 `impl ClassifyRetry for sqlx::Error`，改用 `classify_sqlx_error` / `classify_sqlx_error_in_phase` 或 `PgSqlxError`。
4. **OpenAPI Schema、SSE 错误帧与新旧 AI 错误**：`ProblemDocument` 不派生 `utoipa::ToSchema` / `IntoResponses` 且无 `to_sse_problem_json()`，需在 `transport` 边缘保留薄镜像/辅助；新多协议/流式 AI API 返回 `AiCallError`（旧 `0.2` API 保留 `AiClientError`）。
5. **幂等表模式对齐与验收边界**：`PgIdempotencyStore` 约定主键 `(scope_kind, scope_key, resource_kind, idempotency_key)` 与 8 列结构（含 32 字节 `command_digest`、`resource_id uuid`、`receipt_payload jsonb`）。`svrkit` 兼容性套件仅验证受覆盖契约子集，**不代替 `tproject` 仓库内的真实迁移与端到端回归**。

---

## 3. 未覆盖范围（保持留在 `tproject` 仓库）

以下模块属于 `tproject` 专有业务平台或领域模型，`svrkit` 不替代：

- **领域原语与时间库**：`primitives` 中的 `OntologyCatalog`、`DomainOntologyDescriptor`、`ScopeKey`、`NamespaceKey`、`ContentDigest`、`SimulationAttestation` 及 `jiff::Timestamp` 体系。
- **权限与审计业务层**：`security::access`（`AccessCatalog`、`effective_grant`、`evaluate_conflicts`）、`crates/platform/access` 运行时、以及 `crates/platform/database/src/audit/*` 审计写/查/导出业务表。
- **业务对象元数据与缓存**：`crates/platform/storage` 中的 `artifact` 业务表读写、`VerifiedArtifactCache` 内存缓存、`gc` 孤儿清理、`snapshot` 类型化快照与 `staging` 上传策略（仅底层的 `LocalFs`/`S3` 对象读写与并发舱壁可下沉至 `svrkit::storage`）。
- **Agent 业务编排与 MCP 业务工具**：`crates/platform/agent` 的 `orchestrator`、`registry`、`model`、`routine`、`llm::{grounding,masking,synthesis,tool_turn}` 与 `transport::mcp::spec` 业务工具目录和 `assert_mcp_parity`。
- **所有业务域与 Worker**：`crates/erp/*`、`crates/epm/*`、`crates/datahub/*`、`crates/platform/{settings,workflow,lineage,metrics}`、`apps/worker`、`apps/cli`。

---

## 4. 渐进替换顺序与独立回滚方案

推荐按「从外围独立适配器向核心 HTTP/DB 骨架推进」的顺序分 6 步落地，每步保持对外模块路径稳定、支持单 PR 回滚：

| 阶段 | 替换目标 | 具体做法 | 独立回滚方式 |
| :--- | :--- | :--- | :--- |
| **Phase 1：OpenAPI 审计与 S2S/LLM 传输** | `transport/src/openapi/{validate,security}.rs`、`transport/src/s2s.rs`、`agent/src/llm/{openai,gemini}.rs` 协议层 | 启用 `openapi-utoipa,openapi-scalar,client,client-router`；先替换纯校验函数与出站 `JsonTransport`，保留 `transport::s2s` 既有错误映射适配层；**明确出口白名单仍留在调用方** | 恢复原文件实现，调用方与数据库零变动 |
| **Phase 2：对象存储底层驱动** | `crates/platform/storage/src/object.rs` | 启用 `storage`，将 `ArtifactObjectStore` 底层 `LocalFs`/`S3` 读写委托给 `svrkit::storage::{LocalFsStorage, S3Storage}`，保留上层 `artifact`/`cache`/`gc`/`snapshot` 不动 | 还原 `object.rs` 内部后端委托，表结构与上层 API 不变 |
| **Phase 3：CSRF / Cookie 与 MCP 安全网关** | `security::identity` CSRF 纯函数、`transport/src/csrf.rs`、`transport/src/mcp/mod.rs` | 启用 `auth,mcp`；Web 路由接入 `CsrfOriginGuardLayer`；MCP 路由接入 `McpGatewayLayer` 并注入真实 `BearerVerifier`（或显式 `DelegatedToUpstream` 交由现有 OAuth 校验层），保持 `mcp::spec` 工具注册不动 | 切回原 `csrf.rs` 与 `mcp/mod.rs` 中间件 |
| **Phase 4：PostgreSQL 基础设施与 CPU 舱壁** | `crates/platform/database/src/{connection,idempotency,retry,admission}.rs` | 启用 `db-postgres`；依次以 `PgPoolConfig::hardened`、`verify_runtime_role`、`verify_migration_inventory`、`assert_unnest_bounds!`、`PgIdempotencyStore`、`retry_idempotent_tx` 与 `CpuPool` 替换内部实现，保留 `database::audit` 与外部签名；适配 `UnknownOutcome` 处理 | 逐子模块回退内部委托，无 schema 破坏 |
| **Phase 5：HTTP 提取器、条件请求、SSE 与错误管线** | `crates/platform/transport/src/{problem,extract,conditional,precondition,sse,observation}.rs` | 启用默认 `http`；按第 2 节完成 `5xx` 脱敏与 `utoipa::ToSchema` 镜像对齐后，切换 `ParsedJson`、`IfMatchVersion`、`ReplyWithEtag`、`conditional_immutable_response`、`SseConfig`/`SequencedSseHub` 与单 Span `ObservationConfig` | 保留 `transport` crate 导出路径，回滚内部转发即可 |
| **Phase 6：Bootstrap、Host 与测试宿主** | `apps/server/src/bootstrap/*`、`main.rs` 与集成测试工具 | 启用 `host,telemetry,toml,dotenv` 及 dev-only `test-support`；在 `main` 显式调用 `try_init_tracing` / `ensure_rustls_ring_provider`，用 `ServerHost` 的 `before_drain` 主动收尾 SSE Hub，`after_drain` 协同清理后台任务 | 还原 `bootstrap/mod.rs` 与 `main.rs` 停机编排 |

### 每阶段必跑验证

1. 运行 `tproject` 现有单元/集成测试与 OpenAPI 安全闭合/快照漂移校验。
2. 针对 `svrkit-db-postgres` 底层行为，在**专门一次性测试 PostgreSQL 实例**上执行：
   ```bash
   SVRKIT_TEST_PG_URL="postgres://postgres:postgres@127.0.0.1:5432/svrkit_disposable_test" \
     cargo test -p svrkit-db-postgres --test postgres -- --ignored
   ```
   （严禁指向共享或生产库；若未运行须显式标注 `skipped (SVRKIT_TEST_PG_URL unset)`。）
3. 检查 `cargo tree` 确认 `crates/erp/*`、`crates/epm/*`、`crates/datahub/*` 与 `primitives` 均未产生对 `svrkit` 的依赖。
