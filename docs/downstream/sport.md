# `sport` 服务端渐进迁移指南（`svrkit` 0.5）

本文档面向 `sport` 仓库，给出从 `svrkit` 0.2 消费基线对齐至 `svrkit` 0.5 的模块/类型对应表、行为与脱敏差异、分阶段升级顺序及每步独立回滚策略。分层实践与反例见 [`docs/dop-fcis-guide.md`](../dop-fcis-guide.md)。

> **核心原则：不要求任何领域层依赖 `svrkit`。**
> `crates/core`（`sport_core`）、`crates/club`、`crates/billing`、`crates/game`、`crates/commerce`、`crates/competition`、`crates/community`、`crates/venue`、`crates/media`、`crates/capture`、`crates/ffi` 等纯业务/领域与边缘端 crate **全部保持零 `svrkit` 依赖**；仅在 `apps/server` 组合根与极少数平台适配层按需对齐。

### 基线、主仓现状与隔离验证范围界定

- **旧基线（历史前序架构）**：早期曾存在自研 `crates/platform/transport`、`crates/platform/database` 等平台子包。
- **原始主仓现状**：`sport` 原始主仓**已是 `svrkit` 0.2 消费者**，仓库内**已无** `crates/platform/transport` 与 `crates/platform/database`，相关 HTTP 管线、SQLite WAL/幂等、配置、预签名、LLM 传输与认证纯决策已通过 `svrkit` 0.2 及 `apps/server` / `crates/platform/identity` 等落点承载；升级 `0.3` 属于 **`0.2` → `0.3` 契约与 Feature 对齐**，而非从零替换旧平台子包。
- **本次独立消费者隔离验证范围（非已部署迁移）**：在独立消费者隔离验证副本中，已围绕 `server`（含 `axum`/`http`/`runtime`）、`sqlite`、`llm`/`http-client`、`s3-presign`、`toml`/`dotenv`、`auth` 与 `testing` 对齐 `0.3` 接口（并同步评估零 Tokio 的 `iam-access`/`iam-identity` 接入点）；**隔离验证仅验证接口兼容性与编译/测试通过，不代表 `sport` 原始主仓已合入或已完成线上部署迁移**。

---

## 1. 公开模块与类型对应表（`0.2` 消费基线 → `0.3`）

### 1.1 协议投影（`svrkit::http`）、Axum 路由管线（`svrkit::axum`）与 Server 宿主（`svrkit::server`）

| `sport` 现行落点 / `0.2` 消费面 | `svrkit` 0.5 对应模块 / 类型 | 所需 Feature | 说明 |
| :--- | :--- | :--- | :--- |
| `apps/server/src/error.rs` 及原 `0.2` `svrkit::core::Problem*` / `svrkit::http::response::ApiError` | `svrkit::core::{ApplicationError, DataIntegrityError, InvalidParameter, SafeDiagnostic}` + `svrkit::http::{ProblemDetails, ProblemPolicy, ProblemAlias, ProblemInvalidParam, ProblemLegacyMirror, render_problem}` + `svrkit::axum::response::ApiError` | `http`, `axum`（默认 `server` 已含） | `core` 错误协议无关；`svrkit::http` 负责 RFC 9457 投影与 `ProblemPolicy::with_aliases` 映射脱敏后的公开码（见第 2 节） |
| `apps/server` 请求观测与指标（原 `0.2` `svrkit::http::{observation, middleware::HttpMetricsCollector}`） | `svrkit::axum::observation::{with_observation, ObservationConfig, ObservedContext, current_observed_context, current_correlation_id}` + `svrkit::axum::middleware::{HttpMetricsCollector, HttpMetricsSnapshot}` + `svrkit::runtime::EpochClock` | `axum` | 与 `RouterBuilder::new()` + `HttpDefaults` 协同保证单 `http.request` Span，通过 `ObservationConfig::with_hook(collector)` 无锁采集 |
| `apps/server` 请求头与幂等键提取（原 `0.2` `svrkit::http::{headers, request}`） | `svrkit::axum::headers::{extract_optional_bearer_str, single_header, HEADER_*}` + `svrkit::axum::request::OptionalIdempotencyKey` + `svrkit::core::IdempotencyPolicy::OPTIONAL_128_PRINTABLE` | `axum` | 提取层先剥离首尾 HTTP OWS（`SP`/`HTAB`），重复头报 `400 DUPLICATE_IDEMPOTENCY_KEY` |
| `apps/server/src/{app,main}.rs`（原 `0.2` `AppBuilder` / `HttpStack` / `ServerHost` / `health_router`） | `svrkit::axum::routing::{RouterBuilder, RouteGroup}` + `svrkit::axum::stack::HttpDefaults` + `svrkit::axum::health::health_router` + `svrkit::server::{Server, StartupContext, ServerParts}` | `server`（默认） | `RouterBuilder::new()` 默认启用推荐管线（`bare()` 退出）；`Server::run` 预分配并自动管理 `ctx.readiness`（启动单次刷新 + 周期刷新），挂载 `/health/live` & `/health/ready` 或按需兼容旧 `/health` |
| `apps/server/tests/*`（原 `0.2` `test-support` / `TestHost`） | `svrkit::testing::{TestContext, TestClient}` | `testing`（dev-dep） | 零 `svrkit-server` 依赖，`TestContext::readiness()` 与应用共享可控 `EpochClock` |

### 1.2 SQLite WAL 与幂等（原 `0.2` `db-sqlite` → `0.3` `sqlite`）

| `sport` 现行落点 / `0.2` 消费面 | `svrkit` 0.5 对应模块 / 类型 | 所需 Feature | 说明 |
| :--- | :--- | :--- | :--- |
| SQLite 连接池与写锁观测（原 `0.2` `svrkit::db_sqlite::{SqlitePool, SqliteConfig, WriteLockWaitStats}`） | `svrkit::sqlite::{SqlitePool, SqliteConfig, WriteLockWaitStats}` | `sqlite` | 1 专用 `IMMEDIATE` 写连接 + N 只读 WAL 读连接（`PRAGMA query_only = ON`）与 `:memory:` 测试模式；支持 `SqlitePool::register_readiness_probe` 接入 `ctx.readiness` |
| SQLite 迁移器（原 `0.2` `svrkit::db_sqlite::{Migration, migrate}`） | `svrkit::sqlite::{Migration, SqlitePool::migrate, apply_migrations_in_tx}` | `sqlite` | SHA-256 校验 `_schema_migrations`，篡改历史 SQL 返回 `DataIntegrityError`（`ErrorExposure::CorruptFact`） |
| `apps/server/src/platform/idempotency.rs`（原 `0.2` `db_sqlite` 幂等外壳 + `core::IdempotencyMismatchPolicy`） | `svrkit::sqlite::{SqliteIdempotencyStore, SqliteIdempotencyReceipt, IdempotentExecution}` + `svrkit::core::{IdempotencyScope, compute_payload_sha256_bytes}` + `svrkit::http::IdempotencyMismatchPolicy` | `sqlite`, `http` | `svrkit::sqlite` **只做事务内存取并返回协议无关决策** `IdempotentExecution::{Executed, Replayed, Mismatch}`；HTTP 边缘再经 `svrkit::http::IdempotencyMismatchPolicy`（默认 `Rejected422`，旧路由可选 `Conflict409`）投影；通过 `SqliteIdempotencyStore::migration` 创建 `idempotency_receipts` 表 |

### 1.3 Config、对象存储预签名与出站 HTTP / LLM 客户端

| `sport` 现行落点 / `0.2` 消费面 | `svrkit` 0.5 对应模块 / 类型 | 所需 Feature | 说明 |
| :--- | :--- | :--- | :--- |
| `apps/server/src/config.rs`（`TomlConfigLoader` / `SecretString` / `RuntimeEnv` / `${ENV}` 插值） | `svrkit::config::{TomlConfigLoader, RuntimeEnv, SecretString, ConfigIssues, expand_env_template, validate_secret_env_template, validate_dotenv_allowlist}` | `toml`, `dotenv` | AST 级 `${ENV}` 插值 + `.env` 白名单门禁；`AuthMode`（`CompatDev`/`Strict`）仍留在 `apps/server` |
| `apps/server/src/platform/s3_presign.rs`（原 `0.2` `s3_presign`） | `svrkit::object_store::{PresignRequestUnixParams, PresignedUrl, SigV4Method, S3AddressingStyle, presign_url_unix, validate_safe_path_segment}`（时间戳使用强类型 `EpochSecs`） | `s3-presign` | 纯同步零 Tokio，支持 `PUT`/`GET`/`HEAD`/`DELETE`；若未来引入服务端对象读写再开启 `object-store` |
| `apps/server/src/platform/llm_client.rs`（原 `0.2` `ai-client` / `client` / `AiClient`） | `svrkit::http_client::{JsonTransport, TransportConfig, RequestOptions, HttpBaseUrl}` + `svrkit::llm::{LlmClient, LlmProvider, LlmError, ChatCompletionRequest, ChatMessage, strip_json_fence, build_openai_chat_request, parse_openai_chat_response}` | `llm`（自动启用 `http-client`） | 0.3 将出站 HTTP 传输（`http-client`）与多协议 LLM 编解码（`llm`）拆包，统一返回结构化 `LlmError`；**`HttpBaseUrl::parse` 仅检查 URL 语法卫生，不等于出站授权 / SSRF 防护** |

### 1.4 错误、认证、可选 IAM 纯核与 OpenAPI

| `sport` 现行落点 / `0.2` 消费面 | `svrkit` 0.5 对应模块 / 类型 | 所需 Feature | 说明 |
| :--- | :--- | :--- | :--- |
| `apps/server/src/error.rs`：`AppError` 与 `sport_core::ApplicationError` 边缘转换 | 边缘 `From<sport_core::ApplicationError> for svrkit::core::ApplicationError` 适配器 + `svrkit::axum::response::ApiError` | `axum` | `sport_core::ApplicationError` 留在领域层不强改，在 `apps/server` 边缘映射为协议无关 `svrkit::core::ApplicationError` |
| `apps/server/src/platform/auth.rs`：`SPT1` `sign_principal_token` / `verify_principal_token` | `svrkit::iam::credential::{SignedTokenCodec, ExpiringClaims}` | `iam-identity` | `SignedTokenCodec::new("SPT1", secret)` 与线格式一致；注意消费端 DTO 需转换 `exp_epoch_s` 有效期边界语义（见第 2 节） |
| `crates/platform/identity/src/model.rs`：会话与刷新纯决策 | `svrkit::iam::identity::{evaluate_access_session, decide_refresh_rotation, AccessSessionRecord, RefreshSessionRecord, RefreshDecision, RefreshRotationPolicy}` + `svrkit::iam::credential::hash_opaque_token` | `iam-identity` | 纯决策核零 I/O，支持 RFC 9700 刷新令牌轮换与重放家族吊销；如需精确 scope/委托评估可增选零 Tokio `iam-access`（默认不启） |
| `apps/server/src/contracts/openapi.rs`：手写 `schemars` 组装与校验 | `svrkit::openapi::{audit_openapi_31_with_policy, audit_security_closure, to_canonical_json, normalize_schema_for, insert_normalized_schemas}` | `openapi-schemars` | 复用 JSON-AST 3.1 安全闭合审计与 Canonical JSON 防漂移校验 |

> **0.2 → 0.3 命名速览（仅对照参考）**：`db-sqlite`/`db_sqlite` → `sqlite`；`s3_presign`/`storage` → `object_store`（`s3-presign` / `object-store`）；`client`/`ai-client`/`AiClient` → `http-client`（`http_client`）+ `llm`（`LlmClient`/`LlmError`）；`AppBuilder`/`HttpStack`/`ServerHost` → `svrkit::axum::routing::RouterBuilder` + `HttpDefaults` + `svrkit::server::Server`；`CorruptFact` → `DataIntegrityError`（`ErrorExposure::CorruptFact`）；`test-support`/`TestHost` → `testing`/`TestClient`。

---

## 2. 兼容配置、脱敏收紧与未涵盖差异

### 2.1 推荐兼容配置（消费端显式装配）

```rust
use svrkit::http::{ProblemAlias, ProblemPolicy};

const SPORT_ALIASES: &[ProblemAlias] = &[
    ProblemAlias::new("INTERNAL_ERROR", "internal_error", "Internal server error"),
    ProblemAlias::new("DUPLICATE_IDEMPOTENCY_KEY", "DUPLICATE_HEADER", "Duplicate header"),
];

pub fn sport_problem_policy() -> ProblemPolicy {
    ProblemPolicy::new("urn:sport:problem:")
        .with_include_request_id(false)
        .with_legacy_error_mirror(true)
        .with_fallback_5xx_title("Internal server error")
        .with_aliases(SPORT_ALIASES)
}
```

- `ProblemPolicy::with_aliases` **仅作用于脱敏后的公开码**（至多匹配一次、不链式递归），因此 `INTERNAL_ERROR -> internal_error` 不会还原任何内部错误细节；`DUPLICATE_IDEMPOTENCY_KEY -> DUPLICATE_HEADER` 对齐重复头旧码（首尾 HTTP OWS 已由 `svrkit::axum::request` 预先处理）。
- **`SPT1` 有效期边界 DTO 转换**：`svrkit::iam::credential::ExpiringClaims::exp_epoch_secs` 采用默认安全检查（**first-invalid-second**：`now >= exp` 即过期），而 `sport` 旧 `PrincipalClaims::exp_epoch_s` 为 **last-valid-second**（`now > exp_epoch_s` 才过期）。请在消费端 DTO 上转换，不要削弱纯核默认校验：

```rust
impl svrkit::iam::credential::ExpiringClaims for PrincipalClaims {
    fn exp_epoch_secs(&self) -> i64 {
        self.exp_epoch_s.saturating_add(1) // last-valid-second -> first-invalid-second
    }
}
```

### 2.2 未涵盖的脱敏与行为差异

1. **所有非白名单 `5xx` 统一 Fail-Closed 收紧**：`sport` 现状对 `503 Unavailable` 透传原 `code`/`title`/`detail`；`svrkit::http::render_problem` 对除 `DataIntegrityError`（`500 corrupt_fact`）与 `ApplicationError::service_not_ready`（`503 SERVICE_NOT_READY`）外的所有 `5xx` 均强制脱敏并剥离 `detail`/`hint`/`invalidParams`。
2. **`DataIntegrityError` 触发与日志脱敏**：`svrkit` 不按字符串 `"CORRUPT_FACT"` 猜测，边缘转换 `sport_core::ApplicationError -> svrkit::core::ApplicationError` 须显式构造 `ApplicationError::corrupt_fact(DataIntegrityError::new(...))`（或挂入 `.source()` 链）。0.3 已移除旧兼容 `ErrorChain`，日志侧统一使用默认 Fail-Closed 的 `svrkit::core::SafeDiagnostic`（`DataIntegrityError` 仅记录 `corrupt_fact(entity.field)`，未命中 `DiagnosticRedactor` 时回退 `"redacted_diagnostic"`）。
3. **幂等决策与 HTTP 投影解耦 + 统一 `LlmError`**：`svrkit::sqlite::execute_idempotent` 只返回 `IdempotentExecution::{Executed, Replayed, Mismatch}`，旧 `apps/server/src/platform/idempotency.rs` 的 `409` 与新路径默认 `422 IDEMPOTENCY_KEY_REUSED` 均由边缘层按路由显式选用 `svrkit::http::IdempotencyMismatchPolicy::{Rejected422, Conflict409}`。出站 LLM 统一采用 `svrkit::llm::{LlmClient, LlmError}`。
4. **验收边界**：`svrkit` 兼容性测试仅覆盖显式声明的契约子集，**不代表外部 `sport` 仓库已完成迁移或端到端集成验收**。

---

## 3. 未覆盖范围（保持留在 `sport` 仓库）

以下内容属于 `sport` 业务域或专属外部集成，`svrkit` 不替代：

- **领域内核与跨端类型**：`sport_core` 中的 `TimestampNs`、`NormPoint`、`CourtPoint`、`MinorUnit`、`HighlightHit`、`ts-rs` TypeScript 绑定与 `schemars` 业务模型，以及全部业务域 crate（`club`/`billing`/`game`/`commerce`/`competition`/`community`/`venue`/`media`/`capture`/`ffi`）。
- **业务身份与权限**：WeChat 小程序 `jscode2session` 外部交换（`sport_identity::wechat`）、SQLite `auth_sessions` 持久化与 `hydrate_actor`、`sport_access` RBAC 授权规则、`AuthMode::CompatDev` 下的 `x-organizer-club-id` 兼容头。
- **AI 教练业务规则**：`OpenAiCompatibleCoach` 中的羽毛球生物力学 `SYSTEM_PROMPT`、4 帧关键帧拼图限制与 RFC-0001 数据诚实校验（仅替换底层 `svrkit::http_client` / `svrkit::llm` 传输与编解码）。
- **边缘端与 FFI**：`apps/edge` 设备控制器与 `crates/ffi`。

---

## 4. `0.2` → `0.3` 渐进对齐顺序与独立回滚方案

因 `sport` 原始主仓已在消费 `svrkit` 0.2（且无 `crates/platform/{transport,database}`），建议按单个 Feature / 适配面分步对齐 `0.3`，保留现有 `apps/server/tests/*` 全套契约测试作回归护栏，任意一步均可**单 PR 独立回滚**；路由、SQLite 幂等与就绪托管装配可参考仓库示例 [`examples/modular-fcis-api/main.rs`](../../examples/modular-fcis-api/main.rs) 与 [`examples/minimal/main.rs`](../../examples/minimal/main.rs)。

| 阶段 | 对齐目标 | 具体做法 | 独立回滚方式 |
| :--- | :--- | :--- | :--- |
| **Phase 1：配置与预签名 Feature 对齐** | `apps/server/src/{config,platform/s3_presign}.rs` | `Cargo.toml` 切换为 `s3-presign,toml,dotenv`，预签名调用对齐 `svrkit::object_store::presign_url_unix` | 切回 `0.2` `s3_presign` 路径，外部接口不变 |
| **Phase 2：出站 HTTP 与 LLM 拆包对齐** | `apps/server/src/platform/llm_client.rs` | 移除旧 `ai-client`/`client` 别名，改用 `llm`（自动启用 `http-client`），`OpenAiCompatibleCoach` 内部对齐 `LlmClient` / `JsonTransport` / `LlmError`，保留 `MultimodalCoach` Trait 与业务 Prompt/Schema 校验 | 还原 `OpenAiCompatibleCoach` 内部发送封装，`MultimodalCoach` 上层零改动 |
| **Phase 3：认证纯核对齐** | `apps/server/src/platform/auth.rs`、`crates/platform/identity` | 切换 `iam-identity` 特性，`SPT1` 签验通过 DTO 边界转换 `exp_epoch_s` 对齐 `SignedTokenCodec` / `ExpiringClaims`；会话与刷新纯决策继续委托 `svrkit::iam::identity` | 保留公开类型与签名，回退内部委托调用即可 |
| **Phase 4：SQLite 池与幂等投影解耦** | `apps/server` SQLite 适配与 `platform/idempotency.rs` | 将旧 `db-sqlite` / `svrkit::db_sqlite` 切换为 `sqlite` / `svrkit::sqlite`；幂等冲突由 HTTP 边缘按 `svrkit::http::IdempotencyMismatchPolicy` 显式投影 `422`/`409`，通过 `SqliteIdempotencyStore` 迁移至 `idempotency_receipts` 表 | 回退 `apps/server` SQLite 与幂等边缘封装，恢复原有迁移清单 |
| **Phase 5：HTTP 观测、错误、Server 宿主与测试** | `apps/server/src/{error,app,main}.rs`、`apps/server/tests/*` | 切换默认 `server`（含 `axum`/`http`/`runtime`，按需独立加 `telemetry` / `rustls-ring`）；错误映射对齐 `DataIntegrityError` / `SafeDiagnostic` / `ProblemPolicy`；宿主切换 `RouterBuilder::new()` + `HttpDefaults` + `Server`（`ctx.readiness` 自动刷新）；测试切换 dev-only `testing`（`TestContext`/`TestClient`） | 保留 `apps/server/src/error.rs::AppError` 外壳，回退 `app.rs` / `main.rs` 与测试 harness 装配 |
| **Phase 6：OpenAPI 契约审计** | `apps/server/src/contracts/openapi.rs` | 启用 `openapi-schemars`，在 `tests/openapi_and_routes.rs` 启用 `audit_openapi_31_with_policy` 与 `audit_security_closure` | 仅移除测试中的审计断言即可回滚 |

### 主仓落地必跑验证（在 `sport` 原始主仓执行）

- `apps/server` 全量契约测试（重点核对 `auth_and_publish_idempotency`、`security_and_invariants`、`openapi_and_routes`、`p0_core_journey_contracts`）。
- 人工抽检 `500` / `503` / `corrupt_fact` 响应体 JSON 与 `error.code`、`detail` 脱敏是否符合客户端预期。
- 检查 `cargo tree` 确认所有业务域 crate（`sport_core`、`sport_billing` 等）均未引入 `svrkit`。
