# `sport` 服务端渐进迁移指南

本文档面向 `sport` 仓库，给出从自研平台基础模块渐进替换为 `svrkit` 的模块/类型对应表、行为与脱敏差异、分阶段替换顺序及每步独立回滚策略。

> **核心原则：不要求任何领域层依赖 `svrkit`。**
> `crates/core`（`sport_core`）、`crates/club`、`crates/billing`、`crates/game`、`crates/commerce`、`crates/competition`、`crates/community`、`crates/venue`、`crates/media`、`crates/capture`、`crates/ffi` 等纯业务/领域与边缘端 crate **全部保持零 `svrkit` 依赖**；仅在平台适配层（`crates/platform/*`）与 `apps/server` 组合根按需替换与桥接。

---

## 1. 公开模块与类型对应表

### 1.1 Transport 与 HTTP 运行时

| `sport` 现有模块 / 类型 | `svrkit` 对应模块 / 类型 | 所需 Feature | 说明 |
| :--- | :--- | :--- | :--- |
| `crates/platform/transport/src/problem.rs`：`Problem`, `ApiError`, `ProblemInvalidParam`, `ProblemLegacyMirror` | `svrkit::error::{ProblemDocument, ProblemPolicy, ProblemAlias, InvalidParameter, ProblemLegacyMirror, render_problem}` + `svrkit::http::response::ApiError` | `http` | 通过 `ProblemPolicy::with_aliases` 映射脱敏后的公开码（见第 2 节示例） |
| `crates/platform/transport/src/observation.rs`：`with_request_observation`, `RequestContext`, `CURRENT_REQUEST_CONTEXT`, `current_correlation_id`, `system_clock` | `svrkit::http::observation::{with_observation, ObservationConfig, ObservedContext, CURRENT_OBSERVED_CONTEXT, current_correlation_id}` + `svrkit::EpochClock` | `http` | 与 `HttpStack` 协同保证单 `http.request` Span，消除手写双层 `TraceLayer` |
| `crates/platform/transport/src/metrics.rs`：`PlatformMetrics`, `MetricsSnapshot` | `svrkit::http::middleware::{HttpMetricsCollector, HttpMetricsSnapshot}` | `http` | 通过 `ObservationConfig::with_hook(collector)` 无锁采集 |
| `crates/platform/transport/src/headers.rs`：`bearer_token`, `idempotency_key_header`, `request_id_header`, `single_header` | `svrkit::http::headers::{extract_optional_bearer_str, single_header, HEADER_*}` + `OptionalIdempotencyKey` | `http` | 配合 `IdempotencyPolicy::OPTIONAL_128_PRINTABLE`；HTTP 层已先剥离首尾 HTTP OWS（`SP`/`HTAB`），重复头报 `400 DUPLICATE_IDEMPOTENCY_KEY` |
| `apps/server/src/app.rs`：手写 `CorsLayer` + `TimeoutLayer` + `DefaultBodyLimit` + `TraceLayer` + `/health` | `svrkit::http::{AppBuilder, RouteGroup, HttpStack}` + `svrkit::host::{ServerHost, HostBuild, health_router}` | `host` | 兼容保留旧 `/health` 路由或迁移至标准 `/health/live` & `/health/ready` |

### 1.2 Database（SQLite WAL）与幂等

| `sport` 现有模块 / 类型 | `svrkit` 对应模块 / 类型 | 所需 Feature | 说明 |
| :--- | :--- | :--- | :--- |
| `crates/platform/database/src/pool.rs`：`SqliteDatabase`, `SqliteDatabaseOptions`, `WriteLockWaitStats` | `svrkit::db_sqlite::{SqlitePool, SqliteConfig, WriteLockWaitStats}` | `db-sqlite` | 同样采用 1 专用 `IMMEDIATE` 写连接 + N 只读 WAL 读连接（`PRAGMA query_only = ON`）与 `:memory:` 测试模式 |
| `crates/platform/database/src/migrations.rs`：`MigrationSpec`, `apply_migrations` | `svrkit::db_sqlite::{Migration, SqlitePool::migrate, apply_migrations_in_tx}` | `db-sqlite` | SHA-256 校验 `_schema_migrations`，篡改历史 SQL 返回 `CorruptFact` |
| `crates/platform/database/src/idempotency.rs`：`check_idempotency`, `check_idempotency_with_policy`, `save_idempotency`, `compute_payload_hash`, `IdempotencyOutcome`, `IdempotencyMismatchPolicy` | `svrkit::db_sqlite::{SqliteIdempotencySpec, IdempotentResponse, execute_idempotent, execute_optional_idempotent, IDEMPOTENCY_RECORDS_DDL}` + `svrkit::core::{compute_payload_sha256, IdempotencyMismatchPolicy}` | `db-sqlite` | 默认冲突策略 `Rejected422`（`IDEMPOTENCY_KEY_REUSED`）；旧路由可通过 `Conflict409` 保持兼容 |
| `apps/server/src/platform/idempotency.rs`：`lookup_scoped_idempotency`, `record_scoped_idempotency`, `IdempotencyReplay` | `svrkit::db_sqlite::{lookup_idempotency_record, store_idempotency_record, execute_idempotent}` | `db-sqlite` | 需核对 `idempotency_records` 表列名与现有迁移一致（`scope_key`, `idempotency_key`, `endpoint`, `request_hash`, `status_code`, `response_json`, `created_at_ms`） |

### 1.3 Config、S3 预签名与 LLM 客户端

| `sport` 现有模块 / 类型 | `svrkit` 对应模块 / 类型 | 所需 Feature | 说明 |
| :--- | :--- | :--- | :--- |
| `apps/server/src/config.rs`：`RuntimeEnv`, `SecretString`, `ServerConfig`；`sport_core::env_template::expand_env_template` | `svrkit::config::{TomlConfigLoader, RuntimeEnv, SecretString, ConfigIssues, expand_env_template, validate_secret_env_template, validate_dotenv_allowlist}` | `toml`, `dotenv` | AST 级 `${ENV}` 插值 + `.env` 白名单门禁；`AuthMode`（`CompatDev`/`Strict`）仍留在 `apps/server` |
| `apps/server/src/platform/s3_presign.rs`：`PresignPutParams`, `presign_put_url`, `validate_safe_path_segment` | `svrkit::s3_presign::{PresignPutParams, presign_put_url, presign_put_url_unix, validate_safe_path_segment}` | `s3-presign` | 纯同步零 Tokio，支持 `PUT`/`GET`/`HEAD`/`DELETE`；若未来引入服务端对象读写可再增开 `storage` |
| `apps/server/src/platform/llm_client.rs`：`OpenAiCompatibleCoach` 底层 HTTP 调用与 JSON 围栏剥离 | `svrkit::client::{AiClient, AiCallError, JsonTransport, TransportConfig, parse_clean_url, strip_json_fence, build_openai_chat_request, parse_openai_chat_response}` + 兼容 `svrkit::ai_client::AiClientError` | `client`（或兼容别名 `ai-client`） | 旧 `AiClient::new`/`post_json` 保留 `AiClientError`，新多协议/流式 `complete`/`stream_complete` 返回 `AiCallError`；**`parse_clean_url` 仅检查 URL 语法，不等于出站授权** |

### 1.4 错误、条件、认证契约与 OpenAPI

| `sport` 现有模块 / 类型 | `svrkit` 对应模块 / 类型 | 所需 Feature | 说明 |
| :--- | :--- | :--- | :--- |
| `apps/server/src/error.rs`：`AppError` 与 `sport_core::ApplicationError` 边缘转换 | 边缘 `From<sport_core::ApplicationError> for svrkit::ApplicationError` 适配器 + `svrkit::http::response::ApiError` | `http` | `sport_core::ApplicationError` 留在领域层不强改，在 `apps/server` 边缘映射 |
| `apps/server/src/platform/auth.rs`：`SPT1` `sign_principal_token` / `verify_principal_token` | `svrkit::auth::{SignedTokenCodec, ExpiringClaims}` | `auth` | `SignedTokenCodec::new("SPT1", secret)` 与线格式一致；注意消费端 DTO 需转换 `exp_epoch_s` 有效期边界语义（见第 2 节） |
| `crates/platform/identity/src/model.rs`：`evaluate_access_session`, `decide_refresh`, `hash_token`, `AccessSessionRecord`, `RefreshSessionRecord`, `RefreshDecision` | `svrkit::auth::{evaluate_access_session, decide_refresh_rotation, hash_opaque_token, AccessSessionRecord, RefreshSessionRecord, RefreshDecision, RefreshRotationPolicy}` | `auth` | 纯决策核零 I/O，支持 RFC 9700 刷新令牌轮换与重放家族吊销 |
| `apps/server/src/contracts/openapi.rs`：手写 `schemars` 组装与校验 | `svrkit::openapi::{audit_openapi_31_with_policy, audit_security_closure, to_canonical_json, normalize_schema_for, insert_normalized_schemas}` | `openapi-schemars` | 复用 JSON-AST 3.1 安全闭合审计与 Canonical JSON 防漂移校验 |

---

## 2. 兼容配置、脱敏收紧与未涵盖差异

### 2.1 推荐兼容配置（消费端显式装配）

```rust
use svrkit::error::{ProblemAlias, ProblemPolicy};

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

- `ProblemPolicy::with_aliases` **仅作用于脱敏后的公开码**（至多匹配一次、不链式递归），因此 `INTERNAL_ERROR -> internal_error` 不会还原任何内部错误细节；`DUPLICATE_IDEMPOTENCY_KEY -> DUPLICATE_HEADER` 对齐重复头旧码（首尾 HTTP OWS 已由 `svrkit-http` 预先处理）。
- **`SPT1` 有效期边界 DTO 转换**：`svrkit-auth` 的 `ExpiringClaims::exp_epoch_secs` 采用默认安全检查（**first-invalid-second**：`now >= exp` 即过期），而 `sport` 旧 `PrincipalClaims::exp_epoch_s` 为 **last-valid-second**（`now > exp_epoch_s` 才过期）。请在消费端 DTO 上转换，不要削弱纯核默认校验：

```rust
impl svrkit::auth::ExpiringClaims for PrincipalClaims {
    fn exp_epoch_secs(&self) -> i64 {
        self.exp_epoch_s.saturating_add(1) // last-valid-second -> first-invalid-second
    }
}
```

### 2.2 未涵盖的脱敏与行为差异

1. **所有非白名单 `5xx` 统一 Fail-Closed 收紧**：`sport` 现状对 `503 Unavailable` 透传原 `code`/`title`/`detail`；`svrkit` 对除 `CorruptFact`（`500 corrupt_fact`）与 `ApplicationError::service_not_ready`（`503 SERVICE_NOT_READY`）外的所有 `5xx` 均强制脱敏并剥离 `detail`/`hint`/`invalidParams`。
2. **`CorruptFact` 触发与旧诊断适配**：`svrkit` 不按字符串 `"CORRUPT_FACT"` 猜测，边缘转换 `sport_core::ApplicationError -> svrkit::ApplicationError` 须显式构造 `ApplicationError::corrupt_fact(...)`（或挂入 `.source()` 链）。日志侧旧 `ErrorChain` 保留兼容，新代码推荐切至默认 Fail-Closed 的 `SafeDiagnostic`（`CorruptFact` 仅记录 `corrupt_fact(entity.field)`，未命中 redactor 时回退 `"redacted_diagnostic"`）。
3. **幂等冲突码与新旧 AI 错误类型**：旧 `apps/server/src/platform/idempotency.rs` 使用 `409`，新路径默认 `422 IDEMPOTENCY_KEY_REUSED`，迁移时按路由显式选用 `IdempotencyMismatchPolicy::{Rejected422, Conflict409}`。AI 客户端旧 `post_json` 维持 `AiClientError`，新多协议/流式 API 返回 `AiCallError`。
4. **验收边界**：`svrkit` 兼容性测试仅覆盖显式声明的契约子集，**不代替 `sport` 仓库内的端到端集成验收**。

---

## 3. 未覆盖范围（保持留在 `sport` 仓库）

以下内容属于 `sport` 业务域或专属外部集成，`svrkit` 不替代：

- **领域内核与跨端类型**：`sport_core` 中的 `TimestampNs`、`NormPoint`、`CourtPoint`、`MinorUnit`、`HighlightHit`、`ts-rs` TypeScript 绑定与 `schemars` 业务模型，以及全部业务域 crate（`club`/`billing`/`game`/`commerce`/`competition`/`community`/`venue`/`media`/`capture`/`ffi`）。
- **业务身份与权限**：WeChat 小程序 `jscode2session` 外部交换（`sport_identity::wechat`）、SQLite `auth_sessions` 持久化与 `hydrate_actor`、`sport_access` RBAC 授权规则、`AuthMode::CompatDev` 下的 `x-organizer-club-id` 兼容头。
- **AI 教练业务规则**：`OpenAiCompatibleCoach` 中的羽毛球生物力学 `SYSTEM_PROMPT`、4 帧关键帧拼图限制与 RFC-0001 数据诚实校验（仅替换底层 HTTP/JSON 传输）。
- **边缘端与 FFI**：`apps/edge` 设备控制器与 `crates/ffi`。

---

## 4. 渐进替换顺序与独立回滚方案

每一步均只动单个适配面，保留现有 `apps/server/tests/*` 全套契约测试作回归护栏，任意一步出现不兼容均可**单 PR 独立回滚**而不影响其他步骤：

| 阶段 | 替换目标 | 具体做法 | 独立回滚方式 |
| :--- | :--- | :--- | :--- |
| **Phase 1：无状态叶子工具** | `s3_presign`、`config`（`SecretString` / `TomlConfigLoader` / `${ENV}` 插值） | 在 `apps/server` 启用 `svrkit` 的 `s3-presign,toml,dotenv`，用薄封装对齐现有 `AppError` 签名 | 切回原 `apps/server/src/platform/s3_presign.rs` 与 `config.rs` 内部实现，外部接口不变 |
| **Phase 2：出站 AI 客户端** | `apps/server/src/platform/llm_client.rs` 底层传输 | 开启 `client`（或 `ai-client`），`OpenAiCompatibleCoach` 内部改持 `AiClient` / `JsonTransport`，保留 `MultimodalCoach` Trait 与 Prompt/Schema 校验 | 还原 `OpenAiCompatibleCoach` 内部 HTTP 发送函数，`MultimodalCoach` 上层调用零改动 |
| **Phase 3：认证纯核** | `SPT1` 签验 + `sport_identity::model` 纯决策 | 开启 `auth`，`apps/server/src/platform/auth.rs` 改用 `SignedTokenCodec::new("SPT1", ...)`，`sport_identity` 纯决策委托 `svrkit::auth::{evaluate_access_session, decide_refresh_rotation}` | 保留 `sport_identity` 公开类型与签名，回退内部委托调用即可 |
| **Phase 4：SQLite 池与幂等** | `crates/platform/database` 内部实现 | 开启 `db-sqlite`，先将 `SqliteDatabase` 内部改为封装 `svrkit::db_sqlite::SqlitePool` 与 `execute_idempotent`（不改动业务 Repo 调用签名），验证 WAL 并发与幂等表列兼容后再决定是否移除外层壳 | 还原 `crates/platform/database` 内部实现，数据库 schema 与 Repo 零变更 |
| **Phase 5：HTTP 观测、错误与宿主** | `crates/platform/transport` + `apps/server/src/{app,main}.rs` | 开启默认 `http,host`（及 `telemetry` 若需统一日志初始化）；在 `apps/server` 边缘写 `From<sport_core::ApplicationError> for svrkit::ApplicationError`（处理 `CORRUPT_FACT` 与 `ProblemPolicy`），用 `AppBuilder` + `ServerHost` 接管中间件栈与优雅停机；测试侧引入 `test-support` | 保留 `apps/server/src/error.rs::AppError` 外壳不变，回退 `app.rs` / `main.rs` 路由组装与 `transport` 内部委托 |
| **Phase 6：OpenAPI 契约审计** | `apps/server/src/contracts/openapi.rs` 校验 | 开启 `openapi-schemars`，在 `tests/openapi_and_routes.rs` 引入 `audit_openapi_31_with_policy` 与 `audit_security_closure` | 仅移除测试中的审计断言即可回滚 |

### 每阶段必跑验证

- `apps/server` 全量契约测试（重点核对 `auth_and_publish_idempotency`、`security_and_invariants`、`openapi_and_routes`、`p0_core_journey_contracts`）。
- 人工抽检 `500` / `503` / `CorruptFact` 响应体 JSON 与 `error.code`、`detail` 脱敏是否符合客户端预期。
- 检查 `cargo tree` 确认所有业务域 crate（`sport_core`、`sport_billing` 等）均未引入 `svrkit`。
