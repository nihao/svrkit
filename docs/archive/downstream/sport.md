# `sport` 服务端边缘适配与迁移指南（`svrkit` `0.9.0`）

> **Archived**：本文档为特定下游仓库的阶段性接入参考，已归档以保持 `svrkit` 底座文档的产品中立性（`SK-AR-07`）。通用扩展接缝见 [外部机制与下游扩展指南](../../extending.md)，最新迁移指南见 [0.8 → 0.9 迁移指南](../../migration/0.8-to-0.9.md)。

本文档面向 `sport` 仓库，给出对齐至 `svrkit` `0.9.0`（8 包纯粹服务端底座）的依赖映射与薄边缘适配模式。分层实践见 [DOP / FCIS 工程指南](../dop-fcis-guide.md)，完整 `0.8 → 0.9` 变更见 [0.8 → 0.9 迁移指南](../../migration/0.8-to-0.9.md)（`0.7 → 0.8` 历史归档见 [0.7 → 0.8 迁移指南](../migration/0.7-to-0.8.md)）。

> **核心原则：零领域层耦合。**
> `crates/core`（`sport_core`）、`crates/club`、`crates/billing`、`crates/game`、`crates/commerce`、`crates/competition`、`crates/community`、`crates/venue`、`crates/media`、`crates/capture`、`crates/ffi` 等纯业务域与边缘端 crate **全部保持零 `svrkit` 依赖**；仅在 `apps/server` 组合根与极少数平台适配点引入 4–6 个内聚包。

---

## 1. `0.9.0` 依赖映射（核心 4 包 + 按需边缘/生态包）

| `sport` 落点 / 职责 | `svrkit` `0.9.0` 对应包与核心类型 | 说明 |
| :--- | :--- | :--- |
| 纯核、配置与运行时（`config.rs`） | `svrkit-core`（`rt`, `telemetry`, `toml`） | `EpochMs`/`Clock`、`ApplicationError`（内置重试快照）、`load_toml`、`ReadinessRegistry`、`TelemetryConfig` |
| HTTP 管线、路由与宿主（`apps/server`） | `svrkit-web` | `Server::from_config(&cfg)?.init_tracing()?.run(\|rt\| ...)`、`rt.manage(...)`、`RouterPolicyExt`、`HttpPolicyConfig`、`ApiError`、`Reply`（`.with_etag`）；参考基准 [sqlite-service](../../../examples/sqlite-service/src/main.rs) |
| SQLite WAL、幂等与发件箱（`platform/idempotency.rs`） | `svrkit-db`（`sqlite`） | 1W+NR WAL `SqlitePoolHandle`、`SqliteTx`/`SqliteTxEnv`、主体隔离 `idempotent_write_tx`、`SqliteOutboxStore`/`OutboxWorker`；单错误 `SqliteError` 穿透 `ApplicationError` |
| 签名令牌与会话纯核（`platform/auth.rs`, `identity`） | `svrkit-authn`（`web`） | 4 段多密钥 `kid` `SignedTokenCodec`（`<prefix>.<kid>.<payload>.<mac>`）、RFC 9700 刷新轮换与零 `Box::pin` `SignedTokenAuthenticator` |
| 出站 HTTP 与 S3 预签名（`s3_presign.rs`, `llm_client.rs`） | `svrkit-http-client` + `svrkit-object-store`（边缘） | 显式 `OutboundUrlPolicy` 防 DNS-Rebinding；`svrkit-object-store` 默认零 Tokio 提供 SigV4 预签名 |
| OpenAPI 3.1 + `schemars` 0.8（`contracts/openapi.rs`） | `svrkit-openapi`（`schemars`）+ `svrkit-core/schemars` + `svrkit-web/schemars` | `normalize_schema_for` + `audit_openapi_31_with_policy` + `audit_security_closure` |
| 微信与 LLM 厂商协议（外部生态） | `bizkit` 独立仓（`bizkit-wechat`、`bizkit-llm`） | `0.8.0` 已将厂商协议包抽离至 `bizkit`；过渡期可先锁定 `v0.7.0` 再分步升级 |
| 零端口集成与取消安全测试 | `svrkit-testing`（`sqlite`，仅 `[dev-dependencies]`） | `TestContext`、`TestClient`、`run_cancel_matrix` |

---

## 2. 边缘适配模式

### 2.1 历史 `"SPT1"` 令牌前缀与 `kid` 无停机过渡（`svrkit-authn`）

`SignedTokenCodec` 采用 4 段多密钥线格式 `<prefix>.<kid>.<payload>.<mac>` 与标准 RFC 7519 **first-invalid-second**（`now >= exp` 过期）。若 `sport` 旧 `PrincipalClaims::exp_epoch_s` 为 **last-valid-second**，在边缘用 ~15 行完成双格式验签过渡：

```rust,ignore
use svrkit_authn::{ExpiringClaims, SignedTokenCodec, SignedTokenError};
use svrkit_core::EpochSecs;

impl ExpiringClaims for PrincipalClaims {
    fn exp_epoch_secs(&self) -> i64 {
        self.exp_epoch_s.saturating_add(1) // last-valid-second -> first-invalid-second
    }
}

pub fn new_sport_token_codec(active_secret: Vec<u8>) -> SignedTokenCodec {
    SignedTokenCodec::with_active_key("SPT1", "k1", active_secret).expect("valid SPT1 codec")
}

pub fn verify_sport_token(
    codec: &SignedTokenCodec,
    raw_token: &str,
    now: EpochSecs,
    legacy_verify: impl FnOnce(&str, EpochSecs) -> Result<PrincipalClaims, SignedTokenError>,
) -> Result<PrincipalClaims, SignedTokenError> {
    match codec.decode(raw_token, now) {
        Ok(claims) => Ok(claims),
        Err(SignedTokenError::MalformedFormat) if raw_token.matches('.').count() == 2 => {
            legacy_verify(raw_token, now)
        }
        Err(err) => Err(err),
    }
}
```

### 2.2 移动端旧错误包络边缘包装

`svrkit-web` 严格输出纯净 RFC 9457 `ProblemDetails`。若老版本移动端仍读取 `{ "error": { "code", "message" } }`，在 `apps/server/src/error.rs` 边缘包装 `svrkit_web::protocol::render_problem` 输出即可，同时保留 `5xx` Fail-Closed 脱敏与 `500 DATA_INTEGRITY_VIOLATION`：

```rust,ignore
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use svrkit_core::ApplicationError;
use svrkit_web::protocol::{ProblemPolicy, TraceIds, render_problem};

pub fn render_sport_mobile_problem(
    err: &ApplicationError,
    policy: &ProblemPolicy,
    trace_ids: &TraceIds,
) -> Response {
    let problem = render_problem(err, trace_ids, policy);
    let status = StatusCode::from_u16(problem.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut body: Value = serde_json::to_value(&problem).unwrap_or_else(|_| json!({}));
    if let Some(obj) = body.as_object_mut() {
        obj.insert(
            "error".to_owned(),
            json!({ "code": problem.code, "message": problem.title }),
        );
    }
    (
        status,
        [(axum::http::header::CONTENT_TYPE, "application/problem+json")],
        axum::Json(body),
    )
        .into_response()
}
```

### 2.3 SQLite 写事务与 Outbox 零样板装配

移除 `0.7.0` 的 `SqliteServiceApp` / `SqliteTxContext` / 手写 `TaskWriteError`，直接使用 `&mut SqliteTx` + `ApplicationError` `?` + `rt.manage("sqlite", ...)`，完整示例见 [examples/sqlite-service/src/main.rs](../../../examples/sqlite-service/src/main.rs)。
