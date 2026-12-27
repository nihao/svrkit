# `sport` 服务端边缘适配与迁移指南（`svrkit` `0.7.0`）

本文档面向 `sport` 仓库，给出对齐至 `svrkit` `0.7.0` 纯虚拟工作区的窄子包映射、4 个精简边缘适配模式（10–15 行，不污染核心框架）以及脱敏与回归验证清单。分层实践与反例见 [DOP / FCIS 工程指南](../dop-fcis-guide.md)，完整 `0.6 → 0.7` 变更见 [0.6 → 0.7 迁移指南](../migration/0.6-to-0.7.md)。

> **核心原则：零领域层耦合。**
> `crates/core`（`sport_core`）、`crates/club`、`crates/billing`、`crates/game`、`crates/commerce`、`crates/competition`、`crates/community`、`crates/venue`、`crates/media`、`crates/capture`、`crates/ffi` 等纯业务域与边缘端 crate **全部保持零 `svrkit` 依赖**；仅在 `apps/server` 组合根与极少数平台适配点引入所需窄子包。

---

## 1. `0.7.0` 窄子包依赖映射（移除根门面 `svrkit` 与 `svrkit-db`）

| `sport` 现行落点 / 职责 | `svrkit` `0.7.0` 窄子包与核心类型 | 说明 |
| :--- | :--- | :--- |
| 单节点 SQLite 宿主与组装（`apps/server`） | `svrkit-kit-sqlite`（`SqliteServiceApp`, `SqliteAppModule`, `SqliteTxContext`）+ `svrkit-server`（`Server`, `ServerConfig`） | 瘦身套件零捆绑机制/厂商包；参考基准示例 [lightweight-sqlite-service](../../examples/lightweight-sqlite-service/src/main.rs) |
| SQLite WAL、幂等与发件箱（`platform/idempotency.rs`） | `svrkit-sqlite`（`SqlitePoolHandle`, `SqlitePoolConfig`, `SqliteTxEnv`, `idempotent_write_tx`, `SqliteOutboxStore`, `SqliteOutboxTxExt`） | 1 `IMMEDIATE` 写池 + N `query_only` 读池；主体隔离 TTL 幂等写事务；`SqlitePoolHandle::open_in_memory` 隔离命名共享内存消除自死锁 |
| HTTP 管线与零 `task_local!` 路由 | `svrkit-tower`（`RequestContextLayer`, `ConcurrencyLimitBodyLayer`, `ShardedGcraRateLimitLayer`）+ `svrkit-axum`（`RouterPolicyExt`, `HttpPolicyConfig`, Fail-Safe `ApiError`, `ReplyWithEtag`） | 替代旧 `RouterBuilder`/`RouteGroup` 与 `current_correlation_id()`；Handler 提取 `Extension<RequestContext>` |
| 签名令牌与会话纯决策（`platform/auth.rs`, `identity`） | `svrkit-iam`（`identity`, `tower`, `axum`） | 4 段多密钥 `kid` `SignedTokenCodec`（`<prefix>.<kid>.<payload>.<mac>`）+ RFC 9700 刷新轮换；历史 3 段 `"SPT1"` 令牌由边缘兼容层平滑过渡 |
| 微信小程序与微信支付 v3 | `svrkit-wechat`（`miniapp`, `pay-v3`） | 通用 `UpdatableMsgParam` / `WechatSetUpdatableMsgPayload`、泛型 `decrypt_miniapp_data<T>`（零 `unsafe` AES-128-CBC）、`SingleflightTokenCache` 与纯 `ring` 微信支付 v3 |
| 配置与 S3 预签名（`config.rs`, `s3_presign.rs`） | `svrkit-config`（`toml`, `dotenv`）+ `svrkit-object-store`（默认零 Tokio SigV4） | `EpochSecs` 显式时间戳预签名；若仅做预签名可零 Tokio 引入 `svrkit-object-store` |
| 出站 HTTP / LLM 客户端（`llm_client.rs`） | `svrkit-http-client`（`HttpClient`, `HttpClientConfig`）+ `svrkit-llm`（`http-client`） | 显式 `OutboundUrlPolicy` 防 DNS-Rebinding；业务 Prompt 与 RFC-0001 数据诚实校验留在 `sport` |
| OpenAPI 3.1 + `schemars` 0.8（`contracts/openapi.rs`） | `svrkit-openapi`（`schemars`）+ `svrkit-core/schemars` + `svrkit-http/schemars` | `normalize_schema_for` / `insert_normalized_schemas` + `audit_openapi_31_with_policy` + `audit_security_closure` |
| 零端口集成与取消安全测试 | `svrkit-testing`（`sqlite`，仅 `[dev-dependencies]`） | `TestContext`、`TestClient`、`run_cancel_matrix` |

---

## 2. 四大边缘适配模式（10–15 行薄适配）

### 2.1 历史 `"SPT1"` 令牌前缀与 `kid` 无停机过渡（`SignedTokenCodec`）

`0.7.0` `SignedTokenCodec` 升级为 4 段多密钥线格式 `<prefix>.<kid>.<payload>.<mac>`，便于密钥零停机轮换（`from_keyring` / `rotate_active_key`）。同时 `ExpiringClaims::exp_epoch_secs` 采用标准 RFC 7519 **first-invalid-second**（`now >= exp` 过期），而 `sport` 旧 `PrincipalClaims::exp_epoch_s` 为 **last-valid-second**。在 `apps/server/src/platform/auth.rs` 中用 ~15 行完成双格式验签（新签一律走 4 段 `"SPT1"."k1"`，过渡期读取旧 3 段 `"SPT1.<payload>.<mac>"`）：

```rust,ignore
use svrkit_core::EpochSecs;
use svrkit_iam::{ExpiringClaims, SignedTokenCodec, SignedTokenError};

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
        // 过渡窗口：仅当线格式为历史 3 段 "SPT1.<payload>.<mac>" 时回退旧验签，存量过期后移除
        Err(SignedTokenError::MalformedFormat) if raw_token.matches('.').count() == 2 => {
            legacy_verify(raw_token, now)
        }
        Err(err) => Err(err),
    }
}
```

### 2.2 移动端旧错误包络边缘包装（替代已移除的 `ProblemLegacyMirror`）

`0.7.0` `svrkit-http` 移除 `ProblemLegacyMirror` 与 `ProblemPolicy::with_legacy_error_mirror`，严格输出纯净 RFC 9457 `ProblemDetails`。若老版本移动端仍读取 `{ "error": { "code", "message" } }`，在 `apps/server/src/error.rs` 边缘用 ~12 行包装 `render_problem` 输出即可，同时完整保留 `5xx` Fail-Closed 脱敏与 `500 DATA_INTEGRITY_VIOLATION`：

```rust,ignore
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use svrkit_core::ApplicationError;
use svrkit_http::{ProblemPolicy, TraceIds, render_problem};

pub fn render_sport_mobile_problem(
    err: &ApplicationError,
    policy: &ProblemPolicy,
    trace_ids: &TraceIds,
) -> Response {
    let problem = render_problem(err, policy, trace_ids);
    let status = StatusCode::from_u16(problem.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut body: Value = serde_json::to_value(&problem).unwrap_or_else(|_| json!({}));
    if let Some(obj) = body.as_object_mut() {
        obj.insert(
            "error".to_owned(),
            json!({ "code": problem.code, "message": problem.title }),
        );
    }
    (status, [(axum::http::header::CONTENT_TYPE, "application/problem+json")], axum::Json(body))
        .into_response()
}
```

### 2.3 `svrkit-wechat` 通用 `UpdatableMsgParam` 与泛型 `decrypt_miniapp_data<T>`

`0.7.0` `svrkit-wechat` 剥离业务字段，提供官方协议通用的 `UpdatableMsgParam` / `WechatSetUpdatableMsgPayload` 与泛型 `decrypt_miniapp_data<T>`（底层使用零 `unsafe` RustCrypto `aes` + `cbc` 并强制校验 `watermark.appid`）：

```rust,ignore
use serde::Deserialize;
use svrkit_wechat::{
    MiniappVersionType, UpdatableMsgParam, WechatSetUpdatableMsgPayload, decrypt_miniapp_data,
};

#[derive(Deserialize)]
pub struct SportPhonePayload {
    #[serde(rename = "purePhoneNumber")]
    pub pure_phone_number: String,
}

pub fn build_match_updatable_msg(
    activity_id: &str,
    joined: u32,
    capacity: u32,
) -> Result<WechatSetUpdatableMsgPayload, svrkit_wechat::WechatApiError> {
    let payload = WechatSetUpdatableMsgPayload::new(
        activity_id,
        0,
        vec![
            UpdatableMsgParam::new("member_count", joined.to_string())?,
            UpdatableMsgParam::new("room_limit", capacity.to_string())?,
        ],
        MiniappVersionType::Release,
    )?;
    Ok(payload)
}

pub fn decrypt_sport_phone(
    session_key_b64: &str,
    encrypted_data_b64: &str,
    iv_b64: &str,
    app_id: &str,
) -> Result<SportPhonePayload, svrkit_wechat::WechatCryptoError> {
    decrypt_miniapp_data(session_key_b64, encrypted_data_b64, iv_b64, app_id)
}
```

（亦可使用 `.with_param(...)` 链式追加参数；群 `openGId` 解密可继续使用内置便捷函数 `svrkit_wechat::decrypt_group_open_gid`。）

### 2.4 `schemars` 0.8 OpenAPI 3.1 集成

开启 `svrkit-core/schemars`、`svrkit-http/schemars` 与 `svrkit-openapi/schemars` 后，核心类型（`Id<Tag>`、`EpochMs`、`PageLimit`、`CursorPage`、`NumberedPage`、`Money`、`ProblemDetails`）原生实现 `schemars::JsonSchema`，直接归一化写入 OpenAPI 3.1 文档并通过严格安全闭合审计：

```rust,ignore
use serde_json::Value;
use svrkit_openapi::{
    OpenApiAuditPolicy, PublicOpenApiPath, audit_openapi_31_with_policy, audit_security_closure,
    insert_normalized_schemas, normalize_schema_for, to_canonical_json,
};

pub fn assemble_and_audit_sport_openapi(mut doc: Value) -> Result<String, Box<dyn std::error::Error>> {
    let problem_bundle = normalize_schema_for::<svrkit_http::ProblemDetails>()?;
    insert_normalized_schemas(&mut doc, &problem_bundle)?;
    audit_openapi_31_with_policy(&doc, &OpenApiAuditPolicy::strict())?;
    audit_security_closure(&doc, &[PublicOpenApiPath::new("GET", "/health/live")?])?;
    Ok(to_canonical_json(&doc)?)
}
```

---

## 3. 脱敏与行为差异及回归验证清单

1. **数据损坏公开码升级**：`DataIntegrityError` 对外公开码由 `"corrupt_fact"` 收口为 **`"DATA_INTEGRITY_VIOLATION"`**（`500`，静态标题 `"Data integrity error"`）；`apps/server` 边缘映射 `sport_core::ApplicationError -> svrkit_core::ApplicationError` 须显式构造 `ApplicationError::corrupt_fact(DataIntegrityError::new(...))`。
2. **`5xx` Fail-Closed 收紧**：除 `DataIntegrityError`（`500 DATA_INTEGRITY_VIOLATION`）与 `ApplicationError::service_not_ready`（`503 SERVICE_NOT_READY`）外，所有 `5xx` 一律脱敏并剥离 `detail`/`hint`/`invalidParams`。
3. **微信支付 v3 密码学**：`svrkit-wechat/pay-v3` 全链路使用 `ring` RSA-SHA256 验签与 `AEAD_AES_256_GCM` 解密，工作区彻底移除 `rsa` 与 `rusqlite` 编译依赖。
4. **未覆盖业务范围**：`sport_core` 领域原语与 `ts-rs` 绑定、全部业务域 crate、`AuthMode::CompatDev`、`OpenAiCompatibleCoach` 羽毛球 Prompt 与 `apps/edge` / `crates/ffi` 留在 `sport` 仓库。
5. **落地必跑回归**：
   - 运行 `apps/server` 全部契约测试（重点核对 `SPT1` 双格式过渡、`500`/`503`/`DATA_INTEGRITY_VIOLATION` 响应 JSON、`openapi_and_routes` 安全闭合与幂等重放）；
   - 检查 `cargo tree` 确认 `sport_core` 及各业务域 crate 零 `svrkit-*` 依赖。
