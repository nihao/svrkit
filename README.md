# `svrkit` (`0.6.0`)

安全、轻量、可渐进组合的 Rust HTTP 服务端基础套件（Edition 2024，MSRV `1.101`，`#![forbid(unsafe_code)]`）。

> **Breaking Release（`0.6.0`）**：`0.6.0` 面向业务调用侧一次性完成全仓 DX 收口：淘汰 `rusqlite` 将数据库驱动合包为统一 `sqlx 0.8` 的 `svrkit-db`（单 `&mut DbTx` 跨业务表与多机制原子提交），四大持久化机制合并为单份 `src/sql/`，补齐 `IntoApiResult` / `CursorQuery` / `NumberedQuery` / 路由级 `IdempotencyMismatchPolicy` / `RouterBuilder::with_health`、开箱即用 IAM 认证器与 `require_access`、统一枚举 `ObjectStore` 及核心/Problem 可选 `utoipa`/`schemars` Schema。升级映射见 [docs/migration/0.5-to-0.6.md](docs/migration/0.5-to-0.6.md)（历史见 [0.4 → 0.5](docs/migration/0.4-to-0.5.md)）。

`svrkit` 采用 **四级角色分层（`kernel / infra / mech / host`）+ 机制内聚端口与参考适配器** 拓扑，工作区包含 **18 个库子包**（按 `crates/{kernel,infra,mech,host}/<pkg>` 分组，另于根目录保留门面 `svrkit` 与验证工具 `xtask`）：

- **零 Tokio 内核边界（`R1`）**：`--no-default-features`（`core` + `config` + 同步 `runtime`）以及 `http`、`money`、`toml`/`dotenv`、`telemetry`/`rustls-ring`、`s3-presign`、`openapi`、`iam*`、`ledger`/`payment`/`workflow`/`notify` 纯核均零 Tokio、零网络 I/O；
- **基础设施零领域耦合（`R2` / `R5`）**：`svrkit-axum`、`svrkit-db` 不认识任何领域机制，数据库驱动包仅保留基础设施表（`_schema_migrations`、`idempotency_receipts`、`outbox_jobs`）；
- **机制正交切片与共享契约（`R3` / `R4`）**：`iam`（吸收原 `auth`）、`ledger`、`payment`、`workflow`、`notify`、`llm`、`mcp-gateway` 同层零依赖，自带 `port` 与可选适配器，持久化机制的内存/SQLite/PostgreSQL 实现共享同一套契约套件；
- **默认有界且最小化**：`default = ["server"]` 仅启用 `server → axum → http + runtime`；`RouterBuilder::new()` 默认启用 `1 MiB` 体限、`512` 全局并发上限（豁免 `/health/live` 与 `/health/ready`）与 `15s` 头超时。

---

## 架构分层

```text
+-----------------------------------------------------------------------------+
|  应用组合根 (Binary main)                                                    |
|  - 显式调用 svrkit::runtime::{telemetry::try_init_tracing,                  |
|                                tls::ensure_rustls_ring_provider}            |
|  - 装配配置、状态、路由组、探针、机制端口实现与后台监督任务                    |
+-----------------------------------------------------------------------------+
                                      |
                                      v
+-----------------------------------------------------------------------------+
|  crates/host/ + 根门面 `svrkit` (src/lib.rs + 15 符号 src/prelude.rs)        |
|  `server` (宿主/双阶段停机) | `testing` (零 server 内存夹具)                 |
+-----------------------------------------------------------------------------+
|  crates/mech/ (7 个机制包，默认空特性、同层零耦合，适配器与端口归机制自身)      |
| `iam` (access/identity/credential/port/engine + opt testing/sqlite/pg/tower/axum) |
|  `ledger` | `payment` | `workflow` (纯核 + port + opt testing/sqlite/pg)    |
|  `notify` (opt http) | `llm` (codec + opt http-client) | `mcp-gateway` (opt axum) |
+-----------------------------------------------------------------------------+
|  crates/infra/ (5 个基础设施包，零领域依赖，驱动包仅含基础设施表)             |
|  `axum` | `http-client` (opt router/oidc) | `openapi` (opt fs/axum/...)     |
|  `db` (100% sqlx 0.8; opt sqlite/postgres/outbox/money) | `object-store`    |
+-----------------------------------------------------------------------------+
|  crates/kernel/ (4 个零 I/O 内核包)                                          |
|  `core` (opt money/outbox) | `http` (Problem/CSRF/URL/ETag/Webhook/SSE)     |
|  `config` (opt toml/dotenv) | `runtime` (opt tokio/outbox/telemetry/tls)    |
+-----------------------------------------------------------------------------+
```

完整依赖 DAG、`R1–R5` 角色门禁与安全边界见 [docs/architecture.md](docs/architecture.md)、[Cargo.toml](Cargo.toml) 与 [xtask/src/roles.rs](xtask/src/roles.rs)。

---

## Cargo Feature 选型表

| Feature | 默认启用 | 启用内容与内部包 | 零 Tokio | 适用场景 |
| :--- | :---: | :--- | :---: | :--- |
| `--no-default-features` | — | `core`（`Secret`/`SecretString`、`EpochMs`/`EpochSecs`/`EpochMicros`、零 I/O `Clock`、`ApplicationError`、`Idempotency`）+ `config` + 同步 `runtime` | 是 | 纯业务域库、CLI、共享契约 |
| `runtime` | 间接 | `svrkit-runtime/tokio`（`Lifecycle`、`ReadinessRegistry`、`TaskSupervisor`、`BlockingExecutor`） | 否 | 后台监督与阻塞计算舱壁 |
| `aead` | 否 | `svrkit-core/aead`（域隔离 SHA-256 KDF 与显式 Nonce AES-256-GCM AAD 信封加解密，零隐式 RNG） | 是 | 零 Tokio 静态密文托管与信封加密 |
| `money` | 否 | `svrkit-core/money` + `svrkit-db?/money`（ISO 4217 最小货币单位算术、100% 守恒分摊与 DB 编解码） | 是 | 零 Tokio 精确货币计算 |
| `outbox` | 否 | `runtime` + `svrkit-core/outbox` + `svrkit-runtime/outbox` + `svrkit-db?/outbox` | 否 | 事务发件箱模型、Worker 与统一 SQL 存储 |
| `http` | 间接 | `svrkit-http`（RFC 9457 Problem、`IdempotencyMismatchPolicy`、`auth_header`、`WebOrigin`/`__Host-` Cookie、`csrf`、`HttpBaseUrl`、`OutboundUrlPolicy`、ETag、`Content-Disposition`、Webhook HMAC、`sse`） | 是 | 零 Axum/零 Tokio 纯 HTTP 协议层 |
| `axum` | 间接 | `http` + `runtime` + `svrkit-axum`（`RouterBuilder::with_health`、`RouteGroup::with_idempotency_mismatch_policy`、`IntoApiResult`、`CursorQuery`/`NumberedQuery`、`ApiError`、`ReplyWithEtag::from_idempotent_auto`、`ParsedJson`、有界 SSE、限流、安全头、Webhook） | 否 | 构建 Axum 0.8 `Router`（无宿主监听） |
| `server` | **是** | `axum` + `svrkit-server`（`Server`、`HttpServerConfig`、`StartupContext`、`ServerParts`、自动探针首刷/轮询、双阶段优雅停机） | 否 | 标准 HTTP 服务端（`default = ["server"]`） |
| `telemetry` | 否 | `svrkit-runtime/telemetry`（`TelemetryConfig`、`try_init_tracing`，**不含 `server`/`axum`/`config`/`TLS`**） | 是 | 任意二进制 `main` 显式初始化日志 |
| `rustls-ring` | 否 | `svrkit-runtime/rustls-ring`（`svrkit::runtime::tls::ensure_rustls_ring_provider`，**独立于 `telemetry`/`server`/`axum`**） | 是 | 任意二进制 `main` 显式安装 Ring TLS Provider |
| `iam-access` | 否 | `svrkit-iam/access`（`Scope` 精确匹配、非提权委托交集、`execution` 租约、`audit`、`AccessEngine::require_access`；联动 `axum`/`sqlite`/`postgres` 时启用 `svrkit::iam::{axum,sql}`） | 单独是 | 纯授权决策核与任务执行租约 |
| `iam-identity` | 否 | `svrkit-iam/identity`（`IdentityBinding`、签名令牌、不透明会话与 RFC 9700 刷新轮换、`account` 生命周期、内置 `OpaqueSessionAuthenticator`/`SignedTokenAuthenticator`；联动 `axum`/`sqlite`/`postgres`） | 单独是 | 身份绑定、凭证令牌、账户生命周期与会话决策 |
| `iam` | 否 | 组合 `iam-access` + `iam-identity`（**不含 `iam-password`**） | 单独是 | 标准零 Tokio 纯 IAM 决策套件 |
| `iam-password` | 否 | `svrkit-iam/password`（同步 Argon2id `v=19` PHC 哈希与有界验证、`SecretString`，禁隐式 RNG；联动 `runtime` 启用异步 `PasswordService`） | 单独是 | 显式安全盐密码哈希（异步通过阻塞舱壁卸载） |
| `toml` | 否 | `svrkit-config/toml`（`TomlConfigLoader`、AST `${ENV}` 插值） | 是 | Config-first TOML 配置加载 |
| `dotenv` | 否 | `svrkit-config/dotenv`（`load_dotenv`） | 是 | 本地开发加载密钥专用 `.env` |
| `s3-presign` | 否 | `svrkit-object-store`（导出模块名 `svrkit::object_store`）纯同步 SigV4（`GET`/`PUT`/`HEAD`/`DELETE`）、`ObjectKey`/`Sha256Digest`/`ByteRange` | 是 | 仅生成 S3/R2 预签名或请求头签名 |
| `object-store` | 否 | `s3-presign` + `svrkit-object-store/backend`（统一句柄 `ObjectStore (LocalFs \| S3)`、`ObjectStoreConfig`、`ObjectStorage`、`DynObjectStorage`、`LocalFsStorage`、`S3Storage`） | 否 | 本地或 S3 异步对象存储、统一预签名与 Range 读 |
| `http-client` | 否 | `svrkit-http-client`（`JsonTransport`、原生 `OutboundUrlPolicy`、三级超时、`classify_http_status`，重导出 `HttpBaseUrl`，**不拉入 `llm`**） | 否 | 出站 S2S 有界 HTTP/JSON 与流式调用 |
| `http-client-router` | 否 | `http-client` + `svrkit-http-client/router`（`JsonTransport::from_router` 驱动真实 `axum::Router`） | 否 | 零端口内存 Axum 路由契约测试 |
| `http-client-oidc` | 否 | `http-client` + `svrkit-http-client/oidc`（`svrkit::http_client::oidc::OidcHttpClient` 实现 `oauth2` 5 `AsyncHttpClient`，**不含 `iam`/`server`/`axum`**） | 否 | 为上游 `openidconnect` / `oauth2` 提供有界出站传输（**绝非 IdP**） |
| `llm` | 否 | `http-client` + `svrkit-llm`（`LlmClient`、`port`、OpenAI/Gemini 纯编解码与流式 SSE，零 Axum） | 否 | 多协议流式大模型调用 |
| `openapi` | 否 | `svrkit-openapi` JSON-AST OpenAPI 3.1 审计、安全闭合校验与 Canonical JSON | 是 | OpenAPI 契约治理与防漂移校验 |
| `openapi-export` | 否 | `openapi` + `svrkit-openapi/fs`（`verify_or_export_openapi` 快照文件导出/漂移检查） | 是 | CI / 本地 OpenAPI 快照落盘与比对 |
| `openapi-axum` | 否 | `openapi` + `svrkit-openapi/axum`（`openapi_router` 装配期审计 JSON 路由，不依赖 `server`） | 否 | 挂载经审计的 OpenAPI 3.1 JSON 端点 |
| `openapi-utoipa` | 否 | `openapi` + `svrkit-openapi/utoipa` + `svrkit-core/utoipa` + `svrkit-http?/utoipa`（`UtoipaMerger` 及核心/Problem `ToSchema`） | 是 | `utoipa` 6 文档聚合与核心 Schema |
| `openapi-schemars` | 否 | `openapi` + `svrkit-openapi/schemars` + `svrkit-core/schemars` + `svrkit-http?/schemars`（`schemars` 0.8 → 3.1 归一化及核心/Problem `JsonSchema`） | 是 | `schemars` Schema 生成与核心 Schema |
| `openapi-scalar` | 否 | `openapi-axum` + `svrkit-openapi/scalar`（Scalar UI 文档页与组合路由，不依赖 `server`） | 否 | 挂载交互式 API 参考页 |
| `sqlite` | 否 | `svrkit-db/sqlite`（100% `sqlx 0.8`：1 `IMMEDIATE` 写池 + N `query_only` 读 WAL 池、`:memory:` 保活、SHA-256 迁移器、`DbIdempotencyStore`；联动机制 `sql`、outbox 与 `testing`） | 否 | 嵌入式或单节点 SQLite 持久化 |
| `postgres` | 否 | `svrkit-db/postgres`（100% `sqlx 0.8`：硬化 `PgPool`、`search_path = pg_catalog, "{app_schema}"`、角色/权限校验、`DbIdempotencyStore`、`sqlstate` 与阶段感知重试；联动机制 `sql` 与 outbox） | 否 | 生产级 PostgreSQL 持久化 |
| `mcp-gateway` | 否 | `axum` + `svrkit-mcp-gateway`（无状态 Streamable HTTP 安全网关、静态泛型 `McpGatewayLayer<V>`、`BearerVerifier`/`DynBearerVerifier`、RFC 9728 元数据、`rmcp::ErrorData` 脱敏映射） | 否 | 无状态 MCP HTTP 接入网关 |
| `ledger` | 否 | `money` + `svrkit-ledger`（复式分录守恒/冲正/Hold + `port`；与 `sqlite`/`postgres` 组合自动启用参考适配器） | 单独是 | 零 Tokio 复式记账与余额冻结 |
| `notify` | 否 | `svrkit-notify`（校验消息、上下文转义模板、飞书/钉钉签名、`port`、`ChannelRouter`） | 是 | 零 Tokio 多通道通知核心 |
| `notify-http` | 否 | `notify` + `http-client` + `svrkit-notify/http`（`WebhookChannel`、`ImWebhookChannel`、`HttpEmailChannel`） | 否 | Webhook / IM / HTTP 邮件外发 |
| `payment` | 否 | `money` + `svrkit-payment`（支付/退款状态机、乱序收敛、对账、`port`；与 `sqlite`/`postgres` 组合自动启用参考适配器） | 单独是 | 渠道中立支付/退款编排与持久化 |
| `wechat` | 否 | `svrkit-wechat`（`provider` 层零 Tokio 纯编解码、零 `unsafe` AES-128-CBC 群密文解密与 `session_key` AEAD 托管） | 是 | 微信小程序纯密码学与协议编解码 |
| `wechat-miniapp` | 否 | `wechat` + `http-client` + `svrkit-wechat/miniapp`（`HttpWechatMiniAppClient`、`jscode2session`、单飞 `access_token` 缓存、订阅消息与动态消息） | 否 | 微信小程序服务端 OpenAPI 与登录态交换 |
| `wechat-pay-v3` | 否 | `wechat` + `payment` + `http-client` + `svrkit-wechat/pay-v3`（`WechatPayGateway`、`WechatWebhookVerifier` 与 `AEAD_AES_256_GCM` 回调解密） | 否 | 微信支付 v3 JSAPI / 小程序支付网关与回调验签 |
| `workflow` | 否 | `svrkit-workflow`（通用 FSM、多模式审批与 `port`；与 `sqlite`/`postgres` 组合自动启用参考适配器） | 单独是 | 零 Tokio 状态机与审批流编排 |
| `testing` | 否 | `axum` + `svrkit-testing`（`TestContext`、`TestClient`、`CookieJar`、SSE/Problem 断言，**不含 `server`**） | 否 | 仅建议加入 `[dev-dependencies]` |

> **按需隔离提示**：上表各可选 Feature 的独立依赖与零 Tokio 边界均以关闭默认特性（`default-features = false`）为前提；未关闭时会自动启用 `default = ["server"]`。
>
> 根包 [src/prelude.rs](src/prelude.rs) 严格受 `<= 15` 符号预算门禁约束，按激活 Feature 条件导出高频原语，且禁止 glob 重导出；其余能力通过 `svrkit::<module>::*`（见 [src/lib.rs](src/lib.rs)）访问。

---

## 快速上手

在 `Cargo.toml` 中引入默认特性（`server`）：

```toml
[dependencies]
axum = "0.8"
serde_json = "1"
svrkit = { path = "../svrkit" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }

[dev-dependencies]
svrkit = { path = "../svrkit", default-features = false, features = ["testing"] }
```

### 1. 最短可运行服务入口

`RouterBuilder::new()` 默认启用推荐 `HttpDefaults`（`1 MiB` 请求体上限、`512` 全局并发上限且豁免健康探针、`15s` `408` 头超时、基础安全头、单 `http.request` Span）与统一 `404`/`405` Problem Details 回退；若需原生 Axum 行为，请用 `RouterBuilder::bare()` 或通过 `with_defaults(...)` / `RouteGroup` 覆盖。

```rust,no_run
use std::net::SocketAddr;

use axum::Json;
use axum::routing::get;
use serde_json::json;
use svrkit::prelude::*;

#[tokio::main]
async fn main() -> Result<(), ServerError> {
    let addr: SocketAddr = "127.0.0.1:8080".parse().expect("valid bind addr");
    let router = RouterBuilder::new()
        .route("/hello", get(|| async { Json(json!({ "ok": true })) }))
        .build();

    Server::new(addr).serve(router).await
}
```

### 2. 推荐装配回调（`ctx.readiness` + `RouterBuilder::with_health` + 自动探针调度）

使用 `Server::run` 回调时，`StartupContext` 已预创建共享停机信号的 `ctx.readiness`。只需注册探针并挂载 `.with_health(...)`、返回 `ServerParts::from_router(router)`（或带后台任务的 `ServerParts::new(router, supervisor)`），`Server` 会自动执行可取消的首次刷新并调度周期刷新。

```rust,no_run
use std::net::SocketAddr;
use std::time::Duration;

use axum::Json;
use axum::routing::get;
use serde_json::json;
use svrkit::axum::stack::HttpDefaults;
use svrkit::prelude::*;

#[tokio::main]
async fn main() -> Result<(), ServerError<String>> {
    let addr: SocketAddr = "127.0.0.1:8080".parse().expect("valid bind addr");

    Server::new(addr)
        .with_drain_timeout(Duration::from_secs(15))
        .run(|ctx: StartupContext| async move {
            ctx.readiness
                .register_critical("self", Duration::from_secs(1), || async {
                    Ok::<(), &'static str>(())
                })
                .map_err(|err| err.to_string())?;

            let router = RouterBuilder::new()
                .with_problem_policy(ProblemPolicy::new("urn:demo:problem:"))
                .with_defaults(HttpDefaults::default().with_trace(true))
                .with_health("demo-api", "0.6.0", &ctx.readiness)
                .group(
                    RouteGroup::new("/api")
                        .with_max_body_bytes(Some(256 * 1024))
                        .route("/ping", get(|| async { Json(json!({ "pong": true })) })),
                )
                .build();

            Ok(ServerParts::from_router(router))
        })
        .await
}
```

### 3. 零端口内存集成测试（`TestContext::readiness()` 与可控时钟）

`svrkit-testing` 不依赖 `svrkit-server`。`TestContext` 将单个可控 `EpochClock` 同步共享给业务 `State`、请求观测（`ObservedContext`）与 `ctx.readiness()` 过期判定：

```rust
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use serde_json::{Value, json};
use svrkit::prelude::*;
use svrkit::runtime::EpochClock;
use svrkit::testing::TestContext;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let ctx = TestContext::new(1_760_000_000_000)
        .with_readiness_intervals(Duration::from_secs(5), Duration::from_secs(15));
    ctx.readiness()
        .register_critical("db", Duration::from_secs(1), || async {
            Ok::<(), &'static str>(())
        })
        .expect("register probe");
    let _ = ctx.readiness().refresh_all().await;

    let client = ctx.build_app(|ctx, app| {
        let clock = ctx.clock().clone();
        let app = app
            .with_problem_policy(ProblemPolicy::new("urn:demo:problem:"))
            .with_health("demo-api", "0.6.0", ctx.readiness())
            .route(
                "/now",
                get(|State(clock): State<EpochClock>| async move {
                    Json(json!({ "now_ms": clock.now_millis() }))
                }),
            );
        (clock, app)
    });

    let ok = client.get("/now").send().await;
    ok.assert_status(StatusCode::OK);
    assert_eq!(ok.json::<Value>().expect("json")["now_ms"], 1_760_000_000_000_i64);

    client.get("/health/ready").send().await.assert_status(StatusCode::OK);

    // 推进同一个可控时钟 16 秒：业务时间前移且 readiness 超过 max_age (15s) 自动转 503
    ctx.advance_clock(Duration::from_secs(16));
    let later = client.get("/now").send().await;
    assert_eq!(later.json::<Value>().expect("json")["now_ms"], 1_760_000_016_000_i64);
    client
        .get("/health/ready")
        .send()
        .await
        .assert_problem(StatusCode::SERVICE_UNAVAILABLE, "SERVICE_NOT_READY");

    client
        .get("/missing")
        .send()
        .await
        .assert_problem(StatusCode::NOT_FOUND, "ROUTE_NOT_FOUND");
}
```

### 4. 纯决策 IAM 快速示例（需启用 `iam`）

`iam` 仅组合 `iam-access` + `iam-identity`（零 Tokio，不含 `iam-password`），全部输入通过构造器校验不变量并显式注入 `EpochMs`：

```rust
#[cfg(feature = "iam")]
fn main() {
    use svrkit::core::EpochMs;
    use svrkit::iam::access::{
        AccessRequest, Grant, GrantSource, PrincipalSnapshot, Scope, ValidityWindow, evaluate_access,
    };
    use svrkit::iam::identity::{
        AccessSessionRecord, IdentityBinding, IdentityFact, evaluate_identity,
    };
    use svrkit::iam::{PrincipalKind, PrincipalSource};

    let expected = IdentityBinding::new("https://idp.example", "core-api", "prod");
    let now = EpochMs::from_millis(1_760_000_000_000);
    let session = AccessSessionRecord::try_new(
        "sess-1",
        "u-42",
        now.saturating_sub(10_000),
        now.saturating_add(60_000),
    )
    .expect("valid session");
    let verified = evaluate_identity(
        &IdentityFact::new(
            Some(&session),
            expected,
            PrincipalKind::User,
            PrincipalSource::OpaqueSession,
        ),
        expected,
        now,
    )
    .expect("verified identity");

    let target = Scope::resource("workspace", "ws-1");
    let grants = [Grant::try_new(GrantSource::Role("editor"), target, &["item.write"])
        .expect("valid grant")
        .with_validity(ValidityWindow::always())];
    let evidence = evaluate_access(
        &AccessRequest::new(
            verified.principal(),
            PrincipalSnapshot::new(&verified.principal().id, &grants),
            target,
            "item.write",
        ),
        now,
    )
    .expect("authorized");
    assert_eq!(evidence.action, "item.write");
}

#[cfg(not(feature = "iam"))]
fn main() {}
```

---

## 示例与验证命令

### 内置示例

仓库提供三个示例（[examples/minimal/main.rs](examples/minimal/main.rs)、[examples/modular-fcis-api/main.rs](examples/modular-fcis-api/main.rs)、[examples/streaming-sse/main.rs](examples/streaming-sse/main.rs)）：

```bash
cargo run --example minimal --features server,toml
cargo run --example modular-fcis-api --features server,sqlite
cargo run --example streaming-sse --features server

# 运行示例测试（开启 testing）
cargo test --example minimal --features server,toml,testing
cargo test --example modular-fcis-api --features server,sqlite,testing
cargo test --example streaming-sse --features server,testing
```

### 架构门禁与测试矩阵

```bash
# 秒级静态架构门禁（< 2s：R1-R5、声明式 SK-AR-02、G1-G7 薄门面、SLOC 与文档死链审计）
cargo run --locked -p xtask -- check-arch

# 一键运行全量架构门禁、依赖树隔离、fmt、clippy、全特性测试与精选 Feature 矩阵
cargo run --locked -p xtask -- verify

# 单独校验 --no-default-features 零 Tokio、纯 http、IAM、OIDC 与 telemetry 依赖边界
cargo tree -p svrkit --no-default-features -e normal
cargo tree -p svrkit --no-default-features --features http -e normal
cargo tree -p svrkit --no-default-features --features iam -e normal
cargo tree -p svrkit --no-default-features --features http-client-oidc -e normal
cargo tree -p svrkit --no-default-features --features llm,telemetry -e normal
cargo tree -p svrkit -e normal

# README 文档测试与 rustdoc 零警告校验
cargo test --locked -p svrkit --doc --all-features
cargo test --locked -p svrkit --doc --no-default-features --features server,testing
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --workspace --all-features
```

### 条件 PostgreSQL 真实实例测试（一次性库纪律）

[crates/infra/db/tests/postgres.rs](crates/infra/db/tests/postgres.rs) 及各持久化机制包的 `tests/postgres_contracts.rs`（`svrkit-iam`、`svrkit-ledger`、`svrkit-payment`、`svrkit-workflow`）均标记 `#[ignore = "requires SVRKIT_TEST_PG_URL"]`。测试会创建并清理临时 schema 与角色，**必须仅指向专门的一次性测试数据库，严禁指向共享或生产库**：

```bash
SVRKIT_TEST_PG_URL="postgres://postgres:postgres@127.0.0.1:5432/svrkit_disposable_test" \
  cargo run --locked -p xtask -- verify
```

未设置 `SVRKIT_TEST_PG_URL` 时，`xtask verify` 会显式报告 `skipped (SVRKIT_TEST_PG_URL unset)`。

---

## 系统真实保证与安全边界

- **进程全局单例不静默抢占**：库代码从不隐式安装全局 `tracing` subscriber 或全局 `rustls::crypto::CryptoProvider`。仅在二进制 `fn main` 显式调用 `svrkit::runtime::telemetry::try_init_tracing`（`telemetry`）与 `svrkit::runtime::tls::ensure_rustls_ring_provider`（`rustls-ring`），且二者均不拉入 `svrkit-server` 或 `svrkit-axum`。
- **出站 URL 与 OIDC 传输边界**：`svrkit::http::HttpBaseUrl::parse`（亦于 `svrkit::http_client` 重导出）与 `svrkit::http_client::oidc::OidcHttpClient` 仅校验语法卫生，**不等于出站授权，也不单独构成完整 SSRF 防护**；须配合 `OutboundUrlPolicy` 或出口防火墙独立实施 Host/IP/CIDR 白名单。`OidcHttpClient` 仅实现 `oauth2` 5 `AsyncHttpClient`，**绝非 IdP**。
- **IAM 不变量、权限交集与密码哈希边界**：`svrkit::iam` 在构造期强制校验不变量（`EpochMs`、`AccessSessionRecord::try_new`、`Grant::try_new`）；`Scope::Global` 不隐式覆盖 `Scope::Resource`；委托评估严格取交集不提权；`iam-password`（Argon2id `v=19`）禁用隐式 RNG，异步服务须卸载到阻塞舱壁并由上游 CSPRNG 传入 `16..=48` 字节盐。
- **MCP 鉴权、故障脱敏与强一致审计边界**：`svrkit::mcp_gateway` 强制 `Host`/`:authority`、`Origin`、禁 `Cookie`、`64 KiB` 体限（含 chunked）与 `no-store`，支持动态 `BearerAuthPolicy::Verified` 与静态泛型 `McpGatewayLayer::with_verifier`；认证或审计后端故障须返回 `BearerAuthError::ServiceUnavailable`（`503`）或 `BearerAuthError::Internal`（`500`）按 RFC 9457 脱敏；强一致审计归属 `BearerVerifier` 或业务事务层。
- **事务重试与损坏短路**：`DataIntegrityError`（`CorruptFact`）首行短路为 `RetryClass::Permanent`；提交期不确定失败归类 `RetryClass::UnknownOutcome`，严禁盲重试。

---

## 深入阅读

- [架构设计、四级角色 DAG、门禁与生命周期规范](docs/architecture.md)
- [`0.5.0` → `0.6.0` 完整迁移指南](docs/migration/0.5-to-0.6.md)（历史 [`0.4.0` → `0.5.0`](docs/migration/0.4-to-0.5.md)、[`0.3.0` → `0.4.0`](docs/migration/0.3-to-0.4.md)）
- [研发交付计划与验收记录](docs/rd-plan.md)
- [DOP / FCIS 弹性分层与 `3+1` 切片工程指南](docs/dop-fcis-guide.md)
- [`sport` 下游迁移指南](docs/downstream/sport.md)｜[`tproject` 下游迁移指南](docs/downstream/tproject.md)
