# `svrkit` (`0.4.0`)

安全、轻量、可渐进组合的 Rust HTTP 服务端基础套件（Edition 2024，`#![forbid(unsafe_code)]`）。

> **Breaking Version（`0.3.0`）**：`0.3.0` 为破坏性版本，不保留 `0.2` 旧模块名、旧类型名或旧 Feature 别名（如 `ai-client`、`telemetry-tracing`、`host`、`test-support`、`ServerHost`、`AppBuilder`、`HttpStack`）。从 `0.2` 升级请直接对照下方[旧 → 新迁移速查](#02--03-用户迁移速查)。

`svrkit` 采用 **「零协议纯核 + 独立纯 HTTP 协议层 + 框架/传输适配器 + 领域中立扩展 + 组合根宿主」** 分层，工作区包含 **20 个子包**（按 `crates/{base,security,web,storage,ai,ext}/<pkg>` 分组，另根保留门面 `svrkit` 与验证工具 `xtask`）：

- **零 Tokio 纯核边界**：`--no-default-features`（`core` + `config` + 同步 `runtime`）以及 `http`、`auth`、`iam-access`/`iam-identity`/`iam`/`iam-password`、`toml`/`dotenv`、`s3-presign`、`openapi` 子集均零 Tokio、零网络 I/O；
- **协议与框架彻底解耦**：`svrkit::core` 不含 HTTP 状态码、RFC 9457 Problem Details 或 `SQLSTATE`；`svrkit::http` 是纯同步 HTTP 协议层；`svrkit::axum` 负责 Axum 0.8 集成；`svrkit::server` 负责监听、探针自动调度与双阶段优雅停机；`svrkit::testing` 零 `svrkit-server` 依赖；
- **默认最小化**：默认 `default = ["server"]` 仅启用 `server → axum → http + runtime`，不拉入数据库、对象存储、出站客户端、LLM、MCP、OpenAPI、Auth、IAM、遥测或 TLS Provider。

---

## 架构分层

```text
+-----------------------------------------------------------------------------+
|  应用组合根 (Binary main)                                                    |
|  - 显式按需调用 telemetry::try_init_tracing / tls::ensure_rustls_ring_provider |
|  - 装配配置、状态、路由组、探针、持久化与后台监督任务                            |
+-----------------------------------------------------------------------------+
                                      |
                                      v
+-----------------------------------------------------------------------------+
|  根门面 crate: `svrkit` (src/lib.rs 命名空间重导出 + 15 符号 src/prelude.rs)   |
+-----------------------------------------------------------------------------+
| crates/ext/        | `notify` (零 Tokio 通知核; opt `http`) | `workflow` (零 Tokio FSM/审批) |
| (4 个子包，L3)     | `ledger` (零 Tokio 复式账本/Hold) | `payment` (零 Tokio 支付状态机/Port) |
| crates/ai/         | `llm` (零 Axum 多协议流式) | `mcp-gateway` (安全网关)       |
| (2 个子包，L3)     |                                                           |
| crates/web/        | `http` (零 Tokio 协议/SSE) | `axum` (RouterBuilder/health)  |
| (6 个子包，L2)     | `server` (宿主/停机) | `testing` (零 server 内存测试)    |
|                    | `openapi` (3.1 审计/导出) | `http-client` (含 opt `oidc`) |
| crates/storage/    | `postgres` (sqlx 0.8) | `sqlite` (rusqlite WAL)           |
| (3 个子包，L2)     | `object-store` (默认零 Tokio SigV4; opt `backend`)        |
| crates/security/   | `auth` (零 Tokio 认证纯核)                                 |
| (2 个子包，L1)     | `iam` (零 Tokio 纯决策: access/identity/password)          |
| crates/base/       | `core` (L0 协议无关纯核/Secret) | `config` (TOML/${ENV})  |
| (3 个子包，L0常驻)  | `runtime` (同步默认，opt `tokio`)                          |
+-----------------------------------------------------------------------------+
```

完整 20 子包直接依赖 DAG、目录层号偏序、成熟库选型与机械门禁见 [docs/architecture.md](docs/architecture.md)、[Cargo.toml](Cargo.toml) 与 [xtask/src/dag.rs](xtask/src/dag.rs)。

---

## Cargo Feature 选型表

| Feature | 默认启用 | 启用内容与内部包 | 零 Tokio | 适用场景 |
| :--- | :---: | :--- | :---: | :--- |
| `--no-default-features` | — | `core`（含统一 `Secret`/`SecretString`、`EpochMs`）+ `config`（基础）+ `runtime`（仅同步 `EpochClock::now() -> EpochMs`/`CancellationToken`/`ReadinessState`） | 是 | 纯业务域库、CLI、共享契约 |
| `runtime` | 间接 | `svrkit-runtime/tokio`（`Lifecycle`、`ReadinessRegistry`、`TaskSupervisor`、`BlockingExecutor`） | 否 | 后台监督与阻塞计算舱壁 |
| `http` | 间接 | `svrkit-http`（RFC 9457 Problem 投影、`IdempotencyMismatchPolicy`、`WebOrigin`/`__Host-` Cookie、RFC 9110 ETag、RFC 5987 附件头、零 I/O `sse` 协议解码） | 是 | 零 Axum/零 Tokio 纯 HTTP 协议与 SSE 决策 |
| `axum` | 间接 | `http` + `runtime` + `svrkit-axum`（`RouterBuilder`、`HttpDefaults`、`RouteGroup`、`ApiError`、`health_router`、提取器、有界 SSE、零分配快路径安全中间件、`AsyncIdentityAuthenticator`） | 否 | 仅构建 Axum `Router`（无宿主监听） |
| `server` | **是** | `axum` + `svrkit-server`（`Server`、`StartupContext`、`ServerParts`、自动探针首刷/轮询、双阶段优雅停机） | 否 | 标准 HTTP 服务端（`default = ["server"]`） |
| `telemetry` | 否 | `server` + `svrkit-server/telemetry`（`try_init_tracing`，仅日志订阅器，**不含 TLS**） | 否 | 二进制 `main` 显式初始化日志 |
| `rustls-ring` | 否 | `server` + `svrkit-server/rustls-ring`（`ensure_rustls_ring_provider`，**独立于 `telemetry`**） | 否 | 二进制 `main` 显式安装 Ring TLS Provider |
| `auth` | 否 | `svrkit-auth` + 联动 `svrkit-axum?/auth`、`svrkit-testing?/auth`（双提交 CSRF、HMAC 令牌、RFC 9700 刷新吊销） | 单独是 | Web 会话与 CSRF/签名令牌鉴权 |
| `iam-access` | 否 | `svrkit-iam/access`（`Scope` 精确匹配、非提权委托交集、有限期任务执行租约 `execution`、无敏感审计记录 `audit`、OAuth action 上限；组合启用 `axum`/`sqlite`/`postgres` 时对称联动 `svrkit-axum?/iam-access`、`svrkit-sqlite?/iam-access` 与 `svrkit-postgres?/iam-access`，**单独启用不含 `svrkit-auth`/`argon2`**） | 单独是 | 纯授权决策核与任务执行租约 |
| `iam-identity` | 否 | `svrkit-iam/identity`（`(issuer, application, environment)` 三元组 `IdentityBinding`、账户生命周期与外部身份关联状态机 `account`、复用 `svrkit-auth` 会话与撤销水位；组合启用 `axum`/`sqlite`/`postgres` 时对称联动 `svrkit-axum?/iam-identity`、`svrkit-sqlite?/iam-identity` 与 `svrkit-postgres?/iam-identity`，**单独启用不含 `argon2`/`oauth2`**） | 单独是 | 身份绑定、账户生命周期与会话决策 |
| `iam` | 否 | 组合 `iam-access` + `iam-identity`（**不含 `iam-password` 与 `iam-oidc`**） | 单独是 | 标准零 Tokio 纯 IAM 决策套件 |
| `iam-password` | 否 | `svrkit-iam/password`（同步 Argon2id `v=19` PHC 哈希与有界验证、`SecretString`，禁隐式 RNG，**不含 `svrkit-auth`**） | 是 | 显式安全盐密码哈希（异步须卸载至阻塞舱壁） |
| `iam-oidc` | 否 | `iam-identity` + `http-client` + `svrkit-http-client/oidc`（`svrkit::http_client::oidc::OidcHttpClient` 实现 `oauth2` 5 `AsyncHttpClient`，**不含 `server`/`axum`/`db`/`llm`/`iam-password`**） | 否 | 为上游 `openidconnect` / `oauth2` 提供有界出站传输（**绝非 IdP**） |
| `toml` | 否 | `svrkit-config/toml`（`TomlConfigLoader`、AST `${ENV}` 插值） | 是 | Config-first TOML 配置加载 |
| `dotenv` | 否 | `svrkit-config/dotenv`（`load_dotenv`） | 是 | 本地开发加载密钥专用 `.env` |
| `s3-presign` | 否 | `svrkit-object-store`（导出模块名 `svrkit::object_store`）纯同步 SigV4（`GET`/`PUT`/`HEAD`/`DELETE`）、`ObjectKey`/`Sha256Digest`/`ByteRange` | 是 | 仅生成 S3/R2 预签名或请求头签名 |
| `object-store` | 否 | `s3-presign` + `svrkit-object-store/backend`（`ObjectStorage`、Rust 2024 `AsyncObjectStorage`、`LocalFsStorage`、`S3Storage`） | 否 | 本地或 S3 异步对象存储与 Range 读 |
| `http-client` | 否 | `svrkit-http-client`（`HttpBaseUrl`、`JsonTransport`、原生 `OutboundUrlPolicy`、三级超时、`classify_http_status`，**不拉入 `llm`**） | 否 | 出站 S2S 有界 HTTP/JSON 与流式调用 |
| `http-client-router` | 否 | `http-client` + `svrkit-http-client/router`（`JsonTransport::from_router` 驱动真实 `axum::Router`） | 否 | 零端口内存 Axum 路由契约测试 |
| `llm` | 否 | `http-client` + `svrkit-llm`（`LlmClient`、`LlmProvider`、`LlmError`、OpenAI/Gemini 纯编解码与复用 `svrkit-http::sse` 流，零 Axum） | 否 | 多协议流式大模型调用 |
| `openapi` | 否 | `svrkit-openapi` JSON-AST OpenAPI 3.1 审计、安全闭合校验与 Canonical JSON | 是 | OpenAPI 契约治理与防漂移校验 |
| `openapi-export` | 否 | `openapi` + `svrkit-openapi/fs`（`verify_or_export_openapi` 快照文件导出/漂移检查） | 是 | CI / 本地 OpenAPI 快照落盘与比对 |
| `openapi-axum` | 否 | `openapi` + `svrkit-openapi/axum`（`openapi_router` 装配期审计 JSON 路由，不依赖 `server`） | 否 | 挂载经审计的 OpenAPI 3.1 JSON 端点 |
| `openapi-utoipa` | 否 | `openapi` + `svrkit-openapi/utoipa`（`UtoipaMerger` 失败关闭合并） | 是 | `utoipa` 6 文档聚合 |
| `openapi-schemars` | 否 | `openapi` + `svrkit-openapi/schemars`（`schemars` 0.8 → 3.1 归一化） | 是 | `schemars` Schema 生成 |
| `openapi-scalar` | 否 | `openapi-axum` + `svrkit-openapi/scalar`（Scalar UI 文档页与组合路由，不依赖 `server`） | 否 | 挂载交互式 API 参考页 |
| `sqlite` | 否 | `svrkit-sqlite`（1 写 N 读 WAL 池、SHA-256 迁移器、`SqliteIdempotencyStore`、对称 `iam-access`/`iam-identity` `SqliteIamStore`，零 HTTP 依赖） | 否 | 嵌入式或单节点 SQLite 持久化 |
| `postgres` | 否 | `svrkit-postgres`（硬化 `PgPool`、角色/迁移校验、`assert_unnest_bounds!`、`advisory_lock` 幂等、`sqlstate` 与事务重试，零 HTTP 依赖） | 否 | 生产级 PostgreSQL 持久化 |
| `mcp-gateway` | 否 | `axum` + `svrkit-mcp-gateway`（无状态 Streamable HTTP 安全网关、零分配拒绝快路径、`AsyncBearerVerifier`、RFC 9728 元数据、`rmcp::ErrorData` 脱敏映射） | 否 | 无状态 MCP HTTP 接入网关 |
| `ledger` | 否 | `money` + `svrkit-ledger`（复式分录守恒/冲正/Hold-Capture-Release；与 `sqlite`/`postgres` 组合时自动启用 `SqliteLedgerStore`/`PgLedgerStore`） | 单独是 | 零 Tokio 复式记账与余额冻结 |
| `money` | 否 | `svrkit-core/money`（ISO 4217 最小货币单位算术与 100% 守恒分摊） | 是 | 零 Tokio 精确货币计算 |
| `outbox` | 否 | `runtime` + `svrkit-core/outbox` + `svrkit-runtime/outbox` + `svrkit-sqlite?/outbox` + `svrkit-postgres?/outbox`（事务 Outbox 模型、Worker 与 SQL 存储） | 否 | 事务发件箱异步投递 |
| `notify` | 否 | `svrkit-notify`（校验消息、上下文转义模板、飞书/钉钉签名、`ChannelRouter`，复用 `svrkit-http` 出站策略） | 是 | 零 Tokio 多通道通知核心 |
| `notify-http` | 否 | `notify` + `http-client` + `svrkit-notify/http`（`WebhookChannel`、`ImWebhookChannel`、`HttpEmailChannel`） | 否 | Webhook / IM / HTTP 邮件外发 |
| `payment` | 否 | `svrkit-payment`（支付/退款意图状态机、乱序收敛、结算对账、`AsyncPaymentGateway`；与 `sqlite`/`postgres` 组合时自动启用 SQL 适配器） | 单独是 | 渠道中立支付/退款编排与持久化 |
| `workflow` | 否 | `svrkit-workflow`（通用 FSM 与多模式审批引擎；与 `sqlite`/`postgres` 组合时自动启用 SQL 适配器） | 单独是 | 零 Tokio 状态机与审批流编排 |
| `testing` | 否 | `axum` + `svrkit-testing`（`TestContext`、`TestClient`、`CookieJar`、SSE/Problem 断言，**不含 `server`**） | 否 | 仅建议加入 `[dev-dependencies]` |

> **版本迁移提示**：从 `0.3.0` 升级至 `0.4.0` 的破坏性变更与弃用过渡清单见 [docs/migration/0.3-to-0.4.md](docs/migration/0.3-to-0.4.md)。

> **按需隔离提示**：上表各可选 Feature 的独立依赖与零 Tokio 边界均以关闭默认特性（`default-features = false`）为前提；未关闭时会自动启用 `default = ["server"]`。
>
> 根包 [src/prelude.rs](src/prelude.rs) 严格受 `<= 15` 符号预算门禁约束，按激活 Feature 条件导出高频原语，且禁止 glob 重导出；其余能力通过 `svrkit::<module>::*`（见 [src/lib.rs](src/lib.rs)）访问。

---

## 快速上手

在 `Cargo.toml` 中通过本地 `path`（或 Git 来源）引入默认特性（`server`）：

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

`RouterBuilder::new()` 默认启用推荐 `HttpDefaults`（1 MiB 请求体上限、15s `408` 头超时、基础安全头、单 `http.request` Span）与统一 `404`/`405` Problem Details 回退；若需原生 Axum 行为，请用 `RouterBuilder::bare()` 或通过 `with_defaults(...)` / `RouteGroup` 覆盖。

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

### 2. 推荐装配回调（`ctx.readiness` + `health_router` + 自动探针调度）

使用 `Server::run` 回调时，`StartupContext` 已预创建共享停机信号的 `ctx.readiness`。只需注册探针并挂载 `health_router`、返回 `ServerParts::from_router(router)`（或带后台任务的 `ServerParts::new(router, supervisor)`）——**无需手工调用 `refresh_all()` 或 `spawn_refresh()`**，`Server` 会在绑定 `listener` 后、开始接收请求前自动执行可取消的首次刷新，并在有探针注册时自动调度周期刷新。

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
                .merge_stateless(health_router("demo-api", "0.3.0", ctx.readiness.clone()))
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
            .merge_stateless(health_router("demo-api", "0.3.0", ctx.readiness().clone()))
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

`iam` 仅组合 `iam-access` + `iam-identity`（零 Tokio，不含 `iam-password` / `iam-oidc`），全部输入必须来自服务端可信事实与显式 `EpochMs`：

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
    let now = EpochMs(1_760_000_000_000);
    let session = AccessSessionRecord {
        session_id: "sess-1".to_owned(),
        subject_id: "u-42".to_owned(),
        subject_active: true,
        revoked: false,
        issued_at_ms: now.as_ms() - 10_000,
        min_issued_at_ms: None,
        access_expires_at_ms: now.as_ms() + 60_000,
        absolute_expires_at_ms: None,
    };
    let verified = evaluate_identity(
        &IdentityFact {
            session: Some(&session),
            binding: expected,
            principal_kind: PrincipalKind::User,
            source: PrincipalSource::OpaqueSession,
            revocation_watermark: None,
        },
        expected,
        now,
    )
    .expect("verified identity");

    let target = Scope::resource("workspace", "ws-1");
    let grants = [Grant {
        source: GrantSource::Role("editor"),
        scope: target,
        actions: &["item.write"],
        revoked: false,
        validity: ValidityWindow::always(),
    }];
    let evidence = evaluate_access(
        &AccessRequest {
            actor: verified.principal(),
            actor_snapshot: PrincipalSnapshot {
                principal: &verified.principal().id,
                active: true,
                revoked: false,
                grants: &grants,
            },
            target,
            action: "item.write",
            oauth_allowed_actions: None,
            delegation: None,
        },
        now,
    )
    .expect("authorized");
    assert_eq!(evidence.action, "item.write");
}

#[cfg(not(feature = "iam"))]
fn main() {}
```

---

## `0.2` → `0.3` 用户迁移速查

| 类别 | `0.2` 旧接口 / Feature | `0.3` 新接口 / Feature | 变更要点 |
| :--- | :--- | :--- | :--- |
| 默认 Feature | `default = ["http", "host"]` | `default = ["server"]` | `http` 变为零 Tokio 纯协议层；Axum 迁入 `axum`；宿主为 `server` |
| 遥测与 TLS | `telemetry-tracing` + `telemetry`（含 TLS） | `telemetry`（仅 tracing）与 `rustls-ring`（仅 TLS） | 两者彻底解耦，移除 `telemetry-tracing` |
| 适配器 Feature | `storage` / `client` / `ai-client` / `client-router` / `db-sqlite` / `db-postgres` / `mcp` / `test-support` | `object-store` / `http-client` / `llm` / `http-client-router` / `sqlite` / `postgres` / `mcp-gateway` / `testing` | `http-client` 与 `llm` 拆包；`testing` 不再依赖 `server`；新增 `openapi-axum` |
| 路由与默认栈 | `AppBuilder`、`HttpStack`、`ServerModule`、`with_stack` | `RouterBuilder`（`new`/`bare`）、`HttpDefaults`、`RouteModule`、`with_defaults` | `RouterBuilder::new()` 默认启推荐 `HttpDefaults` + `404`/`405` 回退 |
| 服务宿主 | `ServerHost`、`HostContext`、`HostBuild`、`HostError`、`run_build` | `Server`、`StartupContext`、`ServerParts`、`ServerError`、`serve` / `run` | `ctx.readiness` 预分配并由 `Server` 自动首刷与轮询；移除 `with_on_shutdown` |
| 健康路由 | `svrkit::host::health_router` | `svrkit::axum::health::health_router`（亦在 `prelude`） | 归属 Axum 集成层，`svrkit-server` 不依赖 `svrkit-axum` |
| 协议纯核 | `core::{Problem*, status_code, IdempotencyMismatchPolicy, PureOrigin, classify_sqlstate*}` | `http::{Problem*, status_code, IdempotencyMismatchPolicy, WebOrigin, EntityTag}`；`postgres::classify_sqlstate*`；`http_client::classify_http_status` | `core` 保持协议无关，DB 适配器不引入 HTTP 策略 |
| 错误与诊断 | `CorruptFact`、`ErrorChain`、`ApplicationError::with_status_override` | `DataIntegrityError`（`ErrorExposure::CorruptFact`）、`SafeDiagnostic`、`ApiError::with_status` / `with_problem_type` | 移除 `ErrorChain`，日志默认 Fail-Closed |
| 运行时原语 | `CancelToken`、`CpuPool` / `run_cpu` / `CpuControl` | `CancellationToken`、`BlockingExecutor` / `run` / `run_with` / `BlockingContext` | 统一命名，协作取消与 `OwnedSemaphorePermit` 语义不变 |
| 客户端与测试 | `AiClient` / `AiCallError` / `parse_clean_url` / `TestHost` | `LlmClient` / `LlmError` / `HttpBaseUrl::parse` / `TestClient` | `TestContext::readiness()` 共享可控时钟 |

> **重复过渡 API 清理说明**：
> - `TaskSupervisor::spawn` / `spawn_infallible` 已移除，按生命周期改用具名 `spawn_critical` / `spawn_one_shot` / `spawn_periodic`（`spawn_one_shot` 一次性成功不触发 `early_exit`，原 infallible 任务须返回 `Ok(())`）。
> - `TypedId::parse_trimmed` 已移除，统一使用 `TypedId::parse`（仍自动 trim）。
> - 旧 `http::request::IdempotencyKey` 策略提取别名已移除，请求策略提取统一使用 `axum::request::ExtractedIdempotencyKey`；核心 `core::IdempotencyKey` 是值类型，二者不同。
> - PostgreSQL 批处理不再保留 `BatchIdempotencyRequest` / `BatchIdempotencyReceipt`，批量接口直接使用 `IdempotencyRequest` / `NewIdempotencyReceipt` 切片；SQLSTATE 分类规范入口为 `postgres::classify_sqlstate*`。

---

## 示例与验证命令

### 内置示例

仓库提供三个示例（见 [examples/minimal/main.rs](examples/minimal/main.rs)、[examples/modular-fcis-api/main.rs](examples/modular-fcis-api/main.rs)、[examples/streaming-sse/main.rs](examples/streaming-sse/main.rs)）：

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
# 一键运行架构不变量、依赖树隔离、fmt、clippy 与独立 Feature 矩阵（见 xtask/src/main.rs）
cargo run --locked -p xtask -- verify

# 单独校验 --no-default-features 零 Tokio、纯 http 与 IAM / OIDC 依赖边界
cargo tree -p svrkit --no-default-features -e normal
cargo tree -p svrkit --no-default-features --features http -e normal
cargo tree -p svrkit --no-default-features --features iam -e normal
cargo tree -p svrkit --no-default-features --features iam-oidc -e normal
cargo tree -p svrkit -e normal

# IAM 契约与 OIDC 传输专项测试
cargo test -p svrkit --test iam_contracts --all-features
cargo test -p svrkit-iam --no-default-features --features access,identity,password
cargo test -p svrkit-http-client --no-default-features --features oidc

# README 文档测试与 rustdoc 零警告校验
cargo test -p svrkit --doc --all-features
cargo test -p svrkit --doc --no-default-features --features server,testing
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace --all-features --locked
```

### 条件 PostgreSQL 真实实例测试（一次性库纪律）

[crates/storage/postgres/tests/postgres.rs](crates/storage/postgres/tests/postgres.rs) 中的 6 个集成测试（含硬化连接池、角色/迁移校验、幂等、事务重试及 IAM 账户/会话/RFC 9700 刷新轮换/授权审计落库）默认标记 `#[ignore = "requires SVRKIT_TEST_PG_URL"]`。测试会创建并清理临时 schema 与角色，**必须仅指向专门的一次性测试数据库，严禁指向共享或生产库**：

```bash
SVRKIT_TEST_PG_URL="postgres://postgres:postgres@127.0.0.1:5432/svrkit_disposable_test" \
  cargo test --locked -p svrkit-postgres --all-features --test postgres -- --ignored
```

未设置 `SVRKIT_TEST_PG_URL` 时，`xtask verify` 会显式报告 `skipped (SVRKIT_TEST_PG_URL unset)`。

---

## 系统真实保证与安全边界

- **进程全局单例不静默抢占**：库代码从不隐式安装全局 `tracing` subscriber 或全局 `rustls::crypto::CryptoProvider`。仅在二进制 `fn main` 显式调用 `svrkit::server::telemetry::try_init_tracing`（`telemetry`）与 `svrkit::server::tls::ensure_rustls_ring_provider`（`rustls-ring`）。
- **出站 URL 与 OIDC 传输边界**：`svrkit::http_client::HttpBaseUrl::parse` 与 `svrkit::http_client::oidc::OidcHttpClient` 仅校验基础 URL 语法卫生（`OidcHttpClient` 强制 `https://`、禁 userinfo/fragment、禁重定向/代理/自动重试、默认 `1s` 连接/`2s` 总超时/逐块 `64 KiB` 上限并实现 `oauth2` 5 `AsyncHttpClient` 供上游 `openidconnect` 使用，**绝非 IdP**），**不等于出站授权，也不单独构成完整 SSRF 防护**；业务侧须通过 `OidcHttpClient::with_outbound_policy` 或出口防火墙独立实施 Host/IP/CIDR 白名单。
- **IAM 事实加载、授权交集与密码哈希边界**：`svrkit::iam` 仅基于服务端权威加载的用户事实与产品资格做纯决策（`Principal` 刻意禁反序列化，严禁直接从客户端入参构造）；`Scope::Global` 与 `Scope::Resource` 严格精确匹配互不隐式覆盖；`PrincipalSource::OAuthToken` 必须满足显式 `oauth_allowed_actions` 上限；受托评估 `DelegationFact` 须携带委托人权威重新加载的 `delegator_snapshot` 且严格取交集不提权；`iam-password`（Argon2id `v=19`）为同步 CPU/内存密集计算，异步服务**必须**卸载到阻塞舱壁（如 `BlockingExecutor` / `spawn_blocking`）并由上游 CSPRNG 传入 `16..=48` 字节显式安全盐。
- **MCP 鉴权、故障脱敏与强一致审计边界**：`svrkit::mcp_gateway` 仅实施无状态 Streamable HTTP 传输防线（`Host`/`:authority`、`Origin`、禁 `Cookie`、`64 KiB` 含 chunked 体限、`no-store`）；绝不以 `Authorization: Bearer` 存在性代替鉴权，必须提供 `BearerAuthPolicy::Verified(Arc<dyn BearerVerifier>)` 或显式 `BearerAuthPolicy::DelegatedToUpstream`。认证后端或强一致审计库故障须返回 `BearerAuthError::ServiceUnavailable`（`503`）或 `BearerAuthError::Internal`（`500`），网关按 RFC 9457 `5xx` Fail-Closed 脱敏且强制 `no-store`、不下发挑战；`SecurityAuditSink` 仅用于观测性事件记录，**强一致持久化安全审计不归 sink**，归属外部 `BearerVerifier` 或应用事务层。
- **事务重试与损坏短路**：`svrkit-sqlite` 提供失败关闭的重试分类（`classify_rusqlite_error*` / `classify_sqlite_error_chain*`）而非内置自动重试；`svrkit-postgres` 的事务重试辅助（`retry_read_only_tx` / `retry_idempotent_tx`）仅允许对只读或显式可重放事务的 `RetryClass::Transient` 重试。两者均将 `DataIntegrityError`（`CorruptFact`）首行短路为 `RetryClass::Permanent`，提交期未知失败归类 `RetryClass::UnknownOutcome` 严禁盲重试。

---

## 深入阅读

- [架构设计、实际 DAG、门禁与生命周期规范](docs/architecture.md)
- [研发交付计划（`0.3` 本仓验收记录与 `0.2` 历史归档）](docs/rd-plan.md)
- [DOP / FCIS 弹性分层与 `3+1` 切片工程指南](docs/dop-fcis-guide.md)
- [`sport` 服务端迁移指南](docs/migration/sport.md)｜[`tproject` 服务端迁移指南](docs/migration/tproject.md)
