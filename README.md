# `svrkit`

安全、轻量、可渐进组合的 Rust HTTP 服务端基础套件（Edition 2024，`#![forbid(unsafe_code)]`）。

`svrkit` 采用 **「小型稳定纯核 + 按协议独立纯决策 + 可选适配器 + 应用组合根」** 架构：

- 关闭默认特性（`--no-default-features`）零 Tokio / 零网络 I/O，可直接在纯业务逻辑或工具库中复用；
- 默认特性（`http` + `host`）仅包含 Axum 0.8 HTTP 管线与优雅停机宿主，不拉入数据库、S3、AI 客户端或 MCP 依赖；
- 所有跨项目差异（Problem URN 前缀、legacy 镜像、幂等冲突码、鉴权与安全头）均通过数据化策略值配置，不绑死业务模型。

---

## 架构分层

```text
+-------------------------------------------------------------------------+
|  应用组合根 (Binary main)                                                |
|  - 显式调用 try_init_tracing / ensure_rustls_ring_provider              |
|  - 装配配置、状态、路由组、数据库与后台任务                                |
+-------------------------------------------------------------------------+
                                   |
                                   v
+-------------------------------------------------------------------------+
|  根门面 crate: `svrkit` (Feature 聚合重导出 + 精简 `svrkit::prelude`)     |
+-------------------------------------------------------------------------+
| L4 测试宿主      | `svrkit-testing` (TestContext / TestHost / SSE / CSRF)|
| L3 运行宿主      | `svrkit-host`    (ServerHost 双阶段排空 / /health/*)  |
| L2 HTTP 核心     | `svrkit-http`    (protocol / routing / sse / security)|
| L2 可选适配器    | `svrkit-client` | `svrkit-storage` | `svrkit-openapi` |
|  (均不依赖 host) | `svrkit-db-sqlite` | `svrkit-db-postgres` | `svrkit-mcp`
| L1 配置与运行时  | `svrkit-config` (TOML/AST插值/Secret)                 |
|                  | `svrkit-runtime`(同步 clock/cancel; `tokio` 启异步)   |
| L0 零 I/O 纯核   | `svrkit-core` (Error/Problem/分页/幂等/重试/crypto)    |
|                  | `svrkit-auth` (CSRF / SignedToken / RFC 9700 会话)    |
+-------------------------------------------------------------------------+
```

---

## Cargo Feature 选型表

| Feature | 默认启用 | 启用内容与直接拉入的内部包 | 适用场景 |
| :--- | :---: | :--- | :--- |
| `--no-default-features` | — | `svrkit-core` + `svrkit-config`（精简）+ `svrkit-runtime`（仅同步 `clock`/`cancel`/`readiness` 纯状态），**零 Tokio** | 纯业务库、CLI 工具、共享契约层 |
| `runtime` | 间接 | `svrkit-runtime/tokio`（`Lifecycle`、`TaskSupervisor`、`ReadinessRegistry`、`CpuPool`/`run_cpu`） | 异步后台任务与阻塞计算舱壁 |
| `http` | 是 | `runtime` + `svrkit-http`（`AppBuilder`、`RouteGroup`、`HttpStack`、`ParsedJson`、RFC 9110 条件请求、有界 SSE、安全中间件） | 仅构建 Axum `Router`（无宿主监听） |
| `host` | 是 | `http` + `svrkit-host`（`ServerHost`、`HostContext`、`HostBuild`、`/health/live` & `/health/ready`） | 标准 HTTP 微服务（默认 `default = ["http", "host"]`） |
| `telemetry-tracing` | 否 | `host` + `svrkit-host/telemetry-tracing`（`try_init_tracing`，按 `RuntimeEnv` 切换开发紧凑 / 生产 JSON） | 二进制组合根显式初始化日志 |
| `rustls-ring` | 否 | `host` + `svrkit-host/rustls-ring`（幂等 `ensure_rustls_ring_provider`） | 二进制组合根显式安装 Ring TLS Provider |
| `telemetry` | 否 | `telemetry-tracing` + `rustls-ring` | 二进制组合根一站式显式遥测与 TLS 辅助 |
| `toml` | 否 | `svrkit-config/toml`（`TomlConfigLoader`、AST `${ENV}` 插值） | Config-first TOML 配置加载 |
| `dotenv` | 否 | `svrkit-config/dotenv`（`load_dotenv`） | 本地开发加载密钥专用 `.env` |
| `auth` | 否 | `svrkit-auth` + 联动开启 `svrkit-http?/auth`、`svrkit-testing?/auth` | CSRF 双提交、HMAC 签名令牌、RFC 9700 刷新重放吊销 |
| `s3-presign` | 否 | `svrkit-storage` 纯同步 SigV4（`GET`/`PUT`/`HEAD`/`DELETE`、零 Tokio） | 仅生成 S3/R2 预签名或请求头签名 |
| `storage` | 否 | `s3-presign` + `svrkit-storage/backend`（`LocalFsStorage` / `S3Storage` + 读写舱壁） | 本地或 S3 对象存储读写与范围读 |
| `client` | 否 | `svrkit-client`（`JsonTransport`、OpenAI/Gemini 协议纯核与流式客户端） | 出站 S2S JSON 与流式 AI 调用 |
| `ai-client` | 否 | `client` 兼容别名（保留 `0.2` `AiClient` 路径） | 向后兼容 `0.2` AI 客户端 |
| `client-router` | 否 | `client` + `svrkit-client/router`（`JsonTransport::from_router`） | 零端口内存路由替身测试 |
| `openapi` | 否 | `svrkit-openapi` 零框架 JSON-AST 3.1 审计、安全闭合校验与 Canonical JSON | OpenAPI 契约治理与防漂移校验 |
| `openapi-utoipa` | 否 | `openapi` + `svrkit-openapi/utoipa`（`UtoipaMerger` 去重合并） | `utoipa` 文档聚合 |
| `openapi-schemars` | 否 | `openapi` + `svrkit-openapi/schemars`（`schemars` 3.1 归一化） | `schemars` 文档生成 |
| `openapi-scalar` | 否 | `openapi` + `svrkit-openapi/scalar`（Scalar UI 路由，不依赖 `host`） | 挂载交互式 API 文档页 |
| `db-sqlite` | 否 | `svrkit-db-sqlite`（1 写 N 读 WAL 池、SHA-256 迁移器、事务幂等） | 嵌入式或单节点 SQLite 服务端 |
| `db-postgres` | 否 | `svrkit-db-postgres`（硬化 `PgPool`、角色/迁移校验、`assert_unnest_bounds!`、`advisory_lock` 幂等、Fail-Closed 事务重试） | 生产级 PostgreSQL 服务端 |
| `mcp` | 否 | `http` + `svrkit-mcp`（Streamable HTTP 安全网关、RFC 9728 元数据、`rmcp::ErrorData` 脱敏映射） | 无状态 MCP HTTP 接入层 |
| `test-support` | 否 | `http` + `host` + `svrkit-testing`（`TestContext`、`TestHost`、`CookieJar`、SSE/Problem 断言） | 仅建议加入 `[dev-dependencies]` |

> 常用高频类型已通过精简 `svrkit::prelude::*` 导出，并严格随 Cargo Feature 门控，不污染 `--no-default-features` 的零 Tokio 边界。

---

## 最小可编译快启

当前仓库为尚未发布至 crates.io 的开发版本，在 `Cargo.toml` 中通过本地 `path`（或 Git 仓库来源）引入默认特性（`http` + `host`）：

```toml
[dependencies]
axum = "0.8"
serde_json = "1"
svrkit = { path = "../svrkit" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

最小服务入口（含 `/health/live`、由 `ReadinessRegistry` + `TaskSupervisor` 定期刷新的 `/health/ready`、单 Span 观测、RFC 9457 错误策略与优雅停机）：

```rust,no_run
use std::net::SocketAddr;
use std::time::Duration;

use axum::Json;
use axum::routing::get;
use serde_json::json;
use svrkit::prelude::*;

#[tokio::main]
async fn main() -> Result<(), HostError<String>> {
    let addr: SocketAddr = "127.0.0.1:8080".parse().expect("valid bind addr");

    ServerHost::new(addr)
        .run_build(|ctx: HostContext| async move {
            let readiness = ReadinessRegistry::new(ctx.shutdown.clone());
            readiness
                .register_critical("self", Duration::from_secs(1), || async {
                    Ok::<(), &'static str>(())
                })
                .map_err(|err| err.to_string())?;
            let _ = readiness.refresh_all().await;

            let mut supervisor = TaskSupervisor::<String>::new();
            readiness.spawn_refresh(&mut supervisor);

            let router = AppBuilder::new()
                .route("/hello", get(|| async { Json(json!({ "ok": true })) }))
                .merge_stateless(health_router("demo-api", "0.2.0", readiness))
                .with_problem_policy(ProblemPolicy::new("urn:demo:problem:"))
                .with_stack(HttpStack::default())
                .with_observation(ObservationConfig::new())
                .build();

            Ok(HostBuild::new(router, supervisor))
        })
        .await
}
```

### 零端口内存集成测试（`test-support`）

在 `[dev-dependencies]` 开启 `test-support`（实际测试文件中使用 `#[tokio::test]`），通过 `TestContext` 同步推进应用业务时钟与观测时钟：

```rust
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use serde_json::{Value, json};
use svrkit::prelude::*;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let ctx = TestContext::new(1_760_000_000_000);
    let host = ctx.build_app(|ctx, app| {
        let clock = ctx.clock().clone();
        let app = app
            .with_problem_policy(ProblemPolicy::new("urn:demo:problem:"))
            .route(
                "/now",
                get(|State(clock): State<EpochClock>| async move {
                    Json(json!({ "now_ms": clock.now_millis() }))
                }),
            );
        (clock, app)
    });

    let ok = host.get("/now").send().await;
    ok.assert_status(StatusCode::OK);
    assert_eq!(
        ok.json::<Value>().expect("valid json")["now_ms"],
        1_760_000_000_000_i64
    );

    ctx.advance_clock(Duration::from_secs(10));
    let later = host.get("/now").send().await;
    assert_eq!(
        later.json::<Value>().expect("valid json")["now_ms"],
        1_760_000_010_000_i64
    );

    let missing = host.get("/missing").send().await;
    missing.assert_problem(StatusCode::NOT_FOUND, "ROUTE_NOT_FOUND");
}
```

---

## 示例与常用命令

### 运行与测试内置示例

```bash
# 1. 最小服务（TOML 配置 + 健康探针 + 优雅停机）
cargo run --example minimal --features host,toml

# 2. 模块化 FCIS API（model + commands + queries + SQLite WAL + 幂等/If-Match）
cargo run --example modular-fcis-api --features host,db-sqlite

# 3. 流式 SSE（有界背压 + 客户端断连 CancelToken + CpuPool 舱壁）
cargo run --example streaming-sse --features host

# 运行示例内置测试（测试额外开启 test-support）
cargo test --example minimal --features host,toml,test-support
cargo test --example modular-fcis-api --features host,db-sqlite,test-support
cargo test --example streaming-sse --features host,test-support
```

### 工作区测试与架构门禁

```bash
# 一键架构不变量门禁（SK-AR-01/02/07/08 + 依赖隔离 + fmt + clippy + 测试矩阵）
cargo run -p xtask -- verify

# 验证 --no-default-features 零 Tokio 隔离
cargo test -p svrkit --no-default-features
cargo tree -p svrkit --no-default-features -e normal

# 验证默认特性不拉入 DB / Client / Storage / MCP / Auth
cargo tree -p svrkit -e normal

# 全特性测试（含 doc tests 与集成/契约测试）
cargo test --workspace --all-features
cargo test --doc --workspace --all-features
```

### 条件 PostgreSQL 真实实例集成测试

`svrkit-db-postgres` 的真实数据库集成测试默认标记 `#[ignore = "requires SVRKIT_TEST_PG_URL"]`，**必须仅指向专门的一次性测试数据库**（测试会创建并清理临时 schema 与角色，切勿指向共享或生产库）：

```bash
SVRKIT_TEST_PG_URL="postgres://postgres:postgres@127.0.0.1:5432/svrkit_disposable_test" \
  cargo test -p svrkit-db-postgres --test postgres -- --ignored
```

未设置 `SVRKIT_TEST_PG_URL` 时，这些测试保持 ignored 状态，验收记录应显式标注 `skipped (SVRKIT_TEST_PG_URL unset)`。

---

## 安全边界速览

- **进程全局单例不静默抢占**：库代码从不隐式安装全局 `tracing` subscriber 或全局 `rustls::crypto::CryptoProvider`，请仅在二进制 `fn main` 显式调用 `try_init_tracing` / `ensure_rustls_ring_provider`。
- **MCP 鉴权边界**：`svrkit-mcp` 网关只负责传输层防线（`Host`/`:authority`、`Origin`、禁 `Cookie`、`64 KiB` 体限、`no-store`）与鉴权调度；真实 Bearer 鉴权与业务授权必须由注入的 `BearerVerifier`（`BearerAuthPolicy::Verified`）或应用上层认证层（`BearerAuthPolicy::DelegatedToUpstream`）完成，绝不以请求头存在性代替鉴权。
- **出站 URL 校验边界**：`svrkit-client::parse_clean_url` 仅做基础 URL 语法卫生校验（严格 `http`/`https`、非空 Host、禁账密/Query/Fragment），**不等于出站授权**，也不能单独构成完整 SSRF 防护；必须另行实施 Host/IP/出口白名单策略。

---

## 深入阅读

- [架构设计、依赖 DAG 与安全不变量](docs/architecture.md)
- [DOP / FCIS 弹性分层与 `3+1` 切片工程指南](docs/dop-fcis-guide.md)
- [`sport` 服务端渐进迁移指南](docs/migration/sport.md)
- [`tproject` 服务端渐进迁移指南](docs/migration/tproject.md)
