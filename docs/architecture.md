# `svrkit` 架构设计规范

本文档描述 `svrkit` 工作区的实际直接依赖图、架构不变量（`SK-AR-01..08`）、机制与策略边界、请求与停机全链路生命周期、超时/取消与资源所有权语义，以及安全默认与兼容性约束。

---

## 1. Workspace 拓扑与实际直接依赖 DAG

约定：**`A → B`** 表示 crate `A` 在 `[dependencies]`（normal 依赖）中**实际直接依赖**工作区 crate `B`；标注 `(opt: <feature>)` 表示仅在对应 Feature 启用时拉入。

```text
# L0 / L1 基础层（--no-default-features 零 Tokio）
svrkit-core                                    (无工作区依赖；纯 Rust 密码/编码/错误处理)
svrkit-config                                  (无工作区依赖；dotenv / toml 可选)
svrkit-runtime                                 (无工作区依赖；tokio 特性启用异步能力)
svrkit-auth        → svrkit-core               (零 Tokio / 零 I/O 纯认证决策核)

# L2 / L3 / L4 HTTP 与运行宿主层
svrkit-http        → svrkit-core, svrkit-runtime[tokio], svrkit-auth (opt: auth)
svrkit-host        → svrkit-core, svrkit-config, svrkit-runtime[tokio], svrkit-http
svrkit-testing     → svrkit-core, svrkit-runtime[tokio], svrkit-http, svrkit-host

# L2 独立可选适配器（均不依赖 svrkit-host）
svrkit-client      → svrkit-config, svrkit-runtime[tokio]        (opt: router → axum/tower)
svrkit-storage     → svrkit-core, svrkit-runtime[tokio] (opt: backend)
svrkit-openapi     → svrkit-core                                 (opt: utoipa/schemars/scalar)
svrkit-db-sqlite   → svrkit-core, svrkit-runtime[tokio]
svrkit-db-postgres → svrkit-core, svrkit-runtime[tokio]
svrkit-mcp         → svrkit-core, svrkit-http

# 根门面（仅聚合工作区子包，无外部 normal 依赖）
svrkit             → svrkit-core, svrkit-config, svrkit-runtime (default-features = false)
                   + 按 Feature 可选聚合: auth / http / host / testing / client /
                     storage / openapi / db-sqlite / db-postgres / mcp
```

### 关键依赖隔离事实

1. **零 Tokio 同步子集**：`svrkit-core`、`svrkit-auth`、`svrkit-config`、`svrkit-runtime --no-default-features`、`svrkit-storage --no-default-features`、`svrkit-openapi --no-default-features` 与 `svrkit --no-default-features` 的 normal 依赖树均不包含 `tokio`、`axum`、`tower`、`reqwest`、`rusqlite`、`sqlx`、`rmcp`。
2. **适配器与宿主解耦**：`svrkit-client`、`svrkit-storage`、`svrkit-openapi`、`svrkit-db-sqlite`、`svrkit-db-postgres`、`svrkit-mcp` 均不依赖 `svrkit-host`，可按需独立嵌入非标准宿主或 Worker 进程。
3. **`svrkit-http` 对 `svrkit-auth` 严格非默认门控**：仅当显式启用 `auth` 特性时，`svrkit-http` 才引入 `svrkit-auth` 并暴露 Double-Submit CSRF 守卫中间件。
4. **Rust 孤儿规则约束**：严禁在适配器 crate 内为第三方类型直接实现 `svrkit-core` 的 Trait（例如 `svrkit-db-postgres` 不直接为 `sqlx::Error` 实现 `ClassifyRetry`）。统一通过**显式纯映射函数**（如 `classify_sqlx_error`、`classify_rusqlite_error`、`map_application_error_to_jsonrpc`）或**本地 Newtype**（如 `ApiError`、`PgSqlxError`、`PgError`）桥接。

---

## 2. 架构不变量（`SK-AR-01` .. `SK-AR-08`）

| 编号 | 规则定义 | 门禁类型 | 实际验证方式 |
| :--- | :--- | :--- | :--- |
| **`SK-AR-01`** | **单向无环 Workspace DAG**：严格遵守允许边白名单；所有可选适配器与底层包禁止依赖 `svrkit-host`；根门面 `svrkit` 仅聚合工作区子包，且 `default` 不启用 `auth`/`client`/`storage`/`db-*`/`mcp`。 | 机械门禁 | `xtask verify` 解析 `cargo metadata --no-deps`（`xtask/src/dag.rs`） |
| **`SK-AR-02`** | **纯核零副作用**：`crates/{core,auth}/src/**`、`crates/http/src/protocol/**` 及所有 `**/pure.rs`、`**/model.rs` 生产源码禁止引用 `tokio`/`axum`/`tower`/`tower_http`/`reqwest`/`rusqlite`/`sqlx`/`rmcp`、`std::{fs,net,env}`、`SystemTime::now`/`Instant::now`。 | 机械门禁 | `xtask verify` 的 `Cargo.toml` 审计 + `syn` AST 扫描（`xtask/src/audit.rs`） |
| **`SK-AR-03`** | **数据策略优于 `dyn Trait`**：跨项目策略差异建模为值类型（`ProblemPolicy`、`IdempotencyPolicy`、`CsrfPolicy`、`OpenApiAuditPolicy`、`PgSessionConfig`）+ 纯函数；仅在真实外部 I/O 或多后端边界使用 `trait`（如 `ObjectStorage`、`ObservationHook`、`BearerVerifier`）。 | 人工评审 | 公共 API 评审 |
| **`SK-AR-04`** | **Parse, Don't Validate**：边界输入在入口即解析为不可构造非法状态的强类型值（`TypedId`、`IdempotencyKey`、`IdempotencyScope`、`PureOrigin`、`CleanUrl`、`ObjectKey`、`QualifiedTable`、`ParsedJson<Raw, Domain>`）。 | 机械门禁 + 人工评审 | 边界单测 + API 评审 |
| **`SK-AR-05`** | **薄命令式外壳**：HTTP Handler、中间件与 DB 适配器仅编排「加载事实 → 纯决策 → 落副作用」；严禁持有数据库连接或 SQLite 写锁期间 `.await` `run_cpu` 或出站网络 I/O。 | 人工评审 + 集成测试 | 代码评审 + 并发阻塞测试 |
| **`SK-AR-06`** | **Fail-Closed 与损坏短路**：`size_of::<ApplicationError>() == size_of::<usize>()` 且 `size_of::<Result<(), ApplicationError>>() == size_of::<usize>()`；持久化不变量破坏统一报 `CorruptFact`，重试分类首行短路为 `RetryClass::Permanent`，对外映射为脱敏 `500 corrupt_fact`。 | 机械门禁 | 编译期 `const _: () = { assert!(...); }` + 单测 |
| **`SK-AR-07`** | **库源码领域中立**：`src/**` 与 `crates/**/src/**` 生产源码（跳过 `#[cfg(test)]` 与文档注释）禁止出现下游产品名、业务表名或专属角色枚举；文档与兼容性测试目录不受此限。 | 机械门禁 | `xtask verify` 的 `syn` AST 标识符与字面量扫描 |
| **`SK-AR-08`** | **零 Unsafe 与严苛静态门禁**：全工作区 `#![forbid(unsafe_code)]`，工作区 Clippy `deny` `unsafe_code`、`allow_attributes`、`unwrap_used`、`print_stdout`、`print_stderr`、`dbg_macro`、`todo`、`unimplemented`（测试豁免集中于 `clippy.toml`）。 | 机械门禁 | `cargo clippy --workspace --all-targets --all-features -- -D warnings` |

---

## 3. 机制与策略边界（Mechanism vs Policy）

| 维度 | 框架机制（Mechanism，由 `svrkit` 固定语义） | 项目策略（Policy，由应用以值类型注入） |
| :--- | :--- | :--- |
| **错误与 Problem Details** | RFC 9457 JSON 编码、指针大小 `ApplicationError`、未知 `5xx` 默认 Fail-Closed 脱敏、`CorruptFact` 短路、`SafeDiagnostic` 静态回退 | `ProblemPolicy`（`urn_prefix`、`include_request_id`、`include_legacy_error_mirror`、`fallback_5xx_title`、`with_aliases(&'static [ProblemAlias])` 脱敏后公开码投影）、单错误 `type` 覆盖（4xx）、`DiagnosticRedactor` |
| **幂等控制** | SHA-256 载荷摘要、重放/冲突/损坏状态机、事务内原子锁与读写外壳 | `IdempotencyPolicy`（必填/可选、最大长度 `128`/`160`、字符集）、`IdempotencyMismatchPolicy`（`Rejected422` vs `Conflict409`）、存储表与业务负载形态 |
| **HTTP 协议与安全** | RFC 9110 强/弱 ETag 与 `304`/`412`、`405 + Allow`、RFC 5987 附件头、双提交 CSRF 常量时间验签、RFC 9700 刷新重放吊销状态机、有界 SSE 背压 | `Origin`/`Host`/CORS 白名单、Cookie 名称与属性、`RouteGroup` 体限/超时/并发预算、`SecurityHeadersConfig`（含可选 HSTS/CSP）、是否对越权隐藏为 `404` |
| **OpenAPI 契约审计** | OpenAPI 3.1 结构、本地 `$ref` 与孤儿 Schema、路径参数对称性、安全继承/覆盖/`[]`/`{}` 语义解析、Canonical JSON | `OpenApiAuditPolicy`（如 kebab-case 开关）、`public_paths` 白名单、快照文件路径 |
| **进程全局单例** | 提供显式、幂等初始化函数，且不隐式抢占 | **仅应用二进制 `main`** 决定是否安装全局 `tracing` subscriber 与全局 `rustls::crypto::CryptoProvider` |

---

## 4. 全链路 Lifecycle

### 4.1 HTTP 请求洋葱层顺序（`AppBuilder::build_with_state`）

从**最外层**（先收到请求、后离开响应）到**最内层**（贴近 Handler）：

```text
客户端请求
  │
  ▼  1. ObservationConfig（外层唯一 `http.request` Span、x-correlation-id / x-request-id、
  │     CURRENT_OBSERVED_CONTEXT & ProblemPolicy 作用域、ObservationHook / HttpMetricsCollector）
  ▼  2. SecurityHeadersLayer（nosniff / X-Frame-Options / Referrer-Policy / 可选 HSTS 等）
  ▼  3. CorsLayer（来自 HttpStack）
  ▼  4. RateLimitLayer（有界 Keyed Token-Bucket，超限返 429 + Retry-After）
  ▼  5. with_problem_fallbacks（404 ROUTE_NOT_FOUND / 405 METHOD_NOT_ALLOWED + Allow）
  ▼  6. 全局 IdempotencyPolicyLayer（可被 RouteGroup 覆盖）
  ▼  7. RouteGroup 隔离层（仅作用于所属组）：
  │       请求头超时 (408)
  │         → 响应体全生命周期 ConcurrencyBudget (503)
  │         → 请求体上限 (413)
  │         → 组级 IdempotencyPolicyLayer
  │         → 组级自定义 `.layer(...)`（如 OriginGuard / CsrfOriginGuard / McpGateway）
  ▼  8. 提取器边界：Json / Query / Path (400/413/415)、ParsedJson (域校验失败 422)、
  │     IfMatchVersion (缺失 428 / 不匹配 412)、IdempotencyKey (先去首尾 HTTP OWS，缺必填 400 IDEMPOTENCY_KEY_REQUIRED，重复头 400 DUPLICATE_IDEMPOTENCY_KEY)
  ▼  9. 业务外壳：加载事实 → 纯核决策 → 落库/副作用
  ▼ 10. 统一响应：ApiError (RFC 9457 + 脱敏后 ProblemAlias 映射) / ReplyWithEtag / conditional_immutable_response / conditional_cookie_response / 有界 SSE
  │
响应返回（携带 x-correlation-id，无重复 http.request Span）
```

> 说明：`AppBuilder` 自动协调 `HttpStack::trace` 与 `ObservationConfig`，保证整条链路至多产生 **1 个** `http.request` Span，避免双层 `TraceLayer` 重复记录。

### 4.2 服务宿主双阶段停机生命周期（`ServerHost::serve_build_with_shutdown`）

```text
收到 OS 信号 (SIGTERM/SIGINT) 或 TaskSupervisor::early_exit（关键任务提前退出/panic）
  │
  ├─▶ 阶段 0：立即调用 `lifecycle.begin_shutdown()`
  │          └─ ReadinessMonitor / ReadinessRegistry 立即切换为未就绪，`/health/ready` 返 503
  │
  ├─▶ 阶段 1（`drain_timeout` 预算内，默认 30s）：
  │          ├─ 并发触发 `before_drain` 钩子（先宿主级、后 HostBuild 级，顺序执行且最多一次）
  │          │  └─ 用于关闭活跃 SSE Hub / 长连接，防止 HTTP 排空死锁
  │          └─ 同时等待 Axum 优雅排空在途 HTTP 连接（超时返 `ServeError::DrainTimeout`）
  │
  └─▶ 阶段 2（`cleanup_timeout` 预算内，默认等于 `drain_timeout`）：
             ├─ 先按序执行 `after_drain`（含兼容别名 `with_on_shutdown`）钩子
             ├─ 再执行 `supervisor.join_all()` 等待后台任务收尾
             └─ 若超时则调用 `supervisor.abort_all()` 并返回 `HostError::CleanupTimeout`
```

总最坏停机上界显式可控：`drain_timeout + cleanup_timeout`。

---

## 5. 超时、取消与背压语义

| 机制 | 实际覆盖范围 | 取消 / 超时行为 |
| :--- | :--- | :--- |
| **`HttpStack` / `RouteGroup` `request_timeout`** | **仅覆盖请求进入至响应头返回**（`next.run(req)`） | 超时返 `408 REQUEST_TIMEOUT` Problem JSON；**不覆盖**流式响应头发出后的 body 传输（长连接/SSE 组应设为 `None`） |
| **`RouteGroup` `ConcurrencyBudget`** | **覆盖整个响应体生命周期**（直至 body EOF、错误或 Drop） | 满载立拒或等待 `acquire_timeout` 后返 `503`，保护 SSE/大下载不超额占槽 |
| **有界 SSE（`SseConfig`）** | 响应头发出后的事件流 | 显式 `capacity` + 三选一背压策略（`Block` / `DropNewest` / `DisconnectSlowSubscriber`）；`spawn_sse_response` 断连立即触发 `CancelToken`；`spawn_sequenced_sse_response` 订阅者断连**不误杀**后台 `SequencedSseHub` 生产者；心跳/空闲超时支持 `SseClock::Tokio` 或确定性 `ManualSseClock`；自动设 `Cache-Control: no-store` 与 `x-accel-buffering: no` |
| **CPU 舱壁（`CpuPool` / `run_cpu`）** | 有界 `Semaphore` 排队 + `spawn_blocking` 执行 | **取消是协作式通知，不强杀 OS 线程**：Future 被 Drop、触发 `CancelToken` 或超过 `deadline` 时，`CancelOnDrop` 立即置位，由闭包定期调用 `CpuControl::checkpoint()` 主动退出；**`OwnedSemaphorePermit` 被 move 入 `spawn_blocking` 闭包**，直到闭包真正返回或 panic 展开才释放，防止线程池超发；自动传播调用方 `tracing::Dispatch` 与 `Span` |
| **出站流式客户端（`JsonTransport`）** | `get` / `post_json` / `post_json_stream` | 三级独立超时：`first_byte_timeout`（首字节）、`chunk_idle_timeout`（分块空闲）、`total_wall_timeout`（总墙钟），叠加 `max_response_bytes` 与 `CancelToken` 抢占取消 |

---

## 6. 路由组（`RouteGroup<S>`）隔离机制

同一 `AppBuilder<S>` 内可并存多组异构路由，策略互不污染：

- **路径前缀归一化**：`RouteGroup::new("/upload")` 自动规范前后斜杠；同时支持 `.route(...)`、`.module(...)`、`.merge(...)` 与 `.merge_stateless(...)`（无状态路由在组定型前转为 `Router<S>`，同样受组级 `.layer(...)` 与限额约束）。
- **显式覆盖与关闭全局默认**：
  - `.with_max_body_bytes(Some(10 * 1024 * 1024))` 覆盖 `HttpStack` 的 1 MiB 默认上限；传 `None` 取消该组体限。
  - `.with_request_timeout(None)` 关闭 SSE/流式路由组的请求头超时，不影响 `/api` 组的 `15s` 超时。
  - `.with_concurrency_budget(...)` / `.with_idempotency_policy(...)` 仅限本组生效。

---

## 7. 资源所有权与安全默认

### 7.1 错误与诊断安全默认

- **Fail-Closed `5xx` 脱敏与脱敏后别名**：`render_problem` 对除 `CorruptFact`（固定 `500 corrupt_fact` + `"Data integrity error"`）与 `ApplicationError::service_not_ready`（固定 `503 SERVICE_NOT_READY` + 静态标题）外的所有 `5xx`（`500`/`502`/`503`/`504`）一律剥离原 `code`/`title`/`detail`/`hint`/`invalidParams`/自定义 `type`/`.source()`，统一降级为 `INTERNAL_ERROR` + `policy.fallback_5xx_title`。`ProblemPolicy::with_aliases(&'static [ProblemAlias::new(from, to, title)])` **仅在脱敏之后**对公开码执行至多一次顺序映射（忽略空白项、不链式递归），绝不还原被脱敏的内部错误码或细节。
- **旧诊断适配与 Fail-Closed 日志**：保留 `0.2` 兼容的 `ErrorChain`（`DiagnosticRedactor` 未命中时回退完整 `.source()` 链）；新代码默认使用 Fail-Closed 的 `SafeDiagnostic` / `format_safe_diagnostic`（`CorruptFact` 仅记录结构化 `corrupt_fact(entity.field)`，未命中 redactor 时输出静态 `"redacted_diagnostic"`）。

### 7.2 HTTP 与认证安全默认

- `HttpStack::default()`：1 MiB 请求体上限、15s `408` 头超时、开启单 Span 追踪、默认不启 CORS（显式按白名单配置 `CorsPolicy`）。
- `SecurityHeadersConfig::default()`：`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`（HSTS/CSP 按需显式开启）。
- `security` 模块：强制 `__Host-` Cookie 属性校验（`Secure; Path=/`、禁 `Domain`）、拒绝 `Authorization` 与会话 Cookie 同时出现的双凭证冲突（`401 CONFLICTING_CREDENTIALS`）、非安全方法 `Origin` 白名单 + Double-Submit CSRF（`auth` 特性）、`concealed_not_found()` 隐藏越权与不存在差异。

### 7.3 数据库所有权与重试边界

- **`svrkit-db-sqlite`**：文件模式固定 `1` 专用 `IMMEDIATE` 写连接（带 `WriteLockWaitStats` 微秒统计）+ `N` 只读 WAL 读连接（`PRAGMA query_only = ON`）；`:memory:` 单连接测试模式同样在读路径强制 `query_only`。适配器**不暗建业务表**，仅在调用 `SqlitePool::migrate` 时管理 `_schema_migrations`（历史迁移 SQL 篡改报 `CorruptFact`）；幂等表由应用显式纳入 `IDEMPOTENCY_RECORDS_DDL` / `idempotency_records_migration`。
- **`svrkit-db-postgres`**：`PgPoolConfig::hardened` 强制连接初始化执行 `SET search_path = pg_catalog`、`statement_timeout`、`lock_timeout`、`idle_in_transaction_session_timeout`（毫秒值带安全上下界钳制），并在 `after_release` 检查脏事务（不洁连接直接淘汰）。提供最小权限运行角色校验（`verify_runtime_role`）、迁移清点就绪检查、`assert_unnest_bounds!` 列长与参数上限断言，以及基于 `pg_advisory_xact_lock`（锁获取与收据 `SELECT` 分立两条语句以刷新 `READ COMMITTED` MVCC 快照，批量按规范序加锁防死锁）的幂等收据外壳。
- **三态事务重试**：仅对 `RetryClass::Transient`（且事务标明只读或可重放）执行重试；`CorruptFact` 首行短路为 `RetryClass::Permanent`；**提交期不确定失败（commit-unknown）归类为 `RetryClass::UnknownOutcome`，严禁盲目重试**，必须交由幂等收据或业务对账恢复。
- **PG 真实实例测试纪律**：`crates/db-postgres/tests/postgres.rs` 需指向专门一次性测试数据库并通过 `SVRKIT_TEST_PG_URL=... cargo test -p svrkit-db-postgres --test postgres -- --ignored` 显式执行。

### 7.4 `svrkit-client` 与 `svrkit-mcp` 明确安全边界

- **`svrkit-client`**：真实 `reqwest` 传输层自带局部 `rustls` Ring + `webpki-roots`（不依赖进程全局 `CryptoProvider`）、默认禁重定向、禁自动重试、支持 `no_proxy` 且错误消息自动脱敏密钥。多协议/流式新 API（`AiClient::complete` / `stream_complete` / `AiEventStream::next_event`）返回结构化 `AiCallError`（`Transport(TransportError)` | `Protocol(ProtocolError)`，保留取消与协议分类且不泄露上游响应体），而旧 `0.2` API（`AiClient::new` / `post_json` / `extract_first_choice_*`）保留 `AiClientError` 兼容。**必须注意：`parse_clean_url` 仅校验基础 URL 语法卫生，不等于出站授权，也不单独构成完整 SSRF 防护**；业务侧必须另行实施 Host/IP/出口白名单策略。
- **`svrkit-mcp`**：无状态 Streamable HTTP 网关强制 `Host`/`:authority` 与 `Origin` 白名单（`403`）、拒绝任意 `Cookie`（`401` + `WWW-Authenticate: Bearer resource_metadata="..."`）、强制 `64 KiB` 请求体上限（含流式 chunked body，`413`）与非法/重复 `Content-Length` 拒绝（`400`）、无条件写入 `Cache-Control: no-store`。默认 `McpErrorPolicy::default()` 保持标准 `rmcp` JSON-RPC 错误码（`-32603`/`-32602`/`-32601`/`-32600`/`-32002`）、`5xx`/`CorruptFact` `data: None` 脱敏及标准 RFC 9457 拒绝码；消费端可通过 `McpGatewayConfig::with_error_policy` / `map_application_error_to_jsonrpc_with_policy` 显式启用自定义码、Cookie 拒绝字段或 Origin JSON-RPC 2.0 包装，但不改变任何安全校验规则。**明确边界：网关绝不以 `Authorization: Bearer` 头存在性冒充鉴权**；调用方必须通过 `BearerAuthPolicy::Verified(Arc<dyn BearerVerifier>)` 注入真实令牌与 `resource`/scope 校验器，或显式声明 `BearerAuthPolicy::DelegatedToUpstream` 交由应用自有认证中间件处理。

---

## 8. 可选组件与进程全局配置

库代码严禁隐式修改进程全局状态。若二进制服务需要便捷初始化，请在应用根 `Cargo.toml` 显式启用对应 Feature 并在 `fn main` 调用：

- `telemetry-tracing`：`try_init_tracing(&TracingConfig::new(env))` — `Development`/`Test` 输出紧凑日志，`Production` 输出结构化 JSON；已安装其他 subscriber 时幂等返回 `TracingInitOutcome::AlreadyInstalled` 而不 panic。
- `rustls-ring`：`ensure_rustls_ring_provider()` — 幂等安装 `rustls` Ring 默认 `CryptoProvider`，准确返回 `InstalledRing` / `AlreadyInstalledRing` / `AlreadyInstalledOther`（绝不将其他已安装 Provider 误报为 Ring）。
- `telemetry`：同时启用 `telemetry-tracing` 与 `rustls-ring`。

---

## 9. 兼容性策略与验证范围声明

1. **向后兼容 `0.2.0`**：根门面 `svrkit` 保留所有 `0.2.0` 模块路径（如 `ai_client`、`s3_presign`、`http::module`、`host::Readiness*`）、既有 Feature 名称及兼容辅助（`problem_json_response`、`sanitize_server_problem_fields`、`ErrorChain`、`AiClientError`、`evaluate_stored_idempotency`、`with_on_shutdown`、`with_liveness_route`/`with_readiness_route`）。
2. **新旧管线区分**：新代码统一使用 `ApplicationError` + `ApiError` + `ProblemPolicy`（必要时配 `with_aliases`）、`SafeDiagnostic`、`AiCallError`、`ReadinessRegistry` + `health_router`、`before_drain`/`after_drain`、`TestContext`。
3. **验证边界声明**：本仓库测试矩阵（`xtask verify`、单元测试、文档测试、示例测试及 `tests/compatibility` 契约套件）仅验证框架自身语义不变量与显式声明的受覆盖契约子集，**不代替下游真实迁移与端到端集成验收**。条件依赖外部基础设施的测试（如 `SVRKIT_TEST_PG_URL`）未在专门一次性测试库真实执行前必须显式记为 `skipped`。
