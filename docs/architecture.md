# `svrkit` (`0.7.0`) 架构设计规范

本文档定义 `svrkit` `0.7.0` 纯虚拟工作区（Pure Virtual Workspace）的五目录角色拓扑（`crates/{kernel,infra,mech,providers,host}/*`，`R1–R7`）、完整直接依赖 DAG、黄金端口法则与 `PgTxEnv`/`SqliteTxEnv` 能力反转、零 `task_local!` HTTP 管线与 `hyper-util` 宿主生命周期、原生 PostgreSQL/SQLite 存储不变量、以及 `< 1,200` LOC 机械守门人 `xtask` 的验证边界。

> **Version Migration（`0.6.0 → 0.7.0`）**：`0.7.0` 移除根门面 `svrkit` 与单包 `svrkit-db`，确立五目录 `R1–R7` 拓扑、独立 `svrkit-pg`/`svrkit-sqlite`、零 `task_local!` 的 `svrkit-tower` + 原生 `RouterPolicyExt`、黄金端口法则与瘦身组合套件 `svrkit-kit-pg`/`svrkit-kit-sqlite`。完整升级对照与前后代码配方见 [docs/migration/0.6-to-0.7.md](migration/0.6-to-0.7.md)（历史见 [0.5 → 0.6](migration/0.5-to-0.6.md)）。

---

## 1. 五目录角色拓扑与依赖规则（`R1–R7`）

工作区包含 **28 个成员**：**25 个库包**（24 个可发布窄职责包 + 1 个 `publish = false` 的 `svrkit-testing`）、**2 个独立基准应用示例**（`examples/enterprise-pg-platform`、`examples/lightweight-sqlite-service`）与 **1 个机械守门人工具** `xtask`（`< 1,200` LOC）。每个成员均须在 `Cargo.toml` 的 `[package.metadata.svrkit]` 显式声明 `role` 及纯洁性边界（`pure = true`、`pure_default = true` + `io_modules` 或 `pure = false` + `pure_modules`）。

| 规则 | 强约束定义（由 [xtask/src/arch.rs](../xtask/src/arch.rs) 与 [xtask/src/ast.rs](../xtask/src/ast.rs) 机械门禁锁定） |
| :--- | :--- |
| **`R1`** | **`kernel` 只依赖 `kernel`**：`svrkit-core`、`svrkit-http`、`svrkit-config`（默认）、`svrkit-runtime`（默认）零 Tokio、零网络 I/O、零隐式 RNG；`svrkit-core` 禁止任何 HTTP/SQL 协议符号。 |
| **`R2`** | **`infra` 禁止依赖 `mechanism`、`provider`、`host` 或 `example`**：基础设施包对领域机制完全无知（允许基础设施内部复用，如 `svrkit-axum → svrkit-tower`、`svrkit-object-store/s3 → svrkit-http-client`）。 |
| **`R3`** | **`mechanism` 默认空特性只依赖 `kernel`（零 Tokio）**：对 `infra` 的依赖仅能以 `optional = true` 出现在显式适配器 Feature 下（`postgres`、`sqlite`、`tower`、`axum`、`http-client`、`rmcp`、`utoipa`）。 |
| **`R4`** | **`mechanism` 之间零直接依赖，且禁止依赖 `provider`/`host`/`example`**：同层 7 个机制包完全正交切片，跨机制协同在应用层通过 `PgTxEnv` / `SqliteTxEnv` 或组合根端口装配完成。 |
| **`R5`** | **驱动包 DDL 白名单与 DB HTTP 隔离**：`svrkit-pg`、`svrkit-sqlite` 禁止任何 HTTP/Axum/Problem 符号，且仅允许声明基础设施表（`_schema_migrations`、`idempotency_receipts`、`audit_log_entries`）；`outbox_jobs` 归属独立基础设施包 `svrkit-outbox`；`crates/infra/pg`、`crates/infra/outbox/src/pg.rs` 与机制包 PG 模块严禁无 `<schema>.` 限定的裸表名。 |
| **`R6`** | **`provider`（外部厂商适配）禁止依赖 `host`/`example`/`tooling`**：全部第三方厂商网络协议（Slack/飞书/企微/钉钉/Resend/Postmark/签名 Webhook、微信小程序与微信支付 v3）下沉至 `crates/providers/*`，`crates/mech/*` 保持厂商中立。 |
| **`R7`** | **`host` 禁止依赖 `provider`/`example`；瘦身套件禁捆绑 `mechanism`**：`svrkit-kit-pg` 与 `svrkit-kit-sqlite` 严禁依赖任何 `mechanism` 或 `provider`；非 `host`/`example` 包禁止依赖 `svrkit-server`；`svrkit-server` 独立于 `svrkit-axum`。 |

### 1.1 `0.7.0` 工作区直接依赖 DAG（25 库包 + 2 示例 + `xtask`）

约定：**`A → B`** 表示 crate `A` 在 `[dependencies]`（normal 生产依赖，对应 `cargo tree -e normal`）中直接依赖工作区 crate `B`；`(opt: <feature>)` 表示仅在对应 Feature 启用时拉入。

```text
# crates/kernel/（4 个零 I/O 内核包，R1）
svrkit-core            (crates/kernel/core)            无工作区依赖；Id<Tag>/SymbolId/IdGenerator、EpochMs/EpochSecs/EpochMicros/Clock、PrincipalId/PrincipalKind、Secret/SecretString、指针大小 ApplicationError/DataIntegrityError/SafeDiagnosticError、CanonicalJson、MigrationRecord、Idempotency、Pagination、RetryClass；opt: aead, money, money-decimal, utoipa, schemars
svrkit-config          (crates/kernel/config)          → svrkit-core；配置校验（ValidateConfig）、只读零 setenv `.env` 合并、标量感知 `${ENV:-default}` AST 反序列化、load_toml、env_policy、脱敏；opt: toml, dotenv
svrkit-runtime         (crates/kernel/runtime)         → svrkit-core；默认零 Tokio（EpochClock impl Clock、CancellationToken/CancelOnDrop、ReadinessState、timer）；opt: tokio (Lifecycle/ReadinessRegistry/TaskSupervisor/BlockingExecutor/OsIdGenerator), telemetry (TelemetryConfig::new(LogFormat), 零 config 依赖)
svrkit-http            (crates/kernel/http)            → svrkit-core；零 Tokio / 零 Axum 纯 HTTP 协议语义：RFC 9457 ProblemDetails/ProblemPolicy、IdempotencyMismatchPolicy、auth_header、WebOrigin/__Host- Cookie、Host/:authority、CSRF、HttpBaseUrl、OutboundUrlPolicy、ETag、ByteRange、SigV4、status_retry、Disposition、Webhook HMAC、SSE 编解码；opt: utoipa, schemars

# crates/infra/（8 个零领域基础设施包，R2/R5）
svrkit-pg              (crates/infra/pg)               → svrkit-core, svrkit-config, svrkit-runtime[tokio]（原生 PgPoolHandle、PgSchema/QualifiedTable/PgSearchPath、PgTimestamptz、3 角色 pg_catalog 校验、PgTxEnv/PgTx、命名空间迁移、AsyncFnMut 主体隔离 idempotent_write_tx、SHA-256 哈希链审计账本/PgAuditTxExt）
svrkit-sqlite          (crates/infra/sqlite)           → svrkit-core, svrkit-runtime[tokio]（纯 URI 校验、1W+NR WAL & 隔离命名共享内存 SqlitePoolHandle、SqliteTxEnv/SqliteTx、命名空间迁移、主体隔离 TTL idempotent_write_tx）
svrkit-outbox          (crates/infra/outbox)           → svrkit-core, svrkit-runtime[tokio], svrkit-pg(opt: postgres), svrkit-sqlite(opt: sqlite)（纯模型与 TypedOutboxJob、Semaphore+JoinSet 并发 OutboxWorker、租约丢失即时中止、OutboxWakeup、SQLite 只读空闲探针与 PgOutboxTxExt/SqliteOutboxTxExt）
svrkit-http-client     (crates/infra/http-client)      → svrkit-core, svrkit-http, svrkit-runtime[tokio]（有界 HttpClient/HttpClientConfig、三级独立超时、DNS-Rebinding 解析后 IP 复核、逐跳重定向守卫、默认 no_proxy=true、毫秒级 SingleflightTokenCache；opt: oidc 含 OidcHttpClient）
svrkit-object-store    (crates/infra/object-store)     → svrkit-core, svrkit-http, svrkit-config(opt: local-fs|s3), svrkit-runtime(opt: local-fs|s3), svrkit-http-client(opt: s3)（默认零 Tokio SigV4/键原语；正交 local-fs 与 s3 后端 + ObjectStorage/DynObjectStorage）
svrkit-tower           (crates/infra/tower)            → svrkit-core, svrkit-http, svrkit-runtime[tokio]（零 Box::pin、零 task_local! 中间件：RequestContextLayer/CompletionBody、双池 ConcurrencyLimitBodyLayer、64 分片纯整数单调时钟 ShardedGcraRateLimitLayer、TrustedProxyPolicy[direct/loopback]、CsrfOriginGuardLayer/OriginGuardLayer、SecurityHeadersLayer/CorsLayer/RequestBodyLimitLayer）
svrkit-axum            (crates/infra/axum)             → svrkit-core, svrkit-http, svrkit-runtime[tokio], svrkit-tower（原生 axum::Router<S> 策略扩展 RouterPolicyExt/HttpPolicyConfig、Fail-Safe ApiError 构造器与 blanket From<E>、自包含 Json<T>、Reply<T>、Idempotent<T>、ClientIp、Authenticator/BearerAuth/AuthClaims<T>、零拷贝 SequencedSseHub、/health/{live,ready}、Webhook 验签）
svrkit-openapi         (crates/infra/openapi)          → svrkit-core（JSON-AST 3.1 审计、安全闭合校验、Canonical JSON；opt: fs, axum, scalar[离线 CSP 安全], utoipa, schemars）

# crates/mech/（7 个正交机制包，default = [] 零 Tokio，R3/R4 零互依）
svrkit-iam             (crates/mech/iam)               → svrkit-core, svrkit-http(opt: axum), svrkit-runtime(opt: runtime|tower|axum), svrkit-tower(opt: tower|axum), svrkit-axum(opt: axum), svrkit-pg(opt: postgres)（多密钥 kid SignedTokenCodec、RFC 7519/8707 (iss, aud) + 自定义 claims 谓词、RFC 9700 刷新轮换、启动编译 PermissionLattice/SodConflictMatrix、Argon2id、AuthenticateLayer<A,F> / IamAuthenticatorBridge、PgIamTxExt）
svrkit-ledger          (crates/mech/ledger)            → svrkit-core[money], svrkit-pg(opt: postgres)（复式记账守恒/冲正/Hold 聚合不变量；opt: testing, postgres 含 PgLedgerTxExt）
svrkit-payment         (crates/mech/payment)           → svrkit-core[money], svrkit-pg(opt: postgres)（支付/退款状态机、乱序收敛、对账、PaymentGateway/DynPaymentGateway；opt: testing, postgres 含 PgPaymentTxExt）
svrkit-workflow        (crates/mech/workflow)          → svrkit-core, svrkit-pg(opt: postgres)（通用 FSM 与多模式审批流；opt: postgres 含 PgWorkflowTxExt）
svrkit-notify          (crates/mech/notify)            → svrkit-core, svrkit-http, svrkit-outbox(opt: postgres|sqlite)（厂商中立 NotificationMessage、上下文转义模板、NotificationChannel/DynNotificationChannel/ChannelRouter；opt: postgres 含 PgNotifyOutboxExt, sqlite 含 SqliteNotifyOutboxExt）
svrkit-llm             (crates/mech/llm)               → svrkit-core, svrkit-http, svrkit-runtime(opt: http-client), svrkit-http-client(opt: http-client)（多协议 Chat/SSE 纯编解码 + LlmWireCodec；opt: http-client 含 LlmClient）
svrkit-mcp-gateway     (crates/mech/mcp-gateway)       → svrkit-core, svrkit-http, svrkit-axum(opt: axum)（无状态 Streamable HTTP 策略、RFC 9728 元数据、四级 AiRiskTier/ToolRiskRegistry、严格 additionalProperties:false Schema 归一化；opt: axum 含 McpGatewayLayer<V> / AuthenticatorBearerVerifier, rmcp 含标准 -32xxx JSON-RPC 映射, utoipa）

# crates/providers/（2 个外部厂商适配器包，R6）
svrkit-notify-channels (crates/providers/notify-channels) → svrkit-core, svrkit-http, svrkit-http-client, svrkit-notify, svrkit-runtime[tokio]（Slack/飞书/企微/钉钉 IM Webhook、Resend/Postmark 邮件、HMAC 签名 Webhook）
svrkit-wechat          (crates/providers/wechat)       → svrkit-core[aead], svrkit-http(opt: miniapp|pay-v3), svrkit-http-client(opt: miniapp|pay-v3), svrkit-runtime(opt: miniapp|pay-v3), svrkit-payment(opt: pay-v3)（默认零 Tokio：通用 decrypt_miniapp_data<T> 零 unsafe AES-128-CBC + session_key AEAD 托管 + UpdatableMsgParam；opt: miniapp, pay-v3[ring RSA-SHA256 + AEAD_AES_256_GCM]）

# crates/host/（4 个宿主与组装包，R7）
svrkit-server          (crates/host/server)            → svrkit-config, svrkit-runtime[tokio,telemetry]（hyper-util H1 Slowloris 头超时 + H2 Rapid Reset 防护、内聚 ServerConfig/init_tracing、StartupFatal 首刷熔断、RuntimeScope、四阶段 LIFO 优雅停机含 Stage 4 on_close 与启动失败回滚；独立于 svrkit-axum）
svrkit-kit-pg          (crates/host/kit-pg)            → svrkit-core, svrkit-config, svrkit-runtime, svrkit-http, svrkit-pg, svrkit-tower, svrkit-axum, svrkit-openapi, svrkit-server（瘦身 PG 组装套件：PgServiceApp/PgAppModule/PgTxContext/manage_pg_pool，零 mech/provider 依赖）
svrkit-kit-sqlite      (crates/host/kit-sqlite)        → svrkit-core, svrkit-config, svrkit-runtime, svrkit-http, svrkit-sqlite, svrkit-tower, svrkit-axum, svrkit-openapi, svrkit-server（瘦身 SQLite 组装套件：SqliteServiceApp/SqliteAppModule/SqliteTxContext/manage_sqlite_pool，零 mech/provider 依赖）
svrkit-testing         (crates/host/testing)           → svrkit-core, svrkit-http, svrkit-runtime[tokio], svrkit-http-client, svrkit-axum, svrkit-sqlite(opt: sqlite)（publish = false；零 svrkit-server 内存夹具、http_client_from_router、cancel_matrix 取消安全测试矩阵）

# examples/ & xtask/（独立基准示例与守门人，publish = false）
enterprise-pg-platform     (examples/enterprise-pg-platform)     → svrkit-kit-pg + svrkit-outbox[postgres] + iam/ledger/workflow/notify[postgres] + openapi[axum,scalar,utoipa]
lightweight-sqlite-service (examples/lightweight-sqlite-service) → svrkit-kit-sqlite + svrkit-outbox[sqlite] + iam[identity,tower,axum]
xtask                      (xtask)                               → 无工作区库依赖（< 1,200 LOC）
```

---

## 2. 黄金端口法则 vs `PgTxEnv` / `SqliteTxEnv` 能力反转

`0.7.0` 明确划分**外部网络边界**与**本地事务存储**两套完全不同的抽象范式，消除过度抽象的本地 Repository Trait 样板：

### 2.1 黄金端口法则（仅限外部网络与可替换策略边界）

仅当存在真实外部网络 I/O、多厂商协议或可插拔鉴权后端时，才定义异步端口 Trait，并严格遵守**双轨范式**：
- **静态主 Trait `<Port>`**：使用 RPITIT（`fn ...(&self, ...) -> impl Future<Output = ...> + Send`），热路径泛型单态化零堆分配；
- **动态擦除包装 `Dyn<Port>`**：使用 `svrkit_core::BoxFuture` 与统一 blanket `impl<T: <Port>> Dyn<Port> for T`，仅在异构集合（如 `ChannelRouter`）或动态策略切换时按需装箱；
- **厂商协议归属 `crates/providers/*`**：`svrkit-wechat` 实现 `svrkit-payment::PaymentGateway` 与小程序 HTTP 客户端，`svrkit-notify-channels` 实现 `svrkit-notify::NotificationChannel`；机制包本身（`svrkit-payment`、`svrkit-notify`）零厂商依赖。

全仓保留的外部端口清单：`ObjectStorage`/`DynObjectStorage`、`NotificationChannel`/`DynNotificationChannel`、`PaymentGateway`/`DynPaymentGateway`、`BearerVerifier`/`DynBearerVerifier`、`IdentityAuthenticator`/`DynIdentityAuthenticator`、`WechatCodeExchange`/`WechatMiniAppClient`（`svrkit_outbox::OutboxStore` 仅保留静态 RPITIT 后端 trait，已移除冗余 `DynOutboxStore`）。

### 2.2 `PgTxEnv` / `SqliteTxEnv` 能力反转（本地 ACID 事务零样板）

对于本地关系型数据库，**跨业务表与多机制必须共享同一个物理事务连接以保障 ACID**。`0.7.0` 废除 `0.6.0` 中每个机制重复声明 `*Store` + `*PoolStore` 的旧模式，改用**能力反转（Capability Inversion）**：

1. **底座定义最小事务环境 Trait**：
   - `svrkit_pg::PgTxEnv` 提供 `conn(&mut self) -> &mut PgConnection`、`default_schema(&self) -> &PgSchema`、`clock(&self) -> &dyn Clock`、`id_generator(&self) -> &dyn IdGenerator`、`principal(&self) -> Option<&PrincipalId>`、`correlation_id(&self) -> Option<&str>`；
   - `svrkit_sqlite::SqliteTxEnv` 提供对应 SQLite 事务环境（`&mut SqliteConnection`、时钟、ID 生成器、主体与关联 ID）。
2. **宿主上下文实现环境 Trait**：`svrkit_kit_pg::PgTxContext` 与 `svrkit_kit_sqlite::SqliteTxContext` 实现 `PgTxEnv` / `SqliteTxEnv` 并提供 `Deref<Target = PgConnection/SqliteConnection>` + `DerefMut`；瘦身套件本身**零依赖任何机制包**（满足 `R7`）。
3. **机制通过 Blanket Extension 正交挂入**：每个机制在自身 `postgres` / `sqlite` Feature 下提供 `impl<T: PgTxEnv + ?Sized> Pg<Domain>TxExt for T`（`PgIamTxExt`、`PgLedgerTxExt`、`PgPaymentTxExt`、`PgWorkflowTxExt`、`PgNotifyOutboxExt`、`PgOutboxTxExt`、`PgAuditTxExt`；SQLite 侧提供 `SqliteOutboxTxExt`、`SqliteNotifyOutboxExt`）。
4. **应用单事务原子编排**：业务 Handler 只需 `use` 所需扩展 Trait，即可在同一个 `PgTxContext` 上原子调用 `tx.workflow()`、`tx.ledger()`、`tx.enqueue_notification(...)`、`tx.audit()` 及原生 `sqlx::query(...).execute(&mut *tx)`，单次 `tx.commit().await` 提交全部状态。

---

## 3. 零 `task_local!` HTTP 管线与 `hyper-util` 宿主生命周期

### 3.1 `svrkit-tower` + `svrkit-axum` 请求洋葱层（零 `Box::pin`、零 `task_local!`）

`0.7.0` 移除黑盒 `RouterBuilder` / `RouteGroup` 与所有 `tokio::task_local!` 隐式上下文，将框架无关治理全部下沉至 `svrkit-tower`（全部热路径 `Future` 基于 `pin_project!` 零 `Box::pin`，保持 `Service::poll_ready` 背压端到端传导），`svrkit-axum` 仅通过 `RouterPolicyExt` 扩展原生 `axum::Router<S>`（无缝兼容 `utoipa_axum::OpenApiRouter`）：

```text
客户端请求
  │
  ▼ 1. RequestContextLayer (svrkit-tower；零 task_local!、零 Box::pin)
  │    - 唯一外层 `http.request` Span、解析/消毒 x-correlation-id / x-request-id
  │    - 通过 Request::extensions 显式注入 RequestContext、ProblemPolicy、DiagnosticRedactor
  │    - 响应返回时拦截 DiagnosticErrorExtension + Arc<dyn SafeDiagnosticError>：
  │      5xx 单次脱敏日志 + 按应用 ProblemPolicy / correlationId 重渲染 RFC 9457 响应
  │    - CompletionBody 追踪完整响应体结束与 Cancellation 指标（RequestContextHook）
  ▼ 2. SecurityHeadersLayer + CorsLayer (svrkit-tower)
  ▼ 3. ConcurrencyLimitBodyLayer (svrkit-tower；双池背压预算)
  │    - 隔离短请求预算 RequestConcurrencyBudget（默认 512）与长流预算 StreamSubscriptionBudget（默认 128）
  │    - RAII PermitBoundBody 绑定完整响应体生命周期，客户端断连或 Future Drop 立即归还许可
  │    - GET/HEAD /health/live 与 /health/ready 探针豁免
  ▼ 4. ShardedGcraRateLimitLayer (svrkit-tower)
  │    - 64 分片（RATE_LIMIT_SHARDS = 64）纯整数纳秒单调时钟 GCRA（零浮点、零系统时钟回拨缺陷）
  │    - 右起 TrustedProxyPolicy 提取真实客户端 IP + 抗洪泛淘汰，超限返 429 + Retry-After
  ▼ 5. with_problem_fallbacks (404 ROUTE_NOT_FOUND / 405 METHOD_NOT_ALLOWED + RFC 9110 Allow)
  ▼ 6. 路由级治理层：
  │    - 请求头超时 (默认 15s -> 408 REQUEST_TIMEOUT) + 请求体上限 (默认 1 MiB -> 413)
  │    - CsrfOriginGuardLayer / OriginGuardLayer (svrkit-tower，常量时间 Double-Submit + WebOrigin 白名单)
  │    - AuthenticateLayer<A, F> (svrkit-iam/tower，静态泛型零装箱) / McpGatewayLayer<V> (svrkit-mcp-gateway)
  ▼ 7. Axum 提取器与响应层：
  │    - Json / Query / Path / ParsedJson / CursorQuery / NumberedQuery / RequiredIdempotencyKey / IfMatchVersion
  │    - Fail-Safe ApiError：即使在裸 Router 上也立即脱敏渲染 RFC 9457，并附带 Arc<dyn SafeDiagnosticError>
  │    - 零拷贝共享 Bytes 的 SequencedSseHub（单次编码、广播克隆 Bytes 引用计数 O(1)、原地复用定时器和断连即取消）
  │
响应完成（至多 1 个 http.request Span，许可与取消守卫由 RAII Drop 闭合）
```

### 3.2 `svrkit-server` `hyper-util` 硬化与四阶段 LIFO 停机（[crates/host/server/src/server.rs](../crates/host/server/src/server.rs)）

`svrkit-server` 直接基于 `hyper` 1 + `hyper-util` `auto::Builder` 接管连接层防护，不依赖 `svrkit-axum`：
- **HTTP/1.1 Slowloris 防护**：强制配置 `http1_header_read_timeout`（默认 `10s`）与有界 `http1_max_buf_size`（默认 `64 KiB`）；
- **HTTP/2 Rapid Reset（CVE-2023-44487）防护**：强制配置 `http2_max_concurrent_streams`（默认 `128`）、`http2_max_local_error_reset_streams`（默认 `100`）、有界流/连接窗口与 HTTP/2 Keep-Alive 探测；
- **内聚 `ServerConfig` 与显式 `.init_tracing()?`**：内聚 `RuntimeEnv`、`TelemetryConfig` 与 `ValidateConfig`；`Server::from_config(&cfg.server)?.init_tracing()?.run(|rt| async move { ... })` 自动按环境解析 `Compact`/`Json`；
- **`StartupFatal` 与半初始化回收**：`Server::run` 在监听端口后、接收业务流量前对已注册的 `ReadinessRegistry` 执行可中止首刷；若启动回调中途 `?` 失败，立即触发 `lifecycle.begin_shutdown()` 并按 LIFO 逆序执行已注册 `on_close` 钩子，防止半初始化连接池泄漏；
- **四阶段确定性 LIFO 优雅停机**：收到 `SIGTERM`/`SIGINT` 或 `TaskSupervisor` 提前退出后：
  - **阶段 1**：`lifecycle.begin_shutdown()` → `/health/ready` 立即返回 `503 SERVICE_NOT_READY`；
  - **阶段 2（`drain_timeout`，默认 `30s`）**：并发执行 `before_drain` 钩子 + `hyper-util` `GracefulShutdown` 排空所有在途 H1/H2 连接；
  - **阶段 3（`cleanup_timeout`）**：按 LIFO 逆序执行 `after_drain` 钩子并 `supervisor.join_all()`（超时执行 `abort_all()`），确保所有后台 Worker 完成收尾写库；
  - **阶段 4（`close_timeout`）**：按 LIFO 逆序执行 `on_close` 资源析构钩子（如 `pool.close().await`），彻底消除停机期 Worker 收尾写库遭遇 `PoolClosed` 竞态。

---

## 4. 原生 PostgreSQL / SQLite 存储不变量

### 4.1 PostgreSQL `CatalogOnly` 与 `<schema>.` 全限定卫生（[crates/infra/pg/src/lib.rs](../crates/infra/pg/src/lib.rs)）

- **`CatalogOnly` 默认搜索路径**：`PgPoolConfig` 强制在每条连接建立时执行 `SET search_path = pg_catalog`（`PgSearchPath::CatalogOnly`），消除 `public` schema 劫持风险，并钳制 `statement_timeout`、`lock_timeout`、`idle_in_transaction_session_timeout` 且消除多余的 `after_release` 网络 RTT。
- **全限定 SQL 卫生门禁**：`PgSchema` 与 `QualifiedTable` 在构造期严格校验标识符；`xtask` AST 门禁扫描 `crates/infra/pg/src/**` 与全部机制包 PG 源码，强制所有 DDL/DML 均带 `"{schema}".<table>` 前缀，禁止任何裸表名。
- **启动期三角色最小权限校验**：`verify_runtime_role` 仅查询 `pg_catalog`，验证运行角色非 superuser、无危险特权且表级权限严格满足声明式 `RuntimeRolePolicy`。
- **原生 `PgTimestamptz`**：零 `chrono` 依赖，直接按 PostgreSQL 2000-01-01 微秒纪元做线协议编解码。

### 4.2 `AsyncFnMut` 主体隔离幂等写事务

`svrkit_pg::idempotent_write_tx` 与 `svrkit_sqlite::idempotent_write_tx` 均具备以下安全不变量：
- **主体隔离键空间**：主键包含 `(principal, scope, idempotency_key)`（`IdempotencyPrincipal`），不同租户/主体使用相同 `Idempotency-Key` 互不串扰也无法探测彼此收据；
- **Rust 2024 `AsyncFnMut` 零装箱重试**：仅在可重试冲突（PG `40001` 序列化失败 / `40P01` 死锁；SQLite `SQLITE_BUSY` / `SQLITE_LOCKED`）且处于 `CommitPhase::BeforeCommit` 时有界退避重试；
- **提交期 Fail-Closed**：`CommitPhase::DuringCommit` 发生网络中断或不确定失败时，立即上抛 `PgError::UnknownCommitOutcome` / `SqliteError::UnknownCommitOutcome`（`RetryClass::UnknownOutcome`），严禁盲重试；`DataIntegrityError` 首行短路为 `RetryClass::Permanent`；
- **TTL 过期清理**：内置 `expires_at` 索引与显式 `purge_expired_idempotency_receipts`。

### 4.3 双部分索引心跳 Outbox 与防篡改审计账本

- **心跳 Outbox（`"{schema}".outbox_jobs`）**：针对待领取队列与已锁租约分别建立两个部分索引（`WHERE status = 'pending'` 与 `WHERE status = 'processing'`），结合 `FOR UPDATE SKIP LOCKED` 实现无锁竞争领取；`OutboxWorker` 周期调用 `renew_lease` 续期心跳，防止长任务被误判超时重投。
- **SHA-256 哈希链审计账本（`"{schema}".audit_log_entries`）**：按顺序号递增写入，每条记录基于 `prev_hash` 与规范化负载计算 SHA-256 链哈希（创世哈希 `AUDIT_GENESIS_PREV_HASH`）；提供纯无 I/O 的 `verify_audit_chain` / `verify_audit_chain_segment` 离线验真函数，任何历史记录篡改或跳号均触发 `AuditChainTamperError`。

### 4.4 SQLite 1W+NR 池与共享内存隔离（[crates/infra/sqlite/src/lib.rs](../crates/infra/sqlite/src/lib.rs)）

- 文件模式自动拆分 `1` 专用 `BEGIN IMMEDIATE` 写连接池 + `N` 只读 `PRAGMA query_only = ON` WAL 读连接池，双池均接线 `acquire_timeout` 与 `busy_timeout`；
- 内存测试模式使用隔离命名共享缓存 URI（`file:svrkit_mem_<id>?mode=memory&cache=shared`），彻底消除写锁与读连接自死锁；纯 `uri` 模块拒绝矛盾或危险 URI 标志。

---

## 5. 架构不变量（`SK-AR-01..08`）与 `< 1,200` LOC 机械门禁 `xtask`

| 门禁 / 编号 | 规则定义 | 验证入口 |
| :--- | :--- | :--- |
| **`R1–R7` 与无环 DAG（`SK-AR-01`）** | 校验全部 28 成员 `[package.metadata.svrkit].role`、无环依赖图、100% `.workspace = true` 依赖集中与 `README.md` 版本同步。 | [xtask/src/arch.rs](../xtask/src/arch.rs) |
| **Fail-Closed 纯核 AST（`SK-AR-02`）** | 校验纯核 crate/模块零 Tokio、零网络/文件/环境变量 I/O、零 `SystemTime`/`Instant`、零隐式 RNG（含 `cargo tree -e normal` 二次验证）。 | [xtask/src/ast.rs](../xtask/src/ast.rs) + [xtask/src/arch.rs](../xtask/src/arch.rs) |
| **协议纯洁性与 PG `<schema>.` 卫生（`R5`）** | `svrkit-core` 零 HTTP/SQL 符号；`svrkit-pg`/`svrkit-sqlite` 零 HTTP/Axum/Problem 符号且仅允许基础设施 DDL；PG 源码禁止裸 SQL 表名。 | [xtask/src/ast.rs](../xtask/src/ast.rs) |
| **单文件 SLOC & 领域中立（`SK-AR-07`）** | 单个生产 `.rs` 文件去注释/测试后 AST SLOC `<= 1,100`；生产代码与 `#[doc]` 注释禁止下游产品词。 | [xtask/src/ast.rs](../xtask/src/ast.rs) |
| **类型不变量与指针大小错误（`SK-AR-04`/`06`）** | `Id<Tag>`、`EpochMs`、`PgSchema`、`HttpBaseUrl`、`WebOrigin`、聚合根均隐藏字段并在构造期校验；`size_of::<ApplicationError>() == size_of::<usize>()`；`DataIntegrityError` 强制 `500 DATA_INTEGRITY_VIOLATION` 且不可降级。 | 边界单测 + [crates/kernel/core/src/error.rs](../crates/kernel/core/src/error.rs) |
| **零 Unsafe 与严苛 Clippy/Rustdoc（`SK-AR-08`）** | `#![forbid(unsafe_code)]`、`deny` `unwrap_used`/`expect_used`/`indexing_slicing`/`panic`/`async_fn_in_trait`/`await_holding_lock`/`allow_attributes`、`RUSTDOCFLAGS="-D warnings"` 零死链。 | [Cargo.toml](../Cargo.toml) + [xtask/src/verify.rs](../xtask/src/verify.rs) |
| **文档链接完整性** | 审计 `README.md` 与 `docs/**/*.md` 全部相对链接零漂移。 | [xtask/src/arch.rs](../xtask/src/arch.rs) |
| **条件 PG 一次性库契约门禁** | 设置 `SVRKIT_TEST_PG_URL` 时通过表驱动 `PG_GATE_TARGETS` 运行 7 个真实 PG 契约测试（`svrkit-pg`、`svrkit-outbox`、`svrkit-iam`、`svrkit-ledger`、`svrkit-payment`、`svrkit-workflow`、`svrkit-kit-pg`）；未设置时显式报告 `skipped`。 | [xtask/src/verify.rs](../xtask/src/verify.rs) |

### 5.1 真实验证边界声明

1. `xtask` 总代码量严格控制在 `< 1,200` LOC（`arch.rs` + `ast.rs` + `main.rs` + `verify.rs`），专注于机械、无歧义的结构与不变量门禁，**不替代下游业务仓的端到端验收**。
2. 仓内默认离线测试不连接真实 S3、LLM、OAuth 或微信线上接口；真实 PostgreSQL 契约测试仅在显式提供**专用一次性测试库** `SVRKIT_TEST_PG_URL` 时运行。
