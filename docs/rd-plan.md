# `svrkit` 研发实施计划与交付验收记录

> **【版本与归档说明】**
> 本文记录 **`0.7.0` 架构收口与 DX/正确性硬化交付（Phase 0–6）**、**`0.6.0`（Phase 0–5）**、**`0.5.0`（Wave 0–4）** 及 **`0.4.0`（S0–S10）** 交付验收记录；升级对照见 [docs/migration/0.6-to-0.7.md](migration/0.6-to-0.7.md)、[docs/migration/0.5-to-0.6.md](migration/0.5-to-0.6.md)、[docs/migration/0.4-to-0.5.md](migration/0.4-to-0.5.md) 与 [docs/migration/0.3-to-0.4.md](migration/0.3-to-0.4.md)。现行 `0.7.0` 架构规范请以 [README.md](../README.md) 与 [docs/architecture.md](architecture.md) 为准。

---

## 0C. `0.7.0` 正确性硬化、内核净化与 DX 收敛（Phase 0–6，已完成）

| 阶段 | 覆盖范围 | 核心交付 | 状态 |
| :--- | :--- | :--- | :---: |
| **Phase 0：正确性缺陷修复** | `crates/host/{server,kit-pg,kit-sqlite}`、`crates/kernel/runtime` | 1. 补齐停机 Stage 4 `on_close`（`supervisor.join_all()` 之后按 LIFO 逆序执行），`kit-pg`/`kit-sqlite` 切换 `pool.close()` 至 `on_close`，根治 Worker 收尾写库 `PoolClosed` 竞态；<br>2. 启动期 `build` 失败自动逆序执行已注册 `on_close` 防止半初始化泄漏；<br>3. `ServerError`/`ServerParts` 默认错误类型由 `String` 升级为 `BoxError`；<br>4. Outbox `renew_lease` 返回 `Ok(false)` 时立即 drop 在途 Future 并计入 `lease_lost`，杜绝脑裂双写。 | 已完成 |
| **Phase 1：内核净化与只读配置引擎** | `crates/kernel/{runtime,config}` | 1. 移除全局 `rustls-ring` 安装器与 `runtime::tls`；<br>2. 废除 `load_dotenv*` 全局 `setenv` 调用，改为 `dotenvy::from_path_iter` / `dotenv_iter` 纯内存只读合并（OS Env > `.env` > TOML 默认）；<br>3. 实现插值节点感知的标量反序列化桥接（整数/布尔/Option）与 `ValidateConfig` + 一行 `load_toml`。 | 已完成 |
| **Phase 2：独立 `svrkit-outbox` 与并发 Worker** | `crates/infra/{outbox,pg,sqlite}`、`crates/mech/notify`、`xtask` | 1. 新建 `crates/infra/outbox`（`role = "infra"`）承接模型、`TypedOutboxJob`、Worker 与可选 `postgres`/`sqlite` 适配，移除冗余 `DynOutboxStore`，并从 `svrkit-pg`/`svrkit-sqlite` `R5` 白名单移除 `outbox_jobs`；<br>2. Worker 升级为 `Semaphore` 槽位限流 + `JoinSet` 并发执行、每任务独立心跳、进程内 `OutboxWakeup` 即时唤醒，SQLite 空闲期走只读池 `has_due_jobs` 探测零写锁空转。 | 已完成 |
| **Phase 3：`svrkit-axum` DX 与底座补齐** | `crates/infra/{tower,axum}` | 1. `ApiError` 直接构造器 + blanket `impl<E: Into<ApplicationError>> From<E> for ApiError`；<br>2. 自包含 `Json<T>` 兼任提取器与响应器，新增 `Reply<T>`、`Idempotent<T>` 指纹提取器及高频路由原语根导出；<br>3. 新增 fail-closed `auth` 插槽（`Authenticator`、`BearerAuth::verify`、`AuthClaims<T>`、`OptionalAuthClaims<T>`、`RouterPolicyExt::with_auth`）；<br>4. 新增 `ClientIp` 提取器与 `TrustedProxyPolicy::loopback()` 预设（默认保持 fail-closed `direct()`）。 | 已完成 |
| **Phase 4：宿主内聚与 `RuntimeScope`** | `crates/host/{server,kit-pg,kit-sqlite}` | `ServerConfig` 内聚 `RuntimeEnv`/`TelemetryConfig` 并实现 `ValidateConfig`；新增 `Server::init_tracing()`、`RuntimeScope::manage` / `spawn_worker`、`manage_pg_pool` / `manage_sqlite_pool` 与 `serve_with_config`。 | 已完成 |
| **Phase 5：命名空间迁移与 DB 错误辅助** | `crates/infra/{pg,sqlite,outbox}`、`crates/mech/{iam,ledger,payment,workflow}` | `_schema_migrations` 升级为 `(namespace, version)` 复合主键（支持旧单列就地兼容升级），基础设施与机制迁移切入独立命名空间；补齐 `is_unique_violation` / `on_unique_violation` 与 fail-closed `decode_checked_int`。 | 已完成 |
| **Phase 6：Track B 桥接、示例与全量封板** | `crates/mech/{iam,mcp-gateway}`、`examples/*`、`docs/*` | 新增 `IamAuthenticatorBridge` 与 `AuthenticatorBearerVerifier` 统一 Web 与 MCP 鉴权；升级示例使用 `RuntimeScope`、blanket `?` 与 `OutboxWakeup`；同步文档并通过 `xtask verify` + `rustdoc` + `cargo hack` 门禁。 | 已完成 |

---

## 0B. `0.6.0` 研发推进计划（Phase 0–5，已冻结决策）

### 0B.1 已锁定的架构裁决（`D0.6-1` – `D0.6-8`）

| 编号 | 裁决内容 |
| :--- | :--- |
| **D0.6-1（数据库驱动合包与按需 Feature）** | 淘汰 `rusqlite`，将 `svrkit-sqlite` 与 `svrkit-postgres` 合并为单一 `infra` 子包 `svrkit-db`（100% `sqlx 0.8`，`default = []`），支持正交按需启用 `sqlite` / `postgres` 驱动（可单开或双开）；根包 `svrkit` 保留既有 Feature 名 `sqlite` / `postgres` 分别转发至 `svrkit-db/{sqlite,postgres}` 及各持久化机制适配器（遵循 `FORBIDDEN_LEGACY_FEATURES` 不恢复 `db-sqlite` / `db-postgres`）。 |
| **D0.6-2（旧 UUID 批量幂等彻底退役）** | `0.6.0` 彻底退役原 `PgIdempotencyStore` 强绑 `resource_id uuid NOT NULL` 的 `UNNEST` 批量收据表与接口，统一收口到跨后端标准 `DbIdempotencyStore`（`tproject` 将在本仓 `0.6.0` 重构完成后单独整改适配）。 |
| **D0.6-3（PG `search_path` 硬化与取消安全）** | PG 会话锁定 `SET search_path = pg_catalog, "{app_schema}"`（`pg_catalog` 始终在首位以防函数/操作符遮蔽，并保留纯 `pg_catalog` 严格模式），`after_release` 与 readiness 探针精确核验配置值；SQLite 文件模式维护 `1` 个 `IMMEDIATE` 写池 + `N` 个 `PRAGMA query_only = ON` 读池，`:memory:` 明确退化为单连接保活池；增补 `.await` 挂起点中途 `drop` 的取消安全对抗测试。 |
| **D0.6-4（纯核零 `sqlx` 与孤儿规则合规）** | 严格维护 `svrkit-core` / `svrkit-http` 的 `SK-AR-02` 纯核零 `sqlx` 边界；不跨包违反 Rust 孤儿规则，改由 `svrkit-core` 补齐 `EpochMs` / `IdempotencyKey` / `CurrencyCode` / `MinorAmount` 的 `TryFrom`（与既有 `TypedId::try_from` 对齐），在 `svrkit-db` 统一行解码与 `#[sqlx(try_from)]` 桥接中自动将脏值熔断为 `DataIntegrityError`（`500 corrupt_fact` + `RetryClass::Permanent`）。全仓内置表统一双端兼容列类型子集（时间戳 `BIGINT` 存 `EpochMs`、ID `TEXT`），高层 API 统一以 `EpochMs` + `&impl Clock` 为主标准。 |
| **D0.6-5（OpenAPI 可选 Schema）** | `svrkit-core` 与 `svrkit-http` 新增严格可选 `utoipa` / `schemars` 特性（`default = []`，零运行时依赖），覆盖 `TypedId`、`EpochMs`、`PageLimit`、`CursorPage`、`NumberedPage`、`Money` 与 `ProblemDetails`。 |
| **D0.6-6（Axum DX 与 `prelude` 预算守恒）** | `svrkit-axum` 新增 `IntoApiResult`（`.into_api()?`）、`CursorQuery<C>`、`NumberedQuery`、路由级 `IdempotencyMismatchPolicy` 注入与 `RouterBuilder::with_health`；优化既有 `Path<T>` 错误映射（不新增重名 `TypedPath`）；`src/prelude.rs` 以 `IntoApiResult` 替换 `health_router`，严格保持 `<= 15` 符号预算门禁。 |
| **D0.6-7（IAM 整车化与分层边界）** | `svrkit-iam` 内置 `OpaqueSessionAuthenticator`（显式 Bearer/Cookie 提取策略并警示 CSRF）与 `SignedTokenAuthenticator`；`AccessEngine::require_access` 保持协议无关纯签名，在 `feature = "axum"` 侧提供请求上下文桥接（自动采 `correlation_id` 并按 `IamErrorPolicy` 映射 `401/403 + no-store`）；异步 `PasswordService`（基于 `BlockingExecutor`）挂于独立 async 组合门控，保 `iam-password` 零 Tokio；纳入 `G6` 门禁且认证/鉴权错误默认 fail-closed 脱敏。 |
| **D0.6-8（`ObjectStore` 统一句柄与配置切片就近归属）** | `svrkit-object-store` 在 `feature = "backend"` 下提供零虚表枚举 `ObjectStore (LocalFs \| S3)`、`.register_readiness_probe` 与 `EpochMs` 预签名（LocalFs 未配置签名基址时 Fail-Closed）；配置切片遵循 `R1` / `G3` 就近归属（`svrkit-config` 仅沉淀通用解析/校验原语，`DbConfig` / `ObjectStoreConfig` / `ServerConfig` / `TelemetryConfig` 分别归属各自 crate 并实现 `Deserialize` + `.validate(&mut ConfigIssues)`）。 |

### 0B.2 封板免改清单（Keep As-Is）

- `svrkit-http`：仅对 `ProblemDetails` 增加可选 `utoipa` / `schemars` 派生，协议语义与目录布局不变。
- `svrkit-http-client` / `svrkit-llm` / `svrkit-notify` / `svrkit-mcp-gateway`：架构封板不变（注：`NotifyTemplateError` 已实现 `From<NotifyTemplateError> for ApplicationError`）。
- `svrkit-runtime` / `svrkit-testing`：仅在 `svrkit-runtime` 补齐 `TelemetryConfig` 反序列化切片、在 `svrkit-testing` 补齐 `Db::open_in_memory` 测试装配便捷入口。

### 0B.3 分阶段研发推进表（Phase 0–5）

| 阶段 | 范围 | 核心交付 | 阶段门禁 | 状态 |
| :--- | :--- | :--- | :--- | :---: |
| **Phase 0：原型验证** | 设计核验（`Db`/`DbTx` + 行解码原型） | 冻结 `svrkit-db` 双端查询执行层（`DbQuery` / `DbRow` 枚举分发 + `.as_sqlite()` / `.as_postgres()` 逃生舱）与 `TypedId`/`EpochMs` 零 `sqlx` 核依赖解码原型；确认全仓内置表双端兼容 DDL 规范。 | 原型 `cargo check` 通过、零孤儿规则冲突 | 已完成 |
| **Phase 1：门禁先行** | `xtask/**` + 根 `Cargo.toml` | 1. 更新 `xtask` 角色矩阵与 `R5` DDL 白名单（驱动收口为 `svrkit-db`，维护 `sqlite`/`postgres` 根特性正交隔离）；<br>2. `G6` 纳入 `crates/mech/iam`，移除 `PresignError` / `RangeError` / `TxRetryError` 豁免；<br>3. 新增双端共享 SQL 模块的 `$1..$N` 位置绑定 AST 校验（排除 PG 专属模块）。 | `cargo test --locked -p xtask` 全绿 | 已完成 |
| **Phase 2：内核与协议闭环** | `crates/kernel/{core,config,http}` + `crates/infra/openapi` | 1. `core` 上提 `IdempotencyReceipt<T>` 与 `OutboxFailure`，补齐核心值类型 `TryFrom`；<br>2. `core` + `http` 增加可选 `utoipa` / `schemars` 特性并在根包转发；<br>3. `config` 沉淀通用反序列化/校验原语（不越层引入 `infra`/`host` 配置）。 | `cargo test --locked -p svrkit-core -p svrkit-config -p svrkit-http -p svrkit-openapi --all-features` + `xtask check-arch` | 已完成 |
| **Phase 3：`svrkit-db` 与 `ObjectStore`** | `crates/infra/{db,object-store}`（退役 `sqlite`/`postgres`） | 1. 落地 `svrkit-db`（`sqlx 0.8`，`sqlite`/`postgres`/`outbox` 正交特性）：`Db` / `DbTx`、`DbConfig`、`DbMigrator`、`DbIdempotencyStore`、`DbOutboxStore`、`TxRetryPolicy`（含 `DuringCommit` `UnknownOutcome`）；彻底移除旧 UUID 批量幂等；<br>2. 补齐 `.await` 中途 `drop` 取消安全测试与脏数据解码 `CorruptFact` 熔断测试；<br>3. `object-store` 落地 `ObjectStore (LocalFs \| S3)`、`ObjectStoreConfig`、`EpochMs` 预签名（LocalFs Fail-Closed）及 `PresignError` / `RangeError` 错误收敛。 | `cargo test --locked -p svrkit-db -p svrkit-object-store --all-features` + `SVRKIT_TEST_PG_URL` 实库测试 | 已完成 |
| **Phase 4：机制单 SQL 与 IAM 整车化** | `crates/mech/{iam,ledger,payment,workflow}` | 1. 四大持久化机制合并 `src/sqlite/` + `src/postgres/` 为单份 `src/sql/`（暴露 `&mut DbTx` 事务级 `Sql<Domain>Store` 支持跨机制单事务 + 池级 `Sql<Domain>PoolStore` 实现 `<Port>`），统一双端 Schema；<br>2. `iam` 落地 `OpaqueSessionAuthenticator`、`SignedTokenAuthenticator`、`engine::require_access` + `axum::require_access`、异步 `PasswordService`（保 `iam-password` 零 Tokio）与 fail-closed G6 错误收敛。 | 全部 `mech/*` 在 Memory + SQLite WAL/`:memory:` + `SVRKIT_TEST_PG_URL` 三端契约全绿 | 已完成 |
| **Phase 5：Axum DX、示例重写与终验** | `crates/infra/axum`、`crates/kernel/runtime`、`crates/host/{server,testing}`、根门面、`examples/**`、`compat/**`、`docs/**` | 1. `svrkit-axum` 落地 `IntoApiResult`、`CursorQuery<C>`、`NumberedQuery`、增强 `Path<T>`、路由级 `IdempotencyMismatchPolicy` 与 `RouterBuilder::with_health`；`src/prelude.rs` 替换 `health_router` → `IntoApiResult`（守住 `<= 15` 预算）；<br>2. 就近落地 `HttpServerConfig` / `TelemetryConfig` 与 `svrkit-testing` `open_in_memory_db` 装配；<br>3. 重写 `examples/modular-fcis-api` 验证同一套业务代码按 `DATABASE_URL` 无缝切换 `:memory:` / SQLite WAL / PG；<br>4. 清理 `compat/` 旧 UUID 批量幂等用例，更新 `README.md`、`docs/architecture.md`、`docs/downstream/{sport,tproject}.md` 与新增 `docs/migration/0.5-to-0.6.md`，升版 `0.6.0`。 | `cargo run --locked -p xtask -- verify` + `RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --workspace --all-features` 全绿 | 已完成 |

---

## 0A. `0.5.0` 研发重构计划与交付验收记录（Wave 0–4）

| 波次 | 范围 | 核心交付 | 状态 |
| :--- | :--- | :--- | :---: |
| **Wave 0** | `xtask/**` + 全部 20 个 `Cargo.toml` | 新增 `< 2s` `xtask check-arch` 与 `verify --skip-matrix`；`xtask/src/audit.rs` 拆为 `audit/{mod,common,purity,boundaries,neutrality,docs}.rs`；`SK-AR-02` 改为 Fail-Closed `[package.metadata.svrkit]` 元数据声明驱动；`G2` 扩展覆盖全部 `src/lib.rs` 与 `src/**/mod.rs` 并禁止 `<topic>.rs` + `<topic>/` 并存；新增 `G7`（禁 `pure`/`proto`/`protocol` 模块名）与 Markdown 文档链接/路径/Feature 审计。 | 已完成 |
| **Wave 1** | `crates/kernel/{core,config,runtime,http}/**` | 私有化 `EpochSecs`/`EpochMicros` 并新增零 I/O `svrkit_core::Clock` Trait；`EpochClock` 实现 `Clock` 并反转 `OutboxStore`（RPITIT）+ `DynOutboxStore`；`readiness/pure.rs` → `readiness/state.rs`；解散 `config/src/pure.rs` 为 `env_policy.rs` + `validation.rs`；`svrkit-http::auth_header` 下沉纯 Basic/Bearer/ASCII 头解析并统一字符集。 | 已完成 |
| **Wave 2** | `crates/infra/{sqlite,postgres,object-store,http-client,openapi,axum}/**` | 溶解 `sqlite`/`postgres` `pure.rs` 与 `openapi/src/pure/`；重命名 `SqliteOutboxPoolStore` / `PgOutboxPoolStore`；排空 5 处重型 `mod.rs` 为纯薄门面；移除 `http-client` 中 `pub use reqwest` 与 `pub use transport::client`；`object-store` SigV4 改接 `EpochSecs` 并统一 `ObjectStorage` + `DynObjectStorage`；补齐 `svrkit-axum` 包根扁平重导出及 `ReplyWithEtag::from_idempotent` / `project_idempotent_execution`。 | 已完成 |
| **Wave 3** | `crates/mech/{iam,ledger,payment,workflow,notify,llm,mcp-gateway}/**` | 全仓消除 `pure/`、`proto/`、`protocol/` 目录并排空 9 处非薄 `mod.rs`（`G2`/`G7` 棘轮归零）；`iam` 删除 `IamClock` 切换 `core::Clock`；`ledger`/`payment` 私有化 `LedgerAccount`/`LedgerHold`/`PostedJournal`/`PaymentIntent`/`RefundIntent` 字段并经 `try_from_persisted` + `#[serde(try_from = "...")]` 收口，SQL 适配器拆分为 `{sqlite,postgres}/{mod,ddl,codec,store,pool,tests}.rs`（具名行结构体，移除冗余 `*_schema_migration`）；统一 `NotificationChannel`/`PaymentGateway`/`BearerVerifier`/`IdentityAuthenticator` + `Dyn*` 双轨范式。 | 已完成 |
| **Wave 4** | `Cargo.toml`、`src/**`、`examples/**`、`tests/**`、`compat/**`、`README.md`、`docs/**` | 升级至 `0.5.0`；更新 `examples/modular-fcis-api/commands.rs` 采用 `ReplyWithEtag::from_idempotent`；适配 `tests/integration.rs` 与 `compat/`；校准 `README.md`、`docs/architecture.md`、`docs/dop-fcis-guide.md`、`docs/downstream/{sport,tproject}.md`、新增 `docs/migration/0.4-to-0.5.md`，清零 `DOCS_AUDIT_ALLOWLIST`。 | 已完成 |

---

## 0. `0.4.0` 研发计划与交付验收记录（S0–S10）

### 0.1 已锁定的架构决策（D1–D7）

| 编号 | 决策 |
| :--- | :--- |
| **D1** | 一次性破坏性发布 `0.4.0`，删除全部 37 个 `#[deprecated]` 过渡项，仅维护一份 `0.3-to-0.4.md`。 |
| **D2** | 仓内重构不拆仓，按 `[package.metadata.svrkit].role` 划分为 `crates/{kernel,infra,mech,host}/*` 四级角色（`R1–R5`），兼容契约迁入不发布的 `compat/`，下游文档迁入 `docs/downstream/`。 |
| **D3** | 适配器归机制自身所有；每个持久化机制（`iam`、`ledger`、`payment`、`workflow`）提供原子操作 `port.rs`、内存参考实现与共享 `testing::contract` 套件，SQL 实现降为参考实现。 |
| **D4** | 解散 `svrkit-auth`：CSRF 迁入 `svrkit-http::csrf`，凭证/会话/RFC 9700 刷新轮换并入 `svrkit-iam::proto`。 |
| **D5** | 数据库驱动包（`svrkit-sqlite`、`svrkit-postgres`）仅保留基础设施表（`_schema_migrations`、`idempotency_receipts`、`outbox_jobs`，由 `R5` DDL 白名单锁定）。 |
| **D6** | `HttpDefaults.max_in_flight = Some(512)` 静态固定默认值（不按主机动态推导），立即拒绝返 `503 SERVICE_NOT_READY` + `Retry-After: 1`，豁免 `/health/live` 与 `/health/ready`，`bare()` 关闭护栏；组级 `ConcurrencyBudget` 外置于 `header_timeout` 保证 `503`/`408` 确定性语义。 |
| **D7** | `telemetry`（`TracingConfig::new(LogFormat)`，零 `config` 依赖）与 `rustls-ring` 下沉至 `svrkit-runtime`；新增 `http-client-oidc` 取代 `iam-oidc`。 |

### 0.2 S0–S10 分阶段实施与交付状态

| 阶段 | 交付内容 | 状态 |
| :--- | :--- | :---: |
| **S0 基线** | 锁定 Rust `1.101` MSRV 与严苛 `[workspace.lints]`（`expect_used`/`indexing_slicing`/`panic`/`async_fn_in_trait`/`await_holding_lock`）。 | 已完成 |
| **S1 门禁可信** | `xtask` 入口统一注入 `--locked`；表驱动 `PG_GATE_TARGETS` 覆盖 `postgres --all-features` 及各持久化机制 PG 契约；按 `Running` 分段解析 workspace 测试输出消除 3 次重复执行。 | 已完成 |
| **S2 弃用清零** | 移除全部 37 个 `#[deprecated]` 项；统一 SQLite 幂等文档与代码至 `idempotency_receipts` 并在迁移文档提供迁移 SQL。 | 已完成 |
| **S3 角色分层与门禁** | 纯 `git mv` 迁移至 `crates/{kernel,infra,mech,host}/*`、`compat/`、`docs/downstream/`；新增 `[package.metadata.svrkit].role` 与 `xtask/src/roles.rs`（`R1–R5` + README 版本同步）。 | 已完成 |
| **S4 内核瘦身** | `money`/`outbox` 加 Feature 门控；CSRF 迁入 `svrkit-http::csrf`；`telemetry`/`rustls-ring` 下沉至 `svrkit-runtime`；`http-client-oidc` 取代 `iam-oidc`；`EpochMs` 私有化并补充溢出安全算术方法。 | 已完成 |
| **S5 IAM 机制收拢** | ① 解散 `svrkit-auth` 并重构 `svrkit-iam::proto`；② 新增 `port.rs`/`engine.rs`/`testing/`；③ 强制会话记录 `EpochMs` + `try_new` 及借用视图 `#[non_exhaustive]` + `Grant::try_new`；④ 将 `sqlite/iam`、`postgres/iam`、`axum/iam.rs` 迁入 `svrkit-iam` 清零 `R2`/`R5` 债务；⑤ 新增静态泛型 `iam::tower::AuthenticateLayer`、`SqliteIamPoolStore`/`PgIamPoolStore` 共享契约与刷新轮换取消安全测试。 | 已完成 |
| **S6 其他机制端口化** | `workflow`/`ledger`/`payment` 补齐 `port.rs`、`testing` 内存参考实现、共享契约与 `PoolStore`（含 `workflow/tests/postgres_contracts.rs`）；`notify`/`llm` 统一 `port.rs`；`HttpBaseUrl` 下沉至 `svrkit-http` 使 `svrkit-llm --no-default-features` 零 Tokio；`svrkit-mcp-gateway` 默认零 Axum；补齐 `outbox` 认领取消安全测试；**退役旧目录层号 DAG 白名单**，`R2=R3=R4=R5=0`。 | 已完成 |
| **S7 默认有界** | `HttpDefaults.max_in_flight = Some(512)`、探针路由豁免、中途 Drop 释放许可与组级 `503`/`408` 确定性测试全通过。 | 已完成 |
| **S8 静态分发** | `McpGatewayLayer<V = ErasedBearerVerifier>` + `with_verifier` / `with_mcp_gateway_verifier` 静态分发 `AsyncBearerVerifier`，默认 API 零破坏。 | 已完成 |
| **S9 矩阵收敛** | 重构 `xtask/src/matrix.rs` 为覆盖 100% 公开 Feature 与 `sub-mechanism x adapter` 分支的精选矩阵（含未覆盖 Feature 失败关闭单测），跳过矩阵内重复 rustdoc 编译。 | 已完成 |
| **S10 文档收口与终验** | 同步 `AGENTS.md`、`src/lib.rs`、`docs/architecture.md`、`README.md`、`docs/migration/0.3-to-0.4.md` 与 `docs/rd-plan.md`，运行终验 `xtask verify`。 | 已完成 |

### 0.3 `0.4.0` 可复验标准命令

```bash
# 1. 一键架构不变量（R1-R5、G1-G6、纯核 AST、依赖隔离、fmt/clippy、全特性测试、精选矩阵）
cargo run --locked -p xtask -- verify

# 2. 全工作区 rustdoc 零警告与 README doctests
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --workspace --all-features
cargo test --locked -p svrkit --doc --all-features
cargo test --locked -p svrkit --doc --no-default-features --features server,testing

# 3. 条件真实 PostgreSQL 契约门禁（必须仅指向专用一次性测试库，严禁共享/生产库）
SVRKIT_TEST_PG_URL="postgres://postgres:postgres@127.0.0.1:5432/svrkit_disposable_test" \
  cargo run --locked -p xtask -- verify
```

> 注：本机环境未设置 `SVRKIT_TEST_PG_URL`，真实 PostgreSQL 集成测试在本次验收中显式记为 `skipped (SVRKIT_TEST_PG_URL unset)`，须在含一次性 PG 实例的 CI 环境中补跑上述命令 3。

---

## 以下为 `0.2` 历史交付与验收归档（2026-12-24）

- **历史状态（`0.2`）**：`WP-0A` / `WP-0B` ~ `WP-7` 已完成仓库内代码、文档、示例与契约测试交付，并通过主会话独立验收（**2026-12-24**）。
- **架构原则**：**小型稳定纯核 + 每组件独立纯决策 + 可选适配器 + 应用组合根**（DOP / FCIS 与 `3+1` 切片为推荐落地实践，不强造空心样板）。
- **角色分工**：
  - **Composer 2.5**：只读探索（源码、符号与契约基线盘点，不修改文件）。
  - **Neon High**：按工作包 `Owned Paths` 编码与模块测试（先纯核单测，后薄外壳与模块集成测试）。
  - **主会话（Orchestrator）**：跨包契约协调、共享根文件（`Cargo.toml`、`src/lib.rs`、`src/prelude.rs`）合入与最终独立验收。
- **关联文档**（通用架构、教程与迁移细节见各专项文档，本文不重复展开）：
  - 概览与 Feature 选型：[README](../README.md)
  - 依赖 DAG、`SK-AR-01..08`、洋葱层与安全默认：[架构设计规范](architecture.md)
  - L1/L2/L3 弹性 FCIS 与 `3+1` 切片示例：[DOP / FCIS 工程指南](dop-fcis-guide.md)
  - 下游渐进替换对照表：[`sport` 迁移指南](downstream/sport.md)｜[`tproject` 迁移指南](downstream/tproject.md)

---

## 1. 阶段交付总览与 `0.2.0` 兼容映射

### 1.1 默认 / 可选组件分阶段交付表

> 依赖箭头约定：**`A → B`** 表示 crate `A` 在 `[dependencies]`（**normal 生产依赖**）中直接依赖工作区 crate `B`；`cargo tree -e normal` 用于区分生产依赖与 `[dev-dependencies]`。所有可选适配器均**不依赖 `svrkit-host`**。

| 阶段 | 组件 / Crate | 属性 | 根 Feature | 直接 normal 依赖（`A → B`） | 核心职责 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **WP-0A/0B** | `svrkit`（根门面）+ `xtask` | 默认基线 | `default = ["http", "host"]` | 仅聚合子包，无外部 normal 依赖 | Workspace 拆分、保留 `0.2.0` API 与未提交 `config` 改动、机械门禁 |
| **WP-1** | `svrkit-core` | 默认基线（零 Tokio） | 常驻（含 `--no-default-features`） | 无工作区依赖 | 小型稳定纯核：时间值、`TypedId`、`ApplicationError`/`ProblemPolicy`、分页、幂等/重试、成熟密码库封装 |
| **WP-1** | `svrkit-auth` | 可选纯核（零 Tokio） | `auth` | `→ core` | CSRF 双提交、HMAC `SignedTokenCodec`、不透明会话与 RFC 9700 刷新重放吊销 |
| **WP-0B** | `svrkit-config` | 默认基线（零 Tokio） | 常驻 + 可选 `toml`, `dotenv` | 无工作区依赖 | 保留原未提交 `config` 改动：`TomlConfigLoader`、AST `${ENV}` 插值、`SecretString`、`RuntimeEnv`、`ConfigIssues` |
| **WP-2** | `svrkit-runtime` | 默认同步 / 可选异步 | 同步常驻；`runtime` 启 `tokio` | 无工作区依赖 | 同步 `clock`/`cancel`/`ReadinessState`；异步 `Lifecycle`、`TaskSupervisor`、`ReadinessRegistry`、`CpuPool`/`run_cpu` |
| **WP-3** | `svrkit-http` | 默认组件 | `http`（默认） | `→ core, runtime[tokio], auth(opt)` | `protocol/` 纯核、`RouteGroup`/`AppBuilder`、`ParsedJson`、RFC 9110/5987、有界 SSE、`security` |
| **WP-4** | `svrkit-host` | 默认组件 | `host`（默认）+ 可选 `telemetry*`/`rustls-ring` | `→ core, config, runtime[tokio], http` | `ServerHost` 双阶段排空、`/health/{live,ready}`、重导出 `runtime::Readiness*`、组合根显式遥测辅助 |
| **WP-4** | `svrkit-testing` | 可选测试支持 | `test-support`（建议 dev-dep） | `→ core, runtime[tokio], http, host` | `TestContext` 共享时钟、`TestHost` 全动词、`CookieJar`/CSRF、SSE 帧与 Problem 断言 |
| **WP-5A** | `svrkit-openapi` | 可选适配器 | `openapi`, `openapi-{utoipa,schemars,scalar}` | `→ core` | 零框架 JSON-AST OpenAPI 3.1 审计与安全闭合、Canonical JSON、可选框架与 Scalar 适配 |
| **WP-5B** | `svrkit-client` | 可选适配器 | `client`（别名 `ai-client`）, `client-router` | `→ config, runtime[tokio]` | `parse_clean_url`、OpenAI/Gemini 协议纯核、`JsonTransport`（`reqwest` & `from_router`）、兼容 `AiClient` |
| **WP-6A** | `svrkit-storage` | 可选适配器 | `s3-presign`（零 Tokio）, `storage` | `→ core, runtime[tokio](opt: backend)` | SigV4（`GET`/`PUT`/`HEAD`/`DELETE`）纯核、`LocalFsStorage`/`S3Storage`、读写舱壁与 Range 读 |
| **WP-6B** | `svrkit-db-sqlite` | 可选适配器 | `db-sqlite` | `→ core, runtime[tokio]` | 1 写 N 读 WAL 池、`WriteLockWaitStats`、SHA-256 迁移器、事务内状态+JSON 幂等外壳 |
| **WP-6B** | `svrkit-db-postgres` | 可选适配器 | `db-postgres` | `→ core, runtime[tokio]` | 硬化 `PgPool`、角色/迁移校验、`assert_unnest_bounds!`、`advisory_lock` 幂等、Fail-Closed 事务重试 |
| **WP-6C** | `svrkit-mcp` | 可选适配器 | `mcp` | `→ core, http` | Streamable HTTP 安全网关、RFC 9728 元数据、`McpErrorPolicy`、`rmcp::ErrorData` 脱敏映射 |
| **WP-7** | 文档 / 示例 / 兼容套件 | 仓库交付物 | 全矩阵 | — | `README`、`docs/*`、3 个可编译示例、`tests/compatibility/main.rs`、`xtask` 全矩阵升级 |

### 1.2 原 `0.2.0` 公开模块与 Feature 向后兼容对照

| 原 `0.2.0` 路径 / Feature | 现归属子包 / Feature | 兼容说明 |
| :--- | :--- | :--- |
| `svrkit::config`、`toml`、`dotenv` | `svrkit-config`（根重导出 `config`） | 拆包前未提交的 `src/config/{loader,template}.rs` 等改动已完整迁移保留，符号零破坏 |
| `svrkit::crypto`、`error`、`idempotency` | `svrkit-core`（根重导出同名模块） | 密码/编码底层换用成熟纯 Rust 库（`sha2`/`hmac`/`subtle`/`base64`），原签名与向量不变；保留 `sanitize_server_problem_fields`、`ErrorChain`、`evaluate_stored_idempotency` |
| `svrkit::cancel`、`clock`、`host::Readiness*` | `svrkit-runtime`（`host` 重导出 `Readiness*`） | `--no-default-features` 下 `cancel`/`clock`/`ReadinessState` 零 Tokio；`host` 路径保持 `0.2.0` 兼容 |
| `svrkit::http`、`default = ["http", "host"]` | `svrkit-http`、`svrkit-host` | 保留 `problem_json_response`、`HttpStack`、`ObservationConfig`、`AppBuilder`、`with_liveness_route`/`with_readiness_route`、`with_on_shutdown` |
| `svrkit::ai_client`、`ai-client` | `svrkit-client`（`ai-client = ["client"]`） | 保留旧 `AiClientError` **9 变体**及 `AiClient::new`/`post_json`/`extract_first_choice_*` 兼容；多协议与流式新 API 独立返回 `AiCallError`（`Transport` \| `Protocol`） |
| `svrkit::s3_presign`、`s3-presign` | `svrkit-storage`（纯同步子集） | 新增显式 UNIX 秒纯函数 `presign_put_url_unix` / `format_amz_timestamps_unix`，保留原 `SystemTime` 外壳签名 |
| `svrkit::testing`、`test-support` | `svrkit-testing` | 保留 `TestHost::new`/`with_clock` 兼容，新增共享时钟 `TestContext` 与全动词/SSE/CookieJar 能力 |

---

## 2. 架构门禁与关键语义验收关注点

### 2.1 `SK-AR-01..08` 门禁划分（完整细则见 [architecture.md](architecture.md)）

- **机械门禁（`xtask verify` + 编译器 + Clippy）**：
  - `SK-AR-01`（`cargo metadata` 单向无环 DAG + 可选适配器禁依 `host` + 根包不拉外部 normal 依赖）；
  - `SK-AR-02`（`Cargo.toml` + `syn` AST 校验纯核零异步/I/O/系统时钟/env；辅以 `cargo tree -e normal` 核验生产依赖隔离）；
  - `SK-AR-06`（编译期 `const assert!` 校验 `size_of::<ApplicationError>() == size_of::<usize>()` + `CorruptFact` 短路单测）；
  - `SK-AR-07`（`syn` AST 仅扫描库生产源码 `src/**` 与 `crates/**/src/**`，不对 `tests/compatibility/**` 与 `docs/**` 禁产品名）；
  - `SK-AR-08`（全工作区 `#![forbid(unsafe_code)]` + `clippy --all-targets --all-features -- -D warnings`）。
- **人工架构评审（不可仅由脚本替代）**：
  - `SK-AR-03`（跨项目差异采用值类型 `*Policy`/`*Spec` 而非滥用 `dyn Trait`）；
  - `SK-AR-04` / `SK-AR-05`（边界强类型化、DB 锁内禁止 `.await` `run_cpu` 或出站网络 I/O）；
  - 组合根单例归属（库代码绝不静默安装全局 `tracing` subscriber 或全局 `rustls::crypto::CryptoProvider`）。

### 2.2 已落实的关键语义修正与验收要点

1. **出站 URL 校验边界修正（`svrkit-client`）**：`parse_clean_url` **仅做基础 URL 语法卫生校验**（严格 `http`/`https`、非空 Host、禁账密/Query/Fragment），**不等于出站授权，不单独构成完整 SSRF 防护**；Host/IP/出口白名单策略必须由应用侧强制执行。
2. **`ProblemAlias` 脱敏后单次映射（`svrkit-core`）**：未知 `5xx` 经 Fail-Closed 脱敏为 `INTERNAL_ERROR` 后，`ProblemPolicy::with_aliases` 仅对脱敏后的公开码执行**至多一次顺序映射**（忽略空白、不链式递归、绝不还原被脱敏细节）；新日志默认走 Fail-Closed `SafeDiagnostic` 并保留 `0.2` `ErrorChain` 兼容。
3. **提取器与条件请求边界（`svrkit-http`）**：
   - `ParsedJson<Raw, Domain>` 仅将域校验/转换错误映射为 `422`（语法/结构错误 `400`、媒体类型 `415`、超体 `413`）；
   - `RequiredIdempotencyKey` 先去首尾 HTTP OWS，缺失返回 **`400 IDEMPOTENCY_KEY_REQUIRED`**（重复头返 `400 DUPLICATE_IDEMPOTENCY_KEY`），参数冲突按 `IdempotencyMismatchPolicy` 返 `422` 或旧 `409`；
   - `IfMatchVersion` 缺失返回 **`428 PRECONDITION_REQUIRED`**（不匹配返 `412`）；
   - 同时提供 `conditional_immutable_response` 与 **`conditional_cookie_response`**（Cookie 鉴权资源 `304` 保持 `private, no-cache` + `Vary: Cookie` + 真实 `Content-Length`，`HEAD` 短路不读体）；`405 Method Not Allowed` 携带 RFC 9110 `Allow` 头。
4. **`McpErrorPolicy` 与真实鉴权边界（`svrkit-mcp`）**：默认 `McpErrorPolicy::default()` 保持标准 `rmcp` 错误码与 `5xx`/`CorruptFact` `data: None` 脱敏，并允许消费端按策略定制映射/包装而不改变安全防线；**网关绝不以 `Authorization: Bearer` 头存在性代替鉴权**，调用方必须注入真实 `BearerVerifier`（`BearerAuthPolicy::Verified`）或显式 `BearerAuthPolicy::DelegatedToUpstream`。
5. **流式、并发与真实 PG 事务重试关注点**：
   - `CpuPool`/`run_cpu` 协作取消不强杀 OS 线程，**`OwnedSemaphorePermit` 由实际 `spawn_blocking` 闭包持有直至退出**；
   - SSE 强制有界背压（`Block`/`DropNewest`/`DisconnectSlowSubscriber`）、生产者与订阅分离（`SequencedSseHub` 断连不误杀生产者）、可控时钟 `ManualSseClock`；`RouteGroup` `ConcurrencyBudget` 覆盖完整响应体生命周期；
   - 事务重试仅限只读或显式可重放事务的 `RetryClass::Transient`，`CorruptFact` 短路 `Permanent`，提交未知失败归类 `RetryClass::UnknownOutcome` 严禁盲重试；
   - **真实 PostgreSQL 17.11 集成验收中发现并已修正**：批量幂等 SQL 修正为多列 `ROWS FROM (pg_catalog.unnest(...))` 形式，以及 `PgSessionConfig` 分离并各自安全钳制 `statement_timeout` 与 `lock_timeout`。

---

## 3. 工作包交付与可复验验收记录（`WP-0A` ~ `WP-7`）

### `WP-0A`：基线锁定与只读盘点

- **角色 / 依赖**：Composer 2.5（只读探索）→ 主会话签认｜前置：无
- **Owned Paths**：无（只读）
- **已实现交付**：锁定 `0.2.0` 拆包前公开符号表、Feature 矩阵、未提交 `config` 改动迁移清单及拆包前测试基线（`--all-features` **60 unit + 8 integration**；`--no-default-features` **19 unit + 1 integration**）。
- **已验证范围**：基线数量与公开导出核对完毕，未修改任何源码。

### `WP-0B`：Workspace 拆包、无损迁移与 `xtask` 机械门禁

- **角色 / 依赖**：Neon High（编码 + 测试）→ 主会话合入验收｜前置：`WP-0A`
- **Owned Paths**：`Cargo.toml`、`clippy.toml`、`xtask/**`、`crates/{core,auth,config,runtime,http,host,testing,client,storage}/**`、`src/**`、`tests/integration.rs`
- **已实现交付**：建立 Cargo Workspace 与 9 个首批子包（后续 `WP-5A`/`WP-6B`/`WP-6C` 补齐至 13 子包 + `xtask`）；无损迁移未提交 `config` 改动至 `svrkit-config`、同步 `clock`/`cancel` 及 `Readiness*` 至 `svrkit-runtime`、旧 `ai_client`/`s3_presign` 过渡安放至 `svrkit-client`/`svrkit-storage`；构建 `xtask` 实现 `SK-AR-01`/`02`/`07`/`08` 与 `cargo tree -e normal` 隔离校验。
- **可复验 AC**：`cargo run --locked -p xtask -- verify` 退出码 `0`；原有 8 个 `tests/integration.rs` 回归全绿；`cargo tree -p svrkit --no-default-features -e normal` 零 Tokio。

### `WP-1`：`svrkit-core` 小型稳定内核与独立纯 `svrkit-auth`

- **角色 / 依赖**：Neon High｜前置：`WP-0B`｜根导出由主会话合入
- **Owned Paths**：`crates/core/**`、`crates/auth/**`
- **已实现交付与关键符号**：
  - `svrkit-core`：成熟密码/编码库封装（`sha256*`/`hmac_sha256`/`constant_time_eq`/`base64*`）；`EpochMicros`/`EpochMs`/`EpochSecs`、`TypedId<Tag>` + `define_id_type!`、`IdempotencyKey`/`IdempotencyScope`/`IdempotencyPolicy`、`PureOrigin`；指针大小 `ApplicationError`、`CorruptFact`、`ValidationErrors`、`ProblemPolicy` + `ProblemAlias` + `render_problem`、`SafeDiagnostic`、`PageLimit`/`GridPage`/`encode_bounded_json_cursor`；`IdempotencyMismatchPolicy::{Rejected422, Conflict409}`、`RetryClass::{Transient, Permanent, UnknownOutcome}`、`CommitPhase`、`classify_sqlstate_in_phase`。
  - `svrkit-auth`：`derive_csrf_token`/`verify_csrf_token`、`SignedTokenCodec`、`evaluate_access_session`、`decide_refresh_rotation`（RFC 9700 `RefreshDecision::{Rotated, RejectUnauthorized, RevokeFamilyAndReject}`）。
- **已验证范围与可复验 AC**：编译期断言 `size_of::<ApplicationError>() == size_of::<usize>()` 与 `size_of::<Result<(), ApplicationError>>() == size_of::<usize>()`；覆盖 `sport`/`tproject` Problem 黄金快照（小写镜像 `code`、`detail`/`title` 回退、`corrupt_fact` 脱敏、`ProblemAlias` 单次映射、显式 `type`/`requestId`）、RFC 9700 家族重放吊销及 `UnknownOutcome`/`CorruptFact` 分类；`cargo test -p svrkit-core -p svrkit-auth` 全绿。

### `WP-2`：`svrkit-runtime` 同步/双模取消、分级监督、多源就绪与 CPU 舱壁

- **角色 / 依赖**：Neon High（与 `WP-5A` 并行）｜前置：`WP-1`
- **Owned Paths**：`crates/runtime/**`
- **已实现交付与关键符号**：同步零 Tokio 常驻 `EpochClock`、`CancelToken`、`CancelOnDrop`、`ReadinessState`；`tokio` 特性下启用 `CancelToken::cancelled()`、`Lifecycle`、`ShutdownSignal`、`TaskSupervisor`（`spawn_critical` / `spawn_one_shot` + `OneShotFailurePolicy` / `spawn_periodic` + `PeriodicTask`）、多探针并发 `ReadinessRegistry`（兼容 `Readiness`/`ReadinessMonitor`/`ReadinessSnapshot`）、`CpuPool`/`run_cpu`/`try_run_cpu`/`CpuControl`（`OwnedSemaphorePermit` 移入 `spawn_blocking` 闭包持有，传播 `tracing::Span` 与 `Dispatch`）。
- **已验证范围与可复验 AC**：验证 `spawn_one_shot` 正常返回不触发 `early_exit`、`spawn_critical` 异常退出触发 `early_exit`、Drop `run_cpu` Future 后协作置位取消且 permit 直到闭包退出才归还、`ReadinessRegistry` 多探针超时/失败/过期/停机判定；`cargo test -p svrkit-runtime --no-default-features`（零 Tokio）与 `--all-features` 全绿。

### `WP-3`：`svrkit-http` 纯协议核、请求生命周期、路由组策略、SSE 与安全边界

- **角色 / 依赖**：Neon High｜前置：`WP-1`、`WP-2`
- **Owned Paths**：`crates/http/**`
- **已实现交付与关键符号**：按 `protocol/`、`routing/`、`request/`、`response/`、`middleware/`、`security/`、`admission.rs` 组织。
  - `protocol/`：RFC 9110 强/弱 ETag 与 `*`/列表解析比较（`parse_if_match_version`、`evaluate_if_match`、`evaluate_if_none_match`）、RFC 5987 `format_content_disposition_attachment`；
  - `request/`：Problem-JSON 化 `Json`/`Query`/`Path`、`ParsedJson<Raw, Domain>`（仅域校验错 `422`）、`OptionalIdempotencyKey`/`RequiredIdempotencyKey`（缺必填 `400 IDEMPOTENCY_KEY_REQUIRED`）、`IfMatchVersion`（缺失 `428`）/`IfMatchVersionAllowZero`、`PreconditionHeaders`；
  - `response/`：`ApiError`、`ProblemPolicyLayer`、`ReplyWithEtag<T>`、`conditional_immutable_response`、`conditional_cookie_response`、`attachment_response`、有界背压 SSE（`SseConfig`/`SseBackpressure`/`ManualSseClock`/`spawn_sse_response`/`SequencedSseHub`/`spawn_sequenced_sse_response`）；
  - `routing/` & `middleware/` & `security/`：泛型 `ServerModule<S>`/`RouteGroup<S>`/`AppBuilder<S>`、`HttpStack` + `ObservationConfig` 单 `http.request` Span、`with_problem_fallbacks`（`404` + RFC 9110 `405 Allow`）、`HttpMetricsCollector`、Keyed Token-Bucket `RateLimiter`、`SecurityHeadersConfig`、`__Host-` Cookie 与双凭证冲突拒绝、`Origin` + Double-Submit CSRF（`auth` 特性）、`concealed_not_found()`、`SecurityAuditSink`。
- **已验证范围与可复验 AC**：覆盖全部状态码契约（`400`/`404`/`405+Allow`/`408`/`412`/`413`/`415`/`422`/`428`/`429`）、异构 `RouteGroup` 隔离与单 Span 断言（`crates/http/tests/span_count.rs`）、RFC 9110 与 `conditional_cookie_response`、SSE 背压/断连解耦/可控时钟；`cargo test -p svrkit-http --no-default-features` 与 `--all-features` 全绿。

### `WP-4`：`svrkit-host` 组合根编排与 `svrkit-testing` 全功能测试宿主

- **角色 / 依赖**：Neon High（与 `WP-6C` 并行）｜前置：`WP-2`、`WP-3`｜根 `src/prelude.rs` 由主会话合入
- **Owned Paths**：`crates/host/**`、`crates/testing/**`
- **已实现交付与关键符号**：
  - `svrkit-host`：`ServerHost` / `HostBuild` 双阶段排空（`with_before_drain` / `with_after_drain` 及兼容别名 `with_on_shutdown`）、标准 `health_router`（`/health/live` `200 SERVICE_LIVE`、`/health/ready` `200 SERVICE_READY` / 脱敏 `503 SERVICE_NOT_READY`）、重导出 `runtime::Readiness*`；可选 `telemetry-tracing`（`try_init_tracing`）与 `rustls-ring`（`ensure_rustls_ring_provider`）仅由应用 `main` 显式调用。
  - `svrkit-testing`：`TestContext`（共享可推进 `EpochClock`、`HostContext`、`HttpMetricsCollector`）、`TestHost` 全动词、`CookieJar`、`TestCsrfConfig`、条件头与 `assert_problem`/`sse_frames`。
- **已验证范围与可复验 AC**：覆盖活跃 SSE 长连接下 `before_drain` 防排空死锁（`crates/host/tests/host_lifecycle.rs`）、独立进程校验 Ring 与其他 `CryptoProvider` 安装语义（`telemetry_ring_install.rs` / `telemetry_other_provider.rs`）、`TestContext::advance_clock` 同步推进应用与观测时钟；`cargo test -p svrkit-host -p svrkit-testing --all-features` 全绿。

### `WP-5A`：`svrkit-openapi` JSON-AST 契约治理与可选框架适配

- **角色 / 依赖**：Neon High（与 `WP-2` 并行）｜前置：`WP-1`
- **Owned Paths**：`crates/openapi/**`
- **已实现交付与关键符号**：零框架 JSON-AST 纯审计核（OpenAPI `3.1.x`、本地 `$ref` 可达性与孤儿 Schema、路径 kebab-case 策略、`{param}` 参数对称性、`operationId` 唯一性、`audit_security_closure` 完整支持顶层 `security` 继承/操作级覆盖/`[]` 匿名/`{}` 可选认证、Canonical JSON、`verify_or_export_openapi`）；可选特性 `utoipa`（`UtoipaMerger`）、`schemars` 归一化、`scalar`（不依赖 `host`）。
- **已验证范围与可复验 AC**：`crates/openapi/tests/audit_kernel.rs` 与 `adapters.rs` 覆盖全部诊断与安全语义分支；`cargo test -p svrkit-openapi --no-default-features` 与 `--all-features` 全绿。

### `WP-5B`：`svrkit-client` S2S 传输与流式 AI 客户端

- **角色 / 依赖**：Neon High（与 `WP-3`/`WP-6A`/`WP-6B` 并行）｜前置：`WP-1`、`WP-2`
- **Owned Paths**：`crates/client/**`
- **已实现交付与关键符号**：纯 URL 语法卫生校验 `parse_clean_url`（明确不等于完整 SSRF 防护）、OpenAI Chat Completions 与 Gemini `:generateContent` 请求/响应/SSE `data:` 纯解析器；`JsonTransport`（显式局部 `rustls` Ring + `webpki-roots`、禁重定向/自动重试、三级超时 `first_byte_timeout`/`chunk_idle_timeout`/`total_wall_timeout`、`max_response_bytes`、`CancelToken`、密钥脱敏；可选 `router` 特性支持 `from_router`/`from_handler` 零端口替身）；旧 `AiClientError`（9 变体）0.2 兼容与新 `AiCallError` 独立。
- **已验证范围与可复验 AC**：`crates/client/tests/compat_02.rs` 与内存路由测试覆盖 GET/POST/SSE 分块流/超时/取消/无全局 `CryptoProvider` 构造（**未连真实外部 AI 上游**）；`cargo test -p svrkit-client --no-default-features` 与 `--all-features` 全绿。

### `WP-6A`：`svrkit-storage` SigV4 纯核与对象存储外壳

- **角色 / 依赖**：Neon High（与 `WP-3`/`WP-5B`/`WP-6B` 并行）｜前置：`WP-1`、`WP-2`
- **Owned Paths**：`crates/storage/**`
- **已实现交付与关键符号**：零 Tokio SigV4 纯核（`PUT`/`GET`/`HEAD`/`DELETE` 预签名与请求头签名、显式 UNIX 秒、安全路径段、`content_addressed_key`、兼容 `0.2` `s3_presign`）；`backend` 特性提供 `ObjectStorage`（`LocalFsStorage` 原子临时文件写入与过期清理、`S3Storage`、读写 `Semaphore` 舱壁、SHA-256 校验、`get_range`、就绪探针，不依赖 `host`）。
- **已验证范围与可复验 AC**：覆盖标准 SigV4 向量、`LocalFs` 摘要校验与 `get_range` 越界（**未连真实 AWS S3/R2 远端**）；`cargo test -p svrkit-storage --no-default-features`（零 Tokio）与 `--all-features` 全绿。

### `WP-6B`：`svrkit-db-sqlite` 与 `svrkit-db-postgres` 数据库适配器

- **角色 / 依赖**：Neon High（与 `WP-3`/`WP-5B`/`WP-6A` 并行）｜前置：`WP-1`、`WP-2`
- **Owned Paths**：`crates/db-sqlite/**`、`crates/db-postgres/**`
- **已实现交付与关键符号**：
  - `svrkit-db-sqlite`：1 写 N 读 WAL 池（`PRAGMA query_only = ON`）与 `:memory:` 模式、`WriteLockWaitStats`、SHA-256 `_schema_migrations`（篡改报 `CorruptFact`）、事务内状态+JSON 幂等外壳、显式 `classify_rusqlite_error`。
  - `svrkit-db-postgres`：`PgPoolConfig::hardened`（`search_path = pg_catalog` + 分离并钳制 `statement_timeout`/`lock_timeout`/`idle_in_transaction_session_timeout` + `after_release` 脏事务淘汰）、`verify_runtime_role`、迁移清点、`assert_unnest_bounds!`、`PgIdempotencyStore`（`pg_advisory_xact_lock` + 多列 `ROWS FROM (pg_catalog.unnest(...))` 批量收据）、孤儿规则合规的 `classify_sqlx_error_in_phase`/`PgSqlxError` 与 `retry_read_only_tx`/`retry_idempotent_tx`（`UnknownOutcome` 不盲重试、`CorruptFact` 短路 `Permanent`）。
- **已验证范围与可复验 AC**：`crates/db-sqlite/tests/sqlite_integration.rs` 验证 WAL 并发读不阻塞写与防误写；`crates/db-postgres` 单测覆盖 SQL 钳制/分类/边界断言，且默认 ignored 的 5 个真实 PG 集成测试（`crates/db-postgres/tests/postgres.rs`）已在专用一次性 PostgreSQL 17.11 实例上实跑 `5/5` 通过（并据此修正多列 `ROWS FROM` 与分离语句/锁超时）。

### `WP-6C`：`svrkit-mcp` Streamable HTTP MCP 安全网关

- **角色 / 依赖**：Neon High（与 `WP-4` 并行）｜前置：`WP-1`、`WP-3`
- **Owned Paths**：`crates/mcp/**`
- **已实现交付与关键符号**：无状态 `McpGatewayLayer`（`Host`/`:authority` 与 `Origin` 白名单 `403`、禁 `Cookie` `401 + WWW-Authenticate`、含 chunked 的 `64 KiB` 体限 `413`、无条件 `no-store`）、显式 `BearerAuthPolicy::{Verified(Arc<dyn BearerVerifier>), DelegatedToUpstream}`、RFC 9728 `protected_resource_metadata_router`、`McpErrorPolicy` 与 `map_application_error_to_jsonrpc_with_policy`（映射真实 `rmcp::ErrorData`）。
- **已验证范围与可复验 AC**：`crates/mcp/tests/mcp_gateway.rs` 覆盖全部安全拒止与脱敏路径（**未连真实外部 OAuth 身份服务**）；`cargo tree -p svrkit-mcp -e normal` 不含 `svrkit-host`，默认 `svrkit` 不含 `rmcp`。

### `WP-7`：文档体系、可编译示例与受覆盖契约兼容终验

- **角色 / 依赖**：Neon High（文档/示例/兼容套件/xtask 升级）→ 主会话（合并根导出与独立终验）｜前置：`WP-0` ~ `WP-6`
- **Owned Paths**：`README.md`、`docs/{architecture,dop-fcis-guide}.md`、`docs/migration/{sport,tproject}.md`、`examples/**`、`tests/compatibility/**`、`xtask/**`
- **已实现交付**：
  - 完整文档：`README.md`、`docs/architecture.md`、`docs/dop-fcis-guide.md`、`docs/migration/{sport,tproject}.md`；
  - 3 个可编译带内置测试示例：`examples/minimal`（3 tests）、`examples/modular-fcis-api`（4 tests）、`examples/streaming-sse`（2 tests）；
  - Cargo 自动发现的双端受覆盖契约测试 `tests/compatibility/main.rs`（`sport_contracts.rs` **9** tests + `tproject_contracts.rs` **14** tests = **23** tests）；
  - `xtask/src/matrix.rs` 升级为先 `cargo check --lib` 再 `cargo test` 的完整动态矩阵 + doctest 数量断言 + `SVRKIT_TEST_PG_URL` 显式状态报告。
- **已验证范围与可复验 AC**：见第 4 节主会话独立验收证据。

---

## 4. 主会话独立验收证据与范围边界（2026-12-24）

### 4.1 验收环境与量化结果

- **验收环境**：Cargo `1.100.1` / `aarch64-apple-darwin`（`--locked`）
- **拆包前基线（`WP-0A`）**：`--all-features` **60** unit + **8** integration；`--no-default-features` **19** unit + **1** integration。
- **主会话独立验收记录（2026-12-24）**：

| 检查项 | 执行命令 / 条件 | 结果 | 关键统计说明 |
| :--- | :--- | :--- | :--- |
| **一键架构与全矩阵门禁** | `cargo run --locked -p xtask -- verify` | **exit 0** | 覆盖 DAG、`syn` AST、`cargo tree -e normal`、fmt、`clippy --all-targets --all-features -- -D warnings` 与完整测试矩阵 |
| **工作区全特性测试** | 上述 `xtask verify` 内执行（lib/bins/tests） | **319 passed** | 包含原 `tests/integration.rs` **8** 个与 `tests/compatibility` **23** 个（`sport` **9** + `tproject` **14**）为其子集，**不重复相加** |
| **独立 Feature 编译/测试矩阵** | `xtask verify` 逐项先 `check --lib` 后 `test` | **全绿** | 根包 **27 组**（无默认 1 + 默认 1 + 22 单开 + 2 组合 `toml,dotenv` 与 `http,auth` + 全开 1）+ 子包 **7 组**（基础 3 纯核组 + 6 个可选特性子包逐项 `--no-default-features`） |
| **文档测试（doctests）** | `--doc --workspace --all-features` | **20 passed** | 含 `README.md` 示例校验（高于门槛 `>= 10`） |
| **示例内置测试** | 3 个可编译示例 | **9 passed** | `minimal` **3** / `modular-fcis-api` **4** / `streaming-sse` **2** |
| **真实 PostgreSQL 集成测试** | 一次性 **PostgreSQL 17.11** 实例 + `SVRKIT_TEST_PG_URL` | **ran (passed) 5/5** | 覆盖默认 ignored 的 5 个 PG 集成测试；干净环境未设该变量时保持 ignored 并显式报告 `skipped` |
| **Rustdoc 零警告检查** | `RUSTDOCFLAGS='-D warnings' cargo doc --no-deps --workspace --all-features --locked` | **exit 0** | 全工作区公开文档与 intra-doc 链接零警告 |

### 4.2 可复验标准命令

```bash
# 1. 全仓架构不变量、依赖隔离 (-e normal)、fmt、clippy 与 27+7 独立矩阵一键验收
cargo run --locked -p xtask -- verify

# 2. 全工作区 Rustdoc 零警告校验
RUSTDOCFLAGS='-D warnings' cargo doc --no-deps --workspace --all-features --locked

# 3. 单独复核生产依赖隔离（排除 [dev-dependencies]）
cargo tree -p svrkit --no-default-features -e normal
cargo tree -p svrkit -e normal

# 4. 条件真实 PostgreSQL 集成测试（仅限专用一次性测试实例，禁止指向共享/生产库）
SVRKIT_TEST_PG_URL="postgres://postgres:postgres@127.0.0.1:5432/svrkit_disposable_test" \
  cargo test --locked -p svrkit-db-postgres --test postgres -- --ignored
```

### 4.3 未覆盖范围与接入前约束声明

1. **受覆盖契约 ≠ 外仓已完成迁移**：`tests/compatibility` 仅证明本仓库已覆盖声明的 23 项 `sport`/`tproject` 契约向量，**不宣称**两个外部业务仓已完成代码迁移或现网 100% 等价；外仓替换后仍须执行各自的下游端到端回归测试。
2. **外部云与身份服务未实连**：本仓库验收未连接真实 AWS S3 / Cloudflare R2、真实 OpenAI / Gemini 上游或真实外部 OAuth 身份提供方（均通过标准向量、内存路由或本地文件系统验证）。
3. **条件 PG 测试纪律**：未配置 `SVRKIT_TEST_PG_URL` 的干净环境中，5 个 PG 集成测试会显式报告 `skipped (SVRKIT_TEST_PG_URL unset)`；若需实跑，必须指向可销毁的专用一次性数据库实例。
4. **调用方安全落地责任**：接入 `svrkit-mcp` 时必须在服务端提供真实 `BearerVerifier` 或上游认证层；接入 `svrkit-client` 时必须在应用侧补充 Host/IP 出口授权策略；全局 `tracing` 与 `rustls` Provider 仅在应用二进制 `main` 中显式决定。
