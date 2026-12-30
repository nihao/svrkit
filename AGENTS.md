# SvrKit — Agent Engineering Specification (`v0.9.0`)

`svrkit` 是安全、轻量、内聚的 Rust HTTP 服务端基础底座（纯虚拟工作区，无根 facade 包，零业务领域表结构假设）。核心设计准则：**最小概念表面积、高内聚低样板、默认有界且边界自洽**。业务机制与第三方厂商协议位于外部仓，通过稳定扩展接缝组合。

**架构裁决序（严格全序，冲突时自左向右优先）：**
`安全性与正确性不变量 > 调用方 DX 与最小概念表面积 > 单向内聚边界 > 标准词源一致性 > 最小依赖与可加 Feature`

## 1. Architectural Principles

* **扁平三层拓扑（`crates/<name>`，纯虚拟工作区）**：100% 外部依赖版本集中声明于根 `[workspace.dependencies]`；每个库包在 `[package.metadata.svrkit]` 显式声明三层角色（`core` / `capability` / `testing`）与纯洁性边界：
  * **`core`**（`svrkit-core`）：默认零 I/O / 零 Tokio 纯核（`Id<Tag>`、`Clock`/`EpochMs`、`Secret`、指针大小 `ApplicationError` 与阶段感知重试快照、幂等/迁移纯契约、只读零 `setenv` 配置）；异步运行时原语（`Lifecycle`、`TaskSupervisor`、`ReadinessRegistry`、`OsIdGenerator`）收敛在 `rt` 可选 Feature 下，遥测收敛在 `telemetry` 下。
  * **`capability`**（`svrkit-db`、`svrkit-web`、`svrkit-authn`、`svrkit-http-client` 及边缘包 `svrkit-openapi`、`svrkit-object-store`）：领域无关的服务端基础设施能力包，按共同闭包原则（CCP）内聚演进，内部胶水类型一律 `pub(crate)`：
    * `svrkit-db`：`shared/{idempotency,migration,outbox}` 承载共享纯契约与并发租约 fencing Outbox Worker，严禁引入跨后端动态抹平类型（如 `DbQuery`/`DbTx`/`DbRow`）；`#[cfg(feature = "postgres")] pub mod pg`（含纯离线审计链 `pg/audit_chain`）与 `#[cfg(feature = "sqlite")] pub mod sqlite` 物理隔离原生后端能力（PG 默认 `CatalogOnly` + 强制 `<schema>.` 命名空间限定；SQLite 1W+NR WAL 双池探活），并暴露 `PgTxEnv` / `SqliteTxEnv`、`OutboxStore`、`NamespacedMigration` 供外部机制通过 blanket `TxExt` 组合。
    * `svrkit-web`：单一内聚 Web 引擎，包内强制单向依赖门禁 `protocol`（零 I/O）`← layer`（Tower，零 Axum）`← response`（Axum）`← extract`（Axum）`← routing`（Axum）`← server`（`hyper-util` H1/H2 硬化 + `RuntimeScope` 四阶段 LIFO 停机），且全包生产代码严禁 `axum::middleware::from_fn`/`from_fn_with_state`；每个公开符号仅保留单一导入路径。
    * `svrkit-authn`：通用认证原语（多密钥 `kid` `SignedTokenCodec`、Argon2id、Opaque Session RFC 9700 刷新纯核）与 `svrkit_web::Authenticator` 一等实现。
    * `svrkit-http-client`：防 DNS-Rebinding 出站 HTTP 客户端、独立四级超时（`connect` / `first_byte` / `chunk_idle` / `total_wall`）、单飞令牌缓存与可选 OIDC 传输。
  * **`testing`**（`svrkit-testing`，`publish = false`）：零端口内存 `TestClient`、可控时钟与取消安全测试矩阵。
  * **概念压缩与架构证伪**：禁止制造不产生独立语义价值的薄包装层（如 `*TxContext`、`*ServiceApp`、双层 Bridge）。涉及新增 Crate、外部依赖或发现跨层泄漏、背压截断时，必须先指出根因并对齐重构方案。
* **唯一标准写法（One Canonical Way）**：
  * **启动装配**：`Server::from_config(&cfg)?.init_tracing()?.run(|rt| async move { ... })`
  * **资源托管**：`rt.manage(name, timeout, resource, probe_fn, close_fn)`（禁止在资源句柄上重复暴露 `register_readiness_probe`）
  * **数据库事务**：直接使用 `&mut PgTx` / `&mut SqliteTx`（实现 `PgTxEnv` / `SqliteTxEnv`）
  * **错误流转**：每包（或每 DB 后端）对外最多 1 个领域错误类型；`From<_> for ApplicationError` 必须通过 `ApplicationError::internal_with_diagnostic` / `corrupt_fact` 保留阶段感知重试分类，业务 Handler 与 `idempotent_write_tx` 闭包统一以 `ApplicationError` 一路 `?` 到底，零手写聚合错误枚举
  * **HTTP 鉴权**：`svrkit_web::Authenticator`（静态泛型零装箱 `pin_project!` `AuthLayer<A>`）+ `RouterPolicyExt::with_auth` + `AuthClaims<T>`
  * **HTTP 幂等**：`RequiredIdempotencyKey` + `Json<Cmd>` + `idempotent_write_tx`（Canonical JSON 摘要、显式领域 operation、摘要冲突默认 `422`）+ `Reply::from_idempotent_receipt`（或自定义投影 `Reply::from_idempotent`）
  * **配置双分类**：
    * **带不变量的安全/语法值对象**（`Id<Tag>`、`PgSchema`、`WebOrigin`、`SignedTokenCodec`、`RateLimitPolicy`、`*Policy`）：保持 100% 私有字段 + 构造校验（`Parse, don't validate`）；
    * **扁平运行配置选项包**（带公开字段的 `pub struct *Config`）：强制 `#[non_exhaustive]` + `impl Default`，通过字段赋值或 `serde` 反序列化 + `validate()` 使用，避免机械 `with_*` / getter 泛滥。
* **Sans-IO 纯核 + Tower / RAII 取消安全 + 故障关闭诊断**：
  * 纯决策与状态演进剥离异步运行时、外部 I/O 与系统时钟（`Clock` / `IdGenerator` 显式注入）。
  * 横切治理基于 `tower::Layer` / `Service`，保证 `poll_ready` 背压端到端传导；跨 `.await` 资源生命周期必须由 **RAII `Drop` 守卫** 析构闭合；**严禁 `unsafe`、严禁 `tokio::task_local!`、严禁 `*_for_tests` 后门、严禁公开 API 返回 `Result<_, String>`**。
  * `ApiError` 默认故障关闭渲染最小 RFC 9457 响应体，并通过 `Response::extensions_mut()` 传递 `Arc<dyn SafeDiagnosticError>` 供外层 `RequestContextLayer` 完成单次脱敏日志与受控渲染。
  * 严禁薄包装重导出桩文件、重型 `mod.rs`（`mod.rs` 仅允许文档、`mod` 与 `use`/`pub use`）及同级 `<topic>.rs` + `<topic>/` 双风格布局。
* **DX 里程碑验收准则（评审标尺，非 `xtask` 标量门禁）**：
  * 标准生产服务引入 `svrkit-*` 依赖 `<= 5` 个；
  * 完整「鉴权 + 校验 + 幂等写事务 + Outbox + 审计」业务 Handler `<= 25` 行，零手写聚合 Error 枚举；
  * 服务 `main.rs` 完整启动装配 `<= 30` 行直白代码。

## 2. Governance & Verification

* 语法基线、静态红线、三层依赖隔离、包内模块方向、薄 `mod.rs` / 单一布局、配置双分类、边缘包 `cargo tree` 隔离与 PG `<schema>.` 卫生由 `[workspace.lints]` 与 `xtask` 强制承载；合入前必须通过：
  * `cargo run --locked -p xtask -- verify`（涉及 PG 存储改动且具备测试实例时注入一次性 `SVRKIT_TEST_PG_URL`，在 `CatalogOnly` 模式 `search_path = pg_catalog` 下运行 `pg_core`、`pg_outbox` 与 `pg-service` 端到端契约测试）；
  * `cargo hack check --workspace --each-feature` 与 `cargo deny`（环境已安装时必跑）；
  * 逐 `.await` 挂起点的 `Future` drop 取消安全测试与外部机制扩展接缝契约测试。
* 门禁报错视为设计或实现缺陷信号——必须修复根因，严禁通过放宽配置、弱化门禁规则或删减契约断言换取通过。
