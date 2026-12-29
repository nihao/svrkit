# `svrkit` (`0.9.0`) 全局术语表与词源统一规范（Glossary）

本文档是 `svrkit` 纯虚拟工作区的**唯一权威概念词表**，用于对齐全仓 API 命名、架构边界、文档表述与机械门禁（`xtask`）。

- **组织原则**：按**职责域正交分层**（架构与边界 → 纯核语义 → 异步运行时与停机 → HTTP 协议与 Web 引擎 → 存储与事务 → 认证与身份 → 出站 HTTP 与边缘能力 → 测试与验证 → 词尾与命名契约），每个概念只在一个权威域定义一次，跨层引用以全限定符号回链。
- **事实准则**：所有词条均对齐 `0.9.0` 现行代码；凡文档/代码存在局部漂移或尚未全局统一的事项，统一收录于第 [10 节](#10-全局统一审计与研发计划) 的研发计划中跟踪闭环。

---

## 目录

- [1. 架构、拓扑与工程方法论](#1-架构拓扑与工程方法论)
- [2. 纯核语义原语（`svrkit-core`）](#2-纯核语义原语svrkit-core)
- [3. 错误分类、重试与脱敏诊断（`svrkit-core` / `svrkit-web`）](#3-错误分类重试与脱敏诊断svrkit-core--svrkit-web)
- [4. 异步运行时、就绪探针与四阶段停机（`svrkit-core::runtime` / `svrkit-web::server`）](#4-异步运行时就绪探针与四阶段停机svrkit-coreruntime--svrkit-webserver)
- [5. HTTP 协议与硬化 Web 引擎（`svrkit-web`）](#5-http-协议与硬化-web-引擎svrkit-web)
- [6. 数据库引擎、幂等、发件箱与审计（`svrkit-db`）](#6-数据库引擎幂等发件箱与审计svrkit-db)
- [7. 认证与身份原语（`svrkit-authn`）](#7-认证与身份原语svrkit-authn)
- [8. 出站 HTTP 与边缘能力（`svrkit-http-client` / `svrkit-object-store` / `svrkit-openapi`）](#8-出站-http-与边缘能力svrkit-http-client--svrkit-object-store--svrkit-openapi)
- [9. 测试体系与全局命名契约（`svrkit-testing` / `xtask`）](#9-测试体系与全局命名契约svrkit-testing--xtask)
- [10. 全局统一审计与研发计划](#10-全局统一审计与研发计划)

---

## 1. 架构、拓扑与工程方法论

### 1.1 工作区三层角色（Role DAG）

工作区为纯虚拟工作区（无根 facade 包），每个成员在 `Cargo.toml` 的 `[package.metadata.svrkit].role` 声明单一角色，依赖方向由 [xtask/src/arch.rs](../xtask/src/arch.rs) 静态锁定：

| 术语 | 规范定义 | 对应成员与硬约束 |
| :--- | :--- | :--- |
| **`core`（纯核层）** | 领域与协议无关的基础抽象层；默认空特性零 Tokio、零网络/文件 I/O、零 `getrandom`、零 HTTP/SQL 协议符号。 | `svrkit-core`；仅允许依赖 `core` |
| **`capability`（能力层）** | 按共同闭包原则（CCP）内聚的服务端基础设施能力包；内部胶水类型一律 `pub(crate)`。 | 核心：`svrkit-web`、`svrkit-db`、`svrkit-authn`、`svrkit-http-client`；边缘：`svrkit-openapi`、`svrkit-object-store`；禁止依赖 `testing`/`example`/`tooling`；`svrkit-db` 禁止依赖 HTTP/Axum |
| **`testing`（测试层）** | 仅用于开发与集成测试的零端口内存测试底座。 | `svrkit-testing`（`publish = false`）；禁止依赖 `example`/`tooling` |
| **`example`（基准示例层）** | 验证 DX 里程碑的可运行参考服务（标准服务引入 `<= 5` 个 `svrkit-*` 依赖）。 | `examples/pg-service`、`examples/sqlite-service`（`publish = false`） |
| **`tooling`（治理工具层）** | 工作区机械守门人，执行 AST、拓扑、`cargo tree` 与全量测试门禁。 | `xtask`（`publish = false`，无工作区库依赖） |

### 1.2 核心设计范式与不变量

| 术语 | 英文 / 规则编号 | 规范定义 | 禁止反例 |
| :--- | :--- | :--- | :--- |
| **Sans-IO 纯核** | `SK-AR-02` | 纯决策与状态演进剥离异步运行时、外部 I/O、系统时钟与环境 RNG；时间与熵一律通过 `Clock` / `IdGenerator` 显式注入。 | 在纯模块中调用 `SystemTime::now()`、`Instant::now()`、`std::fs`、`std::net`、`std::env`、`ring::rand` |
| **产品中立性** | `SK-AR-07` | 底座源码、字面量与文档注释零业务产品/品牌词污染，零业务领域表假设。 | 源码或 doc 中出现具体下游产品代号或非基础设施表 DDL |
| **入口即解析** | Parse, don't validate | 安全/语法值对象在边界构造时完成一次性校验并固化不变量（100% 私有字段），内部消费方只接受已验证类型。 | 传递裸 `String` 并在深层业务重复 `validate_*` |
| **故障关闭** | Fail-Closed | 遇到未知错误、内部 `5xx`、数据损坏、模糊提交结果或未配置白名单时，默认拒绝、脱敏或阻断盲目重试。 | 向外透传原始 `.source()` / SQL 文本，或在未知提交结果时盲目重试 |
| **唯一标准写法** | One Canonical Way | 同一关注点全仓仅保留一条主路径与单一公开导入路径，移除薄包装套娃与历史过渡别名。 | 为同一类型暴露多条 `pub use` 或新增 `*TxContext` / `*ServiceApp` 薄封装 |
| **零运行时抹平** | DB-No-Erasure | 数据库后端物理隔离为原生 `pg` / `sqlite` 模块，`shared` 仅承载纯契约与通用 Worker，不为跨后端引入动态抹平枚举/句柄。 | `Db` / `DbTx` / `DbQuery` / `DbRow` 运行时抹平层 |
| **能力反转** | Capability Inversion | 存储事务（`PgTx` / `SqliteTx`）实现轻量环境 Trait（`PgTxEnv` / `SqliteTxEnv`），由基础设施与外部机制通过 blanket `*TxExt` 扩展原子共享同一物理事务。 | 外部机制自建独立连接池或 `*Store` / `*PoolStore` 包装 |
| **取消安全与 RAII 闭合** | Cancel Safety / RAII Drop | 异步中间件与状态机在任意 `.await` 挂起点被 `drop` 时，通过 `Drop` 守卫立即释放并发许可、取消标志与观测记录，零资源泄漏。 | 跨 `.await` 手动成对 `acquire` / `release`、使用 `tokio::task_local!` |
| **双分类配置** | Dual-Class Config / Policy | 扁平运行选项包（`*Config`：100% `pub` 字段 + `#[non_exhaustive]` + `Default`，禁 `with_*`）与含不变量的值对象（`*Policy`：100% 私有字段 + 构造校验）严格分离。 | 在 `*Config` 上提供机械 `with_*` builder，或在 `*Policy` 上暴露 `pub` 字段 |
| **弹性 FCIS（L1–L3）** | DOP / FCIS | 按业务复杂度弹性分层：`L1 Checked CRUD`（薄外壳直连事务）、`L2 Pure State Decision`（纯函数 `decide_*`）、`L3 Pure Kernel`（独立确定性协议/算法核）；L2/L3 推荐 `3+1` 纵向切片（`mod.rs` + `model.rs` / `load.rs` / `commands.rs` / `queries.rs`）。 | 为简单 CRUD 强造空心 `*Facts`/`Service` 层 |
| **薄 `mod.rs` 与单一布局** | `G2` / `G7` | `mod.rs` 仅允许文档、`mod` 声明与 `use`/`pub use`；禁止同目录同时存在 `<topic>.rs` 与 `<topic>/`。 | 在 `mod.rs` 中编写业务逻辑或混用双风格目录布局 |

---

## 2. 纯核语义原语（`svrkit-core`）

### 2.1 标识符、时间与主体

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **强类型 UUID 标识** | `svrkit_core::Id<Tag>` | 16 字节 `#[repr(transparent)]` `Copy` UUIDv7 标识；对标记类型 `Tag` 零 Trait 约束，防止跨实体 ID 混用。 |
| **有界符号标识** | `svrkit_core::SymbolId` | `1..=128` 字节（`MAX_ID_LEN`）严格 RFC 9110 §5.6.2 `tchar` 令牌（`is_valid_token`），不自动裁剪空白。 |
| **可见 ASCII 令牌** | `is_valid_visible_token` | `0x21..=0x7e` 非空可见 ASCII 序列，允许 `:`, `/`, `@` 等结构分隔符（用于操作名、Issuer URL、`PrincipalId`），禁止空白与控制字符。 |
| **显式熵源 / ID 生成器** | `IdGenerator` / `DeterministicIdGenerator` / `runtime::OsIdGenerator` | 生成 RFC 9562 UUIDv7 的显式熵抽象；纯核仅含 `DeterministicIdGenerator`，OS 熵源收敛在 `rt` Feature 下的 `OsIdGenerator`。 |
| **强类型 UTC 纪元时间戳** | `EpochSecs` / `EpochMs` / `EpochMicros` | `#[serde(transparent)]` `i64` UTC 纪元包装，提供显式 checked/saturating 算术与截断/向下取整（`trunc`/`floor`）单位转换。 |
| **墙钟抽象** | `Clock` / `runtime::EpochClock` | 显式注入的 UTC 墙钟接口（`Clock::now_ms`）；`EpochClock` 支持系统时钟与可控测试时钟（`fixed` / `advance`），区分于限流使用的单调时钟 `MonotonicClock`。 |
| **主体标识与分类** | `PrincipalId` / `PrincipalKind` | `PrincipalId` 为 `1..=128` 字节非空白可见 ASCII 演员标识；`PrincipalKind`（`User` / `Service` / `Client`）标记认证与审计边界上的主体类型。 |

> **正交区分：`Id<Tag>` vs `SymbolId` vs `PrincipalId`**
> - `Id<Tag>`：固定 16 字节内部实体主键（UUIDv7，按时间有序，`Copy`）。
> - `SymbolId`：协议/命名空间短符号（严格 RFC 9110 `tchar`，不含 `/`, `:`, `@`）。
> - `PrincipalId`：外部或内部认证主体标识（允许可见 ASCII 分隔符，承载租户/IdP 主体串）。

### 2.2 机密、规范化 JSON、配置与分页

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **机密包装** | `Secret<T>` / `SecretString` | 基于 `secrecy::SecretBox` 的零化内存与 `Debug` 恒输出 `"[REDACTED]"` 包装；支持 `Deserialize`、有意禁止 `Serialize`（防意外泄漏）；`SecretString` 为单次堆分配 `SecretBox<str>`，统一通过 `SecretString::new` 与 `expose_secret()` 访问。 |
| **规范化 JSON** | `CanonicalJson` / `to_canonical_json` / `canonical_serialize_sha256` | RFC 8785 风格的确定性 JSON 序列化与流式 SHA-256：递归按字典序排序所有对象键，免疫 `HashMap` 随机遍历序、结构体字段声明序与 `serde_json/preserve_order`。 |
| **运行环境边界** | `config::RuntimeEnv` | 封闭部署环境枚举：`Development` / `Test` / `Production`（拒绝拼写漂移）。 |
| **只读零 `setenv` 配置装载** | `config::{TomlConfigLoader, load_toml, ValidateConfig, ConfigIssues}` | TOML 配置 AST 级 `${ENV}` 标量感知插值 + 只读 `.env` 合并（严禁修改进程全局环境变量）+ 启动期错误全量聚合（`ConfigIssues`）。 |
| **仅密钥 `.env` 契约** | `validate_secret_env_template` / `validate_dotenv_allowlist` | `.env.example` 仅允许空占位符密钥键（`KEY=`），非机密运行参数必须落在 `config/*.toml`。 |
| **双轨分页** | `PageLimit` / `CursorPage<T, C>` / `NumberedPage<T>` | **轨道 A（游标/Keyset 分页）**：`CursorPage` + `PageLimit::fetch_limit()`（无溢出 `limit + 1` 前瞻）+ 有界无填充 Base64URL JSON 游标（`encode_bounded_json_cursor` / `decode_bounded_json_cursor`）；**轨道 B（1-based 编号分页）**：`NumberedPage` 提供溢出安全的 `total_pages` 与 `checked_offset`。 |
| **命名空间迁移** | `NamespacedMigration` / `MigrationReport` / `verify_namespaced_migrations` | 按正交 `(namespace, version)` 轨道声明与校验的数据库迁移契约（默认命名空间 `"app"`）；SHA-256 校验和自动规范 `\r\n -> \n`，并在未知历史、名称漂移、校验和篡改或乱序待执行时故障关闭。 |

---

## 3. 错误分类、重试与脱敏诊断（`svrkit-core` / `svrkit-web`）

### 3.1 协议无关错误与暴露分级

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **语义错误类别** | `ErrorKind` | 17 种协议无关语义分类（`BadRequest`、`Unauthenticated`、`Forbidden`、`NotFound`、`UnsupportedOperation`、`Timeout`、`Conflict`、`PreconditionFailed`、`PayloadTooLarge`、`UnsupportedMediaType`、`Validation`、`PreconditionRequired`、`RateLimited` 及 4 种内部故障 `Internal` / `BadGateway` / `Unavailable` / `GatewayTimeout`）。 |
| **应用错误** | `ApplicationError` | 严格 1 个指针宽度（`size_of::<ApplicationError>() == size_of::<usize>()`，`SK-AR-06` 编译期断言）；承载 `ErrorKind`、机器码 `code`、标题 `title`、可选 `detail`/`hint`、`invalid_parameters`、源错误链、不可降级暴露级别及两阶段重试快照。业务 Handler 与事务闭包统一以 `?` 穿透此类型。 |
| **错误暴露分级** | `ErrorExposure` | 只读协议渲染分级：`Public`（安全透传公开字段，永不透传 `.source()`）、`RedactedInternal`（内部故障默认脱敏）、`CorruptFact`（恒渲染为 `500 DATA_INTEGRITY_VIOLATION`）、`ServiceNotReady`（受信任静态 `503 SERVICE_NOT_READY`，仅透传静态标题）。 |
| **静态错误目录项** | `ErrorDefinition` | 不可伪造的静态错误定义（字段私有），内置受信任的 `ErrorDefinition::SERVICE_NOT_READY`。 |
| **持久化事实损坏** | `DataIntegrityError` | 数据库/存储层事实违反不变量（损坏 JSON、未知枚举、校验和断裂、异常影响行数）；无论嵌套在 `.source()` 链多深，一律短路为 `ErrorExposure::CorruptFact`（不可降级于 `500`）与 `RetryClass::Permanent`（绝不重试）。 |
| **字段级校验聚合** | `ValidationErrors` / `InvalidParameter` | 一次性收集多字段域校验错误（支持嵌套前缀 `extend_prefixed` 与 `allowed_values`），无损转为 `ErrorKind::Validation`（HTTP `422`）。 |
| **脱敏诊断格式化器** | `SafeDiagnostic` / `DiagnosticRedactor` | 面向生产日志的故障关闭格式化器：沿 `.source()` 链调用可选 `DiagnosticRedactor`，未命中时输出静态安全占位（`redacted_diagnostic` / `data_integrity_violation(entity.field)`），避免日志泄漏密钥、SQL 或 PII。 |

### 3.2 阶段感知重试分类

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **重试分类** | `RetryClass` | 三元故障关闭枚举：`Transient`（明确瞬态，可对只读或幂等操作安全重试）、`Permanent`（逻辑/校验/未知错误或 `DataIntegrityError`，禁止重试）、`UnknownOutcome`（提交结果不确定，严禁盲目重试，须经幂等收据或状态对账恢复）。仅 `Transient` 使 `may_retry_safely() == true`。 |
| **提交阶段** | `CommitPhase` | 区分 `BeforeCommit`（回滚有保证，断连/冲突可判 `Transient`）与 `DuringCommit`（`COMMIT` 在途断连/超时升级为 `UnknownOutcome`）。 |
| **未知提交结果错误** | `UnknownOutcomeError` | 显式标记提交或外部变更结果模糊的错误类型；在错误链中优先级仅次于 `DataIntegrityError`。 |
| **重试分类契约** | `ClassifyRetry` / `SafeDiagnosticError` | `ClassifyRetry` 提供无阶段重试判断；`SafeDiagnosticError` 提供阶段感知 `retry_class(&self, phase: CommitPhase)`，供 `ApplicationError::internal_with_diagnostic(source)` 在构造时将 `(BeforeCommit, DuringCommit)` 两阶段结果快照至 `ApplicationErrorInner`，跨类型擦除保留重试语义。 |

> **优先级铁律（`classify_error_chain_in_phase`）**：
> `1. 链中任意深度的 DataIntegrityError -> Permanent` → `2. 链中任意深度的 UnknownOutcomeError -> UnknownOutcome` → `3. ApplicationError（含 retry_snapshot）/ std::io::Error 阶段分类` → `4. 未识别错误 -> Permanent`（Fail-Closed）。

---

## 4. 异步运行时、就绪探针与四阶段停机（`svrkit-core::runtime` / `svrkit-web::server`）

### 4.1 协作式生命周期与任务监管

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **协作取消令牌** | `CancellationToken` / `CancelOnDrop` / `CancelledError` | 零 Tokio 同步原子取消原语（`rt` 下支持异步等待）；`CancelOnDrop` 作为 RAII 守卫在 Future 被 drop 时立即触发取消。 |
| **进程生命周期** | `Lifecycle` / `ShutdownSignal` / `ShutdownListener` | 进程级单向停机广播中枢；调用 `begin_shutdown()` 后同步切换停机标志并通知所有 `ShutdownSignal` 监听者。 |
| **分级后台任务监管器** | `TaskSupervisor<E>` / `OneShotFailurePolicy` / `PeriodicTask` | 统一托管三类后台任务：`spawn_critical`（任一退出或失败立即触发 `early_exit` 与进程停机）、`spawn_one_shot_with_policy`（支持 `TriggerEarlyExit` 或 `LogOnly`）、`spawn_periodic`（基于 `MissedTickBehavior::Skip` 的非重叠周期任务，支持确定性抖动与停机行为控制）；Drop 时自动 abort 残留任务。 |
| **有界阻塞执行器** | `BlockingExecutor` / `BlockingExecutorConfig` / `BlockingContext` | 基于 `Semaphore` 限制并发 `spawn_blocking` 数量（默认 `16`）；将许可移入阻塞闭包内直至真正返回/unwind 才释放，并在调用方 Future 被取消时借 `CancelOnDrop` 触发 `BlockingContext::checkpoint()` 协作退出，自动透传当前 `tracing` Dispatch 与 Span。 |
| **显式遥测初始化** | `TelemetryConfig` / `LogFormat` / `try_init_tracing` | 库代码永不隐式安装全局 `tracing` 订阅器；由组合根经 `Server::init_tracing()` 或 `try_init_tracing` 显式幂等初始化（开发环境默认 `Compact`，生产环境解析为 `Json`）。 |
| **定时器安全夹紧** | `MAX_TIMER_DURATION` / `clamp_timer_duration` / `checked_deadline` | 将过长超时夹紧在安全上限（30 年）内，防止 Tokio 定时器溢出 panic。 |

### 4.2 多探针就绪状态机

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **就绪状态机与注册表** | `ReadinessState`（纯核）/ `ReadinessRegistry`（异步） | 后台定期刷新（默认 `5s`）依赖探针并缓存快照，对外提供无锁快路径读；超过 `max_age`（默认 `15s`）自动判为 `ProbeStale`（故障关闭）。 |
| **探针关键级别** | `ProbeCriticality` / `ProbeSpec` | `Critical`（失败/超时/待检/过期导致整机未就绪 `503`）vs `NonCritical`（仅标记 `Degraded`，保持就绪 `200`）。 |
| **就绪状态码与快照** | `ReadinessCode` / `ReadinessSnapshot` / `ReadinessReport` | `Ready` / `Degraded` / `ShuttingDown` / `ProbePending` / `ProbeFailed` / `ProbeTimedOut` / `ProbeStale`；对外仅暴露脱敏静态 `public_reason()`，内部保留 `ProbeDiagnostic`。 |

### 4.3 服务宿主与四阶段 LIFO 优雅停机

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **硬化 HTTP 宿主** | `Server` / `ServerConfig` / `ServerParts` | 基于 `hyper-util` H1/H2 自动协商宿主：内置 H1 Slowloris 防护（`http1_header_read_timeout = 10s`、`http1_max_buf_size = 64 KiB`）与 H2 Rapid Reset 防护（`max_concurrent_streams = 128`、`max_local_error_reset_streams = 100`、Keep-Alive PING）。 |
| **启动作用域** | `RuntimeScope` | `Server::run(|rt| ...)` 预分配的生命周期装配句柄，暴露 `lifecycle`、`shutdown`、`readiness` 及唯一资源托管入口 `rt.manage(name, timeout, res, probe_fn, close_fn)` / `rt.manage_without_probe` / `rt.spawn_worker`。即使启动回调中途 `?` 返回错误，已注册的 `on_close` 钩子仍按 LIFO 析构，杜绝半初始化泄漏。 |
| **四阶段 LIFO 停机** | `before_drain` → `drain` → `after_drain` → `supervisor` → `on_close` | **Stage 1（触发与卸载）**：收到 OS 信号或关键任务 `early_exit` → `lifecycle.begin_shutdown()` 置 `/health/ready` 为 `503` 并关闭监听套接字；**Stage 2（连接排空）**：在 `drain_timeout`（默认 `30s`）内并发执行 `before_drain`（正序，用于关闭 SSE Hub）与 `GracefulShutdown` 连接排空；**Stage 3（后台收敛）**：在 `cleanup_timeout` 内执行 `after_drain`（逆序 LIFO）并 `supervisor.join_all()`；**Stage 4（资源释放）**：在 `close_timeout` 内按严格 LIFO（`ServerParts` 逆序 → `RuntimeScope` 逆序 → `Server` 逆序）执行 `on_close`（如关闭 DB 连接池），保证后台 Worker 尾写不会遭遇 `PoolClosed`。 |

---

## 5. HTTP 协议与硬化 Web 引擎（`svrkit-web`）

`svrkit-web` 内部通过 AST 门禁锁定严格单向模块 DAG：
`protocol`（零 I/O）`← layer`（Tower 0.5，零 Axum）`← extract / response / routing`（Axum 0.8）`← server`（`hyper-util` 宿主）。

### 5.1 纯 HTTP 协议语义（`svrkit_web::protocol`）

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **RFC 9457 问题详情** | `ProblemDetails` / `ProblemPolicy` / `ProblemAlias` / `TraceIds` | 标准化 `application/problem+json` 错误体渲染；`ProblemPolicy` 控制 URN 前缀与最多一次执行的脱敏后 `ProblemAlias` 映射；`5xx` 与 `CorruptFact` 永不可降级到 `4xx`。 |
| **规范 Web Origin** | `WebOrigin` / `OriginTlsPolicy` | 解析并规范化 `scheme://host[:port]`（省略默认端口、拒绝路径/查询/凭据）；按 `OriginTlsPolicy` 强制 HTTPS 策略。 |
| **允许主机名** | `AllowedHost` / `evaluate_host_and_authority` | 校验 `Host` 与请求 URI authority 一致性及白名单，防 Host Header 注入。 |
| **`__Host-` 硬化 Cookie** | `HostCookieAttributes` / `build_host_cookie_header` | 强制 RFC 6265bis `__Host-` 前缀不变量（必须 `Secure; Path=/`，禁止 `Domain` 属性）。 |
| **实体标签与条件请求** | `EntityTag` / `EntityTagCondition` / `evaluate_if_match` / `evaluate_if_none_match` | RFC 9110 强/弱 `ETag` 解析与 `If-Match`（乐观锁 `412`/`428`）/ `If-None-Match`（缓存命中 `304`）纯判定核。 |
| **双提交 CSRF 纯核** | `CsrfPolicy` / `CsrfBindingFormat` / `derive_csrf_token` / `verify_csrf_token` | 零 I/O 会话绑定 CSRF 派生与恒定时间校验：支持高熵 256-bit Cookie 的域隔离 SHA-256（`sha256_domain`）与通用会话 ID 的密钥 HMAC-SHA256（`hmac_sha256`）。 |
| **幂等冲突 HTTP 策略** | `IdempotencyMismatchPolicy` | 将纯核 `IdempotentExecution::Mismatch` 投影为 HTTP `422 Unprocessable Entity`（`Rejected422`，默认）或 `409 Conflict`（`Conflict409`），统一错误码 `IDEMPOTENCY_KEY_REUSED`。 |
| **WHATWG SSE 纯解码器** | `SseDecoder` / `SseFrame` / `SseItem` | 遵循 WHATWG Server-Sent Events 规范的有界流式解析器（默认单事件上限 `1 MiB`），区分完整事件帧 `SseFrame` 与心跳注释 `Comment`。 |
| **入站 Webhook 验签纯核** | `WebhookVerifier` / `HmacSha256WebhookVerifier` / `ReplayWindow` / `WebhookHeaders` | 同步验签抽象与时间窗防重放检查（默认 `300_000ms` = 5 分钟），由显式时间驱动。 |

### 5.2 Tower 横切治理中间件（`svrkit_web::layer`）

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **请求上下文管线** | `RequestContextLayer` / `RequestContextConfig` / `RequestContext` / `RequestContextHook` | 唯一外层单 Span（`http.request`）观测层，零 `tokio::task_local!`、零 `Box::pin`：解析 `correlation_id` / `request_id`（`CorrelationIdStrategy`）、将未匹配路由折叠为低基数常量 `UNMATCHED_ROUTE_LABEL`（`"__unmatched__"`）、消费响应扩展中的 `DiagnosticErrorExtension` 完成单次脱敏 `5xx` 日志与 `ProblemPolicy` 重渲染，并在 Drop 时触发 `RequestOutcome::Dropped`。 |
| **双池并发预算** | `ConcurrencyBudget` / `RequestConcurrencyBudget` / `StreamSubscriptionBudget` / `ConcurrencyLimitBodyLayer` / `AdmittedSlot` | 显式隔离短请求池（默认 `512`）与长连接流订阅池（默认 `256`，针对 `text/event-stream`），防止 SSE/流式订阅饿死常规 API；RAII 许可绑定至响应体流读完/Drop；`/health/live` 与 `/health/ready` 免控。 |
| **64 分片整数 GCRA 限流** | `ShardedGcraRateLimiter` / `ShardedGcraRateLimitLayer` / `RateLimitPolicy` / `MonotonicClock` | 64 分片无锁竞争、纯整数纳秒级通用信元速率算法（GCRA），使用单调时钟免疫 NTP 跳变；内置抗洪泛键驱逐（默认上限 `10_000` 键）与可插拔 `RateLimitKeyExtractor`。 |
| **可信代理策略** | `TrustedProxyPolicy` / `CidrRange` / `PeerIp` | 默认故障关闭 `direct()`（忽略客户端伪造的 `X-Forwarded-For`）；仅当直连对端命中配置 CIDR 时从右向左剥离代理链解析真实 `ClientIp`。 |
| **源站与 CSRF 守卫** | `OriginGuardLayer` / `OriginGuardPolicy` / `CsrfOriginGuardLayer` / `CsrfOriginGuardPolicy` / `CsrfEnforcementMode` | 针对非安全 HTTP 方法校验 `Origin` 白名单、冲突凭据（`Authorization` 与 `__Host-` 会话 Cookie 并存）及双提交 CSRF 令牌，并通过 `SecurityAuditSink` 发出结构化安全审计事件。 |
| **安全响应头与 CORS** | `SecurityHeadersLayer` / `SecurityHeadersConfig` / `HstsConfig` / `CorsPolicy` | 默认注入 `nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer` 及可选 HSTS；`CorsPolicy` 提供 `rest` / `mcp` / `stateless_post` 预设。 |
| **低基数 HTTP 指标** | `HttpMetricsCollector` / `HttpMetricsSnapshot` / `LatencyBuckets` | 内存原子指标收集器，路由标签上限 `MAX_TRACKED_ROUTE_LABELS`（`1024`），防止高基数内存膨胀。 |

### 5.3 Axum 提取器、响应与路由策略（`svrkit_web::{extract,response,routing}`）

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **统一零装箱鉴权** | `Authenticator` / `AuthLayer<A>` / `AuthService<S, A>` / `BearerAuth` / `AuthClaims<T>` / `OptionalAuthClaims<T>` | 静态泛型 + `pin_project!` 零 `Box::pin` 鉴权管线；`AuthClaims<T>` 在未挂载中间件时故障关闭返回 `401 UNAUTHENTICATED + Cache-Control: no-store`。 |
| **硬化基础提取器** | `Json<T>` / `ParsedJson<Raw, Domain>` / `Query<T>` / `Path<T>` / `ClientIp` / `PreconditionHeaders` / `CursorQuery` / `NumberedQuery` | 全部失败统一映射为脱敏 `ApiError`；`ParsedJson` 自动区分 JSON 语法/类型错误（`400`）与 `TryFrom` 领域校验错误（`422`）。 |
| **幂等提取器族** | `RequiredIdempotencyKey` / `OptionalIdempotencyKey` / `ExtractedIdempotencyKey` / `Idempotent<T>` | `RequiredIdempotencyKey` 为与显式领域 `operation` 配合的推荐入口；`Idempotent<T>` 提供一站式 `(METHOD <route>, key, mismatch_policy, canonical RequestDigest, body)` 提取。 |
| **入站 Webhook 提取器** | `WebhookVerifyLayer` / `WebhookVerifyPolicy` / `VerifiedWebhook` | 有界读取原始请求体（默认 `256 KiB`）、验签并检查重放窗口后向 Handler 提供已验证字节与元数据，不越权写库。 |
| **HTTP 错误响应器** | `ApiError` / `IntoApiResult` / `ProblemPolicyLayer` | `ApplicationError` 的 Axum 响应新类型：即使裸 `Router` 无外层中间件也立即渲染故障关闭 RFC 9457 响应体，并通过 `Response::extensions_mut()` 向外层 `RequestContextLayer` 传递 `Arc<dyn SafeDiagnosticError>`。 |
| **结构化与条件响应** | `Reply<T>` / `ReplyWithEtag<T>` / `project_idempotent_execution` | `Reply<T>` 默认携带 `Cache-Control: no-store`，支持 `Reply::from_idempotent` 自动投影重放头 `Idempotency-Replayed: true` 与冲突 `422`/`409`；`ReplyWithEtag` 封装 `ETag` 与条件 `304`。 |
| **有序零拷贝 SSE 中枢** | `SequencedSseHub` / `SequencedSseFrame` / `SseConfig` / `SseBackpressure` | 基于 `Arc` 零拷贝扇出与有界重放缓冲（支持 `Last-Event-ID` 断点续传）的 SSE 广播中心，内置心跳与慢消费者背压控制（`DropOldest` / 断开）。 |
| **原生路由策略扩展** | `RouterPolicyExt` / `HttpPolicyConfig` / `health_router` | 直接在原生 `axum::Router<S>` 上链式装配 `.with_auth(...)`、`.with_health_routes(...)`、`.with_http_policy(cfg)`（按规范顺序挂载 body 限制 `1 MiB`、双池并发预算、超时 `15s`、安全头、`404`/`405` Problem 回退与最外层 `RequestContextLayer`）。 |

---

## 6. 数据库引擎、幂等、发件箱与审计（`svrkit-db`）

`svrkit-db` 仅拥有 4 张基础设施表（由 AST 门禁 `R5` 白名单锁定）：`_schema_migrations`、`idempotency_receipts`、`outbox_jobs`、`audit_log_entries`。业务表全部由下游服务或外部机制通过独立 `NamespacedMigration` 管理。

### 6.1 后端隔离与事务环境

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **PostgreSQL 硬化连接池** | `pg::PgPoolHandle` / `pg::PgPoolConfig` / `pg::PgSessionConfig` / `pg::PgDatabaseConfig` | 默认 `PgSearchPath::CatalogOnly`（`SET search_path = pg_catalog`）、防无限阻塞的三级会话超时夹紧（`statement_timeout = 30s`、`lock_timeout = 5s`、`idle_in_transaction_session_timeout = 10s`）、默认关闭 SQL 语句日志。 |
| **PG 标识与 Schema 限定** | `pg::PgSchema` / `pg::QualifiedTable` / `pg::PgSearchPath` | 严格小写 PG 标识符（`1..=63` 字节 `[a-z_][a-z0-9_]*`）；全仓 PG SQL 受 `PG-Hygiene` AST 门禁强制要求 `"{schema}"."<table>"` 全限定。 |
| **PG 最小权限校验** | `pg::RuntimeRolePolicy` / `pg::TablePrivilegeRule` / `pg::verify_runtime_role` | 启动期核验 `current_user` 最小权限不变量（禁超管/角色继承/临时表/危险权限、按表分级只读/仅追加/可写/禁用）。 |
| **PG 原生时间戳** | `pg::PgTimestamptz` | 基于 `EpochMicros` 的 PG `TIMESTAMPTZ`（PG 纪元 2000-01-01）零 `chrono`/`time` 依赖编解码类型。 |
| **SQLite 1W+NR WAL 连接池** | `sqlite::SqlitePoolHandle` / `sqlite::SqlitePoolConfig` / `sqlite::ParsedSqliteUri` | 1 条 `BEGIN IMMEDIATE` 写连接池 + N 条 `PRAGMA query_only = ON` 读连接池（默认 `4`）+ WAL 模式；匿名 `:memory:` 自动隔离为唯一命名共享缓存 URI（`file:svrkit_mem_<uuid>?mode=memory&cache=shared`）消除读写自死锁。 |
| **事务环境（能力反转接缝）** | `pg::PgTx` / `pg::PgTxEnv` / `sqlite::SqliteTx` / `sqlite::SqliteTxEnv` | `DerefMut` 直通原生 `PgConnection`/`SqliteConnection`，同时携带 `clock()`、`id_generator()`、`principal()`、`correlation_id()`（PG 另含 `default_schema()`）；外部机制通过 blanket `impl<T: PgTxEnv + ?Sized> Pg*TxExt for T` 组合。 |
| **后端单一领域错误** | `pg::PgError` / `sqlite::SqliteError` | 每后端唯一错误类型，实现 `SafeDiagnosticError`（映射 PG `40001`/`40P01` 与 SQLite `SQLITE_BUSY`/`SQLITE_LOCKED`/`SQLITE_PROTOCOL` 为 `Transient`，提交期断连升级为 `UnknownCommitOutcome`），经 `From` 自动携带重试快照转为 `ApplicationError`。 |

### 6.2 事务性幂等（`svrkit_core::idempotency` + `svrkit_db::{pg,sqlite}::idempotency`）

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **幂等键与策略** | `IdempotencyKey` / `IdempotencyPolicy` / `IdempotencyKeyCharset` | 内置两种预设：`OPTIONAL_128_PRINTABLE`（可选、`<= 128` 可打印 ASCII）与 `REQUIRED_160_SAFE`（必填、`<= 160` `[A-Za-z0-9._:/-]`）。 |
| **主体隔离域** | `IdempotencyPrincipal` | 事务幂等强制按主体隔离：`Authenticated(&PrincipalId)`（`principal:<id>`）或后台任务显式声明的 `SystemScope(&str)`（`system:<scope>`），收据主键为 `(principal_scope, operation, idempotency_key)`。 |
| **规范请求摘要** | `RequestDigest` | 64 位小写 SHA-256 十六进制串，由 `RequestDigest::from_canonical_json` 对命令做规范化 JSON 哈希生成；提供 `from_legacy_json` 用于 `0.8 -> 0.9` 单轮 TTL 滚动升级兼容。 |
| **幂等收据与三态结果** | `IdempotencyReceipt<T>` / `IdempotentExecution<R>` | 收据存储 `(code: 100..=599, payload: T)`；执行结果统一返回三态 `Executed(R)` / `Replayed(R)` / `Mismatch`，业务参数冲突不混入 `Err`。 |
| **事务幂等驱动** | `idempotent_write_tx` / `IdempotentTxRequest` / `IdempotentTxConfig` / `IdempotentAttemptTransition` | 基于 Rust 2024 `AsyncFnMut` 的可重入事务幂等执行器：受 Sans-IO 状态机 `IdempotentAttemptTransition` 驱动，仅在 `BeforeCommit` 瞬态冲突（或明确的提交期冲突）时回滚重入（默认 `3` 次，上限 `10` 次），永不盲目重试 `DuringCommit` `UnknownOutcome`；默认收据 TTL `24h`（配合 `purge_expired_idempotency_receipts` 分批清理）。 |

### 6.3 事务发件箱与防篡改审计账本

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **事务发件箱（Outbox）** | `OutboxJobSpec` / `OutboxJob` / `OutboxTopic` / `OutboxStatus` / `OutboxRetryPolicy` / `TypedOutboxJob` | 与业务写操作在同一 ACID 事务内经 `tx.outbox().enqueue(&spec)` 落库，消除“写库成功但发消息失败”的双写不一致；支持 `dedup_key` 去重与 `TypedOutboxJob` 强类型载荷编解码。 |
| **并发发件箱工作器** | `OutboxWorker` / `OutboxWorkerConfig` / `OutboxStore` / `OutboxWakeup` | `Semaphore` 并发槽位受控领取 + `JoinSet` 每任务独立租约续期心跳（租约丢失立即中止）+ `OutboxWakeup` 进程内低延迟唤醒 + `has_due_jobs` 只读空闲探查（避免 SQLite 空闲轮询争用写锁）。 |
| **防篡改哈希链审计账本** | `pg::AuditEntryDraft` / `pg::AuditLogEntry` / `pg::PgAuditTxExt` / `pg::verify_audit_chain` | PostgreSQL 专属追加型审计表 `audit_log_entries`：按 `chain_key` 串行化链尾（创世前哈希为 64 个 `'0'`），基于规范化 JSON + 域分隔符 `svrkit.audit.v1` 计算 `entry_hash`，支持纯离线整链/分段篡改核验。 |

---

## 7. 认证与身份原语（`svrkit-authn`）

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **已验证主体** | `Principal` / `PrincipalSource` | 不可反序列化的信任边界值对象，组合 `(PrincipalId, PrincipalKind, PrincipalSource)`；`PrincipalSource` 记录上游认证来源（`OpaqueSession` / `SignedToken` / `OAuthToken` / `PasswordExchange` / `ServiceAssertion`）。 |
| **多密钥签名令牌编解码器** | `SignedTokenCodec` / `ExpiringClaims` | 默认零 Tokio 4 段 HMAC-SHA256 线格式 `<prefix>.<kid>.<payload>.<mac>`，支持无停机多密钥 `kid` 轮换、最大载荷上限（默认 `8 KiB`）、时钟容忍度上限（`<= 300s`）及标准 RFC 7519 `now >= exp` 过期判定。 |
| **不透明令牌哈希** | `hash_opaque_token` | 将高熵不透明令牌经 SHA-256 映射为不可逆摘要，服务端存储与检索永不落盘明文令牌。 |
| **身份上下文绑定** | `IdentityBinding` / `OwnedIdentityBinding` / `IdentityFact` / `VerifiedIdentity` / `evaluate_identity` | RFC 7519 / RFC 8707 标准 `(issuer, audience)` 严格二元组绑定校验，单调合并主体级 `revocation_watermark`，并支持通过 `evaluate_identity_with_claims` 注入业务自定义 Claims 谓词。 |
| **RFC 9700 刷新令牌轮换纯核** | `AccessSessionRecord` / `RefreshSessionRecord` / `RefreshRotationPolicy` / `decide_refresh_rotation` / `RefreshDecision` | 基于会话族代数计数器 `(family_id: Uuid, generation: u64)` 的全历史重放检测：任意旧代、篡改未来代或同代哈希不匹配立即输出 `RefreshDecision::RevokeFamilyAndReject`（`ReplayDetected`），要求调用方在同一数据库事务内提交全族吊销。 |
| **Argon2id 口令服务** | `credential::password`（纯核）/ `PasswordService`（`password + runtime`） | 纯核提供带参数上下界护栏（`VerifyBounds`）的 Argon2id 哈希与恒定时间校验；`PasswordService` 通过 `BlockingExecutor` 异步有界卸载 CPU 密集型口令计算。 |
| **Web 一等认证器** | `web::SignedTokenAuthenticator` / `web::OpaqueSessionAuthenticator<L>` / `web::OpaqueSessionLoader` / `web::AuthenticatedPrincipal` / `web::AuthnConfig` / `web::AuthnErrorPolicy` | 直接实现 `svrkit_web::Authenticator`：`SignedTokenAuthenticator` 返回 `std::future::Ready` 零分配验签；`AuthnErrorPolicy` 默认 `concealed()` 隐藏 `401` 细分子原因防枚举；`AuthenticatedPrincipal` 直接提取 `Principal`。 |

---

## 8. 出站 HTTP 与边缘能力（`svrkit-http-client` / `svrkit-object-store` / `svrkit-openapi`）

### 8.1 硬化出站 HTTP 客户端（`svrkit-http-client`）

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **基础 URL 语法值对象** | `HttpBaseUrl` | 严格语法卫生校验（仅 `http`/`https`、非空主机、禁 `userinfo@`/query/fragment/歧义路径段）；安全边界需额外配合 `OutboundUrlPolicy`。 |
| **出站 URL 与 SSRF/DNS-Rebinding 策略** | `OutboundUrlPolicy` / `PolicyDnsResolver` | 默认故障关闭：强制 `https://`、拒绝私有/环回/链路本地/CGNAT/NAT64/IMDS IP 及 `.local`/`.internal`、默认拒绝所有主机直至显式白名单；与 `PolicyDnsResolver` 配合在 DNS 解析后复核实际连接 IP 并在重定向逐跳重检。 |
| **硬化出站客户端** | `HttpClient` / `HttpClientConfig` / `HardenedClientConfig` / `RequestOptions` | 本地 `rustls`（`ring` + `webpki-roots`，不抢占进程全局 `CryptoProvider`）、默认 `no_proxy = true` 与 `max_redirects = 0`、独立三级超时（`first_byte_timeout = 12s`、`chunk_idle_timeout = 30s`、`total_wall_timeout = 60s`）及有界响应体读取（默认 `4 MiB`），错误脱敏永不回显 URL/凭据。 |
| **单飞令牌缓存** | `SingleflightTokenCache` / `FetchedToken` | 防惊群、取消安全的上游 `access_token` 并发刷新去重缓存；基于 `EpochClock` 毫秒级提前续期并支持 `401` 后安全失效。 |
| **OIDC 硬化传输** | `oidc::OidcHttpClient` / `oidc::OidcHttpConfig` | 实现 `oauth2` v5 `AsyncHttpClient` 的紧界出站客户端（默认连接 `1s`、总超时 `2s`、响应体上限 `64 KiB`、禁重定向/代理）。 |
| **出站状态码重试分类** | `classify_http_status` / `classify_http_status_code` | 将 HTTP 状态码映射为 `svrkit_core::RetryClass`（如 `429`/`503`/`504` 为 `Transient`）。 |

### 8.2 对象存储边缘包（`svrkit-object-store`）

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **对象键与内容寻址** | `ObjectKey` / `ObjectPrefix` / `Sha256Digest` / `content_addressed_key` | 校验路径段防穿越（单键 `<= 1024` 字节、单段 `<= 255` 字节）；支持基于 SHA-256 的不可变内容寻址键生成与读写完整性校验。 |
| **有界字节范围** | `ByteRange` / `ContentRange` | 闭区间字节范围与 `Content-Range` 解析，强制单次读取上限（默认 `16 MiB`）。 |
| **零 Tokio SigV4 签名核** | `presign_url_unix` / `sign_headers_unix` / `PresignedUrl` / `S3AddressingStyle` | 默认空特性零 Tokio 的 `AWS4-HMAC-SHA256` 预签名与请求头签名核（支持 `Auto` / Virtual-Host / Path-Style 寻址，预签名上限 7 天）；`PresignedUrl` 默认隐藏签名查询串，仅经 `expose_url()` 显式访问。 |
| **统一对象存储抽象与后端** | `ObjectStorage` / `ObjectStore` / `ObjectStoreConfig` / `LocalFsStorage` / `S3Storage` | 零虚表 RPITIT `ObjectStorage` 契约与正交特性后端（`local-fs` 原子写入/临时文件清理、`s3` 复用 `svrkit-http-client` 与 `quick-xml` 流式列举），内置读写分离并发许可（`StorageConcurrency`：默认 32 读 / 16 写）与对象大小上限（默认 `64 MiB`）。 |

### 8.3 OpenAPI 3.1 审计与导出边缘包（`svrkit-openapi`）

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **OpenAPI 3.1 JSON-AST 审计核** | `audit_openapi_31_with_policy` / `OpenApiAuditPolicy` / `OpenApiAuditIssue` | 零 Web 依赖的纯 `serde_json::Value` 结构审计：校验 OpenAPI 3.1 规范、`kebab-case` 路径、悬空/循环 `$ref`、孤立 Schema 及无类型对象。 |
| **安全闭合审计** | `audit_security_closure` / `PublicOpenApiPath` / `SecurityAuditIssue` | 验证文档中除显式声明的 `PublicOpenApiPath` 外，所有操作均受有效 `securitySchemes` 闭合保护，杜绝未鉴权接口泄漏。 |
| **规范快照防漂移** | `verify_or_export_openapi` / `evaluate_openapi_snapshot_drift` | 导出确定性规范化 JSON 快照并在 CI 校验字节级漂移。 |
| **框架与离线文档适配器** | `openapi_router` / `ScalarConfig` / `scalar_docs_router` / `UtoipaMerger` / `normalize_schema_for` | 装配期自动审计的 Axum JSON 路由、零外部 CDN / 零内联脚本的离线 CSP 安全 Scalar UI、故障关闭 `utoipa` 6 文档合并与 `schemars` 0.8 → OpenAPI 3.1 归一化。 |

---

## 9. 测试体系与全局命名契约（`svrkit-testing` / `xtask`）

### 9.1 内存测试与取消安全验证（`svrkit-testing`）

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **测试上下文与客户端** | `TestContext` / `TestClient` / `TestRequestBuilder` / `TestResponse` / `CookieJar` | 零 TCP 端口内存驱动 `axum::Router`，统一注入可控 `EpochClock`、`HttpMetricsCollector`、`CookieJar` 与自动化 `TestCsrfConfig` 双提交 CSRF 派生。 |
| **内存出站路由桥** | `RouterExchange` / `http_client_from_router` | 将 `svrkit-http-client::HttpClient` 直接对接内存 `axum::Router`，零端口测试出站重试、超时与 OIDC 流程。 |
| **逐 `.await` 取消安全矩阵** | `run_cancel_matrix` / `CancelMatrixPoll` / `YieldOnce` | 在 Future 的每一个 `Poll::Pending` 挂起点 `0..=N` 机械执行 early-drop 并回调 `assert_post_drop`，确保许可、锁、RAII 守卫与状态机无泄漏。 |

### 9.2 全局词尾与构造命名契约

为保证全仓 API 词源正交、读名知义，所有公开类型与方法遵循以下词尾契约：

| 词尾 / 形式 | 语义角色 | 封装与接口不变量 | 代表符号 |
| :--- | :--- | :--- | :--- |
| **`*Config`** | 扁平运行参数选项包 | 100% `pub` 字段 + `#[non_exhaustive]` + `impl Default`；禁 `pub fn with_*`；支持字段赋值或 serde 反序列化 + 校验（由 `xtask` AST 强门禁）。 | `ServerConfig`, `HttpPolicyConfig`, `PgPoolConfig`, `OutboxWorkerConfig`, `HttpClientConfig` |
| **`*Policy`** | 含安全/语义不变量的规则值对象 | 100% 私有字段（或纯枚举）；通过语义构造/解析方法固化不变量；允许有意义的受控 `with_*` 派生（由 `xtask` AST 强门禁）。 | `IdempotencyPolicy`, `RateLimitPolicy`, `OutboundUrlPolicy`, `OriginGuardPolicy`, `ProblemPolicy` |
| **`*Spec` / `*Draft`** | 写入/注册前的不可变输入描述符 | 描述待创建资源或作业的意图（校验后提交给执行器或存储层）。 | `ProbeSpec`, `OutboxJobSpec`, `AuditEntryDraft` |
| **`*Record` / `*Entry` / `*Receipt`** | 已持久化或已确认的只读事实快照 | 承载从存储读取的不可变行/记录/回执，供纯核判定或业务消费。 | `AccessSessionRecord`, `MigrationRecord`, `AuditLogEntry`, `IdempotencyReceipt` |
| **`*Outcome` / `*Decision`** | 纯决策核的多分支返回枚举 | `Outcome` 表征观察或执行后的事实结果；`Decision` 表征状态机输出的下一步指令。 | `IdempotencyOutcome`, `ProbeOutcome`, `RefreshDecision`, `RateLimitDecision`, `IdempotentAttemptDecision` |
| **`*Report` / `*Snapshot` / `*Summary`** | 聚合诊断、指标或批处理报告 | `Snapshot` 为瞬时一致性读视图；`Report` 为校验/迁移/清理报告；`Summary` 为批次统计。 | `ReadinessSnapshot`, `HttpMetricsSnapshot`, `MigrationReport`, `RoleVerificationReport`, `OutboxBatchSummary` |
| **`*Handle` / `*Store` / `*Repo`** | 有状态资源句柄与存储端口 | `*Handle` 为进程级可克隆池句柄；`*Store` 为后台 Worker 消费的持久化端口 Trait/实现；`*Repo` 为绑定 `&mut E: *TxEnv` 的短生命周期事务仓储视图。 | `PgPoolHandle`, `SqlitePoolHandle`, `OutboxStore`, `PgOutboxRepo`, `PgAuditRepo` |
| **`*TxEnv` / `*TxExt`** | 能力反转事务环境与 blanket 扩展 | 统一单事务原子组合接缝；外部机制只定义 `*TxExt` 而不包装事务类型。 | `PgTxEnv`, `SqliteTxEnv`, `PgOutboxTxExt`, `PgAuditTxExt` |
| **`*Layer` / `*Service`** | Tower 0.5 中间件与服务 | 保证 `poll_ready` 背压端到端传导与 `pin_project!` 零 `Box::pin`。 | `RequestContextLayer`, `AuthLayer`, `ConcurrencyLimitBodyLayer` |
| **`*Error`** | 结构化错误类型 | 每能力包（或每 DB 后端）对外收敛核心领域错误，禁止公开 `Result<_, String>`；需穿透重试分类的错误实现 `SafeDiagnosticError`。 | `ApplicationError`, `ApiError`, `PgError`, `SqliteError`, `TransportError`, `StorageError` |
| **`parse` vs `new` / `try_new`** | 构造器动词约定 | `parse(&str)`：从非结构化文本/线格式解析校验；`new(...)`：从强类型参数无失败构造（或带校验的受限值构造）；`try_new(...)`：从多字段参数构造并校验组合不变量。 | `PgSchema::parse`, `Id::parse`, `Principal::new`, `RateLimitPolicy::try_new` |

---

## 10. 全局统一审计、概念收敛清单与研发计划

结合 `0.9.0` 现行代码与文档的全仓核查，底座的核心拓扑与双分类 `*Config`/`*Policy` 主干已经收口，但在**概念表面积压缩（重复类型/双轨 API 收敛）**、**局部命名漂移**、**跨包契约贯通**与**机械门禁覆盖**上仍需收口。以下给出完整的审计清单、概念收敛决策表与三阶段研发计划。

### 10.1 概念收敛决策表（Convergence Inventory，5 类 17 项）

按 `AGENTS.md`「最小概念表面积 / One Canonical Way / 零薄包装」原则，以下 17 项重复概念、双轨入口与单行薄包装应按优先级收敛：

#### A. 概念重叠：直接合并或删除

| 编号 | 应收敛项（位置） | 保留的唯一规范 | 收敛理由 |
| :--- | :--- | :--- | :--- |
| **C-01** | `ReplyWithEtag<T>`（`svrkit-web`） | `Reply<T>`（`.with_etag` / `.with_etag_version` / `from_idempotent`） | 仅把 `etag` 从 `Option<String>` 改为必填的平行副本，重复整套响应构造与 `IntoResponse` 实现。 |
| **C-02** | `ClassifyRetry`（`svrkit-core::retry`） | `SafeDiagnosticError`（单参数 `CommitPhase`） | 无阶段重试即 `retry_class(CommitPhase::BeforeCommit)`，两个公开重试 Trait 并存造成调用歧义。 |
| **C-03** | `IdempotencyScope` / `IdempotencyScopeError` / `GLOBAL_SCOPE_KIND`（`svrkit-core`） | `IdempotencyPrincipal` + `IdempotencyPrincipalError` | `IdempotencyScope` 仅被单测使用，PG/SQLite 主路径统一为 `IdempotencyPrincipal`，却借用了 `IdempotencyScopeError`。 |
| **C-04** | `IdempotencyOutcome<T>` + `DigestBindingOutcome`（`svrkit-core`） | `IdempotentExecution<R>`（纯核辅助结果降级 `pub(crate)` 或合并） | 同一“新执行 / 重放 / 摘要冲突”语义在纯核与存储层拆为 3 个同构枚举。 |
| **C-05** | `MigrationRecord` + `AppliedMigrationRecord` + `verify_applied_migrations`（`svrkit-core`） | `NamespacedMigration` + `AppliedNamespacedMigration` + `verify_namespaced_migrations` | 单轨记录仅为 `verify_namespaced_migrations` 的内部辅助结构，对外暴露双套平行迁移类型。 |
| **C-06** | `ExtractedIdempotencyKey` + `Idempotent<T>`（`svrkit-web`） | `RequiredIdempotencyKey` + `OptionalIdempotencyKey`（配合显式领域 `operation`） | 现有 4 套提取器冗余；`Idempotent<T>` 将操作名绑定 HTTP 路由串，重命名路由会破坏幂等键并违背显式领域 `operation` 规范。 |

#### B. 资源 / 配置 / 时钟双轨：收敛为单一路径

| 编号 | 应收敛项（位置） | 保留的唯一规范 | 收敛理由 |
| :--- | :--- | :--- | :--- |
| **C-07** | `register_storage_readiness`（`svrkit-object-store`） | `RuntimeScope::manage(...)` | 保留的自由函数形成第二资源托管入口，与 `0.9.0` 移除 `ObjectStore::register_readiness_probe` 目标冲突。 |
| **C-08** | `PgDatabaseConfig` vs `PgPoolConfig` + `PgSessionConfig`（`svrkit-db::pg`） | 统一为单套可反序列化 `PgPoolConfig` | PG 侧 3 个 `*Config` 结构体并存，而 SQLite 侧仅 1 个 `SqlitePoolConfig`，配置形态不对称。 |
| **C-09** | `HardenedClientConfig`（`svrkit-http-client`） | `HttpClientConfig`（前者降级 `pub(crate)`） | 仅服务内部 `reqwest::Client` 装配，字段与 `HttpClientConfig` 高度重复。 |
| **C-10** | 分散的三套时钟：`MonotonicClock`（`web::layer`）+ `SseClock`/`ManualSseClock`（`web::response`） | `svrkit_core::runtime` 统一 `EpochClock`（墙钟）+ 统一 `MonotonicClock`（单调/定时器时钟） | 单调时钟与 SSE 手动时钟分散在不同子模块，`TestContext` 无法单点推进全部时间源。 |
| **C-11** | `DynObjectStorage`（`svrkit-object-store`） | `ObjectStore` 枚举句柄 + `ObjectStorage`（RPITIT） | `ObjectStore` 已用零虚表枚举统一后端，全套动态分发镜像 Trait 仅 1 个单测使用。 |

#### C. 同名异形工具函数、重复导出与过渡兼容窗口

| 编号 | 应收敛项（位置） | 保留的唯一规范 | 收敛理由 |
| :--- | :--- | :--- | :--- |
| **C-12** | `is_safe_http_method(&str)`（`svrkit-web::protocol::origin`） | `is_safe_method(&Method)` | 同义方法双版本并存，生产代码只使用 `is_safe_method`。 |
| **C-13** | `encode_sse_comment`（`svrkit-web::protocol::sse`） | `format_sse_comment`（调用方 `.into_bytes()`） | 纯 1 行 `.into_bytes()` 薄包装。 |
| **C-14** | `kind_status_code` / `status_code`（`svrkit-web::protocol::problem`） | `kind_http_status` / `http_status`（`StatusCode::as_u16()`） | 纯 1 行 `.as_u16()` 薄包装，4 函数压为 2 函数。 |
| **C-15** | `svrkit-core::config::loader` 8 个平铺 TOML/插值自由函数 | `load_toml`（快捷入口）+ `TomlConfigLoader`（完整入口） | 同一加载/插值能力平铺 15+ 公开函数与方法，`interpolate_*`/`try_interpolate_*` 成对重复。 |
| **C-16** | `svrkit-openapi` 根与子模块双路径导出（`crates/openapi/src/lib.rs`） | 单一规范导入路径（crate 根直接导出，内部实现模块私有化） | 当前每个符号同时经 `svrkit_openapi::<submod>::X` 与 `svrkit_openapi::X` 导出，违背单一导入路径门禁。 |
| **C-17** | `0.9.0` 幂等旧摘要双接受过渡族（`from_legacy_json`、`compute_legacy_payload_sha256*`、`evaluate_*_with_legacy`） | `RequestDigest::from_canonical_json` + `evaluate_idempotency_replay` | 仅用于 `0.8 -> 0.9` 单轮 24h TTL 滚动升级，窗口结束后整组移除。 |

---

### 10.2 命名漂移、契约缺口与门禁盲区清单（Audit Findings）

| 编号 | 类别 | 现行代码 / 文档位置 | 差距描述 | 目标统一态 |
| :--- | :--- | :--- | :--- | :--- |
| **G-01** | 错误命名漂移 | `crates/web/src/layer/cors.rs` (`CorsConfigError`)、`crates/web/src/protocol/csrf.rs` (`CsrfConfigError`)、`crates/web/src/layer/csrf.rs` (`CsrfGuardPolicyError`) | 对应类型均为 `*Policy`（`CorsPolicy`、`CsrfPolicy`、`CsrfOriginGuardPolicy`），错误名混用 `*ConfigError` 与缩略形式。 | 统一为 `CorsPolicyError`、`CsrfPolicyError`、`CsrfOriginGuardPolicyError`（`<PolicyName>Error`）。 |
| **G-02** | 字段命名漂移 | `crates/http-client/src/oidc.rs` (`OidcHttpConfig::outbound_url_policy`) vs `HttpClientConfig` / `HardenedClientConfig` / `S3StorageConfig` (`outbound_policy`) | 同一 `Option<OutboundUrlPolicy>` 字段在 3 处为 `outbound_policy`，在 `OidcHttpConfig` 为 `outbound_url_policy`（并保留 `with_outbound_url_policy`）。 | 全仓统一字段名为 `outbound_policy`。 |
| **G-03** | `ValidateConfig` 未贯通 | `crates/core/src/config/validation.rs`（仅 `ServerConfig` 实现 `ValidateConfig`） | `PgDatabaseConfig` 与 `ObjectStoreConfig` 手写同名 `validate(&self, issues: &mut ConfigIssues)`，却未 `impl ValidateConfig`，无法直接组合进 `load_toml`。 | 为所有可反序列化配置切片统一实现 `ValidateConfig`。 |
| **G-04** | 重试快照覆盖不全 | `TransportError`、`OidcHttpError`、`StorageError`、`PasswordServiceError` | 仅 `PgError` 与 `SqliteError` 实现 `SafeDiagnosticError` 并通过 `internal_with_diagnostic` 保留两阶段重试快照。 | 为上述能力包错误补齐 `SafeDiagnosticError` 并保留阶段感知重试分类。 |
| **G-05** | 公开裸字符串错误残余 | `crates/testing/src/csrf.rs` (`CustomCsrfDeriver`: `Result<String, String>`)、`crates/openapi/src/canonical_json.rs` (`decode_json_pointer_token`: `Result<String, &'static str>`)、`crates/object-store/src/list.rs` (`validate_cursor`: `Result<(), &'static str>`) | 存在公开 `Result<_, String>` 与裸 `&'static str` 错误。 | 替换为具名错误类型（`TestCsrfError` / `JsonPointerError` / `ListCursorError`），并由 `xtask` AST 锁定。 |
| **G-06** | 构造动词与封装不齐 | `try_new`（`AccessSessionRecord`、`RateLimitPolicy`、`OwnedIdentityBinding`）vs 可失败 `new -> Result`（`PageLimit`、`ByteRange`、`OutboxWorkerConfig`、`ScalarConfig`、`RefreshRotationPolicy`）；`SseReadLimits` 保留 `with_*` 且缺 `#[non_exhaustive]` | 可失败多参构造动词不统一；测试限额结构与配置规范不一致。 | 固化 `parse`（文本解析）/ `new`（不可失败）/ `try_new`（可失败组合校验）边界，对齐 `SseReadLimits`。 |
| **G-07** | 源码注释漂移 | `crates/db/src/pg/config.rs` L1 写 `(100% private fields + builders)`；`crates/web/src/extract/idempotency.rs` L152 写默认 `Conflict409`（实际默认 `Rejected422`） | 源码注释与 `0.9.0` 实现不一致（文档侧 `define_id_type!` 与 `internal_with_diagnostic` 已同步修正）。 | 修复源码注释，并将关键文档示例纳入 doctest 编译真值校验。 |
| **G-08** | `xtask` 机械门禁盲区 | `xtask/src/ast.rs` | 尚未机械扫描：① 公开 API `Result<_, String>`；② `tokio::task_local!`；③ `pub fn *_for_tests` 后门；④ 跨子模块重复公开导出。 | 在 `xtask/src/ast.rs` 补齐 AST 规则，使 `AGENTS.md` 静态红线 100% 机械化。 |

---

### 10.3 分阶段研发计划（Execution Roadmap）

#### Phase 1 — 非破坏性对齐、门禁补齐与内部冗余降级（立即可落地）

- **目标**：零对外破坏（或仅收紧无外部引用的内部积木），补齐契约与机械门禁，先消除文档/注释漂移与低摩擦薄包装。
- **具体任务**：
  1. **源码注释真值修复（G-07）**：修正 `crates/db/src/pg/config.rs` 模块头注释与 `crates/web/src/extract/idempotency.rs` 默认策略注释。
  2. **跨包契约补齐（G-03、G-04）**：
     - 为 `PgDatabaseConfig`、`ObjectStoreConfig` 实现 `ValidateConfig`；
     - 为 `TransportError`、`OidcHttpError`、`StorageError`、`PasswordServiceError` 实现 `SafeDiagnosticError` 并在 `From<*> for ApplicationError` 中通过 `internal_with_diagnostic` 保留阶段感知重试分类。
  3. **强化 `xtask` AST 机械门禁（G-08）**：新增全仓禁止 `tokio::task_local!`、`pub fn *_for_tests` 后门与公开 API `Result<_, String>` 检查（先收口 `CustomCsrfDeriver` 或同步在 Phase 1 替换为结构化错误）。
  4. **第一批低摩擦收敛（C-05、C-09、C-11、C-12、C-13、C-14）**：
     - `MigrationRecord` / `AppliedMigrationRecord` / `verify_applied_migrations` 收紧为 `pub(crate)`（仅保留 `NamespacedMigration` 轨道）；
     - `HardenedClientConfig` 收紧为 `pub(crate)`（仅保留 `HttpClientConfig`）；
     - 移除仅单测使用的 `DynObjectStorage`（统一使用 `ObjectStore` + `ObjectStorage`）；
     - 移除单行薄包装 `is_safe_http_method`、`encode_sse_comment`、`kind_status_code`、`status_code`。
- **验收标准**：`cargo run --locked -p xtask -- verify` 全绿；全量单测、集成测试与 Doctest 通过。

#### Phase 2 — 概念合并与词源全局收口（Breaking，规划至 `0.10.0`）

- **目标**：完成全部核心概念合并、错误/字段命名统一与过渡代码清理，达成 100% 正交词表与单一导入路径。
- **具体任务**：
  1. **核心概念合并（C-01、C-02、C-03、C-04、C-06、C-07）**：
     - 删除 `ReplyWithEtag<T>`，全仓统一 `Reply<T>::with_etag(...)`；
     - 删除 `ClassifyRetry`，全仓统一 `SafeDiagnosticError`；
     - 删除 `IdempotencyScope` / `GLOBAL_SCOPE_KIND`，收口为 `IdempotencyPrincipal` + `IdempotencyPrincipalError`；
     - 收口 `IdempotencyOutcome` / `DigestBindingOutcome` 至单一 `IdempotentExecution` 模型；
     - 幂等提取器收口为 `RequiredIdempotencyKey` + `OptionalIdempotencyKey`（移除 `ExtractedIdempotencyKey` 与 `Idempotent<T>`）；
     - 移除 `register_storage_readiness`，统一使用 `RuntimeScope::manage(...)`。
  2. **命名与错误签名统一（G-01、G-02、G-05、G-06）**：
     - `CorsConfigError` → `CorsPolicyError`、`CsrfConfigError` → `CsrfPolicyError`、`CsrfGuardPolicyError` → `CsrfOriginGuardPolicyError`；
     - `OidcHttpConfig::outbound_url_policy` → `outbound_policy`；
     - 将 `decode_json_pointer_token`、`validate_cursor` 等裸 `&'static str` 错误替换为具名错误类型，并收紧 `xtask` 门禁；
     - 统一可失败多参构造器为 `try_new` 并对齐 `SseReadLimits`。
  3. **单一导出路径与旧兼容清理（C-16、C-17）**：
     - 收口 `svrkit-openapi` 重复子模块/根重导出（单一导入路径）；
     - 在下游完成一轮 24h TTL 滚动升级后，删除 `0.9.0` 幂等旧摘要过渡族（`from_legacy_json`、`*_with_legacy`）。
- **验收标准**：输出 `docs/migration/0.9-to-0.10.md`；通过 `xtask verify`、`cargo hack check --workspace --each-feature` 与 `cargo deny`。

#### Phase 3 — 结构性收口与持续治理（中长期）

- **目标**：消除跨包结构性不对称，固化长期词表治理机制。
- **具体任务**：
  1. **PG 配置合流（C-08）**：将 `PgDatabaseConfig` / `PgPoolConfig` / `PgSessionConfig` 收敛为与 `SqlitePoolConfig` 对称的单套可反序列化配置。
  2. **时钟原语统一（C-10）**：将 `MonotonicClock` 与 `SseClock` 上收至 `svrkit-core::runtime`，使 `TestContext` 可单点推进墙钟与单调/定时器时钟。
  3. **配置装载入口精简（C-15）**：将 `svrkit-core::config::loader` 公开 API 精简为 `load_toml` + `TomlConfigLoader`，内部插值函数收紧为 `pub(crate)`。
  4. **持续评审与发版同步**：新增/变更任何公开类型前先校验 `docs/glossary.md` 词尾与正交性；每次发版同步更新 `docs/glossary.md` 与迁移文档。
