# `svrkit` (`0.9.0`) 全局术语表与词源统一规范（Glossary）

本文档是 `svrkit` 纯虚拟工作区的**唯一权威概念词表**，用于对齐全仓 API 命名、架构边界、文档表述与机械门禁（`xtask`）。

- **四大治理原则**：
  1. **完整（Complete）**：覆盖全部 8 个库包、2 个基准示例与 `xtask` 门禁涉及的每一个稳定公开概念、边界不变量、错误/重试语义及命名契约。
  2. **正交（Orthogonal）**：按职责域分层，每个概念只在唯一权威域定义一次；跨层关系通过全限定符号引用，并在边界处给出正交区分表。
  3. **收敛（Convergent）**：每个关注点维持 One Canonical Way（单一主路径、单一公开导入路径、零薄包装）；区分「规范目标态」与「现行代码 Gap」，不在词表中粉饰偏差。
  4. **业务语义明确（Unambiguous Semantics）**：词条直接表达服务端领域职责与故障/安全边界，区分运行选项包（`*Config`）、不变量策略（`*Policy`）、调用级参数（`*Options`）、写入描述符（`*Spec`/`*Draft`）、持久化事实（`*Record`/`*Entry`/`*Receipt`）与状态机输出（`*Outcome`/`*Decision`）。
- **事实准则**：正文词条全部对应 `0.9.0` 现行代码真值；`0.8 → 0.9` 历史收敛与审计闭环台账已归档于 [docs/archive/0.9-convergence-log.md](archive/0.9-convergence-log.md)。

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
- [10. 持续词表治理与演进备忘](#10-持续词表治理与演进备忘)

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
| **唯一标准写法** | One Canonical Way | 同一关注点全仓仅保留一条主路径与单一公开导入路径，移除薄包装与历史过渡别名。 | 为同一类型暴露多条 `pub use` 或新增 `*TxContext` / `*ServiceApp` 薄封装 |
| **零运行时抹平** | DB-No-Erasure | 数据库后端物理隔离为原生 `pg` / `sqlite` 模块，`shared` 仅承载纯契约与通用 Worker，不为跨后端引入动态抹平枚举/句柄。 | `Db` / `DbTx` / `DbQuery` / `DbRow` 运行时抹平层 |
| **能力反转** | Capability Inversion | 存储事务（`PgTx` / `SqliteTx`）实现轻量环境 Trait（`PgTxEnv` / `SqliteTxEnv`），由基础设施与外部机制通过 blanket `*TxExt` 扩展原子共享同一物理事务。 | 外部机制自建独立连接池或 `*Store` / `*PoolStore` 包装 |
| **取消安全与 RAII 闭合** | Cancel Safety / RAII Drop | 异步中间件与状态机在任意 `.await` 挂起点被 `drop` 时，通过 `Drop` 守卫立即释放并发许可、取消标志与观测记录，零资源泄漏。 | 跨 `.await` 手动成对 `acquire` / `release`、使用 `tokio::task_local!` |
| **配置与策略双分类** | Dual-Class Config / Policy | 扁平运行选项包（`*Config`：100% `pub` 字段 + `#[non_exhaustive]` + `Default`，禁 `with_*`）与含不变量的值对象（`*Policy`：100% 私有字段 + 构造校验）严格分离。 | 在 `*Config` 上提供机械 `with_*` builder，或在 `*Policy` 上暴露 `pub` 字段 |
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
| **显式熵源 / ID 生成器** | `IdGenerator` / `DeterministicIdGenerator` / `runtime::OsIdGenerator` / `runtime::OsRngError` | 生成 RFC 9562 UUIDv7 的显式熵抽象；纯核仅含 `DeterministicIdGenerator`，OS 熵源收敛在 `rt` Feature 下的 `OsIdGenerator`（优先使用 `OsIdGenerator::try_new` 在启动期对 OS 熵源故障关闭并初始化零化 256-bit 备用 PRF 密钥）。 |
| **强类型 UTC 纪元时间戳与公历转换** | `EpochSecs` / `EpochMs` / `EpochMicros` / `time::{days_from_civil, civil_from_days}` | `#[serde(transparent)]` `i64` UTC 纪元包装，提供显式 checked/saturating 算术与截断/向下取整（`trunc`/`floor`）单位转换；`time::{days_from_civil, civil_from_days}` 提供零 I/O 无依赖公历 `(year, month, day)` ↔ UNIX 天数转换（极端输入饱和夹紧年份防回绕）。 |
| **墙钟与单调时钟** | `Clock` / `runtime::EpochClock` / `runtime::{MonotonicClock, SystemMonotonicClock, ManualMonotonicClock}` | `EpochClock` 为显式注入的 UTC 墙钟（支持 `system` / `from_fn` / `fixed` + `advance` + 异步唤醒）；`MonotonicClock` 为免疫 NTP 跳变的单调纳秒时钟，由限流与 SSE 定时器共同复用，`TestContext::advance_clock` 单点同步推进墙钟与单调时钟。 |
| **主体标识与分类** | `PrincipalId` / `PrincipalKind` | `PrincipalId` 为 `1..=128` 字节非空白可见 ASCII 演员标识；`PrincipalKind`（`User` / `Service` / `Client`）标记认证与审计边界上的主体类型。 |
| **通用装箱异步别名** | `svrkit_core::BoxFuture<'a, T>` | `Pin<Box<dyn Future<Output = T> + Send + 'a>>`，仅用于必须类型擦除的动态扩展口（如 `OpaqueSessionLoader`）；静态泛型热路径（如 `AuthLayer` / `RequestContextLayer`）优先使用 `pin_project!` 零装箱。 |

> **正交区分：`Id<Tag>` vs `SymbolId` vs `PrincipalId`**
> - `Id<Tag>`：固定 16 字节内部实体主键（UUIDv7，按时间有序，`Copy`）。
> - `SymbolId`：协议/命名空间短符号（严格 RFC 9110 `tchar`，不含 `/`, `:`, `@`）。
> - `PrincipalId`：外部或内部认证主体标识（允许可见 ASCII 分隔符，承载租户/IdP 主体串）。

### 2.2 密码学工具、机密、规范化 JSON、配置与分页

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **密码学与编码纯原语** | `crypto::{Sha256Hasher, sha256, sha256_hex, sha256_slices, hmac_sha256, hmac_sha256_slices, constant_time_eq, hex_lower, base64url_encode, base64url_decode, base64_std_encode, base64_std_decode}` | 100% safe 纯 Rust 密码学与严格 RFC 4648 Base64 编解码（基于已审计 `sha2` / `hmac` / `subtle` / `base64`），`Sha256Hasher` 提供实现 `std::io::Write` 的增量流式 SHA-256 哈希器，供全仓签名、审计哈希、规范化 JSON、CSRF、SigV4 与游标编码统一复用。 |
| **机密包装** | `Secret<T>` / `SecretString` | 基于 `secrecy::SecretBox` 的零化内存与 `Debug` 恒输出 `"[REDACTED]"` 包装；支持 `Deserialize`、有意禁止 `Serialize`（防意外泄漏）；`SecretString` 为单次堆分配 `SecretBox<str>`，统一通过 `SecretString::new` 与 `expose_secret()` 访问（可选字段反序列化用 `deserialize_optional_secret`）。 |
| **规范化 JSON** | `CanonicalJson` / `to_canonical_json` / `to_canonical_json_pretty` / `canonical_json_sha256` / `canonical_serialize_sha256` | RFC 8785 风格的确定性 JSON 序列化与流式 SHA-256：递归按字典序排序所有对象键，免疫 `HashMap` 随机遍历序、结构体字段声明序与 `serde_json/preserve_order`。 |
| **运行环境边界** | `config::RuntimeEnv` | 封闭部署环境枚举：`Development` / `Test` / `Production`（拒绝拼写漂移）。 |
| **只读零 `setenv` 配置装载** | `config::{TomlConfigLoader, ConfigSource, load_toml, load_toml_with_map, ValidateConfig, ConfigIssues}` | TOML 配置 AST 级 `${ENV}` 标量感知插值 + 只读 `.env` 合并（`dotenv` Feature，严禁修改进程全局环境变量）+ 启动期错误全量聚合（`ConfigIssues`）。 |
| **仅密钥 `.env` 契约** | `validate_secret_env_template` / `validate_dotenv_allowlist` | `.env.example` 仅允许空占位符密钥键（`KEY=`），非机密运行参数必须落在 `config/*.toml`。 |
| **双轨分页** | `PageLimit` / `CursorPage<T, C>` / `NumberedPage<T>` | **轨道 A（游标/Keyset 分页）**：`CursorPage` + `PageLimit::fetch_limit()`（无溢出 `limit + 1` 前瞻）+ 有界无填充 Base64URL JSON 游标（`encode_bounded_json_cursor` / `decode_bounded_json_cursor`）；**轨道 B（1-based 编号分页）**：`NumberedPage` 提供溢出安全的 `total_pages` 与 `checked_offset`。 |
| **命名空间迁移** | `NamespacedMigration` / `AppliedNamespacedMigration` / `MigrationReport` / `MigrationVerificationError` / `verify_namespaced_migrations` | 按正交 `(namespace, version)` 轨道声明与校验的数据库迁移契约（默认命名空间 `"app"`）；`MigrationReport::newly_applied_entries` 按执行序记录 `(namespace, version)`，`MigrationVerificationError` 各变体携带精确 `namespace` 字段；SHA-256 校验和自动规范 `\r\n -> \n`，并在未知历史、名称漂移、校验和篡改或乱序待执行时故障关闭。 |

---

## 3. 错误分类、重试与脱敏诊断（`svrkit-core` / `svrkit-web`）

### 3.1 协议无关错误与暴露分级

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **语义错误类别** | `ErrorKind` | 17 种协议无关语义分类（13 种客户端/调用语义：`BadRequest`、`Unauthenticated`、`Forbidden`、`NotFound`、`UnsupportedOperation`、`Timeout`、`Conflict`、`PreconditionFailed`、`PayloadTooLarge`、`UnsupportedMediaType`、`Validation`、`PreconditionRequired`、`RateLimited`；4 种内部/上游故障：`Internal`、`BadGateway`、`Unavailable`、`GatewayTimeout`）。 |
| **应用错误** | `ApplicationError` | 严格 1 个指针宽度（`size_of::<ApplicationError>() == size_of::<usize>()`，`SK-AR-06` 编译期断言）；承载 `ErrorKind`、机器码 `code`、标题 `title`、可选 `detail`/`hint`、`invalid_parameters`、源错误链、不可降级暴露级别及两阶段重试快照。业务 Handler 与事务闭包统一以 `?` 穿透此类型。 |
| **错误暴露分级** | `ErrorExposure` | 只读协议渲染分级：`Public`（安全透传公开字段，永不透传 `.source()`）、`RedactedInternal`（内部故障默认脱敏）、`CorruptFact`（恒渲染为 `500 DATA_INTEGRITY_VIOLATION`）、`ServiceNotReady`（受信任静态 `503 SERVICE_NOT_READY`，仅透传静态标题）。 |
| **静态错误目录项** | `ErrorDefinition` | 不可伪造的静态错误定义（字段私有），内置受信任的 `ErrorDefinition::SERVICE_NOT_READY`。 |
| **持久化事实损坏** | `DataIntegrityError` | 数据库/存储层事实违反不变量（损坏 JSON、未知枚举、校验和断裂、异常影响行数）；无论嵌套在 `.source()` 链多深，一律短路为 `ErrorExposure::CorruptFact`（不可降级于 `500`）与 `RetryClass::Permanent`（绝不重试）。 |
| **字段级校验聚合** | `ValidationErrors` / `InvalidParameter` | 一次性收集多字段域校验错误（支持嵌套前缀 `extend_prefixed` 与 `allowed_values`），无损转为 `ErrorKind::Validation`（HTTP `422`）。 |
| **脱敏诊断格式化器** | `SafeDiagnostic` / `DiagnosticRedactor` / `DiagnosticFormatter` / `format_safe_diagnostic` | 面向生产日志的故障关闭格式化器：沿 `.source()` 链调用可选 `DiagnosticRedactor`，未命中时输出静态安全占位（`redacted_diagnostic` / `data_integrity_violation(entity.field)`），避免日志泄漏密钥、SQL 或 PII。 |

### 3.2 阶段感知重试分类

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **重试分类** | `RetryClass` | 三元故障关闭枚举：`Transient`（明确瞬态，可对只读或幂等操作安全重试）、`Permanent`（逻辑/校验/未知错误或 `DataIntegrityError`，禁止重试）、`UnknownOutcome`（提交结果不确定，严禁盲目重试，须经幂等收据或状态对账恢复）。仅 `Transient` 使 `may_retry_safely() == true`。 |
| **提交阶段** | `CommitPhase` | 区分 `BeforeCommit`（回滚有保证，断连/冲突可判 `Transient`）与 `DuringCommit`（`COMMIT` 在途断连/超时升级为 `UnknownOutcome`）。 |
| **未知提交结果错误** | `UnknownOutcomeError` | 显式标记提交或外部变更结果模糊的错误类型；在错误链中优先级仅次于 `DataIntegrityError`。 |
| **重试分类契约** | `SafeDiagnosticError` | 提供阶段感知 `retry_class(&self, phase: CommitPhase)`，供 `ApplicationError::internal_with_diagnostic(source)` 或任意 `ErrorKind` 上的 `ApplicationError::with_diagnostic_source(source)` 在构造时将 `(BeforeCommit, DuringCommit)` 两阶段结果快照至 `ApplicationErrorInner`，跨类型擦除完整保留重试语义。 |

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
| **有界阻塞执行器** | `BlockingExecutor` / `BlockingExecutorConfig` / `BlockingOptions` / `BlockingContext` / `BlockingError` / `BlockingExecutorStats` | 基于 `Semaphore` 限制并发 `spawn_blocking` 数量（默认 `16`）；将许可移入阻塞闭包内直至真正返回/unwind 才释放，并在调用方 Future 被取消时借 `CancelOnDrop` 触发 `BlockingContext::checkpoint()` 协作退出，自动透传当前 `tracing` Dispatch 与 Span；`BlockingError` 实现 `SafeDiagnosticError` 与 `From<BlockingError> for ApplicationError`（保留两阶段重试分类）。 |
| **显式遥测初始化** | `TelemetryConfig` / `LogFormat` / `TracingInitOutcome` / `try_init_tracing` | 库代码永不隐式安装全局 `tracing` 订阅器；由组合根经 `Server::init_tracing()` 或 `try_init_tracing` 显式幂等初始化（开发环境默认 `Compact`，生产环境解析为 `Json`）。 |
| **定时器安全夹紧** | `MAX_TIMER_DURATION` / `clamp_timer_duration` / `checked_deadline` | 将过长超时夹紧在安全上限（30 年）内，防止 Tokio 定时器溢出 panic。 |

### 4.2 多探针就绪状态机

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **就绪状态机与注册表** | `ReadinessState`（纯核）/ `ReadinessRegistry`（异步） | 后台定期刷新（默认 `5s`）依赖探针并缓存快照，对外提供无锁快路径读；超过 `max_age`（默认 `15s`）自动判为 `ProbeStale`（故障关闭）。 |
| **探针关键级别** | `ProbeCriticality` / `ProbeSpec` / `ProbeCheckResult` | `Critical`（失败/超时/待检/过期导致整机未就绪 `503`）vs `NonCritical`（仅标记 `Degraded`，保持就绪 `200`）。 |
| **就绪状态码与快照** | `ReadinessCode` / `ReadinessSnapshot` / `ReadinessReport` / `ProbeOutcome` | `Ready` / `Degraded` / `ShuttingDown` / `ProbePending` / `ProbeFailed` / `ProbeTimedOut` / `ProbeStale`；对外仅暴露脱敏静态 `public_reason()`，内部保留 `ProbeDiagnostic`。 |

### 4.3 服务宿主与四阶段 LIFO 优雅停机

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **硬化 HTTP 宿主** | `Server` / `ServerConfig` / `ServerParts` / `serve_with_graceful_shutdown` | 基于 `hyper-util` H1/H2 自动协商宿主：支持 `Server::with_clock` 注入显式墙钟；内置 H1 Slowloris 防护（`http1_header_read_timeout = 10s`、`http1_max_buf_size = 64 KiB`）与 H2 Rapid Reset 防护（`max_concurrent_streams = 128`、`max_local_error_reset_streams = 100`、Keep-Alive PING）。 |
| **启动作用域** | `RuntimeScope` | `Server::run(|rt| ...)` 预分配的生命周期装配句柄，暴露 `rt.clock()`、`lifecycle`、`shutdown`、`readiness` 及唯一资源托管入口 `rt.manage(name, timeout, res, probe_fn, close_fn)` / `rt.manage_without_probe` / `rt.spawn_worker`。即使启动回调中途 `?` 返回错误，已注册的 `on_close` 钩子仍按 LIFO 析构，杜绝半初始化泄漏。 |
| **四阶段 LIFO 停机** | `before_drain` → `drain` → `after_drain` → `supervisor` → `on_close` | **Stage 1（触发与卸载）**：收到 OS 信号或关键任务 `early_exit` → `lifecycle.begin_shutdown()` 置 `/health/ready` 为 `503` 并关闭监听套接字；**Stage 2（连接排空）**：在 `drain_timeout`（默认 `30s`）内并发执行 `before_drain`（正序，用于关闭 SSE Hub）与 `GracefulShutdown` 连接排空；**Stage 3（后台收敛）**：在 `cleanup_timeout` 内执行 `after_drain`（逆序 LIFO）并 `supervisor.join_all()`；**Stage 4（资源释放）**：在 `close_timeout` 内按严格 LIFO（`ServerParts` 逆序 → `RuntimeScope` 逆序 → `Server` 逆序）执行 `on_close`（如关闭 DB 连接池），保证后台 Worker 尾写不会遭遇 `PoolClosed`。 |

---

## 5. HTTP 协议与硬化 Web 引擎（`svrkit-web`）

`svrkit-web` 内部通过 AST 门禁锁定严格单向模块 DAG（且全包严禁 `axum::middleware::from_fn`/`from_fn_with_state`）：
`protocol`（零 I/O）`← layer`（Tower 0.5，零 Axum）`← response`（Axum 0.8）`← extract`（Axum 0.8）`← routing`（Axum 0.8）`← server`（`hyper-util` 宿主）。

### 5.1 纯 HTTP 协议语义（`svrkit_web::protocol`）

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **RFC 9457 问题详情** | `ProblemDetails` / `ProblemPolicy` / `ProblemRenderOptions` / `TraceIds` / `render_problem` | 标准化 `application/problem+json` 错误体渲染；`ProblemPolicy` 控制 URN 前缀、`requestId` 输出开关与脱敏 5xx 默认标题；`5xx` 与 `CorruptFact` 永不可降级到 `4xx`。 |
| **认证头与 Cookie/冲突凭据纯解析** | `parse_bearer_authorization` / `parse_basic_auth_str` / `valid_ascii_header_token` / `protocol::{single_header_value, extract_optional_bearer_token, extract_cookie_value, has_cookie_named, split_cookie_pair, check_conflicting_credentials}` | 零 I/O `Authorization: Bearer`/`Basic`、单值头、多 `Cookie` 头（按字节安全解析，忽略无关非 UTF-8 Cookie）与冲突凭据严格解析及字节上限校验（防畸形头与超长令牌 DoS）。 |
| **规范 Web Origin** | `WebOrigin` / `OriginTlsPolicy` / `evaluate_origin_allowlist` | 解析并规范化 `scheme://host[:port]`（省略默认端口、拒绝路径/查询/凭据）；按 `OriginTlsPolicy` 强制 HTTPS 策略。 |
| **允许主机名** | `AllowedHost` / `evaluate_host_and_authority` | 校验 `Host` 与请求 URI authority 一致性及白名单，防 Host Header 注入。 |
| **`__Host-` 硬化 Cookie** | `HostCookieAttributes` / `SameSite` / `build_host_cookie_header` / `build_clear_host_cookie_header` | 强制 RFC 6265bis `__Host-` 前缀不变量（必须 `Secure; Path=/`，禁止 `Domain` 属性）。 |
| **安全下载头** | `format_content_disposition_attachment` | 按 RFC 6266 / RFC 8187 生成安全 `Content-Disposition: attachment` 响应头，隔离控制字符与文件名注入。 |
| **实体标签与条件请求** | `EntityTag` / `EntityTagCondition` / `ConditionalMethod` / `evaluate_if_match` / `evaluate_if_none_match` | RFC 9110 强/弱 `ETag` 解析与 `If-Match`（乐观锁 `412`/`428`）/ `If-None-Match`（缓存命中 `304`）纯判定核。 |
| **双提交 CSRF 纯核** | `CsrfPolicy` / `CsrfBindingFormat` / `derive_csrf_token` / `verify_csrf_token` | 零 I/O 会话绑定 CSRF 派生与恒定时间校验：支持高熵 256-bit Cookie 的域隔离 SHA-256（`sha256_domain`）与通用会话 ID 的密钥 HMAC-SHA256（`hmac_sha256`）。 |
| **幂等冲突 HTTP 策略** | `IdempotencyMismatchPolicy` | 将纯核 `IdempotentExecution::Mismatch` 投影为 HTTP `422 Unprocessable Entity`（`Rejected422`，默认）或 `409 Conflict`（`Conflict409`），统一错误码 `IDEMPOTENCY_KEY_REUSED`。 |
| **WHATWG SSE 纯解码器** | `SseDecoder` / `SseFrame` / `SseItem` / `format_sse_comment` | 遵循 WHATWG Server-Sent Events 规范的有界流式解析器（默认单事件上限 `1 MiB`），区分完整事件帧 `SseFrame` 与心跳注释 `Comment`。 |
| **入站 Webhook 验签纯核** | `WebhookVerifier` / `HmacSha256WebhookVerifier` / `ReplayWindow` / `WebhookHeaders` / `VerifiedWebhookMeta` | 同步验签抽象与时间窗防重放检查（默认 `300_000ms` = 5 分钟），由显式时间驱动。 |

### 5.2 Tower 横切治理中间件（`svrkit_web::layer`）

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **请求上下文管线** | `RequestContextLayer` / `RequestContextConfig` / `RequestContext` / `RequestContextHook` / `RequestCompletion` / `RequestOutcome` / `ProblemObservation` | 唯一外层单 Span（`http.request`）观测层，零 `tokio::task_local!`、零 `Box::pin`：解析 `correlation_id` / `request_id`（`CorrelationIdStrategy`）、将未匹配路由折叠为低基数常量 `UNMATCHED_ROUTE_LABEL`（`"__unmatched__"`）、消费响应扩展中的 `DiagnosticErrorExtension` 完成单次脱敏 `5xx` 日志与 `ProblemPolicy` 重渲染，并在 Drop 时触发 `RequestOutcome::Dropped`。 |
| **双池并发预算** | `ConcurrencyBudget` / `RequestConcurrencyBudget` / `StreamSubscriptionBudget` / `ConcurrencyLimitBodyLayer` / `AdmittedSlot` | 显式隔离短请求池（默认 `512`）与长连接流订阅池（默认 `256`，针对 `text/event-stream`），防止 SSE/流式订阅饿死常规 API；RAII 许可绑定至响应体流读完/Drop；`/health/live` 与 `/health/ready` 免控。 |
| **64 分片整数 GCRA 限流** | `ShardedGcraRateLimiter` / `ShardedGcraRateLimitLayer` / `RateLimitPolicy` / `RateLimitDecision` / `RateLimitKeyExtractor` | 64 分片无锁竞争、纯整数纳秒级通用信元速率算法（GCRA），使用 `svrkit_core::runtime::MonotonicClock` 免疫 NTP 跳变；内置抗洪泛键驱逐（默认上限 `10_000` 键）。 |
| **可信代理策略** | `TrustedProxyPolicy` / `CidrRange` / `PeerIp` | 默认故障关闭 `direct()`（忽略客户端伪造的 `X-Forwarded-For`）；仅当直连对端命中配置 CIDR 时从右向左剥离代理链解析真实 `ClientIp`。 |
| **源站与 CSRF 守卫** | `OriginGuardLayer` / `OriginGuardPolicy` / `CsrfOriginGuardLayer` / `CsrfOriginGuardPolicy` / `CsrfEnforcementMode` / `SecurityAuditSink` | 针对非安全 HTTP 方法校验 `Origin` 白名单、冲突凭据（`Authorization` 与 `__Host-` 会话 Cookie 并存）及双提交 CSRF 令牌，并通过 `SecurityAuditSink`（`TracingSecurityAuditSink` / `NoopSecurityAuditSink`）发出结构化 `SecurityAuditEvent`。 |
| **安全响应头与 CORS** | `SecurityHeadersLayer` / `SecurityHeadersConfig` / `HstsConfig` / `CorsPolicy` / `CorsLayer` | 默认注入 `nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer` 及可选 HSTS；`CorsPolicy` 提供 `rest` / `mcp` / `stateless_post` 预设。 |
| **低基数 HTTP 指标** | `HttpMetricsCollector` / `HttpMetricsSnapshot` / `RouteMetricsSnapshot` / `LatencyBuckets` | 内存原子指标收集器，路由标签上限 `MAX_TRACKED_ROUTE_LABELS`（`1024`），防止高基数内存膨胀。 |

### 5.3 Axum 提取器、响应与路由策略（`svrkit_web::{extract,response,routing}`）

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **统一零装箱鉴权** | `Authenticator`（含 `has_credentials`）/ `AuthLayer<A>` / `AuthService<S, A>` / `BearerAuth` / `AuthClaims<T>` / `OptionalAuthClaims<T>` | 静态泛型 + `pin_project!` 零 `Box::pin` 鉴权管线；`Authenticator` 通过关联类型 `type Future: Future<Output = Result<Self::Claims, ApiError>> + Send + 'static` 避免装箱，并通过 `has_credentials` 支持 `CookieOnly`/`BearerOrCookie` 下的可选鉴权精确放行与故障关闭；`AuthClaims<T>` 在未挂载中间件时故障关闭返回 `401 UNAUTHENTICATED + Cache-Control: no-store`。 |
| **硬化基础提取器** | `Json<T>` / `ParsedJson<Raw, Domain>` / `Query<T>` / `Path<T>` / `RequestContext`（`FromRequestParts` / `OptionalFromRequestParts`）/ `ClientIp` / `OptionalClientIp` / `PreconditionHeaders` / `CursorQuery` / `NumberedQuery` | 全部失败统一映射为脱敏 `ApiError`；`ParsedJson` 自动区分 JSON 语法/类型错误（`400`）与 `TryFrom` 领域校验错误（`422`）；Handler 可直接提取 `RequestContext` 或 `Option<RequestContext>` 获取 `correlation_id` 等观测元数据。 |
| **凭据冲突与 Cookie 助手** | `CredentialConflictPolicy` / `extract_host_cookie` / `set_host_cookie_header` / `clear_host_cookie_header` | 拒绝 `Authorization` 与 `__Host-` 会话 Cookie 或显式禁止头并存（返回 `401 CONFLICTING_CREDENTIALS + no-store`）。 |
| **幂等提取器族** | `RequiredIdempotencyKey` / `OptionalIdempotencyKey` / `ExtractedIdempotencyMismatchPolicy` / `IdempotencyPolicyLayer` / `IdempotencyMismatchPolicyLayer` | `RequiredIdempotencyKey`（必填，默认 `REQUIRED_160_SAFE`）与 `OptionalIdempotencyKey`（可选，默认 `OPTIONAL_128_PRINTABLE`），配合 `Json<Cmd>` 与显式领域 `operation` 传入 `idempotent_write_tx`。 |
| **入站 Webhook 提取器** | `WebhookVerifyLayer` / `WebhookVerifyPolicy` / `VerifiedWebhook` | 有界读取原始请求体（默认 `256 KiB`）、验签并检查重放窗口后向 Handler 提供已验证字节与元数据，不越权写库。 |
| **HTTP 错误响应器** | `ApiError` / `IntoApiResult` / `ProblemPolicyLayer` | `ApplicationError` 的 Axum 响应新类型：即使裸 `Router` 无外层中间件也立即渲染故障关闭 RFC 9457 响应体，并通过 `Response::extensions_mut()` 向外层 `RequestContextLayer` 传递 `Arc<dyn SafeDiagnosticError>`。 |
| **结构化、条件与附件响应** | `Reply<T>` / `Reply::from_idempotent_receipt` / `Reply::from_idempotent` / `project_idempotent_execution` / `attachment_response` / `attachment_bytes_response` / `conditional_immutable_response` / `conditional_cookie_response` | `Reply<T>` 默认携带 `Cache-Control: no-store`，支持 `.with_etag` / `.with_etag_version` 封装 `ETag`；`Reply::from_idempotent_receipt` 直接投影标准 `IdempotencyReceipt<T>`（校验收据状态码 `100..=599` 否则故障关闭为 `500 DATA_INTEGRITY_VIOLATION`）并自动附加重放头 `Idempotency-Replayed: true` 与冲突 `422`/`409`。 |
| **有序零拷贝 SSE 中枢** | `SequencedSseHub` / `SequencedSseFrame` / `SseConfig` / `SseClock` / `SseBackpressure` / `spawn_sequenced_sse_response` | 基于 `Arc` 零拷贝扇出与有界重放缓冲（支持 `Last-Event-ID` 断点续传）的 SSE 广播中心，内置心跳与慢消费者背压控制（`DropOldest` / 断开）。 |
| **原生路由策略扩展** | `RouterPolicyExt` / `HttpPolicyConfig`（含 `origin_guard` / `csrf_guard`）/ `HealthRoutes` / `health_router` / `liveness_router` / `readiness_router` | 直接在原生 `axum::Router<S>` 上链式装配 `.with_auth(...)`、`.with_optional_auth(...)`、`.with_health_routes(...)`、`.with_http_policy(cfg)`（按规范顺序由内向外挂载 body 限制 `1 MiB`、超时 `15s`、幂等/可信代理扩展、`404`/`405` Problem 回退、限流、`origin_guard`/`csrf_guard`、双池并发预算、CORS、安全头与最外层 `RequestContextLayer`）。 |

---

## 6. 数据库引擎、幂等、发件箱与审计（`svrkit-db`）

`svrkit-db` 仅拥有 4 张基础设施表（由 AST 门禁 `R5` 白名单锁定）：`_schema_migrations`、`idempotency_receipts`、`outbox_jobs`、`audit_log_entries`。业务表全部由下游服务或外部机制通过独立 `NamespacedMigration` 管理。

### 6.1 后端隔离与事务环境

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **PostgreSQL 硬化连接池** | `pg::PgPoolHandle` / `pg::PgPoolConfig` | 统一可反序列化连接池与会话配置（支持 `Deserialize` + `ValidateConfig` + `connect` / `connect_config`）；默认 `PgSearchPath::CatalogOnly`（`SET search_path = pg_catalog`）、防无限阻塞的三级会话超时夹紧（`statement_timeout = 30s`、`lock_timeout = 5s`、`idle_in_transaction_session_timeout = 10s`）、默认关闭 SQL 语句日志。 |
| **PG 标识与 Schema 限定** | `pg::PgSchema` / `pg::QualifiedTable` / `pg::PgSearchPath` | 严格小写 PG 标识符（`1..=63` 字节 `[a-z_][a-z0-9_]*`）；全仓 PG SQL 受 `PG-Hygiene` AST 门禁强制要求 `"{schema}"."<table>"` 全限定。 |
| **PG 最小权限校验** | `pg::RuntimeRolePolicy` / `pg::TablePrivilegeRule` / `pg::TablePrivileges` / `pg::RoleVerificationReport` / `pg::verify_runtime_role` / `pg::assert_runtime_role` | 启动期核验 `current_user` 最小权限不变量（禁超管/角色继承/临时表/危险权限、按表分级只读/仅追加/可写/禁用）。 |
| **PG 原生时间戳** | `pg::PgTimestamptz` | 基于 `EpochMicros` 的 PG `TIMESTAMPTZ`（PG 纪元 2000-01-01）零 `chrono`/`time` 依赖编解码类型。 |
| **SQLite 1W+NR WAL 连接池** | `sqlite::SqlitePoolHandle` / `sqlite::SqlitePoolConfig` / `sqlite::SqliteSynchronous` / `sqlite::ParsedSqliteUri` | 1 条 `BEGIN IMMEDIATE` 写连接池 + N 条 `PRAGMA query_only = ON` 读连接池（默认 `4`）+ WAL 模式；`SqlitePoolHandle::ping` 双池探活同时校验读池与写池活性；匿名 `:memory:` 自动隔离为唯一命名共享缓存 URI（`file:svrkit_mem_<uuid>?mode=memory&cache=shared`）消除读写自死锁。 |
| **事务环境（能力反转接缝）** | `pg::PgTx` / `pg::PgTxEnv` / `pg::PgTxIsolation` / `sqlite::SqliteTx` / `sqlite::SqliteTxEnv` | `DerefMut` 直通原生 `PgConnection`/`SqliteConnection`，同时携带 `clock()`、`id_generator()`、`principal()`、`correlation_id()`（PG 另含 `default_schema()`）；外部机制通过 blanket `impl<T: PgTxEnv + ?Sized> Pg*TxExt for T` 组合。 |
| **后端单一领域错误** | `pg::PgError` / `sqlite::SqliteError` | 每后端唯一错误类型，实现 `SafeDiagnosticError`（映射 PG `40001`/`40P01` 与 SQLite `SQLITE_BUSY`/`SQLITE_LOCKED`/`SQLITE_PROTOCOL` 为 `Transient`，提交期断连升级为 `UnknownCommitOutcome`），经 `From` 自动携带重试快照转为 `ApplicationError`。 |

### 6.2 事务性幂等（`svrkit_core::idempotency` + `svrkit_db::{pg,sqlite}::idempotency`）

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **幂等键与策略** | `IdempotencyKey` / `IdempotencyPolicy` / `IdempotencyKeyCharset` | 内置两种预设：`OPTIONAL_128_PRINTABLE`（可选、`<= 128` 可打印 ASCII）与 `REQUIRED_160_SAFE`（必填、`<= 160` `[A-Za-z0-9._:/-]`）。 |
| **主体隔离域** | `IdempotencyPrincipal` | 事务幂等强制按主体隔离：`Authenticated(&PrincipalId)`（`principal:<id>`）或后台任务显式声明的 `SystemScope(&str)`（`system:<scope>`），收据主键为 `(principal_scope, operation, idempotency_key)`。 |
| **规范请求摘要** | `RequestDigest` | 64 位小写 SHA-256 十六进制串，由 `RequestDigest::from_canonical_json` 对命令做流式规范化 JSON 哈希生成，免疫 `HashMap` 与字段声明序漂移。 |
| **幂等收据与三态结果** | `IdempotencyReceipt<T>` / `IdempotencyReceiptCodeError` / `is_valid_receipt_code` / `IdempotentExecution<R>` / `StoredIdempotencyRecord<T>` | 收据存储 `(code: 100..=599, payload: T)`（由 `is_valid_receipt_code` / `IdempotencyReceipt::try_with_code` 校验并经 `IdempotencyReceiptCodeError` 映射为 `ApplicationError`）；执行结果统一返回三态 `Executed(R)` / `Replayed(R)` / `Mismatch`，业务参数冲突不混入 `Err`。 |
| **事务幂等驱动** | `idempotent_write_tx` / `IdempotentTxRequest` / `IdempotentTxConfig` / `IdempotentAttemptTransition` / `IdempotentAttemptDecision` | 基于 Rust 2024 `AsyncFnMut` 的可重入事务幂等执行器：受 Sans-IO 状态机 `IdempotentAttemptTransition` 驱动，仅在 `BeforeCommit` 瞬态冲突（或明确的提交期冲突）时回滚重入（默认 `3` 次，上限 `10` 次），永不盲目重试 `DuringCommit` `UnknownOutcome`；默认收据 TTL `24h`（配合 `purge_expired_idempotency_receipts` 分批清理）。 |

### 6.3 事务发件箱与防篡改审计账本

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **事务发件箱（Outbox）** | `OutboxJobSpec` / `OutboxJob` / `OutboxTopic` / `OutboxStatus` / `OutboxRetryPolicy` / `OutboxEnqueueOutcome` / `TypedOutboxJob` / `PgOutboxRepo::enqueue_typed` / `SqliteOutboxRepo::enqueue_typed` | 与业务写操作在同一 ACID 事务内经 `tx.outbox().enqueue(&spec)` 或强类型 `tx.outbox().enqueue_typed(&event)` 落库，消除“写库成功但发消息失败”的双写不一致；支持 `dedup_key` 去重与 `TypedOutboxJob` 强类型载荷编解码。 |
| **并发发件箱工作器** | `OutboxWorker` / `OutboxWorkerConfig` / `OutboxStore` / `OutboxWakeup` / `OutboxDispatchOutcome` / `OutboxFailureAction` / `OutboxBatchSummary` | `Semaphore` 并发槽位受控领取 + `OutboxStore` 强制 `lease_generation` fencing（`ack`/`fail`/`renew_lease` 均携带租约代际号防僵尸 Worker 覆盖新租约）+ `JoinSet` 每任务独立租约续期心跳（租约丢失立即中止）+ `OutboxWakeup` 进程内低延迟唤醒 + `has_due_jobs` 只读空闲探查（避免 SQLite 空闲轮询争用写锁）。 |
| **防篡改哈希链审计账本** | `pg::AuditEntryDraft` / `pg::AuditLogEntry` / `pg::PgAuditTxExt` / `pg::PgAuditRepo`（含 `load_chain_segment`）/ `pg::verify_audit_chain` / `pg::verify_audit_chain_segment` | PostgreSQL 专属追加型审计表 `audit_log_entries`：按 `chain_key` 串行化链尾（创世前哈希为 64 个 `'0'`），基于规范化 JSON + 域分隔符 `svrkit.audit.v1` 计算 `entry_hash`；纯离线审计链核拆至 `pg/audit_chain.rs`，配合 `PgAuditRepo::load_chain_segment` 支持有界分段加载与整链/分段篡改核验。 |

---

## 7. 认证与身份原语（`svrkit-authn`）

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **已验证主体** | `Principal` / `PrincipalSource` | 不可反序列化的信任边界值对象，组合 `(PrincipalId, PrincipalKind, PrincipalSource)`；`PrincipalSource` 记录上游认证来源（`OpaqueSession` / `SignedToken` / `OAuthToken` / `PasswordExchange` / `ServiceAssertion`）。 |
| **多密钥签名令牌编解码器** | `SignedTokenCodec` / `ExpiringClaims` / `SignedTokenCodecError` | 默认零 Tokio 4 段 HMAC-SHA256 线格式 `<prefix>.<kid>.<payload>.<mac>`，支持无停机多密钥 `kid` 轮换（`try_new` / `with_active_key` / `from_keyring`）、最大载荷上限（默认 `8 KiB`）、时钟容忍度上限（`<= 300s`）及标准 RFC 7519 `now >= exp` 过期判定（`decode` 统一接收强类型 `EpochSecs`）。 |
| **不透明令牌哈希** | `hash_opaque_token` | 将高熵不透明令牌经 SHA-256 映射为不可逆摘要，服务端存储与检索永不落盘明文令牌。 |
| **身份上下文绑定** | `IdentityBinding` / `OwnedIdentityBinding` / `IdentityFact` / `VerifiedIdentity` / `IdentityRejectReason` / `evaluate_identity` / `evaluate_identity_with_claims` | RFC 7519 / RFC 8707 标准 `(issuer, audience)` 严格二元组绑定校验，单调合并主体级 `revocation_watermark`，并支持通过 `evaluate_identity_with_claims` 注入业务自定义 Claims 谓词。 |
| **RFC 9700 刷新令牌轮换纯核** | `AccessSessionRecord` / `RefreshSessionRecord` / `PresentedRefreshCredential` / `RefreshRotationPolicy` / `RefreshRotationPolicyError` / `decide_refresh_rotation` / `RefreshDecision` / `SessionRejectReason` | 基于会话族代数计数器 `(family_id: Uuid, generation: u64)` 的全历史重放检测：任意旧代、篡改未来代或同代哈希不匹配立即输出 `RefreshDecision::RevokeFamilyAndReject`（`ReplayDetected`），要求调用方在同一数据库事务内提交全族吊销。 |
| **Argon2id 口令服务** | `credential::password`（纯核）/ `PasswordService`（`password + runtime`） | 纯核提供带参数上下界护栏（`VerifyBounds`）的 Argon2id 哈希与恒定时间校验；`PasswordService` 通过 `BlockingExecutor` 异步有界卸载 CPU 密集型口令计算。 |
| **Web 一等认证器** | `web::SignedTokenAuthenticator`（含 `try_new`）/ `web::SignedTokenClaims` / `web::OpaqueSessionAuthenticator<L>`（含 `try_new`）/ `web::OpaqueSessionLoader` / `web::OwnedIdentityFact` / `web::TokenExtractionStrategy` / `web::AuthenticatedPrincipal` / `web::AuthnConfig` / `web::AuthnErrorPolicy` | 直接实现 `svrkit_web::Authenticator`（含 `has_credentials`，原生支持 `CookieOnly`/`BearerOrCookie` 可选鉴权）：`try_new` 在装配期即执行 `AuthnConfig` 校验；`SignedTokenAuthenticator` 返回 `std::future::Ready` 零分配验签；`AuthnErrorPolicy` 默认 `concealed()` 隐藏 `401` 细分子原因防枚举；`AuthenticatedPrincipal` 直接提取 `Principal`。 |

---

## 8. 出站 HTTP 与边缘能力（`svrkit-http-client` / `svrkit-object-store` / `svrkit-openapi`）

### 8.1 硬化出站 HTTP 客户端（`svrkit-http-client`）

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **基础 URL 语法值对象** | `HttpBaseUrl` | 严格语法卫生校验（仅 `http`/`https`、非空主机、禁 `userinfo@`/query/fragment/歧义路径段）；安全边界需额外配合 `OutboundUrlPolicy`。 |
| **出站 URL 与 SSRF/DNS-Rebinding 策略** | `OutboundUrlPolicy` / `PolicyDnsResolver` / `SystemDnsResolver` | 默认故障关闭：强制 `https://`、拒绝私有/环回/链路本地/CGNAT/NAT64/IMDS IP 及 `.local`/`.internal`、默认拒绝所有主机直至显式白名单；与 `PolicyDnsResolver` 配合在 DNS 解析后复核实际连接 IP 并在重定向逐跳重检。 |
| **硬化出站客户端** | `HttpClient`（含 `send_stream_raw`）/ `HttpClientConfig`（含 `connect_timeout`）/ `RequestOptions` / `OutboundExchange` / `RawHttpResponse` / `StreamResponse` | 本地 `rustls`（`ring` + `webpki-roots`，不抢占进程全局 `CryptoProvider`）、默认 `no_proxy = true` 与 `max_redirects = 0`、独立四级超时（`connect_timeout = 5s`、`first_byte_timeout = 12s`、`chunk_idle_timeout = 30s`、`total_wall_timeout = 60s`）、有界响应体读取（默认 `4 MiB`）与保留非 `2xx` 增量流式读取 `send_stream_raw`，错误脱敏永不回显 URL/凭据。 |
| **单飞令牌缓存** | `SingleflightTokenCache` / `FetchedToken` | 防惊群、取消安全的上游 `access_token` 并发刷新去重缓存；基于 `EpochClock` 毫秒级提前续期并支持 `401` 后安全失效。 |
| **OIDC 硬化传输** | `oidc::OidcHttpClient` / `oidc::OidcHttpConfig` / `oidc::OidcBoundaryViolation` / `oidc::OidcHttpError` | 实现 `oauth2` v5 `AsyncHttpClient` 的紧界出站客户端（默认连接 `1s`、总超时 `2s`、响应体上限 `64 KiB`、禁重定向/代理）。 |
| **出站状态码重试分类** | `classify_http_status` / `classify_http_status_code` / `is_transient_http_status` | 将 HTTP 状态码映射为 `svrkit_core::RetryClass`（如 `429`/`503`/`504` 为 `Transient`）。 |

### 8.2 对象存储边缘包（`svrkit-object-store`）

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **对象键与内容寻址** | `ObjectKey` / `ObjectKeyError` / `ObjectPrefix` / `Sha256Digest` / `content_addressed_key` / `content_addressed_key_for_digest` | 校验路径段防穿越（单键 `<= 1024` 字节、单段 `<= 255` 字节，失败返回 L2 专用值对象错误 `ObjectKeyError`）；支持基于 SHA-256 的不可变内容寻址键生成与读写完整性校验。 |
| **有界字节范围与分页列举** | `ByteRange` / `ContentRange` / `ListObjectsOptions` / `ListObjectsPage` / `ListedObject` | 闭区间字节范围与 `Content-Range` 解析，强制单次读取上限（默认 `16 MiB`）；支持有界续传游标列举与 `s3` `ListObjectsV2` XML 解析。 |
| **零 Tokio SigV4 签名核** | `presign_url_unix` / `sign_headers_unix` / `PresignedUrl` / `SignedRequest` / `S3AddressingStyle` / `SigV4Method` / `SigV4Payload` | 默认空特性零 Tokio 的 `AWS4-HMAC-SHA256` 预签名与请求头签名核（支持 `Auto` / Virtual-Host / Path-Style 寻址，预签名上限 7 天）；`PresignedUrl` 默认隐藏签名查询串，仅经 `expose_url()` 显式访问。 |
| **统一对象存储抽象与后端** | `ObjectStorage` / `ObjectStore` / `ObjectStoreConfig` / `PutOptions` / `StorageConcurrency` / `LocalFsStorage` / `LocalFsConfig` / `S3Storage`（含真流式 `get_stream`）/ `S3StorageConfig` | 零虚表 RPITIT `ObjectStorage` 契约与正交特性后端（全部通过 crate 根单一路径导出：`local-fs` 原子写入/临时文件清理 `CleanupReport`、`s3` 复用 `svrkit-http-client` 与 `quick-xml` 流式列举，经 `send_stream_raw` 实现增量真流式 `S3Storage::get_stream` 并在早 Drop 时立即释放读许可，`ObjectStoreConfig::S3` 默认启用 HTTPS + 禁止私网/环回 + 主机白名单 `OutboundUrlPolicy`），内置读写分离并发许可（`StorageConcurrency`：默认 32 读 / 16 写）与对象大小上限（默认 `64 MiB`）。 |

### 8.3 OpenAPI 3.1 审计与导出边缘包（`svrkit-openapi`）

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **OpenAPI 3.1/3.2 JSON-AST 审计核** | `audit_openapi_31` / `audit_openapi_31_with_policy` / `OpenApiAuditPolicy`（含 `with_allow_openapi_32`）/ `OpenApiAuditIssue` / `OpenApiAuditError` | 零 Web 依赖的纯 `serde_json::Value` 结构审计：校验 OpenAPI 3.1（及可选 3.2 `additionalOperations`）规范、`kebab-case` 路径、`pathItem` 同级参数与 `$ref` 解析、悬空/循环 `$ref`、孤立 Schema 及无类型对象。 |
| **安全闭合审计** | `audit_security_closure` / `PublicOpenApiPath` / `OpenApiHttpMethod` / `SecurityScope` / `AnonymousAccessReason` / `SecurityAuditIssue` | 验证文档中除显式声明的 `PublicOpenApiPath` 外，所有操作均受有效 `securitySchemes` 闭合保护，杜绝未鉴权接口泄漏。 |
| **规范快照防漂移** | `verify_or_export_openapi` / `evaluate_openapi_snapshot_drift` / `OpenApiExportMode` / `OpenApiSnapshotOutcome` | 复用 `svrkit_core::canonical_json_sha256` 导出原子写入的确定性规范化 JSON 快照并在 CI 校验字节级漂移。 |
| **框架与离线文档适配器** | `openapi_audited_router` / `openapi_router` / `openapi_router_with_policy` / `ScalarConfig` / `scalar_audited_docs_router` / `scalar_ui_router` / `scalar_docs_router` / `scalar_docs_router_with_policy` / `UtoipaMerger` / `normalize_schema_for` | 装配期自动执行 AST 审计与安全闭合校验（`openapi_audited_router` / `scalar_audited_docs_router`）的 Axum JSON 路由、零外部 CDN / 零内联脚本的离线 CSP 安全 Scalar UI、故障关闭 `utoipa` 6 文档合并与 `schemars` 0.8 → OpenAPI 3.1 归一化。 |

---

## 9. 测试体系与全局命名契约（`svrkit-testing` / `xtask`）

### 9.1 内存测试与取消安全验证（`svrkit-testing`）

| 术语 | 规范符号 | 语义与不变量 |
| :--- | :--- | :--- |
| **测试上下文与客户端** | `TestContext`（含 `runtime_scope` / `shutdown_and_close`）/ `TestClient` / `TestRequestBuilder`（含 `peer_ip` / `connect_info`）/ `TestResponse` / `TestStreamResponse` / `CookieJar` | 零 TCP 端口内存驱动 `axum::Router`，统一预分配共享 `RuntimeScope`（支持 `rt.manage` 与 `shutdown_and_close` 确定性 LIFO 清理）、可控 `EpochClock`、`HttpMetricsCollector`、`CookieJar`、`PeerIp`/`ConnectInfo` 注入与自动化 `TestCsrfConfig` 双提交 CSRF 派生。 |
| **内存出站路由桥** | `RouterExchange` / `http_client_from_router` | 将 `svrkit-http-client::HttpClient` 直接对接内存 `axum::Router`，零端口测试出站重试、超时与 OIDC 流程。 |
| **逐 `.await` 取消安全矩阵** | `run_cancel_matrix` / `CancelMatrixPoll` / `CancelMatrixReport` / `YieldOnce` | 在 Future 的每一个 `Poll::Pending` 挂起点 `0..=N` 机械执行 early-drop 并回调 `assert_post_drop`，确保许可、锁、RAII 守卫与状态机无泄漏。 |
| **流式 SSE 断言助手** | `SseReadLimits` / `parse_sse_frames` / `parse_sse_items` | 有界读取并解析测试流响应中的 WHATWG SSE 事件帧与心跳注释（复用 `svrkit_web::protocol::sse`）。 |

### 9.2 全局词尾与构造命名契约

为保证全仓 API 词源正交、读名知义，所有公开类型与方法遵循以下词尾契约：

| 词尾 / 形式 | 语义角色 | 封装与接口不变量 | 代表符号 |
| :--- | :--- | :--- | :--- |
| **`*Config`** | 启动期/实例级扁平运行参数选项包 | 100% `pub` 字段 + `#[non_exhaustive]` + `impl Default` + `impl ValidateConfig`；禁 `pub fn with_*`；支持字段赋值或 serde 反序列化 + 聚合校验（由 `xtask` AST 强门禁 `Config-DualClass` + `Config-Validate` 锁定）。 | `ServerConfig`, `HttpPolicyConfig`, `PgPoolConfig`, `SqlitePoolConfig`, `OutboxWorkerConfig`, `HttpClientConfig`, `ObjectStoreConfig` |
| **`*Policy`** | 含安全/语义不变量的规则值对象 | 100% 私有字段（或纯枚举）；通过语义构造/解析方法固化不变量；允许有意义的受控 `with_*` 派生（由 `xtask` AST 强门禁）。 | `IdempotencyPolicy`, `RateLimitPolicy`, `OutboundUrlPolicy`, `OriginGuardPolicy`, `ProblemPolicy`, `AuthnErrorPolicy` |
| **`*Options` / `*Params` / `*Limits`** | 单次调用级覆盖参数或读取界限包 | 作用域仅限单次 RPC/请求/读流调用，区别于长生命周期实例级 `*Config`；建议 `#[non_exhaustive]` + `Default`。 | `BlockingOptions`, `RequestOptions`, `PutOptions`, `ListObjectsOptions`, `ProblemRenderOptions`, `SseReadLimits`, `PresignRequestUnixParams` |
| **`*Spec` / `*Draft`** | 写入/注册前的不可变输入描述符 | 描述待创建资源或作业的意图（校验后提交给执行器或存储层）。 | `ProbeSpec`, `OutboxJobSpec`, `AuditEntryDraft` |
| **`*Record` / `*Entry` / `*Receipt`** | 已持久化或已确认的只读事实快照 | 承载从存储读取的不可变行/记录/回执，供纯核判定或业务消费。 | `AccessSessionRecord`, `AppliedNamespacedMigration`, `AuditLogEntry`, `IdempotencyReceipt` |
| **`*Outcome` / `*Decision`** | 纯决策核的多分支返回枚举 | `Outcome` 表征观察或执行后的事实结果；`Decision` 表征状态机输出的下一步指令。 | `ProbeOutcome`, `RequestOutcome`, `OutboxDispatchOutcome`, `RefreshDecision`, `RateLimitDecision`, `IdempotentAttemptDecision` |
| **`*Report` / `*Snapshot` / `*Summary`** | 聚合诊断、指标或批处理报告 | `Snapshot` 为瞬时一致性读视图；`Report` 为校验/迁移/清理报告；`Summary` 为批次统计。 | `ReadinessSnapshot`, `HttpMetricsSnapshot`, `MigrationReport`, `RoleVerificationReport`, `CleanupReport`, `OutboxBatchSummary` |
| **`*Handle` / `*Store` / `*Repo`** | 有状态资源句柄与存储端口 | `*Handle` 为进程级可克隆池句柄；`*Store` 为后台 Worker 消费的持久化端口 Trait/实现；`*Repo` 为绑定 `&mut E: *TxEnv` 的短生命周期事务仓储视图。 | `PgPoolHandle`, `SqlitePoolHandle`, `OutboxStore`, `PgOutboxRepo`, `PgAuditRepo` |
| **`*TxEnv` / `*TxExt`** | 能力反转事务环境与 blanket 扩展 | 统一单事务原子组合接缝；外部机制只定义 `*TxExt` 而不包装事务类型。 | `PgTxEnv`, `SqliteTxEnv`, `PgOutboxTxExt`, `PgAuditTxExt` |
| **`*Layer` / `*Service`** | Tower 0.5 中间件与服务 | 保证 `poll_ready` 背压端到端传导与 `pin_project!` 零 `Box::pin`。 | `RequestContextLayer`, `AuthLayer`, `ConcurrencyLimitBodyLayer` |
| **`*Error`** | 结构化错误类型（两级体系） | **L1 领域聚合错误**（每能力包或 DB 后端核心领域错误：`PgError`/`SqliteError`/`TransportError`/`OidcHttpError`/`StorageError`/`PasswordServiceError`，强制实现 `SafeDiagnosticError` + `From<_> for ApplicationError`，由 `xtask` `L1-Domain-Error` 锁定）+ **L2 原子值对象解析错误**（`IdFormatError`/`PgIdentifierError`/`EtagError` 等无 I/O 纯校验错误）；全仓禁止公开 `Result<_, String/&str>`。 | `ApplicationError`, `ApiError`, `PgError`, `SqliteError`, `TransportError`, `StorageError` |
| **`parse` vs `new` / `try_new`** | 构造器动词约定 | `parse(&str)`：从非结构化文本/线格式解析校验；`new(...)`：不可失败构造（或有状态资源/客户端构造）；`try_new(...)`：纯值对象从多字段/强类型参数构造并校验不变量。 | `PgSchema::parse`, `Id::parse`, `Principal::new`, `PageLimit::try_new`, `ByteRange::try_new`, `RateLimitPolicy::try_new` |

> **正交区分：`*Config` vs `*Policy` vs `*Options`**
> - `*Config`：进程/连接池/宿主/客户端的**运行期选项包**（如超时、容量、绑定地址），扁平 `pub` 字段 + `#[non_exhaustive]` + `Default` + 启动期校验。
> - `*Policy`：承载**安全边界或业务规则不变量**的值对象（如主机白名单、限流速率、CSRF 派生模式、权限规则），100% 私有字段或纯枚举。
> - `*Options` / `*Limits`：**单次调用级**覆盖参数或单次读流界限，不持有连接池或长生命周期句柄。

---

## 10. 持续词表治理与演进备忘

- **词表治理约定**：新增或变更任何公开符号前，先核对第 9.2 节词尾与正交性；每次发版同步更新本词表、归档旧版迁移文档并运行 `cargo run --locked -p xtask -- verify`。
- **`0.10.0` 待评估项**：评估将 `HttpPolicyConfig` 规范重命名为 `HttpRouterConfig`（消除 `Policy` + `Config` 混合词尾）以及统一 `ObjectStoreConfig` 与 `S3StorageConfig` 的字段单位。
- **历史收敛归档**：`0.8 → 0.9` 全部审计 Gap、概念收敛（C-01..C-17）与治理闭环（G-01..G-08）归档于 [docs/archive/0.9-convergence-log.md](archive/0.9-convergence-log.md)。
