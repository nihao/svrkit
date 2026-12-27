# SvrKit — Agent Engineering Specification (`v0.7.0`)

`svrkit` 是安全、轻量、按 Crate 与 Feature 渐进组合的 Rust HTTP 服务端基础套件与平台底座（纯虚拟工作区，无根 facade 包）。底层基础套件的设计基准对齐 `http` / `tower` / `quinn-proto`，平台底座 `crates/mech/*` 承载跨产品复用的平台级能力。核心设计准则：**最小概念表面积、零成本正交组合、默认有界且边界自洽**。

**架构裁决序（冲突时自左向右优先）：**
`安全性与取消安全 > 正交机制边界与分层隔离 > 标准词源一致性 > 最小依赖与可加 Feature > API 人体工程学（DX）`

## 1. Architectural Principles

* **五目录角色拓扑（`R1–R7`，纯虚拟工作区）**：工作区严格按 `crates/{kernel,infra,mech,providers,host}/*` 五级分层，无根 facade 包，100% 外部依赖版本集中声明于根 `[workspace.dependencies]`；模块职责与 `Non-Goals` 以源码顶部 `//!` 契约注释及 Crate 拓扑为唯一事实源（SSoT）：
  * **`R1` `kernel`**（`svrkit-{core,http,config,runtime}`）：默认零 I/O / 零 Tokio 纯核与协议原语；时间与标识通过 `Clock` 与 `IdGenerator` 显式注入；仅允许严格可加的零运行时类型绑定 Feature。
  * **`R2` `infra`**（`svrkit-{tower,axum,http-client,openapi,pg,sqlite,object-store}`）：领域无关基础设施与物理拆分的存储引擎（所有 SQL 强制显式 `<schema>.` 命名空间限定）；严禁依赖 `mechanism` 或 `provider`。
  * **`R3/R4` `mechanism`**（`crates/mech/*`）：跨产品正交平台纵向切片，同层零耦合；采用 Sans-IO 纯核（`*Transition<S, E>`）+ 基于 `svrkit_pg::PgTxEnv` 的 blanket `Pg*TxExt` 实现本地 DB ACID 组合（禁止本地 `*Store` trait 与 `*PoolStore` 包装层）；静态 RPITIT `<Port>` / `Dyn<Port>` 仅用于跨网络外部边界（**`R5`**：基础设施数据库包仅拥有基础设施表，业务/机制 DDL 归属机制自身）。
  * **`R6` `provider`**（`crates/providers/*`）：第三方厂商网络适配器，基于硬化 `HttpClient` 实现 `mech` 外部端口。
  * **`R7` `host`**（`svrkit-{server,kit-pg,kit-sqlite,testing}`）：硬化协议宿主、精简组合套件（`PgTxContext: PgTxEnv`，零 `provider` 依赖、零强制全量 `mech` 捆绑）及零端口 / 取消矩阵测试底座。
  * **概念压缩与架构证伪**：优先通过既有原语正交组合满足需求。涉及新增 Crate、外部依赖、新一级机制，或发现需求/既有代码存在跨层泄漏、背压截断等结构隐患时，**必须先指出根因并对齐重构方案**，拒绝顺从式打补丁。
* **标准词源与冻结后缀**：
  * **三级词源寻址**：公开概念严格按「权威协议标准（IETF RFC / W3C / OTel） -> Rust 生态原语（`std` / `http` / `tower`） -> 仓内既有公开词根」逐级对齐，零下游产品方言，禁止自创业务别名或同义词漂移。
  * **冻结命名后缀与特性名**：组件参数统一 `*Config`、领域/安全规则统一 `*Policy`、纯状态机演进统一 `*Transition<S, E>`、第三方厂商线缆载荷统一 `Provider*Payload`；跨仓适配 Feature 统一命名 `postgres`、`sqlite`、`http-client`、`tower`、`axum`。
* **Sans-IO 纯核 + Tower / RAII 异步壳与无 `task_local!` 故障安全诊断**：
  * **确定性纯核（Sans-IO）**：策略裁决与状态演进剥离异步运行时、外部 I/O 与系统时钟（`Clock` / `IdGenerator` 与配置显式注入），热路径优先零拷贝借用视图。
  * **背压管线、取消安全与零隐式上下文**：横切治理统一构建于 `tower::Layer` / `Service`，保证 `poll_ready` 背压端到端传导（禁中间层无界缓冲截断背压），Web 框架仅保留极薄适配；跨 `.await` 资源生命周期（并发许可、流控配额、停机排空、事务与观测）必须由 **RAII `Drop` 守卫**析构闭合，不依赖 `.await` 之后的手写清理路径；**严禁使用 `tokio::task_local!` 传递隐式状态**。
  * **故障关闭错误包络与诊断通道**：`ApiError` 默认故障关闭渲染最小 RFC 9457 响应体，并将 `Arc<dyn SafeDiagnosticError>`（含虚方法 `retry_class(&self, CommitPhase)`）附加至 `Response::extensions_mut()`，供外层 `RequestContextLayer` 完成关联日志记录与 `ProblemPolicy` 受控渲染。
* **类型不变量、信任边界与演进契约**：
  * **编译期不变量与零后门 API**：跨越信任边界的数据践行 `Parse, don't validate`；所有配置与状态类型 100% 隐藏内部字段以守护不变量与 SemVer 演进，封闭语义分支暴露代数数据类型（ADT），下游扩展点优先静态泛型而非热路径动态分发；**严禁生产代码暴露 `*_for_tests` 后门，严禁公开 API 返回 `Result<_, String>`**。
  * **默认有界与零敏感泄漏**：入站流式负载、缓冲与并发度必须施加显式上限护栏；敏感凭证跨边界强制脱敏包装，对外错误包络与内部诊断上下文严格解耦脱敏；Cargo Feature 保持严格可加（开启新特性不篡改既有语义与签名）。
* **契约与对抗验证**：
  * 纯核聚焦状态机不变量与极端边界推演（时钟回拨、数值溢出、乱序与重放事件）；
  * 协议与适配层仅锁定对外稳定契约（内存参考实现与真实后端共享同一契约测试套件）及 **逐 `.await` 挂起点中途丢弃 `Future` 的取消安全测试**，拒绝耦合内部实现路径的白盒替身。

## 2. Governance & Verification

* 语法基线、静态红线、依赖隔离矩阵与局部编码惯例分别由工具链配置、`[workspace.lints]`、路径级 `rules` 与 `xtask` 强制承载；所有变更合入前必须通过：
  * `cargo run --locked -p xtask -- verify`（具备测试实例或涉及存储改动时注入一次性 `SVRKIT_TEST_PG_URL`，并在 `CatalogOnly` 模式 `search_path = pg_catalog` 下运行）；
  * `cargo hack check --workspace --each-feature` 与 `cargo deny` 依赖/许可/安全审计；
  * 逐 `.await` 挂起点的 `Future` drop 取消安全测试。
* 门禁报错视为设计或实现缺陷信号——必须修复根因，严禁通过放宽配置、弱化门禁规则或删减契约断言换取通过。
