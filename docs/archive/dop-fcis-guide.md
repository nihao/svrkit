# DOP / FCIS 弹性分层与 `3+1` 切片指南（`svrkit` `0.9.0`）

> **Archived**：本文档属于下游业务工程组织方法论参考，不属于 `svrkit` 底座 API 契约，已归档。底座架构规范见 [docs/architecture.md](../architecture.md)，外部机制扩展见 [docs/extending.md](../extending.md)。

`svrkit` `0.9.0` 推荐下游业务采用 **面向数据编程（DOP）+ 函数式核心 / 命令式外壳（FCIS）** 作为工程实践：让多分支状态决策可零 I/O 秒级穷举测试，让副作用与失败边界清晰可控。**按复杂度弹性选用，不为简单 CRUD 强造空心样板层。** 架构拓扑与门禁见 [docs/architecture.md](../architecture.md)，外部机制扩展见 [docs/extending.md](../extending.md)。

---

## 1. 三级弹性 FCIS 分级选型（L1 ~ L3）

| 级别 | 定位 | 允许依赖 | 适用场景 | 测试策略 |
| :--- | :--- | :--- | :--- | :--- |
| **L1 Checked CRUD** | 外壳直接强类型解析 + 鉴权 + 单事务读写 | `svrkit-core`、`svrkit-web`、`svrkit-db`、`svrkit-authn`、`serde` | 简单增删改查、只读投影、无多分支状态流转 | `svrkit_testing::{TestContext, TestClient}` + `:memory:` SQLite 集成测试；**禁止强造空心 `*Facts`/`Service` 包装** |
| **L2 Pure State Decision** | 多分支状态流转抽成纯函数 `decide_*(facts, cmd, now) -> Result<Decision, ApplicationError>` | 仅 `std` / `serde` / `svrkit-core`（默认零 Tokio、零 HTTP 状态码、零 DB 对象） | 审批流、订单/报名状态机、乐观锁版本变更、配额与冲突裁决 | 表驱动单元测试穷举状态分支与非法转换 + 薄外壳集成测试 |
| **L3 Pure Kernel** | 独立确定性算法与协议核 | 仅 `std` / `serde` / `svrkit-core`（零隐式时钟、零 I/O） | 签名编解码、RFC 9700 刷新重放、AST 审计、幂等状态演进 | 属性测试（守恒/单调/幂等不变量）+ 黄金标准测试向量 |

---

## 2. 推荐 `3+1` 纵向切片布局

对于达到 **L2 / L3** 复杂度的业务模块，推荐按业务能力同址切片：

```text
modules/<feature>/
├── mod.rs         # 模块导出与原生 axum::Router<AppState> 路由挂载（薄 mod.rs，零业务逻辑）
├── model.rs       # [纯核] 领域 ADT、强类型 ID、Command、TryFrom<RequestSpec>、decide_*
├── load.rs        # [可选] 读事实、TryFrom<Row>（持久化损坏统一返回 DataIntegrityError）
├── commands.rs    # [写外壳] &mut PgTx / &mut SqliteTx + idempotent_write_tx + 调 model::decide_* + Reply::from_idempotent
└── queries.rs     # [读外壳] 只读视图 + PageLimit / CursorQuery / NumberedQuery 分页（不修改状态）
```

### 切片协作铁律

1. **入口即解析（Parse, don't validate）**：HTTP 原始 DTO 在 `TryFrom<CreateOrderSpec> for CreateOrderCmd` 一次性聚合全部字段错误至 `svrkit_core::ValidationErrors`，经 `svrkit_web::ParsedJson<CreateOrderSpec, CreateOrderCmd>` 自动区分语法错误（`400`）与域校验错误（`422`）。
2. **Core 错误协议无关且穿透重试分类**：纯核 `model.rs` 只使用协议无关的 `svrkit_core::{ApplicationError, ErrorKind, DataIntegrityError}`，**严禁引入 HTTP 状态码或数据库行/连接对象**。写事务闭包统一返回 `Result<IdempotencyReceipt<T>, ApplicationError>`，`From<PgError>`/`From<SqliteError>` 通过重试快照自动保留 `40001`/`SQLITE_BUSY`/`UnknownOutcome`，彻底消灭自定义 `*TxError` 聚合枚举。
3. **存储层只存取并返回决策**：`svrkit_db` 的 `idempotent_write_tx` 返回协议无关的 `IdempotentExecution::{Executed, Replayed, Mismatch}`；边缘 Handler 用 `Reply::from_idempotent(exec, IdempotencyMismatchPolicy::Rejected422, ...)` 完成 HTTP 投影。
4. **读写分离**：`commands.rs` 只调用 `load.rs` 与 `model.rs`，不反向依赖 `queries.rs` 的展示视图模型。
5. **不持锁等异步**：若需调用 `svrkit_core::runtime::BlockingExecutor` 或出站 `svrkit_http_client::HttpClient` / `svrkit_object_store::ObjectStorage`，必须在数据库事务之外完成，再以显式乐观锁（`If-Match` / 版本号）提交结果。
6. **唯一组合根与资源托管**：在 `main.rs` 中统一使用 `Server::from_config(&cfg)?.init_tracing()?.run(|rt| ...)`，通过 `rt.manage(...)` 托管连接池就绪探针与 Stage 4 LIFO `on_close`，通过 `rt.spawn_worker(...)` 托管后台 `OutboxWorker`。

---

## 3. `0.9.0` 正例代码

### 3.1 Parse, Don't Validate + L2 纯状态决策（`model.rs`）

```rust,no_run
use serde::{Deserialize, Serialize};
use svrkit_core::{ApplicationError, EpochMs, Id, ValidationErrors};

pub struct OrderIdTag;
pub type OrderId = Id<OrderIdTag>;

#[derive(Debug, Deserialize)]
pub struct CreateOrderSpec {
    pub order_id: String,
    pub amount_cents: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CreateOrderCmd {
    pub order_id: OrderId,
    pub amount_cents: u64,
}

impl TryFrom<CreateOrderSpec> for CreateOrderCmd {
    type Error = ValidationErrors;

    fn try_from(raw: CreateOrderSpec) -> Result<Self, Self::Error> {
        let mut errs = ValidationErrors::new();
        let order_id = match OrderId::parse(&raw.order_id) {
            Ok(id) => Some(id),
            Err(e) => {
                errs.push("order_id", e.to_string());
                None
            }
        };
        let amount_cents = match u64::try_from(raw.amount_cents).ok().filter(|&v| v > 0) {
            Some(v) => Some(v),
            None => {
                errs.push("amount_cents", "must be a positive integer");
                None
            }
        };
        match (order_id, amount_cents) {
            (Some(order_id), Some(amount_cents)) => Ok(Self {
                order_id,
                amount_cents,
            }),
            _ => Err(errs),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrderStatus {
    Draft,
    Paid,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrderFacts {
    pub status: OrderStatus,
    pub version: u64,
    pub expires_at: EpochMs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayDecision {
    pub next_status: OrderStatus,
    pub next_version: u64,
    pub paid_at: EpochMs,
}

/// L2 纯决策：显式传入 `now`，仅返回协议无关语义错误，零 HTTP 状态码、零 DB 对象。
pub fn decide_pay_order(
    facts: OrderFacts,
    expected_version: u64,
    now: EpochMs,
) -> Result<PayDecision, ApplicationError> {
    if facts.version != expected_version {
        return Err(ApplicationError::precondition_failed(
            "VERSION_CONFLICT",
            "Order was modified concurrently",
        ));
    }
    if facts.status != OrderStatus::Draft {
        return Err(ApplicationError::conflict(
            "ORDER_NOT_PAYABLE",
            "Only draft orders can be paid",
        ));
    }
    if now >= facts.expires_at {
        return Err(ApplicationError::conflict("ORDER_EXPIRED", "Order expired"));
    }
    Ok(PayDecision {
        next_status: OrderStatus::Paid,
        next_version: facts.version.saturating_add(1),
        paid_at: now,
    })
}
```

### 3.2 薄外壳写命令（`commands.rs`，零自定义 `*TxError`）

完整可运行参考见 [examples/pg-service/src/main.rs](../../examples/pg-service/src/main.rs) 与 [examples/sqlite-service/src/main.rs](../../examples/sqlite-service/src/main.rs)：

```rust,ignore
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use svrkit_authn::web::AuthenticatedPrincipal;
use svrkit_core::{
    ApplicationError, IdempotencyPrincipal, IdempotencyReceipt, IdempotentTxConfig,
};
use svrkit_db::pg::{IdempotentTxRequest, PgAuditTxExt as _, PgOutboxTxExt as _, idempotent_write_tx};
use svrkit_web::{
    ApiError, IdempotencyMismatchPolicy, ParsedJson, Reply, RequestContext, RequiredIdempotencyKey,
};

pub async fn create_order(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    RequiredIdempotencyKey(idem_key): RequiredIdempotencyKey,
    req_ctx: Option<Extension<RequestContext>>,
    ParsedJson(cmd): ParsedJson<CreateOrderSpec, CreateOrderCmd>,
) -> Result<Reply<OrderCreated>, ApiError> {
    let tx_req = IdempotentTxRequest::new(
        state.pool.default_schema(),
        IdempotencyPrincipal::Authenticated(principal.id()),
        "orders.create",
        &cmd,
    )
    .with_idempotency_key(Some(&idem_key))
    .with_correlation_id(req_ctx.as_ref().map(|c| c.correlation_id()))
    .with_config(IdempotentTxConfig::default());

    let cmd_owned = cmd.clone();
    let exec = idempotent_write_tx(&state.pool, &tx_req, async move |tx| {
        let created = write_order_in_tx(tx, &cmd_owned).await?;
        Ok::<_, ApplicationError>(IdempotencyReceipt::with_code(201, created))
    })
    .await?;

    Reply::from_idempotent(exec, IdempotencyMismatchPolicy::Rejected422, |r| {
        Reply::new(StatusCode::from_u16(r.code).unwrap_or(StatusCode::CREATED), r.payload)
    })
}
```
