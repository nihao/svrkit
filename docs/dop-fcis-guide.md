# DOP / FCIS 弹性分层与 `3+1` 切片指南

`svrkit` 推荐下游业务采用 **面向数据编程（DOP）+ 函数式核心 / 命令式外壳（FCIS）** 作为工程实践，目标是让状态决策可零 I/O 秒级穷举测试、让副作用边界清晰可控。**按复杂度弹性选用，不搞一刀切，不为简单 CRUD 强造空心样板层。**

---

## 1. 三级弹性 FCIS 分级选型（L1 ~ L3）

| 级别 | 定位 | 允许依赖 | 适用场景 | 测试策略 |
| :--- | :--- | :--- | :--- | :--- |
| **L1 Checked CRUD** | 外壳直接强类型解析 + 鉴权 + 单事务读写 | `svrkit-http` / `svrkit-db-*` / `serde` | 简单增删改查、只读投影、配置项覆盖、状态无多分支流转 | `TestContext` / `:memory:` SQLite 集成测试即可，**禁止强造空心 `*Facts`/`Service` 包装** |
| **L2 Pure State Decision** | 将多分支状态流转抽成纯函数 `decide_*(facts, cmd, now) -> Result<Decision, RuleError>` | 仅 `std` / `serde` / `svrkit-core`（零 Tokio、零 DB/HTTP） | 审批流、订单/报名状态机、乐观锁版本变更、配额与冲突裁决 | 表驱动单元测试覆盖所有状态分支与非法转换 + 外壳薄集成测试 |
| **L3 Pure Kernel** | 独立确定性算法与协议核 | 仅 `std` / `serde` / `svrkit-core`（零隐式时钟与 I/O） | 资金分账守恒、排名/计分、签名编解码、RFC 9700 刷新重放、AST 审计 | 属性测试（守恒/单调/幂等不变量）+ 黄金标准测试向量 |

---

## 2. 推荐 `3+1` 纵向切片布局

对于达到 **L2 / L3** 复杂度的业务模块，推荐按业务能力同址切片（3 个核心文件 + 1 个可选加载层）：

```text
modules/<feature>/
├── mod.rs         # 模块导出与 ServerModule<AppState> 路由挂载（不含业务逻辑）
├── model.rs       # [纯核] 领域 ADT、强类型 ID、Command、TryFrom<RequestSpec>、decide_*
├── load.rs        # [可选] 无锁读事实、TryFrom<Row>（持久化损坏统一返回 CorruptFact）
├── commands.rs    # [写外壳] 事务 + 幂等 + If-Match + 调 model::decide_* + 落库（不调用 queries）
└── queries.rs     # [读外壳] 只读视图 + PageLimit / GridPage 分页（不修改状态）
```

### 切片协作铁律

1. **入口即解析（`SK-AR-04`）**：HTTP 原始 DTO 在 `TryFrom<CreateOrderRequest> for CreateOrderCmd` 一次性聚合全部字段错误至 `ValidationErrors`，经 `ParsedJson<CreateOrderRequest, CreateOrderCmd>` 自动区分语法错误（`400`）与域校验错误（`422`）；跨端语义差异（如历史 `last-valid-second` 有效期字段转 `ExpiringClaims` 的 `first-invalid-second`）同样在消费端 DTO 边界转换，不削弱纯核默认安全检查。
2. **策略投影留在边缘**：遗留公开错误码兼容（`ProblemPolicy::with_aliases`）仅在 HTTP 边缘配置，不在纯核 `model.rs` 硬编码外部历史错误码。
3. **读写分离**：`commands.rs` 只调用 `load.rs` 与 `model.rs`，不反向依赖 `queries.rs` 的展示视图模型，避免写事务被读投影逻辑污染。
4. **不持锁等异步（`SK-AR-05`）**：若需调用 `CpuPool::run_cpu` 或出站 `JsonTransport`，必须在数据库事务之外完成，再以显式乐观锁（`If-Match` / 版本号）提交结果。

---

## 3. 正例代码（可独立编译）

### 3.1 Parse, Don't Validate + L2 纯状态决策（`model.rs`）

```rust
use serde::Deserialize;
use svrkit::prelude::*;

define_id_type!(pub OrderId, OrderIdTag);

#[derive(Debug, Deserialize)]
pub struct CreateOrderSpec {
    pub order_id: String,
    pub amount_cents: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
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

/// L2 纯决策：显式传入 `now`，零 I/O、零全局时钟、可直接表驱动单测。
pub fn decide_pay_order(
    facts: OrderFacts,
    expected_version: u64,
    now: EpochMs,
) -> Result<PayDecision, ApplicationError> {
    if facts.version != expected_version {
        return Err(ApplicationError::precondition_failed(
            "VERSION_CONFLICT",
            "Order version mismatch",
        ));
    }
    if facts.status != OrderStatus::Draft {
        return Err(ApplicationError::conflict(
            "ORDER_NOT_PAYABLE",
            "Order is not in draft status",
        ));
    }
    if now >= facts.expires_at {
        return Err(ApplicationError::validation(
            "ORDER_EXPIRED",
            "Order payment window has expired",
        ));
    }
    Ok(PayDecision {
        next_status: OrderStatus::Paid,
        next_version: facts.version.saturating_add(1),
        paid_at: now,
    })
}
```

### 3.2 L3 确定性资金守恒纯核

```rust
/// L3 纯核：将总额按基点比例拆分并把余数归集到主接收方，保证严格守恒。
pub fn split_amount_bps(total_minor: u64, fee_bps: u16) -> Result<(u64, u64), &'static str> {
    if fee_bps > 10_000 {
        return Err("fee_bps must be in 0..=10000");
    }
    let fee = u64::try_from((u128::from(total_minor) * u128::from(fee_bps)) / 10_000)
        .map_err(|_| "overflow")?;
    let net = total_minor - fee;
    debug_assert_eq!(fee + net, total_minor);
    Ok((net, fee))
}
```

### 3.3 薄命令式外壳（`commands.rs`）：加载事实 → 纯决策 → 落副作用

```rust
use axum::extract::State;
use serde_json::json;
use svrkit::prelude::*;

#[derive(Clone)]
pub struct AppState {
    pub clock: EpochClock,
    pub pool: svrkit::db_sqlite::SqlitePool,
}

pub async fn create_order_handler(
    State(state): State<AppState>,
    ParsedJson(cmd): ParsedJson<CreateOrderSpec, CreateOrderCmd>,
) -> Result<ReplyWithEtag<serde_json::Value>, ApiError> {
    let now_ms = state.clock.now_millis();
    let order_id = cmd.order_id.to_string();
    let amount = cmd.amount_cents;

    // 外壳仅做事实读写与错误映射，不夹杂多分支业务规则
    state
        .pool
        .write_tx_async::<_, ApplicationError, _>(move |tx| {
            tx.execute(
                "INSERT INTO orders (id, amount_cents, version, created_at_ms) VALUES (?1, ?2, 1, ?3)",
                svrkit::db_sqlite::rusqlite::params![
                    order_id,
                    i64::try_from(amount).unwrap_or(i64::MAX),
                    now_ms
                ],
            )
            .map_err(svrkit::db_sqlite::SqliteError::from)?;
            Ok(())
        })
        .await
        .map_err(ApiError::new)?;

    Ok(ReplyWithEtag::created_version(
        json!({ "orderId": cmd.order_id, "amountCents": cmd.amount_cents }),
        1,
    ))
}
```

> 注：实际生产建表应通过 `Migration::new(...)` 纳入迁移清单，并将写冲突（如唯一键冲突）在映射层精确转为 `409 CONFLICT`。

---

## 4. 常见反例与修正方案

### 反例 1：L1 简单接口强造空心 `Facts` / `Service` 样板

- **反例**：为一条 `GET /health/config` 或简单字典项更新拆出 `model.rs`、`load.rs`、`service.rs` 四个透传结构体，无任何业务分支却增加 3 倍跳转成本。
- **修正**：直接按 **L1 Checked CRUD** 实现，在 Handler 入口用 `ParsedJson` 完成强类型解析，调用单事务读写并返回 `ReplyWithEtag` / `Json`。

### 反例 2：纯核调用隐式全局时钟、环境变量或 I/O（违反 `SK-AR-02`）

```rust
// 反例：在 model.rs 中直接读取系统时间，导致测试依赖墙钟且不可复现
pub fn is_expired(expires_at_ms: i64) -> bool {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    now >= expires_at_ms
}

// 正例：显式接收 EpochMs，零副作用、可任意边界测试
pub fn is_expired(expires_at: svrkit::EpochMs, now: svrkit::EpochMs) -> bool {
    now >= expires_at
}
```

### 反例 3：持 DB 连接或写锁等待 `run_cpu` / 出站网络 I/O（违反 `SK-AR-05`）

- **反例**：在 `SqlitePool::write_tx` 闭包或打开的 PostgreSQL `Transaction` 内调用出站 HTTP（`JsonTransport`）或耗时 CPU 计算，阻塞全局写锁、耗尽连接池并触发 `idle_in_transaction_session_timeout`。
- **修正**：拆成三步——(1) 短读加载必要事实并释放连接；(2) 在事务外执行 `run_cpu` / `JsonTransport`（透传 `CancelToken`）；(3) 开短写事务携带版本号（`If-Match` / `WHERE version = $1`）与幂等键原子落库。

### 反例 4：持久化损坏行静默兜底，或对 `CorruptFact` / `UnknownOutcome` 盲目重试（违反 `SK-AR-06`）

- **反例**：读取数据库枚举列失败时用 `.unwrap_or(OrderStatus::Draft)` 悄悄降级；或对提交期连接中断错误直接套循环重试导致重复扣款。
- **修正**：
  - `load.rs` 解析行失败立即返回 `CorruptFact::new("orders", "status", "unknown enum value")`，对外 Fail-Closed 映射为 `500 corrupt_fact`（不泄露表/字段明细），重试分类首行短路为 `RetryClass::Permanent`。
  - 提交期不确定错误（`RetryClass::UnknownOutcome`）绝不盲目重试，交由客户端携带原 `Idempotency-Key` 走幂等重放或对账恢复。

### 反例 5：用裸 `String` 层层传递并在深层重复校验（违反 `SK-AR-04`）

- **反例**：`order_id: String`、`idempotency_key: String` 从 Handler 一路传到 Service 再传到 Repo，每层都写 `if s.trim().is_empty()`，一旦某层漏查就埋下安全隐患，且单次请求只能暴露第一个字段错误。
- **修正**：入口统一用 `ParsedJson<RawSpec, DomainCmd>` + `ValidationErrors` + `TypedId` / `IdempotencyKey` 解析，内部函数签名直接消费已验证类型。

---

## 5. 与 `svrkit` 能力的对应速查

| FCIS 层次 | 推荐使用的 `svrkit` 原语 |
| :--- | :--- |
| **入口解析（边界）** | `ParsedJson<Raw, Domain>`、`ValidationErrors`、`define_id_type!`、`TypedId`、`IfMatchVersion`、`OptionalIdempotencyKey` / `RequiredIdempotencyKey` |
| **纯决策核（`model.rs`）** | `EpochMs`/`EpochMicros`/`EpochSecs`、`ApplicationError`、`CorruptFact`、`evaluate_idempotency_replay`、`PageLimit`、`svrkit-auth` 纯决策函数 |
| **读/写外壳（`load`/`commands`/`queries`）** | `SqlitePool` / `PgPool`、`execute_idempotent` / `PgIdempotencyStore`、`retry_idempotent_tx` / `retry_read_only_tx`、`CpuPool::run_cpu`、`JsonTransport` |
| **HTTP 组合与测试** | `ServerModule<S>`、`RouteGroup<S>`、`AppBuilder<S>`、`ProblemPolicy::with_aliases`、`ReplyWithEtag`、`conditional_cookie_response`、`SafeDiagnostic`、`TestContext` / `TestHost` |
