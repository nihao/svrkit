# DOP / FCIS 弹性分层与 `3+1` 切片指南

`svrkit` 0.3 推荐下游业务采用 **面向数据编程（DOP）+ 函数式核心 / 命令式外壳（FCIS）** 作为工程实践，目标是让状态决策可零 I/O 秒级穷举测试、让副作用边界清晰可控。**按复杂度弹性选用，不搞一刀切，不为简单 CRUD 强造空心样板层。** 完整架构不变量（`SK-AR-01..08`）见 [`docs/architecture.md`](./architecture.md)。

---

## 1. 三级弹性 FCIS 分级选型（L1 ~ L3）

| 级别 | 定位 | 允许依赖 | 适用场景 | 测试策略 |
| :--- | :--- | :--- | :--- | :--- |
| **L1 Checked CRUD** | 外壳直接强类型解析 + 鉴权 + 单事务读写 | `svrkit::axum` / `svrkit::http` / `svrkit::sqlite` 或 `svrkit::postgres` / `serde` | 简单增删改查、只读投影、配置项覆盖、状态无多分支流转 | `svrkit::testing::{TestContext, TestClient}` / `:memory:` SQLite 集成测试即可，**禁止强造空心 `*Facts`/`Service` 包装** |
| **L2 Pure State Decision** | 将多分支状态流转抽成纯函数 `decide_*(facts, cmd, now) -> Result<Decision, RuleError>` | 仅 `std` / `serde` / `svrkit::core`（按需 `svrkit::auth`；零 Tokio、零 HTTP 状态码、零 DB 对象） | 审批流、订单/报名状态机、乐观锁版本变更、配额与冲突裁决 | 表驱动单元测试覆盖所有状态分支与非法转换 + 外壳薄集成测试 |
| **L3 Pure Kernel** | 独立确定性算法与协议核 | 仅 `std` / `serde` / `svrkit::core`（零隐式时钟、零 I/O） | 资金分账守恒、排名/计分、签名编解码、RFC 9700 刷新重放、AST 审计 | 属性测试（守恒/单调/幂等不变量）+ 黄金标准测试向量 |

---

## 2. 推荐 `3+1` 纵向切片布局

对于达到 **L2 / L3** 复杂度的业务模块，推荐按业务能力同址切片（3 个核心文件 + 1 个可选加载层）：

```text
modules/<feature>/
├── mod.rs         # 模块导出与 svrkit::axum::routing::RouteModule<AppState> 路由挂载（不含业务逻辑）
├── model.rs       # [纯核] 领域 ADT、强类型 ID、Command、TryFrom<RequestSpec>、decide_*
├── load.rs        # [可选] 无锁读事实、TryFrom<Row>（持久化损坏统一返回 DataIntegrityError）
├── commands.rs    # [写外壳] 事务 + DB 幂等存取 + HTTP 投影 + If-Match + 调 model::decide_* + 落库（不调用 queries）
└── queries.rs     # [读外壳] 只读视图 + PageLimit / CursorPage / NumberedPage 分页（不修改状态）
```

### 切片协作铁律

1. **入口即解析（`SK-AR-04`）**：HTTP 原始 DTO 在 `TryFrom<CreateOrderSpec> for CreateOrderCmd` 一次性聚合全部字段错误至 `svrkit::core::ValidationErrors`，经 `svrkit::axum::request::ParsedJson<CreateOrderSpec, CreateOrderCmd>` 自动区分语法错误（`400`）与域校验错误（`422`）；跨端语义差异（如历史 `last-valid-second` 有效期字段转 `svrkit::auth::ExpiringClaims` 的 `first-invalid-second`）同样在消费端 DTO 边界转换，不削弱纯核默认安全检查。
2. **Core 错误协议无关，策略投影留在边缘**：纯核 `model.rs` 只使用协议无关的 `svrkit::core::{ApplicationError, ErrorKind, DataIntegrityError}`，**严禁在纯决策模型中引入 HTTP 状态码或数据库行/连接对象**。RFC 9457 `ProblemDetails`、`ProblemPolicy::with_aliases` 与 `IdempotencyMismatchPolicy` 统一由 `svrkit::http` 投影；路由组装、推荐默认管线（`RouterBuilder::new()` + `HttpDefaults`）与请求提取器统一由 `svrkit::axum` 承担。
3. **存储层只存取并返回决策**：`svrkit::sqlite` 与 `svrkit::postgres` 仅负责事务内读写、加锁与返回协议无关结果（如 `IdempotentExecution::{Executed, Replayed, Mismatch}`、`PgIdempotencyError::Mismatch`、`DataIntegrityError`），不强加 HTTP 409/422 语义；由边缘外壳显式投影。
4. **读写分离**：`commands.rs` 只调用 `load.rs` 与 `model.rs`，不反向依赖 `queries.rs` 的展示视图模型，避免写事务被读投影逻辑污染。
5. **不持锁等异步（`SK-AR-05`）**：若需调用 `svrkit::runtime::BlockingExecutor` 或出站 `svrkit::http_client::JsonTransport` / `svrkit::llm::LlmClient` / `svrkit::object_store::ObjectStorage`，必须在数据库事务之外完成，再以显式乐观锁（`If-Match` / 版本号）提交结果。
6. **宿主自动管理就绪**：在组合根使用 `svrkit::server::Server` 启动服务时，`StartupContext` 会预分配 `ctx.readiness`；应用仅需注册探针并挂载 `health_router`，`Server` 自动执行可取消的启动单次刷新与受监管周期刷新，避免手写重复刷新或循环启动依赖。

---

## 3. 正例代码（0.3 严格命名空间）

### 3.1 Parse, Don't Validate + L2 纯状态决策（`model.rs`）

```rust
use serde::{Deserialize, Serialize};
use svrkit::core::{ApplicationError, EpochMs, ValidationErrors, define_id_type};

define_id_type!(pub OrderId, OrderIdTag);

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

### 3.3 薄命令式外壳（`commands.rs`）：DB 只存取返回决策，HTTP 边缘做投影

```rust
use axum::extract::State;
use serde::{Deserialize, Serialize};
use svrkit::axum::request::{OptionalIdempotencyKey, ParsedJson};
use svrkit::axum::response::{ApiError, ReplyWithEtag};
use svrkit::core::{ApplicationError, compute_payload_sha256};
use svrkit::http::IdempotencyMismatchPolicy;
use svrkit::runtime::EpochClock;
use svrkit::sqlite::{
    IdempotencyReceipt, IdempotentExecution, SqliteError, SqliteIdempotencySpec, SqlitePool,
    execute_optional_idempotent,
};

#[derive(Clone)]
pub struct AppState {
    pub clock: EpochClock,
    pub pool: SqlitePool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OrderCreated {
    pub order_id: OrderId,
    pub amount_cents: u64,
}

pub async fn create_order_handler(
    State(state): State<AppState>,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    parsed: ParsedJson<CreateOrderSpec, CreateOrderCmd>,
) -> Result<ReplyWithEtag<OrderCreated>, ApiError> {
    let cmd = parsed.into_inner();
    let digest = compute_payload_sha256(&cmd)
        .map_err(|err| ApiError::new(ApplicationError::internal_with_source(err)))?;
    let now_ms = state.clock.now_millis();

    // SQLite 仅负责事务内存取与返回协议无关的 IdempotentExecution 决策
    let exec = state
        .pool
        .write_tx_async::<_, ApplicationError, _>(move |tx| {
            let spec = idem_key.as_ref().map(|key| {
                SqliteIdempotencySpec::new("GLOBAL", key, "POST /v1/orders", &digest, now_ms)
            });
            execute_optional_idempotent(tx, spec.as_ref(), |tx| {
                tx.execute(
                    "INSERT INTO orders (id, amount_cents, version, created_at_ms) VALUES (?1, ?2, 1, ?3)",
                    svrkit::sqlite::rusqlite::params![
                        cmd.order_id.as_str(),
                        i64::try_from(cmd.amount_cents).unwrap_or(i64::MAX),
                        now_ms,
                    ],
                )
                .map_err(SqliteError::from)?;
                Ok(IdempotencyReceipt::with_code(
                    201,
                    OrderCreated {
                        order_id: cmd.order_id,
                        amount_cents: cmd.amount_cents,
                    },
                ))
            })
        })
        .await
        .map_err(ApiError::new)?;

    // 边缘层按 svrkit::http::IdempotencyMismatchPolicy 将 Mismatch 投影为 422（或兼容 409）
    let (receipt, replayed) = match exec {
        IdempotentExecution::Executed(r) => (r, false),
        IdempotentExecution::Replayed(r) => (r, true),
        IdempotentExecution::Mismatch => {
            return Err(ApiError::new(
                IdempotencyMismatchPolicy::Rejected422.to_application_error(),
            ));
        }
    };

    Ok(ReplyWithEtag::created_version(receipt.payload, 1).with_idempotency_replayed(replayed))
}
```

> 注：实际生产建表应通过 `svrkit::sqlite::Migration::new(...)` 与 `SqliteIdempotencyStore::new().migration(...)` 纳入迁移清单，并将写冲突（如唯一键冲突）在映射层精确转为 `ApplicationError::conflict(...)`。

### 3.4 仓库内可运行示例

- 完整 `3+1` 切片 + SQLite 幂等 + `If-Match` 乐观锁 + 游标分页：[`examples/modular-fcis-api/main.rs`](../examples/modular-fcis-api/main.rs)（[`model.rs`](../examples/modular-fcis-api/model.rs)、[`commands.rs`](../examples/modular-fcis-api/commands.rs)、[`queries.rs`](../examples/modular-fcis-api/queries.rs)）
- 配置加载 + `/health/live` & `/health/ready` + `Server` 托管就绪与优雅停机：[`examples/minimal/main.rs`](../examples/minimal/main.rs)
- 有界 SSE + `BlockingExecutor` 协作取消 + `with_before_drain` 排空：[`examples/streaming-sse/main.rs`](../examples/streaming-sse/main.rs)

---

## 4. 常见反例与修正方案

### 反例 1：L1 简单接口强造空心 `Facts` / `Service` 样板

- **反例**：为一条 `GET /health/config` 或简单字典项更新拆出 `model.rs`、`load.rs`、`service.rs` 四个透传结构体，无任何业务分支却增加 3 倍跳转成本。
- **修正**：直接按 **L1 Checked CRUD** 实现，在 Handler 入口用 `ParsedJson` 完成强类型解析，调用单事务读写并返回 `ReplyWithEtag` / `axum::Json`。

### 反例 2：纯核调用隐式全局时钟，或混入 HTTP 状态码 / DB 对象（违反 `SK-AR-02`）

```rust
// 反例：在 model.rs 中直接读取系统时间或返回 axum::http::StatusCode
pub fn is_expired(expires_at_ms: i64) -> bool {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    now >= expires_at_ms
}

// 正例：显式接收 EpochMs，仅依赖 svrkit::core，零副作用、可任意边界测试
pub fn is_expired(expires_at: svrkit::core::EpochMs, now: svrkit::core::EpochMs) -> bool {
    now >= expires_at
}
```

### 反例 3：持 DB 连接或写锁等待 `BlockingExecutor` / 出站网络 I/O（违反 `SK-AR-05`）

- **反例**：在 `SqlitePool::write_tx` 闭包或打开的 PostgreSQL `Transaction` 内调用出站 HTTP（`svrkit::http_client::JsonTransport` / `svrkit::llm::LlmClient`）或耗时 CPU 计算，阻塞全局写锁、耗尽连接池并触发 `idle_in_transaction_session_timeout`。
- **修正**：拆成三步——(1) 短读加载必要事实并释放连接；(2) 在事务外执行 `BlockingExecutor::run_with` / `JsonTransport` / `LlmClient`（透传 `CancellationToken`）；(3) 开短写事务携带版本号（`If-Match` / `WHERE version = $1`）与幂等键原子落库。

### 反例 4：持久化损坏行静默兜底，或对 `DataIntegrityError` / `UnknownOutcome` 盲目重试（违反 `SK-AR-06`）

- **反例**：读取数据库枚举列失败时用 `.unwrap_or(OrderStatus::Draft)` 悄悄降级；或对提交期连接中断错误直接套循环重试导致重复扣款。
- **修正**：
  - `load.rs` 解析行失败立即返回 `DataIntegrityError::new("orders", "status", "unknown enum value")`（包装为 `ErrorExposure::CorruptFact`），对外 Fail-Closed 映射为 `500 corrupt_fact`（不泄露表/字段明细），重试分类首行短路为 `RetryClass::Permanent`。
  - 提交期不确定错误（`RetryClass::UnknownOutcome`）绝不盲目重试，交由客户端携带原 `Idempotency-Key` 走幂等重放或对账恢复。

### 反例 5：用裸 `String` 层层传递并在深层重复校验（违反 `SK-AR-04`）

- **反例**：`order_id: String`、`idempotency_key: String` 从 Handler 一路传到 Service 再传到 Repo，每层都写 `if s.trim().is_empty()`，一旦某层漏查就埋下安全隐患，且单次请求只能暴露第一个字段错误。
- **修正**：入口统一用 `ParsedJson<RawSpec, DomainCmd>` + `ValidationErrors` + `TypedId` / `IdempotencyKey` 解析，内部函数签名直接消费已验证类型。

---

## 5. 与 `svrkit` 0.3 能力的对应速查

| FCIS 层次 | 推荐使用的 `svrkit` 0.3 原语 |
| :--- | :--- |
| **入口解析（`svrkit::axum::request` + `svrkit::core`）** | `ParsedJson<Raw, Domain>`、`Json`、`Query`、`Path`、`IfMatchVersion`、`OptionalIdempotencyKey` / `RequiredIdempotencyKey`、`ValidationErrors`、`define_id_type!`、`TypedId` |
| **纯决策核（`model.rs`）** | `svrkit::core::{EpochMs, EpochMicros, EpochSecs, Secret, SecretString, ApplicationError, ErrorKind, DataIntegrityError, evaluate_idempotency_replay, PageLimit, CursorPage, NumberedPage}`、`svrkit::auth`、`svrkit::iam` 纯决策函数 |
| **协议投影（`svrkit::http`）** | `ProblemDetails`、`ProblemPolicy::with_aliases`、`render_problem`、`status_code`、`IdempotencyMismatchPolicy`、`etag::{evaluate_if_match, format_version_etag}`、`origin::{WebOrigin, HostCookieAttributes}`、`sse::{SseDataDecoder, SseDataFrame}` |
| **读/写与外部 I/O 外壳** | `svrkit::sqlite::{SqlitePool, SqliteIdempotencyStore, SqliteIamStore, execute_idempotent, IdempotentExecution}`、`svrkit::postgres::{PgIdempotencyStore, retry_idempotent_tx, retry_read_only_tx}`、`svrkit::runtime::{EpochClock, BlockingExecutor, CancellationToken}`、`svrkit::http_client::JsonTransport`（测试用 `JsonTransport::from_router`）、`svrkit::llm::LlmClient`、`svrkit::object_store::{ObjectStorage, AsyncObjectStorage}` |
| **Axum 路由、Server 宿主与测试** | `svrkit::axum::routing::{RouteModule, RouteGroup, RouterBuilder}`、`svrkit::axum::stack::HttpDefaults`、`svrkit::axum::health::health_router`、`svrkit::axum::iam::AsyncIdentityAuthenticator`、`svrkit::axum::response::{ApiError, ReplyWithEtag, conditional_cookie_response}`、`svrkit::server::{Server, StartupContext, ServerParts}`（自动管理 `ctx.readiness`）、`svrkit::mcp_gateway::{with_mcp_gateway, AsyncBearerVerifier}`、`svrkit::core::SafeDiagnostic`、`svrkit::testing::{TestContext, TestClient}` |
