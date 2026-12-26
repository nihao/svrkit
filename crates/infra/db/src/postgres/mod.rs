//! PostgreSQL-specific pool hardening, `search_path` enforcement, and least-privilege runtime
//! role verification.

mod pool;
pub mod roles;

pub(crate) use pool::PgHandle;
pub use pool::{
    begin_read_snapshot, check_connection_clean, check_database_readiness, connect_pool,
    connect_pool_with_options, connect_pool_with_role_check, hardened_pool_options, ping_pool,
};
pub use roles::{
    DbPrivilegePolicy, RoleVerificationReport, RuntimeRolePolicy, TablePrivilegeRule,
    TablePrivileges, assert_runtime_role, verify_runtime_role,
};
