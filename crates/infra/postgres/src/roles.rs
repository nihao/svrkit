//! Least-privilege PostgreSQL database-user (`pg_catalog.pg_roles` / `current_user`) verification
//! (`SK-AR-03` data-driven policy).
//!
//! This module verifies **PostgreSQL runtime database account** posture (pinned `search_path`,
//! bounded role attributes, schema isolation, and exact per-table SQL `GRANT` rules) — it is
//! unrelated to application-level RBAC/IAM roles.
//!
//! All SQL statements are schema-qualified (`pg_catalog.*`) and parameter-bound so they execute
//! safely with `search_path = pg_catalog`.

use sqlx::PgConnection;

use crate::error::PgError;
use crate::identifier::{QualifiedTable, validate_pg_identifier};

/// Exact set of PostgreSQL DML table privileges permitted for `current_user` on a table.
///
/// Dangerous privileges (`TRUNCATE`, `TRIGGER`, `REFERENCES`) and any unlisted DML/column
/// privileges are always forbidden.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct TablePrivileges {
    pub select: bool,
    pub insert: bool,
    pub update: bool,
    pub delete: bool,
}

impl TablePrivileges {
    /// Zero table or column privileges permitted.
    pub const FORBIDDEN: Self = Self {
        select: false,
        insert: false,
        update: false,
        delete: false,
    };

    /// `SELECT` only (no writes or DDL).
    pub const READ_ONLY: Self = Self {
        select: true,
        insert: false,
        update: false,
        delete: false,
    };

    /// `SELECT` + `INSERT` only (no `UPDATE` or `DELETE`).
    pub const APPEND_ONLY: Self = Self {
        select: true,
        insert: true,
        update: false,
        delete: false,
    };

    /// `SELECT` + `INSERT` + `UPDATE` only (explicitly forbids `DELETE`).
    pub const INSERT_UPDATE: Self = Self {
        select: true,
        insert: true,
        update: true,
        delete: false,
    };

    /// `SELECT` + `INSERT` + `UPDATE` + `DELETE` (no `TRUNCATE`/`TRIGGER`/`REFERENCES`).
    pub const MUTABLE: Self = Self {
        select: true,
        insert: true,
        update: true,
        delete: true,
    };

    /// Creates an empty privilege set (equivalent to [`Self::FORBIDDEN`]).
    #[must_use]
    pub const fn none() -> Self {
        Self::FORBIDDEN
    }

    #[must_use]
    pub const fn with_select(mut self) -> Self {
        self.select = true;
        self
    }

    #[must_use]
    pub const fn with_insert(mut self) -> Self {
        self.insert = true;
        self
    }

    #[must_use]
    pub const fn with_update(mut self) -> Self {
        self.update = true;
        self
    }

    #[must_use]
    pub const fn with_delete(mut self) -> Self {
        self.delete = true;
        self
    }
}

/// Declarative least-privilege rule binding a schema-qualified PostgreSQL table (`schema.table`)
/// to its exact permitted [`TablePrivileges`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TablePrivilegeRule {
    pub table: String,
    pub privileges: TablePrivileges,
}

impl TablePrivilegeRule {
    /// Creates a [`TablePrivilegeRule`] for a schema-qualified `schema.table` name.
    #[must_use]
    pub fn new(table: impl Into<String>, privileges: TablePrivileges) -> Self {
        Self {
            table: table.into(),
            privileges,
        }
    }
}

/// Declarative least-privilege policy evaluated against PostgreSQL's `current_user`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeRolePolicy {
    /// Schemas that must exist, must not be owned by `current_user`, must not have `CREATE`
    /// granted to `current_user`, and must contain no objects owned by `current_user`.
    pub managed_schemas: Vec<String>,
    /// Schemas on which `current_user` must hold `USAGE` (and must not hold `CREATE`).
    pub required_usage_schemas: Vec<String>,
    /// Schemas on which `current_user` must hold neither `USAGE` nor `CREATE`.
    pub forbidden_schemas: Vec<String>,
    /// Schema-qualified tables (`schema.table`) restricted to `SELECT` only (no write/DDL/ref privs).
    pub read_only_tables: Vec<String>,
    /// Schema-qualified tables restricted to `SELECT` + `INSERT` only (no `UPDATE`/`DELETE`/etc.).
    pub append_only_tables: Vec<String>,
    /// Schema-qualified tables allowed `SELECT,INSERT,UPDATE,DELETE` (no `TRUNCATE`/`TRIGGER`/`REFERENCES`).
    pub mutable_tables: Vec<String>,
    /// Schema-qualified tables on which `current_user` must hold zero privileges.
    pub forbidden_tables: Vec<String>,
    /// Declarative per-table privilege rules supporting any exact DML privilege combination
    /// (including [`TablePrivileges::INSERT_UPDATE`] without `DELETE`).
    pub table_rules: Vec<TablePrivilegeRule>,
    /// Require that `current_user` is not a member of any other PostgreSQL role.
    pub forbid_role_inheritance: bool,
    /// Require that `current_user` lacks `TEMPORARY` privilege on the current database.
    pub forbid_database_temp: bool,
    /// Require `session_replication_role = 'origin'` and no `SET` privilege on that parameter.
    pub forbid_session_replication_role_set: bool,
    /// Require no `TRUNCATE` or `TRIGGER` privilege on any table in `managed_schemas`.
    pub forbid_truncate_and_trigger: bool,
}

/// Semantic alias for [`RuntimeRolePolicy`] emphasizing PostgreSQL database-privilege verification.
pub type DbPrivilegePolicy = RuntimeRolePolicy;

impl Default for RuntimeRolePolicy {
    fn default() -> Self {
        Self {
            managed_schemas: Vec::new(),
            required_usage_schemas: Vec::new(),
            forbidden_schemas: Vec::new(),
            read_only_tables: Vec::new(),
            append_only_tables: Vec::new(),
            mutable_tables: Vec::new(),
            forbidden_tables: Vec::new(),
            table_rules: Vec::new(),
            forbid_role_inheritance: true,
            forbid_database_temp: true,
            forbid_session_replication_role_set: true,
            forbid_truncate_and_trigger: true,
        }
    }
}

impl RuntimeRolePolicy {
    /// Creates a baseline least-privilege policy with strict default guards enabled.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_managed_schemas(
        mut self,
        schemas: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.managed_schemas = schemas.into_iter().map(Into::into).collect();
        self
    }

    #[must_use]
    pub fn with_required_usage_schemas(
        mut self,
        schemas: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.required_usage_schemas = schemas.into_iter().map(Into::into).collect();
        self
    }

    #[must_use]
    pub fn with_forbidden_schemas(
        mut self,
        schemas: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.forbidden_schemas = schemas.into_iter().map(Into::into).collect();
        self
    }

    #[must_use]
    pub fn with_read_only_tables(
        mut self,
        tables: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.read_only_tables = tables.into_iter().map(Into::into).collect();
        self
    }

    #[must_use]
    pub fn with_append_only_tables(
        mut self,
        tables: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.append_only_tables = tables.into_iter().map(Into::into).collect();
        self
    }

    /// Appends declarative [`TablePrivilegeRule`] entries requiring `SELECT, INSERT, UPDATE`
    /// while forbidding `DELETE`, `TRUNCATE`, `TRIGGER`, and `REFERENCES`.
    #[must_use]
    pub fn with_insert_update_tables(
        mut self,
        tables: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.table_rules.extend(
            tables
                .into_iter()
                .map(|t| TablePrivilegeRule::new(t, TablePrivileges::INSERT_UPDATE)),
        );
        self
    }

    #[must_use]
    pub fn with_mutable_tables(
        mut self,
        tables: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.mutable_tables = tables.into_iter().map(Into::into).collect();
        self
    }

    #[must_use]
    pub fn with_forbidden_tables(
        mut self,
        tables: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.forbidden_tables = tables.into_iter().map(Into::into).collect();
        self
    }

    /// Adds a single declarative [`TablePrivilegeRule`].
    #[must_use]
    pub fn with_table_rule(
        mut self,
        table: impl Into<String>,
        privileges: TablePrivileges,
    ) -> Self {
        self.table_rules
            .push(TablePrivilegeRule::new(table, privileges));
        self
    }

    /// Appends multiple declarative [`TablePrivilegeRule`] entries.
    #[must_use]
    pub fn with_table_rules(mut self, rules: impl IntoIterator<Item = TablePrivilegeRule>) -> Self {
        self.table_rules.extend(rules);
        self
    }

    /// Validates all schema and qualified table identifiers in this policy before querying PG.
    pub fn validate(&self) -> Result<(), PgError> {
        for schema in self
            .managed_schemas
            .iter()
            .chain(&self.required_usage_schemas)
            .chain(&self.forbidden_schemas)
        {
            validate_pg_identifier(schema)?;
        }
        for table in self
            .read_only_tables
            .iter()
            .chain(&self.append_only_tables)
            .chain(&self.mutable_tables)
            .chain(&self.forbidden_tables)
            .chain(self.table_rules.iter().map(|r| &r.table))
        {
            let _ = QualifiedTable::parse(table)?;
        }
        Ok(())
    }
}

/// Detailed boolean breakdown of PostgreSQL runtime role verification checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoleVerificationReport {
    pub search_path_pinned: bool,
    pub role_attributes_bounded: bool,
    pub not_database_owner: bool,
    pub no_database_temp_privilege: bool,
    pub no_role_inheritance: bool,
    pub session_replication_role_locked: bool,
    pub managed_schemas_bounded: bool,
    pub required_usage_schemas_ok: bool,
    pub forbidden_schemas_ok: bool,
    pub read_only_tables_ok: bool,
    pub append_only_tables_ok: bool,
    pub mutable_tables_ok: bool,
    pub forbidden_tables_ok: bool,
    pub table_rules_ok: bool,
    pub no_dangerous_table_privs: bool,
}

impl RoleVerificationReport {
    /// Returns `true` only when every verification check passed.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.search_path_pinned
            && self.role_attributes_bounded
            && self.not_database_owner
            && self.no_database_temp_privilege
            && self.no_role_inheritance
            && self.session_replication_role_locked
            && self.managed_schemas_bounded
            && self.required_usage_schemas_ok
            && self.forbidden_schemas_ok
            && self.read_only_tables_ok
            && self.append_only_tables_ok
            && self.mutable_tables_ok
            && self.forbidden_tables_ok
            && self.table_rules_ok
            && self.no_dangerous_table_privs
    }

    /// Lists static diagnostic identifiers for every failed check (safe for logs).
    #[must_use]
    pub fn violations(&self) -> Vec<&'static str> {
        let checks = [
            (self.search_path_pinned, "search_path_pinned"),
            (self.role_attributes_bounded, "role_attributes_bounded"),
            (self.not_database_owner, "not_database_owner"),
            (
                self.no_database_temp_privilege,
                "no_database_temp_privilege",
            ),
            (self.no_role_inheritance, "no_role_inheritance"),
            (
                self.session_replication_role_locked,
                "session_replication_role_locked",
            ),
            (self.managed_schemas_bounded, "managed_schemas_bounded"),
            (self.required_usage_schemas_ok, "required_usage_schemas_ok"),
            (self.forbidden_schemas_ok, "forbidden_schemas_ok"),
            (self.read_only_tables_ok, "read_only_tables_ok"),
            (self.append_only_tables_ok, "append_only_tables_ok"),
            (self.mutable_tables_ok, "mutable_tables_ok"),
            (self.forbidden_tables_ok, "forbidden_tables_ok"),
            (self.table_rules_ok, "table_rules_ok"),
            (self.no_dangerous_table_privs, "no_dangerous_table_privs"),
        ];
        checks
            .into_iter()
            .filter_map(|(ok, name)| (!ok).then_some(name))
            .collect()
    }
}

type RoleStatusRow = (
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
);

const RUNTIME_ROLE_VERIFY_SQL: &str = "SELECT \
    COALESCE( \
        pg_catalog.current_setting('search_path') = 'pg_catalog' \
            AND pg_catalog.current_schema() = 'pg_catalog', \
        false \
    ), \
    role.rolcanlogin AND NOT role.rolsuper AND NOT role.rolcreatedb \
        AND NOT role.rolcreaterole AND NOT role.rolreplication AND NOT role.rolbypassrls, \
    pg_catalog.pg_get_userbyid(db.datdba) <> current_user, \
    (NOT $8::bool OR NOT pg_catalog.has_database_privilege(current_user, pg_catalog.current_database(), 'TEMPORARY')), \
    (NOT $9::bool OR NOT EXISTS ( \
        SELECT 1 FROM pg_catalog.pg_auth_members m \
        JOIN pg_catalog.pg_roles u ON u.oid = m.member \
        WHERE u.rolname = current_user \
    )), \
    (NOT $10::bool OR ( \
        pg_catalog.current_setting('session_replication_role') = 'origin' \
        AND NOT pg_catalog.has_parameter_privilege(current_user, 'session_replication_role', 'SET') \
    )), \
    ( \
        (SELECT count(*) = pg_catalog.cardinality($1::text[]) \
         FROM pg_catalog.pg_namespace n \
         WHERE n.nspname = ANY($1::text[]) \
           AND pg_catalog.pg_get_userbyid(n.nspowner) <> current_user \
           AND NOT pg_catalog.has_schema_privilege(current_user, n.oid, 'CREATE')) \
        AND NOT EXISTS ( \
            SELECT 1 FROM pg_catalog.pg_shdepend o \
            WHERE o.dbid = db.oid \
              AND o.refclassid = 'pg_catalog.pg_authid'::regclass \
              AND o.refobjid = role.oid \
              AND o.deptype = 'o' \
              AND (pg_catalog.pg_identify_object(o.classid, o.objid, o.objsubid)).schema = ANY($1::text[]) \
        ) \
    ), \
    (SELECT count(*) = pg_catalog.cardinality($2::text[]) \
     FROM pg_catalog.unnest($2::text[]) AS s(name) \
     WHERE pg_catalog.to_regnamespace(s.name) IS NOT NULL \
       AND pg_catalog.has_schema_privilege(current_user, pg_catalog.to_regnamespace(s.name), 'USAGE') \
       AND NOT pg_catalog.has_schema_privilege(current_user, pg_catalog.to_regnamespace(s.name), 'CREATE')), \
    (SELECT count(*) = pg_catalog.cardinality($3::text[]) \
     FROM pg_catalog.unnest($3::text[]) AS s(name) \
     WHERE pg_catalog.to_regnamespace(s.name) IS NOT NULL \
       AND NOT pg_catalog.has_schema_privilege(current_user, pg_catalog.to_regnamespace(s.name), 'USAGE') \
       AND NOT pg_catalog.has_schema_privilege(current_user, pg_catalog.to_regnamespace(s.name), 'CREATE')), \
    (SELECT count(*) = pg_catalog.cardinality($4::text[]) \
     FROM pg_catalog.unnest($4::text[]) AS t(name) \
     WHERE pg_catalog.to_regclass(t.name) IS NOT NULL \
       AND pg_catalog.has_table_privilege(current_user, pg_catalog.to_regclass(t.name), 'SELECT') \
       AND NOT pg_catalog.has_table_privilege(current_user, pg_catalog.to_regclass(t.name), 'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES') \
       AND NOT pg_catalog.has_any_column_privilege(current_user, pg_catalog.to_regclass(t.name), 'INSERT,UPDATE,REFERENCES')), \
    (SELECT count(*) = pg_catalog.cardinality($5::text[]) \
     FROM pg_catalog.unnest($5::text[]) AS t(name) \
     WHERE pg_catalog.to_regclass(t.name) IS NOT NULL \
       AND pg_catalog.has_table_privilege(current_user, pg_catalog.to_regclass(t.name), 'SELECT') \
       AND pg_catalog.has_table_privilege(current_user, pg_catalog.to_regclass(t.name), 'INSERT') \
       AND NOT pg_catalog.has_table_privilege(current_user, pg_catalog.to_regclass(t.name), 'UPDATE,DELETE,TRUNCATE,TRIGGER') \
       AND NOT pg_catalog.has_any_column_privilege(current_user, pg_catalog.to_regclass(t.name), 'UPDATE')), \
    (SELECT count(*) = pg_catalog.cardinality($6::text[]) \
     FROM pg_catalog.unnest($6::text[]) AS t(name) \
     WHERE pg_catalog.to_regclass(t.name) IS NOT NULL \
       AND pg_catalog.has_table_privilege(current_user, pg_catalog.to_regclass(t.name), 'SELECT') \
       AND pg_catalog.has_table_privilege(current_user, pg_catalog.to_regclass(t.name), 'INSERT') \
       AND pg_catalog.has_table_privilege(current_user, pg_catalog.to_regclass(t.name), 'UPDATE') \
       AND pg_catalog.has_table_privilege(current_user, pg_catalog.to_regclass(t.name), 'DELETE') \
       AND NOT pg_catalog.has_table_privilege(current_user, pg_catalog.to_regclass(t.name), 'TRUNCATE,TRIGGER,REFERENCES')), \
    (SELECT count(*) = pg_catalog.cardinality($7::text[]) \
     FROM pg_catalog.unnest($7::text[]) AS t(name) \
     WHERE pg_catalog.to_regclass(t.name) IS NOT NULL \
       AND NOT pg_catalog.has_table_privilege(current_user, pg_catalog.to_regclass(t.name), 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')), \
    (SELECT count(*) = pg_catalog.cardinality($12::text[]) \
     FROM ROWS FROM ( \
         pg_catalog.unnest($12::text[]), \
         pg_catalog.unnest($13::bool[]), \
         pg_catalog.unnest($14::bool[]), \
         pg_catalog.unnest($15::bool[]), \
         pg_catalog.unnest($16::bool[]) \
     ) AS r(name, allow_select, allow_insert, allow_update, allow_delete) \
     WHERE pg_catalog.to_regclass(r.name) IS NOT NULL \
       AND pg_catalog.has_table_privilege(current_user, pg_catalog.to_regclass(r.name), 'SELECT') = r.allow_select \
       AND pg_catalog.has_table_privilege(current_user, pg_catalog.to_regclass(r.name), 'INSERT') = r.allow_insert \
       AND pg_catalog.has_table_privilege(current_user, pg_catalog.to_regclass(r.name), 'UPDATE') = r.allow_update \
       AND pg_catalog.has_table_privilege(current_user, pg_catalog.to_regclass(r.name), 'DELETE') = r.allow_delete \
       AND NOT pg_catalog.has_table_privilege(current_user, pg_catalog.to_regclass(r.name), 'TRUNCATE,TRIGGER,REFERENCES') \
       AND (r.allow_select OR NOT pg_catalog.has_any_column_privilege(current_user, pg_catalog.to_regclass(r.name), 'SELECT')) \
       AND (r.allow_insert OR NOT pg_catalog.has_any_column_privilege(current_user, pg_catalog.to_regclass(r.name), 'INSERT')) \
       AND (r.allow_update OR NOT pg_catalog.has_any_column_privilege(current_user, pg_catalog.to_regclass(r.name), 'UPDATE')) \
       AND NOT pg_catalog.has_any_column_privilege(current_user, pg_catalog.to_regclass(r.name), 'REFERENCES')), \
    (NOT $11::bool OR NOT EXISTS ( \
        SELECT 1 FROM pg_catalog.pg_class r \
        JOIN pg_catalog.pg_namespace s ON s.oid = r.relnamespace \
        WHERE s.nspname = ANY($1::text[]) \
          AND r.relkind IN ('r', 'p') \
          AND pg_catalog.has_table_privilege(current_user, r.oid, 'TRUNCATE,TRIGGER') \
    )) \
    FROM pg_catalog.pg_roles role \
    JOIN pg_catalog.pg_database db ON db.datname = pg_catalog.current_database() \
    WHERE role.rolname = current_user";

/// Evaluates the active connection's `current_user` and session posture against `policy`.
pub async fn verify_runtime_role(
    conn: &mut PgConnection,
    policy: &RuntimeRolePolicy,
) -> Result<RoleVerificationReport, PgError> {
    policy.validate()?;

    let rule_names: Vec<&str> = policy
        .table_rules
        .iter()
        .map(|r| r.table.as_str())
        .collect();
    let rule_select: Vec<bool> = policy
        .table_rules
        .iter()
        .map(|r| r.privileges.select)
        .collect();
    let rule_insert: Vec<bool> = policy
        .table_rules
        .iter()
        .map(|r| r.privileges.insert)
        .collect();
    let rule_update: Vec<bool> = policy
        .table_rules
        .iter()
        .map(|r| r.privileges.update)
        .collect();
    let rule_delete: Vec<bool> = policy
        .table_rules
        .iter()
        .map(|r| r.privileges.delete)
        .collect();

    let row: RoleStatusRow = sqlx::query_as(RUNTIME_ROLE_VERIFY_SQL)
        .bind(&policy.managed_schemas)
        .bind(&policy.required_usage_schemas)
        .bind(&policy.forbidden_schemas)
        .bind(&policy.read_only_tables)
        .bind(&policy.append_only_tables)
        .bind(&policy.mutable_tables)
        .bind(&policy.forbidden_tables)
        .bind(policy.forbid_database_temp)
        .bind(policy.forbid_role_inheritance)
        .bind(policy.forbid_session_replication_role_set)
        .bind(policy.forbid_truncate_and_trigger)
        .bind(&rule_names)
        .bind(&rule_select)
        .bind(&rule_insert)
        .bind(&rule_update)
        .bind(&rule_delete)
        .fetch_one(conn)
        .await?;

    Ok(RoleVerificationReport {
        search_path_pinned: row.0,
        role_attributes_bounded: row.1,
        not_database_owner: row.2,
        no_database_temp_privilege: row.3,
        no_role_inheritance: row.4,
        session_replication_role_locked: row.5,
        managed_schemas_bounded: row.6,
        required_usage_schemas_ok: row.7,
        forbidden_schemas_ok: row.8,
        read_only_tables_ok: row.9,
        append_only_tables_ok: row.10,
        mutable_tables_ok: row.11,
        forbidden_tables_ok: row.12,
        table_rules_ok: row.13,
        no_dangerous_table_privs: row.14,
    })
}

/// Verifies `current_user` against `policy`, returning [`PgError::SearchPathNotPinned`] or
/// [`PgError::UnsafeRuntimeRole`] if any check fails.
pub async fn assert_runtime_role(
    conn: &mut PgConnection,
    policy: &RuntimeRolePolicy,
) -> Result<(), PgError> {
    let report = verify_runtime_role(conn, policy).await?;
    if !report.search_path_pinned {
        return Err(PgError::SearchPathNotPinned);
    }
    if !report.is_valid() {
        return Err(PgError::UnsafeRuntimeRole {
            violations: report.violations(),
        });
    }
    Ok(())
}

#[cfg(test)]
#[expect(clippy::indexing_slicing, reason = "unit test assertions")]
mod tests {
    use super::*;

    #[test]
    fn runtime_role_policy_validates_identifiers_declarative_rules_and_reports_violations() {
        let ok_policy = DbPrivilegePolicy::new()
            .with_managed_schemas(["database", "app"])
            .with_required_usage_schemas(["database"])
            .with_read_only_tables(["database._sqlx_migrations"])
            .with_append_only_tables(["database.idempotency_receipts"])
            .with_insert_update_tables(["app.stateful_records"])
            .with_table_rule(
                "app.custom_table",
                TablePrivileges::none().with_select().with_update(),
            );
        assert!(ok_policy.validate().is_ok());
        assert_eq!(ok_policy.table_rules.len(), 2);
        assert_eq!(
            ok_policy.table_rules[0].privileges,
            TablePrivileges::INSERT_UPDATE
        );
        assert!(!ok_policy.table_rules[0].privileges.delete);

        let bad_schema = RuntimeRolePolicy::new().with_managed_schemas(["bad;schema"]);
        assert!(matches!(bad_schema.validate(), Err(PgError::Identifier(_))));

        let bad_table = RuntimeRolePolicy::new().with_read_only_tables(["unqualified_table"]);
        assert!(matches!(bad_table.validate(), Err(PgError::Identifier(_))));

        let bad_rule =
            RuntimeRolePolicy::new().with_table_rule("unqualified", TablePrivileges::INSERT_UPDATE);
        assert!(matches!(bad_rule.validate(), Err(PgError::Identifier(_))));

        let mut report = RoleVerificationReport {
            search_path_pinned: true,
            role_attributes_bounded: true,
            not_database_owner: true,
            no_database_temp_privilege: true,
            no_role_inheritance: true,
            session_replication_role_locked: true,
            managed_schemas_bounded: true,
            required_usage_schemas_ok: true,
            forbidden_schemas_ok: true,
            read_only_tables_ok: true,
            append_only_tables_ok: true,
            mutable_tables_ok: true,
            forbidden_tables_ok: true,
            table_rules_ok: true,
            no_dangerous_table_privs: true,
        };
        assert!(report.is_valid());
        assert!(report.violations().is_empty());

        report.role_attributes_bounded = false;
        report.table_rules_ok = false;
        assert!(!report.is_valid());
        assert_eq!(
            report.violations(),
            vec!["role_attributes_bounded", "table_rules_ok"]
        );
    }
}
