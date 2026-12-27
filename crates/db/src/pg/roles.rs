//! Startup-only 3-role `pg_catalog` least-privilege verification ([`verify_runtime_role`],
//! [`assert_runtime_role`]).
//!
//! All SQL statements are schema-qualified (`pg_catalog.*`) and parameter-bound so they execute
//! safely under strict `search_path = pg_catalog`.

use sqlx::PgConnection;

use crate::pg::error::PgError;
use crate::pg::schema::{PgSchema, PgSearchPath, QualifiedTable};

/// Exact set of PostgreSQL DML table privileges permitted for `current_user` on a table.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct TablePrivileges {
    select: bool,
    insert: bool,
    update: bool,
    delete: bool,
}

impl TablePrivileges {
    pub const FORBIDDEN: Self = Self {
        select: false,
        insert: false,
        update: false,
        delete: false,
    };

    pub const READ_ONLY: Self = Self {
        select: true,
        insert: false,
        update: false,
        delete: false,
    };

    pub const APPEND_ONLY: Self = Self {
        select: true,
        insert: true,
        update: false,
        delete: false,
    };

    pub const INSERT_UPDATE: Self = Self {
        select: true,
        insert: true,
        update: true,
        delete: false,
    };

    pub const MUTABLE: Self = Self {
        select: true,
        insert: true,
        update: true,
        delete: true,
    };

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

    #[must_use]
    pub const fn allows_select(self) -> bool {
        self.select
    }

    #[must_use]
    pub const fn allows_insert(self) -> bool {
        self.insert
    }

    #[must_use]
    pub const fn allows_update(self) -> bool {
        self.update
    }

    #[must_use]
    pub const fn allows_delete(self) -> bool {
        self.delete
    }
}

/// Declarative least-privilege rule binding a validated [`QualifiedTable`] to [`TablePrivileges`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TablePrivilegeRule {
    table: QualifiedTable,
    privileges: TablePrivileges,
}

impl TablePrivilegeRule {
    #[must_use]
    pub const fn new(table: QualifiedTable, privileges: TablePrivileges) -> Self {
        Self { table, privileges }
    }

    #[must_use]
    pub const fn table(&self) -> &QualifiedTable {
        &self.table
    }

    #[must_use]
    pub const fn privileges(&self) -> TablePrivileges {
        self.privileges
    }
}

/// Declarative startup least-privilege policy evaluated against PostgreSQL `current_user`
/// (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeRolePolicy {
    expected_search_path: PgSearchPath,
    managed_schemas: Vec<PgSchema>,
    required_usage_schemas: Vec<PgSchema>,
    forbidden_schemas: Vec<PgSchema>,
    read_only_tables: Vec<QualifiedTable>,
    append_only_tables: Vec<QualifiedTable>,
    mutable_tables: Vec<QualifiedTable>,
    forbidden_tables: Vec<QualifiedTable>,
    table_rules: Vec<TablePrivilegeRule>,
    forbid_role_inheritance: bool,
    forbid_database_temp: bool,
    forbid_session_replication_role_set: bool,
    forbid_truncate_and_trigger: bool,
}

impl Default for RuntimeRolePolicy {
    fn default() -> Self {
        Self {
            expected_search_path: PgSearchPath::CatalogOnly,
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
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_expected_search_path(mut self, search_path: PgSearchPath) -> Self {
        self.expected_search_path = search_path;
        self
    }

    #[must_use]
    pub fn with_managed_schemas(mut self, schemas: impl IntoIterator<Item = PgSchema>) -> Self {
        self.managed_schemas = schemas.into_iter().collect();
        self
    }

    #[must_use]
    pub fn with_required_usage_schemas(
        mut self,
        schemas: impl IntoIterator<Item = PgSchema>,
    ) -> Self {
        self.required_usage_schemas = schemas.into_iter().collect();
        self
    }

    #[must_use]
    pub fn with_forbidden_schemas(mut self, schemas: impl IntoIterator<Item = PgSchema>) -> Self {
        self.forbidden_schemas = schemas.into_iter().collect();
        self
    }

    #[must_use]
    pub fn with_read_only_tables(
        mut self,
        tables: impl IntoIterator<Item = QualifiedTable>,
    ) -> Self {
        self.read_only_tables = tables.into_iter().collect();
        self
    }

    #[must_use]
    pub fn with_append_only_tables(
        mut self,
        tables: impl IntoIterator<Item = QualifiedTable>,
    ) -> Self {
        self.append_only_tables = tables.into_iter().collect();
        self
    }

    #[must_use]
    pub fn with_mutable_tables(mut self, tables: impl IntoIterator<Item = QualifiedTable>) -> Self {
        self.mutable_tables = tables.into_iter().collect();
        self
    }

    #[must_use]
    pub fn with_forbidden_tables(
        mut self,
        tables: impl IntoIterator<Item = QualifiedTable>,
    ) -> Self {
        self.forbidden_tables = tables.into_iter().collect();
        self
    }

    #[must_use]
    pub fn with_table_rule(mut self, table: QualifiedTable, privileges: TablePrivileges) -> Self {
        self.table_rules
            .push(TablePrivilegeRule::new(table, privileges));
        self
    }
}

/// Detailed boolean breakdown of PostgreSQL runtime role verification checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoleVerificationReport {
    search_path_pinned: bool,
    role_attributes_bounded: bool,
    not_database_owner: bool,
    no_database_temp_privilege: bool,
    no_role_inheritance: bool,
    session_replication_role_locked: bool,
    managed_schemas_bounded: bool,
    required_usage_schemas_ok: bool,
    forbidden_schemas_ok: bool,
    read_only_tables_ok: bool,
    append_only_tables_ok: bool,
    mutable_tables_ok: bool,
    forbidden_tables_ok: bool,
    table_rules_ok: bool,
    no_dangerous_table_privs: bool,
}

impl RoleVerificationReport {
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

    #[must_use]
    pub const fn search_path_pinned(&self) -> bool {
        self.search_path_pinned
    }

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
    COALESCE(pg_catalog.current_setting('search_path') = $17::text, false), \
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

/// Evaluates `current_user` and session posture against `policy` at startup.
pub async fn verify_runtime_role(
    conn: &mut PgConnection,
    policy: &RuntimeRolePolicy,
) -> Result<RoleVerificationReport, PgError> {
    let managed: Vec<&str> = policy
        .managed_schemas
        .iter()
        .map(PgSchema::as_str)
        .collect();
    let req_usage: Vec<&str> = policy
        .required_usage_schemas
        .iter()
        .map(PgSchema::as_str)
        .collect();
    let forbidden_schemas: Vec<&str> = policy
        .forbidden_schemas
        .iter()
        .map(PgSchema::as_str)
        .collect();
    let ro_tables: Vec<String> = policy
        .read_only_tables
        .iter()
        .map(QualifiedTable::as_regclass_name)
        .collect();
    let ao_tables: Vec<String> = policy
        .append_only_tables
        .iter()
        .map(QualifiedTable::as_regclass_name)
        .collect();
    let mut_tables: Vec<String> = policy
        .mutable_tables
        .iter()
        .map(QualifiedTable::as_regclass_name)
        .collect();
    let forb_tables: Vec<String> = policy
        .forbidden_tables
        .iter()
        .map(QualifiedTable::as_regclass_name)
        .collect();

    let rule_names: Vec<String> = policy
        .table_rules
        .iter()
        .map(|r| r.table.as_regclass_name())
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
    let expected_search_path = policy.expected_search_path.expected_setting();

    let row: RoleStatusRow = sqlx::query_as(RUNTIME_ROLE_VERIFY_SQL)
        .bind(&managed)
        .bind(&req_usage)
        .bind(&forbidden_schemas)
        .bind(&ro_tables)
        .bind(&ao_tables)
        .bind(&mut_tables)
        .bind(&forb_tables)
        .bind(policy.forbid_database_temp)
        .bind(policy.forbid_role_inheritance)
        .bind(policy.forbid_session_replication_role_set)
        .bind(policy.forbid_truncate_and_trigger)
        .bind(&rule_names)
        .bind(&rule_select)
        .bind(&rule_insert)
        .bind(&rule_update)
        .bind(&rule_delete)
        .bind(&expected_search_path)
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

/// Asserts `current_user` satisfies `policy`, failing closed on any violation.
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
mod tests {
    use super::*;

    #[test]
    fn runtime_role_policy_uses_validated_schemas_and_tables()
    -> Result<(), Box<dyn std::error::Error>> {
        let app = PgSchema::parse("app")?;
        let migs = QualifiedTable::parse("app._schema_migrations")?;
        let receipts = QualifiedTable::parse("app.idempotency_receipts")?;

        let policy = RuntimeRolePolicy::new()
            .with_managed_schemas([app.clone()])
            .with_required_usage_schemas([app])
            .with_read_only_tables([migs])
            .with_append_only_tables([receipts.clone()])
            .with_table_rule(receipts, TablePrivileges::APPEND_ONLY);
        assert_eq!(policy.table_rules.len(), 1);
        Ok(())
    }
}
