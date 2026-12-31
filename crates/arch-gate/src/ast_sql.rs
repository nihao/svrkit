//! PostgreSQL `CatalogOnly` SQL hygiene (`<schema>.<table>` qualification with CTE recognition)
//! and infrastructure `CREATE TABLE` allowlist auditing.

use std::collections::BTreeSet;
use std::path::Path;

/// Allowlist restricting which table names a package may create via `CREATE TABLE`.
#[derive(Debug, Clone)]
pub struct InfraTableAllowlist {
    /// Diagnostic tag prefix (for example `"R5"` or `"Infra-DDL"`).
    pub tag: String,
    /// Bare table names permitted in `CREATE TABLE` statements.
    pub allowed_tables: Vec<String>,
}

/// Package/module-scoped SQL hygiene configuration.
#[derive(Debug, Clone)]
pub struct SqlHygieneRule {
    /// Target workspace package name.
    pub package: String,
    /// Top-level module filter (empty means all modules in `package`).
    pub top_mods: Vec<String>,
    /// Enforce schema-qualified (`<schema>.<table>`) or placeholder (`{table}`) table targets
    /// across DDL and DML statements (`CREATE/ALTER/DROP TABLE`, `CREATE INDEX ON`, `INSERT`,
    /// `DELETE`, `UPDATE`, `FROM`, `JOIN`) with full CTE recognition.
    pub check_pg_qualified_targets: bool,
    /// Optional `CREATE TABLE` allowlist (for infrastructure DB crates that must not own domain tables).
    pub infra_table_allowlist: Option<InfraTableAllowlist>,
}

impl SqlHygieneRule {
    /// Create a PostgreSQL `CatalogOnly` schema-qualification hygiene rule for `package` and `top_mods`.
    #[must_use]
    pub fn pg_qualified(package: impl Into<String>, top_mods: &[&str]) -> Self {
        Self {
            package: package.into(),
            top_mods: top_mods.iter().map(|s| (*s).to_owned()).collect(),
            check_pg_qualified_targets: true,
            infra_table_allowlist: None,
        }
    }

    /// Return `true` if this rule applies to `(pkg_name, top_mod)`.
    #[must_use]
    pub fn matches(&self, pkg_name: &str, top_mod: &str) -> bool {
        self.package == pkg_name
            && (self.top_mods.is_empty() || self.top_mods.iter().any(|m| m == top_mod))
    }
}

/// Audit a SQL string literal against `rule`, appending diagnostics to `errors`.
pub fn check_sql_hygiene(
    sql: &str,
    rel: &Path,
    line: usize,
    rule: &SqlHygieneRule,
    errors: &mut Vec<String>,
) {
    let toks: Vec<&str> = sql.split_whitespace().collect();
    let eq = |idx: usize, w: &str| toks.get(idx).is_some_and(|t| t.eq_ignore_ascii_case(w));
    let loc = rel.display();
    let is_pg = rule.check_pg_qualified_targets;
    let cte_names = if is_pg {
        extract_cte_names(&toks)
    } else {
        BTreeSet::new()
    };

    for i in 0..toks.len() {
        if eq(i, "CREATE") && eq(i + 1, "TABLE") {
            let idx = if eq(i + 2, "IF") && eq(i + 3, "NOT") && eq(i + 4, "EXISTS") {
                i + 5
            } else {
                i + 2
            };
            let Some(raw) = toks.get(idx) else { continue };
            let cleaned = raw.trim_matches(|c: char| matches!(c, '(' | ';' | '"' | '`' | ','));
            let bare = cleaned
                .rsplit('.')
                .next()
                .unwrap_or(cleaned)
                .trim_matches('"');
            if let Some(allowlist) = &rule.infra_table_allowlist
                && !bare.is_empty()
                && !bare.starts_with('{')
                && !allowlist.allowed_tables.iter().any(|t| t == bare)
            {
                errors.push(format!(
                    "{}: {loc}:{line} infra DB creates `{cleaned}`",
                    allowlist.tag
                ));
            }
            if is_pg && !cleaned.contains('.') && !cleaned.starts_with('{') {
                errors.push(format!(
                    "PG-Hygiene: {loc}:{line} bare CREATE TABLE `{cleaned}`"
                ));
            }
            continue;
        }
        if !is_pg {
            continue;
        }

        // ALTER TABLE [IF EXISTS] [ONLY] <table> / DROP TABLE [IF EXISTS] <table>
        if (eq(i, "ALTER") || eq(i, "DROP")) && eq(i + 1, "TABLE") {
            let mut idx = i + 2;
            if eq(idx, "IF") && eq(idx + 1, "EXISTS") {
                idx += 2;
            }
            if eq(i, "ALTER") && eq(idx, "ONLY") {
                idx += 1;
            }
            if let Some(&raw) = toks.get(idx) {
                let kw = if eq(i, "ALTER") {
                    "ALTER TABLE"
                } else {
                    "DROP TABLE"
                };
                check_pg_table_target(raw, kw, &cte_names, rel, line, errors);
            }
            continue;
        }

        // CREATE [UNIQUE] INDEX [CONCURRENTLY] [IF NOT EXISTS] [<idx>] ON [ONLY] <table>
        if eq(i, "CREATE") {
            let idx_pos = if eq(i + 1, "INDEX") {
                Some(i + 1)
            } else if eq(i + 1, "UNIQUE") && eq(i + 2, "INDEX") {
                Some(i + 2)
            } else {
                None
            };
            if let Some(pos) = idx_pos {
                let mut scan = pos + 1;
                while scan < toks.len() && scan <= pos + 8 {
                    if eq(scan, "ON") {
                        let target_idx = if eq(scan + 1, "ONLY") {
                            scan + 2
                        } else {
                            scan + 1
                        };
                        if let Some(&raw) = toks.get(target_idx) {
                            let target = raw.split('(').next().unwrap_or(raw);
                            check_pg_table_target(
                                target,
                                "CREATE INDEX ON",
                                &cte_names,
                                rel,
                                line,
                                errors,
                            );
                        }
                        break;
                    }
                    if toks.get(scan).is_some_and(|t| t.contains(';')) {
                        break;
                    }
                    scan += 1;
                }
                continue;
            }
        }

        // INSERT INTO <table>, DELETE FROM [ONLY] <table>, UPDATE [ONLY] <table>
        if eq(i, "INSERT") && eq(i + 1, "INTO") {
            if let Some(&raw) = toks.get(i + 2) {
                let target = raw.split('(').next().unwrap_or(raw);
                check_pg_table_target(target, "INSERT", &cte_names, rel, line, errors);
            }
            continue;
        }
        if eq(i, "DELETE") && eq(i + 1, "FROM") {
            let target_idx = if eq(i + 2, "ONLY") { i + 3 } else { i + 2 };
            if let Some(&raw) = toks.get(target_idx) {
                check_pg_table_target(raw, "DELETE", &cte_names, rel, line, errors);
            }
            continue;
        }
        if eq(i, "UPDATE") && (i == 0 || !["FOR", "ON", "DO"].iter().any(|w| eq(i - 1, w))) {
            let target_idx = if eq(i + 1, "ONLY") { i + 2 } else { i + 1 };
            if let Some(&raw) = toks.get(target_idx) {
                check_pg_table_target(raw, "UPDATE", &cte_names, rel, line, errors);
            }
            continue;
        }

        // FROM <table> [, <table> ...] / JOIN <table>
        if eq(i, "FROM") {
            if i > 0 && eq(i - 1, "DELETE") {
                continue;
            }
            if !looks_like_sql_statement(&toks) || is_non_table_from_context(&toks, i) {
                continue;
            }
            check_from_clause_targets(&toks, i, &cte_names, rel, line, errors);
            continue;
        }

        if eq(i, "JOIN") {
            if !looks_like_sql_statement(&toks) {
                continue;
            }
            let target_idx = if eq(i + 1, "LATERAL") || eq(i + 1, "ONLY") {
                i + 2
            } else {
                i + 1
            };
            if let Some(&raw) = toks.get(target_idx) {
                check_pg_table_target(raw, "JOIN", &cte_names, rel, line, errors);
            }
        }
    }
}

fn check_from_clause_targets(
    toks: &[&str],
    from_idx: usize,
    cte_names: &BTreeSet<String>,
    rel: &Path,
    line: usize,
    errors: &mut Vec<String>,
) {
    let mut paren_depth: i32 = 0;
    let mut expect_target = true;
    let mut idx = from_idx + 1;

    while let Some(&tok) = toks.get(idx) {
        let mut seg_start = 0;
        let mut seg_started_at_zero = paren_depth == 0;

        for (pos, ch) in tok.char_indices() {
            match ch {
                '(' => paren_depth += 1,
                ')' => {
                    paren_depth -= 1;
                    if paren_depth < 0 {
                        if seg_started_at_zero {
                            let seg = tok.get(seg_start..pos).unwrap_or("");
                            let _ = handle_from_segment(
                                seg,
                                &mut expect_target,
                                cte_names,
                                rel,
                                line,
                                errors,
                            );
                        }
                        return;
                    }
                }
                ';' if paren_depth == 0 => {
                    if seg_started_at_zero {
                        let seg = tok.get(seg_start..pos).unwrap_or("");
                        let _ = handle_from_segment(
                            seg,
                            &mut expect_target,
                            cte_names,
                            rel,
                            line,
                            errors,
                        );
                    }
                    return;
                }
                ',' if paren_depth == 0 => {
                    if seg_started_at_zero {
                        let seg = tok.get(seg_start..pos).unwrap_or("");
                        if handle_from_segment(
                            seg,
                            &mut expect_target,
                            cte_names,
                            rel,
                            line,
                            errors,
                        ) {
                            return;
                        }
                    }
                    expect_target = true;
                    seg_start = pos + 1;
                    seg_started_at_zero = true;
                }
                _ => {}
            }
        }

        if seg_started_at_zero {
            let seg = tok.get(seg_start..).unwrap_or("");
            if handle_from_segment(seg, &mut expect_target, cte_names, rel, line, errors) {
                return;
            }
        }
        idx += 1;
    }
}

fn handle_from_segment(
    seg: &str,
    expect_target: &mut bool,
    cte_names: &BTreeSet<String>,
    rel: &Path,
    line: usize,
    errors: &mut Vec<String>,
) -> bool {
    if seg.is_empty() {
        return false;
    }
    if is_from_clause_terminator(seg) {
        return true;
    }
    if *expect_target {
        if seg.eq_ignore_ascii_case("ONLY") || seg.eq_ignore_ascii_case("LATERAL") {
            return false;
        }
        check_pg_table_target(seg, "FROM", cte_names, rel, line, errors);
        *expect_target = false;
    }
    false
}

fn is_from_clause_terminator(tok: &str) -> bool {
    let upper = tok.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "WHERE"
            | "JOIN"
            | "LEFT"
            | "RIGHT"
            | "INNER"
            | "OUTER"
            | "CROSS"
            | "FULL"
            | "NATURAL"
            | "GROUP"
            | "ORDER"
            | "HAVING"
            | "LIMIT"
            | "OFFSET"
            | "UNION"
            | "INTERSECT"
            | "EXCEPT"
            | "FOR"
            | "WINDOW"
            | "RETURNING"
            | "SET"
            | "ON"
            | "USING"
    )
}

fn extract_cte_names(toks: &[&str]) -> BTreeSet<String> {
    let mut ctes = BTreeSet::new();
    let eq = |idx: usize, w: &str| toks.get(idx).is_some_and(|t| t.eq_ignore_ascii_case(w));
    let mut i = 0;
    while i < toks.len() {
        if !eq(i, "WITH") {
            i += 1;
            continue;
        }
        let mut cursor = i + 1;
        if eq(cursor, "RECURSIVE") {
            cursor += 1;
        }
        while let Some(&raw_name) = toks.get(cursor) {
            let name_prefix = raw_name.split('(').next().unwrap_or(raw_name);
            let cleaned = clean_sql_ident(name_prefix);
            if cleaned.is_empty() {
                break;
            }
            let mut scan = cursor;
            let mut col_depth: i32 = 0;
            for ch in raw_name.chars() {
                if ch == '(' {
                    col_depth += 1;
                } else if ch == ')' {
                    col_depth -= 1;
                }
            }
            scan += 1;
            while col_depth > 0 {
                let Some(&t) = toks.get(scan) else { break };
                for ch in t.chars() {
                    if ch == '(' {
                        col_depth += 1;
                    } else if ch == ')' {
                        col_depth -= 1;
                    }
                }
                scan += 1;
            }
            if col_depth == 0 && toks.get(scan).is_some_and(|t| t.starts_with('(')) {
                while let Some(&t) = toks.get(scan) {
                    for ch in t.chars() {
                        if ch == '(' {
                            col_depth += 1;
                        } else if ch == ')' {
                            col_depth -= 1;
                        }
                    }
                    scan += 1;
                    if col_depth <= 0 {
                        break;
                    }
                }
            }
            if !eq(scan, "AS") {
                break;
            }
            scan += 1;
            if eq(scan, "NOT") && eq(scan + 1, "MATERIALIZED") {
                scan += 2;
            } else if eq(scan, "MATERIALIZED") {
                scan += 1;
            }
            if !toks.get(scan).is_some_and(|t| t.starts_with('(')) {
                break;
            }
            ctes.insert(cleaned.to_ascii_lowercase());

            let mut body_depth: i32 = 0;
            let mut has_next_cte = false;
            while let Some(&t) = toks.get(scan) {
                for ch in t.chars() {
                    if ch == '(' {
                        body_depth += 1;
                    } else if ch == ')' {
                        body_depth -= 1;
                    }
                }
                scan += 1;
                if body_depth <= 0 {
                    if t.ends_with(',') {
                        has_next_cte = true;
                    } else if toks.get(scan).is_some_and(|next| *next == ",") {
                        has_next_cte = true;
                        scan += 1;
                    }
                    break;
                }
            }
            cursor = scan;
            if !has_next_cte {
                break;
            }
        }
        i = cursor.max(i + 1);
    }
    ctes
}

fn looks_like_sql_statement(toks: &[&str]) -> bool {
    toks.iter().any(|t| {
        let stripped = t.trim_matches(|c: char| matches!(c, '(' | ')' | ',' | ';'));
        stripped.eq_ignore_ascii_case("SELECT")
            || stripped.eq_ignore_ascii_case("UPDATE")
            || stripped.eq_ignore_ascii_case("WITH")
            || stripped.eq_ignore_ascii_case("INSERT")
            || stripped.eq_ignore_ascii_case("DELETE")
    })
}

fn is_non_table_from_context(toks: &[&str], from_idx: usize) -> bool {
    if let Some(prev_raw) = from_idx.checked_sub(1).and_then(|idx| toks.get(idx)) {
        let prev = prev_raw.trim_matches(|c: char| matches!(c, '(' | ')' | ','));
        if prev.eq_ignore_ascii_case("DISTINCT") || prev.eq_ignore_ascii_case("ROWS") {
            return true;
        }
        if let Some(prev2) = from_idx.checked_sub(2).and_then(|idx| toks.get(idx))
            && prev2.to_ascii_uppercase().starts_with("EXTRACT(")
        {
            return true;
        }
        if prev.to_ascii_uppercase().starts_with("EXTRACT(") {
            return true;
        }
    }
    false
}

fn clean_sql_ident(raw: &str) -> &str {
    raw.trim_matches(|c: char| matches!(c, '(' | ')' | ';' | ',' | '"'))
}

fn check_pg_table_target(
    raw: &str,
    kw: &str,
    cte_names: &BTreeSet<String>,
    rel: &Path,
    line: usize,
    errors: &mut Vec<String>,
) {
    if raw.starts_with('(') || raw.starts_with('$') || raw.starts_with('{') || raw.contains('(') {
        return;
    }
    let cleaned = raw.trim_matches(|c: char| matches!(c, '(' | ')' | ';' | ','));
    if cleaned.is_empty() || cleaned.contains('.') || cleaned.starts_with('{') {
        return;
    }
    let unquoted = cleaned.trim_matches('"');
    if unquoted.is_empty() {
        return;
    }
    let lower = unquoted.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "lateral"
            | "rows"
            | "values"
            | "unnest"
            | "only"
            | "current_timestamp"
            | "current_date"
            | "current_user"
            | "default"
            | "null"
            | "true"
            | "false"
            | "now"
    ) {
        return;
    }
    if cte_names.contains(&lower) {
        return;
    }
    let is_ident = cleaned
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'"'));
    if is_ident {
        errors.push(format!(
            "PG-Hygiene: {}:{} bare `{kw}` target `{cleaned}`",
            rel.display(),
            line
        ));
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    fn test_rule() -> SqlHygieneRule {
        SqlHygieneRule {
            package: "sample-db".to_owned(),
            top_mods: vec!["pg".to_owned()],
            check_pg_qualified_targets: true,
            infra_table_allowlist: Some(InfraTableAllowlist {
                tag: "R5".to_owned(),
                allowed_tables: vec![
                    "_schema_migrations".to_owned(),
                    "idempotency_receipts".to_owned(),
                    "audit_log_entries".to_owned(),
                    "outbox_jobs".to_owned(),
                ],
            }),
        }
    }

    fn run_sql_hygiene(sql: &str) -> Vec<String> {
        let mut errors = Vec::new();
        check_sql_hygiene(
            sql,
            Path::new("crates/db/src/pg/test.rs"),
            1,
            &test_rule(),
            &mut errors,
        );
        errors
    }

    #[test]
    fn sql_hygiene_rejects_bare_pg_targets() {
        for bad in [
            "SELECT * FROM orders",
            "SELECT a.id FROM app.orders a JOIN outbox_jobs j ON j.id = a.id",
            "SELECT * FROM \"app\".orders a, bare_table b WHERE a.id = b.id",
            "SELECT * FROM \"app\".orders,bare_table",
            "SELECT * FROM app.orders,bare_table WHERE true",
            "SELECT * FROM {table},bare_no_space;",
            "SELECT * FROM {table} a, bare_second b",
            "SELECT * FROM (SELECT 1) sub, bare_after_sub b",
            "ALTER TABLE outbox_jobs ADD COLUMN x INT",
            "ALTER TABLE IF EXISTS ONLY outbox_jobs DROP COLUMN x",
            "DROP TABLE outbox_jobs",
            "DROP TABLE IF EXISTS orders",
            "CREATE INDEX idx_orders ON outbox_jobs (created_at)",
            "CREATE INDEX idx_orders ON orders(id)",
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_dedup ON outbox_jobs (topic, dedup_key)",
            "CREATE UNIQUE INDEX idx_dedup ON outbox_jobs(topic, dedup_key)",
            "INSERT INTO outbox_jobs (id) VALUES ($1)",
            "INSERT INTO orders(id) VALUES ($1)",
            "DELETE FROM outbox_jobs WHERE id = $1",
            "UPDATE outbox_jobs SET status = 'pending'",
            "SELECT * FROM (SELECT 1), bare AS (SELECT 2)",
        ] {
            let errs = run_sql_hygiene(bad);
            assert!(
                errs.iter().any(|e| e.contains("PG-Hygiene:")),
                "expected PG-Hygiene error for `{bad}`, got {errs:?}"
            );
        }
    }

    #[test]
    fn sql_hygiene_allows_qualified_tables_ctes_catalog_and_sql_expressions() {
        for good in [
            "WITH due AS (SELECT job_id FROM {table} FOR UPDATE SKIP LOCKED) UPDATE {table} AS t SET status = 'leased' FROM due WHERE t.job_id = due.job_id",
            "WITH cte(x) AS (SELECT 1 FROM {table}) SELECT * FROM cte",
            "WITH cte (x, y) AS MATERIALIZED (SELECT 1, 2 FROM {table}) SELECT * FROM cte",
            "WITH first_cte AS (SELECT 1), second_cte AS (SELECT 2) SELECT * FROM first_cte JOIN second_cte ON true",
            "SELECT 1 FROM pg_catalog.pg_class r JOIN pg_catalog.pg_namespace s ON s.oid = r.relnamespace",
            "SELECT count(*) FROM pg_catalog.unnest($1::text[]) AS s(name)",
            "SELECT count(*) FROM ROWS FROM (pg_catalog.unnest($1::text[])) AS r(name)",
            "SELECT EXTRACT(EPOCH FROM created_at) FROM {table} WHERE a IS DISTINCT FROM b",
            "SELECT * FROM {table} a, pg_catalog.pg_class b WHERE a.id = b.oid",
            "SELECT * FROM {table},pg_catalog.pg_class WHERE true",
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_outbox_jobs_topic_dedup ON {table} (topic, dedup_key)",
            "CREATE INDEX idx_q ON \"app\".\"orders\"(id)",
            "INSERT INTO \"app\".\"orders\"(id) VALUES ($1)",
            "ALTER TABLE IF EXISTS {table} ADD COLUMN x INT",
            "DROP TABLE IF EXISTS \"app\".\"outbox_jobs\"",
            "SELECT * FROM (SELECT 1) AS sub",
            "failed to read response from upstream server",
        ] {
            let errs = run_sql_hygiene(good);
            assert!(
                errs.is_empty(),
                "expected no PG-Hygiene error for `{good}`, got {errs:?}"
            );
        }
    }

    #[test]
    fn sql_hygiene_enforces_infra_table_allowlist() {
        let errs = run_sql_hygiene("CREATE TABLE IF NOT EXISTS \"app\".\"user_profiles\" (id INT)");
        assert!(
            errs.iter().any(|e| e.contains("R5:")),
            "expected R5 allowlist error, got {errs:?}"
        );
        let ok_errs =
            run_sql_hygiene("CREATE TABLE IF NOT EXISTS \"app\".\"outbox_jobs\" (id INT)");
        assert!(
            ok_errs.is_empty(),
            "expected allowed infra table to pass, got {ok_errs:?}"
        );
    }
}
