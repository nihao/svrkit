//! Cognitive-ergonomics structural gates (`G1`–`G7`) powered by `syn` 2 AST analysis:
//! - `G1`: forbid `pub mod pure` leakage in library `lib.rs` / `mod.rs`
//! - `G2`: enforce thin `src/lib.rs` and `src/**/mod.rs` facades (declarations & re-exports only;
//!   external `mod tests;`) and forbid sibling `<topic>.rs` + `<topic>/` dual entries
//! - `G3`: forbid cross-crate duplicate non-deprecated public type/trait/alias definitions
//! - `G4`: enforce root `Cargo.toml` `[features]` synchronization with `README.md` and `src/lib.rs`
//! - `G5`: enforce `Sqlite<Domain>Store` / `Pg<Domain>Store` inherent public method symmetry
//! - `G6`: enforce `From<*Error> for ApplicationError` convergence on storage/ext/ai/http-client errors
//! - `G7`: forbid architectural-bucket module names (`pure`, `proto`, `protocol`) under `src/`
//!
//! Each gate uses a ratchet allowlist for pre-existing debt: stale entries cause failure so debt
//! can only shrink monotonically.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use syn::{Attribute, ImplItem, Item, Type, Visibility};

use crate::audit::{has_cfg_test, is_test_source_path, item_attrs};
use crate::dag::CargoMetadata;

// ---------- Ratchet allowlists (must shrink monotonically to empty) ----------

/// `G1`: Pre-existing `pub mod pure;` declarations (drained to empty).
const G1_PUB_MOD_PURE_ALLOWLIST: &[&str] = &[];

/// `G2`: Pre-existing `src/lib.rs` / `src/**/mod.rs` files with implementations or inline
/// `mod tests { ... }` (drained to empty).
const G2_THIN_FACADE_ALLOWLIST: &[&str] = &[];

/// `G7`: Pre-existing architectural-bucket module names (`pure.rs`, `pure/`, `proto/`, `protocol/`)
/// (drained to empty).
const G7_ARCH_BUCKET_NAME_ALLOWLIST: &[&str] = &[];

/// `G3`: Pre-existing cross-crate duplicate public type names (drained to empty).
const G3_DUP_PUBLIC_TYPE_ALLOWLIST: &[&str] = &[];

/// `G4`: Root features temporarily missing from `README.md` or `src/lib.rs` (drained to empty).
const G4_FEATURE_DOCS_ALLOWLIST: &[(&str, &str)] = &[];

/// `G5`: Permanent backend-specific inherent methods that legitimately exist on only one SQL
/// backend (`(domain, backend, method)` where `backend` is `"sqlite"` or `"postgres"`).
const G5_BACKEND_SPECIFIC_METHODS: &[(&str, &str, &str)] = &[
    // PG schema-qualified table introspection getters (SQLite uses single database schema).
    ("IamStore", "postgres", "accounts_table"),
    ("IamStore", "postgres", "authz_audit_table"),
    ("IamStore", "postgres", "external_identities_table"),
    ("IamStore", "postgres", "schema"),
    ("IamStore", "postgres", "sessions_table"),
    ("OutboxStore", "postgres", "table"),
    // PG advisory locks, UNNEST batching, and schema-qualified table configuration.
    ("IdempotencyStore", "postgres", "default_database_table"),
    ("IdempotencyStore", "postgres", "insert_batch"),
    ("IdempotencyStore", "postgres", "insert_with_payload"),
    ("IdempotencyStore", "postgres", "load_binding"),
    ("IdempotencyStore", "postgres", "load_payloads_by_resource"),
    ("IdempotencyStore", "postgres", "lock"),
    ("IdempotencyStore", "postgres", "lock_and_evaluate"),
    ("IdempotencyStore", "postgres", "lock_and_replay_batch"),
    ("IdempotencyStore", "postgres", "lock_and_replay_payload"),
    ("IdempotencyStore", "postgres", "lock_batch"),
    ("IdempotencyStore", "postgres", "lock_namespace"),
    ("IdempotencyStore", "postgres", "table"),
    ("IdempotencyStore", "postgres", "with_batch_chunk_size"),
    ("IdempotencyStore", "postgres", "with_lock_namespace"),
    // SQLite rusqlite::Transaction-bound synchronous helpers & Migration builders.
    ("IdempotencyStore", "sqlite", "ensure_table"),
    ("IdempotencyStore", "sqlite", "execute"),
    ("IdempotencyStore", "sqlite", "migration"),
    ("LedgerStore", "sqlite", "migration"),
    ("OutboxStore", "sqlite", "migration"),
    ("PaymentStore", "sqlite", "migration"),
    ("WorkflowStore", "sqlite", "migration"),
];

/// `G5`: Temporary dual-backend method asymmetry debt (drained to empty).
const G5_SYMMETRY_DEBT_ALLOWLIST: &[(&str, &str, &str)] = &[];

/// `G6`: Low-level parse/config/startup/generic error types exempt from `From<E> for ApplicationError`
/// (`(crate_dir, error_name, justification)`).
const G6_NON_HANDLER_ERROR_EXEMPTIONS: &[(&str, &str, &str)] = &[
    (
        "crates/infra/object-store",
        "S3ListXmlError",
        "low-level XML parser error wrapped by StorageError",
    ),
    (
        "crates/infra/object-store",
        "PresignError",
        "pure SigV4 parameter/signing validation error",
    ),
    (
        "crates/infra/object-store",
        "RangeError",
        "pure HTTP Range header parse error",
    ),
    (
        "crates/infra/postgres",
        "PgSqlxError",
        "redacted sqlx::Error wrapper embedded in PgError",
    ),
    (
        "crates/infra/postgres",
        "IdentifierError",
        "startup DDL identifier validation error",
    ),
    (
        "crates/infra/postgres",
        "UnnestBoundsError",
        "low-level UNNEST bind-parameter invariant error",
    ),
    (
        "crates/infra/postgres",
        "TxRetryError",
        "generic wrapper over caller error E",
    ),
    (
        "crates/mech/mcp-gateway",
        "BearerAuthError",
        "MCP gateway internal bearer verification error projected to HTTP 401/403",
    ),
    (
        "crates/mech/mcp-gateway",
        "McpConfigError",
        "startup MCP gateway builder configuration error",
    ),
    (
        "crates/mech/mcp-gateway",
        "HostValidationError",
        "startup MCP host allowlist configuration error",
    ),
    (
        "crates/mech/mcp-gateway",
        "HostCheckError",
        "MCP pure Host header guard rejection projected by gateway",
    ),
    (
        "crates/mech/mcp-gateway",
        "MetadataValidationError",
        "startup OAuth protected resource metadata validation error",
    ),
    (
        "crates/mech/mcp-gateway",
        "HeaderSafetyError",
        "MCP pure header safety rejection projected by gateway",
    ),
    (
        "crates/infra/http-client",
        "BoundedReadError",
        "low-level bounded response body reader error wrapped by TransportError",
    ),
    (
        "crates/infra/http-client",
        "HttpBaseUrlError",
        "startup base URL parse error",
    ),
];

/// `G6`: Pre-existing domain/storage/client error types missing `From<E> for ApplicationError`
/// (drained to empty).
const G6_ERROR_CONVERGENCE_DEBT_ALLOWLIST: &[(&str, &str)] = &[];

// ---------- Aggregate gate entrypoints ----------

pub fn verify_ergonomics_gates(
    root: &Path,
    metadata: &CargoMetadata,
    library_files: &[PathBuf],
) -> Result<(), String> {
    verify_no_pub_mod_pure(root, library_files)?;
    verify_thin_module_facades(root, library_files)?;
    verify_no_sibling_module_files(root, library_files)?;
    verify_no_cross_crate_dup_public_types(root, library_files)?;
    verify_feature_docs_sync(root, metadata)?;
    verify_dual_store_symmetry(root, library_files)?;
    verify_error_convergence(root, library_files)?;
    verify_no_arch_bucket_module_names(root, library_files)?;
    Ok(())
}

// ---------- G1: Forbid `pub mod pure` ----------

pub fn verify_no_pub_mod_pure(root: &Path, files: &[PathBuf]) -> Result<(), String> {
    let allow: BTreeSet<&str> = G1_PUB_MOD_PURE_ALLOWLIST.iter().copied().collect();
    let mut matched_allow = BTreeSet::new();
    let mut scanned = 0usize;

    for path in files {
        let rel = strip_workspace_prefix(root, path);
        if !is_mod_root_file(&rel) {
            continue;
        }
        scanned += 1;
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let src = read_source(path, &rel)?;
        match audit_no_pub_mod_pure_source(&rel, &src) {
            Ok(()) => {}
            Err(err) => {
                if allow.contains(rel_str.as_str()) {
                    matched_allow.insert(rel_str);
                } else {
                    return Err(err);
                }
            }
        }
    }

    if scanned == 0 {
        return Err("G1 audit matched 0 lib.rs/mod.rs files".to_owned());
    }
    check_no_stale_str_allowlist("G1 (pub mod pure)", &allow, &matched_allow)
}

pub fn audit_no_pub_mod_pure_source(rel: &Path, src: &str) -> Result<(), String> {
    let file = syn::parse_file(src)
        .map_err(|err| format!("failed to parse `{}` as Rust AST: {err}", rel.display()))?;
    if has_cfg_test(&file.attrs) {
        return Ok(());
    }
    for item in &file.items {
        if has_cfg_test(item_attrs(item)) {
            continue;
        }
        if let Item::Mod(m) = item
            && matches!(m.vis, Visibility::Public(_))
            && m.ident == "pure"
        {
            return Err(format!(
                "G1 violation in `{}`: `pub mod pure` leaks internal FCIS architecture term; declare private `mod pure;` and re-export domain items instead",
                rel.display()
            ));
        }
    }
    Ok(())
}

// ---------- G2: Thin `src/lib.rs` and `src/**/mod.rs` facades + no sibling `<topic>.rs` + `<topic>/` ----------

pub fn verify_thin_module_facades(root: &Path, files: &[PathBuf]) -> Result<(), String> {
    let allow: BTreeSet<&str> = G2_THIN_FACADE_ALLOWLIST.iter().copied().collect();
    let mut matched_allow = BTreeSet::new();
    let mut scanned = 0usize;

    for path in files {
        let rel = strip_workspace_prefix(root, path);
        if !is_mod_root_file(&rel) {
            continue;
        }
        scanned += 1;
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let src = read_source(path, &rel)?;
        match audit_thin_facade_source(&rel, &src) {
            Ok(()) => {}
            Err(err) => {
                if allow.contains(rel_str.as_str()) {
                    matched_allow.insert(rel_str);
                } else {
                    return Err(err);
                }
            }
        }
    }

    if scanned == 0 {
        return Err("G2 audit matched 0 lib.rs/mod.rs files".to_owned());
    }
    check_no_stale_str_allowlist("G2 (thin lib.rs/mod.rs)", &allow, &matched_allow)
}

pub fn verify_no_sibling_module_files(root: &Path, files: &[PathBuf]) -> Result<(), String> {
    let mut file_stems_by_dir: BTreeMap<PathBuf, BTreeSet<String>> = BTreeMap::new();
    let mut subdirs_by_dir: BTreeMap<PathBuf, BTreeSet<String>> = BTreeMap::new();

    for path in files {
        let rel = strip_workspace_prefix(root, path);
        let Some(parent) = rel.parent() else {
            continue;
        };
        if let Some(stem) = rel.file_stem().and_then(|s| s.to_str())
            && !matches!(stem, "lib" | "mod" | "tests" | "test")
        {
            file_stems_by_dir
                .entry(parent.to_path_buf())
                .or_default()
                .insert(stem.to_owned());
        }
        let mut cursor = parent;
        while let (Some(grandparent), Some(dir_name)) =
            (cursor.parent(), cursor.file_name().and_then(|s| s.to_str()))
        {
            if dir_name == "src" {
                break;
            }
            subdirs_by_dir
                .entry(grandparent.to_path_buf())
                .or_default()
                .insert(dir_name.to_owned());
            cursor = grandparent;
        }
    }

    for (dir, stems) in &file_stems_by_dir {
        if let Some(subdirs) = subdirs_by_dir.get(dir)
            && let Some(topic) = stems.intersection(subdirs).next()
        {
            return Err(format!(
                "G2 sibling module violation in `{}`: both `{topic}.rs` and `{topic}/` exist; consolidate into `{topic}/mod.rs`",
                dir.display()
            ));
        }
    }
    Ok(())
}

pub fn audit_thin_facade_source(rel: &Path, src: &str) -> Result<(), String> {
    let file = syn::parse_file(src)
        .map_err(|err| format!("failed to parse `{}` as Rust AST: {err}", rel.display()))?;

    for item in &file.items {
        match item {
            Item::Use(_) => {}
            Item::Mod(m) if m.content.is_none() => {}
            Item::Mod(m) => {
                let Some((_, items)) = &m.content else {
                    continue;
                };
                if has_cfg_test(&m.attrs)
                    || items.is_empty()
                    || !items.iter().all(|nested| matches!(nested, Item::Use(_)))
                {
                    return Err(format!(
                        "G2 violation in `{}`: inline module `mod {} {{ ... }}` belongs in its own file, not a facade",
                        rel.display(),
                        m.ident
                    ));
                }
            }
            other => {
                if has_cfg_test(item_attrs(other)) {
                    return Err(format!(
                        "G2 violation in `{}`: inline `#[cfg(test)]` item in facade; move tests to an external `#[cfg(test)] mod tests;` file",
                        rel.display()
                    ));
                }
                let kind = item_kind_label(other);
                return Err(format!(
                    "G2 violation in `{}`: `lib.rs`/`mod.rs` must be a thin facade (only `mod` and `use` items), found {kind}",
                    rel.display()
                ));
            }
        }
    }
    Ok(())
}

// ---------- G3: Cross-crate duplicate public type definitions ----------

pub fn verify_no_cross_crate_dup_public_types(
    root: &Path,
    files: &[PathBuf],
) -> Result<(), String> {
    let allow: BTreeSet<&str> = G3_DUP_PUBLIC_TYPE_ALLOWLIST.iter().copied().collect();
    let mut defs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for path in files {
        let rel = strip_workspace_prefix(root, path);
        if is_test_source_path(&rel) {
            continue;
        }
        let crate_key = workspace_crate_key(&rel);
        let src = read_source(path, &rel)?;
        for name in collect_public_type_defs(&rel, &src)? {
            defs.entry(name).or_default().insert(crate_key.clone());
        }
    }

    let mut matched_allow = BTreeSet::new();
    for (name, crates) in &defs {
        if crates.len() <= 1 {
            continue;
        }
        if allow.contains(name.as_str()) {
            matched_allow.insert(name.clone());
            continue;
        }
        let crate_list: Vec<&str> = crates.iter().map(String::as_str).collect();
        return Err(format!(
            "G3 violation: public type `{name}` is defined in multiple crates: [{}]; add a domain prefix",
            crate_list.join(", ")
        ));
    }

    check_no_stale_str_allowlist("G3 (cross-crate duplicate types)", &allow, &matched_allow)
}

pub fn collect_public_type_defs(rel: &Path, src: &str) -> Result<Vec<String>, String> {
    let file = syn::parse_file(src)
        .map_err(|err| format!("failed to parse `{}` as Rust AST: {err}", rel.display()))?;
    if has_cfg_test(&file.attrs) {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    collect_public_type_defs_in_items(&file.items, &mut out);
    Ok(out)
}

fn collect_public_type_defs_in_items(items: &[Item], out: &mut Vec<String>) {
    for item in items {
        let attrs = item_attrs(item);
        if has_cfg_test(attrs) || has_deprecated(attrs) {
            continue;
        }
        match item {
            Item::Struct(i) if matches!(i.vis, Visibility::Public(_)) => {
                out.push(i.ident.to_string());
            }
            Item::Enum(i) if matches!(i.vis, Visibility::Public(_)) => {
                out.push(i.ident.to_string());
            }
            Item::Trait(i) if matches!(i.vis, Visibility::Public(_)) => {
                out.push(i.ident.to_string());
            }
            Item::TraitAlias(i) if matches!(i.vis, Visibility::Public(_)) => {
                out.push(i.ident.to_string());
            }
            Item::Type(i) if matches!(i.vis, Visibility::Public(_)) => {
                out.push(i.ident.to_string());
            }
            Item::Mod(m) => {
                if let Some((_, nested)) = &m.content {
                    collect_public_type_defs_in_items(nested, out);
                }
            }
            _ => {}
        }
    }
}

// ---------- G4: Root feature <-> docs sync ----------

pub fn verify_feature_docs_sync(root: &Path, metadata: &CargoMetadata) -> Result<(), String> {
    let root_pkg = metadata.workspace_package("svrkit")?;
    let features: BTreeSet<&str> = root_pkg
        .features
        .keys()
        .map(String::as_str)
        .filter(|&f| f != "default")
        .collect();
    if features.is_empty() {
        return Err(
            "G4 violation: root `svrkit` package exposes 0 non-default features".to_owned(),
        );
    }

    let readme = read_source(&root.join("README.md"), Path::new("README.md"))?;
    let lib_rs = read_source(&root.join("src/lib.rs"), Path::new("src/lib.rs"))?;

    let missing = find_missing_feature_docs(&features, &readme, &lib_rs);
    let allow: BTreeSet<(&str, &str)> = G4_FEATURE_DOCS_ALLOWLIST.iter().copied().collect();
    let mut matched_allow = BTreeSet::new();

    for (feat, target) in &missing {
        let key = (feat.as_str(), *target);
        if allow.contains(&key) {
            matched_allow.insert(key);
        } else {
            return Err(format!(
                "G4 violation: root feature `{feat}` is missing from {target} documentation"
            ));
        }
    }

    for entry in &allow {
        if !matched_allow.contains(entry) {
            return Err(format!(
                "G4 stale allowlist entry: ({:?}, {:?}) is now documented; remove it from G4_FEATURE_DOCS_ALLOWLIST",
                entry.0, entry.1
            ));
        }
    }
    Ok(())
}

pub fn find_missing_feature_docs(
    features: &BTreeSet<&str>,
    readme: &str,
    lib_rs: &str,
) -> Vec<(String, &'static str)> {
    let lib_doc: String = lib_rs
        .lines()
        .filter(|line| line.trim_start().starts_with("//!"))
        .collect::<Vec<_>>()
        .join("\n");

    let mut missing = Vec::new();
    for &feat in features {
        let readme_needle = format!("| `{feat}` |");
        if !readme.contains(&readme_needle) {
            missing.push((feat.to_owned(), "readme"));
        }
        let lib_needle = format!("`{feat}`");
        if !lib_doc.contains(&lib_needle) {
            missing.push((feat.to_owned(), "lib_doc"));
        }
    }
    missing
}

// ---------- G5: Dual-backend Store method symmetry ----------

pub fn verify_dual_store_symmetry(root: &Path, files: &[PathBuf]) -> Result<(), String> {
    let mut store_methods: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for path in files {
        let rel = strip_workspace_prefix(root, path);
        if is_test_source_path(&rel) {
            continue;
        }
        let src = read_source(path, &rel)?;
        for (store_name, methods) in collect_store_methods(&rel, &src)? {
            store_methods.entry(store_name).or_default().extend(methods);
        }
    }

    let mut domains = BTreeSet::new();
    for name in store_methods.keys() {
        if let Some(d) = name.strip_prefix("Sqlite") {
            domains.insert(d.to_owned());
        } else if let Some(d) = name.strip_prefix("Pg") {
            domains.insert(d.to_owned());
        }
    }

    let permanent: BTreeSet<(&str, &str, &str)> =
        G5_BACKEND_SPECIFIC_METHODS.iter().copied().collect();
    let debt: BTreeSet<(&str, &str, &str)> = G5_SYMMETRY_DEBT_ALLOWLIST.iter().copied().collect();
    let mut matched_debt = BTreeSet::new();

    for domain in &domains {
        let sq_name = format!("Sqlite{domain}");
        let pg_name = format!("Pg{domain}");
        let (Some(sq_methods), Some(pg_methods)) =
            (store_methods.get(&sq_name), store_methods.get(&pg_name))
        else {
            continue;
        };

        for method in sq_methods.difference(pg_methods) {
            let key = (domain.as_str(), "sqlite", method.as_str());
            if permanent.contains(&key) {
                continue;
            }
            if debt.contains(&key) {
                matched_debt.insert((domain.clone(), "sqlite", method.clone()));
                continue;
            }
            return Err(format!(
                "G5 violation: `{sq_name}::{method}` has no symmetric method on `{pg_name}`"
            ));
        }
        for method in pg_methods.difference(sq_methods) {
            let key = (domain.as_str(), "postgres", method.as_str());
            if permanent.contains(&key) {
                continue;
            }
            if debt.contains(&key) {
                matched_debt.insert((domain.clone(), "postgres", method.clone()));
                continue;
            }
            return Err(format!(
                "G5 violation: `{pg_name}::{method}` has no symmetric method on `{sq_name}`"
            ));
        }
    }

    for &(d, b, m) in &debt {
        if !matched_debt.contains(&(d.to_owned(), b, m.to_owned())) {
            return Err(format!(
                "G5 stale debt allowlist entry: ({d:?}, {b:?}, {m:?}) is now symmetric; remove it from G5_SYMMETRY_DEBT_ALLOWLIST"
            ));
        }
    }
    Ok(())
}

pub fn collect_store_methods(
    rel: &Path,
    src: &str,
) -> Result<BTreeMap<String, BTreeSet<String>>, String> {
    let file = syn::parse_file(src)
        .map_err(|err| format!("failed to parse `{}` as Rust AST: {err}", rel.display()))?;
    if has_cfg_test(&file.attrs) {
        return Ok(BTreeMap::new());
    }
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    collect_store_methods_in_items(&file.items, &mut out);
    Ok(out)
}

fn collect_store_methods_in_items(items: &[Item], out: &mut BTreeMap<String, BTreeSet<String>>) {
    for item in items {
        let attrs = item_attrs(item);
        if has_cfg_test(attrs) || has_deprecated(attrs) {
            continue;
        }
        match item {
            Item::Impl(item_impl) if item_impl.trait_.is_none() => {
                let Some(type_name) = type_last_ident(&item_impl.self_ty) else {
                    continue;
                };
                if !((type_name.starts_with("Sqlite") || type_name.starts_with("Pg"))
                    && type_name.ends_with("Store"))
                {
                    continue;
                }
                let entry = out.entry(type_name).or_default();
                for impl_item in &item_impl.items {
                    if let ImplItem::Fn(func) = impl_item
                        && matches!(func.vis, Visibility::Public(_))
                        && !has_cfg_test(&func.attrs)
                        && !has_deprecated(&func.attrs)
                    {
                        entry.insert(func.sig.ident.to_string());
                    }
                }
            }
            Item::Mod(m) => {
                if let Some((_, nested)) = &m.content {
                    collect_store_methods_in_items(nested, out);
                }
            }
            _ => {}
        }
    }
}

// ---------- G6: Error convergence (`From<*Error> for ApplicationError`) ----------

pub fn verify_error_convergence(root: &Path, files: &[PathBuf]) -> Result<(), String> {
    let mut crate_errors: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut crate_from_impls: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for path in files {
        let rel = strip_workspace_prefix(root, path);
        if is_test_source_path(&rel) {
            continue;
        }
        let crate_key = workspace_crate_key(&rel);
        if !is_error_convergence_scoped_crate(&crate_key) {
            continue;
        }
        let src = read_source(path, &rel)?;
        let (errs, froms) = collect_errors_and_from_application_error(&rel, &src)?;
        crate_errors
            .entry(crate_key.clone())
            .or_default()
            .extend(errs);
        crate_from_impls.entry(crate_key).or_default().extend(froms);
    }

    let exempt: BTreeSet<(&str, &str)> = G6_NON_HANDLER_ERROR_EXEMPTIONS
        .iter()
        .map(|&(c, e, _)| (c, e))
        .collect();
    let debt: BTreeSet<(&str, &str)> = G6_ERROR_CONVERGENCE_DEBT_ALLOWLIST
        .iter()
        .copied()
        .collect();
    let mut matched_debt = BTreeSet::new();

    for (crate_key, errs) in &crate_errors {
        let froms = crate_from_impls.get(crate_key);
        for err_name in errs {
            if froms.is_some_and(|set| set.contains(err_name)) {
                continue;
            }
            let key = (crate_key.as_str(), err_name.as_str());
            if exempt.contains(&key) {
                continue;
            }
            if debt.contains(&key) {
                matched_debt.insert((crate_key.clone(), err_name.clone()));
                continue;
            }
            return Err(format!(
                "G6 violation: `{crate_key}` defines `{err_name}` without `impl From<{err_name}> for ApplicationError`"
            ));
        }
    }

    for &(c, e) in &debt {
        if !matched_debt.contains(&(c.to_owned(), e.to_owned())) {
            return Err(format!(
                "G6 stale debt allowlist entry: ({c:?}, {e:?}) now converges or was removed; remove it from G6_ERROR_CONVERGENCE_DEBT_ALLOWLIST"
            ));
        }
    }
    Ok(())
}

pub fn collect_errors_and_from_application_error(
    rel: &Path,
    src: &str,
) -> Result<(BTreeSet<String>, BTreeSet<String>), String> {
    let file = syn::parse_file(src)
        .map_err(|err| format!("failed to parse `{}` as Rust AST: {err}", rel.display()))?;
    if has_cfg_test(&file.attrs) {
        return Ok((BTreeSet::new(), BTreeSet::new()));
    }
    let mut errs = BTreeSet::new();
    let mut froms = BTreeSet::new();
    collect_errors_and_from_in_items(&file.items, &mut errs, &mut froms);
    Ok((errs, froms))
}

fn collect_errors_and_from_in_items(
    items: &[Item],
    errs: &mut BTreeSet<String>,
    froms: &mut BTreeSet<String>,
) {
    for item in items {
        let attrs = item_attrs(item);
        if has_cfg_test(attrs) {
            continue;
        }
        match item {
            Item::Enum(i)
                if matches!(i.vis, Visibility::Public(_))
                    && !has_deprecated(attrs)
                    && i.ident.to_string().ends_with("Error") =>
            {
                errs.insert(i.ident.to_string());
            }
            Item::Struct(i)
                if matches!(i.vis, Visibility::Public(_))
                    && !has_deprecated(attrs)
                    && i.ident.to_string().ends_with("Error") =>
            {
                errs.insert(i.ident.to_string());
            }
            Item::Impl(item_impl) => {
                if let Some((_, trait_path, _)) = &item_impl.trait_
                    && type_last_ident(&item_impl.self_ty).as_deref() == Some("ApplicationError")
                    && let Some(last_seg) = trait_path.segments.last()
                    && last_seg.ident == "From"
                    && let syn::PathArguments::AngleBracketed(args) = &last_seg.arguments
                    && let Some(syn::GenericArgument::Type(src_ty)) = args.args.first()
                    && let Some(src_name) = type_last_ident(src_ty)
                {
                    froms.insert(src_name);
                }
            }
            Item::Mod(m) => {
                if let Some((_, nested)) = &m.content {
                    collect_errors_and_from_in_items(nested, errs, froms);
                }
            }
            _ => {}
        }
    }
}

// ---------- G7: Forbid architectural-bucket module names (`pure`, `proto`, `protocol`) ----------

const FORBIDDEN_ARCH_BUCKET_NAMES: &[&str] = &["pure", "proto", "protocol"];

pub fn verify_no_arch_bucket_module_names(root: &Path, files: &[PathBuf]) -> Result<(), String> {
    let allow: BTreeSet<&str> = G7_ARCH_BUCKET_NAME_ALLOWLIST.iter().copied().collect();
    let mut found_buckets: BTreeSet<String> = BTreeSet::new();

    for path in files {
        let rel = strip_workspace_prefix(root, path);
        if is_test_source_path(&rel) {
            continue;
        }
        if let Some(bucket) = find_arch_bucket_path(&rel) {
            found_buckets.insert(bucket);
        }
    }

    let mut matched_allow = BTreeSet::new();
    for bucket in &found_buckets {
        if allow.contains(bucket.as_str()) {
            matched_allow.insert(bucket.clone());
        } else {
            return Err(format!(
                "G7 violation: architectural-bucket module `{bucket}` is forbidden; name modules after domain/protocol responsibilities"
            ));
        }
    }

    check_no_stale_str_allowlist("G7 (arch-bucket module names)", &allow, &matched_allow)
}

pub fn find_arch_bucket_path(rel: &Path) -> Option<String> {
    let parts: Vec<&str> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect();
    let src_idx = parts.iter().position(|&seg| seg == "src")?;
    for idx in (src_idx + 1)..parts.len() {
        let &seg = parts.get(idx)?;
        let stem = seg.strip_suffix(".rs").unwrap_or(seg);
        if FORBIDDEN_ARCH_BUCKET_NAMES.contains(&stem) {
            return Some(parts.get(..=idx)?.join("/"));
        }
    }
    None
}

// ---------- Helpers ----------

fn read_source(path: &Path, rel: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|err| format!("failed to read `{}`: {err}", rel.display()))
}

fn strip_workspace_prefix(root: &Path, path: &Path) -> PathBuf {
    if let Ok(rel) = path.strip_prefix(root) {
        return rel.to_path_buf();
    }
    if let (Ok(canon_root), Ok(canon_path)) = (fs::canonicalize(root), fs::canonicalize(path))
        && let Ok(rel) = canon_path.strip_prefix(&canon_root)
    {
        return rel.to_path_buf();
    }
    path.to_path_buf()
}

fn is_mod_root_file(rel: &Path) -> bool {
    if is_test_source_path(rel) {
        return false;
    }
    matches!(
        rel.file_name().and_then(|n| n.to_str()),
        Some("lib.rs" | "mod.rs")
    )
}

fn workspace_crate_key(rel: &Path) -> String {
    let parts: Vec<&str> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect();
    if let [a @ "crates", b, c, ..] = parts.as_slice() {
        format!("{a}/{b}/{c}")
    } else {
        "svrkit".to_owned()
    }
}

fn is_error_convergence_scoped_crate(crate_key: &str) -> bool {
    matches!(
        crate_key,
        "crates/infra/sqlite"
            | "crates/infra/postgres"
            | "crates/infra/object-store"
            | "crates/infra/http-client"
            | "crates/mech/ledger"
            | "crates/mech/payment"
            | "crates/mech/workflow"
            | "crates/mech/notify"
            | "crates/mech/llm"
            | "crates/mech/mcp-gateway"
    )
}

fn has_deprecated(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| attr.path().is_ident("deprecated"))
}

fn type_last_ident(ty: &Type) -> Option<String> {
    if let Type::Path(tp) = ty {
        tp.path.segments.last().map(|seg| seg.ident.to_string())
    } else {
        None
    }
}

fn item_kind_label(item: &Item) -> &'static str {
    match item {
        Item::Const(_) => "`const`",
        Item::Enum(_) => "`enum`",
        Item::ExternCrate(_) => "`extern crate`",
        Item::Fn(_) => "`fn`",
        Item::ForeignMod(_) => "`extern` block",
        Item::Impl(_) => "`impl`",
        Item::Macro(_) => "macro invocation",
        Item::Mod(_) => "`mod`",
        Item::Static(_) => "`static`",
        Item::Struct(_) => "`struct`",
        Item::Trait(_) => "`trait`",
        Item::TraitAlias(_) => "`trait` alias",
        Item::Type(_) => "`type`",
        Item::Union(_) => "`union`",
        Item::Use(_) => "`use`",
        _ => "item",
    }
}

fn check_no_stale_str_allowlist(
    gate: &str,
    allow: &BTreeSet<&str>,
    matched: &BTreeSet<String>,
) -> Result<(), String> {
    for &entry in allow {
        if !matched.contains(entry) {
            return Err(format!(
                "{gate} stale allowlist entry `{entry}` no longer violates; remove it to tighten the ratchet"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn g1_forbids_pub_mod_pure_and_allows_private_mod_pure() {
        let clean = "mod pure;\npub use pure::Foo;\n";
        assert!(audit_no_pub_mod_pure_source(Path::new("crates/mech/x/src/lib.rs"), clean).is_ok());

        let bad = "pub mod pure;\npub use pure::Foo;\n";
        let err = audit_no_pub_mod_pure_source(Path::new("crates/mech/x/src/lib.rs"), bad)
            .expect_err("must reject pub mod pure");
        assert!(err.contains("G1 violation"));
    }

    #[test]
    fn g2_enforces_thin_facades_and_forbids_sibling_modules() {
        let clean = r#"
            //! Module docs.
            pub mod alpha;
            mod beta;
            pub use beta::Foo;
            #[cfg(test)]
            mod tests;
        "#;
        assert!(audit_thin_facade_source(Path::new("crates/mech/x/src/mod.rs"), clean).is_ok());

        let bad_fn = "pub mod alpha;\npub fn helper() {}\n";
        assert!(
            audit_thin_facade_source(Path::new("crates/mech/x/src/sub/mod.rs"), bad_fn)
                .expect_err("must reject fn in mod.rs")
                .contains("G2 violation")
        );

        let bad_inline_tests = "pub mod alpha;\n#[cfg(test)]\nmod tests { #[test] fn t() {} }\n";
        assert!(
            audit_thin_facade_source(Path::new("crates/mech/x/src/lib.rs"), bad_inline_tests)
                .expect_err("must reject inline mod tests")
                .contains("G2 violation")
        );

        let root = Path::new("/ws");
        let colliding = vec![
            root.join("crates/mech/x/src/topic.rs"),
            root.join("crates/mech/x/src/topic/mod.rs"),
        ];
        assert!(
            verify_no_sibling_module_files(root, &colliding)
                .expect_err("must reject sibling topic.rs + topic/")
                .contains("G2 sibling module violation")
        );
    }

    #[test]
    fn g7_detects_arch_bucket_module_names() {
        assert_eq!(
            find_arch_bucket_path(Path::new("crates/infra/postgres/src/pure.rs")).as_deref(),
            Some("crates/infra/postgres/src/pure.rs")
        );
        assert_eq!(
            find_arch_bucket_path(Path::new("crates/mech/iam/src/proto/access/mod.rs")).as_deref(),
            Some("crates/mech/iam/src/proto")
        );
        assert_eq!(
            find_arch_bucket_path(Path::new("crates/mech/llm/src/protocol/openai.rs")).as_deref(),
            Some("crates/mech/llm/src/protocol")
        );
        assert_eq!(
            find_arch_bucket_path(Path::new("crates/mech/payment/src/intent.rs")),
            None
        );
    }

    #[test]
    fn g3_collects_non_deprecated_public_type_defs_only() {
        let src = r#"
            pub struct Alpha;
            #[deprecated(note = "use Alpha")]
            pub type OldAlpha = Alpha;
            struct Private;
            pub enum Beta { A }
            pub trait Gamma {}
            #[cfg(test)]
            pub struct TestOnly;
        "#;
        let defs = collect_public_type_defs(Path::new("crates/a/b/src/x.rs"), src).expect("parse");
        assert_eq!(defs, vec!["Alpha", "Beta", "Gamma"]);
    }

    #[test]
    fn g4_checks_readme_table_and_lib_doc_mentions() {
        let feats = BTreeSet::from(["alpha", "beta"]);
        let readme = "| `alpha` | ok |\n";
        let lib_rs = "//! Supports `alpha` and `beta`.\npub mod core;\n";
        let missing = find_missing_feature_docs(&feats, readme, lib_rs);
        assert_eq!(missing, vec![("beta".to_owned(), "readme")]);
    }

    #[test]
    fn g5_collects_store_inherent_pub_methods_skipping_deprecated() {
        let src = r#"
            pub struct SqliteLedgerStore;
            impl SqliteLedgerStore {
                pub fn new() -> Self { Self }
                pub fn load_hold() {}
                #[deprecated]
                pub fn legacy() {}
                fn private_helper() {}
            }
        "#;
        let map = collect_store_methods(Path::new("crates/mech/ledger/src/sqlite.rs"), src)
            .expect("parse");
        let methods = map.get("SqliteLedgerStore").expect("store present");
        assert_eq!(
            methods,
            &BTreeSet::from(["new".to_owned(), "load_hold".to_owned()])
        );
    }

    #[test]
    fn g6_collects_errors_and_from_application_error_impls() {
        let src = r#"
            pub enum DemoError { Bad }
            pub enum MissingError { Oops }
            impl From<DemoError> for svrkit_core::ApplicationError {
                fn from(_: DemoError) -> Self { todo!() }
            }
        "#;
        let (errs, froms) = collect_errors_and_from_application_error(
            Path::new("crates/mech/demo/src/lib.rs"),
            src,
        )
        .expect("parse");
        assert_eq!(
            errs,
            BTreeSet::from(["DemoError".to_owned(), "MissingError".to_owned()])
        );
        assert_eq!(froms, BTreeSet::from(["DemoError".to_owned()]));
    }

    #[test]
    fn real_workspace_passes_all_ergonomics_gates() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root");
        let output = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned()))
            .current_dir(root)
            .args([
                "metadata",
                "--offline",
                "--no-deps",
                "--format-version",
                "1",
            ])
            .output()
            .expect("spawn cargo metadata");
        assert!(output.status.success(), "cargo metadata failed");
        let meta: CargoMetadata =
            serde_json::from_slice(&output.stdout).expect("parse cargo metadata JSON");
        let files = crate::audit::collect_library_rs_files(root, &meta).expect("collect files");

        verify_ergonomics_gates(root, &meta, &files).expect("all G1-G6 gates must pass");
    }
}
