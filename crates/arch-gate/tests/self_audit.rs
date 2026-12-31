//! Integration self-audit verifying `svrkit-arch-gate` itself satisfies G2/G7 layout,
//! dual-class `*Config`/`*Policy`, single-import-path, public API redlines, and SLOC/line limits.

use std::path::PathBuf;

use svrkit_arch_gate::{AstAuditConfig, audit_workspace_sources, load_workspace_metadata};

#[test]
fn arch_gate_crate_passes_its_own_ast_audit() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("crates/arch-gate has workspace root")
        .to_path_buf();
    let metadata = load_workspace_metadata(&workspace_root).expect("load workspace metadata");

    let mut cfg = AstAuditConfig::default();
    cfg.metadata_namespace = "svrkit".to_owned();
    // Audit only `svrkit-arch-gate` itself (normally skipped via `skip_roles = ["tooling"]`).
    cfg.skip_roles.clear();
    cfg.skip_packages = metadata
        .workspace_packages()
        .into_iter()
        .filter(|pkg| pkg.name != "svrkit-arch-gate")
        .map(|pkg| pkg.name.clone())
        .collect();
    cfg.single_import_path
        .root_single_path_crates
        .insert("svrkit-arch-gate".to_owned(), Vec::new());

    if let Err(err) = audit_workspace_sources(&workspace_root, &metadata, &cfg) {
        panic!("svrkit-arch-gate failed its own AST audit:\n{err}");
    }
}
