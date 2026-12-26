//! AST-based source and documentation audits powered by `syn` 2 (`full` + `visit`):
//! - `SK-AR-02` ([`purity`]): Fail-Closed metadata-driven pure-core zero side effects
//! - [`boundaries`]: core protocol-purity, DB HTTP-isolation, root prelude symbol budget, and
//!   production SLOC budget
//! - `SK-AR-07` ([`neutrality`]): library production product-neutrality
//! - [`docs`]: Markdown relative link, active-doc workspace path, and root `--features` sync

mod boundaries;
mod common;
mod docs;
mod neutrality;
mod purity;
mod sql;

pub use boundaries::{
    verify_core_protocol_purity, verify_db_http_isolation, verify_prelude_budget,
    verify_production_sloc_budget,
};
pub use common::{collect_library_rs_files, is_test_source_path};
pub(crate) use common::{
    expr_attrs, foreign_item_attrs, has_cfg_test, impl_item_attrs, is_doc_attr, item_attrs,
    stmt_attrs, trait_item_attrs,
};
pub use docs::verify_docs_integrity;
pub use neutrality::verify_product_neutrality;
pub use purity::verify_pure_core_sources;
pub use sql::verify_dual_sql_placeholders;
