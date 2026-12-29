#![forbid(unsafe_code)]
//! OpenAPI 3.1 JSON-AST audit kernel, security closure verifier, deterministic canonical JSON
//! exporter, and optional framework adapters (`axum`, `scalar`, `schemars`, `utoipa`).
//!
//! By default (`default = []`), this crate has zero Web, `utoipa`, or `schemars` dependencies and
//! operates purely on [`serde_json::Value`].
//!
//! All public symbols are exported at the crate root as their single canonical import path.
//!
//! # Quick Example
//!
//! ```
//! use serde_json::json;
//! use svrkit_openapi::{
//!     OpenApiAuditPolicy, PublicOpenApiPath, audit_openapi_31_with_policy,
//!     audit_security_closure, to_canonical_json,
//! };
//!
//! let doc = json!({
//!     "openapi": "3.1.0",
//!     "info": { "title": "Orders API", "version": "1.0.0" },
//!     "security": [{ "bearerAuth": [] }],
//!     "components": {
//!         "securitySchemes": {
//!             "bearerAuth": { "type": "http", "scheme": "bearer" }
//!         },
//!         "schemas": {
//!             "Order": { "type": "object", "properties": { "id": { "type": "string" } } }
//!         }
//!     },
//!     "paths": {
//!         "/health-check": {
//!             "get": {
//!                 "operationId": "healthCheck",
//!                 "security": [],
//!                 "responses": { "200": { "description": "ok" } }
//!             }
//!         },
//!         "/orders/{order_id}": {
//!             "parameters": [
//!                 { "name": "order_id", "in": "path", "required": true, "schema": { "type": "string" } }
//!             ],
//!             "get": {
//!                 "operationId": "getOrder",
//!                 "responses": {
//!                     "200": {
//!                         "description": "ok",
//!                         "content": {
//!                             "application/json": {
//!                                 "schema": { "$ref": "#/components/schemas/Order" }
//!                             }
//!                         }
//!                     }
//!                 }
//!             }
//!         }
//!     }
//! });
//!
//! audit_openapi_31_with_policy(&doc, &OpenApiAuditPolicy::strict())
//!     .expect("document should pass strict OpenAPI 3.1 audit");
//!
//! let public = [PublicOpenApiPath::try_new("GET", "/health-check").expect("valid public path")];
//! audit_security_closure(&doc, &public)
//!     .expect("security closure should pass");
//!
//! let canonical = to_canonical_json(&doc).expect("canonical json");
//! assert!(canonical.starts_with(r#"{"components":"#));
//! ```

mod audit_kernel;
mod canonical_json;
mod model;
mod security_closure;

#[cfg(feature = "axum")]
mod axum_route;
#[cfg(feature = "fs")]
mod export;
#[cfg(feature = "scalar")]
mod scalar;
#[cfg(feature = "schemars")]
mod schemars_adapter;
#[cfg(feature = "utoipa")]
mod utoipa_adapter;

pub use audit_kernel::{audit_openapi_31, audit_openapi_31_with_policy};
pub use canonical_json::{
    CanonicalJson, JsonPointerError, canonical_openapi_sha256, canonicalize_value,
    decode_json_pointer_token, encode_json_pointer_token, evaluate_openapi_snapshot_drift,
    to_canonical_json, to_canonical_json_pretty,
};
pub use model::{
    AnonymousAccessReason, OpenApiAuditError, OpenApiAuditIssue, OpenApiAuditPolicy,
    OpenApiHttpMethod, PublicOpenApiPath, PublicPathError, SecurityAuditError, SecurityAuditIssue,
    SecurityScope,
};
pub use security_closure::audit_security_closure;

#[cfg(feature = "axum")]
pub use axum_route::{OpenApiRouteError, openapi_router, openapi_router_with_policy};
#[cfg(feature = "fs")]
pub use export::{
    OpenApiExportError, OpenApiExportMode, OpenApiSnapshotOutcome, verify_or_export_openapi,
};
#[cfg(feature = "scalar")]
pub use scalar::{
    DEFAULT_SCALAR_SCRIPT_URL, DEFAULT_SCALAR_TITLE, ScalarConfig, ScalarConfigError,
    render_scalar_html, scalar_docs_router, scalar_docs_router_with_policy, scalar_ui_router,
};
#[cfg(feature = "schemars")]
pub use schemars_adapter::{
    NormalizedSchemarsBundle, SchemarsNormalizeError, insert_normalized_schemas,
    normalize_root_schema, normalize_schema_for, openapi_31_generator, openapi_31_schema_settings,
};
#[cfg(feature = "utoipa")]
pub use utoipa_adapter::{UtoipaMergeError, UtoipaMerger, merge_utoipa_documents};
