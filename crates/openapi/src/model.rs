//! Pure domain models, policies, and structured diagnostic errors for OpenAPI 3.1 governance.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Fixed HTTP operation methods defined by OpenAPI 3.1 / 3.2 Path Item Objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OpenApiHttpMethod {
    Get,
    Put,
    Post,
    Delete,
    Options,
    Head,
    Patch,
    Trace,
    /// OpenAPI 3.2 / RFC `QUERY` method.
    Query,
}

impl OpenApiHttpMethod {
    /// All nine fixed OpenAPI 3.1 / 3.2 Path Item HTTP methods in deterministic order.
    pub const ALL: [Self; 9] = [
        Self::Get,
        Self::Put,
        Self::Post,
        Self::Delete,
        Self::Options,
        Self::Head,
        Self::Patch,
        Self::Trace,
        Self::Query,
    ];

    /// Parses an HTTP method name (ASCII case-insensitive, no surrounding whitespace).
    pub fn parse(raw: &str) -> Result<Self, PublicPathError> {
        if raw.eq_ignore_ascii_case("get") {
            Ok(Self::Get)
        } else if raw.eq_ignore_ascii_case("put") {
            Ok(Self::Put)
        } else if raw.eq_ignore_ascii_case("post") {
            Ok(Self::Post)
        } else if raw.eq_ignore_ascii_case("delete") {
            Ok(Self::Delete)
        } else if raw.eq_ignore_ascii_case("options") {
            Ok(Self::Options)
        } else if raw.eq_ignore_ascii_case("head") {
            Ok(Self::Head)
        } else if raw.eq_ignore_ascii_case("patch") {
            Ok(Self::Patch)
        } else if raw.eq_ignore_ascii_case("trace") {
            Ok(Self::Trace)
        } else if raw.eq_ignore_ascii_case("query") {
            Ok(Self::Query)
        } else {
            Err(PublicPathError::InvalidMethod {
                method: raw.to_owned(),
            })
        }
    }

    /// Returns the lowercase OpenAPI Path Item field key (e.g. `"get"`, `"query"`).
    #[must_use]
    pub const fn as_oas_key(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::Put => "put",
            Self::Post => "post",
            Self::Delete => "delete",
            Self::Options => "options",
            Self::Head => "head",
            Self::Patch => "patch",
            Self::Trace => "trace",
            Self::Query => "query",
        }
    }

    /// Returns the uppercase HTTP verb (e.g. `"GET"`, `"QUERY"`).
    #[must_use]
    pub const fn as_upper_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Put => "PUT",
            Self::Post => "POST",
            Self::Delete => "DELETE",
            Self::Options => "OPTIONS",
            Self::Head => "HEAD",
            Self::Patch => "PATCH",
            Self::Trace => "TRACE",
            Self::Query => "QUERY",
        }
    }
}

impl fmt::Display for OpenApiHttpMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_upper_str())
    }
}

impl FromStr for OpenApiHttpMethod {
    type Err = PublicPathError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Validation failure when constructing a [`PublicOpenApiPath`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PublicPathError {
    /// HTTP method is not one of OpenAPI 3.1's eight fixed operation verbs.
    #[error("unsupported OpenAPI HTTP method `{method}`")]
    InvalidMethod { method: String },
    /// Path template is malformed.
    #[error("invalid OpenAPI public path `{path}`: {reason}")]
    InvalidPath { path: String, reason: &'static str },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum PublicMethod {
    Standard(OpenApiHttpMethod),
    Additional(String),
}

/// Strongly typed allowlist entry declaring an intentionally public `(method, path)` operation,
/// supporting both fixed OpenAPI 3.1/3.2 HTTP methods and custom OAS 3.2 `additionalOperations`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicOpenApiPath {
    method: PublicMethod,
    path: String,
}

impl PublicOpenApiPath {
    /// Parses and validates a `(method, path)` pair for a fixed OpenAPI 3.1/3.2 HTTP method.
    ///
    /// `method` is matched ASCII case-insensitively against the fixed OpenAPI HTTP verbs
    /// (`GET`, `PUT`, `POST`, `DELETE`, `OPTIONS`, `HEAD`, `PATCH`, `TRACE`, `QUERY`).
    /// `path` must start with `'/'`, contain no whitespace, control characters, query (`?`),
    /// fragment (`#`), or empty interior segments (`//`), and have balanced `{param}` braces.
    pub fn try_new(
        method: impl AsRef<str>,
        path: impl AsRef<str>,
    ) -> Result<Self, PublicPathError> {
        let parsed_method = OpenApiHttpMethod::parse(method.as_ref())?;
        Self::from_method(parsed_method, path)
    }

    /// Constructs a [`PublicOpenApiPath`] from a typed [`OpenApiHttpMethod`] and validated path.
    pub fn from_method(
        method: OpenApiHttpMethod,
        path: impl AsRef<str>,
    ) -> Result<Self, PublicPathError> {
        let raw_path = path.as_ref();
        validate_path_syntax(raw_path).map_err(|reason| PublicPathError::InvalidPath {
            path: raw_path.to_owned(),
            reason,
        })?;
        Ok(Self {
            method: PublicMethod::Standard(method),
            path: raw_path.to_owned(),
        })
    }

    /// Parses and validates an allowlist entry targeting an OpenAPI 3.2 `additionalOperations`
    /// custom HTTP method (must be a non-empty RFC 9110 token, e.g. `"PROPFIND"` or `"PURGE"`,
    /// and must not be one of the nine fixed OpenAPI HTTP methods).
    pub fn additional(
        method: impl AsRef<str>,
        path: impl AsRef<str>,
    ) -> Result<Self, PublicPathError> {
        let raw_method = method.as_ref();
        if raw_method.is_empty()
            || !raw_method.bytes().all(svrkit_core::is_rfc9110_tchar)
            || OpenApiHttpMethod::parse(raw_method).is_ok()
        {
            return Err(PublicPathError::InvalidMethod {
                method: raw_method.to_owned(),
            });
        }
        let raw_path = path.as_ref();
        validate_path_syntax(raw_path).map_err(|reason| PublicPathError::InvalidPath {
            path: raw_path.to_owned(),
            reason,
        })?;
        Ok(Self {
            method: PublicMethod::Additional(raw_method.to_owned()),
            path: raw_path.to_owned(),
        })
    }

    /// Returns the typed standard HTTP method, or `None` for custom `additionalOperations` verbs.
    #[must_use]
    pub const fn method(&self) -> Option<OpenApiHttpMethod> {
        match &self.method {
            PublicMethod::Standard(m) => Some(*m),
            PublicMethod::Additional(_) => None,
        }
    }

    /// Returns the custom `additionalOperations` method name, if constructed via [`Self::additional`].
    #[must_use]
    pub fn additional_method(&self) -> Option<&str> {
        match &self.method {
            PublicMethod::Standard(_) => None,
            PublicMethod::Additional(m) => Some(m.as_str()),
        }
    }

    /// Returns the HTTP method string (uppercase for standard methods, exact token for custom).
    #[must_use]
    pub fn method_str(&self) -> &str {
        match &self.method {
            PublicMethod::Standard(m) => m.as_upper_str(),
            PublicMethod::Additional(m) => m.as_str(),
        }
    }

    /// Returns the OpenAPI path template string.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }
}

impl fmt::Display for PublicOpenApiPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.method_str(), self.path)
    }
}

/// Validates syntactic well-formedness of an OpenAPI path key.
pub(crate) fn validate_path_syntax(path: &str) -> Result<(), &'static str> {
    if !path.starts_with('/') {
        return Err("path must start with `/`");
    }
    if path
        .chars()
        .any(|c| c.is_ascii_whitespace() || c.is_control())
    {
        return Err("path must not contain whitespace or control characters");
    }
    if path.contains('?') || path.contains('#') {
        return Err("path must not contain query `?` or fragment `#`");
    }
    if path.contains("//") {
        return Err("path must not contain empty segments (`//`)");
    }
    extract_path_template_params(path).map(|_| ())
}

/// Extracts ordered, deduplicated `{param}` names from an OpenAPI path template.
pub(crate) fn extract_path_template_params(path: &str) -> Result<Vec<String>, &'static str> {
    let mut params = Vec::new();
    let mut seen = BTreeSet::new();
    let mut current: Option<String> = None;

    for ch in path.chars() {
        match ch {
            '{' => {
                if current.is_some() {
                    return Err("nested `{` inside path template parameter");
                }
                current = Some(String::new());
            }
            '}' => {
                let Some(name) = current.take() else {
                    return Err("unmatched `}` in path template");
                };
                if name.is_empty() {
                    return Err("empty `{}` path template parameter");
                }
                if name.contains('/') {
                    return Err("path template parameter must not span `/`");
                }
                if !seen.insert(name.clone()) {
                    return Err("duplicate template parameter name in path");
                }
                params.push(name);
            }
            other => {
                if let Some(buf) = &mut current {
                    buf.push(other);
                }
            }
        }
    }

    if current.is_some() {
        return Err("unclosed `{` in path template");
    }

    Ok(params)
}

/// Encapsulated policy controlling structural OpenAPI 3.1 / 3.2 contract audits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenApiAuditPolicy {
    require_kebab_case_paths: bool,
    kebab_case_exempt_paths: BTreeSet<String>,
    check_orphan_schemas: bool,
    allow_external_refs: bool,
    forbid_untyped_object_schemas: bool,
    allow_openapi_32: bool,
}

impl Default for OpenApiAuditPolicy {
    fn default() -> Self {
        Self {
            require_kebab_case_paths: false,
            kebab_case_exempt_paths: BTreeSet::new(),
            check_orphan_schemas: true,
            allow_external_refs: false,
            forbid_untyped_object_schemas: false,
            allow_openapi_32: false,
        }
    }
}

impl OpenApiAuditPolicy {
    /// Strict contract policy with `kebab-case` path enforcement enabled.
    #[must_use]
    pub fn strict() -> Self {
        Self {
            require_kebab_case_paths: true,
            ..Self::default()
        }
    }

    /// Enables or disables lowercase `kebab-case` enforcement on static path segments.
    #[must_use]
    pub fn with_kebab_case_paths(mut self, enabled: bool) -> Self {
        self.require_kebab_case_paths = enabled;
        self
    }

    /// Adds a path exempted from `kebab-case` segment checks.
    #[must_use]
    pub fn with_kebab_case_exempt_path(mut self, path: impl Into<String>) -> Self {
        self.kebab_case_exempt_paths.insert(path.into());
        self
    }

    /// Enables or disables unreachable orphan schema detection.
    #[must_use]
    pub fn with_orphan_schema_check(mut self, enabled: bool) -> Self {
        self.check_orphan_schemas = enabled;
        self
    }

    /// Enables or disables non-local `$ref` targets.
    #[must_use]
    pub fn with_allow_external_refs(mut self, allowed: bool) -> Self {
        self.allow_external_refs = allowed;
        self
    }

    /// Enables or disables rejection of bare untyped `{ "type": "object" }` schemas on operation
    /// request bodies and responses.
    #[must_use]
    pub fn with_forbid_untyped_object_schemas(mut self, forbid: bool) -> Self {
        self.forbid_untyped_object_schemas = forbid;
        self
    }

    /// Enables or disables accepting OpenAPI `3.2.<patch>` alongside `3.1.<patch>`.
    #[must_use]
    pub fn with_allow_openapi_32(mut self, allowed: bool) -> Self {
        self.allow_openapi_32 = allowed;
        self
    }

    /// Returns whether static path segments must use lowercase ASCII `kebab-case`.
    #[must_use]
    pub const fn require_kebab_case_paths(&self) -> bool {
        self.require_kebab_case_paths
    }

    /// Returns paths exempted from `kebab-case` enforcement.
    #[must_use]
    pub const fn kebab_case_exempt_paths(&self) -> &BTreeSet<String> {
        &self.kebab_case_exempt_paths
    }

    /// Returns whether unreachable orphan schema detection is enabled.
    #[must_use]
    pub const fn check_orphan_schemas(&self) -> bool {
        self.check_orphan_schemas
    }

    /// Returns whether non-local `$ref` values are permitted.
    #[must_use]
    pub const fn allow_external_refs(&self) -> bool {
        self.allow_external_refs
    }

    /// Returns whether bare untyped `{ "type": "object" }` schemas on operations are rejected.
    #[must_use]
    pub const fn forbid_untyped_object_schemas(&self) -> bool {
        self.forbid_untyped_object_schemas
    }

    /// Returns whether OpenAPI `3.2.<patch>` documents are accepted alongside `3.1.<patch>`.
    #[must_use]
    pub const fn allow_openapi_32(&self) -> bool {
        self.allow_openapi_32
    }
}

/// Structured violation produced by OpenAPI 3.1 / 3.2 structural auditing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenApiAuditIssue {
    /// Root JSON value is not an object.
    RootNotObject,
    /// Top-level `openapi` field is missing, non-string, or outside the allowed version range.
    MissingOrInvalidVersion { found: Option<String> },
    /// Top-level `info` object or required `info.title`/`info.version` field is missing or invalid.
    MissingOrInvalidInfo { detail: String },
    /// Top-level `paths` field is missing or not a JSON object.
    MissingOrInvalidPaths { detail: String },
    /// Optional top-level `webhooks` field is present but not a JSON object.
    InvalidWebhooks { detail: String },
    /// Optional top-level `components` (or nested map such as `schemas`) is not a JSON object.
    InvalidComponents { detail: String },
    /// A key inside `paths` violates OpenAPI path syntax.
    InvalidPathKey { path: String, reason: String },
    /// Static path segment violates configured `kebab-case` policy.
    NonKebabCasePathSegment { path: String, segment: String },
    /// Path Item value is not a JSON object.
    PathItemNotObject { path: String },
    /// Path Item `$ref` failed local resolution (dangling, cyclic, external, or non-object).
    InvalidPathItemRef { path: String, reason: String },
    /// Path Item `additionalOperations` map is malformed or contains an invalid HTTP method key.
    InvalidAdditionalOperations { path: String, reason: String },
    /// Operation value under a Path Item is not a JSON object.
    OperationNotObject {
        path: String,
        method: OpenApiHttpMethod,
    },
    /// Additional operation value under `additionalOperations` is not a JSON object.
    AdditionalOperationNotObject { path: String, method: String },
    /// `parameters` field is not an array or contains a malformed/cyclic entry.
    InvalidParametersField {
        path: String,
        method: Option<OpenApiHttpMethod>,
        reason: String,
    },
    /// `parameters` field on an `additionalOperations` entry is malformed or contains a cyclic entry.
    InvalidAdditionalParametersField {
        path: String,
        method: String,
        reason: String,
    },
    /// Duplicate `(name, in)` parameter within the same parameter list.
    DuplicateParameter {
        path: String,
        method: Option<OpenApiHttpMethod>,
        name: String,
        location: String,
    },
    /// Duplicate `(name, in)` parameter on an `additionalOperations` entry.
    DuplicateAdditionalParameter {
        path: String,
        method: String,
        name: String,
        location: String,
    },
    /// Path parameter violates OpenAPI 3.1/3.2 invariants (e.g. `required` is missing or not `true`).
    InvalidPathParameter {
        path: String,
        method: Option<OpenApiHttpMethod>,
        name: String,
        reason: String,
    },
    /// Path parameter on an `additionalOperations` entry violates OpenAPI invariants.
    InvalidAdditionalPathParameter {
        path: String,
        method: String,
        name: String,
        reason: String,
    },
    /// Path template placeholder `{parameter}` has no effective `in: "path"` declaration on an operation.
    MissingPathParameter {
        path: String,
        method: OpenApiHttpMethod,
        parameter: String,
    },
    /// Path template placeholder `{parameter}` has no effective `in: "path"` declaration on an
    /// `additionalOperations` entry.
    MissingAdditionalPathParameter {
        path: String,
        method: String,
        parameter: String,
    },
    /// Declared `in: "path"` parameter does not correspond to any `{parameter}` in the path template.
    ExtraPathParameter {
        path: String,
        method: Option<OpenApiHttpMethod>,
        parameter: String,
    },
    /// Declared `in: "path"` parameter on an `additionalOperations` entry is absent from the path template.
    ExtraAdditionalPathParameter {
        path: String,
        method: String,
        parameter: String,
    },
    /// Operation is missing a non-empty `operationId`.
    MissingOrEmptyOperationId {
        path: String,
        method: OpenApiHttpMethod,
    },
    /// Custom `additionalOperations` entry is missing a non-empty `operationId`.
    MissingOrEmptyAdditionalOperationId { path: String, method: String },
    /// Two standard operations share the same `operationId`.
    DuplicateOperationId {
        operation_id: String,
        first_path: String,
        first_method: OpenApiHttpMethod,
        duplicate_path: String,
        duplicate_method: OpenApiHttpMethod,
    },
    /// Two operations (at least one in `additionalOperations`) share the same `operationId`.
    DuplicateAdditionalOperationId {
        operation_id: String,
        first_path: String,
        first_method: String,
        duplicate_path: String,
        duplicate_method: String,
    },
    /// `$ref` is non-string, malformed JSON Pointer, invalid RFC 6901 escape, or disallowed external ref.
    InvalidRef {
        pointer: String,
        reference: String,
        reason: String,
    },
    /// Local `#/...` `$ref` does not resolve to any node in the document.
    DanglingRef { pointer: String, reference: String },
    /// Schema declared in `components.schemas` is unreachable from `paths` and `webhooks`.
    OrphanSchema { name: String },
    /// Operation request/response schema is a bare untyped `{ "type": "object" }`.
    UntypedObjectSchema { location: String },
}

impl fmt::Display for OpenApiAuditIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RootNotObject => f.write_str("OpenAPI document root must be a JSON object"),
            Self::MissingOrInvalidVersion { found } => match found {
                Some(v) => write!(
                    f,
                    "OpenAPI version is not allowed by policy (expected `3.1.<patch>` or configured `3.2.<patch>`), found `{v}`"
                ),
                None => f.write_str("missing required string field `openapi`"),
            },
            Self::MissingOrInvalidInfo { detail } => write!(f, "invalid `info`: {detail}"),
            Self::MissingOrInvalidPaths { detail } => write!(f, "invalid `paths`: {detail}"),
            Self::InvalidWebhooks { detail } => write!(f, "invalid `webhooks`: {detail}"),
            Self::InvalidComponents { detail } => write!(f, "invalid `components`: {detail}"),
            Self::InvalidPathKey { path, reason } => {
                write!(f, "invalid path key `{path}`: {reason}")
            }
            Self::NonKebabCasePathSegment { path, segment } => write!(
                f,
                "path `{path}` segment `{segment}` must be lowercase kebab-case"
            ),
            Self::PathItemNotObject { path } => {
                write!(f, "path item `{path}` must be a JSON object")
            }
            Self::InvalidPathItemRef { path, reason } => {
                write!(f, "invalid path item `$ref` on `{path}`: {reason}")
            }
            Self::InvalidAdditionalOperations { path, reason } => {
                write!(f, "invalid `additionalOperations` on `{path}`: {reason}")
            }
            Self::OperationNotObject { path, method } => {
                write!(f, "operation `{method} {path}` must be a JSON object")
            }
            Self::AdditionalOperationNotObject { path, method } => {
                write!(
                    f,
                    "additional operation `{method} {path}` must be a JSON object"
                )
            }
            Self::InvalidParametersField {
                path,
                method,
                reason,
            } => match method {
                Some(m) => write!(f, "invalid `parameters` on `{m} {path}`: {reason}"),
                None => write!(f, "invalid path-level `parameters` on `{path}`: {reason}"),
            },
            Self::InvalidAdditionalParametersField {
                path,
                method,
                reason,
            } => write!(
                f,
                "invalid `parameters` on additional operation `{method} {path}`: {reason}"
            ),
            Self::DuplicateParameter {
                path,
                method,
                name,
                location,
            } => match method {
                Some(m) => write!(
                    f,
                    "duplicate parameter (`{name}`, in `{location}`) on `{m} {path}`"
                ),
                None => write!(
                    f,
                    "duplicate path-level parameter (`{name}`, in `{location}`) on `{path}`"
                ),
            },
            Self::DuplicateAdditionalParameter {
                path,
                method,
                name,
                location,
            } => write!(
                f,
                "duplicate parameter (`{name}`, in `{location}`) on additional operation `{method} {path}`"
            ),
            Self::InvalidPathParameter {
                path,
                method,
                name,
                reason,
            } => match method {
                Some(m) => write!(
                    f,
                    "invalid path parameter `{name}` on `{m} {path}`: {reason}"
                ),
                None => write!(
                    f,
                    "invalid path-level parameter `{name}` on `{path}`: {reason}"
                ),
            },
            Self::InvalidAdditionalPathParameter {
                path,
                method,
                name,
                reason,
            } => write!(
                f,
                "invalid path parameter `{name}` on additional operation `{method} {path}`: {reason}"
            ),
            Self::MissingPathParameter {
                path,
                method,
                parameter,
            } => write!(
                f,
                "operation `{method} {path}` is missing declared path parameter `{{{parameter}}}`"
            ),
            Self::MissingAdditionalPathParameter {
                path,
                method,
                parameter,
            } => write!(
                f,
                "additional operation `{method} {path}` is missing declared path parameter `{{{parameter}}}`"
            ),
            Self::ExtraPathParameter {
                path,
                method,
                parameter,
            } => match method {
                Some(m) => write!(
                    f,
                    "operation `{m} {path}` declares path parameter `{parameter}` absent from path template"
                ),
                None => write!(
                    f,
                    "path `{path}` declares path-level parameter `{parameter}` absent from path template"
                ),
            },
            Self::ExtraAdditionalPathParameter {
                path,
                method,
                parameter,
            } => write!(
                f,
                "additional operation `{method} {path}` declares path parameter `{parameter}` absent from path template"
            ),
            Self::MissingOrEmptyOperationId { path, method } => {
                write!(
                    f,
                    "operation `{method} {path}` requires a non-empty `operationId`"
                )
            }
            Self::MissingOrEmptyAdditionalOperationId { path, method } => {
                write!(
                    f,
                    "additional operation `{method} {path}` requires a non-empty `operationId`"
                )
            }
            Self::DuplicateOperationId {
                operation_id,
                first_path,
                first_method,
                duplicate_path,
                duplicate_method,
            } => write!(
                f,
                "duplicate `operationId` `{operation_id}` on `{duplicate_method} {duplicate_path}` (first declared on `{first_method} {first_path}`)"
            ),
            Self::DuplicateAdditionalOperationId {
                operation_id,
                first_path,
                first_method,
                duplicate_path,
                duplicate_method,
            } => write!(
                f,
                "duplicate `operationId` `{operation_id}` on `{duplicate_method} {duplicate_path}` (first declared on `{first_method} {first_path}`)"
            ),
            Self::InvalidRef {
                pointer,
                reference,
                reason,
            } => write!(f, "invalid `$ref` `{reference}` at `{pointer}`: {reason}"),
            Self::DanglingRef { pointer, reference } => {
                write!(f, "dangling `$ref` `{reference}` at `{pointer}`")
            }
            Self::OrphanSchema { name } => {
                write!(f, "unreachable orphan schema `components.schemas.{name}`")
            }
            Self::UntypedObjectSchema { location } => {
                write!(f, "bare untyped object schema at `{location}`")
            }
        }
    }
}

/// Aggregated structural audit failure holding all detected [`OpenApiAuditIssue`]s.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub struct OpenApiAuditError {
    issues: Vec<OpenApiAuditIssue>,
}

impl OpenApiAuditError {
    /// Creates an error from a non-empty list of audit issues.
    #[must_use]
    pub fn new(issues: Vec<OpenApiAuditIssue>) -> Self {
        Self { issues }
    }

    /// Returns all structured audit issues in deterministic order.
    #[must_use]
    pub fn issues(&self) -> &[OpenApiAuditIssue] {
        &self.issues
    }

    /// Consumes this error and returns the underlying issues vector.
    #[must_use]
    pub fn into_issues(self) -> Vec<OpenApiAuditIssue> {
        self.issues
    }
}

impl fmt::Display for OpenApiAuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "OpenAPI 3.1 audit failed with {} issue(s):",
            self.issues.len()
        )?;
        for issue in &self.issues {
            write!(f, "\n  - {issue}")?;
        }
        Ok(())
    }
}

/// Scope where a `security` requirement array appears.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityScope {
    /// Top-level document `security`.
    Document,
    /// Operation-level `security` override (or effective inherited check).
    Operation {
        path: String,
        method: OpenApiHttpMethod,
    },
    /// OpenAPI 3.2 `additionalOperations` custom HTTP method operation.
    AdditionalOperation { path: String, method: String },
}

impl fmt::Display for SecurityScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Document => f.write_str("document top-level `security`"),
            Self::Operation { path, method } => write!(f, "operation `{method} {path}`"),
            Self::AdditionalOperation { path, method } => {
                write!(f, "additional operation `{method} {path}`")
            }
        }
    }
}

/// Why an operation permits anonymous (unauthenticated) access under OpenAPI 3.1 semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnonymousAccessReason {
    /// Neither top-level nor operation declares a `security` array.
    NoSecurityConfigured,
    /// Effective `security` array is explicitly empty (`[]`).
    ExplicitEmptySecurity,
    /// Effective `security` array includes an empty `{}` object branch (optional auth OR).
    OptionalAnonymousBranch,
}

impl fmt::Display for AnonymousAccessReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSecurityConfigured => {
                f.write_str("neither document nor operation declares `security`")
            }
            Self::ExplicitEmptySecurity => {
                f.write_str("effective `security` is explicitly empty (`[]`)")
            }
            Self::OptionalAnonymousBranch => {
                f.write_str("effective `security` contains an empty `{}` optional-auth branch")
            }
        }
    }
}

/// Structured violation produced by OpenAPI 3.1 security closure auditing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityAuditIssue {
    /// Root JSON value is not an object.
    RootNotObject,
    /// Top-level `paths` field is missing or not a JSON object.
    MissingOrInvalidPaths { detail: String },
    /// `components` or `components.securitySchemes` is malformed.
    InvalidComponents { detail: String },
    /// A declared entry in `components.securitySchemes` violates OpenAPI 3.1 schema rules.
    InvalidSecurityScheme { name: String, reason: String },
    /// A `security` field is not an array or contains malformed requirement objects/scopes.
    MalformedSecurityField {
        scope: SecurityScope,
        reason: String,
    },
    /// A `security` requirement references a scheme absent from `components.securitySchemes`.
    UndeclaredSecurityScheme {
        scope: SecurityScope,
        scheme: String,
    },
    /// A `security` requirement references a scheme whose declaration in `components.securitySchemes` is invalid.
    InvalidReferencedSecurityScheme {
        scope: SecurityScope,
        scheme: String,
        reason: String,
    },
    /// Path Item value is not a JSON object.
    PathItemNotObject { path: String },
    /// Path Item `$ref` failed local resolution (dangling, cyclic, external, or non-object).
    InvalidPathItemRef { path: String, reason: String },
    /// Path Item `additionalOperations` map is malformed or contains an invalid HTTP method key.
    InvalidAdditionalOperations { path: String, reason: String },
    /// Operation value is not a JSON object.
    OperationNotObject {
        path: String,
        method: OpenApiHttpMethod,
    },
    /// Additional operation value is not a JSON object.
    AdditionalOperationNotObject { path: String, method: String },
    /// Operation allows anonymous access but is not allowlisted in `public_paths`.
    UnprotectedOperation {
        path: String,
        method: OpenApiHttpMethod,
        reason: AnonymousAccessReason,
    },
    /// Custom `additionalOperations` entry allows anonymous access but is not allowlisted.
    UnprotectedAdditionalOperation {
        path: String,
        method: String,
        reason: AnonymousAccessReason,
    },
    /// Entry in `public_paths` does not match any operation present in `paths`.
    PublicPathNotFound {
        path: String,
        method: OpenApiHttpMethod,
    },
    /// Custom `additionalOperations` entry in `public_paths` does not match any operation in `paths`.
    PublicAdditionalPathNotFound { path: String, method: String },
    /// Entry in `public_paths` points to an operation that actually requires authentication.
    PublicPathIsProtected {
        path: String,
        method: OpenApiHttpMethod,
    },
    /// Custom `additionalOperations` entry in `public_paths` targets a protected operation.
    PublicAdditionalPathIsProtected { path: String, method: String },
}

impl fmt::Display for SecurityAuditIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RootNotObject => f.write_str("OpenAPI document root must be a JSON object"),
            Self::MissingOrInvalidPaths { detail } => write!(f, "invalid `paths`: {detail}"),
            Self::InvalidComponents { detail } => write!(f, "invalid `components`: {detail}"),
            Self::InvalidSecurityScheme { name, reason } => write!(
                f,
                "invalid security scheme `components.securitySchemes.{name}`: {reason}"
            ),
            Self::MalformedSecurityField { scope, reason } => {
                write!(f, "malformed `security` on {scope}: {reason}")
            }
            Self::UndeclaredSecurityScheme { scope, scheme } => write!(
                f,
                "{scope} references undeclared security scheme `{scheme}`"
            ),
            Self::InvalidReferencedSecurityScheme {
                scope,
                scheme,
                reason,
            } => write!(
                f,
                "{scope} references invalid security scheme `{scheme}`: {reason}"
            ),
            Self::PathItemNotObject { path } => {
                write!(f, "path item `{path}` must be a JSON object")
            }
            Self::InvalidPathItemRef { path, reason } => {
                write!(f, "invalid path item `$ref` on `{path}`: {reason}")
            }
            Self::InvalidAdditionalOperations { path, reason } => {
                write!(f, "invalid `additionalOperations` on `{path}`: {reason}")
            }
            Self::OperationNotObject { path, method } => {
                write!(f, "operation `{method} {path}` must be a JSON object")
            }
            Self::AdditionalOperationNotObject { path, method } => {
                write!(
                    f,
                    "additional operation `{method} {path}` must be a JSON object"
                )
            }
            Self::UnprotectedOperation {
                path,
                method,
                reason,
            } => write!(
                f,
                "operation `{method} {path}` allows anonymous access ({reason}) but is not in `public_paths`"
            ),
            Self::UnprotectedAdditionalOperation {
                path,
                method,
                reason,
            } => write!(
                f,
                "additional operation `{method} {path}` allows anonymous access ({reason}) but is not in `public_paths`"
            ),
            Self::PublicPathNotFound { path, method } => write!(
                f,
                "redundant `public_paths` entry `{method} {path}` does not match any operation in `paths`"
            ),
            Self::PublicAdditionalPathNotFound { path, method } => write!(
                f,
                "redundant `public_paths` additional entry `{method} {path}` does not match any operation in `paths`"
            ),
            Self::PublicPathIsProtected { path, method } => write!(
                f,
                "redundant `public_paths` entry `{method} {path}` targets a protected operation"
            ),
            Self::PublicAdditionalPathIsProtected { path, method } => write!(
                f,
                "redundant `public_paths` additional entry `{method} {path}` targets a protected operation"
            ),
        }
    }
}

/// Aggregated security closure audit failure holding all detected [`SecurityAuditIssue`]s.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub struct SecurityAuditError {
    issues: Vec<SecurityAuditIssue>,
}

impl SecurityAuditError {
    /// Creates an error from a non-empty list of security audit issues.
    #[must_use]
    pub fn new(issues: Vec<SecurityAuditIssue>) -> Self {
        Self { issues }
    }

    /// Returns all structured security issues in deterministic order.
    #[must_use]
    pub fn issues(&self) -> &[SecurityAuditIssue] {
        &self.issues
    }

    /// Consumes this error and returns the underlying issues vector.
    #[must_use]
    pub fn into_issues(self) -> Vec<SecurityAuditIssue> {
        self.issues
    }
}

impl fmt::Display for SecurityAuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "OpenAPI 3.1 security closure audit failed with {} issue(s):",
            self.issues.len()
        )?;
        for issue in &self.issues {
            write!(f, "\n  - {issue}")?;
        }
        Ok(())
    }
}
