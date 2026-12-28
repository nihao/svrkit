use super::*;

#[derive(Debug, thiserror::Error)]
#[error("db password=secret-pass")]
struct SensitiveCause;

#[derive(Debug, thiserror::Error)]
#[error("outer operation failed")]
struct OuterError {
    #[source]
    source: SensitiveCause,
}

#[derive(Debug, thiserror::Error)]
#[error("unmatched internal token=xyz999")]
struct UnmatchedSecretError;

fn redact_sensitive(cause: &(dyn Error + 'static)) -> Option<String> {
    cause
        .downcast_ref::<SensitiveCause>()
        .map(|_| "REDACTED_DATABASE_ERROR".to_owned())
}

fn assert_send_sync<T: Send + Sync + 'static>() {}

#[test]
fn application_error_size_and_send_sync_invariants() {
    assert_eq!(
        core::mem::size_of::<ApplicationError>(),
        core::mem::size_of::<usize>()
    );
    assert_eq!(
        core::mem::size_of::<Result<(), ApplicationError>>(),
        core::mem::size_of::<usize>()
    );
    assert_send_sync::<ApplicationError>();
    assert_send_sync::<DataIntegrityError>();
}

#[test]
fn safe_diagnostic_falls_back_safely_when_redactor_missing_or_unmatched() {
    let redactor = DiagnosticRedactor::new(redact_sensitive);
    assert_eq!(format!("{redactor:?}"), "DiagnosticRedactor(<fn>)");

    let matched = OuterError {
        source: SensitiveCause,
    };
    assert_eq!(
        format_safe_diagnostic(&matched, Some(redactor)),
        "REDACTED_DATABASE_ERROR"
    );

    // Unmatched redactor or None must NEVER leak raw secret text.
    let unmatched = UnmatchedSecretError;
    let out_unmatched = format_safe_diagnostic(&unmatched, Some(redactor));
    assert_eq!(out_unmatched, DEFAULT_SAFE_DIAGNOSTIC_FALLBACK);
    assert!(!out_unmatched.contains("xyz999"));

    let out_none = format_safe_diagnostic(&matched, None);
    assert_eq!(out_none, DEFAULT_SAFE_DIAGNOSTIC_FALLBACK);
    assert!(!out_none.contains("secret-pass"));

    // DataIntegrityError emits only static entity.field without leaking dynamic reason/source.
    let corrupt = DataIntegrityError::with_source(
        "orders",
        "payload_json",
        "token=secret-row",
        UnmatchedSecretError,
    );
    let corrupt_diag = format_safe_diagnostic(&corrupt, Some(redactor));
    assert_eq!(
        corrupt_diag,
        "data_integrity_violation(orders.payload_json)"
    );
    assert!(!corrupt_diag.contains("secret-row"));
    assert!(!corrupt_diag.contains("xyz999"));

    // ApplicationError fallback emits only kind, never dynamic code/title/detail/source.
    let app = ApplicationError::internal("SECRET_CODE", "secret title")
        .with_detail("secret detail")
        .with_source(UnmatchedSecretError);
    let app_diag = format_safe_diagnostic(&app, Some(redactor));
    assert_eq!(app_diag, "redacted_application_error(kind=Internal)");
    assert!(!app_diag.contains("SECRET_CODE"));
    assert!(!app_diag.contains("secret"));
    assert!(!app_diag.contains("xyz999"));

    // Custom static fallback supported.
    assert_eq!(
        SafeDiagnostic::new(&unmatched, None)
            .with_fallback("safe_custom_fallback")
            .to_string(),
        "safe_custom_fallback"
    );

    // Blank/whitespace redactor output must fail closed to safe fallback.
    fn blank_redactor(_: &(dyn Error + 'static)) -> Option<String> {
        Some("   ".to_owned())
    }
    assert_eq!(
        format_safe_diagnostic(&unmatched, Some(DiagnosticRedactor::new(blank_redactor))),
        DEFAULT_SAFE_DIAGNOSTIC_FALLBACK
    );

    // Redactor traverses nested std::io::Error custom inner causes.
    let wrapped_io = std::io::Error::other(SensitiveCause);
    assert_eq!(
        format_safe_diagnostic(&wrapped_io, Some(redactor)),
        "REDACTED_DATABASE_ERROR"
    );
}

#[test]
fn error_kind_maps_internal_flag_code_and_title() {
    let cases = [
        (ErrorKind::BadRequest, false, "BAD_REQUEST", "Bad Request"),
        (
            ErrorKind::Unauthenticated,
            false,
            "UNAUTHENTICATED",
            "Unauthorized",
        ),
        (ErrorKind::Forbidden, false, "FORBIDDEN", "Forbidden"),
        (ErrorKind::NotFound, false, "NOT_FOUND", "Not Found"),
        (
            ErrorKind::UnsupportedOperation,
            false,
            "UNSUPPORTED_OPERATION",
            "Operation Not Allowed",
        ),
        (ErrorKind::Timeout, false, "TIMEOUT", "Request Timeout"),
        (ErrorKind::Conflict, false, "CONFLICT", "Conflict"),
        (
            ErrorKind::PreconditionFailed,
            false,
            "PRECONDITION_FAILED",
            "Precondition Failed",
        ),
        (
            ErrorKind::PayloadTooLarge,
            false,
            "PAYLOAD_TOO_LARGE",
            "Payload Too Large",
        ),
        (
            ErrorKind::UnsupportedMediaType,
            false,
            "UNSUPPORTED_MEDIA_TYPE",
            "Unsupported Media Type",
        ),
        (
            ErrorKind::Validation,
            false,
            "VALIDATION_ERROR",
            "Unprocessable Entity",
        ),
        (
            ErrorKind::PreconditionRequired,
            false,
            "PRECONDITION_REQUIRED",
            "Precondition Required",
        ),
        (
            ErrorKind::RateLimited,
            false,
            "RATE_LIMITED",
            "Too Many Requests",
        ),
        (
            ErrorKind::Internal,
            true,
            "INTERNAL_ERROR",
            "Internal Server Error",
        ),
        (ErrorKind::BadGateway, true, "BAD_GATEWAY", "Bad Gateway"),
        (
            ErrorKind::Unavailable,
            true,
            "SERVICE_UNAVAILABLE",
            "Service Unavailable",
        ),
        (
            ErrorKind::GatewayTimeout,
            true,
            "GATEWAY_TIMEOUT",
            "Gateway Timeout",
        ),
    ];

    for (kind, is_internal, code, title) in cases {
        assert_eq!(kind.is_internal(), is_internal);
        assert_eq!(kind.default_code(), code);
        assert_eq!(kind.default_title(), title);
    }
}

#[test]
fn exposure_invariants_and_semantic_factories() {
    // Explicit semantic variants for former HTTP status overrides.
    let unsupported =
        ApplicationError::unsupported_operation("METHOD_NOT_ALLOWED", "Method not allowed");
    assert_eq!(unsupported.kind(), ErrorKind::UnsupportedOperation);
    assert!(!unsupported.is_internal());
    assert_eq!(unsupported.exposure(), ErrorExposure::Public);

    let timeout = ApplicationError::timeout("REQUEST_TIMEOUT", "Request timed out");
    assert_eq!(timeout.kind(), ErrorKind::Timeout);
    assert!(!timeout.is_internal());
    assert_eq!(timeout.exposure(), ErrorExposure::Public);

    let media =
        ApplicationError::unsupported_media_type("UNSUPPORTED_MEDIA", "Unsupported media type");
    assert_eq!(media.kind(), ErrorKind::UnsupportedMediaType);
    assert!(!media.is_internal());
    assert_eq!(media.exposure(), ErrorExposure::Public);

    // Forged SERVICE_NOT_READY via unavailable() stays RedactedInternal.
    let forged_ready = ApplicationError::unavailable("SERVICE_NOT_READY", "dynamic secret");
    assert!(forged_ready.is_internal());
    assert_eq!(forged_ready.exposure(), ErrorExposure::RedactedInternal);

    // Static service_not_ready() and ErrorDefinition::SERVICE_NOT_READY expose ServiceNotReady.
    let trusted = ApplicationError::service_not_ready("Service not ready");
    assert!(trusted.is_internal());
    assert_eq!(trusted.exposure(), ErrorExposure::ServiceNotReady);

    let from_def = ApplicationError::from_definition(ErrorDefinition::SERVICE_NOT_READY);
    assert_eq!(from_def.exposure(), ErrorExposure::ServiceNotReady);

    // Forged ErrorDefinition with custom title must NOT gain ServiceNotReady exposure.
    let forged_def = ApplicationError::from_definition(ErrorDefinition::new(
        ErrorKind::Unavailable,
        "SERVICE_NOT_READY",
        "leaked db secret",
    ));
    assert_eq!(forged_def.exposure(), ErrorExposure::RedactedInternal);
    assert_eq!(
        forged_def.to_string(),
        "[SERVICE_UNAVAILABLE] Service Unavailable"
    );
    assert!(!forged_def.to_string().contains("leaked db secret"));

    // Display redacts internal code, title, and detail while preserving public errors.
    let internal_leak =
        ApplicationError::internal("RAW_SQL_ERR", "postgres://user:pass@10.0.0.1/prod")
            .with_detail("SELECT * FROM secrets");
    assert_eq!(
        internal_leak.to_string(),
        "[INTERNAL_ERROR] Internal Server Error"
    );
    assert!(!internal_leak.to_string().contains("RAW_SQL_ERR"));
    assert!(!internal_leak.to_string().contains("postgres://"));
    assert!(!internal_leak.to_string().contains("secrets"));

    let ready_with_detail = ApplicationError::service_not_ready("Service not ready")
        .with_detail("internal warm-up host=10.0.0.2");
    assert_eq!(
        ready_with_detail.to_string(),
        "[SERVICE_NOT_READY] Service not ready"
    );
    assert!(!ready_with_detail.to_string().contains("10.0.0.2"));

    let public_err =
        ApplicationError::bad_request("INVALID_EMAIL", "Invalid email").with_detail("missing @");
    assert_eq!(
        public_err.to_string(),
        "[INVALID_EMAIL] Invalid email: missing @"
    );

    // Blank static title on SERVICE_NOT_READY fails closed to RedactedInternal.
    let blank_ready = ApplicationError::service_not_ready("   ");
    assert_eq!(blank_ready.exposure(), ErrorExposure::RedactedInternal);

    // Mutating title on ServiceNotReady resets to RedactedInternal.
    let mutated = ApplicationError::service_not_ready("Service not ready").with_title("leak");
    assert_eq!(mutated.exposure(), ErrorExposure::RedactedInternal);

    // DataIntegrityError anywhere in source chain promotes even Public or ServiceNotReady to CorruptFact.
    let corrupt_in_public = ApplicationError::bad_request("BAD", "bad")
        .with_source(DataIntegrityError::new("accounts", "balance", "negative"));
    assert!(corrupt_in_public.is_corrupt_fact());
    assert!(corrupt_in_public.is_internal());
    assert_eq!(corrupt_in_public.exposure(), ErrorExposure::CorruptFact);

    let corrupt_in_ready = ApplicationError::service_not_ready("Service not ready")
        .with_source(DataIntegrityError::new("health", "state", "corrupt"));
    assert!(corrupt_in_ready.is_corrupt_fact());
    assert_eq!(corrupt_in_ready.exposure(), ErrorExposure::CorruptFact);

    // ValidationErrors accumulation & conversions.
    assert!(ValidationErrors::new().finish().is_ok());
    let mut errs = ValidationErrors::new();
    errs.push_with_allowed("seatType", "must be known", ["standard", "vip"]);
    let mut nested = ValidationErrors::new();
    nested.push("qty", "must be positive");
    errs.extend_prefixed("items[0]", nested);
    assert_eq!(errs.len(), 2);

    let app_val: ApplicationError = errs.finish().unwrap_err().into();
    assert_eq!(app_val.kind(), ErrorKind::Validation);
    assert!(!app_val.is_internal());
    assert_eq!(app_val.exposure(), ErrorExposure::Public);
    assert_eq!(app_val.invalid_parameters().len(), 2);
    assert_eq!(
        app_val.invalid_parameters().get(1).map(|p| &*p.name),
        Some("items[0].qty")
    );
}
