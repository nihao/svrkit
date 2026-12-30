#[cfg(feature = "toml")]
use crate::SecretString;

use super::*;

#[test]
fn bool_literal_parser_and_config_issues_handle_valid_and_error_cases() {
    for truthy in ["1", " 1 ", "true", "TRUE", "Yes", "on", " ON\n"] {
        assert_eq!(parse_bool_literal(truthy), Some(true), "{truthy:?}");
    }
    for falsy in ["0", " 0 ", "false", "FALSE", "No", "off", "\tOFF "] {
        assert_eq!(parse_bool_literal(falsy), Some(false), "{falsy:?}");
    }
    for invalid in ["", "   ", "maybe", "nah", "2", "truee"] {
        assert_eq!(parse_bool_literal(invalid), None, "{invalid:?}");
    }

    let mut issues = ConfigIssues::new();
    assert!(issues.is_empty());
    let db = issues.record("DATABASE_URL", require_non_empty("db", "DATABASE_URL", ""));
    let workers = issues.record("WORKERS", require_positive_u32("app", "WORKERS", 0));
    assert!(db.is_none());
    assert!(workers.is_none());
    assert_eq!(issues.len(), 2);
    assert_eq!(issues.issues().len(), 2);

    let err = issues.finish::<()>(None).expect_err("aggregated issues");
    assert!(matches!(err, ConfigValidationError::Multiple { .. }));
    let msg = err.to_string();
    assert!(msg.starts_with("invalid server configuration (2 issue(s)):\n- "));
    assert!(msg.contains("DATABASE_URL"));
    assert!(msg.contains("WORKERS"));

    let ok = ConfigIssues::new().finish(Some(42_u32)).expect("no issues");
    assert_eq!(ok, 42);
}

#[cfg(feature = "dotenv")]
#[test]
fn read_dotenv_file_distinguishes_missing_from_malformed_and_never_mutates_process_env() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join(".env.absent");
    assert!(
        read_dotenv_file(&missing)
            .expect("missing optional .env is Ok(None)")
            .is_none()
    );

    let bad = dir.path().join(".env.bad");
    std::fs::write(&bad, "BROKEN_LINE_NO_EQUALS\nSECRET=\"unterminated\n").expect("write");
    let err = read_dotenv_file(&bad).expect_err("malformed .env must fail closed");
    assert!(matches!(err, DotenvLoadError::MalformedSyntax { .. }));
    assert!(!err.to_string().contains("unterminated"));

    let good = dir.path().join(".env.good");
    std::fs::write(&good, "SVRKIT_ISOLATED_KEY=secret-value-123\n").expect("write good");
    let map = read_dotenv_file(&good)
        .expect("read good")
        .expect("map present");
    assert_eq!(
        map.get("SVRKIT_ISOLATED_KEY").map(String::as_str),
        Some("secret-value-123")
    );
    assert!(
        std::env::var("SVRKIT_ISOLATED_KEY").is_err(),
        "read_dotenv_file must never mutate process environment variables"
    );
}

#[cfg(all(feature = "toml", feature = "dotenv"))]
#[test]
fn concurrent_threads_load_distinct_dotenv_files_with_zero_cross_contamination() {
    use std::sync::Arc;

    #[derive(Debug, serde::Deserialize)]
    struct AppCfg {
        port: u16,
        enabled: bool,
        secret: SecretString,
    }

    impl ValidateConfig for AppCfg {
        fn validate(&self, issues: &mut ConfigIssues) {
            if self.port == 0 {
                issues.push("port", "must be non-zero");
            }
        }
    }

    let dir = Arc::new(tempfile::tempdir().expect("tempdir"));
    let toml_tpl = "port = \"${TEST_PORT:-8080}\"\nenabled = \"${TEST_ENABLED:-false}\"\nsecret = \"${TEST_SECRET}\"\n";

    let mut handles = Vec::new();
    for idx in 0_u16..8 {
        let dir = Arc::clone(&dir);
        handles.push(std::thread::spawn(move || {
            let env_file = dir.path().join(format!(".env.{idx}"));
            let port = 9000 + idx;
            let enabled = idx % 2 == 0;
            let secret = format!("0000{idx}");
            std::fs::write(
                &env_file,
                format!("TEST_PORT={port}\nTEST_ENABLED={enabled}\nTEST_SECRET={secret}\n"),
            )
            .expect("write env");

            for _ in 0..10 {
                let cfg: AppCfg = TomlConfigLoader::new("test.toml", toml_tpl)
                    .with_dotenv_path(&env_file)
                    .load_validated_with_dotenv()
                    .expect("load validated");
                assert_eq!(cfg.port, port);
                assert_eq!(cfg.enabled, enabled);
                assert_eq!(cfg.secret.expose_secret(), secret);
            }
        }));
    }

    for h in handles {
        h.join().expect("thread join");
    }
    assert!(std::env::var("TEST_PORT").is_err());
    assert!(std::env::var("TEST_SECRET").is_err());
}

#[cfg(feature = "toml")]
#[test]
fn scalar_interpolation_coerces_interpolated_fields_preserves_strings_and_rejects_uninterpolated_literals()
 {
    use std::collections::HashMap;

    #[derive(Debug, serde::Deserialize)]
    struct TypedCfg {
        port: u16,
        workers: u32,
        timeout_ms: u64,
        offset: i64,
        max_items: usize,
        enabled: bool,
        opt_timeout: Option<u64>,
        numeric_secret: SecretString,
        numeric_id: String,
    }

    impl ValidateConfig for TypedCfg {
        fn validate(&self, issues: &mut ConfigIssues) {
            let _ = issues.record(
                "workers",
                require_positive_u32("cfg", "workers", self.workers),
            );
            let _ = issues.record(
                "timeout_ms",
                require_positive_u64("cfg", "timeout_ms", self.timeout_ms),
            );
        }
    }

    let raw = r#"
port = "${PORT:-8080}"
workers = "${WORKERS:-16}"
timeout_ms = "${TIMEOUT_MS:-30000}"
offset = "${OFFSET:--42}"
max_items = "${MAX_ITEMS:-128}"
enabled = "${ENABLED:-true}"
opt_timeout = "${OPT_TIMEOUT}"
numeric_secret = "${NUMERIC_SECRET:-00123456}"
numeric_id = "${NUMERIC_ID:-00999}"
"#;

    let cfg: TypedCfg =
        load_toml_with_map(raw, &HashMap::from([("WORKERS", "32"), ("ENABLED", "yes")]))
            .expect("load_toml_with_map");
    assert_eq!(cfg.port, 8080);
    assert_eq!(cfg.workers, 32);
    assert_eq!(cfg.timeout_ms, 30_000);
    assert_eq!(cfg.offset, -42);
    assert_eq!(cfg.max_items, 128);
    assert!(cfg.enabled);
    assert_eq!(cfg.opt_timeout, None);
    assert_eq!(cfg.numeric_secret.expose_secret(), "00123456");
    assert_eq!(cfg.numeric_id, "00999");

    // Validation aggregation triggers automatically via load_toml_with_map
    let val_err = load_toml_with_map::<TypedCfg, _, _, _>(
        raw,
        &HashMap::from([("WORKERS", "0"), ("TIMEOUT_MS", "0")]),
    )
    .expect_err("zero workers and timeout must fail validation");
    assert!(matches!(val_err, ConfigLoadError::Validation(_)));

    // Uninterpolated literal string "8080" for integer field must STILL be rejected!
    #[derive(Debug, serde::Deserialize)]
    struct StrictPort {
        _port: u16,
    }
    impl ValidateConfig for StrictPort {
        fn validate(&self, _issues: &mut ConfigIssues) {}
    }
    let literal_err =
        load_toml_with_map::<StrictPort, &str, &str, _>("_port = \"8080\"\n", &HashMap::new())
            .expect_err("uninterpolated string literal must not coerce to u16");
    assert!(matches!(literal_err, ConfigLoadError::TomlSchema { .. }));
}

#[cfg(feature = "toml")]
#[test]
fn toml_feature_parses_struct() {
    #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
    struct Sample {
        bind: String,
        port: u16,
    }
    let parsed: Sample = toml::from_str("bind = \"127.0.0.1\"\nport = 8080\n").expect("parse toml");
    assert_eq!(
        parsed,
        Sample {
            bind: "127.0.0.1".into(),
            port: 8080,
        }
    );
}
