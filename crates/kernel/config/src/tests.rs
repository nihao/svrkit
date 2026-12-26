use std::error::Error as _;

use serde::Deserialize;

use super::*;

#[test]
fn secret_redacts_debug_deserializes_and_supports_optional_empty_strings() {
    #[derive(Debug, Deserialize)]
    struct Cfg {
        api_key: SecretString,
        #[serde(default, deserialize_with = "deserialize_optional_secret")]
        optional_key: Option<SecretString>,
    }

    let populated: Cfg = serde_json::from_str(
        r#"{"api_key":"super-secret-token-123","optional_key":"  sk-opt-99  "}"#,
    )
    .expect("populated");
    let debug = format!("{populated:?}");
    assert!(debug.contains("[REDACTED]"));
    assert!(!debug.contains("super-secret-token-123"));
    assert!(!debug.contains("sk-opt-99"));
    assert_eq!(format!("{:?}", populated.api_key), "\"[REDACTED]\"");
    assert_eq!(populated.api_key.expose_secret(), "super-secret-token-123");
    assert_eq!(
        populated
            .optional_key
            .as_ref()
            .expect("optional key")
            .expose_secret(),
        "sk-opt-99"
    );

    let cloned = populated.api_key.clone();
    assert_eq!(cloned.expose_secret(), "super-secret-token-123");
    assert_eq!(format!("{cloned:?}"), "\"[REDACTED]\"");

    let exact_opt: Cfg =
        serde_json::from_str(r#"{"api_key":"k1","optional_key":"sk-exact"}"#).expect("exact");
    assert_eq!(
        exact_opt
            .optional_key
            .as_ref()
            .expect("exact opt")
            .expose_secret(),
        "sk-exact"
    );

    let blank_opt: Cfg =
        serde_json::from_str(r#"{"api_key":"k1","optional_key":"   "}"#).expect("blank");
    assert!(blank_opt.optional_key.is_none());

    let null_opt: Cfg =
        serde_json::from_str(r#"{"api_key":"k1","optional_key":null}"#).expect("null");
    assert!(null_opt.optional_key.is_none());

    let missing_opt: Cfg = serde_json::from_str(r#"{"api_key":"k1"}"#).expect("missing");
    assert!(missing_opt.optional_key.is_none());
}

#[test]
fn env_parsers_and_config_issues_handle_valid_default_and_error_cases() {
    assert_eq!(
        parse_optional_env("OPT", Err(std::env::VarError::NotPresent)).expect("not present"),
        None
    );
    assert_eq!(
        parse_optional_env("OPT", Ok("  \t\n ".into())).expect("blank"),
        None
    );
    assert_eq!(
        parse_optional_env("OPT", Ok("  hello  ".into())).expect("trimmed"),
        Some("hello".into())
    );

    assert!(matches!(
        parse_required_env("REQ", Ok("   ".into())),
        Err(EnvError::Required { name: "REQ" })
    ));
    assert_eq!(
        parse_required_env("REQ", Ok(" val ".into())).expect("req"),
        "val"
    );

    #[cfg(unix)]
    {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt as _;
        let non_utf8 = Err(std::env::VarError::NotUnicode(OsString::from_vec(vec![
            0xff, 0xfe,
        ])));
        assert!(matches!(
            parse_optional_env("BAD", non_utf8),
            Err(EnvError::InvalidUnicode { name: "BAD" })
        ));
    }

    assert_eq!(
        parse_optional_u64("PORT", 8080, Err(std::env::VarError::NotPresent)).expect("default"),
        8080
    );
    assert_eq!(
        parse_optional_u64("PORT", 8080, Ok(" 9090 ".into())).expect("parsed"),
        9090
    );
    let int_err = parse_optional_u64("PORT", 8080, Ok("abc".into())).expect_err("bad int");
    assert!(matches!(
        int_err,
        EnvError::InvalidInteger { name: "PORT", .. }
    ));
    assert!(int_err.source().is_some());

    assert_eq!(
        parse_positive_u32("CONNS", 10, Err(std::env::VarError::NotPresent)).expect("default"),
        10
    );
    assert_eq!(
        parse_positive_u32("CONNS", 10, Ok(" 32 ".into())).expect("parsed"),
        32
    );
    assert!(parse_positive_u32("CONNS", 10, Ok("0".into())).is_err());
    assert!(parse_positive_u32("CONNS", 10, Ok("-5".into())).is_err());

    for truthy in ["1", "true", "TRUE", "Yes", "on"] {
        assert!(parse_bool_env("FLAG", false, Ok(truthy.into())).expect("truthy"));
    }
    for falsy in ["0", "false", "FALSE", "No", "off"] {
        assert!(!parse_bool_env("FLAG", true, Ok(falsy.into())).expect("falsy"));
    }
    assert!(parse_bool_env("FLAG", true, Err(std::env::VarError::NotPresent)).expect("def"));
    assert!(matches!(
        parse_bool_env("FLAG", true, Ok("maybe".into())),
        Err(EnvError::InvalidBool { name: "FLAG", .. })
    ));

    let mut issues = ConfigIssues::new();
    assert!(issues.is_empty());
    let db = issues.record(
        "DATABASE_URL",
        parse_required_env("DATABASE_URL", Err(std::env::VarError::NotPresent)),
    );
    let flag = issues.record(
        "ENABLE_MCP",
        parse_bool_env("ENABLE_MCP", true, Ok("nah".into())),
    );
    assert!(db.is_none());
    assert!(flag.is_none());
    assert_eq!(issues.len(), 2);
    assert_eq!(issues.issues().len(), 2);

    let err = issues.finish::<()>(None).expect_err("aggregated issues");
    assert!(err.starts_with("invalid server configuration (2 issue(s)):\n- "));
    assert!(err.contains("DATABASE_URL"));
    assert!(err.contains("ENABLE_MCP"));

    let ok = ConfigIssues::new().finish(Some(42_u32)).expect("no issues");
    assert_eq!(ok, 42);
}

#[cfg(feature = "toml")]
#[test]
fn toml_feature_parses_struct() {
    #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
    struct Sample {
        bind: String,
        port: u16,
    }
    let parsed: Sample = parse_toml_str("bind = \"127.0.0.1\"\nport = 8080\n").expect("parse toml");
    assert_eq!(
        parsed,
        Sample {
            bind: "127.0.0.1".into(),
            port: 8080,
        }
    );
}
