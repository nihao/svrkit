//! Pure POSIX-subset `${VAR}` / `${VAR:-default}` / `${VAR:?message}` string template expansion.
//!
//! Designed for AST-level interpolation on parsed configuration values (such as
//! `toml::Value::String`) so environment secrets containing quotes, backslashes, newlines, or
//! literal `${...}` sequences never corrupt configuration syntax or trigger recursive expansion.

/// Errors returned while expanding `${...}` placeholders in configuration strings.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigTemplateError {
    #[error("unclosed `${{...}}` placeholder in `{template}`")]
    UnclosedPlaceholder { template: String },
    #[error("invalid environment variable name in placeholder `${{{placeholder}}}`")]
    InvalidVariableName { placeholder: String },
    #[error(
        "unsupported operator in placeholder `${{{placeholder}}}` (expected `${{VAR}}`, `${{VAR:-default}}`, or `${{VAR:?message}}`)"
    )]
    UnsupportedOperator { placeholder: String },
    #[error("{}", format_missing_required(name, message.as_deref()))]
    MissingRequired {
        name: String,
        message: Option<String>,
    },
    #[error("environment variable `{name}` contains non-unicode data")]
    NonUnicodeEnv { name: String },
}

/// Deprecated alias for [`ConfigTemplateError`].
#[deprecated(since = "0.4.0", note = "use `ConfigTemplateError` instead")]
pub type TemplateError = ConfigTemplateError;

fn format_missing_required(name: &str, message: Option<&str>) -> String {
    match message {
        Some(detail) if !detail.is_empty() => {
            format!("required environment variable `{name}`: {detail}")
        }
        _ => format!("required environment variable `{name}` is not set or empty"),
    }
}

/// Expands `${VAR}`, `${VAR:-default}`, `${VAR:?message}`, and `$$` escapes in a single pass
/// using an infallible lookup closure.
///
/// - `${VAR}`: substitutes `lookup("VAR").unwrap_or_default()`.
/// - `${VAR:-default}`: substitutes `lookup("VAR")` when non-empty (after trimming whitespace);
///   otherwise expands `default`.
/// - `${VAR:?message}`: substitutes `lookup("VAR")` when non-empty (after trimming whitespace);
///   otherwise fails with [`ConfigTemplateError::MissingRequired`].
/// - `$$`: emits a literal `$`.
/// - Bare `$` not followed by `$` or `{` is preserved verbatim.
///
/// Values returned by `lookup` are emitted verbatim and never re-scanned for `${...}`.
pub fn expand_env_template<F>(template: &str, lookup: F) -> Result<String, ConfigTemplateError>
where
    F: Fn(&str) -> Option<String>,
{
    try_expand_env_template(template, &|key| Ok(lookup(key)))
}

/// Fallible counterpart to [`expand_env_template`] for lookups that may report errors such as
/// [`ConfigTemplateError::NonUnicodeEnv`].
pub fn try_expand_env_template<F>(template: &str, lookup: &F) -> Result<String, ConfigTemplateError>
where
    F: Fn(&str) -> Result<Option<String>, ConfigTemplateError>,
{
    if !template.contains('$') {
        return Ok(template.to_owned());
    }

    let mut out = String::with_capacity(template.len());
    let bytes = template.as_bytes();
    let mut cursor = 0;

    while cursor < bytes.len() {
        let Some(rel_dollar) = template[cursor..].find('$') else {
            out.push_str(&template[cursor..]);
            break;
        };
        let dollar_idx = cursor + rel_dollar;
        out.push_str(&template[cursor..dollar_idx]);

        let after_dollar = dollar_idx + 1;
        let Some(&next_byte) = bytes.get(after_dollar) else {
            out.push('$');
            break;
        };

        match next_byte {
            b'$' => {
                out.push('$');
                cursor = after_dollar + 1;
            }
            b'{' => {
                let expr_start = after_dollar + 1;
                let close_idx = find_matching_brace(template, expr_start)?;
                let inner = &template[expr_start..close_idx];
                let resolved = eval_placeholder(inner, lookup)?;
                out.push_str(&resolved);
                cursor = close_idx + 1;
            }
            _ => {
                out.push('$');
                cursor = after_dollar;
            }
        }
    }

    Ok(out)
}

fn find_matching_brace(template: &str, start: usize) -> Result<usize, ConfigTemplateError> {
    let mut depth = 1_usize;
    for (offset, ch) in template[start..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Ok(start + offset);
                }
            }
            _ => {}
        }
    }
    Err(ConfigTemplateError::UnclosedPlaceholder {
        template: template.to_owned(),
    })
}

fn eval_placeholder<F>(inner: &str, lookup: &F) -> Result<String, ConfigTemplateError>
where
    F: Fn(&str) -> Result<Option<String>, ConfigTemplateError>,
{
    let var_len = parse_ascii_identifier_len(inner);
    if var_len == 0 {
        return Err(ConfigTemplateError::InvalidVariableName {
            placeholder: inner.to_owned(),
        });
    }

    let var_name = &inner[..var_len];
    let rest = &inner[var_len..];

    if rest.is_empty() {
        return Ok(lookup(var_name)?.unwrap_or_default());
    }

    if let Some(default_expr) = rest.strip_prefix(":-") {
        if let Some(val) = lookup(var_name)?.filter(|v| !v.trim().is_empty()) {
            return Ok(val);
        }
        return try_expand_env_template(default_expr, lookup);
    }

    if let Some(err_msg) = rest.strip_prefix(":?") {
        if let Some(val) = lookup(var_name)?.filter(|v| !v.trim().is_empty()) {
            return Ok(val);
        }
        let detail = err_msg.trim();
        return Err(ConfigTemplateError::MissingRequired {
            name: var_name.to_owned(),
            message: (!detail.is_empty()).then(|| detail.to_owned()),
        });
    }

    Err(ConfigTemplateError::UnsupportedOperator {
        placeholder: inner.to_owned(),
    })
}

pub(crate) fn parse_ascii_identifier_len(s: &str) -> usize {
    let mut chars = s.char_indices();
    let Some((_, first)) = chars.next() else {
        return 0;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return 0;
    }
    for (idx, ch) in chars {
        if !(ch.is_ascii_alphanumeric() || ch == '_') {
            return idx;
        }
    }
    s.len()
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    #[test]
    fn expands_defaults_required_nested_and_escapes_without_recursive_injection() {
        let vars = HashMap::from([
            ("BIND_ADDR", "0.0.0.0:9090"),
            ("BLANK_VAR", "   \t "),
            ("COMPLEX_SECRET", "q\"bs\\nl\n${DO_NOT_EXPAND}"),
            ("DO_NOT_EXPAND", "leaked"),
        ]);
        let lookup = |k: &str| vars.get(k).map(|v| (*v).to_owned());

        assert_eq!(
            expand_env_template("plain-no-dollar", lookup).unwrap(),
            "plain-no-dollar"
        );
        assert_eq!(
            expand_env_template("${BIND_ADDR:-127.0.0.1:8080}", lookup).unwrap(),
            "0.0.0.0:9090"
        );
        assert_eq!(
            expand_env_template("${UNSET_URL:-https://api.example.com:8443/v1}", lookup).unwrap(),
            "https://api.example.com:8443/v1"
        );
        assert_eq!(
            expand_env_template("${BLANK_VAR:-fallback}", lookup).unwrap(),
            "fallback"
        );
        assert_eq!(expand_env_template("${UNSET_SECRET}", lookup).unwrap(), "");
        assert_eq!(
            expand_env_template("${COMPLEX_SECRET}", lookup).unwrap(),
            "q\"bs\\nl\n${DO_NOT_EXPAND}"
        );
        assert_eq!(
            expand_env_template("$$100 $${RAW} $bare trailing$", lookup).unwrap(),
            "$100 ${RAW} $bare trailing$"
        );
        assert_eq!(
            expand_env_template("${OUTER:-${BIND_ADDR:-127.0.0.1:8080}}", lookup).unwrap(),
            "0.0.0.0:9090"
        );
        assert_eq!(
            expand_env_template("${JSON_DEFAULT:-{\"ok\":true}}", lookup).unwrap(),
            "{\"ok\":true}"
        );

        let missing_custom =
            expand_env_template("${BLANK_VAR:?must be set in .env}", lookup).unwrap_err();
        assert_eq!(
            missing_custom,
            ConfigTemplateError::MissingRequired {
                name: "BLANK_VAR".into(),
                message: Some("must be set in .env".into()),
            }
        );
        assert!(missing_custom.to_string().contains("must be set in .env"));

        let missing_plain = expand_env_template("${UNSET_KEY:?}", lookup).unwrap_err();
        assert_eq!(
            missing_plain,
            ConfigTemplateError::MissingRequired {
                name: "UNSET_KEY".into(),
                message: None,
            }
        );
        assert!(missing_plain.to_string().contains("is not set or empty"));

        assert!(matches!(
            expand_env_template("${UNCLOSED", lookup),
            Err(ConfigTemplateError::UnclosedPlaceholder { .. })
        ));
        assert!(matches!(
            expand_env_template("${}", lookup),
            Err(ConfigTemplateError::InvalidVariableName { .. })
        ));
        assert!(matches!(
            expand_env_template("${9INVALID}", lookup),
            Err(ConfigTemplateError::InvalidVariableName { .. })
        ));
        assert!(matches!(
            expand_env_template("${VAR:+alt}", lookup),
            Err(ConfigTemplateError::UnsupportedOperator { .. })
        ));
    }
}
