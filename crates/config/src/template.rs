//! Pure POSIX-subset `${VAR}` / `${VAR:-default}` / `${VAR:?message}` string template expansion.
//!
//! Designed for AST-level interpolation on parsed configuration values (such as
//! `toml::Value::String`) so environment secrets containing quotes, backslashes, newlines, or
//! literal `${...}` sequences never corrupt configuration syntax or trigger recursive expansion.
//!
//! All [`ConfigTemplateError`] variants are redacted: raw template strings and placeholder bodies
//! that could sit adjacent to secrets are never echoed in `Display` or `Debug`.

/// Redacted errors returned while expanding `${...}` placeholders in configuration strings.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigTemplateError {
    #[error("unclosed `${{...}}` placeholder starting at byte offset {offset}")]
    UnclosedPlaceholder { offset: usize },
    #[error("invalid environment variable name in `${{...}}` placeholder")]
    InvalidVariableName,
    #[error(
        "unsupported operator in placeholder for environment variable `{name}` (expected `${{VAR}}`, `${{VAR:-default}}`, or `${{VAR:?message}}`)"
    )]
    UnsupportedOperator { name: String },
    #[error("{}", format_missing_required(name, message.as_deref()))]
    MissingRequired {
        name: String,
        message: Option<String>,
    },
    #[error("environment variable `{name}` contains non-unicode data")]
    NonUnicodeEnv { name: String },
}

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
        let Some(slice) = template.get(cursor..) else {
            break;
        };
        let Some(rel_dollar) = slice.find('$') else {
            out.push_str(slice);
            break;
        };
        let dollar_idx = cursor + rel_dollar;
        if let Some(prefix) = template.get(cursor..dollar_idx) {
            out.push_str(prefix);
        }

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
                let close_idx = find_matching_brace(template, dollar_idx, expr_start)?;
                let inner = template.get(expr_start..close_idx).unwrap_or("");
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

fn find_matching_brace(
    template: &str,
    dollar_idx: usize,
    start: usize,
) -> Result<usize, ConfigTemplateError> {
    let mut depth = 1_usize;
    if let Some(tail) = template.get(start..) {
        for (offset, ch) in tail.char_indices() {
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
    }
    Err(ConfigTemplateError::UnclosedPlaceholder { offset: dollar_idx })
}

fn eval_placeholder<F>(inner: &str, lookup: &F) -> Result<String, ConfigTemplateError>
where
    F: Fn(&str) -> Result<Option<String>, ConfigTemplateError>,
{
    let var_len = parse_ascii_identifier_len(inner);
    if var_len == 0 {
        return Err(ConfigTemplateError::InvalidVariableName);
    }

    let var_name = inner.get(..var_len).unwrap_or("");
    let rest = inner.get(var_len..).unwrap_or("");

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
        name: var_name.to_owned(),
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
    fn expands_defaults_required_nested_and_redacts_template_errors() {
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

        // Redaction guarantee: raw adjacent secrets must NEVER appear in Display or Debug!
        let unclosed = expand_env_template("sk-secret-prefix-${UNCLOSED", lookup).unwrap_err();
        assert_eq!(
            unclosed,
            ConfigTemplateError::UnclosedPlaceholder { offset: 17 }
        );
        assert!(!format!("{unclosed}").contains("sk-secret-prefix"));
        assert!(!format!("{unclosed:?}").contains("sk-secret-prefix"));

        let bad_var = expand_env_template("${9SECRET_TOKEN_XYZ}", lookup).unwrap_err();
        assert_eq!(bad_var, ConfigTemplateError::InvalidVariableName);
        assert!(!format!("{bad_var}").contains("9SECRET_TOKEN_XYZ"));
        assert!(!format!("{bad_var:?}").contains("9SECRET_TOKEN_XYZ"));

        let bad_op = expand_env_template("${API_KEY:+sk-inline-secret}", lookup).unwrap_err();
        assert_eq!(
            bad_op,
            ConfigTemplateError::UnsupportedOperator {
                name: "API_KEY".into()
            }
        );
        assert!(!format!("{bad_op}").contains("sk-inline-secret"));
        assert!(!format!("{bad_op:?}").contains("sk-inline-secret"));
    }
}
