//! Bounded single-pass `{{key}}` template interpolation with context-aware escaping.

use std::collections::BTreeMap;

/// Default maximum rendered template size (64 KiB).
pub const DEFAULT_MAX_TEMPLATE_BYTES: usize = 64 * 1024;

/// Context-aware escaping applied to substituted variable values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateEscape {
    /// Emit variable values verbatim (suitable for plain text).
    Plain,
    /// Escape `&`, `<`, `>`, `"`, and `'` for HTML contexts.
    Html,
    /// Escape control characters, quotes, and backslashes for JSON string literals.
    JsonString,
    /// Escape common Markdown formatting metacharacters.
    Markdown,
}

/// Errors produced by [`render_template`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotifyTemplateError {
    #[error("unclosed placeholder starting at byte offset {offset}")]
    UnclosedPlaceholder { offset: usize },
    #[error("invalid placeholder key `{key}`")]
    InvalidKey { key: String },
    #[error("missing template variable `{key}`")]
    MissingVariable { key: String },
    #[error("rendered output exceeded maximum {max_bytes} bytes")]
    OutputLimitExceeded { max_bytes: usize },
}

/// Deprecated alias for [`NotifyTemplateError`].
#[deprecated(since = "0.4.0", note = "use `NotifyTemplateError` instead")]
pub type TemplateError = NotifyTemplateError;

impl From<NotifyTemplateError> for svrkit_core::ApplicationError {
    fn from(err: NotifyTemplateError) -> Self {
        Self::bad_request("INVALID_NOTIFICATION_TEMPLATE", err.to_string())
    }
}

/// Renders `template` in a single left-to-right pass replacing `{{key}}` placeholders with
/// escaped values from `vars`.
///
/// Substituted values are never re-scanned for `{{...}}` tokens (preventing template injection).
pub fn render_template(
    template: &str,
    vars: &BTreeMap<String, String>,
    escape: TemplateEscape,
    max_output_bytes: usize,
) -> Result<String, NotifyTemplateError> {
    let mut out = String::with_capacity(template.len().min(max_output_bytes));
    let mut cursor = 0;

    while cursor < template.len() {
        let rest = &template[cursor..];
        let Some(rel_open) = rest.find("{{") else {
            append_bounded(&mut out, rest, max_output_bytes)?;
            break;
        };

        append_bounded(&mut out, &rest[..rel_open], max_output_bytes)?;
        let key_start = cursor + rel_open + 2;
        let Some(rel_close) = template[key_start..].find("}}") else {
            return Err(NotifyTemplateError::UnclosedPlaceholder {
                offset: cursor + rel_open,
            });
        };

        let key = template[key_start..key_start + rel_close].trim();
        if !is_valid_template_key(key) {
            return Err(NotifyTemplateError::InvalidKey {
                key: key.to_owned(),
            });
        }
        let Some(val) = vars.get(key) else {
            return Err(NotifyTemplateError::MissingVariable {
                key: key.to_owned(),
            });
        };

        let escaped = escape_value(val, escape);
        append_bounded(&mut out, &escaped, max_output_bytes)?;
        cursor = key_start + rel_close + 2;
    }

    Ok(out)
}

fn is_valid_template_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn append_bounded(
    out: &mut String,
    piece: &str,
    max_bytes: usize,
) -> Result<(), NotifyTemplateError> {
    if out.len().saturating_add(piece.len()) > max_bytes {
        return Err(NotifyTemplateError::OutputLimitExceeded { max_bytes });
    }
    out.push_str(piece);
    Ok(())
}

fn escape_value(raw: &str, escape: TemplateEscape) -> String {
    match escape {
        TemplateEscape::Plain => raw.to_owned(),
        TemplateEscape::Html => {
            let mut out = String::with_capacity(raw.len());
            for ch in raw.chars() {
                match ch {
                    '&' => out.push_str("&amp;"),
                    '<' => out.push_str("&lt;"),
                    '>' => out.push_str("&gt;"),
                    '"' => out.push_str("&quot;"),
                    '\'' => out.push_str("&#x27;"),
                    other => out.push(other),
                }
            }
            out
        }
        TemplateEscape::JsonString => {
            let mut out = String::with_capacity(raw.len());
            for ch in raw.chars() {
                match ch {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    c if (c as u32) < 0x20 => {
                        let code = c as u32;
                        out.push_str(&format!("\\u{code:04x}"));
                    }
                    other => out.push(other),
                }
            }
            out
        }
        TemplateEscape::Markdown => {
            let mut out = String::with_capacity(raw.len());
            for ch in raw.chars() {
                if matches!(
                    ch,
                    '\\' | '`'
                        | '*'
                        | '_'
                        | '{'
                        | '}'
                        | '['
                        | ']'
                        | '('
                        | ')'
                        | '#'
                        | '+'
                        | '-'
                        | '!'
                        | '|'
                ) {
                    out.push('\\');
                }
                out.push(ch);
            }
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_and_escapes_without_recursive_expansion() {
        let mut vars = BTreeMap::new();
        vars.insert("user".to_owned(), "<script>{{secret}}</script>".to_owned());
        vars.insert("secret".to_owned(), "TOP_SECRET".to_owned());

        let html = render_template("Hello {{ user }}!", &vars, TemplateEscape::Html, 1024)
            .expect("render");
        assert_eq!(html, "Hello &lt;script&gt;{{secret}}&lt;/script&gt;!");
    }

    #[test]
    fn rejects_missing_variables_unclosed_tags_and_oversized_output() {
        let mut vars = BTreeMap::new();
        vars.insert("a".to_owned(), "1234567890".to_owned());

        assert_eq!(
            render_template("hi {{missing}}", &vars, TemplateEscape::Plain, 64),
            Err(NotifyTemplateError::MissingVariable {
                key: "missing".to_owned()
            })
        );
        assert_eq!(
            render_template("hi {{a", &vars, TemplateEscape::Plain, 64),
            Err(NotifyTemplateError::UnclosedPlaceholder { offset: 3 })
        );
        assert_eq!(
            render_template("{{a}}{{a}}", &vars, TemplateEscape::Plain, 12),
            Err(NotifyTemplateError::OutputLimitExceeded { max_bytes: 12 })
        );
    }
}
