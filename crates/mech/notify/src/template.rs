//! Bounded single-pass `{{key}}` template interpolation with context-aware escaping.

use std::collections::BTreeMap;

/// Default maximum rendered template size (64 KiB).
pub const DEFAULT_MAX_TEMPLATE_BYTES: usize = 64 * 1024;

/// Context-aware escaping applied to substituted variable values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateEscape {
    /// Emit variable values verbatim (suitable for plain text).
    Plain,
    /// Escape `&`, `<`, `>`, `"`, and `'` for HTML contexts, AND automatically enforce a strict
    /// URL protocol allowlist (`https://`, `http://`, `mailto:`, or safe relative `/...`) whenever
    /// a placeholder appears inside an HTML URL attribute (`href`, `src`, `action`, `formaction`,
    /// `xlink:href`).
    Html,
    /// Enforce the strict HTML URL attribute protocol allowlist (`https://`, `http://`, `mailto:`,
    /// or safe relative `/...` excluding `//` and `/\`) and HTML-escape the substituted value.
    HtmlUrl,
    /// Escape control characters (`< 0x20`), quotes, backslashes, and JavaScript line separators
    /// (`U+2028`, `U+2029`) for JSON string literals.
    JsonString,
    /// Escape CommonMark punctuation metacharacters
    /// (`\`, `` ` ``, `*`, `_`, `{`, `}`, `[`, `]`, `(`, `)`, `#`, `+`, `-`, `.`, `!`, `|`, `~`, `>`).
    Markdown,
    /// Escape Slack `mrkdwn` control characters (`&` -> `&amp;`, `<` -> `&lt;`, `>` -> `&gt;`).
    SlackMrkdwn,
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
    #[error("unsafe URL in template variable `{key}`: scheme or syntax not permitted")]
    UnsafeUrl { key: String },
    #[error("rendered output exceeded maximum {max_bytes} bytes")]
    OutputLimitExceeded { max_bytes: usize },
}

impl From<NotifyTemplateError> for svrkit_core::ApplicationError {
    fn from(err: NotifyTemplateError) -> Self {
        Self::bad_request("INVALID_NOTIFICATION_TEMPLATE", err.to_string())
    }
}

/// Renders `template` in a single left-to-right pass replacing `{{key}}` placeholders with
/// escaped values from `vars`.
///
/// Substituted values are never re-scanned for `{{...}}` tokens (preventing template injection).
/// When `escape` is [`TemplateEscape::Html`], placeholders inside HTML URL attributes (`href`,
/// `src`, `action`, `formaction`, `xlink:href`) are automatically validated against the strict
/// URL allowlist (`https://`, `http://`, `mailto:`, or safe relative `/...`).
pub fn render_template(
    template: &str,
    vars: &BTreeMap<String, String>,
    escape: TemplateEscape,
    max_output_bytes: usize,
) -> Result<String, NotifyTemplateError> {
    let mut out = String::with_capacity(template.len().min(max_output_bytes));
    let mut html_ctx = (escape == TemplateEscape::Html).then(HtmlContextTracker::new);
    let mut cursor = 0;

    while let Some(rest) = template.get(cursor..) {
        if rest.is_empty() {
            break;
        }
        let Some(rel_open) = rest.find("{{") else {
            append_bounded(&mut out, rest, max_output_bytes)?;
            break;
        };

        let literal = rest.get(..rel_open).unwrap_or("");
        append_bounded(&mut out, literal, max_output_bytes)?;
        if let Some(tracker) = html_ctx.as_mut() {
            tracker.advance_literal(literal);
        }

        let key_start = cursor + rel_open + 2;
        let after_open = template.get(key_start..).unwrap_or("");
        let Some(rel_close) = after_open.find("}}") else {
            return Err(NotifyTemplateError::UnclosedPlaceholder {
                offset: cursor + rel_open,
            });
        };

        let key = after_open.get(..rel_close).unwrap_or("").trim();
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

        if let Some(tracker) = html_ctx.as_mut()
            && let Some(url_ctx) = tracker.url_attr_context()
        {
            validate_html_url_value(key, url_ctx.prefix, val, url_ctx.quoted)?;
            append_html_escaped_bounded(&mut out, val, max_output_bytes)?;
            tracker.record_substituted_url_value(val);
        } else {
            append_escaped_bounded(&mut out, key, val, escape, max_output_bytes)?;
        }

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

fn append_char_bounded(
    out: &mut String,
    ch: char,
    max_bytes: usize,
) -> Result<(), NotifyTemplateError> {
    if out.len().saturating_add(ch.len_utf8()) > max_bytes {
        return Err(NotifyTemplateError::OutputLimitExceeded { max_bytes });
    }
    out.push(ch);
    Ok(())
}

fn append_html_escaped_bounded(
    out: &mut String,
    raw: &str,
    max_bytes: usize,
) -> Result<(), NotifyTemplateError> {
    for ch in raw.chars() {
        match ch {
            '&' => append_bounded(out, "&amp;", max_bytes)?,
            '<' => append_bounded(out, "&lt;", max_bytes)?,
            '>' => append_bounded(out, "&gt;", max_bytes)?,
            '"' => append_bounded(out, "&quot;", max_bytes)?,
            '\'' => append_bounded(out, "&#x27;", max_bytes)?,
            other => append_char_bounded(out, other, max_bytes)?,
        }
    }
    Ok(())
}

fn append_escaped_bounded(
    out: &mut String,
    key: &str,
    raw: &str,
    escape: TemplateEscape,
    max_bytes: usize,
) -> Result<(), NotifyTemplateError> {
    use core::fmt::Write as _;

    match escape {
        TemplateEscape::Plain => append_bounded(out, raw, max_bytes),
        TemplateEscape::Html => append_html_escaped_bounded(out, raw, max_bytes),
        TemplateEscape::HtmlUrl => {
            validate_html_url_value(key, "", raw, true)?;
            append_html_escaped_bounded(out, raw, max_bytes)
        }
        TemplateEscape::JsonString => {
            let mut esc_buf = String::with_capacity(6);
            for ch in raw.chars() {
                match ch {
                    '"' => append_bounded(out, "\\\"", max_bytes)?,
                    '\\' => append_bounded(out, "\\\\", max_bytes)?,
                    '\n' => append_bounded(out, "\\n", max_bytes)?,
                    '\r' => append_bounded(out, "\\r", max_bytes)?,
                    '\t' => append_bounded(out, "\\t", max_bytes)?,
                    '\u{2028}' => append_bounded(out, "\\u2028", max_bytes)?,
                    '\u{2029}' => append_bounded(out, "\\u2029", max_bytes)?,
                    c if (c as u32) < 0x20 => {
                        esc_buf.clear();
                        let _ = write!(&mut esc_buf, "\\u{:04x}", c as u32);
                        append_bounded(out, &esc_buf, max_bytes)?;
                    }
                    other => append_char_bounded(out, other, max_bytes)?,
                }
            }
            Ok(())
        }
        TemplateEscape::Markdown => {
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
                        | '.'
                        | '!'
                        | '|'
                        | '~'
                        | '>'
                ) {
                    append_char_bounded(out, '\\', max_bytes)?;
                }
                append_char_bounded(out, ch, max_bytes)?;
            }
            Ok(())
        }
        TemplateEscape::SlackMrkdwn => {
            for ch in raw.chars() {
                match ch {
                    '&' => append_bounded(out, "&amp;", max_bytes)?,
                    '<' => append_bounded(out, "&lt;", max_bytes)?,
                    '>' => append_bounded(out, "&gt;", max_bytes)?,
                    other => append_char_bounded(out, other, max_bytes)?,
                }
            }
            Ok(())
        }
    }
}

/// Validates that `prefix + value` forms a safe HTML URL attribute value under the strict
/// protocol allowlist (`https://`, `http://`, `mailto:`, or safe relative `/...` excluding `//`
/// and `/\`) without control characters or whitespace/entity/case obfuscation.
fn validate_html_url_value(
    key: &str,
    prefix: &str,
    value: &str,
    quoted: bool,
) -> Result<(), NotifyTemplateError> {
    if value.chars().any(char::is_control) {
        return Err(NotifyTemplateError::UnsafeUrl {
            key: key.to_owned(),
        });
    }
    if !quoted && value.chars().any(char::is_whitespace) {
        return Err(NotifyTemplateError::UnsafeUrl {
            key: key.to_owned(),
        });
    }

    let trimmed_prefix = prefix.trim_start();
    if trimmed_prefix.is_empty() {
        if !is_allowed_html_url(value) {
            return Err(NotifyTemplateError::UnsafeUrl {
                key: key.to_owned(),
            });
        }
        return Ok(());
    }

    // Combine the literal attribute prefix with a bounded head of `value` to verify that
    // partial templates like `href="/{{path}}"` cannot synthesize `//evil.com`, `/\evil.com`,
    // or a forbidden scheme.
    let mut head = String::with_capacity(trimmed_prefix.len() + value.len().min(32));
    head.push_str(trimmed_prefix);
    for ch in value.chars().take(32) {
        head.push(ch);
    }
    if !is_allowed_html_url(&head) {
        return Err(NotifyTemplateError::UnsafeUrl {
            key: key.to_owned(),
        });
    }
    Ok(())
}

fn is_allowed_html_url(raw: &str) -> bool {
    if raw.chars().any(char::is_control) {
        return false;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }

    // Strict case-insensitive scheme allowlist: `https://`, `http://`, `mailto:`.
    if has_ascii_prefix_and_payload(trimmed, "https://")
        || has_ascii_prefix_and_payload(trimmed, "http://")
        || has_ascii_prefix_and_payload(trimmed, "mailto:")
    {
        return true;
    }

    // Safe root-relative path `/...` (rejecting protocol-relative `//...` and `/\...`).
    if let Some(rest) = trimmed.strip_prefix('/') {
        return !rest.starts_with('/') && !rest.starts_with('\\');
    }

    false
}

fn has_ascii_prefix_and_payload(s: &str, prefix: &str) -> bool {
    let Some(head) = s.get(..prefix.len()) else {
        return false;
    };
    if !head.eq_ignore_ascii_case(prefix) {
        return false;
    }
    let rest = s.get(prefix.len()..).unwrap_or("");
    rest.chars().next().is_some_and(|ch| !ch.is_whitespace())
}

/// Bounded maximum bytes tracked for an HTML attribute name (`formaction` is 10 bytes).
const MAX_TRACKED_ATTR_NAME: usize = 16;

/// Bounded maximum bytes tracked for an HTML URL attribute value prefix (`https://` is 8 bytes).
const MAX_TRACKED_ATTR_PREFIX: usize = 24;

#[derive(Debug, Clone, Copy)]
struct UrlAttrContext<'a> {
    prefix: &'a str,
    quoted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HtmlScanState {
    Data,
    TagOpen,
    BangOpen,
    BangDash,
    Comment,
    CommentDash,
    CommentDashDash,
    TagName,
    BeforeAttrName,
    AttrName,
    AfterAttrName,
    BeforeAttrValue,
    AttrValueDouble,
    AttrValueSingle,
    AttrValueUnquoted,
}

struct HtmlContextTracker {
    state: HtmlScanState,
    attr_name: String,
    attr_name_overflow: bool,
    is_url_attr: bool,
    attr_prefix: String,
}

impl HtmlContextTracker {
    fn new() -> Self {
        Self {
            state: HtmlScanState::Data,
            attr_name: String::with_capacity(MAX_TRACKED_ATTR_NAME),
            attr_name_overflow: false,
            is_url_attr: false,
            attr_prefix: String::with_capacity(MAX_TRACKED_ATTR_PREFIX),
        }
    }

    fn reset_attr(&mut self) {
        self.attr_name.clear();
        self.attr_name_overflow = false;
        self.is_url_attr = false;
        self.attr_prefix.clear();
    }

    fn finalize_attr_name(&mut self) {
        self.is_url_attr = !self.attr_name_overflow && is_html_url_attribute(&self.attr_name);
        self.attr_prefix.clear();
    }

    fn push_attr_name_char(&mut self, ch: char) {
        if self.attr_name.len() < MAX_TRACKED_ATTR_NAME && ch.is_ascii() {
            self.attr_name.push(ch.to_ascii_lowercase());
        } else {
            self.attr_name_overflow = true;
        }
    }

    fn push_attr_prefix_char(&mut self, ch: char) {
        if self.is_url_attr
            && self.attr_prefix.len().saturating_add(ch.len_utf8()) <= MAX_TRACKED_ATTR_PREFIX
        {
            self.attr_prefix.push(ch);
        }
    }

    fn url_attr_context(&self) -> Option<UrlAttrContext<'_>> {
        if !self.is_url_attr {
            return None;
        }
        match self.state {
            HtmlScanState::AttrValueDouble | HtmlScanState::AttrValueSingle => {
                Some(UrlAttrContext {
                    prefix: &self.attr_prefix,
                    quoted: true,
                })
            }
            HtmlScanState::BeforeAttrValue | HtmlScanState::AttrValueUnquoted => {
                Some(UrlAttrContext {
                    prefix: &self.attr_prefix,
                    quoted: false,
                })
            }
            _ => None,
        }
    }

    fn record_substituted_url_value(&mut self, val: &str) {
        if self.state == HtmlScanState::BeforeAttrValue {
            self.state = HtmlScanState::AttrValueUnquoted;
        }
        for ch in val.chars() {
            self.push_attr_prefix_char(ch);
        }
    }

    fn advance_literal(&mut self, literal: &str) {
        for ch in literal.chars() {
            self.step(ch);
        }
    }

    fn step(&mut self, ch: char) {
        match self.state {
            HtmlScanState::Data => {
                if ch == '<' {
                    self.reset_attr();
                    self.state = HtmlScanState::TagOpen;
                }
            }
            HtmlScanState::TagOpen => {
                if ch == '!' {
                    self.state = HtmlScanState::BangOpen;
                } else if ch.is_ascii_alphabetic() {
                    self.state = HtmlScanState::TagName;
                } else {
                    // Closing tag `</...>`, processing instruction `<?...>`, or `<>` does not
                    // carry URL attributes.
                    self.state = HtmlScanState::Data;
                }
            }
            HtmlScanState::BangOpen => {
                if ch == '-' {
                    self.state = HtmlScanState::BangDash;
                } else {
                    self.state = HtmlScanState::Data;
                }
            }
            HtmlScanState::BangDash => {
                if ch == '-' {
                    self.state = HtmlScanState::Comment;
                } else {
                    self.state = HtmlScanState::Data;
                }
            }
            HtmlScanState::Comment => {
                if ch == '-' {
                    self.state = HtmlScanState::CommentDash;
                }
            }
            HtmlScanState::CommentDash => {
                if ch == '-' {
                    self.state = HtmlScanState::CommentDashDash;
                } else {
                    self.state = HtmlScanState::Comment;
                }
            }
            HtmlScanState::CommentDashDash => {
                if ch == '>' {
                    self.state = HtmlScanState::Data;
                } else if ch != '-' {
                    self.state = HtmlScanState::Comment;
                }
            }
            HtmlScanState::TagName => {
                if ch == '>' {
                    self.state = HtmlScanState::Data;
                } else if ch.is_ascii_whitespace() || ch == '/' {
                    self.reset_attr();
                    self.state = HtmlScanState::BeforeAttrName;
                }
            }
            HtmlScanState::BeforeAttrName => {
                if ch == '>' {
                    self.reset_attr();
                    self.state = HtmlScanState::Data;
                } else if !ch.is_ascii_whitespace() && ch != '/' {
                    self.reset_attr();
                    self.push_attr_name_char(ch);
                    self.state = HtmlScanState::AttrName;
                }
            }
            HtmlScanState::AttrName => {
                if ch == '=' {
                    self.finalize_attr_name();
                    self.state = HtmlScanState::BeforeAttrValue;
                } else if ch.is_ascii_whitespace() {
                    self.finalize_attr_name();
                    self.state = HtmlScanState::AfterAttrName;
                } else if ch == '>' {
                    self.reset_attr();
                    self.state = HtmlScanState::Data;
                } else if ch == '/' {
                    self.reset_attr();
                    self.state = HtmlScanState::BeforeAttrName;
                } else {
                    self.push_attr_name_char(ch);
                }
            }
            HtmlScanState::AfterAttrName => {
                if ch == '=' {
                    self.state = HtmlScanState::BeforeAttrValue;
                } else if ch == '>' {
                    self.reset_attr();
                    self.state = HtmlScanState::Data;
                } else if ch == '/' {
                    self.reset_attr();
                    self.state = HtmlScanState::BeforeAttrName;
                } else if !ch.is_ascii_whitespace() {
                    self.reset_attr();
                    self.push_attr_name_char(ch);
                    self.state = HtmlScanState::AttrName;
                }
            }
            HtmlScanState::BeforeAttrValue => {
                if ch == '"' {
                    self.state = HtmlScanState::AttrValueDouble;
                } else if ch == '\'' {
                    self.state = HtmlScanState::AttrValueSingle;
                } else if ch == '>' {
                    self.reset_attr();
                    self.state = HtmlScanState::Data;
                } else if !ch.is_ascii_whitespace() {
                    self.push_attr_prefix_char(ch);
                    self.state = HtmlScanState::AttrValueUnquoted;
                }
            }
            HtmlScanState::AttrValueDouble => {
                if ch == '"' {
                    self.reset_attr();
                    self.state = HtmlScanState::BeforeAttrName;
                } else {
                    self.push_attr_prefix_char(ch);
                }
            }
            HtmlScanState::AttrValueSingle => {
                if ch == '\'' {
                    self.reset_attr();
                    self.state = HtmlScanState::BeforeAttrName;
                } else {
                    self.push_attr_prefix_char(ch);
                }
            }
            HtmlScanState::AttrValueUnquoted => {
                if ch == '>' {
                    self.reset_attr();
                    self.state = HtmlScanState::Data;
                } else if ch.is_ascii_whitespace() {
                    self.reset_attr();
                    self.state = HtmlScanState::BeforeAttrName;
                } else {
                    self.push_attr_prefix_char(ch);
                }
            }
        }
    }
}

fn is_html_url_attribute(lowercase_name: &str) -> bool {
    matches!(
        lowercase_name,
        "href" | "src" | "action" | "formaction" | "xlink:href"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_and_escapes_without_recursive_expansion() -> Result<(), Box<dyn std::error::Error>> {
        let mut vars = BTreeMap::new();
        vars.insert("user".to_owned(), "<script>{{secret}}</script>".to_owned());
        vars.insert("secret".to_owned(), "TOP_SECRET".to_owned());

        let html = render_template("Hello {{ user }}!", &vars, TemplateEscape::Html, 1024)?;
        assert_eq!(html, "Hello &lt;script&gt;{{secret}}&lt;/script&gt;!");
        Ok(())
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

    #[test]
    fn html_url_attribute_blocks_dangerous_schemes_and_obfuscations()
    -> Result<(), Box<dyn std::error::Error>> {
        let dangerous = [
            "javascript:alert(1)",
            "JaVaScRiPt:alert(1)",
            "   javascript:alert(1)",
            "\t\njavascript:alert(1)",
            "java\tscript:alert(1)",
            "&#106;avascript:alert(1)",
            "&#x6a;avascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "DATA:text/html;base64,PHNjcmlwdD4=",
            "vbscript:msgbox(1)",
            "//evil.example.com/phish",
            "/\\evil.example.com/phish",
            "file:///etc/passwd",
            "",
        ];

        let templates = [
            r#"<a href="{{url}}">Open</a>"#,
            r#"<a HREF = '{{url}}'>Open</a>"#,
            r#"<a href={{url}}>Open</a>"#,
            r#"<img src="{{url}}" />"#,
            r#"<form action="{{url}}"></form>"#,
            r#"<button formaction="{{url}}">Go</button>"#,
        ];

        for bad in dangerous {
            let mut vars = BTreeMap::new();
            vars.insert("url".to_owned(), bad.to_owned());

            assert_eq!(
                render_template("{{url}}", &vars, TemplateEscape::HtmlUrl, 1024),
                Err(NotifyTemplateError::UnsafeUrl {
                    key: "url".to_owned()
                }),
                "HtmlUrl must block `{bad:?}`"
            );

            for tmpl in templates {
                assert_eq!(
                    render_template(tmpl, &vars, TemplateEscape::Html, 1024),
                    Err(NotifyTemplateError::UnsafeUrl {
                        key: "url".to_owned()
                    }),
                    "Html template `{tmpl}` must block `{bad:?}`"
                );
            }
        }

        // Unquoted href must reject whitespace attribute breakout even with https://
        let mut breakout = BTreeMap::new();
        breakout.insert(
            "url".to_owned(),
            "https://example.com onclick=alert(1)".to_owned(),
        );
        assert_eq!(
            render_template(
                "<a href={{url}}>x</a>",
                &breakout,
                TemplateEscape::Html,
                1024
            ),
            Err(NotifyTemplateError::UnsafeUrl {
                key: "url".to_owned()
            })
        );

        // Partial root-relative prefix must not allow synthesizing `//evil.com`
        let mut proto_rel = BTreeMap::new();
        proto_rel.insert("path".to_owned(), "/evil.example.com".to_owned());
        assert_eq!(
            render_template(
                r#"<a href="/{{path}}">x</a>"#,
                &proto_rel,
                TemplateEscape::Html,
                1024
            ),
            Err(NotifyTemplateError::UnsafeUrl {
                key: "path".to_owned()
            })
        );

        // Safe URLs pass and still receive HTML attribute escaping.
        let safe_cases = [
            (
                "https://example.com/a?x=1&y=\"2\"",
                r#"<a href="https://example.com/a?x=1&amp;y=&quot;2&quot;">Open</a>"#,
            ),
            (
                "http://example.com/docs",
                r#"<a href="http://example.com/docs">Open</a>"#,
            ),
            (
                "mailto:ops@example.com",
                r#"<a href="mailto:ops@example.com">Open</a>"#,
            ),
            ("/alerts/42", r#"<a href="/alerts/42">Open</a>"#),
            ("/", r#"<a href="/">Open</a>"#),
        ];
        for (input, expected) in safe_cases {
            let mut vars = BTreeMap::new();
            vars.insert("url".to_owned(), input.to_owned());
            let rendered = render_template(
                r#"<a href="{{url}}">Open</a>"#,
                &vars,
                TemplateEscape::Html,
                1024,
            )?;
            assert_eq!(rendered, expected);
        }

        // Fixed safe prefix + variable suffix in href stays allowed.
        let mut item_vars = BTreeMap::new();
        item_vars.insert("id".to_owned(), "order-42".to_owned());
        let item_html = render_template(
            r#"<a href="https://example.com/orders/{{id}}">View</a>"#,
            &item_vars,
            TemplateEscape::Html,
            1024,
        )?;
        assert_eq!(
            item_html,
            r#"<a href="https://example.com/orders/order-42">View</a>"#
        );

        Ok(())
    }

    #[test]
    fn json_string_escapes_u2028_u2029_and_controls() -> Result<(), Box<dyn std::error::Error>> {
        let mut vars = BTreeMap::new();
        vars.insert(
            "text".to_owned(),
            "a\"b\\c\nd\u{0007}\u{2028}e\u{2029}f".to_owned(),
        );
        let rendered = render_template(
            "{\"msg\":\"{{text}}\"}",
            &vars,
            TemplateEscape::JsonString,
            1024,
        )?;
        assert_eq!(rendered, r#"{"msg":"a\"b\\c\nd\u0007\u2028e\u2029f"}"#);
        let parsed: serde_json::Value = serde_json::from_str(&rendered)?;
        assert_eq!(
            parsed.get("msg").and_then(serde_json::Value::as_str),
            Some("a\"b\\c\nd\u{0007}\u{2028}e\u{2029}f")
        );
        Ok(())
    }

    #[test]
    fn markdown_and_slack_mrkdwn_escape_punctuation() -> Result<(), Box<dyn std::error::Error>> {
        let mut vars = BTreeMap::new();
        vars.insert("md".to_owned(), r"\`*_ {}[]()#+-.!|~>".to_owned());
        let md = render_template("{{md}}", &vars, TemplateEscape::Markdown, 1024)?;
        assert_eq!(md, r"\\\`\*\_ \{\}\[\]\(\)\#\+\-\.\!\|\~\>");

        let mut slack_vars = BTreeMap::new();
        slack_vars.insert("msg".to_owned(), "A & B <@U123> > C".to_owned());
        let slack = render_template("{{msg}}", &slack_vars, TemplateEscape::SlackMrkdwn, 1024)?;
        assert_eq!(slack, "A &amp; B &lt;@U123&gt; &gt; C");
        Ok(())
    }
}
