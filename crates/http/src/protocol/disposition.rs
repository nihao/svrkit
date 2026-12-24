//! Pure RFC 5987 / RFC 6266 safe `Content-Disposition: attachment` header formatting.

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};

/// Maximum UTF-8 filename length retained before truncation.
const MAX_FILENAME_BYTES: usize = 200;

/// RFC 5987 §3.2.1 `attr-char` safe set:
/// `ALPHA / DIGIT / "!" / "#" / "$" / "&" / "+" / "-" / "." / "^" / "_" / "`" / "|" / "~"`
const RFC5987_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'!')
    .remove(b'#')
    .remove(b'$')
    .remove(b'&')
    .remove(b'+')
    .remove(b'-')
    .remove(b'.')
    .remove(b'^')
    .remove(b'_')
    .remove(b'`')
    .remove(b'|')
    .remove(b'~');

/// Formats a safe `Content-Disposition: attachment` header value with both an ASCII-safe
/// `filename="..."` fallback and an RFC 5987 UTF-8 `filename*=UTF-8''...` parameter.
///
/// Neutralizes path traversal (`/` and `\`), CRLF / control-character header injection, quotes,
/// semicolons, and leading dots.
#[must_use]
pub fn format_content_disposition_attachment(filename: &str, fallback_ext: Option<&str>) -> String {
    let ext = sanitize_extension(fallback_ext);
    let clean_utf8 = sanitize_utf8_filename(filename, ext.as_deref());
    let ascii_fallback = build_ascii_fallback(&clean_utf8, ext.as_deref());
    let encoded_utf8 = utf8_percent_encode(&clean_utf8, RFC5987_ENCODE_SET).to_string();

    format!("attachment; filename=\"{ascii_fallback}\"; filename*=UTF-8''{encoded_utf8}")
}

fn sanitize_extension(ext: Option<&str>) -> Option<String> {
    let raw = ext?.trim().trim_start_matches('.');
    let clean: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(16)
        .collect();
    (!clean.is_empty()).then_some(clean)
}

fn default_name(ext: Option<&str>) -> String {
    match ext {
        Some(ext) => format!("download.{ext}"),
        None => "download".to_owned(),
    }
}

fn sanitize_utf8_filename(raw: &str, ext: Option<&str>) -> String {
    // Strip path components for both POSIX and Windows separators.
    let basename = raw.rsplit(['/', '\\']).next().unwrap_or("");

    // Strip all control characters (including CR, LF, NUL, DEL, Unicode Cc) and path/header-breaking chars.
    let filtered: String = basename
        .chars()
        .filter(|&c| !c.is_control() && !matches!(c, '"' | '\\' | ';' | '/' | '\0'))
        .collect();

    let trimmed = filtered.trim().trim_start_matches('.');
    if trimmed.is_empty() {
        return default_name(ext);
    }

    truncate_utf8(trimmed, MAX_FILENAME_BYTES)
}

fn build_ascii_fallback(clean_utf8: &str, ext: Option<&str>) -> String {
    let mut out = String::with_capacity(clean_utf8.len());
    let mut last_was_underscore = false;

    for ch in clean_utf8.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | ' ') {
            out.push(ch);
            last_was_underscore = ch == '_';
        } else if !last_was_underscore {
            out.push('_');
            last_was_underscore = true;
        }
    }

    let trimmed = out.trim().trim_matches(|c| matches!(c, '.' | '_'));
    let has_alnum = trimmed.bytes().any(|b| b.is_ascii_alphanumeric());
    if trimmed.is_empty() || !has_alnum {
        return default_name(ext);
    }

    // If the original name had a valid ASCII extension (e.g. "报告.pdf"), preserve it even if the
    // stem was non-ASCII (e.g. "download.pdf" instead of just "pdf").
    if let Some((stem, orig_ext)) = clean_utf8.rsplit_once('.') {
        let stem_ascii_alnum = stem.bytes().any(|b| b.is_ascii_alphanumeric());
        let orig_ext_clean = sanitize_extension(Some(orig_ext));
        if !stem_ascii_alnum && let Some(valid_ext) = orig_ext_clean {
            return format!("download.{valid_ext}");
        }
    }

    truncate_utf8(trimmed, MAX_FILENAME_BYTES)
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_safe_attachment_with_utf8_fallback_and_neutralizes_injection() {
        let normal = format_content_disposition_attachment("report-2026.pdf", Some("pdf"));
        assert_eq!(
            normal,
            "attachment; filename=\"report-2026.pdf\"; filename*=UTF-8''report-2026.pdf"
        );

        let unicode = format_content_disposition_attachment("年度报告.pdf", Some("bin"));
        assert!(unicode.starts_with("attachment; filename=\"download.pdf\"; filename*=UTF-8''"));
        assert!(unicode.contains("%E5%B9%B4%E5%BA%A6%E6%8A%A5%E5%91%8A.pdf"));

        let traversal =
            format_content_disposition_attachment("../../etc/passwd\r\nX-Injected: 1", Some("txt"));
        assert!(!traversal.contains('\r'));
        assert!(!traversal.contains('\n'));
        assert!(!traversal.contains(".."));
        assert!(!traversal.contains("etc/"));
        assert!(traversal.starts_with("attachment; filename=\""));

        let win_traversal = format_content_disposition_attachment(r"C:\secret\..\evil.csv", None);
        assert_eq!(
            win_traversal,
            "attachment; filename=\"evil.csv\"; filename*=UTF-8''evil.csv"
        );

        let empty = format_content_disposition_attachment("...\r\n\t\"\\", Some("zip"));
        assert_eq!(
            empty,
            "attachment; filename=\"download.zip\"; filename*=UTF-8''download.zip"
        );

        let no_ext = format_content_disposition_attachment("///", None);
        assert_eq!(
            no_ext,
            "attachment; filename=\"download\"; filename*=UTF-8''download"
        );
    }
}
