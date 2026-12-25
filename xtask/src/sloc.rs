//! Production Rust SLOC counter excluding comments, doc comments, blank lines, and
//! `#[cfg(test)]` modules/items.

/// Counts non-empty, non-comment production Rust source lines while excluding `#[cfg(test)]`
/// modules/items. Handles line comments, nested block comments, normal strings, and raw strings.
pub fn count_production_rs_sloc(src: &str) -> usize {
    let stripped = strip_rust_comments_preserving_lines(src);
    let mut count = 0usize;
    let mut pending_cfg_test = false;
    let mut skipping_braced_depth: Option<usize> = None;

    for raw_line in stripped.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        let (opens, closes) = count_code_braces(line);

        if let Some(depth) = skipping_braced_depth {
            let next_depth = depth.saturating_add(opens).saturating_sub(closes);
            skipping_braced_depth = (next_depth > 0).then_some(next_depth);
            continue;
        }

        if is_cfg_test_line(line) {
            pending_cfg_test = true;
            if opens > 0 {
                let net = opens.saturating_sub(closes);
                if net > 0 {
                    skipping_braced_depth = Some(net);
                }
                pending_cfg_test = false;
            }
            continue;
        }

        if pending_cfg_test {
            if line.starts_with("#[") {
                continue;
            }
            if opens > 0 {
                let net = opens.saturating_sub(closes);
                if net > 0 {
                    skipping_braced_depth = Some(net);
                }
                pending_cfg_test = false;
                continue;
            }
            if line.ends_with(';') || line.ends_with(',') {
                pending_cfg_test = false;
            }
            continue;
        }

        count += 1;
    }

    count
}

fn is_cfg_test_line(trimmed: &str) -> bool {
    let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    compact.starts_with("#[cfg(test)]")
}

/// Strips `//` and nested `/* ... */` comments outside string/char literals while preserving
/// newline count so line structure stays intact.
fn strip_rust_comments_preserving_lines(src: &str) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut block_comment_depth = 0usize;

    while i < len {
        if block_comment_depth > 0 {
            if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_comment_depth += 1;
                i += 2;
            } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                block_comment_depth -= 1;
                i += 2;
            } else {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }

        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            block_comment_depth = 1;
            i += 2;
            continue;
        }

        if let Some((hashes, quote_idx)) = raw_string_start(bytes, i) {
            out.push_str(&src[i..=quote_idx]);
            i = quote_idx + 1;
            while i < len {
                let ch = src[i..].chars().next().unwrap_or('\0');
                out.push(ch);
                i += ch.len_utf8();
                if ch == '"' && has_n_hashes(bytes, i, hashes) {
                    for _ in 0..hashes {
                        out.push('#');
                    }
                    i += hashes;
                    break;
                }
            }
            continue;
        }

        if bytes[i] == b'"' {
            out.push('"');
            i += 1;
            while i < len {
                let ch = src[i..].chars().next().unwrap_or('\0');
                out.push(ch);
                i += ch.len_utf8();
                if ch == '\\' && i < len {
                    let esc = src[i..].chars().next().unwrap_or('\0');
                    out.push(esc);
                    i += esc.len_utf8();
                } else if ch == '"' {
                    break;
                }
            }
            continue;
        }

        let ch = src[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn raw_string_start(bytes: &[u8], idx: usize) -> Option<(usize, usize)> {
    let r_idx = if bytes[idx] == b'r' {
        idx
    } else if (bytes[idx] == b'b' || bytes[idx] == b'c')
        && idx + 1 < bytes.len()
        && bytes[idx + 1] == b'r'
    {
        idx + 1
    } else {
        return None;
    };
    if idx > 0 && (bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_') {
        return None;
    }
    let mut j = r_idx + 1;
    let mut hashes = 0usize;
    while j < bytes.len() && bytes[j] == b'#' {
        hashes += 1;
        j += 1;
    }
    if j < bytes.len() && bytes[j] == b'"' {
        Some((hashes, j))
    } else {
        None
    }
}

fn has_n_hashes(bytes: &[u8], idx: usize, n: usize) -> bool {
    idx + n <= bytes.len() && bytes[idx..idx + n].iter().all(|&b| b == b'#')
}

/// Counts `{` and `}` outside string/char literals on a single comment-stripped line.
fn count_code_braces(line: &str) -> (usize, usize) {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut opens = 0usize;
    let mut closes = 0usize;

    while i < len {
        if bytes[i] == b'"' {
            i += 1;
            while i < len {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(len);
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if bytes[i] == b'\'' {
            if i + 2 < len && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'' {
                i += 3;
                continue;
            }
            if i + 3 < len && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
                i += 4;
                continue;
            }
        }
        match bytes[i] {
            b'{' => opens += 1,
            b'}' => closes += 1,
            _ => {}
        }
        i += 1;
    }

    (opens, closes)
}
