//! Markdown documentation integrity audit:
//! - Verifies local relative links `[label](path)` in `README.md` and `docs/**/*.md` resolve to
//!   real files/directories on disk.
//! - For active docs (excluding `docs/migration/*.md` and historical archive sections), verifies
//!   referenced `crates/...` paths exist and root `cargo ... --features ...` flags name real
//!   `svrkit` Cargo features.
//!
//! Pre-existing documentation drift scheduled for Wave 4 is locked in a monotonic ratchet
//! allowlist: stale entries fail the gate so debt shrinks strictly to zero.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::audit::common::{read_source_file, strip_workspace_prefix};
use crate::dag::CargoMetadata;

/// Pre-existing documentation drift (`(rel_doc_path, violation_key)`) (drained to empty).
const DOCS_AUDIT_ALLOWLIST: &[(&str, &str)] = &[];

pub fn verify_docs_integrity(root: &Path, metadata: &CargoMetadata) -> Result<(), String> {
    let root_pkg = metadata.workspace_package("svrkit")?;
    let root_features: BTreeSet<&str> = root_pkg.features.keys().map(String::as_str).collect();

    let mut md_files = Vec::new();
    let readme = root.join("README.md");
    if readme.is_file() {
        md_files.push(readme);
    }
    let docs_dir = root.join("docs");
    if docs_dir.is_dir() {
        collect_md_recursive(&docs_dir, &mut md_files)?;
    }
    md_files.sort();
    if md_files.is_empty() {
        return Err("docs integrity audit matched 0 Markdown files".to_owned());
    }

    let allow: BTreeSet<(&str, &str)> = DOCS_AUDIT_ALLOWLIST.iter().copied().collect();
    let mut matched_allow: BTreeSet<(String, String)> = BTreeSet::new();

    for path in &md_files {
        let rel = strip_workspace_prefix(root, path);
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let content = read_source_file(path, &rel)?;

        let violations = audit_markdown_document(root, &rel, &rel_str, &content, &root_features);
        for (key, detail) in violations {
            if allow.contains(&(rel_str.as_str(), key.as_str())) {
                matched_allow.insert((rel_str.clone(), key));
            } else {
                return Err(format!("docs audit violation in `{rel_str}`: {detail}"));
            }
        }
    }

    for &(doc, key) in &allow {
        if !matched_allow.contains(&(doc.to_owned(), key.to_owned())) {
            return Err(format!(
                "docs audit stale allowlist entry ({doc:?}, {key:?}) no longer violates; remove it from DOCS_AUDIT_ALLOWLIST"
            ));
        }
    }
    Ok(())
}

fn collect_md_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries =
        fs::read_dir(dir).map_err(|err| format!("failed to read `{}`: {err}", dir.display()))?;
    for entry in entries {
        let entry =
            entry.map_err(|err| format!("failed to inspect `{}` entry: {err}", dir.display()))?;
        let path = entry.path();
        if path.is_dir() {
            collect_md_recursive(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("md") {
            out.push(path);
        }
    }
    Ok(())
}

fn is_migration_doc(rel_str: &str) -> bool {
    rel_str.starts_with("docs/migration/")
}

fn is_historical_archive_heading(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.starts_with("## 以下为") || trimmed.starts_with("## Historical Archive")
}

pub fn audit_markdown_document(
    root: &Path,
    rel: &Path,
    rel_str: &str,
    content: &str,
    root_features: &BTreeSet<&str>,
) -> Vec<(String, String)> {
    let mut violations = Vec::new();
    let doc_dir = root.join(rel).parent().map(Path::to_path_buf);
    let check_active_refs = !is_migration_doc(rel_str);
    let mut in_code_fence = false;
    let mut in_archive_section = false;

    for (line_idx, line) in content.lines().enumerate() {
        let line_no = line_idx + 1;
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") {
            in_code_fence = !in_code_fence;
            continue;
        }
        if !in_code_fence && is_historical_archive_heading(trimmed) {
            in_archive_section = true;
        }

        // 1. Always audit local relative Markdown hyperlinks outside fenced code blocks.
        if !in_code_fence && let Some(base_dir) = &doc_dir {
            for target in extract_markdown_link_targets(line) {
                let target_no_frag = target.split('#').next().unwrap_or("");
                if target_no_frag.is_empty()
                    || target_no_frag.starts_with("http://")
                    || target_no_frag.starts_with("https://")
                    || target_no_frag.starts_with("mailto:")
                    || target_no_frag.starts_with("file://")
                {
                    continue;
                }
                let resolved = base_dir.join(target_no_frag);
                if !resolved.exists() {
                    violations.push((
                        format!("dead-link:{target_no_frag}"),
                        format!("line {line_no}: broken relative link `{target}`"),
                    ));
                }
            }
        }

        // 2. For active non-migration docs, verify `crates/...` paths & root `--features` flags.
        if check_active_refs && !in_archive_section {
            for crate_path in extract_crate_paths(line) {
                if !root.join(&crate_path).exists() {
                    violations.push((
                        format!("dead-crate-path:{crate_path}"),
                        format!("line {line_no}: non-existent workspace path `{crate_path}`"),
                    ));
                }
            }
            for feat in extract_root_cargo_features(line) {
                if !root_features.contains(feat.as_str()) {
                    violations.push((
                        format!("invalid-feature:{feat}"),
                        format!(
                            "line {line_no}: unknown root `svrkit` feature `{feat}` in cargo `--features`"
                        ),
                    ));
                }
            }
        }
    }

    violations
}

fn extract_markdown_link_targets(line: &str) -> Vec<String> {
    let bytes = line.as_bytes();
    let mut targets = Vec::new();
    let mut i = 0;
    let mut in_inline_code = false;

    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b == b'`' {
            in_inline_code = !in_inline_code;
            i += 1;
            continue;
        }
        if !in_inline_code && b == b']' && bytes.get(i + 1) == Some(&b'(') {
            let start = i + 2;
            let mut end = start;
            let mut depth = 1usize;
            while end < bytes.len() {
                match bytes.get(end) {
                    Some(b'(') => depth += 1,
                    Some(b')') => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                end += 1;
            }
            if depth == 0
                && let Some(raw) = line.get(start..end)
            {
                let target = raw
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim_matches(['<', '>']);
                if !target.is_empty() {
                    targets.push(target.to_owned());
                }
                i = end + 1;
                continue;
            }
        }
        i += 1;
    }
    targets
}

fn extract_crate_paths(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = line;
    while let Some(pos) = rest.find("crates/") {
        // Ensure `crates/` starts at a token boundary.
        let prev_ok = pos == 0
            || rest
                .get(..pos)
                .and_then(|s| s.chars().next_back())
                .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_' && c != '-' && c != '/');
        let Some(slice) = rest.get(pos..) else {
            break;
        };
        let len = slice
            .find(|c: char| {
                !(c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.' | '{' | '}' | '*'))
            })
            .unwrap_or(slice.len());
        let token = slice
            .get(..len)
            .unwrap_or("")
            .trim_end_matches(['.', '/', ',']);
        const SVRKIT_CRATE_PREFIXES: &[&str] = &[
            "crates/kernel/",
            "crates/infra/",
            "crates/mech/",
            "crates/providers/",
            "crates/host/",
            "crates/base/",
            "crates/web/",
            "crates/ext/",
            "crates/storage/",
            "crates/ai/",
            "crates/security/",
        ];
        if prev_ok
            && !token.contains('*')
            && !token.contains('{')
            && !token.contains('<')
            && token.matches('/').count() >= 2
            && SVRKIT_CRATE_PREFIXES
                .iter()
                .any(|prefix| token.starts_with(prefix))
        {
            out.push(token.to_owned());
        }
        let advance = pos + len.max(1);
        rest = rest.get(advance..).unwrap_or("");
    }
    out
}

fn extract_root_cargo_features(line: &str) -> Vec<String> {
    let trimmed = line.trim();
    if !trimmed.contains("cargo ") || !trimmed.contains("--features") {
        return Vec::new();
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    // Skip commands targeting a sub-crate (e.g. `-p svrkit-iam`).
    for win in tokens.windows(2) {
        if let [flag, pkg] = win
            && (*flag == "-p" || *flag == "--package")
            && *pkg != "svrkit"
        {
            return Vec::new();
        }
    }
    let mut features = Vec::new();
    let mut i = 0;
    while let Some(&tok) = tokens.get(i) {
        let raw_list = if tok == "--features" {
            i += 1;
            tokens.get(i).copied()
        } else {
            tok.strip_prefix("--features=")
        };
        if let Some(list) = raw_list {
            let cleaned = list.trim_matches(|c| matches!(c, '"' | '\'' | '`' | ',' | ')'));
            for item in cleaned.split(',') {
                let feat = item.trim();
                if !feat.is_empty()
                    && !feat.contains('<')
                    && !feat.contains('$')
                    && !feat.contains('/')
                {
                    features.push(feat.to_owned());
                }
            }
        }
        i += 1;
    }
    features
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_markdown_links_skipping_inline_code() {
        let line = "See [Arch](docs/architecture.md#L10), `[Ignored](missing.md)`, and [Web](https://example.com).";
        assert_eq!(
            extract_markdown_link_targets(line),
            vec!["docs/architecture.md#L10", "https://example.com"]
        );
    }

    #[test]
    fn extracts_root_cargo_features_and_skips_subcrate_commands() {
        assert_eq!(
            extract_root_cargo_features(
                "cargo test -p svrkit --no-default-features --features server,testing"
            ),
            vec!["server", "testing"]
        );
        assert!(
            extract_root_cargo_features("cargo test -p svrkit-iam --features identity,postgres")
                .is_empty()
        );
        assert_eq!(
            extract_root_cargo_features("cargo check --features \"iam,sqlite\""),
            vec!["iam", "sqlite"]
        );
    }

    #[test]
    fn extracts_concrete_crate_paths_and_ignores_globs() {
        assert_eq!(
            extract_crate_paths("Look at `crates/kernel/core/src/time.rs` and `crates/mech/**`."),
            vec!["crates/kernel/core/src/time.rs"]
        );
    }
}
