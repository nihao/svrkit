//! README workspace version sync and Markdown relative-link integrity checks.

use std::fs;
use std::path::{Path, PathBuf};

use crate::cargo::collect_files_with_ext;
use crate::error::{GateError, finish_violations};

/// Configuration for [`verify_readme_version_with_config`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ReadmeVersionConfig {
    /// Path to the README file relative to the workspace root.
    pub readme_path: PathBuf,
    /// Prefix surrounding `[workspace.package].version` (default `"(`"`).
    pub version_prefix: String,
    /// Suffix surrounding `[workspace.package].version` (default `"`)"`).
    pub version_suffix: String,
    /// When `true`, only line 1 of the README is inspected; when `false`, the full file is checked.
    pub first_line_only: bool,
}

impl Default for ReadmeVersionConfig {
    fn default() -> Self {
        Self {
            readme_path: PathBuf::from("README.md"),
            version_prefix: "(`".to_owned(),
            version_suffix: "`)".to_owned(),
            first_line_only: true,
        }
    }
}

/// Verify that `README.md` line 1 contains `` (`<workspace.package.version>`) ``.
pub fn verify_readme_version(root: &Path) -> Result<(), GateError> {
    verify_readme_version_with_config(root, &ReadmeVersionConfig::default())
}

/// Verify README version synchronization using custom formatting or path settings.
pub fn verify_readme_version_with_config(
    root: &Path,
    config: &ReadmeVersionConfig,
) -> Result<(), GateError> {
    let manifest_path = root.join("Cargo.toml");
    let root_toml =
        fs::read_to_string(&manifest_path).map_err(|err| GateError::io(&manifest_path, err))?;
    let mut in_ws_pkg = false;
    let version = root_toml
        .lines()
        .find_map(|raw| {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.starts_with('[') {
                in_ws_pkg = line == "[workspace.package]";
                return None;
            }
            if !in_ws_pkg {
                return None;
            }
            let val = line
                .strip_prefix("version")?
                .split_once('=')?
                .1
                .trim()
                .trim_matches('"');
            (!val.is_empty()).then(|| val.to_owned())
        })
        .ok_or_else(|| GateError::parse("Cargo.toml", "missing [workspace.package].version"))?;

    let readme_full = root.join(&config.readme_path);
    let readme =
        fs::read_to_string(&readme_full).map_err(|err| GateError::io(&readme_full, err))?;
    let expected = format!(
        "{}{version}{}",
        config.version_prefix, config.version_suffix
    );
    if config.first_line_only {
        let first = readme.lines().next().unwrap_or("");
        if !first.contains(&expected) {
            return Err(GateError::Violations(vec![format!(
                "{} line 1 must contain `{expected}`, got `{first}`",
                config.readme_path.display()
            )]));
        }
    } else if !readme.contains(&expected) {
        return Err(GateError::Violations(vec![format!(
            "{} must contain `{expected}`",
            config.readme_path.display()
        )]));
    }
    Ok(())
}

/// Configuration for [`verify_markdown_links`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct MarkdownLinksConfig {
    /// Root-level Markdown files (relative to workspace root) to audit if present.
    pub root_files: Vec<PathBuf>,
    /// Directories (relative to workspace root) scanned recursively for `*.md` files.
    pub scan_dirs: Vec<PathBuf>,
    /// Parent directories (relative to workspace root) whose immediate child `<dir>/README.md`
    /// files are audited when present (for example `["crates"]` or `["crates", "apps"]`).
    pub scan_member_readmes_in: Vec<PathBuf>,
}

impl Default for MarkdownLinksConfig {
    fn default() -> Self {
        Self {
            root_files: vec![PathBuf::from("README.md"), PathBuf::from("AGENTS.md")],
            scan_dirs: vec![PathBuf::from("docs")],
            scan_member_readmes_in: vec![PathBuf::from("crates")],
        }
    }
}

/// Verify that all relative Markdown links outside fenced/inline code blocks resolve to existing
/// files or directories.
pub fn verify_markdown_links(root: &Path, config: &MarkdownLinksConfig) -> Result<(), GateError> {
    let mut files = Vec::new();
    for rel_file in &config.root_files {
        let path = root.join(rel_file);
        if path.is_file() {
            files.push(path);
        }
    }
    for parent in &config.scan_member_readmes_in {
        let dir = root.join(parent);
        if !dir.is_dir() {
            continue;
        }
        let mut child_dirs: Vec<PathBuf> = fs::read_dir(&dir)
            .map_err(|err| GateError::io(&dir, err))?
            .map(|entry| {
                entry
                    .map(|de| de.path())
                    .map_err(|err| GateError::io(&dir, err))
            })
            .collect::<Result<_, _>>()?;
        child_dirs.sort();
        for child_dir in child_dirs {
            let readme = child_dir.join("README.md");
            if readme.is_file() {
                files.push(readme);
            }
        }
    }
    for scan_dir in &config.scan_dirs {
        collect_files_with_ext(&root.join(scan_dir), "md", &mut files)?;
    }

    let mut errors = Vec::new();
    for file in files {
        let content = fs::read_to_string(&file).map_err(|err| GateError::io(&file, err))?;
        let base = file.parent().unwrap_or(root);
        let rel = file.strip_prefix(root).unwrap_or(&file);
        let mut in_fence = false;
        for (idx, line) in content.lines().enumerate() {
            if line.trim_start().starts_with("```") {
                in_fence = !in_fence;
                continue;
            }
            if in_fence {
                continue;
            }
            let mut in_code = false;
            let cleaned: String = line
                .chars()
                .filter(|&c| {
                    if c == '`' {
                        in_code = !in_code;
                        false
                    } else {
                        !in_code
                    }
                })
                .collect();
            let mut rest = cleaned.as_str();
            while let Some(open) = rest.find("](") {
                let after = rest.get(open + 2..).unwrap_or("");
                let Some(close) = after.find(')') else { break };
                let target = after.get(..close).unwrap_or("").trim();
                rest = after.get(close + 1..).unwrap_or("");
                if target.is_empty()
                    || ["#", "http://", "https://", "mailto:"]
                        .iter()
                        .any(|prefix| target.starts_with(prefix))
                {
                    continue;
                }
                let path_part = target.split('#').next().unwrap_or("").trim();
                if !path_part.is_empty() && !base.join(path_part).exists() {
                    errors.push(format!(
                        "{}:{}: broken link `{target}`",
                        rel.display(),
                        idx + 1
                    ));
                }
            }
        }
    }
    finish_violations(errors)
}
