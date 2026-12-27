//! Workspace 3-tier Role DAG (`core` -> `capability` -> `testing`), dependency centralization,
//! README version sync, Markdown relative-link integrity, and `SK-AR-02` `cargo tree` isolation.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::{log_out, owned, run_cargo_output};

#[derive(Debug, Deserialize)]
pub struct CargoMetadata {
    pub packages: Vec<Package>,
    pub workspace_members: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct Package {
    pub id: String,
    pub name: String,
    pub manifest_path: PathBuf,
    pub dependencies: Vec<Dependency>,
    #[serde(default)]
    pub features: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub metadata: Option<PackageMetadata>,
}

#[derive(Debug, Deserialize)]
pub struct Dependency {
    pub name: String,
    pub kind: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct PackageMetadata {
    #[serde(default)]
    pub svrkit: Option<SvrkitMetadata>,
}

#[derive(Debug, Deserialize, Default)]
pub struct SvrkitMetadata {
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub pure: Option<bool>,
    #[serde(default)]
    pub pure_default: Option<bool>,
    #[serde(default)]
    pub io_modules: Vec<String>,
    #[serde(default)]
    pub pure_modules: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Core,
    Capability,
    Testing,
    Example,
    Tooling,
}

impl Role {
    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "core" => Some(Self::Core),
            "capability" => Some(Self::Capability),
            "testing" => Some(Self::Testing),
            "example" => Some(Self::Example),
            "tooling" => Some(Self::Tooling),
            _ => None,
        }
    }
}

pub fn workspace_packages(meta: &CargoMetadata) -> Vec<&Package> {
    let members: BTreeSet<&str> = meta.workspace_members.iter().map(String::as_str).collect();
    meta.packages
        .iter()
        .filter(|p| members.contains(p.id.as_str()))
        .collect()
}

pub fn package_meta(pkg: &Package) -> Option<&SvrkitMetadata> {
    pkg.metadata.as_ref().and_then(|m| m.svrkit.as_ref())
}

pub fn verify_roles_and_dag(metadata: &CargoMetadata) -> Result<(), String> {
    let pkgs = workspace_packages(metadata);
    let mut roles: BTreeMap<&str, Role> = BTreeMap::new();
    let mut errors = Vec::new();
    for pkg in &pkgs {
        let Some(meta) = package_meta(pkg) else {
            errors.push(format!("{}: missing [package.metadata.svrkit]", pkg.name));
            continue;
        };
        let Some(role) = meta.role.as_deref().and_then(Role::parse) else {
            errors.push(format!(
                "{}: invalid/missing metadata.svrkit.role (expected core|capability|testing|example|tooling)",
                pkg.name
            ));
            continue;
        };
        roles.insert(pkg.name.as_str(), role);
        if !matches!(role, Role::Tooling | Role::Example) {
            if meta.pure.is_none() && meta.pure_default != Some(true) {
                errors.push(format!(
                    "{}: missing `pure` or `pure_default = true`",
                    pkg.name
                ));
            }
            if meta.pure == Some(true)
                && (!meta.io_modules.is_empty() || !meta.pure_modules.is_empty())
            {
                errors.push(format!(
                    "{}: `pure = true` cannot set module lists",
                    pkg.name
                ));
            }
        }
    }

    let mut graph: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for pkg in &pkgs {
        let Some(&src) = roles.get(pkg.name.as_str()) else {
            continue;
        };
        let edges = graph.entry(pkg.name.as_str()).or_default();
        for dep in pkg.dependencies.iter().filter(|d| d.kind.is_none()) {
            let Some(&dst) = roles.get(dep.name.as_str()) else {
                continue;
            };
            edges.push(dep.name.as_str());
            let violation = match src {
                Role::Core if dst != Role::Core => {
                    Some("Role-DAG: core crate must only depend on core")
                }
                Role::Capability
                    if matches!(dst, Role::Testing | Role::Example | Role::Tooling) =>
                {
                    Some("Role-DAG: capability crate must not depend on testing/example/tooling")
                }
                Role::Testing if matches!(dst, Role::Example | Role::Tooling) => {
                    Some("Role-DAG: testing crate must not depend on example/tooling")
                }
                Role::Example if matches!(dst, Role::Tooling | Role::Example) => {
                    Some("Role-DAG: example must not depend on tooling/example")
                }
                _ => None,
            };
            if let Some(msg) = violation {
                errors.push(format!("{msg} (`{}` -> `{}`)", pkg.name, dep.name));
            }
        }
    }

    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    for &node in graph.keys() {
        if state.get(node).copied().unwrap_or(0) == 0
            && let Some(cycle) = find_cycle(node, &graph, &mut state)
        {
            errors.push(format!("DAG cycle involving `{cycle}`"));
            break;
        }
    }
    finish(errors)
}

fn find_cycle<'a>(
    node: &'a str,
    graph: &BTreeMap<&'a str, Vec<&'a str>>,
    state: &mut BTreeMap<&'a str, u8>,
) -> Option<&'a str> {
    state.insert(node, 1);
    for &next in graph.get(node).into_iter().flatten() {
        match state.get(next).copied().unwrap_or(0) {
            1 => return Some(next),
            0 => {
                if let Some(c) = find_cycle(next, graph, state) {
                    return Some(c);
                }
            }
            _ => {}
        }
    }
    state.insert(node, 2);
    None
}

pub fn verify_workspace_deps_centralized(
    root: &Path,
    metadata: &CargoMetadata,
) -> Result<(), String> {
    let mut errors = Vec::new();
    for pkg in workspace_packages(metadata) {
        let raw = fs::read_to_string(&pkg.manifest_path)
            .map_err(|e| format!("read {}: {e}", pkg.manifest_path.display()))?;
        let rel = pkg
            .manifest_path
            .strip_prefix(root)
            .unwrap_or(&pkg.manifest_path);
        let mut in_deps = false;
        for (idx, raw_line) in raw.lines().enumerate() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                let sec = line.trim_matches(|c| c == '[' || c == ']').trim();
                in_deps = matches!(
                    sec,
                    "dependencies" | "dev-dependencies" | "build-dependencies"
                ) || sec.ends_with(".dependencies")
                    || sec.ends_with(".dev-dependencies")
                    || sec.ends_with(".build-dependencies");
                continue;
            }
            if in_deps && let Some((lhs, rhs)) = line.split_once('=') {
                let rhs = rhs.trim();
                if rhs.starts_with('"') || rhs.contains("version =") || rhs.contains("version=") {
                    errors.push(format!(
                        "{}:{}: hardcoded version for `{}`",
                        rel.display(),
                        idx + 1,
                        lhs.trim()
                    ));
                }
            }
        }
    }
    finish(errors)
}

pub fn verify_readme_version(root: &Path) -> Result<(), String> {
    let root_toml = fs::read_to_string(root.join("Cargo.toml"))
        .map_err(|e| format!("read root Cargo.toml: {e}"))?;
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
        .ok_or("missing [workspace.package].version")?;
    let readme =
        fs::read_to_string(root.join("README.md")).map_err(|e| format!("read README.md: {e}"))?;
    let first = readme.lines().next().unwrap_or("");
    let expected = format!("(`{version}`)");
    if !first.contains(&expected) {
        return Err(format!(
            "README.md line 1 must contain `{expected}`, got `{first}`"
        ));
    }
    Ok(())
}

pub fn verify_markdown_links(root: &Path) -> Result<(), String> {
    let mut files = vec![root.join("README.md")];
    collect_files_with_ext(&root.join("docs"), "md", &mut files)?;
    let mut errors = Vec::new();
    for file in files {
        let content =
            fs::read_to_string(&file).map_err(|e| format!("read {}: {e}", file.display()))?;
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
                        .any(|p| target.starts_with(p))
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
    finish(errors)
}

pub fn verify_cargo_tree_isolation(root: &Path, metadata: &CargoMetadata) -> Result<(), String> {
    const STRICT: &[&str] = &["tokio", "hyper", "reqwest", "rustls", "sqlx", "getrandom"];
    let pkgs = workspace_packages(metadata);
    let pkg_names: BTreeSet<&str> = pkgs.iter().map(|p| p.name.as_str()).collect();

    if let Some(core_pkg) = pkgs.iter().find(|p| p.name == "svrkit-core") {
        check_tree_forbids(root, "svrkit-core", &["--no-default-features"], STRICT)?;
        if !core_pkg.features.contains_key("rt") {
            check_tree_forbids(root, "svrkit-core", &["--all-features"], STRICT)?;
        }
        if core_pkg
            .dependencies
            .iter()
            .any(|d| d.kind.is_none() && d.name == "getrandom")
        {
            return Err("SK-AR-02: svrkit-core must not directly depend on `getrandom`".to_owned());
        }
    }

    if pkg_names.contains("svrkit-http") {
        check_tree_forbids(root, "svrkit-http", &["--all-features"], STRICT)?;
    }

    for name in ["svrkit-config", "svrkit-runtime", "svrkit-authn"] {
        if pkg_names.contains(name) {
            check_tree_forbids(root, name, &["--no-default-features"], &["tokio"])?;
        }
    }

    for pkg in ["svrkit-pg", "svrkit-sqlite", "svrkit-db"] {
        if pkg_names.contains(pkg) {
            check_tree_forbids(
                root,
                pkg,
                &["--all-features"],
                &["axum", "svrkit-http", "svrkit-axum", "svrkit-web"],
            )?;
        }
    }
    log_out("  ok: cargo tree isolation verified");
    Ok(())
}

fn check_tree_forbids(
    root: &Path,
    pkg: &str,
    extra: &[&str],
    forbidden: &[&str],
) -> Result<(), String> {
    let mut args = owned(&["tree", "-e", "normal", "-p", pkg]);
    args.extend(owned(extra));
    args.extend(owned(&["--prefix", "none", "--format", "{p}"]));
    let output = run_cargo_output(root, &args, None)?;
    let found: BTreeSet<&str> = output
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter(|n| forbidden.contains(n))
        .collect();
    if found.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "SK-AR-02: `cargo tree -p {pkg} {}` pulled forbidden: {}",
            extra.join(" "),
            found.into_iter().collect::<Vec<_>>().join(", ")
        ))
    }
}

pub fn collect_files_with_ext(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if !dir.exists() {
        return Ok(());
    }
    let mut paths: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| format!("read_dir {}: {e}", dir.display()))?
        .map(|e| e.map(|de| de.path()).map_err(|e| format!("dir entry: {e}")))
        .collect::<Result<_, _>>()?;
    paths.sort();
    for path in paths {
        if path.is_dir() {
            collect_files_with_ext(&path, ext, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some(ext) {
            out.push(path);
        }
    }
    Ok(())
}

pub fn finish(errors: Vec<String>) -> Result<(), String> {
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("\n"))
    }
}
