//! Parameterized `cargo metadata` models supporting arbitrary `[package.metadata.<namespace>]`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::GateError;

/// Subset of `cargo metadata --no-deps --format-version 1` used by architecture gates.
#[derive(Debug, Clone, Deserialize)]
pub struct CargoMetadata {
    /// All packages reported by Cargo metadata.
    pub packages: Vec<Package>,
    /// Package IDs belonging to the current workspace.
    pub workspace_members: Vec<String>,
}

/// Single package entry from `cargo metadata`.
#[derive(Debug, Clone, Deserialize)]
pub struct Package {
    /// Unique package ID string.
    pub id: String,
    /// Package name.
    pub name: String,
    /// Absolute path to the package's `Cargo.toml`.
    pub manifest_path: PathBuf,
    /// Publish registry allowlist (`Some([])` means `publish = false`).
    #[serde(default)]
    pub publish: Option<Vec<String>>,
    /// Declared dependencies.
    pub dependencies: Vec<Dependency>,
    /// Raw `[package.metadata]` JSON table.
    #[serde(default)]
    pub metadata: Option<serde_json::Value>,
}

/// Dependency entry within a [`Package`].
#[derive(Debug, Clone, Deserialize)]
pub struct Dependency {
    /// Dependency package name.
    pub name: String,
    /// Dependency kind (`None` for normal, `Some("dev")`, or `Some("build")`).
    pub kind: Option<String>,
}

/// Role and purity metadata deserialized from `[package.metadata.<namespace>]`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct PackageRoleMetadata {
    /// Workspace architectural role (for example `core`, `capability`, `domain`, `tooling`).
    #[serde(default)]
    pub role: Option<String>,
    /// Whether the entire package is pure (`true`) or impure (`false`).
    #[serde(default)]
    pub pure: Option<bool>,
    /// Whether modules default to pure unless listed in [`Self::io_modules`].
    #[serde(default)]
    pub pure_default: Option<bool>,
    /// Module prefixes exempt from purity when [`Self::pure_default`] is `true`.
    #[serde(default)]
    pub io_modules: Vec<String>,
    /// Module prefixes enforced as pure when [`Self::pure_default`] is not `true`.
    #[serde(default)]
    pub pure_modules: Vec<String>,
}

impl CargoMetadata {
    /// Return all packages that are members of the current workspace.
    #[must_use]
    pub fn workspace_packages(&self) -> Vec<&Package> {
        let members: BTreeSet<&str> = self.workspace_members.iter().map(String::as_str).collect();
        self.packages
            .iter()
            .filter(|pkg| members.contains(pkg.id.as_str()))
            .collect()
    }
}

impl Package {
    /// Return `true` when the package explicitly declares `publish = false`.
    #[must_use]
    pub fn is_unpublishable(&self) -> bool {
        self.publish.as_ref().is_some_and(Vec::is_empty)
    }

    /// Deserialize `[package.metadata.<namespace>]` into [`PackageRoleMetadata`].
    pub fn role_metadata(&self, namespace: &str) -> Result<Option<PackageRoleMetadata>, GateError> {
        let Some(root_val) = self.metadata.as_ref() else {
            return Ok(None);
        };
        let Some(ns_val) = root_val.get(namespace) else {
            return Ok(None);
        };
        if ns_val.is_null() {
            return Ok(None);
        }
        serde_json::from_value(ns_val.clone())
            .map(Some)
            .map_err(|err| {
                GateError::parse(
                    format!("{}: [package.metadata.{namespace}]", self.name),
                    err,
                )
            })
    }
}

impl PackageRoleMetadata {
    /// Determine whether a source file (relative to `src/`) falls inside the package's pure boundary.
    #[must_use]
    pub fn is_module_pure(&self, rel_src: &Path) -> bool {
        if self.pure == Some(true) {
            return true;
        }
        let normalized = rel_src.to_string_lossy().replace('\\', "/");
        let stem = normalized.strip_suffix(".rs").unwrap_or(&normalized);
        let stem = stem.strip_suffix("/mod").unwrap_or(stem);
        let matches_rule = |rule: &String| stem == rule || stem.starts_with(&format!("{rule}/"));
        if self.pure_default == Some(true) {
            !self.io_modules.iter().any(matches_rule)
        } else {
            self.pure_modules.iter().any(matches_rule)
        }
    }
}
