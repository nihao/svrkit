//! Pure SQLite URI parsing and validation preserving valid query parameters (`mode`, `cache`,
//! `vfs`) while rejecting dangerous or contradictory flags (`mode=ro`, `immutable=1`, `nolock=1`,
//! or `mode=memory&cache=private`).

use std::fmt;

/// Parsed SQLite URI `mode` parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqliteUriMode {
    Rw,
    Rwc,
    Memory,
}

impl SqliteUriMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rw => "rw",
            Self::Rwc => "rwc",
            Self::Memory => "memory",
        }
    }
}

/// Parsed SQLite URI `cache` parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqliteUriCache {
    Shared,
    Private,
}

impl SqliteUriCache {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Shared => "shared",
            Self::Private => "private",
        }
    }
}

/// Validation errors returned when parsing a SQLite connection URI.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SqliteUriError {
    #[error("SQLite database URL must not be empty")]
    Empty,
    #[error("SQLite database URL contains disallowed control characters or NUL bytes")]
    ControlCharacters,
    #[error("SQLite URI parameter `{key}={value}` is disallowed or contradictory: {reason}")]
    DisallowedParameter {
        key: String,
        value: String,
        reason: &'static str,
    },
    #[error("unknown or unsupported SQLite URI query parameter `{key}`")]
    UnknownParameter { key: String },
    #[error("malformed SQLite URI query segment `{segment}`")]
    MalformedQuery { segment: String },
}

/// Validated representation of a SQLite database URL with all valid URI query parameters
/// preserved for `sqlx::sqlite::SqliteConnectOptions`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSqliteUri {
    target: String,
    anonymous_in_memory: bool,
    in_memory: bool,
    mode: Option<SqliteUriMode>,
    cache: Option<SqliteUriCache>,
    vfs: Option<String>,
}

impl ParsedSqliteUri {
    /// Parses and validates a SQLite database URL without stripping `?` query parameters.
    ///
    /// Supported forms:
    /// - `:memory:`, `sqlite::memory:`, `sqlite://:memory:`
    /// - `file:<name>?mode=memory&cache=shared` (and `sqlite:file:...`)
    /// - `file:/path/to/db.sqlite?mode=rwc&cache=shared`
    /// - `sqlite:///path/to/db.sqlite?mode=rwc&cache=shared&vfs=unix`
    /// - `sqlite:/path/to/db.sqlite?...`
    /// - `/path/to/db.sqlite`
    pub fn parse(raw: &str) -> Result<Self, SqliteUriError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(SqliteUriError::Empty);
        }
        if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(SqliteUriError::ControlCharacters);
        }

        let without_scheme = trimmed
            .strip_prefix("sqlite://")
            .or_else(|| trimmed.strip_prefix("sqlite:"))
            .unwrap_or(trimmed);

        let (base_raw, query_raw) = match without_scheme.split_once('?') {
            Some((base, query)) => (base, Some(query)),
            None => (without_scheme, None),
        };

        let mut mode: Option<SqliteUriMode> = None;
        let mut cache: Option<SqliteUriCache> = None;
        let mut vfs: Option<String> = None;

        if let Some(query) = query_raw {
            for pair in query.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let Some((key, value)) = pair.split_once('=') else {
                    return Err(SqliteUriError::MalformedQuery {
                        segment: pair.to_owned(),
                    });
                };
                if key.is_empty() || value.is_empty() || value.contains(';') {
                    return Err(SqliteUriError::MalformedQuery {
                        segment: pair.to_owned(),
                    });
                }
                match key {
                    "mode" => match value {
                        "rw" => mode = Some(SqliteUriMode::Rw),
                        "rwc" => mode = Some(SqliteUriMode::Rwc),
                        "memory" => mode = Some(SqliteUriMode::Memory),
                        "ro" => {
                            return Err(SqliteUriError::DisallowedParameter {
                                key: key.to_owned(),
                                value: value.to_owned(),
                                reason: "read-only mode contradicts 1-writer + N-reader pool",
                            });
                        }
                        _ => {
                            return Err(SqliteUriError::DisallowedParameter {
                                key: key.to_owned(),
                                value: value.to_owned(),
                                reason: "unsupported SQLite mode value",
                            });
                        }
                    },
                    "cache" => match value {
                        "shared" => cache = Some(SqliteUriCache::Shared),
                        "private" => cache = Some(SqliteUriCache::Private),
                        _ => {
                            return Err(SqliteUriError::DisallowedParameter {
                                key: key.to_owned(),
                                value: value.to_owned(),
                                reason: "cache must be `shared` or `private`",
                            });
                        }
                    },
                    "immutable" => match value {
                        "0" | "false" => {}
                        "1" | "true" => {
                            return Err(SqliteUriError::DisallowedParameter {
                                key: key.to_owned(),
                                value: value.to_owned(),
                                reason: "immutable=true contradicts read-write pool",
                            });
                        }
                        _ => {
                            return Err(SqliteUriError::DisallowedParameter {
                                key: key.to_owned(),
                                value: value.to_owned(),
                                reason: "invalid boolean for immutable",
                            });
                        }
                    },
                    "vfs" => {
                        if !value
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                        {
                            return Err(SqliteUriError::DisallowedParameter {
                                key: key.to_owned(),
                                value: value.to_owned(),
                                reason: "vfs name contains disallowed characters",
                            });
                        }
                        vfs = Some(value.to_owned());
                    }
                    "nolock" | "psow" => {
                        return Err(SqliteUriError::DisallowedParameter {
                            key: key.to_owned(),
                            value: value.to_owned(),
                            reason: "unsafe locking/durability override is forbidden",
                        });
                    }
                    _ => {
                        return Err(SqliteUriError::UnknownParameter {
                            key: key.to_owned(),
                        });
                    }
                }
            }
        }

        let is_bare_memory = base_raw == ":memory:"
            || base_raw == "file::memory:"
            || (base_raw.is_empty() && mode == Some(SqliteUriMode::Memory));
        let is_memory = is_bare_memory || mode == Some(SqliteUriMode::Memory);

        if is_memory && cache == Some(SqliteUriCache::Private) {
            return Err(SqliteUriError::DisallowedParameter {
                key: "cache".to_owned(),
                value: "private".to_owned(),
                reason: "in-memory 1-writer + N-reader pool requires shared cache",
            });
        }

        if !is_memory && base_raw.is_empty() {
            return Err(SqliteUriError::Empty);
        }

        // Normalize non-memory `file:/path` -> `/path` so sqlx builds clean paths both with and
        // without `vfs`, while keeping named in-memory `file:<name>` intact.
        let target = if is_bare_memory {
            ":memory:".to_owned()
        } else if is_memory {
            if base_raw.starts_with("file:") {
                base_raw.to_owned()
            } else {
                format!("file:{base_raw}")
            }
        } else if let Some(stripped) = base_raw.strip_prefix("file:") {
            if stripped.is_empty() {
                return Err(SqliteUriError::Empty);
            }
            stripped.to_owned()
        } else {
            base_raw.to_owned()
        };

        Ok(Self {
            target,
            anonymous_in_memory: is_bare_memory,
            in_memory: is_memory,
            mode,
            cache,
            vfs,
        })
    }

    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }

    #[must_use]
    pub const fn is_in_memory(&self) -> bool {
        self.in_memory
    }

    #[must_use]
    pub const fn is_anonymous_in_memory(&self) -> bool {
        self.anonymous_in_memory
    }

    #[must_use]
    pub const fn mode(&self) -> Option<SqliteUriMode> {
        self.mode
    }

    #[must_use]
    pub const fn cache(&self) -> Option<SqliteUriCache> {
        self.cache
    }

    #[must_use]
    pub fn vfs(&self) -> Option<&str> {
        self.vfs.as_deref()
    }

    /// Returns whether the writer pool should create a missing file (`true` unless user
    /// explicitly pinned `mode=rw`).
    #[must_use]
    pub const fn writer_create_if_missing(&self) -> bool {
        !matches!(self.mode, Some(SqliteUriMode::Rw))
    }

    /// Formats the canonical SQLite URI string to pass to `SqliteConnectOptions::from_str`,
    /// replacing anonymous `:memory:` with `isolated_memory_name` (`file:<name>?mode=memory&cache=shared`)
    /// so dedicated writer and reader pools share the exact same isolated in-memory database.
    #[must_use]
    pub fn render_for_sqlx(&self, isolated_memory_name: Option<&str>) -> String {
        let mut params: Vec<String> = Vec::with_capacity(3);
        let base = if self.anonymous_in_memory {
            if let Some(name) = isolated_memory_name {
                format!("file:{name}")
            } else {
                ":memory:".to_owned()
            }
        } else {
            self.target.clone()
        };

        if self.in_memory {
            params.push("mode=memory".to_owned());
            params.push("cache=shared".to_owned());
        } else {
            if let Some(mode) = self.mode {
                params.push(format!("mode={}", mode.as_str()));
            }
            if let Some(cache) = self.cache {
                params.push(format!("cache={}", cache.as_str()));
            }
        }
        if let Some(vfs) = &self.vfs {
            params.push(format!("vfs={vfs}"));
        }

        if params.is_empty() {
            format!("sqlite:{base}")
        } else {
            format!("sqlite:{base}?{}", params.join("&"))
        }
    }
}

impl fmt::Display for ParsedSqliteUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render_for_sqlx(None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uri_parser_preserves_valid_query_params_and_rejects_contradictory_ones()
    -> Result<(), Box<dyn std::error::Error>> {
        let u1 = ParsedSqliteUri::parse("file:/tmp/app.sqlite?mode=rwc&cache=shared")?;
        assert!(!u1.is_in_memory());
        assert_eq!(u1.target(), "/tmp/app.sqlite");
        assert_eq!(u1.mode(), Some(SqliteUriMode::Rwc));
        assert_eq!(u1.cache(), Some(SqliteUriCache::Shared));
        assert!(u1.writer_create_if_missing());
        assert_eq!(
            u1.render_for_sqlx(None),
            "sqlite:/tmp/app.sqlite?mode=rwc&cache=shared"
        );

        let u2 = ParsedSqliteUri::parse("sqlite:///tmp/existing.db?mode=rw&vfs=unix")?;
        assert_eq!(u2.mode(), Some(SqliteUriMode::Rw));
        assert_eq!(u2.vfs(), Some("unix"));
        assert!(!u2.writer_create_if_missing());
        assert_eq!(
            u2.render_for_sqlx(None),
            "sqlite:/tmp/existing.db?mode=rw&vfs=unix"
        );

        let mem = ParsedSqliteUri::parse(":memory:")?;
        assert!(mem.is_in_memory());
        assert!(mem.is_anonymous_in_memory());
        assert_eq!(
            mem.render_for_sqlx(Some("svrkit_mem_123")),
            "sqlite:file:svrkit_mem_123?mode=memory&cache=shared"
        );

        let named_mem = ParsedSqliteUri::parse("file:custom_mem?mode=memory&cache=shared")?;
        assert!(named_mem.is_in_memory());
        assert!(!named_mem.is_anonymous_in_memory());
        assert_eq!(
            named_mem.render_for_sqlx(Some("ignored")),
            "sqlite:file:custom_mem?mode=memory&cache=shared"
        );

        // Dangerous or contradictory params rejected.
        assert!(ParsedSqliteUri::parse("").is_err());
        assert!(ParsedSqliteUri::parse("file:/tmp/a.db?mode=ro").is_err());
        assert!(ParsedSqliteUri::parse("file:/tmp/a.db?immutable=1").is_err());
        assert!(ParsedSqliteUri::parse("file:/tmp/a.db?nolock=1").is_err());
        assert!(ParsedSqliteUri::parse("file:x?mode=memory&cache=private").is_err());
        assert!(ParsedSqliteUri::parse("file:/tmp/a.db?unknown=1").is_err());
        assert!(ParsedSqliteUri::parse("file:/tmp/a.db?mode=rwc;DROP").is_err());
        Ok(())
    }
}
