//! Same-origin in-process [`CookieJar`] supporting `Set-Cookie` persistence, RFC 6265 path and
//! optional host matching, `Max-Age` / `Expires` deterministic expiration, and cookie clearing.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::{HeaderMap, header};
use svrkit_core::EpochSecs;
use svrkit_web::protocol::HOST_COOKIE_PREFIX;

/// A single cookie stored inside a [`CookieJar`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredCookie {
    pub name: String,
    pub value: String,
    pub path: String,
    pub domain: Option<String>,
    pub secure: bool,
    pub http_only: bool,
    pub expires_at: Option<EpochSecs>,
}

impl StoredCookie {
    fn is_expired_at(&self, now: Option<EpochSecs>) -> bool {
        match (self.expires_at, now) {
            (Some(exp), Some(now)) => now >= exp,
            _ => false,
        }
    }

    fn matches_path(&self, request_path: &str) -> bool {
        let req_path = strip_query_and_fragment(request_path);
        if self.path == "/" {
            return true;
        }
        if req_path == self.path {
            return true;
        }
        if let Some(rest) = req_path.strip_prefix(self.path.as_str()) {
            self.path.ends_with('/') || rest.starts_with('/')
        } else {
            false
        }
    }
}

#[derive(Debug, Default)]
struct CookieJarInner {
    host: Option<String>,
    /// Keyed by `(name, path)` so cookies with distinct paths can coexist cleanly.
    cookies: BTreeMap<(String, String), StoredCookie>,
}

/// Thread-safe, cloneable in-process cookie jar for same-origin multi-request testing.
///
/// Cloning a [`CookieJar`] shares the same underlying cookie store.
#[derive(Debug, Clone, Default)]
pub struct CookieJar {
    inner: Arc<Mutex<CookieJarInner>>,
}

impl CookieJar {
    /// Creates an empty same-origin [`CookieJar`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty [`CookieJar`] scoped to `host` (e.g. `"app.example.com"`), enforcing
    /// RFC 6265 `Domain` attribute matching on incoming `Set-Cookie` headers.
    #[must_use]
    pub fn for_host(host: impl Into<String>) -> Self {
        let normalized = host.into().trim().to_ascii_lowercase();
        Self {
            inner: Arc::new(Mutex::new(CookieJarInner {
                host: (!normalized.is_empty()).then_some(normalized),
                cookies: BTreeMap::new(),
            })),
        }
    }

    /// Inserts or replaces a cookie with `Path=/`.
    pub fn set(&self, name: impl Into<String>, value: impl Into<String>) {
        self.set_with_path(name, value, "/");
    }

    /// Inserts or replaces a cookie scoped to `path`.
    pub fn set_with_path(
        &self,
        name: impl Into<String>,
        value: impl Into<String>,
        path: impl Into<String>,
    ) {
        let name = name.into();
        let value = value.into();
        let path = normalize_cookie_path(&path.into());
        if name.is_empty() {
            return;
        }
        let mut guard = self.lock_inner();
        guard.cookies.insert(
            (name.clone(), path.clone()),
            StoredCookie {
                name,
                value,
                path,
                domain: None,
                secure: false,
                http_only: false,
                expires_at: None,
            },
        );
    }

    /// Removes all stored cookies matching `name`.
    pub fn remove(&self, name: &str) {
        let mut guard = self.lock_inner();
        guard.cookies.retain(|(k, _), _| k != name);
    }

    /// Clears all cookies from the jar.
    pub fn clear(&self) {
        let mut guard = self.lock_inner();
        guard.cookies.clear();
    }

    /// Returns the stored value for `name` (ignoring expiration timestamps).
    #[must_use]
    pub fn get(&self, name: &str) -> Option<String> {
        self.get_opt_at(name, None)
    }

    /// Returns the stored value for `name` if present and not expired at `now`.
    #[must_use]
    pub fn get_at(&self, name: &str, now: EpochSecs) -> Option<String> {
        self.get_opt_at(name, Some(now))
    }

    /// Returns all non-expired stored cookies (or all stored cookies if `now` is `None`).
    #[must_use]
    pub fn snapshot(&self, now: Option<EpochSecs>) -> Vec<StoredCookie> {
        let guard = self.lock_inner();
        guard
            .cookies
            .values()
            .filter(|c| !c.is_expired_at(now))
            .cloned()
            .collect()
    }

    /// Returns the number of currently stored cookies.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock_inner().cookies.len()
    }

    /// Returns `true` when no cookies are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lock_inner().cookies.is_empty()
    }

    /// Parses and stores all `Set-Cookie` headers from `headers` without a reference clock.
    pub fn store_from_headers(&self, headers: &HeaderMap) {
        self.store_from_headers_opt(headers, None);
    }

    /// Parses and stores all `Set-Cookie` headers from `headers`, computing `Max-Age` expiration
    /// and checking `Expires` against `now`.
    pub fn store_from_headers_at(&self, headers: &HeaderMap, now: EpochSecs) {
        self.store_from_headers_opt(headers, Some(now));
    }

    /// Builds a `Cookie` request header value for `uri` from stored cookies.
    #[must_use]
    pub fn cookie_header_for(&self, uri: &str) -> Option<String> {
        self.cookie_header_for_opt(uri, None)
    }

    /// Builds a `Cookie` request header value for `uri`, pruning cookies expired at `now`.
    #[must_use]
    pub fn cookie_header_for_at(&self, uri: &str, now: EpochSecs) -> Option<String> {
        self.cookie_header_for_opt(uri, Some(now))
    }

    /// Returns matching `(name, value)` pairs for `uri`, ordered by longest path first then name.
    pub(crate) fn matching_pairs(
        &self,
        uri: &str,
        now: Option<EpochSecs>,
    ) -> Vec<(String, String)> {
        let mut guard = self.lock_inner();
        if let Some(now) = now {
            guard.cookies.retain(|_, c| !c.is_expired_at(Some(now)));
        }
        let mut matched: Vec<&StoredCookie> = guard
            .cookies
            .values()
            .filter(|c| c.matches_path(uri))
            .collect();
        // RFC 6265 §5.4: more specific paths precede shorter paths.
        matched.sort_by(|a, b| {
            b.path
                .len()
                .cmp(&a.path.len())
                .then_with(|| a.name.cmp(&b.name))
        });
        matched
            .into_iter()
            .map(|c| (c.name.clone(), c.value.clone()))
            .collect()
    }

    fn get_opt_at(&self, name: &str, now: Option<EpochSecs>) -> Option<String> {
        let mut guard = self.lock_inner();
        if let Some(now) = now {
            guard.cookies.retain(|_, c| !c.is_expired_at(Some(now)));
        }
        guard
            .cookies
            .values()
            .filter(|c| c.name == name)
            .max_by_key(|c| c.path.len())
            .map(|c| c.value.clone())
    }

    fn cookie_header_for_opt(&self, uri: &str, now: Option<EpochSecs>) -> Option<String> {
        let pairs = self.matching_pairs(uri, now);
        if pairs.is_empty() {
            return None;
        }
        let mut out = String::new();
        for (idx, (k, v)) in pairs.into_iter().enumerate() {
            if idx > 0 {
                out.push_str("; ");
            }
            out.push_str(&k);
            out.push('=');
            out.push_str(&v);
        }
        Some(out)
    }

    fn store_from_headers_opt(&self, headers: &HeaderMap, now: Option<EpochSecs>) {
        if !headers.contains_key(header::SET_COOKIE) {
            return;
        }
        let mut guard = self.lock_inner();
        let jar_host = guard.host.clone();
        for val in headers.get_all(header::SET_COOKIE) {
            let Ok(raw) = val.to_str() else {
                continue;
            };
            let Some(parsed) = parse_set_cookie(raw, now) else {
                continue;
            };
            if let Some(ref host) = jar_host
                && !domain_matches_host(parsed.domain.as_deref(), host)
            {
                continue;
            }
            // RFC 6265bis: `__Host-` cookies must set `Secure`, must not carry `Domain`, and must
            // use `Path=/`.
            if parsed.name.starts_with(HOST_COOKIE_PREFIX)
                && (!parsed.secure || parsed.domain.is_some() || parsed.path != "/")
            {
                continue;
            }
            let key = (parsed.name.clone(), parsed.path.clone());
            if parsed.delete {
                guard.cookies.remove(&key);
            } else {
                guard.cookies.insert(
                    key,
                    StoredCookie {
                        name: parsed.name,
                        value: parsed.value,
                        path: parsed.path,
                        domain: parsed.domain,
                        secure: parsed.secure,
                        http_only: parsed.http_only,
                        expires_at: parsed.expires_at,
                    },
                );
            }
        }
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, CookieJarInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

struct ParsedSetCookie {
    name: String,
    value: String,
    path: String,
    domain: Option<String>,
    secure: bool,
    http_only: bool,
    expires_at: Option<EpochSecs>,
    delete: bool,
}

fn parse_set_cookie(raw: &str, now: Option<EpochSecs>) -> Option<ParsedSetCookie> {
    let mut parts = raw.split(';');
    let first = parts.next()?.trim();
    let (raw_name, raw_value) = first.split_once('=')?;
    let name = raw_name.trim();
    if name.is_empty() {
        return None;
    }
    let value = raw_value.trim().to_owned();

    let mut path = "/".to_owned();
    let mut domain: Option<String> = None;
    let mut secure = false;
    let mut http_only = false;
    let mut max_age: Option<i64> = None;
    let mut expires_epoch: Option<EpochSecs> = None;

    for attr in parts {
        let trimmed = attr.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("path") {
                path = normalize_cookie_path(val);
            } else if key.eq_ignore_ascii_case("domain") {
                let dom = val.trim_start_matches('.').to_ascii_lowercase();
                if !dom.is_empty() {
                    domain = Some(dom);
                }
            } else if key.eq_ignore_ascii_case("max-age") {
                if let Ok(secs) = val.parse::<i64>() {
                    max_age = Some(secs);
                }
            } else if key.eq_ignore_ascii_case("expires")
                && let Some(ts) = parse_http_date_epoch_secs(val)
            {
                expires_epoch = Some(ts);
            }
        } else if trimmed.eq_ignore_ascii_case("secure") {
            secure = true;
        } else if trimmed.eq_ignore_ascii_case("httponly") {
            http_only = true;
        }
    }

    // Per RFC 6265 §5.3, Max-Age takes precedence over Expires.
    let (expires_at, delete) = if let Some(ma) = max_age {
        if ma <= 0 {
            (None, true)
        } else {
            (now.map(|n| n.saturating_add_secs(ma)), false)
        }
    } else if let Some(exp) = expires_epoch {
        let expired = match now {
            Some(now) => exp <= now,
            None => exp <= EpochSecs::ZERO,
        };
        (Some(exp), expired)
    } else {
        (None, false)
    };

    Some(ParsedSetCookie {
        name: name.to_owned(),
        value,
        path,
        domain,
        secure,
        http_only,
        expires_at,
        delete,
    })
}

fn normalize_cookie_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.starts_with('/') {
        "/".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn strip_query_and_fragment(uri: &str) -> &str {
    let without_scheme = if let Some(idx) = uri.find("://") {
        let after = uri.get(idx + 3..).unwrap_or("");
        after
            .find('/')
            .and_then(|slash| after.get(slash..))
            .unwrap_or("/")
    } else {
        uri
    };
    let end = without_scheme
        .find(['?', '#'])
        .unwrap_or(without_scheme.len());
    let path = without_scheme.get(..end).unwrap_or("");
    if path.is_empty() { "/" } else { path }
}

fn domain_matches_host(cookie_domain: Option<&str>, host: &str) -> bool {
    let Some(domain) = cookie_domain else {
        return true;
    };
    if host == domain {
        return true;
    }
    host.strip_suffix(domain)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

/// Parses an RFC 9110 / RFC 850 / asctime HTTP-date using `httpdate` into [`EpochSecs`].
fn parse_http_date_epoch_secs(raw: &str) -> Option<EpochSecs> {
    let parsed: SystemTime = httpdate::parse_http_date(raw.trim()).ok()?;
    system_time_to_epoch_secs(parsed)
}

fn system_time_to_epoch_secs(time: SystemTime) -> Option<EpochSecs> {
    match time.duration_since(UNIX_EPOCH) {
        Ok(dur) => i64::try_from(dur.as_secs()).ok().map(EpochSecs::from_secs),
        Err(err) => {
            let secs = i64::try_from(err.duration().as_secs()).ok()?;
            secs.checked_neg().map(EpochSecs::from_secs)
        }
    }
}
