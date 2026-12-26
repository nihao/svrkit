//! Explicit, idempotent process-global `rustls` Ring `CryptoProvider` initialization helpers.
//!
//! Per `svrkit` architecture rules, library code **never** installs a global
//! `rustls::crypto::CryptoProvider` implicitly. Application composition roots (`fn main`) invoke
//! [`ensure_rustls_ring_provider`] explicitly when desired.

/// Outcome returned by [`ensure_rustls_ring_provider`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustlsProviderStatus {
    /// This call installed the `rustls` Ring default `CryptoProvider`.
    InstalledRing,
    /// The `rustls` Ring default `CryptoProvider` was already installed.
    AlreadyInstalledRing,
    /// A different `rustls::crypto::CryptoProvider` was already installed and was left untouched;
    /// Ring was **not** installed.
    AlreadyInstalledOther,
}

impl RustlsProviderStatus {
    /// Returns `true` iff the active process-default provider is the `rustls` Ring default
    /// provider.
    #[must_use]
    pub const fn is_ring_active(self) -> bool {
        matches!(self, Self::InstalledRing | Self::AlreadyInstalledRing)
    }
}

fn ring_default_provider() -> rustls::crypto::CryptoProvider {
    #[expect(
        deprecated,
        reason = "ring provider is explicitly selected for portable cmake-free TLS when requested by the application root"
    )]
    rustls::crypto::ring::default_provider()
}

fn is_ring_default_provider(installed: &rustls::crypto::CryptoProvider) -> bool {
    let expected = ring_default_provider();
    installed.cipher_suites == expected.cipher_suites
        && installed.kx_groups.len() == expected.kx_groups.len()
        && installed
            .kx_groups
            .iter()
            .map(|group| group.name())
            .eq(expected.kx_groups.iter().map(|group| group.name()))
        && format!("{:?}", installed.secure_random) == format!("{:?}", expected.secure_random)
        && format!("{:?}", installed.key_provider) == format!("{:?}", expected.key_provider)
        && format!("{installed:?}") == format!("{expected:?}")
}

/// Returns `true` iff the currently installed process-default [`rustls::crypto::CryptoProvider`]
/// matches `rustls::crypto::ring::default_provider()`.
#[must_use]
pub fn is_rustls_ring_provider_installed() -> bool {
    rustls::crypto::CryptoProvider::get_default()
        .is_some_and(|provider| is_ring_default_provider(provider))
}

/// Explicitly and idempotently installs the `rustls` Ring default `CryptoProvider` as the
/// process-global default.
///
/// - Intended to be called **only** by application binary composition roots (`fn main`).
/// - If no default provider is installed, installs Ring and returns
///   [`RustlsProviderStatus::InstalledRing`].
/// - If Ring is already installed, returns [`RustlsProviderStatus::AlreadyInstalledRing`].
/// - If a **different** provider is already installed, leaves it untouched and returns
///   [`RustlsProviderStatus::AlreadyInstalledOther`] rather than falsely claiming Ring was
///   installed.
#[must_use]
pub fn ensure_rustls_ring_provider() -> RustlsProviderStatus {
    if let Some(existing) = rustls::crypto::CryptoProvider::get_default() {
        return if is_ring_default_provider(existing) {
            RustlsProviderStatus::AlreadyInstalledRing
        } else {
            RustlsProviderStatus::AlreadyInstalledOther
        };
    }

    match ring_default_provider().install_default() {
        Ok(()) => RustlsProviderStatus::InstalledRing,
        Err(_) => match rustls::crypto::CryptoProvider::get_default() {
            Some(existing) if is_ring_default_provider(existing) => {
                RustlsProviderStatus::AlreadyInstalledRing
            }
            _ => RustlsProviderStatus::AlreadyInstalledOther,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_helper_and_provider_distinction_work() {
        assert!(RustlsProviderStatus::InstalledRing.is_ring_active());
        assert!(RustlsProviderStatus::AlreadyInstalledRing.is_ring_active());
        assert!(!RustlsProviderStatus::AlreadyInstalledOther.is_ring_active());

        #[derive(Debug)]
        struct DummyRandom;
        impl rustls::crypto::SecureRandom for DummyRandom {
            fn fill(&self, _buf: &mut [u8]) -> Result<(), rustls::crypto::GetRandomFailed> {
                Err(rustls::crypto::GetRandomFailed)
            }
        }

        let ring = ring_default_provider();
        assert!(is_ring_default_provider(&ring));

        let mut custom = ring;
        custom.secure_random = &DummyRandom;
        assert!(!is_ring_default_provider(&custom));
    }
}
