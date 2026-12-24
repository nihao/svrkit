#![cfg(feature = "rustls-ring")]

use svrkit_host::telemetry::{
    RustlsProviderStatus, ensure_rustls_ring_provider, is_rustls_ring_provider_installed,
};

#[test]
fn ensure_rustls_ring_provider_is_explicit_and_idempotent() {
    // Library code must never install a process-global CryptoProvider implicitly.
    assert!(rustls::crypto::CryptoProvider::get_default().is_none());
    assert!(!is_rustls_ring_provider_installed());

    let first = ensure_rustls_ring_provider();
    assert_eq!(first, RustlsProviderStatus::InstalledRing);
    assert!(first.is_ring_active());
    assert!(is_rustls_ring_provider_installed());

    let second = ensure_rustls_ring_provider();
    assert_eq!(second, RustlsProviderStatus::AlreadyInstalledRing);
    assert!(second.is_ring_active());
    assert!(is_rustls_ring_provider_installed());
}
