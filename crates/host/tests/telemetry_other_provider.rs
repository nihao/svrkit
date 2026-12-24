#![cfg(feature = "rustls-ring")]

use std::sync::Arc;

use svrkit_host::telemetry::{
    RustlsProviderStatus, ensure_rustls_ring_provider, is_rustls_ring_provider_installed,
};

#[derive(Debug)]
struct CustomNonRingRandom;

impl rustls::crypto::SecureRandom for CustomNonRingRandom {
    fn fill(&self, _buf: &mut [u8]) -> Result<(), rustls::crypto::GetRandomFailed> {
        Err(rustls::crypto::GetRandomFailed)
    }
}

#[derive(Debug)]
struct CustomNonRingKeyProvider;

impl rustls::crypto::KeyProvider for CustomNonRingKeyProvider {
    fn load_private_key(
        &self,
        _key_der: rustls::pki_types::PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
        Err(rustls::Error::General("custom provider".to_owned()))
    }
}

#[test]
fn ensure_rustls_ring_provider_reports_already_installed_other_when_different_provider_exists() {
    assert!(rustls::crypto::CryptoProvider::get_default().is_none());

    #[expect(
        deprecated,
        reason = "base cipher suites borrowed only to construct a distinct non-Ring test CryptoProvider"
    )]
    let mut custom = rustls::crypto::ring::default_provider();
    custom.secure_random = &CustomNonRingRandom;
    custom.key_provider = &CustomNonRingKeyProvider;
    custom
        .install_default()
        .expect("install custom provider first");

    let first = ensure_rustls_ring_provider();
    assert_eq!(first, RustlsProviderStatus::AlreadyInstalledOther);
    assert!(!first.is_ring_active());
    assert!(!is_rustls_ring_provider_installed());

    let second = ensure_rustls_ring_provider();
    assert_eq!(second, RustlsProviderStatus::AlreadyInstalledOther);
    assert!(!second.is_ring_active());
}
