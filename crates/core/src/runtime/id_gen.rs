//! Cryptographically secure OS-RNG UUIDv7 identifier generator ([`OsIdGenerator`]).
//!
//! Gated behind the `rt` feature and listed in `io_modules` so default `svrkit-core` remains
//! strictly free of ambient OS RNG access (`SK-AR-02`).

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher as _, Hasher as _};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use ring::rand::{SecureRandom as _, SystemRandom};
use secrecy::SecretBox;
use secrecy::zeroize::Zeroize as _;

use crate::crypto::hmac_sha256_slices;
use crate::{IdGenerator, Secret};

/// Error returned when the operating system cryptographic entropy source fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("OS cryptographic entropy source unavailable")]
pub struct OsRngError;

/// Cryptographically secure OS-RNG [`IdGenerator`] backed by `ring::rand::SystemRandom`.
///
/// Use [`OsIdGenerator::try_new`] at startup to verify OS entropy availability fail-closed.
/// Every instance retains a 256-bit OS-seeded secret key so even if a transient OS RNG call fails
/// during [`IdGenerator::next_random_bytes`], entropy is derived via a keyed HMAC-SHA256 PRF
/// (never a predictable unkeyed counter hash) while emitting an error log.
#[derive(Debug, Clone)]
pub struct OsIdGenerator {
    rng: SystemRandom,
    backup_key: Arc<Secret<[u8; 32]>>,
    backup_counter: Arc<AtomicU64>,
}

impl Default for OsIdGenerator {
    fn default() -> Self {
        Self::new()
    }
}

impl OsIdGenerator {
    /// Creates a new OS-entropy UUIDv7 identifier generator after pre-checking OS entropy
    /// availability and seeding its 256-bit backup PRF key.
    pub fn try_new() -> Result<Self, OsRngError> {
        let rng = SystemRandom::new();
        let mut fill_res = Ok(());
        let backup_key = SecretBox::init_with_mut(|seed: &mut [u8; 32]| {
            fill_res = rng.fill(seed).map_err(|_| OsRngError);
        });
        fill_res?;
        Ok(Self {
            rng,
            backup_key: Arc::new(Secret::from(backup_key)),
            backup_counter: Arc::new(AtomicU64::new(1)),
        })
    }

    /// Creates a new OS-entropy UUIDv7 identifier generator.
    ///
    /// Prefer [`Self::try_new`] when startup should fail closed on broken OS entropy sources.
    #[must_use]
    pub fn new() -> Self {
        match Self::try_new() {
            Ok(generator) => generator,
            Err(_) => {
                tracing::error!(
                    "OS cryptographic entropy pre-check failed during OsIdGenerator::new; seeding backup PRF from std RandomState"
                );
                let backup_key = SecretBox::init_with_mut(fill_fallback_seed);
                Self {
                    rng: SystemRandom::new(),
                    backup_key: Arc::new(Secret::from(backup_key)),
                    backup_counter: Arc::new(AtomicU64::new(1)),
                }
            }
        }
    }

    /// Fills `out` directly from the OS cryptographic RNG, returning [`OsRngError`] on failure.
    pub fn try_fill_bytes(&self, out: &mut [u8]) -> Result<(), OsRngError> {
        self.rng.fill(out).map_err(|_| OsRngError)
    }

    fn derive_backup_random_bytes(&self, out: &mut [u8; 10]) {
        let seq = self.backup_counter.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_u128, |d| d.as_nanos());
        let mac = hmac_sha256_slices(
            self.backup_key.expose(),
            &[
                b"svrkit-os-id-gen-v1",
                &seq.to_be_bytes(),
                &nanos.to_be_bytes(),
            ],
        );
        out.copy_from_slice(mac.get(..10).unwrap_or(&[0_u8; 10]));
    }
}

fn fill_fallback_seed(out: &mut [u8; 32]) {
    let start = Instant::now();
    let pid = std::process::id();
    let mut material = [0_u8; 32];
    let stack_addr = std::ptr::from_ref(&material) as usize;
    let out_addr = std::ptr::from_ref(out) as usize;
    for (idx, chunk) in material.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_usize(idx);
        hasher.write_u32(pid);
        hasher.write_usize(stack_addr);
        hasher.write_usize(out_addr);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_u128, |d| d.as_nanos());
        hasher.write_u128(nanos);
        hasher.write_u128(start.elapsed().as_nanos());
        *chunk = hasher.finish().to_be_bytes();
    }
    let mut digest = crate::crypto::sha256(&material);
    material.zeroize();
    *out = digest;
    digest.zeroize();
}

impl IdGenerator for OsIdGenerator {
    fn next_random_bytes(&self, out: &mut [u8; 10]) {
        if self.rng.fill(out).is_ok() || self.rng.fill(out).is_ok() {
            return;
        }
        tracing::error!(
            "OS cryptographic RNG failed while generating UUIDv7 entropy; deriving from keyed HMAC-SHA256 backup PRF"
        );
        self.derive_backup_random_bytes(out);
    }
}

#[cfg(test)]
mod tests {
    use crate::EpochMs;

    use super::*;

    #[test]
    fn os_id_generator_try_new_and_uuid_v7_generation_succeed() {
        let generator = OsIdGenerator::try_new().expect("OS entropy available");
        let now = EpochMs::from_millis(1_700_000_000_000);
        let a = generator.next_uuid_v7(now);
        let b = generator.next_uuid_v7(now);
        assert_eq!(a.get_version_num(), 7);
        assert_eq!(b.get_version_num(), 7);
        assert_ne!(a, b);

        let mut buf = [0_u8; 16];
        generator
            .try_fill_bytes(&mut buf)
            .expect("OS RNG fills bytes");
        assert_ne!(buf, [0_u8; 16]);
        assert!(
            !format!("{generator:?}").contains(&format!("{:?}", generator.backup_key.expose()))
        );
    }

    #[test]
    fn backup_prf_produces_distinct_non_zero_entropy() {
        let generator = OsIdGenerator::try_new().expect("OS entropy available");
        let mut a = [0_u8; 10];
        let mut b = [0_u8; 10];
        generator.derive_backup_random_bytes(&mut a);
        generator.derive_backup_random_bytes(&mut b);
        assert_ne!(a, [0_u8; 10]);
        assert_ne!(a, b);

        let mut s1 = [0_u8; 32];
        let mut s2 = [0_u8; 32];
        fill_fallback_seed(&mut s1);
        fill_fallback_seed(&mut s2);
        assert_ne!(s1, [0_u8; 32]);
        assert_ne!(s1, s2);
    }
}
