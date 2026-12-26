//! Synchronous Argon2id password hashing and bounded PHC verification with caller-supplied salts.
//!
//! # Contract
//!
//! - Only Argon2id version `0x13` (`v=19`) PHC strings are produced and accepted.
//! - [`verify_password`] validates PHC syntax, algorithm, version, decoded salt length
//!   (`16..=48` bytes), output tag length (`16..=64` bytes), and [`VerifyBounds`] *before*
//!   running Argon2id, preventing excessive-cost parameter-inflation DoS attacks.
//! - Constant-time tag comparison is delegated to `argon2` (`subtle`), and both plaintext inputs
//!   and PHC outputs use [`SecretString`] (redacted `Debug`, zeroized on drop).
//!
//! # Caller Responsibilities
//!
//! - **Blocking execution**: Argon2id is intentionally CPU- and memory-intensive. In async
//!   services, always invoke [`hash_password`] and [`verify_password`] on a dedicated blocking
//!   thread pool (such as `spawn_blocking`).
//! - **CSPRNG salts**: generate fresh per-password cryptographic random bytes (`16..=48` bytes)
//!   upstream and encode them via [`salt_from_bytes`].
//! - **Policy and abuse controls**: rehash-on-upgrade decisions, account lockout, rate limiting,
//!   and dummy-hash timing equalization for unknown accounts remain outside this pure module.

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Version};
use thiserror::Error;

pub use argon2::password_hash::SaltString;
pub use argon2::{Params, ParamsBuilder};
pub use svrkit_core::secret::{ExposeSecret, SecretString};

/// Minimum raw salt length in bytes (128 bits).
pub const MIN_RAW_SALT_BYTES: usize = 16;
/// Maximum raw salt length fitting within PHC `Salt::MAX_LENGTH` (64 Base64 chars = 48 raw bytes).
pub const MAX_RAW_SALT_BYTES: usize = 48;
/// Minimum accepted Argon2 output tag length in bytes.
pub const MIN_OUTPUT_BYTES: usize = 16;
/// Maximum accepted Argon2 output tag length in bytes.
pub const MAX_OUTPUT_BYTES: usize = 64;
/// Maximum accepted plaintext password byte length.
pub const MAX_PASSWORD_BYTES: usize = 1024;

/// Resource bounds enforced on stored PHC parameters before running Argon2id verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyBounds {
    pub min_memory_kib: u32,
    pub max_memory_kib: u32,
    pub min_iterations: u32,
    pub max_iterations: u32,
    pub min_parallelism: u32,
    pub max_parallelism: u32,
}

impl Default for VerifyBounds {
    fn default() -> Self {
        Self {
            min_memory_kib: 19_456,
            max_memory_kib: 256 * 1024,
            min_iterations: 2,
            max_iterations: 10,
            min_parallelism: 1,
            max_parallelism: 4,
        }
    }
}

impl VerifyBounds {
    const fn is_valid(self) -> bool {
        self.min_memory_kib >= Params::MIN_M_COST
            && self.min_memory_kib <= self.max_memory_kib
            && self.min_iterations >= Params::MIN_T_COST
            && self.min_iterations <= self.max_iterations
            && self.min_parallelism >= Params::MIN_P_COST
            && self.min_parallelism <= self.max_parallelism
    }

    const fn accepts(self, p: &Params) -> bool {
        p.m_cost() >= self.min_memory_kib
            && p.m_cost() <= self.max_memory_kib
            && p.t_cost() >= self.min_iterations
            && p.t_cost() <= self.max_iterations
            && p.p_cost() >= self.min_parallelism
            && p.p_cost() <= self.max_parallelism
    }
}

/// Non-sensitive error returned by synchronous password hashing and verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
pub enum PasswordError {
    #[error("password must not be empty")]
    EmptyPassword,
    #[error("password exceeds maximum allowed {max_bytes} bytes")]
    PasswordTooLong { max_bytes: usize },
    #[error("password salt must decode to 16..=48 raw bytes")]
    InvalidSalt,
    #[error("Argon2id parameters violate allowed resource or output bounds")]
    ParamsOutOfBounds,
    #[error("stored password hash is malformed")]
    InvalidHash,
    #[error("stored password hash must use argon2id")]
    UnsupportedAlgorithm,
    #[error("stored password hash must use Argon2 version 0x13")]
    UnsupportedVersion,
    #[error("password hashing failed")]
    HashFailed,
}

impl From<PasswordError> for svrkit_core::ApplicationError {
    fn from(err: PasswordError) -> Self {
        match err {
            PasswordError::EmptyPassword | PasswordError::PasswordTooLong { .. } => {
                Self::bad_request("INVALID_PASSWORD", "Invalid password")
                    .with_detail(err.to_string())
            }
            other => Self::internal_with_source(other),
        }
    }
}

/// OWASP baseline Argon2id `v=19` [`Params`] (`m = 19 MiB`, `t = 2`, `p = 1`, 32-byte tag).
#[must_use]
pub fn owasp_argon2id_params() -> Params {
    match Params::new(19_456, 2, 1, Some(32)) {
        Ok(params) => params,
        Err(_) => unreachable!("static OWASP Argon2id parameters are valid"),
    }
}

/// Encodes caller-supplied CSPRNG salt bytes (`16..=48` raw bytes) into an official [`SaltString`].
pub fn salt_from_bytes(bytes: &[u8]) -> Result<SaltString, PasswordError> {
    if !(MIN_RAW_SALT_BYTES..=MAX_RAW_SALT_BYTES).contains(&bytes.len()) {
        return Err(PasswordError::InvalidSalt);
    }
    SaltString::encode_b64(bytes).map_err(|_| PasswordError::InvalidSalt)
}

/// Synchronously hashes `password` using Argon2id `v=19` with caller-supplied `salt` and `params`.
pub fn hash_password(
    password: &SecretString,
    salt: &SaltString,
    params: &Params,
) -> Result<SecretString, PasswordError> {
    let raw = password.expose_secret().as_bytes();
    if raw.is_empty() {
        return Err(PasswordError::EmptyPassword);
    }
    if raw.len() > MAX_PASSWORD_BYTES {
        return Err(PasswordError::PasswordTooLong {
            max_bytes: MAX_PASSWORD_BYTES,
        });
    }
    validate_salt_bytes(salt.as_salt())?;
    let out_len = params.output_len().unwrap_or(Params::DEFAULT_OUTPUT_LEN);
    if !(MIN_OUTPUT_BYTES..=MAX_OUTPUT_BYTES).contains(&out_len) {
        return Err(PasswordError::ParamsOutOfBounds);
    }

    let encoded = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.clone())
        .hash_password(raw, salt)
        .map_err(|_| PasswordError::HashFailed)?
        .to_string();
    Ok(SecretString::from(encoded))
}

/// Validates PHC metadata (Argon2id `v=19`, salt/output lengths, and `bounds`) before delegating
/// digest verification to `argon2` (which compares tags in constant time via `subtle`).
pub fn verify_password(
    password: &SecretString,
    stored_phc: &SecretString,
    bounds: &VerifyBounds,
) -> Result<bool, PasswordError> {
    if !bounds.is_valid() {
        return Err(PasswordError::ParamsOutOfBounds);
    }
    let parsed =
        PasswordHash::new(stored_phc.expose_secret()).map_err(|_| PasswordError::InvalidHash)?;
    if Algorithm::try_from(parsed.algorithm) != Ok(Algorithm::Argon2id) {
        return Err(PasswordError::UnsupportedAlgorithm);
    }
    if parsed.version.and_then(|v| Version::try_from(v).ok()) != Some(Version::V0x13) {
        return Err(PasswordError::UnsupportedVersion);
    }
    validate_salt_bytes(parsed.salt.ok_or(PasswordError::InvalidHash)?)?;
    let hash = parsed.hash.ok_or(PasswordError::InvalidHash)?;
    if !(MIN_OUTPUT_BYTES..=MAX_OUTPUT_BYTES).contains(&hash.len()) {
        return Err(PasswordError::InvalidHash);
    }
    let params = Params::try_from(&parsed).map_err(|_| PasswordError::InvalidHash)?;
    if !bounds.accepts(&params) {
        return Err(PasswordError::ParamsOutOfBounds);
    }

    let raw = password.expose_secret().as_bytes();
    if raw.is_empty() || raw.len() > MAX_PASSWORD_BYTES {
        return Ok(false);
    }
    match Argon2::new(Algorithm::Argon2id, Version::V0x13, params).verify_password(raw, &parsed) {
        Ok(()) => Ok(true),
        Err(argon2::password_hash::Error::Password) => Ok(false),
        Err(_) => Err(PasswordError::InvalidHash),
    }
}

fn validate_salt_bytes(salt: argon2::password_hash::Salt<'_>) -> Result<(), PasswordError> {
    let mut buf = [0u8; MAX_RAW_SALT_BYTES];
    let decoded = salt
        .decode_b64(&mut buf)
        .map_err(|_| PasswordError::InvalidSalt)?;
    if !(MIN_RAW_SALT_BYTES..=MAX_RAW_SALT_BYTES).contains(&decoded.len()) {
        return Err(PasswordError::InvalidSalt);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_verify_bounds_salt_limits_and_redaction() {
        let params = Params::new(64, 1, 1, Some(32)).expect("params");
        let bounds = VerifyBounds {
            min_memory_kib: 64,
            max_memory_kib: 256,
            min_iterations: 1,
            max_iterations: 4,
            min_parallelism: 1,
            max_parallelism: 2,
        };
        let salt = salt_from_bytes(&[0x5Au8; 16]).expect("16-byte salt");
        assert_eq!(
            salt_from_bytes(&[0x5Au8; MAX_RAW_SALT_BYTES])
                .expect("48B")
                .as_str()
                .len(),
            64
        );
        assert_eq!(
            salt_from_bytes(&[0u8; 15]).unwrap_err(),
            PasswordError::InvalidSalt
        );
        assert_eq!(
            salt_from_bytes(&[0u8; 49]).unwrap_err(),
            PasswordError::InvalidSalt
        );

        let pw = SecretString::from("correct-horse-battery-staple");
        let phc = hash_password(&pw, &salt, &params).expect("hash");
        assert!(verify_password(&pw, &phc, &bounds).expect("ok"));
        assert!(!verify_password(&SecretString::from("wrong"), &phc, &bounds).expect("mismatch"));
        assert!(!verify_password(&SecretString::from(""), &phc, &bounds).expect("empty"));
        assert!(
            !format!("{pw:?}").contains("correct-horse")
                && !format!("{phc:?}").contains("$argon2id$")
        );

        for (raw, err) in [
            (
                "$argon2i$v=19$m=64,t=1,p=1$WlpZWlpZWlpZWlpZWlpZWg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                PasswordError::UnsupportedAlgorithm,
            ),
            (
                "$argon2id$v=16$m=64,t=1,p=1$WlpZWlpZWlpZWlpZWlpZWg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                PasswordError::UnsupportedVersion,
            ),
            (
                "$argon2id$v=19$m=64,t=1,p=1$c2hvcnQ$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                PasswordError::InvalidSalt,
            ),
            (
                "$argon2id$v=19$m=64,t=1,p=1$WlpZWlpZWlpZWlpZWlpZWg$AAAA",
                PasswordError::InvalidHash,
            ),
            (
                "$argon2id$v=19$m=9999999,t=99,p=1$WlpZWlpZWlpZWlpZWlpZWg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                PasswordError::ParamsOutOfBounds,
            ),
        ] {
            assert_eq!(
                verify_password(&pw, &SecretString::from(raw), &bounds),
                Err(err)
            );
        }
        assert_eq!(
            verify_password(&pw, &phc, &VerifyBounds::default()),
            Err(PasswordError::ParamsOutOfBounds)
        );
    }
}
