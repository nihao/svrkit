//! Synchronous Argon2id password hashing and bounded PHC verification with caller-supplied salts.
//!
//! # Contract
//!
//! - Only Argon2id version `0x13` (`v=19`) PHC strings are produced and accepted.
//! - [`verify_password`] validates PHC syntax, algorithm, version, decoded salt length
//!   (`16..=48` bytes), output tag length (`16..=64` bytes), and [`VerifyBounds`] *before*
//!   running Argon2id, preventing excessive-cost parameter-inflation DoS attacks.
//! - **No password-length timing side-channel**: when `password` is empty or exceeds
//!   [`MAX_PASSWORD_BYTES`], [`verify_password`] still executes Argon2id against a fixed dummy
//!   input using the validated PHC parameters before unconditionally returning `Ok(false)`.
//! - Constant-time tag comparison is delegated to `argon2` (`subtle`), and both plaintext inputs
//!   and PHC outputs use [`SecretString`] (redacted `Debug`, zeroized on drop).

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

const DUMMY_VERIFY_INPUT: &[u8] = b"svrkit-authn-constant-time-dummy-password-input";

/// Validated resource bounds enforced on stored PHC parameters before running Argon2id verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyBounds {
    min_memory_kib: u32,
    max_memory_kib: u32,
    min_iterations: u32,
    max_iterations: u32,
    min_parallelism: u32,
    max_parallelism: u32,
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
    /// Validates and constructs [`VerifyBounds`].
    pub const fn new(
        min_memory_kib: u32,
        max_memory_kib: u32,
        min_iterations: u32,
        max_iterations: u32,
        min_parallelism: u32,
        max_parallelism: u32,
    ) -> Result<Self, PasswordError> {
        let candidate = Self {
            min_memory_kib,
            max_memory_kib,
            min_iterations,
            max_iterations,
            min_parallelism,
            max_parallelism,
        };
        if !candidate.is_valid() {
            return Err(PasswordError::ParamsOutOfBounds);
        }
        Ok(candidate)
    }

    /// Returns minimum accepted memory cost in KiB.
    #[must_use]
    pub const fn min_memory_kib(self) -> u32 {
        self.min_memory_kib
    }

    /// Returns maximum accepted memory cost in KiB.
    #[must_use]
    pub const fn max_memory_kib(self) -> u32 {
        self.max_memory_kib
    }

    /// Returns minimum accepted iteration count (`t_cost`).
    #[must_use]
    pub const fn min_iterations(self) -> u32 {
        self.min_iterations
    }

    /// Returns maximum accepted iteration count (`t_cost`).
    #[must_use]
    pub const fn max_iterations(self) -> u32 {
        self.max_iterations
    }

    /// Returns minimum accepted parallelism lanes (`p_cost`).
    #[must_use]
    pub const fn min_parallelism(self) -> u32 {
        self.min_parallelism
    }

    /// Returns maximum accepted parallelism lanes (`p_cost`).
    #[must_use]
    pub const fn max_parallelism(self) -> u32 {
        self.max_parallelism
    }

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
///
/// For empty or oversized passwords (`raw.is_empty() || raw.len() > MAX_PASSWORD_BYTES`), still
/// executes Argon2id against a fixed dummy input using the parsed PHC parameters and then
/// unconditionally returns `Ok(false)` so timing is indistinguishable from a wrong password.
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
    let out_of_range = raw.is_empty() || raw.len() > MAX_PASSWORD_BYTES;
    let verify_input = if out_of_range {
        DUMMY_VERIFY_INPUT
    } else {
        raw
    };

    match Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .verify_password(verify_input, &parsed)
    {
        Ok(()) => Ok(!out_of_range),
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
    fn hash_verify_bounds_dummy_fallback_and_redaction() -> Result<(), Box<dyn std::error::Error>> {
        let params = Params::new(64, 1, 1, Some(32))
            .map_err(|_| std::io::Error::other("valid test argon2 params"))?;
        let bounds = VerifyBounds::new(64, 256, 1, 4, 1, 2)?;
        assert_eq!(bounds.min_memory_kib(), 64);
        assert_eq!(bounds.max_memory_kib(), 256);
        assert_eq!(
            VerifyBounds::new(256, 64, 1, 4, 1, 2),
            Err(PasswordError::ParamsOutOfBounds)
        );

        let salt = salt_from_bytes(&[0x5Au8; 16])?;
        assert_eq!(
            salt_from_bytes(&[0x5Au8; MAX_RAW_SALT_BYTES])?
                .as_str()
                .len(),
            64
        );
        assert_eq!(
            salt_from_bytes(&[0u8; 15]).err(),
            Some(PasswordError::InvalidSalt)
        );
        assert_eq!(
            salt_from_bytes(&[0u8; 49]).err(),
            Some(PasswordError::InvalidSalt)
        );

        let pw = SecretString::from("correct-horse-battery-staple");
        let phc = hash_password(&pw, &salt, &params)?;
        assert!(verify_password(&pw, &phc, &bounds)?);
        assert!(!verify_password(
            &SecretString::from("wrong"),
            &phc,
            &bounds
        )?);
        assert!(!verify_password(&SecretString::from(""), &phc, &bounds)?);
        assert!(!verify_password(
            &SecretString::from("x".repeat(MAX_PASSWORD_BYTES + 1)),
            &phc,
            &bounds
        )?);

        // Even if the stored PHC happens to match `DUMMY_VERIFY_INPUT`, empty/oversized inputs
        // must STILL unconditionally return `Ok(false)`.
        let dummy_pw = SecretString::from(
            std::str::from_utf8(DUMMY_VERIFY_INPUT)
                .map_err(|_| std::io::Error::other("utf8 dummy"))?,
        );
        let dummy_phc = hash_password(&dummy_pw, &salt, &params)?;
        assert!(!verify_password(
            &SecretString::from(""),
            &dummy_phc,
            &bounds
        )?);
        assert!(!verify_password(
            &SecretString::from("x".repeat(MAX_PASSWORD_BYTES + 1)),
            &dummy_phc,
            &bounds
        )?);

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
        Ok(())
    }
}
