//! Async Argon2id password service offloading CPU/memory-intensive hashing and verification onto
//! a bounded [`svrkit_core::runtime::BlockingExecutor`].
//!
//! Gated behind `all(feature = "password", feature = "runtime")` so `svrkit-authn --features password`
//! remains 100% zero-Tokio.

use std::fmt;

use svrkit_core::runtime::{BlockingError, BlockingExecutor};
use svrkit_core::secret::SecretString;
use svrkit_core::{ApplicationError, CommitPhase, RetryClass, SafeDiagnosticError};
use thiserror::Error;

use crate::credential::password::{
    Params, PasswordError, VerifyBounds, hash_password, owasp_argon2id_params, salt_from_bytes,
    verify_password,
};

/// Error returned by [`PasswordService`].
#[derive(Debug, Error)]
pub enum PasswordServiceError {
    #[error(transparent)]
    Password(#[from] PasswordError),
    #[error("password blocking executor failed: {0}")]
    Blocking(#[from] BlockingError),
}

impl SafeDiagnosticError for PasswordServiceError {
    fn retry_class(&self, _phase: CommitPhase) -> RetryClass {
        match self {
            Self::Blocking(BlockingError::PoolBusy | BlockingError::AcquireTimeout { .. }) => {
                RetryClass::Transient
            }
            Self::Password(_) | Self::Blocking(_) => RetryClass::Permanent,
        }
    }
}

impl From<PasswordServiceError> for ApplicationError {
    fn from(err: PasswordServiceError) -> Self {
        match err {
            PasswordServiceError::Password(err) => Self::from(err),
            other @ PasswordServiceError::Blocking(
                BlockingError::PoolBusy | BlockingError::AcquireTimeout { .. },
            ) => Self::unavailable(
                "PASSWORD_SERVICE_BUSY",
                "Password verification capacity temporarily exhausted",
            )
            .with_diagnostic_source(other),
            other @ PasswordServiceError::Blocking(_) => Self::internal_with_diagnostic(other),
        }
    }
}

/// Bounded async Argon2id password hashing and verification service backed by
/// [`BlockingExecutor`].
#[derive(Clone)]
pub struct PasswordService {
    executor: BlockingExecutor,
    params: Params,
    verify_bounds: VerifyBounds,
}

impl fmt::Debug for PasswordService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordService")
            .field("verify_bounds", &self.verify_bounds)
            .finish_non_exhaustive()
    }
}

impl PasswordService {
    /// Creates a [`PasswordService`] with OWASP Argon2id baseline parameters and default
    /// [`VerifyBounds`].
    #[must_use]
    pub fn new(executor: BlockingExecutor) -> Self {
        Self {
            executor,
            params: owasp_argon2id_params(),
            verify_bounds: VerifyBounds::default(),
        }
    }

    /// Overrides the Argon2id [`Params`] used when hashing new passwords.
    #[must_use]
    pub const fn with_params(mut self, params: Params) -> Self {
        self.params = params;
        self
    }

    /// Overrides the [`VerifyBounds`] enforced when verifying stored PHC hashes.
    #[must_use]
    pub const fn with_verify_bounds(mut self, bounds: VerifyBounds) -> Self {
        self.verify_bounds = bounds;
        self
    }

    /// Hashes `password` using caller-supplied CSPRNG `salt_bytes` (`16..=48` bytes) on the
    /// bounded blocking executor.
    pub async fn hash_password(
        &self,
        password: SecretString,
        salt_bytes: Vec<u8>,
    ) -> Result<SecretString, PasswordServiceError> {
        let params = self.params.clone();
        self.executor
            .run(move |_ctx| {
                let salt = salt_from_bytes(&salt_bytes)?;
                hash_password(&password, &salt, &params)
            })
            .await?
            .map_err(PasswordServiceError::from)
    }

    /// Verifies `password` against a stored Argon2id PHC `phc_hash` within [`VerifyBounds`] on the
    /// bounded blocking executor.
    pub async fn verify_password(
        &self,
        password: SecretString,
        phc_hash: SecretString,
    ) -> Result<bool, PasswordServiceError> {
        let bounds = self.verify_bounds;
        self.executor
            .run(move |_ctx| verify_password(&password, &phc_hash, &bounds))
            .await?
            .map_err(PasswordServiceError::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn password_service_hashes_and_verifies_on_blocking_executor()
    -> Result<(), Box<dyn std::error::Error>> {
        let svc = PasswordService::new(BlockingExecutor::new(2));
        let salt = vec![0x42u8; 16];
        let hash = svc
            .hash_password(SecretString::from("correct-horse-battery"), salt)
            .await?;
        assert!(hash.expose_secret().starts_with("$argon2id$v=19$"));

        assert!(
            svc.verify_password(SecretString::from("correct-horse-battery"), hash.clone())
                .await?
        );
        assert!(
            !svc.verify_password(SecretString::from("wrong-password"), hash)
                .await?
        );
        Ok(())
    }
}
