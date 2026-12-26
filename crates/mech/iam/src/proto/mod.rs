//! Zero-I/O pure IAM protocol definitions and deterministic decision engines.
//!
//! Everything under `proto` is synchronous, deterministic, and completely free of runtime, HTTP,
//! or storage dependencies.

pub mod credential;
pub mod principal;

#[cfg(feature = "access")]
pub mod access;
#[cfg(feature = "access")]
pub mod audit;
#[cfg(feature = "identity")]
pub mod identity;
