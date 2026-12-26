//! Pluggable LLM wire-protocol codec port ([`LlmWireCodec`]) separating pure request/response
//! encoding and SSE decoding from transport adapters.

pub use crate::protocol::{LlmWireCodec, PreparedProviderRequest, ProviderAuthScheme};
