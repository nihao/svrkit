//! Pure, zero-I/O LLM wire-protocol abstraction ([`LlmWireCodec`]) and built-in provider codecs
//! ([`openai`], [`gemini`]).

pub mod gemini;
pub mod openai;
mod traits;

pub use gemini::GeminiCodec;
pub use openai::OpenAiChatCodec;
pub use traits::{LlmWireCodec, PreparedProviderRequest, ProviderAuthScheme};
