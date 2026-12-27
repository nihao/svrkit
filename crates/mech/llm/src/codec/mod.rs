//! Pure, zero-I/O LLM wire-protocol abstraction ([`LlmWireCodec`], [`LlmStreamDecoder`]) and
//! built-in provider codecs ([`openai`], [`openai_responses`], [`gemini`], [`anthropic`]).

pub mod anthropic;
pub mod gemini;
pub mod openai;
pub mod openai_responses;
mod traits;

pub use anthropic::{AnthropicCodec, AnthropicStreamDecoder};
pub use gemini::{GeminiCodec, GeminiStreamDecoder};
pub use openai::{OpenAiChatCodec, OpenAiChatStreamDecoder};
pub use openai_responses::{OpenAiResponsesCodec, OpenAiResponsesStreamDecoder};
pub use traits::{LlmStreamDecoder, LlmWireCodec, PreparedProviderRequest, ProviderAuthScheme};
