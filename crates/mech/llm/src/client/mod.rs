//! Provider-agnostic async [`LlmClient`] and incremental [`LlmEventStream`] backed by
//! [`svrkit_http_client::HttpClient`], pluggable [`LlmWireCodec`] / [`LlmStreamDecoder`],
//! dynamic [`TokenProvider`], split streaming timeouts, dual concurrency bulkheads, and bounded
//! pre-first-token transient retry.

mod config;
mod token;

use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use svrkit_core::SecretString;
use svrkit_http_client::{
    HttpBaseUrl, HttpClient, HttpClientConfig, RequestOptions, StreamResponse, TransportError,
    TransportFailureKind, is_transient_http_status,
};
use svrkit_runtime::MAX_TIMER_DURATION;
use svrkit_runtime::cancel::CancellationToken;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::chat::{
    ChatCompletionRequest, ChatCompletionResponse, LlmProvider, ProtocolError, StreamEvent,
};
use crate::codec::{
    AnthropicCodec, GeminiCodec, LlmStreamDecoder, LlmWireCodec, OpenAiChatCodec,
    OpenAiResponsesCodec, PreparedProviderRequest, ProviderAuthScheme,
};
use crate::port::{StaticBearerToken, TokenProvider, TokenProviderError};
use crate::sse::{SseDataDecoder, SseDataFrame};

pub use config::{
    DEFAULT_CHUNK_IDLE_TIMEOUT, DEFAULT_FIRST_BYTE_TIMEOUT, DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_MAX_STREAM_DURATION, DEFAULT_RETRY_INITIAL_BACKOFF, DEFAULT_RETRY_MAX_BACKOFF,
    DEFAULT_STREAM_MAX_IN_FLIGHT, DEFAULT_SYNC_MAX_IN_FLIGHT, DEFAULT_SYNC_TIMEOUT,
    LlmClientConfig, LlmConfigError, LlmRetryPolicy,
};
pub use token::DynamicTokenProvider;

/// Unified error type returned by [`LlmClient`] and [`LlmEventStream`].
///
/// Preserves explicit cancellation, timeout, size-limit, HTTP status, token-provider, and
/// configuration errors without leaking secrets, sensitive URLs, or raw upstream response bodies.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LlmError {
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    #[error(transparent)]
    TokenProvider(#[from] TokenProviderError),
    #[error(transparent)]
    Config(#[from] LlmConfigError),
}

impl From<LlmError> for svrkit_core::ApplicationError {
    fn from(err: LlmError) -> Self {
        match err {
            LlmError::Transport(err) => Self::from(err),
            LlmError::Protocol(err) => Self::from(err),
            LlmError::TokenProvider(err) => Self::from(err),
            LlmError::Config(err) => Self::internal_with_source(err),
        }
    }
}

impl LlmError {
    /// Returns `true` when the call was preempted by a [`CancellationToken`].
    #[must_use]
    pub const fn is_cancelled(&self) -> bool {
        matches!(
            self,
            Self::Transport(TransportError::Cancelled)
                | Self::TokenProvider(TokenProviderError::Cancelled)
        )
    }
}

fn builtin_codec(provider: LlmProvider) -> Result<Arc<dyn LlmWireCodec>, LlmError> {
    match provider {
        LlmProvider::OpenAiChat => Ok(Arc::new(OpenAiChatCodec::new())),
        LlmProvider::OpenAiResponses => Ok(Arc::new(OpenAiResponsesCodec::new())),
        LlmProvider::Gemini => Ok(Arc::new(GeminiCodec::ai_studio())),
        LlmProvider::VertexGemini => Ok(Arc::new(GeminiCodec::vertex_ai())),
        LlmProvider::Anthropic => Ok(Arc::new(AnthropicCodec::new())),
        LlmProvider::Custom => Err(LlmError::Protocol(ProtocolError::MissingField(
            "custom LlmWireCodec (use LlmClient::with_codec)",
        ))),
    }
}

async fn wait_for_cancel(cancel: Option<&CancellationToken>) {
    match cancel {
        Some(token) => token.cancelled().await,
        None => std::future::pending::<()>().await,
    }
}

async fn acquire_bulkhead_permit(
    bulkhead: &Arc<Semaphore>,
    cancel: Option<&CancellationToken>,
) -> Result<OwnedSemaphorePermit, LlmError> {
    if cancel.is_some_and(CancellationToken::is_cancelled) {
        return Err(LlmError::Transport(TransportError::Cancelled));
    }
    tokio::select! {
        biased;
        () = wait_for_cancel(cancel) => Err(LlmError::Transport(TransportError::Cancelled)),
        permit = Arc::clone(bulkhead).acquire_owned() => {
            permit.map_err(|_| LlmError::Transport(TransportError::Cancelled))
        }
    }
}

async fn sleep_backoff(
    delay: Duration,
    cancel: Option<&CancellationToken>,
) -> Result<(), LlmError> {
    if delay.is_zero() {
        return if cancel.is_some_and(CancellationToken::is_cancelled) {
            Err(LlmError::Transport(TransportError::Cancelled))
        } else {
            Ok(())
        };
    }
    tokio::select! {
        biased;
        () = wait_for_cancel(cancel) => Err(LlmError::Transport(TransportError::Cancelled)),
        () = tokio::time::sleep(delay) => Ok(()),
    }
}

fn is_retryable_transport_error(err: &TransportError) -> bool {
    match err {
        TransportError::HttpStatus { status } => is_transient_http_status(*status),
        TransportError::FirstByteTimeout { .. } | TransportError::ChunkIdleTimeout { .. } => true,
        TransportError::Transport { kind } => matches!(
            kind,
            TransportFailureKind::Connect
                | TransportFailureKind::Timeout
                | TransportFailureKind::Body
                | TransportFailureKind::Request
                | TransportFailureKind::Exchange
                | TransportFailureKind::Other
        ),
        TransportError::InvalidUrl(_)
        | TransportError::OutboundPolicyDenied { .. }
        | TransportError::TlsConfig
        | TransportError::InvalidRequest { .. }
        | TransportError::RequestSerialization
        | TransportError::Cancelled
        | TransportError::TotalWallTimeout { .. }
        | TransportError::ResponseTooLarge { .. }
        | TransportError::InvalidUtf8
        | TransportError::ResponseDeserialization => false,
    }
}

fn build_request_options(
    config: &LlmClientConfig,
    prepared: &PreparedProviderRequest,
    token: SecretString,
    cancel: Option<CancellationToken>,
    stream: bool,
) -> RequestOptions {
    let wall_timeout = if stream {
        config.max_stream_duration().unwrap_or(MAX_TIMER_DURATION)
    } else {
        config.sync_timeout()
    };

    let mut opts = RequestOptions::new()
        .with_first_byte_timeout(config.first_byte_timeout())
        .with_chunk_idle_timeout(config.chunk_idle_timeout())
        .with_total_wall_timeout(wall_timeout)
        .with_max_response_bytes(config.max_response_bytes());

    if let Some(cancel_token) = cancel {
        opts = opts.with_cancel_token(cancel_token);
    }
    if stream {
        opts = opts.with_header("accept", "text/event-stream");
    }
    for (k, v) in prepared.extra_headers() {
        opts = opts.with_header(k.clone(), v.clone());
    }
    for (k, v) in prepared.query_params() {
        opts = opts.with_query_param(k.clone(), v.clone());
    }

    match prepared.auth_scheme() {
        ProviderAuthScheme::Bearer => opts.with_bearer_token(token),
        ProviderAuthScheme::SecretHeader(name) => opts.with_secret_header(name, token),
    }
}

async fn fetch_token(
    provider: &Arc<dyn TokenProvider>,
    cancel: Option<&CancellationToken>,
) -> Result<SecretString, LlmError> {
    if cancel.is_some_and(CancellationToken::is_cancelled) {
        return Err(LlmError::Transport(TransportError::Cancelled));
    }
    tokio::select! {
        biased;
        () = wait_for_cancel(cancel) => Err(LlmError::Transport(TransportError::Cancelled)),
        res = provider.get_token() => res.map_err(LlmError::TokenProvider),
    }
}

/// Async multi-protocol LLM client powered by [`HttpClient`], any [`LlmWireCodec`], and any
/// [`TokenProvider`].
///
/// Built-in codecs cover OpenAI Chat Completions, OpenAI Responses, Google AI Studio Gemini,
/// Vertex AI Gemini, and Anthropic Claude Messages; additional providers can be plugged in via
/// [`Self::with_codec`] without modifying `svrkit-llm`.
#[derive(Clone)]
pub struct LlmClient {
    transport: HttpClient,
    codec: Arc<dyn LlmWireCodec>,
    base_url: HttpBaseUrl,
    endpoint_url: HttpBaseUrl,
    token_provider: Arc<dyn TokenProvider>,
    config: LlmClientConfig,
    sync_bulkhead: Arc<Semaphore>,
    stream_bulkhead: Arc<Semaphore>,
}

impl fmt::Debug for LlmClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LlmClient")
            .field("provider", &self.codec.provider_name())
            .field("base_url", &self.base_url)
            .field("endpoint_url", &self.endpoint_url)
            .field("token_provider", &self.token_provider)
            .field("config", &self.config)
            .field("transport", &self.transport)
            .finish()
    }
}

impl LlmClient {
    /// Constructs an [`LlmClient`] for a built-in [`LlmProvider`] targeting `base_url` with a
    /// static `api_key`, backed by a local `rustls` (`ring` + `webpki-roots`) [`HttpClient`] and
    /// streaming-safe [`LlmClientConfig::default`] budgets.
    pub fn new(
        provider: LlmProvider,
        base_url: impl AsRef<str>,
        api_key: SecretString,
    ) -> Result<Self, LlmError> {
        Self::with_config(
            provider,
            base_url,
            Arc::new(StaticBearerToken::new(api_key)),
            LlmClientConfig::default(),
        )
    }

    /// Constructs an [`LlmClient`] for a built-in [`LlmProvider`] with a custom [`TokenProvider`]
    /// (e.g. [`DynamicTokenProvider`]) and explicit [`LlmClientConfig`].
    pub fn with_config(
        provider: LlmProvider,
        base_url: impl AsRef<str>,
        token_provider: Arc<dyn TokenProvider>,
        config: LlmClientConfig,
    ) -> Result<Self, LlmError> {
        config.validate()?;
        let codec = builtin_codec(provider)?;
        let http_cfg = HttpClientConfig::default()
            .with_first_byte_timeout(config.first_byte_timeout())
            .with_chunk_idle_timeout(config.chunk_idle_timeout())
            .with_total_wall_timeout(config.max_stream_duration().unwrap_or(MAX_TIMER_DURATION))
            .with_max_response_bytes(config.max_response_bytes());
        let transport = HttpClient::new(http_cfg)?;
        Self::with_codec_and_provider(codec, base_url, token_provider, transport, config)
    }

    /// Constructs an [`LlmClient`] with a built-in [`LlmProvider`], static `api_key`, and custom
    /// [`HttpClient`] (such as `svrkit_testing::http_client_from_router` in tests).
    pub fn with_transport(
        provider: LlmProvider,
        base_url: impl AsRef<str>,
        api_key: SecretString,
        transport: HttpClient,
    ) -> Result<Self, LlmError> {
        let codec = builtin_codec(provider)?;
        Self::with_codec(codec, base_url, api_key, transport)
    }

    /// Constructs an [`LlmClient`] driven by an arbitrary [`LlmWireCodec`] implementation and a
    /// static `api_key`.
    pub fn with_codec(
        codec: Arc<dyn LlmWireCodec>,
        base_url: impl AsRef<str>,
        api_key: SecretString,
        transport: HttpClient,
    ) -> Result<Self, LlmError> {
        let http_cfg = transport.config();
        let config = LlmClientConfig::default()
            .with_first_byte_timeout(http_cfg.first_byte_timeout())
            .with_chunk_idle_timeout(http_cfg.chunk_idle_timeout())
            .with_sync_timeout(http_cfg.total_wall_timeout())
            .with_max_response_bytes(http_cfg.max_response_bytes());
        Self::with_codec_and_provider(
            codec,
            base_url,
            Arc::new(StaticBearerToken::new(api_key)),
            transport,
            config,
        )
    }

    /// Constructs an [`LlmClient`] with full control over codec, [`TokenProvider`], [`HttpClient`],
    /// and [`LlmClientConfig`].
    pub fn with_codec_and_provider(
        codec: Arc<dyn LlmWireCodec>,
        base_url: impl AsRef<str>,
        token_provider: Arc<dyn TokenProvider>,
        transport: HttpClient,
        config: LlmClientConfig,
    ) -> Result<Self, LlmError> {
        config.validate()?;
        let clean_base =
            HttpBaseUrl::parse(base_url.as_ref().trim()).map_err(ProtocolError::from)?;
        let endpoint_url = codec.resolve_client_endpoint(&clean_base)?;
        let sync_bulkhead = Arc::new(Semaphore::new(config.sync_max_in_flight()));
        let stream_bulkhead = Arc::new(Semaphore::new(config.stream_max_in_flight()));
        Ok(Self {
            transport,
            codec,
            base_url: clean_base,
            endpoint_url,
            token_provider,
            config,
            sync_bulkhead,
            stream_bulkhead,
        })
    }

    /// Replaces the [`TokenProvider`] used for outbound requests (e.g. [`DynamicTokenProvider`]).
    #[must_use]
    pub fn with_token_provider(mut self, provider: Arc<dyn TokenProvider>) -> Self {
        self.token_provider = provider;
        self
    }

    /// Overrides the non-streaming wall timeout (and first-byte timeout unless configured separately).
    #[must_use]
    pub const fn with_sync_timeout(mut self, timeout: Duration) -> Self {
        self.config = self.config.with_sync_timeout(timeout);
        self
    }

    /// Overrides the first-byte timeout independently of streaming wall duration.
    #[must_use]
    pub const fn with_first_byte_timeout(mut self, timeout: Duration) -> Self {
        self.config = self.config.with_first_byte_timeout(timeout);
        self
    }

    /// Overrides the idle timeout between consecutive SSE chunks.
    #[must_use]
    pub const fn with_chunk_idle_timeout(mut self, timeout: Duration) -> Self {
        self.config = self.config.with_chunk_idle_timeout(timeout);
        self
    }

    /// Overrides the optional maximum total duration for streaming responses (`None` = no wall cap).
    #[must_use]
    pub const fn with_max_stream_duration(mut self, duration: Option<Duration>) -> Self {
        self.config = self.config.with_max_stream_duration(duration);
        self
    }

    /// Overrides the maximum allowed response body size in bytes.
    pub fn with_max_response_bytes(mut self, max_bytes: usize) -> Result<Self, LlmError> {
        let next = self.config.clone().with_max_response_bytes(max_bytes);
        next.validate()?;
        self.config = next;
        Ok(self)
    }

    /// Overrides the bounded pre-first-token retry policy.
    #[must_use]
    pub const fn with_retry_policy(mut self, policy: LlmRetryPolicy) -> Self {
        self.config = self.config.with_retry_policy(policy);
        self
    }

    /// Replaces the full [`LlmClientConfig`] and rebuilds dual concurrency bulkheads.
    pub fn with_client_config(mut self, config: LlmClientConfig) -> Result<Self, LlmError> {
        config.validate()?;
        self.sync_bulkhead = Arc::new(Semaphore::new(config.sync_max_in_flight()));
        self.stream_bulkhead = Arc::new(Semaphore::new(config.stream_max_in_flight()));
        self.config = config;
        Ok(self)
    }

    /// Returns the configured wire protocol provider tag.
    #[must_use]
    pub fn provider(&self) -> LlmProvider {
        self.codec.provider_kind()
    }

    /// Returns the active wire codec's stable diagnostic name.
    #[must_use]
    pub fn provider_name(&self) -> &'static str {
        self.codec.provider_name()
    }

    /// Returns a reference to the underlying [`HttpClient`].
    #[must_use]
    pub const fn transport(&self) -> &HttpClient {
        &self.transport
    }

    /// Returns a reference to the active [`LlmClientConfig`].
    #[must_use]
    pub const fn config(&self) -> &LlmClientConfig {
        &self.config
    }

    /// Returns the normalized base URL.
    #[must_use]
    pub const fn base_url(&self) -> &HttpBaseUrl {
        &self.base_url
    }

    /// Returns the resolved static endpoint URL (or base URL for per-model codecs like Gemini).
    #[must_use]
    pub fn endpoint_url(&self) -> &str {
        self.endpoint_url.as_str()
    }

    /// Returns currently available permits in the synchronous (`complete`) bulkhead.
    #[must_use]
    pub fn available_sync_permits(&self) -> usize {
        self.sync_bulkhead.available_permits()
    }

    /// Returns currently available permits in the streaming (`stream_complete`) bulkhead.
    #[must_use]
    pub fn available_stream_permits(&self) -> usize {
        self.stream_bulkhead.available_permits()
    }

    /// Executes a non-streaming structured completion using the configured [`LlmWireCodec`],
    /// guarded by the `sync_max_in_flight` bulkhead and optional bounded retry policy.
    pub async fn complete(
        &self,
        request: &ChatCompletionRequest,
        cancel: Option<CancellationToken>,
    ) -> Result<ChatCompletionResponse, LlmError> {
        let prepared = self.codec.prepare_request(&self.base_url, request, false)?;
        let _permit = acquire_bulkhead_permit(&self.sync_bulkhead, cancel.as_ref()).await?;

        let retry_policy = self.config.retry_policy();
        let mut transient_retries = 0usize;
        let mut retried_401 = false;

        loop {
            let token = fetch_token(&self.token_provider, cancel.as_ref()).await?;
            let opts = build_request_options(
                &self.config,
                &prepared,
                token.clone(),
                cancel.clone(),
                false,
            );
            match self
                .transport
                .post_json_text(prepared.url(), prepared.body(), &opts)
                .await
            {
                Ok(raw) => return Ok(self.codec.decode_response(&raw)?),
                Err(TransportError::HttpStatus { status: 401 }) => {
                    self.token_provider.invalidate(&token).await;
                    if retry_policy.retries_on_unauthorized() && !retried_401 {
                        retried_401 = true;
                        continue;
                    }
                    return Err(LlmError::Transport(TransportError::HttpStatus {
                        status: 401,
                    }));
                }
                Err(err) => {
                    if is_retryable_transport_error(&err)
                        && transient_retries < retry_policy.max_retries()
                    {
                        let delay = retry_policy.backoff_for_retry(transient_retries);
                        transient_retries = transient_retries.saturating_add(1);
                        sleep_backoff(delay, cancel.as_ref()).await?;
                        continue;
                    }
                    return Err(LlmError::Transport(err));
                }
            }
        }
    }

    /// Opens an incremental SSE completion stream using the configured [`LlmWireCodec`],
    /// guarded by the isolated `stream_max_in_flight` bulkhead (held by RAII inside the returned
    /// [`LlmEventStream`]) and bounded pre-first-token transient retry.
    pub async fn stream_complete(
        &self,
        request: &ChatCompletionRequest,
        cancel: Option<CancellationToken>,
    ) -> Result<LlmEventStream, LlmError> {
        let prepared = self.codec.prepare_request(&self.base_url, request, true)?;
        let permit = acquire_bulkhead_permit(&self.stream_bulkhead, cancel.as_ref()).await?;

        let mut retry_ctx = PreFirstTokenStreamRetry {
            transport: self.transport.clone(),
            codec: Arc::clone(&self.codec),
            token_provider: Arc::clone(&self.token_provider),
            config: self.config.clone(),
            prepared,
            cancel,
            transient_retries: 0,
            retried_401: false,
        };

        let stream = retry_ctx.open_stream().await?;
        let stream_decoder = self.codec.new_stream_decoder();

        Ok(LlmEventStream {
            _permit: permit,
            provider_name: self.codec.provider_name(),
            stream,
            sse_decoder: SseDataDecoder::new(),
            stream_decoder,
            pending: VecDeque::new(),
            emitted_any: false,
            eof: false,
            retry_ctx: Some(retry_ctx),
        })
    }
}

struct PreFirstTokenStreamRetry {
    transport: HttpClient,
    codec: Arc<dyn LlmWireCodec>,
    token_provider: Arc<dyn TokenProvider>,
    config: LlmClientConfig,
    prepared: PreparedProviderRequest,
    cancel: Option<CancellationToken>,
    transient_retries: usize,
    retried_401: bool,
}

impl PreFirstTokenStreamRetry {
    async fn open_stream(&mut self) -> Result<StreamResponse, LlmError> {
        let retry_policy = self.config.retry_policy();
        loop {
            let token = fetch_token(&self.token_provider, self.cancel.as_ref()).await?;
            let opts = build_request_options(
                &self.config,
                &self.prepared,
                token.clone(),
                self.cancel.clone(),
                true,
            );
            match self
                .transport
                .post_json_stream(self.prepared.url(), self.prepared.body(), &opts)
                .await
            {
                Ok(stream) => return Ok(stream),
                Err(TransportError::HttpStatus { status: 401 }) => {
                    self.token_provider.invalidate(&token).await;
                    if retry_policy.retries_on_unauthorized() && !self.retried_401 {
                        self.retried_401 = true;
                        continue;
                    }
                    return Err(LlmError::Transport(TransportError::HttpStatus {
                        status: 401,
                    }));
                }
                Err(err) => {
                    if is_retryable_transport_error(&err)
                        && self.transient_retries < retry_policy.max_retries()
                    {
                        let delay = retry_policy.backoff_for_retry(self.transient_retries);
                        self.transient_retries = self.transient_retries.saturating_add(1);
                        sleep_backoff(delay, self.cancel.as_ref()).await?;
                        continue;
                    }
                    return Err(LlmError::Transport(err));
                }
            }
        }
    }
}

/// Incremental SSE event stream returned by [`LlmClient::stream_complete`].
///
/// Holds an RAII permit from the `stream_max_in_flight` bulkhead; dropping the stream immediately
/// releases concurrency capacity back to [`LlmClient`].
pub struct LlmEventStream {
    _permit: OwnedSemaphorePermit,
    provider_name: &'static str,
    stream: StreamResponse,
    sse_decoder: SseDataDecoder,
    stream_decoder: Box<dyn LlmStreamDecoder>,
    pending: VecDeque<StreamEvent>,
    emitted_any: bool,
    eof: bool,
    retry_ctx: Option<PreFirstTokenStreamRetry>,
}

impl fmt::Debug for LlmEventStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LlmEventStream")
            .field("provider", &self.provider_name)
            .field("stream", &self.stream)
            .field("pending_events", &self.pending.len())
            .field("emitted_any", &self.emitted_any)
            .field("eof", &self.eof)
            .finish()
    }
}

impl LlmEventStream {
    /// Pulls the next decoded [`StreamEvent`] incrementally from the underlying bounded stream.
    ///
    /// If a transient transport error occurs **before the first [`StreamEvent`] is emitted** and
    /// [`LlmRetryPolicy`] permits retries, transparently re-opens the stream from scratch. Once
    /// the first event has been emitted to the caller, retries are permanently disabled so
    /// partial streams are never duplicated or corrupted.
    pub async fn next_event(&mut self) -> Result<Option<StreamEvent>, LlmError> {
        loop {
            if let Some(event) = self.pending.pop_front() {
                self.emitted_any = true;
                self.retry_ctx = None;
                if matches!(event, StreamEvent::Done) {
                    self.eof = true;
                }
                return Ok(Some(event));
            }
            if self.eof {
                return Ok(None);
            }

            match self.stream.next_chunk().await {
                Ok(Some(chunk)) => {
                    let frames = self.sse_decoder.push_bytes(&chunk)?;
                    self.enqueue_frames(frames)?;
                }
                Ok(None) => {
                    self.eof = true;
                    let frames = self.sse_decoder.finish()?;
                    self.enqueue_frames(frames)?;
                    let mut trailing = Vec::new();
                    self.stream_decoder.finish(&mut trailing)?;
                    for event in trailing {
                        self.pending.push_back(event);
                    }
                    if self.pending.is_empty() {
                        return Ok(None);
                    }
                }
                Err(err) => {
                    if !self.emitted_any
                        && is_retryable_transport_error(&err)
                        && let Some(ctx) = self.retry_ctx.as_mut()
                        && ctx.transient_retries < ctx.config.retry_policy().max_retries()
                    {
                        let delay = ctx
                            .config
                            .retry_policy()
                            .backoff_for_retry(ctx.transient_retries);
                        ctx.transient_retries = ctx.transient_retries.saturating_add(1);
                        sleep_backoff(delay, ctx.cancel.as_ref()).await?;
                        self.stream = ctx.open_stream().await?;
                        self.sse_decoder = SseDataDecoder::new();
                        self.stream_decoder = ctx.codec.new_stream_decoder();
                        self.pending.clear();
                        continue;
                    }
                    return Err(LlmError::Transport(err));
                }
            }
        }
    }

    fn enqueue_frames(&mut self, frames: Vec<SseDataFrame>) -> Result<(), LlmError> {
        let mut decoded = Vec::new();
        for frame in frames {
            self.stream_decoder.decode_frame(&frame, &mut decoded)?;
        }
        for event in decoded {
            self.pending.push_back(event);
        }
        Ok(())
    }
}
