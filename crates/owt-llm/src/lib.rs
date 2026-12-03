//! Model APIs for apps on owt-stack.
//!
//! Three clients over one transport: [`Anthropic`] for the Messages API (text, vision,
//! structured output, streaming, prompt caching), [`OpenAiResponses`] for `OpenAI`'s
//! Responses API (text, structured output, conversation chaining) and
//! [`OpenAiImages`] for `OpenAI`'s Images API (generation and edits). Each is built
//! with a [`Builder`] (by hand, or from the environment with `from_env`) and they
//! share:
//!
//! - **a closed set of endpoints**: `POST /v1/messages`, `POST /v1/responses`,
//!   `POST /v1/images/generations` and `POST /v1/images/edits`, nothing else;
//! - **a host allow-list**: the base URL is an https origin on a listed host
//!   ([`Builder::allowed_hosts`]), checked when the client is built; loopback http
//!   only with [`Builder::allow_loopback_http`]; redirects are never followed;
//! - **retries** on 408, 409, 429, 529, 5xx and transport errors with jittered
//!   exponential backoff, honouring `retry-after` and `x-should-retry` ([`Retry`]);
//! - **timeouts** for connecting, each attempt, and the gap between stream chunks
//!   ([`Timeouts`]);
//! - **hooks** for the app's policy: [`Observer::admit`] may refuse a call before it
//!   is sent (budgets, quotas, consent) and [`Observer::record`] gets a [`CallRecord`]
//!   with the usage of every call (ledgers, audit);
//! - **logging without bodies**: one `tracing` event per call (target `owt_llm`) with
//!   ids, model, label, attempts, status, latency and tokens. Prompts, answers, images
//!   and the key never reach a log line, an [`Error`]'s `Display` or a `Debug`;
//! - **a fake transport** for tests ([`Fake`]): scripted replies behind the real
//!   client, every request recorded, no network.
//!
//! Budgets, moderation, refusal handling and price tables stay in the app.

use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub mod anthropic;
mod fake;
mod http;
pub mod openai;

pub use anthropic::{Anthropic, MessagesRequest, MessagesResponse};
pub use fake::{Fake, FakeReply, Seen};
pub use http::Builder;
pub use openai::{
    ImageRequest, ImageResponse, OpenAiImages, OpenAiResponses, ResponsesRequest, ResponsesResponse,
};

/// Which API a call went to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Provider {
    /// Anthropic's Messages API.
    Anthropic,
    /// `OpenAI`'s Responses or Images API.
    OpenAi,
}

impl Provider {
    /// `anthropic` or `openai`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::OpenAi => "openai",
        }
    }
}

impl fmt::Display for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The tokens a call consumed. Field names follow the Messages API's `usage`; an
/// `OpenAI` image call fills `image_input_tokens` and `image_output_tokens` too; an
/// `OpenAI` text call reports its cached input as `cache_read_input_tokens`.
///
/// A count the API leaves out or sends as `null` reads as zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Usage {
    /// Uncached input tokens (text, for an image call).
    #[serde(deserialize_with = "null_as_zero")]
    pub input_tokens: u64,
    /// Output tokens (text, for an image call).
    #[serde(deserialize_with = "null_as_zero")]
    pub output_tokens: u64,
    /// Input tokens written to the prompt cache, at either lifetime.
    #[serde(deserialize_with = "null_as_zero")]
    pub cache_creation_input_tokens: u64,
    /// Input tokens read from the prompt cache.
    #[serde(deserialize_with = "null_as_zero")]
    pub cache_read_input_tokens: u64,
    /// Image input tokens (an image edit's source images).
    #[serde(deserialize_with = "null_as_zero")]
    pub image_input_tokens: u64,
    /// Image output tokens (a generated image).
    #[serde(deserialize_with = "null_as_zero")]
    pub image_output_tokens: u64,
}

fn null_as_zero<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    use serde::Deserialize as _;
    Ok(Option::<u64>::deserialize(d)?.unwrap_or_default())
}

impl Usage {
    /// The call's cost at `pricing`, in US dollars.
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn cost_usd(&self, pricing: &Pricing) -> f64 {
        let m = |tokens: u64, rate: f64| tokens as f64 * rate / 1_000_000.0;
        m(self.input_tokens, pricing.input)
            + m(self.output_tokens, pricing.output)
            + m(self.cache_creation_input_tokens, pricing.cache_write)
            + m(self.cache_read_input_tokens, pricing.cache_read)
            + m(self.image_input_tokens, pricing.image_input)
            + m(self.image_output_tokens, pricing.image_output)
    }

    /// Adds `other` to this usage.
    pub fn add(&mut self, other: &Usage) {
        self.input_tokens += other.input_tokens;
        self.output_tokens += other.output_tokens;
        self.cache_creation_input_tokens += other.cache_creation_input_tokens;
        self.cache_read_input_tokens += other.cache_read_input_tokens;
        self.image_input_tokens += other.image_input_tokens;
        self.image_output_tokens += other.image_output_tokens;
    }
}

/// A model's prices in US dollars per million tokens. The app owns the table: prices
/// change more often than this crate does.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Pricing {
    /// Uncached input.
    pub input: f64,
    /// Output.
    pub output: f64,
    /// Prompt-cache writes. One rate covers every write of a call: the 5-minute and
    /// the 1-hour lifetime are priced differently, so an app that mixes them in one
    /// request prices the two parts from its own reading of the answer.
    pub cache_write: f64,
    /// Prompt-cache reads.
    pub cache_read: f64,
    /// Image input.
    pub image_input: f64,
    /// Image output.
    pub image_output: f64,
}

/// What an [`Observer`] knows about a call before it is sent.
#[derive(Clone, Copy, Debug)]
pub struct CallInfo<'a> {
    /// The API.
    pub provider: Provider,
    /// The model asked for.
    pub model: &'a str,
    /// The app's name for the operation ([`MessagesRequest::label`] and its
    /// counterparts).
    pub label: Option<&'a str>,
    /// The request's `max_tokens` (Messages) or `max_output_tokens` (Responses).
    pub max_tokens: Option<u32>,
}

/// One finished call (all its attempts), as an [`Observer`] receives it. Carries no
/// prompt or answer.
#[derive(Clone, Debug, PartialEq)]
pub struct CallRecord {
    /// The API.
    pub provider: Provider,
    /// The model asked for.
    pub model: String,
    /// The app's name for the operation.
    pub label: Option<String>,
    /// The provider's request id (`request-id` or `x-request-id`) of the last attempt.
    pub request_id: Option<String>,
    /// Attempts made, retries included (0 when the call was refused before sending).
    pub attempts: u32,
    /// Wall time of the whole call, retries included.
    pub latency: Duration,
    /// Tokens consumed (zero for a call that failed).
    pub usage: Usage,
    /// The Messages API's `stop_reason`, or the Responses API's `status` (its
    /// `incomplete_details.reason` when incomplete), when it answered.
    pub stop_reason: Option<String>,
    /// `None` for a call that answered; the error's `Display` otherwise.
    pub error: Option<String>,
}

/// The app's hooks around every call.
pub trait Observer: Send + Sync {
    /// Runs before a call is sent. An `Err` refuses it with [`Error::Denied`] carrying
    /// the message: a spent budget, a quota, a missing consent.
    ///
    /// # Errors
    /// The app's reason for refusing the call.
    fn admit(&self, call: &CallInfo<'_>) -> Result<(), String> {
        let _ = call;
        Ok(())
    }

    /// Runs once a call has finished, answered or not.
    fn record(&self, record: &CallRecord);
}

/// An [`Observer`] that keeps every record in memory: for tests, and for an app that
/// drains it into its own ledger.
#[derive(Clone, Default)]
pub struct CallLog(Arc<Mutex<Vec<CallRecord>>>);

impl CallLog {
    /// A new, empty log.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The records so far.
    #[must_use]
    pub fn records(&self) -> Vec<CallRecord> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Takes the records so far, leaving the log empty.
    #[must_use]
    pub fn drain(&self) -> Vec<CallRecord> {
        std::mem::take(
            &mut *self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
}

impl Observer for CallLog {
    fn record(&self, record: &CallRecord) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(record.clone());
    }
}

impl fmt::Debug for CallLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallLog")
            .field("records", &self.records().len())
            .finish()
    }
}

/// When and how often a failed attempt is tried again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Retry {
    /// Retries after the first attempt.
    pub max_retries: u32,
    /// The backoff cap before the first retry; it doubles each retry.
    pub initial_backoff: Duration,
    /// The largest backoff.
    pub max_backoff: Duration,
    /// The longest `retry-after` the client sleeps on. Longer, and the error is
    /// returned with [`Error::retry_after`] set, for the caller to reschedule.
    pub max_retry_after: Duration,
}

impl Default for Retry {
    fn default() -> Self {
        Self {
            max_retries: 2,
            initial_backoff: Duration::from_millis(500),
            max_backoff: Duration::from_secs(8),
            max_retry_after: Duration::from_secs(60),
        }
    }
}

impl Retry {
    /// One attempt only: for an app whose job queue does the retrying.
    #[must_use]
    pub fn none() -> Self {
        Self {
            max_retries: 0,
            ..Self::default()
        }
    }
}

/// How long the client waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeouts {
    /// Establishing the connection.
    pub connect: Duration,
    /// One whole non-streamed attempt, sending to the last byte of the answer.
    pub request: Duration,
    /// A stream's wait for its response headers and between two chunks.
    pub stream_idle: Duration,
}

impl Timeouts {
    /// The Messages API's defaults: 10 s to connect, 10 min an attempt, 2 min idle.
    #[must_use]
    pub fn messages() -> Self {
        Self {
            connect: Duration::from_secs(10),
            request: Duration::from_mins(10),
            stream_idle: Duration::from_mins(2),
        }
    }

    /// The Images API's defaults: 10 s to connect, 5 min an attempt.
    #[must_use]
    pub fn images() -> Self {
        Self {
            request: Duration::from_mins(5),
            ..Self::messages()
        }
    }
}

/// Why a call produced no answer. `Display` never includes the request, the answer
/// or the provider's free-text message (see [`Error::provider_message`]), and neither
/// does `Debug`.
#[derive(thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The provider answered with an error status.
    #[error("{status} {}", kind.as_deref().unwrap_or("error"))]
    Api {
        /// The HTTP status.
        status: u16,
        /// The provider's error type or code (`rate_limit_error`, `overloaded_error`).
        kind: Option<String>,
        /// The provider's message, clipped. Never in `Display`.
        message: Option<String>,
        /// The provider's request id.
        request_id: Option<String>,
        /// How long the provider asked the caller to wait.
        retry_after: Option<Duration>,
        /// Whether another attempt may succeed.
        retryable: bool,
    },
    /// The image provider's safety system declined (or the answer held no image).
    /// The provider's message is never kept: it may echo the prompt.
    #[error("blocked by the provider: {code}")]
    Blocked {
        /// `moderation_blocked`, `content_policy_violation`, `no_image`, …
        code: String,
        /// The usage a billed answer reported (a 200 without an image), else `None`.
        usage: Option<Usage>,
    },
    /// The provider could not be reached, or did not answer in time.
    #[error("transport: {0}")]
    Transport(Transport),
    /// A stream broke off or carried an error event.
    #[error("stream: {0}")]
    Stream(String),
    /// The answer did not parse as the API's shape.
    #[error("unreadable answer: {0}")]
    Decode(String),
    /// The app's [`Observer::admit`] refused the call.
    #[error("refused: {0}")]
    Denied(String),
    /// The client or the request is not allowed by the client's configuration.
    #[error("configuration: {0}")]
    Config(String),
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Api {
                status,
                kind,
                message: _,
                request_id,
                retry_after,
                retryable,
            } => f
                .debug_struct("Api")
                .field("status", status)
                .field("kind", kind)
                .field("request_id", request_id)
                .field("retry_after", retry_after)
                .field("retryable", retryable)
                .finish_non_exhaustive(),
            Self::Blocked { code, usage } => f
                .debug_struct("Blocked")
                .field("code", code)
                .field("usage", usage)
                .finish(),
            Self::Transport(t) => f.debug_tuple("Transport").field(t).finish(),
            Self::Stream(m) => f.debug_tuple("Stream").field(m).finish(),
            Self::Decode(m) => f.debug_tuple("Decode").field(m).finish(),
            Self::Denied(m) => f.debug_tuple("Denied").field(m).finish(),
            Self::Config(m) => f.debug_tuple("Config").field(m).finish(),
        }
    }
}

/// A transport failure's class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    /// No connection could be made.
    Connect,
    /// A timeout elapsed.
    Timeout,
    /// The connection failed mid-way.
    Other,
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Connect => "connect",
            Self::Timeout => "timed out",
            Self::Other => "connection failed",
        })
    }
}

impl Error {
    /// Whether another attempt later may succeed: a retryable status, a transport
    /// failure, or a stream that broke off.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Api { retryable, .. } => *retryable,
            Self::Transport(_) | Self::Stream(_) => true,
            Self::Blocked { .. } | Self::Decode(_) | Self::Denied(_) | Self::Config(_) => false,
        }
    }

    /// How long the provider asked the caller to wait.
    #[must_use]
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::Api { retry_after, .. } => *retry_after,
            _ => None,
        }
    }

    /// The HTTP status, for an [`Error::Api`].
    #[must_use]
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Api { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// The provider's error type or code, for an [`Error::Api`] or [`Error::Blocked`].
    #[must_use]
    pub fn kind(&self) -> Option<&str> {
        match self {
            Self::Api { kind, .. } => kind.as_deref(),
            Self::Blocked { code, .. } => Some(code),
            _ => None,
        }
    }

    /// The provider's own message, clipped to 300 characters. It may echo the
    /// request, so an app logs it only where its rules allow.
    #[must_use]
    pub fn provider_message(&self) -> Option<&str> {
        match self {
            Self::Api { message, .. } => message.as_deref(),
            _ => None,
        }
    }

    /// The usage a failed call was billed for, as reported: an [`Error::Blocked`]
    /// `no_image` answer's usage.
    #[must_use]
    pub fn usage(&self) -> Option<Usage> {
        match self {
            Self::Blocked { usage, .. } => *usage,
            _ => None,
        }
    }
}
