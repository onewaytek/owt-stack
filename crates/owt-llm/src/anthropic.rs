//! Anthropic's Messages API (`POST /v1/messages`).
//!
//! [`MessagesRequest`] and [`MessagesResponse`] type what apps send and read: text,
//! image, tool-use and tool-result blocks, prompt-cache breakpoints, structured output
//! and effort. Every other block (thinking, server-tool results, documents) is kept as
//! raw JSON in [`Block::Raw`], so an assistant turn sent back is unchanged. The request
//! has no `temperature`, `top_p` or `top_k`: [`API_VERSION`] rejects them.

use std::collections::HashMap;
use std::fmt;
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::http::{Body, Builder, Core, record, transport};
use crate::{CallInfo, Error, Provider, Timeouts, Transport, Usage};

/// The `anthropic-version` every request sends.
pub const API_VERSION: &str = "2026-10-21";

/// Anthropic's API host, the client's default and only allowed host.
pub const HOST: &str = "api.anthropic.com";

const PATH: &str = "/v1/messages";

/// A Messages API client.
pub struct Anthropic {
    core: Core,
}

impl fmt::Debug for Anthropic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.core.fmt(f)
    }
}

impl Anthropic {
    /// A builder for a client that authenticates with `api_key`.
    pub fn builder(api_key: impl Into<String>) -> Builder<Anthropic> {
        Builder::new(
            Provider::Anthropic,
            api_key.into(),
            HOST,
            Timeouts::messages(),
        )
    }

    /// A builder configured from the environment: `ANTHROPIC_API_KEY` (required),
    /// `ANTHROPIC_BASE_URL` and `LLM_ALLOWED_HOSTS` (see [`Builder`]'s environment
    /// section).
    ///
    /// # Errors
    /// [`Error::Config`] naming `ANTHROPIC_API_KEY` when it is unset or empty.
    pub fn from_env() -> Result<Builder<Anthropic>, Error> {
        Builder::from_vars(Self::builder, &crate::http::process_env)
    }

    /// A client over `fake`, with no retry waits worth noticing: for tests.
    ///
    /// # Panics
    /// Never: a client over a fake has nothing to check.
    #[must_use]
    pub fn fake(fake: &crate::Fake) -> Self {
        Self::builder("fake-key")
            .fake(fake)
            .retry(crate::Retry {
                initial_backoff: Duration::from_millis(1),
                max_backoff: Duration::from_millis(1),
                ..crate::Retry::default()
            })
            .build()
            .expect("a fake client builds")
    }

    /// Sends `request` and waits for the whole answer.
    ///
    /// # Errors
    /// See [`Error`]. A refusal or an answer cut off at `max_tokens` is not an error:
    /// read [`MessagesResponse::stop_reason`].
    pub async fn messages(&self, request: &MessagesRequest) -> Result<MessagesResponse, Error> {
        self.call(request, None).await
    }

    /// Sends `request` with `stream: true`, handing each piece of text to `on_text` as
    /// it is written, and returns the same message [`Anthropic::messages`] would. The
    /// call is retried only until the stream starts.
    ///
    /// # Errors
    /// As [`Anthropic::messages`], and [`Error::Stream`] for a stream that broke off.
    pub async fn stream(
        &self,
        request: &MessagesRequest,
        on_text: &mut (dyn FnMut(&str) + Send),
    ) -> Result<MessagesResponse, Error> {
        self.call(request, Some(on_text)).await
    }

    async fn call(
        &self,
        request: &MessagesRequest,
        on_text: Option<&mut (dyn FnMut(&str) + Send)>,
    ) -> Result<MessagesResponse, Error> {
        let info = CallInfo {
            provider: Provider::Anthropic,
            model: &request.model,
            label: request.label.as_deref(),
            max_tokens: Some(request.max_tokens),
        };
        let start = Instant::now();
        if let Err(e) = self.core.admit(&info) {
            let mut r = record(&self.core, &info, start, 0, None);
            r.error = Some(e.to_string());
            self.core.finish(&r, None);
            return Err(e);
        }
        let stream = on_text.is_some();
        let result = match serde_json::to_value(request) {
            Ok(mut body) => {
                if stream {
                    body["stream"] = Value::Bool(true);
                }
                let (sent, attempts) = self
                    .core
                    .post(PATH, &body, &request.betas, stream, request.timeout)
                    .await;
                match sent {
                    Ok(sent) => {
                        let id = sent.request_id;
                        (
                            read(sent.body, on_text, self.core.timeouts.stream_idle).await,
                            attempts,
                            id,
                        )
                    }
                    Err(e) => {
                        let id = match &e {
                            Error::Api { request_id, .. } => request_id.clone(),
                            _ => None,
                        };
                        (Err(e), attempts, id)
                    }
                }
            }
            Err(_) => (
                Err(Error::Config("the request does not serialise".into())),
                0,
                None,
            ),
        };
        let (result, attempts, request_id) = result;
        let mut r = record(&self.core, &info, start, attempts, request_id);
        match &result {
            Ok(m) => {
                r.usage = m.usage;
                r.stop_reason = m.stop_reason.map(|s| s.as_str().to_owned());
            }
            Err(e) => r.error = Some(e.to_string()),
        }
        self.core
            .finish(&r, result.as_ref().ok().map(|m| m.id.as_str()));
        result
    }
}

impl Builder<Anthropic> {
    /// Sends `anthropic-beta: name` with every request.
    pub fn beta(mut self, name: impl Into<String>) -> Self {
        self.betas.push(name.into());
        self
    }

    /// Refuses every beta, the client's and a request's, as [`Error::Config`]: for an
    /// app whose data may only reach generally available features.
    pub fn no_betas(mut self) -> Self {
        self.no_betas = true;
        self
    }

    /// The client.
    ///
    /// # Errors
    /// [`Error::Config`] for a base URL that is not an allowed origin, or betas set on
    /// a client that refuses them.
    pub fn build(self) -> Result<Anthropic, Error> {
        Ok(Anthropic { core: self.core()? })
    }
}

/// Reads a successful answer, streamed or whole.
async fn read(
    body: Body,
    on_text: Option<&mut (dyn FnMut(&str) + Send)>,
    idle: Duration,
) -> Result<MessagesResponse, Error> {
    match (body, on_text) {
        (Body::Fake(value), on_text) => {
            let message: MessagesResponse = decode_value(value)?;
            if let Some(on_text) = on_text {
                for block in &message.content {
                    if let Block::Text { text, .. } = block {
                        on_text(text);
                    }
                }
            }
            Ok(message)
        }
        (Body::Http(response), None) => {
            let bytes = response
                .bytes()
                .await
                .map_err(|e| Error::Transport(transport(&e)))?;
            serde_json::from_slice(&bytes).map_err(|e| decode_error(&e))
        }
        (Body::Http(mut response), Some(on_text)) => {
            let mut buf: Vec<u8> = Vec::new();
            let mut sse = Assembler::default();
            while !sse.done {
                let chunk = tokio::time::timeout(idle, response.chunk())
                    .await
                    .map_err(|_| Error::Transport(Transport::Timeout))?
                    .map_err(|e| Error::Transport(transport(&e)))?;
                let Some(chunk) = chunk else { break };
                buf.extend(chunk.iter().filter(|b| **b != b'\r'));
                while let Some(end) = buf.windows(2).position(|w| w == b"\n\n") {
                    let event: Vec<u8> = buf.drain(..end + 2).collect();
                    sse.event(&String::from_utf8_lossy(&event), on_text)?;
                }
            }
            sse.finish()
        }
    }
}

fn decode_value<T: DeserializeOwned>(value: Value) -> Result<T, Error> {
    serde_json::from_value(value).map_err(|_| Error::Decode("not a Messages answer".into()))
}

/// A decode failure's position, never serde's text (which can quote values).
fn decode_error(e: &serde_json::Error) -> Error {
    Error::Decode(format!("line {} column {}", e.line(), e.column()))
}

/// Builds a streamed answer from its server-sent events into the message the
/// non-streamed API returns.
#[derive(Default)]
struct Assembler {
    message: Value,
    partial_json: HashMap<usize, String>,
    done: bool,
}

impl Assembler {
    fn event(&mut self, raw: &str, on_text: &mut (dyn FnMut(&str) + Send)) -> Result<(), Error> {
        let data: String = raw
            .lines()
            .filter_map(|l| l.strip_prefix("data:"))
            .map(str::trim_start)
            .collect::<Vec<_>>()
            .join("\n");
        if data.is_empty() {
            return Ok(());
        }
        let v: Value = serde_json::from_str(&data).map_err(|e| decode_error(&e))?;
        let index = usize::try_from(v["index"].as_u64().unwrap_or(0)).unwrap_or(0);
        match v["type"].as_str().unwrap_or_default() {
            "message_start" => {
                self.message = v["message"].clone();
                if !self.message["content"].is_array() {
                    self.message["content"] = Value::Array(Vec::new());
                }
            }
            "content_block_start" => {
                let content = self.content()?;
                if content.len() <= index {
                    content.resize(index + 1, Value::Null);
                }
                content[index] = v["content_block"].clone();
            }
            "content_block_delta" => {
                let delta = &v["delta"];
                match delta["type"].as_str().unwrap_or_default() {
                    "input_json_delta" => {
                        self.partial_json
                            .entry(index)
                            .or_default()
                            .push_str(delta["partial_json"].as_str().unwrap_or_default());
                    }
                    kind => {
                        let block = self.block(index)?;
                        match kind {
                            "text_delta" => {
                                let piece = delta["text"].as_str().unwrap_or_default();
                                append(block, "text", piece);
                                on_text(piece);
                            }
                            "thinking_delta" => {
                                append(
                                    block,
                                    "thinking",
                                    delta["thinking"].as_str().unwrap_or_default(),
                                );
                            }
                            "signature_delta" => block["signature"] = delta["signature"].clone(),
                            "citations_delta" => {
                                if !block["citations"].is_array() {
                                    block["citations"] = Value::Array(Vec::new());
                                }
                                if let Some(list) = block["citations"].as_array_mut() {
                                    list.push(delta["citation"].clone());
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            "content_block_stop" => {
                if let Some(json) = self.partial_json.remove(&index) {
                    let input = if json.trim().is_empty() {
                        Value::Object(Map::new())
                    } else {
                        serde_json::from_str(&json).map_err(|e| decode_error(&e))?
                    };
                    self.block(index)?["input"] = input;
                }
            }
            "message_delta" => {
                if let Some(delta) = v["delta"].as_object() {
                    for (k, value) in delta {
                        self.message[k] = value.clone();
                    }
                }
                if let Some(usage) = v["usage"].as_object() {
                    for (k, value) in usage.iter().filter(|(_, v)| !v.is_null()) {
                        self.message["usage"][k] = value.clone();
                    }
                }
            }
            "message_stop" => self.done = true,
            "error" => {
                let kind = crate::http::code(&v["error"]["type"]);
                return Err(Error::Stream(kind.unwrap_or_else(|| "error".into())));
            }
            _ => {}
        }
        Ok(())
    }

    fn content(&mut self) -> Result<&mut Vec<Value>, Error> {
        self.message["content"]
            .as_array_mut()
            .ok_or_else(|| Error::Stream("a content block before message_start".into()))
    }

    fn block(&mut self, index: usize) -> Result<&mut Value, Error> {
        self.content()?
            .get_mut(index)
            .ok_or_else(|| Error::Stream("a delta for a block that never started".into()))
    }

    fn finish(self) -> Result<MessagesResponse, Error> {
        if !self.done {
            return Err(Error::Stream("the stream ended before message_stop".into()));
        }
        decode_value(self.message)
    }
}

fn append(block: &mut Value, field: &str, piece: &str) {
    let mut s = block[field].as_str().unwrap_or_default().to_owned();
    s.push_str(piece);
    block[field] = Value::String(s);
}

/// A Messages API request.
#[derive(Clone, Default, Serialize)]
#[non_exhaustive]
pub struct MessagesRequest {
    /// The model id (`claude-opus-5-5`, …).
    pub model: String,
    /// The answer's token cap.
    pub max_tokens: u32,
    /// The system prompt, as text blocks (each may be a cache breakpoint).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub system: Vec<Block>,
    /// The conversation.
    pub messages: Vec<Message>,
    /// Effort and structured output.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_config: Option<OutputConfig>,
    /// The `thinking` setting, as the API takes it (`{"type": "adaptive"}`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thinking: Option<Value>,
    /// Tool definitions, as the API takes them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<Value>,
    /// The `tool_choice`, as the API takes it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_choice: Option<Value>,
    /// Custom stop sequences.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub stop_sequences: Vec<String>,
    /// The top-level automatic cache breakpoint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_control: Option<CacheControl>,
    /// Any other top-level field, sent as given.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
    /// The app's name for the operation, for logs and [`CallRecord`](crate::CallRecord)s.
    /// Not sent.
    #[serde(skip)]
    pub label: Option<String>,
    /// Betas for this request (`anthropic-beta`), beside the client's.
    #[serde(skip)]
    pub betas: Vec<String>,
    /// This request's attempt timeout, in place of the client's.
    #[serde(skip)]
    pub timeout: Option<Duration>,
}

impl fmt::Debug for MessagesRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessagesRequest")
            .field("model", &self.model)
            .field("max_tokens", &self.max_tokens)
            .field("label", &self.label)
            .field("system_blocks", &self.system.len())
            .field("messages", &self.messages.len())
            .field("tools", &self.tools.len())
            .finish_non_exhaustive()
    }
}

impl MessagesRequest {
    /// A request to `model` with a cap of `max_tokens`.
    #[must_use]
    pub fn new(model: impl Into<String>, max_tokens: u32) -> Self {
        Self {
            model: model.into(),
            max_tokens,
            ..Self::default()
        }
    }

    /// Adds a system text block.
    #[must_use]
    pub fn system(mut self, text: impl Into<String>) -> Self {
        self.system.push(Block::text(text));
        self
    }

    /// Adds a system text block that ends a cached prefix (5-minute cache).
    #[must_use]
    pub fn system_cached(mut self, text: impl Into<String>) -> Self {
        self.system.push(Block::text(text).cached());
        self
    }

    /// Adds a user message with one text block.
    #[must_use]
    pub fn user(mut self, text: impl Into<String>) -> Self {
        self.messages.push(Message::user(text));
        self
    }

    /// Adds `message`.
    #[must_use]
    pub fn message(mut self, message: Message) -> Self {
        self.messages.push(message);
        self
    }

    /// Asks for JSON matching `schema` (`output_config.format`).
    #[must_use]
    pub fn json_schema(mut self, schema: Value) -> Self {
        self.output_config
            .get_or_insert_with(OutputConfig::default)
            .format = Some(Format::JsonSchema { schema });
        self
    }

    /// Sets `output_config.effort`.
    #[must_use]
    pub fn effort(mut self, effort: Effort) -> Self {
        self.output_config
            .get_or_insert_with(OutputConfig::default)
            .effort = Some(effort);
        self
    }

    /// Sets the top-level automatic cache breakpoint.
    #[must_use]
    pub fn cache(mut self, cache: CacheControl) -> Self {
        self.cache_control = Some(cache);
        self
    }

    /// Names the operation for logs and records.
    #[must_use]
    pub fn label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    /// Sets this request's attempt timeout.
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Sets a top-level field the typed request does not name.
    #[must_use]
    pub fn field(mut self, name: impl Into<String>, value: Value) -> Self {
        self.extra.insert(name.into(), value);
        self
    }
}

/// Who wrote a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// The app's user.
    User,
    /// The model.
    Assistant,
}

/// One turn of the conversation.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    /// Who wrote it.
    pub role: Role,
    /// Its blocks.
    pub content: Vec<Block>,
}

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Message")
            .field("role", &self.role)
            .field("blocks", &self.content.len())
            .finish()
    }
}

impl Message {
    /// A user turn with one text block.
    #[must_use]
    pub fn user(text: impl Into<String>) -> Self {
        Self::new(Role::User, vec![Block::text(text)])
    }

    /// An assistant turn with one text block.
    #[must_use]
    pub fn assistant(text: impl Into<String>) -> Self {
        Self::new(Role::Assistant, vec![Block::text(text)])
    }

    /// A turn of `blocks`.
    #[must_use]
    pub fn new(role: Role, content: Vec<Block>) -> Self {
        Self { role, content }
    }
}

/// A content block. Text, images, tool use and tool results are typed; any other
/// block (thinking, server-tool blocks, documents) is [`Block::Raw`], kept exactly as
/// it came.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Block {
    /// Text.
    Text {
        /// The text.
        text: String,
        /// A cache breakpoint after this block.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cache_control: Option<CacheControl>,
        /// Citations, in an answer.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        citations: Option<Value>,
    },
    /// An image.
    Image {
        /// Where the image is.
        source: ImageSource,
        /// A cache breakpoint after this block.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cache_control: Option<CacheControl>,
    },
    /// The model calling a tool.
    ToolUse {
        /// The call's id.
        id: String,
        /// The tool.
        name: String,
        /// Its input.
        input: Value,
        /// A cache breakpoint after this block.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cache_control: Option<CacheControl>,
    },
    /// A tool's result.
    ToolResult {
        /// The call it answers.
        tool_use_id: String,
        /// A string, or blocks.
        content: Value,
        /// Whether the tool failed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        is_error: Option<bool>,
        /// A cache breakpoint after this block.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cache_control: Option<CacheControl>,
    },
    /// Any other block, as JSON.
    #[serde(untagged)]
    Raw(Value),
}

impl fmt::Debug for Block {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::Text { .. } => "text",
            Self::Image { .. } => "image",
            Self::ToolUse { .. } => "tool_use",
            Self::ToolResult { .. } => "tool_result",
            Self::Raw(v) => v["type"].as_str().unwrap_or("raw"),
        };
        write!(f, "Block({kind})")
    }
}

impl Block {
    /// A text block.
    #[must_use]
    pub fn text(text: impl Into<String>) -> Self {
        Self::Text {
            text: text.into(),
            cache_control: None,
            citations: None,
        }
    }

    /// A base64 image block (`image/jpeg`, `image/png`, `image/gif`, `image/webp`).
    #[must_use]
    pub fn image_base64(media_type: impl Into<String>, bytes: &[u8]) -> Self {
        use base64::Engine as _;
        Self::Image {
            source: ImageSource::Base64 {
                media_type: media_type.into(),
                data: base64::engine::general_purpose::STANDARD.encode(bytes),
            },
            cache_control: None,
        }
    }

    /// This block, ending a cached prefix (5-minute cache).
    #[must_use]
    pub fn cached(self) -> Self {
        self.cache(CacheControl::ephemeral())
    }

    /// This block with the cache breakpoint `cache`.
    #[must_use]
    pub fn cache(mut self, cache: CacheControl) -> Self {
        match &mut self {
            Self::Text { cache_control, .. }
            | Self::Image { cache_control, .. }
            | Self::ToolUse { cache_control, .. }
            | Self::ToolResult { cache_control, .. } => *cache_control = Some(cache),
            Self::Raw(v) => {
                if let Some(o) = v.as_object_mut() {
                    o.insert(
                        "cache_control".into(),
                        serde_json::to_value(cache).unwrap_or_default(),
                    );
                }
            }
        }
        self
    }
}

/// Where an image block's image is.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ImageSource {
    /// Inline.
    Base64 {
        /// `image/jpeg`, `image/png`, …
        media_type: String,
        /// The image, base64.
        data: String,
    },
    /// At a URL the API fetches.
    Url {
        /// The URL.
        url: String,
    },
}

impl fmt::Debug for ImageSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Base64 { media_type, data } => {
                write!(f, "Base64({media_type}, {} base64 chars)", data.len())
            }
            Self::Url { .. } => f.write_str("Url"),
        }
    }
}

/// A prompt-cache breakpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CacheControl {
    /// The only kind the API has.
    Ephemeral {
        /// How long the entry lives (5 minutes when absent).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ttl: Option<Ttl>,
    },
}

impl CacheControl {
    /// A 5-minute breakpoint.
    #[must_use]
    pub const fn ephemeral() -> Self {
        Self::Ephemeral { ttl: None }
    }

    /// A 1-hour breakpoint.
    #[must_use]
    pub const fn one_hour() -> Self {
        Self::Ephemeral {
            ttl: Some(Ttl::OneHour),
        }
    }
}

/// A cache entry's lifetime.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ttl {
    /// `5m`.
    #[serde(rename = "5m")]
    FiveMinutes,
    /// `1h`.
    #[serde(rename = "1h")]
    OneHour,
}

/// `output_config`.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct OutputConfig {
    /// How much the model thinks and writes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effort: Option<Effort>,
    /// The answer's format.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<Format>,
}

/// `output_config.effort`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Effort {
    /// `low`.
    Low,
    /// `medium`.
    Medium,
    /// `high`.
    High,
    /// `xhigh`.
    Xhigh,
    /// `max`.
    Max,
}

/// `output_config.format`.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Format {
    /// JSON constrained by a JSON Schema.
    JsonSchema {
        /// The schema.
        schema: Value,
    },
}

/// A Messages API answer.
#[derive(Clone, PartialEq, Deserialize)]
#[non_exhaustive]
pub struct MessagesResponse {
    /// The message id (`msg_…`).
    pub id: String,
    /// The model that answered.
    #[serde(default)]
    pub model: String,
    /// The answer's blocks.
    #[serde(default)]
    pub content: Vec<Block>,
    /// Why the model stopped. Read it before the content.
    #[serde(default)]
    pub stop_reason: Option<StopReason>,
    /// A refusal's category and explanation.
    #[serde(default)]
    pub stop_details: Option<StopDetails>,
    /// The stop sequence that ended the answer.
    #[serde(default)]
    pub stop_sequence: Option<String>,
    /// The tokens consumed.
    #[serde(default)]
    pub usage: Usage,
}

impl fmt::Debug for MessagesResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessagesResponse")
            .field("id", &self.id)
            .field("model", &self.model)
            .field("stop_reason", &self.stop_reason)
            .field("blocks", &self.content)
            .field("usage", &self.usage)
            .finish_non_exhaustive()
    }
}

impl MessagesResponse {
    /// The text blocks, joined.
    #[must_use]
    pub fn text(&self) -> String {
        self.content
            .iter()
            .filter_map(|b| match b {
                Block::Text { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect()
    }

    /// The text parsed as JSON (a structured-output answer).
    ///
    /// # Errors
    /// [`Error::Decode`] with the position only, never the text.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, Error> {
        serde_json::from_str(&self.text()).map_err(|e| decode_error(&e))
    }

    /// The refusal's details, when the model refused.
    #[must_use]
    pub fn refusal(&self) -> Option<StopDetails> {
        (self.stop_reason == Some(StopReason::Refusal))
            .then(|| self.stop_details.clone().unwrap_or_default())
    }

    /// The tool calls in the answer: id, name, input.
    pub fn tool_uses(&self) -> impl Iterator<Item = (&str, &str, &Value)> {
        self.content.iter().filter_map(|b| match b {
            Block::ToolUse {
                id, name, input, ..
            } => Some((id.as_str(), name.as_str(), input)),
            _ => None,
        })
    }

    /// The answer as the assistant turn to send back, every block unchanged.
    #[must_use]
    pub fn to_message(&self) -> Message {
        Message::new(Role::Assistant, self.content.clone())
    }
}

/// `stop_reason`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    /// The model finished.
    EndTurn,
    /// The answer hit `max_tokens`.
    MaxTokens,
    /// A stop sequence matched.
    StopSequence,
    /// The model called a tool.
    ToolUse,
    /// A server tool loop paused; send the turn back to continue.
    PauseTurn,
    /// The safety system declined.
    Refusal,
    /// A reason this crate does not know.
    #[serde(other)]
    Other,
}

impl StopReason {
    /// The API's name for it (`other` for an unknown one).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EndTurn => "end_turn",
            Self::MaxTokens => "max_tokens",
            Self::StopSequence => "stop_sequence",
            Self::ToolUse => "tool_use",
            Self::PauseTurn => "pause_turn",
            Self::Refusal => "refusal",
            Self::Other => "other",
        }
    }
}

/// `stop_details`, set on a refusal.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
pub struct StopDetails {
    /// `cyber`, `bio`, … (an open set), or none.
    #[serde(default)]
    pub category: Option<String>,
    /// The explanation, when given.
    #[serde(default)]
    pub explanation: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_body_carries_cache_breakpoints_format_and_effort_and_no_app_fields() {
        let req = MessagesRequest::new("claude-opus-5-5", 1024)
            .system_cached("canon")
            .user("hello")
            .json_schema(json!({"type": "object"}))
            .effort(Effort::Low)
            .label("draft")
            .field("fallbacks", json!("default"));
        let body = serde_json::to_value(&req).unwrap();
        assert_eq!(
            body,
            json!({
                "model": "claude-opus-5-5",
                "max_tokens": 1024,
                "system": [{"type": "text", "text": "canon", "cache_control": {"type": "ephemeral"}}],
                "messages": [{"role": "user", "content": [{"type": "text", "text": "hello"}]}],
                "output_config": {"effort": "low", "format": {"type": "json_schema", "schema": {"type": "object"}}},
                "fallbacks": "default",
            })
        );
        let one_hour =
            serde_json::to_value(Block::text("x").cache(CacheControl::one_hour())).unwrap();
        assert_eq!(
            one_hour["cache_control"],
            json!({"type": "ephemeral", "ttl": "1h"})
        );
    }

    #[test]
    fn unknown_blocks_round_trip_unchanged() {
        let thinking = json!({"type": "thinking", "thinking": "", "signature": "sig"});
        let answer = json!({
            "id": "msg_1", "model": "m", "stop_reason": "tool_use",
            "content": [thinking, {"type": "text", "text": "a"},
                        {"type": "tool_use", "id": "t1", "name": "f", "input": {"x": 1}}],
            "usage": {"input_tokens": 3, "output_tokens": 4, "cache_read_input_tokens": 2},
        });
        let r: MessagesResponse = serde_json::from_value(answer).unwrap();
        assert_eq!(r.content[0], Block::Raw(thinking.clone()));
        assert_eq!(
            serde_json::to_value(&r.to_message().content[0]).unwrap(),
            thinking
        );
        assert_eq!(r.text(), "a");
        assert_eq!(r.tool_uses().next(), Some(("t1", "f", &json!({"x": 1}))));
        assert_eq!(r.usage.cache_read_input_tokens, 2);
        let unknown: MessagesResponse =
            serde_json::from_value(json!({"id": "m", "stop_reason": "new_reason"})).unwrap();
        assert_eq!(unknown.stop_reason, Some(StopReason::Other));
    }

    #[test]
    fn debug_shows_no_text() {
        let req = MessagesRequest::new("m", 1)
            .user("a secret prompt")
            .system("secret system");
        let r: MessagesResponse = serde_json::from_value(json!({
            "id": "msg_1", "content": [{"type": "text", "text": "a secret answer"}]
        }))
        .unwrap();
        let shown = format!("{req:?} {r:?} {:?}", req.messages[0]);
        assert!(!shown.contains("secret"), "{shown}");
        let inline = ImageSource::Base64 {
            media_type: "image/png".into(),
            data: "c2VjcmV0".into(),
        };
        let linked = ImageSource::Url {
            url: "https://files.example/secret.png".into(),
        };
        let shown = format!("{inline:?} {linked:?}");
        assert!(
            !shown.contains("c2VjcmV0") && !shown.contains("secret"),
            "{shown}"
        );
    }

    #[test]
    fn null_and_missing_usage_counts_read_as_zero() {
        let r: MessagesResponse = serde_json::from_value(json!({
            "id": "msg_1",
            "usage": {"input_tokens": 3, "output_tokens": 4,
                      "cache_creation_input_tokens": null, "cache_read_input_tokens": null,
                      "server_tool_use": null, "service_tier": "standard"},
        }))
        .unwrap();
        assert_eq!(
            r.usage,
            Usage {
                input_tokens: 3,
                output_tokens: 4,
                ..Usage::default()
            }
        );
    }

    #[test]
    fn a_stream_error_shows_an_identifier_only() {
        let err = Assembler::default()
            .event(
                "data: {\"type\":\"error\",\"error\":{\"type\":\"the secret prompt\"}}\n\n",
                &mut |_: &str| {},
            )
            .unwrap_err();
        assert_eq!(err.to_string(), "stream: error");
    }

    #[test]
    fn a_stream_assembles_the_same_message() {
        let events = [
            json!({"type": "message_start", "message": {"id": "msg_s", "model": "m", "content": [], "usage": {"input_tokens": 7, "output_tokens": 1}}}),
            json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
            json!({"type": "ping"}),
            json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Hel"}}),
            json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "lo"}}),
            json!({"type": "content_block_stop", "index": 0}),
            json!({"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use", "id": "t", "name": "f", "input": {}}}),
            json!({"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": "{\"a\":"}}),
            json!({"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": "1}"}}),
            json!({"type": "content_block_stop", "index": 1}),
            json!({"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 9}}),
            json!({"type": "message_stop"}),
        ];
        let mut sse = Assembler::default();
        let mut seen = String::new();
        for e in &events {
            let raw = format!("event: {}\ndata: {e}\n\n", e["type"].as_str().unwrap());
            sse.event(&raw, &mut |t: &str| seen.push_str(t)).unwrap();
        }
        let m = sse.finish().unwrap();
        assert_eq!(seen, "Hello");
        assert_eq!(m.text(), "Hello");
        assert_eq!(m.stop_reason, Some(StopReason::ToolUse));
        assert_eq!(m.usage.input_tokens, 7);
        assert_eq!(m.usage.output_tokens, 9);
        assert_eq!(m.tool_uses().next().unwrap().2, &json!({"a": 1}));
    }

    #[test]
    fn a_stream_error_event_or_early_end_is_an_error() {
        let mut sse = Assembler::default();
        let err = sse
            .event("data: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"x\"}}\n\n", &mut |_: &str| {})
            .unwrap_err();
        assert_eq!(err.to_string(), "stream: overloaded_error");
        assert!(matches!(
            Assembler::default().finish(),
            Err(Error::Stream(_))
        ));
    }
}
