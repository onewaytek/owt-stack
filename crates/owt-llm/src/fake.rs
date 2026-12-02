//! A stand-in for both APIs behind the real clients, for tests.

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine as _;
use serde_json::{Value, json};

use crate::Usage;

/// A fake API. Pass it to [`Builder::fake`](crate::Builder::fake); every request the
/// client sends is recorded ([`Fake::seen`]) and answered with the next scripted
/// [`FakeReply`], or by the [`Fake::otherwise`] closure when the script is empty, or
/// else with a non-retryable `418 fake_unscripted`. Clones share their state.
#[derive(Clone, Default)]
pub struct Fake(Arc<Inner>);

type Otherwise = Arc<dyn Fn(&Seen) -> FakeReply + Send + Sync>;

#[derive(Default)]
struct Inner {
    script: Mutex<VecDeque<FakeReply>>,
    seen: Mutex<Vec<Seen>>,
    otherwise: Mutex<Option<Otherwise>>,
}

/// One request the fake received. The key is never recorded.
#[derive(Clone, Debug, PartialEq)]
pub struct Seen {
    /// `/v1/messages`, `/v1/responses`, `/v1/images/generations` or
    /// `/v1/images/edits`.
    pub path: String,
    /// The JSON body.
    pub body: Value,
    /// The headers besides the key (`anthropic-version`, `anthropic-beta`, …).
    pub headers: Vec<(String, String)>,
}

impl Seen {
    /// The header `name`, if it was sent.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// One scripted answer: a status, headers and a JSON body.
#[derive(Clone, Debug, PartialEq)]
pub struct FakeReply {
    /// The HTTP status.
    pub status: u16,
    /// The response headers.
    pub headers: Vec<(String, String)>,
    /// The JSON body. A Messages or Responses answer without `model` gets the
    /// request's.
    pub body: Value,
}

impl FakeReply {
    /// A Messages answer whose content is one text block, `stop_reason: end_turn`.
    #[must_use]
    pub fn text(text: impl Into<String>) -> Self {
        Self::message(json!([{"type": "text", "text": text.into()}]), "end_turn")
    }

    /// A Messages answer whose text is `value` serialised (structured output).
    #[must_use]
    pub fn json(value: &Value) -> Self {
        Self::text(value.to_string())
    }

    /// A Messages answer with `content` blocks and `stop_reason`.
    #[must_use]
    #[allow(clippy::needless_pass_by_value)]
    pub fn message(content: Value, stop_reason: &str) -> Self {
        Self::ok(json!({
            "id": "msg_fake",
            "type": "message",
            "role": "assistant",
            "content": content,
            "stop_reason": stop_reason,
            "stop_sequence": null,
            "usage": {"input_tokens": 1, "output_tokens": 1},
        }))
    }

    /// A refusal: `stop_reason: refusal` with `stop_details.category`.
    #[must_use]
    pub fn refusal(category: &str) -> Self {
        let mut reply = Self::message(json!([]), "refusal");
        reply.body["stop_details"] =
            json!({"type": "refusal", "category": category, "explanation": null});
        reply
    }

    /// Text cut off at `max_tokens`.
    #[must_use]
    pub fn max_tokens(text: impl Into<String>) -> Self {
        Self::message(json!([{"type": "text", "text": text.into()}]), "max_tokens")
    }

    /// An `OpenAI` Responses answer whose output is `text`, `status: completed`.
    #[must_use]
    pub fn response_text(text: impl Into<String>) -> Self {
        Self::response(json!([{"type": "output_text", "text": text.into(), "annotations": []}]))
    }

    /// An `OpenAI` Responses answer whose text is `value` serialised (structured
    /// output).
    #[must_use]
    pub fn response_json(value: &Value) -> Self {
        Self::response_text(value.to_string())
    }

    /// An `OpenAI` Responses answer in which the model refuses with `text`.
    #[must_use]
    pub fn response_refusal(text: impl Into<String>) -> Self {
        Self::response(json!([{"type": "refusal", "refusal": text.into()}]))
    }

    /// An `OpenAI` Responses answer with one output message of `content` parts.
    #[allow(clippy::needless_pass_by_value)]
    fn response(content: Value) -> Self {
        Self::ok(json!({
            "id": "resp_fake",
            "object": "response",
            "status": "completed",
            "incomplete_details": null,
            "output": [{"type": "message", "id": "msg_fake", "status": "completed",
                        "role": "assistant", "content": content}],
            "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2,
                      "input_tokens_details": {"cached_tokens": 0},
                      "output_tokens_details": {"reasoning_tokens": 0}},
        }))
    }

    /// An `OpenAI` images answer holding `image` (any bytes).
    #[must_use]
    pub fn image(image: &[u8]) -> Self {
        Self::ok(json!({
            "created": 0,
            "data": [{"b64_json": base64::engine::general_purpose::STANDARD.encode(image)}],
            "usage": {"input_tokens": 1, "output_tokens": 1,
                      "input_tokens_details": {"text_tokens": 1, "image_tokens": 0},
                      "output_tokens_details": {"image_tokens": 1, "text_tokens": 0}},
        }))
    }

    /// An error status with the provider's error body.
    #[must_use]
    pub fn error(status: u16, kind: &str) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: json!({"type": "error", "error": {"type": kind, "code": kind, "message": format!("fake {kind}")}}),
        }
    }

    /// A 429 asking for `seconds` before the next attempt.
    #[must_use]
    pub fn rate_limited(seconds: u64) -> Self {
        Self::error(429, "rate_limit_error").header("retry-after", &seconds.to_string())
    }

    /// A 529 `overloaded_error`.
    #[must_use]
    pub fn overloaded() -> Self {
        Self::error(529, "overloaded_error")
    }

    /// `OpenAI`'s safety system declining an image request.
    #[must_use]
    pub fn moderation_blocked() -> Self {
        Self::error(400, "moderation_blocked")
    }

    /// A 200 with `body`.
    #[must_use]
    pub fn ok(body: Value) -> Self {
        Self {
            status: 200,
            headers: vec![("request-id".into(), "req_fake".into())],
            body,
        }
    }

    /// This reply with the usage `usage` (Messages shape).
    #[must_use]
    pub fn usage(mut self, usage: Usage) -> Self {
        self.body["usage"] = serde_json::to_value(usage).unwrap_or_default();
        self
    }

    /// This reply with the header `name: value` added.
    #[must_use]
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }
}

impl Fake {
    /// A fake with nothing scripted.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Queues `reply` as the answer to a coming request.
    #[allow(clippy::must_use_candidate)]
    pub fn push(&self, reply: FakeReply) -> &Self {
        lock(&self.0.script).push_back(reply);
        self
    }

    /// Answers with `f` whenever the script is empty.
    pub fn otherwise(&self, f: impl Fn(&Seen) -> FakeReply + Send + Sync + 'static) -> &Self {
        *lock(&self.0.otherwise) = Some(Arc::new(f));
        self
    }

    /// Every request so far, oldest first.
    #[must_use]
    pub fn seen(&self) -> Vec<Seen> {
        lock(&self.0.seen).clone()
    }

    /// The latest request.
    #[must_use]
    pub fn last(&self) -> Option<Seen> {
        lock(&self.0.seen).last().cloned()
    }

    pub(crate) fn answer(
        &self,
        path: &str,
        body: &Value,
        headers: &[(&'static str, String)],
    ) -> FakeReply {
        let seen = Seen {
            path: path.to_owned(),
            body: body.clone(),
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_owned(), v.clone()))
                .collect(),
        };
        lock(&self.0.seen).push(seen.clone());
        let scripted = lock(&self.0.script).pop_front();
        let otherwise = lock(&self.0.otherwise).clone();
        let mut reply = scripted
            .or_else(|| otherwise.map(|f| f(&seen)))
            .unwrap_or_else(|| FakeReply::error(418, "fake_unscripted"));
        let answer = (path == "/v1/messages" && reply.body.get("content").is_some())
            || (path == "/v1/responses" && reply.body.get("output").is_some());
        if answer && reply.body.get("model").is_none() {
            reply.body["model"] = body["model"].clone();
        }
        reply
    }
}

impl fmt::Debug for Fake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Fake")
            .field("scripted", &lock(&self.0.script).len())
            .field("seen", &lock(&self.0.seen).len())
            .finish()
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}
