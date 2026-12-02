//! `OpenAI`'s Responses API for text: `POST /v1/responses`, structured output through
//! a strict JSON schema, and conversation chaining through `previous_response_id`.

use std::fmt;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};

use crate::http::{Body, Builder, Core, record, transport};
use crate::{CallInfo, Error, Provider, Timeouts, Usage};

const PATH: &str = "/v1/responses";

/// A Responses API client for text.
pub struct OpenAiResponses {
    core: Core,
}

impl fmt::Debug for OpenAiResponses {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.core.fmt(f)
    }
}

impl Builder<OpenAiResponses> {
    /// Sends `OpenAI-Organization: org` with every request.
    pub fn organization(mut self, org: impl Into<String>) -> Self {
        self.organization = Some(org.into());
        self
    }

    /// The client.
    ///
    /// # Errors
    /// [`Error::Config`] for a base URL that is not an allowed origin.
    pub fn build(self) -> Result<OpenAiResponses, Error> {
        Ok(OpenAiResponses { core: self.core()? })
    }
}

impl OpenAiResponses {
    /// A builder for a client that authenticates with `api_key`.
    pub fn builder(api_key: impl Into<String>) -> Builder<OpenAiResponses> {
        Builder::new(
            Provider::OpenAi,
            api_key.into(),
            super::HOST,
            Timeouts::messages(),
        )
    }

    /// A builder configured from the environment: `OPENAI_API_KEY` (required),
    /// `OPENAI_BASE_URL`, `OPENAI_ORG_ID` and `LLM_ALLOWED_HOSTS` (see
    /// [`Builder`]'s environment section).
    ///
    /// # Errors
    /// [`Error::Config`] naming `OPENAI_API_KEY` when it is unset or empty.
    pub fn from_env() -> Result<Builder<OpenAiResponses>, Error> {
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

    /// Creates a response.
    ///
    /// # Errors
    /// See [`Error`]. An answer the API marks `incomplete` or that refuses is a
    /// response, not an error: see [`ResponsesResponse::incomplete_reason`] and
    /// [`ResponsesResponse::refusal`].
    pub async fn responses(&self, request: &ResponsesRequest) -> Result<ResponsesResponse, Error> {
        let info = CallInfo {
            provider: Provider::OpenAi,
            model: &request.model,
            label: request.label.as_deref(),
            max_tokens: request.max_output_tokens,
        };
        let start = Instant::now();
        if let Err(e) = self.core.admit(&info) {
            let mut r = record(&self.core, &info, start, 0, None);
            r.error = Some(e.to_string());
            self.core.finish(&r, None);
            return Err(e);
        }
        let (result, attempts, request_id) = match serde_json::to_value(request) {
            Ok(body) => {
                let (sent, attempts) = self
                    .core
                    .post(PATH, &body, &[], false, request.timeout)
                    .await;
                match sent {
                    Ok(sent) => (read(sent.body).await, attempts, sent.request_id),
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
        let mut r = record(&self.core, &info, start, attempts, request_id);
        match &result {
            Ok(resp) => {
                r.usage = resp.usage;
                r.stop_reason = Some(
                    resp.incomplete_reason()
                        .unwrap_or(resp.status.as_str())
                        .to_owned(),
                );
            }
            Err(e) => r.error = Some(e.to_string()),
        }
        self.core
            .finish(&r, result.as_ref().ok().and_then(|m| m.id.as_deref()));
        result
    }
}

async fn read(body: Body) -> Result<ResponsesResponse, Error> {
    let value: Value = match body {
        Body::Fake(v) => v,
        Body::Http(r) => {
            let bytes = r
                .bytes()
                .await
                .map_err(|e| Error::Transport(transport(&e)))?;
            serde_json::from_slice(&bytes)
                .map_err(|e| Error::Decode(format!("line {} column {}", e.line(), e.column())))?
        }
    };
    if !value.is_object() {
        return Err(Error::Decode("not a Responses answer".into()));
    }
    let mut text = String::new();
    let mut refusal: Option<String> = None;
    for item in value["output"].as_array().into_iter().flatten() {
        for part in item["content"].as_array().into_iter().flatten() {
            match part["type"].as_str() {
                Some("output_text") => text.push_str(part["text"].as_str().unwrap_or_default()),
                Some("refusal") => {
                    refusal
                        .get_or_insert_default()
                        .push_str(part["refusal"].as_str().unwrap_or_default());
                }
                _ => {}
            }
        }
    }
    let str_of = |v: &Value| v.as_str().map(str::to_owned);
    Ok(ResponsesResponse {
        id: str_of(&value["id"]),
        model: str_of(&value["model"]),
        status: str_of(&value["status"]).unwrap_or_else(|| "completed".into()),
        incomplete_reason: str_of(&value["incomplete_details"]["reason"]),
        text,
        refusal,
        usage: usage(&value["usage"]),
    })
}

/// The Responses API's usage: cached input tokens count as cache reads, the rest
/// as input.
fn usage(u: &Value) -> Usage {
    let input = u["input_tokens"].as_u64().unwrap_or(0);
    let cached = u["input_tokens_details"]["cached_tokens"]
        .as_u64()
        .unwrap_or(0)
        .min(input);
    Usage {
        input_tokens: input - cached,
        output_tokens: u["output_tokens"].as_u64().unwrap_or(0),
        cache_read_input_tokens: cached,
        ..Usage::default()
    }
}

/// A Responses API request for text.
#[derive(Clone, Default, Serialize)]
#[non_exhaustive]
pub struct ResponsesRequest {
    /// The model.
    pub model: String,
    /// The system-level instructions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
    /// The user input, as text.
    pub input: String,
    /// The response this one continues.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_response_id: Option<String>,
    /// The cap on output tokens, reasoning included.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u32>,
    /// `text.format`, when the answer must follow a schema.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<Value>,
    /// Any other field, sent as given.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
    /// The app's name for the operation. Not sent.
    #[serde(skip)]
    pub label: Option<String>,
    /// This request's attempt timeout, in place of the client's.
    #[serde(skip)]
    pub timeout: Option<Duration>,
}

impl fmt::Debug for ResponsesRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponsesRequest")
            .field("model", &self.model)
            .field("previous_response_id", &self.previous_response_id)
            .field("max_output_tokens", &self.max_output_tokens)
            .field("schema", &self.text.is_some())
            .field("label", &self.label)
            .finish_non_exhaustive()
    }
}

impl ResponsesRequest {
    /// `input` for `model`.
    #[must_use]
    pub fn new(model: impl Into<String>, input: impl Into<String>) -> Self {
        Self {
            model: model.into(),
            input: input.into(),
            ..Self::default()
        }
    }

    /// Sets `instructions`.
    #[must_use]
    pub fn instructions(mut self, text: impl Into<String>) -> Self {
        self.instructions = Some(text.into());
        self
    }

    /// Continues the conversation of the response `id` (when `Some`).
    #[must_use]
    pub fn previous(mut self, id: Option<impl Into<String>>) -> Self {
        self.previous_response_id = id.map(Into::into);
        self
    }

    /// Sets `max_output_tokens`.
    #[must_use]
    pub fn max_output_tokens(mut self, tokens: u32) -> Self {
        self.max_output_tokens = Some(tokens);
        self
    }

    /// Requires the answer to follow `schema`, under `name`, with `strict: true`
    /// (every property required, `additionalProperties: false`).
    #[must_use]
    pub fn json_schema(mut self, name: impl Into<String>, schema: Value) -> Self {
        let mut format = Map::new();
        format.insert("type".into(), "json_schema".into());
        format.insert("name".into(), Value::String(name.into()));
        format.insert("schema".into(), schema);
        format.insert("strict".into(), Value::Bool(true));
        self.text = Some(json!({ "format": format }));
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

    /// Sets a field the typed request does not name.
    #[must_use]
    pub fn field(mut self, name: impl Into<String>, value: Value) -> Self {
        self.extra.insert(name.into(), value);
        self
    }
}

/// A Responses API answer, reduced to what an app reads.
#[derive(Clone, PartialEq)]
#[non_exhaustive]
pub struct ResponsesResponse {
    /// The response id, for the next request's `previous_response_id`.
    pub id: Option<String>,
    /// The model that answered.
    pub model: Option<String>,
    /// `completed`, `incomplete`, …
    pub status: String,
    incomplete_reason: Option<String>,
    text: String,
    refusal: Option<String>,
    /// The tokens consumed.
    pub usage: Usage,
}

impl fmt::Debug for ResponsesResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponsesResponse")
            .field("id", &self.id)
            .field("model", &self.model)
            .field("status", &self.status)
            .field("incomplete_reason", &self.incomplete_reason)
            .field("refused", &self.refusal.is_some())
            .field("usage", &self.usage)
            .finish_non_exhaustive()
    }
}

impl ResponsesResponse {
    /// Every `output_text` part, concatenated.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The text parsed as JSON (a structured-output answer).
    ///
    /// # Errors
    /// [`Error::Decode`] with the position only, never the text.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, Error> {
        serde_json::from_str(&self.text)
            .map_err(|e| Error::Decode(format!("line {} column {}", e.line(), e.column())))
    }

    /// The model's refusal text, when it refused.
    #[must_use]
    pub fn refusal(&self) -> Option<&str> {
        self.refusal.as_deref()
    }

    /// Why an `incomplete` answer stopped (`max_output_tokens`, `content_filter`).
    #[must_use]
    pub fn incomplete_reason(&self) -> Option<&str> {
        self.incomplete_reason.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_serialises_the_responses_shape() {
        let req = ResponsesRequest::new("gpt-x", "Name a drink")
            .instructions("Be brief.")
            .previous(Some("resp_1"))
            .json_schema("drink", json!({"type": "object"}))
            .label("survey");
        let body = serde_json::to_value(&req).unwrap();
        assert_eq!(body["input"], "Name a drink");
        assert_eq!(body["previous_response_id"], "resp_1");
        assert_eq!(body["text"]["format"]["type"], "json_schema");
        assert_eq!(body["text"]["format"]["strict"], true);
        assert!(body.get("label").is_none() && body.get("max_output_tokens").is_none());
    }

    #[tokio::test]
    async fn output_text_and_refusals_are_read_from_any_item() {
        let value = json!({"id": "r1", "status": "incomplete",
            "incomplete_details": {"reason": "max_output_tokens"},
            "output": [
                {"type": "reasoning", "summary": [], "content": null},
                {"type": "message", "content": [
                    {"type": "output_text", "text": "{\"a\""},
                    {"type": "refusal", "refusal": "no"},
                    {"type": "output_text", "text": ":1}"}]}],
            "usage": {"input_tokens": 10, "output_tokens": 3,
                      "input_tokens_details": {"cached_tokens": 4}}});
        let r = read(Body::Fake(value)).await.unwrap();
        assert_eq!(r.text(), "{\"a\":1}");
        assert_eq!(r.json::<Value>().unwrap()["a"], 1);
        assert_eq!(r.refusal(), Some("no"));
        assert_eq!(r.incomplete_reason(), Some("max_output_tokens"));
        assert_eq!(
            (r.usage.input_tokens, r.usage.cache_read_input_tokens),
            (6, 4)
        );
        assert!(!format!("{r:?}").contains("\"a\""));
    }
}
