//! `OpenAI`'s APIs: the Images API ([`OpenAiImages`]: `POST /v1/images/generations`,
//! and `POST /v1/images/edits` when the request carries input images, sent as JSON,
//! each a base64 data URL) and the Responses API for text ([`OpenAiResponses`]:
//! `POST /v1/responses`).

use std::fmt;
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::http::{Body, Builder, Core, record, transport};
use crate::{CallInfo, Error, Provider, Timeouts, Usage};

mod text;

pub use text::{OpenAiResponses, ResponsesRequest, ResponsesResponse};

/// `OpenAI`'s API host, the client's default and only allowed host.
pub const HOST: &str = "api.openai.com";

/// Words in a code, type or message that name the safety system or the content
/// policy. They cover `moderation_blocked`, `content_policy_violation`,
/// `safety_violations` and `image_safety`, and messages such as "rejected by the
/// safety system".
const SAFETY_MARKERS: &[&str] = &["moderation_blocked", "safety", "content_policy"];

/// Whether an `OpenAI` error answer is a safety decline: a 4xx whose code, type
/// (`names`) or message names the safety system or the content policy. A request
/// parameter called `safety_identifier` in a message does not count, and neither does
/// `image_generation_user_error` alone, a type that also covers non-safety errors.
///
/// [`OpenAiImages`] applies it to its own errors; an app calls it for errors it reads
/// elsewhere. Pass the message only to classify it: it may echo the prompt, so it is
/// not kept.
///
/// ```
/// use owt_llm::openai::is_safety_decline;
///
/// assert!(is_safety_decline(400, &["moderation_blocked"], None));
/// assert!(is_safety_decline(
///     400,
///     &["image_generation_user_error"],
///     Some("Your request was rejected by the safety system."),
/// ));
/// assert!(!is_safety_decline(400, &["image_generation_user_error"], Some("Bad size.")));
/// assert!(!is_safety_decline(500, &["moderation_blocked"], None));
/// ```
#[must_use]
pub fn is_safety_decline(status: u16, names: &[&str], message: Option<&str>) -> bool {
    let names_safety = |text: &str| {
        let text = text.to_lowercase().replace("safety_identifier", "");
        SAFETY_MARKERS.iter().any(|marker| text.contains(marker))
    };
    (400..500).contains(&status)
        && (names.iter().any(|n| names_safety(n)) || message.is_some_and(names_safety))
}

/// An Images API client.
pub struct OpenAiImages {
    core: Core,
}

impl fmt::Debug for OpenAiImages {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.core.fmt(f)
    }
}

impl Builder<OpenAiImages> {
    /// Sends `OpenAI-Organization: org` with every request.
    pub fn organization(mut self, org: impl Into<String>) -> Self {
        self.organization = Some(org.into());
        self
    }

    /// The client.
    ///
    /// # Errors
    /// [`Error::Config`] for a base URL that is not an allowed origin.
    pub fn build(self) -> Result<OpenAiImages, Error> {
        Ok(OpenAiImages { core: self.core()? })
    }
}

impl OpenAiImages {
    /// A builder for a client that authenticates with `api_key`.
    pub fn builder(api_key: impl Into<String>) -> Builder<OpenAiImages> {
        Builder::new(Provider::OpenAi, api_key.into(), HOST, Timeouts::images())
    }

    /// A builder configured from the environment: `OPENAI_API_KEY` (required),
    /// `OPENAI_BASE_URL`, `OPENAI_ORG_ID` and `LLM_ALLOWED_HOSTS` (see
    /// [`Builder`]'s environment section).
    ///
    /// # Errors
    /// [`Error::Config`] naming `OPENAI_API_KEY` when it is unset or empty.
    pub fn from_env() -> Result<Builder<OpenAiImages>, Error> {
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

    /// Generates images, or edits the request's input images.
    ///
    /// # Errors
    /// See [`Error`]; [`Error::Blocked`] when the safety system declined or the answer
    /// held no image.
    pub async fn images(&self, request: &ImageRequest) -> Result<ImageResponse, Error> {
        let info = CallInfo {
            provider: Provider::OpenAi,
            model: &request.model,
            label: request.label.as_deref(),
            max_tokens: None,
        };
        let start = Instant::now();
        if let Err(e) = self.core.admit(&info) {
            let mut r = record(&self.core, &info, start, 0, None);
            r.error = Some(e.to_string());
            self.core.finish(&r, None);
            return Err(e);
        }
        let (path, body) = request.body();
        let (sent, attempts) = self
            .core
            .post(path, &body, &[], false, request.timeout)
            .await;
        let (result, request_id) = match sent {
            Ok(sent) => (read(sent.body).await, sent.request_id),
            Err(e) => {
                let id = match &e {
                    Error::Api { request_id, .. } => request_id.clone(),
                    _ => None,
                };
                (Err(blocked(e)), id)
            }
        };
        let mut r = record(&self.core, &info, start, attempts, request_id);
        match &result {
            Ok(images) => r.usage = images.usage,
            Err(e) => {
                r.usage = e.usage().unwrap_or_default();
                r.error = Some(e.to_string());
            }
        }
        self.core.finish(&r, None);
        result
    }
}

/// A safety decline (see [`is_safety_decline`]) as [`Error::Blocked`], keeping the
/// code and dropping the message.
fn blocked(e: Error) -> Error {
    match e {
        Error::Api {
            status,
            kind,
            message,
            ..
        } if is_safety_decline(status, kind.as_deref().as_slice(), message.as_deref()) => {
            Error::Blocked {
                code: kind.unwrap_or_else(|| "safety_system".into()),
                usage: None,
            }
        }
        e => e,
    }
}

async fn read(body: Body) -> Result<ImageResponse, Error> {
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
    let mut images = Vec::new();
    for datum in value["data"].as_array().into_iter().flatten() {
        let Some(b64) = datum["b64_json"].as_str() else {
            continue;
        };
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .map_err(|_| Error::Decode("an image that is not base64".into()))?;
        images.push(GeneratedImage {
            bytes,
            revised_prompt: datum["revised_prompt"].as_str().map(str::to_owned),
        });
    }
    if images.is_empty() {
        // A 200 is billed even without an image: carry what it reported.
        return Err(Error::Blocked {
            code: "no_image".into(),
            usage: value["usage"].is_object().then(|| usage(&value["usage"])),
        });
    }
    Ok(ImageResponse {
        images,
        usage: usage(&value["usage"]),
        created: value["created"].as_i64(),
    })
}

/// The Images API's usage: input split into text and image tokens, output into image
/// and text tokens.
fn usage(u: &Value) -> Usage {
    let n = |v: &Value| v.as_u64();
    let input = n(&u["input_tokens"]).unwrap_or(0);
    let image_in = n(&u["input_tokens_details"]["image_tokens"]).unwrap_or(0);
    let text_in =
        n(&u["input_tokens_details"]["text_tokens"]).unwrap_or(input.saturating_sub(image_in));
    let output = n(&u["output_tokens"]).unwrap_or(0);
    let image_out = n(&u["output_tokens_details"]["image_tokens"]).unwrap_or(output);
    let text_out =
        n(&u["output_tokens_details"]["text_tokens"]).unwrap_or(output.saturating_sub(image_out));
    Usage {
        input_tokens: text_in,
        output_tokens: text_out,
        image_input_tokens: image_in,
        image_output_tokens: image_out,
        ..Usage::default()
    }
}

/// An image generation or edit.
#[derive(Clone, Default, Serialize)]
#[non_exhaustive]
pub struct ImageRequest {
    /// The model (`gpt-image-…`).
    pub model: String,
    /// What to draw.
    pub prompt: String,
    /// `1024x1024`, `auto`, …
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<String>,
    /// `low`, `medium`, `high`, `auto`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quality: Option<String>,
    /// `png`, `jpeg`, `webp`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_format: Option<String>,
    /// `transparent`, `opaque`, `auto`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub background: Option<String>,
    /// How many images.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub n: Option<u32>,
    /// Images to edit; none for a generation.
    #[serde(skip)]
    pub images: Vec<InputImage>,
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

impl fmt::Debug for ImageRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImageRequest")
            .field("model", &self.model)
            .field("size", &self.size)
            .field("quality", &self.quality)
            .field("images", &self.images.len())
            .field("label", &self.label)
            .finish_non_exhaustive()
    }
}

impl ImageRequest {
    /// A generation of `prompt` by `model`.
    #[must_use]
    pub fn new(model: impl Into<String>, prompt: impl Into<String>) -> Self {
        Self {
            model: model.into(),
            prompt: prompt.into(),
            ..Self::default()
        }
    }

    /// Sets `size`.
    #[must_use]
    pub fn size(mut self, size: impl Into<String>) -> Self {
        self.size = Some(size.into());
        self
    }

    /// Sets `quality`.
    #[must_use]
    pub fn quality(mut self, quality: impl Into<String>) -> Self {
        self.quality = Some(quality.into());
        self
    }

    /// Sets `output_format`.
    #[must_use]
    pub fn output_format(mut self, format: impl Into<String>) -> Self {
        self.output_format = Some(format.into());
        self
    }

    /// Adds an image to edit, making this an edit.
    #[must_use]
    pub fn edit(mut self, image: InputImage) -> Self {
        self.images.push(image);
        self
    }

    /// Names the operation for logs and records.
    #[must_use]
    pub fn label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    /// Sets a field the typed request does not name.
    #[must_use]
    pub fn field(mut self, name: impl Into<String>, value: Value) -> Self {
        self.extra.insert(name.into(), value);
        self
    }

    fn body(&self) -> (&'static str, Value) {
        let mut body = serde_json::to_value(self).unwrap_or_default();
        if self.images.is_empty() {
            return ("/v1/images/generations", body);
        }
        body["images"] = self
            .images
            .iter()
            .map(|i| {
                json!({"image_url": format!(
                    "data:{};base64,{}",
                    i.media_type,
                    base64::engine::general_purpose::STANDARD.encode(&i.bytes)
                )})
            })
            .collect();
        ("/v1/images/edits", body)
    }
}

/// An image to edit.
#[derive(Clone, PartialEq, Eq)]
pub struct InputImage {
    /// `image/png`, `image/jpeg`, `image/webp`.
    pub media_type: String,
    /// The image.
    pub bytes: Vec<u8>,
}

impl fmt::Debug for InputImage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "InputImage({}, {} bytes)",
            self.media_type,
            self.bytes.len()
        )
    }
}

impl InputImage {
    /// A PNG.
    #[must_use]
    pub fn png(bytes: Vec<u8>) -> Self {
        Self {
            media_type: "image/png".into(),
            bytes,
        }
    }

    /// A JPEG.
    #[must_use]
    pub fn jpeg(bytes: Vec<u8>) -> Self {
        Self {
            media_type: "image/jpeg".into(),
            bytes,
        }
    }
}

/// The images that came back.
#[derive(Clone, PartialEq)]
#[non_exhaustive]
pub struct ImageResponse {
    /// At least one.
    pub images: Vec<GeneratedImage>,
    /// The tokens consumed; zero when the API reported none.
    pub usage: Usage,
    /// The `created` timestamp.
    pub created: Option<i64>,
}

impl fmt::Debug for ImageResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImageResponse")
            .field("images", &self.images.len())
            .field("usage", &self.usage)
            .finish_non_exhaustive()
    }
}

/// One generated image.
#[derive(Clone, PartialEq, Eq)]
pub struct GeneratedImage {
    /// The image, in the requested `output_format`.
    pub bytes: Vec<u8>,
    /// The prompt as the model rewrote it, when it says.
    pub revised_prompt: Option<String>,
}

impl fmt::Debug for GeneratedImage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "GeneratedImage({} bytes)", self.bytes.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_edit_sends_its_images_as_data_urls_to_the_edits_endpoint() {
        let req = ImageRequest::new("gpt-image-x", "redraw")
            .quality("low")
            .edit(InputImage::png(vec![1, 2, 3]));
        let (path, body) = req.body();
        assert_eq!(path, "/v1/images/edits");
        assert_eq!(body["images"][0]["image_url"], "data:image/png;base64,AQID");
        assert_eq!(body["quality"], "low");
        assert!(body.get("label").is_none());
        assert_eq!(
            ImageRequest::new("m", "p").body().0,
            "/v1/images/generations"
        );
    }

    #[test]
    fn usage_splits_text_and_image_tokens() {
        let u = usage(&json!({"input_tokens": 50, "output_tokens": 300,
            "input_tokens_details": {"image_tokens": 40}, "output_tokens_details": {"image_tokens": 290}}));
        assert_eq!(
            (
                u.input_tokens,
                u.image_input_tokens,
                u.image_output_tokens,
                u.output_tokens
            ),
            (10, 40, 290, 10)
        );
        assert_eq!(usage(&Value::Null), Usage::default());
    }

    fn client(fake: &crate::Fake, log: &crate::CallLog) -> OpenAiImages {
        OpenAiImages::builder("sk-test")
            .fake(fake)
            .retry(crate::Retry::none())
            .observer(std::sync::Arc::new(log.clone()))
            .build()
            .unwrap()
    }

    fn error_reply(status: u16, error: &Value) -> crate::FakeReply {
        crate::FakeReply {
            status,
            headers: Vec::new(),
            body: json!({ "error": error }),
        }
    }

    #[tokio::test]
    async fn safety_declines_are_blocked_whatever_code_they_carry() {
        let declines = [
            json!({"type": "image_generation_user_error", "code": "moderation_blocked",
                   "message": "Your request was rejected by the safety system. the secret prompt"}),
            json!({"type": "invalid_request_error", "code": "content_policy_violation"}),
            json!({"type": "image_generation_user_error", "code": "safety_violations"}),
            json!({"type": "image_safety"}),
            json!({"type": "image_generation_user_error",
                   "message": "Rejected under our Content_Policy: the secret prompt"}),
            json!({"type": "invalid_request_error", "code": "other",
                   "message": "Your request was rejected as a result of our safety system."}),
        ];
        for error in declines {
            let fake = crate::Fake::new();
            fake.push(error_reply(400, &error));
            let log = crate::CallLog::new();
            let e = client(&fake, &log)
                .images(&ImageRequest::new("gpt-image-x", "the secret prompt"))
                .await
                .unwrap_err();
            assert!(
                matches!(&e, Error::Blocked { usage: None, .. }),
                "{error}: {e:?}"
            );
            let code = error["code"].as_str().or(error["type"].as_str()).unwrap();
            assert_eq!(e.kind(), Some(code), "{error}");
            // The message is matched, never kept.
            assert_eq!(e.provider_message(), None);
            let shown = format!("{e} {e:?} {:?}", log.records());
            assert!(!shown.contains("secret"), "{shown}");
        }
    }

    #[tokio::test]
    async fn other_errors_are_not_declines() {
        let others = [
            (
                400,
                json!({"type": "image_generation_user_error", "code": "invalid_size",
                         "message": "The size is not supported."}),
            ),
            (
                400,
                json!({"type": "invalid_request_error", "code": "invalid_value",
                         "message": "Invalid 'safety_identifier': too long."}),
            ),
            (
                500,
                json!({"type": "server_error", "message": "The safety system timed out."}),
            ),
        ];
        for (status, error) in others {
            let fake = crate::Fake::new();
            fake.push(error_reply(status, &error));
            let e = client(&fake, &crate::CallLog::new())
                .images(&ImageRequest::new("gpt-image-x", "x"))
                .await
                .unwrap_err();
            assert!(matches!(&e, Error::Api { .. }), "{error}: {e:?}");
        }
    }

    #[tokio::test]
    async fn an_answer_without_an_image_carries_its_reported_usage() {
        let fake = crate::Fake::new();
        fake.push(crate::FakeReply::ok(json!({"created": 0, "data": [],
            "usage": {"input_tokens": 50, "output_tokens": 0,
                      "input_tokens_details": {"text_tokens": 10, "image_tokens": 40}}})))
            .push(crate::FakeReply::ok(json!({"created": 0, "data": []})));
        let log = crate::CallLog::new();
        let c = client(&fake, &log);
        let e = c
            .images(&ImageRequest::new("gpt-image-x", "x"))
            .await
            .unwrap_err();
        assert_eq!(e.kind(), Some("no_image"));
        let reported = e.usage().expect("the reported usage");
        assert_eq!(
            (reported.input_tokens, reported.image_input_tokens),
            (10, 40)
        );
        assert_eq!(log.records()[0].usage, reported);

        let e = c
            .images(&ImageRequest::new("gpt-image-x", "x"))
            .await
            .unwrap_err();
        assert!(matches!(&e, Error::Blocked { code, usage: None } if code == "no_image"));
        assert_eq!(log.records()[1].usage, Usage::default());
    }
}
