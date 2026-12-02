//! The transport both clients share: origin check, headers, retries, timeouts, the
//! fake, and the per-call log line and observer.

use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::{CallInfo, CallRecord, Error, Fake, Observer, Provider, Retry, Timeouts, Transport};

/// Loopback hosts [`Builder::allow_loopback_http`] admits over plain http.
const LOOPBACK: &[&str] = &["127.0.0.1", "localhost", "[::1]"];

/// The most of an error answer's body the client reads.
const ERROR_BODY_MAX: usize = 64 * 1024;

/// The longest error type or code the client keeps.
const CODE_MAX: usize = 64;

/// Builds an [`Anthropic`](crate::Anthropic), [`OpenAiResponses`](crate::OpenAiResponses)
/// or [`OpenAiImages`](crate::OpenAiImages) client. `C` is the client it builds.
///
/// # From the environment
///
/// Each client's `from_env` returns a builder configured from these variables, named
/// as the providers' own SDKs name them; the builder's other settings stay available.
///
/// | Variable | Client | Meaning |
/// |---|---|---|
/// | `ANTHROPIC_API_KEY` | Anthropic | The key. Required. |
/// | `ANTHROPIC_BASE_URL` | Anthropic | The origin, in place of `https://api.anthropic.com`. |
/// | `OPENAI_API_KEY` | `OpenAI` | The key. Required. |
/// | `OPENAI_BASE_URL` | `OpenAI` | The origin, in place of `https://api.openai.com`; a trailing `/v1` (the `OpenAI` SDK's form) is dropped. |
/// | `OPENAI_ORG_ID` | `OpenAI` | Sent as `OpenAI-Organization`. |
/// | `LLM_ALLOWED_HOSTS` | all | Comma-separated hosts replacing the provider's own allow-list. |
///
/// A base URL on another host needs that host in `LLM_ALLOWED_HOSTS`: the allow-list
/// is never widened by the base URL itself. A loopback http base URL is read here and
/// refused by `build` unless [`Builder::allow_loopback_http`] is called. An empty
/// variable counts as unset. Errors name the variable, never its value.
#[must_use]
pub struct Builder<C> {
    pub(crate) provider: Provider,
    key: String,
    base_url: String,
    hosts: Vec<String>,
    loopback: bool,
    timeouts: Timeouts,
    retry: Retry,
    observer: Option<Arc<dyn Observer>>,
    pub(crate) betas: Vec<String>,
    pub(crate) no_betas: bool,
    pub(crate) organization: Option<String>,
    fake: Option<Fake>,
    _client: PhantomData<fn() -> C>,
}

impl<C> fmt::Debug for Builder<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Builder")
            .field("provider", &self.provider)
            .field("base_url", &self.base_url)
            .field("hosts", &self.hosts)
            .finish_non_exhaustive()
    }
}

impl<C> Builder<C> {
    pub(crate) fn new(provider: Provider, key: String, host: &str, timeouts: Timeouts) -> Self {
        Self {
            provider,
            key,
            base_url: format!("https://{host}"),
            hosts: vec![host.to_owned()],
            loopback: false,
            timeouts,
            retry: Retry::default(),
            observer: None,
            betas: Vec::new(),
            no_betas: false,
            organization: None,
            fake: None,
            _client: PhantomData,
        }
    }

    /// Reads the variables in the type's documentation through `var`, over the
    /// builder `make` returns for the key.
    pub(crate) fn from_vars(
        make: fn(String) -> Self,
        var: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Self, Error> {
        let get = |name: &str| var(name).filter(|v| !v.trim().is_empty());
        let mut builder = make(String::new());
        let (key_var, url_var) = match builder.provider {
            Provider::Anthropic => ("ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL"),
            Provider::OpenAi => ("OPENAI_API_KEY", "OPENAI_BASE_URL"),
        };
        let key = get(key_var).ok_or_else(|| Error::Config(format!("{key_var} is not set")))?;
        key.trim().clone_into(&mut builder.key);
        if let Some(hosts) = get("LLM_ALLOWED_HOSTS") {
            builder.hosts = hosts
                .split(',')
                .map(str::trim)
                .filter(|h| !h.is_empty())
                .map(str::to_owned)
                .collect();
        }
        if let Some(url) = get(url_var) {
            let mut url = url.trim().trim_end_matches('/');
            if builder.provider == Provider::OpenAi {
                url = url.strip_suffix("/v1").unwrap_or(url);
            }
            let url = url.to_owned();
            // Loopback http passes here, so the caller can still opt in; `core`
            // checks the origin again against the builder's final settings.
            origin(&url, &builder.hosts, true)
                .map_err(|e| Error::Config(format!("{url_var}: {}", config_message(e))))?;
            builder.base_url = url;
        }
        if builder.provider == Provider::OpenAi {
            builder.organization = get("OPENAI_ORG_ID").map(|v| v.trim().to_owned());
        }
        Ok(builder)
    }

    /// The API's origin (`https://host`, no path). It must name an allowed host.
    pub fn base_url(mut self, url: impl Into<String>) -> Self {
        self.base_url = url.into();
        self
    }

    /// The hosts a base URL may name, replacing the provider's own.
    pub fn allowed_hosts(mut self, hosts: &[&str]) -> Self {
        self.hosts = hosts.iter().map(|h| (*h).to_owned()).collect();
        self
    }

    /// Admit `http://` on `127.0.0.1`, `localhost` or `[::1]`, any port: a local
    /// stand-in for the API in tests.
    pub fn allow_loopback_http(mut self) -> Self {
        self.loopback = true;
        self
    }

    /// The timeouts ([`Timeouts::messages`] or [`Timeouts::images`] by default).
    pub fn timeouts(mut self, timeouts: Timeouts) -> Self {
        self.timeouts = timeouts;
        self
    }

    /// The retry policy ([`Retry::default`] by default).
    pub fn retry(mut self, retry: Retry) -> Self {
        self.retry = retry;
        self
    }

    /// The app's hooks around every call.
    pub fn observer(mut self, observer: Arc<dyn Observer>) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Send every request to `fake` instead of the network. The base URL is not
    /// checked.
    pub fn fake(mut self, fake: &Fake) -> Self {
        self.fake = Some(fake.clone());
        self
    }

    pub(crate) fn core(self) -> Result<Core, Error> {
        let (http, base) = if self.fake.is_some() {
            (None, "fake:".to_owned())
        } else {
            let base = origin(&self.base_url, &self.hosts, self.loopback)?;
            let http = reqwest::Client::builder()
                .connect_timeout(self.timeouts.connect)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|_| Error::Config("the HTTP client does not build".into()))?;
            (Some(http), base)
        };
        if self.no_betas && !self.betas.is_empty() {
            return Err(Error::Config(
                "betas are switched off for this client".into(),
            ));
        }
        Ok(Core {
            provider: self.provider,
            key: self.key,
            base,
            http,
            fake: self.fake,
            timeouts: self.timeouts,
            retry: self.retry,
            observer: self.observer,
            betas: self.betas,
            no_betas: self.no_betas,
            organization: self.organization,
        })
    }
}

/// The process environment, for `from_env`.
pub(crate) fn process_env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// A configuration error's message without its `configuration: ` prefix.
fn config_message(e: Error) -> String {
    match e {
        Error::Config(m) => m,
        e => e.to_string(),
    }
}

/// `base` as an origin, if it is one the client may call.
fn origin(base: &str, hosts: &[String], loopback: bool) -> Result<String, Error> {
    let url =
        url::Url::parse(base).map_err(|_| Error::Config("the base URL does not parse".into()))?;
    if !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(Error::Config(
            "the base URL is an origin: no path, query or credentials".into(),
        ));
    }
    let host = url.host_str().unwrap_or_default();
    let allowed =
        (url.scheme() == "https" && url.port().is_none() && hosts.iter().any(|h| h == host))
            || (loopback && url.scheme() == "http" && LOOPBACK.contains(&host));
    if !allowed {
        return Err(Error::Config(format!(
            "the base URL is https on {}",
            hosts.join(", ")
        )));
    }
    Ok(url.origin().ascii_serialization())
}

/// What both clients hold.
pub(crate) struct Core {
    pub(crate) provider: Provider,
    key: String,
    base: String,
    http: Option<reqwest::Client>,
    fake: Option<Fake>,
    pub(crate) timeouts: Timeouts,
    retry: Retry,
    observer: Option<Arc<dyn Observer>>,
    betas: Vec<String>,
    no_betas: bool,
    organization: Option<String>,
}

impl fmt::Debug for Core {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("provider", &self.provider)
            .field("base", &self.base)
            .field("betas", &self.betas)
            .finish_non_exhaustive()
    }
}

/// A successful answer: its body still to be read.
pub(crate) struct Sent {
    pub(crate) request_id: Option<String>,
    pub(crate) body: Body,
}

pub(crate) enum Body {
    Http(reqwest::Response),
    Fake(Value),
}

/// One attempt's failure, with what decides a retry.
struct Failure {
    error: Error,
    should_retry: Option<bool>,
}

impl Core {
    /// Asks the observer whether the call may be made.
    pub(crate) fn admit(&self, info: &CallInfo<'_>) -> Result<(), Error> {
        match &self.observer {
            Some(o) => o.admit(info).map_err(Error::Denied),
            None => Ok(()),
        }
    }

    /// Logs the finished call and hands it to the observer.
    pub(crate) fn finish(&self, record: &CallRecord, message_id: Option<&str>) {
        let latency_ms = u64::try_from(record.latency.as_millis()).unwrap_or(u64::MAX);
        let u = &record.usage;
        match &record.error {
            None => tracing::info!(
                target: "owt_llm",
                provider = record.provider.as_str(),
                model = %record.model,
                label = record.label.as_deref(),
                request_id = record.request_id.as_deref(),
                message_id,
                attempts = record.attempts,
                latency_ms,
                input_tokens = u.input_tokens,
                output_tokens = u.output_tokens,
                cache_read_tokens = u.cache_read_input_tokens,
                cache_write_tokens = u.cache_creation_input_tokens,
                image_input_tokens = u.image_input_tokens,
                image_output_tokens = u.image_output_tokens,
                stop_reason = record.stop_reason.as_deref(),
                "model call"
            ),
            Some(error) => tracing::warn!(
                target: "owt_llm",
                provider = record.provider.as_str(),
                model = %record.model,
                label = record.label.as_deref(),
                request_id = record.request_id.as_deref(),
                attempts = record.attempts,
                latency_ms,
                error = %error,
                "model call failed"
            ),
        }
        if let Some(o) = &self.observer {
            o.record(record);
        }
    }

    /// POSTs `body` to `path`, retrying what is worth retrying. Returns the attempts
    /// made alongside the result.
    pub(crate) async fn post(
        &self,
        path: &'static str,
        body: &Value,
        request_betas: &[String],
        stream: bool,
        timeout: Option<Duration>,
    ) -> (Result<Sent, Error>, u32) {
        let mut betas: Vec<&str> = self.betas.iter().map(String::as_str).collect();
        for b in request_betas {
            if !betas.contains(&b.as_str()) {
                betas.push(b);
            }
        }
        if self.no_betas && !betas.is_empty() {
            return (
                Err(Error::Config(
                    "betas are switched off for this client".into(),
                )),
                0,
            );
        }
        let mut attempt = 0;
        loop {
            attempt += 1;
            let failure = match self.attempt(path, body, &betas, stream, timeout).await {
                Ok(sent) => return (Ok(sent), attempt),
                Err(f) => f,
            };
            let retryable = failure
                .should_retry
                .unwrap_or_else(|| failure.error.is_retryable());
            if !retryable || attempt > self.retry.max_retries {
                return (Err(failure.error), attempt);
            }
            let wait = match failure.error.retry_after() {
                Some(after) if after > self.retry.max_retry_after => {
                    return (Err(failure.error), attempt);
                }
                Some(after) => after,
                None => self.backoff(attempt),
            };
            tokio::time::sleep(wait).await;
        }
    }

    /// A random wait in `[0, min(max, initial × 2^(attempt-1))]`.
    fn backoff(&self, attempt: u32) -> Duration {
        let cap = self
            .retry
            .initial_backoff
            .saturating_mul(1 << (attempt - 1).min(16))
            .min(self.retry.max_backoff);
        let random = std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish();
        #[allow(clippy::cast_precision_loss)]
        let fraction = (random >> 11) as f64 / (1u64 << 53) as f64;
        cap.mul_f64(fraction)
    }

    async fn attempt(
        &self,
        path: &'static str,
        body: &Value,
        betas: &[&str],
        stream: bool,
        timeout: Option<Duration>,
    ) -> Result<Sent, Failure> {
        let mut headers: Vec<(&'static str, String)> = Vec::new();
        match self.provider {
            Provider::Anthropic => {
                headers.push((
                    "anthropic-version",
                    crate::anthropic::API_VERSION.to_owned(),
                ));
                if !betas.is_empty() {
                    headers.push(("anthropic-beta", betas.join(",")));
                }
            }
            Provider::OpenAi => {
                if let Some(org) = &self.organization {
                    headers.push(("openai-organization", org.clone()));
                }
            }
        }
        if let Some(fake) = &self.fake {
            return faked(fake, path, body, &headers);
        }
        let http = self
            .http
            .as_ref()
            .expect("a client without a fake has an HTTP client");
        let mut request = http.post(format!("{}{path}", self.base)).json(body);
        request = match self.provider {
            Provider::Anthropic => request.header("x-api-key", &self.key),
            Provider::OpenAi => request.bearer_auth(&self.key),
        };
        for (k, v) in headers {
            request = request.header(k, v);
        }
        let response = if stream {
            let idle = self.timeouts.stream_idle;
            match tokio::time::timeout(idle, request.send()).await {
                Ok(r) => r,
                Err(_) => {
                    return Err(Failure {
                        error: Error::Transport(Transport::Timeout),
                        should_retry: None,
                    });
                }
            }
        } else {
            request
                .timeout(timeout.unwrap_or(self.timeouts.request))
                .send()
                .await
        };
        let response = response.map_err(|e| Failure {
            error: Error::Transport(transport(&e)),
            should_retry: None,
        })?;
        let h = |name: &str| {
            response
                .headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        };
        let request_id = h("request-id").or_else(|| h("x-request-id"));
        let status = response.status().as_u16();
        if response.status().is_success() {
            return Ok(Sent {
                request_id,
                body: Body::Http(response),
            });
        }
        let (after_ms, after_secs, should) =
            (h("retry-after-ms"), h("retry-after"), h("x-should-retry"));
        let within = if stream {
            self.timeouts.stream_idle
        } else {
            timeout.unwrap_or(self.timeouts.request)
        };
        let text = error_body(response, within).await;
        Err(failure(
            status,
            &text,
            request_id,
            after_ms.as_deref(),
            after_secs.as_deref(),
            should.as_deref(),
        ))
    }
}

/// One attempt answered by the fake.
fn faked(
    fake: &Fake,
    path: &str,
    body: &Value,
    headers: &[(&'static str, String)],
) -> Result<Sent, Failure> {
    let reply = fake.answer(path, body, headers);
    let header = |name: &str| {
        reply
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };
    let request_id = header("request-id")
        .or_else(|| header("x-request-id"))
        .map(str::to_owned);
    if (200..300).contains(&reply.status) {
        return Ok(Sent {
            request_id,
            body: Body::Fake(reply.body),
        });
    }
    Err(failure(
        reply.status,
        &reply.body.to_string(),
        request_id,
        header("retry-after-ms"),
        header("retry-after"),
        header("x-should-retry"),
    ))
}

/// An error answer's body: at most [`ERROR_BODY_MAX`] bytes, and what arrived within
/// `within`.
async fn error_body(mut response: reqwest::Response, within: Duration) -> String {
    let mut buf: Vec<u8> = Vec::new();
    let read = async {
        while buf.len() < ERROR_BODY_MAX {
            match response.chunk().await {
                Ok(Some(chunk)) => buf.extend_from_slice(&chunk),
                _ => break,
            }
        }
    };
    let _ = tokio::time::timeout(within, read).await;
    buf.truncate(ERROR_BODY_MAX);
    String::from_utf8_lossy(&buf).into_owned()
}

/// A provider's error type or code as an identifier safe to show and log: short, and
/// of letters, digits, `_`, `-` and `.` only. Anything else is dropped.
pub(crate) fn code(v: &Value) -> Option<String> {
    v.as_str()
        .filter(|s| {
            !s.is_empty()
                && s.len() <= CODE_MAX
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        })
        .map(str::to_owned)
}

/// The class of a reqwest error.
pub(crate) fn transport(e: &reqwest::Error) -> Transport {
    if e.is_timeout() {
        Transport::Timeout
    } else if e.is_connect() {
        Transport::Connect
    } else {
        Transport::Other
    }
}

/// An error status as an [`Error::Api`], read from the provider's error body
/// (`{"error": {"type": …, "code": …, "message": …}}`).
fn failure(
    status: u16,
    text: &str,
    request_id: Option<String>,
    retry_after_ms: Option<&str>,
    retry_after: Option<&str>,
    should_retry: Option<&str>,
) -> Failure {
    let json: Value = serde_json::from_str(text).unwrap_or_default();
    let error = &json["error"];
    let kind = code(&error["code"]).or_else(|| code(&error["type"]));
    let message = error["message"]
        .as_str()
        .map(|m| m.chars().take(300).collect());
    let retry_after = retry_after_ms
        .and_then(|v| v.trim().parse::<f64>().ok())
        .map(|ms| ms / 1000.0)
        .or_else(|| retry_after.and_then(|v| v.trim().parse::<f64>().ok()))
        .filter(|s| s.is_finite() && *s >= 0.0)
        .and_then(|s| Duration::try_from_secs_f64(s).ok());
    let retryable = matches!(status, 408 | 409 | 429 | 529) || (500..600).contains(&status);
    Failure {
        error: Error::Api {
            status,
            kind,
            message,
            request_id,
            retry_after,
            retryable,
        },
        should_retry: match should_retry {
            Some("true") => Some(true),
            Some("false") => Some(false),
            _ => None,
        },
    }
}

/// The record of a call that ended before or after it was sent.
pub(crate) fn record(
    core: &Core,
    info: &CallInfo<'_>,
    start: Instant,
    attempts: u32,
    request_id: Option<String>,
) -> CallRecord {
    CallRecord {
        provider: core.provider,
        model: info.model.to_owned(),
        label: info.label.map(str::to_owned),
        request_id,
        attempts,
        latency: start.elapsed(),
        usage: crate::Usage::default(),
        stop_reason: None,
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hosts() -> Vec<String> {
        vec!["api.anthropic.com".to_owned()]
    }

    #[test]
    fn a_base_url_is_an_https_origin_on_an_allowed_host() {
        assert_eq!(
            origin("https://api.anthropic.com", &hosts(), false).unwrap(),
            "https://api.anthropic.com"
        );
        assert_eq!(
            origin("https://api.anthropic.com/", &hosts(), false).unwrap(),
            "https://api.anthropic.com"
        );
        for bad in [
            "http://api.anthropic.com",
            "https://api.anthropic.com:8443",
            "https://api.anthropic.com/v1",
            "https://api.anthropic.com/?x=1",
            "https://user:pw@api.anthropic.com",
            "https://api.anthropic.com.evil.example",
            "https://proxy.example",
            "http://127.0.0.1:8080",
            "not a url",
        ] {
            assert!(origin(bad, &hosts(), false).is_err(), "{bad}");
        }
    }

    fn vars(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |name| {
            pairs
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
        }
    }

    #[test]
    fn the_environment_names_the_missing_variable_never_a_value() {
        let e = Builder::from_vars(crate::Anthropic::builder, &vars(&[])).unwrap_err();
        assert_eq!(e.to_string(), "configuration: ANTHROPIC_API_KEY is not set");
        let e = Builder::from_vars(
            crate::OpenAiResponses::builder,
            &vars(&[("OPENAI_API_KEY", " ")]),
        )
        .unwrap_err();
        assert_eq!(e.to_string(), "configuration: OPENAI_API_KEY is not set");
        let e = Builder::from_vars(
            crate::Anthropic::builder,
            &vars(&[
                ("ANTHROPIC_API_KEY", "sk-secret"),
                ("ANTHROPIC_BASE_URL", "https://proxy.example"),
            ]),
        )
        .unwrap_err()
        .to_string();
        assert!(e.starts_with("configuration: ANTHROPIC_BASE_URL: "), "{e}");
        assert!(
            !e.contains("sk-secret") && !e.contains("proxy.example"),
            "{e}"
        );
    }

    #[test]
    fn the_environment_sets_key_origin_hosts_and_organization() {
        let b = Builder::from_vars(
            crate::OpenAiResponses::builder,
            &vars(&[
                ("OPENAI_API_KEY", "sk-o"),
                ("OPENAI_BASE_URL", "https://proxy.example/v1/"),
                ("OPENAI_ORG_ID", "org-1"),
                ("LLM_ALLOWED_HOSTS", "api.openai.com, proxy.example"),
            ]),
        )
        .unwrap();
        assert_eq!(
            (b.key.as_str(), b.base_url.as_str()),
            ("sk-o", "https://proxy.example")
        );
        assert_eq!(b.hosts, ["api.openai.com", "proxy.example"]);
        assert_eq!(b.organization.as_deref(), Some("org-1"));
        let b = Builder::from_vars(
            crate::Anthropic::builder,
            &vars(&[("ANTHROPIC_API_KEY", "sk-a"), ("OPENAI_ORG_ID", "org-1")]),
        )
        .unwrap();
        assert_eq!(b.base_url, "https://api.anthropic.com");
        assert_eq!(b.hosts, ["api.anthropic.com"]);
        assert!(b.organization.is_none());
        assert!(b.build().is_ok());
    }

    #[test]
    fn loopback_http_only_when_allowed() {
        assert_eq!(
            origin("http://127.0.0.1:8080", &hosts(), true).unwrap(),
            "http://127.0.0.1:8080"
        );
        assert!(origin("http://[::1]:9", &hosts(), true).is_ok());
        assert!(origin("http://10.0.0.1:8080", &hosts(), true).is_err());
    }

    #[test]
    fn a_loopback_base_url_from_the_environment_needs_the_opt_in() {
        let env = vars(&[
            ("ANTHROPIC_API_KEY", "sk-a"),
            ("ANTHROPIC_BASE_URL", "http://127.0.0.1:8080"),
        ]);
        let b = Builder::from_vars(crate::Anthropic::builder, &env).unwrap();
        assert!(matches!(b.build(), Err(Error::Config(_))));
        let b = Builder::from_vars(crate::Anthropic::builder, &env).unwrap();
        assert!(b.allow_loopback_http().build().is_ok());
        let elsewhere = vars(&[
            ("ANTHROPIC_API_KEY", "sk-a"),
            ("ANTHROPIC_BASE_URL", "http://10.0.0.1:8080"),
        ]);
        assert!(Builder::from_vars(crate::Anthropic::builder, &elsewhere).is_err());
    }

    #[test]
    fn an_absurd_retry_after_is_ignored_not_a_panic() {
        for huge in ["1e300", "inf", "-1", "soon"] {
            let f = failure(429, "", None, None, Some(huge), None);
            assert_eq!(f.error.retry_after(), None, "{huge}");
            let f = failure(429, "", None, Some(huge), None, None);
            assert_eq!(f.error.retry_after(), None, "{huge}");
        }
    }

    #[test]
    fn an_error_shows_an_identifier_never_the_providers_text() {
        let f = failure(
            400,
            r#"{"error":{"type":"invalid_request_error","message":"echo: the secret prompt"}}"#,
            Some("req_1".into()),
            None,
            None,
            None,
        );
        let shown = format!("{} {:?}", f.error, f.error);
        assert!(shown.contains("invalid_request_error"), "{shown}");
        assert!(shown.contains("req_1"), "{shown}");
        assert!(!shown.contains("secret"), "{shown}");
        assert_eq!(f.error.provider_message(), Some("echo: the secret prompt"));
        let blocked = Error::Blocked {
            code: "moderation_blocked".into(),
            message: Some("the secret prompt".into()),
        };
        assert!(!format!("{blocked:?}").contains("secret"));

        // A type or code that is not an identifier is dropped, not shown.
        let long = "x".repeat(CODE_MAX + 1);
        for kind in ["the secret prompt", "a/b", long.as_str()] {
            let body = format!(r#"{{"error":{{"code":"{kind}","type":"api_error"}}}}"#);
            let f = failure(500, &body, None, None, None, None);
            assert_eq!(f.error.to_string(), "500 api_error", "{kind}");
        }
        let f = failure(
            500,
            r#"{"error":{"type":"not an id"}}"#,
            None,
            None,
            None,
            None,
        );
        assert_eq!(f.error.to_string(), "500 error");
    }

    #[test]
    fn statuses_and_headers_decide_a_retry() {
        let f = failure(
            429,
            r#"{"error":{"type":"rate_limit_error","message":"slow down"}}"#,
            None,
            None,
            Some("3"),
            None,
        );
        assert!(f.error.is_retryable());
        assert_eq!(f.error.retry_after(), Some(Duration::from_secs(3)));
        assert_eq!(f.error.kind(), Some("rate_limit_error"));
        assert_eq!(f.error.to_string(), "429 rate_limit_error");
        assert_eq!(f.error.provider_message(), Some("slow down"));

        let f = failure(500, "", None, Some("250"), Some("9"), None);
        assert_eq!(f.error.retry_after(), Some(Duration::from_millis(250)));
        for s in [408, 409, 503, 529] {
            assert!(
                failure(s, "", None, None, None, None).error.is_retryable(),
                "{s}"
            );
        }
        for s in [400, 401, 403, 404, 413] {
            assert!(
                !failure(s, "", None, None, None, None).error.is_retryable(),
                "{s}"
            );
        }
        assert_eq!(
            failure(503, "", None, None, None, Some("false")).should_retry,
            Some(false)
        );
        let f = failure(
            400,
            r#"{"error":{"type":"invalid_request_error","code":"moderation_blocked"}}"#,
            None,
            None,
            None,
            None,
        );
        assert_eq!(f.error.kind(), Some("moderation_blocked"));
    }
}
