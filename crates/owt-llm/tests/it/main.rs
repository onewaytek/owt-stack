//! The clients against a stand-in API on a local port: no network.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::Response;
use owt_llm::anthropic::{Block, Effort, StopReason};
use owt_llm::openai::InputImage;
use owt_llm::{
    Anthropic, CallInfo, CallLog, CallRecord, Error, Fake, FakeReply, ImageRequest,
    MessagesRequest, Observer, OpenAiImages, OpenAiResponses, ResponsesRequest, Retry, Timeouts,
    Transport, Usage,
};
use serde_json::{Value, json};

/// A scripted answer from the stand-in.
#[derive(Clone)]
struct Reply {
    status: u16,
    headers: Vec<(&'static str, String)>,
    chunks: Vec<String>,
    delay: Duration,
}

fn reply(status: u16, body: &Value) -> Reply {
    Reply {
        status,
        headers: vec![("request-id", "req_123".into())],
        chunks: vec![body.to_string()],
        delay: Duration::ZERO,
    }
}

type Seen = Arc<Mutex<Vec<(String, HeaderMap, Value)>>>;

/// A stand-in API: answers every path with the next scripted reply, recording each
/// request.
async fn server(script: Vec<Reply>) -> (String, Seen) {
    let seen: Seen = Arc::default();
    let script = Arc::new(Mutex::new(VecDeque::from(script)));
    let s = seen.clone();
    let app = Router::new().fallback(move |uri: Uri, headers: HeaderMap, body: String| {
        let s = s.clone();
        let script = script.clone();
        async move {
            s.lock().unwrap().push((
                uri.path().to_owned(),
                headers,
                serde_json::from_str(&body).unwrap_or_default(),
            ));
            let r = script
                .lock()
                .unwrap()
                .pop_front()
                .expect("a scripted reply");
            tokio::time::sleep(r.delay).await;
            let mut builder = Response::builder().status(StatusCode::from_u16(r.status).unwrap());
            for (k, v) in &r.headers {
                builder = builder.header(*k, v);
            }
            let chunks = r.chunks.clone();
            let stream = futures_stream(chunks);
            builder.body(Body::from_stream(stream)).unwrap()
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}"), seen)
}

/// The chunks as a body stream, a few milliseconds apart.
fn futures_stream(
    chunks: Vec<String>,
) -> impl futures::Stream<Item = Result<String, std::io::Error>> + Send {
    let (tx, rx) = tokio::sync::mpsc::channel(16);
    tokio::spawn(async move {
        for c in chunks {
            if tx.send(Ok(c)).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });
    tokio_stream_from(rx)
}

fn tokio_stream_from(
    mut rx: tokio::sync::mpsc::Receiver<Result<String, std::io::Error>>,
) -> impl futures::Stream<Item = Result<String, std::io::Error>> + Send {
    futures::stream::poll_fn(move |cx| rx.poll_recv(cx))
}

fn message(text: &str) -> Value {
    json!({
        "id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
        "content": [{"type": "text", "text": text}],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 12, "output_tokens": 3, "cache_read_input_tokens": 100, "cache_creation_input_tokens": 0},
    })
}

fn fast_retry() -> Retry {
    Retry {
        initial_backoff: Duration::from_millis(1),
        max_backoff: Duration::from_millis(2),
        ..Retry::default()
    }
}

fn client(base: &str, log: &CallLog) -> Anthropic {
    Anthropic::builder("sk-test-key")
        .base_url(base)
        .allow_loopback_http()
        .retry(fast_retry())
        .observer(Arc::new(log.clone()))
        .build()
        .unwrap()
}

fn request() -> MessagesRequest {
    MessagesRequest::new("claude-opus-5-5", 256)
        .system_cached("You are terse.")
        .user("the patient's secret prompt")
        .effort(Effort::Low)
        .label("summarise")
}

#[tokio::test]
async fn a_call_sends_the_key_version_and_body_and_records_usage() {
    let (base, seen) = server(vec![reply(200, &message("Hi."))]).await;
    let log = CallLog::new();
    let r = client(&base, &log).messages(&request()).await.unwrap();
    assert_eq!(r.text(), "Hi.");
    assert_eq!(r.stop_reason, Some(StopReason::EndTurn));

    let seen = seen.lock().unwrap();
    let (path, headers, body) = &seen[0];
    assert_eq!(path, "/v1/messages");
    assert_eq!(headers["x-api-key"], "sk-test-key");
    assert_eq!(headers["anthropic-version"], "2026-10-21");
    assert!(headers.get("anthropic-beta").is_none());
    assert_eq!(
        body["system"][0]["cache_control"],
        json!({"type": "ephemeral"})
    );
    assert!(body.get("stream").is_none());
    assert!(body.get("label").is_none());

    let records = log.records();
    assert_eq!(records.len(), 1);
    let rec = &records[0];
    assert_eq!(rec.label.as_deref(), Some("summarise"));
    assert_eq!(rec.request_id.as_deref(), Some("req_123"));
    assert_eq!(rec.attempts, 1);
    assert_eq!(rec.usage.cache_read_input_tokens, 100);
    assert_eq!(rec.stop_reason.as_deref(), Some("end_turn"));
    assert!(rec.error.is_none());
}

#[tokio::test]
async fn overloaded_and_rate_limited_attempts_are_retried() {
    let mut limited = reply(
        429,
        &json!({"type": "error", "error": {"type": "rate_limit_error", "message": "m"}}),
    );
    limited.headers.push(("retry-after", "0".into()));
    let (base, seen) = server(vec![
        reply(
            529,
            &json!({"type": "error", "error": {"type": "overloaded_error", "message": "m"}}),
        ),
        limited,
        reply(200, &message("ok")),
    ])
    .await;
    let log = CallLog::new();
    let r = client(&base, &log).messages(&request()).await.unwrap();
    assert_eq!(r.text(), "ok");
    assert_eq!(seen.lock().unwrap().len(), 3);
    assert_eq!(log.records()[0].attempts, 3);
}

#[tokio::test]
async fn a_long_retry_after_is_handed_back_not_slept_on() {
    let mut limited = reply(
        429,
        &json!({"type": "error", "error": {"type": "rate_limit_error", "message": "m"}}),
    );
    limited.headers.push(("retry-after", "600".into()));
    let (base, seen) = server(vec![limited]).await;
    let e = client(&base, &CallLog::new())
        .messages(&request())
        .await
        .unwrap_err();
    assert_eq!(e.retry_after(), Some(Duration::from_secs(600)));
    assert!(e.is_retryable());
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn should_retry_false_and_client_errors_are_not_retried() {
    let mut unavailable = reply(503, &json!({}));
    unavailable.headers.push(("x-should-retry", "false".into()));
    let invalid = reply(
        400,
        &json!({"type": "error", "error": {"type": "invalid_request_error", "message": "the patient's secret prompt is bad"}}),
    );
    let (base, seen) = server(vec![unavailable, invalid]).await;
    let c = client(&base, &CallLog::new());
    assert_eq!(
        c.messages(&request()).await.unwrap_err().status(),
        Some(503)
    );
    let e = c.messages(&request()).await.unwrap_err();
    assert_eq!(e.to_string(), "400 invalid_request_error");
    assert!(e.provider_message().unwrap().contains("secret"));
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn a_stream_hands_over_text_as_it_arrives() {
    let events = [
        json!({"type": "message_start", "message": {"id": "msg_s", "model": "m", "content": [], "usage": {"input_tokens": 5, "output_tokens": 1}}}),
        json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
        json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Once "}}),
        json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "upon"}}),
        json!({"type": "content_block_stop", "index": 0}),
        json!({"type": "message_delta", "delta": {"stop_reason": "max_tokens"}, "usage": {"output_tokens": 2}}),
        json!({"type": "message_stop"}),
    ];
    let mut sse = String::new();
    for e in &events {
        let kind = e["type"].as_str().unwrap();
        write!(sse, "event: {kind}\r\ndata: {e}\r\n\r\n").unwrap();
    }
    // Split mid-event, so the reader must join chunks.
    let (a, b) = sse.split_at(sse.len() / 2 + 3);
    let streamed = Reply {
        status: 200,
        headers: vec![("content-type", "text/event-stream".into())],
        chunks: vec![a.to_owned(), b.to_owned()],
        delay: Duration::ZERO,
    };
    let (base, seen) = server(vec![streamed]).await;
    let log = CallLog::new();
    let mut pieces = Vec::new();
    let r = client(&base, &log)
        .stream(&request(), &mut |t: &str| pieces.push(t.to_owned()))
        .await
        .unwrap();
    assert_eq!(pieces, ["Once ", "upon"]);
    assert_eq!(r.text(), "Once upon");
    assert_eq!(r.stop_reason, Some(StopReason::MaxTokens));
    assert_eq!(seen.lock().unwrap()[0].2["stream"], true);
    assert_eq!(log.records()[0].usage.output_tokens, 2);
}

#[tokio::test]
async fn a_slow_answer_times_out() {
    let mut slow = reply(200, &message("late"));
    slow.delay = Duration::from_millis(500);
    let (base, _) = server(vec![slow]).await;
    let c = Anthropic::builder("k")
        .base_url(&base)
        .allow_loopback_http()
        .retry(Retry::none())
        .timeouts(Timeouts {
            request: Duration::from_millis(100),
            ..Timeouts::messages()
        })
        .build()
        .unwrap();
    let e = c.messages(&request()).await.unwrap_err();
    assert!(matches!(e, Error::Transport(Transport::Timeout)), "{e:?}");
}

/// A stand-in that answers one request with `head` and then holds the connection
/// open, never finishing the body.
async fn stalling_server(head: &'static str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 16 * 1024];
        let _ = socket.read(&mut buf).await;
        socket.write_all(head.as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_secs(30)).await;
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn a_streamed_call_does_not_wait_on_a_stalled_error_body() {
    let base = stalling_server(
        "HTTP/1.1 400 Bad Request\r\ncontent-type: application/json\r\n\
         request-id: req_stalled\r\ncontent-length: 4096\r\n\r\n{\"error\":",
    )
    .await;
    let c = Anthropic::builder("k")
        .base_url(&base)
        .allow_loopback_http()
        .retry(Retry::none())
        .timeouts(Timeouts {
            stream_idle: Duration::from_millis(200),
            ..Timeouts::messages()
        })
        .build()
        .unwrap();
    let (request, mut on_text) = (request(), |_: &str| {});
    let call = c.stream(&request, &mut on_text);
    let e = tokio::time::timeout(Duration::from_secs(10), call)
        .await
        .expect("the call ends once the idle timeout passes")
        .unwrap_err();
    assert_eq!(e.status(), Some(400));
    assert_eq!(e.to_string(), "400 error");
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let mut moved = reply(307, &json!({}));
    moved
        .headers
        .push(("location", "https://elsewhere.example/v1/messages".into()));
    let (base, seen) = server(vec![moved]).await;
    let e = client(&base, &CallLog::new())
        .messages(&request())
        .await
        .unwrap_err();
    assert_eq!(e.status(), Some(307));
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn the_base_url_must_be_an_allowed_origin() {
    let refused = |b: owt_llm::Builder<Anthropic>| matches!(b.build(), Err(Error::Config(_)));
    assert!(refused(
        Anthropic::builder("k").base_url("http://127.0.0.1:1")
    ));
    assert!(refused(
        Anthropic::builder("k").base_url("https://proxy.example")
    ));
    assert!(refused(
        Anthropic::builder("k").base_url("https://api.anthropic.com/v1/files")
    ));
    assert!(
        Anthropic::builder("k")
            .allowed_hosts(&["proxy.example"])
            .base_url("https://proxy.example")
            .build()
            .is_ok()
    );
    assert!(matches!(
        OpenAiImages::builder("k")
            .base_url("https://api.anthropic.com")
            .build(),
        Err(Error::Config(_))
    ));
}

#[tokio::test]
async fn betas_are_sent_or_refused() {
    let fake = Fake::new();
    fake.otherwise(|_| FakeReply::text("ok"));
    let c = Anthropic::builder("k")
        .fake(&fake)
        .beta("a-2026-01-01")
        .build()
        .unwrap();
    let mut req = request();
    req.betas.push("b-2026-01-01".into());
    c.messages(&req).await.unwrap();
    assert_eq!(
        fake.last().unwrap().header("anthropic-beta"),
        Some("a-2026-01-01,b-2026-01-01")
    );

    assert!(matches!(
        Anthropic::builder("k")
            .fake(&fake)
            .beta("a")
            .no_betas()
            .build(),
        Err(Error::Config(_))
    ));
    let strict = Anthropic::builder("k")
        .fake(&fake)
        .no_betas()
        .build()
        .unwrap();
    assert!(matches!(strict.messages(&req).await, Err(Error::Config(_))));
    assert_eq!(fake.seen().len(), 1);
}

struct Budget;
impl Observer for Budget {
    fn admit(&self, call: &CallInfo<'_>) -> Result<(), String> {
        if call.label == Some("summarise") {
            Err("budget spent".into())
        } else {
            Ok(())
        }
    }
    fn record(&self, _: &CallRecord) {}
}

#[tokio::test]
async fn an_observer_can_refuse_a_call_before_it_is_sent() {
    let fake = Fake::new();
    let c = Anthropic::builder("k")
        .fake(&fake)
        .observer(Arc::new(Budget))
        .build()
        .unwrap();
    let e = c.messages(&request()).await.unwrap_err();
    assert_eq!(e.to_string(), "refused: budget spent");
    assert_eq!(fake.seen().len(), 0);
}

/// A log sink for the test's subscriber.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);
impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "current_thread")]
async fn logs_carry_ids_and_tokens_never_bodies_or_the_key() {
    let captured = Captured::default();
    let sink = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || sink.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    // Sibling tests run in parallel with no subscriber, so tracing may already have cached
    // these callsites as never enabled; recompute interest now that this one is set.
    tracing::callsite::rebuild_interest_cache();

    let fake = Fake::new();
    fake.push(FakeReply::text("the patient's secret answer").usage(Usage {
        input_tokens: 42,
        ..Usage::default()
    }));
    fake.push(FakeReply::error(400, "invalid_request_error"));
    let c = Anthropic::builder("sk-test-key")
        .fake(&fake)
        .build()
        .unwrap();
    c.messages(&request()).await.unwrap();
    let e = c.messages(&request()).await.unwrap_err();
    let _ = format!("{e} {e:?} {c:?} {:?}", request());

    let logs = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    assert!(
        logs.contains("claude-opus-5-5") && logs.contains("input_tokens=42"),
        "{logs}"
    );
    assert!(
        logs.contains("summarise") && logs.contains("req_fake"),
        "{logs}"
    );
    assert!(!logs.contains("secret"), "{logs}");
    assert!(!logs.contains("sk-test-key"), "{logs}");
    assert!(!format!("{c:?}").contains("sk-test-key"));
}

#[tokio::test]
async fn the_fake_scripts_refusals_and_records_requests() {
    let fake = Fake::new();
    fake.push(FakeReply::overloaded())
        .push(FakeReply::refusal("cyber"))
        .push(FakeReply::json(&json!({"ok": true})));
    let c = Anthropic::fake(&fake);
    let refused = c.messages(&request()).await.unwrap();
    assert_eq!(
        refused.refusal().unwrap().category.as_deref(),
        Some("cyber")
    );
    assert_eq!(fake.seen().len(), 2, "the 529 was retried");
    let answer = c
        .messages(&request().json_schema(json!({"type": "object"})))
        .await
        .unwrap();
    assert_eq!(answer.json::<Value>().unwrap(), json!({"ok": true}));
    assert_eq!(answer.model, "claude-opus-5-5");
    let last = fake.last().unwrap();
    assert_eq!(last.body["output_config"]["format"]["type"], "json_schema");
    assert!(matches!(&answer.content[0], Block::Text { .. }));

    let e = c.messages(&request()).await.unwrap_err();
    assert_eq!(e.kind(), Some("fake_unscripted"));

    let mut streamed = String::new();
    fake.push(FakeReply::text("whole"));
    c.stream(&request(), &mut |t: &str| streamed.push_str(t))
        .await
        .unwrap();
    assert_eq!(streamed, "whole");
}

#[tokio::test]
async fn images_are_generated_and_edited_over_http() {
    let png = [0x89u8, b'P', b'N', b'G'];
    let (base, seen) = server(vec![
        reply(200, &FakeReply::image(&png).body),
        reply(200, &FakeReply::image(&png).body),
        reply(400, &json!({"error": {"type": "image_generation_user_error", "code": "moderation_blocked", "message": "no"}})),
    ])
    .await;
    let log = CallLog::new();
    let c = OpenAiImages::builder("sk-openai")
        .base_url(&base)
        .allow_loopback_http()
        .organization("org-1")
        .observer(Arc::new(log.clone()))
        .build()
        .unwrap();
    let generated = c
        .images(
            &ImageRequest::new("gpt-image-x", "a cat")
                .size("1024x1024")
                .output_format("png"),
        )
        .await
        .unwrap();
    assert_eq!(generated.images[0].bytes, png);
    assert_eq!(generated.usage.image_output_tokens, 1);
    c.images(&ImageRequest::new("gpt-image-x", "tidy").edit(InputImage::jpeg(vec![1])))
        .await
        .unwrap();
    let blocked = c
        .images(&ImageRequest::new("gpt-image-x", "x"))
        .await
        .unwrap_err();
    assert!(matches!(&blocked, Error::Blocked { code, .. } if code == "moderation_blocked"));

    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].0, "/v1/images/generations");
    assert_eq!(seen[0].1["authorization"], "Bearer sk-openai");
    assert_eq!(seen[0].1["openai-organization"], "org-1");
    assert!(seen[0].1.get("anthropic-version").is_none());
    assert_eq!(seen[0].2["size"], "1024x1024");
    assert_eq!(seen[1].0, "/v1/images/edits");
    assert_eq!(
        seen[1].2["images"][0]["image_url"],
        "data:image/jpeg;base64,AQ=="
    );
    assert_eq!(seen.len(), 3, "a moderation block is not retried");
    assert_eq!(log.records().len(), 3);
}

#[tokio::test]
async fn an_answer_with_no_image_is_blocked() {
    let fake = Fake::new();
    fake.push(FakeReply::ok(json!({"data": []})));
    let e = OpenAiImages::fake(&fake)
        .images(&ImageRequest::new("m", "p"))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), Some("no_image"));
}

#[tokio::test]
async fn responses_send_schema_and_chain_over_http_and_retry() {
    #[derive(serde::Deserialize)]
    struct Nick {
        nickname: String,
    }
    let (base, seen) = server(vec![
        reply(
            500,
            &json!({"error": {"type": "server_error", "message": "x"}}),
        ),
        reply(
            200,
            &FakeReply::response_json(&json!({"nickname": "Zesty"})).body,
        ),
        reply(
            400,
            &json!({"error": {"type": "invalid_request_error", "message": "bad"}}),
        ),
    ])
    .await;
    let log = CallLog::new();
    let c = OpenAiResponses::builder("sk-openai")
        .base_url(&base)
        .allow_loopback_http()
        .organization("org-1")
        .retry(fast_retry())
        .observer(Arc::new(log.clone()))
        .build()
        .unwrap();
    let schema = json!({"type": "object", "properties": {"nickname": {"type": "string"}},
        "required": ["nickname"], "additionalProperties": false});
    let r = c
        .responses(
            &ResponsesRequest::new("gpt-x", "a nickname, please")
                .instructions("Be playful.")
                .previous(Some("resp_0"))
                .json_schema("nickname", schema)
                .label("nickname")
                .timeout(Duration::from_secs(5)),
        )
        .await
        .unwrap();
    assert_eq!(r.json::<Nick>().unwrap().nickname, "Zesty");
    assert_eq!(r.id.as_deref(), Some("resp_fake"));
    let e = c
        .responses(&ResponsesRequest::new("gpt-x", "again"))
        .await
        .unwrap_err();
    assert_eq!(e.status(), Some(400));

    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 3, "the 500 is retried, the 400 is not");
    assert_eq!(seen[1].0, "/v1/responses");
    assert_eq!(seen[1].1["authorization"], "Bearer sk-openai");
    assert_eq!(seen[1].1["openai-organization"], "org-1");
    assert_eq!(seen[1].2["previous_response_id"], "resp_0");
    assert_eq!(seen[1].2["instructions"], "Be playful.");
    assert_eq!(seen[1].2["text"]["format"]["name"], "nickname");
    let records = log.records();
    assert_eq!(records[0].attempts, 2);
    assert_eq!(records[0].label.as_deref(), Some("nickname"));
    assert_eq!(records[0].stop_reason.as_deref(), Some("completed"));
    assert_eq!(records[0].usage.input_tokens, 1);
    assert!(records[1].error.is_some());
}

#[tokio::test]
async fn the_fake_answers_responses_and_refusals() {
    let fake = Fake::new();
    fake.push(FakeReply::response_text("Pop"))
        .push(FakeReply::response_refusal("I can't help with that."));
    let c = OpenAiResponses::fake(&fake);
    let r = c
        .responses(&ResponsesRequest::new("gpt-x", "Name a drink"))
        .await
        .unwrap();
    assert_eq!((r.text(), r.model.as_deref()), ("Pop", Some("gpt-x")));
    let r = c
        .responses(&ResponsesRequest::new("gpt-x", "x"))
        .await
        .unwrap();
    assert_eq!(r.refusal(), Some("I can't help with that."));
    assert_eq!(r.text(), "");
    assert_eq!(fake.last().unwrap().path, "/v1/responses");
}
