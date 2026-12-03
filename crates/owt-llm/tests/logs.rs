//! What the clients log, in a binary of its own so its subscriber is the process's.

use std::io::Write;
use std::sync::{Arc, Mutex};

use owt_llm::anthropic::Effort;
use owt_llm::{Anthropic, Fake, FakeReply, MessagesRequest, Usage};

fn request() -> MessagesRequest {
    MessagesRequest::new("claude-opus-5-5", 256)
        .system_cached("You are terse.")
        .user("the patient's secret prompt")
        .effort(Effort::Low)
        .label("summarise")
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
    // The only test in this binary, with the subscriber installed for the whole process: a
    // test running alongside with no subscriber would cache the callsites as never enabled.
    tracing::subscriber::set_global_default(subscriber).unwrap();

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
