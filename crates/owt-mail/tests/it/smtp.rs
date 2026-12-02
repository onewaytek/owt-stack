//! `MAIL_URL` → the TLS mode `Smtp` uses: credentials never travel in plaintext.

use owt_mail::{DEFAULT_TIMEOUT, Smtp, SmtpTls};
use owt_runtime::logging::Sensitive;

fn smtp(url: &str) -> anyhow::Result<Smtp> {
    Smtp::from_url(
        &Sensitive::new(url.into()),
        "a@b.c".parse().unwrap(),
        DEFAULT_TIMEOUT,
    )
}

fn tls(url: &str) -> SmtpTls {
    smtp(url).unwrap().tls()
}

fn refusal(url: &str) -> String {
    let err = format!("{:#}", smtp(url).unwrap_err());
    assert!(!err.contains("hunter2"), "{err}");
    err
}

#[test]
fn plain_smtp_is_starttls_required() {
    assert_eq!(
        tls("smtp://u:hunter2@smtp.example.com:587"),
        SmtpTls::StartTls
    );
    assert_eq!(tls("smtp://smtp.example.com"), SmtpTls::StartTls);
    assert_eq!(
        tls("smtp://u:hunter2@smtp.example.com:587?tls=required"),
        SmtpTls::StartTls
    );
}

#[test]
fn smtps_is_implicit_tls() {
    assert_eq!(
        tls("smtps://u:hunter2@smtp.example.com:465"),
        SmtpTls::Implicit
    );
    assert_eq!(tls("smtps://u:hunter2@smtp.example.com"), SmtpTls::Implicit);
}

#[test]
fn plaintext_is_an_explicit_opt_out_for_a_local_catcher() {
    assert_eq!(tls("smtp://mailpit:1025?tls=none"), SmtpTls::None);
    assert_eq!(
        tls("smtp://u:hunter2@localhost:1025?tls=none"),
        SmtpTls::None
    );
    assert_eq!(
        tls("smtp://u:hunter2@127.0.0.1:1025?tls=none"),
        SmtpTls::None
    );
    assert_eq!(tls("smtp://u:hunter2@[::1]:1025?tls=none"), SmtpTls::None);
    assert!(refusal("smtp://u:hunter2@smtp.example.com:25?tls=none").contains("not loopback"));
    assert!(refusal("smtp://u@mailpit:25?tls=none").contains("not loopback"));
}

#[test]
fn downgradable_and_unknown_modes_are_refused() {
    assert!(
        refusal("smtp://u:hunter2@smtp.example.com:587?tls=opportunistic")
            .contains("opportunistic")
    );
    assert!(refusal("smtp://u:hunter2@smtp.example.com?tls=off").contains("tls parameter"));
    assert!(refusal("smtps://u:hunter2@smtp.example.com?tls=none").contains("tls parameter"));
    assert!(refusal("ftp://u:hunter2@h").contains("not an smtp://"));
}

#[test]
fn debug_shows_the_mode_not_the_password() {
    let shown = format!(
        "{:?}",
        smtp("smtp://u:hunter2@smtp.example.com:587").unwrap()
    );
    assert!(
        shown.contains("StartTls") && !shown.contains("hunter2"),
        "{shown}"
    );
}

/// A fake SMTP server on loopback that greets with `greeting` and answers `RCPT`
/// with `rcpt`, everything else with a 250. Returns its `MAIL_URL`.
async fn fake_server(greeting: &'static str, rcpt: &'static str) -> String {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("smtp://{}?tls=none", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (read, mut write) = stream.into_split();
                let mut lines = BufReader::new(read).lines();
                write.write_all(greeting.as_bytes()).await.ok();
                while let Ok(Some(line)) = lines.next_line().await {
                    let verb = line.get(..4).unwrap_or_default().to_ascii_uppercase();
                    let answer = match verb.as_str() {
                        "RCPT" => rcpt,
                        "QUIT" => "221 bye\r\n",
                        _ => "250 ok\r\n",
                    };
                    if write.write_all(answer.as_bytes()).await.is_err() || verb == "QUIT" {
                        break;
                    }
                }
            });
        }
    });
    url
}

fn mailer(url: &str) -> owt_mail::Mail {
    owt_mail::Mail::new(smtp(url).unwrap())
}

fn ana() -> owt_mail::Email {
    owt_mail::Email::new(
        "Ana <ana@example.com>",
        "Your link",
        "https://x.example/l/1",
    )
}

/// Fails if `err`'s text or `Debug` holds any part of Ana's address.
fn assert_no_address(err: &owt_mail::Error) {
    let text = err.to_string();
    let debug = format!("{err:?}");
    for leak in ["ana", "example.com", "@"] {
        assert!(!text.contains(leak), "{leak} in {text}");
        assert!(!debug.contains(leak), "{leak} in {debug}");
    }
}

#[tokio::test]
async fn a_refused_recipient_shows_the_codes_but_no_address() {
    let url = fake_server(
        "220 fake ESMTP\r\n",
        "550 5.1.1 <ana@example.com>: Recipient address rejected: User unknown\r\n",
    )
    .await;
    let err = mailer(&url).send(&ana()).await.unwrap_err();
    assert_no_address(&err);
    assert_eq!(err.to_string(), "smtp refused the message (550 5.1.1)");
    let masked = err.provider_text().unwrap();
    assert!(
        masked.contains("<[address]>: Recipient address rejected"),
        "{masked}"
    );
}

#[tokio::test]
async fn a_garbled_server_reply_is_unreachable_and_masked() {
    let url = fake_server("hello ana@example.com, this is not smtp\r\n", "250 ok\r\n").await;
    let err = mailer(&url).send(&ana()).await.unwrap_err();
    assert!(
        matches!(
            err,
            owt_mail::Error::Unreachable {
                provider: "smtp",
                ..
            }
        ),
        "{err:?}"
    );
    assert_no_address(&err);
}
