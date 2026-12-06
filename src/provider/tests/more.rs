//! Stream limits, cancellable retry waits and billing-code classification.

use super::errors::{retry, sleep_unless_cancelled, ErrorKind, ProviderError};
use super::*;

const STREAM_HEAD: &str = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n";

/// Serves one connection: the head, then `send` chunks until it returns None or the client leaves.
fn serve_stream(
    mut next: impl FnMut(usize) -> Option<(Vec<u8>, Duration)> + Send + 'static,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!(
        "http://127.0.0.1:{}/v1",
        listener.local_addr().unwrap().port()
    );
    std::thread::spawn(move || {
        let Ok(mut conn) = accept_within(&listener, Duration::from_secs(10)) else {
            return;
        };
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if conn.read_exact(&mut byte).is_err() {
                return;
            }
            head.push(byte[0]);
        }
        let _ = conn.write_all(STREAM_HEAD.as_bytes());
        let mut i = 0;
        while let Some((chunk, pause)) = next(i) {
            if conn.write_all(&chunk).is_err() {
                return;
            }
            std::thread::sleep(pause);
            i += 1;
        }
    });
    base
}

fn chat(base: &str, cancel: &CancelFlag, limits: &StreamLimits) -> Result<ChatTurn, AppError> {
    let agent = build_guarded_agent(10, true);
    let route = Route::unchecked(&agent, "ollama", base).with_cancel(cancel);
    stream_chat_limited(
        &route,
        None,
        "m",
        &serde_json::json!([]),
        None,
        limits,
        &mut |_| Ok(()),
    )
}

#[test]
fn a_trickling_stream_hits_the_total_deadline() {
    let base = serve_stream(|i| (i < 40).then(|| (b"d".to_vec(), Duration::from_millis(200))));
    let limits = StreamLimits {
        deadline: Duration::from_millis(800),
        ..StreamLimits::default()
    };
    let started = Instant::now();
    let err = chat(&base, &CancelFlag::new(), &limits)
        .unwrap_err()
        .to_string();
    assert!(err.contains("timed out"), "{err}");
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn a_line_over_the_limit_is_refused() {
    let base = serve_stream(|i| {
        let mut line = b"data: ".to_vec();
        line.extend(std::iter::repeat_n(b'a', 2 * 1024 * 1024));
        line.extend(b"\n\n");
        (i == 0).then_some((line, Duration::ZERO))
    });
    let err = chat(&base, &CancelFlag::new(), &StreamLimits::default())
        .unwrap_err()
        .to_string();
    assert!(err.contains("line") && err.contains("limit"), "{err}");
}

#[test]
fn a_stream_over_the_total_size_limit_is_refused() {
    let base =
        serve_stream(|i| (i < 100).then(|| (b": keep-alive padding\n".to_vec(), Duration::ZERO)));
    let limits = StreamLimits {
        max_total: 200,
        ..StreamLimits::default()
    };
    let err = chat(&base, &CancelFlag::new(), &limits)
        .unwrap_err()
        .to_string();
    assert!(err.contains("size") && err.contains("limit"), "{err}");
}

#[test]
fn cancel_interrupts_a_stream_mid_flight() {
    let base =
        serve_stream(|i| (i < 40).then(|| (b": ping\n".to_vec(), Duration::from_millis(100))));
    let cancel = CancelFlag::new();
    let flag = cancel.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        flag.cancel();
    });
    let started = Instant::now();
    let err = chat(&base, &cancel, &StreamLimits::default()).unwrap_err();
    assert!(matches!(err, AppError::Cancelled), "{err}");
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[test]
fn a_cancelled_retry_wait_returns_promptly() {
    let cancel = CancelFlag::new();
    cancel.cancel();
    let started = Instant::now();
    sleep_unless_cancelled(&cancel, Duration::from_secs(30));
    assert!(started.elapsed() < Duration::from_secs(1));

    let flag = cancel.clone();
    let result: Result<(), AppError> = retry(
        &super::errors::DEFAULT_RETRY,
        &CancelFlag::new(),
        &mut || 0.0,
        &mut |d| sleep_unless_cancelled(&flag, d),
        &mut |_| Err(ProviderError::new(ErrorKind::RateLimited, "x")),
    );
    assert!(result.is_err());
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn a_429_with_insufficient_quota_is_billing_and_not_retried() {
    let body = r#"{"error":{"code":"insufficient_quota","message":"TOPSECRET"}}"#;
    let (base, handle) = serve_seq(vec![http("429 Too Many Requests", body)]);
    let (result, sleeps) = call_with_retry(&base);
    let err = result.unwrap_err().to_string();
    assert!(err.contains("billing required"), "{err}");
    assert!(
        !err.contains("TOPSECRET") && !err.contains("insufficient_quota"),
        "{err}"
    );
    assert_eq!(sleeps, 0);
    assert_eq!(handle.join().unwrap().len(), 1);
}

#[test]
fn the_error_type_field_is_used_when_there_is_no_code() {
    let body = r#"{"error":{"type":"insufficient_quota"}}"#;
    let (base, handle) = serve_seq(vec![http("429 Too Many Requests", body)]);
    let (result, _) = call_with_retry(&base);
    assert!(result.unwrap_err().to_string().contains("billing required"));
    handle.join().unwrap();
}

#[test]
fn account_scoped_urls_need_a_32_char_alphanumeric_id_and_never_take_path_text() {
    let id = "0123456789abcdef0123456789ABCDEF";
    assert_eq!(
        account_base_url("cloudflare", id).unwrap(),
        format!("https://api.cloudflare.com/client/v4/accounts/{id}/ai/v1")
    );
    for bad in [
        "",
        "short",
        "0123456789abcdef0123456789abcde/",
        "../../../etc/passwd/0123456789abcd",
        "0123456789abcdef0123456789abcd.e",
        "0123456789abcdef0123456789abcd-_",
        "0123456789abcdef0123456789abcde@",
        "0123456789abcdef0123456789abcdef0",
    ] {
        assert_eq!(account_base_url("cloudflare", bad), None, "{bad}");
    }
    assert_eq!(account_base_url("openai", id), None);
    assert!(needs_account("cloudflare") && !needs_account("openai"));
}
