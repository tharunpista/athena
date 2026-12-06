//! Outbound guards: a URL is checked before any credential can be attached to it, and every
//! response body read is bounded by a byte cap, an overall deadline and the cancel flag.

use std::io::Read;
use std::time::Duration;

use super::super::transport::GuardedRead;
use super::*;

const KEY: &str = "sk-test-PLANTED-0002";

#[test]
fn a_dashboard_base_url_is_refused_before_a_route_exists() {
    let agent = build_guarded_agent(5, false);
    let err = refusal(&agent, "openai", "https://api.example.test/settings");
    assert!(matches!(err, AppError::Config(_)), "{err}");
    assert!(
        !err.to_string().contains("example.test"),
        "the URL is not echoed"
    );
}

#[test]
fn an_anthropic_override_to_another_host_is_refused_so_the_key_stays_with_the_vendor() {
    let agent = build_guarded_agent(5, false);
    for url in [
        "https://api.example.test/v1",
        "https://api.anthropic.com.evil.test/v1",
        "http://127.0.0.1:9/v1",
    ] {
        let err = refusal(&agent, "anthropic", url);
        assert!(matches!(err, AppError::Config(_)), "{url}: {err}");
    }
    assert!(Route::new(&agent, "anthropic", "https://api.anthropic.com/v1").is_ok());
}

#[test]
fn a_dashboard_device_endpoint_is_refused_before_anything_is_sent() {
    let agent = build_guarded_agent(5, false);
    let mut prompt = Vec::new();
    let err = device_login(
        &agent,
        "openai",
        (
            "https://api.example.test/settings",
            "https://api.example.test/oauth/token",
        ),
        None,
        &CancelFlag::new(),
        &mut prompt,
        &mut |_| {},
    )
    .unwrap_err();
    assert!(matches!(err, AppError::Config(_)), "{err}");
    assert!(
        prompt.is_empty(),
        "no device prompt is shown for a refused endpoint"
    );
}

#[test]
fn a_body_read_stops_at_its_byte_cap() {
    let mut reader = GuardedRead::new(
        &b"abcdefgh"[..],
        &CancelFlag::new(),
        Duration::from_secs(5),
        4,
    );
    let mut raw = Vec::new();
    let err = reader.read_to_end(&mut raw).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(raw, b"abcd");
}

#[test]
fn a_body_read_stops_at_its_overall_deadline() {
    let mut reader = GuardedRead::new(&b"abc"[..], &CancelFlag::new(), Duration::ZERO, 16);
    let err = reader.read(&mut [0u8; 4]).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
}

#[test]
fn a_body_read_stops_when_cancelled() {
    let cancel = CancelFlag::new();
    cancel.cancel();
    let mut reader = GuardedRead::new(&b"abc"[..], &cancel, Duration::from_secs(5), 16);
    assert!(reader.read(&mut [0u8; 4]).is_err());
}

#[test]
fn an_oversized_model_list_page_is_refused_not_buffered() {
    let body = format!(
        "{{\"data\":[],\"pad\":\"{}\"}}",
        "a".repeat(MAX_MODELS_BODY + 1)
    );
    let (base, handle) = serve_seq(vec![http("200 OK", &body)]);
    let agent = build_guarded_agent(10, true);
    let key = SecretString::new(KEY.into());
    let route = Route::new(&agent, "ollama", &base).unwrap();
    let err = list_models_with(&route, Some(&key)).unwrap_err();
    handle.join().unwrap();
    assert!(matches!(err, AppError::Runtime(_)), "{err}");
}

#[test]
fn an_oversized_device_login_reply_is_refused_not_buffered() {
    let body = format!(
        "{{\"device_code\":\"d\",\"pad\":\"{}\"}}",
        "a".repeat(MAX_MODELS_BODY + 1)
    );
    let run = run_device(&[body.as_str()], &CancelFlag::new(), false);
    assert!(matches!(run.result, Err(AppError::Runtime(_))));
}

/// The refusal of a URL that must not get a route. Panics if the route was built.
fn refusal(agent: &ureq::Agent, provider: &str, url: &str) -> AppError {
    match Route::new(agent, provider, url) {
        Ok(_) => panic!("{provider} accepted {url}"),
        Err(err) => err,
    }
}
