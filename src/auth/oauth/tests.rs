use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use super::flow::{
    begin_authorization, expected_issuer, parse_callback, pct_decode, route_request,
    validate_callback, Callback, Loopback, LoopbackHost, PendingAuth,
};
use super::mock::form_value;
use super::pkce::{challenge_for, generate};
use super::*;
use crate::auth::AuthProviderId;
use crate::cancel::CancelFlag;

const CODE: &str = "code-test-OAUTH-0001";
const RFC_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const RFC_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

pub fn client(base: &str) -> OAuthClient {
    OAuthClient {
        provider: AuthProviderId::new("mockidp").unwrap(),
        authorization_endpoint: format!("{base}/authorize"),
        token_endpoint: format!("{base}/token"),
        revocation_endpoint: Some(format!("{base}/revoke")),
        client_id: "client-1".into(),
        scopes: vec!["read".into(), "write".into()],
        issuer: None,
        require_iss: false,
    }
}

fn cb(state: &str, iss: Option<&str>) -> Callback {
    Callback {
        code: Some(Zeroizing::new(CODE.into())),
        state: Some(Zeroizing::new(state.into())),
        iss: iss.map(str::to_owned),
        error: None,
    }
}

fn begin(base: &str, now: u64) -> (PendingAuth, String, String) {
    let (pending, url) =
        begin_authorization(&client(base), "http://127.0.0.1:9/callback", now).unwrap();
    let query = url.split_once('?').unwrap().1.to_owned();
    let state = form_value(&query, "state").unwrap();
    (pending, url, state)
}

#[test]
fn pkce_matches_the_rfc_7636_appendix_b_vector() {
    assert_eq!(challenge_for(RFC_VERIFIER), RFC_CHALLENGE);
}

#[test]
fn pkce_verifiers_are_43_to_128_unpadded_base64url_and_never_repeat() {
    let mut seen = std::collections::HashSet::new();
    for _ in 0..2000 {
        let p = generate().unwrap();
        let v: &str = &p.verifier;
        assert!((43..=128).contains(&v.len()), "{}", v.len());
        assert!(v
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
        assert_eq!(p.challenge, challenge_for(v));
        assert_eq!(p.challenge.len(), 43);
        assert!(seen.insert(v.to_owned()));
    }
}

#[test]
fn authorization_url_is_code_plus_s256_and_never_carries_the_verifier() {
    let (mut pending, url, state) = begin("http://127.0.0.1:9", 1000);
    let query = url.split_once('?').unwrap().1;
    assert!(url.starts_with("http://127.0.0.1:9/authorize?"));
    assert_eq!(form_value(query, "response_type").as_deref(), Some("code"));
    assert_eq!(
        form_value(query, "code_challenge_method").as_deref(),
        Some("S256")
    );
    assert_eq!(form_value(query, "client_id").as_deref(), Some("client-1"));
    assert_eq!(form_value(query, "scope").as_deref(), Some("read write"));
    assert_eq!(
        form_value(query, "redirect_uri").as_deref(),
        Some("http://127.0.0.1:9/callback")
    );
    assert!(!url.contains("plain") && !url.contains("token") && !url.contains("password"));
    let verifier = pending.consume(&state, 1001).unwrap();
    assert_eq!(
        form_value(query, "code_challenge").unwrap(),
        challenge_for(&verifier)
    );
    assert!(!url.contains(&*verifier));
}

#[test]
fn state_is_random_per_attempt_and_single_use() {
    let (_, _, a) = begin("http://127.0.0.1:9", 1000);
    let (mut pending, _, b) = begin("http://127.0.0.1:9", 1000);
    assert_ne!(a, b);
    assert!(b.len() >= 43);
    assert_eq!(
        pending.consume(&a, 1001).unwrap_err(),
        OAuthError::StateMismatch
    );
    assert!(
        pending.consume(&b, 1001).is_ok(),
        "a wrong state must not burn the real one"
    );
    assert_eq!(
        pending.consume(&b, 1001).unwrap_err(),
        OAuthError::StateReplayed
    );
}

#[test]
fn an_expired_pending_session_is_rejected() {
    let (mut pending, _, state) = begin("http://127.0.0.1:9", 1000);
    let late = 1000 + PENDING_TTL_SECS;
    assert_eq!(
        pending.consume(&state, late).unwrap_err(),
        OAuthError::StateExpired
    );
    assert_eq!(
        pending.consume(&state, 1001).unwrap_err(),
        OAuthError::StateReplayed
    );
}

#[test]
fn callbacks_check_state_issuer_error_and_code() {
    let expected = expected_issuer(&client("https://idp.test"));
    assert_eq!(expected, "https://idp.test");
    let ok = |iss: Option<&str>| {
        let (mut p, _, state) = begin("http://127.0.0.1:9", 1000);
        validate_callback(&mut p, cb(&state, iss), (&expected, false), 1001)
            .map(|(c, _)| c.to_string())
    };
    assert_eq!(ok(None).unwrap(), CODE);
    assert_eq!(ok(Some("https://idp.test")).unwrap(), CODE);
    assert_eq!(ok(Some("https://idp.test/")).unwrap(), CODE);
    assert_eq!(
        ok(Some("https://evil.test")).unwrap_err(),
        OAuthError::IssuerMismatch
    );
    let (mut p, _, state) = begin("http://127.0.0.1:9", 1000);
    let mut denied = cb(&state, None);
    denied.error = Some("access_denied".into());
    assert_eq!(
        validate_callback(&mut p, denied, (&expected, false), 1001).unwrap_err(),
        OAuthError::AccessDenied
    );
    let (mut p, _, state) = begin("http://127.0.0.1:9", 1000);
    let mut empty = cb(&state, None);
    empty.code = None;
    assert_eq!(
        validate_callback(&mut p, empty, (&expected, false), 1001).unwrap_err(),
        OAuthError::MissingCode
    );
    let (mut p, _, _) = begin("http://127.0.0.1:9", 1000);
    assert_eq!(
        validate_callback(&mut p, cb("forged", None), (&expected, false), 1001).unwrap_err(),
        OAuthError::StateMismatch
    );
}

#[test]
fn query_values_are_percent_decoded() {
    let c = parse_callback(&format!(
        "/callback?code={CODE}&state=s%2Dt&iss=https%3A%2F%2Fidp.test&error=a%20b"
    ));
    assert_eq!(c.code.as_deref().map(String::as_str), Some(CODE));
    assert_eq!(c.state.as_deref().map(String::as_str), Some("s-t"));
    assert_eq!(c.iss.as_deref(), Some("https://idp.test"));
    assert_eq!(c.error.as_deref(), Some("a b"));
}

#[test]
fn the_redirect_must_match_scheme_host_port_and_path_exactly() {
    let head = |path: &str, host: &str| format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n");
    let hp = "127.0.0.1:5000";
    assert!(route_request(&head("/callback?code=c&state=s", hp), hp, "/callback").is_some());
    for (path, host) in [
        ("/callback/", hp),
        ("/Callback", hp),
        ("/other", hp),
        ("/callback", "127.0.0.1:5001"),
        ("/callback", "localhost:5000"),
        ("/callback", "evil.test"),
    ] {
        assert!(
            route_request(&head(path, host), hp, "/callback").is_none(),
            "{path} {host}"
        );
    }
    assert!(route_request(
        "POST /callback HTTP/1.1\r\nHost: 127.0.0.1:5000\r\n\r\n",
        hp,
        "/callback"
    )
    .is_none());
}

fn send(uri: &str, request: &str) -> String {
    let addr = uri
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap()
        .to_owned();
    let mut conn = TcpStream::connect(addr).unwrap();
    conn.write_all(request.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = conn.read_to_string(&mut out);
    out
}

/// A bound listener with a pending attempt for it: `(listener, pending, state, host:port)`.
fn listening() -> (Loopback, PendingAuth, String, String) {
    let lb = Loopback::bind().unwrap();
    let (pending, url) =
        begin_authorization(&client("http://127.0.0.1:9"), lb.redirect_uri(), 1000).unwrap();
    let state = form_value(url.split_once('?').unwrap().1, "state").unwrap();
    let host = lb
        .redirect_uri()
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap()
        .to_owned();
    (lb, pending, state, host)
}

fn callback_request(host: &str, state: &str) -> String {
    format!("GET /callback?code={CODE}&state={state} HTTP/1.1\r\nHost: {host}\r\n\r\n")
}

#[test]
fn the_loopback_listener_catches_the_callback_and_the_page_echoes_nothing() {
    let (lb, pending, state, host) = listening();
    let uri = lb.redirect_uri().to_owned();
    assert!(
        uri.starts_with("http://127.0.0.1:") && uri.ends_with("/callback"),
        "{uri}"
    );
    let request = callback_request(&host, &state);
    let t = std::thread::spawn(move || send(&uri, &request));
    let got = lb
        .wait(&pending, Duration::from_secs(5), &CancelFlag::new())
        .unwrap();
    assert_eq!(got.code.as_deref().map(String::as_str), Some(CODE));
    let page = t.join().unwrap();
    assert!(page.starts_with("HTTP/1.1 200"), "{page}");
    assert!(!page.contains(CODE) && !page.contains(&state));
}

#[test]
fn a_wrong_path_or_host_gets_404_and_never_completes_the_wait() {
    let (lb, pending, _, host) = listening();
    let uri = lb.redirect_uri().to_owned();
    let t = std::thread::spawn(move || {
        let a = send(
            &uri,
            &format!("GET /other?code=c&state=s HTTP/1.1\r\nHost: {host}\r\n\r\n"),
        );
        let b = send(
            &uri,
            "GET /callback?code=c&state=s HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n",
        );
        (a, b)
    });
    let err = lb
        .wait(&pending, Duration::from_millis(600), &CancelFlag::new())
        .unwrap_err();
    assert_eq!(err.to_string(), OAuthError::CallbackTimeout.to_string());
    let (a, b) = t.join().unwrap();
    assert!(a.starts_with("HTTP/1.1 404") && b.starts_with("HTTP/1.1 404"));
}

#[test]
fn a_cancelled_wait_returns_cancelled() {
    let (lb, pending, _, _) = listening();
    let cancel = CancelFlag::new();
    cancel.cancel();
    assert!(matches!(
        lb.wait(&pending, Duration::from_secs(5), &cancel),
        Err(crate::error::AppError::Cancelled)
    ));
}

#[test]
fn unsafe_endpoints_are_refused_before_any_request() {
    let mock = super::mock::Mock::start(|_| super::mock::Reply::json(200, "{}"));
    let bad = [
        "https://platform.example.test/settings",
        "http://10.0.0.5/token",
        "http://169.254.169.254/latest",
        "ftp://idp.test/token",
        "https://user:pw@idp.test/token",
    ];
    for url in bad {
        let mut c = client(&mock.base);
        c.token_endpoint = url.into();
        assert!(
            begin_authorization(&c, "http://127.0.0.1:9/callback", 1).is_err(),
            "{url}"
        );
        let mut c = client(&mock.base);
        c.authorization_endpoint = url.into();
        assert!(
            begin_authorization(&c, "http://127.0.0.1:9/callback", 1).is_err(),
            "{url}"
        );
        let mut c = client(&mock.base);
        c.revocation_endpoint = Some(url.into());
        assert!(
            begin_authorization(&c, "http://127.0.0.1:9/callback", 1).is_err(),
            "{url}"
        );
    }
    assert!(mock.hits().is_empty());
}

#[test]
fn nothing_secret_reaches_debug_or_display() {
    let (pending, url, state) = begin("http://127.0.0.1:9", 1000);
    let callback = cb(&state, None);
    let tokens = TokenSet {
        access_token: Zeroizing::new("tok-test-OAUTH-0001".into()),
        refresh_token: Some(Zeroizing::new("rtok-test-OAUTH-0001".into())),
        expires_at: Some(5),
        scopes: vec![],
    };
    let mut texts = vec![
        format!("{pending:?}"),
        format!("{callback:?}"),
        format!("{tokens:?}"),
    ];
    texts.extend(
        [
            OAuthError::StateMismatch,
            OAuthError::StateReplayed,
            OAuthError::StateExpired,
            OAuthError::IssuerMismatch,
            OAuthError::AccessDenied,
            OAuthError::MissingCode,
            OAuthError::CallbackTimeout,
            OAuthError::Listener,
            OAuthError::Entropy,
            OAuthError::BadTokenReply,
            OAuthError::TokenEndpoint,
            OAuthError::ReauthRequired,
            OAuthError::NoRefreshToken,
        ]
        .map(|e| format!("{e} {e:?} {}", crate::error::AppError::from(e))),
    );
    for text in texts {
        for secret in [
            "tok-test-OAUTH-0001",
            "rtok-test-OAUTH-0001",
            CODE,
            state.as_str(),
        ] {
            assert!(!text.contains(secret), "{text}");
        }
    }
    assert!(!url.is_empty());
}

#[test]
fn require_iss_rejects_a_callback_without_iss_and_a_mismatched_iss_always() {
    let expected = expected_issuer(&client("https://idp.test"));
    let run = |iss: Option<&str>, require: bool| {
        let (mut p, _, state) = begin("http://127.0.0.1:9", 1000);
        validate_callback(&mut p, cb(&state, iss), (&expected, require), 1001)
            .map(|(c, _)| c.to_string())
    };
    assert_eq!(run(None, true), Err(OAuthError::IssuerMissing));
    assert_eq!(run(None, false), Ok(CODE.to_owned()));
    assert_eq!(run(Some("https://idp.test"), true), Ok(CODE.to_owned()));
    for require in [true, false] {
        assert_eq!(
            run(Some("https://evil.test"), require),
            Err(OAuthError::IssuerMismatch)
        );
    }
}

#[test]
fn a_stray_callback_with_the_wrong_state_gets_404_and_the_right_one_still_completes_the_wait() {
    let (lb, pending, state, host) = listening();
    let uri = lb.redirect_uri().to_owned();
    let t = std::thread::spawn(move || {
        let stray = send(&uri, &callback_request(&host, "forged-state"));
        let real = send(&uri, &callback_request(&host, &state));
        (stray, real)
    });
    let got = lb
        .wait(&pending, Duration::from_secs(5), &CancelFlag::new())
        .unwrap();
    assert_eq!(got.code.as_deref().map(String::as_str), Some(CODE));
    let (stray, real) = t.join().unwrap();
    assert!(stray.starts_with("HTTP/1.1 404"), "{stray}");
    assert!(real.starts_with("HTTP/1.1 200"), "{real}");
}

#[test]
fn only_stray_callbacks_end_in_the_timeout_error_not_a_state_error() {
    let (lb, pending, _, host) = listening();
    let uri = lb.redirect_uri().to_owned();
    let t = std::thread::spawn(move || send(&uri, &callback_request(&host, "forged-state")));
    let err = lb
        .wait(&pending, Duration::from_millis(600), &CancelFlag::new())
        .unwrap_err();
    assert_eq!(err.to_string(), OAuthError::CallbackTimeout.to_string());
    assert!(t.join().unwrap().starts_with("HTTP/1.1 404"));
}

/// A client that sends the head one byte per 300 ms for up to ~6 s, stopping once the server
/// closes the connection.
fn trickle(host: String, state: String) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let head = callback_request(&host, &state);
        let mut conn = TcpStream::connect(&host).unwrap();
        for byte in head.bytes().take(20) {
            if conn.write_all(&[byte]).is_err() {
                return;
            }
            std::thread::sleep(Duration::from_millis(300));
        }
    })
}

#[test]
fn a_trickling_client_cannot_hold_the_wait_past_its_deadline() {
    let (lb, pending, state, host) = listening();
    let _client = trickle(host, state);
    let started = std::time::Instant::now();
    let err = lb
        .wait(&pending, Duration::from_secs(1), &CancelFlag::new())
        .unwrap_err();
    assert_eq!(err.to_string(), OAuthError::CallbackTimeout.to_string());
    assert!(started.elapsed() < Duration::from_millis(2500));
}

#[test]
fn cancel_during_a_trickle_returns_cancelled_promptly() {
    let (lb, pending, state, host) = listening();
    let _client = trickle(host, state);
    let cancel = CancelFlag::new();
    let flag = cancel.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(500));
        flag.cancel();
    });
    let started = std::time::Instant::now();
    let result = lb.wait(&pending, Duration::from_secs(30), &cancel);
    assert!(matches!(result, Err(crate::error::AppError::Cancelled)));
    assert!(started.elapsed() < Duration::from_millis(1500));
}

#[test]
fn pct_decode_round_trips_into_a_wiped_on_drop_buffer() {
    // Compile-time bound: the decoded text is a `Zeroizing<String>`, never a bare `String`.
    fn wiped(text: Zeroizing<String>) -> Zeroizing<String> {
        text
    }
    let decoded = wiped(pct_decode("a%2Bb+c%E2%9C%93%FF%zz"));
    assert_eq!(decoded.as_str(), "a+b c\u{2713}\u{FFFD}%zz");
    assert_eq!(pct_decode("").as_str(), "");
}

#[test]
fn the_redirect_may_be_the_ipv6_loopback_with_the_same_exact_match_rule() {
    let head = |path: &str, host: &str| format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n");
    let hp = "[::1]:5000";
    assert!(route_request(&head("/callback?code=c&state=s", hp), hp, "/callback").is_some());
    for host in ["[::1]:5001", "127.0.0.1:5000", "localhost:5000", "::1:5000"] {
        assert!(
            route_request(&head("/callback", host), hp, "/callback").is_none(),
            "{host}"
        );
    }
    let c = client("http://127.0.0.1:9");
    let (_, url) = begin_authorization(&c, "http://[::1]:5000/callback", 1).unwrap();
    assert!(url.contains("redirect_uri=http%3A%2F%2F%5B%3A%3A1%5D%3A5000%2Fcallback"));
    for bad in [
        "http://[::2]:5000/callback",
        "https://[::1]:5000/callback",
        "http://[::1]:/callback",
    ] {
        assert!(begin_authorization(&c, bad, 1).is_err(), "{bad}");
    }
}

#[test]
fn an_ipv6_loopback_listener_catches_its_callback_and_refuses_another_host() {
    let Ok(lb) = Loopback::bind_host(LoopbackHost::V6) else {
        return; // no IPv6 loopback on this machine: nothing to listen on
    };
    let uri = lb.redirect_uri().to_owned();
    assert!(
        uri.starts_with("http://[::1]:") && uri.ends_with("/callback"),
        "{uri}"
    );
    let (pending, url) = begin_authorization(&client("http://127.0.0.1:9"), &uri, 1000).unwrap();
    let state = form_value(url.split_once('?').unwrap().1, "state").unwrap();
    let host = uri
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap()
        .to_owned();
    let port = host.rsplit(':').next().unwrap().to_owned();
    let wrong_request = callback_request(&format!("127.0.0.1:{port}"), &state);
    let right_request = callback_request(&host, &state);
    let wrong_uri = uri.clone();
    let t = std::thread::spawn(move || {
        let wrong = send(&wrong_uri, &wrong_request);
        (wrong, send(&uri, &right_request))
    });
    let got = lb
        .wait(&pending, Duration::from_secs(5), &CancelFlag::new())
        .unwrap();
    assert_eq!(got.code.as_deref().map(String::as_str), Some(CODE));
    let (wrong, right) = t.join().unwrap();
    assert!(wrong.starts_with("HTTP/1.1 404"), "{wrong}");
    assert!(right.starts_with("HTTP/1.1 200"), "{right}");
}
