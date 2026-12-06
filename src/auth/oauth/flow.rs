//! Authorization Code flow: pending state, callback checks and the loopback listener.

use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::pkce::{self, CHALLENGE_METHOD};
use super::{OAuthClient, OAuthError, PENDING_TTL_SECS};
use crate::cancel::CancelFlag;
use crate::error::AppError;
use crate::provider::check_route_url;

const CALLBACK_PATH: &str = "/callback";
const MAX_HEAD: usize = 8 * 1024;
const POLL: Duration = Duration::from_millis(25);
/// The most one connection may spend sending its request head.
const CONN_TIMEOUT: Duration = Duration::from_secs(2);
const DONE_PAGE: &str =
    "<!doctype html><title>athena</title><p>Login complete. You can close this window.";
const NOT_FOUND_PAGE: &str = "<!doctype html><title>athena</title><p>Not found.";

struct Secrets {
    state: Zeroizing<String>,
    verifier: Zeroizing<String>,
}

/// One authorization attempt in flight. The state and verifier are taken out on the first valid
/// callback, so a second use finds nothing.
pub struct PendingAuth {
    redirect_uri: String,
    expires_at: u64,
    secrets: Option<Secrets>,
}

impl fmt::Debug for PendingAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PendingAuth([REDACTED])")
    }
}

/// The query of a redirect. No `Debug` output of its own: the code and state are secrets.
pub struct Callback {
    pub code: Option<Zeroizing<String>>,
    pub state: Option<Zeroizing<String>>,
    pub iss: Option<String>,
    pub error: Option<String>,
}

impl fmt::Debug for Callback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Callback([REDACTED])")
    }
}

impl PendingAuth {
    /// Whether `presented` is this attempt's state, in constant time. Consumes nothing.
    pub fn matches(&self, presented: &str) -> bool {
        self.secrets
            .as_ref()
            .is_some_and(|s| bool::from(s.state.as_bytes().ct_eq(presented.as_bytes())))
    }

    /// Checks `presented` against the state in constant time. A wrong state leaves the attempt
    /// alone (a stray request must not cancel the login); the right one consumes it and yields
    /// the verifier, unless the attempt has expired.
    pub fn consume(&mut self, presented: &str, now: u64) -> Result<Zeroizing<String>, OAuthError> {
        if self.secrets.is_none() {
            return Err(OAuthError::StateReplayed);
        }
        if !self.matches(presented) {
            return Err(OAuthError::StateMismatch);
        }
        let taken = self.secrets.take().ok_or(OAuthError::StateReplayed)?;
        if now >= self.expires_at {
            return Err(OAuthError::StateExpired);
        }
        Ok(taken.verifier.clone())
    }

    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }
}

/// Which loopback address the listener binds; the redirect URI names it literally.
#[derive(Clone, Copy)]
pub(super) enum LoopbackHost {
    V4,
    V6,
}

impl LoopbackHost {
    const ALL: [Self; 2] = [Self::V4, Self::V6];

    fn literal(self) -> &'static str {
        match self {
            Self::V4 => "127.0.0.1",
            Self::V6 => "[::1]",
        }
    }
}

/// `host:port` of a redirect URI that is exactly `http://<loopback literal>:<digits>/callback`.
fn host_port_of(redirect_uri: &str) -> Option<&str> {
    let authority = redirect_uri
        .strip_prefix("http://")?
        .strip_suffix(CALLBACK_PATH)?;
    let port = LoopbackHost::ALL
        .iter()
        .find_map(|h| authority.strip_prefix(h.literal())?.strip_prefix(':'))?;
    (!port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())).then_some(authority)
}

fn pct_encode(text: &str) -> String {
    text.bytes().fold(String::new(), |mut out, b| {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
        out
    })
}

/// Decodes into a buffer that is wiped on drop. The capacity is the input length and decoding
/// only shrinks, so the buffer never reallocates and leaves no stale copy behind.
pub(super) fn pct_decode(text: &str) -> Zeroizing<String> {
    let bytes = text.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut i = 0;
    while i < bytes.len() {
        let hex = bytes
            .get(i + 1..i + 3)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (bytes[i], hex) {
            (b'%', Some(byte)) => {
                out.push(byte);
                i += 3;
            }
            (b'+', _) => {
                out.push(b' ');
                i += 1;
            }
            (byte, _) => {
                out.push(byte);
                i += 1;
            }
        }
    }
    // The buffer moves into the `String`; only invalid UTF-8 takes the lossy copy.
    match String::from_utf8(std::mem::take(&mut *out)) {
        Ok(text) => Zeroizing::new(text),
        Err(invalid) => {
            let raw = Zeroizing::new(invalid.into_bytes());
            Zeroizing::new(String::from_utf8_lossy(&raw).into_owned())
        }
    }
}

/// Starts an attempt: every endpoint passes the URL policy first, then PKCE and state are drawn
/// and the authorization URL is built. Only the S256 challenge is in the URL.
pub fn begin_authorization(
    client: &OAuthClient,
    redirect_uri: &str,
    now: u64,
) -> Result<(PendingAuth, String), AppError> {
    let provider = client.provider.as_str();
    let revocation = client.revocation_endpoint.as_deref();
    for url in [&client.authorization_endpoint, &client.token_endpoint]
        .into_iter()
        .map(String::as_str)
        .chain(revocation)
    {
        check_route_url(provider, url)?;
    }
    if host_port_of(redirect_uri).is_none() {
        return Err(OAuthError::Listener.into());
    }
    let pkce = pkce::generate()?;
    let state = pkce::random_token()?;
    let scope = client.scopes.join(" ");
    let mut params = vec![
        ("response_type", "code"),
        ("client_id", client.client_id.as_str()),
        ("redirect_uri", redirect_uri),
        ("state", state.as_str()),
        ("code_challenge", pkce.challenge.as_str()),
        ("code_challenge_method", CHALLENGE_METHOD),
    ];
    if !scope.is_empty() {
        params.push(("scope", scope.as_str()));
    }
    let query: Vec<String> = params
        .iter()
        .map(|(k, v)| format!("{k}={}", pct_encode(v)))
        .collect();
    let sep = if client.authorization_endpoint.contains('?') {
        '&'
    } else {
        '?'
    };
    let url = format!("{}{sep}{}", client.authorization_endpoint, query.join("&"));
    let pending = PendingAuth {
        redirect_uri: redirect_uri.to_owned(),
        expires_at: now + PENDING_TTL_SECS,
        secrets: Some(Secrets {
            state,
            verifier: pkce.verifier,
        }),
    };
    Ok((pending, url))
}

pub fn parse_callback(target: &str) -> Callback {
    let query = target.split_once('?').map_or("", |(_, q)| q);
    let query = query.split_once('#').map_or(query, |(q, _)| q);
    let mut callback = Callback {
        code: None,
        state: None,
        iss: None,
        error: None,
    };
    for (key, value) in query.split('&').filter_map(|pair| pair.split_once('=')) {
        let value = pct_decode(value);
        match key {
            "code" => callback.code = Some(value),
            "state" => callback.state = Some(value),
            "iss" => callback.iss = Some(String::clone(&value)),
            "error" => callback.error = Some(String::clone(&value)),
            _ => {}
        }
    }
    callback
}

fn same_issuer(a: &str, b: &str) -> bool {
    a.trim_end_matches('/') == b.trim_end_matches('/')
}

/// The issuer a callback `iss` (RFC 9207) must equal: the configured one, else the origin of the
/// authorization endpoint.
pub fn expected_issuer(client: &OAuthClient) -> String {
    client.issuer.clone().unwrap_or_else(|| {
        let url = &client.authorization_endpoint;
        let start = url.find("://").map_or(0, |i| i + 3);
        let end = url[start..].find('/').map_or(url.len(), |i| start + i);
        url[..end].to_owned()
    })
}

/// State first (single use, constant time, time-bounded), then a provider error, then `iss`
/// (a present one must match; an absent one is refused when `require_iss`), then the code.
/// Returns `(code, verifier)`.
pub fn validate_callback(
    pending: &mut PendingAuth,
    callback: Callback,
    (expected_issuer, require_iss): (&str, bool),
    now: u64,
) -> Result<(Zeroizing<String>, Zeroizing<String>), OAuthError> {
    let presented = callback.state.as_deref().map_or("", String::as_str);
    let verifier = pending.consume(presented, now)?;
    if callback.error.is_some() {
        return Err(OAuthError::AccessDenied);
    }
    match callback.iss.as_deref() {
        Some(iss) if !same_issuer(iss, expected_issuer) => return Err(OAuthError::IssuerMismatch),
        None if require_iss => return Err(OAuthError::IssuerMissing),
        _ => {}
    }
    let code = callback
        .code
        .filter(|c| !c.is_empty())
        .ok_or(OAuthError::MissingCode)?;
    Ok((code, verifier))
}

/// The callback in `head` when it is a GET of exactly `path` addressed to exactly `host_port`.
pub fn route_request(head: &str, host_port: &str, path: &str) -> Option<Callback> {
    let mut lines = head.split("\r\n");
    let mut request_line = lines.next()?.split(' ');
    let (method, target) = (request_line.next()?, request_line.next()?);
    let host = lines.find_map(|l| {
        let (name, value) = l.split_once(':')?;
        name.eq_ignore_ascii_case("host").then(|| value.trim())
    })?;
    let exact = method == "GET"
        && host == host_port
        && target.split_once('?').map_or(target, |(p, _)| p) == path;
    exact.then(|| parse_callback(target))
}

/// The ephemeral listener the redirect comes back to.
pub struct Loopback {
    listener: TcpListener,
    redirect_uri: String,
    host_port: String,
}

impl Loopback {
    /// IPv4 loopback, or the IPv6 one when this machine has no IPv4 loopback.
    pub fn bind() -> Result<Self, OAuthError> {
        Self::bind_host(LoopbackHost::V4).or_else(|_| Self::bind_host(LoopbackHost::V6))
    }

    pub(super) fn bind_host(host: LoopbackHost) -> Result<Self, OAuthError> {
        let host = host.literal();
        let listener = TcpListener::bind(format!("{host}:0")).map_err(|_| OAuthError::Listener)?;
        let port = listener
            .local_addr()
            .map_err(|_| OAuthError::Listener)?
            .port();
        listener
            .set_nonblocking(true)
            .map_err(|_| OAuthError::Listener)?;
        Ok(Self {
            listener,
            redirect_uri: format!("http://{host}:{port}{CALLBACK_PATH}"),
            host_port: format!("{host}:{port}"),
        })
    }

    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    /// Waits for the request that carries `pending`'s state; anything else (another path or host,
    /// a stray or forged state) gets a 404 and the wait goes on. Ends on a match, the deadline
    /// or cancel, including while a client is still sending its request.
    pub fn wait(
        &self,
        pending: &PendingAuth,
        timeout: Duration,
        cancel: &CancelFlag,
    ) -> Result<Callback, AppError> {
        let deadline = Instant::now() + timeout;
        loop {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(OAuthError::CallbackTimeout.into());
            }
            match self.listener.accept() {
                Ok((conn, _)) => {
                    if let Some(callback) = self.answer(conn, pending, (deadline, cancel)) {
                        return Ok(callback);
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => std::thread::sleep(POLL),
                Err(_) => return Err(OAuthError::Listener.into()),
            }
        }
    }

    fn answer(
        &self,
        mut conn: TcpStream,
        pending: &PendingAuth,
        (deadline, cancel): (Instant, &CancelFlag),
    ) -> Option<Callback> {
        conn.set_nonblocking(false).ok()?;
        conn.set_read_timeout(Some(POLL)).ok()?;
        let give_up = deadline.min(Instant::now() + CONN_TIMEOUT);
        let head = read_head(&mut conn, (give_up, cancel))?;
        let found = route_request(
            &String::from_utf8_lossy(&head),
            &self.host_port,
            CALLBACK_PATH,
        )
        .filter(|cb| cb.state.as_deref().is_some_and(|s| pending.matches(s)));
        let (status, page) = if found.is_some() {
            ("200 OK", DONE_PAGE)
        } else {
            ("404 Not Found", NOT_FOUND_PAGE)
        };
        // Best effort: the browser going away must not fail a login whose code already arrived.
        let _ = write!(
            conn,
            "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n{page}",
            page.len()
        );
        found
    }
}

/// The request head, read a byte at a time. `None` (the connection is dropped) when the client
/// closes, errors, or is still sending at `give_up` or after cancel: a slow client holds nothing.
fn read_head(
    conn: &mut TcpStream,
    (give_up, cancel): (Instant, &CancelFlag),
) -> Option<Zeroizing<Vec<u8>>> {
    // The request line carries the code and the state: the buffer is wiped when it drops.
    let mut head = Zeroizing::new(Vec::new());
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && head.len() < MAX_HEAD {
        if cancel.is_cancelled() || Instant::now() >= give_up {
            return None;
        }
        match conn.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            _ => return None,
        }
    }
    Some(head)
}
