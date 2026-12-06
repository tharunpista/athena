//! Provider error taxonomy, pure status/transport mapping and the bounded retry loop.

use std::fmt;
use std::time::Duration;

use crate::cancel::CancelFlag;
use crate::error::AppError;
use crate::scanner;

/// Shown when tools are requested from a provider that cannot take them.
pub const NO_TOOLS_MESSAGE: &str =
    "this model does not support tool use; choose a tool-capable model";

/// The fixed code a rejected credential is reported under, in every surface.
pub const AUTH_REJECTED_CODE: &str = "AuthRejected";

/// The one wording of a 401 or 403, shared by discovery, probing and `/connect`. `status` is
/// `None` where only the verdict survived (a probe), which names both statuses. Never a body.
pub fn auth_rejected_message(status: Option<u16>, provider: &str) -> String {
    format!(
        "{AUTH_REJECTED_CODE}: {}",
        auth_rejected_detail(status, provider)
    )
}

fn auth_rejected_detail(status: Option<u16>, provider: &str) -> String {
    let http = status.map_or_else(|| "401 or 403".to_owned(), |s| s.to_string());
    format!("the API key was rejected (HTTP {http}); run `athena auth login {provider}`")
}

/// Detail text of an `AuthRejected` error, for `ProviderError`'s `code: detail` display.
pub(super) fn auth_rejected_error(status: u16, provider: &str) -> ProviderError {
    ProviderError::new(
        ErrorKind::AuthRejected,
        &auth_rejected_detail(Some(status), provider),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    InvalidProviderUrl,
    AuthRejected,
    BillingRequired,
    ModelRetired,
    ModelUnentitled,
    RateLimited,
    NetworkFailure,
    Timeout,
    ProviderInternal,
    MalformedResponse,
    UnsupportedCapability,
}

impl ErrorKind {
    pub fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::RateLimited | Self::NetworkFailure | Self::Timeout | Self::ProviderInternal
        )
    }

    fn label(self) -> &'static str {
        match self {
            Self::InvalidProviderUrl => "invalid provider URL",
            Self::AuthRejected => AUTH_REJECTED_CODE,
            Self::BillingRequired => "billing required",
            Self::ModelRetired => "model retired or not found",
            Self::ModelUnentitled => "model not available to this account",
            Self::RateLimited => "rate limited",
            Self::NetworkFailure => "network failure",
            Self::Timeout => "timed out",
            Self::ProviderInternal => "provider internal error",
            Self::MalformedResponse => "malformed provider response",
            Self::UnsupportedCapability => "UnsupportedCapability",
        }
    }
}

/// The message is redacted at construction, so Debug and Display can never show a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderError {
    pub kind: ErrorKind,
    message: String,
    pub retry_after: Option<Duration>,
    /// HTTP status of the failed response, when there was one.
    pub status: Option<u16>,
    /// The error body named a retired or unknown model (only this flag is kept, never the body).
    pub retired_hint: bool,
    /// The error code said the model or a request parameter is unsupported (code only, no body).
    pub unsupported_hint: bool,
    no_retry: bool,
}

impl ProviderError {
    pub fn new(kind: ErrorKind, message: &str) -> Self {
        Self::with_secrets(kind, message, &[])
    }

    /// Also strips each exact `secrets` value, for keys the scanner would not recognise.
    pub fn with_secrets(kind: ErrorKind, message: &str, secrets: &[&str]) -> Self {
        let mut text = message.to_owned();
        for secret in secrets.iter().filter(|s| !s.is_empty()) {
            text = text.replace(secret, "[REDACTED]");
        }
        Self {
            kind,
            message: scanner::redact(&text),
            retry_after: None,
            status: None,
            retired_hint: false,
            unsupported_hint: false,
            no_retry: false,
        }
    }

    pub fn retry_after(mut self, after: Option<Duration>) -> Self {
        self.retry_after = after;
        self
    }

    pub fn with_status(mut self, status: u16, retired_hint: bool) -> Self {
        self.status = Some(status);
        self.retired_hint = retired_hint;
        self
    }

    pub fn with_unsupported_hint(mut self, unsupported: bool) -> Self {
        self.unsupported_hint = unsupported;
        self
    }

    /// Marks the failure as unsafe to replay (the request may have been accepted).
    pub fn no_retry(mut self) -> Self {
        self.no_retry = true;
        self
    }

    pub fn is_retryable(&self) -> bool {
        !self.no_retry && self.kind.is_retryable()
    }
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.message.is_empty() {
            f.write_str(self.kind.label())
        } else {
            write!(f, "{}: {}", self.kind.label(), self.message)
        }
    }
}

impl std::error::Error for ProviderError {}

impl From<ProviderError> for AppError {
    fn from(err: ProviderError) -> Self {
        AppError::Provider(err)
    }
}

/// HTTP status plus the provider's machine-readable error code, when it sent one.
/// The code strings are unverified guesses at common provider conventions.
pub fn classify_http(status: u16, code: Option<&str>) -> ErrorKind {
    match code {
        Some("insufficient_quota" | "billing_not_active") => return ErrorKind::BillingRequired,
        Some("model_not_found" | "model_deprecated") => return ErrorKind::ModelRetired,
        Some("model_not_entitled" | "no_model_access" | "model_not_available") => {
            return ErrorKind::ModelUnentitled
        }
        _ => {}
    }
    match status {
        401 | 403 => ErrorKind::AuthRejected,
        402 => ErrorKind::BillingRequired,
        404 | 410 => ErrorKind::ModelRetired,
        408 | 504 => ErrorKind::Timeout,
        429 => ErrorKind::RateLimited,
        500..=599 => ErrorKind::ProviderInternal,
        300..=399 => ErrorKind::InvalidProviderUrl,
        _ => ErrorKind::MalformedResponse,
    }
}

/// `timed_out` comes from the io source of the transport error.
pub fn classify_transport(kind: ureq::ErrorKind, timed_out: bool) -> ErrorKind {
    match kind {
        _ if timed_out => ErrorKind::Timeout,
        ureq::ErrorKind::InvalidUrl | ureq::ErrorKind::UnknownScheme => {
            ErrorKind::InvalidProviderUrl
        }
        ureq::ErrorKind::BadStatus | ureq::ErrorKind::BadHeader => ErrorKind::MalformedResponse,
        _ => ErrorKind::NetworkFailure,
    }
}

/// Delta-seconds form only; HTTP-date is ignored (falls back to backoff).
pub fn parse_retry_after(value: &str) -> Option<Duration> {
    value.trim().parse::<u64>().ok().map(Duration::from_secs)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    pub max_attempts: u32,
    pub base: Duration,
    pub cap: Duration,
    pub max_retry_after: Duration,
}

pub const DEFAULT_RETRY: RetryPolicy = RetryPolicy {
    max_attempts: 4,
    base: Duration::from_millis(500),
    cap: Duration::from_secs(8),
    max_retry_after: Duration::from_secs(60),
};

impl RetryPolicy {
    /// Delay before retry number `retry` (1-based). A server `Retry-After` wins over backoff
    /// (bounded by `max_retry_after`); otherwise equal jitter: half fixed, half scaled by
    /// `jitter` in [0, 1].
    pub fn delay(&self, retry: u32, retry_after: Option<Duration>, jitter: f64) -> Duration {
        if let Some(after) = retry_after {
            return after.min(self.max_retry_after);
        }
        let steps = retry.saturating_sub(1).min(20);
        let exp = self.base.saturating_mul(1u32 << steps).min(self.cap);
        let half = exp / 2;
        half + half.mul_f64(jitter.clamp(0.0, 1.0))
    }
}

const CANCEL_POLL: Duration = Duration::from_millis(100);

/// Sleeps `total`, waking every 100 ms to check `cancel`; returns early when it is set (the
/// caller's next cancel check then reports `Cancelled`).
pub fn sleep_unless_cancelled(cancel: &CancelFlag, total: Duration) {
    let end = std::time::Instant::now() + total;
    while !cancel.is_cancelled() {
        let left = end.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return;
        }
        std::thread::sleep(left.min(CANCEL_POLL));
    }
}

/// Runs `op(attempt)` up to `max_attempts` times, retrying only retryable errors and checking
/// `cancel` before every attempt.
pub fn retry<T>(
    policy: &RetryPolicy,
    cancel: &CancelFlag,
    jitter: &mut dyn FnMut() -> f64,
    sleep: &mut dyn FnMut(Duration),
    op: &mut dyn FnMut(u32) -> Result<T, ProviderError>,
) -> Result<T, AppError> {
    let max = policy.max_attempts.max(1);
    let mut attempt = 1;
    loop {
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        match op(attempt) {
            Ok(value) => return Ok(value),
            Err(err) if !err.is_retryable() || attempt >= max => return Err(err.into()),
            Err(err) => sleep(policy.delay(attempt, err.retry_after, jitter())),
        }
        attempt += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [ErrorKind; 10] = [
        ErrorKind::InvalidProviderUrl,
        ErrorKind::AuthRejected,
        ErrorKind::BillingRequired,
        ErrorKind::ModelRetired,
        ErrorKind::ModelUnentitled,
        ErrorKind::RateLimited,
        ErrorKind::NetworkFailure,
        ErrorKind::Timeout,
        ErrorKind::ProviderInternal,
        ErrorKind::MalformedResponse,
    ];

    #[test]
    fn only_four_kinds_are_retryable() {
        let retryable: Vec<_> = ALL.into_iter().filter(|k| k.is_retryable()).collect();
        assert_eq!(
            retryable,
            [
                ErrorKind::RateLimited,
                ErrorKind::NetworkFailure,
                ErrorKind::Timeout,
                ErrorKind::ProviderInternal
            ]
        );
    }

    #[test]
    fn http_statuses_map_to_kinds() {
        let cases = [
            (401, ErrorKind::AuthRejected),
            (403, ErrorKind::AuthRejected),
            (402, ErrorKind::BillingRequired),
            (404, ErrorKind::ModelRetired),
            (410, ErrorKind::ModelRetired),
            (408, ErrorKind::Timeout),
            (429, ErrorKind::RateLimited),
            (500, ErrorKind::ProviderInternal),
            (503, ErrorKind::ProviderInternal),
            (302, ErrorKind::InvalidProviderUrl),
            (400, ErrorKind::MalformedResponse),
        ];
        for (status, kind) in cases {
            assert_eq!(classify_http(status, None), kind, "{status}");
        }
    }

    #[test]
    fn error_codes_override_status() {
        assert_eq!(
            classify_http(429, Some("insufficient_quota")),
            ErrorKind::BillingRequired
        );
        assert_eq!(
            classify_http(400, Some("model_not_found")),
            ErrorKind::ModelRetired
        );
        assert_eq!(
            classify_http(403, Some("model_not_entitled")),
            ErrorKind::ModelUnentitled
        );
    }

    #[test]
    fn transport_kinds_map_to_kinds() {
        assert_eq!(
            classify_transport(ureq::ErrorKind::Dns, false),
            ErrorKind::NetworkFailure
        );
        assert_eq!(
            classify_transport(ureq::ErrorKind::ConnectionFailed, false),
            ErrorKind::NetworkFailure
        );
        assert_eq!(
            classify_transport(ureq::ErrorKind::Io, true),
            ErrorKind::Timeout
        );
        assert_eq!(
            classify_transport(ureq::ErrorKind::InvalidUrl, false),
            ErrorKind::InvalidProviderUrl
        );
        assert_eq!(
            classify_transport(ureq::ErrorKind::BadStatus, false),
            ErrorKind::MalformedResponse
        );
    }

    #[test]
    fn retry_after_parses_seconds_only() {
        assert_eq!(parse_retry_after(" 7 "), Some(Duration::from_secs(7)));
        assert_eq!(parse_retry_after("Wed, 21 Oct 2026 07:28:00 GMT"), None);
        assert_eq!(parse_retry_after("-1"), None);
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn delay_sequence_with_fixed_jitter_is_deterministic_and_capped() {
        let p = DEFAULT_RETRY;
        // jitter 0 -> half of base*2^(n-1); jitter 1 -> the full value; cap 8s.
        let low: Vec<_> = (1..=6).map(|n| p.delay(n, None, 0.0)).collect();
        assert_eq!(
            low,
            [ms(250), ms(500), ms(1000), ms(2000), ms(4000), ms(4000)]
        );
        let high: Vec<_> = (1..=6).map(|n| p.delay(n, None, 1.0)).collect();
        assert_eq!(
            high,
            [ms(500), ms(1000), ms(2000), ms(4000), ms(8000), ms(8000)]
        );
        assert_eq!(p.delay(1, None, 0.5), ms(375));
        assert_eq!(p.delay(u32::MAX, None, 9.0), ms(8000));
    }

    #[test]
    fn retry_after_takes_precedence_and_is_bounded() {
        let p = DEFAULT_RETRY;
        assert_eq!(p.delay(1, Some(Duration::from_secs(3)), 1.0), ms(3000));
        assert_eq!(p.delay(1, Some(Duration::from_secs(9999)), 0.0), ms(60_000));
    }

    fn rate_limited() -> ProviderError {
        ProviderError::new(ErrorKind::RateLimited, "slow down")
    }

    #[test]
    fn retry_stops_at_the_attempt_cap() {
        let mut sleeps = Vec::new();
        let mut calls = 0;
        let result: Result<(), AppError> = retry(
            &DEFAULT_RETRY,
            &CancelFlag::new(),
            &mut || 0.0,
            &mut |d| sleeps.push(d),
            &mut |_| {
                calls += 1;
                Err(rate_limited())
            },
        );
        assert!(result.is_err());
        assert_eq!(calls, 4);
        assert_eq!(sleeps, [ms(250), ms(500), ms(1000)]);
    }

    #[test]
    fn retry_honours_retry_after_and_stops_on_success() {
        let mut sleeps = Vec::new();
        let result = retry(
            &DEFAULT_RETRY,
            &CancelFlag::new(),
            &mut || 1.0,
            &mut |d| sleeps.push(d),
            &mut |attempt| {
                if attempt < 3 {
                    Err(rate_limited().retry_after(Some(Duration::from_secs(2))))
                } else {
                    Ok(attempt)
                }
            },
        );
        assert_eq!(result.unwrap(), 3);
        assert_eq!(sleeps, [ms(2000), ms(2000)]);
    }

    #[test]
    fn non_retryable_error_is_returned_at_once() {
        let mut calls = 0;
        let result: Result<(), AppError> = retry(
            &DEFAULT_RETRY,
            &CancelFlag::new(),
            &mut || 0.0,
            &mut |_| panic!("must not sleep"),
            &mut |_| {
                calls += 1;
                Err(ProviderError::new(ErrorKind::AuthRejected, "no"))
            },
        );
        assert!(result.is_err());
        assert_eq!(calls, 1);
    }

    #[test]
    fn cancel_stops_the_loop_between_attempts() {
        let cancel = CancelFlag::new();
        let mut calls = 0;
        let result: Result<(), AppError> = retry(
            &DEFAULT_RETRY,
            &cancel,
            &mut || 0.0,
            &mut |_| cancel.cancel(),
            &mut |_| {
                calls += 1;
                Err(rate_limited())
            },
        );
        assert!(matches!(result, Err(AppError::Cancelled)));
        assert_eq!(calls, 1);
    }

    #[test]
    fn zero_max_attempts_still_tries_once() {
        let policy = RetryPolicy {
            max_attempts: 0,
            ..DEFAULT_RETRY
        };
        let result = retry(
            &policy,
            &CancelFlag::new(),
            &mut || 0.0,
            &mut |_| {},
            &mut |_| Ok(1),
        );
        assert_eq!(result.unwrap(), 1);
    }

    #[test]
    fn no_error_variant_shows_a_key() {
        let key = "sk-test-0001";
        for kind in ALL {
            let err = ProviderError::with_secrets(kind, &format!("failed with {key}"), &[key]);
            for text in [format!("{err}"), format!("{err:?}")] {
                assert!(!text.contains(key), "{kind:?}: {text}");
            }
            let app = AppError::from(err);
            assert!(!app.to_string().contains(key));
        }
    }

    #[test]
    fn scanner_redacts_recognised_keys_without_explicit_secrets() {
        let key = "sk-proj-Xk29fJq81LmZp04VtRw7YbNc3HdGe56A";
        let err = ProviderError::new(ErrorKind::AuthRejected, &format!("bad {key}"));
        assert!(!format!("{err} {err:?}").contains(key));
    }
}
