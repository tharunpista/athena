//! OAuth 2.0 engine: Authorization Code with PKCE S256 (RFC 7636, RFC 9700), a loopback redirect
//! listener, single-flight refresh and RFC 7009 revocation. The implicit and password grants do
//! not exist here and PKCE `plain` is never offered. Access tokens, refresh tokens, codes and
//! verifiers are `Zeroizing`, have no `Debug`, `Display` or `Serialize`, and appear in no error.

use std::fmt;

use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::AuthProviderId;
use crate::error::AppError;

mod flow;
mod pkce;
mod session;

pub use session::{
    fresh_access_token, login_oauth_device, login_oauth_session, reauthorize_oauth_device,
    reauthorize_oauth_session, remove_oauth_session, revoke_oauth_session, save_device_grant,
    session_bearer, Ctx, RemoteRevocation,
};

/// A token counts as expired this many seconds before its `expires_at`, so a request never
/// leaves with a token that dies in flight.
pub const SKEW_SECS: u64 = 60;
/// How long a pending authorization may wait for its callback.
pub const PENDING_TTL_SECS: u64 = 300;

/// Protocol failures. Fixed text only: no variant can carry a token, code, state or URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OAuthError {
    StateMismatch,
    StateReplayed,
    StateExpired,
    IssuerMismatch,
    /// `require_iss` is set and the callback carried no `iss`.
    IssuerMissing,
    AccessDenied,
    MissingCode,
    CallbackTimeout,
    Listener,
    Entropy,
    BadTokenReply,
    TokenEndpoint,
    /// The refresh token or grant was refused: the account needs a new login.
    ReauthRequired,
    NoRefreshToken,
    /// Another process rotated the refresh token first and its access token is not usable yet.
    Rotated,
}

impl fmt::Display for OAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::StateMismatch => "oauth callback state did not match",
            Self::StateReplayed => "oauth callback state was already used",
            Self::StateExpired => "oauth authorization expired; start the login again",
            Self::IssuerMismatch => "oauth callback issuer did not match",
            Self::IssuerMissing => "oauth callback carried no issuer",
            Self::AccessDenied => "oauth authorization was denied",
            Self::MissingCode => "oauth callback carried no authorization code",
            Self::CallbackTimeout => "timed out waiting for the oauth callback",
            Self::Listener => "could not run the loopback callback listener",
            Self::Entropy => "operating system randomness is unavailable",
            Self::BadTokenReply => "oauth token endpoint sent an unusable reply",
            Self::TokenEndpoint => "oauth token endpoint refused the request",
            Self::ReauthRequired => "oauth session was refused by the provider: log in again",
            Self::NoRefreshToken => {
                "oauth token expired and there is no refresh token: log in again"
            }
            Self::Rotated => "oauth session was refreshed by another process: try again",
        })
    }
}

impl std::error::Error for OAuthError {}

impl From<OAuthError> for AppError {
    fn from(err: OAuthError) -> Self {
        match err {
            OAuthError::ReauthRequired | OAuthError::NoRefreshToken => {
                Self::Config(err.to_string())
            }
            _ => Self::Runtime(err.to_string()),
        }
    }
}

/// Where and how to authorize. No secret: a public client with PKCE needs none.
#[derive(Debug, Clone)]
pub struct OAuthClient {
    pub provider: AuthProviderId,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub revocation_endpoint: Option<String>,
    pub client_id: String,
    pub scopes: Vec<String>,
    /// The RFC 9207 issuer; the authorization endpoint's origin when unset.
    pub issuer: Option<String>,
    /// Reject a callback that carries no `iss` (RFC 9207), and any device login: that flow has no
    /// authorization response, so no `iss`. A present `iss` is always checked.
    pub require_iss: bool,
}

/// One grant's tokens. Wiped on drop; no `Debug`, `Display` or `Serialize`.
#[derive(ZeroizeOnDrop)]
pub struct TokenSet {
    pub access_token: Zeroizing<String>,
    pub refresh_token: Option<Zeroizing<String>>,
    #[zeroize(skip)]
    pub expires_at: Option<u64>,
    #[zeroize(skip)]
    pub scopes: Vec<String>,
}

impl fmt::Debug for TokenSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenSet([REDACTED])")
    }
}

#[cfg(test)]
pub(crate) mod mock;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_runtime;
#[cfg(test)]
mod tests_session;
