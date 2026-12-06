//! Domain types and invariants: validated identifiers, credential references, status and errors.
//! No type here ever holds a secret or token.

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[cfg(test)]
use crate::scanner::FingerprintKey;

const MAX_PROVIDER_ID: usize = 64;
const MAX_ACCOUNT_ID: usize = 64;
const MAX_API_KEY: usize = 4096;
pub const UNKEYED_FINGERPRINT: &str = "fp-unkeyed";

/// Domain errors. Values are fixed descriptions; rejected input is reported by length and
/// reason only, never echoed. The duplicate error carries the existing account and the
/// non-reversible `fp-` fingerprint, never key text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    InvalidProviderId {
        len: usize,
        reason: &'static str,
    },
    InvalidAccountId {
        len: usize,
        reason: &'static str,
    },
    InvalidApiKey {
        len: usize,
        reason: &'static str,
    },
    MissingCredential,
    AccountNotFound,
    AccountExists,
    DuplicateCredential {
        account: AccountId,
        fingerprint: String,
    },
    Revoked,
    Expired,
    /// A stored lifecycle record that cannot be read: refused, never guessed.
    CorruptMetadata,
    /// The system clock is unreadable, so expiry cannot be judged.
    ClockUnavailable,
    /// The account type cannot do this (a subscription never yields a raw secret).
    UnsupportedOperation,
    /// The requested model is outside what the subscription entitles.
    UnsupportedEntitlement,
    /// A credential of this type exists, but the provider's auth policy does not allow it.
    PolicyDenied {
        provider: AuthProviderId,
        mode: &'static str,
        method: AuthType,
    },
    /// The policy allows no method for which a credential exists.
    NoAllowedCredential {
        provider: AuthProviderId,
        mode: &'static str,
    },
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidProviderId { len, reason } => {
                write!(f, "invalid provider id (length {len}): {reason}")
            }
            Self::InvalidAccountId { len, reason } => {
                write!(f, "invalid account id (length {len}): {reason}")
            }
            Self::InvalidApiKey { len, reason } => {
                write!(f, "invalid API key (length {len}): {reason}")
            }
            Self::MissingCredential => f.write_str("no credential available"),
            Self::AccountNotFound => f.write_str("no such account"),
            Self::AccountExists => f.write_str("account already exists"),
            Self::DuplicateCredential {
                account,
                fingerprint,
            } => write!(
                f,
                "this key is already registered for account `{account}` ({fingerprint})"
            ),
            Self::Revoked => f.write_str("credential is revoked"),
            Self::Expired => f.write_str("credential has expired"),
            Self::CorruptMetadata => f.write_str("stored credential metadata is unreadable"),
            Self::ClockUnavailable => f.write_str("system clock is unavailable"),
            Self::UnsupportedOperation => {
                f.write_str("operation is not supported for subscription accounts")
            }
            Self::UnsupportedEntitlement => {
                f.write_str("model is not entitled by this subscription")
            }
            Self::PolicyDenied {
                provider,
                mode,
                method,
            } => write!(
                f,
                "auth policy `{mode}` for `{provider}` does not allow {} credentials: run `athena auth policy set {provider} <mode>` or `athena auth policy show {provider}`",
                method.as_str()
            ),
            Self::NoAllowedCredential { provider, mode } => write!(
                f,
                "no credential allowed by auth policy `{mode}` for `{provider}`: {}",
                connect_hint(provider, mode)
            ),
        }
    }
}

impl std::error::Error for AuthError {}

/// The fixed command that connects a credential the policy mode allows. Names no secret or path.
pub fn connect_hint(provider: &AuthProviderId, mode: &str) -> String {
    match mode {
        "oauth_only" => format!("run `athena auth oauth login {provider} <account> ...`"),
        "subscription_cli_only" => {
            format!("run `athena auth subscription connect {provider} <account>`")
        }
        "local_only" => format!("run `athena auth local connect {provider}`"),
        _ => format!(
            "run `athena auth login {provider}` or `athena auth policy set {provider} <mode>`"
        ),
    }
}

/// Length and character-class check shared by all identifier types.
fn check_text(s: &str, max: usize, allowed: fn(char) -> bool) -> Result<(), (usize, &'static str)> {
    let len = s.len();
    if len == 0 {
        Err((len, "empty"))
    } else if len > max {
        Err((len, "too long"))
    } else if !s.chars().all(allowed) {
        Err((len, "disallowed character"))
    } else {
        Ok(())
    }
}

/// Protocol family of a credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AuthType {
    #[serde(rename = "api_key")]
    ApiKey,
    #[serde(rename = "oauth2")]
    OAuth2,
    /// A subscription reached only through the vendor's own CLI; no secret is ever held.
    #[serde(rename = "cli_subscription")]
    CliSubscription,
    /// A local model server (Ollama, vLLM, ...) that may take a bearer token or none at all.
    #[serde(rename = "local_endpoint")]
    LocalEndpoint,
}

impl AuthType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ApiKey => "api_key",
            Self::OAuth2 => "oauth2",
            Self::CliSubscription => "cli_subscription",
            Self::LocalEndpoint => "local_endpoint",
        }
    }
}

/// Canonical provider id: lowercase ASCII letters, digits, `-` and `_`, 1 to 64 characters, not
/// starting with `-`. Input is trimmed and lowercased first, so `MyLocal` and `mylocal` name one
/// provider.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct AuthProviderId(String);

impl AuthProviderId {
    pub fn new(id: &str) -> Result<Self, AuthError> {
        let err = |(len, reason)| AuthError::InvalidProviderId { len, reason };
        let id = id.trim().to_ascii_lowercase();
        let id = id.as_str();
        check_text(id, MAX_PROVIDER_ID, |c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_'
        })
        .map_err(err)?;
        if id.starts_with('-') {
            return Err(err((id.len(), "leading hyphen")));
        }
        Ok(Self(id.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AuthProviderId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Account within one provider; `default` is the single-account case.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct AccountId(String);

impl AccountId {
    /// Lowercase ASCII letters, digits, `-`, `_` and `.`, 1 to 64 characters, after trimming and
    /// lowercasing. No `/` or `:`, which the vault layout reserves.
    pub fn new(id: &str) -> Result<Self, AuthError> {
        let id = id.trim().to_ascii_lowercase();
        check_text(&id, MAX_ACCOUNT_ID, |c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.')
        })
        .map_err(|(len, reason)| AuthError::InvalidAccountId { len, reason })?;
        Ok(Self(id))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for AccountId {
    fn default() -> Self {
        Self("default".to_owned())
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Internal credential identifier, always derived (`CredentialId::derive`), never parsed.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct CredentialId(String);

impl CredentialId {
    /// `<provider>:<auth type>:<16 hex of SHA-256(account)>`. Deterministic and secret-free; the
    /// account is hashed because it may hold characters an id cannot.
    pub fn derive(provider: &AuthProviderId, account: &AccountId, auth: AuthType) -> Self {
        let digest = Sha256::digest(account.as_str().as_bytes());
        let hex: String = digest.as_slice()[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        Self(format!("{provider}:{}:{hex}", auth.as_str()))
    }
}

impl fmt::Display for CredentialId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Safe handle to a credential: identifiers and a non-reversible fingerprint, never key bytes.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct CredentialRef {
    provider: AuthProviderId,
    account: AccountId,
    credential_id: CredentialId,
    auth_type: AuthType,
    display_fingerprint: String,
}

impl CredentialRef {
    /// `fingerprint` must be `fp-` plus 24 hex characters or `fp-unkeyed`; anything else is
    /// replaced by `fp-unkeyed`, so a stray secret can never be stored here.
    pub fn new(
        provider: AuthProviderId,
        account: AccountId,
        auth_type: AuthType,
        fingerprint: &str,
    ) -> Self {
        let well_formed = fingerprint.strip_prefix("fp-").is_some_and(|h| {
            h.len() == 24
                && h.chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase())
        });
        let display_fingerprint = if well_formed {
            fingerprint.to_owned()
        } else {
            UNKEYED_FINGERPRINT.to_owned()
        };
        let credential_id = CredentialId::derive(&provider, &account, auth_type);
        Self {
            provider,
            account,
            credential_id,
            auth_type,
            display_fingerprint,
        }
    }

    /// Fingerprints `secret` with the existing HMAC helper when a key is available. The secret
    /// is only read here and is not stored.
    #[cfg(test)]
    pub fn from_secret(
        provider: AuthProviderId,
        account: AccountId,
        auth_type: AuthType,
        key: Option<&FingerprintKey>,
        secret: &str,
    ) -> Self {
        let fp = key.map_or_else(|| UNKEYED_FINGERPRINT.to_owned(), |k| k.display(secret));
        Self::new(provider, account, auth_type, &fp)
    }

    #[cfg(test)]
    pub fn display_fingerprint(&self) -> &str {
        &self.display_fingerprint
    }
}

impl fmt::Display for CredentialRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}/{} [{}] {} {}",
            self.provider,
            self.account,
            self.auth_type.as_str(),
            self.credential_id,
            self.display_fingerprint
        )
    }
}

impl fmt::Debug for CredentialRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CredentialRef({self})")
    }
}

/// What is known about a credential. Nothing is checked against the provider yet, so a usable
/// credential is `Unverified`; `Revoked` and `Expired` come from stored metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthStatus {
    Unverified,
    Revoked,
    Expired,
}

/// Secret-free lifecycle record of one stored key; times are Unix seconds, 0 when unknown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenMetadata {
    pub fingerprint: String,
    pub created_at: u64,
    pub rotated_at: Option<u64>,
    pub expires_at: Option<u64>,
    pub revoked: bool,
}

impl TokenMetadata {
    /// Revocation outranks expiry; a key expires at its `expires_at` second.
    pub fn status(&self, now: u64) -> AuthStatus {
        if self.revoked {
            AuthStatus::Revoked
        } else if self.expires_at.is_some_and(|t| t <= now) {
            AuthStatus::Expired
        } else {
            AuthStatus::Unverified
        }
    }
}

/// Checks a key before it is stored: printable ASCII only, so empty, whitespace, control and
/// non-ASCII input are rejected. Reports length and reason, never the input.
pub fn validate_api_key(key: &str) -> Result<(), AuthError> {
    let len = key.len();
    let reason = if len == 0 {
        "empty"
    } else if len > MAX_API_KEY {
        "too long"
    } else if key.chars().any(char::is_control) {
        "control character"
    } else if key.chars().any(char::is_whitespace) {
        "whitespace"
    } else if !key.chars().all(|c| c.is_ascii_graphic()) {
        "disallowed character"
    } else {
        return Ok(());
    };
    Err(AuthError::InvalidApiKey { len, reason })
}
