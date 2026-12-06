//! Local model endpoints (Ollama, LM Studio, vLLM, llama.cpp, custom): a base URL plus either no
//! authentication or a bearer token. The token lives only in the encrypted vault, `Zeroizing`, and
//! appears in no `Debug`, `Display`, serialised record or error. Cloud providers are never local
//! endpoints, so they can never be given a no-auth route.

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{validate_api_key, AccountId, AuthProviderId};
use crate::cancel::CancelFlag;
use crate::config::SecretString;
use crate::error::AppError;
use crate::provider::{self, Agents, ErrorKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalAuthMode {
    None,
    BearerToken,
}

impl LocalAuthMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::BearerToken => "bearer_token",
        }
    }
}

/// Failures of a local endpoint. Fixed text only: no variant can carry a token, URL or body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalError {
    CloudProvider,
    EndpointRequired,
    UrlRefused(&'static str),
    TokenMismatch,
    /// The server answered 401 or 403 and no token was configured.
    AuthRequired,
    /// The server answered 401 or 403 to the configured token.
    TokenRejected,
    Unreachable,
    BadReply,
    Cancelled,
}

impl fmt::Display for LocalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CloudProvider => {
                f.write_str("a cloud provider cannot be a local endpoint: use `athena auth login`")
            }
            Self::EndpointRequired => {
                f.write_str("this provider has no default address: pass --endpoint URL")
            }
            Self::UrlRefused(why) => write!(f, "endpoint is not allowed: {why}"),
            Self::TokenMismatch => f.write_str("the token does not match the endpoint's auth mode"),
            Self::AuthRequired => f.write_str(
                "local endpoint requires authentication (HTTP 401 or 403): reconnect with --token-from-env VAR or --token-stdin",
            ),
            Self::TokenRejected => f.write_str("local endpoint rejected the token (HTTP 401 or 403)"),
            Self::Unreachable => f.write_str("local endpoint is unreachable: is the server running?"),
            Self::BadReply => f.write_str("local endpoint sent an unusable model list"),
            Self::Cancelled => f.write_str("cancelled"),
        }
    }
}

impl std::error::Error for LocalError {}

impl From<LocalError> for AppError {
    fn from(err: LocalError) -> Self {
        match err {
            LocalError::CloudProvider
            | LocalError::EndpointRequired
            | LocalError::UrlRefused(_)
            | LocalError::TokenMismatch => Self::Usage(err.to_string()),
            LocalError::AuthRequired | LocalError::TokenRejected => Self::Config(err.to_string()),
            LocalError::Unreachable | LocalError::BadReply => Self::Runtime(err.to_string()),
            LocalError::Cancelled => Self::Cancelled,
        }
    }
}

/// The secret-free part of an endpoint: what the vault stores as metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalRecord {
    pub base_url: String,
    pub auth_mode: LocalAuthMode,
    pub allow_non_loopback: bool,
}

/// A validated endpoint with its optional token. No `Display` or `Serialize`.
pub struct LocalEndpoint {
    provider: AuthProviderId,
    account: AccountId,
    record: LocalRecord,
    token: Option<Zeroizing<String>>,
}

impl fmt::Debug for LocalEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "LocalEndpoint({}/{} {} token={})",
            self.provider,
            self.account,
            self.record.auth_mode.as_str(),
            if self.token.is_some() {
                "[REDACTED]"
            } else {
                "none"
            }
        )
    }
}

impl LocalEndpoint {
    /// Refuses a cloud provider id (whatever its auth mode), a URL outside the policy, and a
    /// token that does not match the mode or is not a printable-ASCII bearer value.
    pub fn new(
        provider: AuthProviderId,
        account: AccountId,
        record: LocalRecord,
        token: Option<Zeroizing<String>>,
    ) -> Result<Self, LocalError> {
        if provider::is_cloud_provider(provider.as_str()) {
            return Err(LocalError::CloudProvider);
        }
        provider::validate_local_endpoint_url(&record.base_url, record.allow_non_loopback)
            .map_err(LocalError::UrlRefused)?;
        let token_ok = match (&record.auth_mode, &token) {
            (LocalAuthMode::None, None) => true,
            (LocalAuthMode::BearerToken, Some(t)) => validate_api_key(t).is_ok(),
            _ => false,
        };
        if !token_ok {
            return Err(LocalError::TokenMismatch);
        }
        Ok(Self {
            provider,
            account,
            record,
            token,
        })
    }

    pub fn provider(&self) -> &AuthProviderId {
        &self.provider
    }

    pub fn account(&self) -> &AccountId {
        &self.account
    }

    pub fn record(&self) -> &LocalRecord {
        &self.record
    }

    pub fn token(&self) -> Option<&Zeroizing<String>> {
        self.token.as_ref()
    }
}

/// The registry address of ollama and lmstudio; vllm, llamacpp and custom ids have none.
pub fn default_endpoint(provider: &str) -> Option<&'static str> {
    provider::local_default_url(provider)
}

/// Lists the endpoint's models with one bounded request. 401 or 403 is `AuthRequired` when no
/// token is configured, `TokenRejected` otherwise; a failed connection is `Unreachable`.
pub fn probe(
    agents: &Agents,
    endpoint: &LocalEndpoint,
    cancel: &CancelFlag,
) -> Result<Vec<String>, LocalError> {
    let (provider, record) = (endpoint.provider.as_str(), &endpoint.record);
    let route = agents
        .local_route(provider, &record.base_url, record.allow_non_loopback)
        .map_err(|_| LocalError::UrlRefused("destination address is not allowed"))?
        .with_cancel(cancel);
    let key = endpoint
        .token
        .as_ref()
        .map(|t| SecretString::new(String::clone(t)));
    provider::probe_models(&route, key.as_ref()).map_err(|e| {
        if cancel.is_cancelled() {
            return LocalError::Cancelled;
        }
        match (e.kind, record.auth_mode) {
            (ErrorKind::AuthRejected, LocalAuthMode::None) => LocalError::AuthRequired,
            (ErrorKind::AuthRejected, LocalAuthMode::BearerToken) => LocalError::TokenRejected,
            (ErrorKind::InvalidProviderUrl, _) => {
                LocalError::UrlRefused("destination address is not allowed")
            }
            (ErrorKind::MalformedResponse, _) => LocalError::BadReply,
            _ if e.status.is_some() => LocalError::BadReply,
            _ => LocalError::Unreachable,
        }
    })
}
