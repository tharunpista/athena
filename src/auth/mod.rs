//! Authentication domain types: validated identifiers, the credential reference, status and
//! errors. Pure data and rules: no I/O, and no type here ever holds a secret. The one exception is
//! `oauth`, the OAuth engine, whose secrets are `Zeroizing` and never printed or serialised.

pub mod local;
pub mod oauth;
pub mod policy;
pub mod subscription;
mod types;

pub use types::{
    validate_api_key, AccountId, AuthError, AuthProviderId, AuthStatus, AuthType, CredentialRef,
    TokenMetadata, UNKEYED_FINGERPRINT,
};

/// An invalid provider id is bad input (exit 2); a missing credential is a runtime failure.
impl From<AuthError> for crate::error::AppError {
    fn from(err: AuthError) -> Self {
        match err {
            AuthError::InvalidProviderId { .. }
            | AuthError::InvalidAccountId { .. }
            | AuthError::InvalidApiKey { .. }
            | AuthError::AccountNotFound
            | AuthError::AccountExists
            | AuthError::DuplicateCredential { .. } => Self::Usage(err.to_string()),
            AuthError::PolicyDenied { .. }
            | AuthError::NoAllowedCredential { .. }
            | AuthError::Revoked
            | AuthError::Expired
            | AuthError::CorruptMetadata
            | AuthError::UnsupportedOperation
            | AuthError::UnsupportedEntitlement => Self::Config(err.to_string()),
            AuthError::MissingCredential | AuthError::ClockUnavailable => {
                Self::Runtime(err.to_string())
            }
        }
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) mod tests_local;
#[cfg(test)]
pub(crate) mod tests_policy;
#[cfg(test)]
pub(crate) mod tests_subscription;
