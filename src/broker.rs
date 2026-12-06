//! The credential broker: the only path from stored key material to a provider request.
//! Keys never appear in Debug, Display, errors or audit records; fingerprints stand in.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use zeroize::ZeroizeOnDrop;

use crate::auth::{AccountId, AuthProviderId, AuthType, CredentialRef};
use crate::config::SecretString;
use crate::error::AppError;
use crate::scanner::{self, FingerprintKey};

/// Concurrent requests allowed per credential.
pub const DEFAULT_MAX_CONCURRENT: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub provider: String,
    pub cred_fingerprint: String,
    pub action: String,
    pub outcome: String,
    pub timestamp_unix: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum BrokerError {
    NoCredential(String),
    Expired,
    TooManyRequests,
}

impl fmt::Display for BrokerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoCredential(provider) => write!(f, "no credential for provider `{provider}`"),
            Self::Expired => f.write_str("credential has expired"),
            Self::TooManyRequests => {
                f.write_str("too many concurrent requests for this credential")
            }
        }
    }
}

impl From<BrokerError> for AppError {
    fn from(err: BrokerError) -> Self {
        AppError::Runtime(err.to_string())
    }
}

/// Holds one in-flight slot; dropping it frees the slot.
struct Slot(Arc<Mutex<usize>>);

impl Drop for Slot {
    fn drop(&mut self) {
        let mut count = self.0.lock().unwrap_or_else(|e| e.into_inner());
        *count = count.saturating_sub(1);
    }
}

/// The key for one request. Zeroed on drop, and it has no Debug or Display.
#[derive(ZeroizeOnDrop)]
pub struct AuthorizedRequest {
    key: SecretString,
    #[zeroize(skip)]
    _slot: Slot,
}

impl AuthorizedRequest {
    pub fn secret(&self) -> &SecretString {
        &self.key
    }
}

struct Entry {
    key: SecretString,
    cred_ref: CredentialRef,
    /// Distinct per secret even when fingerprints are unkeyed; keeps the in-flight counter of a re-added key.
    identity: String,
    expires_at: Option<u64>,
    in_flight: Arc<Mutex<usize>>,
}

pub struct CredentialBroker {
    entries: BTreeMap<String, Entry>,
    audit: Mutex<Vec<AuditRecord>>,
    max_concurrent: usize,
    fingerprints: Option<FingerprintKey>,
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl CredentialBroker {
    pub fn new() -> Self {
        Self::with_limit(DEFAULT_MAX_CONCURRENT)
    }

    pub fn with_limit(max_concurrent: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            audit: Mutex::new(Vec::new()),
            max_concurrent,
            fingerprints: None,
        }
    }

    /// Registers a copy of `key` for `provider`, replacing any earlier one. The same key keeps
    /// its in-flight counter, so the concurrency limit survives re-adding it.
    pub fn add_for(
        &mut self,
        provider: &AuthProviderId,
        key: &SecretString,
        expires_at: Option<u64>,
    ) -> CredentialRef {
        let fp = self
            .fingerprints
            .clone()
            .unwrap_or_else(scanner::active_key);
        let cred_ref = CredentialRef::from_secret(
            provider.clone(),
            AccountId::default(),
            AuthType::ApiKey,
            Some(&fp),
            key.expose(),
        );
        let identity = fp.opaque_id("athena/cred-id", key.expose());
        let in_flight = match self.entries.get(provider.as_str()) {
            Some(old) if old.identity == identity => Arc::clone(&old.in_flight),
            _ => Arc::new(Mutex::new(0)),
        };
        let entry = Entry {
            key: SecretString::new(key.expose().to_owned()),
            cred_ref: cred_ref.clone(),
            identity,
            expires_at,
            in_flight,
        };
        self.entries.insert(provider.as_str().to_owned(), entry);
        cred_ref
    }

    /// Brings the broker in line with the key read for this turn: a key that is gone is removed,
    /// any other is (re)registered. In-flight counts are kept.
    pub fn sync(&mut self, provider: &str, key: Option<&SecretString>) {
        let provider = &canonical(provider);
        // An id that is not a valid `AuthProviderId` never had a key (lookup rejects it), so
        // there is nothing to register.
        match (AuthProviderId::new(provider), key) {
            (Ok(id), Some(key)) => {
                self.add_for(&id, key, None);
            }
            _ => {
                self.entries.remove(provider);
            }
        }
    }

    fn record(&self, provider: &str, fingerprint: &str, action: String, outcome: &str) {
        let record = AuditRecord {
            provider: provider.to_owned(),
            cred_fingerprint: fingerprint.to_owned(),
            action,
            outcome: outcome.to_owned(),
            timestamp_unix: now_unix(),
        };
        self.audit
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(record);
    }

    /// Checks expiry and the concurrency limit, and audits the outcome. Revocation is persisted in
    /// the vault: a revoked key is never loaded, so it never reaches the broker.
    pub fn authorize_request(
        &self,
        provider: &str,
        purpose: &str,
    ) -> Result<AuthorizedRequest, BrokerError> {
        let action = format!("authorize:{purpose}");
        let provider = &canonical(provider);
        let Some(entry) = self.entries.get(provider) else {
            self.record(provider, "none", action, "refused: no credential");
            return Err(BrokerError::NoCredential(provider.to_owned()));
        };
        let fp = entry.cred_ref.display_fingerprint();
        if entry.expires_at.is_some_and(|at| at <= now_unix()) {
            self.record(provider, fp, action, "refused: expired");
            return Err(BrokerError::Expired);
        }
        let mut count = entry.in_flight.lock().unwrap_or_else(|e| e.into_inner());
        if *count >= self.max_concurrent {
            drop(count);
            self.record(provider, fp, action, "refused: busy");
            return Err(BrokerError::TooManyRequests);
        }
        *count += 1;
        drop(count);
        self.record(provider, fp, action, "ok");
        Ok(AuthorizedRequest {
            key: SecretString::new(entry.key.expose().to_owned()),
            _slot: Slot(Arc::clone(&entry.in_flight)),
        })
    }

    /// `Ok(None)` when no credential is registered (keyless loopback endpoints).
    pub fn authorize_if_present(
        &self,
        provider: &str,
        purpose: &str,
    ) -> Result<Option<AuthorizedRequest>, BrokerError> {
        if !self.entries.contains_key(&canonical(provider)) {
            return Ok(None);
        }
        self.authorize_request(provider, purpose).map(Some)
    }

    /// As `authorize_request`, for a validated provider id.
    pub fn authorize_for(
        &self,
        provider: &AuthProviderId,
        purpose: &str,
    ) -> Result<AuthorizedRequest, BrokerError> {
        self.authorize_request(provider.as_str(), purpose)
    }
}

/// The id every entry is stored under: trimmed and lowercased as `AuthProviderId` does, or as
/// given when it is not a valid id (then no normalised spelling can collide with it).
fn canonical(provider: &str) -> String {
    AuthProviderId::new(provider).map_or_else(|_| provider.to_owned(), |id| id.as_str().to_owned())
}

/// Test-only surface: nothing in production reads the audit log, so only the broker contract
/// tests need these.
#[cfg(test)]
impl CredentialBroker {
    /// Uses `key` instead of the process-wide one.
    pub fn with_fingerprint_key(mut self, key: FingerprintKey) -> Self {
        self.fingerprints = Some(key);
        self
    }

    pub fn credential_ref(&self, provider: &str) -> Option<CredentialRef> {
        self.entries
            .get(&canonical(provider))
            .map(|e| e.cred_ref.clone())
    }

    pub fn audit(&self) -> Vec<AuditRecord> {
        self.audit.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

#[cfg(test)]
mod tests;
