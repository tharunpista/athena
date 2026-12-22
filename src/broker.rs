//! The credential broker: the only way the runtime obtains credential material for a request.
//! `decide` runs the policy decision and destination check and audits any refusal. `mint` issues a
//! `Lease` only for an allowed request; a lease expires and holds one concurrency slot until it is
//! dropped. Keys never appear in Debug, Display, errors or audit records; fingerprints and account
//! ids stand in.

mod lease;

use std::fmt;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::auth::policy::{Resolved, Route};
use crate::auth::{AccountId, AuthType};
use crate::config::SecretString;
use crate::error::AppError;
use crate::scanner::{self, FingerprintKey};

use lease::{AuditLog, Gauges, Slot};
pub use lease::{Lease, LeaseKind, LEASE_TTL_SECS};

/// Concurrent requests allowed per provider.
pub const DEFAULT_MAX_CONCURRENT: usize = 4;
/// Concurrent requests allowed across every provider.
pub const DEFAULT_MAX_TOTAL: usize = 16;

/// The value of an audit field that does not apply to the event (no key, no account).
pub const NONE_FIELD: &str = "none";

/// One audit event. Holds identifiers and fingerprints only, never key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub provider: String,
    pub account_id: String,
    pub auth_type: String,
    pub cred_fingerprint: String,
    pub purpose: String,
    pub action: String,
    pub outcome: String,
    pub timestamp_unix: u64,
}

/// The identifying fields shared by every event about one request.
#[derive(Clone, Copy)]
pub(crate) struct Subject<'a> {
    pub provider: &'a str,
    pub auth: &'a str,
    pub fingerprint: &'a str,
    pub account: &'a str,
    pub purpose: &'a str,
}

impl AuditRecord {
    fn new(subject: Subject, (action, outcome): (&str, &str)) -> Self {
        Self {
            provider: subject.provider.to_owned(),
            account_id: subject.account.to_owned(),
            auth_type: subject.auth.to_owned(),
            cred_fingerprint: subject.fingerprint.to_owned(),
            purpose: subject.purpose.to_owned(),
            action: action.to_owned(),
            outcome: outcome.to_owned(),
            timestamp_unix: now_unix(),
        }
    }

    /// The same request's identifiers with a new action, for a later event on that lease.
    pub(crate) fn event(&self, action: &str, outcome: &str) -> Self {
        Self {
            action: action.to_owned(),
            outcome: outcome.to_owned(),
            timestamp_unix: now_unix(),
            ..self.clone()
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum BrokerError {
    Expired,
    TooManyRequests,
}

impl fmt::Display for BrokerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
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

/// Seconds since the Unix epoch; zero if the clock is before it.
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub struct CredentialBroker {
    audit: Arc<AuditLog>,
    gauges: Arc<Gauges>,
    max_per_provider: usize,
    max_total: usize,
    fingerprints: Option<FingerprintKey>,
}

pub(crate) fn route_name(route: Route) -> &'static str {
    match route {
        Route::Credential(AuthType::ApiKey) => "api_key",
        Route::Credential(AuthType::OAuth2) => "oauth2",
        Route::Credential(AuthType::CliSubscription) => "cli_subscription",
        Route::Credential(AuthType::LocalEndpoint) => "local_endpoint",
        Route::Unauthenticated => "none",
    }
}

fn account_name(account: Option<&AccountId>) -> &str {
    account.map_or(NONE_FIELD, AccountId::as_str)
}

impl CredentialBroker {
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_MAX_CONCURRENT, DEFAULT_MAX_TOTAL)
    }

    pub fn with_limits(max_per_provider: usize, max_total: usize) -> Self {
        Self {
            audit: Arc::new(AuditLog::default()),
            gauges: Arc::new(Gauges::default()),
            max_per_provider,
            max_total,
            fingerprints: None,
        }
    }

    /// Runs the policy decision for one request and checks the destination it is bound to. A
    /// refusal from either is audited (with the key's fingerprint whenever a key was decided) and
    /// returned unchanged. Nothing is minted: the caller mints the lease when it dispatches.
    pub fn decide(
        &self,
        provider: &str,
        base_url: &str,
        purpose: &str,
        decide: impl FnOnce() -> Result<Resolved, AppError>,
    ) -> Result<Resolved, AppError> {
        let resolved = decide().map_err(|err| {
            let subject = Subject {
                provider,
                auth: NONE_FIELD,
                fingerprint: NONE_FIELD,
                account: NONE_FIELD,
                purpose,
            };
            self.refuse(subject, err)
        })?;
        if let Err(err) = resolved.check_destination(provider, base_url) {
            let fingerprint = self.fingerprint(resolved.key.as_ref());
            let subject = Subject {
                provider,
                auth: route_name(resolved.route),
                fingerprint: &fingerprint,
                account: account_name(resolved.account.as_ref()),
                purpose,
            };
            return Err(self.refuse(subject, err));
        }
        Ok(resolved)
    }

    /// `decide`, then `mint` for the allowed request: the one call for a request that dispatches now.
    pub fn acquire(
        &self,
        provider: &str,
        base_url: &str,
        purpose: &str,
        decide: impl FnOnce() -> Result<Resolved, AppError>,
    ) -> Result<Lease, AppError> {
        let resolved = self.decide(provider, base_url, purpose, decide)?;
        self.mint(
            resolved.route,
            resolved.key.as_ref(),
            provider,
            resolved.account.as_ref(),
            purpose,
        )
    }

    /// Mints a lease for a decision the caller has already made and destination-checked. The route
    /// and key must agree (see `lease::kind_for`); anything else is refused and audited.
    pub fn mint(
        &self,
        route: Route,
        key: Option<&SecretString>,
        provider: &str,
        account: Option<&AccountId>,
        purpose: &str,
    ) -> Result<Lease, AppError> {
        let fingerprint = self.fingerprint(key);
        let subject = Subject {
            provider,
            auth: route_name(route),
            fingerprint: &fingerprint,
            account: account_name(account),
            purpose,
        };
        let kind = lease::kind_for(route, key).map_err(|reason| {
            self.note(subject, ("denied", reason));
            AppError::Config(reason.to_owned())
        })?;
        if !self
            .gauges
            .take(provider, self.max_per_provider, self.max_total)
        {
            self.note(subject, ("denied", "refused: busy"));
            return Err(BrokerError::TooManyRequests.into());
        }
        let record = AuditRecord::new(subject, ("minted", "ok"));
        self.audit.push(record.clone());
        let slot = Slot::new(Arc::clone(&self.gauges), Arc::clone(&self.audit), record);
        Ok(Lease::assemble(
            kind,
            key,
            now_unix() + LEASE_TTL_SECS,
            slot,
        ))
    }

    fn fingerprint(&self, key: Option<&SecretString>) -> String {
        key.map_or_else(
            || NONE_FIELD.to_owned(),
            |k| {
                let fp = self
                    .fingerprints
                    .clone()
                    .unwrap_or_else(scanner::active_key);
                fp.display(k.expose())
            },
        )
    }

    fn note(&self, subject: Subject, (action, outcome): (&str, &str)) {
        self.audit
            .push(AuditRecord::new(subject, (action, outcome)));
    }

    /// Audits a refused request and hands back the original error, so its kind reaches the caller.
    fn refuse(&self, subject: Subject, err: AppError) -> AppError {
        self.note(subject, ("denied", "refused"));
        err
    }
}

/// Test-only surface: nothing in production reads the audit log.
#[cfg(test)]
impl CredentialBroker {
    /// Uses `key` instead of the process-wide one.
    pub fn with_fingerprint_key(mut self, key: FingerprintKey) -> Self {
        self.fingerprints = Some(key);
        self
    }

    pub fn audit(&self) -> Vec<AuditRecord> {
        self.audit.snapshot()
    }
}

#[cfg(test)]
mod tests;
