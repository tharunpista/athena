//! Execution leases: the only handle the runtime holds to credential material while one request
//! runs. The broker mints a lease after the policy decision; a lease expires, holds one concurrency
//! slot until it is dropped, and zeroes its key on drop. Nothing here implements Debug or Display.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::{AuditRecord, BrokerError};
use crate::auth::policy::Route;
use crate::auth::{AuthError, AuthType};
use crate::config::SecretString;

/// Seconds a lease may be used after it is minted. A lease held longer is refused at dispatch.
pub const LEASE_TTL_SECS: u64 = 300;

/// What a lease lets the runtime do with its credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseKind {
    /// Sends a key or bearer token in a request header.
    Header,
    /// Sends no credential: a keyless loopback endpoint.
    Unauthenticated,
    /// Runs through the vendor CLI, which holds its own login. No key exists in the lease.
    CliDelegation,
}

/// Append-only audit trail shared by the broker and every lease it has minted.
#[derive(Default)]
pub(crate) struct AuditLog(Mutex<Vec<AuditRecord>>);

impl AuditLog {
    pub(crate) fn push(&self, record: AuditRecord) {
        lock(&self.0).push(record);
    }

    #[cfg(test)]
    pub(crate) fn snapshot(&self) -> Vec<AuditRecord> {
        lock(&self.0).clone()
    }
}

#[derive(Default)]
struct Counts {
    total: usize,
    per_provider: BTreeMap<String, usize>,
}

/// In-flight counts. One mutex covers both caps, so a check and its increment cannot race.
#[derive(Default)]
pub(crate) struct Gauges(Mutex<Counts>);

impl Gauges {
    /// Takes one slot when neither the provider's cap nor the global cap is full.
    pub(crate) fn take(&self, provider: &str, per_provider: usize, total: usize) -> bool {
        let mut counts = lock(&self.0);
        let held = counts.per_provider.get(provider).copied().unwrap_or(0);
        if held >= per_provider || counts.total >= total {
            return false;
        }
        *counts.per_provider.entry(provider.to_owned()).or_insert(0) += 1;
        counts.total += 1;
        true
    }

    fn release(&self, provider: &str) {
        let mut counts = lock(&self.0);
        counts.total = counts.total.saturating_sub(1);
        if let Some(held) = counts.per_provider.get_mut(provider) {
            *held = held.saturating_sub(1);
            if *held == 0 {
                counts.per_provider.remove(provider);
            }
        }
    }
}

/// Holds one concurrency slot and records its release when dropped.
pub(crate) struct Slot {
    gauges: Arc<Gauges>,
    audit: Arc<AuditLog>,
    record: AuditRecord,
}

impl Slot {
    pub(crate) fn new(gauges: Arc<Gauges>, audit: Arc<AuditLog>, record: AuditRecord) -> Self {
        Self {
            gauges,
            audit,
            record,
        }
    }

    pub(crate) fn note(&self, action: &str, outcome: &str) {
        self.audit.push(self.record.event(action, outcome));
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.gauges.release(&self.record.provider);
        self.note("released", "ok");
    }
}

/// Bearer material for one request. Zeroed on drop; the key is never printed.
#[derive(ZeroizeOnDrop)]
pub struct Lease {
    #[zeroize(skip)]
    kind: LeaseKind,
    key: Option<Zeroizing<SecretString>>,
    #[zeroize(skip)]
    expires_at: u64,
    #[zeroize(skip)]
    slot: Slot,
}

impl Lease {
    /// Builds a lease from parts the broker has already decided and audited.
    pub(crate) fn assemble(
        kind: LeaseKind,
        key: Option<&SecretString>,
        expires_at: u64,
        slot: Slot,
    ) -> Self {
        Self {
            kind,
            key: key.map(|k| Zeroizing::new(SecretString::new(k.expose().to_owned()))),
            expires_at,
            slot,
        }
    }

    pub fn kind(&self) -> LeaseKind {
        self.kind
    }

    /// Refuses the lease once it has expired. Called right before each dispatch.
    pub fn ensure_live(&self, now: u64) -> Result<(), BrokerError> {
        if now < self.expires_at {
            return Ok(());
        }
        self.slot.note("expired", "refused: lease expired");
        Err(BrokerError::Expired)
    }

    /// The key for an HTTP header. A CLI delegation has no key, so asking for one is refused.
    pub fn http_key(&self) -> Result<Option<&SecretString>, AuthError> {
        if self.kind == LeaseKind::CliDelegation {
            return Err(AuthError::UnsupportedOperation);
        }
        Ok(self.key.as_deref())
    }

    /// Permission to run the vendor CLI. Only a CLI-delegation lease grants it.
    pub fn delegate(&self) -> Result<(), AuthError> {
        match self.kind {
            LeaseKind::CliDelegation => Ok(()),
            LeaseKind::Header | LeaseKind::Unauthenticated => Err(AuthError::UnsupportedOperation),
        }
    }
}

/// The lease shape a route may take, and the key it must carry. A subscription never carries a
/// key, and a key route never runs without one.
pub(crate) fn kind_for(
    route: Route,
    key: Option<&SecretString>,
) -> Result<LeaseKind, &'static str> {
    match (route, key) {
        (Route::Unauthenticated, None) => Ok(LeaseKind::Unauthenticated),
        (Route::Unauthenticated, Some(_)) => Err("refused: a key on an unauthenticated route"),
        (Route::Credential(AuthType::CliSubscription), None) => Ok(LeaseKind::CliDelegation),
        (Route::Credential(AuthType::CliSubscription), Some(_)) => {
            Err("refused: a subscription lease carries no key")
        }
        (Route::Credential(AuthType::LocalEndpoint), None) => Ok(LeaseKind::Unauthenticated),
        (Route::Credential(AuthType::LocalEndpoint), Some(_)) => Ok(LeaseKind::Header),
        (Route::Credential(AuthType::ApiKey | AuthType::OAuth2), Some(_)) => Ok(LeaseKind::Header),
        (Route::Credential(AuthType::ApiKey | AuthType::OAuth2), None) => {
            Err("refused: no key for this route")
        }
    }
}

/// Takes the mutex even after a panic elsewhere: the counts are plain integers, always consistent.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}
