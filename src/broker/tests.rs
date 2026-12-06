use super::*;
use crate::auth::policy::BoundEndpoint;
use crate::auth::AuthError;

const KEY: &str = "sk-test-0001-abcdef";
const PLANTED: &str = "sk-test-ZEROIZE-0001";
const ACME_BASE: &str = "https://api.acme.test/v1";

fn api_key(key: &str) -> Resolved {
    Resolved {
        route: Route::Credential(AuthType::ApiKey),
        key: Some(SecretString::new(key.into())),
        endpoint: None,
        account: None,
        fallback: Vec::new(),
    }
}

fn acquire_key(broker: &CredentialBroker, key: &str) -> Result<Lease, AppError> {
    broker.acquire("acme", ACME_BASE, "chat", || Ok(api_key(key)))
}

fn wipes_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}

#[test]
fn a_header_lease_carries_the_key_and_audits_the_mint() {
    let broker = CredentialBroker::new();
    let lease = acquire_key(&broker, KEY).unwrap();
    assert_eq!(lease.kind(), LeaseKind::Header);
    assert_eq!(lease.http_key().unwrap().unwrap().expose(), KEY);
    let last = broker.audit().pop().unwrap();
    assert_eq!(
        (last.action.as_str(), last.outcome.as_str()),
        ("minted", "ok")
    );
    assert_eq!(last.auth_type, "api_key");
}

#[test]
fn a_refused_decision_mints_nothing_and_is_audited() {
    let broker = CredentialBroker::with_limits(1, 1);
    let err = broker
        .acquire("acme", ACME_BASE, "chat", || {
            Err(AppError::Config("no credential".into()))
        })
        .err()
        .unwrap();
    assert!(matches!(err, AppError::Config(ref m) if m == "no credential"));
    assert_eq!(broker.audit().last().unwrap().action, "denied");
    // Nothing was taken: the single slot is still free.
    assert!(acquire_key(&broker, KEY).is_ok());
}

#[test]
fn a_revoked_or_expired_policy_refusal_is_audited_without_any_key() {
    let broker = CredentialBroker::new();
    for error in [AuthError::Revoked, AuthError::Expired] {
        let err = broker
            .acquire("acme", ACME_BASE, "chat", || Err(AppError::from(error)))
            .err()
            .unwrap();
        assert!(!err.to_string().contains("test-0001"));
    }
    let shown = format!("{:?}", broker.audit());
    assert_eq!(broker.audit().len(), 2);
    assert!(broker.audit().iter().all(|r| r.action == "denied"));
    assert!(!shown.contains("test-0001"));
}

#[test]
fn an_expired_lease_is_refused_before_dispatch() {
    let broker = CredentialBroker::new();
    let lease = acquire_key(&broker, KEY).unwrap();
    let now = now_unix();
    assert!(lease.ensure_live(now).is_ok());
    let later = now + LEASE_TTL_SECS + 1;
    assert_eq!(
        lease.ensure_live(later).err().unwrap(),
        BrokerError::Expired
    );
    assert_eq!(broker.audit().last().unwrap().action, "expired");
}

#[test]
fn a_local_lease_is_bound_to_the_endpoint_it_was_validated_for() {
    let base = "http://127.0.0.1:19101/v1";
    crate::provider::register_local_endpoint(base, false);
    let bound = |url: &str| Resolved {
        route: Route::Credential(AuthType::LocalEndpoint),
        key: Some(SecretString::new(KEY.into())),
        endpoint: Some(BoundEndpoint {
            base_url: url.into(),
            allow_non_loopback: false,
        }),
        account: None,
        fallback: Vec::new(),
    };
    let broker = CredentialBroker::new();
    let lease = broker
        .acquire("ollama", base, "chat", || Ok(bound(base)))
        .unwrap();
    assert_eq!(lease.kind(), LeaseKind::Header);

    let other = "http://127.0.0.1:19102/v1";
    let err = broker
        .acquire("ollama", other, "chat", || Ok(bound(base)))
        .err()
        .unwrap();
    assert!(!err.to_string().contains(KEY));
    assert_eq!(broker.audit().last().unwrap().action, "denied");
}

#[test]
fn a_keyless_loopback_lease_is_unauthenticated_and_carries_no_key() {
    let broker = CredentialBroker::new();
    let resolved = Resolved {
        route: Route::Unauthenticated,
        key: None,
        endpoint: None,
        account: None,
        fallback: Vec::new(),
    };
    let lease = broker
        .acquire("acme", ACME_BASE, "chat", || Ok(resolved))
        .unwrap();
    assert_eq!(lease.kind(), LeaseKind::Unauthenticated);
    assert!(lease.http_key().unwrap().is_none());
}

#[test]
fn a_cli_delegation_lease_refuses_raw_key_extraction_and_allows_delegation() {
    let broker = CredentialBroker::new();
    let lease = broker
        .mint(
            Route::Credential(AuthType::CliSubscription),
            None,
            "acme",
            None,
            "chat",
        )
        .unwrap();
    assert_eq!(lease.kind(), LeaseKind::CliDelegation);
    assert_eq!(
        lease.http_key().err().unwrap(),
        AuthError::UnsupportedOperation
    );
    assert!(lease.delegate().is_ok());
}

#[test]
fn a_subscription_with_a_key_and_a_key_route_without_one_are_refused() {
    let broker = CredentialBroker::new();
    let key = SecretString::new(KEY.into());
    let subscription = broker.mint(
        Route::Credential(AuthType::CliSubscription),
        Some(&key),
        "acme",
        None,
        "chat",
    );
    assert!(subscription.is_err());
    let no_key = broker.mint(
        Route::Credential(AuthType::ApiKey),
        None,
        "acme",
        None,
        "chat",
    );
    assert!(no_key.is_err());
    let header_lease = acquire_key(&broker, KEY).unwrap();
    assert_eq!(
        header_lease.delegate().err().unwrap(),
        AuthError::UnsupportedOperation
    );
    let denied = broker
        .audit()
        .iter()
        .filter(|r| r.action == "denied")
        .count();
    assert_eq!(denied, 2);
}

#[test]
fn the_per_provider_cap_refuses_then_frees_a_slot_on_drop() {
    let broker = CredentialBroker::with_limits(2, 16);
    let first = acquire_key(&broker, KEY).unwrap();
    let _second = acquire_key(&broker, KEY).unwrap();
    let err = acquire_key(&broker, KEY).err().unwrap();
    assert!(matches!(err, AppError::Runtime(ref m) if m.contains("too many")));
    drop(first);
    assert!(acquire_key(&broker, KEY).is_ok());
}

/// A panic while a lease is held must return its slot: unwinding drops the lease, and the cap
/// must then admit a new request. The panic carries no key.
#[test]
fn a_panic_while_holding_a_lease_releases_its_slot() {
    let broker = CredentialBroker::with_limits(1, 1);
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _held = acquire_key(&broker, KEY).unwrap();
        assert!(acquire_key(&broker, KEY).is_err(), "the cap of one holds");
        panic!("planted panic while leased");
    }));
    assert!(outcome.is_err());
    assert!(
        acquire_key(&broker, KEY).is_ok(),
        "the slot leaked on unwind"
    );
}

#[test]
fn the_global_cap_applies_across_providers() {
    let broker = CredentialBroker::with_limits(4, 2);
    let mint = |provider: &str| broker.mint(Route::Unauthenticated, None, provider, None, "chat");
    let _a = mint("alpha").unwrap();
    let _b = mint("beta").unwrap();
    assert!(mint("gamma").is_err());
}

#[test]
fn the_global_limit_holds_across_threads() {
    let broker = CredentialBroker::with_limits(8, 3);
    let granted = std::sync::atomic::AtomicUsize::new(0);
    let gate = std::sync::Barrier::new(8);
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                let held = acquire_key(&broker, KEY);
                gate.wait(); // every thread holds its result before any releases
                if held.is_ok() {
                    granted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            });
        }
    });
    assert_eq!(granted.into_inner(), 3);
}

#[test]
fn slots_release_under_load_and_the_audit_balances() {
    let broker = CredentialBroker::with_limits(4, 16);
    let granted = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..6 {
            s.spawn(|| {
                for _ in 0..100 {
                    if acquire_key(&broker, KEY).is_ok() {
                        granted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                }
            });
        }
    });
    let audit = broker.audit();
    let count = |action: &str| audit.iter().filter(|r| r.action == action).count();
    assert_eq!(count("minted"), granted.into_inner());
    assert_eq!(count("minted"), count("released"));
    // Every slot came back, so the full per-provider cap is free again.
    let leases: Vec<_> = (0..4).map(|_| acquire_key(&broker, KEY).unwrap()).collect();
    assert_eq!(leases.len(), 4);
}

#[test]
fn audit_and_debug_output_never_contain_the_key() {
    let broker = CredentialBroker::with_limits(1, 1);
    let _held = acquire_key(&broker, KEY).unwrap();
    let _ = acquire_key(&broker, KEY);
    let shown = format!("{:?}", broker.audit());
    assert!(!shown.contains("test-0001"));
    assert!(shown.contains("fp-"));
}

#[test]
fn the_audited_fingerprint_is_the_scanner_display() {
    let fp = FingerprintKey::from_material(&[7u8; 32]);
    let broker = CredentialBroker::new().with_fingerprint_key(fp.clone());
    let _lease = acquire_key(&broker, KEY).unwrap();
    let from_scanner = fp.display(KEY);
    assert_eq!(broker.audit()[0].cred_fingerprint, from_scanner);
    assert!(from_scanner.starts_with("fp-") && from_scanner.len() == 27);
    assert_eq!(scanner::scan_with(&fp, KEY)[0].fingerprint, from_scanner);
}

#[test]
fn unkeyed_fingerprints_are_named_as_such() {
    let fp = FingerprintKey::unkeyed();
    let broker = CredentialBroker::new().with_fingerprint_key(fp.clone());
    let _lease = acquire_key(&broker, KEY).unwrap();
    assert_eq!(broker.audit()[0].cred_fingerprint, "fp-unkeyed");
    assert_eq!(fp.display(KEY), "fp-unkeyed");
}

#[test]
fn errors_never_contain_the_key() {
    for err in [BrokerError::Expired, BrokerError::TooManyRequests] {
        assert!(!format!("{err} {err:?}").contains("test-0001"));
    }
}

#[test]
fn a_lease_wipes_its_key_on_drop_and_never_prints_it() {
    let broker = CredentialBroker::new();
    let lease = acquire_key(&broker, PLANTED).unwrap();
    wipes_on_drop(&lease);
    let key = lease.http_key().unwrap().unwrap();
    assert_eq!(key.expose(), PLANTED);
    let texts = [
        format!("{key:?}"),
        format!("{key}"),
        format!("{:?}", broker.audit()),
    ];
    for text in texts {
        assert!(!text.contains("ZEROIZE"), "{text}");
    }
}

#[test]
fn the_audit_record_carries_the_account_and_a_fingerprint_never_the_key() {
    let fp = FingerprintKey::from_material(&[7u8; 32]);
    let broker = CredentialBroker::new().with_fingerprint_key(fp);
    let account = AccountId::new("work").unwrap();
    let key = SecretString::new(KEY.into());
    let _lease = broker
        .mint(
            Route::Credential(AuthType::OAuth2),
            Some(&key),
            "acme",
            Some(&account),
            "chat",
        )
        .unwrap();
    let minted = broker.audit()[0].clone();
    assert_eq!(minted.account_id, "work");
    assert_eq!(minted.auth_type, "oauth2");
    assert_eq!(minted.purpose, "chat");
    assert!(minted.cred_fingerprint.starts_with("fp-") && minted.cred_fingerprint.len() == 27);
    assert!(!format!("{minted:?}").contains("test-0001"));
}
