use super::*;

const KEY: &str = "sk-test-0001-abcdef";

fn acme() -> AuthProviderId {
    AuthProviderId::new("acme").unwrap()
}

fn broker_with(limit: usize, expires_at: Option<u64>) -> (CredentialBroker, CredentialRef) {
    let mut broker = CredentialBroker::with_limit(limit);
    let cred = broker.add_for(&acme(), &SecretString::new(KEY.into()), expires_at);
    (broker, cred)
}

#[test]
fn authorization_succeeds_and_yields_the_key() {
    let (broker, _) = broker_with(2, None);
    let auth = broker.authorize_request("acme", "chat").unwrap();
    assert_eq!(auth.secret().expose(), KEY);
    assert_eq!(broker.audit().last().unwrap().outcome, "ok");
}

#[test]
fn unknown_provider_is_refused_and_optional_lookup_is_none() {
    let (broker, _) = broker_with(2, None);
    let err = broker.authorize_request("other", "chat").err().unwrap();
    assert_eq!(err, BrokerError::NoCredential("other".into()));
    assert!(broker
        .authorize_if_present("other", "chat")
        .unwrap()
        .is_none());
    assert!(broker
        .authorize_if_present("acme", "chat")
        .unwrap()
        .is_some());
}

#[test]
fn expired_credential_is_refused() {
    let (broker, _) = broker_with(2, Some(1));
    let err = broker.authorize_request("acme", "chat").err().unwrap();
    assert_eq!(err, BrokerError::Expired);
    assert_eq!(broker.audit().last().unwrap().outcome, "refused: expired");
}

#[test]
fn credential_valid_in_the_future_is_accepted() {
    let (broker, _) = broker_with(2, Some(u64::MAX));
    assert!(broker.authorize_request("acme", "chat").is_ok());
}

#[test]
fn concurrent_authorizations_are_bounded_by_the_limit() {
    let (broker, _) = broker_with(2, None);
    let first = broker.authorize_request("acme", "chat").unwrap();
    let _second = broker.authorize_request("acme", "chat").unwrap();
    let err = broker.authorize_request("acme", "chat").err().unwrap();
    assert_eq!(err, BrokerError::TooManyRequests);
    drop(first);
    assert!(broker.authorize_request("acme", "chat").is_ok());
}

#[test]
fn the_limit_holds_across_threads() {
    let (broker, _) = broker_with(3, None);
    let granted = std::sync::atomic::AtomicUsize::new(0);
    let gate = std::sync::Barrier::new(8);
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                let held = broker.authorize_request("acme", "chat");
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
fn audit_and_debug_output_never_contain_the_key() {
    let (broker, cred) = broker_with(1, None);
    let _held = broker.authorize_request("acme", "chat").unwrap();
    let _ = broker.authorize_request("acme", "chat");
    let shown = format!("{:?} {cred:?}", broker.audit());
    assert!(!shown.contains("test-0001"));
    assert!(shown.contains(cred.display_fingerprint()));
    assert!(cred.display_fingerprint().starts_with("fp-"));
    assert!(cred.to_string().contains("acme:api_key:"));
}

#[test]
fn errors_never_contain_the_key() {
    for err in [
        BrokerError::Expired,
        BrokerError::TooManyRequests,
        BrokerError::NoCredential("acme".into()),
    ] {
        assert!(!format!("{err} {err:?}").contains("test-0001"));
    }
}

// ---- session scope: one broker for every turn ----

fn turn(broker: &mut CredentialBroker, key: Option<&str>) {
    let key = key.map(|k| SecretString::new(k.into()));
    broker.sync("acme", key.as_ref());
}

#[test]
fn a_removed_key_is_not_used_on_the_next_turn() {
    let mut broker = CredentialBroker::new();
    turn(&mut broker, Some(KEY));
    assert!(broker.authorize_request("acme", "chat").is_ok());
    turn(&mut broker, None);
    assert!(broker
        .authorize_if_present("acme", "chat")
        .unwrap()
        .is_none());
    assert_eq!(
        broker.authorize_request("acme", "chat").err().unwrap(),
        BrokerError::NoCredential("acme".into())
    );
}

#[test]
fn the_concurrency_limit_holds_across_turns() {
    let mut broker = CredentialBroker::with_limit(1);
    turn(&mut broker, Some(KEY));
    let held = broker.authorize_request("acme", "chat").unwrap();
    turn(&mut broker, Some(KEY));
    assert_eq!(
        broker.authorize_request("acme", "chat").err().unwrap(),
        BrokerError::TooManyRequests
    );
    drop(held);
    assert!(broker.authorize_request("acme", "chat").is_ok());
}

#[test]
fn a_new_session_starts_clean() {
    let mut first = CredentialBroker::with_limit(1);
    turn(&mut first, Some(KEY));
    let _held = first.authorize_request("acme", "chat");
    let mut second = CredentialBroker::with_limit(1);
    turn(&mut second, Some(KEY));
    assert!(second.authorize_request("acme", "chat").is_ok());
    assert_eq!(second.audit().len(), 1);
}

#[test]
fn one_secret_and_key_give_the_same_display_fingerprint_in_auth_broker_and_scanner() {
    use crate::auth::{AccountId, AuthProviderId, AuthType};
    let fp = FingerprintKey::from_material(&[7u8; 32]);
    let secret = SecretString::new(KEY.into());
    let mut broker = CredentialBroker::new().with_fingerprint_key(fp.clone());
    let from_broker = broker
        .add_for(&acme(), &secret, None)
        .display_fingerprint()
        .to_owned();
    let id = AuthProviderId::new("acme").unwrap();
    let from_auth = crate::auth::CredentialRef::from_secret(
        id,
        AccountId::default(),
        AuthType::ApiKey,
        Some(&fp),
        KEY,
    );
    let from_scanner = fp.display(KEY);
    assert_eq!(from_broker, from_scanner);
    assert_eq!(from_auth.display_fingerprint(), from_scanner);
    assert!(from_scanner.starts_with("fp-") && from_scanner.len() == 27);
    assert_eq!(scanner::scan_with(&fp, KEY)[0].fingerprint, from_scanner);
}

#[test]
fn unkeyed_fingerprints_agree_too() {
    let fp = FingerprintKey::unkeyed();
    let mut broker = CredentialBroker::new().with_fingerprint_key(fp.clone());
    let cred = broker.add_for(&acme(), &SecretString::new(KEY.into()), None);
    assert_eq!(cred.display_fingerprint(), "fp-unkeyed");
    assert_eq!(fp.display(KEY), "fp-unkeyed");
}

#[test]
fn provider_ids_are_normalised_on_every_broker_entry_point() {
    use crate::auth::AuthProviderId;
    let mut broker = CredentialBroker::new();
    let id = AuthProviderId::new("MyLocal").unwrap();
    broker.add_for(&id, &SecretString::new(KEY.into()), None);
    assert!(broker.authorize_request("mylocal", "chat").is_ok());
    assert!(broker.authorize_request("MyLocal", "chat").is_ok());
    assert_eq!(
        broker.authorize_for(&id, "chat").unwrap().secret().expose(),
        KEY
    );
    assert!(broker.credential_ref(" MYLOCAL ").is_some());
}

const PLANTED: &str = "sk-test-ZEROIZE-0001";

fn wipes_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}

// Approach: compile-time ZeroizeOnDrop bound on the request and its key, plus redaction checks.
#[test]
fn authorized_request_wipes_on_drop_and_never_prints_the_key() {
    let mut broker = CredentialBroker::new();
    let cred = broker.add_for(&acme(), &SecretString::new(PLANTED.into()), None);
    let auth = broker.authorize_request("acme", "chat").unwrap();
    wipes_on_drop(&auth);
    wipes_on_drop(auth.secret());
    assert_eq!(auth.secret().expose(), PLANTED);
    let texts = [
        format!("{:?}", auth.secret()),
        format!("{}", auth.secret()),
        format!("{cred}"),
        format!("{cred:?}"),
        serde_json::to_string(&cred).unwrap(),
        format!("{:?}", broker.audit()),
    ];
    for text in texts {
        assert!(!text.contains("ZEROIZE"), "{text}");
    }
}
