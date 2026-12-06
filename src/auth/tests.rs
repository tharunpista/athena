use super::types::CredentialId;
use super::*;
use crate::scanner::FingerprintKey;

const PLANT: &str = "sk-test-PLANTED-0001";
fn pid(s: &str) -> AuthProviderId {
    AuthProviderId::new(s).unwrap()
}
#[test]
fn provider_id_accepts_canonical() {
    for ok in ["openai", "a", "my-prov_2", &"a".repeat(64)] {
        assert_eq!(pid(ok).as_str(), ok);
    }
}

#[test]
fn provider_id_is_trimmed_and_lowercased_before_validation() {
    assert_eq!(pid("MyLocal").as_str(), "mylocal");
    assert_eq!(pid(" Mix_Case-9 ").as_str(), "mix_case-9");
    assert_eq!(pid("OpenAI"), pid("openai"));
    for bad in ["My Local", "My/Local", "É", "   "] {
        assert!(AuthProviderId::new(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn provider_id_rejects_bad_input() {
    let long = "a".repeat(65);
    for bad in [
        "", "-lead", " -lead", "a/b", "a\\b", "a.b", "..", "a b", " ", "a\tb", "a\nb", "a\0b", "é",
        &long,
    ] {
        assert!(AuthProviderId::new(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn credential_ref_holds_only_identifiers() {
    let key = FingerprintKey::from_material(b"material");
    let r = CredentialRef::from_secret(
        pid("openai"),
        AccountId::default(),
        AuthType::ApiKey,
        Some(&key),
        PLANT,
    );
    assert!(r.display_fingerprint().starts_with("fp-"));
    assert_ne!(r.display_fingerprint(), "fp-unkeyed");
    let unkeyed = CredentialRef::from_secret(
        pid("openai"),
        AccountId::default(),
        AuthType::ApiKey,
        None,
        PLANT,
    );
    assert_eq!(unkeyed.display_fingerprint(), "fp-unkeyed");
    for text in [format!("{r:?}"), format!("{r}"), format!("{unkeyed:?}")] {
        assert!(!text.contains(PLANT));
        assert!(text.contains("openai") && text.contains("default"));
    }
    assert!(format!("{r}").contains(r.display_fingerprint()));
}

#[test]
fn errors_never_leak_input() {
    let errs = [
        AuthProviderId::new(&format!("{PLANT}/x")).unwrap_err(),
        AuthError::MissingCredential,
    ];
    for e in errs {
        for text in [format!("{e}"), format!("{e:?}")] {
            assert!(!text.contains(PLANT), "{text}");
            assert!(!text.contains("sk-"), "{text}");
        }
    }
    let e = AuthProviderId::new("").unwrap_err();
    assert!(e.to_string().contains("length 0"));
    let _: &dyn std::error::Error = &e;
}

#[test]
fn serialization_contains_no_secret() {
    let key = FingerprintKey::from_material(b"material");
    let r = CredentialRef::from_secret(
        pid("openai"),
        AccountId::default(),
        AuthType::ApiKey,
        Some(&key),
        PLANT,
    );
    for json in [
        serde_json::to_string(&r).unwrap(),
        serde_json::to_string(&AuthStatus::Unverified).unwrap(),
    ] {
        assert!(!json.contains(PLANT) && !json.contains("sk-"), "{json}");
    }
    let v: serde_json::Value = serde_json::to_value(&r).unwrap();
    assert_eq!(v["provider"], "openai");
    assert_eq!(v["auth_type"], "api_key");
    assert_eq!(
        serde_json::to_value(AuthStatus::Unverified).unwrap(),
        "unverified"
    );
}

#[test]
fn account_and_credential_ids_are_default_deterministic_and_distinct_per_provider() {
    let a = AccountId::default();
    assert_eq!(a.as_str(), "default");
    let id1 = CredentialId::derive(&pid("openai"), &a, AuthType::ApiKey);
    assert_eq!(
        id1,
        CredentialId::derive(&pid("openai"), &a, AuthType::ApiKey)
    );
    assert_ne!(
        id1,
        CredentialId::derive(&pid("groq"), &a, AuthType::ApiKey)
    );
    assert!(id1.to_string().starts_with("openai:api_key:"));
}

#[test]
fn account_id_is_validated_and_lowercased() {
    assert_eq!(AccountId::new(" Work.1 ").unwrap().as_str(), "work.1");
    assert_eq!(AccountId::new("default").unwrap(), AccountId::default());
    let long = "a".repeat(65);
    for bad in ["", "a/b", "a:b", "a b", "é", "a\0", &long] {
        assert!(AccountId::new(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn api_key_validation_rejects_bad_input_without_echoing_it() {
    assert!(validate_api_key("sk-test-PLANTED-0001").is_ok());
    for (bad, reason) in [
        ("", "empty"),
        ("sk bad", "whitespace"),
        ("sk\tbad", "control character"),
        ("sk-\u{7}x", "control character"),
        ("sk-\u{e9}", "disallowed character"),
        (&"k".repeat(5000), "too long"),
    ] {
        let err = validate_api_key(bad).unwrap_err();
        assert!(matches!(err, AuthError::InvalidApiKey { reason: r, .. } if r == reason));
        assert!(!err.to_string().contains("sk"), "{err}");
    }
}

#[test]
fn metadata_status_orders_revoked_before_expired() {
    let mut m = TokenMetadata {
        fingerprint: "fp-unkeyed".into(),
        created_at: 0,
        rotated_at: None,
        expires_at: Some(100),
        revoked: false,
    };
    assert_eq!(m.status(99), AuthStatus::Unverified);
    assert_eq!(m.status(100), AuthStatus::Expired);
    m.revoked = true;
    assert_eq!(m.status(99), AuthStatus::Revoked);
}
