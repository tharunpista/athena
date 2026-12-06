use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use zeroize::Zeroizing;

use super::*;
use crate::auth::{AccountId, AuthError, AuthProviderId, AuthStatus, AuthType, CredentialRef};
use crate::broker::CredentialBroker;
use crate::scanner::FingerprintKey;
use crate::vault::{KekStore, MemoryKekStore};

static COUNTER: AtomicU32 = AtomicU32::new(0);

struct Tmp(PathBuf);

impl Tmp {
    /// A unique path that does not exist yet.
    fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        Self(std::env::temp_dir().join(format!("athena-cred-{}-{n}", std::process::id())))
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn paths(home: &Path) -> AppPaths {
    let home = home.to_str().unwrap().to_owned();
    AppPaths::from_lookup(
        &move |k| (k == "ATHENA_HOME").then(|| home.clone()),
        Path::new("."),
    )
    .unwrap()
}

fn env_of(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
    move |k| {
        pairs
            .iter()
            .find(|(name, _)| *name == k)
            .map(|(_, v)| (*v).to_owned())
    }
}

fn key(s: &str) -> SecretString {
    SecretString::new(s.to_owned())
}

#[test]
fn provider_names_are_normalized_into_env_var_names() {
    assert_eq!(env_var_name("my-prov.x"), "MY_PROV_X_API_KEY");
    assert_eq!(env_var_name("openai"), "OPENAI_API_KEY");
    assert_eq!(env_var_name("\u{e9}1"), "_1_API_KEY");
}

#[test]
fn generic_key_is_ignored_by_lookup_and_only_used_by_lookup_for_exec() {
    let tmp = Tmp::new();
    let p = paths(&tmp.0);
    save_credential(&p, "openai", &key("stored-key")).unwrap();
    let generic = env_of(&[("ATHENA_API_KEY", "sk-test-PLANTED-0001")]);
    let (src, k) = lookup("openai", &generic, &p).unwrap().unwrap();
    assert_eq!((src, k.expose()), (AuthSource::Stored, "stored-key"));
    assert!(lookup("groq", &generic, &p).unwrap().is_none());
    let (src, k) = lookup_for_exec("groq", &generic, &p).unwrap().unwrap();
    assert_eq!(src, AuthSource::Env("ATHENA_API_KEY".into()));
    assert_eq!(k.expose(), "sk-test-PLANTED-0001");
}

#[test]
fn per_provider_vars_resolve_athena_prefixed_before_plain_before_stored() {
    let tmp = Tmp::new();
    let p = paths(&tmp.0);
    save_credential(&p, "my-llm", &key("stored-key")).unwrap();
    let both = env_of(&[
        ("ATHENA_MY_LLM_API_KEY", "athena-specific"),
        ("MY_LLM_API_KEY", "plain"),
    ]);
    let (src, k) = lookup("my-llm", &both, &p).unwrap().unwrap();
    assert_eq!(src, AuthSource::Env("ATHENA_MY_LLM_API_KEY".into()));
    assert_eq!(k.expose(), "athena-specific");
    // Another provider never sees them.
    assert!(lookup("other", &both, &p).unwrap().is_none());
}

#[test]
fn athena_api_key_beats_provider_var_beats_stored_beats_none() {
    let tmp = Tmp::new();
    let p = paths(&tmp.0);
    save_credential(&p, "openai", &key("stored-key")).unwrap();

    let all = env_of(&[
        ("ATHENA_API_KEY", "generic"),
        ("OPENAI_API_KEY", "specific"),
    ]);
    let (src, k) = lookup_for_exec("openai", &all, &p).unwrap().unwrap();
    assert_eq!(src, AuthSource::Env("ATHENA_API_KEY".into()));
    assert_eq!(k.expose(), "generic");

    let specific = env_of(&[("OPENAI_API_KEY", "specific")]);
    let (src, k) = lookup("openai", &specific, &p).unwrap().unwrap();
    assert_eq!(src, AuthSource::Env("OPENAI_API_KEY".into()));
    assert_eq!(k.expose(), "specific");

    let none = env_of(&[("OPENAI_API_KEY", "")]);
    let (src, k) = lookup("openai", &none, &p).unwrap().unwrap();
    assert_eq!(src, AuthSource::Stored);
    assert_eq!(k.expose(), "stored-key");

    assert!(lookup("groq", &none, &p).unwrap().is_none());
}

#[test]
fn missing_file_is_empty_and_creates_nothing() {
    let tmp = Tmp::new();
    let p = paths(&tmp.0);
    assert!(load_credentials(&p).unwrap().is_empty());
    assert!(lookup("openai", &env_of(&[]), &p).unwrap().is_none());
    assert!(!tmp.0.exists());
}

#[test]
fn save_creates_home_and_leaves_no_temp_file() {
    let tmp = Tmp::new();
    let p = paths(&tmp.0);
    save_credential(&p, "a", &key("k1")).unwrap();
    save_credential(&p, "b", &key("k2")).unwrap();
    save_credential(&p, "a", &key("k3")).unwrap();
    // read_dir order is filesystem-defined (Linux differs from Windows), so sort before comparing.
    let mut names: Vec<_> = fs::read_dir(&tmp.0)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    names.sort();
    assert_eq!(names, ["credentials.lock", "credentials.vault"]);
    let map = load_credentials(&p).unwrap();
    assert_eq!(map["a"].as_str(), "k3");
    assert_eq!(map["b"].as_str(), "k2");
}

#[test]
fn remove_deletes_only_that_provider_and_reports_absence() {
    let tmp = Tmp::new();
    let p = paths(&tmp.0);
    assert!(!remove_credential(&p, "a").unwrap());
    assert!(!tmp.0.exists(), "removing an absent key must not write");
    save_credential(&p, "a", &key("k1")).unwrap();
    save_credential(&p, "b", &key("k2")).unwrap();
    assert!(remove_credential(&p, "a").unwrap());
    assert!(!remove_credential(&p, "a").unwrap());
    let map = load_credentials(&p).unwrap();
    assert_eq!(map.keys().collect::<Vec<_>>(), ["b"]);
    assert_eq!(fs::read_dir(&tmp.0).unwrap().count(), 2);
}

#[test]
fn corrupt_file_errors_without_echoing_contents() {
    let tmp = Tmp::new();
    fs::create_dir_all(&tmp.0).unwrap();
    fs::write(tmp.0.join("credentials.json"), "TOPSECRET {{{").unwrap();
    let err = load_credentials(&paths(&tmp.0)).unwrap_err();
    assert!(matches!(err, AppError::Config(_)));
    assert!(!err.to_string().contains("TOPSECRET"));
}

#[test]
fn a_utf8_bom_in_credentials_json_is_tolerated() {
    let tmp = Tmp::new();
    fs::create_dir_all(&tmp.0).unwrap();
    fs::write(tmp.0.join(FILE_NAME), "\u{feff}{\"groq\":\"k\"}").unwrap();
    let map = load_credentials(&paths(&tmp.0)).unwrap();
    assert_eq!(map.get("groq").map(|k| k.as_str()), Some("k"));
}

#[test]
fn empty_environment_variables_fall_through_to_the_stored_key() {
    let tmp = Tmp::new();
    let p = paths(&tmp.0);
    save_credential(&p, "groq", &SecretString::new("sk-stored".into())).unwrap();
    let env = env_of(&[("ATHENA_API_KEY", ""), ("GROQ_API_KEY", "")]);
    let (source, key) = lookup("groq", &env, &p).unwrap().unwrap();
    assert_eq!(source, AuthSource::Stored);
    assert_eq!(key.expose(), "sk-stored");
}

/// Every file under `home`, concatenated, so a test can assert no key is on disk in clear.
fn disk(home: &Path) -> String {
    fs::read_dir(home)
        .unwrap()
        .map(|e| String::from_utf8_lossy(&fs::read(e.unwrap().path()).unwrap()).into_owned())
        .collect()
}

fn files(home: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(home)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn seed_plain(home: &Path, text: &str) {
    fs::create_dir_all(home).unwrap();
    fs::write(home.join("credentials.json"), text).unwrap();
}

#[test]
fn saved_keys_are_never_on_disk_in_clear() {
    let tmp = Tmp::new();
    let p = paths(&tmp.0);
    save_credential(&p, "a", &key("sk-test-0001")).unwrap();
    assert!(!disk(&tmp.0).contains("sk-test"));
}

#[test]
fn save_load_and_delete_touch_only_the_named_entry() {
    let tmp = Tmp::new();
    let p = paths(&tmp.0);
    save_credential(&p, "a", &key("sk-test-0001")).unwrap();
    save_credential(&p, "b", &key("sk-test-0002")).unwrap();
    let a = load_credential(&p, "a").unwrap().unwrap();
    assert_eq!(a.expose(), "sk-test-0001");
    assert!(remove_credential(&p, "a").unwrap());
    assert!(load_credential(&p, "a").unwrap().is_none());
    let b = load_credential(&p, "b").unwrap().unwrap();
    assert_eq!(b.expose(), "sk-test-0002");
}

#[test]
fn plaintext_file_is_migrated_into_the_vault_and_removed() {
    let tmp = Tmp::new();
    let p = paths(&tmp.0);
    seed_plain(&tmp.0, r#"{"a":"sk-test-0001","b":"sk-test-0002"}"#);
    let map = load_credentials(&p).unwrap();
    assert_eq!(map["a"].as_str(), "sk-test-0001");
    assert_eq!(map["b"].as_str(), "sk-test-0002");
    assert_eq!(files(&tmp.0), ["credentials.lock", "credentials.vault"]);
    assert!(!disk(&tmp.0).contains("sk-test"));
}

#[test]
fn a_leftover_plaintext_file_is_merged_over_the_existing_vault() {
    let tmp = Tmp::new();
    let p = paths(&tmp.0);
    save_credential(&p, "a", &key("sk-test-0001")).unwrap();
    save_credential(&p, "b", &key("sk-test-0002")).unwrap();
    seed_plain(&tmp.0, r#"{"a":"sk-test-0003"}"#);
    save_credential(&p, "c", &key("sk-test-0004")).unwrap();
    let map = load_credentials(&p).unwrap();
    assert_eq!(
        map.values().map(|k| k.as_str()).collect::<Vec<_>>(),
        ["sk-test-0003", "sk-test-0002", "sk-test-0004"]
    );
    assert_eq!(files(&tmp.0), ["credentials.lock", "credentials.vault"]);
}

#[test]
fn the_plaintext_is_zeroed_on_disk_before_it_is_removed() {
    let tmp = Tmp::new();
    seed_plain(&tmp.0, r#"{"a":"sk-test-0001"}"#);
    let path = tmp.0.join(FILE_NAME);
    let len = fs::metadata(&path).unwrap().len();
    let mut seen = Vec::new();
    wipe_then(&path, |p| {
        seen = fs::read(p).unwrap();
        fs::remove_file(p)
    })
    .unwrap();
    assert_eq!(seen, vec![0u8; len as usize]);
    assert!(!path.exists());
}

#[test]
fn a_failed_migrate_leaves_the_plaintext_in_place_and_not_zeroed() {
    let tmp = Tmp::new();
    let p = paths(&tmp.0);
    let text = r#"{"a":"sk-test-0001"}"#;
    seed_plain(&tmp.0, text);
    fs::write(tmp.0.join("credentials.vault"), b"not a vault").unwrap();
    assert!(load_credentials(&p).is_err());
    assert_eq!(fs::read_to_string(tmp.0.join(FILE_NAME)).unwrap(), text);
    fs::write(tmp.0.join(FILE_NAME), "{not json").unwrap();
    assert!(load_credentials(&p).is_err());
    assert_eq!(fs::read(tmp.0.join(FILE_NAME)).unwrap(), b"{not json");
}

struct Unavailable;

impl KekStore for Unavailable {
    fn get(&self) -> Result<Option<Zeroizing<String>>, VaultError> {
        Err(VaultError::Keyring)
    }
    fn set(&self, _: &str) -> Result<(), VaultError> {
        Err(VaultError::Keyring)
    }
}

/// Hands out a different KEK once the vault has been sealed, so verification must fail.
#[derive(Default)]
struct Forgetful(AtomicU32);

impl KekStore for Forgetful {
    fn get(&self) -> Result<Option<Zeroizing<String>>, VaultError> {
        let c = if self.0.fetch_add(1, Ordering::SeqCst) == 0 {
            'A'
        } else {
            'B'
        };
        Ok(Some(Zeroizing::new(format!(
            "{}=",
            c.to_string().repeat(42) + "A"
        ))))
    }
    fn set(&self, _: &str) -> Result<(), VaultError> {
        Ok(())
    }
}

#[test]
fn a_failed_migration_keeps_the_plaintext_file_and_echoes_no_key() {
    let text = r#"{"a":"sk-test-0001"}"#;
    let forgetful = Forgetful::default();
    let cases: [(&dyn KekStore, VaultError); 2] = [
        (&Unavailable, VaultError::Keyring),
        (&forgetful, VaultError::WrongKey),
    ];
    for (store, expected) in cases {
        let tmp = Tmp::new();
        seed_plain(&tmp.0, text);
        let err = load_from(&tmp.0, KekSource::Keyring(store)).unwrap_err();
        assert_eq!(err, expected);
        assert!(!format!("{err} {err:?}").contains("sk-test"));
        assert_eq!(files(&tmp.0), ["credentials.json", "credentials.lock"]);
        assert_eq!(disk(&tmp.0), text);
    }
}

#[test]
fn a_corrupt_vault_is_never_overwritten() {
    let tmp = Tmp::new();
    let p = paths(&tmp.0);
    fs::create_dir_all(&tmp.0).unwrap();
    fs::write(tmp.0.join("credentials.vault"), "junk").unwrap();
    let err = save_credential(&p, "a", &key("sk-test-0001")).unwrap_err();
    assert!(!err.to_string().contains("sk-test"));
    assert!(remove_credential(&p, "a").is_err());
    assert_eq!(disk(&tmp.0), "junk");
    assert_eq!(files(&tmp.0), ["credentials.lock", "credentials.vault"]);
}

#[test]
fn a_passphrase_vault_round_trips_and_rejects_a_wrong_passphrase() {
    let tmp = Tmp::new();
    let (right, wrong) = (key("pass-test-0001"), key("pass-test-wrong"));
    let k = KekSource::Passphrase(&right);
    save_to(&tmp.0, k, "a", &key("sk-test-0001")).unwrap();
    assert_eq!(load_from(&tmp.0, k).unwrap()["a"].as_str(), "sk-test-0001");
    let err = load_from(&tmp.0, KekSource::Passphrase(&wrong)).unwrap_err();
    assert_eq!(err, VaultError::WrongKey);
    assert!(!disk(&tmp.0).contains("test-"));
}

#[test]
fn concurrent_writers_lose_no_update() {
    let tmp = Tmp::new();
    let store = MemoryKekStore::default();
    store.set(&format!("{}=", "A".repeat(43))).unwrap();
    std::thread::scope(|scope| {
        for name in ["left", "right"] {
            let (home, store) = (&tmp.0, &store);
            scope.spawn(move || {
                for i in 0..20 {
                    let id = format!("{name}{i}");
                    let secret = key("sk-test-0001");
                    save_to(home, KekSource::Keyring(store), &id, &secret).unwrap();
                }
            });
        }
    });
    let map = load_from(&tmp.0, KekSource::Keyring(&store)).unwrap();
    assert_eq!(map.len(), 40);
    assert_eq!(files(&tmp.0), ["credentials.lock", "credentials.vault"]);
}

#[test]
fn rotating_the_vault_key_keeps_credentials_changes_the_file_and_works_for_both_kek_kinds() {
    let tmp = Tmp::new();
    let store = MemoryKekStore::default();
    let pass = SecretString::new("pass-test-0001".to_owned());
    for kek in [KekSource::Keyring(&store), KekSource::Passphrase(&pass)] {
        let home = tmp.0.join(if matches!(kek, KekSource::Keyring(_)) {
            "k"
        } else {
            "p"
        });
        save_to(&home, kek, "groq", &key("sk-rot-1")).unwrap();
        let before = fs::read(home.join("credentials.vault")).unwrap();
        assert!(rotate_vault_key_with(&home, kek).unwrap());
        let after = fs::read(home.join("credentials.vault")).unwrap();
        assert_ne!(before, after);
        assert_eq!(load_from(&home, kek).unwrap()["groq"].as_str(), "sk-rot-1");
        // The old DEK is gone: the old wrapped DEK on the new payload cannot open.
        let mut mixed: serde_json::Value = serde_json::from_slice(&after).unwrap();
        let old: serde_json::Value = serde_json::from_slice(&before).unwrap();
        mixed["wrapped_dek"] = old["wrapped_dek"].clone();
        let mixed = Envelope::parse(&serde_json::to_vec(&mixed).unwrap()).unwrap();
        assert!(vault::open(&mixed, kek).is_err());
        assert!(!fs::read_dir(&home).unwrap().any(|e| e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".tmp")));
    }
    assert!(!rotate_vault_key_with(&tmp.0.join("none"), KekSource::Keyring(&store)).unwrap());
}

#[test]
fn a_string_saved_credential_is_found_by_the_typed_api_and_matches_the_broker_ref() {
    let tmp = Tmp::new();
    let p = paths(&tmp.0);
    let secret = "sk-test-PLANTED-0001";
    save_credential(&p, "OpenAI", &key(secret)).unwrap();
    let id = AuthProviderId::new("openai").unwrap();
    let fp = FingerprintKey::from_material(b"test-material-0001-test-material");
    let found = load_credential_for(&p, &id).unwrap().unwrap();
    assert_eq!(found.expose(), secret);
    let typed = CredentialRef::from_secret(
        id.clone(),
        AccountId::default(),
        AuthType::ApiKey,
        Some(&fp),
        found.expose(),
    );
    let broker = CredentialBroker::new().with_fingerprint_key(fp.clone());
    let _lease = broker
        .mint(
            crate::auth::policy::Route::Credential(AuthType::ApiKey),
            Some(&found),
            "openai",
            None,
            "chat",
        )
        .unwrap();
    assert_eq!(
        broker.audit()[0].cred_fingerprint,
        typed.display_fingerprint()
    );
    assert_ne!(typed.display_fingerprint(), "fp-unkeyed");
    assert_eq!(typed.display_fingerprint(), fp.display(secret));
    assert!(!format!("{typed} {typed:?}").contains(secret));
}

#[test]
fn the_string_api_rejects_invalid_provider_ids_without_echoing_them() {
    let tmp = Tmp::new();
    let p = paths(&tmp.0);
    for bad in ["", "-x", "a b", "a/b", "../x", "caf\u{e9}", &"a".repeat(65)] {
        let err = save_credential(&p, bad, &key("sk-test-PLANTED-0001")).unwrap_err();
        assert!(matches!(err, AppError::Usage(_)), "{bad:?}");
        assert!(err.to_string().starts_with("invalid provider id"));
        assert!(remove_credential(&p, bad).is_err());
        assert!(load_credential(&p, bad).is_err());
        assert!(lookup(bad, &env_of(&[]), &p).is_err());
    }
    assert!(!tmp.0.exists(), "a rejected id must create nothing");
}

#[test]
fn status_is_unverified_for_a_found_key_and_missing_otherwise() {
    let found = Some((AuthSource::Stored, key("sk-test-PLANTED-0001")));
    assert_eq!(auth_status(found.as_ref()), Ok(AuthStatus::Unverified));
    assert_eq!(auth_status(None), Err(AuthError::MissingCredential));
}

#[test]
fn auth_errors_convert_to_the_matching_app_errors() {
    let bad = AuthProviderId::new("a b").unwrap_err();
    assert!(
        matches!(AppError::from(bad), AppError::Usage(m) if m.starts_with("invalid provider id"))
    );
    assert!(matches!(
        AppError::from(AuthError::MissingCredential),
        AppError::Runtime(_)
    ));
}

#[test]
fn the_missing_credential_text_is_the_existing_wording() {
    let err = missing_credential("acme");
    assert!(matches!(&err, AppError::Config(m)
        if m == "no credential for provider `acme`: run `athena auth login acme`"));
}

mod accounts {
    use super::*;
    use crate::credentials::accounts::{resolve_selected, EXPIRY_TOO_FAR, MAX_EXPIRY_AHEAD_SECS};

    const NOW: u64 = 1_000;
    const K1: &str = "sk-test-PLANTED-0001";
    const K2: &str = "sk-test-PLANTED-0002";
    const K3: &str = "sk-test-PLANTED-0003";

    fn fp() -> FingerprintKey {
        FingerprintKey::from_material(b"account-tests")
    }

    fn pid() -> AuthProviderId {
        AuthProviderId::new("openai").unwrap()
    }

    fn acct(name: &str) -> AccountId {
        AccountId::new(name).unwrap()
    }

    fn register(p: &AppPaths, name: &str, k: &str) -> Result<crate::auth::TokenMetadata, AppError> {
        register_account(p, &fp(), &pid(), &acct(name), &key(k), None, NOW)
    }

    fn resolved(p: &AppPaths) -> Result<Option<SecretString>, AppError> {
        load_credential_for(p, &pid())
    }

    #[test]
    fn register_list_select_delete_per_provider() {
        let tmp = Tmp::new();
        let p = paths(&tmp.0);
        register(&p, "default", K1).unwrap();
        register(&p, "work", K2).unwrap();
        let other = AuthProviderId::new("groq").unwrap();
        register_account(&p, &fp(), &other, &acct("work"), &key(K3), None, NOW).unwrap();

        let list = list_accounts(&p, &fp(), &pid(), NOW).unwrap();
        let names: Vec<_> = list.iter().map(|s| s.cred_ref.to_string()).collect();
        assert_eq!(list.len(), 2, "{names:?}");
        assert!(list[0].selected && !list[1].selected);
        assert_eq!(list_accounts(&p, &fp(), &other, NOW).unwrap().len(), 1);
        assert!(list
            .iter()
            .all(|s| s.metadata.fingerprint.starts_with("fp-")));

        assert_eq!(resolved(&p).unwrap().unwrap().expose(), K1);
        select_account(&p, &pid(), &acct("work")).unwrap();
        assert_eq!(resolved(&p).unwrap().unwrap().expose(), K2);
        // Default-only callers see the legacy view, unchanged.
        assert_eq!(load_credentials(&p).unwrap().len(), 1);

        delete_account(&p, &pid(), &acct("work")).unwrap();
        assert_eq!(resolved(&p).unwrap().unwrap().expose(), K1);
        assert_eq!(list_accounts(&p, &fp(), &pid(), NOW).unwrap().len(), 1);
        assert!(delete_account(&p, &pid(), &acct("work")).is_err());
        assert!(select_account(&p, &pid(), &acct("work")).is_err());
    }

    #[test]
    fn a_legacy_default_key_is_listed_and_a_second_account_coexists() {
        let tmp = Tmp::new();
        let p = paths(&tmp.0);
        save_credential(&p, "openai", &key(K1)).unwrap();
        register(&p, "work", K2).unwrap();
        let list = list_accounts(&p, &fp(), &pid(), NOW).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].metadata.created_at, 0);
        assert!(!remove_credential(&p, "groq").unwrap());
        assert!(remove_credential(&p, "openai").unwrap());
        assert_eq!(list_accounts(&p, &fp(), &pid(), NOW).unwrap().len(), 1);
    }

    #[test]
    fn duplicates_report_the_existing_account_and_fingerprint_not_the_key() {
        let tmp = Tmp::new();
        let p = paths(&tmp.0);
        register(&p, "work", K1).unwrap();
        let err = register(&p, "other", K1).unwrap_err().to_string();
        let expected = fp().display(K1);
        assert!(err.contains(&expected) && err.contains("work"), "{err}");
        assert!(!err.contains(K1), "{err}");
        assert_eq!(expected.len(), 27);
        // The same key under another provider is not a duplicate.
        let other = AuthProviderId::new("groq").unwrap();
        register_account(&p, &fp(), &other, &acct("work"), &key(K1), None, NOW).unwrap();
        let again = register(&p, "work", K2).unwrap_err().to_string();
        assert!(
            again.contains("already exists") && !again.contains(K2),
            "{again}"
        );
    }

    #[test]
    fn rotation_replaces_the_secret_and_survives_reload() {
        let tmp = Tmp::new();
        let p = paths(&tmp.0);
        let first = register(&p, "default", K1).unwrap();
        revoke_credential(&p, &fp(), &pid(), &acct("default")).unwrap();
        let meta =
            rotate_api_key(&p, &fp(), &pid(), &acct("default"), &key(K2), None, 2_000).unwrap();
        assert_eq!(meta.rotated_at, Some(2_000));
        assert_eq!(meta.created_at, first.created_at);
        assert_eq!(meta.fingerprint, fp().display(K2));
        assert_ne!(meta.fingerprint, first.fingerprint);
        assert!(!meta.revoked);
        // A fresh read of the file: old key gone, new key active.
        assert_eq!(resolved(&p).unwrap().unwrap().expose(), K2);
        assert!(!disk(&tmp.0).contains(K1) && !disk(&tmp.0).contains(K2));
        let dup = rotate_api_key(&p, &fp(), &pid(), &acct("default"), &key(K2), None, 3_000);
        assert!(dup.unwrap_err().to_string().contains(&fp().display(K2)));
        let missing = rotate_api_key(&p, &fp(), &pid(), &acct("nope"), &key(K3), None, 3_000);
        assert!(missing.is_err());
        assert_eq!(files(&tmp.0), ["credentials.lock", "credentials.vault"]);
    }

    #[test]
    fn a_failed_change_leaves_the_vault_bytes_untouched() {
        let tmp = Tmp::new();
        let p = paths(&tmp.0);
        register(&p, "work", K1).unwrap();
        let before = fs::read(tmp.0.join("credentials.vault")).unwrap();
        assert!(register(&p, "work", K2).is_err());
        assert!(register(&p, "x", "bad key").is_err());
        assert!(rotate_api_key(&p, &fp(), &pid(), &acct("x"), &key(K2), None, NOW).is_err());
        assert_eq!(fs::read(tmp.0.join("credentials.vault")).unwrap(), before);
        // A stray temp file from an interrupted write does not disturb loading.
        fs::write(tmp.0.join("credentials.vault.00ff.tmp"), b"garbage").unwrap();
        assert_eq!(list_accounts(&p, &fp(), &pid(), NOW).unwrap().len(), 1);
    }

    #[test]
    fn revocation_persists_until_rotation_login_or_delete() {
        let tmp = Tmp::new();
        let p = paths(&tmp.0);
        register(&p, "default", K1).unwrap();
        revoke_credential(&p, &fp(), &pid(), &acct("default")).unwrap();
        // Each call re-reads the vault from disk, as a restarted process would.
        let err = resolved(&p).unwrap_err().to_string();
        assert!(err.contains("revoked") && !err.contains(K1), "{err}");
        let list = list_accounts(&p, &fp(), &pid(), NOW).unwrap();
        assert_eq!(list[0].status, AuthStatus::Revoked);
        // A legacy login replaces the key and clears the revocation.
        save_credential(&p, "openai", &key(K2)).unwrap();
        assert_eq!(resolved(&p).unwrap().unwrap().expose(), K2);
        revoke_credential(&p, &fp(), &pid(), &acct("default")).unwrap();
        delete_account(&p, &pid(), &acct("default")).unwrap();
        assert!(resolved(&p).unwrap().is_none());
        assert!(revoke_credential(&p, &fp(), &pid(), &acct("default")).is_err());
    }

    #[test]
    fn a_legacy_key_can_be_revoked() {
        let tmp = Tmp::new();
        let p = paths(&tmp.0);
        save_credential(&p, "openai", &key(K1)).unwrap();
        revoke_credential(&p, &fp(), &pid(), &acct("default")).unwrap();
        assert!(resolved(&p).is_err());
    }

    #[test]
    fn expiry_in_the_past_is_refused_and_in_the_future_accepted() {
        let tmp = Tmp::new();
        let p = paths(&tmp.0);
        let r = |name: &str, k: &str, at| {
            register_account(&p, &fp(), &pid(), &acct(name), &key(k), Some(at), NOW)
        };
        assert!(r("past", K1, NOW - 1)
            .unwrap_err()
            .to_string()
            .contains("expired"));
        assert!(r("edge", K1, NOW).is_err());
        assert_eq!(r("future", K1, NOW + 1).unwrap().expires_at, Some(NOW + 1));
        assert!(update_expiry(&p, &fp(), &pid(), &acct("future"), Some(NOW), NOW).is_err());
        update_expiry(&p, &fp(), &pid(), &acct("future"), Some(NOW + 5), NOW).unwrap();
        let at = |now| list_accounts(&p, &fp(), &pid(), now).unwrap()[0].status;
        assert_eq!(at(NOW), AuthStatus::Unverified);
        assert_eq!(at(NOW + 5), AuthStatus::Expired);
        // Resolution refuses it once expired (the map is read with the real clock here).
        let map = load_all(&p).unwrap();
        select_account(&p, &pid(), &acct("future")).unwrap();
        let map2 = load_all(&p).unwrap();
        assert!(resolve_selected(&map2, &pid(), NOW + 5).is_err());
        assert!(resolve_selected(&map2, &pid(), NOW).unwrap().is_some());
        assert!(resolve_selected(&map, &pid(), NOW).unwrap().is_none());
        update_expiry(&p, &fp(), &pid(), &acct("future"), None, NOW).unwrap();
        assert_eq!(at(u64::MAX), AuthStatus::Unverified);
    }

    #[test]
    fn adversarial_keys_never_leak_and_a_corrupt_vault_never_panics() {
        let tmp = Tmp::new();
        let p = paths(&tmp.0);
        for bad in [
            "",
            "a b",
            "a\nb",
            "a\0b",
            "k\u{1b}[0m",
            "é-key",
            "tab\there",
        ] {
            let err = register(&p, "work", bad).unwrap_err().to_string();
            assert!(!err.contains(bad) || bad.is_empty(), "{err:?}");
        }
        assert!(!tmp.0.exists());
        let bad_account = AccountId::new(&format!("{K1}/x")).unwrap_err().to_string();
        assert!(!bad_account.contains("sk-"), "{bad_account}");
        register(&p, "work", K1).unwrap();
        fs::write(
            tmp.0.join("credentials.vault"),
            b"not a vault with sk-secret",
        )
        .unwrap();
        for err in [
            list_accounts(&p, &fp(), &pid(), NOW)
                .map(|_| ())
                .unwrap_err(),
            register(&p, "two", K2).map(|_| ()).unwrap_err(),
            revoke_credential(&p, &fp(), &pid(), &acct("work")).unwrap_err(),
            resolved(&p).map(|_| ()).unwrap_err(),
        ] {
            let text = err.to_string();
            assert!(!text.contains(K1) && !text.contains("sk-secret"), "{text}");
        }
    }

    #[test]
    fn garbled_selection_and_foreign_entries_are_ignored_without_panicking() {
        let mut map = BTreeMap::new();
        map.insert("openai".into(), Zeroizing::new(K1.into()));
        map.insert("sel:openai".into(), Zeroizing::new("??".into()));
        map.insert("openai/Bad Name".into(), Zeroizing::new(K2.into()));
        assert_eq!(
            resolve_selected(&map, &pid(), NOW)
                .unwrap()
                .unwrap()
                .expose(),
            K1
        );
    }

    #[test]
    fn unparseable_metadata_fails_closed_without_echoing_it() {
        let mut map = BTreeMap::new();
        map.insert("openai".into(), Zeroizing::new(K1.into()));
        map.insert(
            "meta:openai/default".into(),
            Zeroizing::new("{not json SECRETBIT".into()),
        );
        let err = resolve_selected(&map, &pid(), NOW).unwrap_err();
        assert_eq!(err, AuthError::CorruptMetadata);
        assert!(!err.to_string().contains("SECRETBIT"));
        assert!(matches!(AppError::from(err), AppError::Config(_)));
    }

    const CORRUPT_META: &str = "{not json";

    fn meta_entry(p: &AppPaths) -> Option<String> {
        let map = load_all(p).unwrap();
        map.get("meta:openai/default").map(|m| m.to_string())
    }

    fn plant_corrupt_meta(p: &AppPaths) {
        register(p, "default", K1).unwrap();
        crate::credentials::accounts::mutate(p, |map| {
            map.insert(
                "meta:openai/default".into(),
                Zeroizing::new(CORRUPT_META.into()),
            );
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn corrupt_metadata_blocks_every_mutation_and_is_left_unchanged() {
        let tmp = Tmp::new();
        let p = paths(&tmp.0);
        plant_corrupt_meta(&p);
        let want = AuthError::CorruptMetadata.to_string();
        let default = acct("default");
        let errors = [
            revoke_credential(&p, &fp(), &pid(), &default).unwrap_err(),
            update_expiry(&p, &fp(), &pid(), &default, Some(NOW + 5), NOW).unwrap_err(),
            rotate_api_key(&p, &fp(), &pid(), &default, &key(K2), None, NOW).unwrap_err(),
            list_accounts(&p, &fp(), &pid(), NOW)
                .map(|_| ())
                .unwrap_err(),
        ];
        for err in errors {
            assert_eq!(err.to_string(), want);
        }
        assert_eq!(meta_entry(&p).as_deref(), Some(CORRUPT_META));
    }

    #[test]
    fn a_missing_metadata_entry_is_still_usable() {
        let tmp = Tmp::new();
        let p = paths(&tmp.0);
        save_credential(&p, "openai", &key(K1)).unwrap();
        assert_eq!(meta_entry(&p), None);
        let accounts = list_accounts(&p, &fp(), &pid(), NOW).unwrap();
        assert_eq!(accounts.len(), 1);
        update_expiry(&p, &fp(), &pid(), &acct("default"), Some(NOW + 5), NOW).unwrap();
        revoke_credential(&p, &fp(), &pid(), &acct("default")).unwrap();
        assert!(meta_entry(&p).unwrap().contains("\"revoked\":true"));
    }

    #[test]
    fn an_expiry_far_beyond_any_sane_bound_is_rejected() {
        let tmp = Tmp::new();
        let p = paths(&tmp.0);
        register(&p, "default", K1).unwrap();
        let far = NOW + MAX_EXPIRY_AHEAD_SECS + 1;
        let err = update_expiry(&p, &fp(), &pid(), &acct("default"), Some(far), NOW).unwrap_err();
        assert!(
            matches!(err, AppError::Usage(ref m) if m == EXPIRY_TOO_FAR),
            "{err}"
        );
        let err =
            register_account(&p, &fp(), &pid(), &acct("w"), &key(K2), Some(far), NOW).unwrap_err();
        assert!(
            matches!(err, AppError::Usage(ref m) if m == EXPIRY_TOO_FAR),
            "{err}"
        );
        let err = rotate_api_key(
            &p,
            &fp(),
            &pid(),
            &acct("default"),
            &key(K2),
            Some(far),
            NOW,
        )
        .unwrap_err();
        assert!(
            matches!(err, AppError::Usage(ref m) if m == EXPIRY_TOO_FAR),
            "{err}"
        );
        let edge = NOW + MAX_EXPIRY_AHEAD_SECS;
        update_expiry(&p, &fp(), &pid(), &acct("default"), Some(edge), NOW).unwrap();
    }

    #[test]
    fn bulk_load_omits_revoked_and_expired_default_keys() {
        let tmp = Tmp::new();
        let p = paths(&tmp.0);
        let groq = AuthProviderId::new("groq").unwrap();
        let mistral = AuthProviderId::new("mistral").unwrap();
        register(&p, "default", K1).unwrap();
        revoke_credential(&p, &fp(), &pid(), &acct("default")).unwrap();
        // Registered at time 0 with expiry 1: long past by the real clock.
        register_account(&p, &fp(), &groq, &acct("default"), &key(K2), Some(1), 0).unwrap();
        save_credential(&p, "ollama", &key(K3)).unwrap();
        register_account(&p, &fp(), &mistral, &acct("work"), &key(K3), None, NOW).unwrap();
        let map = load_credentials(&p).unwrap();
        assert_eq!(map.keys().collect::<Vec<_>>(), ["ollama"], "{map:?}");
        assert!(resolved(&p).is_err());
    }

    fn bulk_key(p: &AppPaths, name: &str) -> Option<String> {
        load_credentials(p)
            .unwrap()
            .get(name)
            .map(|k| k.as_str().to_owned())
    }

    #[test]
    fn bulk_view_reports_the_selected_accounts_key_like_load_credential_for() {
        let tmp = Tmp::new();
        let p = paths(&tmp.0);
        save_credential(&p, "openai", &key(K1)).unwrap();
        register(&p, "work", K2).unwrap();
        // No selection: the default key, and the bulk view agrees.
        assert_eq!(bulk_key(&p, "openai").as_deref(), Some(K1));
        select_account(&p, &pid(), &acct("work")).unwrap();
        assert_eq!(resolved(&p).unwrap().unwrap().expose(), K2);
        assert_eq!(bulk_key(&p, "openai").as_deref(), Some(K2));
        // A selected account with no default key still appears.
        let groq = AuthProviderId::new("groq").unwrap();
        register_account(&p, &fp(), &groq, &acct("work"), &key(K3), None, NOW).unwrap();
        assert_eq!(
            bulk_key(&p, "groq"),
            None,
            "unselected named account is not listed"
        );
        select_account(&p, &groq, &acct("work")).unwrap();
        assert_eq!(bulk_key(&p, "groq").as_deref(), Some(K3));
        let all = load_credentials(&p).unwrap();
        assert!(all.keys().all(|name| !name.contains(['/', ':'])), "{all:?}");
    }

    #[test]
    fn a_selection_on_a_revoked_account_is_excluded_from_the_bulk_view() {
        let tmp = Tmp::new();
        let p = paths(&tmp.0);
        save_credential(&p, "openai", &key(K1)).unwrap();
        register(&p, "work", K2).unwrap();
        select_account(&p, &pid(), &acct("work")).unwrap();
        revoke_credential(&p, &fp(), &pid(), &acct("work")).unwrap();
        assert!(resolved(&p).is_err(), "selected revoked account errors");
        assert_eq!(
            bulk_key(&p, "openai"),
            None,
            "no fallback to the default key"
        );
    }

    #[test]
    fn login_rejects_malformed_keys_and_stores_nothing() {
        let tmp = Tmp::new();
        let p = paths(&tmp.0);
        for bad in ["two words", "tab\there", "ctl\u{7}x", ""] {
            let err = save_credential(&p, "openai", &key(bad)).unwrap_err();
            assert!(matches!(err, AppError::Usage(_)), "{err:?}");
            assert!(!err.to_string().contains("words"));
        }
        assert!(load_credentials(&p).unwrap().is_empty());
        save_credential(&p, "openai", &key(K1)).unwrap();
        assert_eq!(resolved(&p).unwrap().unwrap().expose(), K1);
    }

    #[test]
    fn login_reports_whether_it_replaced_a_revoked_key() {
        let tmp = Tmp::new();
        let p = paths(&tmp.0);
        assert!(!save_credential_for(&p, &pid(), &key(K1)).unwrap());
        revoke_credential(&p, &fp(), &pid(), &acct("default")).unwrap();
        assert!(save_credential_for(&p, &pid(), &key(K2)).unwrap());
        assert_eq!(resolved(&p).unwrap().unwrap().expose(), K2);
        assert!(!save_credential_for(&p, &pid(), &key(K3)).unwrap());
    }

    #[test]
    fn clock_before_the_epoch_is_an_error_and_the_real_clock_works() {
        let before = std::time::UNIX_EPOCH - std::time::Duration::from_secs(1);
        assert_eq!(
            crate::credentials::accounts::secs_since_epoch(before),
            Err(AuthError::ClockUnavailable)
        );
        assert!(matches!(
            AppError::from(AuthError::ClockUnavailable),
            AppError::Runtime(_)
        ));
        assert!(unix_now().unwrap() > 1_700_000_000);
    }
}

mod zeroization {
    use super::*;
    use zeroize::ZeroizeOnDrop;

    const PLANTED: &str = "sk-test-ZEROIZE-0001";

    fn wipes_on_drop<T: ZeroizeOnDrop>(_: &T) {}

    // Approach: compile-time bound on the loaded map's values, and on the returned key.
    #[test]
    fn loaded_vault_values_and_the_returned_key_are_wiped_on_drop() {
        let tmp = Tmp::new();
        let p = paths(&tmp.0);
        save_credential(&p, "groq", &key(PLANTED)).unwrap();
        let map = load_credentials(&p).unwrap();
        wipes_on_drop(&map["groq"]);
        assert_eq!(map["groq"].as_str(), PLANTED);
        let found = load_credential(&p, "groq").unwrap().unwrap();
        wipes_on_drop(&found);
        assert_eq!(format!("{found:?}{found}"), "[REDACTED][REDACTED]");
    }

    #[test]
    fn account_summaries_never_carry_the_key() {
        let tmp = Tmp::new();
        let p = paths(&tmp.0);
        let fp = FingerprintKey::from_material(&[7u8; 32]);
        let id = AuthProviderId::new("groq").unwrap();
        register_account(&p, &fp, &id, &AccountId::default(), &key(PLANTED), None, 1).unwrap();
        let listed = list_accounts(&p, &fp, &id, 2).unwrap();
        assert_eq!(listed.len(), 1);
        for text in [
            format!("{listed:?}"),
            serde_json::to_string(&listed[0].metadata).unwrap(),
            serde_json::to_string(&listed[0].cred_ref).unwrap(),
        ] {
            assert!(!text.contains("ZEROIZE"), "{text}");
        }
    }
}
