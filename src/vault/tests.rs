use serde_json::Value;

use super::*;

const SECRET: &[u8] = br#"{"mock":"sk-test-0001"}"#;

fn pass(s: &str) -> SecretString {
    SecretString::new(s.to_owned())
}

fn json(e: &Envelope) -> Value {
    serde_json::from_slice(&e.to_bytes().unwrap()).unwrap()
}

fn reopen(v: &Value, k: KekSource) -> Result<Plaintext, VaultError> {
    Envelope::parse(v.to_string().as_bytes()).and_then(|e| open(&e, k))
}

fn flip(v: &Value, pointer: &str) -> Value {
    let mut v = v.clone();
    let field = v.pointer_mut(pointer).unwrap();
    let mut raw = b64_decode(field.as_str().unwrap()).unwrap();
    raw[0] ^= 1;
    *field = Value::String(b64_encode(&raw));
    v
}

#[test]
fn seal_open_round_trips_with_a_keyring_kek() {
    let store = MemoryKekStore::default();
    let k = KekSource::Keyring(&store);
    let env = seal(SECRET, k).unwrap();
    assert_eq!(open(&env, k).unwrap().expose(), SECRET);
    let text = String::from_utf8(env.to_bytes().unwrap()).unwrap();
    assert!(!text.contains("sk-test") && !text.contains(&*store.get().unwrap().unwrap()));
    assert_eq!(json(&env)["version"], 1);
    assert_eq!(json(&env)["kdf"], "keyring");
    assert_eq!(b64_decode(&env.nonce).unwrap().len(), 12);
    let again = seal(SECRET, k).unwrap();
    assert_ne!(env.nonce, again.nonce, "fresh nonce per write");
}

#[test]
fn tampering_with_payload_header_or_length_is_a_typed_error() {
    let store = MemoryKekStore::default();
    let k = KekSource::Keyring(&store);
    let env = seal(SECRET, k).unwrap();
    let v = json(&env);
    for field in ["/ciphertext", "/nonce"] {
        assert_eq!(
            reopen(&flip(&v, field), k).unwrap_err(),
            VaultError::Corrupt
        );
    }
    let wrapped = reopen(&flip(&v, "/wrapped_dek"), k).unwrap_err();
    assert_eq!(wrapped, VaultError::WrongKey);
    let mut bad = v.clone();
    bad["version"] = 2.into();
    assert_eq!(
        reopen(&bad, k).unwrap_err(),
        VaultError::UnsupportedVersion(2)
    );
    let mut bad = v.clone();
    bad["extra"] = 1.into();
    assert_eq!(reopen(&bad, k).unwrap_err(), VaultError::Corrupt);
    let bytes = env.to_bytes().unwrap();
    for len in [0, 1, bytes.len() / 2, bytes.len() - 1] {
        let err = Envelope::parse(&bytes[..len]).unwrap_err();
        assert_eq!(err, VaultError::Corrupt);
    }
    for field in ["ciphertext", "nonce", "wrapped_dek"] {
        for junk in ["", "AAAA", "!!!!", "A"] {
            let mut bad = v.clone();
            bad[field] = junk.into();
            assert!(reopen(&bad, k).is_err(), "{field}={junk}");
        }
    }
}

#[test]
fn tampering_with_argon2_header_fields_fails() {
    let p = pass("pass-test-0001");
    let k = KekSource::Passphrase(&p);
    let v = json(&seal(SECRET, k).unwrap());
    assert_eq!(reopen(&v, k).unwrap().expose(), SECRET);
    let salt = flip(&v, "/kdf/argon2id/salt");
    assert_eq!(reopen(&salt, k).unwrap_err(), VaultError::WrongKey);
    for (name, delta) in [("m_cost", 8), ("t_cost", 1), ("p_cost", 1)] {
        let mut bad = v.clone();
        let field = &mut bad["kdf"]["argon2id"][name];
        *field = (field.as_u64().unwrap() + delta).into();
        assert_eq!(reopen(&bad, k).unwrap_err(), VaultError::WrongKey, "{name}");
    }
    for name in ["m_cost", "t_cost", "p_cost"] {
        for value in [0, u32::MAX] {
            let mut bad = v.clone();
            bad["kdf"]["argon2id"][name] = value.into();
            assert_eq!(reopen(&bad, k).unwrap_err(), VaultError::Corrupt, "{name}");
        }
    }
    let mut downgraded = v.clone();
    downgraded["kdf"] = "keyring".into();
    let store = MemoryKekStore::default();
    store.set(&b64_encode(&[7; 32])).unwrap();
    let err = reopen(&downgraded, KekSource::Keyring(&store)).unwrap_err();
    assert_eq!(err, VaultError::WrongKey);
}

#[test]
fn wrong_passphrase_or_keyring_kek_is_rejected_without_echo() {
    let right = pass("pass-test-0001");
    let wrong = pass("pass-test-wrong");
    let env = seal(SECRET, KekSource::Passphrase(&right)).unwrap();
    let err = open(&env, KekSource::Passphrase(&wrong)).unwrap_err();
    assert_eq!(err, VaultError::WrongKey);
    for text in [format!("{err}"), format!("{err:?}")] {
        assert!(!text.contains("pass-test") && !text.contains("sk-test"));
    }
    let (a, b) = (MemoryKekStore::default(), MemoryKekStore::default());
    let env = seal(SECRET, KekSource::Keyring(&a)).unwrap();
    let empty = open(&env, KekSource::Keyring(&b)).unwrap_err();
    assert_eq!(empty, VaultError::NoKey);
    assert!(b.get().unwrap().is_none(), "open never creates a KEK");
    seal(b"x", KekSource::Keyring(&b)).unwrap();
    let other = open(&env, KekSource::Keyring(&b)).unwrap_err();
    assert_eq!(other, VaultError::WrongKey);
    let mismatch = open(&env, KekSource::Passphrase(&right)).unwrap_err();
    assert_eq!(mismatch, VaultError::NoKey);
    b.set("not base64!").unwrap();
    let junk = seal(b"x", KekSource::Keyring(&b)).unwrap_err();
    assert_eq!(junk, VaultError::Keyring);
    assert_eq!(*b.get().unwrap().unwrap(), "not base64!", "not overwritten");
}

#[test]
fn rotating_the_dek_yields_a_new_dek_and_nonce() {
    let store = MemoryKekStore::default();
    let k = KekSource::Keyring(&store);
    let old = seal(SECRET, k).unwrap();
    let new = rotate_dek(&old, k).unwrap();
    assert_ne!(old.nonce, new.nonce);
    assert_ne!(old.wrapped_dek, new.wrapped_dek);
    assert_eq!(open(&new, k).unwrap().expose(), SECRET);
    assert_eq!(open(&old, k).unwrap().expose(), SECRET);
    // The old payload does not open under the new DEK.
    let mut mixed = old.clone();
    mixed.wrapped_dek = new.wrapped_dek;
    assert_eq!(open(&mixed, k).unwrap_err(), VaultError::Corrupt);
}

#[test]
fn no_secret_type_or_error_prints_secret_bytes() {
    let p = pass("pass-test-0001");
    let plain = Plaintext(SECRET.to_vec());
    let errors = [
        VaultError::Corrupt,
        VaultError::WrongKey,
        VaultError::UnsupportedVersion(9),
        VaultError::Io,
        VaultError::Keyring,
        VaultError::SymlinkRefused,
        VaultError::Locked,
        VaultError::NoKey,
        VaultError::BadPlaintext,
    ];
    let mut text = format!("{p}{p:?}{plain}{plain:?}");
    for e in errors {
        text.push_str(&format!("{e}{e:?}"));
    }
    assert!(!text.contains("sk-test") && !text.contains("pass-test"));
}

#[test]
fn base64_round_trips_and_rejects_non_canonical_text() {
    assert_eq!(b64_encode(b"foob"), "Zm9vYg==");
    for len in 0..70u8 {
        let data: Vec<u8> = (0..len).map(|i| i.wrapping_mul(37)).collect();
        assert_eq!(b64_decode(&b64_encode(&data)).unwrap(), data);
    }
    for bad in [
        "Zg=",
        "Zh==",
        "Zg==Zg==",
        "Z===",
        "====",
        "Zm9v\n",
        "\u{e9}AA=",
    ] {
        assert!(b64_decode(bad).is_none(), "{bad:?}");
    }
}

struct Tmp(PathBuf);

impl Tmp {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("athena-vault-{}-{label}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
fn link(target: &Path, at: &Path) -> bool {
    std::os::unix::fs::symlink(target, at).is_ok()
}

/// Directories fall back to a junction, which needs no privilege.
#[cfg(windows)]
fn link(target: &Path, at: &Path) -> bool {
    use std::os::windows::fs::{symlink_dir, symlink_file};
    if !target.is_dir() {
        return symlink_file(target, at).is_ok();
    }
    symlink_dir(target, at).is_ok()
        || std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .args([at, target])
            .output()
            .is_ok_and(|o| o.status.success())
}

#[test]
fn a_symlinked_vault_file_is_refused() {
    let tmp = Tmp::new("link-file");
    let (home, target) = (tmp.0.join("home"), tmp.0.join("elsewhere"));
    fs::create_dir_all(&home).unwrap();
    fs::write(&target, "x").unwrap();
    if !link(&target, &home.join("v")) {
        eprintln!("SKIPPED file symlink test: creating symlinks needs privilege here");
        return;
    }
    let err = read_file(&home, "v").unwrap_err();
    assert_eq!(err, VaultError::SymlinkRefused);
    let err = write_file(&home, "v", b"y", |_| Ok(())).unwrap_err();
    assert_eq!(err, VaultError::SymlinkRefused);
    assert_eq!(fs::read_to_string(&target).unwrap(), "x");
}

#[test]
fn a_symlinked_se_home_is_refused() {
    let tmp = Tmp::new("link-dir");
    let (real, home) = (tmp.0.join("real"), tmp.0.join("home"));
    fs::create_dir_all(&real).unwrap();
    if !link(&real, &home) {
        eprintln!("SKIPPED directory symlink test: creating links needs privilege here");
        return;
    }
    // A trailing separator must not make the check follow the link.
    for home in [home.clone(), home.join("")] {
        assert_eq!(
            read_file(&home, "v").unwrap_err(),
            VaultError::SymlinkRefused
        );
        let err = write_file(&home, "v", b"y", |_| Ok(())).unwrap_err();
        assert_eq!(err, VaultError::SymlinkRefused);
        assert_eq!(Lock::acquire(&home).err(), Some(VaultError::SymlinkRefused));
    }
    assert_eq!(fs::read_dir(&real).unwrap().count(), 0);
}

#[test]
fn a_failed_verification_keeps_the_old_file_and_removes_the_temp() {
    let tmp = Tmp::new("verify");
    write_file(&tmp.0, "v", b"old", |_| Ok(())).unwrap();
    let err = write_file(&tmp.0, "v", b"new", |_| Err(VaultError::Corrupt)).unwrap_err();
    assert_eq!(err, VaultError::Corrupt);
    assert_eq!(read_file(&tmp.0, "v").unwrap().unwrap().as_slice(), b"old");
    assert_eq!(fs::read_dir(&tmp.0).unwrap().count(), 1);
}

#[test]
fn a_held_lock_makes_a_second_writer_return_locked_and_release_frees_it() {
    let tmp = Tmp::new("lock");
    let held = Lock::acquire(&tmp.0).unwrap();
    let err = Lock::acquire_within(&tmp.0, Duration::from_millis(50)).err();
    assert_eq!(err, Some(VaultError::Locked));
    drop(held);
    drop(Lock::acquire(&tmp.0).unwrap());
    // The lock file is never deleted; the OS lock is what guards.
    assert_eq!(fs::read_dir(&tmp.0).unwrap().count(), 1);
}

#[test]
fn a_stale_lock_file_with_garbage_and_no_holder_does_not_block() {
    let tmp = Tmp::new("stale");
    fs::write(
        tmp.0.join("credentials.lock"),
        b"garbage \xff\x00 pid 999999",
    )
    .unwrap();
    drop(Lock::acquire_within(&tmp.0, Duration::from_millis(50)).unwrap());
    write_file(&tmp.0, "v", b"x", |_| Ok(())).unwrap();
}

#[test]
fn a_live_holder_in_another_thread_makes_the_waiter_time_out_with_locked() {
    let tmp = Tmp::new("thread-lock");
    let home = tmp.0.clone();
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        let _held = Lock::acquire(&home).unwrap();
        held_tx.send(()).unwrap();
        let _ = release_rx.recv();
    });
    held_rx.recv().unwrap();
    let started = Instant::now();
    let err = Lock::acquire_within(&tmp.0, Duration::from_millis(100)).err();
    assert_eq!(err, Some(VaultError::Locked));
    assert!(started.elapsed() >= Duration::from_millis(100));
    release_tx.send(()).unwrap();
    holder.join().unwrap();
    drop(Lock::acquire_within(&tmp.0, Duration::from_millis(100)).unwrap());
}

#[test]
fn a_new_passphrase_vault_records_the_stronger_argon2_cost() {
    let p = pass("pass-test-0002");
    let v = json(&seal(SECRET, KekSource::Passphrase(&p)).unwrap());
    let kdf = &v["kdf"]["argon2id"];
    assert_eq!(
        (kdf["m_cost"].as_u64(), kdf["t_cost"].as_u64()),
        (Some(65536), Some(3))
    );
}

#[test]
fn a_vault_sealed_with_the_old_default_cost_still_opens() {
    let p = pass("pass-test-0003");
    let k = KekSource::Passphrase(&p);
    let old = Kdf::Argon2id {
        m_cost: Params::DEFAULT_M_COST,
        t_cost: Params::DEFAULT_T_COST,
        p_cost: Params::DEFAULT_P_COST,
        salt: b64_encode(&[7u8; SALT_LEN]),
    };
    let envelope = seal_with(SECRET, k, old).unwrap();
    assert_eq!(open(&envelope, k).unwrap().expose(), SECRET);
}

fn temp_home(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("athena-vault-{}-{label}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

#[test]
fn an_oversized_vault_file_is_refused_but_the_cap_itself_is_read() {
    let home = temp_home("cap");
    fs::create_dir_all(&home).unwrap();
    fs::write(
        home.join("credentials.vault"),
        vec![b'x'; MAX_VAULT_FILE + 1],
    )
    .unwrap();
    assert_eq!(
        read_file(&home, "credentials.vault").unwrap_err(),
        VaultError::Corrupt
    );
    fs::write(home.join("credentials.vault"), vec![b'x'; MAX_VAULT_FILE]).unwrap();
    assert_eq!(
        read_file(&home, "credentials.vault")
            .unwrap()
            .unwrap()
            .len(),
        MAX_VAULT_FILE
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn private_dirs_are_created_recursively_and_owner_only_on_unix() {
    let home = temp_home("dirs");
    let nested = home.join("a").join("b");
    create_private_dir(&nested).unwrap();
    assert!(nested.is_dir());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&nested).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
    create_private_dir(&nested).unwrap();
    let _ = fs::remove_dir_all(&home);
}
