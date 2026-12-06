//! Encrypted credential vault: AES-256-GCM envelope encryption plus the few file primitives
//! it needs (symlink refusal, atomic private writes, an exclusive lock file).

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::{rngs::OsRng, TryRngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::config::SecretString;

const VERSION: u32 = 1;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const SALT_LEN: usize = 16;
// Header costs are read before authentication, so they are bounded to stop a tampered
// file from demanding unbounded memory or time.
const MAX_M_COST: u32 = 256 * 1024;
const MAX_T_COST: u32 = 8;
const MAX_P_COST: u32 = 4;
/// Cost for NEW passphrase vaults (64 MiB, 3 passes); older vaults keep the cost in their header.
const NEW_M_COST: u32 = 64 * 1024;
const NEW_T_COST: u32 = 3;
const MAX_VAULT_FILE: usize = 16 * 1024 * 1024;
const LOCK_FILE: &str = "credentials.lock";
const LOCK_WAIT: Duration = Duration::from_secs(5);

/// Fixed messages only: no variant can carry key, passphrase or file bytes.
#[derive(Debug, PartialEq, Eq)]
pub enum VaultError {
    Corrupt,
    WrongKey,
    UnsupportedVersion(u32),
    Io,
    Keyring,
    SymlinkRefused,
    Locked,
    NoKey,
    BadPlaintext,
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Corrupt => f.write_str("credential vault is corrupt"),
            Self::WrongKey => {
                f.write_str("cannot unlock the credential vault: wrong key or altered header")
            }
            Self::UnsupportedVersion(v) => write!(f, "unsupported credential vault version {v}"),
            Self::Io => f.write_str("credential vault I/O error"),
            Self::Keyring => {
                f.write_str("the OS keyring is unavailable: set ATHENA_VAULT_PASSPHRASE")
            }
            Self::SymlinkRefused => f.write_str("refusing to follow a symlink in ATHENA_HOME"),
            Self::Locked => f.write_str(
                "credentials are locked by another process; if none is running, delete \
                 credentials.lock in ATHENA_HOME",
            ),
            Self::NoKey => f.write_str(
                "no key for this credential vault: a passphrase vault needs \
                 ATHENA_VAULT_PASSPHRASE, a keyring vault needs it unset and its keyring entry",
            ),
            Self::BadPlaintext => f.write_str(
                "invalid credentials file: credentials.json is not a JSON object of strings \
                 (left in place)",
            ),
        }
    }
}

/// Storage for the base64 KEK. The real backend is the OS keyring; tests use memory.
pub trait KekStore: Send + Sync {
    fn get(&self) -> Result<Option<Zeroizing<String>>, VaultError>;
    fn set(&self, kek: &str) -> Result<(), VaultError>;
}

/// The OS credential store (service "athena-cli", account "vault-kek"). Tests never construct it.
#[cfg(not(test))]
pub struct OsKeyring;

#[cfg(not(test))]
impl OsKeyring {
    fn entry() -> Result<keyring::Entry, VaultError> {
        keyring::Entry::new("athena-cli", "vault-kek").map_err(|_| VaultError::Keyring)
    }
}

#[cfg(not(test))]
impl KekStore for OsKeyring {
    fn get(&self) -> Result<Option<Zeroizing<String>>, VaultError> {
        match Self::entry()?.get_password() {
            Ok(text) => Ok(Some(Zeroizing::new(text))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(_) => Err(VaultError::Keyring),
        }
    }

    fn set(&self, kek: &str) -> Result<(), VaultError> {
        Self::entry()?
            .set_password(kek)
            .map_err(|_| VaultError::Keyring)
    }
}

#[cfg(test)]
#[derive(Default)]
pub struct MemoryKekStore(std::sync::Mutex<Option<String>>);

#[cfg(test)]
impl KekStore for MemoryKekStore {
    fn get(&self) -> Result<Option<Zeroizing<String>>, VaultError> {
        Ok(self.0.lock().unwrap().clone().map(Zeroizing::new))
    }

    fn set(&self, kek: &str) -> Result<(), VaultError> {
        *self.0.lock().unwrap() = Some(kek.to_owned());
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub enum KekSource<'a> {
    Keyring(&'a dyn KekStore),
    Passphrase(&'a SecretString),
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct Key([u8; KEY_LEN]);

/// Decrypted payload; wiped on drop and never printed.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Plaintext(Vec<u8>);

impl Plaintext {
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Plaintext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for Plaintext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum Kdf {
    Keyring,
    Argon2id {
        m_cost: u32,
        t_cost: u32,
        p_cost: u32,
        salt: String,
    },
}

/// The on-disk JSON document. `wrapped_dek` is its own nonce followed by the sealed DEK.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    version: u32,
    kdf: Kdf,
    nonce: String,
    wrapped_dek: String,
    ciphertext: String,
}

impl Envelope {
    pub fn parse(bytes: &[u8]) -> Result<Self, VaultError> {
        #[derive(Deserialize)]
        struct Head {
            version: u32,
        }
        let head: Head = serde_json::from_slice(bytes).map_err(|_| VaultError::Corrupt)?;
        if head.version != VERSION {
            return Err(VaultError::UnsupportedVersion(head.version));
        }
        serde_json::from_slice(bytes).map_err(|_| VaultError::Corrupt)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, VaultError> {
        serde_json::to_vec_pretty(self).map_err(|_| VaultError::Corrupt)
    }
}

fn random<const N: usize>() -> Result<[u8; N], VaultError> {
    let mut bytes = [0u8; N];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| VaultError::Io)?;
    Ok(bytes)
}

fn decode_key(text: &str) -> Option<Key> {
    let raw = Zeroizing::new(b64_decode(text)?);
    Some(Key(raw.as_slice().try_into().ok()?))
}

/// The stored KEK; only a write (`create`) may generate one, and a bad entry is never replaced.
fn stored_kek(store: &dyn KekStore, create: bool) -> Result<Key, VaultError> {
    if let Some(text) = store.get()? {
        return decode_key(&text).ok_or(VaultError::Keyring);
    }
    if !create {
        return Err(VaultError::NoKey);
    }
    let fresh = Key(random()?);
    store.set(&Zeroizing::new(b64_encode(&fresh.0)))?;
    // Read it back so a concurrent first-time writer and this one agree on the same entry.
    let text = store.get()?.ok_or(VaultError::Keyring)?;
    decode_key(&text).ok_or(VaultError::Keyring)
}

fn derive_kek(kdf: &Kdf, source: KekSource, create: bool) -> Result<Key, VaultError> {
    match (kdf, source) {
        (Kdf::Keyring, KekSource::Keyring(store)) => stored_kek(store, create),
        (
            Kdf::Argon2id {
                m_cost,
                t_cost,
                p_cost,
                salt,
            },
            KekSource::Passphrase(passphrase),
        ) => {
            if *m_cost > MAX_M_COST || *t_cost > MAX_T_COST || *p_cost > MAX_P_COST {
                return Err(VaultError::Corrupt);
            }
            let salt = b64_decode(salt)
                .filter(|s| s.len() == SALT_LEN)
                .ok_or(VaultError::Corrupt)?;
            let params = Params::new(*m_cost, *t_cost, *p_cost, Some(KEY_LEN))
                .map_err(|_| VaultError::Corrupt)?;
            let mut key = Key([0; KEY_LEN]);
            Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                .hash_password_into(passphrase.expose().as_bytes(), &salt, &mut key.0)
                .map_err(|_| VaultError::Corrupt)?;
            Ok(key)
        }
        _ => Err(VaultError::NoKey),
    }
}

/// Authenticated header bytes; `part` keeps the DEK wrap and the payload from being swapped.
fn aad(part: &str, version: u32, kdf: &Kdf) -> Result<Vec<u8>, VaultError> {
    serde_json::to_vec(&(part, version, kdf)).map_err(|_| VaultError::Corrupt)
}

fn encrypt(
    key: &Key,
    nonce: [u8; NONCE_LEN],
    msg: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, VaultError> {
    Aes256Gcm::new(&key.0.into())
        .encrypt(&nonce.into(), Payload { msg, aad })
        .map_err(|_| VaultError::Corrupt)
}

/// `None` when authentication fails.
fn decrypt(key: &Key, nonce: [u8; NONCE_LEN], msg: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    Aes256Gcm::new(&key.0.into())
        .decrypt(&nonce.into(), Payload { msg, aad })
        .ok()
}

/// Encrypts under a fresh DEK and nonces; the DEK is wrapped by the KEK from `kek_source`.
pub fn seal(plaintext: &[u8], kek_source: KekSource) -> Result<Envelope, VaultError> {
    let kdf = match kek_source {
        KekSource::Keyring(_) => Kdf::Keyring,
        KekSource::Passphrase(_) => Kdf::Argon2id {
            m_cost: NEW_M_COST,
            t_cost: NEW_T_COST,
            p_cost: Params::DEFAULT_P_COST,
            salt: b64_encode(&random::<SALT_LEN>()?),
        },
    };
    seal_with(plaintext, kek_source, kdf)
}

fn seal_with(plaintext: &[u8], kek_source: KekSource, kdf: Kdf) -> Result<Envelope, VaultError> {
    let kek = derive_kek(&kdf, kek_source, true)?;
    let dek = Key(random()?);
    let wrap_nonce: [u8; NONCE_LEN] = random()?;
    let nonce: [u8; NONCE_LEN] = random()?;
    let mut wrapped = wrap_nonce.to_vec();
    wrapped.extend(encrypt(
        &kek,
        wrap_nonce,
        &dek.0,
        &aad("dek", VERSION, &kdf)?,
    )?);
    let ciphertext = encrypt(&dek, nonce, plaintext, &aad("payload", VERSION, &kdf)?)?;
    Ok(Envelope {
        version: VERSION,
        nonce: b64_encode(&nonce),
        wrapped_dek: b64_encode(&wrapped),
        ciphertext: b64_encode(&ciphertext),
        kdf,
    })
}

pub fn open(envelope: &Envelope, kek_source: KekSource) -> Result<Plaintext, VaultError> {
    if envelope.version != VERSION {
        return Err(VaultError::UnsupportedVersion(envelope.version));
    }
    let nonce: [u8; NONCE_LEN] = b64_decode(&envelope.nonce)
        .and_then(|n| n.try_into().ok())
        .ok_or(VaultError::Corrupt)?;
    let wrapped = b64_decode(&envelope.wrapped_dek).ok_or(VaultError::Corrupt)?;
    let (wrap_nonce, sealed_dek) = wrapped
        .split_first_chunk::<NONCE_LEN>()
        .ok_or(VaultError::Corrupt)?;
    let ciphertext = b64_decode(&envelope.ciphertext).ok_or(VaultError::Corrupt)?;
    let kdf = &envelope.kdf;
    let kek = derive_kek(kdf, kek_source, false)?;
    let dek = decrypt(&kek, *wrap_nonce, sealed_dek, &aad("dek", VERSION, kdf)?)
        .map(Zeroizing::new)
        .ok_or(VaultError::WrongKey)?;
    let dek = Key(dek.as_slice().try_into().map_err(|_| VaultError::Corrupt)?);
    decrypt(&dek, nonce, &ciphertext, &aad("payload", VERSION, kdf)?)
        .map(Plaintext)
        .ok_or(VaultError::Corrupt)
}

const MATERIAL_SALT: &[u8; SALT_LEN] = b"athena/fp-salt/1";

/// Key material for fingerprints, stable across restarts and vault rewrites (unlike the DEK,
/// which changes on every write). `Ok(None)` when no vault file exists; nothing is created.
/// The vault is opened first, so a wrong key is an error. Keyring vaults use the stored KEK;
/// passphrase vaults use Argon2id of the passphrase under a fixed salt, so the material costs
/// as much to guess as the vault itself. It never touches a stored API key.
pub fn fingerprint_material(
    home: &Path,
    source: KekSource,
) -> Result<Option<Zeroizing<[u8; KEY_LEN]>>, VaultError> {
    let Some(bytes) = read_file(home, "credentials.vault")? else {
        return Ok(None);
    };
    open(&Envelope::parse(&bytes)?, source)?;
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    match source {
        KekSource::Keyring(store) => {
            let kek = stored_kek(store, false)?;
            let tagged = crate::scanner::hmac_sha256(&kek.0, &[b"athena/vault-material/keyring"]);
            out.copy_from_slice(&tagged);
        }
        KekSource::Passphrase(passphrase) => {
            let params = Params::new(
                Params::DEFAULT_M_COST,
                Params::DEFAULT_T_COST,
                Params::DEFAULT_P_COST,
                Some(KEY_LEN),
            )
            .map_err(|_| VaultError::Corrupt)?;
            Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                .hash_password_into(passphrase.expose().as_bytes(), MATERIAL_SALT, &mut out[..])
                .map_err(|_| VaultError::Corrupt)?;
        }
    }
    Ok(Some(out))
}

/// `fingerprint_material` with the same key source the credential store uses
/// (`ATHENA_VAULT_PASSPHRASE`, else the OS keyring). `None` when there is no vault or it cannot be
/// opened; the caller then refuses to fingerprint. Unit tests use the in-memory keyring.
#[cfg(not(test))]
pub fn env_fingerprint_material(home: &Path) -> Option<Zeroizing<[u8; KEY_LEN]>> {
    match std::env::var("ATHENA_VAULT_PASSPHRASE") {
        Ok(p) if !p.is_empty() => {
            fingerprint_material(home, KekSource::Passphrase(&SecretString::new(p)))
        }
        _ => fingerprint_material(home, KekSource::Keyring(&OsKeyring)),
    }
    .ok()
    .flatten()
}

#[cfg(test)]
pub fn env_fingerprint_material(home: &Path) -> Option<Zeroizing<[u8; KEY_LEN]>> {
    let store = MemoryKekStore::default();
    store.set(&format!("{}=", "A".repeat(43))).ok()?;
    fingerprint_material(home, KekSource::Keyring(&store))
        .ok()
        .flatten()
}

/// Re-encrypts the same payload under a new DEK. Every `seal` already does this, so ordinary
/// writes rotate too.
pub fn rotate_dek(envelope: &Envelope, kek_source: KekSource) -> Result<Envelope, VaultError> {
    seal(open(envelope, kek_source)?.expose(), kek_source)
}

/// Compares SHA-256 fingerprints of two credentials in constant time.
pub fn same_secret(stored: &str, presented: &str) -> bool {
    let (a, b) = (Sha256::digest(stored), Sha256::digest(presented));
    a.as_slice().ct_eq(b.as_slice()).into()
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let mut block = [0u8; 4];
        block[1..=chunk.len()].copy_from_slice(chunk);
        let n = u32::from_be_bytes(block);
        for i in 0..4 {
            out.push(if i <= chunk.len() {
                char::from(B64[(n >> (18 - 6 * i)) as usize & 63])
            } else {
                '='
            });
        }
    }
    out
}

/// Strict standard base64: only the canonical encoding of some bytes is accepted.
fn b64_decode(text: &str) -> Option<Vec<u8>> {
    let body = text.trim_end_matches('=');
    let mut out = Vec::with_capacity(body.len() / 4 * 3 + 2);
    let (mut acc, mut bits) = (0u32, 0);
    for byte in body.bytes() {
        let value = B64.iter().position(|&c| c == byte)?;
        acc = (acc << 6 | value as u32) & 0x3fff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    (b64_encode(&out) == text).then_some(out)
}

fn refuse_symlink(path: &Path) -> Result<(), VaultError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(VaultError::SymlinkRefused),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(VaultError::Io),
    }
}

/// `home/name`, refused if either is a symlink. Ancestors of `home` are the user's business.
fn guarded(home: &Path, name: &str) -> Result<PathBuf, VaultError> {
    // Rebuilding from components drops a trailing separator, which would follow the link.
    let home: PathBuf = home.components().collect();
    refuse_symlink(&home)?;
    let path = home.join(name);
    refuse_symlink(&path)?;
    Ok(path)
}

pub fn exists(home: &Path, name: &str) -> Result<bool, VaultError> {
    guarded(home, name)?
        .try_exists()
        .map_err(|_| VaultError::Io)
}

/// `Ok(None)` when the file does not exist; nothing is created.
pub fn read_file(home: &Path, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
    use io::Read;
    let file = match fs::File::open(guarded(home, name)?) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(VaultError::Io),
    };
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_VAULT_FILE as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| VaultError::Io)?;
    if bytes.len() > MAX_VAULT_FILE {
        return Err(VaultError::Corrupt);
    }
    Ok(Some(bytes))
}

/// `create_dir_all` with mode 0700 on Unix (Windows inherits the profile ACL).
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

/// Never opens an existing file (or a link). Mode 0600 on Unix; Windows inherits the ACL of
/// the user profile.
fn create_private(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

/// Temp file in the same directory, synced, read back through `verify`, then renamed over
/// the target. The temp file is removed on any error.
pub fn write_file(
    home: &Path,
    name: &str,
    bytes: &[u8],
    verify: impl FnOnce(&[u8]) -> Result<(), VaultError>,
) -> Result<(), VaultError> {
    let target = guarded(home, name)?;
    create_private_dir(home).map_err(|_| VaultError::Io)?;
    let unique = u64::from_le_bytes(random()?);
    let tmp = target.with_file_name(format!("{name}.{unique:016x}.tmp"));
    let write = || -> io::Result<Vec<u8>> {
        use io::Write;
        let mut file = create_private(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::read(&tmp)
    };
    let result = write()
        .map_err(|_| VaultError::Io)
        .and_then(|written| verify(&written))
        .and_then(|()| fs::rename(&tmp, &target).map_err(|_| VaultError::Io));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Exclusive cross-process lock: an OS advisory lock on `credentials.lock`, released on drop or
/// when the process dies. The file is never deleted, so a stale one cannot block anyone.
// fs4 rather than `File::try_lock` (Rust 1.89): the MSRV is 1.88.
pub struct Lock {
    _file: fs::File, // held only so its OS lock lives until drop
}

impl Lock {
    pub fn acquire(home: &Path) -> Result<Self, VaultError> {
        Self::acquire_within(home, LOCK_WAIT)
    }

    fn acquire_within(home: &Path, wait: Duration) -> Result<Self, VaultError> {
        use fs4::FileExt;
        let path = guarded(home, LOCK_FILE)?;
        create_private_dir(home).map_err(|_| VaultError::Io)?;
        let file = open_lock_file(&path).map_err(|_| VaultError::Io)?;
        let deadline = Instant::now() + wait;
        // `is_ok` only: std (1.89+) and fs4 return different error types.
        while FileExt::try_lock(&file).is_err() {
            if Instant::now() >= deadline {
                return Err(VaultError::Locked);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(Self { _file: file })
    }
}

fn open_lock_file(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

#[cfg(test)]
mod tests;
