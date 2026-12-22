//! Versioned catalogue cache at `athena_home/catalog_cache.json`. Holds model metadata only:
//! no credentials (just an opaque fingerprint), no headers, no response bodies.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{transition, ModelEntry, State};
use crate::display::is_hidden;
use crate::scanner::FingerprintKey;

pub const SCHEMA_VERSION: u32 = 1;

/// Makes every temp file name unique within the process.
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
/// Serialises this process's saves: Windows can refuse a rename onto a file another thread is
/// renaming over. Other processes are kept apart by the vault lock in `scan::locked`.
static SAVE_GUARD: Mutex<()> = Mutex::new(());

/// Label of the opaque credential id in a cache key.
pub const CRED_LABEL: &str = "athena/catalog-credential";

pub fn cache_path(athena_home: &Path) -> PathBuf {
    athena_home.join("catalog_cache.json")
}

/// Remote catalogues change slowly; a local server's models change when the user pulls one.
pub fn ttl_secs(provider: &str) -> u64 {
    match crate::provider::builtin_base_url(provider) {
        Some(url) if url.starts_with("http://") => 300,
        _ => 3600,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheKey {
    pub provider: String,
    pub endpoint: String,
    pub credential: String,
    pub api_version: String,
    pub schema: u32,
}

impl CacheKey {
    pub fn with_fingerprint(
        fp: &FingerprintKey,
        provider: &str,
        base_url: &str,
        api_key: Option<&str>,
        api_version: &str,
    ) -> Self {
        let digest = Sha256::digest(base_url.trim_end_matches('/').as_bytes());
        let endpoint: String = digest.iter().take(12).map(|b| format!("{b:02x}")).collect();
        // opaque_id stays distinct per secret even without a vault key; the key is never stored.
        let credential = api_key.map_or_else(|| "none".to_owned(), |k| fp.opaque_id(CRED_LABEL, k));
        Self {
            provider: provider.to_owned(),
            endpoint: format!("ep-{endpoint}"),
            credential,
            api_version: api_version.to_owned(),
            schema: SCHEMA_VERSION,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CacheEntry {
    key: CacheKey,
    fetched_at: u64,
    ttl_secs: u64,
    models: Vec<ModelEntry>,
}

#[derive(Debug)]
pub enum Lookup {
    Miss,
    Fresh(Vec<ModelEntry>),
    /// Past its TTL: the models come back as `Expired` and must be re-verified, not used.
    Expired(Vec<ModelEntry>),
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Cache {
    schema: u32,
    entries: Vec<CacheEntry>,
}

impl Cache {
    /// A missing, corrupt, truncated or wrong-schema file is an empty cache.
    pub fn load(path: &Path) -> Self {
        Self::load_strict(path).ok().flatten().unwrap_or_default()
    }

    /// `Ok(None)` when there is no file; an error when a file exists but cannot be used, so a
    /// caller that writes back never overwrites a cache it failed to read.
    pub fn load_strict(path: &Path) -> io::Result<Option<Self>> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let unusable = || io::Error::new(io::ErrorKind::InvalidData, "unusable model cache");
        let mut cache: Self = serde_json::from_str(&text).map_err(|_| unusable())?;
        if cache.schema == SCHEMA_VERSION {
            // A file written before IDs were filtered at parse time, or edited since.
            for entry in &mut cache.entries {
                entry.models.retain(|m| !m.id.chars().any(is_hidden));
            }
            Ok(Some(cache))
        } else {
            Err(unusable())
        }
    }

    /// `refresh` bypasses the cache.
    pub fn lookup(&self, key: &CacheKey, now: u64, refresh: bool) -> Lookup {
        let found = self.entries.iter().find(|e| &e.key == key);
        match found {
            Some(e) if !refresh && now < e.fetched_at.saturating_add(e.ttl_secs) => {
                Lookup::Fresh(e.models.clone())
            }
            Some(e) if !refresh => Lookup::Expired(
                e.models
                    .iter()
                    .map(|m| ModelEntry {
                        state: transition(m.state, State::Expired).unwrap_or(m.state),
                        ..m.clone()
                    })
                    .collect(),
            ),
            _ => Lookup::Miss,
        }
    }

    /// The stored models of `key`, whatever their age; empty on a miss.
    pub fn models(&self, key: &CacheKey) -> Vec<ModelEntry> {
        let found = self.entries.iter().find(|e| &e.key == key);
        found.map(|e| e.models.clone()).unwrap_or_default()
    }

    /// Replaces the model with `entry`'s id inside `key`'s stored entry, keeping its age and the
    /// other models. `None` when nothing would change (key or model not stored, same entry).
    pub fn update_model(mut self, key: &CacheKey, entry: ModelEntry) -> Option<Self> {
        let slot = self
            .entries
            .iter_mut()
            .filter(|e| &e.key == key)
            .flat_map(|e| e.models.iter_mut())
            .find(|m| m.id == entry.id)
            .filter(|m| **m != entry)?;
        *slot = entry;
        Some(self)
    }

    /// Drops every entry made with the credential id `credential`.
    pub fn purge_credential(self, credential: &str) -> Self {
        let entries = self.entries.into_iter();
        Self {
            schema: SCHEMA_VERSION,
            entries: entries.filter(|e| e.key.credential != credential).collect(),
        }
    }

    /// Drops every entry made for `key`'s provider and endpoint, whatever credential it used.
    pub fn purge_endpoint(self, key: &CacheKey) -> Self {
        let entries = self.entries.into_iter();
        Self {
            schema: SCHEMA_VERSION,
            entries: entries
                .filter(|e| !(e.key.provider == key.provider && e.key.endpoint == key.endpoint))
                .collect(),
        }
    }

    /// A new cache with `models` stored under `key`, replacing any earlier entry.
    pub fn put(self, key: CacheKey, models: Vec<ModelEntry>, now: u64) -> Self {
        let ttl = ttl_secs(&key.provider);
        let mut entries: Vec<CacheEntry> =
            self.entries.into_iter().filter(|e| e.key != key).collect();
        entries.push(CacheEntry {
            key,
            fetched_at: now,
            ttl_secs: ttl,
            models,
        });
        Self {
            schema: SCHEMA_VERSION,
            entries,
        }
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        self.save_with(path, &|from, to| std::fs::rename(from, to))
    }

    /// Writes a temp file beside `path`, then renames it over. A failed write or rename leaves
    /// the old file intact and removes the temp file.
    pub fn save_with(
        &self,
        path: &Path,
        rename: &dyn Fn(&Path, &Path) -> io::Result<()>,
    ) -> io::Result<()> {
        let json = serde_json::to_vec(&Self {
            schema: SCHEMA_VERSION,
            entries: self.entries.clone(),
        })
        .map_err(io::Error::other)?;
        let _guard = SAVE_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!("json.tmp{}-{n}", std::process::id()));
        let result = std::fs::write(&tmp, json).and_then(|()| rename(&tmp, path));
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result
    }
}
