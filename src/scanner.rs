//! Secret fingerprints, detection and redaction. Findings carry a kind, a span and a
//! fingerprint, never the matched text. Detection is hand-written (no regex dependency).

use std::fmt;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, LazyLock, OnceLock};

use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::AppError;

const BLOCK: usize = 64;
const FINGERPRINT_BYTES: usize = 12;
/// The one label of every display fingerprint (auth, broker, scanner, `/connect`, cache).
pub const DISPLAY_LABEL: &str = "display";
const KEY_LABEL: &[u8] = b"athena/fingerprint/v1";
const PROVIDER_PREFIXES: [&str; 7] = ["sk-", "nvapi-", "AIza", "gsk_", "xai-", "gho_", "ghp_"];
const ENCODED_PREFIXES: [&str; 9] = [
    "sk-",
    "nvapi-",
    "AIza",
    "gsk_",
    "xai-",
    "gho_",
    "ghp_",
    "eyJ",
    "-----BEGIN ",
];
/// Prefixes of long structured tokens and the body length each must have: a shorter run is a
/// placeholder or prose, not a token.
const LONG_TOKEN_PREFIXES: [(&str, usize); 7] = [
    ("github_pat_", 40),
    ("glpat-", 20),
    ("xoxb-", 20),
    ("xoxp-", 20),
    ("xoxa-", 20),
    ("xoxr-", 20),
    ("xoxs-", 20),
];
/// A provider prefix alone is not a key; this many characters must follow it.
const MIN_PREFIX_BODY: usize = 8;
const MIN_ENCODED_LEN: usize = 12;
const MIN_ENTROPY_LEN: usize = 32;
/// Shannon entropy in bits per character. Random base64 of 32+ characters is about 4.8 to
/// 5.2; identifiers and prose sit below 4.2. Pure hex tops out at 4.0, so it never exceeds this
/// (git SHAs and lockfile checksums are not flagged).
const ENTROPY_THRESHOLD: f64 = 4.2;
const DECODE_CHARS: usize = 32;
const AWS_ID_PREFIXES: [&str; 9] = [
    "AKIA", "ASIA", "AGPA", "AIDA", "AROA", "AIPA", "ANPA", "ANVA", "ASCA",
];
const AWS_ID_LEN: usize = 20;
const AWS_SECRET_NAME: &str = "aws_secret_access_key";
const AWS_SECRET_LEN: usize = 40;

fn xor_pad(key: &[u8; BLOCK], byte: u8) -> Zeroizing<[u8; BLOCK]> {
    let mut pad = Zeroizing::new([0u8; BLOCK]);
    for (p, k) in pad.iter_mut().zip(key) {
        *p = k ^ byte;
    }
    pad
}

/// HMAC-SHA-256 (RFC 2104) over the concatenation of `parts`.
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut padded_key = Zeroizing::new([0u8; BLOCK]);
    if key.len() > BLOCK {
        padded_key[..32].copy_from_slice(Sha256::digest(key).as_slice());
    } else {
        padded_key[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(&xor_pad(&padded_key, 0x36)[..]);
    for part in parts {
        inner.update(part);
    }
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(&xor_pad(&padded_key, 0x5c)[..]);
    outer.update(inner_hash.as_slice());
    let mut out = [0u8; 32];
    out.copy_from_slice(outer.finalize().as_slice());
    out
}

/// The fingerprint HMAC key: the vault secret under a fixed label, so a fingerprint can neither
/// reverse the secret nor collide with any other use of it.
pub fn derive_key(vault_secret: &[u8]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(hmac_sha256(vault_secret, &[KEY_LABEL]))
}

/// `fp-` plus 24 hex characters (96 bits). `label` separates uses of the same secret.
pub fn fingerprint(hmac_key: &[u8], label: &str, secret: &str) -> String {
    let mac = hmac_sha256(hmac_key, &[label.as_bytes(), &[0], secret.as_bytes()]);
    let hex: String = mac[..FINGERPRINT_BYTES]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("fp-{hex}")
}

/// The key every fingerprint in a run is made with. Cloning shares the bytes.
#[derive(Clone)]
pub struct FingerprintKey {
    bytes: Arc<Zeroizing<[u8; 32]>>,
    keyed: bool,
}

impl fmt::Debug for FingerprintKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FingerprintKey([REDACTED])")
    }
}

impl FingerprintKey {
    /// From vault key material (never from an API key), under the `athena/fingerprint/v1` label.
    pub fn from_material(material: &[u8]) -> Self {
        Self {
            bytes: Arc::new(derive_key(material)),
            keyed: true,
        }
    }

    /// Fallback when no vault is initialised: fingerprinting is refused. Display fingerprints
    /// are the fixed text `fp-unkeyed`, so they can never equal a real vault's fingerprint. The
    /// random bytes only keep in-memory ids (`opaque_id`) apart; they are never persisted.
    pub fn unkeyed() -> Self {
        Self {
            bytes: Arc::new(Zeroizing::new(rand::random::<[u8; 32]>())),
            keyed: false,
        }
    }

    /// The display fingerprint: `fp-` plus 24 hex characters, or `fp-unkeyed` when unkeyed.
    pub fn fingerprint(&self, label: &str, secret: &str) -> String {
        if self.keyed {
            fingerprint(&self.bytes[..], label, secret)
        } else {
            "fp-unkeyed".to_owned()
        }
    }

    /// The display fingerprint under the one shared label.
    pub fn display(&self, secret: &str) -> String {
        self.fingerprint(DISPLAY_LABEL, secret)
    }

    /// An internal identifier that stays distinct per secret even when unkeyed.
    pub fn opaque_id(&self, label: &str, secret: &str) -> String {
        fingerprint(&self.bytes[..], label, secret)
    }
}

static VAULT_HOME: OnceLock<PathBuf> = OnceLock::new();
static ACTIVE: LazyLock<FingerprintKey> = LazyLock::new(|| match VAULT_HOME.get() {
    Some(home) => crate::vault::env_fingerprint_material(home)
        .map_or_else(FingerprintKey::unkeyed, |m| {
            FingerprintKey::from_material(&m[..])
        }),
    // No command has named a vault (library use, unit tests): random per process.
    None => FingerprintKey::from_material(&rand::random::<[u8; 32]>()),
});

/// Names the vault the process-wide key comes from. Does no I/O: the key is derived on first
/// use (first finding or first broker credential), once per process. A second call is ignored.
pub fn use_vault_home(home: &Path) {
    let _ = VAULT_HOME.set(home.to_path_buf());
}

/// The process-wide key shared by redaction and the broker.
pub fn active_key() -> FingerprintKey {
    ACTIVE.clone()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    PrivateKey,
    UrlCredential,
    Jwt,
    ProviderKey,
    AwsKey,
    EncodedKey,
    HighEntropy,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PrivateKey => "private-key",
            Self::UrlCredential => "url-credential",
            Self::Jwt => "jwt",
            Self::ProviderKey => "provider-key",
            Self::AwsKey => "aws-key",
            Self::EncodedKey => "encoded-key",
            Self::HighEntropy => "high-entropy",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub kind: Kind,
    pub span: Range<usize>,
    pub fingerprint: String,
}

#[derive(Debug)]
pub enum ScanError {
    Blocked(Vec<(Kind, String)>),
    Git(String),
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Blocked(found) => {
                f.write_str("blocked, possible secrets found:")?;
                for (kind, fp) in found {
                    write!(f, " {} {fp};", kind.as_str())?;
                }
                Ok(())
            }
            Self::Git(why) => write!(f, "staged-diff scan failed: {why}"),
        }
    }
}

impl From<ScanError> for AppError {
    fn from(err: ScanError) -> Self {
        AppError::Runtime(err.to_string())
    }
}

fn runs(text: &str, keep: fn(u8) -> bool) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut start = None;
    for (i, &c) in text.as_bytes().iter().enumerate() {
        match (keep(c), start) {
            (true, None) => start = Some(i),
            (false, Some(s)) => {
                out.push(s..i);
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start {
        out.push(s..text.len());
    }
    out
}

fn is_word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
}

fn is_dotted(c: u8) -> bool {
    is_word(c) || c == b'.'
}

fn is_base64ish(c: u8) -> bool {
    is_word(c) || c == b'+' || c == b'/' || c == b'='
}

fn entropy(token: &str) -> f64 {
    let mut counts = [0u32; 256];
    for &b in token.as_bytes() {
        counts[usize::from(b)] += 1;
    }
    let n = token.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = f64::from(c) / n;
            -p * p.log2()
        })
        .sum()
}

fn base64_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

/// Decodes the start of a standard or URL-safe base64 token; enough to see a known prefix.
fn decode_head(token: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in token.bytes().take(DECODE_CHARS) {
        let Some(v) = base64_value(c) else { break };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

fn pem_spans(text: &str) -> Vec<Range<usize>> {
    const BEGIN: &str = "-----BEGIN ";
    const DASHES: &str = "-----";
    let mut spans = Vec::new();
    let mut pos = 0;
    while let Some(found) = text[pos..].find(BEGIN) {
        let begin = pos + found;
        let label_start = begin + BEGIN.len();
        let header = text[label_start..]
            .find(DASHES)
            .map(|d| label_start + d)
            .filter(|&d| !text[label_start..d].contains('\n'))
            .filter(|&d| text[label_start..d].ends_with("PRIVATE KEY"));
        let Some(header_end) = header else {
            pos = label_start;
            continue;
        };
        let end = text[header_end..]
            .find("-----END ")
            .map(|e| header_end + e + "-----END ".len())
            .and_then(|e| text[e..].find(DASHES).map(|d| e + d + DASHES.len()))
            .unwrap_or(text.len());
        spans.push(begin..end);
        pos = end;
    }
    spans
}

/// `AKIA...` style key IDs (a whole word: prefix plus 16 uppercase alphanumerics) and 40-char
/// values assigned to `aws_secret_access_key` (case-insensitive, `=` or `:`, optional quotes).
fn aws_spans(text: &str) -> Vec<Range<usize>> {
    let mut spans: Vec<Range<usize>> = runs(text, is_word)
        .into_iter()
        .filter(|r| {
            let t = &text[r.clone()];
            t.len() == AWS_ID_LEN
                && AWS_ID_PREFIXES.iter().any(|p| t.starts_with(p))
                && t.bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        })
        .collect();
    let lower = text.to_ascii_lowercase();
    for (at, _) in lower.match_indices(AWS_SECRET_NAME) {
        let rest = &text[at + AWS_SECRET_NAME.len()..];
        let skip = |c: char| c.is_whitespace() || c == '"' || c == '\'';
        let Some(after) = rest.trim_start_matches(skip).strip_prefix(['=', ':']) else {
            continue;
        };
        let value = after.trim_start_matches(skip);
        let len = value
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
            .count();
        if len == AWS_SECRET_LEN {
            let start = text.len() - value.len();
            spans.push(start..start + len);
        }
    }
    spans
}

fn url_spans(text: &str) -> Vec<Range<usize>> {
    let ends = |c: char| matches!(c, '/' | '?' | '#' | '"' | '\'' | '<' | '>') || c.is_whitespace();
    let mut spans = Vec::new();
    for (at, _) in text.match_indices("://") {
        let start = at + 3;
        let authority = &text[start..];
        let authority = &authority[..authority.find(ends).unwrap_or(authority.len())];
        let Some(userinfo_end) = authority.rfind('@') else {
            continue;
        };
        let userinfo = &authority[..userinfo_end];
        if userinfo
            .split_once(':')
            .is_some_and(|(_, pass)| !pass.is_empty())
        {
            spans.push(start..start + userinfo_end);
        }
    }
    spans
}

/// The part of a base64-ish run after any interior `=` (a `key=value` separator).
fn after_separator(text: &str, run: Range<usize>) -> Range<usize> {
    let token = &text[run.clone()];
    let body = token.trim_end_matches('=');
    let skip = body.rfind('=').map_or(0, |i| i + 1);
    run.start + skip..run.end
}

fn candidates(text: &str) -> Vec<(Kind, Range<usize>)> {
    let mut found: Vec<(Kind, Range<usize>)> = Vec::new();
    found.extend(pem_spans(text).into_iter().map(|s| (Kind::PrivateKey, s)));
    found.extend(
        url_spans(text)
            .into_iter()
            .map(|s| (Kind::UrlCredential, s)),
    );
    found.extend(aws_spans(text).into_iter().map(|s| (Kind::AwsKey, s)));
    for run in runs(text, is_dotted) {
        let token = text[run.clone()].trim_end_matches('.');
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() == 3 && parts[0].starts_with("eyJ") && parts.iter().all(|p| !p.is_empty()) {
            found.push((Kind::Jwt, run.start..run.start + token.len()));
        }
    }
    for run in runs(text, is_word) {
        let token = &text[run.clone()];
        if PROVIDER_PREFIXES
            .iter()
            .any(|p| token.starts_with(p) && token.len() >= p.len() + MIN_PREFIX_BODY)
            || LONG_TOKEN_PREFIXES
                .iter()
                .any(|(p, body)| token.starts_with(p) && token.len() >= p.len() + body)
        {
            found.push((Kind::ProviderKey, run));
        }
    }
    for run in runs(text, is_base64ish) {
        let run = after_separator(text, run);
        let token = &text[run.clone()];
        let head = decode_head(token);
        if token.len() >= MIN_ENCODED_LEN
            && ENCODED_PREFIXES
                .iter()
                .any(|p| head.starts_with(p.as_bytes()))
        {
            found.push((Kind::EncodedKey, run));
        } else if is_high_entropy(token) {
            found.push((Kind::HighEntropy, run));
        }
    }
    found
}

fn is_high_entropy(token: &str) -> bool {
    token.len() >= MIN_ENTROPY_LEN
        && token.bytes().any(|b| b.is_ascii_digit())
        && token.bytes().any(|b| b.is_ascii_alphabetic())
        && !token.bytes().all(|b| b.is_ascii_hexdigit())
        && entropy(token) > ENTROPY_THRESHOLD
}

/// Findings in text order, overlaps resolved in favour of the more specific kind.
pub fn scan(text: &str) -> Vec<Finding> {
    scan_with(&active_key(), text)
}

pub fn scan_with(key: &FingerprintKey, text: &str) -> Vec<Finding> {
    let mut found = candidates(text);
    found.sort_by_key(|(kind, span)| (*kind, span.start));
    let mut kept: Vec<(Kind, Range<usize>)> = Vec::new();
    for (kind, span) in found {
        if kept
            .iter()
            .all(|(_, k)| span.end <= k.start || k.end <= span.start)
        {
            kept.push((kind, span));
        }
    }
    kept.sort_by_key(|(_, span)| span.start);
    kept.into_iter()
        .map(|(kind, span)| Finding {
            kind,
            fingerprint: key.display(&text[span.clone()]),
            span,
        })
        .collect()
}

/// Replaces every finding with `[REDACTED fp-...]`.
pub fn redact(text: &str) -> String {
    redact_with(&active_key(), text)
}

pub fn redact_with(key: &FingerprintKey, text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for f in scan_with(key, text) {
        out.push_str(&text[last..f.span.start]);
        out.push_str(&format!("[REDACTED {}]", f.fingerprint));
        last = f.span.end;
    }
    out.push_str(&text[last..]);
    out
}

fn blocked(text: &str, into: &mut Vec<(Kind, String)>) {
    into.extend(scan(text).into_iter().map(|f| (f.kind, f.fingerprint)));
}

fn collect_strings(value: &Value, into: &mut Vec<(Kind, String)>) {
    match value {
        Value::String(s) => blocked(s, into),
        Value::Array(items) => items.iter().for_each(|v| collect_strings(v, into)),
        Value::Object(map) => map.values().for_each(|v| collect_strings(v, into)),
        _ => {}
    }
}

/// Fails closed: any finding in the messages blocks the request. The error names kinds and
/// fingerprints only.
pub fn check_outbound(messages: &Value) -> Result<(), ScanError> {
    let mut found = Vec::new();
    collect_strings(messages, &mut found);
    if found.is_empty() {
        Ok(())
    } else {
        Err(ScanError::Blocked(found))
    }
}

/// The added lines of a unified diff, headers dropped, joined by newlines.
fn added_lines(diff: &str) -> Zeroizing<String> {
    let mut added = Zeroizing::new(String::new());
    let mut in_header = false;
    for line in diff.lines() {
        if line.starts_with("diff --git ") {
            in_header = true;
        } else if in_header {
            in_header = !line.starts_with("@@");
        } else if let Some(body) = line.strip_prefix('+') {
            added.push_str(body);
            added.push('\n');
        }
    }
    added
}

/// Arguments of the staged diff: no colour, no external diff driver, no text conversion, so the
/// scanned text is what is staged and no repository-configured program runs.
fn staged_diff_args() -> [&'static str; 6] {
    [
        "diff",
        "--cached",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "-U0",
    ]
}

/// Scans the added lines of `git diff --cached` in `repo_root`. Binary files are not scanned.
pub fn check_staged(repo_root: &Path) -> Result<(), ScanError> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(staged_diff_args())
        .output()
        .map_err(|_| ScanError::Git("cannot run git".into()))?;
    if !output.status.success() {
        return Err(ScanError::Git("git diff failed".into()));
    }
    let diff = Zeroizing::new(output.stdout);
    let added = added_lines(&String::from_utf8_lossy(&diff));
    let mut found = Vec::new();
    blocked(&added, &mut found);
    if found.is_empty() {
        Ok(())
    } else {
        Err(ScanError::Blocked(found))
    }
}

#[cfg(test)]
mod tests;
