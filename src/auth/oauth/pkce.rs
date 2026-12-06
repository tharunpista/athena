//! PKCE (RFC 7636), method S256 only.

use rand::{rngs::OsRng, TryRngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::OAuthError;

pub const CHALLENGE_METHOD: &str = "S256";
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const TOKEN_BYTES: usize = 32;

pub struct Pkce {
    pub verifier: Zeroizing<String>,
    pub challenge: String,
}

/// Unpadded base64url (RFC 4648 section 5).
fn b64url(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, b)| acc | u32::from(*b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(char::from(ALPHABET[(n >> (18 - 6 * i) & 63) as usize]));
        }
    }
    out
}

/// 32 bytes of OS randomness as 43 base64url characters: a valid verifier length and a strong state.
pub fn random_token() -> Result<Zeroizing<String>, OAuthError> {
    let mut bytes = Zeroizing::new([0u8; TOKEN_BYTES]);
    OsRng
        .try_fill_bytes(&mut *bytes)
        .map_err(|_| OAuthError::Entropy)?;
    Ok(Zeroizing::new(b64url(&*bytes)))
}

pub fn challenge_for(verifier: &str) -> String {
    b64url(&Sha256::digest(verifier.as_bytes()))
}

pub fn generate() -> Result<Pkce, OAuthError> {
    let verifier = random_token()?;
    let challenge = challenge_for(&verifier);
    Ok(Pkce {
        verifier,
        challenge,
    })
}
