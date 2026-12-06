//! A credential wrapper that never prints its contents.
// No production caller until providers land (a later step).

use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: String) -> Self {
        Self(value)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formatting_never_reveals_the_secret() {
        let s = SecretString::new("sk-live-123".into());
        for text in [format!("{s}"), format!("{s:?}")] {
            assert_eq!(text, "[REDACTED]");
            assert!(!text.contains("sk-live"));
        }
        assert_eq!(s.expose(), "sk-live-123");
    }

    const PLANTED: &str = "sk-test-ZEROIZE-0001";

    fn wipes_on_drop<T: ZeroizeOnDrop>(_: &T) {}

    // Approach: compile-time bound proves the drop glue wipes; `zeroize()` on the same type proves
    // the wipe empties the buffer (reading freed memory would be unsafe).
    #[test]
    fn zeroize_clears_the_buffer_and_drop_is_wired_to_it() {
        let mut s = SecretString::new(PLANTED.into());
        wipes_on_drop(&s);
        s.zeroize();
        assert_eq!(s.expose(), "");
        assert!(s.0.capacity() == 0 || !s.0.contains(PLANTED));
    }

    #[test]
    fn formatting_with_a_planted_key_never_reveals_it() {
        let s = SecretString::new(PLANTED.into());
        for text in [
            format!("{s}"),
            format!("{s:?}"),
            format!("{:?}", Some(&s)),
            format!("{s:#?}"),
        ] {
            assert!(!text.contains("ZEROIZE"), "{text}");
        }
    }
}
