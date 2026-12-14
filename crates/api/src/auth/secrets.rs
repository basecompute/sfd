//! Bearer secrets: generation, recognisable prefixes, hashing and constant-time comparison.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub const SERVICE_TOKEN_PREFIX: &str = "sfd_st_";
pub const SESSION_TOKEN_PREFIX: &str = "sfd_ss_";
pub const SETUP_TOKEN_PREFIX: &str = "sfd_setup_";

pub fn random_bytes() -> [u8; 32] {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("the OS random generator is available");
    b
}

pub fn new_secret(prefix: &str) -> String {
    format!("{prefix}{}", hex::encode(random_bytes()))
}

/// SHA-256 of the whole secret string (prefix included).
pub fn hash_secret(secret: &str) -> Vec<u8> {
    Sha256::digest(secret.as_bytes()).to_vec()
}

/// Whether `s` is shaped like a secret with `prefix` (cheap rejection before any lookup).
pub fn well_formed(s: &str, prefix: &str) -> bool {
    s.strip_prefix(prefix)
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Constant-time equality of two byte strings (length is not secret).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// The one-time first-run setup token (seam for the daemon).
#[derive(Clone)]
pub struct SetupToken(String);

impl SetupToken {
    pub fn generate() -> Self {
        Self(new_secret(SETUP_TOKEN_PREFIX))
    }

    /// A configured token: at least 32 characters, printable ASCII.
    pub fn from_configured(value: impl Into<String>) -> Result<Self, String> {
        let v = value.into();
        if v.len() < 32 || v.len() > 256 || !v.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("setup token must be 32-256 printable ASCII characters".into());
        }
        Ok(Self(v))
    }

    /// The token text, for the daemon to print once.
    pub fn reveal(&self) -> &str {
        &self.0
    }

    pub fn matches(&self, candidate: &str) -> bool {
        ct_eq(&hash_secret(&self.0), &hash_secret(candidate))
    }
}

impl std::fmt::Debug for SetupToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SetupToken(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shapes() {
        let s = new_secret(SERVICE_TOKEN_PREFIX);
        assert!(well_formed(&s, SERVICE_TOKEN_PREFIX));
        assert!(!well_formed(&s, SESSION_TOKEN_PREFIX));
        assert_eq!(hash_secret(&s).len(), 32);
        assert_ne!(new_secret("x"), new_secret("x"));
        let t = SetupToken::generate();
        assert!(t.matches(t.reveal()));
        assert!(!t.matches("nope"));
        assert_eq!(format!("{t:?}"), "SetupToken(<redacted>)");
    }
}
