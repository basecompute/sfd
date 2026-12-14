//! Password hashing and policy.

use std::sync::{Arc, OnceLock};

use argon2::{Algorithm, Argon2, Params, PasswordHasher as _, PasswordVerifier as _, Version};
use tokio::sync::Semaphore;

use crate::error::{ApiError, ErrorCode};

/// Minimum password length, in bytes.
pub const MIN_PASSWORD_LEN: usize = 12;
/// Maximum password length, in bytes (bounds hashing input).
pub const MAX_PASSWORD_LEN: usize = 1024;

const FLOOR_M_KIB: u32 = 19 * 1024;
const FLOOR_T: u32 = 2;

/// Argon2id cost parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub max_concurrent: usize,
}

impl Default for PasswordParams {
    fn default() -> Self {
        Self {
            memory_kib: 64 * 1024,
            iterations: 3,
            parallelism: 1,
            max_concurrent: 2,
        }
    }
}

impl PasswordParams {
    /// Validated parameters: at least the defaults' floor (19 MiB, t = 2, p ≥ 1), at most 4 GiB.
    pub fn new(memory_kib: u32, iterations: u32, parallelism: u32) -> Result<Self, String> {
        if memory_kib < FLOOR_M_KIB || iterations < FLOOR_T || parallelism == 0 {
            return Err(format!(
                "password hashing parameters below the floor (memory >= {FLOOR_M_KIB} KiB, \
                 iterations >= {FLOOR_T}, parallelism >= 1)"
            ));
        }
        if memory_kib > 4 * 1024 * 1024 || iterations > 64 || parallelism > 64 {
            return Err("password hashing parameters are unreasonably large".into());
        }
        Ok(Self {
            memory_kib,
            iterations,
            parallelism,
            max_concurrent: 2,
        })
    }

    /// Tiny parameters for tests only (fast in debug builds).
    #[doc(hidden)]
    pub fn insecure_for_tests() -> Self {
        Self {
            memory_kib: 64,
            iterations: 1,
            parallelism: 1,
            max_concurrent: 8,
        }
    }

    fn argon2(&self) -> Argon2<'static> {
        let params = Params::new(self.memory_kib, self.iterations, self.parallelism, Some(32))
            .expect("validated argon2 parameters");
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
    }
}

/// Hashes and verifies passwords off the async runtime.
#[derive(Clone)]
pub struct PasswordHasher {
    params: PasswordParams,
    permits: Arc<Semaphore>,
    dummy: Arc<OnceLock<String>>,
}

/// Dummy verifications run in this process (tests assert the unknown-user path runs one).
pub static DUMMY_VERIFICATIONS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

impl PasswordHasher {
    pub fn new(params: PasswordParams) -> Self {
        Self {
            params,
            permits: Arc::new(Semaphore::new(params.max_concurrent.max(1))),
            dummy: Arc::new(OnceLock::new()),
        }
    }

    /// Argon2id PHC string for `password`.
    pub async fn hash(&self, password: &str) -> Result<String, ApiError> {
        let _permit = self.permits.acquire().await.map_err(ApiError::internal)?;
        let params = self.params;
        let password = zeroizing(password);
        tokio::task::spawn_blocking(move || hash_blocking(&params, password.as_bytes()))
            .await
            .map_err(ApiError::internal)?
    }

    /// Verifies `password` against a stored PHC string in constant time.
    pub async fn verify(&self, password: &str, phc: &str) -> Result<bool, ApiError> {
        let _permit = self.permits.acquire().await.map_err(ApiError::internal)?;
        let params = self.params;
        let password = zeroizing(password);
        let phc = phc.to_owned();
        tokio::task::spawn_blocking(move || {
            Ok(params
                .argon2()
                .verify_password(password.as_bytes(), phc.as_str())
                .is_ok())
        })
        .await
        .map_err(ApiError::internal)?
    }

    pub async fn verify_dummy(&self, password: &str) -> Result<(), ApiError> {
        let dummy = match self.dummy.get() {
            Some(d) => d.clone(),
            None => {
                let d = self.hash("sfd-dummy-password-for-timing").await?;
                self.dummy.get_or_init(|| d).clone()
            }
        };
        DUMMY_VERIFICATIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let _ = self.verify(password, &dummy).await?;
        Ok(())
    }
}

fn zeroizing(password: &str) -> String {
    password.to_owned()
}

fn hash_blocking(params: &PasswordParams, password: &[u8]) -> Result<String, ApiError> {
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(ApiError::internal)?;
    let hash = params
        .argon2()
        .hash_password_with_salt(password, &salt)
        .map_err(ApiError::internal)?;
    Ok(hash.to_string())
}

const WEAK: &[&str] = &[
    "password",
    "password1",
    "password12",
    "password123",
    "password1234",
    "passw0rd",
    "123456789012",
    "1234567890123",
    "12345678901234",
    "qwertyuiop",
    "qwertyuiopasdf",
    "qwerty123456",
    "letmein",
    "welcome",
    "administrator",
    "changeme",
    "iloveyou",
    "superfluid",
    "superfluiddefence",
    "abcdefghijkl",
    "abcd1234abcd",
    "aaaaaaaaaaaa",
    "trustno1",
    "admin12345678",
];

/// Checks the password policy.
pub fn check_policy(password: &str, username: &str) -> Result<(), ApiError> {
    let weak = |msg: &str| {
        let mut e = ApiError::new(
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            ErrorCode::WeakPassword,
            msg,
        );
        e.fields.push(crate::error::FieldError {
            path: "password".into(),
            message: msg.into(),
        });
        e
    };
    if password.len() < MIN_PASSWORD_LEN {
        return Err(weak(&format!(
            "password must be at least {MIN_PASSWORD_LEN} characters"
        )));
    }
    if password.len() > MAX_PASSWORD_LEN {
        return Err(weak(&format!(
            "password must be at most {MAX_PASSWORD_LEN} bytes"
        )));
    }
    let lower = password.to_lowercase();
    let mut chars = lower.chars();
    let first = chars.next();
    if chars.all(|c| Some(c) == first) {
        return Err(weak("password must not be one repeated character"));
    }
    let distinct: std::collections::BTreeSet<char> = lower.chars().collect();
    if distinct.len() < 4 {
        return Err(weak("password is too repetitive"));
    }
    let stripped: String = lower.chars().filter(|c| c.is_alphanumeric()).collect();
    if WEAK.iter().any(|w| lower == *w || stripped == *w) || is_sequence(&stripped) {
        return Err(weak("password is a well-known weak value"));
    }
    let user = username.to_lowercase();
    if !user.is_empty() && (lower == user || (user.len() >= 4 && lower.contains(&user))) {
        return Err(weak("password must not contain the username"));
    }
    Ok(())
}

fn is_sequence(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < MIN_PASSWORD_LEN {
        return false;
    }
    let up = b
        .windows(2)
        .all(|w| w[1] == w[0].wrapping_add(1) || (w[0] == b'9' && w[1] == b'0'));
    let down = b
        .windows(2)
        .all(|w| w[0] == w[1].wrapping_add(1) || (w[0] == b'0' && w[1] == b'9'));
    up || down
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy() {
        assert!(check_policy("short", "u").is_err());
        assert!(check_policy("aaaaaaaaaaaaaaa", "u").is_err());
        assert!(check_policy("password1234", "u").is_err());
        assert!(check_policy("1234567890123", "u").is_err());
        assert!(check_policy("alice-alice-alice", "alice").is_err());
        assert!(check_policy("correct horse battery staple", "alice").is_ok());
    }

    #[test]
    fn floor_enforced() {
        assert!(PasswordParams::new(1024, 1, 1).is_err());
        assert!(PasswordParams::new(19 * 1024, 2, 1).is_ok());
    }

    #[tokio::test]
    async fn hash_and_verify() {
        let h = PasswordHasher::new(PasswordParams::insecure_for_tests());
        let phc = h.hash("correct horse battery").await.unwrap();
        assert!(phc.starts_with("$argon2id$v=19$"));
        assert!(h.verify("correct horse battery", &phc).await.unwrap());
        assert!(!h.verify("wrong", &phc).await.unwrap());
        assert!(!h.verify("x", "not a phc").await.unwrap());
    }

    #[test]
    fn default_params_are_argon2id_64mib() {
        let p = PasswordParams::default();
        assert_eq!((p.memory_kib, p.iterations, p.parallelism), (65536, 3, 1));
    }
}
