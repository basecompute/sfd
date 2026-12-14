//! Webhook signatures: the Standard Webhooks scheme (<https://www.standardwebhooks.com/>), version
//! `v1` (HMAC-SHA256), so receivers can use existing verification libraries.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::fmt;
use std::time::Duration;

use crate::secret::SecretBytes;

pub const HEADER_ID: &str = "webhook-id";
pub const HEADER_TIMESTAMP: &str = "webhook-timestamp";
pub const HEADER_SIGNATURE: &str = "webhook-signature";
pub const SIGNATURE_VERSION: &str = "v1";
pub const MIN_KEY_BYTES: usize = 16;
pub const DEFAULT_TOLERANCE: Duration = Duration::from_secs(300);

type HmacSha256 = Hmac<Sha256>;

/// A signing key derived from a secret value.
pub struct SigningKey(SecretBytes);

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningKey(<redacted>)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    #[error("whsec_ secret is not valid base64")]
    BadBase64,
    #[error("signing key is shorter than 16 bytes")]
    TooShort,
}

impl SigningKey {
    /// Derives the key from a secret value (see module docs).
    pub fn from_secret(secret: &[u8]) -> Result<Self, KeyError> {
        let key = match secret.strip_prefix(b"whsec_") {
            Some(b64) => SecretBytes::new(B64.decode(b64).map_err(|_| KeyError::BadBase64)?),
            None => SecretBytes::new(secret.to_vec()),
        };
        if key.len() < MIN_KEY_BYTES {
            return Err(KeyError::TooShort);
        }
        Ok(Self(key))
    }

    fn mac(&self, id: &str, timestamp: i64, body: &[u8]) -> HmacSha256 {
        let mut mac = <HmacSha256 as KeyInit>::new_from_slice(self.0.expose())
            .unwrap_or_else(|_| unreachable!("HMAC accepts any key length"));
        mac.update(id.as_bytes());
        mac.update(b".");
        mac.update(timestamp.to_string().as_bytes());
        mac.update(b".");
        mac.update(body);
        mac
    }

    /// `v1,<base64>` for one key.
    pub fn sign(&self, id: &str, timestamp: i64, body: &[u8]) -> String {
        let tag = self.mac(id, timestamp, body).finalize().into_bytes();
        format!("{SIGNATURE_VERSION},{}", B64.encode(tag))
    }

    fn verify_tag(&self, id: &str, timestamp: i64, body: &[u8], tag: &[u8]) -> bool {
        // Constant-time comparison.
        self.mac(id, timestamp, body).verify_slice(tag).is_ok()
    }
}

/// The `webhook-signature` header value: one `v1,<sig>` per key, space-separated, in key order.
pub fn signature_header(keys: &[SigningKey], id: &str, timestamp: i64, body: &[u8]) -> String {
    keys.iter()
        .map(|k| k.sign(id, timestamp, body))
        .collect::<Vec<_>>()
        .join(" ")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    #[error("no usable verification secret: {0}")]
    Key(#[from] KeyError),
    #[error("webhook-timestamp is not an integer")]
    BadTimestamp,
    #[error("webhook-timestamp is outside the tolerance window")]
    TimestampOutOfTolerance,
    #[error("no signature matches")]
    NoMatch,
}

/// Reference verification for receivers.
pub fn verify(
    secrets: &[&[u8]],
    id: &str,
    timestamp: &str,
    signature_header: &str,
    body: &[u8],
    now: DateTime<Utc>,
    tolerance: Duration,
) -> Result<(), VerifyError> {
    let ts: i64 = timestamp
        .trim()
        .parse()
        .map_err(|_| VerifyError::BadTimestamp)?;
    let skew = now.timestamp().abs_diff(ts);
    if skew > tolerance.as_secs() {
        return Err(VerifyError::TimestampOutOfTolerance);
    }
    let keys = secrets
        .iter()
        .map(|s| SigningKey::from_secret(s))
        .collect::<Result<Vec<_>, _>>()?;
    for part in signature_header.split(' ') {
        let Some((version, sig)) = part.split_once(',') else {
            continue;
        };
        if version != SIGNATURE_VERSION {
            continue;
        }
        let Ok(tag) = B64.decode(sig) else {
            continue;
        };
        if keys.iter().any(|k| k.verify_tag(id, ts, body, &tag)) {
            return Ok(());
        }
    }
    Err(VerifyError::NoMatch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn standard_webhooks_vector() {
        let key = SigningKey::from_secret(b"whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw").unwrap();
        let sig = key.sign(
            "msg_p5jXN8AQM9LWM0D4loKWxJek",
            1614265330,
            br#"{"test": 2432232314}"#,
        );
        assert_eq!(sig, "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=");
    }

    #[test]
    fn verify_round_trip_and_tamper() {
        let now = Utc.with_ymd_and_hms(2026, 12, 12, 6, 0, 0).unwrap();
        let ts = now.timestamp();
        let secret: &[u8] = b"0123456789abcdef0123";
        let key = SigningKey::from_secret(secret).unwrap();
        let header = signature_header(&[key], "evt_1", ts, b"{}");
        let v = |id: &str, t: &str, body: &[u8]| {
            verify(&[secret], id, t, &header, body, now, DEFAULT_TOLERANCE)
        };
        assert_eq!(v("evt_1", &ts.to_string(), b"{}"), Ok(()));
        assert_eq!(
            v("evt_2", &ts.to_string(), b"{}"),
            Err(VerifyError::NoMatch)
        );
        assert_eq!(
            v("evt_1", &(ts + 1).to_string(), b"{}"),
            Err(VerifyError::NoMatch)
        );
        assert_eq!(
            v("evt_1", &ts.to_string(), b"{ }"),
            Err(VerifyError::NoMatch)
        );
        let late = now + chrono::Duration::minutes(10);
        assert_eq!(
            verify(
                &[secret],
                "evt_1",
                &ts.to_string(),
                &header,
                b"{}",
                late,
                DEFAULT_TOLERANCE
            ),
            Err(VerifyError::TimestampOutOfTolerance)
        );
    }

    #[test]
    fn short_keys_rejected_and_debug_redacted() {
        assert_eq!(
            SigningKey::from_secret(b"short").unwrap_err(),
            KeyError::TooShort
        );
        let k = SigningKey::from_secret(b"a-long-enough-secret-value").unwrap();
        assert_eq!(format!("{k:?}"), "SigningKey(<redacted>)");
    }
}
