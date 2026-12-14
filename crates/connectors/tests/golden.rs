//! Pins the webhook wire format byte-for-byte (body and signature) for a fixed request, so
//! refactors cannot change what receivers already verify.

mod common;

use common::*;
use sfd_connectors::payload::{PayloadLimits, RedactionPolicy, encode_finding_event};
use sfd_connectors::signing::{SigningKey, signature_header};
use sfd_contracts::canonical::sha256_hex;

fn encode(policy: RedactionPolicy, test: bool) -> Vec<u8> {
    let mut req = request(finding());
    req.synthetic_test = test;
    encode_finding_event(
        &req,
        &policy,
        &PayloadLimits {
            max_field_chars: 8192,
            max_body_bytes: 1024 * 1024,
        },
    )
    .unwrap()
    .body
}

#[test]
fn webhook_body_and_signature_are_stable() {
    let body = encode(RedactionPolicy::default(), false);
    let redacted = encode(
        RedactionPolicy {
            max_classification: sfd_contracts::EffectiveClassification::Public,
            on_exceed: sfd_connectors::RedactionAction::Mark,
        },
        true,
    );
    let key = SigningKey::from_secret(SECRET_A.as_bytes()).unwrap();
    let sig = signature_header(&[key], "evt_5f2c9a0d1e", now().timestamp(), &body);
    let got = format!("{} {} {}", sha256_hex(&body), sha256_hex(&redacted), sig);
    println!("GOLDEN {got}");
    assert_eq!(got, GOLDEN);
}

const GOLDEN: &str = "06f565795959d6fe7d79224ae3cb6263368d55acecdb3dd72763308b80f9dd36 \
                      6512781549bf0f7fe7b8eead2eedf08ed5d430fdccafc2ec53190213a6bedc25 \
                      v1,6UNxW3T+iXj+/8HJTcMnoddZFU9d8E4rjh40oHMKCws=";

#[test]
fn origin_constants_match_the_webhook_body() {
    use sfd_connectors::origin::webhook as w;
    let body: serde_json::Value =
        serde_json::from_slice(&encode(RedactionPolicy::default(), false)).unwrap();
    assert_eq!(body.pointer(w::DEPLOYMENT_ID).unwrap(), "dep-lab-1");
    assert_eq!(body.pointer(w::FINDING_ID).unwrap(), "fnd_001");
    assert_eq!(body.pointer(w::REVISION).unwrap(), 1);
    assert_eq!(body.pointer(w::EVENT_ID).unwrap(), "evt_5f2c9a0d1e");
    assert!(
        body.pointer(w::SOURCE)
            .unwrap()
            .as_str()
            .unwrap()
            .starts_with(w::SOURCE_PREFIX)
    );
}
