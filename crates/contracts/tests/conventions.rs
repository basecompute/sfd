use sfd_contracts::{
    Classification, Confidence, ConfidenceLevel, ContractError, EffectiveClassification,
    SchemaVersion, Severity,
};

use Classification::{Confidential, Internal, Public, Restricted, Unknown};

#[test]
fn severity_is_ordered() {
    use Severity::*;
    assert!(Info < Low && Low < Medium && Medium < High && High < Critical);
    let mut v = vec![Critical, Info, High, Low, Medium];
    v.sort();
    assert_eq!(v, Severity::ALL.to_vec());
    assert_eq!(serde_json::to_string(&Critical).unwrap(), "\"critical\"");
    assert_eq!("medium".parse::<Severity>().unwrap(), Medium);
    assert!("warning".parse::<Severity>().is_err());
    assert!(serde_json::from_str::<Severity>("\"warning\"").is_err());
}

#[test]
fn confidence_serialises_and_defaults_uncalibrated() {
    assert!(ConfidenceLevel::Low < ConfidenceLevel::Medium);
    assert!(ConfidenceLevel::Medium < ConfidenceLevel::High);
    let c: Confidence = serde_json::from_str(r#"{"level":"high"}"#).unwrap();
    assert_eq!(c, Confidence::uncalibrated(ConfidenceLevel::High));
    assert_eq!(
        serde_json::to_string(&c).unwrap(),
        r#"{"level":"high","calibrated":false}"#
    );
}

#[test]
fn classification_effective_treats_unknown_as_restricted() {
    assert_eq!(Unknown.effective(), EffectiveClassification::Restricted);
    assert_eq!(Restricted.effective(), EffectiveClassification::Restricted);
    assert!(Public.effective() < Internal.effective());
    assert!(Internal.effective() < Confidential.effective());
    assert!(Confidential.effective() < Restricted.effective());
    assert!(Confidential.effective() < Unknown.effective());
}

#[test]
fn classification_join_takes_the_highest() {
    assert_eq!(Public.join(Internal), Internal);
    assert_eq!(Confidential.join(Internal), Confidential);
    assert_eq!(Public.join(Unknown), Unknown);
    assert_eq!(Unknown.join(Confidential), Unknown);
    assert_eq!(Restricted.join(Unknown), Restricted);
    assert_eq!(Unknown.join(Restricted), Restricted);
    assert_eq!(Unknown.join(Unknown), Unknown);
    assert_eq!(
        Classification::join_all([Public, Internal, Public]),
        Internal
    );
    assert_eq!(
        Classification::join_all([Public, Unknown, Internal]),
        Unknown
    );
    assert_eq!(
        Classification::join_all([]),
        Unknown,
        "no parts is not public"
    );
    let all = [Public, Internal, Confidential, Restricted, Unknown];
    for a in all {
        for b in all {
            assert_eq!(a.join(b), b.join(a), "{a} join {b}");
            assert!(a.join(b).effective() >= a.effective());
            assert!(a.join(b).effective() >= b.effective());
        }
    }
}

#[test]
fn classification_policy_helpers() {
    assert!(Internal.permits(EffectiveClassification::Confidential));
    assert!(!Confidential.permits(EffectiveClassification::Internal));
    assert!(!Unknown.permits(EffectiveClassification::Confidential));
    assert!(Unknown.permits(EffectiveClassification::Restricted));

    assert_eq!(Internal.raise_to(Confidential), Ok(Confidential));
    assert_eq!(Internal.raise_to(Internal), Ok(Internal));
    assert!(Confidential.raise_to(Internal).is_err());
    assert_eq!(Unknown.raise_to(Restricted), Ok(Restricted));
    assert!(
        Unknown.raise_to(Internal).is_err(),
        "unknown is restricted: cannot be lowered"
    );
}

#[test]
fn classification_unrecognised_labels_deserialise_as_unknown() {
    for (json, expected) in [
        (r#""public""#, Public),
        (r#""internal""#, Internal),
        (r#""confidential""#, Confidential),
        (r#""restricted""#, Restricted),
        (r#""unknown""#, Unknown),
        (r#""secret""#, Unknown),
        (r#""Internal""#, Unknown),
        (r#""""#, Unknown),
        ("null", Unknown),
        ("3", Unknown),
        ("[1]", Unknown),
        (r#"{"a":1}"#, Unknown),
    ] {
        let c: Classification = serde_json::from_str(json).unwrap();
        assert_eq!(c, expected, "{json}");
    }
    assert_eq!(
        serde_json::to_string(&Confidential).unwrap(),
        "\"confidential\""
    );
    assert_eq!(serde_json::to_string(&Unknown).unwrap(), "\"unknown\"");
}

#[test]
fn schema_version_parses_and_checks_major() {
    let v: SchemaVersion = serde_json::from_str("\"1.7\"").unwrap();
    assert_eq!(v, SchemaVersion::new(1, 7));
    assert!(v.check_supported().is_ok());
    assert_eq!(
        serde_json::to_string(&SchemaVersion::CURRENT).unwrap(),
        "\"1.0\""
    );
    let v2: SchemaVersion = "2.0".parse().unwrap();
    assert!(matches!(
        v2.check_supported(),
        Err(ContractError::UnsupportedSchemaVersion {
            supported_major: 1,
            ..
        })
    ));
    for bad in ["1", "1.", ".1", "a.b", "1.0.0", "-1.0", ""] {
        assert!(bad.parse::<SchemaVersion>().is_err(), "{bad}");
    }
}
