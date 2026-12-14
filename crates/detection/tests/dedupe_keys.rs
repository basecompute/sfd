use sfd_contracts::DetectorId;
use sfd_detection::engine::dedupe_key;

fn d() -> DetectorId {
    DetectorId::new("net--volume").unwrap()
}

fn k(key: &str, suffix: &str) -> String {
    dedupe_key(&d(), key, suffix).as_str().to_string()
}

#[test]
fn ordinary_keys_keep_their_readable_form() {
    assert_eq!(k("host:h1", "rise"), "net--volume:host:h1:rise");
    assert_eq!(
        k("host:h1|destination:d7", "periodic"),
        "net--volume:host:h1|destination:d7:periodic"
    );
    assert_eq!(
        k("host:10.0.0.13", "evil.example"),
        "net--volume:host:10.0.0.13:evil.example"
    );
}

#[test]
fn long_keys_cannot_be_spelled_by_short_ones() {
    let long = format!("host:{}", "x".repeat(450));
    let hashed = k(&long, "rise");
    assert!(hashed.len() <= 512);
    // Whatever the hashed form looks like, a short key spelling its middle part must not reproduce
    // it.
    let middle = hashed
        .strip_prefix("net--volume:")
        .unwrap()
        .rsplit_once(':')
        .map_or(hashed.as_str(), |(m, _)| m)
        .to_string();
    assert_ne!(k(&middle, "rise"), hashed);
    // Two different long keys never share a form.
    let other = format!("host:{}y", "x".repeat(449));
    assert_ne!(k(&other, "rise"), hashed);
}

#[test]
fn no_rewriting_aliases() {
    assert_ne!(k("host:a\u{1}", "rise"), k("host:a_", "rise"));
    assert_ne!(k("host:a", "rise "), k("host:a", "rise"));
    assert_ne!(k("host:a", " x"), k("host:a", "x"));
}

#[test]
fn separators_in_values_do_not_alias() {
    assert_ne!(k("host:a", "b:x"), k("host:a:b", "x"));
}

#[test]
fn long_suffixes_do_not_collapse_keys() {
    let v = "v".repeat(600);
    let a = k("host:a", &v);
    let b = k("host:b", &v);
    assert_ne!(a, b);
    assert_ne!(a, "sfd-detection");
    assert!(a.len() <= 512 && b.len() <= 512);
    assert_ne!(k("other-det-key", &v), a);
}

#[test]
fn a_hostile_corpus_has_no_collisions() {
    let mut seen = std::collections::BTreeMap::new();
    let parts = [
        "",
        "a",
        "a:b",
        ":",
        "#",
        "h0123456789abcdef",
        " a",
        "a ",
        "\u{1}",
        "x".repeat(300).as_str().to_owned().leak(),
    ];
    for key in parts.iter().map(|p| format!("host:{p}")) {
        for suffix in parts {
            if suffix.is_empty() {
                continue;
            }
            let out = k(&key, suffix);
            if let Some(prev) = seen.insert(out.clone(), (key.clone(), suffix.to_string())) {
                panic!("{out:?} from both {prev:?} and {:?}", (key, suffix));
            }
        }
    }
}
