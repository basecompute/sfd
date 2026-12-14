//! The checked-in synthetic fixture data equals the deterministic generator's output.

mod support;

#[test]
fn checked_in_fixtures_match_the_generator() {
    let files = support::generator::generate_all();
    let regenerate = std::env::var("SFD_REGENERATE_PACK_FIXTURES").is_ok_and(|v| v == "1");
    let root = support::packs_dir();
    let mut stale = Vec::new();
    for f in &files {
        let path = root.join(&f.path);
        if regenerate {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, &f.content).unwrap();
            continue;
        }
        match std::fs::read_to_string(&path) {
            Ok(c) if c == f.content => {}
            _ => stale.push(f.path.clone()),
        }
    }
    assert!(
        stale.is_empty(),
        "fixtures differ from the generator (run with SFD_REGENERATE_PACK_FIXTURES=1): {stale:?}"
    );
}

#[test]
fn generator_is_deterministic() {
    let a = support::generator::generate_all();
    let b = support::generator::generate_all();
    assert_eq!(a.len(), b.len());
    for (x, y) in a.iter().zip(&b) {
        assert_eq!(x.path, y.path);
        assert_eq!(x.content, y.content);
    }
}
