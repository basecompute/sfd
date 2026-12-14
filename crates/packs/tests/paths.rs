//! Safe path handling and the content hash.

mod support;

use std::path::Path;

use sfd_packs::{ErrorKind, LoadLimits, LoadedPack, PackErrors, PackFiles};
use support::*;

fn write_pack(dir: &Path, files: &[(String, String)]) {
    for (p, c) in files {
        let path = dir.join(p);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, c).unwrap();
    }
}

fn load_err(dir: &Path) -> PackErrors {
    LoadedPack::load(dir).expect_err("expected rejection")
}

#[test]
fn a_symlinked_file_is_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("test-pack");
    write_pack(&dir, &monitor_pack_files(&[]));
    let outside = tmp.path().join("secret.yaml");
    std::fs::write(&outside, "kind: preset\n").unwrap();
    std::os::unix::fs::symlink(&outside, dir.join("detectors/link.yaml")).unwrap();
    let e = load_err(&dir);
    let x = e
        .iter()
        .find(|x| x.kind == ErrorKind::Path)
        .expect("path error");
    assert_eq!(x.file.as_deref(), Some("detectors/link.yaml"));
    assert!(x.message.contains("symlink"), "{x}");
}

#[test]
fn a_symlinked_directory_and_root_are_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("test-pack");
    write_pack(&dir, &monitor_pack_files(&[]));
    let elsewhere = tmp.path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, dir.join("fixtures")).unwrap();
    let e = load_err(&dir);
    assert!(
        e.iter()
            .any(|x| x.kind == ErrorKind::Path && x.file.as_deref() == Some("fixtures")),
        "{e}"
    );

    let link = tmp.path().join("pack-link");
    std::os::unix::fs::symlink(&dir, &link).unwrap();
    let e = load_err(&link);
    assert!(
        e.iter()
            .any(|x| x.kind == ErrorKind::Path && x.message.contains("root is a symlink")),
        "{e}"
    );
}

#[test]
fn references_cannot_escape_the_pack_root() {
    let fixture = "id: f\ndescription: Escape attempt.\ndata: synthetic\nformat: raw\ninputs:\n  - {file: ../../../etc/passwd.jsonl, source_id: s, mapping_file: m.yaml}\n";
    let e = mem_pack(monitor_pack_files(&[("fixtures/f.yaml", fixture)])).unwrap_err();
    let x = e
        .iter()
        .find(|x| x.kind == ErrorKind::Path)
        .expect("path error");
    assert_eq!(x.file.as_deref(), Some("fixtures/f.yaml"));
    assert_eq!(x.path.as_deref(), Some("inputs[0].file"));
    assert!(x.message.contains(".."), "{x}");

    let fixture = "id: f\ndescription: Absolute path.\ndata: synthetic\nformat: raw\ninputs:\n  - {file: /etc/passwd, source_id: s, mapping_file: m.yaml}\n";
    let e = mem_pack(monitor_pack_files(&[("fixtures/f.yaml", fixture)])).unwrap_err();
    assert!(
        e.iter()
            .any(|x| x.kind == ErrorKind::Path && x.message.contains("relative")),
        "{e}"
    );

    let sigma = "kind: sigma-rules\nid: s\nversion: 1\nrules: [../manifest.yaml]\nmapping: {logsources: []}\n";
    let mut files = monitor_pack_files(&[("detectors/s.yaml", sigma)]);
    files.retain(|(k, _)| k != "manifest.yaml");
    files.push((
        "manifest.yaml".into(),
        manifest("test-pack", "")
            .replace("detector_presets:", "detectors: [s]\n  detector_presets:"),
    ));
    let e = mem_pack(files).unwrap_err();
    assert!(
        e.iter()
            .any(|x| x.kind == ErrorKind::Path && x.path.as_deref() == Some("rules[0]")),
        "{e}"
    );
}

#[test]
fn only_data_files_in_known_places() {
    for (path, why) in [
        ("detectors/run.sh", "file type"),
        ("tools/x.yaml", "unknown top-level directory"),
        ("detectors/.hidden.yaml", "not allowed"),
        ("notes.txt", "unknown top-level file"),
        ("detectors/plugin.wasm", "file type"),
    ] {
        let e = mem_pack(monitor_pack_files(&[(path, "x")])).unwrap_err();
        let x = e
            .iter()
            .find(|x| x.kind == ErrorKind::Path)
            .unwrap_or_else(|| panic!("{path}: {e}"));
        assert!(x.message.contains(why), "{path}: {x}");
        assert_eq!(x.file.as_deref(), Some(path));
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("test-pack");
    write_pack(
        &dir,
        &monitor_pack_files(&[("detectors/run.sh", "echo hi")]),
    );
    let e = load_err(&dir);
    assert!(
        e.iter()
            .any(|x| x.kind == ErrorKind::Path && x.file.as_deref() == Some("detectors/run.sh"))
    );
}

#[test]
fn size_and_count_limits() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("test-pack");
    write_pack(&dir, &monitor_pack_files(&[]));
    let small = LoadLimits {
        max_file_bytes: 64,
        ..LoadLimits::default()
    };
    let e = LoadedPack::load_with(&dir, &small).err().unwrap();
    assert!(e.iter().any(|x| x.kind == ErrorKind::Limit), "{e}");
    let few = LoadLimits {
        max_files: 2,
        ..LoadLimits::default()
    };
    let e = LoadedPack::load_with(&dir, &few).err().unwrap();
    assert!(e.iter().any(|x| x.kind == ErrorKind::Limit), "{e}");
}

#[test]
fn unreferenced_data_files_are_errors() {
    let e = mem_pack(monitor_pack_files(&[("fixtures/orphan.jsonl", "{}\n")])).unwrap_err();
    let x = e
        .iter()
        .find(|x| x.kind == ErrorKind::Reference)
        .expect("reference error");
    assert_eq!(x.file.as_deref(), Some("fixtures/orphan.jsonl"));
}

#[test]
fn pack_hash_is_stable_and_line_ending_independent() {
    let a = must_load("network-security");
    let b = must_load("network-security");
    assert_eq!(a.content_hash(), b.content_hash());
    assert!(a.content_hash().starts_with("sha256:") && a.content_hash().len() == 7 + 64);

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("network-security");
    copy_tree(&pack_dir("network-security"), &dir);
    let manifest = std::fs::read_to_string(dir.join("manifest.yaml")).unwrap();
    std::fs::write(dir.join("manifest.yaml"), manifest.replace('\n', "\r\n")).unwrap();
    let readme = std::fs::read_to_string(dir.join("README.md")).unwrap();
    std::fs::write(dir.join("README.md"), readme.replace('\n', "\r\n")).unwrap();
    let c = LoadedPack::load(&dir).unwrap();
    assert_eq!(a.content_hash(), c.content_hash());

    std::fs::write(dir.join("README.md"), readme.replace("pack", "PACK")).unwrap();
    let d = LoadedPack::load(&dir).unwrap();
    assert_ne!(a.content_hash(), d.content_hash());

    let files: Vec<(String, String)> = a
        .files()
        .iter()
        .map(|(p, c)| (p.to_string(), c.to_string()))
        .collect();
    let m = PackFiles::from_memory("x", files, &LoadLimits::default()).unwrap();
    assert_eq!(m.content_hash(), a.content_hash());
}

#[test]
fn evaluation_material_never_blocks_a_runtime_load() {
    for id in [
        "network-security",
        "compute-infrastructure",
        "ai-operations",
    ] {
        let full = must_load(id);
        let runtime = sfd_packs::LoadedPack::load_runtime(pack_dir(id)).unwrap();
        assert_eq!(full.content_hash(), runtime.content_hash(), "{id}");
        assert!(!full.fixtures().is_empty() && !full.evaluations().is_empty());
        assert!(runtime.fixtures().is_empty() && runtime.evaluations().is_empty());
        assert_eq!(full.plan(), runtime.plan(), "{id}: the same compiled plan");
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("network-security");
    copy_tree(&pack_dir("network-security"), &root);
    std::fs::remove_file(root.join("fixtures/exfil-burst.conn.jsonl")).unwrap();
    std::fs::write(
        root.join("evaluations/broken.yaml"),
        "fixture: [not, a, string\n",
    )
    .unwrap();
    let e = sfd_packs::LoadedPack::load(&root).unwrap_err();
    assert!(
        e.0.iter()
            .any(|x| x.file.as_deref() == Some("evaluations/broken.yaml")),
        "{e:?}"
    );
    let p = sfd_packs::LoadedPack::load_runtime(&root).unwrap();
    assert_eq!(
        p.content_hash(),
        must_load("network-security").content_hash()
    );
    let set = sfd_packs::PackSet::load_dir_runtime(dir.path()).unwrap();
    assert!(set.failures.is_empty());
    std::fs::remove_file(root.join("evaluations/broken.yaml")).unwrap();
    let e = sfd_packs::LoadedPack::load(&root).unwrap_err();
    assert!(
        e.0.iter()
            .any(|x| x.message.contains("exfil-burst.conn.jsonl")),
        "{e:?}"
    );
    let p = sfd_packs::LoadedPack::load_runtime(&root).unwrap();
    assert_eq!(
        p.content_hash(),
        must_load("network-security").content_hash()
    );
    let set = sfd_packs::PackSet::load_dir_runtime(dir.path()).unwrap();
    assert!(set.failures.is_empty());
}
