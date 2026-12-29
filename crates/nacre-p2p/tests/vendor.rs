//! Offline vendor integrity, including reversal to the pinned upstream hashes.
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

fn sidecar_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sidecar")
}

fn hash(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn manifest(directory: &Path) -> Value {
    serde_json::from_slice(&fs::read(directory.join("VENDOR.json")).unwrap()).unwrap()
}

fn reverse_imports(mut source: String, rewrites: &Value) -> String {
    if let Some(rewrites) = rewrites.as_array() {
        for rewrite in rewrites.iter().rev() {
            let before = rewrite["from"].as_str().unwrap();
            let after = rewrite["to"].as_str().unwrap();
            source = source.replace(after, before);
        }
    }
    source
}

// Reverse a recorded gator patch. Each hunk must match its
// full line context at the declared offset. Work backwards to keep offsets
// valid while reverting earlier and later inserts/deletes.
fn reverse_patch(source: &str, patch: &str) -> String {
    let mut source: Vec<&str> = source.split_inclusive('\n').collect();
    let mut hunks: Vec<(usize, Vec<&str>, Vec<&str>)> = Vec::new();
    for line in patch.split_inclusive('\n') {
        if line.starts_with("@@ ") {
            let new_range = line
                .split_whitespace()
                .nth(2)
                .unwrap()
                .strip_prefix('+')
                .unwrap();
            let (start, count) = new_range.split_once(',').unwrap_or((new_range, "1"));
            let start: usize = start.parse().unwrap();
            // An empty new range is positioned after this many lines.
            hunks.push((start - usize::from(count != "0"), Vec::new(), Vec::new()));
        } else if let Some((_, old, new)) = hunks.last_mut() {
            match line.as_bytes()[0] {
                b' ' => {
                    old.push(&line[1..]);
                    new.push(&line[1..]);
                }
                b'+' => new.push(&line[1..]),
                b'-' => old.push(&line[1..]),
                _ => panic!("unexpected pinned patch line"),
            }
        }
    }
    for (start, old, new) in hunks.into_iter().rev() {
        assert_eq!(&source[start..start + new.len()], new);
        source.splice(start..start + new.len(), old);
    }
    source.concat()
}

#[test]
fn sidechannel_matches_pinned_upstream_and_recorded_rewrites() {
    let base = sidecar_dir();
    let directory = base.join("vendor/intercom-sidechannel");
    let manifest = manifest(&directory);
    assert_eq!(
        manifest["commit"],
        "67d6e5f2df294c8b3a186e385616b40dbbfeef24"
    );
    assert_eq!(manifest["release"], "Intercom 0.0.17");
    assert_eq!(
        manifest["gatorCommit"],
        "3fa7471fbf4ec81a1979aa15f74d44a779eb3619"
    );
    assert_eq!(manifest["gatorRelease"], "intercom-gator 0.1.61");
    let files = manifest["files"].as_object().unwrap();
    assert_eq!(
        files.keys().map(String::as_str).collect::<Vec<_>>(),
        [
            "channel-options.js",
            "index.js",
            "managed.js",
            "pow.js",
            "seen.js"
        ]
    );
    for (name, entry) in files {
        let bytes = fs::read(directory.join(name)).unwrap();
        assert_eq!(
            hash(&bytes),
            entry["vendoredSha256"].as_str().unwrap(),
            "{name}"
        );
        let gator = reverse_imports(String::from_utf8(bytes).unwrap(), &entry["importRewrites"]);
        let gator_hash = entry["gatorSha256"]
            .as_str()
            .unwrap_or_else(|| entry["vendoredSha256"].as_str().unwrap());
        assert_eq!(hash(&gator), gator_hash, "{name} gator source");
        let mut upstream = gator;
        if let Some(patch_path) = entry["patch"].as_str() {
            let patch = fs::read_to_string(base.join(patch_path)).unwrap();
            assert_eq!(hash(&patch), entry["patchSha256"].as_str().unwrap());
            upstream = reverse_patch(&upstream, &patch);
        }
        upstream = reverse_imports(upstream, &manifest["gatorImportRewrites"]);
        assert_eq!(
            hash(upstream),
            entry["upstreamSha256"].as_str().unwrap(),
            "{name} upstream source"
        );
    }
    for (name, digest) in manifest["supportFiles"].as_object().unwrap() {
        assert_eq!(
            hash(fs::read(directory.join(name)).unwrap()),
            digest.as_str().unwrap(),
            "{name}"
        );
    }
}

#[test]
fn blind_relay_matches_recorded_gator_copy() {
    let directory = sidecar_dir().join("vendor/intercom-blind-relay");
    let manifest = manifest(&directory);
    assert_eq!(
        manifest["commit"],
        "3fa7471fbf4ec81a1979aa15f74d44a779eb3619"
    );
    assert_eq!(manifest["release"], "intercom-gator 0.1.61");
    let files = manifest["files"].as_object().unwrap();
    assert_eq!(
        files.keys().map(String::as_str).collect::<Vec<_>>(),
        ["README.md", "config.js", "feature.js", "index.js"]
    );
    for (name, entry) in files {
        assert_eq!(
            hash(fs::read(directory.join(name)).unwrap()),
            entry["vendoredSha256"].as_str().unwrap(),
            "{name}"
        );
    }
    // The upstream repository's own notice, which covers the relay at the
    // pinned commit, ships beside the copy.
    assert_eq!(manifest["license"], "MIT");
    let support = manifest["supportFiles"].as_object().unwrap();
    assert_eq!(
        support.keys().map(String::as_str).collect::<Vec<_>>(),
        ["LICENSE.md"]
    );
    for (name, digest) in support {
        assert_eq!(
            hash(fs::read(directory.join(name)).unwrap()),
            digest.as_str().unwrap(),
            "{name}"
        );
    }
}
