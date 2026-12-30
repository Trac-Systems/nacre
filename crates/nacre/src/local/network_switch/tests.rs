//! The replaced-network record, the selection before any write, the pinned
//! pair and the crash-safe move. Every record here is a fixture; no test
//! reaches a release host.

use super::*;

fn fixture_json() -> serde_json::Value {
    serde_json::json!({
        "version": 1,
        "network": 1,
        "tag": "v0.0.11",
        "source_revision": "11".repeat(32),
        "genesis": "22".repeat(32),
        "bundle_bytes": 4096,
        "bundle_sha256": "33".repeat(32),
        "inventory_bytes": 512,
        "inventory_sha256": "44".repeat(32),
        "replaced": ["55".repeat(32), "66".repeat(32)],
    })
}

fn parse(value: &serde_json::Value) -> Result<Record, &'static str> {
    Record::parse(&serde_json::to_vec(value).unwrap())
}

#[test]
fn embedded_record_is_valid_and_names_this_release() {
    let record = Record::embedded().unwrap();
    assert_eq!(record.network, 1);
    assert_eq!(record.tag, format!("v{}", env!("CARGO_PKG_VERSION")));
    assert_eq!(record.replaced.len(), 3);
    assert!(!record.replaced.contains(&record.genesis));
}

#[test]
fn record_parses_a_fixture_and_refuses_each_malformed_field() {
    let record = parse(&fixture_json()).unwrap();
    assert_eq!(record.tag, "v0.0.11");
    assert_eq!(record.genesis, [0x22; 32]);
    assert_eq!(record.replaced, vec![[0x55; 32], [0x66; 32]]);

    let changed = |key: &str, value: serde_json::Value| {
        let mut json = fixture_json();
        json[key] = value;
        parse(&json)
    };
    assert!(changed("version", 2.into()).is_err());
    assert!(changed("network", 2.into()).is_err());
    for tag in [
        "0.0.11",
        "v0.0",
        "v0.0.011",
        "v0.0.1-rc",
        "v0.0.11 ",
        "V0.0.11",
    ] {
        assert!(changed("tag", tag.into()).is_err(), "{tag}");
    }
    for hash in [
        "AA".repeat(32),
        "aa".repeat(31),
        "gg".repeat(32),
        String::new(),
    ] {
        assert!(changed("genesis", hash.clone().into()).is_err(), "{hash}");
        assert!(changed("bundle_sha256", hash.clone().into()).is_err());
        assert!(changed("replaced", serde_json::json!([hash])).is_err());
    }
    // A repeated source, a self-map and a listed record without pins.
    assert!(
        changed(
            "replaced",
            serde_json::json!(["55".repeat(32), "55".repeat(32)])
        )
        .is_err()
    );
    assert!(changed("replaced", serde_json::json!(["22".repeat(32)])).is_err());
    assert!(changed("bundle_bytes", 0.into()).is_err());
    assert!(changed("inventory_bytes", (65u64 << 20).into()).is_err());
    // With no source the pins are inert.
    let mut empty = fixture_json();
    empty["replaced"] = serde_json::json!([]);
    empty["bundle_bytes"] = 0.into();
    assert!(parse(&empty).unwrap().replaced.is_empty());

    // Missing, unknown and duplicate fields.
    let mut missing = fixture_json();
    missing.as_object_mut().unwrap().remove("tag");
    assert!(parse(&missing).is_err());
    let mut unknown = fixture_json();
    unknown["url"] = "https://example.invalid/".into();
    assert!(parse(&unknown).is_err());
    let text = serde_json::to_string(&fixture_json()).unwrap();
    let duplicate = text.replacen("\"version\":1", "\"version\":1,\"version\":1", 1);
    assert_ne!(duplicate, text);
    assert!(Record::parse(duplicate.as_bytes()).is_err());
    assert!(Record::parse(&vec![b' '; MAX_RECORD_BYTES + 1]).is_err());
}

#[cfg(unix)]
#[test]
fn redirects_go_only_to_the_release_asset_host() {
    use assets::redirect_allowed;

    for url in [
        "https://release-assets.githubusercontent.com/github-production-release-asset/1?sig=a&b=c",
        "https://release-assets.githubusercontent.com:443/x",
    ] {
        assert!(redirect_allowed(url), "{url}");
    }
    for url in [
        "http://release-assets.githubusercontent.com/x",
        "https://github.com/Trac-Systems/nacre/releases/download/v0.0.11/x",
        "https://release-assets.githubusercontent.com.example.invalid/x",
        "https://user@release-assets.githubusercontent.com/x",
        "https://user:secret@release-assets.githubusercontent.com/x",
        "https://release-assets.githubusercontent.com:8443/x",
        "https://release-assets.githubusercontent.com",
        "https://release-assets.githubusercontent.com?x",
        "https://release-assets.githubusercontent.com/x y",
        "https://release-assets.githubusercontent.com/x\"\nurl = \"https://example.invalid/",
        "https://release-assets.githubusercontent.com/x\\",
        "",
    ] {
        assert!(!redirect_allowed(url), "{url}");
    }
}

#[cfg(unix)]
mod unix;
