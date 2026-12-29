#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use nacre_codec::{BoundedBytes, Encode};
use nacre_crypto::PublicKey;
use nacre_ledger::Outcome;

use super::*;
use crate::local::{
    codec::OperationCodec,
    roots::Root,
    serve_reads::{SignedTotal, tests::registered},
    service_fixture::{Market, provider_fields},
    service_host::{ServiceHost, UNUSED_TAB_KEYS},
    tabs::{self, Checked},
};

struct Temp(PathBuf);

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn data_root() -> (Temp, Root) {
    let path = std::env::temp_dir().join(format!(
        "nacre-tab-keys-{}-{}",
        std::process::id(),
        nacre_crypto::private_sample_word().unwrap()
    ));
    #[cfg(unix)]
    std::fs::create_dir(&path).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    // A Windows data root is a directory with a protected owner-only DACL.
    #[cfg(windows)]
    {
        use nacre_host::windows::files::{Directory, Name};

        Directory::open(path.parent().unwrap())
            .unwrap()
            .create_private_child(&Name::native(path.file_name().unwrap()).unwrap())
            .unwrap();
    }
    // Approved roots refuse symlinked components such as macOS's /var.
    #[cfg(unix)]
    let path = std::fs::canonicalize(path).unwrap();
    let root = Root::test_approved(&path);
    (Temp(path), root)
}

/// Every file below `root` with its bytes.
fn files(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut pending = vec![root.to_owned()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                files.insert(path.clone(), std::fs::read(&path).unwrap());
            }
        }
    }
    files
}

fn hex(digest: Hash) -> String {
    blake3::Hash::from_bytes(digest).to_hex().to_string()
}

fn key_path(temp: &Temp, digest: Hash) -> PathBuf {
    temp.0
        .join("service/tab-keys")
        .join(format!("{}.nbe", hex(digest)))
}

fn index(temp: &Temp, principal: &str) -> PathBuf {
    temp.0
        .join("service/tab-key-owners")
        .join(blake3::hash(principal.as_bytes()).to_hex().as_str())
}

/// Every spelling of the secret seeds an output or log could carry.
fn spellings(seeds: &[u8]) -> Vec<Vec<u8>> {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE};

    let mut parts = vec![seeds, &seeds[..32], &seeds[32..]];
    parts.extend([&seeds[..16], &seeds[16..32], &seeds[32..48], &seeds[48..]]);
    parts
        .into_iter()
        .flat_map(|part| {
            [
                part.to_vec(),
                part.iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
                    .into_bytes(),
                part.iter()
                    .map(|byte| format!("{byte:02X}"))
                    .collect::<String>()
                    .into_bytes(),
                URL_SAFE_NO_PAD.encode(part).into_bytes(),
                URL_SAFE.encode(part).into_bytes(),
                STANDARD.encode(part).into_bytes(),
                format!("{part:?}").into_bytes(),
            ]
        })
        .collect()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[test]
fn creation_keeps_the_secret_where_tab_total_reads_it() {
    let (temp, data) = data_root();
    // A fresh data root has no service directory yet.
    let mut host = ServiceHost::open(&data, None).unwrap();
    assert!(!temp.0.join("service").exists());
    let (public, digest) = host
        .create_tab_key(&data, "alice", &BTreeSet::new())
        .unwrap();
    assert_eq!(digest, *blake3::hash(&public).as_bytes());
    let key = PublicKey::from_nbe(&public).unwrap();
    assert!(matches!(key, PublicKey::Hybrid { .. }));
    assert_eq!(public.len(), 1 + 1952 + 32);

    // The host reads the secret through the same path as serve/tab-total,
    // also after a restart.
    let secret = host.tab_key(&public).unwrap();
    assert_eq!(secret.public_key().unwrap().to_nbe(), public);
    let reopened = ServiceHost::open(&data, None).unwrap();
    let again = reopened.tab_key(&public).unwrap();
    assert_eq!(again.public_key().unwrap().to_nbe(), public);
    assert_eq!(std::fs::read(key_path(&temp, digest)).unwrap().len(), 64);
    assert_eq!(
        reopened.owned_tab_keys("alice").unwrap(),
        vec![(digest, public.clone())]
    );
    #[cfg(unix)]
    {
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        for dir in [
            temp.0.join("service"),
            temp.0.join("service/tab-keys"),
            temp.0.join("service/tab-key-owners"),
            index(&temp, "alice"),
        ] {
            assert_eq!(mode(&dir), 0o700, "{}", dir.display());
        }
        assert_eq!(mode(&key_path(&temp, digest)), 0o600);
        assert_eq!(
            mode(&index(&temp, "alice").join(format!("{}.nbe", hex(digest)))),
            0o600
        );
    }

    // The declared result is exactly the public key and its digest.
    let output = value(&public, digest);
    let codec = OperationCodec::new(CREATE).unwrap();
    let encoded = codec.encode_result(&output).unwrap();
    let reply: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(
        reply,
        serde_json::json!({"ok":true,"data":{"key":URL_SAFE_NO_PAD.encode(&public),"digest":hex(digest)}})
    );

    // Each call creates a different key.
    let (second, other) = host
        .create_tab_key(&data, "alice", &BTreeSet::new())
        .unwrap();
    assert_ne!((&second, other), (&public, digest));
    assert_eq!(host.owned_tab_keys("alice").unwrap().len(), 2);
}

#[test]
fn no_secret_leaves_the_key_file() {
    let (temp, data) = data_root();
    let mut host = ServiceHost::open(&data, None).unwrap();
    let codec = OperationCodec::new(CREATE).unwrap();
    let mut replies = Vec::new();
    let mut created = Vec::new();
    for principal in ["alice", "bob"] {
        let (public, digest) = host
            .create_tab_key(&data, principal, &BTreeSet::new())
            .unwrap();
        replies.push(codec.encode_result(&value(&public, digest)).unwrap());
        replies.push(format!("{:?}", value(&public, digest)).into_bytes());
        created.push(digest);
    }
    let all = files(&temp.0);
    for digest in created {
        let path = key_path(&temp, digest);
        let seeds = all.get(&path).unwrap();
        assert_eq!(seeds.len(), 64);
        for spelling in spellings(seeds) {
            for (other, bytes) in &all {
                if *other != path {
                    assert!(
                        !contains(bytes, &spelling),
                        "{} holds a secret spelling",
                        other.display()
                    );
                }
            }
            for reply in &replies {
                assert!(!contains(reply, &spelling), "a reply holds a secret");
            }
        }
    }
}

#[test]
fn each_principal_has_its_own_keys_and_cap() {
    let (temp, data) = data_root();
    let mut host = ServiceHost::open(&data, None).unwrap();
    let none = BTreeSet::new();
    let alice: Vec<_> = (0..UNUSED_TAB_KEYS)
        .map(|_| host.create_tab_key(&data, "alice", &none).unwrap())
        .collect();
    let before = files(&temp.0);
    assert_eq!(
        host.create_tab_key(&data, "alice", &none),
        Err(Code::LimitExceeded)
    );
    // A refusal writes nothing.
    assert_eq!(files(&temp.0), before);

    // Another principal neither sees nor shares alice's keys or cap.
    let alice_index = files(&index(&temp, "alice"));
    let (bob, bob_digest) = host.create_tab_key(&data, "bob", &none).unwrap();
    assert_eq!(host.owned_tab_keys("bob").unwrap(), vec![(bob_digest, bob)]);
    assert_eq!(files(&index(&temp, "alice")), alice_index);
    let mut listed: Vec<_> = alice.clone().into_iter().map(|(p, d)| (d, p)).collect();
    listed.sort();
    assert_eq!(host.owned_tab_keys("alice").unwrap(), listed);
    assert!(host.owned_tab_keys("carol").unwrap().is_empty());

    // A live tab naming bob's key frees nothing for alice.
    let bobs: BTreeSet<_> = [bob_digest].into();
    assert_eq!(
        host.create_tab_key(&data, "alice", &bobs),
        Err(Code::LimitExceeded)
    );
    // A live tab naming one of her keys makes room for exactly one more.
    let used: BTreeSet<_> = [alice[3].1].into();
    host.create_tab_key(&data, "alice", &used).unwrap();
    assert_eq!(
        host.create_tab_key(&data, "alice", &used),
        Err(Code::LimitExceeded)
    );
    assert_eq!(
        host.owned_tab_keys("alice").unwrap().len(),
        UNUSED_TAB_KEYS + 1
    );
}

#[cfg(unix)]
#[test]
fn a_full_index_refuses_another_key() {
    let (temp, data) = data_root();
    let mut host = ServiceHost::open(&data, None).unwrap();
    let none = BTreeSet::new();
    host.create_tab_key(&data, "alice", &none).unwrap();
    let dir = index(&temp, "alice");
    for entry in 1..crate::local::service_host::OWNED_TAB_KEYS {
        let path = dir.join(format!("entry-{entry}"));
        std::fs::write(&path, b"").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let before = files(&temp.0);
    assert_eq!(
        host.create_tab_key(&data, "alice", &none),
        Err(Code::LimitExceeded)
    );
    assert_eq!(files(&temp.0), before);
    host.create_tab_key(&data, "bob", &none).unwrap();
}

#[test]
fn a_created_key_opens_a_tab_whose_signed_total_redeems() {
    let (_temp, data) = data_root();
    let mut host = ServiceHost::open(&data, None).unwrap();
    let mut market = Market::new();
    let (a, _) = registered(&mut market);
    assert_eq!(
        market.apply(12088, false, &provider_fields(52, 3, 7, a)),
        Outcome::Success
    );
    let (public, digest) = host
        .create_tab_key(&data, "alice", &BTreeSet::new())
        .unwrap();
    let mut open = vec![36];
    market.owner.account.encode(&mut open);
    10u128.encode(&mut open);
    12100u64.encode(&mut open);
    BoundedBytes::<4096>::new(public.clone())
        .unwrap()
        .encode(&mut open);
    let tab = market.created(true, &open, 12090, 12);
    assert_eq!(market.apply(12090, true, &open), Outcome::Success);
    assert_eq!(live(&market.ledger).unwrap(), [digest].into());
    assert!(
        host.unused_tab_keys("alice", &live(&market.ledger).unwrap())
            .unwrap()
            .is_empty()
    );

    // The node signs the next total with the key the tab stores, and the
    // provider redeems it under consensus.
    let checked = Checked {
        tab,
        net: market.net,
        seq: 1,
        cost: 7,
        total: 7,
        response: [0; 32],
    };
    let signed = tabs::sign(&checked, &host.tab_key(&public).unwrap()).unwrap();
    SignedTotal::read(&signed).unwrap().verify(&public).unwrap();
    let redeem = [&[38][..], &signed].concat();
    assert_eq!(market.apply(12095, false, &redeem), Outcome::Success);
    // A consumed tab no longer names the key.
    assert!(live(&market.ledger).unwrap().is_empty());
    assert_eq!(
        host.unused_tab_keys("alice", &live(&market.ledger).unwrap())
            .unwrap(),
        [(digest, public)],
    );
}
