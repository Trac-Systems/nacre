use std::collections::BTreeSet;
use std::io::Write;

use nacre_codec::{
    Encode, Hash, HashContext, Hasher, Versioned, h, h_reader, hash_object, merkle_root,
};

const INPUT: [u8; 7] = *b"\0Nacre\xff";

fn decode_hash(hex: &str) -> Hash {
    assert_eq!(hex.len(), 64);
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

#[test]
fn exact_registry_and_all_hash_entry_points() {
    let spec = include_str!("../../../spec/00-conventions.md");
    let table = spec.split_once("### Hash context registry").unwrap().1;
    let table = table
        .split_once("### Ordered list roots and proofs")
        .unwrap()
        .0;
    // The founding safety domains follow the closed v1 table under Policy 2.
    let (table, founding) = table.split_once("**Policy 2.**").unwrap();
    let tags = |rows: &str| -> BTreeSet<String> {
        rows.lines()
            .filter_map(|line| line.strip_prefix("| `"))
            .map(|line| line.split_once("` |").unwrap().0.to_owned())
            .collect()
    };
    let spec_tags = tags(table);
    let founding_tags = tags(founding);
    let safety_tags: BTreeSet<String> = nacre_codec::SafetyContext::ALL
        .iter()
        .map(|context| context.as_str().to_owned())
        .collect();
    assert_eq!(founding_tags, safety_tags);
    let reference = include_str!("../../../reference/py/nacre_ref/nbe.py");
    let reference_tags: BTreeSet<_> = reference
        .split_once("H_CONTEXTS = frozenset(\"\"\"")
        .unwrap()
        .1
        .split_once("\"\"\".split())")
        .unwrap()
        .0
        .split_whitespace()
        .collect();
    let actual: BTreeSet<_> = HashContext::ALL.iter().map(|tag| tag.as_str()).collect();
    assert_eq!(HashContext::ALL.len(), 94);
    assert_eq!(actual.len(), HashContext::ALL.len());
    let mut current = actual.clone();
    assert!(current.remove(HashContext::EditOpening.as_str()));
    let current: BTreeSet<String> = current.into_iter().map(str::to_owned).collect();
    let reference_tags: BTreeSet<String> = reference_tags.into_iter().map(str::to_owned).collect();
    assert_eq!(current, spec_tags);
    assert_eq!(current, reference_tags);
    assert_eq!(HashContext::ExamSeal.as_str(), "exam-seal");
    assert_eq!(HashContext::ExamView.as_str(), "exam-view");
    assert_eq!(HashContext::ScoreCore.as_str(), "score-core");

    let mut vectors = BTreeSet::new();
    for line in include_str!("hash-context-vectors.tsv").lines() {
        if line.starts_with('#') {
            continue;
        }
        let (tag, hex) = line.split_once('\t').unwrap();
        assert!(vectors.insert(tag));
        let context: HashContext = tag.parse().unwrap();
        assert_eq!(context.as_str(), tag);
        assert_eq!(context.derive_key_context(), format!("nacre/v1/{tag}"));
        let expected = decode_hash(hex);
        assert_eq!(h(context, &INPUT), expected, "{tag}");
        assert_eq!(hash_object(context, &INPUT), expected, "{tag}");
        assert_eq!(
            h_reader(context, INPUT.as_slice()).unwrap(),
            (expected, INPUT.len() as u64),
            "{tag}"
        );
        let mut hasher = Hasher::new(context);
        hasher.update(&INPUT[..1]);
        hasher.write_all(&INPUT[1..4]).unwrap();
        hasher.update(&INPUT[4..]);
        assert_eq!(hasher.finalize(), expected, "{tag}");
    }
    assert_eq!(vectors, actual);
    assert_eq!(
        merkle_root(&[INPUT][..0]),
        decode_hash("dbc59a3905fb2a1f2f8e0ac6cc1b65fcfb80bec724bcd13958ecb314ca208ea6")
    );
}

#[test]
fn invalid_contexts_cannot_reach_protocol_hashes() {
    for tag in [
        "block-core",
        "micro-conflict",
        "micro-header",
        "micro-link",
        "microblock",
        "order-topic",
        "tick",
        "tick-body",
        "commit-sign",
        "score-attest",
        "unregistered",
        "TX",
        "tX",
        "tx\0",
        "nacre/v1/tx",
        "",
        "t1/PublicKey",
        "tést",
        "ｔｘ",
    ] {
        let parsed = HashContext::try_from(tag);
        assert!(parsed.clone().map(|context| h(context, &INPUT)).is_err());
        assert!(
            parsed
                .clone()
                .map(|context| hash_object(context, &INPUT))
                .is_err()
        );
        assert!(
            parsed
                .clone()
                .map(|context| h_reader(context, INPUT.as_slice()))
                .is_err()
        );
        assert!(parsed.map(Hasher::new).is_err());
        assert!(tag.parse::<HashContext>().is_err());
    }
}

#[test]
fn raw_and_versioned_preimages_are_preserved() {
    // Raw 02 fp32 bytes and raw 03 seed || position; no outer NBE framing.
    let chunk = [0, 0, 128, 63, 0, 0, 0, 0];
    let mut sample = [0xa5; 36];
    sample[32..].copy_from_slice(&0x01020304u32.to_le_bytes());
    assert_eq!(
        h(HashContext::Chunk, &chunk),
        decode_hash("398776eef0959512ef5880c55256d1308112bee4476cc62bbb250148974da070")
    );
    assert_eq!(
        h(HashContext::Sample, &sample),
        decode_hash("1aa6e6380e439d80be1d779b7d3a07afc993dd0c5b4b05393c9d4c53d181b1d8")
    );

    let inner = Versioned::<_, 1>(0x1234u16);
    let outer = Versioned::<_, 1>(inner);
    assert_eq!(outer.encode_to_vec(), [1, 0, 1, 0, 0x34, 0x12]);
    assert_eq!(
        hash_object(HashContext::Tx, &outer),
        decode_hash("6bd79aafec9b62d9707bbc08e290af96a201deb33257e7c41094c27ef53e0970")
    );
    assert_ne!(
        hash_object(HashContext::Tx, &Versioned::<_, 1>(0x1234u16)),
        hash_object(HashContext::Tx, &outer)
    );
}

#[test]
fn generation_and_bridge_preimages() {
    let mut generation = 1u16.encode_to_vec();
    [0u8; 32].encode(&mut generation);
    3u64.encode(&mut generation);
    7u8.encode(&mut generation);
    42u32.encode(&mut generation);
    5u8.encode(&mut generation);
    7u32.encode(&mut generation);
    assert_eq!(generation.len(), 52);
    assert_eq!(
        h(HashContext::ExamGenerate, &generation),
        decode_hash("a94c6480ba76f5b2f00c001303b5601b30566e49e2e41dfb6ec61cf30cfcaad9")
    );

    let mut bridge = 1u16.encode_to_vec();
    for byte in [1u8, 2, 3] {
        [byte; 32].encode(&mut bridge);
    }
    [1u8; 2].encode(&mut bridge);
    assert_eq!(bridge.len(), 100);
    assert_eq!(
        h(HashContext::ExamBridge, &bridge),
        decode_hash("045b49c449414f38f21a1435ae900cbf27788d6aa5bdd444a98eb90dd016cb04")
    );
}

#[test]
fn founding_safety_contexts_stay_outside_the_v1_registry() {
    use nacre_codec::{SafetyContext, h_fixture_unchecked, h_safety};
    let tags: BTreeSet<_> = SafetyContext::ALL.iter().map(|c| c.as_str()).collect();
    assert_eq!(
        tags,
        BTreeSet::from([
            "safety-claim",
            "safety-field",
            "safety-sample",
            "safety-test"
        ])
    );
    for context in SafetyContext::ALL {
        let tag = context.as_str();
        assert!(HashContext::try_from(tag).is_err(), "{tag}");
        assert_eq!(context.derive_key_context(), format!("nacre/v1/{tag}"));
        // The generator's local derivation is the same domain.
        assert_eq!(h_safety(context, &INPUT), h_fixture_unchecked(tag, &INPUT));
        assert!(
            HashContext::ALL
                .iter()
                .all(|v1| h(*v1, &INPUT) != h_safety(context, &INPUT))
        );
    }
}
