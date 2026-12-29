#[path = "../examples/generate_unicode16.rs"]
mod generate_unicode16;

#[test]
fn sidecar_table_matches_pinned_unicode_data() {
    assert_eq!(
        generate_unicode16::generate(),
        include_str!("../../../sidecar/src/unicode16-data.js")
    );
}

use nacre_codec::{BoundedString, Decode, Encode, Reader, VarU64};

#[test]
fn unicode16_shared_log_vectors() {
    // This is the actual library used by BoundedString, not the compiler's
    // Unicode version or the host's runtime tables.
    assert_eq!(unicode_normalization::UNICODE_VERSION, (16, 0, 0));
    let vectors = include_str!("../../../sidecar/test/unicode16-vectors.tsv");
    for line in vectors.lines().filter(|line| !line.starts_with('#')) {
        let (name, rest) = line.split_once('\t').unwrap();
        let (decision, hex) = rest.split_once('\t').unwrap();
        assert!(matches!(decision, "0" | "1"));
        let accepted = decision == "1";
        let wire: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let decoded = BoundedString::<4096>::decode_exact(&wire);
        assert_eq!(decoded.is_ok(), accepted, "decode {name}");
        let mut reader = Reader::new(&wire);
        let count = usize::try_from(VarU64::decode(&mut reader).unwrap().0).unwrap();
        let bytes = reader.take(count).unwrap();
        assert_eq!(reader.remaining(), 0);
        if let Ok(text) = std::str::from_utf8(bytes) {
            let created = BoundedString::<4096>::new(text.to_owned());
            assert_eq!(created.is_ok(), accepted, "create {name}");
            if accepted {
                let decoded = decoded.unwrap();
                assert_eq!(decoded.as_str(), text, "preserve {name}");
                assert_eq!(created.unwrap(), decoded, "round trip {name}");
                assert_eq!(decoded.encode_to_vec(), wire, "wire {name}");
            }
        } else {
            assert!(!accepted, "invalid UTF-8 {name}");
        }
    }
}
