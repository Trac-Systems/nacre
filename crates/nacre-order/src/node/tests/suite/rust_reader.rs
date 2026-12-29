use crate::{BlockVersion, HeaderEnvelope, OrderParameters};

#[test]
fn python_header_vector_uses_the_mixed_envelope_only() {
    let vectors = include_str!("../../../../../../reference/traces-node/wire/reader-vectors.txt");
    let table = OrderParameters::private_tiny();
    for (name, selected) in [
        ("header6 ", BlockVersion::Prepared),
        ("header7 ", BlockVersion::Active),
    ] {
        let wire = vectors
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .unwrap();
        let bytes: Vec<_> = wire
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        let header = HeaderEnvelope::decode_bounded(&bytes, &table).unwrap();
        assert_eq!(header.version(), selected);
        assert!(header.check_body_prefix(&[selected as u8, 0]).is_ok());
        assert!(header.check_body_prefix(&[13 - selected as u8, 0]).is_err());
    }
}
