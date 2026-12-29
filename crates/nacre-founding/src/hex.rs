//! Lowercase hexadecimal text for IDs and preimages.

use std::fmt::Write;

use nacre_codec::Hash;

pub fn encode(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(2 * bytes.len());
    for byte in bytes {
        write!(text, "{byte:02x}").expect("write to string");
    }
    text
}

/// Exactly 64 lowercase hexadecimal digits.
pub fn parse_hash(text: &str) -> Option<Hash> {
    let digits = text.as_bytes();
    if digits.len() != 64 {
        return None;
    }
    let mut hash = [0; 32];
    let (pairs, _) = digits.as_chunks::<2>();
    for (byte, pair) in hash.iter_mut().zip(pairs) {
        *byte = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(hash)
}

fn nibble(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_are_exactly_lowercase_digits() {
        let text = "00ff".repeat(16);
        let hash = parse_hash(&text).unwrap();
        assert_eq!(encode(&hash), text);
        assert!(parse_hash(&text.to_uppercase()).is_none());
        assert!(parse_hash(&text[1..]).is_none());
        assert!(parse_hash(&format!("{text}0")).is_none());
        assert!(parse_hash(&format!("g{}", &text[1..])).is_none());
    }
}
