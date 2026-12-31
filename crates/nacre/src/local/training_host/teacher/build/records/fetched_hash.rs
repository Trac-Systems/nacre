//! Hash preimages for fetched split keys and legacy pinned Git objects.

const BLAKE_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];
const PERMUTATIONS: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

fn mix(state: &mut [u64; 16], [a, b, c, d]: [usize; 4], x: u64, y: u64) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(x);
    state[d] = (state[d] ^ state[a]).rotate_right(32);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(24);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(y);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(63);
}

/// BLAKE2b with an eight-byte digest, interpreted little endian.
pub(super) fn split_key(source: &str, name: &str) -> u64 {
    let mut hash = BLAKE_IV;
    hash[0] ^= 0x01010008;
    let input = [source.as_bytes(), &[0], name.as_bytes()].concat();
    let mut count = 0u64;
    let mut blocks = input.chunks(128).peekable();
    while let Some(block) = blocks.next() {
        let mut bytes = [0; 128];
        bytes[..block.len()].copy_from_slice(block);
        let words = bytes.as_chunks::<8>().0;
        let mut state = [0; 16];
        state[..8].copy_from_slice(&hash);
        state[8..].copy_from_slice(&BLAKE_IV);
        count += block.len() as u64;
        state[12] ^= count;
        if blocks.peek().is_none() {
            state[14] = !state[14];
        }
        let lanes = [
            [0, 4, 8, 12],
            [1, 5, 9, 13],
            [2, 6, 10, 14],
            [3, 7, 11, 15],
            [0, 5, 10, 15],
            [1, 6, 11, 12],
            [2, 7, 8, 13],
            [3, 4, 9, 14],
        ];
        for order in PERMUTATIONS.iter().cycle().take(12) {
            for (lane, pair) in lanes.iter().zip(order.as_chunks::<2>().0) {
                mix(
                    &mut state,
                    *lane,
                    u64::from_le_bytes(words[pair[0]]),
                    u64::from_le_bytes(words[pair[1]]),
                );
            }
        }
        for index in 0..8 {
            hash[index] ^= state[index] ^ state[index + 8];
        }
    }
    hash[0]
}

/// Verify existing SHA-1 pins over raw files or Git's framed objects.
pub(super) fn sha1(prefix: &[u8], raw: &[u8]) -> [u8; 20] {
    let length = prefix.len() as u64 + raw.len() as u64;
    let bit_length = (length * 8).to_be_bytes();
    let zeroes = (119 - length % 64) % 64;
    let padding = [0u8; 64];
    let mut bytes = prefix
        .iter()
        .chain(raw)
        .chain(&[0x80])
        .chain(&padding[..zeroes as usize])
        .chain(&bit_length)
        .copied();
    let mut hash: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    for _ in 0..(length + 9 + zeroes) / 64 {
        let mut words = [0u32; 80];
        for word in &mut words[..16] {
            *word =
                u32::from_be_bytes(std::array::from_fn(|_| bytes.next().expect("padded input")));
        }
        for index in 16..80 {
            words[index] =
                (words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16])
                    .rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = hash;
        for (index, word) in words.iter().enumerate() {
            let (f, k) = match index {
                0..20 => ((b & c) | (!b & d), 0x5a827999),
                20..40 => (b ^ c ^ d, 0x6ed9eba1),
                40..60 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6),
            };
            let next = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            (a, b, c, d, e) = (next, a, b.rotate_left(30), c, d);
        }
        for (sum, word) in hash.iter_mut().zip([a, b, c, d, e]) {
            *sum = sum.wrapping_add(word);
        }
    }
    let mut result = [0; 20];
    for (bytes, word) in result.as_chunks_mut::<4>().0.iter_mut().zip(hash) {
        *bytes = word.to_be_bytes();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fetched_split_matches_published_vectors() {
        assert_eq!(split_key("shard-1", "data.jsonl:0"), 6708135091526104420);
        assert_eq!(split_key("shard-1", "data.jsonl:5"), 1384530995093047895);
    }

    #[test]
    fn git_digest_includes_object_framing() {
        assert_eq!(
            sha1(b"blob 3\0", b"abc"),
            [
                0xf2, 0xba, 0x8f, 0x84, 0xab, 0x5c, 0x1b, 0xce, 0x84, 0xa7, 0xb4, 0x41, 0xcb, 0x19,
                0x59, 0xcf, 0xc7, 0x09, 0x3b, 0x7f,
            ]
        );
    }
}
