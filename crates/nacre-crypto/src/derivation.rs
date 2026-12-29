use bip39::Language;
use sha2::{Digest, Sha256, Sha512, digest::Output};
use unicode_normalization::char::{canonical_combining_class, decompose_compatible};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{
    Error, HybridSecretKey, HybridSlhSecretKey, KemSecretKey, Result, Secret, derive_bytes,
    random_bytes,
};

#[cfg(test)]
use tracked::Scratch;
#[cfg(not(test))]
use zeroize::Zeroizing as Scratch;

const WORDS: usize = 24;
const PHRASE_BYTES: usize = WORDS * 9 - 1; // English words have at most eight letters.
const ROUNDS: usize = 2048;

// Unicode 16 NFKD expands a scalar into at most 18 scalars of at most four
// bytes each. The 1- and 2-byte inputs have smaller expansions (tested below).
const EXPANSION: usize = 24;

/// A BIP-39 recovery seed. The seed is cleared on drop and has no Debug implementation.
pub struct RecoverySeed(Zeroizing<[u8; 64]>);

impl ZeroizeOnDrop for RecoverySeed {}

fn encode_phrase(entropy: &[u8]) -> Result<Scratch<String>> {
    let entropy: &[u8; 32] = entropy.try_into().map_err(|_| Error::InvalidMnemonic)?;
    let checksum = Scratch::new(Sha256::digest(entropy));
    let mut bytes = Scratch::new([0u8; 33]);
    bytes[..32].copy_from_slice(entropy);
    bytes[32] = checksum[0];
    let mut phrase = Scratch::new(String::new());
    phrase
        .try_reserve_exact(PHRASE_BYTES)
        .map_err(|_| Error::Crypto)?;
    let words = Language::English.word_list();
    for index in 0..WORDS {
        let start = index * 11;
        let byte = start / 8;
        let pair = u16::from_be_bytes([bytes[byte], bytes[byte + 1]]);
        let mut word = (pair << (start % 8)) >> 5;
        if start % 8 > 5 {
            word |= u16::from(bytes[byte + 2]) >> (13 - start % 8);
        }
        if index != 0 {
            phrase.push(' ');
        }
        phrase.push_str(words[usize::from(word)]);
    }
    Ok(phrase)
}

fn decode_phrase(phrase: &str) -> Result<Secret<[u8; 32]>> {
    let mut bytes = Scratch::new([0u8; 33]);
    let mut words = phrase.split(' ');
    for index in 0..WORDS {
        let word = words
            .next()
            .and_then(|s| Language::English.find_word(s))
            .ok_or(Error::InvalidMnemonic)?;
        for bit in 0..11 {
            let at = index * 11 + bit;
            bytes[at / 8] |= (((word >> (10 - bit)) & 1) as u8) << (7 - at % 8);
        }
    }
    if words.next().is_some() || Scratch::new(Sha256::digest(&bytes[..32]))[0] != bytes[32] {
        return Err(Error::InvalidMnemonic);
    }
    let mut entropy = Zeroizing::new([0; 32]);
    entropy.copy_from_slice(&bytes[..32]);
    Ok(Secret(entropy))
}

fn reserve<E>(size: usize, memory: E) -> std::result::Result<Scratch<Vec<u8>>, E> {
    let mut bytes = Scratch::new(Vec::new());
    bytes.try_reserve_exact(size).map_err(|_| memory)?;
    Ok(bytes)
}

const CHUNK_BYTES: usize = 4096;

fn validate_decomposition<E>(
    mut bytes: &[u8],
    memory: E,
    charge: &mut impl FnMut(u64) -> std::result::Result<(), E>,
) -> std::result::Result<Scratch<String>, E> {
    charge(bytes.len() as u64)?;
    let mut text = Scratch::new(String::new());
    text.try_reserve_exact(bytes.len()).map_err(|_| memory)?;
    while !bytes.is_empty() {
        charge(0)?;
        let mut end = bytes.len().min(CHUNK_BYTES);
        if end < bytes.len() {
            // Decomposition emits complete scalars. At most three trailing
            // bytes of this chunk can belong to a scalar that crosses it.
            end = (end - 3..=end)
                .rev()
                .find(|&at| bytes[at] & 0b1100_0000 != 0b1000_0000)
                .expect("decomposition emits UTF-8");
        }
        let (chunk, rest) = bytes.split_at(end);
        text.push_str(std::str::from_utf8(chunk).expect("decomposition emits UTF-8"));
        bytes = rest;
    }
    Ok(text)
}

fn nfkd<E: Clone>(
    input: &str,
    memory: E,
    charge: &mut impl FnMut(u64) -> std::result::Result<(), E>,
) -> std::result::Result<Scratch<Vec<u8>>, E> {
    charge(0)?;
    let max = input
        .len()
        .checked_mul(EXPANSION)
        .ok_or_else(|| memory.clone())?;
    // Size the actual decomposition before reserving. The wallet admits the
    // worst case before calling this routine. Each pass polls on input chunks.
    let mut size = 0;
    for chunk in input_chunks(input) {
        charge(chunk.len() as u64)?;
        for ch in chunk.chars() {
            decompose_compatible(ch, |part| size += part.len_utf8());
        }
    }
    if size > max {
        return Err(memory);
    }
    charge(0)?;
    let mut decomposed = reserve(size, memory.clone())?;
    let mut encoded = Scratch::new([0u8; 4]);
    let (mut previous, mut unordered) = (0, false);
    for chunk in input_chunks(input) {
        charge(chunk.len() as u64)?;
        for ch in chunk.chars() {
            decompose_compatible(ch, |part| {
                let class = canonical_combining_class(part);
                unordered |= class != 0 && class < previous;
                previous = class;
                decomposed.extend_from_slice(part.encode_utf8(&mut encoded[..]).as_bytes());
            });
        }
    }
    if !unordered {
        return Ok(decomposed);
    }
    let text = validate_decomposition(&decomposed, memory, charge)?;
    // Admit the writes before ordering. Reuse the decomposed buffer as output
    // since all starters and marks will be copied from the validated text.
    charge(size as u64)?;
    let mut counts = Scratch::new([0usize; 256]);
    let mut start = 0;
    let mut scanned = 0;
    for chunk in input_chunks(&text) {
        charge(chunk.len() as u64)?;
        for (in_chunk, part) in chunk.char_indices() {
            let offset = scanned + in_chunk;
            let class = usize::from(canonical_combining_class(part));
            if class == 0 {
                order_marks(
                    &text[start..offset],
                    &mut decomposed[start..offset],
                    &mut counts,
                    charge,
                )?;
                start = offset + part.len_utf8();
                decomposed[offset..start].copy_from_slice(&text.as_bytes()[offset..start]);
            } else {
                counts[class] += part.len_utf8();
            }
        }
        scanned += chunk.len();
    }
    order_marks(
        &text[start..],
        &mut decomposed[start..],
        &mut counts,
        charge,
    )?;
    Ok(decomposed)
}

fn order_marks<E>(
    text: &str,
    out: &mut [u8],
    counts: &mut [usize; 256],
    charge: &mut impl FnMut(u64) -> std::result::Result<(), E>,
) -> std::result::Result<(), E> {
    if text.is_empty() {
        return Ok(());
    }
    // A stable counting sort within a combining sequence, including an initial
    // sequence of non-starters. Long sequences use linear work and bounded polls.
    charge(counts.len() as u64)?;
    let mut next = 0;
    for count in counts.iter_mut() {
        next += std::mem::replace(count, next);
    }
    let mut offset = 0;
    for chunk in input_chunks(text) {
        charge(chunk.len() as u64)?;
        for part in chunk.chars() {
            let pos = &mut counts[usize::from(canonical_combining_class(part))];
            let len = part.len_utf8();
            out[*pos..*pos + len].copy_from_slice(&text.as_bytes()[offset..offset + len]);
            *pos += len;
            offset += len;
        }
    }
    counts.fill(0);
    Ok(())
}

fn input_chunks(mut text: &str) -> impl Iterator<Item = &str> {
    std::iter::from_fn(move || {
        if text.is_empty() {
            return None;
        }
        let end = text.floor_char_boundary(text.len().min(CHUNK_BYTES));
        let (chunk, rest) = text.split_at(end);
        text = rest;
        Some(chunk)
    })
}

fn pbkdf2<E>(
    phrase: &[u8],
    passphrase: &[u8],
    charge: &mut impl FnMut(u64) -> std::result::Result<(), E>,
) -> std::result::Result<RecoverySeed, E> {
    charge(1)?;
    // Build the RFC 2104 pads here because hmac's internal pad and inner
    // digest temporaries do not have clearing guards in the locked version.
    let mut key = Scratch::new([0u8; 128]);
    if phrase.len() > key.len() {
        let digest = Scratch::new(Sha512::digest(phrase));
        key[..digest.len()].copy_from_slice(&digest);
    } else {
        key[..phrase.len()].copy_from_slice(phrase);
    }
    let mut inner = Sha512::new();
    let mut outer = Sha512::new();
    for byte in key.iter_mut() {
        *byte ^= 0x36;
    }
    inner.update(key.as_slice());
    for byte in key.iter_mut() {
        *byte ^= 0x36 ^ 0x5c;
    }
    outer.update(key.as_slice());
    drop(key);

    let mut first = inner.clone();
    first.update(b"mnemonic");
    for chunk in passphrase.chunks(4096) {
        charge(chunk.len() as u64)?;
        first.update(chunk);
    }
    first.update(1u32.to_be_bytes());
    let mut digest = Scratch::new(Output::<Sha512>::default());
    let mut round = Scratch::new(Output::<Sha512>::default());
    finish_hmac(first, outer.clone(), &mut digest, &mut round);

    let mut seed = Zeroizing::new([0; 64]);
    seed.copy_from_slice(&round);
    for _ in 1..ROUNDS {
        charge(1)?;
        let mut hash = inner.clone();
        hash.update(round.as_slice());
        finish_hmac(hash, outer.clone(), &mut digest, &mut round);
        for (byte, value) in seed.iter_mut().zip(round.iter()) {
            *byte ^= value;
        }
    }
    Ok(RecoverySeed(seed))
}

fn finish_hmac(
    inner: Sha512,
    mut outer: Sha512,
    digest: &mut Output<Sha512>,
    round: &mut Output<Sha512>,
) {
    inner.finalize_into(digest);
    outer.update(digest);
    outer.finalize_into(round);
}

impl RecoverySeed {
    /// Display a fresh, checksummed 24-word English phrase to a private caller.
    /// The caller can pre-reserve the guarded wallet plaintext buffer.
    pub fn with_new_phrase<T>(
        create: impl FnOnce(&[u8; 32], &str, &mut Vec<u8>) -> T,
    ) -> Result<T> {
        let entropy = random_bytes::<32>()?;
        let phrase = encode_phrase(entropy.as_ref())?;
        let mut plaintext = Scratch::new(Vec::new());
        Ok(create(&entropy, &phrase, &mut plaintext))
    }

    /// Derive the seed from a checked 24-word English phrase and optional passphrase.
    pub fn from_phrase(phrase: &str, passphrase: &str) -> Result<Self> {
        let mut charge = |_| Ok(());
        let phrase = nfkd(phrase, Error::Crypto, &mut charge)?;
        decode_phrase(std::str::from_utf8(&phrase).map_err(|_| Error::InvalidMnemonic)?)?;
        let passphrase = nfkd(passphrase, Error::Crypto, &mut charge)?;
        pbkdf2(&phrase, &passphrase, &mut charge)
    }

    /// Decode a normalized English phrase into guarded keystore entropy.
    pub fn phrase_entropy_with<E: From<Error> + Clone>(
        phrase: &str,
        memory: E,
        mut charge: impl FnMut(u64) -> std::result::Result<(), E>,
    ) -> std::result::Result<Secret<[u8; 32]>, E> {
        let phrase = nfkd(phrase, memory, &mut charge)?;
        let phrase = std::str::from_utf8(&phrase).map_err(|_| Error::InvalidMnemonic)?;
        Ok(decode_phrase(phrase)?)
    }

    /// Restore the same seed from the phrase's 256 bits of entropy.
    pub fn from_entropy(entropy: &[u8], passphrase: &str) -> Result<Self> {
        Self::from_entropy_with(entropy, passphrase, Error::Crypto, |_| Ok(()))
    }

    /// Worst-case heap reservation for decomposition and canonical ordering.
    /// Input stays borrowed from the terminal.
    pub fn passphrase_memory(input_bytes: usize) -> Option<usize> {
        input_bytes.checked_mul(2 * EXPANSION)
    }

    /// Restore with a caller work meter. Each checkpoint precedes the work:
    /// bytes scanned, ordered or hashed, sorting buckets visited, or PBKDF2 rounds.
    /// An error at a checkpoint releases all guarded workspace.
    pub fn from_entropy_with<E: From<Error> + Clone>(
        entropy: &[u8],
        passphrase: &str,
        memory: E,
        mut charge: impl FnMut(u64) -> std::result::Result<(), E>,
    ) -> std::result::Result<Self, E> {
        charge(0)?;
        let phrase = encode_phrase(entropy)?;
        let passphrase = nfkd(passphrase, memory, &mut charge)?;
        pbkdf2(phrase.as_bytes(), &passphrase, &mut charge)
    }

    fn signing_seed<const N: usize>(
        &self,
        context: &str,
        account: u32,
        slot: u16,
    ) -> Zeroizing<[u8; N]> {
        derive_bytes(
            context,
            &[self.0.as_ref(), &account.to_le_bytes(), &slot.to_le_bytes()],
        )
    }

    pub fn derive_hybrid(&self, account: u32, slot: u16) -> Result<HybridSecretKey> {
        let ml_dsa = self.signing_seed("nacre/v1/wallet/ml-dsa-65", account, slot);
        let ed = self.signing_seed("nacre/v1/wallet/ed25519", account, slot);
        HybridSecretKey::from_seeds(&ml_dsa, &ed)
    }

    pub fn derive_hybrid_slh(&self, account: u32, slot: u16) -> HybridSlhSecretKey {
        let slh = self.signing_seed("nacre/v1/wallet/slh-dsa-shake-128s", account, slot);
        let ed = self.signing_seed("nacre/v1/wallet/ed25519", account, slot);
        HybridSlhSecretKey::from_seeds(&slh, &ed)
    }

    pub fn derive_kem(&self, account: u32) -> Result<KemSecretKey> {
        let seeds = derive_bytes::<96>(
            "nacre/v1/wallet/kem",
            &[self.0.as_ref(), &account.to_le_bytes()],
        );
        KemSecretKey::from_seeds(&seeds)
    }
}

#[cfg(test)]
mod tracked {
    use std::{
        cell::Cell,
        ops::{Deref, DerefMut},
    };
    use zeroize::{Zeroize, Zeroizing};

    thread_local! {
        pub(super) static LIVE: Cell<usize> = const { Cell::new(0) };
    }

    pub(super) struct Scratch<T: Zeroize>(Zeroizing<T>, Count);

    impl<T: Zeroize> Scratch<T> {
        pub(super) fn new(value: T) -> Self {
            LIVE.with(|live| live.set(live.get() + 1));
            Self(Zeroizing::new(value), Count)
        }
    }

    impl<T: Zeroize> Deref for Scratch<T> {
        type Target = T;

        fn deref(&self) -> &T {
            &self.0
        }
    }

    impl<T: Zeroize> DerefMut for Scratch<T> {
        fn deref_mut(&mut self) -> &mut T {
            &mut self.0
        }
    }

    // Fields drop in declaration order. Count is released after Zeroizing.
    struct Count;

    impl Drop for Count {
        fn drop(&mut self) {
            LIVE.with(|live| live.set(live.get() - 1));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use unicode_normalization::UnicodeNormalization;

    #[test]
    fn bip39_english_256_bit_vectors() {
        // The 256-bit English vectors linked by BIP-39 (python-mnemonic).
        // Empty-passphrase results were generated independently with
        // hashlib.pbkdf2_hmac("sha512", phrase, b"mnemonic", 2048).
        let vectors = [
            (
                "0000000000000000000000000000000000000000000000000000000000000000",
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
                "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8",
                "408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf705489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840",
            ),
            (
                "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
                "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title",
                "bc09fca1804f7e69da93c2f2028eb238c227f2e9dda30cd63699232578480a4021b146ad717fbb7e451ce9eb835f43620bf5c514db0f8add49f5d121449d3e87",
                "761914478ebf6fe16185749372e91549361af22b386de46322cf8b1ba7e92e80c4af05196f742be1e63aab603899842ddadf4e7248d8e43870a4b6ff9bf16324",
            ),
            (
                "8080808080808080808080808080808080808080808080808080808080808080",
                "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless",
                "c0c519bd0e91a2ed54357d9d1ebef6f5af218a153624cf4f2da911a0ed8f7a09e2ef61af0aca007096df430022f7a2b6fb91661a9589097069720d015e4e982f",
                "848bbe19cad445e46f35fd3d1a89463583ac2b60b5eb4cfcf955731775a5d9e17a81a71613fed83f1ae27b408478fdec2bbc75b5161d1937aa7cdf4ad686ef5f",
            ),
            (
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote",
                "dd48c104698c30cfe2b6142103248622fb7bb0ff692eebb00089b32d22484e1613912f0a5b694407be899ffd31ed3992c456cdf60f5d4564b8ba3f05a69890ad",
                "e28a37058c7f5112ec9e16a3437cf363a2572d70b6ceb3b6965447623d620f14d06bb321a26b33ec15fcd84a3b5ddfd5520e230c924c87aaa0d559749e044fef",
            ),
            (
                "68a79eaca2324873eacc50cb9c6eca8cc68ea5d936f98787c60c7ebc74e6ce7c",
                "hamster diagram private dutch cause delay private meat slide toddler razor book happy fancy gospel tennis maple dilemma loan word shrug inflict delay length",
                "64c87cde7e12ecf6704ab95bb1408bef047c22db4cc7491c4271d170a1b213d20b385bc1588d9c7b38f1b39d415665b8a9030c9ec653d75e65f847d8fc1fc440",
                "17e4b5661796eeff8904550f8572289317ece7c1cc1316469f8f4c986c1ffd7b9f4c3aeac3e1713ffc21fa33707d09d57a2ece358d72111ef7c7658e7b33f2d5",
            ),
            (
                "9f6a2878b2520799a44ef18bc7df394e7061a224d2c33cd015b157d746869863",
                "panda eyebrow bullet gorilla call smoke muffin taste mesh discover soft ostrich alcohol speed nation flash devote level hobby quick inner drive ghost inside",
                "72be8e052fc4919d2adf28d5306b5474b0069df35b02303de8c1729c9538dbb6fc2d731d5f832193cd9fb6aeecbc469594a70e3dd50811b5067f3b88b28c3e8d",
                "3e066d7dee2dbf8fcd3fe240a3975658ca118a8f6f4ca81cf99104944604b05a5090a79d99e545704b914ca0397fedb82fd00fd6a72098703709c891a065ee49",
            ),
            (
                "066dca1a2bb7e8a1db2832148ce9933eea0f3ac9548d793112d9a95c9407efad",
                "all hour make first leader extend hole alien behind guard gospel lava path output census museum junior mass reopen famous sing advance salt reform",
                "26e975ec644423f4a4c4f4215ef09b4bd7ef924e85d1d17c4cf3f136c2863cf6df0a475045652c57eb5fb41513ca2a2d67722b77e954b4b3fc11f7590449191d",
                "fc795be0c3f18c50dddb34e72179dc597d64055497ecc1e69e2e56a5409651bc139aae8070d4df0ea14d8d2a518a9a00bb1cc6e92e053fe34051f6821df9164c",
            ),
            (
                "f585c11aec520db57dd353c69554b21a89b20fb0650966fa0a9d6f74fd989d8f",
                "void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold",
                "01f5bced59dec48e362f2c45b5de68b9fd6c92c6634f44d6d40aab69056506f0e35524a518034ddc1192e1dacd32c1ed3eaa3c3b131c88ed8e7e54c49a5d0998",
                "b873212f885ccffbf4692afcb84bc2e55886de2dfa07d90f5c3c239abc31c0a6ce047e30fd8bf6a281e71389aa82d73df74c7bbfb3b06b4639a5cee775cccd3c",
            ),
        ];
        for (entropy, phrase, trezor, empty) in vectors {
            let entropy = hex::decode(entropy).unwrap();
            assert!(encode_phrase(&entropy).unwrap().as_str() == phrase);
            for (passphrase, expected) in [("TREZOR", trezor), ("", empty)] {
                let restored = RecoverySeed::from_entropy(&entropy, passphrase).unwrap();
                let parsed = RecoverySeed::from_phrase(phrase, passphrase).unwrap();
                let expected = hex::decode(expected).unwrap();
                assert!(restored.0.as_ref() == expected);
                assert!(parsed.0.as_ref() == expected);
            }
        }
    }

    #[test]
    fn scratch_released_on_refusal_and_cancellation() {
        use std::{cell::Cell, convert::identity};

        let baseline = || tracked::LIVE.with(Cell::get);
        let plaintext_result = RecoverySeed::with_new_phrase(|_, _, plaintext| {
            assert_eq!(baseline(), 2);
            plaintext.extend_from_slice(b"disposable payload");
            Err::<(), _>(Error::Io)
        })
        .unwrap();
        assert_eq!(plaintext_result, Err(Error::Io));
        assert_eq!(baseline(), 0);

        assert!(encode_phrase(&[0; 31]).is_err());
        assert!(RecoverySeed::from_phrase("invalid word", "").is_err());
        assert!(reserve(usize::MAX, Error::Crypto).is_err());
        assert_eq!(baseline(), 0);

        let input = "\u{315}\u{300}".repeat(8193);
        let mut observed = Vec::new();
        assert!(
            RecoverySeed::from_entropy_with(&[0; 32], &input, Error::Crypto, |_| {
                observed.push(baseline());
                Ok(())
            })
            .is_ok()
        );
        assert_eq!(baseline(), 0);

        let first = |live| observed.iter().position(|&n| n == live).unwrap();
        for at in [first(0), first(1), first(3), first(4), observed.len() - 1] {
            let live = observed[at];
            let mut polls = 0;
            let cancelled =
                RecoverySeed::from_entropy_with(&[0; 32], &input, Error::Crypto, |_| {
                    let result = if polls == at {
                        assert_eq!(baseline(), live);
                        Err(Error::Io)
                    } else {
                        Ok(())
                    };
                    polls += 1;
                    result
                });
            assert_eq!(cancelled.err(), Some(Error::Io));
            assert_eq!(baseline(), 0);
        }

        fn drops_with_zeroization<T: ZeroizeOnDrop>(_: impl Fn(T) -> T) {}
        drops_with_zeroization::<Sha256>(identity);
        drops_with_zeroization::<Sha512>(identity);
    }

    #[test]
    fn nfkd_validation_and_ordering_work_boundaries() {
        for bytes in [4095, 4096, 4097] {
            let input = "a".repeat(bytes - 4) + "\u{315}\u{300}";
            let size = bytes as u64;
            let run = |budget: u64| {
                let mut left = budget;
                let mut last = 0;
                let result = nfkd(&input, Error::Crypto, &mut |units| {
                    last = units;
                    left = left.checked_sub(units).ok_or(Error::Crypto)?;
                    Ok(())
                });
                (result, last, left)
            };
            for budget in [2 * size, 3 * size - 1, 3 * size, 3 * size + 1] {
                let (result, last, left) = run(budget);
                assert!(result.is_err(), "bytes={bytes}, budget={budget}");
                assert_eq!(last, size);
                let admitted = if budget < 3 * size { 2 } else { 3 };
                assert_eq!(left, budget - admitted * size);
            }

            // Both input passes, validation, output and class scanning each
            // visit the same byte count. The mark run adds 256 classes and 4 bytes.
            let cost = 5 * size + 260;
            let (result, last, left) = run(cost - 1);
            assert!(result.is_err());
            assert_eq!((last, left), (4, 3));
            for budget in [cost, cost + 1] {
                let (result, _, left) = run(budget);
                assert_eq!(left, budget - cost);
                let normalized = result.unwrap();
                assert!(
                    std::str::from_utf8(&normalized)
                        .unwrap()
                        .chars()
                        .eq(input.nfkd())
                );
            }
        }
    }

    #[test]
    fn nfkd_validation_polls_before_each_chunk() {
        // A bad byte would panic if the test ran the refused validation chunk.
        let mut bytes = vec![b'a'; 4097];
        bytes[4096] = 0xff;
        for admitted_calls in [0, 2] {
            let mut calls = Vec::new();
            let result = validate_decomposition(&bytes, Error::Crypto, &mut |units| {
                calls.push(units);
                if calls.len() > admitted_calls {
                    Err(Error::Io)
                } else {
                    Ok(())
                }
            });
            assert_eq!(result.err(), Some(Error::Io));
            assert_eq!(calls, [4097, 0, 0][..=admitted_calls]);
        }
    }

    #[test]
    fn nfkd_expansion_and_combining_sequences() {
        assert_eq!(unicode_normalization::UNICODE_VERSION, (16, 0, 0));
        for ch in (0..=char::MAX as u32).filter_map(char::from_u32) {
            let mut size = 0;
            decompose_compatible(ch, |part| size += part.len_utf8());
            assert!(size <= EXPANSION * ch.len_utf8());
        }
        let input = "\u{315}\u{300}a\u{315}\u{300}\u{300}\u{fdfa}é¼\u{ac00}".repeat(8193);
        let got = nfkd(&input, Error::Crypto, &mut |_| Ok(())).unwrap();
        assert!(std::str::from_utf8(&got).unwrap().chars().eq(input.nfkd()));

        let input = "\u{315}\u{300}".repeat(8193);
        let got = nfkd(&input, Error::Crypto, &mut |_| Ok(())).unwrap();
        assert!(std::str::from_utf8(&got).unwrap().chars().eq(input.nfkd()));
    }
}
