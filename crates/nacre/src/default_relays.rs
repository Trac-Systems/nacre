//! The built-in blind relays of this release (11 §7).
//!
//! A node in relay mode 1 or 2 uses these keys together with the keys it
//! set with `node/relay-set`. Mode 0 uses none. A node reaches a relay only
//! when a peer cannot be dialled directly, and a relay only forwards
//! end-to-end encrypted Noise streams: it can neither read nor change them.
//!
//! Each entry is the public swarm key a relay prints with
//! `nacre relay key --data <folder>`.

/// The public relay run by the Nacre maintainers.
pub(crate) const DEFAULT_RELAYS: [&str; 1] =
    ["ef77ccb6fcf04b4e264f033511a530dd53fdcf27d21902f3b3d808a11b34af6c"];

/// The built-in relay keys, in list order.
pub(crate) fn keys() -> Vec<[u8; 32]> {
    DEFAULT_RELAYS
        .iter()
        .map(|text| {
            *blake3::Hash::from_hex(text)
                .expect("built-in relay keys are 32-byte hex")
                .as_bytes()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn built_in_relays_are_distinct_nonzero_keys() {
        let keys = super::keys();
        assert_eq!(keys.len(), super::DEFAULT_RELAYS.len());
        assert!(!keys.is_empty() && keys.len() <= nacre_p2p::relay::MAX_RELAYS);
        for (i, key) in keys.iter().enumerate() {
            assert_ne!(*key, [0; 32]);
            assert!(!keys[..i].contains(key));
        }
    }
}
