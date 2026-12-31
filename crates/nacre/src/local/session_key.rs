//! `wallet session-key-new`: create the node-held seed of a session key
//! (spec 09 Session keys) and print only its public key.
//!
//! The person runs it once per session key on the private terminal. It
//! writes `sessions/key-<account>-<key_id>.seed` in the approved data root,
//! owner-only, and never replaces an existing seed. The public key it prints
//! is what `wallet session-key-add` installs with the main key; the key ID is
//! the account's next allocatable session key ID (`session_key_next_id`).
//! Nothing here signs, spends or reaches the network.

use std::{io, path::Path, process::ExitCode};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::Hash;
use nacre_crypto::{HybridSecretKey, Secret};

use super::{
    cli::{human_terminal, wallet_failure},
    codec::Value,
    launcher::{RootKind, approved},
    manifest::schema::Code,
    private,
    roots::Root,
};
use crate::failure::{self, Failure};

/// The seed file a session key signs from, as the node reads it.
pub(super) fn seed_name(account: Hash, key_id: u32) -> String {
    format!(
        "key-{}-{key_id}.seed",
        blake3::Hash::from_bytes(account).to_hex()
    )
}

/// Write a fresh seed for `account` and `key_id` and return the public key's
/// NBE bytes. An existing seed is never replaced.
pub(super) fn write_seed(sessions: &Root, account: Hash, key_id: u32) -> Result<Vec<u8>, Code> {
    let mut seeds = vec![0; 64];
    getrandom::fill(&mut seeds).map_err(|_| Code::Unavailable)?;
    let seeds = Secret::from_owned(seeds);
    let public = public(seeds.expose())?;
    private::publish_new_durable(sessions, &seed_name(account, key_id), seeds.expose()).map_err(
        |error| match error.kind() {
            io::ErrorKind::AlreadyExists => Code::Busy,
            io::ErrorKind::PermissionDenied => Code::PermissionDenied,
            _ => Code::Unavailable,
        },
    )?;
    Ok(public)
}

pub(super) fn public(seeds: &[u8]) -> Result<Vec<u8>, Code> {
    if seeds.len() != 64 {
        return Err(Code::Unverified);
    }
    let (ml_dsa, ed25519) = seeds.split_at(32);
    Ok(HybridSecretKey::from_seeds(
        ml_dsa.try_into().map_err(|_| Code::Internal)?,
        ed25519.try_into().map_err(|_| Code::Internal)?,
    )
    .and_then(|key| key.public_key())
    .map_err(|_| Code::Internal)?
    .to_nbe())
}

pub(super) fn run(
    data: Option<&Path>,
    fields: &std::collections::BTreeMap<String, Value>,
    json: bool,
) -> Result<ExitCode, Failure> {
    let account = fields
        .get("account")
        .and_then(Value::as_str)
        .and_then(|text| blake3::Hash::from_hex(text).ok())
        .map(|hash| *hash.as_bytes())
        .ok_or(Code::InvalidArgument)?;
    let key_id = fields
        .get("key_id")
        .and_then(Value::as_u32)
        .ok_or(Code::InvalidArgument)?;
    let launcher = approved(data)?;
    let root = launcher.root(RootKind::Data)?;
    let denied = |error| Failure::startup_io(error, Failure::DataRootDenied);
    private::check_private_dir(root)
        .and_then(|()| root.check_writer_path(launcher.data_path()))
        .map_err(denied)?;
    let mut terminal = human_terminal()?;
    // A plain confirmation: it reads the typed yes and derives no key.
    terminal.reserve_confirmation();
    terminal
        .approve(&format!(
            "Create the node-held seed of session key {key_id} for account {}?\n\
             The node signs with it only within the session's on-chain limits and the \
             approval you write in sessions/policy.json. Only the public key is printed: \
             install it with wallet session-key-add, whose new key must get this key ID.",
            blake3::Hash::from_bytes(account).to_hex()
        ))
        .map_err(wallet_failure)?;
    let sessions = root.create_wallet_sessions().map_err(denied)?;
    let key = URL_SAFE_NO_PAD.encode(write_seed(&sessions, account, key_id)?);
    if json {
        Ok(failure::success_json(failure::JsonString(&key)))
    } else {
        Ok(failure::success(&format!("{key}\n"), false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_session_seed_is_owner_only_matches_its_public_key_and_never_replaced() {
        let tree = crate::local::roots::tests::TestTree::new();
        let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
        let running = crate::local::session::Sessions::open(&data).unwrap();
        assert!(matches!(
            running.signer([7; 32], 3),
            Err(Code::HumanActionRequired)
        ));
        let sessions = data.create_wallet_sessions().unwrap();
        let account = [7; 32];
        let public = write_seed(&sessions, account, 3).unwrap();
        // The node signs from the same file with the same public key.
        let signer = running.signer(account, 3).unwrap();
        assert_eq!(signer.public_key().unwrap().to_nbe(), public);
        let seed = private::read(&sessions, &seed_name(account, 3), 64).unwrap();
        assert_eq!(seed.len(), 64);
        // A second creation for the same key never replaces the seed.
        assert_eq!(write_seed(&sessions, account, 3), Err(Code::Busy));
        assert_eq!(
            private::read(&sessions, &seed_name(account, 3), 64).unwrap(),
            seed
        );
        // Another key ID gets its own seed and key.
        assert_ne!(write_seed(&sessions, account, 4).unwrap(), public);
    }
}
