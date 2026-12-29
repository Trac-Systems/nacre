//! AgentHub consent for hosted attachments.
//!
//! The trusted host records each hosted principal's consent in `hub.json`
//! beside `grants.json` in the fixed config directory. Neither a request nor
//! the active data root can select the file. Attach binds the handle to the
//! row's consent ID. Every later check rereads the live row, so a withdrawn,
//! narrowed or replaced consent applies before the next effect.

use std::{
    collections::{BTreeSet, HashSet},
    io,
};

use nacre_codec::Hash;
use nacre_crypto::Net;
use serde::Deserialize;

use super::{
    admit::Attempt,
    grants::{Client, Subject},
    journal::{Budget, Debit, GrantId},
    manifest::{Operation, schema::Code},
    private,
    roots::Root,
    units::{AssetId, BaseAmount, WorkHeight},
};

#[cfg(all(test, unix))]
mod tests;

pub(super) const FILE: &str = "hub.json";
const FILE_BYTES: u64 = 256 * 1024;
const P2P: &str = "p2p";
const LOCALHOST: &str = "localhost";
const MONEY: &str = "money";

/// Operations whose effect sends to or fetches from 11 peers. A hosted
/// counted attempt of any of these needs the host's p2p approval.
/// Local preparation, local compute, exports, local publication and job
/// controls stay off this list.
pub(super) const P2P_OPERATIONS: &[&str] = &[
    "bounty/open",
    "bounty/reveal",
    "bounty/settle",
    "chain/relay-dispute",
    "model/follow",
    "model/pull",
    "model/update",
    "node/peer-add",
    "node/relay-set",
    "node/sync",
    "serve/check-external",
    "serve/paid-check",
    "serve/request",
    "serve/set-price",
    "serve/start",
    "serve/tab-total",
    "wallet/actions",
    "wallet/batch-send",
    "wallet/claim",
    "wallet/contract-call",
    "wallet/escrow-open",
    "wallet/hash-lock",
    "wallet/refund",
    "wallet/relay-signed",
    "wallet/schedule-claim",
    "wallet/schedule-open",
    "wallet/send",
    "wallet/stream-open",
    "wallet/stream-withdraw",
    "wallet/tab-close",
    "wallet/tab-open",
    "wallet/tab-top-up",
    "wallet/time-lock",
    "work/commit",
    "work/reveal",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HubFile {
    version: u8,
    consents: Vec<Row>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    principal: String,
    client: String,
    network: u32,
    fork: u32,
    consent: String,
    permissions: Vec<String>,
    requests: u32,
    fees: u128,
    spend: u128,
    #[serde(default)]
    assets: Vec<AssetCap>,
    expiry: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AssetCap {
    asset: String,
    limit: u128,
}

/// One live host consent for a hosted subject.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Consent {
    /// The host's consent ID, bound to the handle at attach.
    pub(super) id: Hash,
    /// The durable accounting identity of the host's cumulative caps. It
    /// depends on the principal, domain and consent ID, not on a handle.
    pub(super) grant: GrantId,
    p2p: bool,
    localhost: bool,
    money: bool,
    caps: Budget,
    /// Exclusive work height for counted money attempts.
    expiry: u64,
}

impl Consent {
    pub(super) fn review(&self) -> serde_json::Value {
        serde_json::json!({
            "id": blake3::Hash::from_bytes(self.id).to_hex().as_str(),
            "p2p": self.p2p,
            "localhost": self.localhost,
            "money": self.money,
            "caps": self.caps.review(),
            "height_expiry": self.expiry.to_string(),
        })
    }

    pub(super) fn status(&self, height: WorkHeight, used: &Budget) -> serde_json::Value {
        serde_json::json!({
            "id": blake3::Hash::from_bytes(self.id).to_hex().as_str(),
            "p2p": self.p2p,
            "localhost": self.localhost,
            "money": self.money,
            "height_expiry": self.expiry.to_string(),
            "expired": height.get() >= self.expiry,
            "caps": self.caps.review(),
            "used": used.review(),
        })
    }

    /// Refuse an operation the host has not approved, before any authority,
    /// budget, signing or reservation.
    pub(super) fn permit(&self, row: &Operation, attempt: Attempt) -> Result<(), Code> {
        if matches!(attempt, Attempt::Read) {
            return Ok(());
        }
        if row.money_sensitive && !self.money {
            return Err(Code::PermissionDenied);
        }
        self.permit_network(row.name)
    }

    /// The network part of `permit`, also rechecked at each phase of a
    /// hosted local job.
    pub(super) fn permit_network(&self, operation: &str) -> Result<(), Code> {
        if needs_p2p(operation) && !self.p2p {
            return Err(Code::PermissionDenied);
        }
        Ok(())
    }

    /// A hosted request outside the launcher's private peer uses the loopback
    /// listener and needs localhost approval.
    pub(super) fn permit_loopback(&self) -> Result<(), Code> {
        if self.localhost {
            Ok(())
        } else {
            Err(Code::PermissionDenied)
        }
    }

    /// The host's cumulative ceilings at this checked height.
    pub(super) fn caps(&self, height: WorkHeight) -> Result<Budget, Code> {
        if height.get() >= self.expiry {
            return Err(Code::Expired);
        }
        Ok(self.caps.clone())
    }
}

pub(super) fn needs_p2p(operation: &str) -> bool {
    P2P_OPERATIONS.binary_search(&operation).is_ok()
}

/// The live consent for this subject, or `None` for a standalone subject.
/// An unreadable or invalid file refuses every subject.
pub(super) fn consent(config: &Root, subject: &Subject) -> Result<Option<Consent>, Code> {
    let bytes = match private::read_config(config, FILE, FILE_BYTES) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            return Err(Code::PermissionDenied);
        }
        Err(_) => return Err(Code::Internal),
    };
    parse(&bytes, subject)
}

fn parse(bytes: &[u8], subject: &Subject) -> Result<Option<Consent>, Code> {
    let file: HubFile = serde_json::from_slice(bytes).map_err(|_| Code::Internal)?;
    if file.version != 1 {
        return Err(Code::Internal);
    }
    let mut subjects = HashSet::new();
    let mut found = None;
    for row in file.consents {
        let (owner, consent) = row.decode()?;
        if !subjects.insert((owner.client, owner.principal.clone(), row_net(&owner))) {
            return Err(Code::Internal);
        }
        if &owner == subject {
            found = Some(consent);
        }
    }
    Ok(found)
}

fn row_net(subject: &Subject) -> (u32, u32) {
    (subject.net.network_id(), subject.net.fork_id())
}

fn client(name: &str) -> Result<Client, Code> {
    match name {
        "cli" => Ok(Client::Cli),
        "mcp" => Ok(Client::Mcp),
        "dashboard" => Ok(Client::Dashboard),
        _ => Err(Code::Internal),
    }
}

fn hash(text: &str) -> Result<Hash, Code> {
    blake3::Hash::from_hex(text)
        .map(|hash| *hash.as_bytes())
        .map_err(|_| Code::Internal)
}

impl Row {
    fn decode(&self) -> Result<(Subject, Consent), Code> {
        if self.principal.is_empty() || self.expiry == 0 {
            return Err(Code::Internal);
        }
        let net = Net::new(self.network, self.fork).map_err(|_| Code::Internal)?;
        let subject = Subject {
            principal: self.principal.clone(),
            client: client(&self.client)?,
            net,
        };
        // Strictly sorted, unique and known, like the manifest's names.
        if !self
            .permissions
            .is_sorted_by(|left, right| left.as_str() < right.as_str())
            || self
                .permissions
                .iter()
                .any(|name| ![LOCALHOST, MONEY, P2P].contains(&name.as_str()))
        {
            return Err(Code::Internal);
        }
        let granted = |name| self.permissions.iter().any(|granted| granted == name);
        let mut amounts = Debit::default();
        amounts.fees = BaseAmount::new(self.fees);
        amounts.spend = BaseAmount::new(self.spend);
        let mut assets = BTreeSet::new();
        for cap in &self.assets {
            let asset = AssetId::new(hash(&cap.asset)?).ok_or(Code::Internal)?;
            if !assets.insert(asset.get()) || cap.limit == 0 {
                return Err(Code::Internal);
            }
            amounts.set_asset(asset.amount(cap.limit));
        }
        let id = hash(&self.consent)?;
        let grant = grant(&subject, id);
        Ok((
            subject,
            Consent {
                id,
                grant,
                p2p: granted(P2P),
                localhost: granted(LOCALHOST),
                money: granted(MONEY),
                caps: Budget {
                    requests: self.requests,
                    amounts,
                },
                expiry: self.expiry,
            },
        ))
    }
}

/// Both of a principal's clients share the counters of one consent ID.
fn grant(subject: &Subject, consent: Hash) -> GrantId {
    let mut key = blake3::Hasher::new_derive_key("nacre/local/hub-consent-grant/v1");
    key.update(&super::jobs::principal_key(&subject.principal));
    key.update(&subject.net.network_id().to_le_bytes());
    key.update(&subject.net.fork_id().to_le_bytes());
    key.update(&consent);
    GrantId(*key.finalize().as_bytes())
}
