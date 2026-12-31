//! Local approval and key custody for foreground wallet sessions (spec 08 §11.1
//! and §11.4).

use std::io;

use nacre_codec::Hash;
use nacre_crypto::{HybridSecretKey, Net};
use serde::{Deserialize, Serialize};

use super::{
    journal::{Budget, Debit, GrantId, Journal},
    manifest::schema::Code,
    private,
    roots::Root,
    spend::{Limits, Session, journal_error},
    units::{AssetId, BaseAmount, BudgetExpiry, WorkHeight},
};

const POLICY_BYTES: u64 = 256 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    version: u8,
    grants: Vec<Grant>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    principal: String,
    network: u32,
    fork: u32,
    account: Hash,
    key_id: u32,
    grant: Hash,
    requests: u32,
    fees: u128,
    spend: u128,
    #[serde(default)]
    assets: Vec<AssetCap>,
    expiry: u64,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AssetCap {
    asset: Hash,
    limit: u128,
}

impl Grant {
    fn matches(&self, net: Net) -> bool {
        (self.network, self.fork) == (net.network_id(), net.fork_id())
    }

    fn limits(&self) -> Result<Limits, Code> {
        let mut amounts = Debit::default();
        amounts.fees = BaseAmount::new(self.fees);
        amounts.spend = BaseAmount::new(self.spend);
        for cap in &self.assets {
            let asset = AssetId::new(cap.asset).ok_or(Code::Unverified)?;
            amounts.set_asset(asset.amount(cap.limit));
        }
        Ok(Limits {
            grant: GrantId(self.grant),
            caps: Budget {
                requests: self.requests,
                amounts,
            },
            expiry: Some(BudgetExpiry(WorkHeight::new(self.expiry))),
        })
    }
}

/// The approved local session policy in the data directory, if any.
pub(super) struct Sessions {
    data: Root,
}

impl Sessions {
    pub(super) fn owns_account(
        &self,
        principal: &str,
        net: Net,
        account: Hash,
    ) -> Result<bool, Code> {
        Ok(self.policy()?.iter().any(|grant| {
            grant.principal == principal && grant.matches(net) && grant.account == account
        }))
    }

    pub(super) fn open(data: &Root) -> Result<Self, Code> {
        let sessions = Self { data: data.clone() };
        sessions.root()?;
        Ok(sessions)
    }

    // Reopen from the pinned parent. The first seed can arrive while the
    // node is running, and a substituted link must never redirect custody.
    fn root(&self) -> Result<Option<Root>, Code> {
        match self.data.wallet_sessions() {
            Ok(root) => Ok(Some(root)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(storage(error)),
        }
    }

    /// Register each approved accounting grant for the active domain.
    pub(super) fn provision(&self, journal: &mut Journal, net: Net) -> Result<(), Code> {
        for grant in self
            .policy()?
            .into_iter()
            .filter(|grant| grant.matches(net))
        {
            journal
                .register_grant(GrantId(grant.grant))
                .map_err(journal_error)?;
        }
        Ok(())
    }

    fn policy(&self) -> Result<Vec<Grant>, Code> {
        let Some(root) = &self.root()? else {
            return Ok(Vec::new());
        };
        let bytes = match private::read(root, "policy.json", POLICY_BYTES) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(storage(error)),
        };
        Self::parse_policy(&bytes)
    }

    fn parse_policy(bytes: &[u8]) -> Result<Vec<Grant>, Code> {
        let policy: PolicyFile = serde_json::from_slice(bytes).map_err(|_| Code::Unverified)?;
        let mut ids = std::collections::BTreeSet::new();
        let mut owners = std::collections::BTreeSet::new();
        if policy.version != 1
            || policy.grants.iter().any(|grant| {
                grant.principal.is_empty()
                    || grant.requests == 0
                    || grant.expiry == 0
                    || Net::new(grant.network, grant.fork).is_err()
                    || !ids.insert(grant.grant)
                    || !owners.insert((
                        &grant.principal,
                        grant.network,
                        grant.fork,
                        grant.account,
                        grant.key_id,
                    ))
            })
        {
            return Err(Code::Unverified);
        }
        Ok(policy.grants)
    }

    /// Every approved session key of `account` on `net` with its limits,
    /// in key ID order. Unattended claims count against these grants.
    pub(super) fn account_grants(
        &self,
        net: Net,
        account: Hash,
    ) -> Result<Vec<(u32, Limits)>, Code> {
        let mut grants = self
            .policy()?
            .into_iter()
            .filter(|grant| grant.matches(net) && grant.account == account)
            .map(|grant| Ok((grant.key_id, grant.limits()?)))
            .collect::<Result<Vec<_>, Code>>()?;
        grants.sort_by_key(|(key_id, _)| *key_id);
        Ok(grants)
    }

    /// The principal's approval for exactly this session key. Missing
    /// approval needs the human path.
    pub(super) fn limits(
        &self,
        principal: &str,
        net: Net,
        session: Session,
    ) -> Result<Limits, Code> {
        self.policy()?
            .into_iter()
            .find(|grant| {
                grant.matches(net)
                    && grant.principal == principal
                    && grant.account == session.account
                    && grant.key_id == session.key_id
            })
            .ok_or(Code::HumanActionRequired)?
            .limits()
    }
}

impl Sessions {
    /// The node-held secret of an approved session key: the 32-byte ML-DSA
    /// and Ed25519 seeds in `key-<account>-<key_id>.seed`. Without one the
    /// node cannot sign, and the request needs the human path.
    pub(super) fn signer(&self, account: Hash, key_id: u32) -> Result<HybridSecretKey, Code> {
        let root = &self.root()?.ok_or(Code::HumanActionRequired)?;
        let name = format!(
            "key-{}-{key_id}.seed",
            blake3::Hash::from_bytes(account).to_hex()
        );
        let seed = match private::read(root, &name, 64) {
            Ok(seed) => nacre_crypto::Secret::from_owned(seed),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(Code::HumanActionRequired);
            }
            Err(error) => return Err(storage(error)),
        };
        let seed = seed.expose();
        let (Some(ml_dsa), Some(ed25519)) = (
            seed.get(..32).and_then(|bytes| bytes.try_into().ok()),
            seed.get(32..).and_then(|bytes| bytes.try_into().ok()),
        ) else {
            return Err(Code::Unverified);
        };
        HybridSecretKey::from_seeds(ml_dsa, ed25519).map_err(|_| Code::Unverified)
    }
}

fn storage(error: io::Error) -> Code {
    match error.kind() {
        io::ErrorKind::NotFound => Code::MissingData,
        io::ErrorKind::PermissionDenied => Code::PermissionDenied,
        _ => Code::Unavailable,
    }
}

mod status;
pub(super) use status::{STATUS, start as status};
pub(super) mod training;

/// Add exactly one approved accounting row to an otherwise unchanged policy.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Addition {
    pub principal: String,
    pub account: Hash,
    pub grant: Hash,
    pub network: u32,
    pub fork: u32,
    pub requests: u32,
    pub fees: u128,
    pub spend: u128,
    pub expiry: u64,
}
impl Addition {
    fn matches(&self, row: &Grant, id: u32) -> bool {
        row.key_id == id
            && row.grant == self.grant
            && row.account == self.account
            && row.principal == self.principal
            && row.network == self.network
            && row.fork == self.fork
            && row.fees == self.fees
            && row.spend == self.spend
            && row.requests == self.requests
            && row.expiry == self.expiry
            && row.assets.is_empty()
    }
    pub(super) fn include(&self, current: Option<&[u8]>, id: u32) -> Result<Vec<u8>, Code> {
        let mut grants = current
            .map(Sessions::parse_policy)
            .transpose()?
            .unwrap_or_default();
        if grants.iter().any(|row| {
            row.grant == self.grant
                || (row.key_id == id
                    && row.account == self.account
                    && row.network == self.network
                    && row.fork == self.fork)
        }) {
            return Err(Code::Busy);
        }
        grants.push(Grant {
            principal: self.principal.clone(),
            account: self.account,
            grant: self.grant,
            key_id: id,
            network: self.network,
            fork: self.fork,
            requests: self.requests,
            fees: self.fees,
            spend: self.spend,
            expiry: self.expiry,
            assets: vec![],
        });
        let bytes =
            serde_json::to_vec(&PolicyFile { version: 1, grants }).map_err(|_| Code::Internal)?;
        if bytes.len() as u64 > POLICY_BYTES {
            return Err(Code::TooLarge);
        }
        Sessions::parse_policy(&bytes)?;
        Ok(bytes)
    }
    pub(super) fn check(&self, sessions: &Sessions, id: u32) -> Result<Limits, Code> {
        let rows = sessions.policy()?;
        let mut found = rows.iter().filter(|row| {
            row.key_id == id
                && row.account == self.account
                && row.network == self.network
                && row.fork == self.fork
        });
        let row = found.next().ok_or(Code::PermissionDenied)?;
        if !self.matches(row, id) || found.next().is_some() {
            return Err(Code::PermissionDenied);
        }
        row.limits()
    }
}
