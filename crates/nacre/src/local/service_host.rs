//! Foreground inference-service owner state on the approved data root.
//!
//! The host writes `service/policy.json` before start. It names the local
//! provider account and its advertised prices, and the tabs each principal
//! may sign totals for. Fixed tab keys live in `service/tab-keys/`, named by
//! the digest of the public key. A key the node created also has its public
//! key in `service/tab-key-owners/<principal>/`, the creating principal's
//! own index. Client tab records live in
//! `service/tabs/`. Provider-held signed totals live in `service/totals/`,
//! one latest SignedTotal per tab. Checked announcements for discovery come
//! from `quotes/` under the approved import root. Private service itself
//! stays disabled under 09 §5.
//!
//! The policy's `operators` entries delegate starting and repricing the
//! provider to a principal. The started Release and consented prices
//! survive a restart. In an enabled profile the node reacquires the
//! model pin after rechecking the operator and provider on the branch.
//!
//! The policy's `checkers` entries are the host's consent to an external
//! check by one exact checker: disclosure and payment are separate
//! approvals, and each entry has its own accounting grant.

use std::{collections::BTreeSet, io};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::Hash;
use nacre_crypto::{HybridSecretKey, Net, Secret};
use nacre_store::{PinnedVersion, Release};
use serde::{Deserialize, Serialize};

use super::{
    journal::{GrantId, Journal},
    manifest::schema::Code,
    private,
    roots::Root,
    spend::journal_error,
};

const STARTED_FILE: &str = "started.json";
const POLICY_BYTES: u64 = 64 * 1024;
pub(super) const MAX_QUOTES: usize = 256;
pub(super) const MAX_TOTALS: usize = 1024;
const QUOTE_BYTES: u64 = 8386;
const TOTAL_BYTES: u64 = 7990;
const TAB_KEYS: &str = "tab-keys";
const TAB_KEY_OWNERS: &str = "tab-key-owners";
/// A principal may hold this many created tab keys that no live tab names.
pub(super) const UNUSED_TAB_KEYS: usize = 16;
/// Entries in one principal's index, keys of live tabs included.
pub(super) const OWNED_TAB_KEYS: usize = 1024;

#[path = "service_host/checker.rs"]
mod checker;
#[path = "service_host/control.rs"]
mod control;
#[cfg(test)]
#[path = "service_host/tests.rs"]
mod tests;

pub(super) use checker::{
    CHECK_EXTERNAL, PAID_CHECK, authorize_external, authorize_paid, check_external, paid_check,
};
#[cfg(test)]
pub(super) use control::{Market, Protection};
pub(super) use control::{
    PRICE, Plan, REQUEST, START, STOP, advertised, authorize, price, refresh, request, resume,
    start, stop,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    version: u8,
    provider: Option<ProviderFile>,
    #[serde(default)]
    operators: Vec<OperatorFile>,
    #[serde(default)]
    tabs: Vec<TabFile>,
    #[serde(default)]
    checkers: Vec<CheckerFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckerFile {
    principal: String,
    network: u32,
    fork: u32,
    checker: String,
    disclose: bool,
    #[serde(default)]
    payment: Option<PaymentFile>,
    grant: String,
    requests: u32,
    expiry: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PaymentFile {
    account: String,
    fees: String,
    spend: String,
}

/// The host's consent to one principal's external checks by one exact
/// checker account on one network.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct CheckerGrant {
    pub(super) principal: String,
    pub(super) net: Net,
    /// The checker's account: the only checker evidence may go to and the
    /// only payee of a checker payment.
    pub(super) checker: Hash,
    /// Disclosure of private evidence to this checker is approved.
    pub(super) disclose: bool,
    /// A separately approved checker payment, if any.
    pub(super) payment: Option<CheckerPayment>,
    pub(super) grant: Hash,
    pub(super) requests: u32,
    pub(super) expiry: u64,
}

/// The paying account and the cumulative caps of all checker payments
/// under one checker grant. Fees and payments count separately.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct CheckerPayment {
    pub(super) account: Hash,
    pub(super) fees: u128,
    pub(super) spend: u128,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperatorFile {
    principal: String,
    network: u32,
    fork: u32,
    grant: String,
    requests: u32,
    expiry: u64,
}

/// A principal's bounded delegation to start and reprice the configured
/// provider on one network.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct OperatorGrant {
    pub(super) principal: String,
    pub(super) net: Net,
    pub(super) grant: Hash,
    pub(super) requests: u32,
    pub(super) expiry: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TabFile {
    principal: String,
    network: u32,
    fork: u32,
    account: String,
    tab: String,
    grant: String,
    requests: u32,
    spend: String,
    expiry: u64,
}

/// A principal's bounded delegation to sign cumulative totals for one tab.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct TabGrant {
    pub(super) principal: String,
    pub(super) net: Net,
    pub(super) account: Hash,
    pub(super) tab: Hash,
    pub(super) grant: Hash,
    pub(super) requests: u32,
    pub(super) spend: u128,
    pub(super) expiry: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderFile {
    account: String,
    price_in: String,
    price_out: String,
}

/// The configured provider identity and its local price.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Provider {
    pub(super) account: Hash,
    pub(super) prices: [u128; 2],
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Started {
    principal: String,
    grant: Hash,
    account: Hash,
    network: u32,
    fork: u32,
    epoch: u64,
    prices: [u128; 2],
    release: String,
}

impl Started {
    fn release(&self) -> Result<Release, Code> {
        let wire = URL_SAFE_NO_PAD
            .decode(&self.release)
            .map_err(|_| Code::Unverified)?;
        Release::decode(&wire).map_err(|_| Code::Unverified)
    }
}

/// Keep the exact started Release readable while serving.
pub(super) struct Running {
    started: Started,
    _pin: PinnedVersion,
}

/// The parsed and checked host policy.
#[derive(Default)]
struct Checked {
    provider: Option<Provider>,
    operators: Vec<OperatorGrant>,
    tabs: Vec<TabGrant>,
    checkers: Vec<CheckerGrant>,
}

pub(super) struct ServiceHost {
    root: Option<Root>,
    import: Option<Root>,
    running: Option<Running>,
    /// A fixture that simulates an enabled 09 §5 profile.
    #[cfg(test)]
    open_profile: bool,
}

impl ServiceHost {
    pub(super) fn open(data: &Root, import: Option<Root>) -> Result<Self, Code> {
        let root = match data.open_dir("service") {
            Ok(root) => {
                private::check_private_dir(&root).map_err(storage)?;
                Some(root)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(storage(error)),
        };
        let host = Self {
            root,
            import,
            running: None,
            #[cfg(test)]
            open_profile: false,
        };
        host.provider()?;
        Ok(host)
    }

    fn policy(&self) -> Result<Option<PolicyFile>, Code> {
        let Some(root) = &self.root else {
            return Ok(None);
        };
        let bytes = match private::read(root, "policy.json", POLICY_BYTES) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(storage(error)),
        };
        let policy: PolicyFile = serde_json::from_slice(&bytes).map_err(|_| Code::Unverified)?;
        if policy.version != 1 {
            return Err(Code::Unverified);
        }
        Ok(Some(policy))
    }

    /// Parse the host policy on every use so a malformed file never applies.
    fn checked(&self) -> Result<Checked, Code> {
        let Some(policy) = self.policy()? else {
            return Ok(Checked::default());
        };
        let provider = policy
            .provider
            .map(|provider| {
                Ok::<_, Code>(Provider {
                    account: parse_hash(&provider.account).ok_or(Code::Unverified)?,
                    prices: [amount(&provider.price_in)?, amount(&provider.price_out)?],
                })
            })
            .transpose()?;
        // Grant IDs are unique across operator and tab grants, so no two
        // delegations share one budget.
        let mut ids = std::collections::BTreeSet::new();
        let mut operators = Vec::new();
        let mut principals = std::collections::BTreeSet::new();
        for operator in policy.operators {
            let grant = OperatorGrant {
                net: Net::new(operator.network, operator.fork).map_err(|_| Code::Unverified)?,
                grant: parse_hash(&operator.grant).ok_or(Code::Unverified)?,
                requests: operator.requests,
                expiry: operator.expiry,
                principal: operator.principal,
            };
            if provider.is_none()
                || grant.principal.is_empty()
                || grant.requests == 0
                || grant.expiry == 0
                || !ids.insert(grant.grant)
                || !principals.insert((grant.principal.clone(), operator.network, operator.fork))
            {
                return Err(Code::Unverified);
            }
            operators.push(grant);
        }
        let mut tabs = Vec::new();
        let mut scopes = std::collections::BTreeSet::new();
        for tab in policy.tabs {
            let grant = TabGrant {
                net: Net::new(tab.network, tab.fork).map_err(|_| Code::Unverified)?,
                account: parse_hash(&tab.account).ok_or(Code::Unverified)?,
                tab: parse_hash(&tab.tab).ok_or(Code::Unverified)?,
                grant: parse_hash(&tab.grant).ok_or(Code::Unverified)?,
                requests: tab.requests,
                spend: amount(&tab.spend)?,
                expiry: tab.expiry,
                principal: tab.principal,
            };
            if grant.principal.is_empty()
                || grant.requests == 0
                || grant.expiry == 0
                || !ids.insert(grant.grant)
                || !scopes.insert((grant.principal.clone(), tab.network, tab.fork, grant.tab))
            {
                return Err(Code::Unverified);
            }
            tabs.push(grant);
        }
        // One grant per (principal, network, fork, checker). Disclosure and
        // payment are separate approvals; an approved payment names its
        // account and a positive spend cap.
        let mut checkers = Vec::new();
        let mut named = std::collections::BTreeSet::new();
        for checker in policy.checkers {
            let payment = checker
                .payment
                .map(|payment| {
                    Ok::<_, Code>(CheckerPayment {
                        account: parse_hash(&payment.account).ok_or(Code::Unverified)?,
                        fees: amount(&payment.fees)?,
                        spend: amount(&payment.spend)?,
                    })
                })
                .transpose()?;
            let grant = CheckerGrant {
                net: Net::new(checker.network, checker.fork).map_err(|_| Code::Unverified)?,
                checker: parse_hash(&checker.checker).ok_or(Code::Unverified)?,
                disclose: checker.disclose,
                payment,
                grant: parse_hash(&checker.grant).ok_or(Code::Unverified)?,
                requests: checker.requests,
                expiry: checker.expiry,
                principal: checker.principal,
            };
            if grant.principal.is_empty()
                || grant.requests == 0
                || grant.expiry == 0
                || grant.payment.is_some_and(|payment| payment.spend == 0)
                || !ids.insert(grant.grant)
                || !named.insert((
                    grant.principal.clone(),
                    checker.network,
                    checker.fork,
                    grant.checker,
                ))
            {
                return Err(Code::Unverified);
            }
            checkers.push(grant);
        }
        Ok(Checked {
            provider,
            operators,
            tabs,
            checkers,
        })
    }

    /// The configured provider and its host-consented prices.
    pub(super) fn provider(&self) -> Result<Option<Provider>, Code> {
        Ok(self.checked()?.provider)
    }

    /// Every tab grant. Grant IDs and (principal, network, fork, tab) are unique.
    pub(super) fn tab_grants(&self) -> Result<Vec<TabGrant>, Code> {
        Ok(self.checked()?.tabs)
    }

    /// The principal's operator grant for this network.
    pub(super) fn operator_grant(&self, principal: &str, net: Net) -> Result<OperatorGrant, Code> {
        self.checked()?
            .operators
            .into_iter()
            .find(|grant| grant.principal == principal && grant.net == net)
            .ok_or(Code::HumanActionRequired)
    }

    fn load_started(&self) -> Result<Option<Started>, Code> {
        let Some(root) = &self.root else {
            return Ok(None);
        };
        match private::read(root, STARTED_FILE, POLICY_BYTES) {
            Ok(raw) => serde_json::from_slice(&raw).map_err(|_| Code::Unverified),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(storage(error)),
        }
    }

    fn save_started(&self, started: Option<&Started>) -> Result<(), Code> {
        let Some(root) = &self.root else {
            return if started.is_none() {
                Ok(())
            } else {
                Err(Code::Unavailable)
            };
        };
        let raw = serde_json::to_vec(&started).map_err(|_| Code::Internal)?;
        if raw.len() as u64 > POLICY_BYTES {
            return Err(Code::LimitExceeded);
        }
        private::replace_durable(root, STARTED_FILE, &raw).map_err(storage)
    }

    /// The Release whose model store pin the service holds.
    #[cfg(test)]
    pub(super) fn pinned(&self) -> Option<Release> {
        self.running.as_ref().map(|running| *running._pin.release())
    }

    /// Simulate the enabled 09 §5 profile on a fixture.
    #[cfg(test)]
    pub(super) fn open_profile(&mut self) {
        self.open_profile = true;
    }

    pub(super) fn profile_open(&self) -> bool {
        #[cfg(test)]
        {
            self.open_profile
        }
        #[cfg(not(test))]
        {
            false
        }
    }

    /// The host's consent to `principal` checking with exactly `checker`.
    /// Any other checker has none.
    pub(super) fn checker_grant(
        &self,
        principal: &str,
        net: Net,
        checker: Hash,
    ) -> Result<CheckerGrant, Code> {
        self.checked()?
            .checkers
            .into_iter()
            .find(|grant| {
                grant.principal == principal && grant.net == net && grant.checker == checker
            })
            .ok_or(Code::HumanActionRequired)
    }

    pub(super) fn tab_grant(&self, principal: &str, net: Net, tab: Hash) -> Result<TabGrant, Code> {
        self.tab_grants()?
            .into_iter()
            .find(|grant| grant.principal == principal && grant.net == net && grant.tab == tab)
            .ok_or(Code::HumanActionRequired)
    }

    /// Register each operator, tab and checker grant for this network with
    /// the spend journal.
    pub(super) fn provision(&self, journal: &mut Journal, net: Net) -> Result<(), Code> {
        let checked = self.checked()?;
        let operators = checked
            .operators
            .iter()
            .map(|grant| (grant.net, grant.grant));
        let tabs = checked.tabs.iter().map(|grant| (grant.net, grant.grant));
        let checkers = checked
            .checkers
            .iter()
            .map(|grant| (grant.net, grant.grant));
        for (grant_net, grant) in operators.chain(tabs).chain(checkers) {
            if grant_net == net {
                journal
                    .register_grant(GrantId(grant))
                    .map_err(journal_error)?;
            }
        }
        Ok(())
    }

    /// The host-held secret for a tab's fixed total key: the 32-byte ML-DSA
    /// seed followed by the 32-byte Ed25519 seed.
    pub(super) fn tab_key(&self, total_key: &[u8]) -> Result<HybridSecretKey, Code> {
        let root = self.root.as_ref().ok_or(Code::HumanActionRequired)?;
        let dir = root
            .open_dir(TAB_KEYS)
            .map_err(|error| match error.kind() {
                io::ErrorKind::NotFound => Code::HumanActionRequired,
                _ => storage(error),
            })?;
        let name = key_name(*blake3::hash(total_key).as_bytes());
        let seeds = private::read(&dir, &name, 64).map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => Code::HumanActionRequired,
            _ => storage(error),
        })?;
        let (ml, ed) = seeds.split_at_checked(32).ok_or(Code::Unverified)?;
        let key = HybridSecretKey::from_seeds(
            ml.try_into().map_err(|_| Code::Unverified)?,
            ed.try_into().map_err(|_| Code::Unverified)?,
        )
        .map_err(|_| Code::Unverified)?;
        if key.public_key().map_err(|_| Code::Unverified)?.to_nbe() != total_key {
            return Err(Code::Unverified);
        }
        Ok(key)
    }

    /// Create a fresh hybrid tab key for `principal`. The seeds go to
    /// `tab-keys/<digest>.nbe` in the layout [`Self::tab_key`] reads, and the
    /// public key to the principal's own index. `live` holds the digests of
    /// the total keys that open tabs name at the checked head: an indexed key
    /// outside it is unused. Returns the public key's NBE bytes and digest.
    pub(super) fn create_tab_key(
        &mut self,
        data: &Root,
        principal: &str,
        live: &BTreeSet<Hash>,
    ) -> Result<(Vec<u8>, Hash), Code> {
        let root = match &self.root {
            Some(root) => root.clone(),
            None => {
                let root = private_dir(data, "service")?;
                self.root = Some(root.clone());
                root
            }
        };
        let keys = private_dir(&root, TAB_KEYS)?;
        let index = private_dir(&private_dir(&root, TAB_KEY_OWNERS)?, &owner_dir(principal))?;
        let (entries, owned) = owned_tab_keys(&index)?;
        if entries >= OWNED_TAB_KEYS {
            return Err(Code::LimitExceeded);
        }
        let unused = owned
            .iter()
            .filter(|digest| !live.contains(*digest))
            .count();
        if unused >= UNUSED_TAB_KEYS {
            return Err(Code::LimitExceeded);
        }
        let mut seeds = vec![0; 64];
        getrandom::fill(&mut seeds).map_err(|_| Code::Unavailable)?;
        let seeds = Secret::from_owned(seeds);
        let (ml, ed) = seeds.expose().split_at(32);
        let public = HybridSecretKey::from_seeds(
            ml.try_into().map_err(|_| Code::Internal)?,
            ed.try_into().map_err(|_| Code::Internal)?,
        )
        .and_then(|key| key.public_key())
        .map_err(|_| Code::Internal)?
        .to_nbe();
        let digest = *blake3::hash(&public).as_bytes();
        let name = key_name(digest);
        // The secret is published first. An interrupted creation leaves at
        // most a key nobody learned, outside every principal's index.
        private::publish_new_durable(&keys, &name, seeds.expose()).map_err(storage)?;
        private::publish_new_durable(&index, &name, &public).map_err(storage)?;
        Ok((public, digest))
    }

    /// The private directory of client tab records.
    pub(super) fn tabs_dir(&self) -> Result<Root, Code> {
        let root = self.root.as_ref().ok_or(Code::HumanActionRequired)?;
        let dir = root.create_dir("tabs").map_err(storage)?;
        private::check_private_dir(&dir).map_err(storage)?;
        Ok(dir)
    }

    /// The private journal of provider tab claims due for redemption, if
    /// the host has a data root.
    pub(super) fn redemption_dir(&self) -> Result<Option<Root>, Code> {
        self.root
            .as_ref()
            .map(|root| private_dir(root, "redeem"))
            .transpose()
    }

    /// Candidate announcements in name order. A missing directory lists none.
    pub(super) fn quotes(&self) -> Result<Vec<Vec<u8>>, Code> {
        let Some(import) = &self.import else {
            return Ok(Vec::new());
        };
        files(import, "quotes", MAX_QUOTES, QUOTE_BYTES, |dir, name| {
            let mut bytes = Vec::new();
            io::Read::read_to_end(
                &mut io::Read::take(dir.open_read(name)?, QUOTE_BYTES + 1),
                &mut bytes,
            )?;
            Ok(bytes)
        })
    }

    /// Latest provider-held signed totals in name order.
    pub(super) fn held_totals(&self) -> Result<Vec<Vec<u8>>, Code> {
        let Some(root) = &self.root else {
            return Ok(Vec::new());
        };
        files(root, "totals", MAX_TOTALS, TOTAL_BYTES, |dir, name| {
            private::read(dir, name, TOTAL_BYTES + 1)
        })
    }
}

fn files(
    parent: &Root,
    name: &str,
    limit: usize,
    max: u64,
    read: impl Fn(&Root, &str) -> io::Result<Vec<u8>>,
) -> Result<Vec<Vec<u8>>, Code> {
    let dir = match parent.open_dir(name) {
        Ok(dir) => dir,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(storage(error)),
    };
    let mut names = Vec::new();
    dir.visit_regular_files(limit, |name| {
        if name.ends_with(".nbe") {
            names.push(name.to_owned());
        }
        Ok(())
    })
    .map_err(storage)?;
    names.sort_unstable();
    names
        .iter()
        .map(|name| {
            let bytes = read(&dir, name).map_err(storage)?;
            if bytes.len() as u64 > max {
                return Err(Code::TooLarge);
            }
            Ok(bytes)
        })
        .collect()
}

fn amount(text: &str) -> Result<u128, Code> {
    if text.is_empty() || (text.len() > 1 && text.starts_with('0')) {
        return Err(Code::Unverified);
    }
    text.parse().map_err(|_| Code::Unverified)
}

pub(super) fn parse_hash(text: &str) -> Option<Hash> {
    blake3::Hash::from_hex(text).ok().map(|id| *id.as_bytes())
}

fn key_name(digest: Hash) -> String {
    format!("{}.nbe", blake3::Hash::from_bytes(digest).to_hex())
}

/// A principal's index directory, named by the digest of the principal.
fn owner_dir(principal: &str) -> String {
    blake3::hash(principal.as_bytes()).to_hex().to_string()
}

fn private_dir(parent: &Root, name: &str) -> Result<Root, Code> {
    let dir = parent.create_dir(name).map_err(storage)?;
    private::check_private_dir(&dir).map_err(storage)?;
    Ok(dir)
}

/// The key digests in one principal's index.
fn owned_tab_keys(index: &Root) -> Result<(usize, Vec<Hash>), Code> {
    let mut owned = Vec::new();
    let mut entries = 0;
    let visited = index.visit_regular_files(OWNED_TAB_KEYS + 1, |name| {
        entries += 1;
        if let Some(digest) = name
            .strip_suffix(".nbe")
            .and_then(parse_hash)
            .filter(|&digest| key_name(digest) == name)
        {
            owned.push(digest);
        }
        Ok(())
    });
    if entries > OWNED_TAB_KEYS {
        return Err(Code::LimitExceeded);
    }
    visited.map_err(storage)?;
    Ok((entries, owned))
}

impl ServiceHost {
    /// The public keys in one principal's index that no live tab names.
    pub(super) fn unused_tab_keys(
        &self,
        principal: &str,
        live: &BTreeSet<Hash>,
    ) -> Result<Vec<(Hash, Vec<u8>)>, Code> {
        let Some(root) = &self.root else {
            return Ok(Vec::new());
        };
        let index = match root
            .open_dir(TAB_KEY_OWNERS)
            .and_then(|owners| owners.open_dir(&owner_dir(principal)))
        {
            Ok(index) => index,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(storage(error)),
        };
        private::check_private_dir(&index).map_err(storage)?;
        let mut keys = owned_tab_keys(&index)?
            .1
            .into_iter()
            .filter(|digest| !live.contains(digest))
            .map(|digest| {
                let public = private::read(&index, &key_name(digest), 4096).map_err(storage)?;
                if *blake3::hash(&public).as_bytes() != digest
                    || !matches!(
                        nacre_crypto::PublicKey::from_nbe(&public),
                        Ok(nacre_crypto::PublicKey::Hybrid { .. })
                    )
                {
                    return Err(Code::Unverified);
                }
                Ok((digest, public))
            })
            .collect::<Result<Vec<_>, Code>>()?;
        keys.sort();
        Ok(keys)
    }

    #[cfg(test)]
    pub(super) fn owned_tab_keys(&self, principal: &str) -> Result<Vec<(Hash, Vec<u8>)>, Code> {
        self.unused_tab_keys(principal, &BTreeSet::new())
    }
}

fn storage(error: io::Error) -> Code {
    match error.kind() {
        io::ErrorKind::NotFound => Code::MissingData,
        io::ErrorKind::FileTooLarge => Code::TooLarge,
        io::ErrorKind::PermissionDenied => Code::PermissionDenied,
        io::ErrorKind::InvalidData => Code::Unverified,
        _ => Code::Unavailable,
    }
}
