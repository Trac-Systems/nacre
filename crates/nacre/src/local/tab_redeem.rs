//! Unattended tab redemption for the local provider (14 §2 tag 38 and 16
//! Session claim permissions, bit 38).
//!
//! The node journals, per tab of its provider account, the greatest
//! verified signed total it holds in `service/totals/`. Each journal entry
//! is one private file in `service/redeem/`, named by the tab, holding the
//! tab's expiry and that SignedTotal. The journal holds at most
//! [`MAX_TOTALS`] entries. An entry leaves it [`TAB_GRACE`] heights after
//! the tab's close height, far beyond any reorg, so a redemption a reorg
//! removes is submitted again.
//!
//! From the tab's expiry, the first height after its last service height,
//! through expiry+143 the node signs a sole tag 38 with the provider's
//! installed session key that holds bit 38. It checks the signed bytes like
//! `wallet/relay-signed`, counts them against the person's local grant for
//! that session key and queues them for the producer. Each attempt is
//! valid for at most [`ATTEMPT_BLOCKS`] heights and never past expiry+143,
//! so one that does not land, for example after a reorg or a fee change, is
//! signed again while the window lasts. Starting at expiry leaves the whole
//! 144-height grace as the safety margin. One attempt per session lane is
//! in flight; earlier deadlines go first. Paid serving, and with it this
//! journal, stays closed outside the enabled private profile.

use std::{collections::BTreeMap, io, sync::Arc, time::Duration};

use nacre_codec::{Decode, Hash};
use nacre_crypto::Net;
use nacre_ledger::{AuthorityPolicy, Ledger, LedgerKey, LedgerLeaf, TAB_GRACE, TAB_REDEEM};
use nacre_order::node::At;

use super::{
    admit::Admission,
    daemon::Node,
    human_tx::{
        self, Submission,
        op40::{check_signed, head},
        op41::sign_core,
    },
    journal::{AttemptId, EffectId, Journal, Reservation},
    manifest::schema::Code,
    private,
    roots::Root,
    serve_reads::SignedTotal,
    service_host::MAX_TOTALS,
    spend::{Session, journal_error},
    units::WorkHeight,
};

/// Heights one signed attempt stays valid before a new one replaces it.
pub(super) const ATTEMPT_BLOCKS: u64 = 24;
/// Work limit of one redemption. The unused fee reserve is refunded.
pub(super) const REDEEM_UNITS: u64 = 1_000_000;
const SIGNED_BYTES: u64 = 7990;
const ENTRY_BYTES: u64 = 8 + SIGNED_BYTES;
const POLL: Duration = Duration::from_secs(2);

/// One journaled claim: the tab's expiry and its greatest verified total.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Entry {
    pub(super) tab: Hash,
    pub(super) expiry: u64,
    pub(super) total: u128,
    pub(super) signed: Vec<u8>,
}

impl Entry {
    fn read(bytes: &[u8]) -> Result<Self, Code> {
        let (expiry, signed) = bytes.split_at_checked(8).ok_or(Code::Unverified)?;
        let expiry = u64::decode_exact(expiry).map_err(|_| Code::Unverified)?;
        let total = SignedTotal::read(signed).map_err(|_| Code::Unverified)?;
        Ok(Self {
            tab: total.tab,
            expiry,
            total: total.total,
            signed: signed.to_vec(),
        })
    }

    fn bytes(&self) -> Vec<u8> {
        let mut bytes = self.expiry.to_le_bytes().to_vec();
        bytes.extend_from_slice(&self.signed);
        bytes
    }

    /// The last height a redemption can land.
    pub(super) fn deadline(&self) -> Option<u64> {
        self.expiry.checked_add(TAB_GRACE - 1)
    }
}

fn name(tab: Hash) -> String {
    format!("{}.nbe", blake3::Hash::from_bytes(tab).to_hex())
}

fn storage(error: io::Error) -> Code {
    match error.kind() {
        io::ErrorKind::NotFound => Code::MissingData,
        io::ErrorKind::PermissionDenied => Code::PermissionDenied,
        io::ErrorKind::InvalidData | io::ErrorKind::FileTooLarge => Code::Unverified,
        _ => Code::Unavailable,
    }
}

/// The durable redemption journal in one private directory.
pub(super) struct Book {
    dir: Root,
}

impl Book {
    pub(super) fn new(dir: Root) -> Self {
        Self { dir }
    }

    /// Every entry by tab. A damaged file is skipped and replaced by the
    /// next verified total for its tab.
    pub(super) fn entries(&self) -> Result<BTreeMap<Hash, Entry>, Code> {
        let mut names = Vec::new();
        self.dir
            .visit_regular_files(MAX_TOTALS + 1, |name| {
                if name.ends_with(".nbe") {
                    names.push(name.to_owned());
                }
                Ok(())
            })
            .map_err(storage)?;
        let mut entries = BTreeMap::new();
        for file in names {
            let Ok(bytes) = private::read(&self.dir, &file, ENTRY_BYTES) else {
                continue;
            };
            if let Ok(entry) = Entry::read(&bytes)
                && name(entry.tab) == file
            {
                entries.insert(entry.tab, entry);
            }
        }
        Ok(entries)
    }

    /// Journal each verified total above the held one for an open tab of
    /// `provider`, then drop entries past retention. A full journal takes
    /// no new tab. Returns the number of entries written.
    pub(super) fn observe(
        &self,
        ledger: &Ledger,
        at: At,
        provider: Hash,
        held: &[Vec<u8>],
    ) -> Result<usize, Code> {
        let mut entries = self.entries()?;
        for (tab, entry) in entries.clone() {
            let retained = entry
                .expiry
                .checked_add(2 * TAB_GRACE)
                .is_some_and(|end| at.height < end);
            if !retained {
                match private::remove(&self.dir, &name(tab)) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(storage(error)),
                }
                entries.remove(&tab);
            }
        }
        let mut written = 0;
        for bytes in held {
            let Some(entry) = verified(ledger, at, provider, bytes)? else {
                continue;
            };
            match entries.get(&entry.tab) {
                Some(previous) if previous.total >= entry.total => continue,
                Some(_) => private::replace_durable(&self.dir, &name(entry.tab), &entry.bytes())
                    .map_err(storage)?,
                None if entries.len() >= MAX_TOTALS => continue,
                None => private::publish_new_durable(&self.dir, &name(entry.tab), &entry.bytes())
                    .map_err(storage)?,
            }
            written += 1;
            entries.insert(entry.tab, entry);
        }
        Ok(written)
    }
}

/// A held SignedTotal for an open tab of `provider` on this branch, checked
/// as the redemption will be: domain, open tab, `0 < total ≤ deposit` and
/// the signature under the tab's fixed total key.
fn verified(ledger: &Ledger, at: At, provider: Hash, bytes: &[u8]) -> Result<Option<Entry>, Code> {
    let Ok(total) = SignedTotal::read(bytes) else {
        return Ok(None);
    };
    if (total.net.network_id(), total.net.fork_id()) != (at.network, at.fork)
        || bytes.len() as u64 > SIGNED_BYTES
    {
        return Ok(None);
    }
    let Some(LedgerLeaf::Tab(tab)) = ledger
        .get(&LedgerKey::Tab(total.tab))
        .map_err(|_| Code::Unverified)?
    else {
        return Ok(None);
    };
    let body = &tab.body;
    if body.provider != provider
        || total.total == 0
        || total.total > body.deposit
        || total.verify(body.total_key.as_slice()).is_err()
    {
        return Ok(None);
    }
    Ok(Some(Entry {
        tab: total.tab,
        expiry: body.expiry,
        total: total.total,
        signed: bytes.to_vec(),
    }))
}

/// The journaled claims redeemable at next height `height`: the tab is
/// still open for `provider` with the journaled expiry, its last service
/// height has passed and its last redemption height has not. Earliest
/// deadline first.
pub(super) fn due<'a>(
    entries: impl IntoIterator<Item = &'a Entry>,
    opening: &Ledger,
    height: u64,
    provider: Hash,
) -> Result<Vec<&'a Entry>, Code> {
    let mut due = Vec::new();
    for entry in entries {
        let Some(deadline) = entry.deadline() else {
            continue;
        };
        if !(entry.expiry..=deadline).contains(&height) {
            continue;
        }
        match opening
            .get(&LedgerKey::Tab(entry.tab))
            .map_err(|_| Code::Unverified)?
        {
            Some(LedgerLeaf::Tab(tab))
                if tab.body.provider == provider
                    && tab.body.expiry == entry.expiry
                    && entry.total <= tab.body.deposit =>
            {
                due.push(entry);
            }
            _ => {}
        }
    }
    due.sort_by_key(|entry| (entry.expiry, entry.tab));
    Ok(due)
}

/// The provider's installed session among `key_ids` that may redeem at
/// `height`: it holds bit 38, is unexpired and belongs to the current
/// authority epoch. Returns the key ID and its lane.
pub(super) fn redeemer(
    opening: &Ledger,
    account: Hash,
    height: u64,
    key_ids: impl IntoIterator<Item = u32>,
) -> Result<Option<(u32, u16)>, Code> {
    let Some(owner) = opening.account(account).map_err(|_| Code::Unverified)? else {
        return Ok(None);
    };
    for key_id in key_ids {
        if let Some(entry) = opening
            .session(account, key_id)
            .map_err(|_| Code::Unverified)?
            && entry.grant.permits(TAB_REDEEM)
            && height < entry.grant.expiry_height
            && entry.epoch == owner.auth_epoch
            && entry.grant.co_key.is_none()
        {
            return Ok(Some((key_id, entry.grant.lane)));
        }
    }
    Ok(None)
}

/// The sole tag 38 Submission for `entry` from the provider's session lane
/// at next height `height`. The fee cap allows the base rate to double.
pub(super) fn submission(
    at: At,
    account: Hash,
    (lane, nonce): (u16, u64),
    base_rate: u128,
    height: u64,
    entry: &Entry,
) -> Result<Submission, Code> {
    let deadline = entry.deadline().ok_or(Code::Expired)?;
    let valid_until = height
        .checked_add(ATTEMPT_BLOCKS - 1)
        .ok_or(Code::Expired)?
        .min(deadline);
    let mut action = vec![TAB_REDEEM];
    action.extend_from_slice(&entry.signed);
    Ok(Submission::sole(
        at,
        account,
        lane,
        nonce,
        base_rate.saturating_mul(2).max(1),
        REDEEM_UNITS,
        valid_until,
        action,
    ))
}

/// One scheduler pass on the head: journal new totals, then sign, check,
/// count and queue the earliest due redemption when its lane is free.
/// Returns the queued transaction ID, if any.
pub(super) fn step(node: &Node, journal: &mut Journal) -> Result<Option<Hash>, Code> {
    if !node.19.profile_open() {
        return Ok(None);
    }
    let (Some(provider), Some(dir)) = (node.19.provider()?, node.19.redemption_dir()?) else {
        return Ok(None);
    };
    let book = Book::new(dir);
    let pin = head(node)?;
    let at = pin.at();
    let net = Net::new(at.network, at.fork).map_err(|_| Code::Unverified)?;
    book.observe(
        pin.ledger().ledger(),
        at,
        provider.account,
        &node.19.held_totals()?,
    )?;
    let policy = AuthorityPolicy::from_table(pin.parameters()).map_err(|_| Code::Unverified)?;
    // Bit 38 exists only under the founding profile (16).
    if !policy.safety {
        return Ok(None);
    }
    let (opening, height) = pin.transaction_opening().map_err(|_| Code::Unverified)?;
    let entries = book.entries()?;
    let Some(&entry) = due(entries.values(), &opening, height, provider.account)?.first() else {
        return Ok(None);
    };
    let grants = node.20.account_grants(net, provider.account)?;
    let Some((key_id, lane)) = redeemer(
        &opening,
        provider.account,
        height,
        grants.iter().map(|(key_id, _)| *key_id),
    )?
    else {
        return Err(Code::HumanActionRequired);
    };
    let limits = &grants
        .iter()
        .find(|(id, _)| *id == key_id)
        .ok_or(Code::Internal)?
        .1;
    if limits
        .expiry
        .is_some_and(|expiry| !expiry.permits(WorkHeight::new(height)))
    {
        return Err(Code::Expired);
    }
    let owner = opening
        .account(provider.account)
        .map_err(|_| Code::Unverified)?
        .ok_or(Code::Unverified)?;
    let nonce = *owner.lanes.get(usize::from(lane)).ok_or(Code::Unverified)?;
    // Wait while anything this account queued still holds the lane.
    let free = human_tx::payment_lanes(&node.2, &pin, provider.account, owner.lanes)?;
    if free[usize::from(lane)] != nonce {
        return Ok(None);
    }
    let submission = submission(
        at,
        provider.account,
        (lane, nonce),
        pin.ledger().state().base_rate,
        height,
        entry,
    )?;
    let session = Session {
        account: provider.account,
        key_id,
    };
    let core = submission.core(net, nacre_ledger::Signer::Session { key_id }, None, policy)?;
    if super::training_keys::install::is_managed(&node.2, provider.account, key_id)? {
        return Err(Code::PermissionDenied);
    }
    let proof = sign_core(node, &pin, net, session, &core, policy)?;
    let bytes = submission.signed(&core, &proof, policy)?;
    let checked = check_signed(node, &pin, net, &bytes)?;
    // Charge the local grant only when the queue can take the attempt.
    human_tx::check_queue_room(&node.2, checked.id)?;
    // One reservation per transaction ID: a repeated attempt of the same
    // core is not counted twice.
    journal
        .reserve_checked(
            limits.grant,
            AttemptId(checked.id),
            Reservation {
                effect: EffectId(checked.id),
                debit: checked.debit,
            },
            &limits.caps,
            None,
            || Ok::<(), super::journal::Error>(()),
        )
        .map_err(journal_error)?;
    human_tx::enqueue(&node.2, checked.id, &bytes, || Ok(()))
        .map_err(|error| error.request_code())
        .map(Some)
}

/// Run [`step`] once per new head until the node stops.
pub(super) fn worker(admission: Arc<Admission<Node>>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut seen = None;
        loop {
            tokio::time::sleep(POLL).await;
            let owner = Arc::clone(&admission);
            let previous = seen;
            let pass = tokio::task::spawn_blocking(move || {
                owner.update_publishing(|_, journal, node| {
                    node.6.check_open()?;
                    let block = head(node)?.at().block_id;
                    if previous != Some(block) {
                        // A refused attempt waits for the next head.
                        let _ = step(node, journal);
                    }
                    Ok::<_, Code>(block)
                })
            })
            .await;
            match pass {
                Ok(Ok(Ok(block))) => seen = Some(block),
                Ok(Ok(Err(Code::Busy | Code::Unavailable | Code::MissingData))) => {}
                _ => break,
            }
        }
    })
}

#[cfg(test)]
#[path = "tab_redeem/tests.rs"]
mod tests;
