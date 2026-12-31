//! Commit, open and reconcile one pair under the reporter's authority.
//!
//! 58 is planned for the next inclusion c on the checked head with
//! `valid_until = c`. Its 59 names the 58 Tx ID with the same salt and
//! proof and `c+1 <= valid_until <= c+32`, inside the authority expiry.
//! The whole protected opening is journaled before 58 is signed. 59 stays
//! private until a successful 58 at c is on the branch with the matching
//! live reservation, and is released only for a next height in
//! c+1..=valid_until. Only stored signed bytes are ever retransmitted.

use nacre_codec::{BoundedBytes, Decode, Encode, Hash};
use nacre_ledger::evidence::{SafetyAction, SafetyCommit, SafetyOpen, SafetyProof, Target};

use crate::{
    Error, Result,
    accounting::{Accounts, Amounts, HoldState},
    journal::{Bytes, Candidate, Inclusion, Journal, Pair, Plan, Point, Record, Tag},
    settings::{Authority, Settings},
    signer::{Expect, MasterSigner, OPEN_WINDOW, tx_id},
};

/// The sender's account on the checked head.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccountView {
    /// The next consecutive nonce on the reporter's lane.
    pub next_nonce: u64,
    pub spendable: u128,
    /// Whether the account's Master rule is already on the ledger.
    pub revealed: bool,
    /// The ID of the installed rule. It equals the account ID until the
    /// rule is replaced; after that the reporter key no longer controls it.
    pub rule: Option<Hash>,
}

/// The checked public branch, read by the reporter itself.
pub trait Chain {
    fn head(&self) -> Result<Point>;
    /// `ReporterPrincipal` under the head's rules.
    fn reporter_principal(&self) -> Result<u128>;
    /// The base fee of `units` at `max_base_fee`.
    fn max_fee(&self, max_base_fee: u128, units: u64, tip: u128) -> Result<u128>;
    fn account(&self, account: Hash, lane: u16) -> Result<AccountView>;
    /// A live reservation (30) of `reporter` for `commit`.
    fn live_reservation(&self, reporter: Hash, commit: Hash) -> Result<Option<Hash>>;
    /// Collection (31) or association already recorded for the edit.
    fn collected(&self, commit: Hash) -> Result<bool>;
    /// The canonical Test is already in the roster (32/33).
    fn test_recorded(&self, test: Hash) -> Result<bool>;
    /// The checked receipt of a Tx ID on the selected branch.
    fn inclusion(&self, id: Hash) -> Result<Option<Inclusion>>;
    /// Whether `point` is on the selected branch.
    fn on_branch(&self, point: Point) -> Result<bool>;
}

/// Publication of one pending signed item, kind 74 class 0.
pub trait Publish {
    fn publish(&mut self, locator: Hash, item: &[u8]) -> Result<()>;
}

/// Encode a SignedTx as a pending signed item, `v=1, class 0, bytes`.
pub fn pending_item(signed: &[u8]) -> Result<(Hash, Vec<u8>)> {
    const TX_BYTES: usize = 196_608;
    let mut item = 1u16.encode_to_vec();
    0u8.encode(&mut item);
    BoundedBytes::<TX_BYTES>::new(signed.to_vec())
        .map_err(|_| Error::Refused("signed transaction length"))?
        .encode(&mut item);
    let mut hasher = nacre_p2p::gossip::transport_hasher(nacre_p2p::gossip::PENDING_KIND)
        .ok_or(Error::Invalid("pending locator"))?;
    hasher.update(&item);
    Ok((hasher.finalize(), item))
}

/// One reportable change, for the status projection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Event {
    Planned { pair: Hash, c: u64 },
    Sent { pair: Hash, tag: Tag, id: Hash },
    Resent { pair: Hash, tag: Tag, id: Hash },
    Included { pair: Hash, tag: Tag },
    Reverted { pair: Hash, tag: Tag },
    Retired { pair: Hash, reason: String },
    Waiting { pair: Hash, reason: &'static str },
}

pub struct Reporter<'a, C, P> {
    pub settings: &'a Settings,
    pub accounts: Accounts<'a>,
    pub signer: &'a MasterSigner,
    pub journal: &'a mut Journal,
    pub chain: &'a C,
    pub publish: &'a mut P,
}

fn fresh_salt() -> Result<[u8; 32]> {
    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt).map_err(|_| Error::Invalid("randomness"))?;
    Ok(salt)
}

impl<C: Chain, P: Publish> Reporter<'_, C, P> {
    fn authority(&self) -> &Authority {
        &self.settings.authority
    }

    /// Reconcile every planned pair first, then advance eligible pairs.
    /// The stop control and the authority check gate every new reservation,
    /// signature and send, never reconciliation.
    pub fn step(&mut self, grant: &Authority, executable: &Hash) -> Result<Vec<Event>> {
        let head = self.chain.head()?;
        let mut events = self.reconcile()?;
        if self.accounts.stopped() {
            return Ok(events);
        }
        self.settings.bind(grant, executable, head.height + 1)?;
        let pairs: Vec<Hash> = self.journal.state.pairs.keys().copied().collect();
        for pair in pairs {
            if self.accounts.stopped() {
                break;
            }
            self.advance(pair, head, &mut events)?;
        }
        self.settle(head)?;
        Ok(events)
    }

    /// Match each signed ID to its checked receipt on the selected branch.
    pub fn reconcile(&mut self) -> Result<Vec<Event>> {
        let mut events = Vec::new();
        let planned: Vec<(Hash, Tag, Hash, Option<Inclusion>)> = self
            .journal
            .state
            .pairs
            .iter()
            .flat_map(|(pair, state)| {
                state.steps.iter().filter_map(move |(tag, step)| {
                    step.signed
                        .as_ref()
                        .map(|(_, id)| (*pair, *tag, *id, step.included))
                })
            })
            .collect();
        for (pair, tag, id, known) in planned {
            let found = self.chain.inclusion(id)?;
            match (known, found) {
                (Some(old), Some(new)) if old == new => {}
                (_, Some(inclusion)) => {
                    self.journal.append(Record::Included {
                        pair,
                        tag,
                        id,
                        inclusion,
                    })?;
                    events.push(Event::Included { pair, tag });
                }
                (Some(_), None) => {
                    self.journal.append(Record::Reverted { pair, tag, id })?;
                    events.push(Event::Reverted { pair, tag });
                }
                (None, None) => {}
            }
        }
        Ok(events)
    }

    fn retire(&mut self, pair: Hash, reason: &str, events: &mut Vec<Event>) -> Result<()> {
        self.journal.append(Record::Retired {
            pair,
            reason: reason.to_owned(),
        })?;
        events.push(Event::Retired {
            pair,
            reason: reason.to_owned(),
        });
        Ok(())
    }

    /// The account, key and branch checks before each signature and send.
    fn eligible(&self, candidate: &Candidate) -> Result<std::result::Result<(), &'static str>> {
        if self.accounts.stopped() {
            return Err(Error::Stopped);
        }
        let authority = self.authority();
        let account = self.chain.account(authority.account, authority.lane)?;
        if account
            .rule
            .is_some_and(|rule| rule != self.signer.account())
        {
            return Err(Error::Unauthorized(
                "the account's rule no longer matches the key",
            ));
        }
        let target = Target::decode_exact(&candidate.target.decode()?)
            .map_err(|_| Error::Invalid("candidate target"))?;
        let landing = Point {
            height: target.height,
            block: target.block,
        };
        if !self.chain.on_branch(landing)? {
            return Ok(Err("the landing left the selected branch"));
        }
        Ok(Ok(()))
    }

    fn advance(&mut self, pair: Hash, head: Point, events: &mut Vec<Event>) -> Result<()> {
        let Some(state) = self.journal.pair(&pair).cloned() else {
            return Ok(());
        };
        if state.retired.is_some() {
            return Ok(());
        }
        if let (Some(candidate), Some(_)) = (&state.candidate, &state.plan)
            && state.step(Tag::Open).included.is_none()
            && let Err(reason) = self.eligible(candidate)?
        {
            return self.retire(pair, reason, events);
        }
        let next = head.height + 1;
        let Some(plan) = state.plan.clone() else {
            let Some(candidate) = state.candidate.clone() else {
                return Ok(());
            };
            return self.plan(&candidate, head, events);
        };
        let commit = state.step(Tag::Commit);
        let open = state.step(Tag::Open);
        match (&commit.included, &open.included) {
            (_, Some(_)) => Ok(()),
            (Some(included), None) => {
                if included.status != 0 || included.at.height != plan.c {
                    return self.retire(pair, "the reservation failed", events);
                }
                if next > plan.open_valid_until {
                    return self.retire(pair, "the opening window closed", events);
                }
                if open.signed.is_some() {
                    return self.send(pair, Tag::Open, &state, events);
                }
                let candidate = state
                    .candidate
                    .as_ref()
                    .ok_or(Error::Invalid("candidate"))?;
                if self
                    .chain
                    .live_reservation(self.authority().account, candidate.commit)?
                    != Some(plan.commit_id)
                {
                    events.push(Event::Waiting {
                        pair,
                        reason: "no matching live reservation",
                    });
                    return Ok(());
                }
                let terms = self.settings.fee_terms;
                let fee = self
                    .chain
                    .max_fee(terms.max_base_fee, terms.open_units, terms.tip)?;
                let authority = *self.authority();
                if self
                    .chain
                    .account(authority.account, authority.lane)?
                    .spendable
                    < fee
                {
                    events.push(Event::Waiting {
                        pair,
                        reason: "reporter funding required",
                    });
                    return Ok(());
                }
                if self.chain.collected(candidate.commit)? {
                    // 31 already guarantees the refund at expiry. Keep the
                    // opening private and watch for the refund.
                    return self.retire(
                        pair,
                        "another report won; watching for the refund",
                        events,
                    );
                }
                if !self.sign(pair, Tag::Open, &plan, events)? {
                    return Ok(());
                }
                let state = self.journal.pair(&pair).cloned().unwrap_or_default();
                self.send(pair, Tag::Open, &state, events)
            }
            (None, None) => {
                if next > plan.c {
                    if commit.exposed {
                        // Keep watching both IDs; no replacement pair.
                        return self.retire(pair, "the reservation was not included at c", events);
                    }
                    return self.retire(pair, "the commit deadline passed before sending", events);
                }
                if commit.signed.is_some() {
                    return self.send(pair, Tag::Commit, &state, events);
                }
                if !self.sign(pair, Tag::Commit, &plan, events)? {
                    return Ok(());
                }
                let state = self.journal.pair(&pair).cloned().unwrap_or_default();
                self.send(pair, Tag::Commit, &state, events)
            }
        }
    }

    /// Preflight a candidate and persist its whole protected opening.
    fn plan(&mut self, candidate: &Candidate, head: Point, events: &mut Vec<Event>) -> Result<()> {
        let pair = candidate.pair;
        let authority = *self.authority();
        let duplicate = self.journal.state.pairs.iter().any(|(other, state)| {
            *other != pair
                && state.retired.is_none()
                && state.plan.is_some()
                && state.candidate.as_ref().is_some_and(|other| {
                    other.commit == candidate.commit || other.test == candidate.test
                })
        });
        if duplicate {
            return self.retire(
                pair,
                "the journal already holds a filing for this edit or test",
                events,
            );
        }
        if self.chain.collected(candidate.commit)? || self.chain.test_recorded(candidate.test)? {
            return self.retire(pair, "the test or edit is already reported", events);
        }
        if self
            .chain
            .live_reservation(authority.account, candidate.commit)?
            .is_some()
        {
            return self.retire(pair, "a reservation for this edit is already live", events);
        }
        let c = head.height + 1;
        if c > authority.expiry {
            return Err(Error::Unauthorized("authority expired"));
        }
        let open_valid_until = (c + OPEN_WINDOW).min(authority.expiry);
        if open_valid_until <= c {
            return Err(Error::Unauthorized("authority expires before the opening"));
        }
        if let Err(reason) = self.eligible(candidate)? {
            return self.retire(pair, reason, events);
        }
        let terms = self.settings.fee_terms;
        let fees = [terms.commit_units, terms.open_units]
            .into_iter()
            .try_fold(0u128, |total, units| {
                let fee = self.chain.max_fee(terms.max_base_fee, units, terms.tip)?;
                total.checked_add(fee).ok_or(Error::Limit("fee maxima"))
            })?;
        let principal = self.chain.reporter_principal()?;
        let account = self.chain.account(authority.account, authority.lane)?;
        let needed = principal
            .checked_add(fees)
            .ok_or(Error::Limit("gross funds"))?;
        if account.spendable < needed {
            events.push(Event::Waiting {
                pair,
                reason: "reporter funding required",
            });
            return Ok(());
        }
        let amounts = Amounts {
            requests: 2,
            fees,
            principal,
            work: 0,
        };

        let target = Target::decode_exact(&candidate.target.decode()?)
            .map_err(|_| Error::Invalid("candidate target"))?;
        let proof = SafetyProof::decode_exact(&candidate.proof.decode()?)
            .map_err(|_| Error::Invalid("candidate proof"))?;
        let landing = BoundedBytes::new(candidate.landing.decode()?)
            .map_err(|_| Error::Invalid("candidate landing"))?;
        let salt = fresh_salt()?;
        let commit_action = SafetyAction::Commit(Box::new(SafetyCommit {
            target,
            landing,
            hidden: proof.seal(authority.account, salt),
        }))
        .encode_to_vec();
        let commit_core = self.signer.core(
            account.next_nonce,
            c,
            !account.revealed,
            terms.commit_units,
            &commit_action,
        );
        let commit_id = tx_id(&commit_core);
        let open_action = SafetyAction::Open(Box::new(SafetyOpen {
            reservation: commit_id,
            salt,
            proof,
        }))
        .encode_to_vec();
        let open_core = self.signer.core(
            account.next_nonce + 1,
            open_valid_until,
            false,
            terms.open_units,
            &open_action,
        );
        // Both cores pass the signer's checks before anything is reserved
        // or persisted.
        self.signer.check(
            &commit_core,
            Expect::Commit {
                c,
                nonce: account.next_nonce,
            },
        )?;
        self.signer.check(
            &open_core,
            Expect::Open {
                c,
                nonce: account.next_nonce + 1,
                reservation: commit_id,
            },
        )?;
        // A crash after this reservation and before the plan reuses the
        // same hold for the same pair and amounts.
        self.accounts.reserve(pair, amounts)?;
        let open_id = tx_id(&open_core);
        self.journal.append(Record::Plan(Box::new(Plan {
            pair,
            c,
            parent: head,
            salt: Bytes::new(&salt),
            commit_core: Bytes::new(&commit_core),
            commit_id,
            open_core: Bytes::new(&open_core),
            open_id,
            open_valid_until,
            reserved: amounts,
        })))?;
        events.push(Event::Planned { pair, c });
        let state = self.journal.pair(&pair).cloned().unwrap_or_default();
        let plan = state.plan.clone().ok_or(Error::Invalid("plan"))?;
        if !self.sign(pair, Tag::Commit, &plan, events)? {
            return Ok(());
        }
        let state = self.journal.pair(&pair).cloned().unwrap_or_default();
        self.send(pair, Tag::Commit, &state, events)
    }

    /// Sign the planned core once. Intent is durable before the key is
    /// used; intent without stored bytes retires the pair. Returns whether
    /// stored signed bytes exist.
    pub fn sign(
        &mut self,
        pair: Hash,
        tag: Tag,
        plan: &Plan,
        events: &mut Vec<Event>,
    ) -> Result<bool> {
        let step = self
            .journal
            .pair(&pair)
            .map(|state| state.step(tag))
            .unwrap_or_default();
        if step.signed.is_some() {
            return Ok(true);
        }
        if step.intent {
            self.retire(pair, "uncertain signing outcome", events)?;
            return Ok(false);
        }
        let (core, expect, id) = match tag {
            Tag::Commit => (
                plan.commit_core.decode()?,
                Expect::Commit {
                    c: plan.c,
                    nonce: nonce_of(&plan.commit_core.decode()?)?,
                },
                plan.commit_id,
            ),
            Tag::Open => (
                plan.open_core.decode()?,
                Expect::Open {
                    c: plan.c,
                    nonce: nonce_of(&plan.open_core.decode()?)?,
                    reservation: plan.commit_id,
                },
                plan.open_id,
            ),
        };
        if tx_id(&core) != id {
            return Err(Error::Refused("changed bytes"));
        }
        self.signer.check(&core, expect)?;
        if self.accounts.stopped() {
            return Err(Error::Stopped);
        }
        self.journal.append(Record::Intent { pair, tag })?;
        let signed = self.signer.sign_safety(&core, expect)?;
        self.journal.append(Record::Signed {
            pair,
            tag,
            signed: Bytes::new(&signed),
            id,
        })?;
        Ok(true)
    }

    /// Record possible exposure, then send the stored bytes unchanged.
    fn send(&mut self, pair: Hash, tag: Tag, state: &Pair, events: &mut Vec<Event>) -> Result<()> {
        let step = state.step(tag);
        let (signed, id) = step.signed.ok_or(Error::Invalid("send before signing"))?;
        let (locator, item) = pending_item(&signed)?;
        if self.accounts.stopped() {
            return Err(Error::Stopped);
        }
        if !step.exposed {
            self.journal.append(Record::Exposed { pair, tag, id })?;
        }
        self.publish.publish(locator, &item)?;
        events.push(if step.exposed {
            Event::Resent { pair, tag, id }
        } else {
            Event::Sent { pair, tag, id }
        });
        Ok(())
    }

    /// Reconcile actual fees once a pair can change no further: its 59 is
    /// included, or the reservation deadline c+33 has passed.
    fn settle(&mut self, head: Point) -> Result<()> {
        let usage = self.accounts.usage()?;
        let pairs: Vec<(Hash, Pair)> = self
            .journal
            .state
            .pairs
            .iter()
            .map(|(id, pair)| (*id, pair.clone()))
            .collect();
        for (id, pair) in pairs {
            let Some(plan) = &pair.plan else { continue };
            if usage
                .hold(&id)
                .is_none_or(|hold| hold.state != HoldState::Reserved)
            {
                continue;
            }
            let open = pair.step(Tag::Open).included;
            if open.is_none() && head.height <= plan.c + OPEN_WINDOW + 1 {
                continue;
            }
            let fees = [Tag::Commit, Tag::Open]
                .into_iter()
                .filter_map(|tag| pair.step(tag).included.map(|inclusion| inclusion.fee))
                .try_fold(0u128, u128::checked_add)
                .ok_or(Error::Invalid("actual fees"))?;
            self.accounts.settle(id, fees)?;
        }
        Ok(())
    }
}

/// The nonce field of a canonical core, after version, net, account, lane.
fn nonce_of(core: &[u8]) -> Result<u64> {
    let start = 2 + 4 + 4 + 32 + 2;
    let bytes = core
        .get(start..start + 8)
        .ok_or(Error::Invalid("core nonce"))?;
    let mut reader = nacre_codec::Reader::new(bytes);
    u64::decode(&mut reader).map_err(|_| Error::Invalid("core nonce"))
}
