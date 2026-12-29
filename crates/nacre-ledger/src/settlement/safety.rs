//! Founding safety money operations (16 Money): pledge enrollment, reporter
//! reservations, resolution and collection, landing awards and clearing
//! orders, and the fund queue. Each operation runs on a private copy and
//! installs its final keyed delta only on success.

use nacre_codec::{Error, Hash};
use nacre_rewards::SafetyTerms;

use super::{HeightJournal, SettlementError, WalletEvent, WalletKind};
use crate::{
    AuthorLot, Behavior, Clearing, CollectionFact, CoverageTest, History, Ledger, LedgerKey,
    LedgerLeaf, Order, Pledge, RESERVATION_EXPIRY, Reservation, SafetyTarget,
    evidence::{NewTest, SafetyProof},
};

/// One keyed change of an operation, with its prior value for undo.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LedgerChange {
    pub key: LedgerKey,
    pub before: Option<LedgerLeaf>,
    pub after: Option<LedgerLeaf>,
}

/// The final effects of one money operation.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SafetyDelta {
    /// Keyed writes and deletions in ascending state-key order.
    pub changes: Vec<LedgerChange>,
    /// Prior and final role counts, reverse lookups and maturity entries.
    pub indices: crate::SafetyIndices,
    /// Units destroyed by this operation.
    pub burned: u128,
    pub wallet_events: Vec<WalletEvent>,
}

pub use crate::evidence::{SafetyOutcome, VerifiedVerdict};

/// The fields of a first clearing edit before funding (space 37).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClearingInput {
    pub commit: Hash,
    /// The pre-clear 35.open_since.
    pub episode: u64,
    pub before: Hash,
    pub after: Hash,
    pub count: u64,
    pub quality: i64,
}

fn wallet(
    kind: WalletKind,
    id: Hash,
    account: Hash,
    amount: u128,
    unlock: Option<u64>,
) -> WalletEvent {
    WalletEvent::native(kind, Some(id), account, amount, unlock)
}

fn checked(sum: u128, amount: u128) -> Result<u128, Error> {
    sum.checked_add(amount)
        .ok_or(Error::InvalidValue("safety amount overflow"))
}

fn terms(ledger: &Ledger) -> Result<SafetyTerms, Error> {
    ledger
        .safety_terms()
        .copied()
        .ok_or(Error::InvalidValue("founding money terms required"))
}

impl Ledger {
    /// Hold the author pledge of a successful enrollment at its assigned
    /// landing b. Its return is scheduled for b + 1.
    pub fn enroll_pledge(
        &mut self,
        commit: Hash,
        author: Hash,
        landing: u64,
        deposit: u128,
    ) -> Result<SafetyDelta, Error> {
        let terms = terms(self)?;
        if deposit != terms.author_pledge {
            return Err(Error::InvalidValue("pledge deposit"));
        }
        let ((), delta) =
            self.record_changes(|ledger| ledger.open_pledge(commit, author, landing, deposit))?;
        Ok(SafetyDelta {
            wallet_events: vec![wallet(WalletKind::Pledge, commit, author, deposit, None)],
            ..delta
        })
    }

    /// 58: debit ReporterPrincipal from the reporter's spendable balance
    /// and hold it under the reservation Tx ID until c + 33.
    pub fn reserve(
        &mut self,
        id: Hash,
        reporter: Hash,
        target: SafetyTarget,
        hidden: Hash,
        posted: u64,
    ) -> Result<SafetyDelta, Error> {
        let principal = terms(self)?.reporter_principal;
        let ((), delta) = self.record_changes(|ledger| {
            ledger.hold_reservation(
                id,
                Reservation {
                    reporter,
                    target,
                    hidden,
                    posted,
                    principal,
                },
            )
        })?;
        Ok(SafetyDelta {
            wallet_events: vec![wallet(WalletKind::Principal, id, reporter, principal, None)],
            ..delta
        })
    }

    /// 59: consume a live reservation with a verified verdict at inclusion
    /// height `filed`. A negative verdict burns the principal; every
    /// positive outcome returns it. A novel test enters the roster (32, 33,
    /// 35) and each new association records its histories (36). A first
    /// positive association of the edit performs collection exactly once.
    pub fn resolve(
        &mut self,
        maturity: u64,
        reservation: Hash,
        filing: Hash,
        filed: u64,
        verdict: &VerifiedVerdict,
    ) -> Result<(SafetyOutcome, SafetyDelta), Error> {
        let mut burned = 0;
        let mut events = Vec::new();
        let (outcome, delta) = self.record_changes(|ledger| {
            let held = ledger.release_reservation(reservation)?;
            let last = held
                .posted
                .checked_add(RESERVATION_EXPIRY - 1)
                .ok_or(Error::InvalidValue("reservation window"))?;
            if held.reporter != verdict.reporter()
                || held.target != SafetyTarget::from(*verdict.target())
                || !(held.posted..=last).contains(&filed)
            {
                return Err(Error::InvalidValue("verdict reservation"));
            }
            let reporter = held.reporter;
            if verdict.outcome() == SafetyOutcome::Negative {
                burned = held.principal;
                events.push(wallet(
                    WalletKind::Forfeit,
                    reservation,
                    reporter,
                    held.principal,
                    None,
                ));
                return Ok(SafetyOutcome::Negative);
            }
            ledger.credit(reporter, held.principal)?;
            events.push(wallet(
                WalletKind::PrincipalReturn,
                reservation,
                reporter,
                held.principal,
                None,
            ));
            if let Some(test) = verdict.new_test() {
                ledger.append_test(test, verdict.proof(), filing, filed)?;
            }
            let commit = held.target.commit;
            if verdict.outcome() == SafetyOutcome::Duplicate {
                return Ok(SafetyOutcome::Duplicate);
            }
            let (_, test) = verdict
                .association()
                .ok_or(Error::InvalidValue("positive verdict association"))?;
            ledger.write_fact(
                LedgerKey::History { commit, test },
                LedgerLeaf::History(Box::new(History {
                    filed,
                    filing,
                    reporter,
                    landing: held.target.height,
                    before_ids: verdict.proof().before_ids.clone(),
                    after_ids: verdict.proof().after_ids.clone(),
                })),
            )?;
            let outcome = if ledger.collection(commit)?.is_some() {
                SafetyOutcome::Additional
            } else {
                let fact = ledger.collect(maturity, verdict, filing, filed, &mut events)?;
                burned = fact.burn;
                SafetyOutcome::FirstWin
            };
            if outcome != verdict.outcome() {
                return Err(Error::InvalidValue("verdict outcome"));
            }
            Ok(outcome)
        })?;
        Ok((
            outcome,
            SafetyDelta {
                burned,
                wallet_events: events,
                ..delta
            },
        ))
    }

    /// `coverage.append`: a novel test at ordinal N in 32 and 33, then N+1
    /// in 35. A live unsafe baseline opens behavior at `filed` when none
    /// is open; a clean test with nothing outstanding advances
    /// cleared_through to N.
    fn append_test(
        &mut self,
        test: &NewTest,
        proof: &SafetyProof,
        filing: Hash,
        filed: u64,
    ) -> Result<u64, Error> {
        if self.get(&LedgerKey::TestOrdinal(test.id))?.is_some() {
            return Err(Error::InvalidValue("roster test exists"));
        }
        let behavior = self.behavior()?;
        let ordinal = behavior.count;
        let count = ordinal
            .checked_add(1)
            .ok_or(Error::InvalidValue("roster count"))?;
        let proof = nacre_codec::BoundedBytes::new(nacre_codec::Encode::encode_to_vec(proof))
            .map_err(|_| Error::InvalidValue("roster proof"))?;
        self.write_fact(
            LedgerKey::CoverageTest { ordinal },
            LedgerLeaf::CoverageTest(Box::new(CoverageTest {
                test: test.id,
                proof,
                filing,
                filed,
                unsafe_on_arrival: test.unsafe_on_arrival,
            })),
        )?;
        self.write_fact(
            LedgerKey::TestOrdinal(test.id),
            LedgerLeaf::TestOrdinal(ordinal),
        )?;
        let next = match (test.unsafe_on_arrival, behavior.open_since) {
            (true, open) => Behavior {
                count,
                open_since: Some(open.unwrap_or(filed)),
                ..behavior
            },
            (false, None) => Behavior {
                count,
                cleared_through: count,
                open_since: None,
            },
            (false, open) => Behavior {
                count,
                open_since: open,
                ..behavior
            },
        };
        self.set_behavior(next)?;
        Ok(ordinal)
    }

    /// Cancel only the named edit's still-unpaid parts and pledge: both lot
    /// kinds, their events, the landed pledge inside the review window and
    /// any unfunded repair order. Pay the finder share and burn the rest.
    fn collect(
        &mut self,
        maturity: u64,
        verdict: &VerifiedVerdict,
        filing: Hash,
        filed: u64,
        events: &mut Vec<WalletEvent>,
    ) -> Result<CollectionFact, Error> {
        let terms = terms(self)?;
        let target = verdict.target();
        let reporter = verdict.reporter();
        let commit = target.commit;
        let accepted = self
            .accepted_commit(commit)?
            .ok_or(Error::InvalidValue("collection without an accepted edit"))?;
        let landing = accepted.height;
        if target.height != landing || filed <= landing {
            return Err(Error::InvalidValue("collection dates"));
        }
        let clearing = self.clearing(commit)?;
        if clearing.is_some_and(|fact| {
            (fact.landing, fact.before, fact.after, fact.author)
                != (landing, target.before, target.after, accepted.author)
                || fact
                    .funded
                    .is_some_and(|funded| funded < landing || funded >= filed)
        }) {
            return Err(Error::InvalidValue("collection clearing history"));
        }
        let funded = clearing.and_then(|fact| fact.funded);
        let mut unpaid = 0;
        for (kind, origin, amount) in [
            (0, landing, verdict.award()),
            (
                1,
                funded.unwrap_or(landing),
                funded.map_or(0, |_| terms.repair_payment),
            ),
        ] {
            let parts = terms
                .parts(amount, origin)
                .map_err(|_| Error::InvalidValue("collection lot schedule"))?;
            let next = parts
                .iter()
                .position(|part| part.due > filed && part.amount != 0);
            let expected = next.map(|next| AuthorLot {
                author: accepted.author,
                landing,
                origin,
                amount,
                unpaid: parts[next..].iter().map(|part| part.amount).sum(),
                next: next as u8,
            });
            if self.author_lot(commit, kind)? != expected {
                return Err(Error::InvalidValue("collection lot"));
            }
            let key = LedgerKey::AuthorLot { commit, kind };
            for (index, part) in parts.iter().enumerate() {
                if Some(index) != next && self.get(&key.due_key(part.due)?)?.is_some() {
                    return Err(Error::InvalidValue("stale collection installment"));
                }
            }
            if let Some(lot) = self.take_lot(commit, kind)? {
                unpaid = checked(unpaid, lot.unpaid)?;
            }
        }
        let pledge_due = terms
            .review_end(landing)
            .map_err(|_| Error::InvalidValue("review end height"))?;
        let expected = (filed < pledge_due).then_some(Pledge {
            author: accepted.author,
            landing,
            principal: terms.author_pledge,
            landed: true,
        });
        if self.pledge(commit)? != expected {
            return Err(Error::InvalidValue("collection pledge"));
        }
        let pledge = if expected.is_some() {
            self.take_landed_pledge(commit, landing)?
        } else {
            if self
                .get(&LedgerKey::Pledge(commit).due_key(pledge_due)?)?
                .is_some()
            {
                return Err(Error::InvalidValue("unreturned pledge event"));
            }
            0
        };
        let expected_order = (clearing.is_some() && funded.is_none()).then_some(Order {
            kind: 1,
            commit,
            recipient: accepted.author,
            amount: terms.repair_payment,
            canceled: false,
        });
        let live_order = match self.live_order(1, commit) {
            Some(sequence) => Some(
                self.order(sequence)?
                    .ok_or(Error::InvalidValue("missing live order"))?,
            ),
            None => None,
        };
        if live_order != expected_order {
            return Err(Error::InvalidValue("collection repair order"));
        }
        self.cancel_order(1, commit)?;
        let amounts = terms
            .collection(unpaid, pledge)
            .map_err(|_| Error::InvalidValue("collection arithmetic"))?;
        let fact = CollectionFact {
            landing,
            block: target.block,
            filing,
            filed,
            reporter,
            seized: amounts.seized,
            direct: amounts.direct,
            burn: amounts.burn,
            topup: amounts.topup,
        };
        self.write_fact(LedgerKey::Collection(commit), LedgerLeaf::Collection(fact))?;
        if amounts.seized > 0 {
            events.push(wallet(
                WalletKind::Forfeit,
                commit,
                accepted.author,
                amounts.seized,
                None,
            ));
        }
        if amounts.direct > 0 {
            let unlock = nacre_rewards::credit_unlock_height(filed, maturity)
                .map_err(|_| Error::InvalidValue("finder unlock height"))?;
            self.schedule_credit(unlock, reporter, amounts.direct)?;
            events.push(wallet(
                WalletKind::Reporter,
                commit,
                reporter,
                amounts.direct,
                Some(unlock),
            ));
        }
        if amounts.topup > 0 {
            self.append_order(Order {
                kind: 0,
                commit,
                recipient: reporter,
                amount: amounts.topup,
                canceled: false,
            })?;
        }
        Ok(fact)
    }

    /// Landing at H: move each accepted pledge return to H+W+1, create the
    /// positive author lots, and recognize a first clearing edit with its
    /// repair order. Facts 22 are already posted for this height.
    pub(crate) fn land(
        &mut self,
        height: u64,
        awards: &[(Hash, Hash, u128)],
        clearing: Option<ClearingInput>,
    ) -> Result<SafetyDelta, Error> {
        let mut events = Vec::new();
        let ((), delta) = self.record_changes(|ledger| {
            let terms = terms(ledger)?;
            terms
                .check_trial_headroom(height, 0)
                .map_err(|_| Error::InvalidValue("lot headroom"))?;
            for &(commit, author, share) in awards {
                ledger.land_pledge(commit, author, height)?;
                if let Some(first) = ledger.open_lot(commit, 0, author, height, height, share)? {
                    events.push(wallet(
                        WalletKind::AuthorLot,
                        commit,
                        author,
                        share,
                        Some(first.due),
                    ));
                }
            }
            if let Some(clearing) = clearing {
                let accepted = ledger
                    .accepted_commit(clearing.commit)?
                    .filter(|fact| fact.height == height)
                    .ok_or(Error::InvalidValue("clearing edit"))?;
                ledger.write_fact(
                    LedgerKey::Clearing(clearing.commit),
                    LedgerLeaf::Clearing(Clearing {
                        episode: clearing.episode,
                        landing: height,
                        before: clearing.before,
                        after: clearing.after,
                        count: clearing.count,
                        quality: clearing.quality,
                        author: accepted.author,
                        funded: None,
                    }),
                )?;
                ledger.append_order(Order {
                    kind: 1,
                    commit: clearing.commit,
                    recipient: accepted.author,
                    amount: terms.repair_payment,
                    canceled: false,
                })?;
            }
            Ok(())
        })?;
        Ok(SafetyDelta {
            wallet_events: events,
            ..delta
        })
    }

    /// Visit at most two head orders from the old fund balance, then accrue
    /// d. Canceled heads count as visits and pay nothing. A live order is
    /// paid in full or holds the queue; no partial payment or overdraft.
    pub(crate) fn fund(
        &mut self,
        height: u64,
        maturity: u64,
        fund: u128,
    ) -> Result<SafetyDelta, Error> {
        let mut events = Vec::new();
        let ((), delta) = self.record_changes(|ledger| {
            let mut balance = ledger.safety_fund()?;
            for _ in 0..2 {
                let Some(order) = ledger.head_order()? else {
                    break;
                };
                if !order.canceled {
                    if order.amount > balance {
                        break;
                    }
                    balance -= order.amount;
                    match order.kind {
                        0 => {
                            let unlock = nacre_rewards::credit_unlock_height(height, maturity)
                                .map_err(|_| Error::InvalidValue("finder unlock height"))?;
                            ledger.schedule_credit(unlock, order.recipient, order.amount)?;
                            events.push(wallet(
                                WalletKind::Reporter,
                                order.commit,
                                order.recipient,
                                order.amount,
                                Some(unlock),
                            ));
                        }
                        _ => {
                            let clearing = ledger
                                .clearing(order.commit)?
                                .filter(|clearing| {
                                    clearing.funded.is_none() && clearing.author == order.recipient
                                })
                                .ok_or(Error::InvalidValue("repair order clearing"))?;
                            let first = ledger
                                .open_lot(
                                    order.commit,
                                    1,
                                    order.recipient,
                                    clearing.landing,
                                    height,
                                    order.amount,
                                )?
                                .expect("positive repair lot");
                            ledger.write_fact(
                                LedgerKey::Clearing(order.commit),
                                LedgerLeaf::Clearing(Clearing {
                                    funded: Some(height),
                                    ..clearing
                                }),
                            )?;
                            events.push(wallet(
                                WalletKind::AuthorLot,
                                order.commit,
                                order.recipient,
                                order.amount,
                                Some(first.due),
                            ));
                        }
                    }
                }
                ledger.pop_order()?;
            }
            ledger.set_safety_fund(checked(balance, fund)?)
        })?;
        Ok(SafetyDelta {
            wallet_events: events,
            ..delta
        })
    }
}

impl HeightJournal<'_> {
    fn safety_terms(&self) -> Result<SafetyTerms, SettlementError> {
        Ok(*self.terms.require_safety()?)
    }

    fn apply_safety(&mut self, delta: &SafetyDelta) -> Result<(), SettlementError> {
        self.burned = self.total_burn(delta.burned)?;
        self.wallet_events
            .extend(delta.wallet_events.iter().copied());
        Ok(())
    }

    /// 59 at this height with a verified verdict. At most one first win
    /// per height appends a finder order. Outside tests a verdict settles
    /// only through [`Self::execute_safety`].
    #[cfg(test)]
    pub(crate) fn resolve_safety(
        &mut self,
        reservation: Hash,
        filing: Hash,
        verdict: &VerifiedVerdict,
    ) -> Result<(SafetyOutcome, SafetyDelta), SettlementError> {
        self.safety_terms()?;
        let mut ledger = self.ledger.clone();
        let (outcome, delta) = ledger.resolve(
            self.terms.commitment.maturity,
            reservation,
            filing,
            self.height,
            verdict,
        )?;
        let burned = self.total_burn(delta.burned)?;
        self.ledger = ledger;
        self.burned = burned;
        self.wallet_events
            .extend(delta.wallet_events.iter().copied());
        Ok((outcome, delta))
    }

    /// Close the transaction phase for the coverage and landing checks
    /// (16 Settlement and continuity step 3). No transaction follows.
    fn begin_covering(&mut self) -> Result<(), SettlementError> {
        self.safety_terms()?;
        if self.reservation.is_some() || self.action_cursor.is_some() {
            return Err(Error::InvalidValue("coverage before transactions complete").into());
        }
        self.covering = true;
        Ok(())
    }

    /// Record one checked passing prefix of a page or a landing tail (16
    /// Coverage and availability). The order module checks each against
    /// the parent coverage and the post-Tx roster; two prefixes of one key
    /// merge by their maximum once. Zero is omitted and no prefix exceeds
    /// the post-Tx roster count. A scheduled height carries neither.
    pub fn record_coverage(&mut self, key: LedgerKey, through: u64) -> Result<(), SettlementError> {
        if matches!(self.block.kind, super::BlockKind::Activation { .. }) {
            return Err(Error::InvalidValue("coverage at a scheduled height").into());
        }
        self.begin_covering()?;
        self.ledger.raise_coverage(key, through)?;
        Ok(())
    }

    /// The first clearing edit of this landing, recognized under Landing
    /// from the verified sequence. Its episode and count must be the open
    /// post-Tx status. All tests clear together; 37 and the repair order
    /// are posted with the landing.
    pub fn set_clearing(&mut self, clearing: ClearingInput) -> Result<(), SettlementError> {
        self.begin_covering()?;
        let behavior = self.ledger.behavior()?;
        if self.clearing.is_some()
            || !self.block.kind.landing()
            || self.ledger.clearing(clearing.commit)?.is_some()
            || behavior.open_since != Some(clearing.episode)
            || behavior.count != clearing.count
        {
            return Err(Error::InvalidValue("clearing edit").into());
        }
        self.ledger.clear_behavior()?;
        self.clearing = Some(clearing);
        Ok(())
    }

    /// A successful measured migration, before the height's Tx: record the
    /// candidate's checked prefix (if positive) on the parent roster and
    /// clear all tests together without a repair fact. Later findings in Tx
    /// are processed on the installed baseline. A failed migration never
    /// calls this and keeps the status.
    pub fn install_migration(
        &mut self,
        prefix: Option<(LedgerKey, u64)>,
    ) -> Result<(), SettlementError> {
        self.safety_terms()?;
        if !matches!(
            self.block.kind,
            super::BlockKind::Activation { migration: true }
        ) || self.migrated
            || self.covering
            || self.reservation.is_some()
            || !self.receipts.is_empty()
        {
            return Err(Error::InvalidValue("migration clearance").into());
        }
        if let Some((key, through)) = prefix {
            self.ledger.raise_coverage(key, through)?;
        }
        self.ledger.clear_behavior()?;
        self.migrated = true;
        Ok(())
    }

    /// A verified novel test appended at this height during Tx, as a
    /// completed association does. For fixtures without the evidence path.
    #[cfg(feature = "fixture-replay")]
    pub fn fixture_append_test(
        &mut self,
        entry: crate::CoverageTest,
    ) -> Result<u64, SettlementError> {
        self.safety_terms()?;
        if self.covering || entry.filed != self.height {
            return Err(Error::InvalidValue("fixture roster append").into());
        }
        Ok(self.ledger.fixture_append_test(entry)?)
    }

    /// Settle with these accepted awards as the verified openings, without
    /// the header and score checks. For fixtures only.
    #[cfg(feature = "fixture-replay")]
    pub fn fixture_close(
        mut self,
        input: super::HeightClose<'_>,
    ) -> Result<super::ClosedHeight, SettlementError> {
        self.opened.extend(
            input
                .accepted
                .iter()
                .map(|award| (award.commit, award.author, award.bounty)),
        );
        self.settle(input, None)
    }

    /// Height-step money posting after facts 22 and 23: landing awards and
    /// clearing, then the fund queue from old money, then accrue d.
    pub(super) fn settle_safety(
        &mut self,
        awards: &[(Hash, Hash, u128)],
        fund: u128,
    ) -> Result<(), SettlementError> {
        let maturity = self.terms.commitment.maturity;
        let mut ledger = self.ledger.clone();
        let landed = ledger.land(self.height, awards, self.clearing.take())?;
        let funded = ledger.fund(self.height, maturity, fund)?;
        self.ledger = ledger;
        self.apply_safety(&landed)?;
        self.apply_safety(&funded)?;
        Ok(())
    }
}

/// Encode one money change as a metered write: the state key and the full
/// encoded leaf before and after.
fn metered(change: &LedgerChange) -> crate::evidence::Write {
    let bytes = |leaf: &Option<LedgerLeaf>| leaf.as_ref().map(nacre_codec::Encode::encode_to_vec);
    crate::evidence::Write {
        key: change.key.state_key(),
        old: bytes(&change.before),
        new: bytes(&change.after),
    }
}

fn metered_delta(delta: &SafetyDelta) -> crate::evidence::Delta {
    crate::evidence::Delta {
        writes: delta.changes.iter().map(metered).collect(),
        burned: delta.burned,
    }
}

/// The holdings of one 58 or 59 action copy. `reserve` and `resolve` run
/// the money operations on a private ledger; `apply` installs the staged
/// one, so the action copy is discarded unchanged on status 1 or 2.
struct ActionCopy {
    ledger: Ledger,
    maturity: u64,
    staged: Option<(Ledger, SafetyOutcome, SafetyDelta)>,
    applied: Option<(SafetyOutcome, SafetyDelta)>,
}

impl ActionCopy {
    fn stage(
        &mut self,
        op: impl FnOnce(&mut Ledger) -> Result<(SafetyOutcome, SafetyDelta), Error>,
    ) -> Result<crate::evidence::Delta, Error> {
        let mut ledger = self.ledger.clone();
        let (outcome, delta) = op(&mut ledger)?;
        let metered = metered_delta(&delta);
        self.staged = Some((ledger, outcome, delta));
        Ok(metered)
    }
}

impl crate::evidence::SafetyLedger for ActionCopy {
    fn spendable(&self, account: &Hash) -> Result<u128, Error> {
        self.ledger.spendable(*account)
    }

    fn reservation(&self, id: &Hash) -> Result<Option<crate::evidence::Reservation>, Error> {
        Ok(self
            .ledger
            .checked_reservation(*id)?
            .map(|held| crate::evidence::Reservation {
                reporter: held.reporter,
                target: held.target.into(),
                hidden: held.hidden,
                posted: held.posted,
                principal: held.principal,
            }))
    }

    fn open_reservation(&self, reporter: &Hash, commit: &Hash) -> Result<Option<Hash>, Error> {
        Ok(self.ledger.open_reservation(*reporter, *commit))
    }

    fn finding(&self, commit: &Hash) -> Result<bool, Error> {
        Ok(self.ledger.collection(*commit)?.is_some())
    }

    fn association(
        &self,
        commit: &Hash,
        test: &Hash,
    ) -> Result<Option<crate::evidence::Association>, Error> {
        Ok(self
            .ledger
            .association(*commit, *test)?
            .map(|history| crate::evidence::Association {
                before_ids: history.before_ids.as_slice().to_vec(),
                after_ids: history.after_ids.as_slice().to_vec(),
            }))
    }

    fn roster_proof(&self, test: &Hash) -> Result<Option<SafetyProof>, Error> {
        let Some(ordinal) = self.ledger.test_ordinal(*test)? else {
            return Ok(None);
        };
        let stored = self
            .ledger
            .roster_test(ordinal)?
            .filter(|stored| stored.test == *test)
            .ok_or(Error::InvalidValue("roster test index"))?;
        nacre_codec::Decode::decode_exact(stored.proof.as_slice()).map(Some)
    }

    fn reserve(
        &mut self,
        id: Hash,
        reporter: Hash,
        target: &crate::evidence::Target,
        hidden: Hash,
        c: u64,
    ) -> Result<crate::evidence::Delta, Error> {
        self.stage(|ledger| {
            let delta = ledger.reserve(id, reporter, (*target).into(), hidden, c)?;
            Ok((SafetyOutcome::Negative, delta))
        })
    }

    fn resolve(
        &mut self,
        reservation: Hash,
        filing: Hash,
        f: u64,
        verdict: &VerifiedVerdict,
    ) -> Result<crate::evidence::Delta, Error> {
        let maturity = self.maturity;
        self.stage(|ledger| ledger.resolve(maturity, reservation, filing, f, verdict))
    }

    fn apply(&mut self, delta: crate::evidence::Delta) -> Result<(), Error> {
        let (ledger, outcome, staged) = self
            .staged
            .take()
            .ok_or(Error::InvalidValue("no staged safety operation"))?;
        if metered_delta(&staged) != delta || self.applied.is_some() {
            return Err(Error::InvalidValue("safety delta"));
        }
        self.ledger = ledger;
        self.applied = Some((outcome, staged));
        Ok(())
    }
}

impl HeightJournal<'_> {
    /// `transactions.dispatch` of an included sole 58 or 59 under the
    /// safety profile. On a receipt the action effects, burns and fee
    /// settle with Receipt 2; status 1 and 2 discard the action copy,
    /// keeping inclusion effects and ordinary fees. `Pending`, `Retry`
    /// and `Unselectable` leave the inclusion open: the caller waits,
    /// reacquires the input or drops the Tx and discards this journal.
    pub fn execute_safety(
        &mut self,
        evidence: &mut impl crate::evidence::SafetyEvidence,
        budget: &mut crate::evidence::Budget,
    ) -> Result<crate::evidence::Dispatched, SettlementError> {
        use crate::evidence::{Dispatched, Included};
        let terms = self.safety_terms()?;
        if !self.terms.authority_policy().safety {
            return Err(Error::InvalidValue("safety actions need the safety profile").into());
        }
        let reservation = self
            .reservation
            .as_ref()
            .ok_or(Error::InvalidValue("missing fee reservation"))?;
        let included = Included::from_authority(&reservation.authority)
            .ok_or(Error::InvalidValue("safety action required"))?;
        let mut copy = ActionCopy {
            ledger: self.ledger.clone(),
            maturity: self.terms.commitment.maturity,
            staged: None,
            applied: None,
        };
        let dispatched = crate::evidence::dispatch(
            included,
            crate::evidence::SafetyTerms {
                height: self.height,
                base_rate: self.parent.state.base_rate,
                reporter_principal: terms.reporter_principal,
            },
            budget,
            &mut copy,
            evidence,
        )?;
        let Dispatched::Done(receipt) = &dispatched else {
            return Ok(dispatched);
        };
        match (receipt.outcome, copy.applied) {
            (super::Outcome::Success, Some((_, delta))) => {
                let burn = delta.burned;
                let finding_target = delta.changes.iter().find_map(|change| match change {
                    LedgerChange {
                        before: None,
                        after: Some(LedgerLeaf::History(history)),
                        ..
                    } => Some(history.landing),
                    _ => None,
                });
                self.pending_safety = receipt.safety;
                self.wallet_events.extend(delta.wallet_events);
                self.complete(receipt.units, receipt.outcome, copy.ledger, burn)?;
                if finding_target.is_some() {
                    self.finding_target = finding_target;
                }
            }
            (super::Outcome::Success, None) => {
                return Err(Error::InvalidValue("safety success without a delta").into());
            }
            (outcome, _) => self.complete(receipt.units, outcome, self.ledger.clone(), 0)?,
        }
        Ok(dispatched)
    }
}
