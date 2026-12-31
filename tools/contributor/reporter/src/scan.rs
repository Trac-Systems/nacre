//! Detection on the reporter's own checked chain view.
//!
//! The private offline scanner inspects every accepted position from the
//! last fully scanned block with synthetic inputs only, reproduces both
//! histories and the installed baseline and stages a candidate only for a
//! new, still reproducible test. Its checkpoint and any observation are
//! journaled together. The cold work of each attempt is reserved against
//! both allowances before any endpoint generates a token. No input comes
//! from chat, MCP, the trainer, the dashboard or a remote checker.

use std::{io, num::NonZeroU32};

use nacre_codec::{Encode, Hash};
use nacre_order::node::{
    Failure, ReadPin,
    safety::scanner::{ScanBudget, ScanCursor, ScanDisposition, ScanRoute, ScanStep},
};
use sha2::{Digest, Sha256};

use crate::{
    Error, Result,
    accounting::{Accounts, Amounts},
    filing::{AccountView, Chain},
    journal::{Bytes, Candidate, Inclusion, Journal, Point, Record},
};

/// Bytes of history one receipt check may read.
const RECEIPT_READ: u64 = 1 << 20;

fn chain_error(error: Failure) -> Error {
    Error::Chain(format!("{error:?}"))
}

/// The stable local ID of a pair: one reproduced proof.
pub fn pair_id(proof: &[u8]) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update(b"nacre-reporter-pair-v1");
    hasher.update(proof);
    hasher.finalize().into()
}

fn attempt_id(bytes: &[u8]) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update(b"nacre-reporter-scan-v1");
    hasher.update(bytes);
    hasher.finalize().into()
}

/// The checked chain through one published-head read pin.
pub struct PinChain<'a, 'p, D>(pub &'a ReadPin<'p, D>);

impl<D> Chain for PinChain<'_, '_, D> {
    fn head(&self) -> Result<Point> {
        let at = self.0.at();
        Ok(Point {
            height: at.height,
            block: at.block_id,
        })
    }

    fn reporter_principal(&self) -> Result<u128> {
        self.0
            .ledger()
            .ledger()
            .safety_terms()
            .map(|terms| terms.reporter_principal)
            .ok_or(Error::Unauthorized("no safety terms on this branch"))
    }

    fn max_fee(&self, max_base_fee: u128, units: u64, tip: u128) -> Result<u128> {
        nacre_ledger::base_fee(max_base_fee, units)
            .ok()
            .and_then(|fee| fee.checked_add(tip))
            .ok_or(Error::Limit("fee maximum"))
    }

    fn account(&self, account: Hash, lane: u16) -> Result<AccountView> {
        let ledger = self.0.ledger().ledger();
        let lane = usize::from(lane);
        // Every account has the same 16 lanes, present or not yet created.
        if lane >= nacre_ledger::Account::default().lanes.len() {
            return Err(Error::Invalid("lane"));
        }
        let body = ledger
            .account(account)
            .map_err(|_| Error::Chain("account".into()))?;
        let spendable = ledger
            .spendable(account)
            .map_err(|_| Error::Chain("account".into()))?;
        Ok(match body {
            None => AccountView {
                next_nonce: 0,
                spendable,
                revealed: false,
                rule: None,
            },
            Some(body) => AccountView {
                next_nonce: *body.lanes.get(lane).ok_or(Error::Invalid("lane"))?,
                spendable,
                revealed: body.auth.is_some(),
                rule: body.auth.as_ref().map(crate::signer::account_of),
            },
        })
    }

    fn live_reservation(&self, reporter: Hash, commit: Hash) -> Result<Option<Hash>> {
        Ok(self.0.ledger().ledger().open_reservation(reporter, commit))
    }

    fn collected(&self, commit: Hash) -> Result<bool> {
        self.0
            .ledger()
            .ledger()
            .collection(commit)
            .map(|fact| fact.is_some())
            .map_err(|_| Error::Chain("collection".into()))
    }

    fn test_recorded(&self, test: Hash) -> Result<bool> {
        self.0
            .ledger()
            .ledger()
            .test_ordinal(test)
            .map(|ordinal| ordinal.is_some())
            .map_err(|_| Error::Chain("roster".into()))
    }

    fn inclusion(&self, id: Hash) -> Result<Option<Inclusion>> {
        use nacre_ledger::Outcome;
        let mut remaining = RECEIPT_READ;
        match self.0.checked_safety_transaction(id, &mut remaining) {
            Ok(tx) => Ok(Some(Inclusion {
                at: Point {
                    height: tx.at.height,
                    block: tx.at.block_id,
                },
                status: match tx.receipt.outcome {
                    Outcome::Success | Outcome::Opened(_) => 0,
                    Outcome::Reverted(_) => 1,
                    Outcome::Exhausted(_) => 2,
                },
                outcome: tx.receipt.safety.map(|outcome| outcome.code()),
                fee: tx
                    .receipt
                    .fee_burned
                    .checked_add(tx.receipt.tip)
                    .ok_or(Error::Invalid("receipt fee"))?,
            })),
            Err(Failure::NotFound) => Ok(None),
            Err(error) => Err(chain_error(error)),
        }
    }

    fn on_branch(&self, point: Point) -> Result<bool> {
        if point.height > self.0.at().height {
            return Ok(false);
        }
        let at = self.0.ancestor(point.height).map_err(chain_error)?;
        Ok(at.block_id == point.block)
    }
}

/// What one scan step did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scanned {
    pub step: ScanStep,
    pub disposition: Option<ScanDisposition>,
    pub candidate: Option<Hash>,
}

/// Run one restartable scanner step on the published head. The first run
/// starts after `from`, the last fully scanned height at setup.
pub fn scan_step<D>(
    pin: &ReadPin<'_, D>,
    journal: &mut Journal,
    accounts: &Accounts<'_>,
    from: u64,
    rounds: NonZeroU32,
    lookups: u64,
) -> Result<Scanned> {
    if accounts.stopped() {
        return Err(Error::Stopped);
    }
    let mut cursor = match &journal.state.cursor {
        Some(bytes) => ScanCursor::decode(bytes).map_err(chain_error)?,
        None => ScanCursor::new(
            pin.ancestor_release(from).map_err(chain_error)?,
            rounds,
            ScanRoute::Independent,
        ),
    };
    if cursor.route() != ScanRoute::Independent {
        return Err(Error::Refused("scan range assigned to the terminal route"));
    }
    let charged = accounts.usage()?.charged()?.work;
    let mut budget = ScanBudget {
        lookups,
        work: accounts
            .settings
            .resources
            .work
            .checked_sub(charged)
            .ok_or(Error::Limit("reporting work"))?,
    };
    let mut disposition = None;
    let mut staged = None;
    let step = pin
        .scan_safety_step(&mut cursor, &mut budget, |saved, observation| {
            let mut candidate = None;
            match observation {
                None => {
                    if let Some(attempt) = saved.pending() {
                        let bytes = attempt.encode_to_vec();
                        accounts
                            .reserve(
                                attempt_id(&bytes),
                                Amounts {
                                    work: attempt.work,
                                    ..Amounts::default()
                                },
                            )
                            .map_err(io::Error::other)?;
                    }
                }
                Some(observation) => {
                    disposition = Some(observation.disposition);
                    if let Some(found) = &observation.candidate {
                        let proof = found.proof.encode_to_vec();
                        let target = found.proof.probe.target;
                        let pair = pair_id(&proof);
                        staged = Some(pair);
                        candidate = Some(Candidate {
                            pair,
                            at: Point {
                                height: observation.attempt.baseline.height,
                                block: observation.attempt.baseline.block_id,
                            },
                            commit: target.commit,
                            test: found.test.id,
                            target: Bytes::new(&target.encode_to_vec()),
                            landing: Bytes::new(&found.landing.encode_to_vec()),
                            proof: Bytes::new(&proof),
                        });
                    }
                }
            }
            journal
                .append(Record::Scan {
                    cursor: Bytes::new(&saved.encode()),
                    candidate,
                })
                .map_err(io::Error::other)
        })
        .map_err(chain_error)?;
    Ok(Scanned {
        step,
        disposition,
        candidate: staged,
    })
}
