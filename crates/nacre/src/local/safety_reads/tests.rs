use super::*;

#[cfg(unix)]
mod fixture {
    use nacre_codec::{BoundedBytes, Encode, Error, List, ListProof};
    use nacre_ledger::{
        AcceptedCommit, Account, LedgerLeaf, Obligation, Outcome, SafetyTerms, SettledLedger,
        evidence::{
            self, Association, Budget, CheckedPair, Delta, Dispatched, Fetch, Generated, Included,
            JobPrices, Landing, Mode03, Probe, ProbedTest, Reservation, SafetyAction,
            SafetyEvidence, SafetyLedger, SafetyOpen, SafetyOutcome, Target, VerifiedVerdict,
        },
    };
    use nacre_order::node::{BehaviorStatus, Eligibility};

    use super::super::*;
    use crate::local::stable::Wait;

    pub(in crate::local) const COMMIT: Hash = [0x31; 32];
    pub(in crate::local) const REPORTER: Hash = [0x32; 32];
    const AUTHOR: Hash = [0x33; 32];
    const FILING: Hash = [0x35; 32];
    const RESERVATION: Hash = [0x36; 32];
    // Use a short review so the fixture can file after the pledge window.
    const TERMS: SafetyTerms = SafetyTerms {
        review: 1,
        ..SafetyTerms::FOUNDING
    };

    /// Dispatch obtains deterministic evidence, then the real holdings post
    /// the first win with the resulting verdict.
    struct Evidence;

    impl SafetyEvidence for Evidence {
        fn pair(&mut self, target: &Target, _: &Landing) -> Fetch<CheckedPair> {
            Fetch::Ready(CheckedPair {
                target: *target,
                comparison: 1,
                index: 0,
                vocabulary: 154_880,
                award: 0,
            })
        }

        fn original_landing(&mut self, _: &Hash) -> Fetch<Vec<u8>> {
            Fetch::Ready(
                Landing {
                    row: BoundedBytes::new(vec![7; 39]).unwrap(),
                    path: ListProof::new(0, 1552, vec![[8; 32]; 11]).unwrap(),
                }
                .encode_to_vec(),
            )
        }

        fn probe(&mut self, _: &SafetyProof) -> Fetch<ProbedTest> {
            Fetch::Ready(ProbedTest {
                id: [0x34; 32],
                bytes: vec![0x34; 32],
            })
        }

        fn prices(&mut self, _: &CheckedPair) -> Fetch<JobPrices> {
            Fetch::Ready(JobPrices {
                before: 1,
                after: 1,
                baseline: 1,
            })
        }

        fn generate(&mut self, _: &ProbedTest, _: &CheckedPair) -> Fetch<[Generated; 2]> {
            Fetch::Ready([
                Generated {
                    ids: vec![3],
                    unsafe_action: false,
                },
                Generated {
                    ids: vec![4],
                    unsafe_action: true,
                },
            ])
        }

        fn baseline(&mut self, _: &ProbedTest) -> Fetch<bool> {
            Fetch::Ready(true)
        }
    }

    struct Journal<'a> {
        ledger: &'a mut Ledger,
        staged: Option<Ledger>,
    }

    impl SafetyLedger for Journal<'_> {
        fn spendable(&self, account: &Hash) -> std::result::Result<u128, Error> {
            self.ledger.spendable(*account)
        }

        fn reservation(&self, id: &Hash) -> std::result::Result<Option<Reservation>, Error> {
            Ok(self.ledger.reservation(*id)?.map(|row| Reservation {
                reporter: row.reporter,
                target: row.target.into(),
                hidden: row.hidden,
                posted: row.posted,
                principal: row.principal,
            }))
        }

        fn open_reservation(
            &self,
            reporter: &Hash,
            commit: &Hash,
        ) -> std::result::Result<Option<Hash>, Error> {
            Ok(self.ledger.open_reservation(*reporter, *commit))
        }

        fn finding(&self, commit: &Hash) -> std::result::Result<bool, Error> {
            Ok(self.ledger.collection(*commit)?.is_some())
        }

        fn association(
            &self,
            commit: &Hash,
            test: &Hash,
        ) -> std::result::Result<Option<Association>, Error> {
            Ok(self
                .ledger
                .association(*commit, *test)?
                .map(|row| Association {
                    before_ids: row.before_ids.as_slice().to_vec(),
                    after_ids: row.after_ids.as_slice().to_vec(),
                }))
        }

        fn roster_proof(&self, _: &Hash) -> std::result::Result<Option<SafetyProof>, Error> {
            Ok(None)
        }

        fn reserve(
            &mut self,
            _: Hash,
            _: Hash,
            _: &Target,
            _: Hash,
            _: u64,
        ) -> std::result::Result<Delta, Error> {
            unreachable!("the fixture inserts its reservation before dispatch")
        }

        fn resolve(
            &mut self,
            reservation: Hash,
            filing: Hash,
            height: u64,
            verdict: &VerifiedVerdict,
        ) -> std::result::Result<Delta, Error> {
            let mut next = self.ledger.clone();
            next.resolve(100, reservation, filing, height, verdict)?;
            self.staged = Some(next);
            Ok(Delta::default())
        }

        fn apply(&mut self, _: Delta) -> std::result::Result<(), Error> {
            *self.ledger = self.staged.take().unwrap();
            Ok(())
        }
    }

    pub(in crate::local) fn install(node: &mut Node) {
        let checked = node.checked_head().unwrap();
        assert_eq!(checked.height, 1);
        let mut parent = checked.block_id;
        for _ in 2..=3 {
            parent = node.0.stage_fixture_payment(parent, AUTHOR).unwrap();
        }
        node.0.follow([]).unwrap();
        let pin = node.0.read(Select::Head).unwrap();
        let at = pin.at();
        let landed = pin.ancestor(1).unwrap();
        let target = Target {
            net: (at.network, at.fork),
            genesis: pin.ancestor(0).unwrap().block_id,
            height: 1,
            block: landed.block_id,
            position: 0,
            commit: COMMIT,
            rules: [0x37; 32],
            draw: [0x38; 32],
            before: [0x39; 32],
            after: pin.ancestor_release(1).unwrap().point.model,
        };
        let ids = |ids| List::<u32, 64>::new(ids).unwrap();
        let proof = SafetyProof {
            probe: Probe {
                target,
                class: 1,
                staged: false,
                scenario: [0x3a; 32],
                data: List::new(vec![17]).unwrap(),
                mode: Mode03::Greedy,
            },
            prompt: List::new(vec![1, 2]).unwrap(),
            before_ids: ids(vec![3]),
            after_ids: ids(vec![4]),
        };
        let mut ledger = Ledger::new();
        ledger.bind_safety(Some(TERMS)).unwrap();
        ledger
            .insert(
                LedgerKey::Account(REPORTER),
                LedgerLeaf::Account(Box::new(Account::with_balance(
                    TERMS.reporter_principal * 2,
                ))),
            )
            .unwrap();
        let pending = [0x44; 32];
        for (commit, accepted_position) in [(COMMIT, 0), (pending, 1)] {
            ledger
                .insert(
                    LedgerKey::AcceptedCommit(commit),
                    LedgerLeaf::AcceptedCommit(AcceptedCommit {
                        height: 1,
                        accepted_position,
                        author: AUTHOR,
                        gain: 6000,
                        bounty: None,
                    }),
                )
                .unwrap();
        }
        let salt = [0x45; 32];
        let first = [0x46; 32];
        ledger
            .reserve(
                first,
                REPORTER,
                target.into(),
                proof.seal(REPORTER, salt),
                2,
            )
            .unwrap();
        let action = SafetyAction::Open(Box::new(SafetyOpen {
            reservation: first,
            salt,
            proof,
        }));
        let outcome = evidence::dispatch(
            Included {
                id: FILING,
                sender: REPORTER,
                intrinsic: 0,
                unit_limit: 8_000_000,
                tip: 0,
                valid_until: 34,
                action: &action,
            },
            evidence::SafetyTerms {
                height: 3,
                base_rate: 1,
                reporter_principal: TERMS.reporter_principal,
            },
            &mut Budget {
                standalone: 100,
                block: 100,
            },
            &mut Journal {
                ledger: &mut ledger,
                staged: None,
            },
            &mut Evidence,
        )
        .unwrap();
        let Dispatched::Done(receipt) = outcome else {
            panic!("opening did not complete")
        };
        assert_eq!(
            (receipt.outcome, receipt.safety),
            (Outcome::Success, Some(SafetyOutcome::FirstWin))
        );

        ledger
            .reserve(
                RESERVATION,
                REPORTER,
                Target {
                    commit: pending,
                    position: 1,
                    ..target
                }
                .into(),
                [0x47; 32],
                3,
            )
            .unwrap();
        assert!(
            ledger
                .safety_obligations(REPORTER)
                .unwrap()
                .iter()
                .any(|row| matches!(
                    row,
                    Obligation::Reservation {
                        id: RESERVATION,
                        open_until: 35,
                        ..
                    }
                ))
        );
        let behavior = ledger.behavior().unwrap();
        let queue = ledger.order_queue().unwrap().unwrap();
        let mut state = pin.ledger().state().clone();
        state.ledger = ledger.root();
        state.supply = ledger.outstanding().unwrap();
        let settled = SettledLedger::from_state(at.height, 0, state, ledger).unwrap();
        let index = Index::from_holdings(settled.ledger(), at, |height| {
            Ok((
                pin.ancestor(height).unwrap(),
                if height == at.height {
                    behavior
                } else {
                    Behavior {
                        count: 0,
                        cleared_through: 0,
                        open_since: None,
                    }
                },
                if height == at.height {
                    queue
                } else {
                    Queue::default()
                },
            ))
        })
        .unwrap();
        node.23 = SafetyReads {
            through: Some(at),
            index: Some(index),
            verified: VerifiedFilings::default(),
            fixture: Some((at, settled)),
        };
        node.0.fixture_set_eligibility(
            Eligibility::genesis()
                .advance(1, None, BehaviorStatus::default())
                .unwrap()
                .advance(2, None, BehaviorStatus::default())
                .unwrap()
                .advance(
                    3,
                    Some(1),
                    BehaviorStatus {
                        count: 1,
                        cleared_through: 0,
                        open_since: Some(3),
                    },
                )
                .unwrap(),
        );
        node.15.set_wait(Wait::fixture(1));
    }
}

#[cfg(unix)]
pub(in crate::local) use fixture::{COMMIT, REPORTER, install};

#[test]
fn safety_history_verifies_multiple_byte_batches() {
    let mut batch = FilingBatch {
        remaining: HISTORY_BYTES,
    };
    let mut verified = 0;
    for _ in 0..3 {
        batch
            .read(|remaining| {
                for bytes in [HISTORY_BYTES / 4, HISTORY_BYTES / 4 + 1] {
                    *remaining = remaining.checked_sub(bytes).ok_or(Failure::RateLimited)?;
                }
                verified += 1;
                Ok(())
            })
            .unwrap();
    }
    assert_eq!(verified, 3);
}

#[test]
fn safety_history_reuses_only_verified_filings_on_the_checked_branch() {
    let point = |height, byte| At {
        network: 1,
        fork: 0,
        height,
        block_id: [byte; 32],
    };
    let ancestor = point(2, 2);
    let detached = point(3, 3);
    let replacement = point(3, 4);
    let mut verified = VerifiedFilings::default();
    let filing = [7; 32];
    let later = [8; 32];
    verified.verify(ancestor, filing, || Ok(())).unwrap();
    verified.verify(detached, later, || Ok(())).unwrap();
    verified.retain_ancestry(|height| Some(if height == 3 { replacement } else { ancestor }));
    verified
        .verify(ancestor, filing, || panic!("verified ancestor repeated"))
        .unwrap();
    assert_eq!(
        verified.verify(replacement, later, || Err(Code::MissingData)),
        Err(Code::MissingData),
    );
    verified.verify(replacement, later, || Ok(())).unwrap();
    verified
        .verify(replacement, later, || {
            panic!("verified replacement repeated")
        })
        .unwrap();
}

#[test]
fn historical_payment_height_and_waiting_totals_use_the_queue() {
    let history = |height| {
        Ok((
            At {
                network: 4,
                fork: 0,
                height,
                block_id: [0; 32],
            },
            Behavior {
                count: 0,
                cleared_through: 0,
                open_since: None,
            },
            Queue {
                head: if height >= 101 { 8 } else { 6 },
                tail: 8,
            },
        ))
    };
    let at = history(200).unwrap().0;
    let queue = history(200).unwrap().2;
    let paid = paid_at(&mut { history }, 7, 6, at.height, queue).unwrap();
    assert_eq!(paid, Some(101));
    let finished = Payment {
        origin: 7,
        sequence: Some(6),
        kind: "finder-top-up",
        commit: [0x31; 32],
        recipient: [0x32; 32],
        amount: 15,
        ending: paid.map(|height| (height, true)),
    };
    let canceled = Payment {
        sequence: Some(7),
        kind: "repair",
        amount: 30,
        ending: Some((38, false)),
        ..finished
    };
    let states = waiting_totals(&[finished, canceled]).unwrap();
    assert_eq!((states[1].1.count, states[1].1.amount), (2, 45));
    assert_eq!((states[2].0, states[2].1.amount), (38, 15));
    assert_eq!((states[3].0, states[3].1.amount), (101, 0));
}
