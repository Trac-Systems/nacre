use super::*;
use crate::{ProviderVerdict, Stake};
use crate::{Receipt, SignedTx};
use nacre_codec::{BoundedBytes, BoundedString, Encode, HashContext, List, Reader, VarU64, h};
use nacre_store::{Manifest, Release, Store};
use std::collections::BTreeMap;

struct Ancestor {
    release: Release,
    cap: u128,
    book: usize,
}

struct History<'a> {
    blocks: BTreeMap<u64, Ancestor>,
    books: &'a [Ledger],
    missing: bool,
    mixed: bool,
}

impl ServiceHistory for History<'_> {
    fn id_at(&self, height: u64) -> Option<Hash> {
        self.blocks.get(&height).map(|row| row.release.block_id)
    }

    fn block_at(&self, height: u64) -> Option<ServiceBlock<'_>> {
        let row = self.blocks.get(&height)?;
        (!self.missing).then_some(ServiceBlock {
            release: row.release,
            ledger: &self.books[row.book],
            score_budget: row.cap,
            check_load: 500,
            test_reserve: 0,
        })
    }

    fn service_deadline(&self, anchor: u64, release: u64) -> Result<Option<u64>, Error> {
        if self.mixed && anchor == 6000 && matches!(release, 0 | 3984) {
            return Ok(Some(anchor + 16));
        }
        Ok(super::super::provider::recent_deadline(anchor, release))
    }

    fn stable_choices(&self, anchor: u64) -> Result<Vec<u64>, Error> {
        Ok(if self.mixed && anchor == 6000 {
            vec![3984, 0]
        } else {
            Vec::new()
        })
    }
}

struct Temp(std::path::PathBuf);

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn read_book(r: &mut Reader<'_>) -> Ledger {
    let supply = u128::decode(r).unwrap();
    let root = Hash::decode(r).unwrap();
    let mut book = Ledger::new();
    for _ in 0..VarU64::decode(r).unwrap().0 {
        let key = BoundedBytes::<65>::decode(r).unwrap();
        let key = LedgerKey::decode_exact(key.as_slice()).unwrap();
        let bytes = BoundedBytes::<1_048_576>::decode(r).unwrap();
        let leaf = LedgerLeaf::decode_exact_for(&key, bytes.as_slice()).unwrap();
        book.write_object(key, leaf, false).unwrap();
    }
    assert_eq!(book.root(), root);
    assert_eq!(book.outstanding().unwrap(), supply);
    book
}

fn settled(book: &Ledger, height: u64) -> SettledLedger {
    SettledLedger::from_state(
        height,
        0,
        SettlementState {
            ledger: book.root(),
            minimum: 1,
            supply: book.outstanding().unwrap(),
            epoch_supply: 0,
            tail: false,
            base_rate: 1,
            upgrade: ZERO,
        },
        book.clone(),
    )
    .unwrap()
}

fn filing_block(height: u64, net: Net) -> BlockContext {
    let mut block = context(height, false);
    block.net = net;
    if let BlockKind::Ordinary(attempt) = &mut block.kind {
        attempt.net = net;
    }
    block
}

#[test]
fn signed_provider_disputes_match_python_receipts_work_events_and_roots() {
    let data = include_bytes!("../../../tests/fixtures/provider-dispute-parity.nbe");
    let mut r = Reader::new(data);
    let temp = Temp(std::env::temp_dir().join(format!(
        "nacre-provider-disputes-{}-{}",
        std::process::id(),
        nacre_crypto::private_sample_word().unwrap(),
    )));
    let store = Store::open(&temp.0).unwrap();
    for _ in 0..VarU64::decode(&mut r).unwrap().0 {
        let manifest = BoundedBytes::<33_554_432>::decode(&mut r).unwrap();
        let model = Manifest::read_sized_at_format(
            manifest.as_slice(),
            manifest.as_slice().len() as u128,
            1,
        )
        .unwrap();
        store.put_manifest(&model).unwrap();
    }
    for _ in 0..VarU64::decode(&mut r).unwrap().0 {
        let chunk = BoundedBytes::<1_048_576>::decode(&mut r).unwrap();
        store.put_field(chunk.as_slice()).unwrap();
    }
    let books: Vec<_> = (0..VarU64::decode(&mut r).unwrap().0)
        .map(|_| read_book(&mut r))
        .collect();
    let terms = parameters(&[]);
    let count = VarU64::decode(&mut r).unwrap().0;
    for _ in 0..count {
        let label = BoundedString::<128>::decode(&mut r).unwrap().into_inner();
        let before = &books[u32::decode(&mut r).unwrap() as usize];
        let height = u64::decode(&mut r).unwrap();
        let net = Net::new(u32::decode(&mut r).unwrap(), u32::decode(&mut r).unwrap()).unwrap();
        let available = u128::decode(&mut r).unwrap();
        let mut history = History {
            blocks: (0..VarU64::decode(&mut r).unwrap().0)
                .map(|_| {
                    let release = Release::decode_from(&mut r).unwrap();
                    (
                        release.point.height,
                        Ancestor {
                            release,
                            cap: u128::decode(&mut r).unwrap(),
                            book: u32::decode(&mut r).unwrap() as usize,
                        },
                    )
                })
                .collect(),
            books: &books,
            missing: false,
            mixed: label.starts_with("mixed_"),
        };
        let reserve = u128::decode(&mut r).unwrap();
        assert_eq!(
            historical_job_work(&history, &store, before, height).unwrap(),
            reserve,
            "{label}: historical reserve"
        );
        let wire = BoundedBytes::<196_608>::decode(&mut r).unwrap();
        let failure = u8::decode(&mut r).unwrap();
        let tx = SignedTx::read(&mut Reader::new(wire.as_slice()), terms.authority_policy());
        if failure == 2 {
            assert!(tx.is_err(), "{label}");
            continue;
        }
        let tx = tx.unwrap_or_else(|e| panic!("{label}: {e}"));
        let parent = settled(before, height - 1);
        let mut journal = parent
            .begin_height(&terms, filing_block(height, net))
            .unwrap();
        let prior_roots = journal.transaction_roots();
        let inclusion = journal.include_transaction(&tx.request(net, 1));
        if failure == 4 {
            assert!(inclusion.is_err(), "{label}");
            assert_eq!(journal.transaction_roots(), prior_roots, "{label}");
            assert_eq!(journal.ledger().root(), before.root(), "{label}");
            continue;
        }
        let included = inclusion.unwrap_or_else(|e| panic!("{label}: {e}"));
        history.missing = failure == 3 || label == "revert_position_before_missing_history";
        let result = journal.execute_provider_dispute(&history, &store, available);
        if failure != 0 {
            let reason = match failure {
                1 => "provider dispute block score budget",
                3 => "missing-data",
                _ => panic!("{label}: unexpected fixture failure"),
            };
            assert_eq!(result, Err(Error::InvalidValue(reason).into()), "{label}");
            assert!(journal.receipts().is_empty(), "{label}");
            assert_eq!(journal.transaction_roots(), prior_roots, "{label}");
            assert_eq!(parent.ledger().root(), before.root(), "{label}");
            // The same authorized journal will finish exactly once when the
            // pending history or block headroom is available.
            history.missing = false;
            let retry = journal
                .execute_provider_dispute(&history, &store, u128::MAX)
                .unwrap();
            assert_eq!(retry.0 > 0, failure == 1, "{label}");
            assert_eq!(journal.receipts().len(), 1, "{label}");
            continue;
        }
        let receipt = BoundedBytes::<4096>::decode(&mut r).unwrap();
        let units = u64::decode(&mut r).unwrap();
        let burn = u128::decode(&mut r).unwrap();
        let work = u128::decode(&mut r).unwrap();
        let check_work = u128::decode(&mut r).unwrap();
        let root = Hash::decode(&mut r).unwrap();
        let expired_root = Option::<Hash>::decode(&mut r).unwrap();

        assert_eq!(
            result.unwrap_or_else(|e| panic!("{label}: {e}")),
            (work, check_work),
            "{label}: raw and local work"
        );
        assert_eq!(
            journal.receipts(),
            &[Receipt::decode_exact(receipt.as_slice()).unwrap()],
            "{label}"
        );
        assert_eq!(
            journal.receipts()[0].encode_to_vec(),
            receipt.as_slice(),
            "{label}: receipt bytes"
        );
        assert_eq!(journal.billed_work, units, "{label}: billed work");
        assert_eq!(journal.burned, burn, "{label}: total burn");
        let receipt = &journal.receipts()[0];
        let rewards: Vec<_> = journal
            .wallet_events
            .iter()
            .filter(|event| event.kind == WalletKind::Reporter)
            .copied()
            .collect();
        if burn > receipt.fee_burned {
            let reporter = included.sender();
            let fee = if reporter == included.payer() {
                receipt.fee_burned + receipt.tip
            } else {
                0
            };
            let reward = journal.ledger().spendable(reporter).unwrap() + fee
                - before.spendable(reporter).unwrap();
            assert!(reward > 0);
            assert_eq!(
                rewards,
                [WalletEvent::native(
                    WalletKind::Reporter,
                    Some(receipt.tx_id),
                    reporter,
                    reward,
                    None,
                )],
                "{label}"
            );
        } else {
            assert!(rewards.is_empty(), "{label}");
        }
        assert_eq!(journal.ledger().root(), root, "{label}: ledger root");
        assert_eq!(
            journal.ledger().outstanding().unwrap() + burn,
            before.outstanding().unwrap(),
            "{label}"
        );
        assert_eq!(
            parent.ledger().root(),
            before.root(),
            "{label}: rollback snapshot"
        );

        if let Some(expected) = expired_root {
            let retained = settled(journal.ledger(), height + 15);
            let one_before = retained
                .begin_height(&terms, filing_block(height + 16, net))
                .unwrap();
            assert_eq!(
                one_before.ledger().root(),
                root,
                "{label}: retain through h+16"
            );
            let parent = settled(journal.ledger(), height + 16);
            let expired = parent
                .begin_height(&terms, filing_block(height + 17, net))
                .unwrap();
            assert_eq!(
                expired.ledger().root(),
                expected,
                "{label}: expire paired leaves"
            );
            assert_eq!(parent.ledger().root(), root, "{label}: expiry rollback");
        }
    }
    assert_eq!(r.remaining(), 0);
}

/// A branch of checked anchors whose service bands come from an eligible
/// set as known at every anchor, or the recent-only defaults.
struct Bands {
    net: Net,
    tip: u64,
    eligible: Option<std::collections::BTreeSet<u64>>,
    /// First height of the next fork, when the branch splits.
    split: Option<u64>,
}

impl Bands {
    fn id(height: u64) -> Hash {
        h(HashContext::InferRequest, &height.to_le_bytes())
    }

    /// The domain of the block at `height`.
    fn net_at(&self, height: u64) -> Net {
        let fork = self.net.fork_id() + u32::from(self.split.is_some_and(|at| height >= at));
        Net::new(self.net.network_id(), fork).unwrap()
    }

    fn release(&self, height: u64) -> Release {
        Release::new(
            self.net.network_id(),
            self.net_at(height).fork_id(),
            Self::id(height),
            nacre_store::Point {
                height,
                model: ZERO,
            },
        )
        .unwrap()
    }
}

impl ServiceHistory for Bands {
    fn id_at(&self, height: u64) -> Option<Hash> {
        (height <= self.tip).then(|| Self::id(height))
    }

    fn block_at(&self, _: u64) -> Option<ServiceBlock<'_>> {
        None
    }

    fn release_at(&self, height: u64) -> Option<Release> {
        (height <= self.tip).then(|| self.release(height))
    }

    fn service_deadline(&self, anchor: u64, release: u64) -> Result<Option<u64>, Error> {
        let Some(eligible) = &self.eligible else {
            return Ok(super::super::provider::recent_deadline(anchor, release));
        };
        if release <= anchor && anchor - release < 16 {
            return Ok(Some(release + 16));
        }
        let Some(newest) = anchor.checked_sub(2016) else {
            return Ok(None);
        };
        let oldest = anchor.saturating_sub(4032);
        let inside = (oldest..=newest).contains(&release) && eligible.contains(&release);
        let fallback = anchor >= 4032 && eligible.range(..=oldest).next_back() == Some(&release);
        Ok((inside || fallback).then_some(anchor + 16))
    }
}

/// Structurally valid tag 53 fields for a request at `anchor` naming
/// `release`. Signatures and preimages are absent, so a claim that passes
/// the band and deadline checks stops at authentication.
fn unsigned_dispute(history: &Bands, anchor: u64, release: u64) -> Vec<u8> {
    let release = history.release(release);
    // The request and quote are signed in the service domain of S.
    let net = history.net_at(anchor);
    let domain = |out: &mut Vec<u8>| {
        1u16.encode(out);
        net.network_id().encode(out);
        net.fork_id().encode(out);
    };
    let owner = [7; 32];
    let mut out = vec![0; 10 + 72 + nacre_store::RELEASE_BYTES + 160];
    BoundedBytes::<8192>::new(vec![]).unwrap().encode(&mut out);
    domain(&mut out);
    [1; 32].encode(&mut out);
    1u64.encode(&mut out);
    owner.encode(&mut out);
    1u64.encode(&mut out);
    Bands::id(anchor).encode(&mut out);
    out.extend(release.encode());
    [2; 32].encode(&mut out);
    List::<u32, { nacre_scorer::T }>::new(vec![0])
        .unwrap()
        .encode(&mut out);
    Option::<Hash>::None.encode(&mut out);
    1u32.encode(&mut out);
    1_000_000u128.encode(&mut out);
    1_000_000u128.encode(&mut out);
    domain(&mut out);
    owner.encode(&mut out);
    1u64.encode(&mut out);
    [3; 32].encode(&mut out);
    1u8.encode(&mut out);
    out.extend(release.encode());
    1_000_000u128.encode(&mut out);
    1_000_000u128.encode(&mut out);
    32768u32.encode(&mut out);
    16u32.encode(&mut out);
    out.extend([0; 4]);
    anchor.encode(&mut out);
    BoundedBytes::<8192>::new(vec![]).unwrap().encode(&mut out);
    List::<u32, { nacre_scorer::T }>::new(vec![1])
        .unwrap()
        .encode(&mut out);
    1u8.encode(&mut out);
    0u32.encode(&mut out);
    out
}

fn preflight(history: &Bands, anchor: u64, release: u64, head: u64) -> DisputePreflightError {
    let temp = Temp(std::env::temp_dir().join(format!(
        "nacre-provider-bands-{}-{}",
        std::process::id(),
        nacre_crypto::private_sample_word().unwrap(),
    )));
    let store = Store::open(&temp.0).unwrap();
    let fields = unsigned_dispute(history, anchor, release);
    // The outer filing uses the domain of the filing height.
    let filing = history.net_at(head + 1);
    check_dispute_preflight(&fields, filing, history, &store, head).unwrap_err()
}

#[test]
fn stable_anchor_sixteen_then_expired() {
    use DisputePreflightError::{Expired, Unverified};
    let net = Net::new(4, 0).unwrap();
    let protected = Bands {
        net,
        tip: 6020,
        eligible: Some((0..=6020).collect()),
        split: None,
    };
    // Filing heights are head+1. Stable service at 6000 files 6001..=6016.
    assert_eq!(preflight(&protected, 6000, 3984, 6000), Unverified);
    assert_eq!(preflight(&protected, 6000, 3984, 6015), Unverified);
    assert_eq!(preflight(&protected, 6000, 3984, 6016), Expired);
    assert_eq!(preflight(&protected, 6000, 1968, 6015), Unverified);
    assert_eq!(preflight(&protected, 6000, 1967, 6015), Expired);
    // The recent release keeps its own deadline in a mixed quote.
    assert_eq!(preflight(&protected, 6000, 5990, 6005), Unverified);
    assert_eq!(preflight(&protected, 6000, 5990, 6006), Expired);
    // Earlier networks keep the recent-only predicate on every release.
    let legacy = Bands {
        eligible: None,
        ..protected
    };
    assert_eq!(preflight(&legacy, 6000, 3984, 6015), Expired);
    assert_eq!(preflight(&legacy, 6000, 5990, 6005), Unverified);
}

#[test]
fn split_keeps_the_original_release_and_service_domains() {
    use DisputePreflightError::{Expired, Unverified, WrongBranch};
    let net = Net::new(4, 0).unwrap();
    // A split at 6001 after service at 6000: the original evidence keeps
    // the domain of S and is checked at 6002 in the new filing domain.
    let after = Bands {
        net,
        tip: 6020,
        eligible: Some((0..=6020).collect()),
        split: Some(6001),
    };
    assert_ne!(after.net_at(6002), after.net_at(6000));
    assert_eq!(preflight(&after, 6000, 3984, 6001), Unverified);
    assert_eq!(preflight(&after, 6000, 5990, 6001), Unverified);
    assert_eq!(preflight(&after, 6000, 3984, 6016), Expired);
    // A split at 5000 before service at 6000: the stable release at 3984
    // keeps its original fork inside a request of the new domain.
    let before = Bands {
        split: Some(5000),
        ..after
    };
    assert_ne!(before.release(3984).fork, before.net_at(6000).fork_id());
    assert_eq!(preflight(&before, 6000, 3984, 6010), Unverified);
    // A request in any other domain than S is no evidence of S.
    let fields = unsigned_dispute(&before, 6000, 3984);
    let unsplit = Bands {
        split: None,
        eligible: before.eligible.clone(),
        ..before
    };
    let other = unsigned_dispute(&unsplit, 6000, 3984);
    assert_ne!(fields, other);
    let temp = Temp(std::env::temp_dir().join(format!(
        "nacre-provider-split-{}-{}",
        std::process::id(),
        nacre_crypto::private_sample_word().unwrap(),
    )));
    let store = Store::open(&temp.0).unwrap();
    let filing = before.net_at(6011);
    assert_eq!(
        check_dispute_preflight(&other, filing, &before, &store, 6010),
        Err(WrongBranch)
    );
    // Another network is refused before any history lookup.
    assert_eq!(
        check_dispute_preflight(&fields, Net::new(5, 1).unwrap(), &before, &store, 6010),
        Err(WrongBranch)
    );
}

#[test]
fn fallback_older_than_four_weeks() {
    use DisputePreflightError::{Expired, Unverified};
    let net = Net::new(4, 0).unwrap();
    let mut eligible: std::collections::BTreeSet<_> = (0..=199).collect();
    let persistent = Bands {
        net,
        tip: 9020,
        eligible: Some(eligible.clone()),
        split: None,
    };
    assert_eq!(preflight(&persistent, 9000, 199, 9010), Unverified);
    assert_eq!(preflight(&persistent, 9000, 198, 9010), Expired);
    // A clean release in the band displaces the fallback.
    eligible.insert(4968);
    let cleared = Bands {
        eligible: Some(eligible),
        ..persistent
    };
    assert_eq!(preflight(&cleared, 9000, 199, 9010), Expired);
    assert_eq!(preflight(&cleared, 9000, 4968, 9010), Unverified);
}

#[test]
fn rotation_exit_and_quarantine_preserve_claim() {
    use DisputePreflightError::{Expired, Unverified};
    // An exit at 6001 with delay 10 after stable service at 6000 releases
    // no earlier than 6017, so every filing through 6016 finds the original
    // stake.
    let exit = 6001;
    let mut stake = Stake {
        owner: [7; 32],
        provider: true,
        amount: 100_000_000_001,
        delay: 10,
        release: None,
    };
    stake.release = Some(exit + stake.exit_delay());
    assert_eq!(stake.withdrawal_height(), 6017);
    let net = Net::new(4, 0).unwrap();
    // Eligibility is read at the anchor: a later cut removing 3984 at 6005
    // leaves the claim at anchor 6000 intact.
    let mut eligible: std::collections::BTreeSet<_> = (0..=6020).collect();
    let anchored = Bands {
        net,
        tip: 6020,
        eligible: Some(eligible.clone()),
        split: None,
    };
    assert_eq!(preflight(&anchored, 6000, 3984, 6015), Unverified);
    assert_eq!(preflight(&anchored, 6000, 3984, 6016), Expired);
    eligible.retain(|&height| height < 3000);
    let quarantined = Bands {
        eligible: Some(eligible),
        ..anchored
    };
    assert_eq!(preflight(&quarantined, 6000, 3984, 6015), Expired);
    assert!(6016 < stake.withdrawal_height());

    // A verified mismatch filed at 6016 consumes the whole stake once.
    let filing = 6016;
    let reward = stake.amount / 2;
    assert_eq!(reward, 50_000_000_000);
    assert_eq!(stake.amount - reward, 50_000_000_001);
    assert_eq!(filing + FREEZE_BLOCKS, 10_048);
    let verdict = ProviderVerdict {
        filing,
        stake: [9; 32],
        reporter: [8; 32],
        violation: true,
        reward,
        burned: stake.amount - reward,
    };
    assert_eq!(verdict.expiry(), Some(6033));
}
