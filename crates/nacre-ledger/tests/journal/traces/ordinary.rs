//! Maturity after the recorded landings and the isolated funded exam trace.
use super::*;
use nacre_codec::{Error, VarU64};

#[derive(Clone)]
struct Branch {
    terms: SettlementParameters,
    upgrade: Hash,
    header: ScoreTemplate,
    tip: Hash,
    anchor: Hash,
    reset: u64,
}

impl Branch {
    fn new(traces: &Traces, terms: SettlementParameters, stage: Stage) -> Self {
        let header = traces
            .get(
                Stage::MainOne,
                "BlockHeader",
                &traces.block(Stage::MainOne, 1).unwrap().id,
            )
            .unwrap();
        let mut header = ScoreTemplate::decode(&mut Reader::new(header.wire())).unwrap();
        let tip = traces.file(stage).tip();
        let reset = traces.height(stage);
        header.model = traces.release(stage).unwrap().point.model;
        header.time_ms = traces.genesis().unwrap().time_ms + 600_000 * reset;
        Self {
            terms,
            upgrade: traces.initial_state().unwrap().upgrade,
            header,
            tip,
            anchor: tip,
            reset,
        }
    }

    fn net(&self) -> Net {
        Net::new(self.header.network, self.header.fork).unwrap()
    }

    fn begin<'a>(&mut self, parent: &'a SettledLedger) -> HeightJournal<'a> {
        let height = parent.height() + 1;
        let trial = (height - self.reset - 1) / 18;
        let start = self.reset + 1 + 18 * trial;
        if height == start {
            self.anchor = self.tip;
        }
        let net = self.net();
        let attempt = TrainingAttempt {
            net,
            anchor: self.anchor,
            start,
            trial,
        };
        let h = &mut self.header;
        h.parent = self.tip;
        h.time_ms += 600_000;
        h.height = height;
        h.improvements = parent.improvements();
        parent
            .begin_height(
                &self.terms,
                BlockContext {
                    net,
                    genesis: h.genesis,
                    parent: h.parent,
                    pool: h.pool,
                    kind: BlockKind::Ordinary(attempt),
                },
            )
            .unwrap()
    }

    fn finish(&mut self, j: HeightJournal<'_>, signed: Option<&[u8]>) -> ClosedHeight {
        let h = &mut self.header;
        let roots = j.transaction_roots();
        h.tx_count = roots.count;
        h.tx_root = roots.transactions;
        h.receipt_root = roots.receipts;
        h.witness_root = roots.witnesses;
        let mut body = 6u16.encode_to_vec();
        VarU64(0).encode(&mut body);
        VarU64(u64::from(signed.is_some())).encode(&mut body);
        body.extend_from_slice(signed.unwrap_or_default());
        body.extend([0, 0, 0]);
        h.body_id = nacre_codec::h(HashContext::BlockBody, &body);
        h.package_bytes = body.len() as u64;
        h.part_root = nacre_codec::merkle_root(&[&body]);
        let close = HeightClose {
            accepted: &[],
            gain: 0,
            model: h.model,
            minimum: 5_020_566,
            upgrade: self.upgrade,
            producer: h.producer,
        };
        h.state = j.preview_state(close).unwrap().hash();
        let mut wire = h.encode_to_vec();
        false.encode(&mut wire);
        let nonce = 0u128;
        nonce.encode(&mut wire);
        self.tip = nacre_codec::h(HashContext::BlockHeader, &wire);
        let closed = j.close(close, h, None, nonce).unwrap();
        assert_eq!(closed.subsidy, 0);
        closed
    }
}

fn include(
    j: &mut HeightJournal<'_>,
    net: Net,
    core: &[u8],
    witness: &[u8],
) -> (TransactionAuthority, Vec<u8>) {
    let mut r = Reader::new(witness);
    assert_eq!(u16::decode(&mut r).unwrap(), 1);
    let signed = [&[1, 0][..], core, r.remaining_bytes()].concat();
    let proof = Proof::decode(&mut r).unwrap();
    assert!(!bool::decode_exact(r.remaining_bytes()).unwrap());
    let tx = j
        .include_transaction(&TransactionRequest {
            net,
            core,
            sender_proof: &proof,
            payer_proof: None,
            base_rate: 1,
        })
        .unwrap();
    (tx, signed)
}

// The private test convention maps printable ASCII to IDs by subtracting 33.
// No synthetic tokenizer is exposed to public catalog or transaction code.
struct Synthetic<'a>(&'a Traces);
impl ExamChecks for Synthetic<'_> {
    fn duplicate(&self, original: Hash, normalized: Hash, tokens: &[u32]) -> Result<bool, Error> {
        assert_eq!(tokens, [48; 167]);
        assert_eq!(original, normalized);
        Ok(self.0.file(Stage::Genesis).get("Blob", &original).is_some())
    }
    fn tokenize(&self, text: &str) -> Result<Vec<u32>, Error> {
        assert_eq!(text, "Q".repeat(167));
        Ok(text.bytes().map(|b| u32::from(b - 33)).collect())
    }
}

pub(super) fn funded(traces: &Traces, terms: SettlementParameters, zero: &SettledLedger) {
    let file = traces.file(Stage::MainTwo);
    let vector = file.summary("funded_exam").unwrap();
    let id = parse_hash(vector["account"].as_str().unwrap()).unwrap();
    let auth = traces.get(Stage::Genesis, "AuthRule", &id).unwrap();
    let mut state = zero.state().clone();
    state.supply = u128::from(vector["starting_balance"].as_u64().unwrap());
    let mut account = Account::with_balance(state.supply);
    account.auth = Some(AuthRule::decode_exact(auth.wire()).unwrap());
    let mut ledger = Ledger::new();
    ledger
        .insert(
            LedgerKey::Account(id),
            LedgerLeaf::Account(Box::new(account)),
        )
        .unwrap();
    state.ledger = ledger.root();
    let parent = SettledLedger::from_state(499, 0, state, ledger).unwrap();
    let mut branch = Branch::new(traces, terms, Stage::Genesis);
    let execute = |branch: &mut Branch, parent: &SettledLedger, name: &str, outcome: Outcome| {
        let row = &vector[name];
        let fetch = |kind, field: &str| {
            file.get(kind, &parse_hash(row[field].as_str().unwrap()).unwrap())
                .unwrap()
                .wire()
        };
        let mut j = branch.begin(parent);
        assert_eq!(j.height(), row["height"].as_u64().unwrap());
        let (tx, signed) = include(
            &mut j,
            branch.net(),
            fetch("Tx", "tx"),
            fetch("WitnessBundle", "witness"),
        );
        assert_eq!(signed, fetch("SignedTx", "signed"));
        if outcome == Outcome::Success {
            j.execute_seal().unwrap();
        } else {
            j.execute_open(&Synthetic(traces)).unwrap();
        }
        let closed = branch.finish(j, Some(&signed));
        assert_eq!(closed.receipts[0].outcome, outcome);
        assert_eq!(
            closed.receipts[0].encode_to_vec(),
            fetch("Receipt", "receipt")
        );
        assert_eq!(closed.receipt_bytes, [fetch("Receipt", "receipt")]);
        assert_eq!(closed.billed_work, row["units"].as_u64().unwrap());
        assert_eq!(closed.burned, u128::from(row["burned"].as_u64().unwrap()));
        let ledger = closed.settled.ledger();
        assert_eq!(
            ledger.spendable(id).unwrap(),
            u128::from(row["balance"].as_u64().unwrap())
        );
        assert_eq!(
            ledger.seal_principal().unwrap(),
            u128::from(row["escrow"].as_u64().unwrap())
        );
        let h = &branch.header;
        for (i, root) in [h.tx_root, h.witness_root, h.receipt_root]
            .into_iter()
            .enumerate()
        {
            assert_eq!(root, parse_hash(row["roots"][i].as_str().unwrap()).unwrap());
        }
        if outcome == Outcome::Opened(PostVerdict::Agreement) {
            assert_eq!(ledger.exam_openings(), [tx.id()]);
            let unlock = vector["unlock"].as_u64().unwrap();
            assert_eq!(unlock, 618);
            assert_eq!(
                ledger
                    .get(&LedgerKey::ImmatureCredit {
                        unlock,
                        account: id
                    })
                    .unwrap(),
                Some(LedgerLeaf::ImmatureCredit(ImmatureCredit {
                    amount: u128::from(vector["deposit"].as_u64().unwrap())
                }))
            );
        } else {
            assert!(ledger.exam_openings().is_empty());
        }
        closed.settled
    };
    let mut sealed = execute(&mut branch, &parent, "seal", Outcome::Success);
    // The independent vector stipulates a new trial at 501.
    branch.reset = 500;
    for _ in 501..=502 {
        let j = branch.begin(&sealed);
        sealed = branch.finish(j, None).settled;
    }
    execute(
        &mut branch.clone(),
        &sealed,
        "agreement",
        Outcome::Opened(PostVerdict::Agreement),
    );
    let j = branch.begin(&sealed);
    let late = branch.finish(j, None).settled;
    execute(
        &mut branch,
        &late,
        "alternative_mismatch",
        Outcome::Opened(PostVerdict::Mismatch),
    );
}

// Extend the checked fixture ledger until each independently recorded award matures.
pub(super) fn extend(traces: &Traces, terms: SettlementParameters, mut parent: SettledLedger) {
    let mut branch = Branch::new(traces, terms, Stage::MainTwo);
    let awards = [Stage::MainOne, Stage::MainTwo].map(|stage| {
        let row = traces.block(stage, traces.height(stage)).unwrap();
        let author = parse_hash(
            row.summary["improvement"]["ordered"][0]["author"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let payout = row.summary["settlement"]["payout"]["pay"][0]
            .as_u64()
            .unwrap();
        let producer_bonus =
            u128::from(row.summary["settlement"]["producer_pay"].as_u64().unwrap())
                - nacre_rewards::BLOCK_PAY;
        (row.height + 100, author, u128::from(payout), producer_bonus)
    });
    let initial_supply = parent.state().supply;
    let initial_height = parent.height();
    let producer = branch.header.producer;
    for height in initial_height + 1..=awards[1].0 {
        let j = branch.begin(&parent);
        parent = branch.finish(j, None).settled;
        assert_eq!(parent.improvements(), 2);
        assert_eq!(
            parent.state().supply,
            initial_supply + u128::from(height - initial_height) * nacre_rewards::BLOCK_PAY
        );
        let mut unlocked = u128::from(height.saturating_sub(100)) * nacre_rewards::BLOCK_PAY;
        for (maturity, author, ..) in awards {
            let expected: u128 = awards
                .iter()
                .filter(|(at, recipient, ..)| *at <= height && *recipient == author)
                .map(|&(_, _, payout, _)| payout)
                .sum();
            assert_eq!(
                parent.ledger().spendable(author).unwrap(),
                expected,
                "maturity {maturity} height {height}"
            );
        }
        unlocked += awards
            .iter()
            .filter(|(at, ..)| *at <= height)
            .map(|&(_, _, _, bonus)| bonus)
            .sum::<u128>();
        assert_eq!(parent.ledger().spendable(producer).unwrap(), unlocked);
    }
}
