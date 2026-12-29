//! The host miner's rowless, delay, scored and pool work on a disposable
//! founding network.

use super::founding_network::{
    self, FoundingNet, FoundingNode, LandingInputs, PledgedEdit, founding_table, open, produce,
    signed_tx3,
};
use super::tiny_genesis::mining;
use super::*;
use crate::{BlockVersion, HEADER_PREFIX_BYTES};

/// Find a nonce for a zero-nonce template with the light engine, as the
/// full search would.
fn light_nonce(template: &[u8], key: &Hash) -> (u128, Hash) {
    let work = HeaderEnvelope::decode_framed(template)
        .unwrap()
        .fields()
        .work;
    (0u128..256)
        .find_map(|nonce| {
            let mut bytes = template.to_vec();
            bytes[HEADER_PREFIX_BYTES + 1..].copy_from_slice(&nonce.to_le_bytes());
            let digest = nacre_rules::work_hash(key, &bytes).unwrap();
            nacre_rules::check_work_digest(digest, work)
                .ok()
                .map(|()| (nonce, digest))
        })
        .expect("tiny founding work has a hit")
}

/// Complete a rowless job through its hit and stage the result on the
/// node with full header work checks.
fn complete_and_stage(
    node: &mut FoundingNode,
    job: &mining::rowless::RowlessJob,
    (payout, time): (Hash, u64),
    template: &[u8],
) -> Hash {
    let head = node.read(Select::Head).unwrap();
    let key = crate::WorkDatasetKey::for_parent(&head)
        .unwrap()
        .ancestor_id();
    let (nonce, digest) = light_nonce(template, &key);
    let (input, light) = job
        .fixture_hit(nonce, digest)
        .complete(node, payout, time)
        .unwrap();
    assert_eq!(light, digest);
    assert_eq!(input.header[..2], [8, 0]);
    assert_eq!(
        &input.header[..HEADER_PREFIX_BYTES + 1],
        &template[..HEADER_PREFIX_BYTES + 1]
    );
    let solved = HeaderEnvelope::decode_framed(&input.header).unwrap();
    assert_eq!(solved.version(), BlockVersion::Founding);
    assert_eq!(solved.fields().nonce, nonce);
    solved.verify_work(&key).unwrap();
    let id = node.stage(input).unwrap();
    assert_eq!(id, solved.id());
    node.follow([]).unwrap();
    assert_eq!(node.tip().release.block_id, id);
    id
}

/// An empty and a registration-only rowless job on a founding head carry
/// BlockHeader 8 from the producer through the job ID, completion and
/// staging. Work is checked by the light engine throughout.
#[test]
fn founding_rowless_jobs_keep_header_version_8() {
    let _funds = fixture_funds(250_000_000);
    let table = founding_table();
    let dir = Temp::new();
    let mut node = open(&dir, &table);
    let payout = [0x73; 32];

    for registering in [false, true] {
        let head = node.read(Select::Head).unwrap();
        let parent = head.snapshot();
        let height = head.at().height + 1;
        let time = head.order.median_at(0).unwrap() + 600_000 * height;
        let edit = registering.then(|| PledgedEdit::new(&node));
        let registrations: Vec<Vec<u8>> = edit.iter().map(|edit| edit.signed.clone()).collect();
        let job =
            mining::rowless::RowlessJob::registering(&node, payout, time, &registrations).unwrap();
        let (template, _, _, registered) = node
            .prepare_registration_block_with_budget(
                parent,
                payout,
                time,
                registrations.iter().map(Vec::as_slice),
                registrations.len(),
                registrations.iter().map(Vec::len).sum(),
            )
            .unwrap();
        assert_eq!(
            registered,
            edit.iter().map(|edit| edit.id).collect::<Vec<_>>()
        );
        let envelope = HeaderEnvelope::decode_framed(&template.header).unwrap();
        assert_eq!(envelope.version(), BlockVersion::Founding);
        assert_eq!(envelope.fields().nonce, 0);
        assert_eq!(job.template_id().unwrap(), envelope.id());
        assert_eq!(job.template_id().unwrap(), envelope.fields().founding_id());

        complete_and_stage(&mut node, &job, (payout, time), &template.header);
        assert_eq!(node.read(Select::Head).unwrap().at().height, height);
        if let Some(edit) = edit {
            assert!(
                node.tip()
                    .ledger
                    .ledger()
                    .pledge(edit.id)
                    .unwrap()
                    .is_some()
            );
        }
    }
}

/// Delay work on a live founding trial: a running queue refreshes through
/// the draw block, a queue created at a later height (a restart) starts
/// the same job, and completion and eligibility revalidate it.
#[test]
fn founding_delay_work_survives_a_live_trial() {
    let _work = crate::work::test_work();
    let _funds = fixture_funds(250_000_000);
    let table = founding_table();
    let dir = Temp::new();
    let mut node = open(&dir, &table);
    let payout = [0x73; 32];

    let mut running = mining::DelayQueue::default();
    let mut queued = Vec::new();
    for _ in 0..5 {
        queued.extend(running.refresh(&node).unwrap());
        let (input, _) = produce(&node, payout, &[]);
        node.stage(input).unwrap();
        node.follow([]).unwrap();
    }
    queued.extend(running.refresh(&node).unwrap());
    let pin = node.read(Select::Head).unwrap();
    assert_eq!(pin.at().height, 5);
    let trial = pin.trial(1).unwrap();
    assert!(trial.heights.s <= 5, "draw {}", trial.heights.s);
    assert!(trial.heights.b > 5, "landing {}", trial.heights.b);
    let job = queued
        .iter()
        .find(|job| job.start() == 1)
        .expect("the live trial is queued")
        .clone();

    let mut restarted = mining::DelayQueue::default();
    let fresh = restarted.refresh(&node).unwrap();
    assert!(fresh.contains(&job));
    assert!(running.refresh(&node).unwrap().is_empty());

    running
        .complete(&node, &job, job.generate().unwrap())
        .unwrap();
    let mut eligible = running.eligible(&node, 1).unwrap().is_some();
    while !eligible && node.read(Select::Head).unwrap().at().height < trial.heights.b - 1 {
        let (input, _) = produce(&node, payout, &[]);
        node.stage(input).unwrap();
        node.follow([]).unwrap();
        // Later trials can queue. The completed job is kept.
        let later = running.refresh(&node).unwrap();
        assert!(later.iter().all(|job| job.start() > 1));
        eligible = running.eligible(&node, 1).unwrap().is_some();
    }
    let proof = running.eligible(&node, 1).unwrap().unwrap();
    assert_eq!((proof.anchor, proof.start), (trial.anchor, 1));
}

/// Signs the exported backed prefix with the enrolled fixture mining key,
/// through the template's own versioned signing message.
struct FoundingSigner(Vec<u8>);

impl FoundingSigner {
    fn new() -> Self {
        Self(tiny_genesis::mining_key().public_key().unwrap().to_nbe())
    }
}

impl mining::lifecycle::MiningSigner for FoundingSigner {
    fn enable(&mut self) -> Result<()> {
        Ok(())
    }

    fn attest(
        &mut self,
        current: mining::WorkBinding,
        work: &crate::BackedWorkTemplate,
    ) -> std::result::Result<crate::CheckedWorkTemplate, mining::lifecycle::SignerRefusal> {
        use mining::lifecycle::SignerRefusal;

        if (current.parent, current.key) != work.binding() {
            return Err(SignerRefusal::Stale);
        }
        let message = work
            .signing_message()
            .map_err(|_| SignerRefusal::Unverified)?;
        let mut proof = work.grant().to_vec();
        proof.extend(
            tiny_genesis::mining_key()
                .sign(&message)
                .unwrap()
                .to_nbe()
                .unwrap(),
        );
        work.attest(&proof).map_err(|_| SignerRefusal::Unverified)
    }

    fn public_key(&self) -> Option<&[u8]> {
        Some(&self.0)
    }
}

/// The checked landing parent of `inputs`: its snapshot, the landing time
/// the fixture producer uses, the payout's grant ID and the work key.
fn landing_parent(
    node: &FoundingNode,
    inputs: &LandingInputs,
) -> (BranchSnapshot, u64, Hash, Hash) {
    let head = node.read(Select::Head).unwrap();
    let grant = head
        .entry
        .state
        .ledger
        .ledger()
        .mining_grant(SENDER)
        .unwrap()
        .expect("funded mining grant")
        .id;
    (
        head.snapshot(),
        head.order.median_at(0).unwrap() + 600_000 * inputs.height,
        grant,
        head.order.next_work_key().unwrap(),
    )
}

/// The grant owner's mining grant, opened by the fixture sender.
fn open_grant(chain: &mut FoundingNet, nonce: u64) {
    let until = chain.a.tip().ledger.height() + 40;
    let grant = signed_tx3(
        &chain.a,
        nonce,
        until,
        500_000,
        &[&tiny_genesis::mining_grant_action(100_000_000)],
    );
    let (_, funded) = chain.advance(&[grant]);
    assert_eq!(funded.included.len(), 1, "{:?}", funded.omitted);
}

/// The host miner selects one backed founding landing: a positive-gain
/// edit with 1552 rows, a funded live grant and the configured signer. The
/// export keeps BlockHeader 8 through both reconstructions, the signer
/// attests that exact prefix, and the mined block locks the bond on both
/// nodes.
#[test]
fn a_backed_founding_landing_is_signed_and_mined_at_version_8() {
    use mining::lifecycle::MiningWork;

    let _work = crate::work::test_work();
    let _funds = fixture_funds(250_000_000);
    let mut chain = FoundingNet::new();
    chain.advance(&[]);
    open_grant(&mut chain, 0);
    let edit = PledgedEdit::new(&chain.a);
    chain.register(&edit);
    let inputs = chain.landing(&edit);
    let (parent, time, grant, key) = landing_parent(&chain.a, &inputs);
    let signed = [inputs.reveal.as_slice()];

    let work = chain
        .a
        .pin_landing(parent)
        .unwrap()
        .prepare_backed_explained(
            SENDER,
            time,
            grant,
            (&inputs.proof, &signed, &inputs.payloads),
            &mut |_| {},
        )
        .unwrap()
        .expect("accepted founding landing");
    assert_eq!(work.keyless.version(), BlockVersion::Founding);
    let export = work.backed.as_ref().expect("usable founding grant");
    assert_eq!(&export.prefix()[..2], &8u16.to_le_bytes());
    assert_eq!(export.header().gain, work.keyless.header().gain);
    assert!(export.header().gain > 0);
    assert_eq!(export.header().item_count, crate::wire::founding::ROWS);

    let mut miner = MiningWork::new(SENDER, Some(grant));
    let _ = miner.start(&chain.a).unwrap();
    miner
        .enable_signing(Box::new(FoundingSigner::new()))
        .unwrap();
    let selected = miner.select_scored(&chain.a, work.clone()).unwrap();
    assert_eq!(selected.warning, None);
    assert_eq!(selected.template.mode(), MiningMode::Backed);
    assert_eq!(selected.template.version(), BlockVersion::Founding);
    let bond = export.required_bond();
    assert_eq!(selected.template.header().bond, bond);
    assert_eq!(selected.record.bond, bond);
    miner.stop();
    drop(miner);

    let input = founding_network::mine(selected.template.test_input().clone(), &key);
    let envelope = HeaderEnvelope::decode_framed(&input.header).unwrap();
    assert_eq!(envelope.version(), BlockVersion::Founding);
    assert!(envelope.fields().score_auth.is_some());
    let block = chain.stage(input);
    assert_eq!(block, envelope.id());
    for node in [&chain.a, &chain.b] {
        let entry = node
            .tip()
            .ledger
            .ledger()
            .mining_grant(SENDER)
            .unwrap()
            .unwrap();
        assert_eq!(entry.locked, bond);
    }
}

/// A standalone repair on an open episode searches in both mining modes:
/// the published-head and off-lock keyless templates carry its one 1552-row
/// comparison with zero gain, and the backed variant is signed and mined.
/// Each bond covers no improvement subsidy, and the record reports none.
#[test]
fn a_founding_standalone_repair_is_searched_keyless_and_backed() {
    use mining::lifecycle::MiningWork;

    let _work = crate::work::test_work();
    let _funds = fixture_funds(250_000_000);
    let _scripts = founding_network::Scripts;
    let (mut chain, landed, finding) = super::founding_roster::faulted();
    open_grant(&mut chain, 1);
    let repair = PledgedEdit::with(&chain.a, &[1, 1], 1.0, true);
    chain.register(&repair);
    let inputs = chain.landing(&repair);
    assert_eq!(inputs.before, landed.after);
    founding_network::script(&[(safety::block::SCRIPTED_ANY, &finding.safe)]);
    let (parent, time, grant, key) = landing_parent(&chain.a, &inputs);
    let (terms, improvements, subsidy) = {
        let pin = chain.a.read(Select::Head).unwrap();
        (
            pin.entry.state.rules.terms.mining,
            pin.ledger().improvements(),
            pin.ledger().next_improvement_subsidy().unwrap(),
        )
    };
    let floor = terms.required(0, 0).unwrap();
    assert_ne!(floor, terms.required(subsidy, 0).unwrap());
    let signed = [inputs.reveal.as_slice()];
    let request = crate::CheckedWorkRequest::Scored {
        trial: &inputs.proof,
        signed: &signed,
        payloads: &inputs.payloads,
        transactions: &[],
        budget: None,
    };

    // Keyless: the published head and the pinned parent issue the same
    // repair template.
    let keyless = crate::CheckedWorkTemplate::prepare(&chain.a, parent, SENDER, time, request)
        .unwrap()
        .expect("standalone repair");
    let header = keyless.header();
    assert_eq!(keyless.version(), BlockVersion::Founding);
    assert_eq!(
        (header.gain, header.item_count, header.bond),
        (0, crate::wire::founding::ROWS, 0)
    );
    assert_eq!(header.improvements, improvements);
    assert!(keyless.repair());
    assert_eq!(keyless.mode(), MiningMode::Full);
    assert_eq!(keyless.required_bond(), floor);
    let pinned = chain
        .a
        .pin_landing(parent)
        .unwrap()
        .prepare(SENDER, time, &inputs.proof, &signed, &inputs.payloads)
        .unwrap()
        .expect("pinned standalone repair");
    assert!(pinned.matches(&keyless));
    assert_eq!(pinned.required_bond(), floor);

    // Backed: the export prices the repair at the floor and the signer
    // attests its zero-gain prefix.
    let work = chain
        .a
        .pin_landing(parent)
        .unwrap()
        .prepare_backed_explained(
            SENDER,
            time,
            grant,
            (&inputs.proof, &signed, &inputs.payloads),
            &mut |_| {},
        )
        .unwrap()
        .expect("backed standalone repair");
    assert!(work.keyless.matches(&keyless));
    let export = work.backed.as_ref().expect("usable founding grant");
    assert_eq!(export.exposure(), (0, 0));
    assert_eq!(export.required_bond(), floor);
    assert_eq!(export.header().gain, 0);
    let mut miner = MiningWork::new(SENDER, Some(grant));
    let _ = miner.start(&chain.a).unwrap();
    miner
        .enable_signing(Box::new(FoundingSigner::new()))
        .unwrap();
    let selected = miner.select_scored(&chain.a, work).unwrap();
    assert_eq!(selected.warning, None);
    assert_eq!(selected.template.mode(), MiningMode::Backed);
    assert!(selected.template.repair());
    assert_eq!(selected.template.header().bond, floor);
    assert_eq!(
        (selected.record.gross, selected.record.required),
        (0, floor)
    );
    miner.stop();
    drop(miner);

    let input = founding_network::mine(selected.template.test_input().clone(), &key);
    let block = chain.stage(input);
    for node in [&chain.a, &chain.b] {
        let tip = node.tip();
        assert_eq!(tip.release.block_id, block);
        assert_eq!(tip.ledger.improvements(), improvements);
        let ledger = tip.ledger.ledger();
        let fact = ledger.accepted_commit(repair.id).unwrap().unwrap();
        assert_eq!((fact.height, fact.gain), (inputs.height, 0));
        let entry = ledger.mining_grant(SENDER).unwrap().unwrap();
        assert_eq!(entry.locked, floor);
    }
}

/// A pool claims the exact zero-nonce keyless BlockHeader 8 of a
/// transaction-only founding child. Replay under the checked parent's
/// rules returns the same template, and the whole versioned header must
/// match: the same fields under version 6, another payout, nonce, package
/// or parent are refused.
#[test]
fn a_founding_pool_template_replays_at_version_8() {
    use mining::pool::{PoolRefusal, check};

    let _work = crate::work::test_work();
    let _funds = fixture_funds(250_000_000);
    let table = founding_table();
    let dir = Temp::new();
    let mut node = open(&dir, &table);
    let payout = [0x73; 32];
    // The fixture sender is funded after height 1.
    let (input, _) = produce(&node, payout, &[]);
    node.stage(input).unwrap();
    node.follow([]).unwrap();
    let paid = founding_network::signed_tx3(
        &node,
        0,
        40,
        500_000,
        &[&founding_network::transfer([0x42; 32], 300_000)],
    );
    let transactions = [paid.as_slice()];
    let request = crate::CheckedWorkRequest::Transactions {
        registrations: &[],
        transactions: &transactions,
    };
    let (parent, time, key) = {
        let head = node.read(Select::Head).unwrap();
        (
            head.snapshot(),
            head.order.median_at(0).unwrap() + 600_000 * (head.at().height + 1),
            head.order.next_work_key().unwrap(),
        )
    };
    let local = crate::CheckedWorkTemplate::prepare(&node, parent, payout, time, request)
        .unwrap()
        .expect("transaction-only founding child");
    assert_eq!(local.transactions().included.len(), 1);
    let claimed = local.test_input().header.clone();
    assert_eq!(claimed[..2], [8, 0]);

    let checked = check(&node, payout, &claimed, request).expect("replayed founding template");
    assert!(checked.matches(&local));
    assert_eq!(checked.version(), BlockVersion::Founding);

    let fields = HeaderEnvelope::decode_framed(&claimed)
        .unwrap()
        .fields()
        .clone();
    let changed = |change: &dyn Fn(&mut BlockHeader)| {
        let mut header = fields.clone();
        change(&mut header);
        HeaderEnvelope::new(BlockVersion::Founding, header).encode_to_vec()
    };
    let refusal = |wire: &[u8]| check(&node, payout, wire, request).err();
    assert!(matches!(
        refusal(&fields.encode_to_vec()),
        Some(PoolRefusal::Template)
    ));
    assert!(matches!(
        refusal(&changed(&|header| header.producer = [0x74; 32])),
        Some(PoolRefusal::Payout)
    ));
    assert!(matches!(
        refusal(&changed(&|header| header.nonce = 1)),
        Some(PoolRefusal::Template)
    ));
    assert!(matches!(
        refusal(&changed(&|header| header.parent = [0x21; 32])),
        Some(PoolRefusal::Stale)
    ));
    assert!(matches!(
        refusal(&changed(&|header| header.package_bytes += 1)),
        Some(PoolRefusal::Package)
    ));
    assert!(matches!(
        refusal(&changed(&|header| header.state[0] ^= 1)),
        Some(PoolRefusal::Template)
    ));

    // The replayed template mines and stages as the next head.
    let input = founding_network::mine(checked.test_input().clone(), &key);
    let id = node.stage(input).unwrap();
    node.follow([]).unwrap();
    assert_eq!(node.tip().release.block_id, id);
}
