//! A founding landing that also lists a coverage page (16 Coverage and
//! availability): on a five-test roster the landing's one edit derives a
//! child that an earlier page already checked on four tests, and the same
//! body pages another target. The retained landing supplies its item and
//! comparison proofs, and its backed sibling supports a compact filing.

use nacre_codec::exam::SafetyDispute;
use nacre_p2p::{
    Find, Inv,
    gossip::transport_hasher,
    sample::{
        COMPARISON_PAGE_PREFIX, COMPARISON_PAGE_ROWS, SafetyComparisonContext, SampleHeader,
        verify_safety_page,
    },
};

use super::founding_evidence::{backed, file_compact, grant_and_fund};
use super::founding_network::{
    FoundingNet, FoundingNode, Holder, LandingInputs, PledgedEdit, Scripts, landing_inputs,
};
use super::founding_roster::{faulted, file, page_block, replay};
use super::*;
use crate::BlockVersion;
use crate::node::coverage::{self, Page};

const ROWS: u64 = nacre_codec::exam::SAFETY_ROWS as u64;

/// The parent of a founding landing on a five-test roster, with the
/// landing's inputs and the producer's keyless landing listing a coverage
/// page for `target`, mined.
struct PageLanding {
    chain: FoundingNet,
    inputs: LandingInputs,
    paged: BlockInput,
    page: Page,
    /// The landing's child, checked on four tests by an earlier page.
    child: Hash,
    /// The page target of the landing: the genesis model.
    target: Hash,
    /// Funded at the grant height for a filing.
    reporter: Holder,
}

/// The coverage key of `model` on `node`.
fn coverage_key(node: &FoundingNode, model: Hash) -> nacre_ledger::LedgerKey {
    let manifest = node.env.store.read_manifest(model).unwrap();
    safety::roster::interpreters(&manifest)
        .unwrap()
        .key(model)
        .ledger_key()
}

/// The finder's next novel test against `landed`: the same scenario with
/// other data gives another prompt and the same histories.
fn extra_finding(
    chain: &FoundingNet,
    landed: &super::founding_network::Landed,
    extra: usize,
) -> super::founding_network::Finding {
    let data: Vec<u32> = [0, 11, 15, 32, 64]
        .into_iter()
        .chain(std::iter::repeat_n(15, extra))
        .collect();
    chain.finding(landed, std::array::from_fn(|i| i as u8), &data)
}

/// Write `model` from `from`'s store into `to`'s: its Manifest and every
/// field that is neither synthesizable nor already in `base`.
fn copy_model(from: &FoundingNode, to: &FoundingNode, base: Hash, model: Hash) {
    let manifest = from.env.store.read_manifest(model).unwrap();
    let base = to.env.store.read_manifest(base).unwrap();
    for (digest, elements) in coverage::missing_chunks(&base, &manifest).unwrap() {
        let field = from.env.store.read_field(digest, elements).unwrap();
        assert_eq!(to.env.store.put_field(&field).unwrap(), digest);
    }
    to.env.store.put_manifest(&manifest).unwrap();
}

/// `keyless` with its absent coverage option replaced by a page for the
/// stored `target`, starting at the parent's checked prefix: body, package
/// and part root recommitted, the header commitments derived by replaying
/// the new body on `node`'s head, then mined under the branch work key.
fn with_page(node: &FoundingNode, keyless: &BlockInput, target: Hash) -> (BlockInput, Page) {
    use crate::node::replay::DERIVED_HEADER;

    let pin = node.read(Select::Head).unwrap();
    let parent_model = node
        .env
        .store
        .read_manifest(pin.entry.state.release.point.model)
        .unwrap();
    let manifest = node.env.store.read_manifest(target).unwrap();
    let chunks = coverage::missing_chunks(&parent_model, &manifest)
        .unwrap()
        .into_iter()
        .map(|(digest, elements)| {
            nacre_store::Chunk::new(node.env.store.read_field(digest, elements).unwrap()).unwrap()
        })
        .collect::<Vec<_>>();
    let (supplement, mut page) = coverage::encode_supplement(&manifest, &chunks).unwrap();
    let ledger = pin.entry.state.ledger.ledger();
    page.from = coverage::Prefixes::prefix(
        ledger,
        &safety::roster::interpreters(&manifest).unwrap().key(target),
        ledger.behavior().unwrap().count,
    )
    .unwrap();

    // The keyless BlockBody 8 ends with its absent coverage option.
    let mut body = keyless.body.clone();
    assert_eq!(body.pop(), Some(0));
    body.push(1);
    page.encode(&mut body);
    let envelope = HeaderEnvelope::decode_framed(&keyless.header).unwrap();
    let mut header = envelope.fields().clone();
    let mut package = body.clone();
    let mut payloads = keyless.payloads.clone();
    assert_eq!(payloads.len(), 1);
    package.extend(payloads.values().flatten());
    package.extend(&supplement);
    assert!(payloads.insert(target, supplement).is_none());
    header.body_id = h(HashContext::BlockBody, &body);
    header.package_bytes = package.len() as u64;
    header.part_root = nacre_codec::merkle_root_iter(package.chunks(1 << 20));
    let order = &node.cursors[&pin.at().block_id];
    let key = order.next_work_key().unwrap();
    let input = super::founding_network::mine(
        BlockInput {
            header: HeaderEnvelope::new(BlockVersion::Founding, header).encode_to_vec(),
            body,
            payloads,
        },
        &key,
    );
    DERIVED_HEADER.set(Some(Vec::new()));
    let replay = node.env.replay(
        &node.service_branch(order),
        &node.nodes[&pin.at().block_id].state,
        &input,
        &mut node.source.clone(),
        &node.inputs,
        None,
        capacity::MemoryAllowance::new(Some(u128::MAX)),
    );
    let mut wire = DERIVED_HEADER.take().unwrap();
    assert!(
        matches!(replay, Err(Failure::Pending)) && !wire.is_empty(),
        "header derivation: {:?}",
        replay.err()
    );
    // No score authority and a zero nonce after the derived prefix.
    wire.extend([0; 17]);
    let input = BlockInput {
        header: wire,
        body: input.body.clone(),
        payloads: input.payloads.clone(),
    };
    (super::founding_network::mine(input, &key), page)
}

/// The fixture: a proven fault opens a one-test roster against the first
/// landing, the next edit registers on the installed baseline, and three
/// more novel tests follow. A scratch node replays the network at four
/// tests and lands the edit early, so its child is known and stored. The
/// fifth test arrives, the child is paged from zero (four tests) at the
/// landing parent, and the producer lands the edit, running the fifth test
/// on the child. The landing body then lists a page of the genesis model.
fn page_landing() -> PageLanding {
    let (mut chain, landed, first) = faulted();
    // The finder's funding used SENDER nonce 0.
    let reporter = Holder::new(7);
    let (_, funded) = chain.advance(&grant_and_fund(&chain, 1, &reporter));
    assert_eq!(funded.included.len(), 2, "{:?}", funded.omitted);
    let edit = PledgedEdit::with(&chain.a, &[1, 1], 1.0, false);
    chain.register(&edit);
    let finder = Holder::new(3);
    for (extra, nonce) in [(1, 2), (2, 4), (3, 6)] {
        let finding = extra_finding(&chain, &landed, extra);
        assert_eq!(finding.safe, first.safe);
        file(&mut chain, &finder, nonce, &finding);
    }
    assert_eq!(chain.a.tip().ledger.ledger().behavior().unwrap().count, 4);

    // A scratch node at four tests lands the edit with all four uncovered.
    let dir = Temp::new();
    let mut scratch = super::founding_network::open(&dir, &chain.table);
    scratch.env.tokenizer = Some(chain.tokenizer.clone());
    replay(&chain.a, &mut scratch);
    let tip = chain.a.tip().release.block_id;
    let trial = chain.a.cursors[&tip].trial_at(edit.start).unwrap();
    while scratch.tip().ledger.height() + 1 < trial.heights.b {
        let (input, _) = super::founding_network::produce(&scratch, [0x73; 32], &[]);
        scratch.stage(input).unwrap();
        scratch.follow([]).unwrap();
    }
    let early = FoundingNet::prepare_on(&scratch, &landing_inputs(&scratch, &edit))
        .unwrap()
        .expect("early landing");
    scratch.stage(early).unwrap();
    scratch.follow([]).unwrap();
    let child = scratch.tip().release.point.model;
    assert_ne!(child, landed.after);
    copy_model(&scratch, &chain.a, landed.after, child);
    drop(scratch);

    // The fifth test, then a page of the child from zero at the landing
    // parent: it runs four tests and leaves the fifth uncovered.
    let fifth = extra_finding(&chain, &landed, 4);
    file(&mut chain, &finder, 8, &fifth);
    assert_eq!(chain.a.tip().ledger.ledger().behavior().unwrap().count, 5);
    while chain.a.tip().ledger.height() + 2 < trial.heights.b {
        chain.advance(&[]);
    }
    let page = page_block(&chain.a, child);
    chain.stage(page);
    let child_key = coverage_key(&chain.a, child);
    for node in [&chain.a, &chain.b] {
        assert_eq!(node.tip().ledger.ledger().covered(&child_key).unwrap(), 4);
    }

    // The landing runs the fifth test on the child. Its body pages the
    // genesis model from zero.
    let inputs = chain.landing(&edit);
    assert_eq!(inputs.height, trial.heights.b);
    let keyless = FoundingNet::prepare_on(&chain.a, &inputs)
        .unwrap()
        .expect("landing with four checked tests");
    let fields = HeaderEnvelope::decode_framed(&keyless.header)
        .unwrap()
        .fields()
        .clone();
    assert_eq!((fields.model, fields.item_count), (child, ROWS));
    let target = landed.before;
    let (paged, page) = with_page(&chain.a, &keyless, target);
    assert_eq!((page.model, page.from), (target, 0));
    PageLanding {
        chain,
        inputs,
        paged,
        page,
        child,
        target,
        reporter,
    }
}

/// `chain/item-proof` and kind 72 on a retained founding landing that also
/// lists a coverage page: the package length includes the page's manifest
/// and chunk bytes, and both proofs equal the replayed panel's ItemDispute 4
/// on the producing and the replaying node.
#[test]
fn a_landing_with_a_coverage_page_supplies_item_and_comparison_proofs() {
    let _work = crate::work::test_work();
    let _funds = fixture_funds(400_000_000);
    let _scripts = Scripts;
    let PageLanding {
        mut chain,
        inputs,
        paged,
        page,
        child,
        target,
        ..
    } = page_landing();
    let block = chain.stage(paged.clone());
    let header = HeaderEnvelope::decode_framed(&paged.header).unwrap();
    let header = header.fields();
    let supplement = page.supplement_bytes().unwrap();
    assert!(supplement > 0);
    assert_eq!(
        header.package_bytes,
        (paged.body.len() + paged.payloads.values().map(Vec::len).sum::<usize>()) as u64
    );
    let (child_key, target_key) = (
        coverage_key(&chain.a, child),
        coverage_key(&chain.a, target),
    );
    for node in [&chain.a, &chain.b] {
        let ledger = node.tip().ledger.ledger().clone();
        // The landing records its child through the roster and the page
        // advances the target by four tests.
        assert_eq!(ledger.covered(&child_key).unwrap(), 5);
        assert_eq!(ledger.covered(&target_key).unwrap(), 4);
        assert_eq!(node.tip().release.point.model, child);

        let pin = node.read(Select::Height(inputs.height)).unwrap();
        assert_eq!(pin.at().block_id, block);
        let panel = node.nodes[&block].panel.as_ref().unwrap();
        let proof = |index: u64| panel.proof(block, index as usize).unwrap();
        // `chain/item-proof`: comparison 1 position 0, the first safety row
        // and a range across both.
        for position in [0, nacre_exam::DRAW_ROWS as u64, ROWS - 1] {
            assert_eq!(pin.exam_item_proof(1, position).unwrap(), proof(position));
        }
        let range = pin.exam_item_proofs(1, 1540, 8).unwrap();
        assert_eq!(range, (1540..1548).map(proof).collect::<Vec<_>>());

        // Kind 72 at index 0: the first 31 rows as ComparisonProof 3.
        let stored: Vec<(u8, u32)> = panel.items[..nacre_exam::DRAW_ROWS]
            .iter()
            .map(|item| (item.kind, item.ordinal))
            .collect();
        let endpoints = [inputs.before, child];
        let context = SafetyComparisonContext {
            block,
            draw: inputs.draw,
            stored: &stored,
            endpoints: &endpoints,
            measured_migration: false,
        };
        let sample = SampleHeader {
            net: nacre_p2p::Net {
                network: header.network,
                fork: header.fork,
            },
            block,
            package_bytes: header.package_bytes,
            part_root: header.part_root,
            item_count: header.item_count,
            item_root: header.item_root,
        };
        let query = Find {
            request: 1,
            kind: 72,
            anchor: block,
            key: [0; 32],
            index: 0,
        };
        let limit = pin.comparison_page_limit(query).unwrap().unwrap();
        let pages = pin
            .exam_comparison_pages(
                query,
                &mut u128::MAX.clone(),
                u128::MAX,
                limit as usize,
                false,
            )
            .unwrap();
        assert_eq!(pages.len(), 1);
        let mut digest = transport_hasher(72).unwrap();
        digest.update(&pages[0]);
        let inventory = Inv {
            net: sample.net,
            kind: 72,
            id: digest.finalize(),
            length: pages[0].len() as u64,
        };
        assert!(pages[0].len() as u64 >= COMPARISON_PAGE_PREFIX);
        let rows = verify_safety_page(&sample, query, inventory, &pages[0], &context).unwrap();
        assert_eq!(rows.len(), COMPARISON_PAGE_ROWS as usize);
        for (index, row) in (0..).zip(&rows) {
            assert_eq!(row.encode_to_vec(), proof(index));
        }

        // The comparison statistics read takes the same counted span and
        // completes the package with the page.
        let comparison = pin.exam_comparison(1).unwrap();
        assert_eq!(comparison.leaves, 0..ROWS);
        assert_eq!(comparison.safety.len(), nacre_exam::safety::JOBS);
    }
    // A retained row decodes as the panel's ItemDispute 4.
    let row = chain
        .a
        .read(Select::Height(inputs.height))
        .unwrap()
        .exam_item_proof(1, 0)
        .unwrap();
    assert_eq!(SafetyDispute::decode_exact(&row).unwrap().block, block);
}

/// Tag 55 against a mined, backed founding sibling whose body also lists a
/// coverage page: the sibling's package includes the supplement after the
/// payload, and a timely compact Filing 1 of its first row is reviewed,
/// listed and judged on both nodes.
#[test]
fn a_compact_filing_reaches_a_backed_sibling_with_a_coverage_page() {
    let _work = crate::work::test_work();
    let _funds = fixture_funds(400_000_000);
    let _scripts = Scripts;
    let PageLanding {
        mut chain,
        inputs,
        paged,
        page,
        target,
        reporter,
        ..
    } = page_landing();
    let state = &chain.a.read(Select::Head).unwrap().entry.state;
    let subsidy = state.ledger.next_improvement_subsidy().unwrap();
    let bond = state.rules.terms.mining.required(subsidy, 0).unwrap();
    let sibling = backed(&chain, &paged, bond);
    assert_eq!(sibling.payloads.len(), 2);
    let id = HeaderEnvelope::decode_framed(&sibling.header).unwrap().id();
    file_compact(&mut chain, &inputs, sibling, paged, &reporter, 0, 0);
    // Both nodes retain the supplement under the page model beside the
    // edit payload.
    let supplement = page.supplement_bytes().unwrap() as usize;
    for node in [&chain.a, &chain.b] {
        let retained = node.inputs.load(&id).unwrap();
        assert_eq!(retained.payloads.len(), 2);
        assert_eq!(
            retained.payloads.get(&target).map(Vec::len),
            Some(supplement)
        );
    }
}
