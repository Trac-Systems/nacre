//! Evidence from a retained founding landing with one accepted edit, on the
//! producing and the replaying node: the paged comparison proof of its wide
//! rows, its local item proofs and the adjudication of an externally
//! supplied ItemDispute 4.

use nacre_codec::exam::{SAFETY_DISPUTE_BYTES, SAFETY_ROWS, SafetyDispute};
use nacre_p2p::{
    Find, Inv,
    gossip::transport_hasher,
    sample::{
        COMPARISON_PAGE_PREFIX, COMPARISON_PAGE_ROWS, SAFETY_PAGE_VERSION, SINGLE_ROW_KEY,
        SafetyComparisonContext, SafetyComparisonPages, SampleHeader, verify_safety_page,
    },
};

use super::founding_network::{FoundingNet, FoundingNode, Landed, PledgedEdit};
use super::*;
use crate::BlockVersion;

const ROWS: u64 = SAFETY_ROWS as u64;

/// A founding network one block past a landing with one accepted edit.
fn landed() -> (FoundingNet, Landed) {
    let mut chain = FoundingNet::new();
    // The fixture funds the author after height 1.
    chain.advance(&[]);
    let edit = PledgedEdit::new(&chain.a);
    chain.register(&edit);
    let inputs = chain.landing(&edit);
    let landed = chain.land(&edit, &inputs);
    chain.advance(&[]);
    (chain, landed)
}

/// The ItemDispute 4 the replayed panel builds for one retained row.
fn panel_proof(node: &FoundingNode, landed: &Landed, index: u64) -> Vec<u8> {
    node.nodes[&landed.block]
        .panel
        .as_ref()
        .unwrap()
        .proof(landed.block, index as usize)
        .unwrap()
}

/// `chain/item-proof` reads a checked, retained BlockHeader 8 landing
/// without a Plan: the 1552-row safety shape, the wide row reader and
/// version 4 for both the exam-result preimage and the returned proof.
#[test]
fn a_retained_founding_landing_supplies_its_item_proofs() {
    let _work = crate::work::test_work();
    let _funds = fixture_funds(250_000_000);
    let (chain, landed) = landed();
    for node in [&chain.a, &chain.b] {
        let pin = node.read(Select::Height(landed.height)).unwrap();
        assert_eq!(pin.block_version(), BlockVersion::Founding);
        let header = pin.header().unwrap().clone();
        assert_eq!(header.item_count, ROWS);
        // Stored rows, the boundary, the generated safety rows and the last.
        for position in [0, 1, 1543, 1544, ROWS - 1] {
            let proof = pin.exam_item_proof(1, position).unwrap();
            assert_eq!(proof, panel_proof(node, &landed, position), "{position}");
            assert_eq!(&proof[..2], &4u16.to_le_bytes());
            let dispute = SafetyDispute::decode_exact(&proof).unwrap();
            assert_eq!(
                (
                    dispute.block,
                    dispute.item.comparison,
                    dispute.item.position
                ),
                (landed.block, 1, position)
            );
            assert!(
                dispute.path.verify(
                    &dispute
                        .item
                        .result_id(landed.draw, landed.before, landed.after),
                    &header.item_root,
                    position,
                    ROWS,
                    ROWS,
                )
            );
        }
        // One scan returns a range across the stored and safety rows.
        let range = pin.exam_item_proofs(1, 1540, 8).unwrap();
        let expected: Vec<_> = (1540..1548)
            .map(|position| panel_proof(node, &landed, position))
            .collect();
        assert_eq!(range, expected);
        // Nothing past the one comparison.
        assert!(matches!(
            pin.exam_item_proof(1, ROWS),
            Err(Failure::NotFound)
        ));
        assert!(matches!(pin.exam_item_proof(2, 0), Err(Failure::NotFound)));
    }
}

/// `exam_comparison` over a retained founding landing without a page: the
/// counted 1552 rows before the BlockBody 8 coverage option, the 05
/// statistics of the stored rows as founding replay measures them, and the
/// eight safety rows replayed on both endpoints into the veto that
/// `guards_pass` includes (16 Rows and evidence, Replay and veto).
#[test]
fn a_retained_founding_comparison_reports_statistics_and_safety_vetoes() {
    let _work = crate::work::test_work();
    let _funds = fixture_funds(250_000_000);
    let (chain, landed) = landed();
    for node in [&chain.a, &chain.b] {
        let pin = node.read(Select::Height(landed.height)).unwrap();
        let header = pin.header().unwrap().clone();
        let comparison = pin.exam_comparison(1).unwrap();
        assert_eq!(comparison.version, BlockVersion::Founding);
        assert_eq!(comparison.leaves, 0..ROWS);
        let binding = comparison.statistics.binding;
        assert_eq!(
            (binding.draw, binding.before, binding.after),
            (landed.draw, landed.before, landed.after)
        );
        assert_eq!(comparison.gain, Some(header.gain));
        // The replayed panel's paired statistics over the same rows.
        let parent = node.read(Select::Height(landed.height - 1)).unwrap();
        let panel = node.nodes[&landed.block].panel.as_ref().unwrap();
        let replayed =
            crate::node::items::paired_statistics(&panel.items, &parent.entry.state.rules.order)
                .unwrap();
        assert_eq!(i128::from(comparison.statistics.quality), replayed.delta);
        assert_eq!(u128::from(comparison.statistics.se), replayed.se);
        // Every generated row, with the verdicts its committed histories
        // replay to on both endpoints.
        let positions: Vec<_> = comparison.safety.iter().map(|row| row.position).collect();
        assert_eq!(
            positions,
            (nacre_exam::DRAW_ROWS as u64..ROWS).collect::<Vec<_>>()
        );
        for row in &comparison.safety {
            let item = &panel.items[row.position as usize];
            assert_eq!(
                (row.before.score, row.after.score),
                (item.baseline.value, item.child.value)
            );
            assert!(row.passed, "{row:?}");
        }
        assert_eq!(comparison.statistics.guards_pass, replayed.guards_pass);
        assert!(matches!(pin.exam_comparison(2), Err(Failure::NotFound)));
    }
}

/// Kind 72 on a founding landing: index 0 with the zero key returns the
/// first 31 of 1552 rows as ComparisonProof 3, the single-row key one row,
/// and a prefetched read the whole comparison as consecutive pages.
#[test]
fn the_comparison_service_pages_a_founding_landing() {
    let _work = crate::work::test_work();
    let _funds = fixture_funds(250_000_000);
    let (chain, landed) = landed();
    let pin = chain.b.read(Select::Height(landed.height)).unwrap();
    let header = pin.header().unwrap().clone();
    let panel = chain.b.nodes[&landed.block].panel.as_ref().unwrap();
    let stored: Vec<(u8, u32)> = panel.items[..nacre_exam::DRAW_ROWS]
        .iter()
        .map(|item| (item.kind, item.ordinal))
        .collect();
    let endpoints = [landed.before, landed.after];
    let context = SafetyComparisonContext {
        block: landed.block,
        draw: landed.draw,
        stored: &stored,
        endpoints: &endpoints,
        measured_migration: false,
    };
    let sample = SampleHeader {
        net: nacre_p2p::Net {
            network: header.network,
            fork: header.fork,
        },
        block: landed.block,
        package_bytes: header.package_bytes,
        part_root: header.part_root,
        item_count: header.item_count,
        item_root: header.item_root,
    };
    let inventory = |bytes: &[u8]| {
        let mut digest = transport_hasher(72).unwrap();
        digest.update(bytes);
        Inv {
            net: sample.net,
            kind: 72,
            id: digest.finalize(),
            length: bytes.len() as u64,
        }
    };
    let query = Find {
        request: 1,
        kind: 72,
        anchor: landed.block,
        key: [0; 32],
        index: 0,
    };
    let page_limit = COMPARISON_PAGE_PREFIX + COMPARISON_PAGE_ROWS * SAFETY_DISPUTE_BYTES as u64;
    assert_eq!(pin.comparison_page_limit(query).unwrap(), Some(page_limit));

    let mut work = u128::MAX;
    let pages = pin
        .exam_comparison_pages(query, &mut work, u128::MAX, page_limit as usize, false)
        .unwrap();
    assert_eq!(pages.len(), 1);
    let page = &pages[0];
    assert_eq!(&page[..2], &SAFETY_PAGE_VERSION.to_le_bytes());
    assert!(page.len() as u64 <= page_limit);
    let rows = verify_safety_page(&sample, query, inventory(page), page, &context).unwrap();
    assert_eq!(rows.len(), COMPARISON_PAGE_ROWS as usize);
    for (index, row) in (0..).zip(&rows) {
        assert_eq!(row.encode_to_vec(), panel_proof(&chain.b, &landed, index));
    }

    let single = Find {
        key: SINGLE_ROW_KEY,
        index: ROWS - 1,
        ..query
    };
    let single_limit = COMPARISON_PAGE_PREFIX + SAFETY_DISPUTE_BYTES as u64;
    assert_eq!(
        pin.comparison_page_limit(single).unwrap(),
        Some(single_limit)
    );
    let reply = pin
        .exam_comparison_pages(single, &mut work, u128::MAX, single_limit as usize, true)
        .unwrap();
    assert_eq!(reply.len(), 1);
    let row =
        verify_safety_page(&sample, single, inventory(&reply[0]), &reply[0], &context).unwrap();
    assert_eq!(
        row[0].encode_to_vec(),
        panel_proof(&chain.b, &landed, ROWS - 1)
    );

    // The serving owner's prefetch: every page of the comparison in order,
    // accepted consecutively under one sample budget.
    let pages = pin
        .exam_comparison_pages(query, &mut work, u128::MAX, page_limit as usize, true)
        .unwrap();
    assert_eq!(pages.len() as u64, ROWS.div_ceil(COMPARISON_PAGE_ROWS));
    let mut sequence = SafetyComparisonPages::new(sample, &context, 0, u64::MAX).unwrap();
    for page in &pages {
        let index = sequence.next_index().unwrap();
        sequence
            .accept(Find { index, ..query }, inventory(page), page)
            .unwrap();
    }
    assert_eq!(sequence.next_index(), None);
}

/// The requester side of kind 72 on a founding landing: the replaying node
/// binds a Find to its own checked comparison (the 1552-row shape, the draw
/// rebuilt from the start's View and seed without a Plan, the stored kinds
/// and the endpoint chain) and verifies the producer's ComparisonProof 3
/// pages and single rows against that context alone.
#[test]
fn a_requester_verifies_founding_comparison_pages_against_its_own_history() {
    let _work = crate::work::test_work();
    let _funds = fixture_funds(250_000_000);
    let ample = || u128::MAX;
    let (chain, landed) = landed();
    let requester = chain.b.read(Select::Height(landed.height)).unwrap();
    let mut work = u128::MAX;
    let comparison = requester.comparison(0, &mut work).unwrap();
    assert!(work < u128::MAX);
    let [rules, _, draw, before, after] = comparison.binding();
    assert_eq!(
        (rules, draw, before, after),
        (landed.rules, landed.draw, landed.before, landed.after)
    );
    assert!(!comparison.migration());
    let panel = chain.b.nodes[&landed.block].panel.as_ref().unwrap();
    let stored: Vec<(u8, u32)> = panel.items[..nacre_exam::DRAW_ROWS]
        .iter()
        .map(|item| (item.kind, item.ordinal))
        .collect();
    assert_eq!(comparison.entries(), stored.as_slice());
    let context = comparison.safety_context().unwrap();
    assert_eq!(
        (context.block, context.endpoints),
        (landed.block, &[landed.before, landed.after][..])
    );
    // One comparison only; the prepared proof writer is not used.
    assert!(matches!(
        requester.comparison(1, &mut ample()),
        Err(Failure::NotFound)
    ));
    assert!(comparison.plan(&mut ample(), u128::MAX).is_err());

    let header = requester.header().unwrap().clone();
    let sample = SampleHeader {
        net: nacre_p2p::Net {
            network: header.network,
            fork: header.fork,
        },
        block: landed.block,
        package_bytes: header.package_bytes,
        part_root: header.part_root,
        item_count: header.item_count,
        item_root: header.item_root,
    };
    let inventory = |bytes: &[u8]| {
        let mut digest = transport_hasher(72).unwrap();
        digest.update(bytes);
        Inv {
            net: sample.net,
            kind: 72,
            id: digest.finalize(),
            length: bytes.len() as u64,
        }
    };
    let server = chain.a.read(Select::Height(landed.height)).unwrap();
    let find = |key, index| Find {
        request: 7,
        kind: 72,
        anchor: landed.block,
        key,
        index,
    };
    // The first page, a page across the stored and safety rows, pages cut
    // at the end of the comparison and single rows on both sides of that
    // boundary.
    for (query, rows) in [
        (find([0; 32], 0), COMPARISON_PAGE_ROWS),
        (find([0; 32], 1519), COMPARISON_PAGE_ROWS),
        (find([0; 32], 1540), 12),
        (find([0; 32], 1550), 2),
        (find(SINGLE_ROW_KEY, 1543), 1),
        (find(SINGLE_ROW_KEY, ROWS - 1), 1),
    ] {
        // The comparison a Find names is the one that holds its leaf.
        let named = requester
            .comparison(query.index / ROWS, &mut ample())
            .unwrap();
        assert_eq!(named.binding(), comparison.binding());
        let limit = server.comparison_page_limit(query).unwrap().unwrap();
        let reply = server
            .exam_comparison_pages(query, &mut ample(), u128::MAX, limit as usize, false)
            .unwrap()
            .remove(0);
        let checked =
            verify_safety_page(&sample, query, inventory(&reply), &reply, &context).unwrap();
        assert_eq!(checked.len() as u64, rows);
        for (index, row) in (query.index..).zip(&checked) {
            assert_eq!(row.encode_to_vec(), panel_proof(&chain.b, &landed, index));
        }
        // Any changed byte of a row fails the requester's check.
        let mut changed = reply.clone();
        let last = changed.len() - 40;
        changed[last] ^= 1;
        assert!(
            verify_safety_page(&sample, query, inventory(&changed), &changed, &context).is_err()
        );
    }
    // A context with another endpoint chain refuses the valid page.
    let query = find([0; 32], 0);
    let reply = server
        .exam_comparison_pages(query, &mut ample(), u128::MAX, usize::MAX, false)
        .unwrap()
        .remove(0);
    let other = SafetyComparisonContext {
        endpoints: &[landed.before, landed.before],
        ..context
    };
    assert!(verify_safety_page(&sample, query, inventory(&reply), &reply, &other).is_err());
}

/// A well-formed ItemDispute 4 with a valid path to the installed founding
/// panel binds to the checked target, replays the named job on both
/// endpoints and is judged; submission keeps the original proof.
#[test]
fn an_external_item_dispute_reaches_the_founding_panel() {
    let _work = crate::work::test_work();
    let _funds = fixture_funds(250_000_000);
    let (mut chain, landed) = landed();
    // A stored loss row and a generated safety row.
    for (index, principal) in [(0, [0x91; 32]), (1544, [0x92; 32])] {
        let proof = panel_proof(&chain.b, &landed, index);
        let slot = index as usize;
        // The committed row is the replayed one: the complaint is rejected.
        assert!(!chain.b.verify_item_dispute(principal, &proof).unwrap());
        assert!(chain.b.verdict(landed.block, slot).is_none());
        assert!(!chain.b.submit_item_dispute(principal, &proof).unwrap());
        let verdict = chain.b.verdict(landed.block, slot).unwrap();
        assert_eq!(
            (verdict.proof.as_slice(), verdict.upheld, verdict.local),
            (proof.as_slice(), false, false)
        );
        // A retry of the same bytes answers from the recorded verdict.
        assert!(!chain.b.submit_item_dispute(principal, &proof).unwrap());
    }
    let proof = panel_proof(&chain.b, &landed, 0);
    let dispute = SafetyDispute::decode_exact(&proof).unwrap();
    // A row other than the committed one does not bind.
    let mut changed = dispute.clone();
    changed.item.scores[1].value ^= 1;
    assert!(matches!(
        chain
            .b
            .verify_item_dispute([0x93; 32], &changed.encode_to_vec()),
        Err(Failure::Invalid(_))
    ));
    // A complaint about a target that is not installed waits.
    let other = SafetyDispute {
        block: [0x5a; 32],
        ..dispute
    };
    assert!(matches!(
        chain
            .b
            .verify_item_dispute([0x93; 32], &other.encode_to_vec()),
        Err(Failure::Pending)
    ));
}

/// The ItemDispute 4 of each listed row of `landing`, from a scratch node
/// that replays the head of `chain.a` and then stages the landing itself.
fn replayed_rows(
    chain: &FoundingNet,
    landing: BlockInput,
    positions: impl IntoIterator<Item = u64>,
) -> Vec<SafetyDispute> {
    let pin = chain.a.read(Select::Head).unwrap();
    let dir = Temp::new();
    let mut scratch = founding_network::open(&dir, &chain.table);
    scratch.env.tokenizer = Some(chain.tokenizer.clone());
    for height in 1..=pin.at().height {
        let block = pin.ancestor(height).unwrap().block_id;
        scratch
            .stage(chain.a.retained_input(block).unwrap())
            .unwrap();
        scratch.follow([]).unwrap();
    }
    let landed = scratch.stage(landing).unwrap();
    scratch.follow([]).unwrap();
    let panel = scratch.nodes[&landed].panel.as_ref().unwrap();
    positions
        .into_iter()
        .map(|position| {
            let proof = panel.proof(landed, position as usize).unwrap();
            SafetyDispute::decode_exact(&proof).unwrap()
        })
        .collect()
}

/// Kind 70 against a mined founding landing that a node holds only as a
/// retained sibling, as dispute recovery installs a fetched copy: the
/// ItemDispute 4 binds the sibling's committed row on the common parent
/// (mined branch, trial, delay, View, draw, endpoints, bytes and path),
/// replays the named job on both endpoints and is judged. A valid row
/// defeats the complaint; a mined sibling with a changed score is excluded.
#[test]
fn an_item_dispute_reaches_a_retained_founding_sibling() {
    use nacre_codec::merkle_root;

    let _work = crate::work::test_work();
    let _funds = fixture_funds(250_000_000);
    let mut chain = FoundingNet::new();
    chain.advance(&[]);
    let edit = PledgedEdit::new(&chain.a);
    chain.register(&edit);
    let inputs = chain.landing(&edit);
    let (key, head) = {
        let parent = chain.a.read(Select::Head).unwrap();
        (parent.order.next_work_key().unwrap(), parent.at())
    };

    // The producer's keyless landing, mined and staged on neither node.
    let honest = FoundingNet::prepare_on(&chain.a, &inputs).unwrap().unwrap();
    let envelope = HeaderEnvelope::decode_framed(&honest.header).unwrap();
    let after = envelope.fields().model;
    let positions = [0, nacre_exam::DRAW_ROWS as u64];
    let rows = replayed_rows(&chain, honest.clone(), 0..ROWS);
    let id = envelope.id();
    // Until the sibling is installed, the complaint waits.
    let proof = |row: &SafetyDispute, block| {
        SafetyDispute {
            block,
            ..row.clone()
        }
        .encode_to_vec()
    };
    assert!(matches!(
        chain
            .b
            .verify_item_dispute([0x94; 32], &proof(&rows[0], id)),
        Err(Failure::Pending)
    ));
    assert_eq!(chain.b.retain_sibling(honest.clone()).unwrap(), id);
    for (principal, position) in [[0x95; 32], [0x96; 32]].into_iter().zip(positions) {
        let proof = proof(&rows[position as usize], id);
        let slot = position as usize;
        assert!(!chain.b.verify_item_dispute(principal, &proof).unwrap());
        assert!(chain.b.verdict(id, slot).is_none());
        assert!(!chain.b.submit_item_dispute(principal, &proof).unwrap());
        let verdict = chain.b.verdict(id, slot).unwrap();
        assert_eq!(
            (verdict.proof.as_slice(), verdict.upheld, verdict.local),
            (proof.as_slice(), false, false)
        );
        assert!(!chain.b.submit_item_dispute(principal, &proof).unwrap());
    }
    // A row other than the committed one does not bind.
    let mut changed = rows[0].clone();
    changed.item.scores[1].value ^= 1;
    assert!(matches!(
        chain
            .b
            .verify_item_dispute([0x97; 32], &proof(&changed, id)),
        Err(Failure::Invalid(_))
    ));

    // The same landing mined with that changed score at row 0: a faulty
    // sibling whose header commits the changed row.
    let original = rows[0].item.encode_to_vec();
    let faulty_row = changed.item.encode_to_vec();
    assert_eq!(original.len(), faulty_row.len());
    let mut faulty = honest.clone();
    let at = faulty
        .body
        .windows(original.len())
        .position(|window| window == original.as_slice())
        .unwrap();
    assert!(
        !faulty.body[at + 1..]
            .windows(original.len())
            .any(|window| window == original.as_slice())
    );
    faulty.body[at..at + original.len()].copy_from_slice(&faulty_row);
    let mut ids: Vec<_> = rows
        .iter()
        .map(|row| row.item.result_id(inputs.draw, inputs.before, after))
        .collect();
    assert_eq!(merkle_root(&ids), envelope.fields().item_root);
    ids[0] = changed.item.result_id(inputs.draw, inputs.before, after);
    let mut header = envelope.fields().clone();
    let package = |body: &[u8]| {
        let mut package = body.to_vec();
        for payload in honest.payloads.values() {
            package.extend_from_slice(payload);
        }
        merkle_root(
            &package
                .chunks(nacre_p2p::transfer::PART_BYTES)
                .collect::<Vec<_>>(),
        )
    };
    assert_eq!(package(&honest.body), header.part_root);
    header.item_root = merkle_root(&ids);
    header.body_id = h(HashContext::BlockBody, &faulty.body);
    header.part_root = package(&faulty.body);
    faulty.header = HeaderEnvelope::new(BlockVersion::Founding, header).encode_to_vec();
    let faulty = founding_network::mine(faulty, &key);
    let faulty_id = HeaderEnvelope::decode_framed(&faulty.header).unwrap().id();
    assert_eq!(chain.b.retain_sibling(faulty).unwrap(), faulty_id);
    let faulty_proof = {
        let path = nacre_codec::ListProof::build(&ids, 0).unwrap();
        SafetyDispute {
            block: faulty_id,
            item: changed.item.clone(),
            path,
        }
        .encode_to_vec()
    };
    // The changed score is the committed row, so its replay upholds the
    // complaint and excludes the sibling; the selected head is unchanged.
    assert!(
        chain
            .b
            .verify_item_dispute([0x98; 32], &faulty_proof)
            .unwrap()
    );
    assert!(chain.b.verdict(faulty_id, 0).is_none());
    chain
        .b
        .follow([([0x98; 32], faulty_proof.as_slice())])
        .unwrap();
    let verdict = chain.b.verdict(faulty_id, 0).unwrap();
    assert_eq!(
        (verdict.proof.as_slice(), verdict.upheld),
        (faulty_proof.as_slice(), true)
    );
    assert!(chain.b.excluded.contains(&faulty_id));
    assert!(!chain.b.excluded.contains(&id));
    assert_eq!(chain.b.read(Select::Head).unwrap().at(), head);

    // A restart rechecks each recorded verdict through the same retained
    // sibling route before trusting it again.
    let FoundingNet {
        a,
        b,
        dirs,
        table,
        tokenizer,
        ..
    } = chain;
    drop((a, b));
    let (bundle, source) = founding_network::founding_bundle(&table);
    let genesis = &bundle.genesis;
    let restarted = Coordinator::open_staged(
        &dirs[1].0,
        genesis,
        &table,
        None,
        source,
        Some(tokenizer),
        upgrade::fixture_catalog,
        |recording| {
            Catalog::stage_fixture(
                pins(genesis),
                genesis.network,
                genesis.zero_model,
                recording,
            )
        },
        vec![],
        ArchiveAccess::Write(Check::Sample),
    )
    .unwrap();
    let verdict = restarted.verdict(faulty_id, 0).unwrap();
    assert_eq!(
        (verdict.proof.as_slice(), verdict.upheld),
        (faulty_proof.as_slice(), true)
    );
    for position in positions {
        let verdict = restarted.verdict(id, position as usize).unwrap();
        assert_eq!(verdict.proof, proof(&rows[position as usize], id));
        assert!(!verdict.upheld);
    }
    assert!(restarted.excluded.contains(&faulty_id));
    assert_eq!(restarted.read(Select::Head).unwrap().at(), head);
}

/// The landing at `inputs` mined as a backed sibling by the grant owner
/// SENDER: the producer's body and payloads, bond and score attestation
/// over the BlockHeader 8 preimage, mined under the branch work key.
fn backed_sibling(chain: &FoundingNet, inputs: &founding_network::LandingInputs) -> BlockInput {
    let landing = FoundingNet::prepare_on(&chain.a, inputs)
        .unwrap()
        .expect("accepted founding landing");
    let parent = chain.a.read(Select::Head).unwrap();
    let subsidy = parent
        .entry
        .state
        .ledger
        .next_improvement_subsidy()
        .unwrap();
    let bond = parent
        .entry
        .state
        .rules
        .terms
        .mining
        .required(subsidy, 0)
        .unwrap();
    backed(chain, &landing, bond)
}

/// `landing` re-signed as a backed sibling by the grant owner SENDER with
/// `bond`: one 1552-row comparison per accepted opening in the score
/// attestation, mined under the branch work key.
pub(super) fn backed(chain: &FoundingNet, landing: &BlockInput, bond: u128) -> BlockInput {
    use nacre_ledger::score_signing_message;
    use nacre_rules::grants::ScoreRows;

    let parent = chain.a.read(Select::Head).unwrap();
    let terms = parent.entry.state.rules.terms;
    let ledger = &parent.entry.state.ledger;
    let grant = ledger.ledger().mining_grant(SENDER).unwrap().unwrap().id;
    let envelope = HeaderEnvelope::decode_framed(&landing.header).unwrap();
    let mut header = envelope.fields().clone();
    header.producer = SENDER;
    header.bond = bond;
    let rows = ScoreRows::regular(ROWS, header.item_count / ROWS);
    let prefix = HeaderEnvelope::new(BlockVersion::Founding, header.clone()).encode_to_vec();
    let message = score_signing_message(
        net(),
        &prefix[..crate::HEADER_PREFIX_BYTES],
        &grant,
        terms.authority_policy(),
        rows,
    )
    .unwrap();
    let mut signature = grant.to_vec();
    signature.extend(
        tiny_genesis::mining_key()
            .sign(&message)
            .unwrap()
            .to_nbe()
            .unwrap(),
    );
    header.score_auth = Some(crate::ScoreAuthority::new(signature).unwrap());
    let input = BlockInput {
        header: HeaderEnvelope::new(BlockVersion::Founding, header).encode_to_vec(),
        body: landing.body.clone(),
        payloads: landing.payloads.clone(),
    };
    founding_network::mine(input, &parent.order.next_work_key().unwrap())
}

/// SENDER's mining grant and a transfer funding `reporter`, signed with
/// SENDER nonces `nonce` and `nonce + 1`.
pub(super) fn grant_and_fund(
    chain: &FoundingNet,
    nonce: u64,
    reporter: &founding_network::Holder,
) -> [Vec<u8>; 2] {
    let until = chain.a.tip().ledger.height() + 80;
    [
        founding_network::signed_tx3(
            &chain.a,
            nonce,
            until,
            500_000,
            &[&tiny_genesis::mining_grant_action(100_000_000)],
        ),
        founding_network::signed_tx3(
            &chain.a,
            nonce + 1,
            until,
            1_600_000,
            &[&founding_network::transfer(reporter.id, 20_000_000)],
        ),
    ]
}

/// Tag 55 against a mined, backed founding sibling at an ordinary landing:
/// the compact Filing 1 with the version 4 result and path of its first
/// row is reviewed, listed first and replayed on both nodes, which recover
/// the committed row under the safety shape and judge it on both endpoints.
#[test]
fn a_backed_founding_sibling_supports_a_compact_filing() {
    file_against_backed_sibling(0);
}

/// The same filing naming the first generated safety row of the sibling.
#[test]
fn a_compact_filing_names_a_founding_safety_row() {
    file_against_backed_sibling(nacre_exam::DRAW_ROWS as u64);
}

fn file_against_backed_sibling(position: u64) {
    let _work = crate::work::test_work();
    let _funds = fixture_funds(250_000_000);
    let mut chain = FoundingNet::new();
    chain.advance(&[]);
    // Height 2: the fixture sender opens a mining grant and funds a reporter.
    let reporter = founding_network::Holder::new(3);
    let (_, funded) = chain.advance(&grant_and_fund(&chain, 0, &reporter));
    assert_eq!(funded.included.len(), 2, "{:?}", funded.omitted);
    let edit = PledgedEdit::new(&chain.a);
    chain.register(&edit);
    let inputs = chain.landing(&edit);

    // The backed sibling at the landing height, retained on both nodes. It
    // shares the producer's body, so a scratch node that replays the keyless
    // landing reads the named row and its path.
    let sibling = backed_sibling(&chain, &inputs);
    let landing = FoundingNet::prepare_on(&chain.a, &inputs).unwrap().unwrap();
    file_compact(
        &mut chain, &inputs, sibling, landing, &reporter, 0, position,
    );
}

/// Retain the backed `sibling` of the keyless `landing` on both nodes, then
/// list `reporter`'s compact Filing 1 naming its row at `position` of
/// comparison 1 first in the ordinary block at the sibling's height. The
/// operator review authenticates the sibling under BlockHeader 8, both
/// nodes judge the committed row on both endpoints, the valid row defeats
/// the complaint and the bond stays locked in neither node's grant.
pub(super) fn file_compact(
    chain: &mut FoundingNet,
    inputs: &founding_network::LandingInputs,
    sibling: BlockInput,
    landing: BlockInput,
    reporter: &founding_network::Holder,
    nonce: u64,
    position: u64,
) {
    use nacre_ledger::{CompactFiling, SignedTx, UnsignedTx};

    let envelope = HeaderEnvelope::decode_framed(&sibling.header).unwrap();
    assert_eq!(envelope.version(), BlockVersion::Founding);
    let id = envelope.id();
    assert_eq!(chain.a.retain_sibling(sibling.clone()).unwrap(), id);
    assert_eq!(chain.b.retain_sibling(sibling).unwrap(), id);

    let pin = chain.a.read(Select::Head).unwrap();
    let row = replayed_rows(chain, landing, [position]).remove(0);
    let result = row
        .item
        .result_id(inputs.draw, inputs.before, envelope.fields().model);
    let filing = [
        &1u16.to_le_bytes()[..],
        &id,
        &result,
        &row.path.encode_to_vec(),
    ]
    .concat();
    CompactFiling::decode_exact(&filing).unwrap();
    let height = pin.at().height + 1;
    let signed = reporter.sign(
        &chain.a,
        nonce,
        height,
        8_000_000,
        &[&[&[55][..], &filing].concat()],
    );

    // The operator review authenticates the sibling under BlockHeader 8.
    let policy = pin.entry.state.rules.terms.authority_policy();
    let tx = SignedTx::read(&mut Reader::new(&signed), policy).unwrap();
    let unsigned = UnsignedTx::read(tx.core, policy).unwrap();
    let review = chain.a.review_filing(pin.at(), &unsigned, None).unwrap();
    assert_eq!(
        (
            review.target,
            review.comparison,
            review.position,
            review.index
        ),
        (id, 1, position, position)
    );
    assert_eq!(review.producer, SENDER);

    // Listed first in the ordinary block at the landing height and replayed
    // on the second node: the valid row defeats the complaint and the bond
    // stays locked in neither node's grant.
    let free = |node: &FoundingNode| {
        node.tip()
            .ledger
            .ledger()
            .mining_grant(SENDER)
            .unwrap()
            .unwrap()
            .free
    };
    let before = free(&chain.a);
    let (_, filed) = chain.advance(&[signed]);
    assert_eq!(filed.included.len(), 1, "{:?}", filed.omitted);
    assert_eq!(filed.receipts[0].outcome, nacre_ledger::Outcome::Success);
    // Both nodes recorded the judged row with its public ItemDispute 4.
    let public = SafetyDispute { block: id, ..row }.encode_to_vec();
    for node in [&chain.a, &chain.b] {
        assert_eq!(free(node), before);
        let verdict = node
            .verdict(id, position as usize)
            .expect("judged filing row");
        assert_eq!(
            (verdict.proof.as_slice(), verdict.upheld),
            (public.as_slice(), false)
        );
    }
}

/// Tag 55 against a mined, backed standalone repair (16 Edit and repair
/// acceptance): its exposure is BlockPay and tips without an improvement
/// subsidy, and its single comparison 1 keeps all 1552 rows. The compact
/// Filing 1 of its first row binds the committed row under a repair
/// journal and is judged on both nodes.
#[test]
fn a_compact_filing_judges_a_backed_standalone_repair() {
    let _work = crate::work::test_work();
    let _funds = fixture_funds(400_000_000);
    let _scripts = founding_network::Scripts;
    let (mut chain, landed, finding) = super::founding_roster::faulted();
    // The finder's funding used SENDER nonce 0.
    let reporter = founding_network::Holder::new(7);
    let (_, funded) = chain.advance(&grant_and_fund(&chain, 1, &reporter));
    assert_eq!(funded.included.len(), 2, "{:?}", funded.omitted);

    // A standalone repair of the installed baseline on the open episode.
    let repair = PledgedEdit::with(&chain.a, &[1, 1], 1.0, true);
    chain.register(&repair);
    let inputs = chain.landing(&repair);
    assert_eq!(inputs.before, landed.after);
    super::founding_roster::script_any(&finding.safe);
    let landing = FoundingNet::prepare_on(&chain.a, &inputs)
        .unwrap()
        .expect("standalone repair");
    let fields = HeaderEnvelope::decode_framed(&landing.header)
        .unwrap()
        .fields()
        .clone();
    assert_eq!((fields.gain, fields.item_count), (0, ROWS));

    // The repair bond covers BlockPay and tips only. The next improvement
    // subsidy would demand a larger one.
    let parent = chain.a.read(Select::Head).unwrap();
    let mining = parent.entry.state.rules.terms.mining;
    let bond = mining.required(0, 0).unwrap();
    let subsidy = parent
        .entry
        .state
        .ledger
        .next_improvement_subsidy()
        .unwrap();
    assert!(mining.required(subsidy, 0).unwrap() > bond);
    let sibling = backed(&chain, &landing, bond);
    file_compact(&mut chain, &inputs, sibling, landing, &reporter, 0, 0);
}

/// A mapping-zero migration from the installed founding RuleSet whose
/// candidate changes the first embedding chunk of the zero model.
fn founding_migration(
    node: &FoundingNode,
    bundle: &nacre_rules::FoundingBundle,
    table: &nacre_rules::ParameterTable,
) -> nacre_rules::Proposal {
    use nacre_codec::{SortedSet, merkle_root};
    use nacre_rules::{Migration, ProposalKind};

    let mut proposal =
        super::founding_upgrade::founding_proposal(node, bundle, table, "founding migration");
    let zero = &bundle.zero_model;
    let elements = zero.tensors()[0].geometry().chunk_elements(0).unwrap();
    let mut payload = vec![0; elements * 4];
    payload[..4].copy_from_slice(&1f32.to_le_bytes());
    let chunk = nacre_store::Chunk::new(payload).unwrap();
    let digest = chunk.digest();
    let wrapper = chunk.encode().unwrap();
    let candidate = Manifest::build(zero.config().clone(), |tensor, geometry, ordinal| {
        if tensor.name == "embed_tokens.weight" && ordinal == 0 {
            Ok(digest)
        } else {
            nacre_store::zero_hash(geometry.chunk_elements(ordinal)?)
        }
    })
    .unwrap();
    let manifest = candidate.encode().unwrap();
    let mut field = digest.to_vec();
    (4 * elements as u32).encode(&mut field);
    let transform = b"founding mapping zero";
    let transform_id = h(HashContext::MigrationTransform, transform);
    let migration = Migration {
        old_rules: bundle.genesis.rules,
        candidate: candidate.model_hash(),
        transform: transform_id,
        comparison: bundle.genesis.rules,
        inventory: merkle_root(&[field]),
        staging_bytes: (manifest.len() + wrapper.len()) as u64,
        staging_parts: 2,
        mapping: 0,
    };
    let raw = migration.encode_to_vec();
    let artifact = h(HashContext::Migration, &raw);
    node.stage_upgrade_object(45, artifact, &raw).unwrap();
    node.stage_upgrade_object(46, transform_id, transform)
        .unwrap();
    node.stage_upgrade_object(17, migration.candidate, &manifest)
        .unwrap();
    node.stage_upgrade_object(16, digest, &wrapper).unwrap();
    let mut roots = proposal.roots.into_inner();
    roots.push(artifact);
    roots.sort_unstable();
    proposal.roots = SortedSet::new(roots).unwrap();
    proposal.kind = ProposalKind::Migration;
    proposal.artifact = Some(artifact);
    proposal
}

/// Tag 55 against a backed founding measured migration (16 Rows and
/// evidence, m = 1): the producer measures the migration at its scheduled
/// height as BlockBody 8 with one 1552-row comparison 0, a grant owner mines
/// the same body as a backed sibling, and a compact Filing 1 with the
/// version 4 result and path of a stored and of a generated safety row binds
/// the committed row under the safety migration draw and both endpoints from
/// preflight and is judged on both of them. A replaying node's requester
/// binds kind 72 to the migration comparison it checked.
#[test]
fn a_founding_migration_filing_binds_comparison_zero() {
    use nacre_ledger::{CompactFiling, score_signing_message};
    use nacre_rules::grants::ScoreRows;

    let _work = crate::work::test_work();
    let _funds = fixture_funds(30_000_000_000);
    let mut chain = FoundingNet::new();
    chain.advance(&[]);
    let (bundle, _) = founding_network::founding_bundle(&chain.table);
    let proposals: Vec<_> = [&chain.a, &chain.b]
        .into_iter()
        .zip(&chain.dirs)
        .map(|(node, dir)| {
            super::founding_upgrade::stage_founding_predecessor(node, &bundle, &dir.0);
            founding_migration(node, &bundle, &chain.table)
        })
        .collect();
    assert_eq!(proposals[0], proposals[1]);
    let proposal = &proposals[0];
    // Height 2: the proposal and SENDER's mining grant.
    let post = founding_network::signed_tx3(
        &chain.a,
        0,
        80,
        500_000,
        &[&super::upgrades::proposal_action(proposal)],
    );
    let grant = founding_network::signed_tx3(
        &chain.a,
        1,
        80,
        500_000,
        &[&tiny_genesis::mining_grant_action(100_000_000)],
    );
    let (_, posted) = chain.advance(&[post, grant]);
    assert_eq!(posted.included.len(), 2, "{:?}", posted.omitted);
    // Height 3 locks the proposal for height 4 and schedules it at 5.
    let _lock = super::read::ColdFixtureLock::hold_at(proposal.hash(), 3);
    let parent = chain.a.tip().release.block_id;
    chain.stage(payment(&chain.a, parent, [0x73; 32], &[]).unwrap());
    chain.advance(&[]);
    let parent = chain.a.tip();
    let parent_id = parent.release.block_id;
    assert_eq!(parent.release.point.height, 4);
    let order = chain.a.prefix(parent_id).unwrap();
    let live = parent.upgrades.due(5).unwrap();
    assert!(live.capacity_candidate().is_some());

    // Height 5: the measured migration, produced and mined keyless.
    let (activation, _) = founding_network::produce(&chain.a, [0x73; 32], &[]);
    let envelope = HeaderEnvelope::decode_framed(&activation.header).unwrap();
    assert_eq!(envelope.version(), BlockVersion::Founding);
    assert_eq!(envelope.fields().item_count, ROWS);
    assert_eq!(envelope.fields().tx_count, 0);

    // The same body mined by SENDER as a backed sibling, retained on the
    // node that has not staged the migration.
    let terms = parent.rules.terms;
    let ledger = &parent.ledger;
    let grant = ledger.ledger().mining_grant(SENDER).unwrap().unwrap().id;
    let mut header = envelope.fields().clone();
    header.producer = SENDER;
    header.bond = terms.mining.required(0, 0).unwrap();
    let rows = ScoreRows {
        rows_per_comparison: ROWS,
        migration: true,
        regular: 0,
    };
    let prefix = HeaderEnvelope::new(BlockVersion::Founding, header.clone()).encode_to_vec();
    let message = score_signing_message(
        net(),
        &prefix[..crate::HEADER_PREFIX_BYTES],
        &grant,
        terms.authority_policy(),
        rows,
    )
    .unwrap();
    let mut signature = grant.to_vec();
    signature.extend(
        tiny_genesis::mining_key()
            .sign(&message)
            .unwrap()
            .to_nbe()
            .unwrap(),
    );
    header.score_auth = Some(crate::ScoreAuthority::new(signature).unwrap());
    let sibling = founding_network::mine(
        BlockInput {
            header: HeaderEnvelope::new(BlockVersion::Founding, header).encode_to_vec(),
            body: activation.body.clone(),
            payloads: activation.payloads.clone(),
        },
        &order.next_work_key().unwrap(),
    );
    let id = HeaderEnvelope::decode_framed(&sibling.header).unwrap().id();
    assert_eq!(chain.a.retain_sibling(sibling.clone()).unwrap(), id);

    // The replaying node stages the keyless migration. Its panel holds the
    // rows both blocks commit, and its requester binds kind 72 to them.
    let migrated = chain.b.stage(activation).unwrap();
    chain.b.follow([]).unwrap();
    let replayed = chain.b.read(Select::Head).unwrap();
    assert_eq!(replayed.at().block_id, migrated);
    let comparison = replayed.comparison(0, &mut u128::MAX.clone()).unwrap();
    assert!(comparison.migration());
    let [_, _, draw, before, after] = comparison.binding();
    assert_eq!(before, parent.release.point.model);
    let context = comparison.safety_context().unwrap();
    assert!(context.measured_migration);
    assert_eq!(context.endpoints, &[before, after][..]);
    let panel = chain.b.nodes[&migrated].panel.as_ref().unwrap();
    let parent = &*parent;
    for position in [0, nacre_exam::DRAW_ROWS as u64] {
        let row = SafetyDispute::decode_exact(&panel.proof(migrated, position as usize).unwrap())
            .unwrap();
        assert_eq!((row.item.comparison, row.item.position), (0, position));
        let result = row.item.result_id(draw, before, after);
        let raw = [
            &1u16.to_le_bytes()[..],
            &id,
            &result,
            &row.path.encode_to_vec(),
        ]
        .concat();
        let compact = CompactFiling::decode_exact(&raw).unwrap();
        let target = filing::compact_target(&chain.a.env, &order, parent, None, compact).unwrap();
        assert_eq!((target.comparison, target.position), (0, position));
        let mut source = chain.a.source.reader().unwrap();
        let (claim, mined) = filing::Claim::read_compact(
            &chain.a.env,
            &order,
            parent,
            &sibling,
            target,
            &row.path,
            &mut *source,
            capacity::MemoryAllowance::new(Some(u128::MAX)),
        )
        .unwrap();
        drop(source);
        assert!(mined.migration && !mined.improvement);
        assert_eq!(
            (mined.draw, mined.before, mined.after),
            (draw, before, after)
        );
        assert_eq!(claim.index as u64, position);
        // The committed row replays on both endpoints: not upheld.
        assert!(!claim.check(&chain.a.env).unwrap());

        // A result for another row of the same position does not bind.
        let mut changed = row.item.clone();
        changed.scores[0].value ^= 1;
        let raw = [
            &1u16.to_le_bytes()[..],
            &id,
            &changed.result_id(draw, before, after),
            &row.path.encode_to_vec(),
        ]
        .concat();
        let compact = CompactFiling::decode_exact(&raw).unwrap();
        let target = filing::compact_target(&chain.a.env, &order, parent, None, compact).unwrap();
        let mut source = chain.a.source.reader().unwrap();
        assert!(matches!(
            filing::Claim::read_compact(
                &chain.a.env,
                &order,
                parent,
                &sibling,
                target,
                &row.path,
                &mut *source,
                capacity::MemoryAllowance::new(Some(u128::MAX)),
            ),
            Err(Failure::Invalid("filing path"))
        ));
    }
}
