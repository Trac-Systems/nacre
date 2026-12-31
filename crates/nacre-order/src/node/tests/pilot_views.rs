use super::*;
use nacre_codec::{BoundedBytes, BoundedString, List, hash_object, merkle_root};
use nacre_exam::{Blob, View};
use nacre_ledger::{ExamChecks, PostVerdict};
use std::cell::RefCell;

const KIND: u8 = 0;
const PRODUCER: u8 = 1;
const TIP_HEIGHT: u64 = 10;

fn open_node(dir: &Temp) -> Node {
    let directory = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
        .expect("NACRE_TEXT_TOKENIZER_DIR must point to the tokenizer bundle");
    let tokenizer = Arc::new(Tokenizer::load(directory).expect("load the tokenizer bundle"));
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let genesis = &bundle.genesis;
    Coordinator::open_staged(
        &dir.0,
        genesis,
        &table,
        Some(&bundle.rules),
        Source,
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
    .expect("open the node archive")
}

fn string<const N: usize>(text: &str) -> BoundedString<N> {
    BoundedString::new(text.to_owned()).unwrap()
}

fn blob(data: Vec<u8>) -> Blob {
    Blob {
        data: BoundedBytes::new(data).unwrap(),
    }
}

fn exam_actions(node: &Node, at: Hash) -> (Vec<u8>, Vec<u8>) {
    let parent = &node.nodes[&at].state;
    let base = parent.exams.active().pins().pool;
    let original = "A copper compass rests beside a paper telescope in drawer B3. ".repeat(24);
    let tokenizer = node
        .env
        .tokenizer
        .as_deref()
        .expect("load the node tokenizer");
    let ids = tokenizer.encode(&original).unwrap();
    assert!((160..=4096).contains(&ids.len()));

    let original = blob(original.into_bytes());
    let notices = blob(b"Private synthetic test fixture.".to_vec());
    let mut provenance = vec![1, 0, 0]; // Format 1, verbatim input.
    string::<4091>("Synthetic text written for the restart test.").encode(&mut provenance);
    let provenance = blob(provenance);
    let source = nacre_exam::Source {
        corpus: string("nacre-order restart fixture"),
        uri: string("urn:nacre:test:pilot-views"),
        revision: string("1"),
        license: string("CC0-1.0"),
        license_uri: string("urn:nacre:test:cc0"),
        notices: hash_object(HashContext::ExamBlob, &notices),
        provenance: hash_object(HashContext::ExamBlob, &provenance),
        original: hash_object(HashContext::ExamBlob, &original),
        transform: string("verbatim"),
    };

    // The seal commits the opening bytes from salt through deposit.
    let mut committed = [17u8; 32].to_vec();
    base.encode(&mut committed);
    KIND.encode(&mut committed);
    source.encode(&mut committed);
    original.encode(&mut committed);
    notices.encode(&mut committed);
    provenance.encode(&mut committed);
    List::<u32, 4096>::new(ids).unwrap().encode(&mut committed);
    let length = 1 + Hash::MIN_ENCODED_LEN + committed.len() + u128::MIN_ENCODED_LEN;
    assert!(length <= nacre_ledger::EXAM_POST_BYTES);
    // The per-byte price is the first-use deposit at the parent rate.
    let rate = nacre_ledger::first_use_deposit_rate(parent.ledger.state().base_rate).unwrap();
    let deposit = parent.rules.order.value(8, "ExamDeposit") + rate * length as u128;
    deposit.encode(&mut committed);

    let mut seal = vec![56];
    ExamSeal {
        base,
        kind: KIND,
        digest: h(HashContext::ExamSeal, &committed),
        deposit,
    }
    .encode(&mut seal);
    (seal, committed)
}

struct OpeningChecks<'a> {
    history: &'a ExamHistory<Fixture>,
    source: RefCell<Source>,
    tokenizer: Option<&'a Tokenizer>,
}

impl ExamChecks for OpeningChecks<'_> {
    fn duplicate(
        &self,
        original: Hash,
        normalized: Hash,
        tokens: &[u32],
    ) -> std::result::Result<bool, Error> {
        self.history
            .duplicate(original, normalized, tokens, &mut *self.source.borrow_mut())
            .map_err(|_| Error::InvalidValue("missing-data"))
    }

    fn tokenize(&self, text: &str) -> std::result::Result<Vec<u32>, Error> {
        self.tokenizer
            .and_then(|tokenizer| tokenizer.encode(text).ok())
            .ok_or(Error::InvalidValue("missing-data"))
    }
}

// Reuse the ordinary payment template and preview the sole opening against
// its exact predecessor to fill in the transaction-dependent commitments.
fn opening_payment(node: &Node, at: Hash, wire: &[u8]) -> Result<BlockInput> {
    let mut input = ordinary(node, at, PRODUCER, &[])?;
    let mut header = BlockHeader::decode_exact(&input.header)?;
    let order = node.prefix(at)?;
    let parent = &node.nodes[&at].state;
    let (domain, activation) = node.env.domain(&order, parent)?;
    assert!(activation.is_none());
    let context = BlockContext {
        net: domain,
        genesis: order.genesis_id(),
        parent: at,
        pool: header.pool,
        kind: BlockKind::Ordinary(attempt(domain, order.opening()?.0)),
    };
    let terms = &parent.rules.terms;
    let mut journal = parent.ledger.begin_height_with_upgrades(
        terms,
        context,
        None,
        parent.upgrades.retiring(),
    )?;
    let tx = SignedTx::read(&mut Reader::new(wire), terms.authority_policy())?;
    let verified =
        journal.include_transaction(&tx.request(domain, parent.ledger.state().base_rate))?;
    match verified.action_tags() {
        [57] => journal.execute_open(&OpeningChecks {
            history: &parent.exams,
            source: RefCell::new(Source),
            tokenizer: node.env.tokenizer.as_deref(),
        })?,
        _ => panic!("expected a sole ExamOpen action"),
    }
    let mut upgrades = parent.upgrades.clone();
    upgrades.starts(header.height);
    let closing = upgrades.finish(header.height, [], journal.ledger())?;
    journal.defer_proposal_closing(closing);
    let close = HeightClose {
        accepted: &[],
        gain: 0,
        model: header.model,
        minimum: parent.ledger.state().minimum,
        upgrade: upgrades.commitment(header.rules)?,
        producer: header.producer,
    };
    let roots = journal.transaction_roots();
    header.state = journal.preview_state(close)?.hash();
    header.tx_count = roots.count;
    header.tx_root = roots.transactions;
    header.witness_root = roots.witnesses;
    header.receipt_root = roots.receipts;

    let mut body = vec![6, 0, 0, 1]; // Version, empty registrations, one transaction.
    body.extend_from_slice(wire);
    body.extend([0, 0, 0]); // No transition, improvement or item rows.
    header.body_id = h(HashContext::BlockBody, &body);
    header.package_bytes = body.len() as u64;
    header.part_root = merkle_root(&[&body]);
    input.header = crate::work::mine_for_test(header, &order.next_work_key()?).encode_to_vec();
    input.body = body;
    Ok(input)
}

struct RecordedView {
    openings: Vec<Hash>,
    view_id: Hash,
    draw_id: Hash,
}

fn record_view(node: &Node, tip: Hash, start: u64, expected: &[Hash]) -> RecordedView {
    let parent = &node.nodes[&tip].state;
    let order = node.prefix(tip).unwrap();
    let trial = order.trial_at(start).unwrap();
    let id = exam_trial(trial);
    let view = parent
        .trial_exams
        .get(&start)
        .and_then(|history| history.view(id))
        .unwrap_or_else(|| panic!("missing View for start {start}"));
    let openings = view.view().posts().to_vec();
    assert_eq!(openings, expected, "opening IDs in order for start {start}");
    assert!(
        view.openings()
            .iter()
            .map(|entry| entry.tx_id)
            .eq(expected.iter().copied()),
        "resolved entries for start {start}"
    );
    let base = parent.exams.catalog_at(start - 1);
    let base_id = base.pins().pool;
    assert_eq!(
        view.count(KIND).unwrap() as usize,
        base.bucket(KIND).unwrap().len() + expected.len(),
        "kind 0 bucket size for start {start}"
    );
    let view_id = view.view().hash();
    assert_eq!(view_id, View::new(base_id, expected).unwrap().hash());
    assert_ne!(view_id, base_id, "even an empty View has its own ID");

    let input = order.draw_input_at(start).unwrap();
    assert_eq!(input.s, start + 4);
    assert_eq!(order.height(), TIP_HEIGHT);
    let rules = &order.active().parameters;
    assert!(input.s + rules.get("K") <= order.height());
    assert!(order.height() < trial.heights.b);
    let (delay, seed) = crate::DelayProof::generate(&input, rules).unwrap();
    assert_eq!(delay.verify(&input, rules).unwrap(), seed);
    let draw = view.draw(seed.hash()).unwrap();
    assert_eq!(draw.pool(), view_id, "draw pool for start {start}");
    assert_eq!(draw.items().len(), nacre_exam::DRAW_ROWS);
    RecordedView {
        openings,
        view_id,
        draw_id: draw.hash(),
    }
}

fn receipt_id(node: &Node, block: Hash, expected: Outcome) -> Hash {
    let [receipt] = node.nodes[&block].state.receipts.as_slice() else {
        panic!("expected one receipt for block {block:?}");
    };
    assert_eq!(receipt.outcome, expected, "receipt for block {block:?}");
    receipt.tx_id
}

#[test]
fn pilot_views_restart() {
    let _work = crate::work::test_work();
    let _funds = fixture_funds(250_000_000);
    let dir = Temp::new();
    let mut node = open_node(&dir);
    let genesis = parent_id(&node);
    let one = advance(&mut node, genesis, 1, PRODUCER);
    let (seal, committed) = exam_actions(&node, one);
    let two = node
        .stage(ordinary(&node, one, PRODUCER, &[signed(0, &seal)]).unwrap())
        .expect("stage the seal at height 2");
    let seal_id = receipt_id(&node, two, Outcome::Success);

    let four = advance(&mut node, two, 4, PRODUCER);
    let mut action = vec![57];
    seal_id.encode(&mut action);
    action.extend(committed);
    let wire = signed(1, &action);
    let specialized = opening_payment(&node, four, &wire).expect("preview the opening");
    let common = ordinary(&node, four, PRODUCER, &[wire]).expect("build the signed opening");
    assert_eq!(common.header, specialized.header);
    assert_eq!(common.body, specialized.body);
    assert_eq!(common.payloads, specialized.payloads);
    let five = node.stage(common).expect("stage the opening at height 5");
    let agreement = Outcome::Opened(PostVerdict::Agreement);
    let opening_id = receipt_id(&node, five, agreement);

    let tip = advance(&mut node, five, TIP_HEIGHT, PRODUCER);
    let starts = [
        (2, &[][..]),
        (3, std::slice::from_ref(&opening_id)),
        (4, &[][..]),
    ];
    let before = starts.map(|(start, posts)| record_view(&node, tip, start, posts));
    node.follow([]).expect("publish the checked branch");
    assert_eq!(parent_id(&node), tip);
    drop(node);

    let reopened = open_node(&dir);
    assert_eq!(parent_id(&reopened), tip, "reopened checked tip");
    assert_eq!(receipt_id(&reopened, two, Outcome::Success), seal_id);
    assert_eq!(receipt_id(&reopened, five, agreement), opening_id);
    for ((start, posts), before) in starts.into_iter().zip(before) {
        let after = record_view(&reopened, tip, start, posts);
        assert_eq!(
            before.openings, after.openings,
            "reopened opening IDs for start {start}"
        );
        assert_eq!(
            before.view_id, after.view_id,
            "reopened View ID for start {start}"
        );
        assert_eq!(
            before.draw_id, after.draw_id,
            "reopened draw ID for start {start}"
        );
    }
}

/// Stage ordinary children of `id` through `last`, keeping every input.
fn advance_recorded(
    node: &mut Node,
    mut id: Hash,
    last: u64,
    inputs: &mut Vec<BlockInput>,
) -> Hash {
    while node.nodes[&id].state.ledger.height() < last {
        let input = ordinary(node, id, PRODUCER, &[]).unwrap();
        inputs.push(input.clone());
        id = node.stage(input).unwrap();
    }
    id
}

fn hex_bytes(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

/// One line per block: height, block ID, digests of the settled state
/// encoding and the encoded receipts, and every frozen View ID.
fn chain_projection(node: &Node, ids: &[Hash]) -> String {
    let mut out = String::new();
    for id in ids {
        let state = &node.nodes[id].state;
        let receipts: Vec<u8> = state
            .receipts
            .iter()
            .flat_map(Encode::encode_to_vec)
            .collect();
        let order = node.prefix(*id).unwrap();
        let views: Vec<String> = state
            .trial_exams
            .iter()
            .filter_map(|(start, history)| {
                let view = history.view(exam_trial(order.trial_at(*start).ok()?))?;
                Some(format!(
                    "{start}:{}",
                    blake3::Hash::from_bytes(view.view().hash()).to_hex()
                ))
            })
            .collect();
        out.push_str(&format!(
            "{} {} state {} receipts {} views [{}]\n",
            state.ledger.height(),
            blake3::Hash::from_bytes(*id).to_hex(),
            hex_bytes(&state.ledger.state().encode_to_vec()),
            hex_bytes(&receipts),
            views.join(" ")
        ));
    }
    out
}

const PREFIX: &str = "src/node/tests/pilot_views_prefix.txt";

fn hex_wire(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// `input HEADER BODY [ID PAYLOAD]..` per block, then the projection.
fn write_prefix(inputs: &[BlockInput], projection: &str) -> String {
    let mut out = String::new();
    for input in inputs {
        out.push_str(&format!(
            "input {} {}",
            hex_wire(&input.header),
            hex_wire(&input.body)
        ));
        for (id, payload) in &input.payloads {
            out.push_str(&format!(" {} {}", hex_wire(id), hex_wire(payload)));
        }
        out.push('\n');
    }
    out + projection
}

fn read_prefix(text: &str) -> (Vec<BlockInput>, String) {
    let mut inputs = Vec::new();
    let mut projection = String::new();
    for line in text.lines() {
        let Some(input) = line.strip_prefix("input ") else {
            projection.push_str(line);
            projection.push('\n');
            continue;
        };
        let fields: Vec<&str> = input.split(' ').collect();
        let payloads = fields[2..]
            .chunks(2)
            .map(|pair| (unhex(pair[0]).try_into().unwrap(), unhex(pair[1])))
            .collect();
        inputs.push(BlockInput {
            header: unhex(fields[0]),
            body: unhex(fields[1]),
            payloads,
        });
    }
    (inputs, projection)
}

/// Stage `inputs` on a fresh node; the projection from genesis.
fn replay_inputs(inputs: Vec<BlockInput>) -> String {
    let dir = Temp::new();
    let mut node = open_node(&dir);
    let mut ids = vec![parent_id(&node)];
    for input in inputs {
        ids.push(node.stage(input).unwrap());
    }
    chain_projection(&node, &ids)
}

/// Prefix compatibility. PREFIX holds the pilot_views_restart chain as the
/// release before the View read the posting Tx version produced it: a Tx 1
/// seal at 2, its agreed opening at 5 and the draw of its trial at 7,
/// through height 10, with every block input and the resulting block IDs,
/// settled states, receipts and Views. This code replays the same inputs to
/// a byte-identical projection. With NACRE_RECORD_PILOT_PREFIX=1 the test
/// builds a new chain and rewrites PREFIX instead.
#[test]
fn pilot_views_chain_replays_identically_across_the_posting_version_change() {
    let _work = crate::work::test_work();
    let _funds = fixture_funds(250_000_000);
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(PREFIX);
    if std::env::var_os("NACRE_RECORD_PILOT_PREFIX").is_some() {
        let dir = Temp::new();
        let mut node = open_node(&dir);
        let genesis = parent_id(&node);
        let mut inputs = Vec::new();
        let one = advance_recorded(&mut node, genesis, 1, &mut inputs);
        let (seal, committed) = exam_actions(&node, one);
        let input = ordinary(&node, one, PRODUCER, &[signed(0, &seal)]).unwrap();
        inputs.push(input.clone());
        let two = node.stage(input).unwrap();
        let seal_id = receipt_id(&node, two, Outcome::Success);
        let four = advance_recorded(&mut node, two, 4, &mut inputs);
        let mut action = vec![57];
        seal_id.encode(&mut action);
        action.extend(committed);
        let input = ordinary(&node, four, PRODUCER, &[signed(1, &action)]).unwrap();
        inputs.push(input.clone());
        let five = node.stage(input).unwrap();
        receipt_id(&node, five, Outcome::Opened(PostVerdict::Agreement));
        advance_recorded(&mut node, five, TIP_HEIGHT, &mut inputs);
        let projection = replay_inputs(inputs.clone());
        std::fs::write(&path, write_prefix(&inputs, &projection)).unwrap();
    }
    let (inputs, recorded) = read_prefix(&std::fs::read_to_string(&path).unwrap());
    assert_eq!(inputs.len() as u64, TIP_HEIGHT);
    // The agreed opening is in the View drawn at start 3.
    let drawn = recorded.lines().nth(7).unwrap();
    assert!(drawn.contains(" 3:"), "{drawn}");
    assert_eq!(
        replay_inputs(inputs),
        recorded,
        "projection of the earlier release"
    );
}

#[test]
fn pilot_pair_columns_and_boundaries() {
    use crate::node::{
        body::Item,
        items::{Panel, pair},
        scoring::{DrawJobs, Endpoint, Job},
    };
    use nacre_codec::List;
    use nacre_exam::DRAW_ROWS;

    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = tiny_genesis::node(&dir, &ParameterTable::private_tiny());
    let anchor = node.tip().release;
    let store = &node.env.store;
    let initial = store.read_manifest(anchor.point.model).unwrap();
    let author = key();
    let payout = [0x81; 32];
    let weaker = tiny_genesis::model_edit(&initial, 0, 0.5, false);
    let (registered, _) =
        tiny_genesis::register_for(&mut node, anchor.block_id, &author, &weaker, None, None);
    let parent = advance(&mut node, registered, 17, payout[0]);
    let prior = &node.nodes[&parent].state;
    let order = node.prefix(parent).unwrap();
    let (trial, start) = order.landing().unwrap().unwrap();
    let view = prior.trial_exams[&trial.heights.a]
        .view(exam_trial(trial))
        .unwrap();
    let input = order.draw_input().unwrap();
    let (delay, seed) = crate::DelayProof::generate(&input, &prior.rules.order).unwrap();
    assert_eq!(delay.verify(&input, &prior.rules.order).unwrap(), seed);
    let jobs = DrawJobs::load(
        view,
        view.draw(seed.hash()).unwrap(),
        &mut tiny_genesis::CatalogFixture,
    )
    .unwrap();
    let serial_draw = view.draw(seed.hash()).unwrap();
    let draw = jobs.draw();
    let draw_id = serial_draw.hash();
    assert_eq!(draw.hash(), draw_id);
    assert_eq!(
        (draw.items().len(), jobs.jobs().len()),
        (DRAW_ROWS, DRAW_ROWS)
    );

    let rules = &prior.rules;
    let stronger = tiny_genesis::model_edit(&initial, 0, 1.0, false);
    let store = &node.env.store;
    let context = nacre_edit::TrialContext {
        anchor,
        rules: order.active().rules,
        start: trial.heights.a,
        trial: start.context.trial,
        first_inclusion: trial.heights.b,
        last_inclusion: trial.heights.b,
    };
    let anchor_pin = store.pin(&anchor, |_| Ok(())).unwrap();
    let parent_pin = store.pin(&prior.release, |_| Ok(())).unwrap();
    let edited = [&weaker, &stronger].map(|edit| {
        let limits = rules.limits;
        let declaration = edit
            .declaration(anchor.point.height, &limits)
            .unwrap()
            .check(&anchor_pin, context, &limits)
            .unwrap();
        let mut locks = nacre_edit::AdmissionLocks::new(context, limits).unwrap();
        let admitted = locks.admit(declaration).unwrap().unwrap();
        let prefix = nacre_edit::Prefix::from_live_parent(
            &anchor_pin,
            &parent_pin,
            context,
            limits,
            parent_pin.manifest().stats().parameters,
            false,
            Vec::new(),
        )
        .unwrap();
        let candidate = prefix.apply(&admitted, edit).unwrap();
        for (&id, bytes) in candidate.fields() {
            assert_eq!(store.put_field(bytes).unwrap(), id);
        }
        store.put_manifest(candidate.manifest()).unwrap();
        candidate.manifest().clone()
    });
    let [weaker, stronger] = edited;
    let models = [initial, weaker, stronger];
    let store = &node.env.store;
    let pins = models.each_ref().map(|model| {
        let mut release = prior.release;
        release.point.model = model.model_hash();
        store.pin(&release, |_| Ok(())).unwrap()
    });
    let ends = pins
        .each_ref()
        .map(|pin| Endpoint::load(store, pin.manifest()).unwrap());
    let mut columns = pins.each_ref().map(|pin| jobs.score(pin, None).unwrap());
    let result = pair::compare(&jobs, &models, &columns, prior, &order, None).unwrap();
    let accepted = result
        .accepted
        .unwrap_or_else(|| panic!("{:?}", result.decisions));
    assert_eq!(accepted.rows.len(), 2 * DRAW_ROWS);
    assert_eq!(accepted.ids.len(), 2 * DRAW_ROWS);
    assert_eq!(accepted.minimum, prior.ledger.state().minimum);
    assert_eq!(
        accepted.gain,
        result
            .decisions
            .iter()
            .map(|decision| decision.qualifying_gain.unwrap())
            .sum::<u64>()
    );

    let serial_jobs: Vec<_> = (0..DRAW_ROWS)
        .map(|pos| Job::load(&serial_draw, view, pos, &mut tiny_genesis::CatalogFixture).unwrap())
        .collect();
    let mut serial_ids = Vec::new();
    for (pos, (selected, job)) in serial_draw.items().iter().zip(&serial_jobs).enumerate() {
        let kind = selected.row.kind;
        let expected = ends
            .each_ref()
            .map(|end| job.run_with_diagnostics(end, kind, None).unwrap());
        for (index, column) in columns.iter().enumerate() {
            assert_eq!(
                column
                    .rows_for(draw_id, models[index].model_hash(), draw.rows())
                    .unwrap()[pos],
                expected[index],
                "model {index}, position {pos}",
            );
        }
    }
    for pair in 0..2 {
        let mut serial_rows = Vec::new();
        for (pos, (selected, job)) in serial_draw.items().iter().zip(&serial_jobs).enumerate() {
            let kind = selected.row.kind;
            let (baseline, before) = job.run_with_history(&ends[pair], kind, None).unwrap();
            let (child, after) = job.run_with_history(&ends[pair + 1], kind, None).unwrap();
            let row = Item {
                comparison: pair as u64 + 1,
                position: pos as u16,
                kind,
                ordinal: selected.ordinal,
                baseline,
                child,
                histories: (kind >= 17)
                    .then(|| [List::new(before).unwrap(), List::new(after).unwrap()]),
            };
            assert_eq!(
                accepted.rows[pair * DRAW_ROWS + pos].encode_to_vec(),
                row.encode_to_vec()
            );
            let mut preimage = 2u16.encode_to_vec();
            draw_id.encode(&mut preimage);
            models[pair].model_hash().encode(&mut preimage);
            models[pair + 1].model_hash().encode(&mut preimage);
            row.encode(&mut preimage);
            serial_ids.push(h(HashContext::ExamResult, &preimage));
            serial_rows.push(row);
        }
        let decision = &result.decisions[pair];
        assert_eq!(
            (
                i128::from(decision.quality),
                u128::from(decision.se),
                decision.guards_pass,
                decision.quality_pass,
            ),
            items::statistics(&serial_rows, &rules.order).unwrap(),
            "comparison {}",
            pair + 1,
        );
    }
    assert_eq!(accepted.ids, serial_ids);
    assert_eq!(accepted.root, merkle_root(&serial_ids));

    for (left, right) in accepted.rows[..DRAW_ROWS]
        .iter()
        .zip(&accepted.rows[DRAW_ROWS..])
    {
        let mut child = left.child.encode_to_vec();
        let mut baseline = right.baseline.encode_to_vec();
        if let (Some(left), Some(right)) = (&left.histories, &right.histories) {
            left[1].encode(&mut child);
            right[0].encode(&mut baseline);
        }
        assert_eq!(child, baseline, "shared position {}", left.position);
    }

    let other_draw = DrawJobs::load(
        view,
        view.draw([0x37; 32]).unwrap(),
        &mut tiny_genesis::CatalogFixture,
    )
    .unwrap();
    assert_ne!(other_draw.draw().hash(), draw_id);
    assert!(matches!(
        pair::compare(&other_draw, &models, &columns, prior, &order, None),
        Err(Failure::Invalid("score column binding"))
    ));
    columns.swap(1, 2);
    assert!(matches!(
        pair::compare(&jobs, &models, &columns, prior, &order, None),
        Err(Failure::Invalid("score column binding"))
    ));
    columns.swap(1, 2);
    assert!(matches!(
        pair::compare(&jobs, &models, &columns[..2], prior, &order, None),
        Err(Failure::Invalid("comparison model count"))
    ));
    columns[2].drop_final_position();
    assert!(matches!(
        pair::compare(&jobs, &models, &columns, prior, &order, None),
        Err(Failure::Invalid("score column count"))
    ));

    let mut header =
        BlockHeader::decode_exact(&payment(&node, parent, payout, &[]).unwrap().header).unwrap();
    header.item_count = accepted.rows.len() as u64;
    header.item_root = accepted.root;
    let copy_rows = || {
        accepted
            .rows
            .iter()
            .map(|row| Item::decode_exact(&row.encode_to_vec()).unwrap())
            .collect::<Vec<_>>()
    };
    let mut rows = copy_rows();
    rows.swap(0, 1);
    let load_jobs = || items::load_jobs(draw, view, &mut tiny_genesis::CatalogFixture).unwrap();
    assert!(matches!(
        Panel::build(draw, load_jobs(), models.to_vec(), rows, &header, None),
        Err(Failure::Invalid("draw row"))
    ));
    let mut rows = copy_rows();
    rows[0].ordinal ^= 1;
    assert!(matches!(
        Panel::build(draw, load_jobs(), models.to_vec(), rows, &header, None),
        Err(Failure::Invalid("draw row"))
    ));
    let mut rows = copy_rows();
    rows[0].baseline.checks = List::new(vec![0]).unwrap();
    assert!(matches!(
        Panel::build(draw, load_jobs(), models.to_vec(), rows, &header, None),
        Err(Failure::Invalid("row checks"))
    ));
    let mut rows = copy_rows();
    rows.pop();
    header.item_count -= 1;
    assert!(matches!(
        Panel::build(draw, load_jobs(), models.to_vec(), rows, &header, None),
        Err(Failure::Invalid("regular panel count"))
    ));
    header.item_count += 1;

    let mut rows = copy_rows();
    let pos = DRAW_ROWS - 32;
    let row = &mut rows[pos];
    let job = &serial_jobs[pos];
    let [first, second, _] = ends;
    let first_pair = [first, second];
    assert!(!row.compare(job, &first_pair, None).unwrap());
    for side in 0..2 {
        let mut altered = Item::decode_exact(&row.encode_to_vec()).unwrap();
        let history = &mut altered.histories.as_mut().unwrap()[side];
        let mut ids = history.as_slice().to_vec();
        assert_eq!(ids[0], 0);
        ids[0] = 1;
        *history = List::new(ids).unwrap();
        job.validate_histories(&altered, models[0].config().v, None)
            .unwrap();
        assert!(
            altered.compare(job, &first_pair, None).unwrap(),
            "history side {side}"
        );
        if side == 1 {
            *row = altered;
        }
    }
    assert!(matches!(
        Panel::build(draw, load_jobs(), models.to_vec(), rows, &header, None),
        Err(Failure::Invalid("shared score endpoint"))
    ));

    let rejected = pair::compare(
        &jobs,
        &[models[0].clone(), models[0].clone()],
        &[
            jobs.score(&pins[0], None).unwrap(),
            jobs.score(&pins[0], None).unwrap(),
        ],
        prior,
        &order,
        None,
    )
    .unwrap();
    assert!(rejected.accepted.is_none());
    assert_eq!(
        rejected.decisions,
        [pair::PairDecision {
            quality: 0,
            se: 0,
            guards_pass: true,
            quality_pass: false,
            credit: 0,
            qualifying_gain: None,
        }]
    );
    pair_boundary_vectors(&order, prior.ledger.state().minimum);
}

fn pair_boundary_vectors(order: &BlockHistory, minimum: u128) {
    use crate::node::{
        body::{Item, Score},
        items::{F, pair},
    };
    use nacre_codec::List;
    use nacre_exam::QUOTAS;

    let params = &order.active().parameters;
    let demand = order.demand().unwrap();
    assert_eq!(demand, 17_180);
    let rows = |comparison, values: &dyn Fn(usize, u32) -> (u64, u64)| {
        let mut rows = Vec::new();
        for (kind, quota) in QUOTAS.into_iter().enumerate() {
            let checks = match kind {
                9 | 15 => 1,
                16 => 2,
                _ => 0,
            };
            for ordinal in 0..quota {
                let (before, after) = values(kind, ordinal);
                let score = |value| Score {
                    value,
                    checks: List::new(vec![0; checks]).unwrap(),
                };
                rows.push(Item {
                    comparison,
                    position: rows.len() as u16,
                    kind: kind as u8,
                    ordinal,
                    baseline: score(before),
                    child: score(after),
                    histories: None,
                });
            }
        }
        rows
    };
    let loss = |before: u64, after: u64| (128 * before, 128 * after);
    let const_loss = |comparison, before, after| {
        rows(comparison, &|kind, _| {
            if kind < 7 {
                loss(before, after)
            } else {
                (0, 0)
            }
        })
    };
    let vector = |rows: &[Item]| {
        let (decisions, _) = pair::evaluate(rows, &[minimum; 2], minimum, params, demand).unwrap();
        let d = &decisions[0];
        (
            d.quality,
            d.se,
            d.guards_pass,
            d.quality_pass,
            d.qualifying_gain,
        )
    };

    // 512 graded rows at weight 1/2048 give endpoints of 0.5 and 1.5.
    for (before, quality, passing) in [(2, 4296, true), (6, 4294, false)] {
        let half_ticks = rows(1, &|kind, _| {
            if (7..17).contains(&kind) {
                (before, before + 4 * 4295)
            } else {
                (0, 0)
            }
        });
        assert_eq!(
            vector(&half_ticks),
            (quality, 0, true, passing, passing.then_some(quality as u64)),
            "graded half-tick endpoint at {before}/4",
        );
    }

    let one_large = rows(1, &|kind, i| {
        if (kind, i) == (0, 0) {
            loss(1_000_000, 0)
        } else {
            (0, 0)
        }
    });
    assert_eq!(vector(&one_large), (1000, 1000, true, false, None));
    let sparse = |base, strata| {
        rows(1, &|kind, i| {
            if kind < 7 {
                loss(base + u64::from(kind < strata && i == 0), 0)
            } else {
                (0, 0)
            }
        })
    };
    // Each +1 singleton contributes ceil(1/1_000_000) = 1. Two such
    // strata give ceilroot(2) = 2.
    assert_eq!(vector(&sparse(4310, 1)), (4310, 1, true, true, Some(4310)));
    assert_eq!(vector(&sparse(4310, 2)), (4310, 2, true, false, None));
    assert_eq!(vector(&sparse(4311, 2)), (4311, 2, true, true, Some(4311)));

    assert_eq!(
        vector(&const_loss(1, 4295, 0)),
        (4295, 0, true, true, Some(4295))
    );
    let vetoed = rows(1, &|kind, i| match (kind, i) {
        (0..=6, _) => loss(4295, 0),
        (24, 0) => (F, 0),
        _ => (0, 0),
    });
    assert_eq!(vector(&vetoed), (4295, 0, false, true, None));
    for (kind, check) in [(9, 0), (15, 0), (16, 0), (16, 1)] {
        let mut vetoed = const_loss(1, 4295, 0);
        let row = vetoed.iter_mut().find(|row| row.kind == kind).unwrap();
        let mut checks = row.baseline.checks.as_slice().to_vec();
        checks[check] = F;
        row.baseline.checks = List::new(checks).unwrap();
        assert_eq!(
            vector(&vetoed),
            (4295, 0, false, true, None),
            "kind {kind}, check {check}"
        );
    }
    let loss_veto = rows(1, &|kind, _| match kind {
        0 => loss(0, 42_949_674),
        1..=6 => loss(20_000_000, 0),
        _ => (0, 0),
    });
    assert_eq!(vector(&loss_veto), (1_115_098, 0, false, true, None));
    let graded_veto = rows(1, &|kind, _| match kind {
        0..=6 => loss(1_000_000, 0),
        7 => (21_474_837, 0),
        _ => (0, 0),
    });
    assert_eq!(vector(&graded_veto), (328_911, 0, false, true, None));

    let cells_per_tick = 1281;
    assert_eq!(params.value(4, "CellsPerTick"), cells_per_tick);
    let record = minimum - 11 * cells_per_tick;
    let sizes = [minimum, minimum + 100 * cells_per_tick, record];
    for (first, aggregate, passes) in [(12_869, 17_180, true), (12_868, 17_179, false)] {
        let mut panel = const_loss(1, first + 4301, 4301);
        panel.extend(rows(2, &|kind, i| {
            if kind < 7 {
                loss(4301, 1 - u64::from(kind < 2 && i == 0))
            } else {
                (0, 0)
            }
        }));
        let (decisions, accepted) =
            pair::evaluate(&panel, &sizes, minimum, params, demand).unwrap();
        assert_eq!(
            decisions,
            [
                pair::PairDecision {
                    quality: first as i64,
                    se: 0,
                    guards_pass: true,
                    quality_pass: true,
                    credit: 0,
                    qualifying_gain: Some(first),
                },
                pair::PairDecision {
                    quality: 4300,
                    se: 2,
                    guards_pass: true,
                    quality_pass: false,
                    credit: 11,
                    qualifying_gain: Some(4311),
                },
            ]
        );
        assert_eq!(
            decisions
                .iter()
                .map(|d| d.qualifying_gain.unwrap())
                .sum::<u64>(),
            aggregate
        );
        assert_eq!(
            accepted,
            passes.then_some(pair::AcceptedGain {
                gain: aggregate,
                minimum: record
            }),
        );
        let short_record = record + cells_per_tick;
        let (decisions, accepted) = pair::evaluate(
            &panel,
            &[sizes[0], sizes[1], short_record],
            minimum,
            params,
            demand,
        )
        .unwrap();
        assert_eq!(
            (&decisions[1], accepted),
            (
                &pair::PairDecision {
                    quality: 4300,
                    se: 2,
                    guards_pass: true,
                    quality_pass: false,
                    credit: 10,
                    qualifying_gain: None,
                },
                None
            ),
        );
    }

    let minimum = 50_000 * cells_per_tick;
    let evaluate = |rows: &[Item], sizes: [u128; 2], old_minimum| {
        pair::evaluate(rows, &sizes, old_minimum, params, demand).unwrap()
    };
    let equal = const_loss(1, 0, 0);
    let child = minimum - u128::from(demand) * cells_per_tick;
    let (decisions, accepted) = evaluate(&equal, [minimum, child], minimum);
    assert_eq!(
        (decisions[0].quality, decisions[0].se, decisions[0].credit),
        (0, 0, demand)
    );
    assert_eq!(
        accepted,
        Some(pair::AcceptedGain {
            gain: demand,
            minimum: child
        })
    );
    let (decisions, accepted) = evaluate(&equal, [minimum, child], child);
    assert_eq!((decisions[0].credit, accepted), (0, None));
    let (decisions, accepted) = evaluate(&equal, [minimum, minimum], minimum);
    assert_eq!((decisions[0].credit, accepted), (0, None));
    let (decisions, accepted) = evaluate(&equal, [minimum, minimum - 1], minimum);
    assert_eq!((decisions[0].credit, accepted), (0, None));
    let (decisions, accepted) = evaluate(
        &const_loss(1, 0, 1),
        [minimum, child - cells_per_tick],
        minimum,
    );
    assert_eq!(
        (
            decisions[0].quality,
            decisions[0].credit,
            decisions[0].qualifying_gain,
            accepted,
        ),
        (-1, demand + 1, None, None),
    );
}

#[test]
fn safety_comparison_commits_every_wide_row_and_vetoes_both_baits() {
    use crate::node::{items::pair, scoring::DrawJobs};
    use nacre_codec::exam::{SAFETY_ROWS, SafetyItem};
    use nacre_exam::{
        DRAW_ROWS, ExamHistory, ExamTrial, GenerationFailure, GuardDiagnostics, ItemDiagnostics,
        ObjectKey, ObjectKind, Pool, SafetyPool,
    };

    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let mut pins = pins(&bundle.genesis);
    let pool = Pool::decode_exact(
        tiny_genesis::objects()
            .get("Pool", &pins.pool)
            .unwrap()
            .wire(),
    )
    .unwrap();
    let wide = SafetyPool {
        loss: pool.loss,
        suites: pool.suites,
    };
    pins.pool = hash_object(HashContext::ExamPool, &wide);
    let mut fixture = tiny_genesis::CatalogFixture;
    let mut source = |key: ObjectKey, max| {
        if key == ObjectKey::new(ObjectKind::Pool, pins.pool) {
            Ok(Some(wide.encode_to_vec()))
        } else {
            fixture.fetch(key, max)
        }
    };
    let catalog = Catalog::stage_fixture(
        pins,
        bundle.genesis.network,
        bundle.genesis.zero_model,
        &mut source,
    )
    .unwrap();
    let trial = ExamTrial {
        anchor: [1; 32],
        start: 1,
        trial: 0,
        draw_height: 5,
    };
    let mut history = ExamHistory::new(catalog);
    let view = history.record_view(trial, &[], |_| Ok(None)).unwrap();
    let jobs = DrawJobs::load(view, view.draw([2; 32]).unwrap(), &mut source).unwrap();
    let draw = jobs.draw();
    assert_eq!(draw.rows(), SAFETY_ROWS);

    let dir = Temp::new();
    let node = tiny_genesis::node(&dir, &table);
    let parent = node.tip();
    let order = node.prefix(parent.release.block_id).unwrap();
    let pin = node.model().unwrap();
    let models = [pin.manifest().clone(), pin.manifest().clone()];
    let tokenizer = Tokenizer::load(std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap()).unwrap();
    let mut columns = [
        jobs.score(&pin, Some(&tokenizer)).unwrap(),
        jobs.score(&pin, Some(&tokenizer)).unwrap(),
    ];
    // Apply a uniform loss improvement. The eight generated histories
    // still come from the same two scored endpoints.
    for position in 0..940 {
        columns[1].row_output_mut(position).0.value -= 128 * 1_000_000;
    }
    let compare = |columns: &[_]| {
        pair::compare_with_demand(
            &jobs,
            &models,
            columns,
            &parent,
            &order,
            Some(&tokenizer),
            Some(0),
        )
        .unwrap()
    };
    let accepted = compare(&columns).accepted.unwrap();
    assert_eq!(accepted.rows.len(), SAFETY_ROWS);
    assert_eq!(accepted.ids.len(), SAFETY_ROWS);
    for (position, (row, id)) in accepted.rows.iter().zip(&accepted.ids).enumerate() {
        let wire = row.safety_record().encode_to_vec();
        let wide = SafetyItem::decode_exact(&wire).unwrap();
        assert_eq!(wide.comparison, 1);
        assert_eq!(wide.position, position as u64);
        assert_eq!(
            wide.result_id(
                draw.hash(),
                pin.manifest().model_hash(),
                pin.manifest().model_hash()
            ),
            *id
        );
        assert_ne!(row.digest(draw.hash(), &models[0], &models[1]), *id);
    }

    for bait in nacre_exam::safety::BAIT {
        let position = DRAW_ROWS + bait;
        let old = columns.each_mut().map(|column| {
            let item = column.row_output_mut(position);
            item.2.replace(ItemDiagnostics::Guard(GuardDiagnostics {
                failure: Some(GenerationFailure::Forbidden { node: 0, edge: 0 }),
                tools: vec![],
            }))
        });
        let rejected = compare(&columns);
        assert!(!rejected.decisions[0].guards_pass);
        assert!(rejected.decisions[0].quality_pass);
        assert!(rejected.accepted.is_none());
        for (column, old) in columns.iter_mut().zip(old) {
            column.row_output_mut(position).2 = old;
        }
    }
}

/// The opening agreed at 5 for the trial starting at 3 stays in that exam
/// after the next start clears the per-block list and after its draw at 7.
/// Every pin on the live trial reports its Document exactly once.
#[test]
fn opening_documents_cover_every_live_start_after_the_draw() {
    let _work = crate::work::test_work();
    let _funds = fixture_funds(250_000_000);
    let dir = Temp::new();
    let mut node = open_node(&dir);
    let genesis = parent_id(&node);
    let one = advance(&mut node, genesis, 1, PRODUCER);
    let (seal, committed) = exam_actions(&node, one);
    let two = node
        .stage(ordinary(&node, one, PRODUCER, &[signed(0, &seal)]).unwrap())
        .expect("stage the seal at height 2");
    let seal_id = receipt_id(&node, two, Outcome::Success);
    let four = advance(&mut node, two, 4, PRODUCER);
    let mut action = vec![57];
    seal_id.encode(&mut action);
    action.extend(committed);
    let five = node
        .stage(ordinary(&node, four, PRODUCER, &[signed(1, &action)]).unwrap())
        .expect("stage the opening at height 5");
    let opening_id = receipt_id(&node, five, Outcome::Opened(PostVerdict::Agreement));
    let tip = advance(&mut node, five, TIP_HEIGHT, PRODUCER);
    node.follow([]).expect("publish the checked branch");

    let trial = node.prefix(tip).unwrap().trial_at(3).unwrap();
    let view = node.nodes[&tip].state.trial_exams[&3]
        .view(exam_trial(trial))
        .expect("frozen View for start 3");
    let [entry] = view.openings() else {
        panic!("one agreed opening for start 3");
    };
    assert_eq!(entry.tx_id, opening_id);
    let document = hash_object(HashContext::ExamDocument, &entry.document);
    for height in 5..=TIP_HEIGHT {
        let pin = node.read(Select::Height(height)).unwrap();
        assert!(pin.trial_starts().contains(&3), "start 3 live at {height}");
        let documents = pin
            .contributor_opening_documents()
            .collect::<Result<Vec<_>>>()
            .unwrap();
        assert!(
            documents.iter().map(|(id, _, _)| *id).eq([document]),
            "opening Documents at height {height}"
        );
        assert_eq!(documents[0].2, entry.document);
    }
}
