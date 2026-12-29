//! Package bounds of a founding child that may list a coverage page: the
//! header and body preflight allow one more live PayloadBudget, and the
//! decoded coverage option then fixes the exact total and the supplement's
//! own stream limit (16 Coverage and availability).

use super::founding_network::{FoundingNode, founding_table, mine, open};
use super::*;
use crate::BlockVersion;
use crate::node::policy1::transition::DecodePath;
use nacre_codec::VarU64;
use nacre_rules::capacity::WireLimits;

/// The producer's keyless template for an empty ordinary child of the
/// head, its work key and the live limits of that child.
fn template(node: &FoundingNode) -> (BlockInput, Hash, WireLimits) {
    let head = node.read(Select::Head).unwrap();
    let height = head.at().height + 1;
    let time = head.order.median_at(0).unwrap() + 600_000 * height;
    let template = node
        .prepare_transaction_block(head.snapshot(), [0x73; 32], time, [], std::iter::empty())
        .unwrap();
    let live = head.order.ordinary_wire_limits().unwrap();
    (template.input, template.work_key, live)
}

/// `input` committing to `body` and claiming `package_bytes`, mined again.
fn claim(input: &BlockInput, body: &[u8], package_bytes: u64, key: &Hash) -> BlockInput {
    let envelope = HeaderEnvelope::decode_framed(&input.header).unwrap();
    let mut header = envelope.fields().clone();
    header.body_id = h(HashContext::BlockBody, body);
    header.package_bytes = package_bytes;
    let claimed = BlockInput {
        header: HeaderEnvelope::new(envelope.version(), header).encode_to_vec(),
        body: body.to_vec(),
        payloads: BTreeMap::new(),
    };
    mine(claimed, key)
}

/// Read `input` through the sync assembler from its header and body owner
/// copies alone, against the head's checked state.
fn assemble(node: &FoundingNode, input: &BlockInput) -> Result<BlockInput> {
    let envelope = HeaderEnvelope::decode_framed(&input.header).unwrap();
    let (id, body) = (envelope.id(), envelope.fields().body_id);
    let head = node.read(Select::Head).unwrap();
    let state = &node.nodes[&head.at().block_id].state;
    let bounds = replay::ReplayBounds::new(head.order, state, false).unwrap();
    package::read(
        id,
        &state.rules,
        &bounds.starts,
        bounds.body(false),
        |object| match object.key() {
            (HashContext::BlockHeader, key) if key == id => Ok(input.header.as_slice()),
            (HashContext::BlockBody, key) if key == body => Ok(input.body.as_slice()),
            _ => Err(std::io::ErrorKind::NotFound.into()),
        },
    )
}

/// BlockBody 8 of an ordinary block with no edit that lists `page`.
fn page_body(page: &coverage::Page) -> Vec<u8> {
    let mut out = crate::wire::founding::VERSION.encode_to_vec();
    VarU64(0).encode(&mut out); // registrations
    VarU64(0).encode(&mut out); // transactions
    out.extend([0, 0, 0]); // transition, improvement, repair
    VarU64(0).encode(&mut out); // items
    out.push(1); // coverage
    page.encode(&mut out);
    out
}

/// At an ordinary founding height an edit and a page can each fill one
/// live PayloadBudget. The header preflight admits the extended package
/// and refuses one byte more; the body preflight extends BlockBytes the
/// same way. A body whose option then lists no page is held to the exact
/// unextended package by replay and by the sync assembler alike.
#[test]
fn founding_preflight_allows_the_live_page_allowance() {
    let _work = crate::work::test_work();
    let table = founding_table();
    let dir = Temp::new();
    let mut node = open(&dir, &table);
    let (input, key, live) = template(&node);
    let envelope = HeaderEnvelope::decode_framed(&input.header).unwrap();
    assert_eq!(envelope.version(), BlockVersion::Founding);
    let header_bytes = envelope.fields().encoded_len() as u128;
    let claimed = |bytes: u128| {
        let mut header = envelope.fields().clone();
        header.package_bytes = u64::try_from(bytes).unwrap();
        HeaderEnvelope::new(BlockVersion::Founding, header)
    };

    // Header preflight: body and edit payloads, then one page supplement.
    let unextended = live.body + live.payload;
    let extended = unextended + live.payload;
    {
        let head = node.read(Select::Head).unwrap();
        for (bytes, admitted) in [
            (unextended, true),
            (unextended + 1, true),
            (extended, true),
            (extended + 1, false),
        ] {
            let result = head.order.check_ordinary_template(
                claimed(bytes).fields(),
                BlockVersion::Founding,
                None,
            );
            assert_eq!(result.is_ok(), admitted, "{bytes}: {result:?}");
        }

        // Body preflight on the selected grammar: BlockBytes plus one live
        // PayloadBudget, before the option is decoded.
        let parent = head.at().block_id;
        let rules = &node.nodes[&parent].state.rules;
        let path = DecodePath::select::<Fixture>(
            &envelope,
            head.order.active(),
            rules,
            None,
            envelope.fields().fork,
        )
        .unwrap();
        let block = live.block - header_bytes;
        for (bytes, admitted) in [
            (block, true),
            (block + 1, true),
            (block + live.payload, true),
            (block + live.payload + 1, false),
        ] {
            let result = path.check_body_bounds(&input.body, &claimed(bytes), live);
            assert_eq!(result.is_ok(), admitted, "{bytes}: {result:?}");
        }
    }

    // The empty body lists no page: the claim that passed both preflights
    // is refused at the exact package length once the option is read.
    let oversized = claim(&input, &input.body, u64::try_from(extended).unwrap(), &key);
    assert!(matches!(
        assemble(&node, &oversized),
        Err(Failure::Invalid("package length"))
    ));
    let staged = node.stage(oversized);
    assert!(
        matches!(staged, Err(Failure::Invalid("package length"))),
        "{staged:?}"
    );
    // The exact template still stages.
    let exact = mine(input, &key);
    let id = HeaderEnvelope::decode_framed(&exact.header).unwrap().id();
    assert_eq!(node.stage(exact).unwrap(), id);
}

/// A listed page whose declared supplement exceeds one live PayloadBudget
/// is invalid as soon as its option is decoded, before any supplement copy
/// is requested, even though its package fits the extended preflight.
#[test]
fn founding_page_supplement_is_bounded_when_its_option_is_decoded() {
    let _work = crate::work::test_work();
    let table = founding_table();
    let dir = Temp::new();
    let mut node = open(&dir, &table);
    let (input, key, live) = template(&node);
    let page = |chunk_bytes: u128| coverage::Page {
        model: [0x51; 32],
        from: 0,
        manifest_bytes: 1,
        chunk_count: 1,
        chunk_bytes: u64::try_from(chunk_bytes).unwrap(),
    };
    for (chunk_bytes, refused) in [(live.payload - 1, false), (live.payload, true)] {
        let page = page(chunk_bytes);
        let body = page_body(&page);
        let package = body.len() as u64 + page.supplement_bytes().unwrap();
        let listed = claim(&input, &body, package, &key);
        let assembled = assemble(&node, &listed).map(|_| ());
        let staged = node.stage(listed);
        if refused {
            assert!(
                matches!(assembled, Err(Failure::Invalid("page supplement budget"))),
                "{assembled:?}"
            );
            assert!(
                matches!(staged, Err(Failure::Invalid("page supplement budget"))),
                "{staged:?}"
            );
        } else {
            // Within budget the block waits for its supplement copies.
            assert!(matches!(assembled, Err(Failure::Pending)), "{assembled:?}");
            assert!(matches!(staged, Err(Failure::Pending)), "{staged:?}");
        }
    }
}
