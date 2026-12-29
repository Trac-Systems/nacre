//! Signed grant transactions in a disposable test network chain.

use std::{fs, path::Path};

use nacre_codec::{Encode, Hash, HashContext, h};
use nacre_crypto::{HybridSecretKey, Net, SigningPurpose};
use nacre_exam::CatalogSource;
use nacre_ledger::{AuthRule, Proof, SigningContext};
use nacre_model::Profile;
use nacre_order::node::{At, Coordinator, Select};

use nacre_rules::{Genesis, GenesisBundle, GenesisDocuments, ParameterTable, PoolCommitments};

// Leave enough matured pay for the setup deposit, fee reserve and fees
// across all 42 transactions.
const FIRST: u64 = 240;
pub(super) const LIMIT: u128 = 2_000_000;

pub(super) struct Grants {
    pub(super) payout: Hash,
    pub(super) ids: Vec<Hash>,
    pub(super) tip: At,
    pub(super) common: Hash,
}

/// Keep the transport fixture small while still checking every block and
/// settling the grants from matured block pay.
pub(super) fn short_definition(data: &Path) -> (GenesisBundle, ParameterTable) {
    short_definition_with(data, &[])
}

pub(super) fn short_definition_with(
    data: &Path,
    overrides: &[(u8, &str, u128)],
) -> (GenesisBundle, ParameterTable) {
    use nacre_codec::Decode;

    let genesis = Genesis::decode_exact(&fs::read(data.join("genesis.nbe")).unwrap()).unwrap();
    let table = ParameterTable::private_tiny()
        .with_values(&[(6, "InitialWork", 1), (7, "Maturity", 25)])
        .unwrap()
        .with_values(overrides)
        .unwrap();
    let read = |id| {
        let hex = blake3::Hash::from_bytes(id).to_hex().to_string();
        fs::read(data.join("objects").join(hex)).unwrap()
    };
    let pool = PoolCommitments::from_raw(&read(genesis.pool), &read(genesis.guards)).unwrap();
    let bundle = GenesisBundle::build(
        genesis.network,
        genesis.time_ms,
        Profile::NacreTiny,
        &GenesisDocuments::pinned().unwrap(),
        &table,
        pool,
    )
    .unwrap();
    fs::write(data.join("genesis.nbe"), bundle.genesis.encode_to_vec()).unwrap();
    fs::write(data.join("parameters.nbe"), table.encode_to_vec()).unwrap();
    (bundle, table)
}

pub(super) fn seed<S: CatalogSource + Clone, D: Clone>(node: &mut Coordinator<S, D>) -> Grants {
    seed_at(node, FIRST, 18)
}

pub(super) fn seed_at<S: CatalogSource + Clone, D: Clone>(
    node: &mut Coordinator<S, D>,
    first: u64,
    earlier_closed: u64,
) -> Grants {
    let owner = HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap();
    let rule = AuthRule::Single(Box::new(owner.public_key().unwrap()));
    let payout = h(HashContext::Account, &rule.encode_to_vec());
    let origin = node.read(Select::Head).unwrap().at();
    let net = Net::new(origin.network, origin.fork).unwrap();
    let mut parent = origin.block_id;
    for _ in 1..first {
        parent = node.stage_fixture_payment(parent, payout).unwrap();
    }
    let miner = HybridSecretKey::from_seeds(&[3; 32], &[4; 32]).unwrap();
    let mut create = vec![42];
    create.extend(miner.public_key().unwrap().to_nbe());
    LIMIT.encode(&mut create);
    let tx = |height: u64, nonce: u64, action: &[u8]| {
        let mut core = vec![1, 0];
        net.network_id().encode(&mut core);
        net.fork_id().encode(&mut core);
        payout.encode(&mut core);
        0u16.encode(&mut core);
        nonce.encode(&mut core);
        core.push(0); // Master.
        (nonce == 0).then_some(&rule).encode(&mut core);
        1u128.encode(&mut core);
        0u128.encode(&mut core);
        500_000u64.encode(&mut core);
        height.encode(&mut core);
        core.extend([0, 1]); // No payer, one action.
        core.extend_from_slice(action);
        core.push(0); // No memo.
        let purpose = SigningPurpose::Tx;
        let context =
            SigningContext::from_core(net, purpose, purpose.signer_role(), &core).unwrap();
        let id = h(HashContext::Tx, &core);
        let mut wire = vec![1, 0];
        wire.extend(core);
        Proof::new(vec![owner.sign(context.message()).unwrap()])
            .unwrap()
            .encode(&mut wire);
        wire.push(0);
        (wire, id)
    };
    let close = |height, nonce, id: Hash| {
        let mut action = vec![43];
        id.encode(&mut action);
        tx(height, nonce, &action).0
    };
    let mut ids = Vec::new();
    for height in first..first + earlier_closed {
        let nonce = 2 * (height - first);
        let (open, id) = tx(height, nonce, &create);
        ids.push(id);
        parent = stage(node, parent, payout, &[open, close(height, nonce + 1, id)]);
    }
    let h = first + earlier_closed;
    let nonce = 2 * earlier_closed;
    let (a, a_id) = tx(h, nonce, &create);
    parent = stage(node, parent, payout, &[a]);
    let common = node.stage_fixture_payment(parent, payout).unwrap();
    let (b, b_id) = tx(h + 2, nonce + 2, &create);
    parent = stage(
        node,
        common,
        payout,
        &[
            close(h + 2, nonce + 1, a_id),
            b,
            close(h + 2, nonce + 3, b_id),
        ],
    );
    let (c, c_id) = tx(h + 3, nonce + 4, &create);
    let tip_id = stage(node, parent, payout, &[c]);
    node.follow([]).unwrap();
    let tip = node.read(Select::Head).unwrap().at();
    assert_eq!(tip.block_id, tip_id);
    ids.extend([a_id, b_id, c_id]);
    let pin = node.read(Select::Head).unwrap();
    let page = pin.mining_exposure(payout, 100, None).unwrap();
    assert_eq!(
        page.items.iter().map(|grant| grant.id).collect::<Vec<_>>(),
        ids,
        "all grant transactions settle from matured BlockPay",
    );
    assert_eq!(
        pin.mining_summary(payout, None).unwrap().grant.current,
        Some(c_id)
    );
    Grants {
        payout,
        ids,
        tip,
        common,
    }
}

pub(super) fn replace<S: CatalogSource + Clone, D: Clone>(
    node: &mut Coordinator<S, D>,
    grants: &Grants,
) -> At {
    let mut parent = node
        .stage_fixture_payment(grants.common, [0x73; 32])
        .unwrap();
    for _ in 0..2 {
        parent = node.stage_fixture_payment(parent, grants.payout).unwrap();
    }
    let change = node.follow([]).unwrap();
    assert_eq!(change.common_height, FIRST + 19);
    let at = node.read(Select::Head).unwrap().at();
    assert_eq!(at.block_id, parent);
    at
}

fn stage<S: CatalogSource + Clone, D: Clone>(
    node: &mut Coordinator<S, D>,
    parent: Hash,
    payout: Hash,
    transactions: &[Vec<u8>],
) -> Hash {
    let block = node.fixture_payment(parent, payout, transactions).unwrap();
    node.stage(block).unwrap()
}
