use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
};

use nacre_codec::{Encode, Hash, HashContext, Network, VarU64, h};
use nacre_order::BlockHeader;
use nacre_rules::{Genesis, ParameterTable};
use serde_json::{Value, json};

pub(super) fn write(path: &Path, bytes: &[u8]) {
    let temporary = path.with_extension("tmp");
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    // A Windows file inherits its private parent's owner-only access.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&temporary).unwrap();
    file.write_all(bytes).unwrap();
    fs::rename(&temporary, path).unwrap();
}

pub(super) fn genesis(data: &Path) -> Genesis {
    let table = ParameterTable::private_tiny();
    let genesis = Genesis {
        network: Network::Devnet,
        time_ms: 0,
        zero_model: [1; 32],
        initial_state: [2; 32],
        rules: [3; 32],
        parameters: table.hash(),
        reward_table: [4; 32],
        pool: [5; 32],
        guards: [6; 32],
        tokenizer: [7; 32],
    };
    write(&data.join("genesis.nbe"), &genesis.encode_to_vec());
    write(&data.join("parameters.nbe"), &table.encode_to_vec());
    genesis
}

pub(super) fn header(genesis: &Genesis, parent: Hash, height: u64) -> BlockHeader {
    let empty = h(HashContext::MerkleEmpty, &[]);
    BlockHeader {
        network: genesis.network.id(),
        fork: 0,
        genesis: genesis.hash(),
        height,
        parent,
        time_ms: height * 1000,
        work: u64::MAX,
        producer: [8; 32],
        rules: genesis.rules,
        parameters: genesis.parameters,
        pool: genesis.pool,
        guards: genesis.guards,
        model: genesis.zero_model,
        state: genesis.initial_state,
        tx_count: 0,
        tx_root: empty,
        witness_root: empty,
        receipt_root: empty,
        item_count: 0,
        item_root: empty,
        gain: 0,
        last_target: 0,
        improvements: 0,
        body_id: [9; 32],
        package_bytes: 7,
        part_root: [10; 32],
        bond: 0,
        score_auth: None,
        nonce: 0,
    }
}

pub(super) fn page(parent: Hash, headers: &[BlockHeader]) -> Vec<u8> {
    let mut raw = 6_u16.encode_to_vec();
    parent.encode(&mut raw);
    VarU64(headers.len() as u64).encode(&mut raw);
    for header in headers {
        header.encode(&mut raw);
    }
    raw
}

pub(super) fn policy(genesis: &Genesis, height: u64, id: Hash) -> Value {
    let hex = |id| blake3::Hash::from_bytes(id).to_hex().to_string();
    json!({
        "version": 1,
        "source": "local-operator",
        "genesis": hex(genesis.hash()),
        "at": {
            "network": genesis.network.id(),
            "fork": 0,
            "height": height.to_string(),
            "block_id": hex(id)
        }
    })
}
