use super::*;
use nacre_codec::{Encode, merkle_empty};
use nacre_order::{BlockHeader, founding};
use nacre_p2p::{Net, StagingQuota};
use std::{os::unix::fs::DirBuilderExt, time::Duration};

struct NoWire;

impl Wire for NoWire {
    fn generation(&self) -> u64 {
        1
    }

    fn locate(&mut self, _: Peer, _: &Locate) -> Result<SidecarMessage, Error> {
        panic!("restart must use the saved recipe")
    }

    fn fetch(&mut self, _: Peer, _: Get) -> Result<SidecarMessage, Error> {
        panic!("restart must use the saved copies")
    }

    fn invalid_copy(&mut self, _: Peer) {
        panic!("no copy came from the wire")
    }
}

struct TestDir(PathBuf);

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A BlockHeader 8 for the only child of `genesis` committing to `body`
/// and the whole `package` stream.
fn founding_child(genesis: Hash, net: Net, body: &[u8], package: &[&[u8]]) -> BlockHeader {
    let empty = merkle_empty();
    let package_bytes = package.iter().map(|piece| piece.len() as u64).sum();
    BlockHeader {
        network: net.network,
        fork: net.fork,
        genesis,
        height: 1,
        parent: genesis,
        time_ms: 1,
        work: 1,
        producer: [2; 32],
        rules: [3; 32],
        parameters: [4; 32],
        pool: [5; 32],
        guards: [6; 32],
        model: [7; 32],
        state: [8; 32],
        tx_count: 0,
        tx_root: empty,
        witness_root: empty,
        receipt_root: empty,
        item_count: 0,
        item_root: empty,
        gain: 0,
        last_target: 1,
        improvements: 0,
        body_id: h(HashContext::BlockBody, body),
        package_bytes,
        part_root: founding::part_root(package, package_bytes).unwrap().1,
        bond: 0,
        score_auth: None,
        nonce: 0,
    }
}

/// Persist `prepared` for the only child of genesis beside the owner
/// copies a peer served, reopen the retry store and restore the input from
/// those saved copies alone. No transfer is possible.
fn restore_after_restart(
    genesis: Hash,
    net: Net,
    child: Anchor,
    prepared: Prepared,
    copies: &[(Object, &[u8])],
) -> Result<BlockInput, Error> {
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).unwrap();
    let root = TestDir(
        std::env::temp_dir().join(format!("nacre-retry-{:032x}", u128::from_le_bytes(nonce))),
    );
    fs::DirBuilder::new().mode(0o700).create(&root.0).unwrap();
    let staging = root.0.join("staging");
    fs::DirBuilder::new().mode(0o700).create(&staging).unwrap();
    let hello = nacre_p2p::message::founding::hello(net, genesis, vec![5, 6, 16, 17]).unwrap();
    let parent = Anchor {
        height: 0,
        id: genesis,
    };
    let limits = Limits {
        record_bytes: 4096,
        waiters: 8,
        distinct_objects: 8,
        cached_objects: 8,
        cached_bytes: 4096,
    };
    let mut retry = Retry::open(&root.0, hello.clone(), limits).unwrap();
    let job = issue(&mut retry.store, &mut retry.requests).unwrap();
    for (object, bytes) in copies {
        retry
            .store
            .replace(&object.name(), |file| Ok(file.write_all(bytes)?))
            .unwrap();
    }
    let mut queue = Queue::default();
    queue.candidates.insert(
        job,
        Candidate {
            common: parent,
            checked: vec![],
            pending: VecDeque::from([child]),
            more: false,
            waiter: None,
            prepared: Some(prepared),
            retained: copies.iter().map(|(object, _)| *object).collect(),
        },
    );
    retry.save(queue).unwrap();
    drop(retry);

    let mut retry = Retry::open(&root.0, hello.clone(), limits).unwrap();
    let peer = Peer::new(&hello, &hello.encode_to_vec(), [9; 32], 1).unwrap();
    let copies = Copies {
        quota: Arc::new(StagingQuota::new(staging.clone(), 4096).unwrap()),
        directory: &staging,
        owner_length: &|_, _| None,
    };
    let no_fetch = || FetchBudget {
        parts: 0,
        requested_bytes: 0,
        pending_bytes: 0,
        owner_bytes: 0,
    };
    let mut attempt = Attempt {
        peer,
        wire: &mut NoWire,
        copies: &copies,
        budget: &mut Budget {
            anchors: 0,
            blocks: 0,
            read_bytes: 4096,
            retained_bytes: 4096,
            scratch_bytes: 4096,
            fetch: no_fetch(),
        },
        ancestry: &mut no_fetch(),
        deadline: Instant::now() + Duration::from_secs(30),
        verification_left: &mut 4096,
        trusted_range: &mut |_, _, _| Ok(None),
        owner_length: &|_, _, _, _| None,
    };
    let recipe = retry.queue.candidates[&job].prepared.clone().unwrap();
    retry.restore(job, parent, child, recipe, &mut attempt)
}

const NET: Net = Net {
    network: 4,
    fork: 0,
};

#[test]
fn founding_retry_restores_exact_header_and_body_after_restart() {
    let genesis = [1; 32];
    let body = founding::EMPTY_BODY;
    let header = founding_child(genesis, NET, &body, &[&body]);
    let child = Anchor {
        height: 1,
        id: header.founding_id(),
    };
    let input = BlockInput {
        header: header.founding_bytes(),
        body: body.to_vec(),
        payloads: BTreeMap::new(),
    };
    let prepared = Prepared::from_input(&input).unwrap();
    assert_eq!(prepared.header.object.id, child.id);
    assert_eq!(prepared.body.object.id, header.body_id);
    assert!(prepared.page.is_none());
    let copies = [
        (prepared.header.object, input.header.as_slice()),
        (prepared.body.object, input.body.as_slice()),
    ];
    let restored = restore_after_restart(genesis, NET, child, prepared, &copies).unwrap();
    assert_eq!(restored.header, input.header);
    assert_eq!(restored.body, input.body);
    assert!(restored.payloads.is_empty());
}

/// A prepared coverage page block restores its supplement from the target
/// Manifest and Chunk owner copies a peer served under kinds 17 and 16,
/// concatenated under the page model, and no edit payload under that ID.
#[test]
fn founding_retry_restores_a_page_supplement_after_restart() {
    use nacre_codec::VarU64;
    use nacre_store::Chunk;

    let genesis = [1; 32];
    let manifest = b"target manifest".to_vec();
    let chunks =
        [2f32, 3.0].map(|value| Chunk::new(value.to_bits().to_le_bytes().repeat(16)).unwrap());
    let records = chunks.each_ref().map(|chunk| chunk.encode().unwrap());
    let mut supplement = manifest.clone();
    for record in &records {
        supplement.extend_from_slice(record);
    }
    let page = founding::Page {
        model: h(HashContext::Manifest, &manifest),
        from: 0,
        manifest_bytes: manifest.len() as u64,
        chunk_count: records.len() as u64,
        chunk_bytes: (supplement.len() - manifest.len()) as u64,
    };
    // BlockBody 8 of an ordinary block with no edit that lists the page.
    let mut body = founding::VERSION.encode_to_vec();
    VarU64(0).encode(&mut body); // registrations
    VarU64(0).encode(&mut body); // transactions
    body.extend([0, 0, 0]); // transition, improvement, repair
    VarU64(0).encode(&mut body); // items
    body.push(1);
    page.encode(&mut body);
    let header = founding_child(genesis, NET, &body, &[&body, &supplement]);
    let child = Anchor {
        height: 1,
        id: header.founding_id(),
    };
    let input = BlockInput {
        header: header.founding_bytes(),
        body: body.clone(),
        payloads: BTreeMap::from([(page.model, supplement.clone())]),
    };

    let prepared = Prepared::from_input(&input).unwrap();
    assert!(prepared.payloads.is_empty());
    let recipe = prepared.page.clone().unwrap();
    assert_eq!(recipe.model, page.model);
    let manifest_copy = Object {
        kind: 17,
        id: page.model,
    };
    let chunk_copies = chunks.each_ref().map(|chunk| Object {
        kind: 16,
        id: chunk.digest(),
    });
    assert_eq!(
        recipe
            .copies
            .iter()
            .map(|copy| (copy.object, copy.length))
            .collect::<Vec<_>>(),
        [(manifest_copy, manifest.len() as u64)]
            .into_iter()
            .chain(
                chunk_copies
                    .iter()
                    .zip(&records)
                    .map(|(&object, record)| (object, record.len() as u64))
            )
            .collect::<Vec<_>>()
    );

    // The peer's owner copies: header, body, Manifest and Chunk records.
    let mut copies = vec![
        (prepared.header.object, input.header.as_slice()),
        (prepared.body.object, input.body.as_slice()),
        (manifest_copy, manifest.as_slice()),
    ];
    copies.extend(
        chunk_copies
            .iter()
            .copied()
            .zip(records.iter().map(Vec::as_slice)),
    );
    let restored = restore_after_restart(genesis, NET, child, prepared.clone(), &copies).unwrap();
    assert_eq!(restored.header, input.header);
    assert_eq!(restored.body, input.body);
    assert_eq!(restored.payloads, input.payloads);

    // A recipe that names a supplement owner under another kind restores
    // nothing.
    let mut swapped = prepared;
    let page_copies = &mut swapped.page.as_mut().unwrap().copies;
    page_copies[0].object.kind = 20;
    assert!(matches!(
        restore_after_restart(genesis, NET, child, swapped, &copies),
        Err(Error::Incomplete)
    ));
}
