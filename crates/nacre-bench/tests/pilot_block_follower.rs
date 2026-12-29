use nacre_bench::{
    Result,
    block::follower::{REPLAY_TARGET, TRANSFER_TARGET, before_deadline, within_target},
};
use std::time::Duration;

#[cfg(not(unix))]
#[test]
fn pilot_block_follower_unavailable_cannot_pass_durability() {
    use nacre_bench::block::follower::Error;

    let error = pilot_block_follower_durable().expect_err("no block was measured or reopened");
    assert!(matches!(
        error.downcast_ref::<Error>(),
        Some(Error::Unavailable(_))
    ));
}

#[test]
fn pilot_block_follower_deadline_boundaries() {
    let tick = Duration::from_nanos(1);
    for limit in [TRANSFER_TARGET, REPLAY_TARGET] {
        assert!(before_deadline(limit - tick, limit));
        assert!(!before_deadline(limit, limit));
        assert!(!before_deadline(limit + tick, limit));
        assert!(within_target(limit - tick, limit));
        assert!(within_target(limit, limit));
        assert!(!within_target(limit + tick, limit));
    }
}

#[test]
#[cfg_attr(
    not(unix),
    ignore = "durability gate unavailable: Unix local transfer qualification required"
)]
fn pilot_block_follower_durable() -> Result<()> {
    #[cfg(unix)]
    return unix::run();
    #[cfg(not(unix))]
    Err(nacre_bench::block::follower::Error::Unavailable("durable local transfer gate").into())
}

#[cfg(not(unix))]
#[test]
fn pilot_block_follower_transfer_unavailable() {
    use nacre_bench::block::follower::{CopyAllowance, Error, transfer};
    use std::path::Path;

    let (sample, read) = transfer(
        Path::new("unused"),
        Path::new("unused"),
        &[],
        CopyAllowance::default(),
        TRANSFER_TARGET,
    );
    assert!(matches!(sample.result, Err(Error::Unavailable(_))));
    assert_eq!(read, 0);
}

#[cfg(unix)]
#[path = "support/mod.rs"]
mod support;

#[cfg(unix)]
#[path = "../../nacre/src/sync.rs"]
#[allow(
    dead_code,
    reason = "The reference wire uses the checked archive and copy adapter"
)]
mod sync;

#[cfg(unix)]
mod unix {
    use super::*;
    use nacre_bench::block::{
        Pin,
        follower::{
            self, Backend, Base, Batch, CopyAllowance, CopyPin, Error, Operation, Package,
            PackageAllowance, Phase, Replay, ReplaySample,
        },
    };
    use nacre_codec::{Decode, Encode, Hash, HashContext, h, merkle_root};
    use nacre_exam::{CatalogSource, DrawReceipt, ObjectKey, ObjectKind};
    use nacre_model::Profile;
    use nacre_order::{
        BlockHeader,
        node::{At, BlockInput, Check, Coordinator, Failure, Publication, Select},
    };
    use nacre_p2p::{
        Control, Data, Get, Hello, Locate, Part, Route, SidecarMessage, StagingQuota,
        transfer::PART_BYTES,
    };
    use nacre_rules::{
        DEFINITION_PATHS, Genesis, GenesisBundle, GenesisDocuments, ParameterTable, PoolCommitments,
    };
    use serde_json::{Value, json};
    use std::{
        collections::BTreeMap,
        fs, io,
        os::unix::fs::DirBuilderExt,
        path::{Path, PathBuf},
        process::Command,
        sync::Arc,
    };

    type EmptyCatalog = fn(ObjectKey, usize) -> nacre_exam::Result<Option<Vec<u8>>>;

    const TEST: &str = "pilot_block_follower_durable";
    const WORKER: &str = "NACRE_B60C_WORKER_ROOT";
    const KINDS: [ObjectKind; 7] = [
        ObjectKind::Pool,
        ObjectKind::Suites,
        ObjectKind::Shard,
        ObjectKind::Document,
        ObjectKind::Problem,
        ObjectKind::Source,
        ObjectKind::Blob,
    ];

    fn spec() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec")
    }

    fn trace(name: &str) -> Result<Value> {
        read_json(&spec().join("traces").join(name))
    }

    fn read_json(path: &Path) -> Result<Value> {
        Ok(serde_json::from_slice(&fs::read(path)?)?)
    }

    fn write_json(path: &Path, value: &Value) -> Result<()> {
        Ok(fs::write(path, serde_json::to_vec(value)?)?)
    }

    fn bytes(raw: &str) -> Vec<u8> {
        assert!(raw.len().is_multiple_of(2));
        (0..raw.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).unwrap())
            .collect()
    }

    fn id(value: &Value) -> Hash {
        bytes(value.as_str().unwrap()).try_into().unwrap()
    }

    fn wire(trace: &Value, kind: &str, hash: Option<Hash>) -> Vec<u8> {
        let mut objects = trace["objects"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|o| o["type"] == kind && hash.is_none_or(|key| id(&o["id"]) == key));
        let object = objects
            .next()
            .unwrap_or_else(|| panic!("missing {kind} {hash:?}"));
        assert!(objects.next().is_none());
        bytes(object["nbe"].as_str().unwrap())
    }

    fn base() -> Result<Base<impl CatalogSource>> {
        let trace = trace("00-genesis.json")?;
        let genesis = Genesis::decode_exact(&wire(&trace, "Genesis", None))?;
        let parameters = ParameterTable::decode_exact(&wire(&trace, "ParameterTable", None))?;
        let spec = spec();
        let docs = DEFINITION_PATHS.map(|name| fs::read(spec.join(name)).unwrap());
        let definition = fs::read(spec.join("README.md"))?;
        let documents =
            GenesisDocuments::from_raw(&definition, docs.each_ref().map(Vec::as_slice))?;
        documents.verify_source_revision(nacre_rules::SOURCE_REVISION)?;
        let pool = PoolCommitments::from_raw(
            &wire(&trace, "Pool", Some(genesis.pool)),
            &wire(&trace, "Suites", Some(genesis.guards)),
        )?;
        let bundle = GenesisBundle::build(
            genesis.network,
            genesis.time_ms,
            Profile::NacreTiny,
            &documents,
            &parameters,
            pool,
        )?;
        assert_eq!(bundle.genesis, genesis);
        let catalog: BTreeMap<_, _> = trace["objects"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|o| {
                let kind = KINDS.iter().find(|k| o["type"] == k.name())?;
                Some((
                    ObjectKey::new(*kind, id(&o["id"])),
                    bytes(o["nbe"].as_str().unwrap()),
                ))
            })
            .collect();
        let tokenizer = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
            .ok_or("set NACRE_TEXT_TOKENIZER_DIR to the tokenizer artifact directory")?
            .into();
        Ok(Base {
            bundle,
            parameters,
            tokenizer,
            splits: vec![],
            catalog: move |key, max| match catalog.get(&key) {
                Some(raw) if raw.len() <= max => Ok(Some(raw.clone())),
                Some(_) => Err(nacre_exam::Error::WrongCopy(key)),
                None => Ok(None),
            },
        })
    }

    fn install(root: &Path, context: HashContext, raw: &[u8]) -> Result<CopyPin> {
        let id = h(context, raw);
        let path = follower::copy_path(root, context, id);
        match fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
        {
            Ok(mut file) => std::io::Write::write_all(&mut file, raw)?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                assert_eq!(fs::read(path)?, raw)
            }
            Err(error) => return Err(error.into()),
        }
        Ok(CopyPin {
            context,
            pin: Pin {
                id,
                bytes: raw.len() as u64,
            },
        })
    }

    fn fixture_block(root: &Path, trace: &Value, child: Hash) -> Result<Value> {
        let raw = wire(trace, "BlockHeader", Some(child));
        let header = BlockHeader::decode_exact(&raw)?;
        let mut pins = vec![
            install(root, HashContext::BlockHeader, &raw)?,
            install(
                root,
                HashContext::BlockBody,
                &wire(trace, "BlockBody", Some(header.body_id)),
            )?,
        ];
        assert_eq!(header.id(), child);
        // Both landing fixtures and their negative variants use this same detached object.
        if header.item_count != 0 {
            let payloads =
                trace["blocks"].as_array().unwrap().last().unwrap()["inputs"]["payloads"]
                    .as_array()
                    .unwrap();
            assert_eq!(payloads.len(), 1);
            let payload = id(&payloads[0]);
            pins.push(install(
                root,
                HashContext::EditPayload,
                &wire(trace, "EditPayload", Some(payload)),
            )?);
        }
        Ok(json!({
            "parent": header.parent, "child": child, "height": header.height,
            "network": header.network, "fork": header.fork, "state": header.state, "model": header.model,
            "package_bytes": header.package_bytes,
            "pins": pins.into_iter().map(|p| json!([p.context.as_str(), p.pin.id, p.pin.bytes])).collect::<Vec<_>>(),
        }))
    }

    fn wrong_item_order(
        root: &Path,
        trace: &Value,
        block: &Value,
        draw: &DrawReceipt,
        position: usize,
    ) -> Result<Value> {
        let mut pins = pins(block);
        let mut header = BlockHeader::decode_exact(&read_copy(root, pins.next().unwrap())?)?;
        let mut body = read_copy(root, pins.next().unwrap())?;
        let payload = pins.next().unwrap();
        let row = &draw.rows.as_slice()[position];
        let mut prefix = 1u64.encode_to_vec();
        u16::try_from(position)?.encode(&mut prefix);
        row.kind.encode(&mut prefix);
        if position == 0 {
            let correct = trace["blocks"][17]["negative"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["reason"] == "item-correct")
                .unwrap();
            let proof = wire(trace, "ItemDispute", Some(id(&correct["proof"])));
            let row = &proof[size_of::<u16>() + size_of::<Hash>()..];
            assert!(row.starts_with(&prefix));
            // The first row prefix also occurs in the body envelope. Include
            // its ordinal and baseline score from the pinned proof.
            prefix = row[..prefix.len() + size_of::<u32>() + size_of::<u64>()].to_vec();
        }
        let mut matches = body
            .windows(prefix.len())
            .enumerate()
            .filter(|(_, bytes)| *bytes == prefix);
        let (offset, _) = matches.next().ok_or("item prefix absent")?;
        assert!(matches.next().is_none(), "item prefix is ambiguous");
        body[offset + size_of::<u64>()..][..size_of::<u16>()]
            .copy_from_slice(&u16::try_from(draw.rows.as_slice().len())?.to_le_bytes());
        let body_pin = install(root, HashContext::BlockBody, &body)?;
        header.body_id = body_pin.pin.id;
        let package = [body, read_copy(root, payload)?].concat();
        assert_eq!(header.package_bytes, package.len() as u64);
        header.part_root = merkle_root(&[package]);
        let header_pin = install(root, HashContext::BlockHeader, &header.encode_to_vec())?;
        let mut invalid = block.clone();
        invalid["child"] = json!(header_pin.pin.id);
        invalid["pins"][0][1] = json!(header_pin.pin.id);
        invalid["pins"][1][1] = json!(body_pin.pin.id);
        Ok(invalid)
    }

    fn fixture(root: &Path) -> Result<Value> {
        let source = root.join("publisher");
        fs::create_dir(&source)?;
        let main = trace("01.json")?;
        let retry = trace("01-retry.json")?;
        let branch = |trace: &Value| -> Result<Vec<Value>> {
            trace["blocks"]
                .as_array()
                .unwrap()
                .iter()
                .map(|b| fixture_block(&source, trace, id(&b["block"])))
                .collect()
        };
        let continuation = trace("02.json")?;
        // The measured replay starts from a tie between the two height-18
        // siblings; see `tie`.
        assert_eq!(
            main["blocks"][17]["chainwork"],
            retry["blocks"][17]["chainwork"]
        );
        let first = branch(&main)?;
        let second = branch(&continuation)?;
        let retry = branch(&retry)?;
        assert_eq!((first.len(), second.len(), retry.len()), (18, 18, 36));
        assert_eq!(&first[..17], &retry[..17]);
        assert_eq!(second[0]["parent"], first[17]["child"]);
        let negative = |case| -> Result<Value> {
            let entry = main["blocks"][17]["negative"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["case"] == case)
                .unwrap();
            fixture_block(&source, &main, id(&entry["block"]))
        };
        let draw = DrawReceipt::decode_exact(&wire(
            &main,
            "Draw",
            Some(id(&main["blocks"][17]["improvement"]["draw"])),
        ))?;
        let fixture = json!({
            "main": first, "second": second, "retry": retry,
            "invalid": negative("invalid upper step")?,
            "item": negative("item dispute")?,
            "first-item": wrong_item_order(&source, &main, &first[17], &draw, 0)?,
            "last-item": wrong_item_order(&source, &main, &first[17], &draw, draw.rows.as_slice().len() - 1)?,
            "draw_edges": [draw.rows.as_slice().first().unwrap().kind, draw.rows.as_slice().last().unwrap().kind],
        });
        write_json(&root.join("fixture.json"), &fixture)?;
        Ok(fixture)
    }

    fn hash(value: &Value) -> Hash {
        serde_json::from_value(value.clone()).unwrap()
    }

    struct Tie<'a> {
        /// The height-18 sibling selected when both are staged together.
        winner: &'a Value,
        /// The 36-block branch through the other sibling.
        longer: Vec<&'a Value>,
    }

    /// The two height-18 siblings have equal work and the least tip ID wins
    /// (15 §2, row 19). A re-pin can change which sibling that is. The other
    /// sibling continues to height 36 on the retry branch or on the main
    /// branch with its continuation, so either order replaces exactly the
    /// winner.
    fn tie(data: &Value) -> Tie<'_> {
        let main = data["main"].as_array().unwrap();
        let retry = data["retry"].as_array().unwrap();
        if hash(&main[17]["child"]) < hash(&retry[17]["child"]) {
            Tie {
                winner: &main[17],
                longer: retry.iter().collect(),
            }
        } else {
            Tie {
                winner: &retry[17],
                longer: main
                    .iter()
                    .chain(data["second"].as_array().unwrap())
                    .collect(),
            }
        }
    }

    /// The fixture block staged by a package.
    fn block_of<'a>(data: &'a Value, package: &Package) -> &'a Value {
        ["main", "second", "retry"]
            .into_iter()
            .flat_map(|branch| data[branch].as_array().unwrap())
            .find(|block| hash(&block["child"]) == package.child)
            .unwrap()
    }

    fn pins(block: &Value) -> impl Iterator<Item = CopyPin> {
        block["pins"].as_array().unwrap().iter().map(|p| CopyPin {
            context: p[0].as_str().unwrap().parse().unwrap(),
            pin: Pin {
                id: hash(&p[1]),
                bytes: p[2].as_u64().unwrap(),
            },
        })
    }

    fn package(block: &Value) -> Package {
        Package {
            parent: hash(&block["parent"]),
            child: hash(&block["child"]),
        }
    }

    fn at(block: &Value) -> At {
        At {
            network: block["network"].as_u64().unwrap().try_into().unwrap(),
            fork: block["fork"].as_u64().unwrap().try_into().unwrap(),
            height: block["height"].as_u64().unwrap(),
            block_id: hash(&block["child"]),
        }
    }

    fn allowance<'a>(blocks: impl IntoIterator<Item = &'a Value>) -> PackageAllowance {
        let mut allowance = PackageAllowance {
            read_bytes: 0,
            retained_bytes: 0,
            scratch_bytes: 0,
        };
        for block in blocks {
            let retained: u64 = pins(block).map(|p| p.pin.bytes).sum();
            allowance.read_bytes += retained + pins(block).count() as u64;
            allowance.retained_bytes = allowance.retained_bytes.max(retained);
            allowance.scratch_bytes = allowance
                .scratch_bytes
                .max(block["package_bytes"].as_u64().unwrap().min(1 << 20));
        }
        allowance
    }

    fn batch<'a>(packages: &'a [Package], head: &Value, undo: bool) -> Batch<'a> {
        Batch {
            packages,
            selected: at(head),
            undo,
        }
    }

    fn read_copy(root: &Path, pin: CopyPin) -> Result<Vec<u8>> {
        let read = fs::read(follower::copy_path(root, pin.context, pin.pin.id))?;
        assert_eq!(read.len() as u64, pin.pin.bytes);
        Ok(read)
    }

    fn assert_published<S: CatalogSource>(node: &Coordinator<S>, block: &Value) -> Result<()> {
        assert_eq!(node.read(Select::Head)?.at(), at(block));
        assert_eq!(node.tip().ledger.state().hash(), hash(&block["state"]));
        assert_eq!(node.model()?.manifest().model_hash(), hash(&block["model"]));
        Ok(())
    }

    fn clean(root: &Path, data: &Value, role: &str) -> Result<()> {
        let full = role == "clean-full";
        let Base {
            bundle,
            parameters,
            tokenizer,
            catalog,
            splits,
        } = base()?;
        let token = Arc::new(nacre_text::Tokenizer::load(tokenizer)?);
        let mut node = Coordinator::open(
            &root.join(role),
            &bundle,
            &parameters,
            token,
            catalog,
            splits,
            Check::All,
        )?;
        let main = data["main"].as_array().unwrap();
        let retry = data["retry"].as_array().unwrap();
        let source = root.join("publisher");
        if role == "clean-small" {
            write_json(
                &root.join("genesis-answer.json"),
                &follower::receipt(&node)?,
            )?;
        }
        let append = |node: &mut Coordinator<_>, block: &Value| -> Result<()> {
            let mut pins = pins(block);
            let header = read_copy(&source, pins.next().unwrap())?;
            let body = read_copy(&source, pins.next().unwrap())?;
            let payloads = pins
                .map(|p| Ok((p.pin.id, read_copy(&source, p)?)))
                .collect::<Result<_>>()?;
            assert_eq!(
                node.stage(BlockInput {
                    header,
                    body,
                    payloads
                })?,
                at(block).block_id
            );
            Ok(())
        };
        if role == "clean-longer" {
            // The expected receipt of the measured replay, from one
            // publication without a replacement.
            let longer = tie(data).longer;
            for block in &longer {
                append(&mut node, block)?;
            }
            let change = node.follow([])?;
            assert!(change.detach.is_empty());
            assert_eq!(change.attach.len(), 36);
            let last = longer.last().unwrap();
            assert_published(&node, last)?;
            let receipt = follower::receipt(&node)?;
            if hash(&last["child"]) == hash(&retry[35]["child"]) {
                assert_eq!(receipt, read_json(&root.join("full-answer.json"))?);
            }
            return write_json(&root.join("longer-answer.json"), &receipt);
        }
        for block in &main[..if full { 18 } else { 2 }] {
            append(&mut node, block)?;
            node.follow([])?;
            assert_published(&node, block)?;
        }
        if !full {
            let replacement = root.join("retry-source");
            fs::create_dir(&replacement)?;
            let head = node.read(Select::Head)?;
            let retained = head.inputs()?;
            let body = install(&replacement, HashContext::BlockBody, &retained.body)?;
            assert_eq!(body.pin, pins(&main[1]).nth(1).unwrap().pin);
            return write_json(&root.join("small-answer.json"), &follower::receipt(&node)?);
        }
        let report = node.budget_status(None)?;
        assert_eq!(report.checks.unwrap().checked_rows, Some(1544));
        assert_eq!(report.endpoint_work.len(), 2);
        let mut work = u128::MAX;
        let main_read = node.read(Select::Head)?;
        let comparison = main_read.comparison(0, &mut work)?;
        let items = comparison.entries();
        assert_eq!(items.len(), 1544);
        assert_eq!(json!([items[0].0, items[1543].0]), data["draw_edges"]);
        assert!(matches!(
            main_read.comparison(1, &mut work),
            Err(Failure::NotFound)
        ));
        let retained = main_read.inputs()?;
        let mut main_pins = pins(&main[17]);
        assert_eq!(
            retained.header,
            read_copy(&source, main_pins.next().unwrap())?
        );
        assert_eq!(
            retained.body,
            read_copy(&source, main_pins.next().unwrap())?
        );
        for block in &retry[17..] {
            append(&mut node, block)?;
        }
        let change = node.follow([])?;
        assert_eq!(change.detach, [at(&main[17]).block_id]);
        assert_eq!(change.attach.len(), 19);
        assert_published(&node, &retry[35])?;
        let report = node.budget_status(None)?;
        assert_eq!(report.checks.unwrap().checked_rows, Some(1544));
        assert_eq!(report.endpoint_work.len(), 2);
        assert_eq!(node.checkpoint().0, 12);
        write_json(&root.join("full-answer.json"), &follower::receipt(&node)?)
    }

    struct ReferenceWire<'a> {
        source: &'a Path,
        route: Route,
        peer: Hash,
        branch: Vec<Hash>,
        objects: BTreeMap<(u8, Hash), CopyPin>,
    }

    impl sync::Wire for ReferenceWire<'_> {
        fn generation(&self) -> u64 {
            1
        }

        fn locate(
            &mut self,
            _: sync::Peer,
            query: &Locate,
        ) -> std::result::Result<SidecarMessage, sync::Error> {
            let page = query.reply(self.route, |height| {
                self.branch.get(usize::try_from(height).ok()?).copied()
            })?;
            Ok(SidecarMessage::ReceiveControl {
                route: self.route,
                peer: self.peer,
                packet: Control::Page(page),
            })
        }

        fn fetch(
            &mut self,
            _: sync::Peer,
            get: Get,
        ) -> std::result::Result<SidecarMessage, sync::Error> {
            let object = self
                .objects
                .get(&(get.kind, get.id))
                .ok_or(sync::Error::Missing)?;
            let raw = fs::read(follower::copy_path(self.source, object.context, get.id))?;
            let start = usize::try_from(get.offset).map_err(|_| sync::Error::Reply)?;
            let end = start
                .checked_add(get.length as usize)
                .ok_or(sync::Error::Reply)?;
            let bytes = raw
                .get(start..end.min(raw.len()))
                .ok_or(sync::Error::Reply)?;
            Ok(SidecarMessage::FetchResult {
                route: self.route,
                peer: self.peer,
                data: Data {
                    get,
                    total: raw.len() as u64,
                    content: Some(Part::new(bytes.to_vec())?),
                },
            })
        }

        fn invalid_copy(&mut self, _: sync::Peer) {
            panic!("reference wire supplied an invalid owner copy")
        }
    }

    fn reference_wire(root: &Path, data: &Value) -> Result<()> {
        use nacre_host::publish::StorageAllowance;

        let Base {
            bundle,
            parameters,
            tokenizer,
            catalog,
            splits,
        } = base()?;
        let tokenizer = Arc::new(nacre_text::Tokenizer::load(tokenizer)?);
        let blocks = data["retry"].as_array().unwrap();
        let source = root.join("publisher");
        let archive = root.join("reference-wire");
        let staging = root.join("reference-wire-staging");
        fs::DirBuilder::new().mode(0o700).create(&staging)?;
        let route = Route {
            net: nacre_p2p::Net {
                network: at(&blocks[0]).network,
                fork: at(&blocks[0]).fork,
            },
            genesis: bundle.genesis.hash(),
        };
        let peer_key = [22; 32];
        let hello = Hello {
            protocol: nacre_p2p::DataProtocol::Origin,
            route,
            split: None,
            kinds: nacre_codec::List::new(vec![5, 6, 20])?,
        };
        let peer = sync::Peer::new(&hello, &hello.encode_to_vec(), peer_key, 1)?;
        let objects = blocks
            .iter()
            .flat_map(pins)
            .map(|p| {
                let kind = match p.context {
                    HashContext::BlockHeader => 5,
                    HashContext::BlockBody => 6,
                    HashContext::EditPayload => 20,
                    _ => unreachable!("fixture package context"),
                };
                ((kind, p.pin.id), p)
            })
            .collect();
        let mut wire = ReferenceWire {
            source: &source,
            route,
            peer: peer_key,
            branch: std::iter::once(route.genesis)
                .chain(blocks.iter().map(|b| at(b).block_id))
                .collect(),
            objects,
        };
        let available = allowance(blocks);
        let owner_length = blocks
            .iter()
            .flat_map(pins)
            .map(|p| (p.pin.id, p.pin.bytes))
            .collect::<BTreeMap<_, _>>();
        let quota = Arc::new(StagingQuota::new(
            staging.clone(),
            available.retained_bytes,
        )?);
        let copies = sync::Copies {
            quota: quota.clone(),
            directory: &staging,
            owner_length: &|_, id| owner_length.get(&id).copied(),
        };
        let mut budget = sync::Budget {
            anchors: blocks.len(),
            blocks: blocks.len() as u64,
            read_bytes: available.read_bytes,
            retained_bytes: available.retained_bytes,
            scratch_bytes: available.scratch_bytes,
            fetch: sync::FetchBudget {
                parts: blocks
                    .iter()
                    .flat_map(pins)
                    .map(|p| p.pin.bytes.div_ceil(PART_BYTES as u64))
                    .sum(),
                requested_bytes: available.read_bytes,
                pending_bytes: available.retained_bytes,
                owner_bytes: available.retained_bytes,
            },
        };
        let mut owner = sync::Archive::open(
            &archive,
            &bundle,
            &parameters,
            tokenizer.clone(),
            catalog,
            splits.clone(),
            StorageAllowance::UNLIMITED,
            StorageAllowance::UNLIMITED,
        )?;
        let mut branch = owner.branch(peer)?;
        let mut requests = 0;
        while owner.stage_page(
            &mut branch,
            &mut requests,
            1,
            &mut wire,
            &copies,
            &mut budget,
        )? {}
        assert_eq!(quota.reserved(), 0);
        assert_eq!(budget.blocks, 0);
        owner.follow(&[&branch], [])?;
        assert_published(owner.owner(), blocks.last().unwrap())?;
        drop(owner);
        let reopened = sync::Archive::open(
            &archive,
            &bundle,
            &parameters,
            tokenizer,
            (|_, _| Ok(None)) as EmptyCatalog,
            splits,
            StorageAllowance::UNLIMITED,
            StorageAllowance::UNLIMITED,
        )?;
        let receipt = follower::receipt(reopened.owner())?;
        assert_eq!(receipt, read_json(&root.join("full-answer.json"))?);
        write_json(&root.join("reference-wire-answer.json"), &receipt)?;
        println!(
            "reference wire pid={} reopened {} checked blocks",
            std::process::id(),
            blocks.len()
        );
        Ok(())
    }

    fn observe(role: &str, result: &ReplaySample) -> Result<()> {
        let sample = &result.sample;
        assert_eq!(result.cold_pass(), matches!(role, "measure" | "small"));
        let phases: Vec<_> = sample
            .intervals
            .iter()
            .map(|i| (i.phase, i.calls, i.elapsed))
            .collect();
        let outcome = match (&sample.result, role) {
            (Ok(output), "measure" | "small" | "recover" | "reopen" | "unpublished") => {
                assert!(sample.intervals.iter().any(|i| i.phase == Phase::Verify));
                assert!(sample.intervals.iter().any(|i| i.phase == Phase::Reopen));
                if role == "measure" {
                    assert_eq!(result.staged, 37);
                    assert_eq!(output.operation, Operation::Cold);
                    let change = output.switches.last().unwrap();
                    assert_eq!(change.common_height, 17);
                    assert_eq!(change.detach.len(), 1);
                    assert_eq!(change.attach.len(), 19);
                    for required in [
                        Phase::Load,
                        Phase::Assemble,
                        Phase::CheckAndStage,
                        Phase::Publish,
                        Phase::UndoAndPublish,
                    ] {
                        assert!(
                            sample
                                .intervals
                                .iter()
                                .any(|i| i.phase == required && !i.elapsed.is_zero())
                        );
                    }
                }
                if role == "recover" {
                    assert_eq!(output.operation, Operation::Resume);
                    assert_eq!(output.switches[0].attach.len(), 2);
                    assert_eq!(result.staged, 1);
                }
                "verified"
            }
            (Err(Error::Missing(_)), "oldest") => {
                assert_eq!(result.staged, 1);
                "missing oldest input"
            }
            (Err(Error::OwnerPending(Failure::Pending)), "wrong-copy") => {
                assert_eq!(result.staged, 1);
                "wrong last byte"
            }
            (Err(Error::Io(_)), "runtime") => {
                assert_eq!(result.staged, 1);
                "runtime I/O error"
            }
            (
                Err(Error::Invalid(Failure::Invalid("item order or check count"))),
                "first-item" | "last-item",
            ) => {
                assert_eq!(result.staged, 17);
                assert_eq!(
                    sample
                        .intervals
                        .iter()
                        .find(|i| i.phase == Phase::Assemble)
                        .unwrap()
                        .calls,
                    18
                );
                "authenticated item order invalidity"
            }
            (Err(Error::Invalid(_)), "invalid" | "item") => {
                assert_eq!(result.staged, 17);
                "authenticated invalidity"
            }
            (Err(Error::Receipt("state")), "changed-answer") => {
                assert_eq!(result.staged, 2);
                assert!(sample.intervals.iter().any(|i| i.phase == Phase::Verify));
                "receipt mismatch after publication"
            }
            (Err(Error::Interrupted), "interrupt") => {
                assert_eq!(result.staged, 1);
                "interrupted before head publication"
            }
            (Err(Error::StaleDestination), "stale") => "stale destination",
            (Err(Error::WarmProcess), "warm" | "warm-owner") => "warm process",
            (
                Err(Error::Deadline {
                    phase: Phase::Load,
                    reached: Some(error),
                }),
                "deadline",
            ) => {
                assert!(matches!(error.as_ref(), Error::Runtime(_)));
                "deadline during load"
            }
            (Err(Error::Unavailable(_)), "device") => "device wait unavailable",
            (Err(Error::Plan("empty replay batch")), "omitted") => "omitted replay interval",
            (Err(Error::OwnerResource(name)), role) if role == *name => "package budget refused",
            (other, _) => {
                return Err(format!(
                    "{role} at {:?}: {other:?}; phases {phases:?}",
                    sample.elapsed
                )
                .into());
            }
        };
        let total: Duration = sample
            .intervals
            .iter()
            .map(|interval| interval.elapsed)
            .sum();
        assert!(total <= sample.elapsed);
        println!(
            "{role} pid={} {outcome} elapsed={:?} package_read={} staged={} {phases:?} {:?}",
            std::process::id(),
            sample.elapsed,
            result.package_read_bytes,
            result.staged,
            sample.result.as_ref().err(),
        );
        Ok(())
    }

    fn replay_worker(root: &Path, data: &Value, job: &Value) -> Result<()> {
        let role = job["role"].as_str().unwrap();
        let main = data["main"].as_array().unwrap();
        let retry = data["retry"].as_array().unwrap();
        let rows: Vec<_> = main.iter().map(package).collect();
        // Both siblings are staged while their parent is the head: a child of
        // an earlier head is a stale cursor once a sibling is published.
        let Tie { winner, longer } = tie(data);
        let siblings = [rows[17], package(&retry[17])];
        let attached: Vec<_> = longer[18..].iter().copied().map(package).collect();
        let full = [
            batch(&rows[..17], &main[16], false),
            batch(&siblings, winner, false),
            batch(&attached, longer[35], true),
        ];
        let small = [batch(&rows[..2], &main[1], false)];
        let start = [batch(&rows[..1], &main[0], false)];
        let tail = [batch(&rows[1..2], &main[1], false)];
        let negative = matches!(role, "invalid" | "item" | "first-item" | "last-item")
            .then(|| package(&data[role]));
        let rejected = [
            batch(&rows[..17], &main[16], false),
            Batch {
                packages: negative.as_slice(),
                selected: negative.map_or(at(&main[16]), |_| at(&data[role])),
                undo: false,
            },
        ];
        let (batches, operation, answer) = match role {
            "measure" => (&full[..], Operation::Cold, "longer"),
            "invalid" | "item" | "first-item" | "last-item" => {
                (&rejected[..], Operation::Cold, "full")
            }
            "interrupt" => (&start[..], Operation::InterruptBeforePublish, "small"),
            "recover" => (&tail[..], Operation::Resume, "small"),
            "reopen" => (&[][..], Operation::Reopen, job["answer"].as_str().unwrap()),
            "unpublished" => (&[][..], Operation::Reopen, "genesis"),
            "omitted" => (&[][..], Operation::Cold, "small"),
            _ => (&small[..], Operation::Cold, "small"),
        };
        let mut expected = read_json(&root.join(format!("{answer}-answer.json")))?;
        if role == "changed-answer" {
            expected["state"] = Value::Null;
        }
        let mut limits = match role {
            "measure" => allowance(
                full.iter()
                    .flat_map(|batch| batch.packages)
                    .map(|package| block_of(data, package)),
            ),
            "invalid" | "item" | "first-item" | "last-item" => {
                allowance(main[..17].iter().chain([&data[role]]))
            }
            "recover" => allowance([&main[1]]),
            "interrupt" => allowance([&main[0]]),
            _ => allowance(&main[..2]),
        };
        for (key, value) in [
            ("read", &mut limits.read_bytes),
            ("retained", &mut limits.retained_bytes),
            ("scratch", &mut limits.scratch_bytes),
        ] {
            if let Some(extra) = job[key].as_i64() {
                *value = value.checked_add_signed(extra).unwrap();
            }
        }
        let archive = root.join(job["archive"].as_str().unwrap());
        let copies = root.join(job["copies"].as_str().unwrap());
        let mut request = Replay {
            archive: &archive,
            copies: &copies,
            batches,
            allowance: limits,
            expected: &expected,
            operation,
            backend: if role == "device" {
                Backend::Device
            } else {
                Backend::Cpu
            },
            timeout: if role == "deadline" {
                Duration::from_secs(1)
            } else {
                REPLAY_TARGET
            },
        };
        if matches!(role, "cut-before-head" | "cut-after-head") {
            let cut = if role == "cut-before-head" {
                Publication::InputsSynced
            } else {
                Publication::HeadSynced
            };
            let run = follower::replay_with_publication_observer(request, base, |phase| {
                if phase == cut {
                    // The distinct exit code proves the worker reached the cut.
                    std::process::exit(83);
                }
            });
            return Err(format!("missed publication cut {cut:?}: {run:?}").into());
        }
        if role == "warm-owner" {
            let Base {
                bundle,
                parameters,
                tokenizer,
                catalog,
                splits,
            } = base()?;
            let owner = Coordinator::open(
                &root.join("direct-owner"),
                &bundle,
                &parameters,
                Arc::new(nacre_text::Tokenizer::load(tokenizer)?),
                catalog,
                splits,
                Check::All,
            )?;
            assert_eq!(owner.read(Select::Head)?.at().height, 0);
            drop(owner);
            let run = follower::replay(request, || -> Result<Base<EmptyCatalog>> {
                panic!("loaded model after direct node use")
            });
            assert!(!archive.exists());
            return observe(role, &run);
        }
        if role == "warm" {
            request.operation = Operation::Reopen;
            request.batches = &[];
            follower::replay(request, base).sample.result?;
            let unused = root.join("warm-new-store");
            let run = follower::replay(
                Replay {
                    archive: &unused,
                    copies: &copies,
                    batches: &small,
                    allowance: limits,
                    expected: &expected,
                    operation,
                    backend: Backend::Cpu,
                    timeout: REPLAY_TARGET,
                },
                || -> Result<Base<EmptyCatalog>> { panic!("loaded warm model") },
            );
            assert!(!unused.exists());
            return observe(role, &run);
        }
        let mut result = if role == "deadline" {
            follower::replay(request, || -> Result<Base<EmptyCatalog>> {
                std::thread::sleep(Duration::from_millis(1050));
                Err("runtime failure during load".into())
            })
        } else {
            follower::replay(request, base)
        };
        if matches!(role, "measure" | "small" | "recover") {
            assert_eq!(
                result.package_read_bytes,
                allowance(
                    batches
                        .iter()
                        .flat_map(|batch| batch.packages)
                        .map(|package| block_of(data, package))
                )
                .read_bytes
            );
        }
        observe(role, &result)?;
        if role == "measure" {
            let switches = &result.sample.result.as_ref().unwrap().switches;
            assert_eq!(switches[1].attach, [hash(&winner["child"])]);
            assert_eq!(switches[2].detach, switches[1].attach);
            assert_eq!(
                switches[2].attach,
                longer[17..]
                    .iter()
                    .map(|block| hash(&block["child"]))
                    .collect::<Vec<_>>()
            );
            // Each interval and every checked package must contribute to a pass.
            for index in 0..result.sample.intervals.len() {
                let interval = result.sample.intervals.remove(index);
                assert!(!result.cold_pass(), "omitted {:?}", interval.phase);
                result.sample.intervals.insert(index, interval);
            }
            let publish = result
                .sample
                .intervals
                .iter()
                .position(|i| i.phase == Phase::Publish)
                .unwrap();
            let original = result.sample.intervals[publish];
            result.sample.intervals[publish].elapsed = Duration::ZERO;
            assert!(!result.cold_pass(), "zero publication duration");
            result.sample.intervals[publish].elapsed = result.sample.elapsed;
            assert!(!result.cold_pass(), "phase durations exceed total duration");
            result.sample.intervals[publish] = original;
            result.sample.intervals.push(original);
            assert!(!result.cold_pass(), "duplicate publication duration");
            result.sample.intervals.pop();
            assert!(result.cold_pass());
            let replayed = result.sample.result.as_mut().unwrap();
            let attached: Vec<_> = replayed
                .switches
                .iter_mut()
                .map(|switch| std::mem::take(&mut switch.attach))
                .collect();
            assert!(!result.cold_pass(), "no published block");
            let replayed = result.sample.result.as_mut().unwrap();
            for (switch, attach) in replayed.switches.iter_mut().zip(attached) {
                switch.attach = attach;
            }
            let interval = result
                .sample
                .intervals
                .iter_mut()
                .find(|i| i.phase == Phase::Assemble)
                .unwrap();
            interval.calls -= 1;
            assert!(!result.cold_pass(), "omitted one package read");
        }
        Ok(())
    }

    fn worker(root: &Path) -> Result<()> {
        let data = read_json(&root.join("fixture.json"))?;
        let job = read_json(&root.join("job.json"))?;
        match job["role"].as_str().unwrap() {
            role @ ("clean-full" | "clean-small" | "clean-longer") => clean(root, &data, role),
            "reference-wire" => reference_wire(root, &data),
            "restore-oldest" => {
                let body = pins(&data["main"][1]).nth(1).unwrap();
                let retry_copy = root.join("retry-copy");
                let started = std::time::Instant::now();
                let (attempt, read) = follower::transfer(
                    &root.join("retry-source"),
                    &retry_copy,
                    &[body],
                    CopyAllowance::demand([body.pin.bytes])?,
                    TRANSFER_TARGET,
                );
                attempt.result?;
                assert_eq!(read, body.pin.bytes);
                let copies = root.join("copies");
                fs::rename(
                    follower::copy_path(&retry_copy, body.context, body.pin.id),
                    follower::copy_path(&copies, body.context, body.pin.id),
                )?;
                fs::File::open(copies)?.sync_all()?;
                println!(
                    "restore-oldest pid={} bytes={read} elapsed={:?}",
                    std::process::id(),
                    started.elapsed()
                );
                Ok(())
            }
            "transfer" => {
                let mut pins: Vec<_> = ["main", "second", "retry"]
                    .into_iter()
                    .flat_map(|branch| data[branch].as_array().unwrap())
                    .chain([
                        &data["invalid"],
                        &data["item"],
                        &data["first-item"],
                        &data["last-item"],
                    ])
                    .flat_map(pins)
                    .collect();
                pins.sort_unstable_by_key(|pin| (pin.context.as_str(), pin.pin.id));
                pins.dedup_by_key(|pin| (pin.context, pin.pin.id));
                let demand = CopyAllowance::demand(pins.iter().map(|p| p.pin.bytes))?;
                let (sample, read) = follower::transfer(
                    &root.join("publisher"),
                    &root.join("copies"),
                    &pins,
                    demand,
                    TRANSFER_TARGET,
                );
                assert_eq!(sample.result?, demand);
                assert_eq!(read, demand.transfer_bytes);
                println!(
                    "transfer pid={} elapsed={:?} demand={demand:?}",
                    std::process::id(),
                    sample.elapsed
                );
                Ok(())
            }
            _ => replay_worker(root, &data, &job),
        }
    }

    fn run_child(root: &Path, job: &Value) -> Result<std::process::Output> {
        write_json(&root.join("job.json"), job)?;
        Ok(Command::new(std::env::current_exe()?)
            .env(WORKER, root)
            .args([
                TEST,
                "--exact",
                "--nocapture",
                "--test-threads=1",
                "--color=never",
            ])
            .output()?)
    }

    fn child(root: &Path, job: Value) -> Result<()> {
        let result = run_child(root, &job)?;
        let output = String::from_utf8(result.stdout)?;
        assert!(
            result.status.success()
                && output.contains(&format!("test {TEST} ..."))
                && output.contains("1 passed; 0 failed; 0 ignored;"),
            "{job} exited {}\n{output}\n{}",
            result.status,
            String::from_utf8_lossy(&result.stderr)
        );
        for line in output.lines().filter(|line| line.contains("pid=")) {
            println!("{line}");
        }
        Ok(())
    }

    fn job(role: &str, archive: &str, copies: &str) -> Value {
        json!({"role": role, "archive": archive, "copies": copies})
    }

    fn copy_bounds(root: &Path) -> Result<()> {
        let source = root.join("copy-input");
        fs::create_dir(&source)?;
        let part = 1 << 20;
        let pins = [part - 1, part, part + 1]
            .map(|size| install(&source, HashContext::EditPayload, &vec![7; size]).unwrap());
        let demand = CopyAllowance::demand(pins.iter().map(|p| p.pin.bytes))?;
        assert_eq!(demand.transfer_bytes, 3 * part as u64);
        assert!(matches!(
            CopyAllowance::demand([u64::MAX, 1]),
            Err(Error::Overflow)
        ));
        assert_eq!(CopyAllowance::demand([0, 1])?.transfer_bytes, 1);
        let empty = root.join("empty-copy-set");
        let (sample, read) = follower::transfer(
            &source,
            &empty,
            &[],
            CopyAllowance::default(),
            TRANSFER_TARGET,
        );
        assert!(matches!(sample.result, Err(Error::Plan("empty transfer"))));
        assert_eq!(read, 0);
        assert!(!empty.exists());
        for size in [0, 1] {
            let pin = install(&source, HashContext::EditPayload, &vec![7; size])?;
            let destination = root.join(format!("copy-bytes-{size}"));
            let demand = CopyAllowance::demand([size as u64])?;
            let (sample, read) =
                follower::transfer(&source, &destination, &[pin], demand, TRANSFER_TARGET);
            assert_eq!(sample.result?, demand);
            assert_eq!(read, size as u64);
            assert_eq!(read_copy(&destination, pin)?.len(), size);
        }
        for resource in ["transfer bytes", "copy storage bytes", "copy entries"] {
            for delta in [-1, 0, 1] {
                let destination = root.join(format!("{resource}-{delta}"));
                let mut limits = demand;
                let field = match resource {
                    "transfer bytes" => &mut limits.transfer_bytes,
                    "copy storage bytes" => &mut limits.storage_bytes,
                    _ => &mut limits.entries,
                };
                *field = field.checked_add_signed(delta).unwrap();
                let (sample, read) =
                    follower::transfer(&source, &destination, &pins, limits, TRANSFER_TARGET);
                if delta < 0 {
                    assert!(
                        matches!(sample.result, Err(Error::Resource { name, .. }) if name == resource)
                    );
                    assert_eq!(read, 0);
                    assert!(!destination.exists());
                } else {
                    assert_eq!(sample.result?, demand);
                    assert_eq!(read, demand.transfer_bytes);
                    for p in pins {
                        assert_eq!(read_copy(&source, p)?, read_copy(&destination, p)?);
                    }
                }
            }
        }
        let destination = root.join("transfer bytes-0");
        let (stale, _) = follower::transfer(&source, &destination, &pins, demand, TRANSFER_TARGET);
        assert!(matches!(stale.result, Err(Error::StaleDestination)));
        let destination = root.join("bad-transfer");
        let last = pins[2];
        let last_path = follower::copy_path(&source, last.context, last.pin.id);
        let mut corrupted = fs::read(&last_path)?;
        *corrupted.last_mut().unwrap() ^= 1;
        fs::write(&last_path, &corrupted)?;
        let (bad, read) = follower::transfer(&source, &destination, &pins, demand, TRANSFER_TARGET);
        assert!(matches!(bad.result, Err(Error::WrongCopy(id)) if id == last.pin.id));
        assert_eq!(read, demand.transfer_bytes);
        assert!(!destination.exists());
        *corrupted.last_mut().unwrap() ^= 1;
        fs::write(last_path, corrupted)?;
        follower::transfer(&source, &destination, &pins, demand, TRANSFER_TARGET)
            .0
            .result?;
        let (expired, _) = follower::transfer(
            &source,
            &root.join("expired"),
            &pins,
            demand,
            Duration::ZERO,
        );
        assert!(matches!(
            expired.result,
            Err(Error::Deadline {
                phase: Phase::Admission,
                ..
            })
        ));
        assert!(!root.join("expired").exists());
        Ok(())
    }

    pub(super) fn run() -> Result<()> {
        if let Some(root) = std::env::var_os(WORKER) {
            return worker(Path::new(&root));
        }
        let test = super::support::TestDirectory::new("follower")?;
        let root = test.path();
        let data = fixture(root)?;
        child(root, job("clean-full", "clean-full", "publisher"))?;
        child(root, job("clean-small", "clean-small", "publisher"))?;
        child(root, job("clean-longer", "clean-longer", "publisher"))?;
        child(root, job("reference-wire", "reference-wire", "publisher"))?;
        child(root, job("transfer", "unused", "publisher"))?;
        fs::rename(root.join("publisher"), root.join("offline-publisher"))?;
        child(root, job("measure", "measured", "copies"))?;
        let mut reopened = job("reopen", "measured", "no-publisher");
        reopened["answer"] = json!("longer");
        child(root, reopened)?;
        child(root, job("invalid", "invalid", "copies"))?;
        child(root, job("item", "item", "copies"))?;
        child(root, job("first-item", "first-item", "copies"))?;
        child(root, job("last-item", "last-item", "copies"))?;
        for role in ["device", "omitted", "deadline"] {
            child(root, job(role, role, "copies"))?;
        }
        for (field, error) in [
            ("read", "package read bytes"),
            ("retained", "package retained bytes"),
            ("scratch", "package scratch bytes"),
        ] {
            for delta in [-1, 0, 1] {
                let mut job = job(
                    if delta < 0 { error } else { "small" },
                    &format!("{field}-{delta}"),
                    "copies",
                );
                job[field] = json!(delta);
                child(root, job)?;
            }
        }
        child(root, job("stale", "read-0", "copies"))?;
        child(root, job("warm", "read-0", "copies"))?;
        child(root, job("warm-owner", "warm-owner", "copies"))?;
        for (role, expected) in [("cut-before-head", "genesis"), ("cut-after-head", "small")] {
            let result = run_child(root, &job(role, role, "copies"))?;
            assert_eq!(
                result.status.code(),
                Some(83),
                "{role}: {}",
                String::from_utf8_lossy(&result.stderr)
            );
            let mut reopened = job("reopen", role, "no-publisher");
            reopened["answer"] = json!(expected);
            child(root, reopened)?;
        }
        child(root, job("changed-answer", "changed-answer", "copies"))?;
        let mut reopened = job("reopen", "changed-answer", "no-publisher");
        reopened["answer"] = json!("small");
        child(root, reopened)?;

        let body = pins(&data["main"][1]).nth(1).unwrap();
        let path = follower::copy_path(&root.join("copies"), body.context, body.pin.id);
        fs::remove_file(&path)?;
        child(root, job("oldest", "oldest", "copies"))?;
        child(root, job("unpublished", "oldest", "no-publisher"))?;
        fs::create_dir(&path)?;
        child(root, job("runtime", "runtime", "copies"))?;
        fs::remove_dir(&path)?;
        let mut corrupt = read_copy(&root.join("retry-source"), body)?;
        *corrupt.last_mut().unwrap() ^= 1;
        fs::write(&path, corrupt)?;
        child(root, job("wrong-copy", "wrong-copy", "copies"))?;
        fs::remove_file(&path)?;
        child(root, job("restore-oldest", "unused", "retry-source"))?;
        child(root, job("recover", "oldest", "copies"))?;
        child(root, job("interrupt", "interrupted", "copies"))?;
        child(root, job("unpublished", "interrupted", "no-publisher"))?;
        child(root, job("recover", "interrupted", "copies"))?;
        copy_bounds(root)?;
        Ok(())
    }
}
