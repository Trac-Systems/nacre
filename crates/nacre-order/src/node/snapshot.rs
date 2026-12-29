//! Spec 12 §4.2 full-replay snapshot import. The three streams may cross
//! arbitrary part boundaries. Only one leaf and one proof are decoded at a time.
use super::*;
use nacre_codec::{Error, ListProof, MerkleFrontier, VarU64};
use nacre_ledger::{LedgerKey, LedgerLeaf};
use std::io::{self, Read, Write};

const PART: usize = 1 << 20;
pub struct SnapshotIndex {
    id: Hash,
    release: Release,
    state: SettlementState,
    rules: Hash,
    root: Hash,
    count: u64,
}

impl SnapshotIndex {
    pub fn read(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        crate::require_version(&mut r, 2)?;
        let network = u32::decode(&mut r)?;
        let fork = u32::decode(&mut r)?;
        let height = u64::decode(&mut r)?;
        let block = Hash::decode(&mut r)?;
        let state = SettlementState::decode(&mut r)?;
        let model = Hash::decode(&mut r)?;
        let release = Release::new(network, fork, block, Point { height, model })?;
        let rules = Hash::decode(&mut r)?;
        let root = Hash::decode(&mut r)?;
        let count = u64::decode(&mut r)?;
        require(count >= 3 && r.remaining() == 0, "snapshot index")?;
        Ok(Self {
            id: h(HashContext::SnapshotIndex, bytes),
            release,
            state,
            rules,
            root,
            count,
        })
    }

    pub fn release(&self) -> Release {
        self.release
    }

    fn authenticate<'a>(&self, pages: &[&[u8]], parts: &'a [&'a [u8]]) -> Result<[Stream<'a>; 3]> {
        if (parts.len() as u64) < self.count {
            return Err(Failure::Pending);
        }
        require(parts.len() as u64 == self.count, "excess snapshot parts")?;
        let mut sizes = [0u128; 3];
        let mut stream = 0;
        let mut ordinal = 0usize;
        for page in pages {
            let mut r = Reader::new(page);
            crate::require_version(&mut r, 1)?;
            require(
                Hash::decode(&mut r)? == self.id && u64::decode(&mut r)? == ordinal as u64,
                "snapshot page",
            )?;
            let count = VarU64::decode(&mut r)?.0;
            require(
                (1..=128).contains(&count) && count <= (parts.len() - ordinal) as u64,
                "snapshot page count",
            )?;
            for _ in 0..count {
                let wire = r.take(45)?;
                let mut reference = Reader::new(wire);
                let kind = usize::from(u8::decode(&mut reference)?);
                let offset = u128::from(u64::decode(&mut reference)?) * PART as u128;
                let length = u32::decode(&mut reference)? as usize;
                let digest = Hash::decode(&mut reference)?;
                let path = ListProof::decode(&mut r)?;
                require(
                    path.verify(wire, &self.root, ordinal as u64, self.count, u64::MAX),
                    "part path",
                )?;
                require(
                    kind < 3 && (kind == stream || (kind == stream + 1 && sizes[stream] > 0)),
                    "snapshot stream order",
                )?;
                require(
                    offset == sizes[kind] && (1..=PART).contains(&length),
                    "snapshot part range",
                )?;
                let part = parts[ordinal];
                if part.len() != length || h(HashContext::SnapshotPart, part) != digest {
                    return Err(Failure::Pending);
                }
                sizes[kind] += length as u128;
                ordinal += 1;
                stream = kind;
            }
            require(r.remaining() == 0, "snapshot page suffix")?;
        }
        if ordinal < parts.len() {
            return Err(Failure::Pending);
        }
        require(sizes.iter().all(|&n| n > 0), "missing snapshot stream")?;
        let mut rest = parts;
        Ok(sizes.map(|bytes| {
            let (chunks, tail) = rest.split_at(bytes.div_ceil(PART as u128) as usize);
            rest = tail;
            Stream {
                bytes,
                chunks,
                first: &[],
            }
        }))
    }
}

impl<D> ReadPin<'_, D> {
    /// Encode the three streams of a checked state, emitting one canonical
    /// PartRef and part at a time. Return the SnapshotIndex that binds them.
    pub fn write_snapshot(
        &self,
        mut emit: impl FnMut(&[u8; 45], &[u8]) -> io::Result<()>,
    ) -> Result<Vec<u8>> {
        self.admit_exam_read(self.manifest_workspace()? + 2 * PART as u128)?;
        let release = self.release();
        let rules = self
            .entry
            .block
            .as_ref()
            .map_or_else(|| self.genesis().rules, |block| block.active_rules().rules);
        let ledger = self.ledger();
        let upgrade = self.entry.state.upgrades.snapshot_state(rules)?;
        require(upgrade.hash() == ledger.state().upgrade, "snapshot upgrade")?;
        let manifest = self.read_manifest()?;
        let mut frontier = MerkleFrontier::new();
        let mut emit = |reference: &[u8; 45], part: &[u8]| {
            frontier.push(reference).map_err(io::Error::other)?;
            emit(reference, part)
        };
        let mut stream = PartWriter {
            emit: &mut emit,
            part: Vec::with_capacity(PART),
            stream: 0,
            index: 0,
        };
        ledger.ledger().write_snapshot(&mut stream)?;
        stream.next_stream()?;
        let upgrade = upgrade.encode_to_vec();
        require(upgrade.len() <= PART, "upgrade state length")?;
        stream.write_all(&upgrade)?;
        stream.next_stream()?;
        manifest.write(&mut stream)?;
        stream.finish_part()?;

        let mut index = vec![2, 0];
        release.network.id().encode(&mut index);
        release.fork.encode(&mut index);
        release.point.height.encode(&mut index);
        release.block_id.encode(&mut index);
        ledger.state().encode(&mut index);
        release.point.model.encode(&mut index);
        rules.encode(&mut index);
        frontier.root().encode(&mut index);
        frontier.count().encode(&mut index);
        Ok(index)
    }
}

struct PartWriter<F> {
    emit: F,
    part: Vec<u8>,
    stream: u8,
    index: u64,
}

impl<F: FnMut(&[u8; 45], &[u8]) -> io::Result<()>> PartWriter<F> {
    fn finish_part(&mut self) -> io::Result<()> {
        if !self.part.is_empty() {
            let mut reference = [0; 45];
            reference[0] = self.stream;
            reference[1..9].copy_from_slice(&self.index.to_le_bytes());
            reference[9..13].copy_from_slice(&(self.part.len() as u32).to_le_bytes());
            reference[13..].copy_from_slice(&h(HashContext::SnapshotPart, &self.part));
            (self.emit)(&reference, &self.part)?;
            self.index += 1;
            self.part.clear();
        }
        Ok(())
    }

    fn next_stream(&mut self) -> io::Result<()> {
        self.finish_part()?;
        self.stream += 1;
        self.index = 0;
        Ok(())
    }
}

impl<F: FnMut(&[u8; 45], &[u8]) -> io::Result<()>> Write for PartWriter<F> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let len = (PART - self.part.len()).min(data.len());
        self.part.extend_from_slice(&data[..len]);
        if self.part.len() == PART {
            self.finish_part()?;
        }
        Ok(len)
    }

    fn flush(&mut self) -> io::Result<()> {
        // A caller flushing mid-stream does not end a part.
        Ok(())
    }
}

#[derive(Clone)]
struct Stream<'a> {
    bytes: u128,
    chunks: &'a [&'a [u8]],
    first: &'a [u8],
}
impl Read for Stream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.first.is_empty() {
            let Some((head, tail)) = self.chunks.split_first() else {
                return Ok(0);
            };
            self.first = head;
            self.chunks = tail;
        }
        let n = self.first.read(buf)?;
        self.bytes -= n as u128;
        Ok(n)
    }
}
impl Stream<'_> {
    fn take_array<const N: usize>(&mut self) -> std::result::Result<[u8; N], Error> {
        let mut data = [0; N];
        self.read_exact(&mut data)
            .map_err(|_| Error::InvalidValue("snapshot stream truncated"))?;
        Ok(data)
    }
    fn blob_length(&mut self, limit: u64) -> std::result::Result<u64, Error> {
        let mut raw = [0; 3]; // all legal lengths <= 2^20
        for byte in &mut raw {
            *byte = self.take_array::<1>()?[0];
            if *byte < 128 {
                break;
            }
        }
        let n = VarU64::decode(&mut Reader::new(&raw))?.0;
        if n > limit || u128::from(n) > self.bytes {
            return Err(Error::InvalidValue("snapshot blob length"));
        }
        Ok(n)
    }

    fn blob(&mut self, limit: u64) -> std::result::Result<Vec<u8>, Error> {
        let n = self.blob_length(limit)?;
        let mut out = vec![0; n as usize];
        self.read_exact(&mut out)
            .map_err(|_| Error::InvalidValue("snapshot blob"))?;
        Ok(out)
    }

    fn workspace(mut self) -> Result<u128> {
        require(self.take_array::<2>()? == [1, 0], "snapshot ledger version")?;
        let count = u64::from_le_bytes(self.take_array()?);
        require(u128::from(count) * 3 <= self.bytes, "snapshot leaf count")?;
        let mut previous: Option<Hash> = None;
        let mut previous_depth = 0u32;
        let mut branches = 0u128;
        let mut keys = 0;
        let mut due = 0;
        let mut role_holdings = 0;
        let mut tree_bytes = 0;
        let mut largest_leaf = 0;
        for _ in 0..count {
            let space = self.take_array::<1>()?[0];
            let mut raw_key = [0; 98];
            let key_length = self.blob_length(LedgerKey::snapshot_id_limit(space) as u64)? as usize;
            let raw_key = &mut raw_key[..key_length];
            self.read_exact(raw_key)
                .map_err(|_| Error::InvalidValue("snapshot stream truncated"))?;
            let ledger_key = LedgerKey::from_parts(space, raw_key)?;
            match ledger_key {
                LedgerKey::BlockFact { .. }
                | LedgerKey::AcceptedCommit(_)
                | LedgerKey::BountyFact(_) => {
                    tree_bytes += raw_key.len() as u128 + 1;
                }
                LedgerKey::Due { .. } => {
                    keys += 1;
                    due += 1;
                }
                _ => keys += 1,
            }
            // Each holding can introduce one role-index entry. Count orders
            // conservatively because cancellation is encoded in the value.
            if matches!(
                ledger_key,
                LedgerKey::ImmatureCredit { .. }
                    | LedgerKey::AuthorLot { .. }
                    | LedgerKey::Pledge(_)
                    | LedgerKey::Reservation(_)
                    | LedgerKey::Order { .. }
            ) {
                role_holdings += 1;
            }
            let key = ledger_key.state_key();
            if let Some(prior) = previous {
                require(prior < key, "snapshot key order")?;
                let depth = prior
                    .iter()
                    .zip(key)
                    .find_map(|(&a, b)| (a != b).then(|| (a ^ b).leading_zeros()))
                    .expect("distinct keys");
                let equal_bytes =
                    prior.iter().zip(key).take_while(|(a, b)| **a == *b).count() as u32;
                let depth = equal_bytes * 8 + depth + 1;
                branches += u128::from(depth.saturating_sub(previous_depth));
                previous_depth = depth;
            }
            previous = Some(key);
            let length = self.blob_length(PART as u64)?;
            tree_bytes += u128::from(length);
            largest_leaf = largest_leaf.max(u128::from(length));
            let skipped = io::copy(&mut (&mut self).take(length), &mut io::sink())?;
            require(skipped == length, "snapshot leaf length")?;
        }
        require(self.bytes == 0, "snapshot ledger suffix")?;
        Ok(nacre_ledger::Ledger::snapshot_capacity_bytes(
            u128::from(count),
            branches,
            keys,
            due,
            role_holdings,
            tree_bytes,
            largest_leaf,
        ))
    }
    fn leaf(&mut self) -> std::result::Result<(LedgerKey, LedgerLeaf), Error> {
        let space = self.take_array::<1>()?[0];
        let key = LedgerKey::from_parts(
            space,
            &self.blob(LedgerKey::snapshot_id_limit(space) as u64)?,
        )?;
        let raw = self.blob(PART as u64)?;
        let leaf = LedgerLeaf::decode_exact_for(&key, &raw)?;
        if leaf.encode_for(&key)? != raw {
            return Err(Error::InvalidValue("snapshot canonical value"));
        }
        Ok((key, leaf))
    }

    fn check(mut self, ledger: &SettledLedger) -> Result<()> {
        require(self.take_array::<2>()? == [1, 0], "snapshot ledger version")?;
        let count = u64::from_le_bytes(self.take_array()?);
        require(u128::from(count) * 3 <= self.bytes, "snapshot leaf count")?;
        ledger.check_snapshot_leaves((0..count).map(|_| self.leaf()))?;
        require(self.bytes == 0, "snapshot ledger suffix")
    }
}

impl<S: CatalogSource, D: Clone> Coordinator<S, D> {
    /// Import against full verified ancestry, without granting file hashes
    /// checkpoint trust. Supply missing lookback as ordered block inputs.
    /// Incomplete fetches leave the head unchanged. Retry with remaining
    /// inputs. Publication follows the same selection and pin rules as follow.
    pub fn import_snapshot(
        &mut self,
        index: &[u8],
        pages: &[&[u8]],
        parts: &[&[u8]],
        lookback: impl AsRef<[BlockInput]> + Into<Vec<BlockInput>>,
    ) -> Result<Switch> {
        self.running()?;
        require(!self.archive.read_only(), "read-only snapshot import")?;
        let memory = self.env.capacity_source.try_memory()?;
        let descriptors = lookback.as_ref().len() as u128 * size_of::<BlockInput>() as u128;
        let allowance = capacity::MemoryAllowance::new(memory).reserve(descriptors)?;
        allowance.check(64 * size_of::<Hash>() as u128 + capacity::report_workspace())?;
        let lookback = lookback.into();
        let actual = lookback.capacity() as u128 * size_of::<BlockInput>() as u128;
        let allowance = capacity::MemoryAllowance::new(memory).reserve(actual)?;
        let bytes = parts
            .iter()
            .chain(pages)
            .fold(index.len() as u128, |bytes, part| {
                bytes + part.len() as u128
            });
        let index = SnapshotIndex::read(index)?;
        let [tree, mut upgrades, model] = index.authenticate(pages, parts)?;
        let ledger_workspace = tree.clone().workspace()?;
        require(upgrades.bytes <= PART as u128, "upgrade state length")?;
        allowance.check((model.bytes * 8 + upgrades.bytes * 4).max(ledger_workspace))?;
        let upgrade_workspace = upgrades.bytes * 4;
        let mut raw = vec![0; upgrades.bytes as usize];
        upgrades.read_exact(&mut raw)?;
        let upgrade = UpgradeState::decode_exact(&raw)?;
        require(
            upgrade.hash() == index.state.upgrade && upgrade.active == index.rules,
            "snapshot upgrade",
        )?;
        let size = model.bytes;
        let manifest = Manifest::read_sized(model, size)?;
        require(
            manifest.model_hash() == index.release.point.model,
            "snapshot model",
        )?;
        let id = index.release.block_id;
        let decoded = capacity::manifest_memory(&manifest);
        let mut largest_field = 0;
        for (&digest, &elements) in manifest.fields() {
            if digest != nacre_store::zero_hash(elements)? {
                largest_field = largest_field.max(elements as u128 * 4);
            }
        }
        let validation = ledger_workspace.max(decoded + 2 * largest_field);
        let admission = self.plan_snapshot_capacity_using(
            bytes,
            (actual + decoded + upgrade_workspace, validation),
            &lookback,
            Some((id, index.release.point.height)),
            memory,
        )?;
        admission.report.admit()?;
        let target = admission.target.expect("checked snapshot target");
        let state = &target.state;
        require(
            state.release == index.release && *state.ledger.state() == index.state,
            "snapshot lookback",
        )?;
        if let Some(rules) = target.rules {
            require(index.rules == rules, "snapshot rules")?;
        }
        // No snapshot stream carries a policy-1 level, Plan or record. The
        // target's clock comes from the replayed lookback alone (12:375–392).
        crate::node::policy1::recovery::check_rebuilt(
            state.upgrades.outcome(),
            state.release.point.height,
        )?;
        // At genesis the checked State already authenticates genesis(rules).
        tree.check(&state.ledger)?;
        let pin = admission.store.pin(&state.release, |_| Ok(()))?;
        require(pin.manifest() == &manifest, "snapshot manifest")?;
        drop(pin);
        drop(admission.store);
        drop(target);
        drop(manifest);
        drop(upgrade);
        drop(raw);
        // Deduplicate by the versioned envelope's ID, as the preview selected
        // it: a policy-1 lookback is a v7 header (12 §4.2).
        let mut staged = BTreeSet::new();
        for input in lookback {
            let id = HeaderEnvelope::decode_framed(&input.header)?.id();
            if staged.insert(id) {
                self.stage(input)?;
            }
        }
        self.follow([])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nacre_ledger::Account;
    use std::collections::HashSet;

    #[test]
    fn snapshot_workspace_counts_small_financial_leaves_and_their_index() {
        let count = 4_096u64;
        let mut keys: Vec<_> = (0..count)
            .map(|ordinal| LedgerKey::Account(h(HashContext::SnapshotPart, &ordinal.to_le_bytes())))
            .collect();
        keys.sort_by_key(LedgerKey::state_key);
        let mut wire = vec![1, 0];
        count.encode(&mut wire);
        let mut ledger = Ledger::new();
        for key in keys {
            let leaf = LedgerLeaf::Account(Box::new(Account::with_balance(1)));
            let id = key.encode_to_vec();
            let value = leaf.encode_for(&key).unwrap();
            wire.push(id[0]);
            VarU64((id.len() - 1) as u64).encode(&mut wire);
            wire.extend_from_slice(&id[1..]);
            VarU64(value.len() as u64).encode(&mut wire);
            wire.extend_from_slice(&value);
            ledger.insert(key, leaf).unwrap();
        }
        let chunks = [wire.as_slice()];
        let tree = Stream {
            bytes: wire.len() as u128,
            chunks: &chunks,
            first: &[],
        };
        let resident = ledger
            .capacity_bytes(&mut HashSet::new())
            .into_iter()
            .sum::<u128>();
        let reserved = tree.clone().workspace().unwrap();
        assert!(reserved >= resident);
        // A financial account needs the key index but no due-index or
        // mining-event entry. Check the allowance against the rebuilt tree.
        assert!(reserved - resident < u128::from(count) * 192);
        let state = SettlementState {
            ledger: ledger.root(),
            minimum: 1,
            supply: u128::from(count),
            epoch_supply: 0,
            tail: false,
            base_rate: 1,
            upgrade: [0; 32],
        };
        let state = SettledLedger::from_state(1, 0, state, ledger).unwrap();
        tree.check(&state).unwrap();
    }

    /// Stream 0 carries the exact 98-byte coverage tuple and its value both
    /// ways; every other space keeps the 64-byte bound.
    #[test]
    fn snapshot_round_trip_with_a_nonzero_coverage_record() {
        use crate::node::coverage::Roster;
        use crate::node::coverage::landing_tests::{Founding, Runner, records};

        let founding = Founding::new();
        let roster: Vec<_> = (0..5)
            .map(|i| founding.entry(i, 100 + i as u64, i == 4))
            .collect();
        let parent = founding.state(199, &roster, &[]);
        let (page, supplement) = founding.page([0x0a; 32], 0);
        let mut cache = Roster::default();
        let (settled, _) = founding
            .height(
                &parent,
                &mut cache,
                &[],
                Some((&page, &supplement)),
                &[],
                &mut Runner::default(),
            )
            .unwrap();
        let ledger = settled.ledger();
        let key = founding.interpreters.key([0x0a; 32]).ledger_key();
        assert_eq!(ledger.covered(&key).unwrap(), 4);
        let mut wire = Vec::new();
        ledger.write_snapshot(&mut wire).unwrap();
        let read = |wire: &[u8]| {
            let chunks = [wire];
            let tree = Stream {
                bytes: wire.len() as u128,
                chunks: &chunks,
                first: &[],
            };
            tree.clone().workspace()?;
            tree.check(&settled)
        };
        // Rebuilt from the stream, the state root, coverage and roster match.
        read(&wire).unwrap();
        let (space, id, value) = records(ledger)
            .into_iter()
            .find(|(space, ..)| *space == 34)
            .unwrap();
        assert_eq!((space, id.as_slice()), (34, &key.encode_to_vec()[1..]));
        assert_eq!(id.len(), 98);
        assert_eq!(value, [1, 0, 4, 0, 0, 0, 0, 0, 0, 0]);
        let mut record = vec![34, 98];
        record.extend(&id);
        record.push(10);
        record.extend(&value);
        let at = wire
            .windows(record.len())
            .position(|window| window == record)
            .unwrap();
        // One more ID byte in space 34 is refused, as is a 65-byte ID in
        // another space; the rest of the stream is unchanged.
        let mut long = wire.clone();
        long[at + 1] = 99;
        long.insert(at + 2, 0);
        assert!(read(&long).is_err());
        let (space, id, _) = records(ledger)
            .into_iter()
            .find(|(space, ..)| *space == 35)
            .unwrap();
        let mut status = vec![space, 32];
        status.extend(&id);
        let at = wire
            .windows(status.len())
            .position(|window| window == status)
            .unwrap();
        let mut wide = wire.clone();
        wide[at + 1] = 65;
        wide.splice(at + 2..at + 2, [0; 33]);
        assert!(read(&wide).is_err());
        assert!(read(&wire[..wire.len() - 1]).is_err());
    }

    #[test]
    fn coverage_record_round_trips_and_rolls_back_to_its_absent_parent() {
        // A coverage prefix of one has a 98-byte ID.
        let coverage = LedgerKey::Coverage {
            model: [1; 32],
            tokenizer: [2; 32],
            scorer: [3; 32],
            generator: 1,
        };
        let mut parent = Ledger::new();
        parent
            .insert(
                LedgerKey::Account([4; 32]),
                LedgerLeaf::Account(Box::new(Account::with_balance(1))),
            )
            .unwrap();
        let mut child = parent.clone();
        child.fixture_set_coverage(coverage, 1).unwrap();
        let settled = |ledger: &Ledger, height| {
            let state = SettlementState {
                ledger: ledger.root(),
                minimum: 1,
                supply: 1,
                epoch_supply: 0,
                tail: false,
                base_rate: 1,
                upgrade: [0; 32],
            };
            SettledLedger::from_state(height, 0, state, ledger.clone()).unwrap()
        };
        let export = |ledger: &Ledger| {
            let mut wire = Vec::new();
            ledger.write_snapshot(&mut wire).unwrap();
            wire
        };
        let wire = export(&child);
        let chunks = [wire.as_slice()];
        let tree = Stream {
            bytes: wire.len() as u128,
            chunks: &chunks,
            first: &[],
        };
        // The record's bytes and bounds are checked in the round trip
        // above; the child's stream reads back only against the child.
        tree.clone().check(&settled(&child, 2)).unwrap();
        assert!(tree.check(&settled(&parent, 1)).is_err());

        // Rollback to the parent removes the record and its stream entry.
        let mut rolled = child.clone();
        rolled.fixture_set_coverage(coverage, 0).unwrap();
        assert_eq!(rolled.root(), parent.root());
        let parent_wire = export(&parent);
        assert_eq!(export(&rolled), parent_wire);
        let chunks = [parent_wire.as_slice()];
        let tree = Stream {
            bytes: parent_wire.len() as u128,
            chunks: &chunks,
            first: &[],
        };
        tree.clone().workspace().unwrap();
        tree.check(&settled(&parent, 1)).unwrap();
    }
}
