//! Rebuild a package path from retained inputs on the selected branch.

use super::*;
use crate::node::body::{BodyBounds, Improvement, PackageLimits, PackageStream};
use nacre_codec::ListProof;
use nacre_rules::trials::RevealCore;
use std::io::{self, Write};

const PART_BYTES: u64 = 1_048_576;

struct Shape {
    count: u64,
    length: usize,
    siblings: usize,
}

impl Shape {
    fn new(bytes: u64, index: u64) -> Option<Self> {
        let offset = index.checked_mul(PART_BYTES)?;
        let remaining = bytes.checked_sub(offset)?.min(PART_BYTES);
        if remaining == 0 {
            return None;
        }
        let count = bytes.div_ceil(PART_BYTES);
        let mut width = count;
        let mut position = index;
        let mut siblings = 0;
        while width > 1 {
            siblings += usize::from((position ^ 1) < width);
            position /= 2;
            width = width.div_ceil(2);
        }
        Some(Self {
            count,
            length: remaining as usize,
            siblings,
        })
    }

    fn scratch_bytes(&self, bytes: u64) -> u64 {
        // One part in the package writer, one peak per set bit while folding
        // the prefix, and only the hashes on the requested path.
        let peaks = self.count.ilog2() as usize + 1;
        bytes.min(PART_BYTES)
            + (peaks * size_of::<Peak>() + self.siblings * size_of::<Hash>()) as u64
    }
}

impl<S: CatalogSource, D: Clone> Coordinator<S, D> {
    /// Resolve a Find anchor against retained checked history.
    pub fn read_package_block(&self, block: Hash) -> Result<ReadPin<'_, D>> {
        self.read_block(Some(block))
    }
}

impl<D> ReadPin<'_, D> {
    /// Content length and exact number of siblings in a selected block's part.
    pub fn package_part_shape(&self, index: u64) -> Option<(usize, usize)> {
        let shape = Shape::new(self.header()?.package_bytes, index)?;
        Some((shape.length, shape.siblings))
    }

    /// Scratch allowance needed by the package writer for this part.
    pub fn package_part_scratch_bytes(&self, index: u64) -> Option<u64> {
        let bytes = self.header()?.package_bytes;
        Some(Shape::new(bytes, index)?.scratch_bytes(bytes))
    }

    /// Stored record bytes that loading this block's retained inputs reads.
    /// `write_package_part` charges them once to read and twice to hash
    /// before the load.
    pub fn package_part_load_bytes(&self) -> Result<u64> {
        let id = self.at().block_id;
        if self.inputs.record(&id).is_none() {
            return Err(Failure::MissingData);
        }
        self.inputs.locations(&id)?.try_fold(0u64, |total, record| {
            total
                .checked_add(record.bytes)
                .ok_or(Failure::StagingCapacity("package part read bytes"))
        })
    }

    /// Append the requested content to the caller's staging buffer and return
    /// its path. Reserve room for the encoded path after the content.
    /// Read and hash allowances charge reached phases. Scratch covers the
    /// package writer's part buffer and the ordered Merkle frontier.
    pub fn write_package_part(
        &self,
        index: u64,
        content: &mut Vec<u8>,
        read_bytes: &mut u64,
        hash_bytes: &mut u128,
        scratch_bytes: u64,
    ) -> Result<ListProof> {
        let header = self.header().ok_or(Failure::NotFound)?;
        let shape = Shape::new(header.package_bytes, index).ok_or(Failure::NotFound)?;
        if scratch_bytes < shape.scratch_bytes(header.package_bytes) {
            return Err(Failure::StagingCapacity("package part scratch bytes"));
        }
        let id = self.at().block_id;
        let bytes = self.package_part_load_bytes()?;
        self.inputs.check_load(&id, self.capacity_source)?;
        // Loading hashes each record and verifies its body and payload IDs.
        charge(read_bytes, hash_bytes, bytes, 2 * u128::from(bytes))?;
        let input = self.inputs.load(&id)?;
        let (improvement, page, limits) =
            self.part_openings(header, &input, read_bytes, hash_bytes)?;
        let openings = improvement
            .iter()
            .flat_map(|improvement| &improvement.edits)
            .map(|edit| &edit.opening);
        // A coverage page's supplement follows the payloads.
        let supplement = match page {
            Some(page) => Some(
                input
                    .payloads
                    .get(&page.model)
                    .map(Vec::as_slice)
                    .ok_or(Failure::Unverified)?,
            ),
            None => None,
        };
        build_part(
            &input, header, openings, supplement, limits, shape, index, content, read_bytes,
            hash_bytes,
        )
    }

    fn part_openings<'a>(
        &self,
        header: &BlockHeader,
        input: &'a BlockInput,
        read_bytes: &mut u64,
        hash_bytes: &mut u128,
    ) -> Result<(
        Option<Improvement<'a>>,
        Option<crate::node::coverage::Page>,
        PackageLimits,
    )> {
        let height = header.height - 1;
        let parent = &self.entry_at(height)?.state;
        let rules = &parent.rules;
        let transitioning = parent.upgrades.due(header.height).is_some()
            || self.order.rejection_at(header.height).is_some();
        charge(
            read_bytes,
            hash_bytes,
            input.body.len() as u64,
            input.body.len() as u128,
        )?;
        let starts: BTreeMap<_, _> = if transitioning {
            BTreeMap::new()
        } else {
            rules
                .order
                .trials()
                .registering_starts(header.height, self.order.last_transition_at(height))
                .map_err(|_| Failure::Invalid("registration schedule"))?
                .into_iter()
                .flatten()
                .map(|start| {
                    self.order
                        .start_trial_at(start, height)
                        .map(|(_, terms)| (start, terms))
                })
                .collect::<std::result::Result<_, _>>()?
        };
        // Full replay already established the capacity and slot counts for
        // this block under its predecessor's parameters.
        let budget = self.entry.state.budget();
        let capacity = rules.order.capacity();
        let wire = |effective| {
            capacity.wire_limits(
                effective,
                starts.values().map(|start| start.frozen.registration),
            )
        };
        let live = wire(budget.live);
        let landing = budget.frozen.map(|_| wire(budget.effective));
        let body = Body::read_with_bounds(
            &input.body,
            header,
            rules,
            &starts,
            BodyBounds {
                live,
                landing,
                max_edits: budget.slots.max(1),
                migration: transitioning && header.item_count != 0,
            },
        )?;
        // A listed page keeps one live PayloadBudget beside the landing
        // minimum of the edits.
        let limits = PackageLimits::new(landing.unwrap_or(live), live);
        Ok((body.improvement, body.coverage, limits))
    }
}

fn remaining(read: u64, hash: u128, read_demand: u64, hash_demand: u128) -> Result<(u64, u128)> {
    let next_read = read
        .checked_sub(read_demand)
        .ok_or(Failure::StagingCapacity("package part read bytes"))?;
    let next_hash = hash
        .checked_sub(hash_demand)
        .ok_or(Failure::StagingCapacity("package part hash bytes"))?;
    Ok((next_read, next_hash))
}

fn charge(read: &mut u64, hash: &mut u128, read_demand: u64, hash_demand: u128) -> Result<()> {
    (*read, *hash) = remaining(*read, *hash, read_demand, hash_demand)?;
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "Pass the checked envelope, output slice and caller meters"
)]
fn build_part<'a>(
    input: &'a BlockInput,
    header: &BlockHeader,
    openings: impl Iterator<Item = &'a RevealCore> + Clone,
    supplement: Option<&'a [u8]>,
    limits: PackageLimits,
    shape: Shape,
    index: u64,
    content: &mut Vec<u8>,
    read_bytes: &mut u64,
    hash_bytes: &mut u128,
) -> Result<ListProof> {
    let mut shortfall = None;
    let package = PackageStream::with_supplement(
        &input.body,
        openings,
        |id| {
            let raw = input.payloads.get(id)?;
            let bytes = raw.len() as u64;
            // The package reader rejects an oversized copy before hashing it.
            let hash = if u128::from(bytes) <= limits.edits.payload {
                u128::from(bytes)
            } else {
                0
            };
            if let Err(error) = charge(read_bytes, hash_bytes, bytes, hash) {
                shortfall = Some(error);
                return None;
            }
            Some(raw.as_slice())
        },
        supplement,
        limits,
        header.encoded_len(),
        Some(header.package_bytes),
    );
    if let Some(error) = shortfall {
        return Err(error);
    }
    let package = package?;
    // The writer and frontier each hash the raw leaves and internal pairs.
    // Charge input bytes, including both raw hashes in each internal node.
    let tree_bytes = u128::from(header.package_bytes) + u128::from(shape.count - 1) * 64;
    let left = remaining(
        *read_bytes,
        *hash_bytes,
        header.package_bytes,
        2 * tree_bytes,
    )?;
    let start = content.len();
    let mut path = Frontier::new(&shape, index, content)?;
    (*read_bytes, *hash_bytes) = left;
    let checked = (|| {
        let summary = package.write_to(&mut path, Some(header.part_root))?;
        require(
            summary.bytes == header.package_bytes && summary.parts == shape.count,
            "package part count",
        )?;
        path.finish(shape.count, summary.root)
    })();
    if checked.is_err() {
        content.truncate(start);
    }
    checked
}

struct Peak {
    node: Hash,
    target: bool,
}

struct Frontier<'a> {
    peaks: Vec<Peak>,
    siblings: Vec<Hash>,
    next: u64,
    index: u64,
    content: &'a mut Vec<u8>,
}

impl<'a> Frontier<'a> {
    fn new(shape: &Shape, index: u64, content: &'a mut Vec<u8>) -> Result<Self> {
        let mut peaks = Vec::new();
        let mut siblings = Vec::new();
        peaks
            .try_reserve_exact(shape.count.ilog2() as usize + 1)
            .and_then(|_| siblings.try_reserve_exact(shape.siblings))
            .map_err(|_| Failure::StagingCapacity("package part frontier allocation"))?;
        let additional =
            shape.length + ListProof::MIN_ENCODED_LEN + shape.siblings * size_of::<Hash>();
        content
            .try_reserve_exact(additional)
            .map_err(|_| Failure::StagingCapacity("package part output allocation"))?;
        Ok(Self {
            peaks,
            siblings,
            next: 0,
            index,
            content,
        })
    }

    fn join(&mut self, left: Peak, right: Peak) -> Peak {
        if left.target {
            self.siblings.push(right.node);
        } else if right.target {
            self.siblings.push(left.node);
        }
        let mut children = [0; 64];
        children[..32].copy_from_slice(&left.node);
        children[32..].copy_from_slice(&right.node);
        Peak {
            node: h(HashContext::MerkleNode, &children),
            target: left.target || right.target,
        }
    }

    fn finish(mut self, count: u64, root: Hash) -> Result<ListProof> {
        require(self.next == count, "package frontier count")?;
        let mut right = self
            .peaks
            .pop()
            .ok_or(Failure::Invalid("empty package frontier"))?;
        // Each shorter right peak is promoted until it meets its left peak.
        while let Some(left) = self.peaks.pop() {
            right = self.join(left, right);
        }
        require(right.target && right.node == root, "package frontier root")?;
        Ok(ListProof::new(self.index, count, self.siblings)?)
    }
}

impl Write for Frontier<'_> {
    fn write(&mut self, raw: &[u8]) -> io::Result<usize> {
        let target = self.next == self.index;
        if target {
            self.content.extend_from_slice(raw);
        }
        let mut carry = Peak {
            node: h(HashContext::MerkleLeaf, raw),
            target,
        };
        self.next += 1;
        for _ in 0..self.next.trailing_zeros() {
            let left = self
                .peaks
                .pop()
                .ok_or_else(|| io::Error::other("package frontier"))?;
            carry = self.join(left, carry);
        }
        self.peaks.push(carry);
        Ok(raw.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(feature = "fixture-replay")]
impl ReadPin<'_, nacre_exam::Fixture> {
    /// Exercise the package writer and proof frontier with inert segments.
    pub fn fixture_package_part(
        input: &BlockInput,
        header: &BlockHeader,
        openings: &[RevealCore],
        index: u64,
    ) -> Result<(Vec<u8>, ListProof)> {
        let shape = Shape::new(header.package_bytes, index).ok_or(Failure::NotFound)?;
        let mut content = Vec::new();
        let limits = nacre_rules::capacity::WireLimits {
            body: input.body.len() as u128,
            payload: u128::from(header.package_bytes).saturating_sub(input.body.len() as u128),
            block: u128::from(header.package_bytes) + header.encoded_len() as u128,
        };
        let mut read = u64::MAX;
        let mut hash = u128::MAX;
        let path = build_part(
            input,
            header,
            openings.iter(),
            None,
            limits.into(),
            shape,
            index,
            &mut content,
            &mut read,
            &mut hash,
        )?;
        Ok((content, path))
    }
}
