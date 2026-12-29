use crate::hash::{merkle_empty, merkle_node};
use crate::{Decode, Encode, Error, Hash, HashContext, List, Reader, h};

/// A version-1 ordered-list membership proof (00, 12 §4.1).
/// Siblings run from the item towards the root; promoted tails have no
/// sibling at that level. The version is present even in embedded records.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListProof {
    index: u64,
    count: u64,
    siblings: List<Hash, 64>,
}

impl ListProof {
    /// Construct a proof from its fields, checking the position and exact
    /// number of siblings. Authenticity is established by `verify`.
    pub fn new(index: u64, count: u64, siblings: Vec<Hash>) -> Result<Self, Error> {
        if index >= count {
            return Err(Error::InvalidValue("list proof index/count"));
        }
        let siblings = List::new(siblings)?;
        if siblings.as_slice().len() != sibling_count(index, count) {
            return Err(Error::InvalidValue("list proof sibling count"));
        }
        Ok(Self {
            index,
            count,
            siblings,
        })
    }

    /// Build a path for one position in an ordered list of encoded items.
    pub fn build(items: &[impl AsRef<[u8]>], index: u64) -> Result<Self, Error> {
        let count = u64::try_from(items.len()).map_err(|_| Error::LengthOverflow)?;
        Self::stream(items, index, count).map(|(_, proof)| proof)
    }

    /// Consume exactly `count` encoded items once, in order, and return the
    /// 00 root together with the path for `index`. Only the at most 64
    /// peaks and the siblings on the target path are held, recorded at the
    /// merge that consumes them, so a level is never materialized.
    pub fn stream(
        items: impl IntoIterator<Item = impl AsRef<[u8]>>,
        index: u64,
        count: u64,
    ) -> Result<(Hash, Self), Error> {
        Self::try_stream(items.into_iter().map(Ok), index, count)
    }

    /// Build a path from a fallible source, preserving a read or decoding error.
    pub fn try_stream<T: AsRef<[u8]>, E: From<Error>>(
        items: impl IntoIterator<Item = Result<T, E>>,
        index: u64,
        count: u64,
    ) -> Result<(Hash, Self), E> {
        let leaves = items
            .into_iter()
            .map(|item| item.map(|item| h(HashContext::MerkleLeaf, item.as_ref())));
        Self::try_stream_leaves(leaves, index, count)
    }

    /// As [`Self::stream`] over leaves that are already `H("merkle-leaf", item)`.
    pub fn stream_leaves(
        leaves: impl IntoIterator<Item = Hash>,
        index: u64,
        count: u64,
    ) -> Result<(Hash, Self), Error> {
        Self::try_stream_leaves(leaves.into_iter().map(Ok), index, count)
    }

    fn try_stream_leaves<E: From<Error>>(
        leaves: impl IntoIterator<Item = Result<Hash, E>>,
        index: u64,
        count: u64,
    ) -> Result<(Hash, Self), E> {
        if index >= count {
            return Err(Error::InvalidValue("list proof index/count").into());
        }
        // Each node carries whether its subtree holds the target leaf.
        let mut peaks: [Option<(Hash, bool)>; 64] = [None; 64];
        let mut siblings = Vec::with_capacity(sibling_count(index, count));
        let mut merge = |(left, left_target): (Hash, bool), (right, right_target): (Hash, bool)| {
            if left_target || right_target {
                siblings.push(if left_target { right } else { left });
            }
            (merkle_node(&left, &right), left_target || right_target)
        };
        let mut seen = 0u64;
        for leaf in leaves {
            let leaf = leaf?;
            if seen == count {
                return Err(Error::InvalidValue("list proof count").into());
            }
            let mut carry = (leaf, seen == index);
            seen += 1;
            // Fewer than 2^64 leaves always leave a free peak.
            for peak in &mut peaks {
                match peak.take() {
                    Some(left) => carry = merge(left, carry),
                    None => {
                        *peak = Some(carry);
                        break;
                    }
                }
            }
        }
        if seen != count {
            return Err(Error::InvalidValue("list proof count").into());
        }
        let root = peaks
            .into_iter()
            .flatten()
            .reduce(|right, left| merge(left, right))
            .map_or_else(merkle_empty, |(root, _)| root);
        Ok((root, Self::new(index, count, siblings)?))
    }

    pub fn index(&self) -> u64 {
        self.index
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    pub fn siblings(&self) -> &[Hash] {
        self.siblings.as_slice()
    }

    /// Verify the encoded item against the caller's authenticated root,
    /// index and count, and the protocol cap for that list.
    pub fn verify(&self, item: &[u8], root: &Hash, index: u64, count: u64, cap: u64) -> bool {
        if self.index != index || self.count != count || count > cap || index >= count {
            return false;
        }
        let (mut index, mut count) = (index, count);
        let mut node = h(HashContext::MerkleLeaf, item);
        let mut siblings = self.siblings().iter();
        while count > 1 {
            if (index ^ 1) < count {
                let Some(sibling) = siblings.next() else {
                    return false;
                };
                node = if index % 2 == 1 {
                    merkle_node(sibling, &node)
                } else {
                    merkle_node(&node, sibling)
                };
            }
            index /= 2;
            count = count.div_ceil(2);
        }
        siblings.next().is_none() && node == *root
    }
}

fn sibling_count(mut index: u64, mut count: u64) -> usize {
    let mut siblings = 0;
    while count > 1 {
        siblings += usize::from((index ^ 1) < count);
        index /= 2;
        count = count.div_ceil(2);
    }
    siblings
}

impl Encode for ListProof {
    fn encode(&self, out: &mut Vec<u8>) {
        1u16.encode(out);
        self.index.encode(out);
        self.count.encode(out);
        self.siblings.encode(out);
    }
}

impl Decode for ListProof {
    const MIN_ENCODED_LEN: usize = 19;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let actual = u16::decode(reader)?;
        if actual != 1 {
            return Err(Error::UnsupportedVersion {
                expected: 1,
                actual,
            });
        }
        let index = u64::decode(reader)?;
        let count = u64::decode(reader)?;
        let siblings = List::<Hash, 64>::decode(reader)?;
        Self::new(index, count, siblings.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The former eager construction, one materialized level at a time.
    fn eager(items: &[[u8; 2]], index: usize) -> (Hash, Vec<Hash>) {
        let mut level: Vec<Hash> = items
            .iter()
            .map(|item| h(HashContext::MerkleLeaf, item))
            .collect();
        let (mut position, mut siblings) = (index, Vec::new());
        while level.len() > 1 {
            if let Some(sibling) = level.get(position ^ 1) {
                siblings.push(*sibling);
            }
            level = level
                .chunks(2)
                .map(|pair| match pair {
                    [left, right] => merkle_node(left, right),
                    [tail] => *tail,
                    _ => unreachable!(),
                })
                .collect();
            position /= 2;
        }
        (level[0], siblings)
    }

    #[test]
    fn streamed_paths_equal_eager_levels_and_verify() {
        let items: Vec<[u8; 2]> = (0..70u8).map(|i| [i, 0xa5]).collect();
        for n in 1..=items.len() {
            let count = n as u64;
            for index in 0..n {
                let (root, siblings) = eager(&items[..n], index);
                let (streamed, proof) =
                    ListProof::stream(&items[..n], index as u64, count).unwrap();
                assert_eq!(
                    (streamed, proof.siblings()),
                    (root, &siblings[..]),
                    "{index}/{n}"
                );
                assert!(proof.verify(&items[index], &root, index as u64, count, count));
                let leaves = items[..n]
                    .iter()
                    .map(|item| h(HashContext::MerkleLeaf, item));
                assert_eq!(
                    ListProof::stream_leaves(leaves, index as u64, count).unwrap(),
                    (root, proof)
                );
            }
            // Exact consumption of the stated count, and a real index.
            for wrong in [count - 1, count + 1] {
                if wrong > 0 {
                    assert!(ListProof::stream(&items[..n], 0, wrong).is_err());
                }
            }
            assert!(ListProof::stream(&items[..n], count, count).is_err());
        }
        assert!(ListProof::stream(&items[..0], 0, 0).is_err());
    }
}
