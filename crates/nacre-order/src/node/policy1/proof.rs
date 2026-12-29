//! Public item evidence over the retained item range of a checked branch.

use nacre_codec::{Decode, Encode, Hash, HashContext, Hasher, ListProof, Reader};

use super::row::{ItemRow, ItemRows, RowLayout};
use crate::{
    BlockHeader, ComparisonShape, HeaderEnvelope,
    node::{Result, archive, require},
};

/// All inputs come from the target's authenticated history and body. In
/// particular, the draw and models are the original ones used at this height.
/// The item range begins with the body list count and includes its last byte.
pub(in crate::node) struct RetainedProofs<'a> {
    header: &'a HeaderEnvelope,
    shape: ComparisonShape,
    layout: RowLayout<'a>,
    draw: Hash,
    models: &'a [Hash],
    items: &'a [u8],
    first_comparison: u64,
}

/// A claim bound to the committed row and its original scoring inputs.
pub(in crate::node) struct BoundItem<'a> {
    pub index: u64,
    pub row: ItemRow<'a>,
    pub draw: Hash,
    pub models: [Hash; 2],
}

impl<'a> RetainedProofs<'a> {
    pub fn new(
        header: &'a HeaderEnvelope,
        shape: ComparisonShape,
        layout: RowLayout<'a>,
        draw: Hash,
        models: &'a [Hash],
        items: &'a [u8],
    ) -> Result<Self> {
        header.version().check(layout.version)?;
        let (first_comparison, _) = shape.locate(0)?;
        let expected = if layout.is_safety() {
            let migration = first_comparison == 0;
            // The width of the layout's founding Pool policy.
            ComparisonShape::safety_rows(
                layout.rows(),
                migration,
                shape.comparisons() - u64::from(migration),
            )?
        } else if first_comparison == 0 {
            require(
                layout
                    .schedule
                    .is_none_or(|schedule| schedule.bands().is_empty()),
                "migration proof schedule",
            )?;
            ComparisonShape::migration()
        } else {
            ComparisonShape::regular(layout.version, layout.schedule, shape.comparisons())?
        };
        require(shape == expected, "proof comparison shape")?;
        require(
            models.windows(2).len() as u64 == shape.comparisons(),
            "proof endpoint count",
        )?;
        ItemRows::new(items, header.fields().item_count, shape, Some(layout))?;
        Ok(Self {
            header,
            shape,
            layout,
            draw,
            models,
            items,
            first_comparison,
        })
    }

    fn rows(&self) -> Result<ItemRows<'a, 'a>> {
        Ok(ItemRows::new(
            self.items,
            self.header.fields().item_count,
            self.shape,
            Some(self.layout),
        )?)
    }

    fn version(&self) -> u16 {
        self.layout.result_version()
    }

    fn models(&self, comparison: u64) -> [Hash; 2] {
        // The shape and model chain were matched before opening the list.
        let pair = (comparison - self.first_comparison) as usize;
        [self.models[pair], self.models[pair + 1]]
    }

    fn result_id(&self, row: ItemRow<'_>, models: [Hash; 2]) -> Hash {
        let mut digest = Hasher::new(HashContext::ExamResult);
        digest.update(&self.version().to_le_bytes());
        digest.update(&self.draw);
        digest.update(&models[0]);
        digest.update(&models[1]);
        digest.update(row.raw);
        digest.finalize()
    }

    /// Generate one canonical dispute in a single pass with bounded scratch.
    pub fn build(&self, index: u64) -> Result<Vec<u8>> {
        self.shape.locate(index)?;
        let mut selected = None;
        let ids = (0..).zip(self.rows()?).map(|(offset, row)| {
            let row = row?;
            if offset == index {
                selected = Some(row.raw);
            }
            Ok::<_, nacre_codec::Error>(self.result_id(row, self.models(row.comparison)))
        });
        let header = self.header.fields();
        let (root, path) = ListProof::try_stream(ids, index, header.item_count)?;
        require(root == header.item_root, "retained item root")?;
        let row = selected.expect("stream consumed the checked index");
        let mut proof = Vec::with_capacity(
            34 + row.len() + ListProof::MIN_ENCODED_LEN + 32 * path.siblings().len(),
        );
        self.version().encode(&mut proof);
        self.header.id().encode(&mut proof);
        proof.extend_from_slice(row);
        path.encode(&mut proof);
        Ok(proof)
    }

    /// Bind the evidence before handing a row to the two-job verifier. Check
    /// the path before walking the retained rows so rejected copies cost at
    /// most one row decode and one bounded path check.
    pub fn authenticate(&self, proof: &[u8]) -> Result<BoundItem<'a>> {
        require(
            proof.len() as u64
                <= if self.layout.is_safety() {
                    nacre_codec::exam::SAFETY_DISPUTE_BYTES as u64
                } else {
                    archive::proof_limit(self.layout.version)
                },
            "proof length",
        )?;
        let mut reader = Reader::new(proof);
        crate::require_version(&mut reader, self.version())?;
        require(
            Hash::decode(&mut reader)? == self.header.id(),
            "proof target",
        )?;
        let mut coordinates = Reader::new(reader.remaining_bytes());
        let comparison = u64::decode(&mut coordinates)?;
        let position = if self.layout.wide() {
            u64::decode(&mut coordinates)?
        } else {
            u64::from(u16::decode(&mut coordinates)?)
        };
        let index = self.shape.index(comparison, position)?;
        let row = self.layout.read_row(&mut reader, comparison, position)?;
        let path = ListProof::decode_exact(reader.remaining_bytes())?;
        let models = self.models(comparison);
        check_path(
            &path,
            &self.result_id(row, models),
            self.header.fields(),
            index,
        )?;
        let retained = self.retained_row(index)?;
        require(retained.raw == row.raw, "retained proof row")?;
        Ok(BoundItem {
            index,
            row: retained,
            draw: self.draw,
            models,
        })
    }

    fn retained_row(&self, index: u64) -> Result<ItemRow<'a>> {
        for (offset, row) in (0..).zip(self.rows()?) {
            let row = row?;
            if offset == index {
                return Ok(row);
            }
        }
        Err(crate::node::Failure::Invalid("retained proof row"))
    }
}

pub(in crate::node) fn check_path(
    path: &ListProof,
    result: &Hash,
    header: &BlockHeader,
    index: u64,
) -> Result<()> {
    require(
        path.verify(
            result,
            &header.item_root,
            index,
            header.item_count,
            header.item_count,
        ),
        "item proof",
    )
}
