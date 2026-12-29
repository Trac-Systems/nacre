use nacre_codec::{Decode, List, Reader, Versioned};
use nacre_model::{Config, Profile};
use nacre_store::{Chunk, Manifest, Patch, Point, Release, chunk_hash, zero_hash};

use crate::{Error, Hash, Result, Stage, Traces, parse_hash, summary_hash};

const GENESIS_MODEL: &str = "9e757cede46685c8a001911521088b92a4fddf5a99317fe211e17372ff5fa17f";
const FIRST_MODEL: &str = "8fdf0cdc1fe71b4a66ce2941d45db5f23c9cfd0b776fbb6515b951fa7bee753a";

impl Traces {
    pub fn release(&self, stage: Stage) -> Result<Release> {
        self.release_at(stage, self.height(stage))
    }

    /// The release changes every height, even when its model stays the same.
    pub fn release_at(&self, stage: Stage, height: u64) -> Result<Release> {
        let genesis = self.genesis()?;
        let (block_id, model) = if height == 0 {
            (genesis.hash(), genesis.zero_model)
        } else {
            let row = self.block(stage, height)?;
            (row.id, row.model)
        };
        Ok(Release {
            network: genesis.network,
            fork: 0,
            block_id,
            point: Point { height, model },
        })
    }

    /// Retrieve a nonzero transfer from the selected path and check its implied
    /// field size. This can be used as a nacre-store patch fetch callback.
    pub fn chunk(&self, stage: Stage, digest: Hash, elements: usize) -> Result<Chunk> {
        let record = self.get(stage, "Chunk", &digest)?;
        Ok(Chunk::read_requested(record.wire(), digest, elements)?)
    }

    /// Resolve a raw field, synthesizing exact plus-zero bytes for Z(n).
    pub fn field(&self, stage: Stage, digest: Hash, elements: usize) -> Result<Vec<u8>> {
        if digest == zero_hash(elements)? {
            return Ok(vec![0; elements * 4]);
        }
        Ok(self.chunk(stage, digest, elements)?.data().to_vec())
    }

    /// Owned copy of the selected tip's verified manifest.
    pub fn manifest(&self, stage: Stage) -> Result<Manifest> {
        self.manifest_at(stage, self.height(stage)).cloned()
    }

    /// Read the manifest from the file that introduced the model, so payment
    /// blocks cannot use chunks introduced by a later improvement.
    pub fn manifest_at(&self, mut stage: Stage, height: u64) -> Result<&Manifest> {
        let model = self.release_at(stage, height)?.point.model;
        while height < self.height(stage) {
            stage = stage.parent().expect("positive stage height");
        }
        let manifest = &self.file(stage).manifest;
        if manifest.model_hash() != model || manifest.config().profile != Profile::NacreTiny {
            return Err(Error::invalid("incorrect tiny manifest"));
        }
        Ok(manifest)
    }

    /// The forward patch index in this file. Genesis has no incoming patch.
    pub fn patch(&self, stage: Stage) -> Result<Patch> {
        let id = summary_hash(
            self.block(stage, self.height(stage))?.summary["model_change"].get("patch"),
            "model_change.patch",
        )?;
        let record = self
            .file(stage)
            .get("Patch", &id)
            .ok_or_else(|| Error::invalid(format!("{}: missing local patch", stage.filename())))?;
        Ok(Patch::decode(record.wire())?)
    }

    fn verify_vector(&self, stage: Stage, model: Hash) -> Result<()> {
        let vector = match stage {
            Stage::Genesis => self.file(stage).summary("vector"),
            _ => self.block(stage, self.height(stage))?.summary.get("vector"),
        };
        let record = self.get(stage, "Vector", &summary_hash(vector, "vector")?)?;
        let mut r = Reader::new(record.wire());
        let loss = if stage == Stage::Genesis {
            51_326_602_525
        } else {
            34_150_315_928
        };
        if Versioned::<Hash, 1>::decode(&mut r)?.0 != model
            || bool::decode(&mut r)?
            || List::<u32, 2>::decode(&mut r)?.as_slice() != [0, 0]
            || u32::decode(&mut r)? != 1
            || bool::decode(&mut r)?
            || bool::decode(&mut r)?
            || u64::decode_exact(r.remaining_bytes())? != loss
        {
            return Err(Error::invalid("wrong tiny score vector"));
        }
        Ok(())
    }

    pub(crate) fn verify_models(&self) -> Result<()> {
        for stage in Stage::ALL {
            let manifest = self.manifest_at(stage, self.height(stage))?;
            for (&digest, &elements) in manifest.fields() {
                let field = self.field(stage, digest, elements)?;
                nacre_store::verify_field(digest, elements, &field)?;
                nacre_store::validate_scored_bytes(&field)?;
            }
            // Rebuild independently from spec 02's witness, using the store's
            // canonical layout builder rather than the trace replacements array.
            let expected = fixture_manifest(stage)?;
            if manifest != &expected {
                return Err(Error::invalid(format!(
                    "{}: manifest differs from tiny store fixture",
                    stage.filename()
                )));
            }
            let target = self.release(stage)?;
            self.verify_vector(stage, target.point.model)?;
            if let Some(parent) = stage.parent() {
                let source = self.release_at(stage, self.height(stage) - 1)?;
                let source_manifest = self.manifest_at(stage, self.height(stage) - 1)?;
                let patch = self.patch(stage)?;
                for release in [source, target] {
                    let record = self.get(stage, "Release", &release.id())?;
                    if record.wire() != release.encode() {
                        return Err(Error::invalid("release bytes differ from selected tip"));
                    }
                }
                patch.verify(source_manifest, |a, b| {
                    if *a != source || *b != target {
                        return Err(nacre_store::Error::Invalid("fixture patch endpoints"));
                    }
                    Ok(())
                })?;
                let rebuilt = Patch::build(source, target, source_manifest, manifest.clone())?;
                if patch != rebuilt || patch.raw_bytes() != 262_208 || patch.missing().len() != 2 {
                    return Err(Error::invalid("incorrect tiny forward patch"));
                }
                let change = &self.block(stage, self.height(stage))?.summary["model_change"];
                let missing = change
                    .get("missing")
                    .and_then(serde_json::Value::as_array)
                    .ok_or_else(|| Error::invalid("invalid patch missing summary"))?
                    .iter()
                    .map(|value| summary_hash(Some(value), "model_change.missing"))
                    .collect::<Result<Vec<_>>>()?;
                if missing != patch.missing()
                    || change
                        .get("transfer_bytes")
                        .and_then(serde_json::Value::as_u64)
                        .map(u128::from)
                        != Some(patch.raw_bytes())
                {
                    return Err(Error::invalid("model change summary differs from patch"));
                }
                for &digest in patch.missing() {
                    self.chunk(stage, digest, manifest.fields()[&digest])?;
                }
                let reverse = Patch::build(target, source, manifest, source_manifest.clone())?;
                reverse.verify(manifest, |a, b| {
                    if *a != target || *b != source {
                        return Err(nacre_store::Error::Invalid(
                            "fixture reverse patch endpoints",
                        ));
                    }
                    Ok(())
                })?;
                let expected_reverse_bytes = if parent == Stage::Genesis { 0 } else { 262_208 };
                if reverse.raw_bytes() != expected_reverse_bytes {
                    return Err(Error::invalid("incorrect tiny reverse patch"));
                }
                for &digest in reverse.missing() {
                    self.chunk(parent, digest, source_manifest.fields()[&digest])?;
                }
            }
        }
        Ok(())
    }
}

fn fixture_manifest(stage: Stage) -> Result<Manifest> {
    if stage == Stage::Genesis {
        let manifest = Manifest::genesis(Profile::NacreTiny)?;
        if manifest.model_hash() != parse_hash(GENESIS_MODEL)? {
            return Err(Error::invalid("store genesis fixture hash mismatch"));
        }
        return Ok(manifest);
    }
    let manifest = Manifest::build(Config::nacre_tiny(), |spec, geometry, j| {
        let elements = geometry.chunk_elements(j)?;
        if j != 0
            || !matches!(
                spec.name.as_str(),
                "embed_tokens.weight" | "norm.weight" | "lm_head.weight"
            )
        {
            return zero_hash(elements);
        }
        let mut bytes = vec![0; 4 * elements];
        bytes[..4].copy_from_slice(&1f32.to_le_bytes());
        if stage == Stage::MainTwo {
            // Channel 1 writes norm[1] and [1,1] in both width-16 matrices.
            let second = if spec.name == "norm.weight" { 1 } else { 17 };
            bytes[4 * second..4 * (second + 1)].copy_from_slice(&1f32.to_le_bytes());
        }
        chunk_hash(&bytes)
    })?;
    if stage != Stage::MainTwo && manifest.model_hash() != parse_hash(FIRST_MODEL)? {
        return Err(Error::invalid("store first patch fixture hash mismatch"));
    }
    Ok(manifest)
}
