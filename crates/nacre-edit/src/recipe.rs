//! Recipe and provenance encoding. Validators never resolve the referenced inputs.
use nacre_codec::{Encode, HashContext, Hasher, Reader, VarU64};
use std::io::Read;

use crate::wire::{self, WireReader, Writer};
use crate::{Error, Hash, Limits, Result, bound};

const VERSION: u16 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recipe {
    pub method: String,
    pub probes: Vec<Probe>,
    pub data: Vec<DataRef>,
    pub optimizer: String,
    pub settings: Vec<u8>,
    pub seed: Hash,
    pub contributor: Origin,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    pub name: String,
    pub config: Vec<u8>,
    pub result_hash: Hash,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataRef {
    pub content_hash: Hash,
    pub license: String,
    pub locator: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Origin {
    Script {
        builder_id: String,
    },
    Model {
        model_id: String,
        requests: Vec<String>,
    },
}

impl Recipe {
    fn check_log(&self) -> Result<()> {
        if let Some(suffix) = self.method.strip_prefix("log/") {
            if suffix.is_empty() || self.settings.len() < 32 {
                return Err(Error::Invalid("log recipe method or digest"));
            }
            if self.probes.len() > 1
                || self.data.len() > 1
                || matches!(&self.contributor, Origin::Model { requests, .. } if requests.len() > 1)
            {
                return Err(Error::Invalid("log recipe inline record count"));
            }
        }
        Ok(())
    }

    pub fn encode(&self, limits: &Limits) -> Result<Vec<u8>> {
        limits.validate()?;
        self.encode_inner(limits)
    }

    pub(crate) fn encode_inner(&self, limits: &Limits) -> Result<Vec<u8>> {
        let mut out = Writer::new(limits.recipe_bytes);
        self.check_log()?;
        out.u16(VERSION)?;
        out.text(&self.method, limits.text_bytes)?;
        out.count(self.probes.len(), limits.probes)?;
        for probe in &self.probes {
            out.text(&probe.name, limits.text_bytes)?;
            out.blob(&probe.config, limits.config_bytes)?;
            out.raw(&probe.result_hash)?;
        }
        out.count(self.data.len(), limits.data)?;
        for data in &self.data {
            out.raw(&data.content_hash)?;
            out.text(&data.license, limits.text_bytes)?;
            out.u8(u8::from(data.locator.is_some()))?;
            if let Some(locator) = &data.locator {
                out.text(locator, limits.locator_bytes)?;
            }
        }
        out.text(&self.optimizer, limits.text_bytes)?;
        out.blob(&self.settings, limits.settings_bytes)?;
        out.raw(&self.seed)?;
        match &self.contributor {
            Origin::Script { builder_id } => {
                out.u8(0)?;
                out.text(builder_id, limits.text_bytes)?;
            }
            Origin::Model { model_id, requests } => {
                if requests.is_empty() {
                    return Err(Error::Invalid("empty origin requests"));
                }
                out.u8(1)?;
                out.text(model_id, limits.text_bytes)?;
                out.count(requests.len(), limits.requests)?;
                for request in requests {
                    out.text(request, limits.text_bytes)?;
                }
            }
        }
        Ok(out.finish())
    }

    pub fn decode(bytes: &[u8], limits: &Limits) -> Result<Self> {
        Self::read_sized(
            bytes,
            u64::try_from(bytes.len()).map_err(|_| Error::Limit("encoded bytes"))?,
            limits,
        )
    }

    /// Read one standalone object without allocating its complete wire image.
    pub fn read_sized(input: impl Read, length: u64, limits: &Limits) -> Result<Self> {
        limits.validate()?;
        wire::exact(input, length, limits.recipe_bytes, |r| {
            Self::read_inner(r, limits)
        })
    }

    /// Decode the versioned recipe embedded in a larger object.
    pub fn decode_from(reader: &mut Reader<'_>, limits: &Limits) -> Result<Self> {
        limits.validate()?;
        wire::embedded(reader, limits.recipe_bytes, |r| Self::read_inner(r, limits))
    }

    pub(crate) fn read_inner(reader: &mut WireReader<impl Read>, limits: &Limits) -> Result<Self> {
        wire::version(reader, VERSION)?;
        let method = wire::text(reader, limits.text_bytes)?;
        let probes = wire::list(reader, limits.probes, 35, |r| {
            Ok(Probe {
                name: wire::text(r, limits.text_bytes)?,
                config: wire::blob(r, limits.config_bytes)?,
                result_hash: r.fixed()?,
            })
        })?;
        let data = wire::list(reader, limits.data, 35, |r| {
            let content_hash = r.fixed()?;
            let license = wire::text(r, limits.text_bytes)?;
            let locator = if r.bool()? {
                Some(wire::text(r, limits.locator_bytes)?)
            } else {
                None
            };
            Ok(DataRef {
                content_hash,
                license,
                locator,
            })
        })?;
        let optimizer = wire::text(reader, limits.text_bytes)?;
        let settings = wire::blob(reader, limits.settings_bytes)?;
        let seed = reader.fixed()?;
        let contributor = match reader.u8()? {
            0 => Origin::Script {
                builder_id: wire::text(reader, limits.text_bytes)?,
            },
            1 => {
                let model_id = wire::text(reader, limits.text_bytes)?;
                let requests = wire::list(reader, limits.requests, 2, |r| {
                    wire::text(r, limits.text_bytes)
                })?;
                if requests.is_empty() {
                    return Err(Error::Invalid("empty origin requests"));
                }
                Origin::Model { model_id, requests }
            }
            tag => return Err(wire::unknown(tag)),
        };
        let recipe = Self {
            method,
            probes,
            data,
            optimizer,
            settings,
            seed,
            contributor,
        };
        recipe.check_log()?;
        Ok(recipe)
    }
}

fn reference_hash(tag: HashContext, raw: &[u8], limits: &Limits) -> Result<Hash> {
    limits.validate()?;
    bound(
        raw.len() as u128,
        limits.ref_bytes,
        "recipe reference bytes",
    )?;
    let mut hasher = Hasher::new(tag);
    hasher.update(&VERSION.to_le_bytes());
    hasher.update(
        &VarU64(u64::try_from(raw.len()).map_err(|_| Error::Limit("reference bytes"))?)
            .encode_to_vec(),
    );
    hasher.update(raw);
    Ok(hasher.finalize())
}

pub fn recipe_input_hash(raw: &[u8], limits: &Limits) -> Result<Hash> {
    reference_hash(HashContext::RecipeInput, raw, limits)
}
pub fn probe_result_hash(raw: &[u8], limits: &Limits) -> Result<Hash> {
    reference_hash(HashContext::ProbeResult, raw, limits)
}
