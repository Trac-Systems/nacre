//! Canonical NBE test-vector records and validation of probe addresses.
use nacre_codec::{
    BoundedString, Decode, Encode, Error as NbeError, Hash, HashContext, List, Reader, VarU64, h,
};
use nacre_model::{AttentionKind, AttentionShape, Config, FeedForward};
use nacre_store::{Manifest, Store};

use crate::jobs::{ChoiceJob, STOPS, validate_generation, validate_ids};
use crate::{Error, Generation, Mode, P, Projector, Reason, Result, Scorer, Sequence, T};

pub const MAX_PROBES: usize = 4096;
pub const MAX_VECTOR_BYTES: usize = 8_388_608;
pub const MODEL_WIDE: u32 = u32::MAX;

fn encode_list<T: Encode>(values: &[T], out: &mut Vec<u8>) {
    VarU64(values.len() as u64).encode(out);
    for value in values {
        value.encode(out);
    }
}

fn decode_list<T: Decode, const MAX: usize>(
    reader: &mut Reader<'_>,
) -> std::result::Result<Vec<T>, NbeError> {
    Ok(List::<T, MAX>::decode(reader)?.into_inner())
}

/// Borrow a counted fixed-width ID list from the limited reader. Vector can
/// defer the potentially multi-megabyte allocations until all its fields fit
/// inside the same byte budget.
fn read_ids<'a>(reader: &mut Reader<'a>, max: usize) -> std::result::Result<&'a [u8], NbeError> {
    let count = VarU64::decode(reader)?.0;
    if count > max as u64 {
        return Err(NbeError::LengthLimit { length: count, max });
    }
    let bytes = (count as usize)
        .checked_mul(4)
        .ok_or(NbeError::LengthOverflow)?;
    reader.take(bytes)
}

fn owned_ids(bytes: &[u8]) -> std::result::Result<Vec<u32>, NbeError> {
    let (words, remainder) = bytes.as_chunks::<4>();
    debug_assert!(remainder.is_empty());
    let mut ids = Vec::new();
    ids.try_reserve_exact(words.len())
        .map_err(|_| NbeError::AllocationFailed)?;
    ids.extend(words.iter().copied().map(u32::from_le_bytes));
    Ok(ids)
}

impl Encode for Sequence {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_list(&self.ids, out);
        self.first.encode(out);
    }
}
impl Decode for Sequence {
    const MIN_ENCODED_LEN: usize = 5;
    fn decode(reader: &mut Reader<'_>) -> std::result::Result<Self, NbeError> {
        // Malformed job arguments are representable in a failure vector.
        let ids = read_ids(reader, T)?;
        let first = u32::decode(reader)?;
        Ok(Self {
            ids: owned_ids(ids)?,
            first,
        })
    }
}

impl Encode for Generation {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_list(&self.ids, out);
        self.reason.encode(out);
    }
}
impl Decode for Generation {
    const MIN_ENCODED_LEN: usize = 2;
    fn decode(reader: &mut Reader<'_>) -> std::result::Result<Self, NbeError> {
        let ids = read_ids(reader, T - 1)?;
        let reason = Reason::decode(reader)?;
        generation_from_ids(ids, reason)
    }
}

fn generation_from_ids(bytes: &[u8], reason: Reason) -> std::result::Result<Generation, NbeError> {
    let ids = owned_ids(bytes)?;
    validate_ids(&ids, 1, T - 1).map_err(|_| NbeError::InvalidValue("generation IDs"))?;
    if ids[..ids.len() - 1].iter().any(|id| STOPS.contains(id))
        || (reason == Reason::Stop) != STOPS.contains(&ids[ids.len() - 1])
    {
        return Err(NbeError::InvalidValue("generation stop"));
    }
    Ok(Generation { ids, reason })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    pub position: u32,
    pub layer: u32,
    pub path: String,
    pub coordinates: Vec<u32>,
    pub negative: bool,
    pub magnitude: u128,
}

impl Probe {
    pub fn validate(&self) -> Result<()> {
        let (coordinates, global) = match self.path.as_str() {
            "embedding" | "hidden" | "logit" | "mass" => (1, true),
            "sum" | "nll" => (0, true),
            "attn.mix" | "ffn.mix" => (2, false),
            "kda.state" => (3, false),
            "pool.score" | "pool.id" | "router.id" | "router.weight" => (1, false),
            _ => return Err(Error::InvalidInput("probe path")),
        };
        if self.coordinates.len() != coordinates
            || (self.layer == MODEL_WIDE) != global
            || self.negative && self.magnitude == 0
            || self.position as usize >= T
        {
            return Err(Error::InvalidInput("probe address or sign"));
        }
        let c = &self.coordinates;
        let complete_pools = (self.position as usize + 1) / 4;
        let valid = match self.path.as_str() {
            "embedding" | "hidden" | "kda.state" => true,
            "logit" | "mass" => (c[0] as usize) < crate::V,
            "attn.mix" | "ffn.mix" => c.iter().all(|&x| x < 4),
            "pool.score" => (c[0] as usize) < complete_pools,
            "pool.id" => (c[0] as usize) < complete_pools.min(512),
            "router.id" | "router.weight" => c[0] < 8,
            "sum" | "nll" => true,
            _ => false,
        };
        if !valid {
            return Err(Error::InvalidInput("probe coordinate"));
        }
        Ok(())
    }

    /// Check logical axes with the referenced manifest's model layout.
    fn validate_address(&self, config: &Config) -> Result<()> {
        self.validate()?;
        let c = &self.coordinates;
        let layer = if self.layer == MODEL_WIDE {
            None
        } else if self.layer as usize == config.n {
            Some(&config.mtp)
        } else {
            config.layers.get(self.layer as usize)
        };
        if self.layer != MODEL_WIDE && layer.is_none_or(|layer| layer.bypass) {
            return Err(Error::InvalidInput("probe layer"));
        }
        let valid = match self.path.as_str() {
            "embedding" | "hidden" => (c[0] as usize) < config.h,
            "logit" | "mass" => (c[0] as usize) < config.v,
            "sum" | "nll" => true,
            "attn.mix" | "ffn.mix" => (self.layer as usize) < config.n,
            "kda.state" => layer.is_some_and(|l| match l.shape {
                AttentionShape::Linear { b, c: channels } => {
                    (c[0] as usize) < b && (c[1] as usize) < channels && (c[2] as usize) < channels
                }
                AttentionShape::Sparse { .. } => false,
            }),
            "pool.score" | "pool.id" => layer.is_some_and(|l| l.attention == AttentionKind::Sparse),
            "router.id" | "router.weight" => {
                layer.is_some_and(|l| matches!(l.feed_forward, FeedForward::Moe { .. }))
            }
            _ => false,
        };
        if valid {
            Ok(())
        } else {
            Err(Error::InvalidInput("probe coordinate"))
        }
    }
}

/// A bounded collection of requested taps. Lookups use execution order,
/// while slots in `values` retain the author's order (including duplicates).
#[derive(Default)]
pub(crate) struct ProbeRecorder<'a> {
    probes: &'a [Probe],
    order: Vec<usize>,
    values: Vec<Option<i128>>,
}

impl<'a> ProbeRecorder<'a> {
    pub(crate) fn new(probes: &'a [Probe]) -> Result<Self> {
        let mut order = crate::buffer(probes.len())?;
        order.extend(0..probes.len());
        order.sort_unstable_by_key(|&index| Self::key(&probes[index]));
        let mut values = crate::buffer(probes.len())?;
        values.resize(probes.len(), None);
        Ok(Self {
            probes,
            order,
            values,
        })
    }

    /// Whether no tap is requested, so execution order is free.
    pub(crate) fn is_empty(&self) -> bool {
        self.probes.is_empty()
    }

    fn key(probe: &Probe) -> (usize, u32, &str) {
        (probe.position as usize, probe.layer, &probe.path)
    }

    pub(crate) fn last_position(&self, layer: u32) -> Option<usize> {
        self.probes
            .iter()
            .filter(|probe| probe.layer == layer)
            .map(|probe| probe.position as usize)
            .max()
    }

    pub(crate) fn site(&mut self, position: usize, layer: u32) -> ProbeSite<'_, 'a> {
        ProbeSite {
            recorder: self,
            position,
            layer,
        }
    }

    pub(crate) fn compare(&self) -> Result<()> {
        for (index, (probe, value)) in self.probes.iter().zip(&self.values).enumerate() {
            if !value.is_some_and(|value| {
                (value < 0) == probe.negative && value.unsigned_abs() == probe.magnitude
            }) {
                return Err(Error::ProbeMismatch { index });
            }
        }
        Ok(())
    }
}

pub(crate) struct ProbeSite<'a, 'b> {
    recorder: &'a mut ProbeRecorder<'b>,
    position: usize,
    layer: u32,
}

impl ProbeSite<'_, '_> {
    fn range(&self, path: &str) -> std::ops::Range<usize> {
        let key = (self.position, self.layer, path);
        let recorder = &self.recorder;
        let start = recorder
            .order
            .partition_point(|&i| ProbeRecorder::key(&recorder.probes[i]) < key);
        let end = start
            + recorder.order[start..]
                .partition_point(|&i| ProbeRecorder::key(&recorder.probes[i]) == key);
        start..end
    }

    pub(crate) fn requested(&self, path: &str) -> bool {
        !self.range(path).is_empty()
    }

    /// Read only the requested coordinates at this actual execution site.
    pub(crate) fn record(&mut self, path: &str, value: impl Fn(&[u32]) -> Option<i128>) {
        for i in self.range(path) {
            let index = self.recorder.order[i];
            self.recorder.values[index] = value(&self.recorder.probes[index].coordinates);
        }
    }
}

impl Encode for Probe {
    fn encode(&self, out: &mut Vec<u8>) {
        self.position.encode(out);
        self.layer.encode(out);
        VarU64(self.path.len() as u64).encode(out);
        out.extend_from_slice(self.path.as_bytes());
        encode_list(&self.coordinates, out);
        self.negative.encode(out);
        self.magnitude.encode(out);
    }
}
impl Decode for Probe {
    const MIN_ENCODED_LEN: usize = 27;
    fn decode(reader: &mut Reader<'_>) -> std::result::Result<Self, NbeError> {
        let value = Self {
            position: u32::decode(reader)?,
            layer: u32::decode(reader)?,
            path: BoundedString::<32>::decode(reader)?.into_inner(),
            coordinates: decode_list::<u32, 4>(reader)?,
            negative: bool::decode(reader)?,
            magnitude: u128::decode(reader)?,
        };
        value
            .validate()
            .map_err(|_| NbeError::InvalidValue("probe"))?;
        Ok(value)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Case {
    Sequence(Sequence),
    Generate {
        prompt: Vec<u32>,
        limit: u32,
        mode: Mode,
    },
    Choices {
        prefix: Vec<u32>,
        alternatives: Vec<u32>,
    },
}

impl Case {
    /// Count independent malformed arguments after bounded Case decoding.
    /// A too-short context is itself a defect; a boundary that would be
    /// valid for the shortest legal context need not be changed as well.
    fn malformed_defects(&self) -> usize {
        fn ids_defects(ids: &[u32], min: usize, max: usize) -> usize {
            usize::from(!(min..=max).contains(&ids.len()))
                + ids.iter().filter(|&&id| id as usize >= crate::V).count()
        }
        match self {
            Self::Sequence(sequence) => {
                ids_defects(&sequence.ids, 2, T)
                    + usize::from(
                        sequence.first == 0 || sequence.first as usize >= sequence.ids.len().max(2),
                    )
            }
            Self::Generate { prompt, limit, .. } => {
                ids_defects(prompt, 1, T - 1)
                    + usize::from(*limit == 0 || *limit as usize > T - prompt.len().clamp(1, T - 1))
            }
            Self::Choices {
                prefix,
                alternatives,
            } => {
                ids_defects(prefix, 1, T - 1)
                    + ids_defects(alternatives, 2, 32)
                    + alternatives
                        .iter()
                        .enumerate()
                        .filter(|(i, id)| alternatives[..*i].contains(id))
                        .count()
            }
        }
    }
}

impl Encode for Case {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Sequence(sequence) => {
                0u8.encode(out);
                sequence.encode(out);
            }
            Self::Generate {
                prompt,
                limit,
                mode,
            } => {
                1u8.encode(out);
                encode_list(prompt, out);
                limit.encode(out);
                mode.encode(out);
            }
            Self::Choices {
                prefix,
                alternatives,
            } => {
                2u8.encode(out);
                encode_list(prefix, out);
                encode_list(alternatives, out);
            }
        }
    }
}
impl Decode for Case {
    const MIN_ENCODED_LEN: usize = 1;
    fn decode(reader: &mut Reader<'_>) -> std::result::Result<Self, NbeError> {
        CaseRecord::read(reader)?.into_owned()
    }
}

// Borrowed wire fields keep the grammar in one place for standalone Case
// decoding and for the deferred-allocation Vector decoder.
enum CaseRecord<'a> {
    Sequence(&'a [u8], u32),
    Generate(&'a [u8], u32, Mode),
    Choices(&'a [u8], &'a [u8]),
}

impl<'a> CaseRecord<'a> {
    fn read(reader: &mut Reader<'a>) -> std::result::Result<Self, NbeError> {
        match u8::decode(reader)? {
            0 => Ok(Self::Sequence(read_ids(reader, T)?, u32::decode(reader)?)),
            1 => Ok(Self::Generate(
                read_ids(reader, T)?,
                u32::decode(reader)?,
                Mode::decode(reader)?,
            )),
            2 => Ok(Self::Choices(read_ids(reader, T)?, read_ids(reader, 32)?)),
            tag => Err(NbeError::UnknownEnumTag(tag)),
        }
    }

    fn into_owned(self) -> std::result::Result<Case, NbeError> {
        match self {
            Self::Sequence(ids, first) => Ok(Case::Sequence(Sequence {
                ids: owned_ids(ids)?,
                first,
            })),
            Self::Generate(prompt, limit, mode) => Ok(Case::Generate {
                prompt: owned_ids(prompt)?,
                limit,
                mode,
            }),
            Self::Choices(prefix, alternatives) => Ok(Case::Choices {
                prefix: owned_ids(prefix)?,
                alternatives: owned_ids(alternatives)?,
            }),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    MalformedInput,
    InvalidWeight,
    ArithmeticOrShape,
}
nacre_codec::impl_nbe_enum!(Failure { 0 => MalformedInput, 1 => InvalidWeight, 2 => ArithmeticOrShape });

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    Loss { loss: u64 },
    Generation(Generation),
    Choices { masses: Vec<u32>, sum: u64 },
    Failure(Failure),
}

fn validate_masses(masses: &[u32], sum: u64) -> bool {
    (2..=32).contains(&masses.len())
        && masses.iter().all(|&e| e <= P as u32)
        && masses.contains(&(P as u32))
        && sum == masses.iter().map(|&e| u64::from(e)).sum::<u64>()
}

impl Encode for Answer {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Loss { loss } => {
                0u8.encode(out);
                loss.encode(out);
            }
            Self::Generation(generation) => {
                1u8.encode(out);
                generation.encode(out);
            }
            Self::Choices { masses, sum } => {
                2u8.encode(out);
                encode_list(masses, out);
                sum.encode(out);
            }
            Self::Failure(failure) => {
                3u8.encode(out);
                failure.encode(out);
            }
        }
    }
}
impl Decode for Answer {
    const MIN_ENCODED_LEN: usize = 2;
    fn decode(reader: &mut Reader<'_>) -> std::result::Result<Self, NbeError> {
        AnswerRecord::read(reader)?.into_owned()
    }
}

enum AnswerRecord<'a> {
    Loss(u64),
    Generation(&'a [u8], Reason),
    Choices(&'a [u8], u64),
    Failure(Failure),
}

impl<'a> AnswerRecord<'a> {
    fn read(reader: &mut Reader<'a>) -> std::result::Result<Self, NbeError> {
        match u8::decode(reader)? {
            0 => Ok(Self::Loss(u64::decode(reader)?)),
            1 => Ok(Self::Generation(
                read_ids(reader, T - 1)?,
                Reason::decode(reader)?,
            )),
            2 => Ok(Self::Choices(read_ids(reader, 32)?, u64::decode(reader)?)),
            3 => Ok(Self::Failure(Failure::decode(reader)?)),
            tag => Err(NbeError::UnknownEnumTag(tag)),
        }
    }

    fn into_owned(self) -> std::result::Result<Answer, NbeError> {
        match self {
            Self::Loss(loss) => Ok(Answer::Loss { loss }),
            Self::Generation(ids, reason) => {
                Ok(Answer::Generation(generation_from_ids(ids, reason)?))
            }
            Self::Choices(masses, sum) => {
                let masses = owned_ids(masses)?;
                if !validate_masses(&masses, sum) {
                    return Err(NbeError::InvalidValue("choice masses"));
                }
                Ok(Answer::Choices { masses, sum })
            }
            Self::Failure(failure) => Ok(Answer::Failure(failure)),
        }
    }
}

/// Format 1. Probes are kept in authored order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vector {
    pub manifest: Hash,
    pub job: Case,
    pub probes: Vec<Probe>,
    pub answer: Answer,
}

fn count_bytes(count: usize) -> u128 {
    u128::from((usize::BITS - count.leading_zeros()).max(1).div_ceil(7))
}

fn u32_list_bytes(count: usize) -> u128 {
    count_bytes(count) + 4 * count as u128
}

impl Vector {
    pub fn validate(&self) -> Result<()> {
        self.encoded_len().map(|_| ())
    }

    fn validate_fields(&self) -> Result<()> {
        if self.probes.len() > MAX_PROBES {
            return Err(Error::InvalidInput("probe count"));
        }
        // NBE list bounds apply even to jobs expected to fail.
        let bounded = match &self.job {
            Case::Sequence(sequence) => sequence.ids.len() <= T,
            Case::Generate { prompt, .. } => prompt.len() <= T,
            Case::Choices {
                prefix,
                alternatives,
            } => prefix.len() <= T && alternatives.len() <= 32,
        };
        if !bounded {
            return Err(Error::InvalidInput("vector case length"));
        }
        if matches!(self.answer, Answer::Failure(_)) {
            if self.probes.is_empty() {
                return Ok(());
            }
            return Err(Error::InvalidInput("failure vector has probes"));
        }
        let evaluated = match (&self.job, &self.answer) {
            (Case::Sequence(sequence), Answer::Loss { .. }) => {
                sequence.validate()?;
                sequence.ids.len() - 1
            }
            (Case::Generate { prompt, limit, .. }, Answer::Generation(generation)) => {
                validate_generation(prompt, *limit)?;
                validate_ids(&generation.ids, 1, *limit as usize)?;
                let last = generation.ids[generation.ids.len() - 1];
                if generation.ids[..generation.ids.len() - 1]
                    .iter()
                    .any(|id| STOPS.contains(id))
                    || (generation.reason == Reason::Stop) != STOPS.contains(&last)
                    || generation.reason == Reason::Length
                        && generation.ids.len() != *limit as usize
                {
                    return Err(Error::InvalidInput("generation answer"));
                }
                prompt.len() + generation.ids.len() - 1
            }
            (
                Case::Choices {
                    prefix,
                    alternatives,
                },
                Answer::Choices { masses, sum },
            ) => {
                ChoiceJob {
                    prefix,
                    alternatives,
                }
                .validate()?;
                if masses.len() != alternatives.len() || !validate_masses(masses, *sum) {
                    return Err(Error::InvalidInput("choice answer"));
                }
                prefix.len()
            }
            _ => return Err(Error::InvalidInput("vector answer tag")),
        };
        for probe in &self.probes {
            probe.validate()?;
            if probe.position as usize >= evaluated {
                return Err(Error::InvalidInput("unevaluated probe position"));
            }
        }
        Ok(())
    }

    /// Validate the definition against the model layout. For negative
    /// fixtures, check the malformed-argument class here; model and runtime
    /// failure classes additionally require resolved weights and execution.
    pub fn validate_for_config(&self, config: &Config) -> Result<()> {
        config
            .validate()
            .map_err(|_| Error::Shape("probe model config"))?;
        self.validate()?;
        if let Answer::Failure(failure) = self.answer {
            match (self.job.malformed_defects(), failure) {
                (1, Failure::MalformedInput) => (),
                (0, Failure::InvalidWeight | Failure::ArithmeticOrShape) => (),
                _ => return Err(Error::Fixture("malformed job defect or failure class")),
            }
        }
        for probe in &self.probes {
            probe.validate_address(config)?;
        }
        Ok(())
    }

    /// Verify a portable fixture against an immutable, fully weight-validated
    /// snapshot. QuantizedWeights binds the canonical manifest and chunks.
    pub fn verify(&self, scorer: &Scorer<impl Projector>) -> Result<()> {
        self.check_model(scorer.quantized_weights().model_hash(), scorer.config())?;
        // The layout check above already established exactly one malformed
        // argument for a class-0 fixture. This snapshot has valid weights.
        if matches!(self.answer, Answer::Failure(Failure::MalformedInput)) {
            return self.check_failure(Failure::MalformedInput);
        }
        if matches!(self.answer, Answer::Failure(Failure::InvalidWeight)) {
            return Err(Error::Fixture("model has no invalid weight"));
        }
        let mut probes = ProbeRecorder::new(&self.probes)?;
        let result = scorer.evaluate_case(&self.job, &mut probes);
        self.check_result(result)?;
        scorer
            .evaluate_draft(&self.job, &self.answer, &mut probes)
            .map_err(|error| {
                if error.vector_failure().is_some() {
                    Error::Fixture("draft evaluation failed")
                } else {
                    error
                }
            })?;
        probes.compare()
    }

    /// Resolve a manifest and its canonical fields from the store. A
    /// negative fixture with an invalid weight still needs all its other
    /// fields to be available and valid before its class can be confirmed.
    pub fn verify_from_store(&self, store: &Store, manifest: &Manifest) -> Result<()> {
        self.check_model(manifest.model_hash(), manifest.config())?;
        if matches!(self.answer, Answer::Failure(_)) {
            let failure = self.preflight_failure(manifest, |digest, elements| {
                store
                    .read_field(digest, elements)
                    .map_err(|error| match error {
                        nacre_store::Error::Allocation(message) => Error::Allocation(message),
                        _ => Error::Projection("fixture chunk unavailable"),
                    })
            })?;
            if let Some(class) = failure {
                return self.check_failure(class);
            }
        }
        match Scorer::from_store(store, manifest) {
            Ok(scorer) => self.verify(&scorer),
            Err(error) => self.check_result(Err(error)),
        }
    }

    /// Check a single-defect input, weight or field-shape failure against
    /// raw fixture chunks resolved by the author. This also supports
    /// nonfinite binary32 words, which cannot be ingested into a canonical
    /// 02 store. The field reader must supply the exact bytes for each
    /// digest, within the maximum field byte bound. Runtime arithmetic or
    /// shape failures are checked by execution via `verify` or
    /// `verify_from_store` after successful preflight.
    pub fn verify_preflight_failure(
        &self,
        manifest: &Manifest,
        read_field: impl FnMut(Hash, usize) -> Result<Vec<u8>>,
    ) -> Result<()> {
        self.check_model(manifest.model_hash(), manifest.config())?;
        if !matches!(self.answer, Answer::Failure(_)) {
            return Err(Error::Fixture("expected a failure fixture"));
        }
        let class = self
            .preflight_failure(manifest, read_field)?
            .ok_or(Error::Fixture("no preflight defect"))?;
        self.check_failure(class)
    }

    fn preflight_failure(
        &self,
        manifest: &Manifest,
        read_field: impl FnMut(Hash, usize) -> Result<Vec<u8>>,
    ) -> Result<Option<Failure>> {
        let (weight_defects, shape_defects) = count_model_defects(manifest, read_field)?;
        match (self.job.malformed_defects(), weight_defects, shape_defects) {
            (1, 0, 0) => Ok(Some(Failure::MalformedInput)),
            (0, 1, 0) => Ok(Some(Failure::InvalidWeight)),
            (0, 0, 1) => Ok(Some(Failure::ArithmeticOrShape)),
            (0, 0, 0) => Ok(None),
            _ => Err(Error::Fixture("multiple fixture defects")),
        }
    }

    fn check_model(&self, hash: Hash, config: &Config) -> Result<()> {
        if self.manifest != hash {
            return Err(Error::Fixture("manifest mismatch"));
        }
        self.validate_for_config(config)
            .map_err(|error| match error {
                Error::Fixture(_) => error,
                error if error.is_local_failure() => error,
                _ => Error::Fixture("invalid vector definition"),
            })
    }

    fn check_failure(&self, actual: Failure) -> Result<()> {
        if self.answer != Answer::Failure(actual) {
            return Err(Error::Fixture("failure class mismatch"));
        }
        Ok(())
    }

    fn check_result(&self, result: Result<Answer>) -> Result<()> {
        match result {
            Ok(actual) if self.answer == actual => Ok(()),
            Ok(_) => Err(Error::Fixture("answer mismatch")),
            // Preflight has established that no input or weight defect can
            // account for a portable failure. Only an actual deterministic
            // checked arithmetic or shape error can establish class 2.
            Err(error) => match error.vector_failure() {
                Some(Failure::ArithmeticOrShape) => self.check_failure(Failure::ArithmeticOrShape),
                Some(_) => Err(Error::Fixture("unexpected evaluation failure")),
                None => Err(error),
            },
        }
    }

    /// Validate the complete record and calculate its exact wire length
    /// without building an intermediate encoding.
    pub fn encoded_len(&self) -> Result<usize> {
        if self.probes.len() > MAX_PROBES {
            return Err(Error::InvalidInput("probe count"));
        }
        // Every input length is a usize and the probe count is bounded;
        // the sum of all fixed-width wire fields fits in u128 on every host.
        let job_bytes = match &self.job {
            Case::Sequence(sequence) => 4 + u32_list_bytes(sequence.ids.len()),
            Case::Generate { prompt, mode, .. } => {
                5 + u32_list_bytes(prompt.len())
                    + if matches!(mode, Mode::Seeded(_)) {
                        32
                    } else {
                        0
                    }
            }
            Case::Choices {
                prefix,
                alternatives,
            } => u32_list_bytes(prefix.len()) + u32_list_bytes(alternatives.len()),
        };
        let mut size = 34 + 1 + job_bytes + count_bytes(self.probes.len());
        for probe in &self.probes {
            size += 25
                + count_bytes(probe.path.len())
                + probe.path.len() as u128
                + u32_list_bytes(probe.coordinates.len());
        }
        size += 1 + match &self.answer {
            Answer::Loss { .. } => 8,
            Answer::Generation(generation) => 1 + u32_list_bytes(generation.ids.len()),
            Answer::Choices { masses, .. } => 8 + u32_list_bytes(masses.len()),
            Answer::Failure(_) => 1,
        };
        if size > MAX_VECTOR_BYTES as u128 {
            return Err(Error::InvalidInput("vector bytes"));
        }
        self.validate_fields()?;
        Ok(size as usize)
    }

    /// Checked standalone encoding. The infallible NBE Encode trait requires
    /// its caller to supply an already validated value.
    pub fn encode_checked(&self) -> Result<Vec<u8>> {
        let size = self.encoded_len()?;
        let mut bytes = crate::buffer(size)?;
        self.encode(&mut bytes);
        debug_assert_eq!(size, bytes.len());
        Ok(bytes)
    }

    pub fn id(&self) -> Result<Hash> {
        Ok(h(HashContext::ScoreVector, &self.encode_checked()?))
    }
}

fn count_model_defects(
    manifest: &Manifest,
    mut read_field: impl FnMut(Hash, usize) -> Result<Vec<u8>>,
) -> Result<(usize, usize)> {
    let mut weight_defects = 0usize;
    let mut shape_defects = 0usize;
    for (&digest, &elements) in manifest.fields() {
        let bytes = read_field(digest, elements)?;
        if bytes.len() > nacre_store::CHUNK_BYTES || h(HashContext::Chunk, &bytes) != digest {
            return Err(Error::Projection("fixture chunk unavailable"));
        }
        // The digest is authenticated even for an intentionally malformed
        // raw field. An incorrect implied length is a shape defect, while
        // each invalid complete word is independently a weight defect.
        let wrong_length = bytes.len() != elements * 4;
        let invalid = if nacre_store::validate_scored_bytes(&bytes).is_err() {
            bytes
                .as_chunks::<4>()
                .0
                .iter()
                .filter(|&&word| crate::weights::decode_weight(u32::from_le_bytes(word)).is_err())
                .count()
        } else {
            0
        };
        if wrong_length || invalid != 0 {
            // A repeated digest occupies distinct logical locations. Count
            // its bad cells or shapes at every occurrence in the manifest.
            let occurrences = manifest
                .tensors()
                .iter()
                .flat_map(|tensor| tensor.chunks())
                .filter(|&&chunk| chunk == digest)
                .count();
            weight_defects = weight_defects.saturating_add(invalid.saturating_mul(occurrences));
            if wrong_length {
                shape_defects = shape_defects.saturating_add(occurrences);
            }
        }
    }
    Ok((weight_defects, shape_defects))
}

impl Encode for Vector {
    fn encode(&self, out: &mut Vec<u8>) {
        1u16.encode(out);
        self.manifest.encode(out);
        self.job.encode(out);
        encode_list(&self.probes, out);
        self.answer.encode(out);
    }
}
impl Decode for Vector {
    const MIN_ENCODED_LEN: usize = 38;
    const MAX_ENCODED_LEN: usize = MAX_VECTOR_BYTES;
    fn decode(reader: &mut Reader<'_>) -> std::result::Result<Self, NbeError> {
        // An embedded Vector may be followed by other records. Decode only
        // within its own byte budget and advance the outer reader on success.
        let bytes = reader.remaining_bytes();
        let mut limited = Reader::new(&bytes[..bytes.len().min(MAX_VECTOR_BYTES)]);
        let value = Self::decode_bounded(&mut limited)?;
        reader.take(bytes.len().min(MAX_VECTOR_BYTES) - limited.remaining())?;
        Ok(value)
    }
}

impl Vector {
    fn decode_bounded(reader: &mut Reader<'_>) -> std::result::Result<Self, NbeError> {
        let version = u16::decode(reader)?;
        if version != 1 {
            return Err(NbeError::UnsupportedVersion {
                expected: 1,
                actual: version,
            });
        }
        let manifest = Hash::decode(reader)?;
        let job = CaseRecord::read(reader)?;
        let probes = decode_list::<Probe, MAX_PROBES>(reader)?;
        let answer = AnswerRecord::read(reader)?;
        let value = Self {
            manifest,
            job: job.into_owned()?,
            probes,
            answer: answer.into_owned()?,
        };
        value
            .validate_fields()
            .map_err(|_| NbeError::InvalidValue("score vector"))?;
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use nacre_model::Weights;

    use super::*;

    fn witness_weights() -> Weights {
        let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
        for name in ["embed_tokens.weight", "norm.weight", "lm_head.weight"] {
            weights.tensor_mut(name).unwrap()[0] = 1.0;
        }
        weights
    }

    fn probe(position: u32, layer: u32, path: &str, coordinates: &[u32], value: i128) -> Probe {
        Probe {
            position,
            layer,
            path: path.into(),
            coordinates: coordinates.to_vec(),
            negative: value < 0,
            magnitude: value.unsigned_abs(),
        }
    }

    #[test]
    fn loss_vector_nbe() {
        let value = Vector {
            manifest: [0; 32],
            job: Case::Sequence(Sequence {
                ids: vec![0, 0],
                first: 1,
            }),
            probes: vec![],
            answer: Answer::Loss { loss: 51326602525 },
        };
        let bytes = value.encode_to_vec();
        assert_eq!(bytes.len(), 58);
        assert_eq!(Vector::decode_exact(&bytes).unwrap(), value);
        assert_eq!(&bytes[..2], &[1, 0]);
        assert_eq!(
            &bytes[34..49],
            &[0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]
        );
        assert_eq!(
            value.id().unwrap(),
            nacre_codec::hash_object(HashContext::ScoreVector, &value)
        );
    }

    #[test]
    fn vector_validates_layers_above_4096() {
        let mut config = Config::nacre_tiny();
        let new_layers = (config.n..4_098)
            .map(|layer| config.initial_layer(layer))
            .collect::<Vec<_>>();
        config.layers.extend(new_layers);
        config.n = config.layers.len();
        let vector = Vector {
            manifest: [0; 32],
            job: Case::Sequence(Sequence {
                ids: vec![0, 1],
                first: 1,
            }),
            probes: vec![probe(0, 4_097, "kda.state", &[0, 0, 0], 0)],
            answer: Answer::Loss {
                loss: 51_326_602_525,
            },
        };
        vector.validate_for_config(&config).unwrap();
        assert!(vector.validate_for_config(&Config::nacre_tiny()).is_err());
    }

    #[test]
    fn other_tags_and_probe_order() {
        let probes = vec![
            Probe {
                position: 0,
                layer: MODEL_WIDE,
                path: "logit".into(),
                coordinates: vec![0],
                negative: true,
                magnitude: 42,
            },
            Probe {
                position: 0,
                layer: 0,
                path: "kda.state".into(),
                coordinates: vec![1, 7, 7],
                negative: false,
                magnitude: 0,
            },
        ];
        for (job, answer) in [
            (
                Case::Generate {
                    prompt: vec![0],
                    limit: 1,
                    mode: Mode::Seeded([0; 32]),
                },
                Answer::Generation(Generation {
                    ids: vec![STOPS[0]],
                    reason: Reason::Stop,
                }),
            ),
            (
                Case::Choices {
                    prefix: vec![0],
                    alternatives: vec![1, 0],
                },
                Answer::Choices {
                    masses: vec![0, P as u32],
                    sum: P as u64,
                },
            ),
        ] {
            let value = Vector {
                manifest: [0; 32],
                job,
                probes: probes.clone(),
                answer,
            };
            assert_eq!(Vector::decode_exact(&value.encode_to_vec()).unwrap(), value);
            value.validate_for_config(&Config::nacre_tiny()).unwrap();
        }
    }

    #[test]
    fn python_job_vectors_and_embedded_boundaries() {
        let fixture = include_str!("../tests/fixtures/job-vectors.tsv");
        let hex = |s: &str| {
            s.as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        };
        let mut bytes = Vec::new();
        let mut vectors = Vec::new();
        for line in fixture.lines().filter(|line| !line.starts_with('#')) {
            let mut fields = line.split('\t');
            let name = fields.next().unwrap();
            let wire = hex(fields.next().unwrap());
            let id = hex(fields.next().unwrap());
            assert!(fields.next().is_none());
            let value = Vector::decode_exact(&wire).unwrap();
            assert_eq!(value.encoded_len().unwrap(), wire.len(), "{name}");
            assert_eq!(value.encode_checked().unwrap(), wire, "{name}");
            assert_eq!(value.id().unwrap().as_slice(), id, "{name}");
            bytes.extend_from_slice(&wire);
            vectors.push(value);
        }
        assert_eq!(vectors.len(), 8);
        let genesis = Scorer::from_weights(&Weights::zero(Config::nacre_tiny()).unwrap()).unwrap();
        let patched = Scorer::from_weights(&witness_weights()).unwrap();
        for vector in &vectors[..4] {
            vector.verify(&genesis).unwrap();
            assert!(vector.verify(&patched).is_err());
        }
        for vector in &vectors[4..] {
            vector.verify(&patched).unwrap();
            assert!(vector.verify(&genesis).is_err());
        }
        let mut reader = Reader::new(&bytes);
        for vector in &vectors {
            assert_eq!(Vector::decode(&mut reader).unwrap(), *vector);
        }
        assert_eq!(reader.remaining(), 0);
        // Truncate the seeded Mode's 32-byte payload by one byte.
        let seeded = &vectors[3].encode_checked().unwrap();
        assert!(matches!(
            Vector::decode_exact(&seeded[..76]),
            Err(NbeError::UnexpectedEof { .. })
        ));

        let mut wire = vectors[0].encode_checked().unwrap();
        let exact = wire.len();
        wire.resize(MAX_VECTOR_BYTES + 1, 0);
        assert!(matches!(
            Vector::decode_exact(&wire),
            Err(NbeError::LengthLimit { .. })
        ));
        assert!(matches!(
            nacre_codec::decode_exact::<Vector>(&wire),
            Err(NbeError::LengthLimit { .. })
        ));
        assert!(matches!(
            Vector::decode_exact(&wire[..MAX_VECTOR_BYTES]),
            Err(NbeError::TrailingBytes(_))
        ));
        let mut reader = Reader::new(&wire);
        assert_eq!(Vector::decode(&mut reader).unwrap(), vectors[0]);
        assert_eq!(reader.remaining(), wire.len() - exact);
    }

    #[test]
    fn overlong_combined_job_and_answer_are_rejected_before_owned_id_lists() {
        let vector = Vector {
            manifest: [0; 32],
            job: Case::Generate {
                prompt: vec![0; T],
                limit: (T - 1) as u32,
                mode: Mode::Greedy,
            },
            probes: vec![],
            answer: Answer::Generation(Generation {
                ids: vec![0; T - 1],
                reason: Reason::Length,
            }),
        };
        assert_eq!(
            vector.encoded_len(),
            Err(Error::InvalidInput("vector bytes"))
        );
        assert!(vector.encode_checked().is_err());
        assert!(vector.id().is_err());
        // Intentionally construct malformed wire using the infallible
        // encoding primitive, as an untrusted author could do.
        let wire = vector.encode_to_vec();
        assert!(wire.len() > MAX_VECTOR_BYTES);
        assert!(matches!(
            Vector::decode_exact(&wire),
            Err(NbeError::LengthLimit { .. })
        ));
        let mut reader = Reader::new(&wire);
        assert!(matches!(
            Vector::decode(&mut reader),
            Err(NbeError::UnexpectedEof { .. })
        ));
        assert_eq!(reader.remaining(), wire.len());
    }

    #[test]
    fn probe_count_and_sign_boundaries() {
        let probe = Probe {
            position: 0,
            layer: MODEL_WIDE,
            path: "logit".into(),
            coordinates: vec![0],
            negative: false,
            magnitude: 0,
        };
        let mut vector = Vector {
            manifest: [0; 32],
            job: Case::Sequence(Sequence {
                ids: vec![0, 0],
                first: 1,
            }),
            probes: vec![probe.clone(); MAX_PROBES],
            answer: Answer::Loss { loss: 0 },
        };
        let bytes = vector.encode_checked().unwrap();
        assert_eq!(Vector::decode_exact(&bytes).unwrap(), vector);
        vector.probes.push(probe);
        assert!(vector.encode_checked().is_err());
        assert!(matches!(
            Vector::decode_exact(&vector.encode_to_vec()),
            Err(NbeError::LengthLimit { .. })
        ));
        vector.probes.pop();
        vector.probes[0].negative = true;
        assert!(vector.encode_checked().is_err());
        assert!(Vector::decode_exact(&vector.encode_to_vec()).is_err());
    }

    #[test]
    fn malformed_job_can_be_a_failure_but_invalid_nbe_cannot() {
        let mut value = Vector {
            manifest: [0; 32],
            job: Case::Sequence(Sequence {
                ids: vec![crate::V as u32],
                first: 0,
            }),
            probes: vec![],
            answer: Answer::Failure(Failure::MalformedInput),
        };
        assert_eq!(Vector::decode_exact(&value.encode_to_vec()).unwrap(), value);
        value.answer = Answer::Loss { loss: 0 };
        assert!(Vector::decode_exact(&value.encode_to_vec()).is_err());
        let mut probe = Probe {
            position: 0,
            layer: MODEL_WIDE,
            path: "logit".into(),
            coordinates: vec![0],
            negative: true,
            magnitude: 0,
        };
        assert!(Probe::decode_exact(&probe.encode_to_vec()).is_err());
        probe.negative = false;
        probe.path = "unknown".into();
        assert!(Probe::decode_exact(&probe.encode_to_vec()).is_err());
    }

    #[test]
    fn portable_input_failure() {
        let scorer = Scorer::from_weights(&Weights::zero(Config::nacre_tiny()).unwrap()).unwrap();
        let case = [2, 0, 2, 0, 0, 0, 0, 1, 0, 0, 0];
        let job = Case::decode_exact(&case).unwrap();
        assert_eq!(
            job,
            Case::Choices {
                prefix: vec![],
                alternatives: vec![0, 1]
            }
        );
        let mut vector = Vector {
            manifest: scorer.quantized_weights().model_hash(),
            job,
            probes: vec![],
            answer: Answer::Failure(Failure::MalformedInput),
        };
        let bytes = vector.encode_checked().unwrap();
        assert_eq!(&bytes[34..], &[case.as_slice(), &[0, 3, 0]].concat());
        Vector::decode_exact(&bytes)
            .unwrap()
            .verify(&scorer)
            .unwrap();
        vector
            .probes
            .push(probe(0, MODEL_WIDE, "embedding", &[0], 0));
        assert!(vector.encode_checked().is_err());
        assert!(Vector::decode_exact(&vector.encode_to_vec()).is_err());
        assert!(vector.verify(&scorer).is_err());
        vector.probes.clear();
        for class in [Failure::InvalidWeight, Failure::ArithmeticOrShape] {
            vector.answer = Answer::Failure(class);
            // Framing permits all three classes. The resolved job must
            // establish the applicable one.
            assert_eq!(
                Vector::decode_exact(&vector.encode_checked().unwrap()).unwrap(),
                vector
            );
            assert!(vector.validate_for_config(scorer.config()).is_err());
            assert!(vector.verify(&scorer).is_err());
        }

        let valid_case = [&[2, 1, 0, 0, 0, 0][..], &case[2..]].concat();
        vector.job = Case::decode_exact(&valid_case).unwrap();
        for class in [
            Failure::MalformedInput,
            Failure::InvalidWeight,
            Failure::ArithmeticOrShape,
        ] {
            vector.answer = Answer::Failure(class);
            assert!(vector.verify(&scorer).is_err());
        }
        vector.job = Case::Choices {
            prefix: vec![],
            alternatives: vec![0, 0],
        };
        vector.answer = Answer::Failure(Failure::MalformedInput);
        let parsed = Vector::decode_exact(&vector.encode_checked().unwrap()).unwrap();
        assert!(parsed.verify(&scorer).is_err());

        let overlong = [&[2, 0, 0x21][..], &[0; 33 * 4]].concat();
        assert!(matches!(
            Case::decode_exact(&overlong),
            Err(NbeError::LengthLimit {
                length: 33,
                max: 32
            })
        ));
        let wire = [&bytes[..34], &overlong, &[0, 3, 0]].concat();
        assert!(matches!(
            Vector::decode_exact(&wire),
            Err(NbeError::LengthLimit {
                length: 33,
                max: 32
            })
        ));
    }

    #[test]
    fn portable_model_failures() {
        struct Scratch(std::path::PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                std::fs::remove_dir_all(&self.0).unwrap();
            }
        }
        let path = std::env::temp_dir().join(format!("nacre-vector-{}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        let scratch = Scratch(path);
        let store = Store::open(&scratch.0).unwrap();
        let mut weights = witness_weights();
        let good = store.ingest(&weights).unwrap();
        let job = Case::Choices {
            prefix: vec![0],
            alternatives: vec![0, 2],
        };
        let mut vector = Vector {
            manifest: good.model_hash(),
            job: job.clone(),
            probes: vec![],
            answer: Answer::Choices {
                masses: vec![P as u32, 19675873],
                sum: P as u64 + 19675873,
            },
        };
        vector.verify_from_store(&store, &good).unwrap();

        vector.job = Case::Choices {
            prefix: vec![],
            alternatives: vec![0, 2],
        };
        vector.answer = Answer::Failure(Failure::MalformedInput);
        vector.verify_from_store(&store, &good).unwrap();

        // The exact binary32 value is invalid before rounding, even in a
        // model whose configuration and all other weights are valid.
        weights.tensor_mut("norm.weight").unwrap()[0] = f32::from_bits(0x4180_0001);
        let bad = store.ingest(&weights).unwrap();
        assert!(vector.verify_from_store(&store, &bad).is_err());
        vector.manifest = bad.model_hash();
        assert!(vector.verify_from_store(&store, &bad).is_err()); // Two defects.
        vector.job = job.clone();
        vector.answer = Answer::Failure(Failure::InvalidWeight);
        vector.verify_from_store(&store, &bad).unwrap();
        let repeated_digest = bad.tensor("norm.weight").unwrap().chunks()[0];
        let repeated = Manifest::build(bad.config().clone(), |spec, _, j| {
            if spec.name == "layers.0.input_layernorm.weight" {
                Ok(repeated_digest)
            } else {
                Ok(bad.tensor(&spec.name).unwrap().chunks()[j])
            }
        })
        .unwrap();
        vector.manifest = repeated.model_hash();
        assert!(vector.verify_from_store(&store, &repeated).is_err());
        vector.manifest = bad.model_hash();
        vector.answer = Answer::Failure(Failure::ArithmeticOrShape);
        assert!(vector.verify_from_store(&store, &bad).is_err());

        weights.tensor_mut("norm.weight").unwrap()[1] = -17.0;
        let multiple = store.ingest(&weights).unwrap();
        vector.manifest = multiple.model_hash();
        vector.answer = Answer::Failure(Failure::InvalidWeight);
        assert!(vector.verify_from_store(&store, &multiple).is_err());

        // Nonfinite fixture content is supplied by digest directly, since
        // it cannot be installed into a canonical chunk store.
        let replace_norm = |digest| {
            Manifest::build(good.config().clone(), |spec, _, j| {
                if spec.name == "norm.weight" {
                    Ok(digest)
                } else {
                    Ok(good.tensor(&spec.name).unwrap().chunks()[j])
                }
            })
            .unwrap()
        };
        let mut raw = vec![0; weights.config().h * 4];
        raw[..4].copy_from_slice(&f32::NAN.to_bits().to_le_bytes());
        let digest = h(HashContext::Chunk, &raw);
        let nonfinite = replace_norm(digest);
        vector.manifest = nonfinite.model_hash();
        vector
            .verify_preflight_failure(&nonfinite, |hash, elements| {
                if hash == digest {
                    Ok(raw.clone())
                } else {
                    Ok(store.read_field(hash, elements).unwrap())
                }
            })
            .unwrap();
        let error = vector.verify_from_store(&store, &nonfinite).unwrap_err();
        assert!(error.is_local_failure());
        assert_eq!(error.vector_failure(), None);
        let error = vector
            .verify_preflight_failure(&nonfinite, |hash, elements| {
                if hash == digest {
                    Ok(vec![0; elements * 4])
                } else {
                    Ok(store.read_field(hash, elements).unwrap())
                }
            })
            .unwrap_err();
        assert!(error.is_local_failure());

        // A digest-bound raw field of the wrong implied length establishes
        // a shape defect. Authenticated bytes with a bad word as well have
        // two defects, and cannot establish either portable class.
        raw.truncate(raw.len() - 4);
        raw[..4].copy_from_slice(&2.0f32.to_bits().to_le_bytes());
        let digest = h(HashContext::Chunk, &raw);
        let shape = replace_norm(digest);
        vector.manifest = shape.model_hash();
        vector.answer = Answer::Failure(Failure::ArithmeticOrShape);
        vector
            .verify_preflight_failure(&shape, |hash, elements| {
                if hash == digest {
                    Ok(raw.clone())
                } else {
                    Ok(store.read_field(hash, elements).unwrap())
                }
            })
            .unwrap();
        vector.answer = Answer::Failure(Failure::InvalidWeight);
        assert!(
            vector
                .verify_preflight_failure(&shape, |hash, elements| {
                    if hash == digest {
                        Ok(raw.clone())
                    } else {
                        Ok(store.read_field(hash, elements).unwrap())
                    }
                })
                .is_err()
        );
        raw[..4].copy_from_slice(&f32::NAN.to_bits().to_le_bytes());
        let digest = h(HashContext::Chunk, &raw);
        let multiple = replace_norm(digest);
        vector.manifest = multiple.model_hash();
        for class in [Failure::ArithmeticOrShape, Failure::InvalidWeight] {
            vector.answer = Answer::Failure(class);
            assert!(
                vector
                    .verify_preflight_failure(&multiple, |hash, elements| {
                        if hash == digest {
                            Ok(raw.clone())
                        } else {
                            Ok(store.read_field(hash, elements).unwrap())
                        }
                    })
                    .is_err()
            );
        }

        // Even a malformed-input fixture must resolve every chunk before
        // it can establish that it has only one defect.
        vector.manifest = good.model_hash();
        vector.job = Case::Choices {
            prefix: vec![],
            alternatives: vec![0, 2],
        };
        vector.answer = Answer::Failure(Failure::MalformedInput);
        let chunk = good.tensor("norm.weight").unwrap().chunks()[0];
        std::fs::remove_file(store.chunk_path(chunk)).unwrap();
        let error = vector.verify_from_store(&store, &good).unwrap_err();
        assert!(error.is_local_failure());
        assert_eq!(error.vector_failure(), None);
    }

    #[test]
    fn probe_execution() {
        let weights = witness_weights();
        let scorer = Scorer::from_weights(&weights).unwrap();
        let mut vector = Vector {
            manifest: scorer.quantized_weights().model_hash(),
            job: Case::Choices {
                prefix: vec![0],
                alternatives: vec![5, 4],
            },
            probes: vec![
                // Authored order intentionally differs from execution order.
                probe(0, MODEL_WIDE, "sum", &[], 3048453276191),
                probe(0, 1, "router.weight", &[3], 335544320),
                probe(0, MODEL_WIDE, "mass", &[5], 19675873),
                probe(0, 0, "ffn.mix", &[2, 1], 268435188),
                probe(0, MODEL_WIDE, "hidden", &[0], 262112),
                probe(0, 0, "attn.mix", &[1, 2], 268435188),
                probe(0, 1, "router.id", &[3], 3),
                probe(0, 0, "kda.state", &[1, 7, 7], 0),
                probe(0, MODEL_WIDE, "embedding", &[0], 65536),
                probe(0, MODEL_WIDE, "logit", &[0], 262112),
                probe(0, MODEL_WIDE, "sum", &[], 3048453276191),
            ],
            answer: Answer::Choices {
                masses: vec![P as u32; 2],
                sum: 2 * P as u64,
            },
        };
        Vector::decode_exact(&vector.encode_checked().unwrap())
            .unwrap()
            .verify(&scorer)
            .unwrap();

        // Swap the expected marks while preserving the ordered addresses.
        let first = vector.probes[0].magnitude;
        vector.probes[0].magnitude = vector.probes[1].magnitude;
        vector.probes[1].magnitude = first;
        assert_eq!(
            vector.verify(&scorer),
            Err(Error::ProbeMismatch { index: 0 })
        );
        vector.probes[1].magnitude = vector.probes[0].magnitude;
        vector.probes[0].magnitude = first;
        vector.verify(&scorer).unwrap();

        vector.probes.push(probe(0, MODEL_WIDE, "nll", &[], 0));
        assert_eq!(
            vector.verify(&scorer),
            Err(Error::ProbeMismatch { index: 11 })
        );
        vector.probes.pop();
        vector
            .probes
            .push(probe(0, scorer.config().n as u32, "router.id", &[0], 0));
        // No t+1 token is known at the final choice position, so MTP did
        // not evaluate this pair, even though its layer and rank are valid.
        assert_eq!(
            vector.verify(&scorer),
            Err(Error::ProbeMismatch { index: 11 })
        );
        vector.probes.pop();
        vector.probes.push(probe(0, MODEL_WIDE, "logit", &[5], 0));
        vector.probes.last_mut().unwrap().negative = true;
        assert!(vector.verify(&scorer).is_err());
        assert!(Vector::decode_exact(&vector.encode_to_vec()).is_err());

        vector.probes.clear();
        vector.answer = Answer::Choices {
            masses: vec![P as u32, 0],
            sum: P as u64,
        };
        assert_eq!(
            vector.verify(&scorer),
            Err(Error::Fixture("answer mismatch"))
        );
    }

    #[test]
    fn scored_and_unscored_positions() {
        let scorer = Scorer::from_weights(&witness_weights()).unwrap();
        let mut vector = Vector {
            manifest: scorer.quantized_weights().model_hash(),
            job: Case::Sequence(Sequence {
                ids: vec![0, 0, 0, 0, 0],
                first: 2,
            }),
            probes: vec![
                probe(3, 3, "pool.score", &[0], 0),
                probe(1, MODEL_WIDE, "nll", &[], 34150315928),
                probe(0, MODEL_WIDE, "hidden", &[0], 262112),
                probe(3, 3, "pool.id", &[0], 0),
                probe(3, scorer.config().n as u32, "pool.id", &[0], 0),
                probe(0, scorer.config().n as u32, "router.id", &[7], 7),
            ],
            answer: Answer::Loss {
                loss: 3 * 34150315928,
            },
        };
        vector.verify(&scorer).unwrap();
        for path in ["nll", "sum", "logit", "mass"] {
            let coordinates: &[u32] = if matches!(path, "logit" | "mass") {
                &[0]
            } else {
                &[]
            };
            vector
                .probes
                .push(probe(0, MODEL_WIDE, path, coordinates, 0));
            assert_eq!(
                vector.verify(&scorer),
                Err(Error::ProbeMismatch { index: 6 })
            );
            vector.probes.pop();
        }
        vector
            .probes
            .push(probe(4, MODEL_WIDE, "hidden", &[0], 262112));
        assert!(vector.verify(&scorer).is_err());
    }

    #[test]
    fn generation_probes_and_bypassed_layers() {
        let mut weights = witness_weights();
        let h = weights.config().h;
        weights.tensor_mut("embed_tokens.weight").unwrap()[h] = -1.0;
        // A nontrivial corrected-score ordering must be recorded before
        // the selected experts are sorted into reduction order.
        weights
            .tensor_mut("layers.1.mlp.gate.e_score_correction_bias")
            .unwrap()[11] = 1.0;
        weights.append_bypassed_layers(1).unwrap();
        let scorer = Scorer::from_weights(&weights).unwrap();
        let mut vector = Vector {
            manifest: scorer.quantized_weights().model_hash(),
            job: Case::Generate {
                prompt: vec![1, 0],
                limit: 2,
                mode: Mode::Greedy,
            },
            probes: vec![
                probe(0, MODEL_WIDE, "embedding", &[0], -65536),
                probe(0, MODEL_WIDE, "hidden", &[0], -262112),
                probe(1, MODEL_WIDE, "logit", &[0], 262112),
                probe(2, MODEL_WIDE, "mass", &[0], i128::from(P)),
                probe(2, MODEL_WIDE, "sum", &[], 3048453276191),
                probe(1, 1, "router.id", &[0], 11),
                probe(1, 1, "router.id", &[1], 0),
                probe(2, scorer.config().n as u32, "router.id", &[7], 7),
            ],
            answer: Answer::Generation(Generation {
                ids: vec![0, 0],
                reason: Reason::Length,
            }),
        };
        vector.verify(&scorer).unwrap();
        vector.probes[0].negative = false;
        assert_eq!(
            vector.verify(&scorer),
            Err(Error::ProbeMismatch { index: 0 })
        );
        vector.probes[0].negative = true;
        // A bypassed main layer has no taps, even if a zero mark could be
        // fabricated from its untouched cache or zero weights.
        vector.probes.push(probe(1, 4, "kda.state", &[0, 0, 0], 0));
        assert!(vector.validate_for_config(scorer.config()).is_err());
        assert!(vector.verify(&scorer).is_err());
        vector.probes.pop();
        vector
            .probes
            .push(probe(3, MODEL_WIDE, "embedding", &[0], 65536));
        assert!(vector.verify(&scorer).is_err());
        vector.probes.pop();
        vector
            .probes
            .push(probe(1, MODEL_WIDE, "nll", &[], 34150315928));
        assert_eq!(
            vector.verify(&scorer),
            Err(Error::ProbeMismatch { index: 8 })
        );
    }

    #[test]
    fn evaluation_failure_classes() {
        use crate::{GroupProjector, ProjectionOutput, ProjectionWeights};

        // Projection unavailability may be recovered by the CPU. If the
        // local resources needed for that execution are unavailable too,
        // the fixture cannot be evaluated.
        struct UnavailableProjector(Error);
        impl Projector for UnavailableProjector {
            fn project(&self, _: ProjectionWeights<'_>, _: &[i32]) -> Result<ProjectionOutput> {
                Err(self.0.clone())
            }
        }
        let weights = witness_weights();
        let scorer = Scorer::new(
            &weights,
            UnavailableProjector(Error::Projection("device offline")),
        )
        .unwrap();
        let mut vector = Vector {
            manifest: scorer.quantized_weights().model_hash(),
            job: Case::Sequence(Sequence {
                ids: vec![0, 0],
                first: 1,
            }),
            probes: vec![probe(0, MODEL_WIDE, "logit", &[0], 262112)],
            answer: Answer::Loss { loss: 34150315928 },
        };
        vector.verify(&scorer).unwrap();
        let unavailable = Scorer::new(
            &weights,
            UnavailableProjector(Error::Allocation("device offline")),
        )
        .unwrap();
        let error = vector.verify(&unavailable).unwrap_err();
        assert_eq!(error, Error::Allocation("device offline"));
        assert!(error.is_local_failure());
        assert_eq!(error.vector_failure(), None);

        vector.probes.clear();
        vector.answer = Answer::Failure(Failure::ArithmeticOrShape);
        assert_eq!(vector.verify(&unavailable), Err(error));
        // Valid weights and a valid job do not establish class 2 by merely
        // claiming it. Exercise the result check at a checked kernel error
        // boundary, which need not construct an impossible canonical model.
        let cpu = Scorer::new(&weights, GroupProjector).unwrap();
        assert!(vector.verify(&cpu).is_err());
        for error in [
            Error::Shape("kernel dimensions"),
            Error::Domain("kernel divisor"),
            Error::Overflow("kernel result"),
        ] {
            assert_eq!(vector.check_result(Err(error)), Ok(()));
        }
        for error in [
            Error::Projection("device offline"),
            Error::Allocation("device offline"),
            Error::Encoding(NbeError::InvalidValue("parser")),
        ] {
            assert_eq!(vector.check_result(Err(error.clone())), Err(error));
        }
        assert!(
            vector
                .check_result(Err(Error::InvalidWeight("unverified weight")))
                .is_err()
        );
        assert!(
            vector
                .check_result(Err(Error::InvalidInput("unverified job")))
                .is_err()
        );
    }
}
