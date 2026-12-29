//! Trial timing, reveal binding and checked-parent conditions.

use std::ops::RangeInclusive;

use nacre_codec::{Decode, Encode, Error, Hash, HashContext, Reader, h};

pub const TRAINING_VERSION: u16 = 6;

/// Training grammar selected by the checked rules governing the trial.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u16)]
pub enum TrainingVersion {
    #[default]
    Prepared = TRAINING_VERSION,
    Active = 7,
}

impl TrainingVersion {
    pub fn wire_version(self) -> u16 {
        self as u16
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrialError {
    Schedule,
    Pending,
    Delay,
    Draw,
    Opening,
    ParentResult,
    ParentPosition,
    StaleStructure,
    ExamAttempts,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrialParameters {
    pub blocks: u64,
    pub register_blocks: u64,
    pub exam_delay: u64,
    pub burial: u64,
}

impl Default for TrialParameters {
    fn default() -> Self {
        Self {
            blocks: 18,
            register_blocks: 2,
            exam_delay: 2,
            burial: 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrialHeights {
    pub start: u64,
    pub close: u64,
    pub draw_input: u64,
    pub buried: u64,
    pub first_use: u64,
    pub landing: u64,
}

impl TrialParameters {
    pub fn opening(self, start: u64) -> Result<TrialHeights, TrialError> {
        self.opening_with_maturity(start, 100)
    }

    pub fn opening_with_maturity(
        self,
        start: u64,
        maturity: u64,
    ) -> Result<TrialHeights, TrialError> {
        let span = self.blocks.checked_sub(1).ok_or(TrialError::Schedule)?;
        let registers = self
            .register_blocks
            .checked_sub(1)
            .ok_or(TrialError::Schedule)?;
        let add = |a: u64, b| a.checked_add(b).ok_or(TrialError::Schedule);
        let close = add(start, registers)?;
        let draw_input = add(add(close, 1)?, self.exam_delay)?;
        let buried = add(draw_input, self.burial)?;
        let first_use = add(buried, 1)?;
        let landing = add(start, span)?;
        add(landing, maturity)?;
        if start == 0 || first_use > landing {
            return Err(TrialError::Schedule);
        }
        Ok(TrialHeights {
            start,
            close,
            draw_input,
            buried,
            first_use,
            landing,
        })
    }

    /// The only possible landing. A transition at h cancels all older
    /// starts, including on the failed activation path.
    pub fn due(
        self,
        height: u64,
        last_transition: u64,
    ) -> Result<Option<TrialHeights>, TrialError> {
        self.due_with_maturity(height, last_transition, 100)
    }

    pub fn due_with_maturity(
        self,
        height: u64,
        last_transition: u64,
        maturity: u64,
    ) -> Result<Option<TrialHeights>, TrialError> {
        if self.blocks == 0 || height < last_transition {
            return Err(TrialError::Schedule);
        }
        if height < self.blocks {
            return Ok(None);
        }
        let start = height - self.blocks + 1;
        if start <= last_transition {
            return Ok(None);
        }
        self.opening_with_maturity(start, maturity).map(Some)
    }

    /// All active registration starts at this height under these terms.
    pub fn registering_starts(
        self,
        height: u64,
        last_transition: u64,
    ) -> Result<Option<RangeInclusive<u64>>, TrialError> {
        if self.register_blocks == 0 || last_transition > height {
            return Err(TrialError::Schedule);
        }
        let earliest = height.saturating_sub(self.register_blocks - 1);
        Ok(last_transition
            .checked_add(1)
            .filter(|&next| next <= height)
            .map(|next| earliest.max(next)..=height))
    }

    pub fn trial_number(
        self,
        heights: TrialHeights,
        last_improvement_or_activation: u64,
    ) -> Result<u64, TrialError> {
        heights
            .start
            .checked_sub(1)
            .and_then(|anchor| anchor.checked_sub(last_improvement_or_activation))
            .and_then(|quiet| quiet.checked_div(self.blocks))
            .ok_or(TrialError::Schedule)
    }
}

impl TrialHeights {
    pub fn registers(self, height: u64) -> bool {
        (self.start..=self.close).contains(&height)
    }

    pub fn opens_seals(self, height: u64) -> bool {
        height > self.close && height < self.draw_input
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrainingContext {
    pub net: (u32, u32),
    pub anchor: Hash,
    pub start: u64,
    pub trial: u64,
}

pub fn encode_context(context: TrainingContext, version: TrainingVersion, wire: &mut Vec<u8>) {
    encode_context_version(context, version.wire_version(), wire);
}

fn encode_context_version(context: TrainingContext, version: u16, wire: &mut Vec<u8>) {
    version.encode(wire);
    context.net.0.encode(wire);
    context.net.1.encode(wire);
    context.anchor.encode(wire);
    context.start.encode(wire);
    context.trial.encode(wire);
}

pub fn decode_context(reader: &mut Reader<'_>) -> Result<TrainingContext, Error> {
    decode_context_for(reader, TrainingVersion::Prepared)
}

pub fn decode_context_for(
    reader: &mut Reader<'_>,
    version: TrainingVersion,
) -> Result<TrainingContext, Error> {
    decode_context_version(reader, version.wire_version())
}

/// The trial context of a Commitment 8 or Reveal 8 record of the
/// founding profile.
pub fn decode_pledged_context(reader: &mut Reader<'_>) -> Result<TrainingContext, Error> {
    decode_context_version(reader, crate::PLEDGED_VERSION)
}

fn decode_context_version(reader: &mut Reader<'_>, version: u16) -> Result<TrainingContext, Error> {
    crate::require_version(reader, version)?;
    let net = (u32::decode(reader)?, u32::decode(reader)?);
    if net.0 == 0 {
        return Err(Error::InvalidValue("training network"));
    }
    Ok(TrainingContext {
        net,
        anchor: Hash::decode(reader)?,
        start: u64::decode(reader)?,
        trial: u64::decode(reader)?,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrialDraw {
    pub context: TrainingContext,
    pub input_height: u64,
    pub input_block: Hash,
    pub seed: Hash,
    pub view: Hash,
    pub draw: Hash,
}

/// Bind the used trial and its delay to checked ancestry. The integrations
/// supply the full delay verifier and the independently built 05 View and
/// ordered Draw ID. Call once per used trial, including a sibling prefix.
pub fn verify_trial_draw(
    heights: TrialHeights,
    expected: TrainingContext,
    checked_through: u64,
    input_block: Option<Hash>,
    claim: TrialDraw,
    verify_delay: impl FnOnce((u32, u32), u64, Hash) -> Result<Hash, TrialError>,
    derive_draw: impl FnOnce(Hash) -> Result<(Hash, Hash), TrialError>,
) -> Result<(), TrialError> {
    if expected.net.0 == 0
        || expected.start != heights.start
        || claim.context != expected
        || claim.input_height != heights.draw_input
    {
        return Err(TrialError::Schedule);
    }
    if checked_through < heights.buried {
        return Err(TrialError::Pending);
    }
    let input_block = input_block.ok_or(TrialError::Pending)?;
    if claim.input_block != input_block {
        return Err(TrialError::Draw);
    }
    let seed = verify_delay(expected.net, heights.draw_input, input_block)?;
    if claim.seed != seed {
        return Err(TrialError::Delay);
    }
    if (claim.view, claim.draw) != derive_draw(seed)? {
        return Err(TrialError::Draw);
    }
    Ok(())
}

/// Check the exact model of the settlement parent, before any application.
pub fn check_parent_landing(
    heights: TrialHeights,
    position: usize,
    parent_model: Hash,
    last_structure: u64,
    expected: Option<Hash>,
) -> Result<(), TrialError> {
    if last_structure >= heights.start {
        return Err(TrialError::StaleStructure);
    }
    if let Some(model) = expected {
        if position != 0 {
            return Err(TrialError::ParentPosition);
        }
        if model != parent_model {
            return Err(TrialError::ParentResult);
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExamAttempts {
    pub seals: u64,
    pub opens: u64,
    pub opening_bytes: u64,
}

impl ExamAttempts {
    /// Count included actions before dispatch, regardless of receipt or trial.
    pub fn include(
        self,
        tag: u8,
        tagged_bytes: u64,
        maximum: u64,
        action_bytes: u64,
        all_opening_bytes: u64,
    ) -> Result<Self, TrialError> {
        if !matches!(tag, 56 | 57) || tagged_bytes == 0 || tagged_bytes > action_bytes {
            return Err(TrialError::ExamAttempts);
        }
        let add = |a: u64, b, limit| {
            a.checked_add(b)
                .filter(|&value| value <= limit)
                .ok_or(TrialError::ExamAttempts)
        };
        Ok(Self {
            seals: add(self.seals, u64::from(tag == 56), maximum)?,
            opens: add(self.opens, u64::from(tag == 57), maximum)?,
            opening_bytes: add(
                self.opening_bytes,
                if tag == 57 { tagged_bytes } else { 0 },
                all_opening_bytes,
            )?,
        })
    }
}

/// Encode the registered commit-hide hash domain input.
pub fn hiding_preimage(
    context: TrainingContext,
    author: Hash,
    salt: Hash,
    payload: Hash,
) -> Vec<u8> {
    hiding_preimage_for(context, author, salt, payload, TrainingVersion::Prepared)
}

pub fn hiding_preimage_for(
    context: TrainingContext,
    author: Hash,
    salt: Hash,
    payload: Hash,
    version: TrainingVersion,
) -> Vec<u8> {
    hiding_preimage_version(context, author, salt, payload, version.wire_version())
}

/// The commit-hide preimage of a Commitment 8 record: the version 7
/// layout under the version 8 tag.
pub fn pledged_hiding_preimage(
    context: TrainingContext,
    author: Hash,
    salt: Hash,
    payload: Hash,
) -> Vec<u8> {
    hiding_preimage_version(context, author, salt, payload, crate::PLEDGED_VERSION)
}

fn hiding_preimage_version(
    context: TrainingContext,
    author: Hash,
    salt: Hash,
    payload: Hash,
    version: u16,
) -> Vec<u8> {
    let mut wire = Vec::with_capacity(154);
    encode_context_version(context, version, &mut wire);
    author.encode(&mut wire);
    salt.encode(&mut wire);
    payload.encode(&mut wire);
    wire
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RevealCore {
    pub context: TrainingContext,
    pub commit: Hash,
    pub author: Hash,
    pub draw: Hash,
    pub salt: Hash,
    pub payload: Hash,
    pub length: u64,
    pub signals: u32,
}

impl RevealCore {
    pub const BYTES: usize = 230;

    pub fn wire(self) -> Vec<u8> {
        self.wire_for(TrainingVersion::Prepared)
    }

    pub fn wire_for(self, version: TrainingVersion) -> Vec<u8> {
        let mut wire = Vec::with_capacity(Self::BYTES);
        encode_context(self.context, version, &mut wire);
        self.commit.encode(&mut wire);
        self.author.encode(&mut wire);
        self.draw.encode(&mut wire);
        self.salt.encode(&mut wire);
        self.payload.encode(&mut wire);
        self.length.encode(&mut wire);
        self.signals.encode(&mut wire);
        wire
    }

    /// Bind to the verified draw and available content. Independently check
    /// the live proof and rebind the exact declaration under 04.
    pub fn check(
        self,
        binding: RevealBinding,
        draw: TrialDraw,
        derived_draw: Hash,
    ) -> Result<(), TrialError> {
        self.check_for(binding, draw, derived_draw, TrainingVersion::Prepared)
    }

    pub fn check_for(
        self,
        binding: RevealBinding,
        draw: TrialDraw,
        derived_draw: Hash,
        version: TrainingVersion,
    ) -> Result<(), TrialError> {
        self.check_version(binding, draw, derived_draw, version.wire_version())
    }

    /// [`Self::check_for`] for the Reveal 8 opening of a Commitment 8 record:
    /// `commit-hide (8:u16,Net,anchor,start,trial,author,salt,payload)`.
    pub fn check_pledged(
        self,
        binding: RevealBinding,
        draw: TrialDraw,
        derived_draw: Hash,
    ) -> Result<(), TrialError> {
        self.check_version(binding, draw, derived_draw, crate::PLEDGED_VERSION)
    }

    fn check_version(
        self,
        binding: RevealBinding,
        draw: TrialDraw,
        derived_draw: Hash,
        version: u16,
    ) -> Result<(), TrialError> {
        if self.context != draw.context
            || self.commit != binding.commit
            || self.author != binding.author
            || self.context != binding.context
            || h(
                HashContext::CommitHide,
                &hiding_preimage_version(
                    binding.context,
                    self.author,
                    self.salt,
                    self.payload,
                    version,
                ),
            ) != binding.hidden
            || self.payload != binding.actual_payload
            || self.length != binding.actual_length
            || !binding.declaration_matches
        {
            return Err(TrialError::Opening);
        }
        if self.draw != draw.draw || self.draw != derived_draw {
            return Err(TrialError::Draw);
        }
        Ok(())
    }
    pub fn decode_for(reader: &mut Reader<'_>, version: TrainingVersion) -> Result<Self, Error> {
        Self::decode_version(reader, version.wire_version())
    }

    pub fn decode_pledged(reader: &mut Reader<'_>) -> Result<Self, Error> {
        Self::decode_version(reader, crate::PLEDGED_VERSION)
    }

    fn decode_version(reader: &mut Reader<'_>, version: u16) -> Result<Self, Error> {
        Ok(Self {
            context: decode_context_version(reader, version)?,
            commit: Hash::decode(reader)?,
            author: Hash::decode(reader)?,
            draw: Hash::decode(reader)?,
            salt: Hash::decode(reader)?,
            payload: Hash::decode(reader)?,
            length: u64::decode(reader)?,
            signals: u32::decode(reader)?,
        })
    }
}

impl Decode for RevealCore {
    const MIN_ENCODED_LEN: usize = Self::BYTES;
    const MAX_ENCODED_LEN: usize = Self::BYTES;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        Self::decode_for(reader, TrainingVersion::Prepared)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RevealBinding {
    pub context: TrainingContext,
    pub commit: Hash,
    pub author: Hash,
    pub hidden: Hash,
    pub declaration_matches: bool,
    pub actual_payload: Hash,
    pub actual_length: u64,
}

pub fn registration_order(context: TrainingContext, seed: Hash, core_id: Hash) -> Hash {
    registration_order_for(context, seed, core_id, TrainingVersion::Prepared)
}

pub fn registration_order_for(
    context: TrainingContext,
    seed: Hash,
    core_id: Hash,
    version: TrainingVersion,
) -> Hash {
    registration_order_version(context, seed, core_id, version.wire_version())
}

/// `registration-order (8:u16,Net,anchor,trial,seed,core_id)` of a
/// Commitment 8 record under the founding profile.
pub fn pledged_registration_order(context: TrainingContext, seed: Hash, core_id: Hash) -> Hash {
    registration_order_version(context, seed, core_id, crate::PLEDGED_VERSION)
}

fn registration_order_version(
    context: TrainingContext,
    seed: Hash,
    core_id: Hash,
    version: u16,
) -> Hash {
    let mut wire = Vec::with_capacity(114);
    version.encode(&mut wire);
    context.net.0.encode(&mut wire);
    context.net.1.encode(&mut wire);
    context.anchor.encode(&mut wire);
    context.trial.encode(&mut wire);
    seed.encode(&mut wire);
    core_id.encode(&mut wire);
    h(HashContext::RegistrationOrder, &wire)
}
