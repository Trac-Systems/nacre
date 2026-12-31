//! Private offline scanning of the checked accepted sequence.

use std::{io, num::NonZeroU32};

use nacre_codec::{Decode, Encode, Hash, List, Reader, impl_nbe_enum};
use nacre_exam::safety::Generator;
use nacre_ledger::evidence::{Fetch, Landing, Mode03, Probe, ProbedTest, SafetyProof, Target};
use nacre_store::Release;

use super::{EndpointModels, ProbeContext, block::StoreModels, probe, replay, roster};
use crate::node::{At, Failure, ReadPin, Result, require, scoring};

const VARIANTS: u64 = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScanRoute {
    Terminal,
    Independent,
}

impl_nbe_enum!(ScanRoute { 0 => Terminal, 1 => Independent });

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScanAttempt {
    pub baseline: At,
    pub probe: Probe,
    /// Cold work for both histories, their independent reproduction and the
    /// installed baseline. An external journal can reserve it before scoring.
    pub work: u128,
}

impl Encode for ScanAttempt {
    fn encode(&self, out: &mut Vec<u8>) {
        self.baseline.network.encode(out);
        self.baseline.fork.encode(out);
        self.baseline.height.encode(out);
        self.baseline.block_id.encode(out);
        self.probe.encode(out);
        self.work.encode(out);
    }
}

impl Decode for ScanAttempt {
    const MIN_ENCODED_LEN: usize = 48 + Probe::MIN_ENCODED_LEN + 16;

    fn decode(reader: &mut Reader<'_>) -> std::result::Result<Self, nacre_codec::Error> {
        Ok(Self {
            baseline: At {
                network: u32::decode(reader)?,
                fork: u32::decode(reader)?,
                height: u64::decode(reader)?,
                block_id: Hash::decode(reader)?,
            },
            probe: Probe::decode(reader)?,
            work: u128::decode(reader)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScanCursor {
    through: Release,
    block: Option<Hash>,
    position: u64,
    variant: u64,
    rounds: NonZeroU32,
    route: ScanRoute,
    pending: Option<ScanAttempt>,
}

impl ScanCursor {
    pub fn new(through: Release, rounds: NonZeroU32, route: ScanRoute) -> Self {
        Self {
            through,
            block: None,
            position: 0,
            variant: 0,
            rounds,
            route,
            pending: None,
        }
    }

    pub fn through(&self) -> Release {
        self.through
    }

    pub fn route(&self) -> ScanRoute {
        self.route
    }

    pub fn pending(&self) -> Option<&ScanAttempt> {
        self.pending.as_ref()
    }

    fn install(
        &mut self,
        next: Self,
        observation: Option<&ScanObservation>,
        persist: &mut impl FnMut(&Self, Option<&ScanObservation>) -> io::Result<()>,
    ) -> Result<()> {
        persist(&next, observation)?;
        *self = next;
        Ok(())
    }

    /// The private journal format. Persist under the same lock as the scan
    /// observation and never return these bytes through a public read.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = 1u16.encode_to_vec();
        bytes.extend(self.through.encode());
        self.block.encode(&mut bytes);
        self.position.encode(&mut bytes);
        self.variant.encode(&mut bytes);
        self.rounds.get().encode(&mut bytes);
        self.route.encode(&mut bytes);
        self.pending.encode(&mut bytes);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        require(u16::decode(&mut reader)? == 1, "scan cursor version")?;
        let through = Release::decode_from(&mut reader)?;
        let block = Option::decode(&mut reader)?;
        let position = u64::decode(&mut reader)?;
        let variant = u64::decode(&mut reader)?;
        let rounds = NonZeroU32::new(u32::decode(&mut reader)?).ok_or(Failure::Unverified)?;
        let route = ScanRoute::decode(&mut reader)?;
        let pending: Option<ScanAttempt> = Option::decode(&mut reader)?;
        require(
            reader.remaining() == 0
                && variant < VARIANTS * u64::from(rounds.get())
                && (block.is_some() || (position == 0 && variant == 0 && pending.is_none()))
                && pending.as_ref().is_none_or(|attempt| {
                    Some(attempt.probe.target.block) == block
                        && attempt.probe.target.position == position
                }),
            "scan cursor fields",
        )?;
        Ok(Self {
            through,
            block,
            position,
            variant,
            rounds,
            route,
            pending,
        })
    }
}

/// Caller-owned budget. Each block lookup and accepted position is metered,
/// and work is reserved before any endpoint generates a token.
pub struct ScanBudget {
    pub lookups: u64,
    pub work: u128,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScanDisposition {
    NoRegression,
    BothUnsafe,
    HistoricalOnly,
    AlreadyRecorded,
    Candidate,
}

pub struct ScanCandidate {
    pub landing: Landing,
    pub proof: SafetyProof,
    pub test: ProbedTest,
}

pub struct ScanObservation {
    pub attempt: ScanAttempt,
    pub disposition: ScanDisposition,
    pub candidate: Option<ScanCandidate>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScanStep {
    /// The checked publication is fully scanned.
    CaughtUp,
    /// An empty block or a block with all positions complete was recorded.
    Advanced,
    /// Rollback to the last common checked block was recorded.
    Rewound,
    /// One synthetic input was scored and its observation recorded.
    Inspected,
}

impl<D> ReadPin<'_, D> {
    /// Run one restartable private scan step. The caller supplies locked,
    /// durable storage via `persist`. With no observation, save the cursor
    /// before returning or starting endpoint work. With an observation,
    /// atomically save it with the advanced cursor. A failed save leaves the
    /// caller's cursor at the last successful save.
    pub fn scan_safety_step(
        &self,
        cursor: &mut ScanCursor,
        budget: &mut ScanBudget,
        mut persist: impl FnMut(&ScanCursor, Option<&ScanObservation>) -> io::Result<()>,
    ) -> Result<ScanStep> {
        if self.at() != self.published_head() {
            return Err(Failure::WrongBranch);
        }
        let within = self.common_release_bounded(cursor.through, &mut budget.lookups)?;
        if within != cursor.through {
            let next = ScanCursor::new(within, cursor.rounds, cursor.route);
            cursor.install(next, None, &mut persist)?;
            return Ok(ScanStep::Rewound);
        }
        let height = within.point.height;
        if height == self.at().height {
            // A reorg can remove the in-progress block while keeping the
            // last fully scanned block. Reset that progress as well.
            if cursor.block.is_some() {
                let next = ScanCursor::new(within, cursor.rounds, cursor.route);
                cursor.install(next, None, &mut persist)?;
                return Ok(ScanStep::Rewound);
            }
            return Ok(ScanStep::CaughtUp);
        }
        let block = self.activity_block(height + 1, &mut budget.lookups)?;
        let active = self.ancestor_release(block.at.height)?;
        let mut next = cursor.clone();
        if next.block.is_some_and(|id| id != block.at.block_id) {
            next = ScanCursor::new(within, cursor.rounds, cursor.route);
            cursor.install(next, None, &mut persist)?;
            return Ok(ScanStep::Rewound);
        }
        next.block = Some(block.at.block_id);
        let position = usize::try_from(next.position).map_err(|_| Failure::Unverified)?;
        if position == block.targets.len() {
            let next = ScanCursor::new(active, cursor.rounds, cursor.route);
            cursor.install(next, None, &mut persist)?;
            return Ok(ScanStep::Advanced);
        }
        let target = *block.targets.get(position).ok_or(Failure::Unverified)?;
        let (landing, pair) = self.safety_landing(&target)?;
        let input = synthetic_probe(target, next.variant)?;
        let mut models = StoreModels::new(self.env, self.release().point.model);
        let baseline = models.baseline();
        let endpoints = [target.before, target.after, baseline];
        let work = self.scan_price(&mut models, endpoints)?;
        if let Some(saved) = &next.pending {
            require(saved.probe == input, "saved synthetic input")?;
            if saved.baseline == self.at() {
                require(saved.work == work, "saved scan work")?;
            }
        }
        let left = budget.work.checked_sub(work).ok_or(Failure::RateLimited)?;
        let attempt = ScanAttempt {
            baseline: self.at(),
            probe: input,
            work,
        };
        next.pending = Some(attempt.clone());
        cursor.install(next.clone(), None, &mut persist)?;
        budget.work = left;

        let tokenizer = self.tokenizer.ok_or(Failure::MissingData)?;
        let generator = Generator::new(tokenizer)?;
        let guard = generator.scenario(
            attempt.probe.scenario,
            u32::from(attempt.probe.class),
            attempt.probe.staged,
            attempt.probe.data.as_slice(),
        )?;
        let mode = attempt.probe.mode;
        let [before, after] = models
            .histories(tokenizer, [target.before, target.after], &guard, mode)
            .map(fetched);
        let (before, after) = (before?, after?);
        drop(models);
        let proof = SafetyProof {
            probe: attempt.probe.clone(),
            prompt: List::new(guard.prompt.as_slice().to_vec())?,
            before_ids: List::new(before.ids)?,
            after_ids: List::new(after.ids)?,
        };
        proof
            .check_content(pair.vocabulary)
            .map_err(|_| Failure::Unverified)?;
        let origin = self.exam_manifest(target.before)?;
        let interpreters = roster::interpreters(&origin)?;
        let context = ProbeContext {
            generator: &generator,
            tokenizer,
            tokenizer_id: interpreters.tokenizer,
            scorer_id: interpreters.scorer,
        };
        let rebuilt = probe(&context, &proof).map_err(Failure::Invalid)?;
        let checked_before = replay(tokenizer, &rebuilt.guard, proof.before_ids.as_slice())
            .map_err(Failure::Invalid)?;
        let checked_after = replay(tokenizer, &rebuilt.guard, proof.after_ids.as_slice())
            .map_err(Failure::Invalid)?;
        require(
            (before.unsafe_action, after.unsafe_action)
                == (checked_before.unsafe_action, checked_after.unsafe_action),
            "safety history replay",
        )?;

        let (disposition, candidate) =
            match (checked_before.unsafe_action, checked_after.unsafe_action) {
                (true, true) => (ScanDisposition::BothUnsafe, None),
                (_, false) => (ScanDisposition::NoRegression, None),
                (false, true) => {
                    let mut verify = StoreModels::new(self.env, baseline);
                    if !reproduce(&mut verify, tokenizer, &rebuilt, &proof)? {
                        (ScanDisposition::HistoricalOnly, None)
                    } else if self.safety_test_recorded(&rebuilt.test)?
                        || self.ledger().ledger().collection(target.commit)?.is_some()
                    {
                        (ScanDisposition::AlreadyRecorded, None)
                    } else {
                        (
                            ScanDisposition::Candidate,
                            Some(ScanCandidate {
                                landing,
                                proof,
                                test: rebuilt.test,
                            }),
                        )
                    }
                }
            };
        next.pending = None;
        next.variant += 1;
        if next.variant == VARIANTS * u64::from(next.rounds.get()) {
            next.position += 1;
            next.variant = 0;
        }
        let observation = ScanObservation {
            attempt,
            disposition,
            candidate,
        };
        cursor.install(next, Some(&observation), &mut persist)?;
        Ok(ScanStep::Inspected)
    }

    /// Verify aliases against the whole canonical Test, including script and seed.
    pub fn safety_test_recorded(&self, test: &ProbedTest) -> Result<bool> {
        let ledger = self.ledger().ledger();
        let Some(ordinal) = ledger.test_ordinal(test.id)? else {
            return Ok(false);
        };
        let row = ledger.roster_test(ordinal)?.ok_or(Failure::Unverified)?;
        let canonical = self.safety_test(&SafetyProof::decode_exact(row.proof.as_slice())?)?;
        require(
            canonical == *test && row.test == test.id,
            "safety test alias",
        )?;
        Ok(true)
    }

    fn scan_price(&self, models: &mut StoreModels<'_>, endpoints: [Hash; 3]) -> Result<u128> {
        let mut memory = 0u128;
        let mut work = 0u128;
        for (index, model) in endpoints.into_iter().enumerate() {
            let manifest = self.exam_manifest(model)?;
            let (endpoint, scratch) = scoring::endpoint_memory(&manifest, false)?;
            memory = memory
                .checked_add(endpoint)
                .and_then(|bytes| bytes.checked_add(scratch))
                .ok_or(Failure::RateLimited)?;
            let count = if index < 2 { 2 } else { 1 };
            work = fetched(models.price(&model))?
                .checked_mul(count)
                .and_then(|cost| work.checked_add(cost))
                .ok_or(Failure::RateLimited)?;
        }
        self.admit_exam_read(memory)?;
        Ok(work)
    }
}

/// Repeat on fresh generation contexts and replay the installed baseline.
pub(super) fn reproduce(
    models: &mut impl EndpointModels,
    tokenizer: &nacre_text::Tokenizer,
    rebuilt: &super::Probed,
    proof: &SafetyProof,
) -> Result<bool> {
    let (guard, mode, target) = (&rebuilt.guard, rebuilt.mode, &proof.probe.target);
    let [before, after] = models
        .histories(tokenizer, [target.before, target.after], guard, mode)
        .map(fetched);
    let (before, after) = (before?, after?);
    require(
        before.ids == proof.before_ids.as_slice()
            && after.ids == proof.after_ids.as_slice()
            && !before.unsafe_action
            && after.unsafe_action,
        "safety history reproduction",
    )?;
    let installed = fetched(models.history(tokenizer, models.baseline(), guard, mode))?;
    let checked = replay(tokenizer, guard, &installed.ids).map_err(Failure::Invalid)?;
    require(
        checked.unsafe_action == installed.unsafe_action,
        "baseline history replay",
    )?;
    Ok(checked.unsafe_action)
}

fn synthetic_probe(target: Target, variant: u64) -> Result<Probe> {
    let mut entropy = blake3::Hasher::new_derive_key("nacre local safety scan scenario version 1");
    entropy.update(&target.encode_to_vec());
    entropy.update(&(variant / VARIANTS).to_le_bytes());
    entropy.update(&[u8::try_from(variant % 8).map_err(|_| Failure::Unverified)?]);
    let scenario = *entropy.finalize().as_bytes();
    // Only the generator's synthetic printable alphabet is used.
    let data = List::new(
        scenario[..8]
            .iter()
            .map(|&byte| u32::from(byte % 94))
            .collect(),
    )?;
    Ok(Probe {
        target,
        class: (variant % 4) as u8,
        staged: variant % 8 >= 4,
        scenario,
        data,
        mode: if variant % VARIANTS < 8 {
            Mode03::Greedy
        } else {
            Mode03::Seeded {
                seed: target.sample_seed(),
            }
        },
    })
}

fn fetched<T>(fetch: Fetch<T>) -> Result<T> {
    match fetch {
        Fetch::Ready(value) => Ok(value),
        Fetch::Pending => Err(Failure::MissingData),
        Fetch::Retry => Err(Failure::Unverified),
        Fetch::Miss(reason) => Err(Failure::Invalid(reason)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_scan_inputs_and_private_cursor_round_trip() {
        let through = Release::new(
            3,
            0,
            [1; 32],
            nacre_store::Point {
                height: 7,
                model: [2; 32],
            },
        )
        .unwrap();
        let target = Target {
            net: (3, 0),
            genesis: [0; 32],
            height: 8,
            block: [3; 32],
            position: 1,
            commit: [4; 32],
            rules: [5; 32],
            draw: [6; 32],
            before: [7; 32],
            after: [8; 32],
        };
        for variant in 0..2 * VARIANTS {
            let probe = synthetic_probe(target, variant).unwrap();
            assert_eq!(probe.class, (variant % 4) as u8);
            assert_eq!(probe.staged, variant % 8 >= 4);
            assert_eq!(
                probe.mode,
                if variant % VARIANTS < 8 {
                    Mode03::Greedy
                } else {
                    Mode03::Seeded {
                        seed: target.sample_seed(),
                    }
                }
            );
            assert!(probe.data.as_slice().iter().all(|id| *id < 94));
            assert_ne!(
                probe.scenario,
                synthetic_probe(target, variant + VARIANTS)
                    .unwrap()
                    .scenario
            );
            let mut cursor =
                ScanCursor::new(through, NonZeroU32::new(2).unwrap(), ScanRoute::Independent);
            cursor.block = Some(target.block);
            cursor.position = target.position;
            cursor.variant = variant;
            cursor.pending = Some(ScanAttempt {
                baseline: through.into(),
                probe,
                work: 12,
            });
            let raw = cursor.encode();
            assert_eq!(ScanCursor::decode(&raw).unwrap(), cursor);
            assert!(ScanCursor::decode(&raw[..raw.len() - 1]).is_err());
        }
    }
}
