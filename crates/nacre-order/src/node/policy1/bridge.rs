//! Predecessor authorization and typed edges for the 10 ExamBridge.

use std::{collections::BTreeSet, io::BufRead};

use nacre_codec::{Decode, Hash, HashContext, Hasher};
use nacre_rules::outcome::{ExamBridge, Registry};
use nacre_rules::{Formats, ParameterTable, PoolCommitments, Proposal, ProposalKind, RuleSet};

use crate::node::{Failure, Result, require};

/// Exactly the report and inputs reviewed together under the prepared definition.
/// Parameter IDs include the fixed settings and all network-specific overrides.
/// The Pool ID includes the ordered registry and profile-2 factor table.
pub(in crate::node) struct Approval {
    pub prior_pool: Hash,
    pub pool: Hash,
    pub spec: Hash,
    pub evidence: Hash,
    pub prior_parameters: Hash,
    pub parameters: Hash,
    pub registry: Registry,
}

/// Loaded only from an authenticated predecessor definition. Published
/// definitions currently have no approved reports.
pub(in crate::node) struct Definition {
    pub formats: Hash,
    pub approvals: Vec<Approval>,
    pub family_definitions: BTreeSet<(u64, u16, u8)>,
}

pub(in crate::node) struct Selection<'a> {
    pub approval: Option<&'a Approval>,
    pub prior_registry: Option<&'a Registry>,
}

impl<'a> Selection<'a> {
    pub fn from_predecessor(
        definition: Option<&'a Definition>,
        prior_registry: Option<&'a Registry>,
        proposal: &Proposal,
        prior: &RuleSet,
        next: &RuleSet,
    ) -> Result<Self> {
        let approval = if next.bridge.is_some() {
            require(
                proposal.kind == ProposalKind::Rules && proposal.artifact.is_none(),
                "exam bridge requires Rules",
            )?;
            let definition = definition
                .filter(|definition| definition.formats == prior.formats)
                .ok_or(Failure::Invalid("no approved answer credit activation"))?;
            let approval = definition
                .approvals
                .iter()
                .find(|pin| {
                    (pin.prior_pool, pin.pool, pin.spec) == (prior.pool, next.pool, proposal.spec)
                })
                .ok_or(Failure::Invalid("unapproved exam bridge change"))?;
            require(
                definition
                    .approvals
                    .iter()
                    .filter(|pin| pin.evidence == approval.evidence)
                    .count()
                    == 1,
                "reused exam bridge report",
            )?;
            require(
                prior_registry != Some(&approval.registry) && prior.pool != next.pool,
                "unchanged outcome registry",
            )?;
            require(prior.guards == next.guards, "exam bridge Suites")?;
            if prior_registry.is_some() {
                require(
                    prior.parameters == next.parameters,
                    "registry change parameters",
                )?;
            }
            let launch = Registry::launch();
            prior_registry
                .unwrap_or(&launch)
                .check_successor(&approval.registry, true)?;
            for family in approval.registry.families() {
                let built_in = launch.family(family.id).is_ok_and(|initial| {
                    (initial.generator, initial.class) == (family.generator, family.class)
                });
                require(
                    built_in
                        || definition.family_definitions.contains(&(
                            family.id,
                            family.generator,
                            family.class as u8,
                        )),
                    "unsupported outcome family definition",
                )?;
            }
            Some(approval)
        } else {
            if prior_registry.is_some() && proposal.kind != ProposalKind::RuleData {
                require(
                    (prior.pool, prior.guards) == (next.pool, next.guards),
                    "outcome Pool change requires a bridge",
                )?;
            }
            None
        };
        Ok(Self {
            approval,
            prior_registry,
        })
    }

    pub fn registry(&self) -> Option<&'a Registry> {
        self.approval
            .map(|pin| &pin.registry)
            .or(self.prior_registry)
    }

    pub fn check_table(&self, prior: &ParameterTable, next: &ParameterTable) -> Result<()> {
        require(
            prior.outcome_enabled() == self.prior_registry.is_some(),
            "predecessor outcome profile",
        )?;
        require(
            next.outcome_enabled() == self.registry().is_some(),
            "parameter and Pool policy mismatch",
        )?;
        if let Some(pin) = self.approval {
            if self.prior_registry.is_none() {
                prior.check_outcome_enablement(next)?;
            }
            require(
                (prior.hash(), next.hash()) == (pin.prior_parameters, pin.parameters),
                "exam bridge parameter pins",
            )?;
        }
        Ok(())
    }

    pub fn evidence(&self, raw: &[u8], next: &RuleSet) -> Result<Hash> {
        let value = ExamBridge::decode_exact(raw)?;
        let approved = self
            .approval
            .ok_or(Failure::Invalid("unapproved exam bridge change"))?;
        require(value.prior == next.predecessor, "exam bridge predecessor")?;
        require(value.pool == next.pool, "exam bridge Pool")?;
        require(
            value.evidence == approved.evidence,
            "exam bridge evidence pin",
        )?;
        // Pool is also a direct edge, already verified at kind 30.
        Ok(value.evidence)
    }

    /// Check the exact Policy 1 preimage and, on Rules changes, preserve all
    /// stored buckets and the Suites edge of the authenticated predecessor.
    pub fn check_pool(
        &self,
        raw: &[u8],
        suites: &[u8],
        prior_pool: Hash,
        prior_raw: Option<&[u8]>,
    ) -> Result<PoolCommitments> {
        let roster = self
            .registry()
            .ok_or(Failure::Invalid("missing outcome registry"))?;
        let pool = PoolCommitments::from_policy1_raw(raw, suites, roster)?;
        if self.approval.is_some() {
            let raw = stored_body(raw, roster)?;
            let previous = match self.prior_registry {
                Some(registry) => {
                    let prior_raw = prior_raw.ok_or(Failure::Pending)?;
                    normalized_pool(stored_body(prior_raw, registry)?)
                }
                None => prior_pool,
            };
            require(normalized_pool(raw) == previous, "exam bridge stored Pool")?;
        }
        Ok(pool)
    }
}

fn stored_body<'a>(raw: &'a [u8], roster: &Registry) -> Result<&'a [u8]> {
    let count = roster.families().len();
    let count_bytes = (usize::BITS - count.leading_zeros()).div_ceil(7).max(1) as usize;
    let end = raw.len().checked_sub(18 + count_bytes + 12 * count);
    end.and_then(|end| raw.get(5..end))
        .ok_or(Failure::Invalid("outcome Pool extension"))
}

fn normalized_pool(stored_body: &[u8]) -> Hash {
    let mut hasher = Hasher::new(HashContext::ExamPool);
    hasher.update(&[2, 0, 0, 0, 0]);
    hasher.update(stored_body);
    hasher.finalize()
}

pub(in crate::node) fn check_formats(formats: &Formats, prepared_pin: Hash) -> Result<()> {
    use crate::parameters::profile::DefinitionProfile;
    require(
        DefinitionProfile::resolve(formats, prepared_pin)? == DefinitionProfile::Prepared,
        "exam bridge predecessor definition",
    )
}

/// Reuse the current layout-limit projection with the checked active table's
/// ordinary settings. Effective order and settlement terms use the active table.
pub(in crate::node) fn disabled_projection(table: &ParameterTable) -> Result<ParameterTable> {
    let defaults = ParameterTable::default();
    Ok(ParameterTable::new(
        table
            .rows()
            .iter()
            .map(|row| match (row.file, row.name.as_str()) {
                (5, "OutcomeEnabled") | (6, "Version") => defaults
                    .row(row.file, row.name.as_str())
                    .expect("prepared selectors")
                    .clone(),
                _ => row.clone(),
            })
            .collect(),
    )?)
}

pub(in crate::node) fn check_notation(tokenizer: &nacre_text::Tokenizer) -> Result<()> {
    for byte in b'!'..=b'~' {
        let ids = [u32::from(byte - b'!')];
        require(
            tokenizer
                .matches_decoded_bytes(&ids, &[byte])
                .map_err(nacre_exam::Error::from)?
                && tokenizer
                    .encode_bytes(&[byte])
                    .map_err(nacre_exam::Error::from)?
                    == ids,
            "notation graphic byte mapping",
        )?;
    }
    let ids = tokenizer.encode(" ").map_err(nacre_exam::Error::from)?;
    require(
        matches!(ids.as_slice(), [id] if *id < nacre_text::BASE_VOCAB_SIZE)
            && tokenizer
                .matches_decoded_bytes(&ids, b" ")
                .map_err(nacre_exam::Error::from)?,
        "notation space mapping",
    )
}

/// Offline staging has a pinned file and a fixture catalog decoder. Check
/// its ByteLevel vocabulary directly without constructing a second tokenizer.
pub(in crate::node) fn check_notation_file(input: impl BufRead) -> Result<()> {
    let mut lines = input.lines();
    let mut byte_level = false;
    while let Some(line) = lines.next().transpose()? {
        if line == "  \"decoder\": {" {
            byte_level =
                lines.next().transpose()?.as_deref() == Some("    \"type\": \"ByteLevel\",");
        }
        if line == "    \"vocab\": {" {
            break;
        }
    }
    require(byte_level, "notation ByteLevel decoder")?;
    for byte in b'!'..=b'~' {
        let glyph = char::from(byte);
        let escape = if matches!(byte, b'"' | b'\\') {
            "\\"
        } else {
            ""
        };
        let row = format!("      \"{escape}{glyph}\": {},", byte - b'!');
        require(
            lines.next().transpose()?.as_deref() == Some(row.as_str()),
            "notation graphic byte mapping",
        )?;
    }
    for line in lines {
        match line?.as_str() {
            "      \"Ġ\": 220," => return Ok(()),
            "    }," => break,
            _ => {}
        }
    }
    Err(Failure::Invalid("notation space mapping"))
}
