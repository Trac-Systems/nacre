use std::path::Path;

use nacre_codec::{Decode, Hash, Network, SortedSet, Versioned};
use nacre_model::Profile;
use nacre_rewards::RewardTable;
use nacre_rules::{
    COEFFICIENTS_HASH, DEFINITION_PATHS, Formats, Genesis, GenesisBundle, GenesisDocuments,
    INVERSE_ROOT_HASH, MAX_DOCUMENT_BYTES, MAX_ROWS, ParameterRow, ParameterTable, PoolCommitments,
    Proposal, ProposalKind, RuleSet, SOURCE_REVISION, ScorerBundle, State, TokenizerBundle,
    UpgradeState,
};
use serde_json::json;

use crate::{
    Archive, Error, NodePins, NodeTrace, Result, SECOND_LAYOUT_SOURCE_REVISION, Stage, Traces,
    parse_hash, read_bounded, summary_hash,
};

const FIRST_PARAMETER_ID: &str = "4d0dd63d040cca7b99ee7848034506af91b2fe7b7979559a187f7fa2bf6ea2d4";
const SECOND_PARAMETER_ID: &str =
    "0174e27e68a8b5084f69c5cc8a9eae954d81c7c9d7b7ed9094c6543bf0bf48c5";
const SECOND_FORMAT_VERSIONS: [u16; 16] = [7, 3, 5, 5, 7, 7, 7, 7, 7, 7, 8, 7, 7, 7, 5, 7];
const FIRST_FORMAT_VERSIONS: [u16; 16] = [3, 2, 3, 3, 3, 4, 3, 3, 3, 3, 4, 3, 3, 3, 3, 3];

/// Load current genesis inputs directly from the frozen source tree.
pub fn live_documents(repo_root: &Path) -> Result<GenesisDocuments> {
    let spec = repo_root.join("spec");
    let decisions = read_bounded(&spec.join("README.md"), MAX_DOCUMENT_BYTES)?;
    let raw = DEFINITION_PATHS
        .map(|name| read_bounded(&spec.join(name), MAX_DOCUMENT_BYTES))
        .into_iter()
        .collect::<Result<Vec<_>>>()?;
    let raw: [Vec<u8>; 16] = raw.try_into().expect("16 catalog entries");
    let documents = GenesisDocuments::from_raw(&decisions, raw.each_ref().map(Vec::as_slice))?;
    documents.verify_source_revision(SOURCE_REVISION)?;
    Ok(documents)
}

impl Traces {
    /// Typed 06 genesis record from the authenticated trace set.
    pub fn genesis(&self) -> Result<Genesis> {
        let origin = self.get(Stage::Genesis, "Genesis", &self.file(Stage::Genesis).tip())?;
        Ok(Genesis::decode_exact(origin.wire())?)
    }

    pub fn initial_state(&self) -> Result<State> {
        let state = self.get(Stage::Genesis, "State", &self.genesis()?.initial_state)?;
        Ok(State::decode_exact(state.wire())?)
    }

    pub(crate) fn trace_parameter(&self, file: u8, name: &str) -> Result<u128> {
        let record = self.get(
            Stage::Genesis,
            "ParameterTable",
            &self.genesis()?.parameters,
        )?;
        let table = Versioned::<SortedSet<ParameterRow, MAX_ROWS>, 1>::decode_exact(record.wire())?;
        let mut matching = table
            .0
            .as_slice()
            .iter()
            .filter(|row| row.file == file && row.name.as_str() == name);
        let row = matching
            .next()
            .ok_or_else(|| Error::invalid(format!("missing trace parameter {file}/{name}")))?;
        if matching.next().is_some() || !(row.low..=row.high).contains(&row.value) {
            return Err(Error::invalid(format!(
                "invalid trace parameter {file}/{name}"
            )));
        }
        Ok(row.value)
    }

    pub(crate) fn verify_definitions(&self, repo_root: Option<&Path>) -> Result<()> {
        let stage = Stage::Genesis;
        let genesis = self.genesis()?;
        let file = self.file(stage);
        let revision = summary_hash(file.summary("source_revision"), "source_revision")?;
        let archive_pins = if self.archive() == Archive::First {
            Some((FIRST_PARAMETER_ID, FIRST_FORMAT_VERSIONS))
        } else if revision == parse_hash(SECOND_LAYOUT_SOURCE_REVISION)? {
            Some((SECOND_PARAMETER_ID, SECOND_FORMAT_VERSIONS))
        } else {
            None
        };
        let archived = archive_pins.is_some();
        let repo_root = repo_root.filter(|_| !archived);
        if genesis.network.id() != u32::from_le_bytes(*b"NT1\0")
            || file.summary("network") != Some(&json!("4e54310000000000"))
            || file.summary("profile") != Some(&json!("T2 disposable nacre-tiny"))
        {
            return Err(Error::invalid("incorrect private tiny network or profile"));
        }
        for (field, id) in [
            ("zero_model", genesis.zero_model),
            ("initial_state", genesis.initial_state),
            ("rules", genesis.rules),
            ("parameters", genesis.parameters),
            ("reward_table", genesis.reward_table),
            ("pool", genesis.pool),
            ("guards", genesis.guards),
            ("tokenizer", genesis.tokenizer),
            ("ledger", [0; 32]),
        ] {
            if summary_hash(file.summary(field), field)? != id {
                return Err(Error::invalid(format!("incorrect genesis {field}")));
            }
        }
        for key in ["supply", "chainwork", "improvements", "spendable_subsidy"] {
            if file.summary(key) != Some(&json!(0)) {
                return Err(Error::invalid(format!("nonzero genesis {key}")));
            }
        }
        let rule = self.get(stage, "RuleSet", &genesis.rules)?;
        let rules = RuleSet::decode_exact(rule.wire())?;
        let formats_record = self.get(stage, "Formats", &rules.formats)?;
        let formats = Formats::decode_exact(formats_record.wire())?;

        let document = |name: &str, wire: &[u8]| match repo_root {
            Some(root) => check_document(&root.join("spec").join(name), wire),
            None => Ok(wire.to_vec()),
        };
        let spec_record = self.get(stage, "UpgradeSpec", &rules.spec_hash)?;
        let raw_spec = document("README.md", spec_record.wire())?;
        let mut definitions = Vec::with_capacity(DEFINITION_PATHS.len());
        for (entry, filename) in formats.catalog().iter().zip(DEFINITION_PATHS) {
            let record = self.get(stage, "FormatDefinition", &entry.definition)?;
            definitions.push(document(filename, record.wire())?);
        }
        let documents: [Vec<u8>; 16] = definitions.try_into().expect("16 catalog entries");
        let raw_definitions = documents.each_ref().map(Vec::as_slice);
        let documents = if archived {
            GenesisDocuments::from_archived_raw(&raw_spec, raw_definitions)?
        } else {
            GenesisDocuments::from_raw(&raw_spec, raw_definitions)?
        };
        documents.verify_source_revision(revision)?;
        if let Some((parameter_id, format_versions)) = archive_pins {
            if genesis.parameters != parse_hash(parameter_id)?
                || formats.vm.is_some()
                || formats.retirement.is_some()
                || formats
                    .catalog()
                    .iter()
                    .zip(documents.formats().catalog())
                    .zip(format_versions)
                    .any(|((entry, raw), version)| {
                        entry.file != raw.file
                            || entry.definition != raw.definition
                            || entry.version != version
                    })
            {
                return Err(Error::invalid("incorrect archived parameter or format pin"));
            }
        } else {
            documents.verify_source_revision(SOURCE_REVISION)?;
            if documents.formats() != &formats {
                return Err(Error::invalid(
                    "genesis format catalog differs from frozen source documents",
                ));
            }
        }

        let parameters_record = self.get(stage, "ParameterTable", &genesis.parameters)?;
        let parameters = ParameterTable::private_tiny();
        if (!archived && ParameterTable::decode_exact(parameters_record.wire())? != parameters)
            || file.summary("puzzle")
                != Some(
                    &json!({"FreeBits":1,"InitialWork":8,"Segments":4,"StampBits":8,"Steps":32,"WorkMin":1}),
                )
        {
            return Err(Error::invalid("incorrect private tiny parameters"));
        }

        let reward = self.get(stage, "RewardTable", &genesis.reward_table)?;
        RewardTable::decode_verified(reward.wire())
            .map_err(|error| Error::invalid(error.to_string()))?;
        let tokenizer = self.get(stage, "Tokenizer", &genesis.tokenizer)?;
        TokenizerBundle::decode_exact(tokenizer.wire())?;
        let scorer = self.get(stage, "Scorer", &rules.scorer)?;
        let scorer = ScorerBundle::decode_exact(scorer.wire())?;
        let coefficients = self.get(stage, "Coefficients", &COEFFICIENTS_HASH)?;
        let inverse_root = self.get(stage, "InverseRoot", &INVERSE_ROOT_HASH)?;
        scorer.verify_tables(coefficients.wire(), inverse_root.wire())?;

        let pool = self.get(stage, "Pool", &genesis.pool)?;
        let suites = self.get(stage, "Suites", &genesis.guards)?;
        let pool = PoolCommitments::from_raw(pool.wire(), suites.wire())?;
        let state = self.initial_state()?;
        let upgrade = self.get(stage, "UpgradeState", &state.upgrade)?;
        let upgrade = UpgradeState::decode_exact(upgrade.wire())?;

        let mut derived = GenesisBundle::build(
            genesis.network,
            genesis.time_ms,
            Profile::NacreTiny,
            &documents,
            &parameters,
            pool,
        )
        .map_err(|error| Error::invalid(error.to_string()))?;
        if archived {
            // The archive pins the previous table and catalog. The two
            // inventories share the tiny opening minimum, rate and target.
            derived.rules.parameters = parameters_record.id();
            derived.rules.formats = formats_record.id();
            derived.genesis.parameters = derived.rules.parameters;
            derived.genesis.rules = derived.rules.hash();
            derived.upgrade = UpgradeState::genesis(derived.genesis.rules);
            derived.state.upgrade = derived.upgrade.hash();
            derived.genesis.initial_state = derived.state.hash();
        }
        if genesis != derived.genesis
            || rules != derived.rules
            || state != derived.state
            || upgrade != derived.upgrade
        {
            return Err(Error::invalid(
                "genesis rule or initial state commitment differs from derivation",
            ));
        }
        if self.manifest(stage)? != derived.zero_model {
            return Err(Error::invalid(
                "genesis zero model differs from derived manifest",
            ));
        }
        if file.summary("base_rate") != Some(&json!(derived.state.base_rate))
            || file.summary("target").and_then(|v| v.as_u64()) != Some(derived.initial_target)
        {
            return Err(Error::invalid(
                "genesis initial target differs from parameters",
            ));
        }
        Ok(())
    }
}

pub(super) struct NodeRules {
    pub rules: RuleSet,
    pub table: ParameterTable,
    pub pool: PoolCommitments,
}

impl NodeTrace {
    pub(super) fn node_genesis(&self, pins: &NodePins<'_>) -> Result<GenesisBundle> {
        let genesis = Genesis::decode_exact(self.node_record(0, "Genesis", pins.genesis)?.wire())?;
        if !matches!(genesis.network, Network::Private(_))
            || pins.source_revision == SOURCE_REVISION
        {
            return Err(Error::invalid(
                "node trace fixtures require a separate private origin and definition",
            ));
        }
        let rules = self.node_rules(0, genesis.rules, false, pins)?;
        let documents = self.node_documents(0, &rules.rules)?;
        documents.verify_source_revision(pins.source_revision)?;
        let derived = GenesisBundle::build(
            genesis.network,
            genesis.time_ms,
            Profile::NacreTiny,
            &documents,
            &rules.table,
            rules.pool,
        )
        .map_err(|error| Error::invalid(error.to_string()))?;
        let state =
            State::decode_exact(self.node_record(0, "State", genesis.initial_state)?.wire())?;
        let upgrade =
            UpgradeState::decode_exact(self.node_record(0, "UpgradeState", state.upgrade)?.wire())?;
        let model = nacre_store::Manifest::decode(
            self.node_record(0, "Manifest", genesis.zero_model)?.wire(),
        )?;
        if genesis != derived.genesis
            || rules.rules != derived.rules
            || state != derived.state
            || upgrade != derived.upgrade
            || model != derived.zero_model
            || rules.table != ParameterTable::private_tiny()
            || pins.files[0].state != state.hash()
        {
            return Err(Error::invalid(
                "node trace origin definition or closing state",
            ));
        }
        Ok(derived)
    }

    fn node_documents(&self, file: usize, rules: &RuleSet) -> Result<GenesisDocuments> {
        let formats =
            Formats::decode_exact(self.node_record(file, "Formats", rules.formats)?.wire())?;
        let definitions = formats
            .catalog()
            .iter()
            .map(|entry| {
                self.node_record(file, "FormatDefinition", entry.definition)
                    .map(crate::Record::wire)
            })
            .collect::<Result<Vec<_>>>()?;
        let definitions: [&[u8]; 16] = definitions
            .try_into()
            .map_err(|_| Error::invalid("node trace definition count"))?;
        let spec = self.node_record(file, "UpgradeSpec", rules.spec_hash)?;
        let documents = GenesisDocuments::from_raw(spec.wire(), definitions)?;
        if documents.formats() != &formats {
            return Err(Error::invalid("node trace Formats selectors"));
        }
        Ok(documents)
    }

    pub(super) fn node_rules(
        &self,
        file: usize,
        id: Hash,
        active: bool,
        pins: &NodePins<'_>,
    ) -> Result<NodeRules> {
        let rules = RuleSet::decode_exact(self.node_record(file, "RuleSet", id)?.wire())?;
        let table = ParameterTable::decode_exact(
            self.node_record(file, "ParameterTable", rules.parameters)?
                .wire(),
        )?;
        if (table.value(6, "Version"), table.value(5, "OutcomeEnabled"))
            != if active {
                (Some(7), Some(1))
            } else {
                (Some(6), Some(0))
            }
            || !active && rules.bridge.is_some()
        {
            return Err(Error::invalid("node trace Rules/table profile"));
        }
        let pool = self.node_record(file, "Pool", rules.pool)?.wire();
        let suites = self.node_record(file, "Suites", rules.guards)?.wire();
        let pool = if active {
            let approved = pins
                .activation
                .as_ref()
                .ok_or_else(|| Error::invalid("missing isolated activation pin"))?;
            PoolCommitments::from_policy1_raw(pool, suites, &approved.registry)?
        } else {
            PoolCommitments::from_raw(pool, suites)?
        };
        Ok(NodeRules { rules, table, pool })
    }

    pub(super) fn node_successor(
        &self,
        file: usize,
        proposal: &Proposal,
        prior: &NodeRules,
        pins: &NodePins<'_>,
    ) -> Result<NodeRules> {
        let approval = pins
            .activation
            .as_ref()
            .filter(|pin| pin.proposal == proposal.hash());
        let enabling = prior.pool.policy() == 0 && approval.is_some();
        let next = self.node_rules(
            file,
            proposal.successor,
            enabling || prior.pool.policy() == 1,
            pins,
        )?;
        proposal.check_successor(&next.rules)?;
        self.node_documents(file, &next.rules)?;
        if (
            next.rules.formats,
            next.rules.tokenizer,
            next.rules.scorer,
            next.rules.reward_table,
        ) != (
            prior.rules.formats,
            prior.rules.tokenizer,
            prior.rules.scorer,
            prior.rules.reward_table,
        ) {
            return Err(Error::invalid(
                "node trace successor changed fixed definitions",
            ));
        }
        if enabling {
            let approval = approval.expect("checked enabling pin");
            if proposal.kind != ProposalKind::Rules {
                return Err(Error::invalid("node trace enablement requires Rules"));
            }
            prior.table.check_outcome_enablement(&next.table)?;
            prior.pool.check_outcome_enablement(&next.pool)?;
            let bridge_id = next
                .rules
                .bridge
                .ok_or_else(|| Error::invalid("missing ExamBridge"))?;
            let bridge = nacre_rules::outcome::ExamBridge::decode_exact(
                self.node_record(file, "ExamBridge", bridge_id)?.wire(),
            )?;
            if (bridge.prior, bridge.pool, bridge.evidence)
                != (proposal.base, next.rules.pool, approval.evidence)
            {
                return Err(Error::invalid("node trace ExamBridge evidence binding"));
            }
            self.node_record(file, "UpgradeSpec", bridge.evidence)?;
        } else {
            if next.rules.bridge.is_some()
                || next.table != prior.table
                || (proposal.kind != ProposalKind::RuleData && next.pool != prior.pool)
            {
                return Err(Error::invalid(
                    "unsupported node trace successor definition change",
                ));
            }
        }
        Ok(next)
    }

    pub(super) fn node_genesis_aux(&self, genesis: &GenesisBundle) -> Result<()> {
        let rule = &genesis.rules;
        let reward = self.node_record(0, "RewardTable", rule.reward_table)?;
        RewardTable::decode_verified(reward.wire())
            .map_err(|error| Error::invalid(error.to_string()))?;
        TokenizerBundle::decode_exact(self.node_record(0, "Tokenizer", rule.tokenizer)?.wire())?;
        let scorer =
            ScorerBundle::decode_exact(self.node_record(0, "Scorer", rule.scorer)?.wire())?;
        scorer.verify_tables(
            self.node_record(0, "Coefficients", COEFFICIENTS_HASH)?
                .wire(),
            self.node_record(0, "InverseRoot", INVERSE_ROOT_HASH)?
                .wire(),
        )?;
        Ok(())
    }
}

fn check_document(path: &Path, wire: &[u8]) -> Result<Vec<u8>> {
    let raw = read_bounded(path, MAX_DOCUMENT_BYTES)?;
    if wire != raw {
        return Err(Error::invalid(format!(
            "{}: raw definition differs from committed bytes; regenerate the tiny traces with updated pins",
            path.display()
        )));
    }
    Ok(raw)
}
