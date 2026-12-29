//! Disposable checked read points with zero-scale policy-1 terms.

use super::*;
use crate::{
    node::policy1::{
        close::{Measurement, OutcomeClock},
        trial::{Anchor, FrozenTrial},
    },
    parameters::profile::HistoricalDefinitions,
};
use nacre_rules::{
    GenesisDocuments, ParameterTable, PoolCommitments, RuleSet,
    outcome::{Difficulty, Plan, Registry},
};

impl<S: CatalogSource + Clone, D: Clone> Coordinator<S, D> {
    /// Simulate a checked outcome clock and the window it freezes on a
    /// short private branch. These read points only exist in memory.
    pub fn fixture_exam_plan(
        &mut self,
        prepared: &RuleSet,
        pool: &[u8],
        suites: &[u8],
    ) -> Result<(At, At)> {
        require(
            matches!(self.genesis.network, nacre_codec::Network::Private(_))
                && prepared.hash() == self.genesis.rules,
            "private exam plan fixture",
        )?;
        const START: u64 = 2;
        let payout = [74; 32];
        self.fixture_advance(START - 1, payout)?;
        let pin = self.read(Select::Head)?;
        let (trial, terms) = pin.order.start_trial_at(START, START - 1)?;
        let anchor = pin.at();
        let rules_id = pin.order.active().rules;
        self.fixture_advance(trial.heights.f - 1, payout)?;
        let opening = self.read(Select::Head)?.at();
        let start = self.read(Select::Height(START))?.at().block_id;

        let mut families = Registry::launch().families().to_vec();
        for family in &mut families {
            family.enabled = family.id != 7;
        }
        let registry = Arc::new(Registry::new(families)?);
        let mut levels = vec![0; registry.families().len()];
        levels[3] = 2;
        levels[7] = 5;
        let plan = Plan::new(&registry, 0, levels)?;
        let mut raw = vec![3, 0, 0, 1, 0];
        raw.extend_from_slice(pool.get(5..).ok_or(Failure::MissingData)?);
        raw.extend(registry.encode_extension()?);
        let pool = PoolCommitments::from_policy1_raw(&raw, suites, &registry)?;
        let table = ParameterTable::active();
        let documents = GenesisDocuments::pinned()?;
        let formats = documents.formats();
        let entry = self
            .nodes
            .get_mut(&anchor.block_id)
            .expect("fixture anchor");
        let state = Arc::make_mut(&mut entry.state);
        let mut definition = prepared.clone();
        definition.predecessor = rules_id;
        definition.parameters = table.hash();
        definition.pool = pool.pool();
        let mut rules = Rules::project(&state.rules.table, None)?;
        rules.order = OrderParameters::from_verified_rules(HistoricalDefinitions {
            installed: definition.hash(),
            rules: &definition,
            formats,
            prepared_pin: formats.hash(),
            table: &table,
            pool,
        })?;
        rules.table = table;
        rules.documents = Some((definition, formats.clone()));
        let measurement = Measurement::new(&rules.table, rules.documents.as_ref(), &registry)?;
        state.upgrades.set_test_outcome(OutcomeClock::test_state(
            measurement,
            Difficulty::new(plan.clone(), 0),
            anchor.height,
        ));
        let catalog = state.exams.active();
        let pins = nacre_exam::CatalogPins {
            pool: pool.pool(),
            ..catalog.pins()
        };
        state.exams = nacre_exam::ExamHistory::new(catalog.rebind_policy1(
            pins,
            &raw,
            suites,
            nacre_exam::Policy1::new(Arc::clone(&registry), Arc::default()),
        )?);
        state.rules = Arc::new(rules);
        let frozen = FrozenTrial::open(
            &Anchor {
                net: (anchor.network, anchor.fork),
                id: anchor.block_id,
                height: anchor.height,
                last_reset: 0,
                last_transition: 0,
                rules: rules_id,
                order: &state.rules.order,
                table: &state.rules.table,
                pool: pool.pool(),
                registry: &registry,
                plan: &plan,
                capacity: terms.frozen,
            },
            false,
        )?
        .ok_or(Failure::MissingData)?;
        assert_eq!(frozen.start().context, terms.context);
        assert_eq!(frozen.start().heights, terms.heights);
        let window = Window::start_outcome(
            frozen,
            state.release,
            state.ledger.ledger(),
            state.rules.limits,
            state.service_history.clone(),
            BTreeMap::new(),
        )?;
        let entry = self.nodes.get_mut(&start).expect("fixture window");
        Arc::make_mut(&mut entry.state)
            .windows
            .insert(START, Arc::new(window));
        Ok((anchor, opening))
    }
}
