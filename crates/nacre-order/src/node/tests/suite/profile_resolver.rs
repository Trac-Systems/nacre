use nacre_codec::{Decode, Encode, Network};
use nacre_model::Profile;
use nacre_rules::{
    GenesisBundle, GenesisDocuments, Retirement, Transition, TransitionOutcome,
    outcome::{ExamBridge, Registry},
};

use super::*;
use crate::OrderParameters;

const POOL: &[u8] = include_bytes!("../../../../../nacre-rules/tests/fixtures/pool.nbe");
const SUITES: &[u8] = include_bytes!("../../../../../nacre-rules/tests/fixtures/suites.nbe");

pub(crate) fn pool1() -> PoolCommitments {
    let mut families = Registry::launch().families().to_vec();
    families[3].enabled = true;
    let registry = Registry::new(families).unwrap();
    let mut raw = POOL.to_vec();
    raw[..5].copy_from_slice(&[3, 0, 0, 1, 0]);
    raw.extend(registry.encode_extension().unwrap());
    PoolCommitments::from_policy1_raw(&raw, SUITES, &registry).unwrap()
}

fn tiny(
    documents: &GenesisDocuments,
    table: &ParameterTable,
    pool: PoolCommitments,
) -> GenesisBundle {
    GenesisBundle::build(
        Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap(),
        1_800_000_000_000,
        Profile::NacreTiny,
        documents,
        table,
        pool,
    )
    .unwrap()
}

#[test]
fn prepared_and_active_columns_follow_installed_rules() {
    let documents = GenesisDocuments::pinned().unwrap();
    let formats = documents.formats();
    let pin = formats.hash();
    let pool = PoolCommitments::from_raw(POOL, SUITES).unwrap();
    let active_pool = pool1();
    let table = ParameterTable::private_tiny();
    let active_table = ParameterTable::active()
        .with_values(&[
            (6, "InitialWork", 8),
            (6, "WorkMin", 1),
            (6, "Segments", 4),
            (6, "Steps", 32),
            (6, "StampBits", 8),
            (6, "FreeBits", 1),
        ])
        .unwrap();
    let bundle = tiny(&documents, &table, pool);
    let genesis = OrderParameters::from_verified_genesis(
        &bundle.genesis,
        &bundle.rules,
        formats,
        pin,
        &table,
        pool,
    )
    .unwrap();
    assert_eq!(
        genesis.historical_profile(),
        Some(HistoricalProfile::Prepared)
    );
    assert_eq!(genesis.get("Version"), 6);
    assert_eq!(genesis.hash(), bundle.genesis.parameters);
    table.check_outcome_enablement(&active_table).unwrap();
    pool.check_outcome_enablement(&active_pool).unwrap();

    let mut next = bundle.rules.clone();
    next.predecessor = bundle.rules.hash();
    next.parameters = active_table.hash();
    next.pool = active_pool.pool();
    next.bridge = Some(
        ExamBridge {
            prior: next.predecessor,
            pool: next.pool,
            evidence: [0x21; 32],
        }
        .hash(),
    );

    // Supply each effective rules ID as returned by the transition owner.
    // This exercises column selection without granting proposal approval.
    for (outcome, installed) in [
        (TransitionOutcome::Active, next.hash()),
        (TransitionOutcome::Failed, bundle.rules.hash()),
        (TransitionOutcome::Rejected, bundle.rules.hash()),
    ] {
        let transition = Transition {
            proposal: [0x24; 32],
            artifact: None,
            outcome,
            rules: installed,
            model: bundle.genesis.zero_model,
            minimum: bundle.state.minimum,
        };
        let transition = Transition::decode_exact(&transition.encode_to_vec()).unwrap();
        let resolved = HistoricalDefinitions {
            installed: transition.rules,
            rules: &next,
            formats,
            prepared_pin: pin,
            table: &active_table,
            pool: active_pool,
        };
        let result = OrderParameters::from_verified_rules(resolved);
        if outcome == TransitionOutcome::Active {
            let order = result.unwrap();
            assert_eq!(order.historical_profile(), Some(HistoricalProfile::Active));
            assert_eq!(order.get("Version"), 7);
            assert_eq!(order.hash(), next.parameters);
            assert!(order.same_work_rules(&genesis));
        } else {
            assert_eq!(
                result,
                Err(Error::InvalidValue("historical rule commitments"))
            );
            let order = OrderParameters::from_verified_rules(HistoricalDefinitions {
                installed: transition.rules,
                rules: &bundle.rules,
                formats,
                prepared_pin: pin,
                table: &table,
                pool,
            })
            .unwrap();
            assert_eq!(order, genesis);
        }
    }

    for (table, pool, expected) in [
        (&table, pool, Ok(HistoricalProfile::Prepared)),
        (&table, active_pool, Err("mixed historical exam profile")),
        (&active_table, pool, Err("mixed historical exam profile")),
        (&active_table, active_pool, Ok(HistoricalProfile::Active)),
    ] {
        next.parameters = table.hash();
        next.pool = pool.pool();
        next.bridge = None;
        let resolve = |rules: &RuleSet| {
            HistoricalDefinitions {
                installed: rules.hash(),
                rules,
                formats,
                prepared_pin: pin,
                table,
                pool,
            }
            .resolve()
        };
        assert_eq!(resolve(&next), expected.map_err(Error::InvalidValue));
        if table.outcome_enabled() && pool.policy() == 1 {
            next.predecessor = [0; 32];
            assert_eq!(
                resolve(&next),
                Err(Error::InvalidValue("answer credit at genesis"))
            );
        }
    }
}

#[test]
fn definition_identity_and_every_selector_are_checked() {
    let documents = GenesisDocuments::pinned().unwrap();
    let formats = documents.formats();
    let pin = formats.hash();
    for (file, entry) in formats.catalog().iter().enumerate() {
        for version in [entry.version - 1, entry.version, entry.version + 1] {
            let mut catalog = formats.catalog().to_vec();
            catalog[file].version = version;
            let changed = Formats::new(catalog, None, None).unwrap();
            let expected = if version == entry.version {
                Ok(DefinitionProfile::Prepared)
            } else {
                Err(Error::InvalidValue("historical definition selectors"))
            };
            assert_eq!(
                DefinitionProfile::resolve(&changed, changed.hash()),
                expected
            );
        }
        let mut catalog = formats.catalog().to_vec();
        catalog[file].definition[0] ^= 1;
        let changed = Formats::new(catalog, None, None).unwrap();
        assert_eq!(
            DefinitionProfile::resolve(&changed, pin),
            Err(Error::InvalidValue("unsupported historical definition pin"))
        );
    }
    for changed in [
        Formats::new(formats.catalog().to_vec(), Some([1; 32]), None).unwrap(),
        Formats::new(
            formats.catalog().to_vec(),
            None,
            Some(Retirement {
                key_tag: 0,
                notice: 1,
                retire: 2,
                treatment: [2; 32],
            }),
        )
        .unwrap(),
    ] {
        assert_eq!(
            DefinitionProfile::resolve(&changed, changed.hash()),
            Err(Error::InvalidValue("historical definition selectors"))
        );
    }
}
