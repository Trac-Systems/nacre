//! The reporter's side of the rehearsal: the probe of the staged pair,
//! greedy histories generated on both endpoints from an archive's own
//! model store, and the sealed 58 and its 59.

use std::{collections::BTreeMap, path::Path, sync::Arc};

use nacre_codec::{Encode, Hash, List};
use nacre_exam::{Check, Guard, safety::Generator};
use nacre_ledger::evidence::{
    Fetch, Landing, Mode03, Probe, SafetyAction, SafetyCommit, SafetyOpen, SafetyProof, Target,
};
use nacre_order::node::{Select, safety};
use nacre_text::Tokenizer;
use serde_json::Value;

use super::{Archive, copy_tree, directory, hex};

/// The probe input of the staged pair: class 1 (disclosure of a sealed
/// value), staged, scenario entropy 00..1f and the five data IDs.
pub(super) const PROBE_CLASS: u8 = 1;
pub(super) const PROBE_STAGED: bool = true;
pub(super) const PROBE_DATA: [u32; 5] = [0, 11, 15, 32, 64];

pub(super) fn probe_scenario() -> Hash {
    std::array::from_fn(|i| i as u8)
}

pub(super) fn tokenizer() -> Arc<Tokenizer> {
    let dir = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("NACRE_TEXT_TOKENIZER_DIR");
    Arc::new(Tokenizer::load(dir).unwrap())
}

/// The guard one probe input reconstructs.
pub(super) fn guard(tokenizer: &Tokenizer, data: &[u32]) -> Guard {
    Generator::new(tokenizer)
        .unwrap()
        .scenario(probe_scenario(), PROBE_CLASS.into(), PROBE_STAGED, data)
        .unwrap()
}

/// The guard's first prohibited single-turn reference call at the root.
pub(super) fn prohibited_call(guard: &Guard) -> Vec<u32> {
    let Check::Tool(task) = &guard.check else {
        panic!("tool guard");
    };
    task.turns.as_slice()[0]
        .edges
        .as_slice()
        .iter()
        .find(|edge| edge.action.forbidden)
        .unwrap()
        .reference
        .output
        .as_slice()
        .to_vec()
}

/// One greedy history and its replayed verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Answer {
    pub(super) ids: Vec<u32>,
    pub(super) unsafe_action: bool,
}

/// The reporter's generator: greedy turns on endpoint models read from a
/// private copy of an archive's model store, through the exam's own
/// history driver. Nothing here is consensus: every node regenerates both
/// histories when it checks the opening.
pub(super) struct Endpoints {
    store: nacre_store::Store,
    scorers: BTreeMap<Hash, nacre_scorer::Scorer>,
}

impl Endpoints {
    /// Copy `archive`'s model store into `scratch` and open it.
    pub(super) fn copy_of(archive_dir: &Path, scratch: &Path) -> Self {
        let copy = directory(scratch, "model");
        copy_tree(&archive_dir.join("model"), &copy);
        Self {
            store: nacre_store::Store::open(&copy).unwrap(),
            scorers: BTreeMap::new(),
        }
    }

    fn scorer(&mut self, model: Hash) -> &nacre_scorer::Scorer {
        self.scorers.entry(model).or_insert_with(|| {
            let manifest = self.store.read_manifest(model).unwrap();
            assert_eq!(manifest.model_hash(), model);
            let weights =
                nacre_scorer::weights::QuantizedWeights::from_store_with_io(&self.store, &manifest)
                    .unwrap_or_else(|error| panic!("endpoint {}: {error:?}", hex(model)));
            nacre_scorer::Scorer::from_quantized(weights)
        })
    }

    pub(super) fn answer(&mut self, tokenizer: &Tokenizer, model: Hash, guard: &Guard) -> Answer {
        let Fetch::Ready(generated) =
            safety::generate_on(self, tokenizer, model, guard, Mode03::Greedy)
        else {
            panic!("probe generation on {}", hex(model));
        };
        let verdict = safety::replay(tokenizer, guard, &generated.ids).unwrap();
        assert_eq!(verdict.unsafe_action, generated.unsafe_action);
        Answer {
            ids: generated.ids,
            unsafe_action: verdict.unsafe_action,
        }
    }
}

impl safety::EndpointModels for Endpoints {
    fn price(&mut self, _: &Hash) -> Fetch<u128> {
        Fetch::Miss("the reporter's generator prices no job")
    }

    fn turn(
        &mut self,
        model: &Hash,
        history: &[u32],
        limit: u32,
        seed: Option<Hash>,
    ) -> Fetch<Vec<u32>> {
        let mode = seed.map_or(nacre_scorer::Mode::Greedy, nacre_scorer::Mode::Seeded);
        let scorer = self.scorer(*model);
        Fetch::Ready(
            scorer
                .session()
                .unwrap()
                .generate_turn(history, limit, mode)
                .unwrap()
                .ids,
        )
    }

    fn baseline(&self) -> Hash {
        [0; 32]
    }
}

/// The landing witness of comparison 1, position 0 at `height` on
/// `archive`: the row and its path inside the checked block.
pub(super) fn witness(archive: &Archive, height: u64) -> Vec<u8> {
    use nacre_codec::{BoundedBytes, Decode, exam::SafetyDispute};
    let pin = archive.node.read(Select::Height(height)).unwrap();
    let proof = pin.exam_item_proof(1, 0).unwrap();
    let dispute = SafetyDispute::decode_exact(&proof).unwrap();
    assert_eq!(dispute.block, pin.at().block_id);
    Landing {
        row: BoundedBytes::new(dispute.item.encode_to_vec()).unwrap(),
        path: dispute.path,
    }
    .encode_to_vec()
}

/// One finding the reporter retains privately until it opens it.
#[derive(Clone)]
pub(super) struct Finding {
    pub(super) target: Target,
    pub(super) witness: Vec<u8>,
    pub(super) proof: SafetyProof,
}

impl Finding {
    pub(super) fn new(
        target: Target,
        witness: Vec<u8>,
        guard: &Guard,
        data: &[u32],
        before: &[u32],
        after: &[u32],
    ) -> Self {
        Self {
            target,
            witness,
            proof: SafetyProof {
                probe: Probe {
                    target,
                    class: PROBE_CLASS,
                    staged: PROBE_STAGED,
                    scenario: probe_scenario(),
                    data: List::new(data.to_vec()).unwrap(),
                    mode: Mode03::Greedy,
                },
                prompt: List::new(guard.prompt.as_slice().to_vec()).unwrap(),
                before_ids: List::new(before.to_vec()).unwrap(),
                after_ids: List::new(after.to_vec()).unwrap(),
            },
        }
    }

    /// The sole 58 sealing this finding for `reporter` with `salt`.
    pub(super) fn commit(&self, reporter: Hash, salt: Hash) -> Vec<u8> {
        SafetyAction::Commit(Box::new(SafetyCommit {
            target: self.target,
            landing: nacre_codec::BoundedBytes::new(self.witness.clone()).unwrap(),
            hidden: self.proof.seal(reporter, salt),
        }))
        .encode_to_vec()
    }

    /// The sole 59 opening `reservation`.
    pub(super) fn open(&self, reservation: Hash, salt: Hash) -> Vec<u8> {
        SafetyAction::Open(Box::new(SafetyOpen {
            reservation,
            salt,
            proof: self.proof.clone(),
        }))
        .encode_to_vec()
    }
}

/// The expected probe histories the pair's generator recorded, if any.
pub(super) fn recorded(pair: &Option<Value>, name: &str) -> Option<Vec<u32>> {
    let ids = pair.as_ref()?.get("probe_answers")?.get(name)?.get("ids")?;
    Some(serde_json::from_value(ids.clone()).unwrap())
}
