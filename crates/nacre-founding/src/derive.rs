//! The founding derivation from explicit inputs, shared by every command.

use nacre_codec::{Decode, Encode, Hash, HashContext, Network, Reader, VarU64, h};
use nacre_model::Profile;
use nacre_rules::{
    DEFINITION_FILES, FoundingBundle, FoundingDocuments, FoundingPool, FoundingProfile,
    MAX_DOCUMENT_BYTES, ParameterTable, ScorerBundle, TokenizerBundle, genesis_scorer,
    is_founding_document_name, verify_founding, verify_reward_table,
};
use serde::Deserialize;

use crate::{Error, Result, hex};

/// The 193-row founding table: `01 00 c1 01` and 13287 bytes.
pub const TABLE_BYTES: usize = 13_287;
pub const TABLE_ROWS: u64 = 193;
const COEFFICIENT_BYTES: usize = 218;
const REWARD_TABLE_MAX: usize = 65_536;

pub use nacre_rules::FOUNDING_TYPED_INPUTS as TYPED_INPUTS;

/// The six canonical pins in definition record order.
pub const PIN_FILES: [&str; 6] = [
    "formats.nbe",
    "manifest.nbe",
    "state.nbe",
    "upgrade.nbe",
    "rules.nbe",
    "genesis.nbe",
];

/// An operator-supplied sustained rate in hashes per elapsed second.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rate {
    pub hashes: u64,
    pub seconds: u64,
}

/// Every explicit value of one founding network. Nothing has a default.
#[derive(Clone, Debug)]
pub struct Settings {
    pub network: u32,
    pub fork: u32,
    pub time_ms: u64,
    pub profile: Profile,
    pub revision: Hash,
    /// The file name of the report-bearing founding document.
    pub spec: String,
    pub calibration: Option<Rate>,
}

/// The raw founding sources: the report-bearing document, the sixteen
/// definitions 00..15 and the typed inputs.
#[derive(Clone, Debug)]
pub struct Sources {
    pub spec: Vec<u8>,
    pub definitions: [Vec<u8>; 16],
    pub parameters: Vec<u8>,
    pub reward_table: Vec<u8>,
    pub tokenizer: Vec<u8>,
    pub scorer: Vec<u8>,
    pub coefficients: Vec<u8>,
    pub inverse_root: Vec<u8>,
}

impl Sources {
    /// One typed input by its [`TYPED_INPUTS`] name.
    pub fn typed(&self, name: &str) -> &[u8] {
        match name {
            "parameters.nbe" => &self.parameters,
            "reward-table.nbe" => &self.reward_table,
            "tokenizer.nbe" => &self.tokenizer,
            "scorer.nbe" => &self.scorer,
            "coefficients.nbe" => &self.coefficients,
            "inverse-root.nbe" => &self.inverse_root,
            _ => unreachable!("typed input name"),
        }
    }

    pub(crate) fn typed_mut(&mut self, name: &str) -> &mut Vec<u8> {
        match name {
            "parameters.nbe" => &mut self.parameters,
            "reward-table.nbe" => &mut self.reward_table,
            "tokenizer.nbe" => &mut self.tokenizer,
            "scorer.nbe" => &mut self.scorer,
            "coefficients.nbe" => &mut self.coefficients,
            "inverse-root.nbe" => &mut self.inverse_root,
            _ => unreachable!("typed input name"),
        }
    }

    /// The upper length bound of each named input.
    pub fn max_length(name: &str, profile: Option<Profile>) -> u64 {
        match name {
            "parameters.nbe" => TABLE_BYTES as u64,
            "reward-table.nbe" => REWARD_TABLE_MAX as u64,
            "tokenizer.nbe" => TokenizerBundle::MIN_ENCODED_LEN as u64,
            "scorer.nbe" => ScorerBundle::MIN_ENCODED_LEN as u64,
            "coefficients.nbe" => COEFFICIENT_BYTES as u64,
            "inverse-root.nbe" => inverse_root_bytes(profile.unwrap_or(Profile::Nacre)) as u64,
            _ => MAX_DOCUMENT_BYTES as u64,
        }
    }
}

fn inverse_root_bytes(profile: Profile) -> usize {
    match profile {
        Profile::Nacre => 34,
        Profile::NacreTiny => 26,
    }
}

/// The checked founding derivation and its six canonical pins.
#[derive(Clone, Debug)]
pub struct Derived {
    pub bundle: FoundingBundle,
    pub table: ParameterTable,
    pub source_revision: Hash,
    pub spec_hash: Hash,
    /// Formats, Manifest, State, UpgradeState, RuleSet and Genesis.
    pub pins: [Vec<u8>; 6],
    pub ids: [Hash; 6],
}

impl Derived {
    /// `G = H("genesis", NBE(Genesis))`.
    pub fn genesis_id(&self) -> Hash {
        self.ids[5]
    }
}

pub fn profile_name(profile: Profile) -> &'static str {
    match profile {
        Profile::Nacre => "nacre",
        Profile::NacreTiny => "nacre-tiny",
    }
}

pub fn parse_profile(text: &str) -> Option<Profile> {
    match text {
        "nacre" => Some(Profile::Nacre),
        "nacre-tiny" => Some(Profile::NacreTiny),
        _ => None,
    }
}

/// A single relative file name of the operator's member form, distinct
/// from every definition and typed input name.
pub fn check_spec_name(name: &str) -> Result<()> {
    if !is_founding_document_name(name) {
        return Err(Error::refused(format!(
            "founding document name {name:?} is not a distinct single member"
        )));
    }
    Ok(())
}

/// The Pool and Suites roots of the catalog report appended to the
/// founding document, with its draw row count.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReportRoots {
    pub pool: Hash,
    pub suites: Hash,
    pub draw_rows: usize,
}

pub const REPORT_START: &str = "\n\n## Exam catalog report\n\n```json\n";
pub const REPORT_END: &str = "\n```\n";

pub fn report_roots(spec: &[u8]) -> Result<ReportRoots> {
    #[derive(Deserialize)]
    struct Report<'a> {
        version: u8,
        pool: &'a str,
        suites: &'a str,
        draw_rows: usize,
    }
    let bad = || Error::refused("founding document lacks its final exam catalog report");
    let text = std::str::from_utf8(spec).map_err(|_| bad())?;
    let (_, json) = text.rsplit_once(REPORT_START).ok_or_else(bad)?;
    let json = json.strip_suffix(REPORT_END).ok_or_else(bad)?;
    let report: Report<'_> = serde_json::from_str(json).map_err(|_| bad())?;
    if report.version != 1 {
        return Err(bad());
    }
    Ok(ReportRoots {
        pool: hex::parse_hash(report.pool).ok_or_else(bad)?,
        suites: hex::parse_hash(report.suites).ok_or_else(bad)?,
        draw_rows: report.draw_rows,
    })
}

/// Check the Pool 4 and Suites roots, bind the profile to its founding
/// policy (production: 3, tiny: 2) and require the report to name the
/// roots with the policy's draw rows: 1008 under policy 3, 1552 under 2.
pub fn catalog_roots(
    profile: Profile,
    spec: &[u8],
    pool: &[u8],
    suites: &[u8],
) -> Result<FoundingPool> {
    check_length("pool", pool.len(), 1, MAX_DOCUMENT_BYTES)?;
    check_length("suites", suites.len(), 1, MAX_DOCUMENT_BYTES)?;
    let roots = FoundingPool::from_raw(pool, suites)?;
    if roots.policy() != nacre_rules::founding_policy(profile) {
        return Err(Error::refused(format!(
            "the {} profile founds on Pool policy {}, not {}",
            profile_name(profile),
            nacre_rules::founding_policy(profile),
            roots.policy()
        )));
    }
    let report = report_roots(spec)?;
    if report.pool != roots.pool()
        || report.suites != roots.guards()
        || report.draw_rows != roots.rows()
    {
        return Err(Error::refused(
            "the founding catalog report differs from the Pool and Suites inputs",
        ));
    }
    Ok(roots)
}

fn check_length(name: &str, actual: usize, min: usize, max: usize) -> Result<()> {
    if !(min..=max).contains(&actual) {
        return Err(Error::refused(format!(
            "{name} has {actual} bytes, expected {min}..={max}"
        )));
    }
    Ok(())
}

const SPACE: u128 = 1 << 64;
const TARGET_SECS: u128 = 600;

fn in_time_band(work: u64, rate: Rate) -> Result<bool> {
    if !(1..=1 << 63).contains(&work) || rate.hashes == 0 || rate.seconds == 0 {
        return Err(Error::refused(
            "initial work or sustained rate out of range",
        ));
    }
    let numerator = SPACE * u128::from(rate.seconds);
    let denominator = (SPACE / u128::from(work)) * u128::from(rate.hashes);
    let lower = denominator.checked_mul(TARGET_SECS * 4 / 5);
    let upper = denominator.checked_mul(TARGET_SECS * 6 / 5);
    Ok(lower.is_some_and(|end| end <= numerator) && upper.is_none_or(|end| numerator <= end))
}

/// The height-zero InitialWork of the operator's measured rate: the hashes
/// expected in one BlockMillis interval at that rate, rounded half up and
/// clamped to WorkMin..=WorkMax. A clamped value whose interval leaves the
/// target band refuses. Calibration sets only the genesis value; later
/// heights follow the committed table and the per-block rule.
fn initial_work(rate: Rate) -> Result<u64> {
    let table = ParameterTable::default();
    let get = |name| table.value(6, name).expect("work parameter");
    if rate.hashes == 0 || rate.seconds == 0 {
        return Err(Error::refused(
            "initial work or sustained rate out of range",
        ));
    }
    let seconds = u128::from(rate.seconds);
    let rounded = (TARGET_SECS * u128::from(rate.hashes) + seconds / 2) / seconds;
    let work = rounded.clamp(get("WorkMin"), get("WorkMax")) as u64;
    if !in_time_band(work, rate)? {
        return Err(Error::refused(
            "InitialWork clamps cannot support the target block time",
        ));
    }
    Ok(work)
}

/// How a production founding table binds its 06 InitialWork.
#[derive(Clone, Copy)]
enum Work {
    /// The reference value of the production table.
    Reference,
    /// The value calibrated from the operator's measured rate.
    Measured(Rate),
    /// The value the authenticated table commits, for independent
    /// verification of a bundle that carries no rate.
    Committed,
}

impl Work {
    fn of(calibration: Option<Rate>) -> Self {
        calibration.map_or(Self::Reference, Self::Measured)
    }
}

/// The exact founding table for this profile: the 193-row shape with the
/// table's own six bound money values, on production the selected
/// InitialWork, and nothing else changed.
fn founding_table(raw: &[u8], profile: Profile, work: Work) -> Result<ParameterTable> {
    check_length("parameters.nbe", raw.len(), TABLE_BYTES, TABLE_BYTES)?;
    let mut reader = Reader::new(raw);
    if u16::decode(&mut reader)? != 1 || VarU64::decode(&mut reader)?.0 != TABLE_ROWS {
        return Err(Error::refused(
            "parameters.nbe is not a 193-row version 1 table",
        ));
    }
    let actual = ParameterTable::decode_founding(raw)?;
    let money = actual
        .founding_terms()
        .ok_or_else(|| Error::refused("parameters.nbe lacks the founding money terms"))?
        .money;
    let differs = || {
        Error::refused(
            "parameters.nbe differs from the founding table of its money terms and profile",
        )
    };
    let committed = actual
        .value(6, "InitialWork")
        .and_then(|work| u64::try_from(work).ok())
        .ok_or_else(differs)?;
    let expected = match (profile, work) {
        (Profile::NacreTiny, Work::Reference | Work::Committed) => {
            ParameterTable::founding_tiny(money)?
        }
        (Profile::NacreTiny, Work::Measured(_)) => {
            return Err(Error::refused("a tiny profile takes no calibration"));
        }
        (Profile::Nacre, Work::Reference) => ParameterTable::founding(money)?,
        (Profile::Nacre, Work::Measured(rate)) => {
            ParameterTable::founding_measured(money, initial_work(rate)?)?
        }
        (Profile::Nacre, Work::Committed) => {
            ParameterTable::founding_measured(money, committed).map_err(|_| differs())?
        }
    };
    if actual != expected || raw != expected.encode_to_vec() {
        let expected_work = expected.value(6, "InitialWork");
        // Name the work when it is the only difference.
        if profile == Profile::Nacre
            && expected_work != Some(u128::from(committed))
            && ParameterTable::founding_measured(money, committed).is_ok_and(|t| t == actual)
        {
            let source = match work {
                Work::Measured(_) => "the --calibration rate",
                _ => "the reference; pass the measured --calibration",
            };
            return Err(Error::refused(format!(
                "parameters.nbe InitialWork {committed} differs from {} of {source}",
                expected_work.unwrap_or_default()
            )));
        }
        return Err(differs());
    }
    Ok(actual)
}

/// Derive and check the founding genesis of one network from explicit
/// inputs. `pool` and `suites` are the Pool 4 and Suites preimages named by
/// the founding document's catalog report.
pub fn derive(
    settings: &Settings,
    sources: &Sources,
    pool: &[u8],
    suites: &[u8],
) -> Result<Derived> {
    derive_with(
        settings,
        sources,
        pool,
        suites,
        Work::of(settings.calibration),
    )
}

/// The same derivation of a public bundle, which carries no measured rate:
/// a production table binds the InitialWork it commits and every other row
/// must be the reference. The table, rules and genesis pins then
/// authenticate that value. `settings.calibration` must be absent.
pub fn derive_committed(
    settings: &Settings,
    sources: &Sources,
    pool: &[u8],
    suites: &[u8],
) -> Result<Derived> {
    if settings.calibration.is_some() {
        return Err(Error::refused(
            "a committed founding table takes no calibration",
        ));
    }
    derive_with(settings, sources, pool, suites, Work::Committed)
}

fn derive_with(
    settings: &Settings,
    sources: &Sources,
    pool: &[u8],
    suites: &[u8],
    work: Work,
) -> Result<Derived> {
    let network = Network::from_id(settings.network)
        .ok_or_else(|| Error::refused("network ID 0 is not a network"))?;
    if settings.fork != 0 {
        return Err(Error::refused("a genesis has fork ID 0"));
    }
    if settings.time_ms == 0 {
        return Err(Error::refused("genesis time_ms must be nonzero"));
    }
    check_spec_name(&settings.spec)?;
    check_length(&settings.spec, sources.spec.len(), 1, MAX_DOCUMENT_BYTES)?;
    for (raw, name) in sources.definitions.iter().zip(DEFINITION_FILES) {
        check_length(name, raw.len(), 1, MAX_DOCUMENT_BYTES)?;
    }
    let definitions = sources.definitions.each_ref().map(Vec::as_slice);
    let documents = FoundingDocuments::from_raw(&sources.spec, definitions)?;
    documents.verify_source_revision(settings.revision)?;

    catalog_roots(settings.profile, &sources.spec, pool, suites)?;

    let table = founding_table(&sources.parameters, settings.profile, work)?;

    check_length(
        "tokenizer.nbe",
        sources.tokenizer.len(),
        TokenizerBundle::MIN_ENCODED_LEN,
        TokenizerBundle::MIN_ENCODED_LEN,
    )?;
    let tokenizer = TokenizerBundle::decode_exact(&sources.tokenizer)?;
    if tokenizer != TokenizerBundle::pinned()? {
        return Err(Error::refused(
            "tokenizer.nbe differs from the pinned tokenizer",
        ));
    }
    let scorer_bytes = ScorerBundle::MIN_ENCODED_LEN;
    check_length(
        "scorer.nbe",
        sources.scorer.len(),
        scorer_bytes,
        scorer_bytes,
    )?;
    check_length(
        "coefficients.nbe",
        sources.coefficients.len(),
        COEFFICIENT_BYTES,
        COEFFICIENT_BYTES,
    )?;
    let root_bytes = inverse_root_bytes(settings.profile);
    check_length(
        "inverse-root.nbe",
        sources.inverse_root.len(),
        root_bytes,
        root_bytes,
    )?;
    let scorer = ScorerBundle::decode_exact(&sources.scorer)?;
    if scorer != genesis_scorer(settings.profile)? {
        return Err(Error::refused("scorer.nbe differs from the profile scorer"));
    }
    scorer.verify_tables(&sources.coefficients, &sources.inverse_root)?;
    check_length(
        "reward-table.nbe",
        sources.reward_table.len(),
        1,
        REWARD_TABLE_MAX,
    )?;
    verify_reward_table(&sources.reward_table)?;

    let bundle = nacre_rules::founding(
        &sources.spec,
        definitions,
        &table,
        FoundingProfile {
            network,
            time_ms: settings.time_ms,
            model: settings.profile,
            pool,
            suites,
        },
    )?;
    verify_founding(
        &bundle,
        &bundle.genesis,
        &bundle.rules,
        bundle.formats(),
        &table,
    )?;
    if bundle.rules.scorer != scorer.hash()
        || bundle.rules.tokenizer != tokenizer.hash()
        || bundle.rules.reward_table != h(HashContext::RewardTable, &sources.reward_table)
        || bundle.rules.parameters != h(HashContext::Parameters, &sources.parameters)
    {
        return Err(Error::refused(
            "scorer, tokenizer, reward or table commitment",
        ));
    }
    let pins = [
        bundle.formats().encode_to_vec(),
        bundle.zero_model.encode()?,
        bundle.state.encode_to_vec(),
        bundle.upgrade.encode_to_vec(),
        bundle.rules.encode_to_vec(),
        bundle.genesis.encode_to_vec(),
    ];
    let ids = [
        bundle.formats().hash(),
        bundle.zero_model.model_hash(),
        bundle.state.hash(),
        bundle.upgrade.hash(),
        bundle.rules.hash(),
        bundle.genesis.hash(),
    ];
    let contexts = [
        HashContext::Formats,
        HashContext::Manifest,
        HashContext::State,
        HashContext::UpgradeState,
        HashContext::Rules,
        HashContext::Genesis,
    ];
    for ((pin, id), context) in pins.iter().zip(&ids).zip(contexts) {
        if h(context, pin) != *id {
            return Err(Error::refused("a canonical pin differs from its typed ID"));
        }
    }
    Ok(Derived {
        source_revision: documents.source_revision(),
        spec_hash: documents.spec_hash(),
        bundle,
        table,
        pins,
        ids,
    })
}

#[cfg(test)]
mod tests {
    use nacre_codec::{Encode, List, exam};
    use nacre_exam::{Bucket, SafetyPool, Suites, TextPool};

    use super::*;

    /// Structural Pool 4 roots: loss buckets at `counts` with distinct
    /// shard IDs. Root checks read no shard contents.
    fn roots(counts: [u32; 7], suites: &Suites, text: bool) -> (Vec<u8>, Vec<u8>) {
        let loss = counts
            .iter()
            .enumerate()
            .map(|(kind, &count)| Bucket {
                kind: kind as u8,
                count,
                shards: List::new(
                    (0..count.div_ceil(1024))
                        .map(|shard| {
                            [kind as u8 + 1, shard as u8, 0x5a, 7]
                                .repeat(8)
                                .try_into()
                                .unwrap()
                        })
                        .collect(),
                )
                .unwrap(),
            })
            .collect();
        let suites_raw = suites.encode_to_vec();
        let pool = SafetyPool {
            loss: List::new(loss).unwrap(),
            suites: h(HashContext::ExamSuites, &suites_raw),
        };
        let pool_raw = if text {
            TextPool(pool).encode_to_vec()
        } else {
            pool.encode_to_vec()
        };
        (pool_raw, suites_raw)
    }

    fn document(pool: &[u8], suites: &[u8], draw_rows: usize) -> Vec<u8> {
        format!(
            "# Founding{REPORT_START}{{\"version\":1,\"pool\":\"{}\",\"suites\":\"{}\",\"draw_rows\":{draw_rows}}}{REPORT_END}",
            hex::encode(&h(HashContext::ExamPool, pool)),
            hex::encode(&h(HashContext::ExamSuites, suites)),
        )
        .into_bytes()
    }

    #[test]
    fn text_founding_roots_take_their_rows_from_the_policy() {
        let counts = exam::TEXT_QUOTAS[..7].try_into().unwrap();
        let (pool, suites) = roots(counts, &Suites::text(), true);
        let checked = catalog_roots(
            Profile::Nacre,
            &document(&pool, &suites, 1008),
            &pool,
            &suites,
        )
        .unwrap();
        assert_eq!(
            (checked.policy(), checked.rows()),
            (exam::TEXT_POLICY, 1008)
        );
        assert_eq!(checked.pool(), h(HashContext::ExamPool, &pool));
        for rows in [1552, 1544, 1000] {
            assert!(
                catalog_roots(
                    Profile::Nacre,
                    &document(&pool, &suites, rows),
                    &pool,
                    &suites
                )
                .is_err()
            );
        }
        // Policy 3 requires empty quota-0 buckets and its paid quotas.
        let mut with_kind5 = counts;
        with_kind5[5] = 100;
        let mut short = counts;
        short[6] = 60;
        for counts in [with_kind5, short] {
            let (pool, suites) = roots(counts, &Suites::text(), true);
            assert!(
                catalog_roots(
                    Profile::Nacre,
                    &document(&pool, &suites, 1008),
                    &pool,
                    &suites
                )
                .is_err()
            );
        }
        // The same empty Suites cannot back a policy 2 founding.
        let (pool, suites) = roots(counts, &Suites::text(), false);
        for profile in [Profile::Nacre, Profile::NacreTiny] {
            assert!(
                catalog_roots(profile, &document(&pool, &suites, 1552), &pool, &suites).is_err()
            );
        }
        // The tiny profile keeps policy 2, so it refuses the text founding base.
        let (pool, suites) = roots(counts, &Suites::text(), true);
        let refused = catalog_roots(
            Profile::NacreTiny,
            &document(&pool, &suites, 1008),
            &pool,
            &suites,
        );
        assert!(matches!(refused, Err(Error::Refused(_))), "{refused:?}");
    }

    #[test]
    fn full_founding_roots_keep_1552_rows() {
        let suites = Suites {
            buckets: List::new(
                (7u8..25)
                    .map(|kind| {
                        let count = exam::QUOTAS[usize::from(kind)];
                        Bucket {
                            kind,
                            count,
                            shards: List::new(vec![[kind, 9, 9, 9].repeat(8).try_into().unwrap()])
                                .unwrap(),
                        }
                    })
                    .collect(),
            )
            .unwrap(),
        };
        let counts = exam::QUOTAS[..7].try_into().unwrap();
        let (pool, raw_suites) = roots(counts, &suites, false);
        let checked = catalog_roots(
            Profile::NacreTiny,
            &document(&pool, &raw_suites, 1552),
            &pool,
            &raw_suites,
        )
        .unwrap();
        assert_eq!(
            (checked.policy(), checked.rows()),
            (exam::SAFETY_POLICY, 1552)
        );
        assert!(
            catalog_roots(
                Profile::NacreTiny,
                &document(&pool, &raw_suites, 1008),
                &pool,
                &raw_suites
            )
            .is_err()
        );
        // The production profile founds only on policy 3.
        assert!(
            catalog_roots(
                Profile::Nacre,
                &document(&pool, &raw_suites, 1552),
                &pool,
                &raw_suites
            )
            .is_err()
        );
        // Policy 3 over the full quotas refuses the nonempty kind 5 bucket.
        let (pool, raw_suites) = roots(counts, &suites, true);
        assert!(
            catalog_roots(
                Profile::NacreTiny,
                &document(&pool, &raw_suites, 1008),
                &pool,
                &raw_suites
            )
            .is_err()
        );
        // The production profile founds only on policy 3.
        assert!(
            catalog_roots(
                Profile::Nacre,
                &document(&pool, &raw_suites, 1552),
                &pool,
                &raw_suites
            )
            .is_err()
        );
    }
}
