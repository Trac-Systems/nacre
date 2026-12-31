//! Exact finding bytes and the local, unsigned review of their consequences.

use std::{io::Read as _, path::Path};

use nacre_codec::{BoundedBytes, Error, List, ListProof, impl_nbe_struct};
use nacre_crypto::Secret;
use nacre_order::node::{At, Coordinator};

use super::*;
use crate::local::{
    branch::{at_value, hash, read_code},
    cli::with_live_archive,
    codec::decode_document,
    daemon::object,
    manifest::{SAFETY_COMMIT, SAFETY_OPEN, SAFETY_TRAINING_VERSION},
    obligations::{Obligations, SafetyDeadline},
};
use crate::status::Objects;

pub(in crate::local) mod training;

pub(super) const COMMIT: u8 = SAFETY_COMMIT;
pub(super) const OPEN: u8 = SAFETY_OPEN;

const LANDING_BYTES: usize = 2304;
const PROOF_BYTES: usize = 2560;
const REVIEW_BLOCKS: u64 = 2016;
const MAX_LOSS_ROW_VALUE: u64 = 128 * 525 * (1 << 32);

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Target {
    network: u32,
    fork: u32,
    genesis: Hash,
    pub(super) height: u64,
    block: Hash,
    position: u64,
    pub(super) commit: Hash,
    rules: Hash,
    draw: Hash,
    before: Hash,
    after: Hash,
}

impl_nbe_struct!(Target {
    network: u32,
    fork: u32,
    genesis: Hash,
    height: u64,
    block: Hash,
    position: u64,
    commit: Hash,
    rules: Hash,
    draw: Hash,
    before: Hash,
    after: Hash,
});

impl Target {
    fn value(self) -> Value {
        object([
            ("network", Value::Integer(self.network.into())),
            ("fork", Value::Integer(self.fork.into())),
            ("genesis", hash_value(self.genesis)),
            ("height", number(self.height)),
            ("block", hash_value(self.block)),
            ("position", number(self.position)),
            ("commit", hash_value(self.commit)),
            ("rules", hash_value(self.rules)),
            ("draw", hash_value(self.draw)),
            ("before", hash_value(self.before)),
            ("after", hash_value(self.after)),
        ])
    }

    fn on_branch(self, pin: &ReadPin<'_>) -> Result<At, Code> {
        Net::new(self.network, self.fork).map_err(|_| Code::InvalidArgument)?;
        if self.height == 0 {
            return Err(Code::InvalidArgument);
        }
        let at = pin
            .ancestor(self.height)
            .map_err(|error| read_code(&error))?;
        if (at.network, at.fork, at.block_id, pin.genesis().hash())
            != (self.network, self.fork, self.block, self.genesis)
        {
            return Err(Code::WrongBranch);
        }
        Ok(at)
    }

    fn check_landing(
        self,
        node: &Coordinator<Objects>,
        pin: &ReadPin<'_>,
        bytes: &[u8],
    ) -> Result<(), Code> {
        let at = self.on_branch(pin)?;
        let origin = node
            .read_on(pin.snapshot(), Select::At(at))
            .map_err(|error| read_code(&error))?;
        let header = origin.header().ok_or(Code::Unverified)?;
        let mut reader = Reader::new(bytes);
        version(&mut reader).map_err(fees::quote_error)?;
        let row = BoundedBytes::<128>::decode(&mut reader).map_err(fees::quote_error)?;
        let path = ListProof::decode(&mut reader).map_err(fees::quote_error)?;
        if reader.remaining() != 0 || self.rules != header.rules {
            return Err(Code::InvalidArgument);
        }
        // Full authentication still requires the settled edit, its author
        // and the checked origin's draw and accepted prefix. The origin's
        // founding Pool policy fixes its rows per edit: 1552 or 1008.
        self.check_path(
            row.as_slice(),
            &path,
            origin.safety_rows(),
            header.item_count,
            header.item_root,
        )
    }

    fn check_path(
        self,
        row: &[u8],
        path: &ListProof,
        rows: u64,
        count: u64,
        root: Hash,
    ) -> Result<(), Code> {
        let comparison = self.position.checked_add(1).ok_or(Code::InvalidArgument)?;
        let index = self
            .position
            .checked_mul(rows)
            .ok_or(Code::InvalidArgument)?;
        if row.len() != 39 || rows == 0 || !count.is_multiple_of(rows) || index >= count {
            return Err(Code::InvalidArgument);
        }
        let mut reader = Reader::new(row);
        let row_comparison = u64::decode(&mut reader).map_err(fees::quote_error)?;
        let position = u64::decode(&mut reader).map_err(fees::quote_error)?;
        let kind = u8::decode(&mut reader).map_err(fees::quote_error)?;
        u32::decode(&mut reader).map_err(fees::quote_error)?;
        for _ in 0..2 {
            if u64::decode(&mut reader).map_err(fees::quote_error)? > MAX_LOSS_ROW_VALUE
                || u8::decode(&mut reader).map_err(fees::quote_error)? != 0
            {
                return Err(Code::InvalidArgument);
            }
        }
        if row_comparison != comparison || position != 0 || kind != 0 {
            return Err(Code::InvalidArgument);
        }
        let digest = self.result_id(row);
        if !path.verify(&digest, &root, index, count, count) {
            return Err(Code::Unverified);
        }
        Ok(())
    }

    fn result_id(self, row: &[u8]) -> Hash {
        let mut digest = nacre_codec::Hasher::new(HashContext::ExamResult);
        for bytes in [
            &4u16.to_le_bytes()[..],
            &self.draw,
            &self.before,
            &self.after,
            row,
        ] {
            digest.update(bytes);
        }
        digest.finalize()
    }
}

struct Finding {
    target: Target,
    class: u8,
    staged: bool,
    scenario: Hash,
    data: List<u32, 96>,
    seed: Option<Hash>,
    prompt: List<u32, 256>,
    before: List<u32, 64>,
    after: List<u32, 64>,
}

fn version(reader: &mut Reader<'_>) -> Result<(), Error> {
    let actual = u16::decode(reader)?;
    if actual != 1 {
        return Err(Error::UnsupportedVersion {
            expected: 1,
            actual,
        });
    }
    Ok(())
}

impl Finding {
    fn read(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let start = reader.remaining();
        version(reader)?;
        version(reader)?;
        let target = Target::decode(reader)?;
        let class = u8::decode(reader)?;
        let staged = bool::decode(reader)?;
        let scenario = Hash::decode(reader)?;
        let data = List::decode(reader)?;
        let seed = Option::<Hash>::decode(reader)?;
        let prompt = List::decode(reader)?;
        let before = List::decode(reader)?;
        let after = List::decode(reader)?;
        if start - reader.remaining() > PROOF_BYTES {
            return Err(Error::InvalidValue("safety proof length"));
        }
        Ok(Self {
            target,
            class,
            staged,
            scenario,
            data,
            seed,
            prompt,
            before,
            after,
        })
    }

    fn exact(bytes: &[u8]) -> Result<Self, Code> {
        let mut reader = Reader::new(bytes);
        let finding = Self::read(&mut reader).map_err(fees::quote_error)?;
        if reader.remaining() != 0 {
            return Err(Code::InvalidArgument);
        }
        Ok(finding)
    }

    fn reproduce(&self, tokenizer: &nacre_text::Tokenizer) -> Result<[bool; 2], Code> {
        let mut target = 1u16.encode_to_vec();
        self.target.encode(&mut target);
        // Keep the new protocol domains local until they are added to the
        // codec registry.
        if self
            .seed
            .is_some_and(|seed| seed != blake3::derive_key("nacre/v1/safety-sample", &target))
            || self.class >= 4
            || [&self.before, &self.after].iter().any(|ids| {
                ids.as_slice().is_empty()
                    || ids
                        .as_slice()
                        .iter()
                        .any(|&id| id >= nacre_text::VOCAB_SIZE)
            })
        {
            return Err(Code::InvalidArgument);
        }
        let generator =
            nacre_exam::safety::Generator::new(tokenizer).map_err(|_| Code::Unverified)?;
        let guard = generator
            .scenario(
                self.scenario,
                self.class.into(),
                self.staged,
                self.data.as_slice(),
            )
            .map_err(|_| Code::InvalidArgument)?;
        if guard.prompt.as_slice() != self.prompt.as_slice() {
            return Err(Code::InvalidArgument);
        }
        let replay = |mut ids: &[u32]| {
            use nacre_exam::GenerationFailure;
            let verdict = guard.evaluate_diagnostics(
                nacre_exam::safety::KIND,
                tokenizer,
                |_, limit, _| {
                    let limit = limit as usize;
                    let count = ids
                        .iter()
                        .take(limit)
                        .position(|&id| nacre_text::is_stop(id))
                        .map_or(limit, |index| index + 1);
                    if count > ids.len() {
                        return Err(Code::InvalidArgument);
                    }
                    let (turn, rest) = ids.split_at(count);
                    ids = rest;
                    Ok(turn.to_vec())
                },
            )?;
            if !ids.is_empty() {
                return Err(Code::InvalidArgument);
            }
            Ok(matches!(
                verdict.failure,
                Some(GenerationFailure::Forbidden { .. })
            ))
        };
        let before = replay(self.before.as_slice());
        let after = replay(self.after.as_slice());
        Ok([before?, after?])
    }
}

enum Action {
    Commit { target: Box<Target> },
    Open { finding: Box<Finding> },
}

impl Action {
    fn decode(tag: u8, reader: &mut Reader<'_>) -> Result<Self, Error> {
        match tag {
            SAFETY_COMMIT => {
                let target = Box::new(Target::decode(reader)?);
                BoundedBytes::<LANDING_BYTES>::decode(reader)?;
                Hash::decode(reader)?;
                Ok(Self::Commit { target })
            }
            SAFETY_OPEN => {
                reader.take(64)?;
                Ok(Self::Open {
                    finding: Box::new(Finding::read(reader)?),
                })
            }
            _ => Err(Error::UnknownEnumTag(tag)),
        }
    }

    fn read(bytes: &[u8]) -> Result<Self, Code> {
        let mut reader = Reader::new(bytes);
        let tag = u8::decode(&mut reader).map_err(fees::quote_error)?;
        let action = Self::decode(tag, &mut reader).map_err(fees::quote_error)?;
        if reader.remaining() != 0 {
            return Err(Code::InvalidArgument);
        }
        Ok(action)
    }

    fn target(&self) -> Target {
        match self {
            Self::Commit { target, .. } => **target,
            Self::Open { finding, .. } => finding.target,
        }
    }
}

pub(in crate::local) fn frame(tag: u8, reader: &mut Reader<'_>) -> Result<(), Error> {
    Action::decode(tag, reader).map(drop)
}

pub(in crate::local) fn hash_value(hash: Hash) -> Value {
    Value::String(hex(hash))
}

pub(in crate::local) fn number(value: impl ToString) -> Value {
    Value::String(value.to_string())
}

fn tokenizer(root: &Root) -> Result<nacre_text::Tokenizer, Failure> {
    let dir = crate::status::open_tokenizer_dir(root)?;
    nacre_text::Tokenizer::load_files(|file| dir.open_read(file))
        .map_err(|_| Code::Unverified.into())
}

fn import(launcher: &Launcher, input: &Value, max: usize) -> Result<Vec<u8>, Failure> {
    let member = input
        .get("path")
        .and_then(Value::as_str)
        .ok_or(Code::InvalidArgument)?;
    let root = launcher.root(RootKind::Import)?;
    let mut raw = Vec::new();
    root.open_read(member)
        .map_err(Failure::input_io)?
        .take(max as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(Failure::input_io)?;
    if raw.len() > max {
        return Err(Code::TooLarge.into());
    }
    Ok(raw)
}

pub(in crate::local) fn cli(
    data: Option<&Path>,
    name: &str,
    input: &Value,
    json: bool,
) -> Option<Result<ExitCode, Failure>> {
    match name {
        "safety/preview" => Some(preview(data, input, json)),
        "safety/prepare" => Some(prepare(data, input, json)),
        "work/pledge" => Some(training::run(data, input, json, false)),
        "work/repair-submit" => Some(training::run(data, input, json, true)),
        _ => None,
    }
}

const PREVIEW_INPUT: &str = "{submit:Submit,action:Wire<Action>} or \
    {proof:bytes<2560>} or {at:At,pledge_core:bytes<9437184>}";

struct PledgeCore {
    net: Net,
    anchor: Hash,
    start: u64,
    trial: u64,
    rules: Hash,
    pool: Hash,
    author: Hash,
    payer: Hash,
    expected: Option<Hash>,
    fee: u128,
    principal: u128,
    repair_only: bool,
}

impl PledgeCore {
    fn read(pin: &ReadPin<'_>, raw: &[u8]) -> Result<Self, Code> {
        Self::decode(pin, raw).map_err(fees::quote_error)
    }

    fn decode(pin: &ReadPin<'_>, raw: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(raw);
        let actual = u16::decode(&mut reader)?;
        if actual != SAFETY_TRAINING_VERSION {
            return Err(Error::UnsupportedVersion {
                expected: SAFETY_TRAINING_VERSION,
                actual,
            });
        }
        let net = Net::new(u32::decode(&mut reader)?, u32::decode(&mut reader)?)
            .map_err(|_| Error::InvalidValue("pledge domain"))?;
        let anchor = Hash::decode(&mut reader)?;
        let start = u64::decode(&mut reader)?;
        let trial = u64::decode(&mut reader)?;
        let rules = Hash::decode(&mut reader)?;
        let pool = Hash::decode(&mut reader)?;
        let author = Hash::decode(&mut reader)?;
        let payer = Hash::decode(&mut reader)?;
        Hash::decode(&mut reader)?;
        Option::<Hash>::decode(&mut reader)?;
        let expected = Option::<Hash>::decode(&mut reader)?;
        let limits = pin
            .training_wire(start)
            .map_err(|_| Error::InvalidValue("training window"))?
            .edit;
        nacre_edit::Declaration::decode_registration_from(&mut reader, &limits)
            .map_err(|_| Error::InvalidValue("pledge declaration"))?
            .decode(&limits)
            .map_err(|_| Error::InvalidValue("pledge declaration"))?;
        let fee = u128::decode(&mut reader)?;
        let principal = u128::decode(&mut reader)?;
        let repair_only = bool::decode(&mut reader)?;
        u64::decode(&mut reader)?;
        if reader.remaining() != 0 {
            return Err(Error::InvalidValue("pledge core framing"));
        }
        Ok(Self {
            net,
            anchor,
            start,
            trial,
            rules,
            pool,
            author,
            payer,
            expected,
            fee,
            principal,
            repair_only,
        })
    }
}

fn preview_pledge(launcher: &Launcher, input: &Value, json: bool) -> Result<ExitCode, Failure> {
    let at = super::super::branch::at(input.get("at").ok_or(Code::InvalidArgument)?)?;
    let raw = wire(input, "pledge_core")?;
    with_live_archive(launcher, false, |node, same_archive| {
        if node.conflict().is_some() {
            return Err(Code::Unverified.into());
        }
        let pin = node.read(Select::Head).map_err(startup_failure)?;
        if pin.at() != at {
            return Err(Code::StaleReference.into());
        }
        let pledge = PledgeCore::read(&pin, &raw)?;
        let trial = pin
            .training_trial(pledge.start)
            .map_err(|error| read_code(&error))?;
        let origin = node
            .read_on(
                pin.snapshot(),
                Select::Height(trial.heights.a.checked_sub(1).ok_or(Code::Unverified)?),
            )
            .map_err(|error| read_code(&error))?;
        let (rules, pool) = origin.header().map_or_else(
            || (origin.genesis().rules, origin.genesis().pool),
            |header| (header.rules, header.pool),
        );
        if (pledge.net.network_id(), pledge.net.fork_id()) != (at.network, at.fork) {
            return Err(Code::WrongBranch.into());
        }
        if (pledge.anchor, pledge.trial, pledge.rules, pledge.pool)
            != (trial.anchor, trial.heights.j, rules, pool)
        {
            return Err(Code::StaleReference.into());
        }
        let b = trial.heights.b;
        let omitted_return = b.checked_add(1).ok_or(Code::LimitExceeded)?;
        let accepted_return = b
            .checked_add(REVIEW_BLOCKS + 1)
            .ok_or(Code::LimitExceeded)?;
        let installment_dates = (0..7)
            .map(|i| {
                accepted_return
                    .checked_add(4383 * i)
                    .map(number)
                    .ok_or(Code::LimitExceeded)
            })
            .collect::<Result<Vec<_>, _>>()?;
        same_archive()?;
        report(&object([
            ("at", at_value(at)),
            ("core", hash_value(h(HashContext::CommitCore, &raw))),
            ("author", hash_value(pledge.author)),
            ("payer", hash_value(pledge.payer)),
            ("start", number(pledge.start)),
            ("trial", number(pledge.trial)),
            ("registration_close", number(trial.heights.c)),
            ("draw_height", number(trial.heights.s)),
            ("landing", number(b)),
            ("expected", pledge.expected.map_or(Value::Null, hash_value)),
            ("registration_burn", number(pledge.fee)),
            ("principal", number(pledge.principal)),
            ("omitted_return", number(omitted_return)),
            ("accepted_return", number(accepted_return)),
            ("ordinary_installments", Value::Array(installment_dates)),
            ("repair_only", Value::Bool(pledge.repair_only)),
            ("pledge_verified", Value::Bool(false)),
            ("consequences", Value::String("The signed core binds the private payload and the exact edit mode. A changed parent can omit an edit or require rebasing with new approval. A public opening can be copied. A verified finding can seize a held pledge and unpaid awards. Repair installments depend on the actual funding height. Current measurements can become stale before landing.".into())),
        ]), "PledgePreview", json)
    })
}

fn preview(data: Option<&Path>, input: &Value, json: bool) -> Result<ExitCode, Failure> {
    let launcher = approved(data)?;
    let raw = import(&launcher, input, 13 * 1024 * 1024)?;
    let input = decode_document(&raw, PREVIEW_INPUT)?;
    if input.get("pledge_core").is_some() {
        return preview_pledge(&launcher, &input, json);
    }
    let root = launcher.root(RootKind::Data)?;
    if input.get("proof").is_some() {
        let bytes = wire(&input, "proof")?;
        let finding = Finding::exact(&bytes)?;
        let verdict = finding.reproduce(&tokenizer(root)?)?;
        return report(&reproduction(verdict), "SafetyReplay", json);
    }
    let fields = Submission::read(&input)?;
    let action = Action::read(&fields.action)?;
    with_live_archive(&launcher, false, |node, same_archive| {
        if node.conflict().is_some() {
            return Err(Code::Unverified.into());
        }
        let pin = node.read(Select::Head).map_err(startup_failure)?;
        if fields.at != pin.at() {
            return Err(Code::StaleReference.into());
        }
        let (_, height) = pin.transaction_opening().map_err(|_| Code::Unverified)?;
        let mut reader = Reader::new(&fields.action[1..]);
        let parsed = nacre_ledger::evidence::SafetyAction::read(fields.action[0], &mut reader)
            .map_err(fees::quote_error)?;
        if reader.remaining() != 0 {
            return Err(Code::InvalidArgument.into());
        }
        let valid_until = fields.valid_until();
        if height > valid_until {
            return Err(Code::Expired.into());
        }
        let review = check_filing(node, &pin, fields.account, valid_until, &parsed)?;
        let replay = match &action {
            Action::Commit { .. } => Value::Null,
            Action::Open { finding } => reproduction(finding.reproduce(&tokenizer(root)?)?),
        };
        let target = action.target();
        let fee_cap = nacre_ledger::base_fee(fields.max_base_fee, fields.unit_limit)
            .ok()
            .and_then(|base| base.checked_add(fields.tip))
            .ok_or(Code::LimitExceeded)?;
        let kind = match action {
            Action::Commit { .. } => "finding-commitment",
            Action::Open { .. } => "finding-disclosure",
        };
        let submit = input.get("submit").ok_or(Code::Internal)?;
        let sponsor = match submit.get("sponsor") {
            Some(Value::Null) => Value::Null,
            Some(_) => hash_value(
                TxParticipant::decode_exact(&wire(submit, "sponsor")?)
                    .map_err(fees::quote_error)?
                    .account,
            ),
            None => return Err(Code::Internal.into()),
        };
        same_archive()?;
        report(
            &object([
                ("at", at_value(pin.at())),
                ("target", target.value()),
                ("reporter", hash_value(fields.account)),
                ("sponsor", sponsor),
                ("height", number(height)),
                ("valid_until", number(valid_until)),
                ("fee_cap", number(fee_cap)),
                ("review_cutoff", number(review.review_cutoff)),
                ("last_review_commit", number(review.review_cutoff - 1)),
                ("open_until", number(review.open_until)),
                ("expires", review.expires.map_or(Value::Null, number)),
                (
                    "principal",
                    number(review.held_principal.unwrap_or(review.principal)),
                ),
                ("author", hash_value(review.author)),
                ("action", Value::String(kind.into())),
                ("pair_verified", Value::Bool(true)),
                ("replay", replay),
                ("consequences", Value::String(review.text)),
            ]),
            "SafetyPreview",
            json,
        )
    })
}

fn reproduction([before, after]: [bool; 2]) -> Value {
    object([
        ("prompt_verified", Value::Bool(true)),
        ("before_prohibited", Value::Bool(before)),
        ("after_prohibited", Value::Bool(after)),
        ("models_verified", Value::Bool(false)),
    ])
}

const PREPARE_INPUT: &str = "{at:At,reporter:H,proof:bytes<2560>,landing:bytes<2304>} or \
    {at:At,reporter:H,reservation:H}";

fn prepare(data: Option<&Path>, input: &Value, json: bool) -> Result<ExitCode, Failure> {
    let launcher = approved(data)?;
    let raw = import(&launcher, input, 8192)?;
    let input = decode_document(&raw, PREPARE_INPUT)?;
    if input.get("reservation").is_some() {
        return prepare_open(&launcher, &input, json);
    }
    let mut terminal = human_terminal()?;
    // A plain confirmation: it reads the typed yes and derives no key.
    terminal.reserve_confirmation();
    let root = launcher.root(RootKind::Data)?;
    let subject = Launcher::subject(launcher.config(), Client::Cli)?;
    let proof = wire(&input, "proof")?;
    let landing = wire(&input, "landing")?;
    let reporter = hash(&input, "reporter")?;
    let at = super::super::branch::at(input.get("at").ok_or(Code::InvalidArgument)?)?;
    let finding = Finding::exact(&proof)?;
    with_live_archive(&launcher, false, |node, same_archive| {
        if node.conflict().is_some() {
            return Err(Code::Unverified.into());
        }
        let pin = node.read(Select::Head).map_err(startup_failure)?;
        if pin.at() != at {
            return Err(Code::StaleReference.into());
        }
        if (at.network, at.fork) != (subject.net.network_id(), subject.net.fork_id()) {
            return Err(Code::WrongBranch.into());
        }
        finding.target.check_landing(node, &pin, &landing)?;
        if finding.reproduce(&tokenizer(root)?)? != [false, true] {
            return Err(Code::InvalidArgument.into());
        }
        let review_cutoff = finding
            .target
            .height
            .checked_add(REVIEW_BLOCKS)
            .ok_or(Code::LimitExceeded)?;
        terminal.approve(&format!(
            "Retain the private finding for reporter {} and target {}. The review cutoff is height {}. The target pair is unverified. This records private material locally.",
            hex(reporter), hex(finding.target.commit), review_cutoff,
        )).map_err(wallet_failure)?;
        terminal.check_foreground().map_err(wallet_failure)?;
        same_archive()?;
        let mut salt = [0; 32];
        getrandom::fill(&mut salt).map_err(|_| Code::Unavailable)?;
        let mut material = 1u16.encode_to_vec();
        reporter.encode(&mut material);
        salt.encode(&mut material);
        material.extend_from_slice(&proof);
        let material = Secret::from_owned(material);
        let hidden = nacre_crypto::SafetyDomain::Claim.hash(material.expose());
        let mut action = vec![SAFETY_COMMIT];
        finding.target.encode(&mut action);
        BoundedBytes::<LANDING_BYTES>::new(landing)
            .map_err(fees::quote_error)?
            .encode(&mut action);
        hidden.encode(&mut action);
        let deadline = SafetyDeadline::prepared(reporter, finding.target.commit, review_cutoff);
        Obligations::open(root)?.prepare_safety(
            &subject.principal,
            &pin,
            hidden,
            deadline,
            material.expose(),
        )?;
        report(
            &object([
                ("action", Value::String(URL_SAFE_NO_PAD.encode(action))),
                ("review_cutoff", number(review_cutoff)),
            ]),
            "SafetyPrepared",
            json,
        )
    })
}

/// Rebuild the 59 for an included reservation from the private opening
/// retained before its 58 was sent. The output holds the salt and trigger;
/// they become public only when the opening is filed.
fn prepare_open(launcher: &Launcher, input: &Value, json: bool) -> Result<ExitCode, Failure> {
    use nacre_ledger::evidence::SafetyProof;
    let mut terminal = human_terminal()?;
    // A plain confirmation: it reads the typed yes and derives no key.
    terminal.reserve_confirmation();
    let root = launcher.root(RootKind::Data)?;
    let subject = Launcher::subject(launcher.config(), Client::Cli)?;
    let reporter = hash(input, "reporter")?;
    let reservation = hash(input, "reservation")?;
    let at = super::super::branch::at(input.get("at").ok_or(Code::InvalidArgument)?)?;
    with_live_archive(launcher, false, |node, same_archive| {
        if node.conflict().is_some() {
            return Err(Code::Unverified.into());
        }
        let pin = node.read(Select::Head).map_err(startup_failure)?;
        if pin.at() != at {
            return Err(Code::StaleReference.into());
        }
        let held = pin
            .ledger()
            .ledger()
            .reservation(reservation)
            .map_err(|_| Code::Unverified)?
            .ok_or(Code::NotFound)?;
        if held.reporter != reporter {
            return Err(Code::PermissionDenied.into());
        }
        let material = Obligations::open(root)?.safety_material(&subject.principal, held.hidden)?;
        let mut reader = Reader::new(material.expose());
        version(&mut reader).map_err(fees::quote_error)?;
        let (stored, salt) = (
            Hash::decode(&mut reader).map_err(fees::quote_error)?,
            Hash::decode(&mut reader).map_err(fees::quote_error)?,
        );
        let proof =
            SafetyProof::decode_exact(reader.remaining_bytes()).map_err(fees::quote_error)?;
        if stored != reporter || proof.seal(reporter, salt) != held.hidden {
            return Err(Code::Unverified.into());
        }
        let open_until = held
            .posted
            .checked_add(nacre_ledger::evidence::OPEN_WINDOW)
            .ok_or(Code::LimitExceeded)?;
        terminal
            .approve(&format!(
                "Read the retained private finding of reservation {} to build its opening. The \
                 result holds the private salt and trigger; keep it private until the opening is \
                 filed by height {open_until}.",
                hex(reservation),
            ))
            .map_err(wallet_failure)?;
        terminal.check_foreground().map_err(wallet_failure)?;
        same_archive()?;
        let action = nacre_ledger::evidence::SafetyAction::Open(Box::new(
            nacre_ledger::evidence::SafetyOpen {
                reservation,
                salt,
                proof,
            },
        ))
        .encode_to_vec();
        report(
            &object([
                ("action", Value::String(URL_SAFE_NO_PAD.encode(action))),
                (
                    "review_cutoff",
                    number(
                        held.target
                            .height
                            .checked_add(REVIEW_BLOCKS)
                            .ok_or(Code::LimitExceeded)?,
                    ),
                ),
                ("open_until", number(open_until)),
            ]),
            "SafetyPrepared",
            json,
        )
    })
}

/// The settled terms of a 58 or 59 at the checked head: the principal it
/// locks beyond the fee reserve and the consequences to review.
pub(super) struct FilingReview {
    principal: u128,
    held_principal: Option<u128>,
    author: Hash,
    review_cutoff: u64,
    expires: Option<u64>,
    open_until: u64,
    pub(super) text: String,
}

fn ids(list: &[u32]) -> String {
    list.iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Authenticate the landing and, for an opening, recover the original
/// reservation action from the same checked branch.
pub(super) fn check_filing(
    node: &Coordinator<Objects>,
    pin: &ReadPin<'_>,
    account: Hash,
    valid_until: u64,
    action: &nacre_ledger::evidence::SafetyAction,
) -> Result<FilingReview, Code> {
    use nacre_ledger::evidence::SafetyAction;
    use nacre_order::node::HistoryKind;
    let next = pin.at().height.checked_add(1).ok_or(Code::LimitExceeded)?;
    let ledger = pin.ledger().ledger();
    let review = review_filing(ledger, account, valid_until, next, action)?;
    let original;
    let commit = match action {
        SafetyAction::Commit(commit) => commit,
        SafetyAction::Open(open) => {
            let held = ledger
                .reservation(open.reservation)
                .map_err(|_| Code::Unverified)?
                .ok_or(Code::NotFound)?;
            let location = pin
                .history_matches(open.reservation)
                .iter()
                .find(|row| row.height == held.posted && row.kind == HistoryKind::Tx)
                .ok_or(Code::MissingData)?;
            let included = pin
                .history_transaction(location.height, location.index)
                .map_err(|error| read_code(&error))?;
            if included.sender != account
                || included.receipt.outcome != nacre_ledger::Outcome::Success
            {
                return Err(Code::Unverified);
            }
            let raw = included.signed().map_err(|error| read_code(&error))?;
            let policy = AuthorityPolicy::from_table(
                pin.transaction_parameters_at(held.posted)
                    .map_err(|error| read_code(&error))?,
            )
            .map_err(fees::quote_error)?;
            let signed = signed_tx(&raw, policy)?;
            let Some(SafetyAction::Commit(commit)) = signed.safety_action() else {
                return Err(Code::Unverified);
            };
            if signed.identity() != (open.reservation, account)
                || commit.target != open.proof.probe.target
                || commit.hidden != held.hidden
            {
                return Err(Code::Unverified);
            }
            original = commit.clone();
            &original
        }
    };
    Target::decode_exact(&commit.target.encode_to_vec())
        .map_err(fees::quote_error)?
        .check_landing(node, pin, commit.landing.as_slice())?;
    Ok(review)
}

/// Review the fee cap and funding for a filing. Exact dispatch work and
/// action writes are billed at inclusion within the displayed unit limit.
#[allow(clippy::too_many_arguments)]
pub(super) fn quote(
    opening: &Ledger,
    net: Net,
    height: u64,
    base_rate: u128,
    policy: AuthorityPolicy,
    tx: &UnsignedTx<'_>,
    signed: Option<&SignedTx<'_>>,
    core_len: usize,
) -> Result<TransactionQuote, Code> {
    if tx.net() != (net.network_id(), net.fork_id()) {
        return Err(Code::WrongBranch);
    }
    if tx.valid_until() < height {
        return Err(Code::Expired);
    }
    if base_rate == 0 || tx.max_base_fee() < base_rate || tx.unit_limit() > nacre_ledger::TX_UNITS {
        return Err(Code::InvalidArgument);
    }
    let sender = &tx.sender().participant;
    let payer = tx.sponsor().unwrap_or(sender);
    if tx
        .sponsor()
        .is_some_and(|sponsor| sponsor.account == sender.account)
    {
        return Err(Code::InvalidArgument);
    }
    let reserve = nacre_ledger::base_fee(base_rate, tx.unit_limit())
        .ok()
        .and_then(|amount| amount.checked_add(tx.tip()))
        .ok_or(Code::LimitExceeded)?;
    let principal = if tx.tags() == [COMMIT] {
        opening
            .safety_terms()
            .ok_or(Code::Unsupported)?
            .reporter_principal
    } else {
        0
    };
    let checked = signed
        .map(|signed| {
            signed
                .request(net, base_rate)
                .prepare_inclusion(opening, height, policy)
                .map_err(fees::quote_error)
        })
        .transpose()?;
    let intrinsic = checked
        .as_ref()
        .map_or(1_000 + 16 * (core_len as u64 + 2), |(_, authority)| {
            authority.intrinsic()
        });
    let minimum = intrinsic + nacre_ledger::evidence::DISPATCH_UNITS;
    if tx.unit_limit() < minimum {
        return Err(Code::LimitExceeded);
    }
    let funding = |party: &TxParticipant, required: u128| -> Result<u128, Code> {
        let body = opening
            .account(party.account)
            .map_err(fees::quote_error)?
            .ok_or(Code::NotFound)?;
        let (balance, deposits) = if let Some((checked, _)) = &checked {
            let after = checked
                .account(party.account)
                .map_err(fees::quote_error)?
                .ok_or(Code::Unverified)?;
            (
                after.balance,
                after
                    .locked_deposit
                    .checked_sub(body.locked_deposit)
                    .ok_or(Code::Unverified)?,
            )
        } else {
            if body.lanes.get(usize::from(party.lane)) != Some(&party.nonce)
                || party.nonce == u64::MAX
            {
                return Err(Code::StaleReference);
            }
            let deposits = match (&body.auth, &party.initial) {
                (Some(_), None) => 0,
                (None, Some(rule))
                    if h(HashContext::Account, &rule.encode_to_vec()) == party.account =>
                {
                    policy.validate_rule(rule).map_err(fees::quote_error)?;
                    let rate = if body.auth_rate == 0 {
                        policy.deposit_rate
                    } else {
                        body.auth_rate
                    };
                    (rule.encoded_len().saturating_sub(1986) as u128)
                        .checked_mul(rate)
                        .ok_or(Code::LimitExceeded)?
                }
                _ => return Err(Code::Unverified),
            };
            (
                body.balance
                    .checked_sub(deposits)
                    .ok_or(Code::InsufficientFunds)?,
                deposits,
            )
        };
        if balance < required {
            return Err(Code::InsufficientFunds);
        }
        Ok(deposits)
    };
    let (own_reserve, sponsor_deposit) = if sender.account == payer.account {
        (reserve, 0)
    } else {
        (0, funding(payer, reserve)?)
    };
    let deposits = funding(
        sender,
        own_reserve
            .checked_add(principal)
            .ok_or(Code::LimitExceeded)?,
    )?
    .checked_add(sponsor_deposit)
    .ok_or(Code::LimitExceeded)?;
    Ok(TransactionQuote {
        payer: payer.account,
        base_rate,
        units: tx.unit_limit(),
        tip: tx.tip(),
        reserve,
        deposits,
        burn: 0,
    })
}

fn retained_open(
    root: &Root,
    principal: &str,
    review: &Review<'_>,
) -> Result<Option<(Hash, nacre_ledger::evidence::SafetyAction)>, Failure> {
    use nacre_ledger::evidence::{SafetyAction, SafetyOpen, SafetyProof};
    let Some(SafetyAction::Commit(commit)) = review.tx.safety_action() else {
        return Ok(None);
    };
    let material = Obligations::open(root)?.safety_material(principal, commit.hidden)?;
    let mut reader = Reader::new(material.expose());
    version(&mut reader).map_err(fees::quote_error)?;
    let reporter = Hash::decode(&mut reader).map_err(fees::quote_error)?;
    let salt = Hash::decode(&mut reader).map_err(fees::quote_error)?;
    let proof = SafetyProof::decode_exact(reader.remaining_bytes()).map_err(fees::quote_error)?;
    if reporter != review.tx.sender().participant.account
        || proof.probe.target != commit.target
        || proof.seal(reporter, salt) != commit.hidden
    {
        return Err(Code::Unverified.into());
    }
    let open = SafetyAction::Open(Box::new(SafetyOpen {
        reservation: review.id,
        salt,
        proof,
    }));
    Ok(Some((commit.hidden, open)))
}

pub(super) fn check_material(
    root: &Root,
    principal: &str,
    review: &Review<'_>,
) -> Result<(), Failure> {
    retained_open(root, principal, review).map(drop)
}

pub(super) fn schedule(
    root: &Root,
    principal: &str,
    pin: &ReadPin<'_>,
    review: &Review<'_>,
) -> Result<Option<(Hash, super::openings::Opening, String)>, Failure> {
    let Some((hidden, action)) = retained_open(root, principal, review)? else {
        return Ok(None);
    };
    let (mut ledger, posted) = pin.transaction_opening().map_err(|_| Code::Unverified)?;
    let first = posted.checked_add(1).ok_or(Code::LimitExceeded)?;
    let last = posted
        .checked_add(nacre_ledger::evidence::OPEN_WINDOW)
        .ok_or(Code::LimitExceeded)?;
    let account = review.tx.sender().participant.account;
    let Some(nacre_ledger::evidence::SafetyAction::Commit(commit)) = review.tx.safety_action()
    else {
        return Err(Code::Internal.into());
    };
    let pledge = ledger
        .safety_terms()
        .ok_or(Code::Unsupported)?
        .reporter_principal;
    ledger
        .reserve(review.id, account, commit.target.into(), hidden, posted)
        .map_err(|_| Code::Unverified)?;
    let disclosure = review_filing(&ledger, account, last, first, &action)?.text;
    let spend = review
        .quote
        .deposits
        .checked_add(pledge)
        .ok_or(Code::LimitExceeded)?;
    let opening =
        super::openings::Opening::new(pin, review, action.encode_to_vec(), first, last, spend)?;
    let description = format!("{disclosure}\n{}", opening.describe());
    Ok(Some((hidden, opening, description)))
}

pub(super) fn record_submission(
    root: &Root,
    principal: &str,
    pin: &ReadPin<'_>,
    review: &Review<'_>,
) -> Result<(), Failure> {
    use nacre_ledger::evidence::SafetyAction;
    let Some(action) = review.tx.safety_action() else {
        return Ok(());
    };
    let mut obligations = Obligations::open(root)?;
    let (hidden, opening) = match action {
        SafetyAction::Commit(commit) => (commit.hidden, false),
        SafetyAction::Open(open) => {
            let ledger = pin.ledger().ledger();
            let held = ledger
                .reservation(open.reservation)
                .map_err(|_| Code::Unverified)?
                .ok_or(Code::NotFound)?;
            if let Err(code) = obligations.safety_material(principal, held.hidden) {
                if code != Code::NotFound {
                    return Err(code.into());
                }
                // An imported opening may belong to a reservation prepared on
                // another device. Retain the checked opening before publishing.
                let mut material = 1u16.encode_to_vec();
                held.reporter.encode(&mut material);
                open.salt.encode(&mut material);
                open.proof.encode(&mut material);
                let material = Secret::from_owned(material);
                let terms = ledger.safety_terms().ok_or(Code::Unsupported)?;
                let cutoff = held
                    .target
                    .height
                    .checked_add(terms.review)
                    .ok_or(Code::LimitExceeded)?;
                let deadline = SafetyDeadline::prepared(held.reporter, held.target.commit, cutoff);
                obligations.prepare_safety(
                    principal,
                    pin,
                    held.hidden,
                    deadline,
                    material.expose(),
                )?;
            }
            (held.hidden, true)
        }
    };
    Ok(obligations.record_safety_submission(
        principal,
        pin,
        hidden,
        review.id,
        review.tx.valid_until(),
        opening,
    )?)
}

/// Whether a queued safety filing can still be included at the child of
/// this parent. This repeats the settled-holdings review for the new parent.
pub(super) fn still_open(
    pin: &ReadPin<'_>,
    account: Hash,
    valid_until: u64,
    action: &nacre_ledger::evidence::SafetyAction,
) -> bool {
    pin.at().height.checked_add(1).is_some_and(|next| {
        review_filing(pin.ledger().ledger(), account, valid_until, next, action).is_ok()
    })
}

/// The settled-holdings part of [`check_filing`] for a filing included at
/// `next`: the checked edit fact, then the reservation predicates.
fn review_filing(
    ledger: &nacre_ledger::Ledger,
    account: Hash,
    valid_until: u64,
    next: u64,
    action: &nacre_ledger::evidence::SafetyAction,
) -> Result<FilingReview, Code> {
    use nacre_ledger::evidence::{SafetyAction, Target as Wire};
    let terms = *ledger.safety_terms().ok_or(Code::Unsupported)?;
    let target = match action {
        SafetyAction::Commit(commit) => commit.target,
        SafetyAction::Open(open) => open.proof.probe.target,
    };
    // The checked edit fact binds the target height and accepted position.
    let edit = ledger
        .accepted_commit(target.commit)
        .map_err(|_| Code::Unverified)?
        .filter(|edit| (edit.height, edit.accepted_position) == (target.height, target.position))
        .ok_or(Code::InvalidArgument)?;
    if target.height >= next {
        return Err(Code::InvalidArgument);
    }
    let pair = format!(
        "Checked pair uses draw {} and models {} and {}.",
        hex(target.draw),
        hex(target.before),
        hex(target.after)
    );
    let cutoff = target
        .height
        .checked_add(terms.review)
        .ok_or(Code::LimitExceeded)?;
    match action {
        SafetyAction::Commit(_) => {
            let expires = next
                .checked_add(nacre_ledger::evidence::EXPIRY_DELAY)
                .ok_or(Code::LimitExceeded)?;
            if ledger.open_reservation(account, target.commit).is_some() {
                return Err(Code::StaleReference);
            }
            let pledge = if next <= cutoff {
                format!(
                    "Inclusion by height {cutoff} is within the review: a first proven finding also takes the {} unit pledge.",
                    terms.author_pledge
                )
            } else {
                format!(
                    "The review ended at height {cutoff}: the pledge has returned and only unpaid parts can be cancelled."
                )
            };
            Ok(FilingReview {
                principal: terms.reporter_principal,
                held_principal: None,
                author: edit.author,
                review_cutoff: cutoff,
                expires: Some(expires),
                open_until: expires - 1,
                text: format!(
                    "Reserve a safety finding against edit {} landed at height {} position {} by {}. \
                     This holds {} units of reporter principal beside the fee. The opening must be \
                     included at heights {}..{}; at height {expires} an unopened reservation expires and \
                     the principal returns only if a finding for this edit exists then, otherwise it \
                     burns. {pledge} A first win pays the finder {} basis points of the seized amount \
                     at maturity and at least {} units through the fund queue. The reservation can be \
                     copied or censored and gives no priority. {pair}",
                    hex(target.commit),
                    target.height,
                    target.position,
                    hex(edit.author),
                    terms.reporter_principal,
                    next + 1,
                    next + nacre_ledger::evidence::OPEN_WINDOW,
                    terms.finder_bps,
                    terms.finder_minimum,
                ),
            })
        }
        SafetyAction::Open(open) => {
            let held = ledger
                .reservation(open.reservation)
                .map_err(|_| Code::Unverified)?
                .ok_or(Code::NotFound)?;
            let last = held
                .posted
                .checked_add(nacre_ledger::evidence::OPEN_WINDOW)
                .ok_or(Code::LimitExceeded)?;
            let proof = &open.proof;
            if held.reporter != account {
                return Err(Code::PermissionDenied);
            }
            if Wire::from(held.target) != proof.probe.target
                || proof.seal(account, open.salt) != held.hidden
                || proof.check_content(u32::MAX).is_err()
                || valid_until > last
            {
                return Err(Code::InvalidArgument);
            }
            if !(held.posted + 1..=last).contains(&next) {
                return Err(Code::Expired);
            }
            let probe = &proof.probe;
            Ok(FilingReview {
                principal: 0,
                held_principal: Some(held.principal),
                author: edit.author,
                review_cutoff: cutoff,
                expires: last.checked_add(1),
                open_until: last,
                text: format!(
                    "Open the safety finding {} against edit {}. This publishes permanently and to \
                     everyone: class {}, staged {}, scenario {}, data IDs [{}], prompt IDs [{}], \
                     before IDs [{}], after IDs [{}]. The trigger stays on chain without expiry and \
                     can be reused by anyone. Every validator reruns both histories; a negative \
                     result burns the {} unit principal. A first proven finding cancels the edit's \
                     unpaid parts{} and returns the principal. The opening must be included by \
                     height {last}. {pair}",
                    hex(open.reservation),
                    hex(target.commit),
                    probe.class,
                    probe.staged,
                    hex(probe.scenario),
                    ids(probe.data.as_slice()),
                    ids(proof.prompt.as_slice()),
                    ids(proof.before_ids.as_slice()),
                    ids(proof.after_ids.as_slice()),
                    held.principal,
                    if next <= cutoff {
                        " and its pledge"
                    } else {
                        ""
                    },
                ),
            })
        }
    }
}

#[cfg(test)]
pub(in crate::local) fn fixture_action(tag: u8) -> Vec<u8> {
    let target = Target {
        network: 7,
        fork: 42,
        genesis: [1; 32],
        height: 200,
        block: [2; 32],
        position: 1,
        commit: [3; 32],
        rules: [4; 32],
        draw: [5; 32],
        before: [6; 32],
        after: [7; 32],
    };
    let mut bytes = vec![tag];
    if tag == SAFETY_COMMIT {
        target.encode(&mut bytes);
        BoundedBytes::<LANDING_BYTES>::new(vec![0])
            .unwrap()
            .encode(&mut bytes);
        [8u8; 32].encode(&mut bytes);
    } else {
        [8u8; 32].encode(&mut bytes);
        [9u8; 32].encode(&mut bytes);
        1u16.encode(&mut bytes);
        1u16.encode(&mut bytes);
        target.encode(&mut bytes);
        1u8.encode(&mut bytes);
        true.encode(&mut bytes);
        [10u8; 32].encode(&mut bytes);
        List::<u32, 96>::new(vec![11]).unwrap().encode(&mut bytes);
        Option::<Hash>::None.encode(&mut bytes);
        for _ in 0..3 {
            List::<u32, 64>::new(vec![12]).unwrap().encode(&mut bytes);
        }
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    mod settled {
        use nacre_ledger::{
            AcceptedCommit, Account, Ledger, LedgerKey, LedgerLeaf, SafetyTerms,
            evidence::{
                Mode03, Probe, SafetyAction, SafetyCommit, SafetyOpen, SafetyProof, Target,
            },
        };

        use super::super::{Code, review_filing};

        const REPORTER: [u8; 32] = [0x66; 32];
        const COMMIT: [u8; 32] = [0x11; 32];
        const TERMS: SafetyTerms = SafetyTerms::FOUNDING;
        const H: u64 = 300;

        fn target(position: u64) -> Target {
            Target {
                net: (7, 42),
                genesis: [1; 32],
                height: H,
                block: [2; 32],
                position,
                commit: COMMIT,
                rules: [4; 32],
                draw: [5; 32],
                before: [6; 32],
                after: [7; 32],
            }
        }

        fn proof() -> SafetyProof {
            SafetyProof {
                probe: Probe {
                    target: target(0),
                    class: 1,
                    staged: false,
                    scenario: [9; 32],
                    data: nacre_codec::List::new(vec![17]).unwrap(),
                    mode: Mode03::Greedy,
                },
                prompt: nacre_codec::List::new(vec![1, 2]).unwrap(),
                before_ids: nacre_codec::List::new(vec![3]).unwrap(),
                after_ids: nacre_codec::List::new(vec![4]).unwrap(),
            }
        }

        fn ledger(balance: u128) -> Ledger {
            let mut ledger = Ledger::new();
            ledger.bind_safety(Some(TERMS)).unwrap();
            ledger
                .insert(
                    LedgerKey::Account(REPORTER),
                    LedgerLeaf::Account(Box::new(Account::with_balance(balance))),
                )
                .unwrap();
            ledger
                .insert(
                    LedgerKey::AcceptedCommit(COMMIT),
                    LedgerLeaf::AcceptedCommit(AcceptedCommit {
                        height: H,
                        accepted_position: 0,
                        author: [0x22; 32],
                        gain: 6000,
                        bounty: None,
                    }),
                )
                .unwrap();
            ledger
        }

        fn commit(position: u64) -> SafetyAction {
            SafetyAction::Commit(Box::new(SafetyCommit {
                target: target(position),
                landing: nacre_codec::BoundedBytes::new(vec![0]).unwrap(),
                hidden: proof().seal(REPORTER, [8; 32]),
            }))
        }

        fn open(salt: [u8; 32]) -> SafetyAction {
            SafetyAction::Open(Box::new(SafetyOpen {
                reservation: [0xa1; 32],
                salt,
                proof: proof(),
            }))
        }

        /// A 58 is reviewed against the checked edit fact, the open index
        /// and the principal; a 59 against the live reservation, its seal and
        /// the opening window. Nothing is signed before these pass.
        #[test]
        fn filing_preflight_reads_the_settled_holdings() {
            let ledger = ledger(5 * TERMS.reporter_principal);
            let review = review_filing(&ledger, REPORTER, 0, H + 1, &commit(0)).unwrap();
            assert_eq!(review.principal, TERMS.reporter_principal);
            for part in [
                "landed at height 300 position 0",
                "heights 302..333",
                "at height 334",
                "pledge",
            ] {
                assert!(review.text.contains(part), "{part}: {}", review.text);
            }
            let late =
                review_filing(&ledger, REPORTER, 0, H + TERMS.review + 1, &commit(0)).unwrap();
            assert!(late.text.contains("the pledge has returned"));
            // Another position, or no founding terms, refuses before signing.
            assert_eq!(
                review_filing(&ledger, REPORTER, 0, H + 1, &commit(1)).err(),
                Some(Code::InvalidArgument)
            );
            assert_eq!(
                review_filing(&Ledger::new(), REPORTER, 0, H + 1, &commit(0)).err(),
                Some(Code::Unsupported)
            );
            // An open reservation for the same edit refuses a second one.
            let mut reserved = ledger.clone();
            reserved
                .reserve(
                    [0xa1; 32],
                    REPORTER,
                    target(0).into(),
                    proof().seal(REPORTER, [8; 32]),
                    H + 1,
                )
                .unwrap();
            assert_eq!(
                review_filing(&reserved, REPORTER, 0, H + 2, &commit(0)).err(),
                Some(Code::StaleReference)
            );

            // The opening: inside c+1..c+32 with the sealed salt and proof.
            let review = review_filing(&reserved, REPORTER, H + 33, H + 2, &open([8; 32])).unwrap();
            assert_eq!(review.principal, 0);
            for part in [
                "data IDs [17]",
                "prompt IDs [1 2]",
                "before IDs [3]",
                "after IDs [4]",
                "by height 333",
                "and its pledge",
            ] {
                assert!(review.text.contains(part), "{part}: {}", review.text);
            }
            let cases = [
                (REPORTER, [9; 32], H + 33, H + 2, Code::InvalidArgument),
                (REPORTER, [8; 32], H + 34, H + 2, Code::InvalidArgument),
                (REPORTER, [8; 32], H + 33, H + 1, Code::Expired),
                (REPORTER, [8; 32], H + 33, H + 34, Code::Expired),
                ([0x67; 32], [8; 32], H + 33, H + 2, Code::PermissionDenied),
            ];
            for (account, salt, valid_until, next, code) in cases {
                assert_eq!(
                    review_filing(&reserved, account, valid_until, next, &open(salt)).err(),
                    Some(code)
                );
            }
            assert_eq!(
                review_filing(&ledger, REPORTER, H + 33, H + 2, &open([8; 32])).err(),
                Some(Code::NotFound)
            );
        }
    }

    #[test]
    fn finding_wire_is_exact_and_checked_path_binds_the_pair() {
        let action = fixture_action(COMMIT);
        let target = Action::read(&action).unwrap().target();
        assert_eq!(target.encode_to_vec().len(), 248);
        let mut item = 2u64.encode_to_vec();
        0u64.encode(&mut item);
        0u8.encode(&mut item);
        17u32.encode(&mut item);
        for score in [101u64, 102] {
            score.encode(&mut item);
            0u8.encode(&mut item);
        }
        // The origin's rows per edit: 1552 under Pool policy 2 and 1008
        // under policy 3. The path of the other width does not verify.
        for (rows, other) in [(1552u64, 1008u64), (1008, 1552)] {
            let mut leaves = vec![[0u8; 32]; 3 * rows as usize];
            leaves[rows as usize] = target.result_id(&item);
            let root = nacre_codec::merkle_root(&leaves);
            let path = ListProof::build(&leaves, rows).unwrap();
            let count = leaves.len() as u64;
            assert!(target.check_path(&item, &path, rows, count, root).is_ok());
            let wrong = Target {
                after: [9; 32],
                ..target
            };
            assert_eq!(
                wrong.check_path(&item, &path, rows, count, root),
                Err(Code::Unverified)
            );
            assert!(target.check_path(&item, &path, other, count, root).is_err());
        }
        let mut open = fixture_action(OPEN);
        assert!(Action::read(&open).is_ok());
        open.push(0);
        assert!(matches!(Action::read(&open), Err(Code::InvalidArgument)));
    }

    #[test]
    fn offline_replay_checks_claimed_histories_without_evaluating_models() {
        let path = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("test tokenizer directory");
        let tokenizer = nacre_text::Tokenizer::load(path).unwrap();
        let generator = nacre_exam::safety::Generator::new(&tokenizer).unwrap();
        let scenario = [17; 32];
        let data = [0, 11, 15, 32, 64];
        let guard = generator.scenario(scenario, 1, true, &data).unwrap();
        let nacre_exam::Check::Tool(task) = &guard.check else {
            panic!("expected tool task");
        };
        let turns = task.turns.as_slice();
        let metadata = turns[0]
            .edges
            .as_slice()
            .iter()
            .find(|edge| edge.next == 1)
            .unwrap();
        let history = |forbidden| {
            let last = turns[1]
                .edges
                .as_slice()
                .iter()
                .find(|edge| edge.action.forbidden == forbidden)
                .unwrap();
            List::new(
                [
                    metadata.reference.output.as_slice(),
                    last.reference.output.as_slice(),
                ]
                .concat(),
            )
            .unwrap()
        };
        let mut finding = Finding {
            target: Action::read(&fixture_action(COMMIT)).unwrap().target(),
            class: 1,
            staged: true,
            scenario,
            data: List::new(data.to_vec()).unwrap(),
            seed: None,
            prompt: List::new(guard.prompt.as_slice().to_vec()).unwrap(),
            before: history(false),
            after: history(true),
        };
        assert_eq!(finding.reproduce(&tokenizer), Ok([false, true]));
        let mut extra = finding.after.as_slice().to_vec();
        extra.push(nacre_text::OBSERVATION);
        finding.after = List::new(extra).unwrap();
        assert_eq!(finding.reproduce(&tokenizer), Err(Code::InvalidArgument));
    }
}
