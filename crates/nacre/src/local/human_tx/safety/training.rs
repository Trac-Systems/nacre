//! Review an exact pledged registration and queue it for the local producer
//! until it is included at a final height or its registration window closes.

use nacre_ledger::{
    AuthorityContent, SettlementParameters, TrainingAttempt, verify_pledged_commitment,
};
use nacre_rules::{
    PledgedCore,
    admission::{RegistrationParameters, stamp_passes},
    trials::TrainingVersion,
};

use super::*;
use crate::local::{
    obligations::{Assignment, Enrollment, Kind, Progress},
    training_host::prepare::pledged_opening,
};

const PENDING: &str = "pledged-pending";
const MAX_PENDING: usize = 64;

struct SignedRegistration<'a> {
    core: PledgedCore<'a>,
    core_bytes: &'a [u8],
    authority: AuthorityContent,
    sponsor: Option<AuthorityContent>,
    pledge: AuthorityContent,
    declaration: nacre_edit::Declaration,
}

impl<'a> SignedRegistration<'a> {
    fn read(
        raw: &'a [u8],
        policy: AuthorityPolicy,
        edit: &nacre_edit::Limits,
        repair: bool,
    ) -> Result<Self, Code> {
        if !policy.safety {
            return Err(Code::Unsupported);
        }
        if raw.len() > policy.commit_bytes {
            return Err(Code::TooLarge);
        }
        let mut reader = Reader::new(raw);
        let core = PledgedCore::decode_prefix::<Error>(&mut reader, |reader| {
            nacre_edit::Declaration::decode_registration_from(reader, edit)
                .map(drop)
                .map_err(|_| Error::InvalidValue("pledge declaration"))
        })
        .map_err(fees::quote_error)?;
        let core_bytes = &raw[..raw.len() - reader.remaining()];
        let declaration = nacre_edit::Declaration::decode(core.declaration, edit)
            .map_err(|_| Code::InvalidArgument)?;
        let authority =
            AuthorityContent::read(&mut reader, policy.caps).map_err(fees::quote_error)?;
        let sponsor = if bool::decode(&mut reader).map_err(fees::quote_error)? {
            Some(AuthorityContent::read(&mut reader, policy.caps).map_err(fees::quote_error)?)
        } else {
            None
        };
        let pledge = AuthorityContent::read(&mut reader, policy.caps).map_err(fees::quote_error)?;
        if reader.remaining() != 0 || core.repair_only != repair {
            return Err(Code::InvalidArgument);
        }
        Ok(Self {
            core,
            core_bytes,
            authority,
            sponsor,
            pledge,
            declaration,
        })
    }

    fn verify(
        &self,
        ledger: &Ledger,
        attempt: TrainingAttempt,
        policy: AuthorityPolicy,
        terms: &nacre_ledger::SafetyTerms,
        parameters: RegistrationParameters,
    ) -> Result<Hash, Code> {
        let (fee, bits) = parameters
            .terms(
                self.core.context,
                self.declaration.uses.len() as u128,
                !self.declaration.changes.is_empty(),
            )
            .map_err(|_| Code::Unverified)?;
        if self.core.fee != fee
            || self.core.deposit != terms.author_pledge
            || !stamp_passes(self.core_bytes, bits)
        {
            return Err(Code::InvalidArgument);
        }
        let verified = verify_pledged_commitment(
            ledger,
            attempt,
            self.core_bytes,
            &self.authority,
            self.sponsor.as_ref(),
            &self.pledge,
            policy,
        )
        .map_err(|_| Code::Unverified)?;
        Ok(verified.id())
    }

    fn check_opening(&self, opening: &[u8], edit: &nacre_edit::Limits) -> Result<(), Code> {
        let mut reader = Reader::new(opening);
        let salt = Hash::decode(&mut reader).map_err(fees::quote_error)?;
        let size = u64::decode(&mut reader).map_err(fees::quote_error)?;
        let raw = reader.remaining_bytes();
        if size != raw.len() as u64 {
            return Err(Code::Unverified);
        }
        let payload = h(HashContext::EditPayload, raw);
        let mut preimage = nacre_rules::trials::hiding_preimage_for(
            self.core.context,
            self.core.author,
            salt,
            payload,
            TrainingVersion::Active,
        );
        preimage[..2].copy_from_slice(&SAFETY_TRAINING_VERSION.to_le_bytes());
        let preimage = Secret::from_owned(preimage);
        if h(HashContext::CommitHide, preimage.expose()) != self.core.hidden {
            return Err(Code::Unverified);
        }
        let edit_payload =
            nacre_edit::EditPayload::decode(raw, edit).map_err(|_| Code::Unverified)?;
        if edit_payload
            .declaration(self.core.context.start - 1, edit)
            .map_err(|_| Code::Unverified)?
            != self.declaration
        {
            return Err(Code::Unverified);
        }
        Ok(())
    }
}

pub(super) fn run(
    data: Option<&Path>,
    input: &Value,
    json: bool,
    repair: bool,
) -> Result<ExitCode, Failure> {
    let mut terminal = human_terminal()?;
    let launcher = approved(data)?;
    let root = launcher.root(RootKind::Data)?;
    let subject = crate::local::grants::access::prepare(&launcher, &mut terminal)?;
    let raw = import(&launcher, input, AuthorityPolicy::default().commit_bytes)?;
    let mut prefix = Reader::new(&raw);
    if u16::decode(&mut prefix).map_err(fees::quote_error)? != SAFETY_TRAINING_VERSION {
        return Err(Code::InvalidArgument.into());
    }
    prefix.take(40).map_err(fees::quote_error)?;
    let start = u64::decode(&mut prefix).map_err(fees::quote_error)?;
    let id = with_wallet_archive(&launcher, |node, same_archive| {
        if node.conflict().is_some() {
            return Err(Code::Unverified.into());
        }
        let pin = node.read(Select::Head).map_err(startup_failure)?;
        let at = pin.at();
        let trial = pin
            .training_trial(start)
            .map_err(|error| read_code(&error))?;
        let wire = pin
            .training_wire(start)
            .map_err(|error| read_code(&error))?;
        let signed = SignedRegistration::read(&raw, wire.authority, &wire.edit, repair)?;
        let core = signed.core;
        if core.context.net != (at.network, at.fork) || wire.attempt.net != subject.net {
            return Err(Code::WrongBranch.into());
        }
        let (current, next) = pin
            .transaction_opening()
            .map_err(|error| read_code(&error))?;
        if !(trial.heights.a..=trial.heights.c).contains(&next) {
            return Err(Code::Expired.into());
        }
        if pin.training_turn_occupied(&core.author) {
            return Err(Code::Busy.into());
        }
        let anchor = start.checked_sub(1).ok_or(Code::InvalidArgument)?;
        let origin = node
            .read_on(pin.snapshot(), Select::Height(anchor))
            .map_err(|error| read_code(&error))?;
        let (rules, pool) = origin.header().map_or_else(
            || (origin.genesis().rules, origin.genesis().pool),
            |header| (header.rules, header.pool),
        );
        let (current_rules, current_pool) = pin.header().map_or_else(
            || (pin.genesis().rules, pin.genesis().pool),
            |header| (header.rules, header.pool),
        );
        if (core.rules, core.pool) != (rules, pool)
            || (rules, pool) != (current_rules, current_pool)
        {
            return Err(Code::StaleReference.into());
        }
        let table = origin.parameters();
        let installed = SettlementParameters::from_checked_table(&table.encode_to_vec())
            .map_err(fees::quote_error)?;
        let terms = installed.require_safety().map_err(fees::quote_error)?;
        let stamps = |name| -> Result<u32, Code> {
            table
                .value(6, name)
                .and_then(|value| u32::try_from(value).ok())
                .ok_or(Code::Unverified)
        };
        let parameters = RegistrationParameters {
            maturity: installed.commitment.maturity,
            free_trial: installed.commitment.free_trial,
            commit_base: installed.commitment.base,
            commit_use: installed.commitment.per_use,
            commit_structure: installed.commitment.structure,
            stamp_bits: stamps("StampBits")?,
            structure_bits: stamps("StructureBits")?,
            free_bits: stamps("FreeBits")?,
            ..RegistrationParameters::default()
        };
        let (start_ledger, _) = origin
            .transaction_opening()
            .map_err(|error| read_code(&error))?;
        let id = signed.verify(
            &start_ledger,
            wire.attempt,
            wire.authority,
            terms,
            parameters,
        )?;
        if current.safety_terms() != Some(terms) {
            return Err(Code::StaleReference.into());
        }
        signed.verify(&current, wire.attempt, wire.authority, terms, parameters)?;
        let raw_opening = pledged_opening(root, &subject.principal, signed.core_bytes)?;
        signed.check_opening(raw_opening.expose(), &wire.edit)?;
        let landing = trial.heights.b;
        let omit = landing.checked_add(1).ok_or(Code::LimitExceeded)?;
        let accepted = terms.review_end(landing).map_err(|_| Code::LimitExceeded)?;
        let ordinary = (0..7)
            .map(|part| accepted.checked_add(terms.step.checked_mul(part)?))
            .collect::<Option<Vec<_>>>()
            .ok_or(Code::LimitExceeded)?;
        let prediction = core.expected.map_or_else(
            || "Any parent permitted by the signed declaration".into(),
            hex,
        );
        let mode = if repair {
            "Repair only"
        } else {
            "Ordinary edit"
        };
        terminal.approve(&format!(
            "Queue a signed registration for the local producer\n{mode}\nRegistration {}\nChecked parent {} at height {}\nTrial {} starts at {}, registration closes at {}, draw at {}, sole landing at {landing}\nExpected parent {prediction}\nAuthor {}\nFee payer {}\nRegistration burns {} units if included. The author locks {} units even for work-only registration.\nPledge returns at {omit} on omission, or at {accepted} if accepted. A proven fault can take the pledge and the unpaid award.\nOrdinary installments are due at {ordinary:?}. Repair installments depend on the block that funds them.\nPrivate payload seal {}. Rebase authorized: {}. Publication makes the edit copyable.\nThe registration stays queued across new blocks and restarts until it is included or registration closes at {}. Each new parent is checked again; a parent that no longer matches the prediction omits it.",
            hex(id), hex(at.block_id), at.height, trial.heights.j, start, trial.heights.c, trial.heights.s,
            hex(core.author), hex(core.payer), core.fee, core.deposit, hex(core.hidden), signed.declaration.rebase,
            trial.heights.c,
        )).map_err(wallet_failure)?;
        terminal.check_foreground().map_err(wallet_failure)?;
        same_archive()?;
        let mut obligations = Obligations::open(root)?;
        let new = match obligations.review(&subject.principal, id, |entry, saved| {
            if saved != raw_opening.expose() || entry.enrollment.kind != Kind::Edit {
                return Err(Code::StaleReference);
            }
            Ok(entry.progress == Progress::Prepared)
        }) {
            Ok(prepared) => prepared,
            Err(Code::NotFound) => {
                obligations.prepare(
                    &subject.principal,
                    &pin,
                    Enrollment {
                        id,
                        submission: id,
                        kind: Kind::Edit,
                        at,
                    },
                    Some(Assignment {
                        at,
                        deadline: trial,
                    }),
                    raw_opening.expose(),
                )?;
                true
            }
            Err(code) => return Err(code.into()),
        };
        if new {
            obligations.transmit(
                &subject.principal,
                &pin,
                id,
                |_| Ok(()),
                |_| queue(root, pin.at(), trial.heights.c, &raw, id),
            )?;
        } else {
            queue(root, pin.at(), trial.heights.c, &raw, id)?;
        }
        Ok(id)
    })?;
    report(&object([("id", hash_value(id))]), "Id", json)
}

/// Header of a queued registration: the reviewed parent and the height at
/// which its registration window closes.
const HEADER: usize = 40;

/// Where a queued registration stands at one candidate parent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Standing {
    /// Inside its window and not yet on this branch: offer it.
    Offer,
    /// Included above the final height, or outside the window on this
    /// branch: keep it, since a reorg can still change the answer.
    Wait,
    /// Included at or below the final height.
    Done,
}

fn queue(data: &Root, at: At, close: u64, raw: &[u8], id: Hash) -> Result<(), Code> {
    let dir = data.create_dir(PENDING).map_err(|_| Code::Unavailable)?;
    private::check_private_dir(&dir).map_err(|_| Code::Unavailable)?;
    let mut bytes = at.block_id.encode_to_vec();
    close.encode(&mut bytes);
    bytes.extend_from_slice(raw);
    let name = hex(id);
    let mut queued = 0;
    let mut existing = false;
    dir.visit_regular_files(MAX_PENDING + 1, |entry| {
        if blake3::Hash::from_hex(entry).is_ok() {
            queued += 1;
            existing |= entry == name;
        }
        Ok(())
    })
    .map_err(|_| Code::Unavailable)?;
    if queued >= MAX_PENDING && !existing {
        return Err(Code::Busy);
    }
    private::replace_durable(&dir, &name, &bytes).map_err(|_| Code::Unavailable)
}

/// The trial start a signed registration names.
fn start(raw: &[u8]) -> Option<u64> {
    let mut reader = Reader::new(raw);
    if u16::decode(&mut reader).ok()? != SAFETY_TRAINING_VERSION {
        return None;
    }
    reader.take(40).ok()?;
    u64::decode(&mut reader).ok()
}

/// Approved registrations the child of this parent can include. Each copy
/// stays queued across new parents, reorgs and restarts until it is included
/// at a final height or its registration window closes.
pub(in crate::local) fn pending(
    data: &Root,
    pin: &ReadPin<'_>,
) -> Result<Vec<(Hash, Vec<u8>)>, Code> {
    let policy = AuthorityPolicy::from_table(pin.parameters()).map_err(fees::quote_error)?;
    let finalized = pin.finalized().map_or(0, |point| point.height);
    let next = pin.at().height.checked_add(1).ok_or(Code::LimitExceeded)?;
    pending_at(data, pin.at(), policy, |id, start| {
        match pin.registration(id, &mut 1) {
            Ok(row) if row.registration.height <= finalized => Standing::Done,
            Ok(_) => Standing::Wait,
            Err(_) => match pin.training_trial(start) {
                Ok(trial) if (trial.heights.a..=trial.heights.c).contains(&next) => Standing::Offer,
                _ => Standing::Wait,
            },
        }
    })
}

fn pending_at(
    data: &Root,
    at: At,
    policy: AuthorityPolicy,
    standing: impl Fn(Hash, u64) -> Standing,
) -> Result<Vec<(Hash, Vec<u8>)>, Code> {
    let dir = match data.open_dir(PENDING) {
        Ok(dir) => dir,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(Code::Unavailable),
    };
    private::check_private_dir(&dir).map_err(|_| Code::Unavailable)?;
    let mut pending = Vec::new();
    let max = policy.commit_bytes;
    dir.visit_regular_files(MAX_PENDING + 1, |name| {
        let Ok(id) = blake3::Hash::from_hex(name) else {
            return Ok(());
        };
        let id = *id.as_bytes();
        let bytes = private::read(&dir, name, (max as u64).saturating_add(HEADER as u64))?;
        let parsed = bytes.split_at_checked(HEADER).and_then(|(header, raw)| {
            let close = u64::decode_exact(&header[32..]).ok()?;
            (h(HashContext::Commit, raw) == id).then_some((close, raw, start(raw)?))
        });
        // A damaged copy, or one whose registration window has closed, is done.
        let Some((_, raw, start)) = parsed.filter(|(close, ..)| *close > at.height) else {
            private::remove(&dir, name)?;
            return Ok(());
        };
        match standing(id, start) {
            Standing::Done => private::remove(&dir, name)?,
            Standing::Wait => {}
            Standing::Offer => pending.push((id, raw.to_vec())),
        }
        Ok(())
    })
    .map_err(|_| Code::Unavailable)?;
    pending.sort_unstable_by_key(|(id, _)| *id);
    Ok(pending)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_pledge_and_repair_bind_the_private_opening_and_reviewed_parent() {
        use nacre_edit::{EditPayload, Kind, Limits, Op, Origin, Recipe, Region, Span};
        use nacre_rules::trials::TrainingContext;

        let edit = Limits::default();
        let payload = EditPayload {
            kind: Kind::Add,
            rebase: false,
            operations: vec![Op::Replace {
                dst: Region {
                    tensor_id: 0,
                    slot: None,
                    axes: vec![Span { lo: 0, hi: 1 }; 2],
                },
                values: vec![1.0f32.to_bits()],
            }],
            recipe: Recipe {
                method: "fixture-v1".into(),
                optimizer: "none".into(),
                settings: vec![],
                seed: [0; 32],
                contributor: Origin::Script {
                    builder_id: "fixture-script".into(),
                },
                probes: vec![],
                data: vec![],
            },
        };
        let raw_payload = payload.encode(&edit).unwrap();
        let declaration = payload
            .declaration(10, &edit)
            .unwrap()
            .encode(&edit)
            .unwrap();
        let at = At {
            network: 1,
            fork: 0,
            height: 10,
            block_id: [1; 32],
        };
        let net = Net::new(at.network, at.fork).unwrap();
        let attempt = TrainingAttempt {
            net,
            start: 11,
            trial: 0,
            anchor: at.block_id,
        };
        let context = TrainingContext {
            net: (1, 0),
            anchor: at.block_id,
            start: 11,
            trial: 0,
        };
        let key = crate::local::service_fixture::key(2);
        let rule = AuthRule::Single(Box::new(key.public_key().unwrap()));
        let author = h(HashContext::Account, &rule.encode_to_vec());
        let terms = nacre_ledger::SafetyTerms::FOUNDING;
        let policy = AuthorityPolicy {
            safety: true,
            training_version: TrainingVersion::Active,
            ..AuthorityPolicy::default()
        };
        let parameters = RegistrationParameters {
            stamp_bits: 0,
            free_bits: 0,
            ..RegistrationParameters::default()
        };
        let mut ledger = Ledger::new();
        ledger
            .insert(
                nacre_ledger::LedgerKey::Account(author),
                nacre_ledger::LedgerLeaf::Account(Box::new(nacre_ledger::Account::with_balance(
                    terms.author_pledge,
                ))),
            )
            .unwrap();
        let salt = [3u8; 32];
        let mut preimage = nacre_rules::trials::hiding_preimage_for(
            context,
            author,
            salt,
            h(HashContext::EditPayload, &raw_payload),
            TrainingVersion::Active,
        );
        preimage[..2].copy_from_slice(&SAFETY_TRAINING_VERSION.to_le_bytes());
        let mut opening = salt.encode_to_vec();
        (raw_payload.len() as u64).encode(&mut opening);
        opening.extend_from_slice(&raw_payload);
        let tree = crate::local::roots::tests::TestTree::new();
        let root = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
        for repair_only in [false, true] {
            let core = PledgedCore {
                context,
                author,
                payer: author,
                rules: [4; 32],
                pool: [5; 32],
                hidden: h(HashContext::CommitHide, &preimage),
                bounty: None,
                expected: None,
                declaration: &declaration,
                fee: 0,
                deposit: terms.author_pledge,
                repair_only,
                stamp: 0,
            }
            .wire();
            let proof = |purpose| {
                let message =
                    SigningMessage::from_core_version(net, purpose, SAFETY_TRAINING_VERSION, &core)
                        .unwrap();
                AuthorityContent {
                    signer: Signer::Master,
                    initial: Some(rule.clone()),
                    proof: Proof::new(vec![key.sign(&message).unwrap()]).unwrap(),
                }
                .to_nbe(policy.caps)
                .unwrap()
            };
            let mut raw = core.clone();
            raw.extend(proof(SigningPurpose::CommitSign));
            raw.push(0);
            let before_pledge = raw.len();
            assert!(SignedRegistration::read(&raw, policy, &edit, repair_only).is_err());
            raw.extend(proof(SigningPurpose::SafetyPledge));
            assert!(SignedRegistration::read(&raw, policy, &edit, !repair_only).is_err());
            let signed = SignedRegistration::read(&raw, policy, &edit, repair_only).unwrap();
            let id = signed
                .verify(&ledger, attempt, policy, &terms, parameters)
                .unwrap();
            assert_eq!(id, h(HashContext::Commit, &raw));
            signed.check_opening(&opening, &edit).unwrap();
            let mut changed_opening = opening.clone();
            changed_opening[0] ^= 1;
            assert_eq!(
                signed.check_opening(&changed_opening, &edit),
                Err(Code::Unverified)
            );
            let mut wrong_signature = raw[..before_pledge].to_vec();
            wrong_signature.extend(proof(SigningPurpose::CommitSign));
            let wrong =
                SignedRegistration::read(&wrong_signature, policy, &edit, repair_only).unwrap();
            assert_eq!(
                wrong.verify(&ledger, attempt, policy, &terms, parameters),
                Err(Code::Unverified)
            );
            let offer = |_, _| Standing::Offer;
            assert!(pending_at(&root, at, policy, offer).unwrap().is_empty());
            let close = at.height + 3;
            queue(&root, at, close, &raw, id).unwrap();
            assert_eq!(start(&raw), Some(11));
            assert_eq!(
                pending_at(&root, at, policy, offer).unwrap(),
                [(id, raw.clone())]
            );
            // A new parent, a reorg or a restart keeps the copy queued while
            // its window is open: the reviewed parent no longer binds it.
            let later = At {
                height: at.height + 2,
                block_id: [8; 32],
                ..at
            };
            assert_eq!(
                pending_at(&root, later, policy, offer).unwrap(),
                [(id, raw.clone())]
            );
            // Included above the final height: kept but not offered.
            let wait = |_, _| Standing::Wait;
            assert!(pending_at(&root, later, policy, wait).unwrap().is_empty());
            assert_eq!(
                pending_at(&root, later, policy, offer).unwrap(),
                [(id, raw.clone())]
            );
            // Once the window closes, the copy is removed.
            let closed = At {
                height: close,
                ..later
            };
            assert!(pending_at(&root, closed, policy, offer).unwrap().is_empty());
            assert!(pending_at(&root, at, policy, offer).unwrap().is_empty());
            // Inclusion at a final height removes it too.
            queue(&root, at, close, &raw, id).unwrap();
            let done = |_, _| Standing::Done;
            assert!(pending_at(&root, later, policy, done).unwrap().is_empty());
            assert!(pending_at(&root, at, policy, offer).unwrap().is_empty());
        }
    }
}
