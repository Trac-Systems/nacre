//! Human-reviewed issuance of one work-only training delegation.

use std::{io, num::NonZeroUsize};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Encode, Hash, HashContext, h};
use nacre_crypto::{Key, PublicKey, Sig, Witness};
use nacre_exam::CatalogSource;
use nacre_ledger::{
    AccountSigningContext, AuthRule, AuthorityPolicy, Ledger, Proof, SettlementParameters, Signer,
    TrainingAttempt,
};
use nacre_order::{
    OrderParameters, TrialHeights as OrderHeights,
    node::{BranchSnapshot, Coordinator, Failure, Select},
};
use nacre_rules::trials::{RevealCore, TrialHeights};
use nacre_rules::{PARAMETER_DEFINITIONS, ParameterRow};

#[path = "training/commit.rs"]
#[allow(dead_code, reason = "The protected commitment host handoff is pending")]
pub(crate) mod commit;

#[path = "training/enroll.rs"]
#[allow(
    dead_code,
    reason = "Live enrollment waits for the checked host and protected store"
)]
pub(crate) mod enroll;

#[path = "training/reveal.rs"]
#[allow(
    dead_code,
    reason = "Live reveal waits for the checked View and protected store handoffs"
)]
pub(crate) mod reveal;

#[path = "training/recovery.rs"]
#[allow(
    dead_code,
    reason = "Integration targets include the pure owner without the daemon adapters"
)]
pub(crate) mod recovery;

#[path = "training/session.rs"]
#[allow(dead_code, reason = "The pilot keeps funded session use closed")]
mod session;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Resource {
    Work,
    Scratch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ByteLimit {
    Key,
    Signature,
    Authority,
    Reveal,
}

#[derive(Debug)]
pub(crate) enum Error {
    Checked(Failure),
    Invalid(nacre_codec::Error),
    Crypto(nacre_crypto::Error),
    Measure(io::Error),
    HostCapacity(io::ErrorKind),
    Capacity {
        resource: Resource,
        required: u64,
        available: u64,
    },
    Bytes {
        field: ByteLimit,
        length: usize,
        max: usize,
    },
    Scope,
    Closed,
    Paid,
    Initial,
    Changed,
    Cancelled,
}

impl From<Failure> for Error {
    fn from(error: Failure) -> Self {
        Self::Checked(error)
    }
}

impl From<nacre_codec::Error> for Error {
    fn from(error: nacre_codec::Error) -> Self {
        Self::Invalid(error)
    }
}

impl From<nacre_crypto::Error> for Error {
    fn from(error: nacre_crypto::Error) -> Self {
        Self::Crypto(error)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Checked(error) => write!(out, "checked training read failed ({error:?})"),
            Self::Invalid(error) => write!(out, "invalid training authority ({error})"),
            Self::Crypto(error) => write!(out, "training signature failed ({error})"),
            Self::Measure(error) => write!(out, "training host measurement failed ({error})"),
            Self::HostCapacity(error) => {
                write!(out, "training host capacity exhausted ({error:?})")
            }
            Self::Capacity {
                resource,
                required,
                available,
            } => {
                write!(
                    out,
                    "training {resource:?} needs {required}, available {available}"
                )
            }
            Self::Bytes { field, length, max } => {
                let name = match field {
                    ByteLimit::Key => "KeyBytes",
                    ByteLimit::Signature => "SigBytes",
                    ByteLimit::Authority => "AuthorityBytes",
                    ByteLimit::Reveal => "RevealBytes",
                };
                write!(out, "training {name} needs {length} bytes, limit {max}")
            }
            Self::Scope => out.write_str("training grant scope differs from the checked trial"),
            Self::Closed => out.write_str("training registration window is closed"),
            Self::Paid => out.write_str("the checked trial requires a paid registration"),
            Self::Initial => out.write_str("the author requires matching initial Hybrid authority"),
            Self::Changed => out.write_str("the checked branch changed after grant review"),
            Self::Cancelled => out.write_str("training grant cancelled"),
        }
    }
}

/// Work units account for input processing and the fixed operations of a grant.
/// Scratch is the peak logical working set in bytes. A caller may share an
/// allowance across sequential grants. It owns any resources used by its
/// confirmation, isolated signing and delivery callbacks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Allowance {
    pub work: u64,
    pub scratch: u64,
}

impl Allowance {
    fn check(self, cost: Self) -> Result<(), Error> {
        for (resource, required, available) in [
            (Resource::Work, cost.work, self.work),
            (Resource::Scratch, cost.scratch, self.scratch),
        ] {
            if required > available {
                return Err(Error::Capacity {
                    resource,
                    required,
                    available,
                });
            }
        }
        Ok(())
    }

    fn charge(&mut self, cost: Self) -> Result<(), Error> {
        self.check(cost)?;
        self.work -= cost.work;
        Ok(())
    }

    fn admit(
        self,
        budget: &nacre_host::Budget,
        allowance: Option<&mut Self>,
    ) -> Result<Option<nacre_host::Reservation>, Error> {
        if let Some(allowance) = allowance {
            allowance.charge(self)?;
            return Ok(None);
        }
        // Preserve the issuer's eighth-of-headroom scratch allowance on the
        // shared account. Work permits one unit per byte of headroom.
        let request = nacre_host::Request {
            fixed_bytes: self.host_bytes(),
            setup_bytes: 0,
            workers: NonZeroUsize::MIN,
            max_buffers: 0,
            bytes_per_buffer: 0,
        };
        budget
            .try_reserve_with_status(&request)
            .map_err(Error::Measure)?
            .map(Some)
            .map_err(Error::HostCapacity)
    }

    fn host_bytes(self) -> u64 {
        self.scratch.saturating_mul(8).max(self.work)
    }
}

// Logical provisioning for one Hybrid operation, including the verifier's
// native workspace. Work uses a fixed charge per operation and per byte pass.
const HYBRID_SCRATCH: u64 = 256 << 10;
const HYBRID_WORK: u64 = 64 << 10;
// Account reads can decode an installed authority before refusing it.
const ACCOUNT_SCRATCH: u64 = nacre_state::MAX_VALUE_BYTES as u64;

// Checked format-1 tables carry exactly the registry rows and labels.
// Compute their provisioning cost before reading any checked state.
const TABLE_BYTES: u64 = {
    let mut bytes = 0;
    let mut index = 0;
    while index < PARAMETER_DEFINITIONS.len() {
        let row = &PARAMETER_DEFINITIONS[index];
        bytes += (size_of::<ParameterRow>() + row.name.len() + row.unit.len()) as u64;
        index += 1;
    }
    bytes
};

/// The leading u16 of a commitment or opening only locates its trial. The
/// trial's frozen training rules select the version, and the caller checks
/// that the two agree (06:169–190; spec 08 §5, Policy 1 transaction
/// selection).
pub(crate) fn claimed_version(raw: &[u8]) -> Option<nacre_rules::trials::TrainingVersion> {
    use nacre_rules::trials::TrainingVersion;
    match raw {
        [6, 0, ..] => Some(TrainingVersion::Prepared),
        [7, 0, ..] => Some(TrainingVersion::Active),
        _ => None,
    }
}

/// Whether a signed commitment or opening is a version 8 record. Only a
/// founding-profile trial takes it, and its trial's rules still select the
/// version 7 layout around the version 8 tag.
pub(crate) fn pledged(raw: &[u8]) -> bool {
    raw.starts_with(&nacre_rules::PLEDGED_VERSION.to_le_bytes())
}

/// The canonical core through stamp of a decoded signed commitment: the
/// version 6 or 7 core, or the version 8 core with its pledge terms, taken
/// from `bytes` and checked against `core`.
pub(crate) fn core_wire(
    bytes: &[u8],
    core: &nacre_rules::admission::CommitmentCore<'_>,
) -> Option<Vec<u8>> {
    if !pledged(bytes) {
        return Some(core.wire_for(claimed_version(bytes).unwrap_or_default()));
    }
    let mut reader = nacre_codec::Reader::new(bytes);
    let decoded =
        nacre_rules::PledgedCore::decode_prefix::<nacre_codec::Error>(&mut reader, |reader| {
            reader.take(core.declaration.len()).map(drop)
        })
        .ok()?;
    (pledged_view(&decoded) == *core).then(|| bytes[..bytes.len() - reader.remaining()].to_vec())
}

/// The commitment fields of a version 8 core that the version 6 and 7
/// grammar shares. Its pledge terms stay in the signed bytes.
pub(crate) fn pledged_view<'a>(
    core: &nacre_rules::PledgedCore<'a>,
) -> nacre_rules::admission::CommitmentCore<'a> {
    nacre_rules::admission::CommitmentCore {
        context: core.context,
        rules: core.rules,
        pool: core.pool,
        author: core.author,
        payer: core.payer,
        hidden: core.hidden,
        bounty: core.bounty,
        expected: core.expected,
        declaration: core.declaration,
        fee: core.fee,
        stamp: core.stamp,
    }
}

fn review_cost(delegate: &Key) -> Allowance {
    // Review hashes a single Hybrid initial rule, including its rule tag.
    let key_bytes = (1 + size_of::<PublicKey>() + delegate_key_len(delegate)) as u64;
    Allowance {
        work: 2 * ACCOUNT_SCRATCH + HYBRID_WORK + 8 * TABLE_BYTES + 8 * key_bytes,
        scratch: ACCOUNT_SCRATCH + HYBRID_SCRATCH + 4 * TABLE_BYTES + 8 * key_bytes,
    }
}

fn issue_cost(review: &Review) -> Allowance {
    let sig = counted(review.grant_bytes) as u64;
    let key = review.initial.encoded_len() as u64;
    // One sign and one verification, the account read, and copies for the
    // proof, counted Sig and base64url output.
    Allowance {
        work: 2 * HYBRID_WORK + ACCOUNT_SCRATCH + 8 * (sig + key),
        scratch: HYBRID_SCRATCH + ACCOUNT_SCRATCH + 8 * (sig + key),
    }
}

pub(crate) struct Request {
    pub anchor: Hash,
    pub start: u64,
    pub trial: u64,
    pub author: Hash,
    pub delegate: Key,
}

/// The details shown at the human confirmation. The author is also the payer.
/// A grant permits no sponsor and no fee.
pub(crate) struct Review {
    snapshot: BranchSnapshot,
    attempt: TrainingAttempt,
    deadlines: TrialHeights,
    author: Hash,
    delegate: Key,
    initial: AuthRule,
    context: AccountSigningContext,
    sig_bytes: usize,
    grant_bytes: usize,
}

impl Review {
    pub(crate) fn details(&self) -> (TrainingAttempt, TrialHeights, Hash, &Key) {
        (self.attempt, self.deadlines, self.author, &self.delegate)
    }
}

impl std::fmt::Display for Review {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (attempt, deadlines, author, delegate) = self.details();
        let head = self.snapshot.head;
        let delegate = delegate
            .to_nbe(delegate_key_len(delegate))
            .map_err(|_| std::fmt::Error)?;
        writeln!(
            out,
            "Checked network {} fork {} at height {} block {}",
            attempt.net.network_id(),
            attempt.net.fork_id(),
            head.height,
            hex(&head.block_id),
        )?;
        writeln!(
            out,
            "Anchor {}  Start a={}  Trial j={}",
            hex(&attempt.anchor),
            deadlines.start,
            attempt.trial,
        )?;
        writeln!(
            out,
            "Registration through c={}  Draw input s={}  First use f={}  Sole landing b={}",
            deadlines.close, deadlines.draw_input, deadlines.first_use, deadlines.landing,
        )?;
        writeln!(out, "Author and payer {}  Fee 0  No sponsor", hex(&author))?;
        writeln!(out, "Delegate {}", URL_SAFE_NO_PAD.encode(delegate))?;
        out.write_str(
            "This grant permits work-only enrollment and reveal for this trial. \
             Enrollment occupies the author's turn through landing and requires a work stamp.",
        )
    }
}

fn hex(hash: &Hash) -> String {
    use std::fmt::Write as _;

    let mut output = String::with_capacity(hash.len() * 2);
    for byte in hash {
        write!(&mut output, "{byte:02x}").expect("write to string");
    }
    output
}

#[cfg(test)]
std::thread_local! {
    pub(crate) static HEAD_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    pub(crate) static ANCHOR_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

pub(crate) fn review<S: CatalogSource, D: Clone>(
    node: &Coordinator<S, D>,
    request: Request,
    initial: AuthRule,
    allowance: Option<&mut Allowance>,
) -> Result<Review, Error> {
    let base_cost = review_cost(&request.delegate);
    let budget = node.mining_work_budget();
    let mut reservation = match allowance.as_deref() {
        Some(allowance) => {
            allowance.check(base_cost)?;
            None
        }
        None => base_cost.admit(budget, None)?,
    };

    let pins = (|| {
        #[cfg(test)]
        HEAD_READS.set(HEAD_READS.get() + 1);
        let head = node.read(Select::Head)?;
        let snapshot = head.snapshot();
        let next = head.at().height.checked_add(1).ok_or(Error::Closed)?;
        let anchor_height = request.start.checked_sub(1).ok_or(Error::Scope)?;
        if request.start > next {
            return Err(Error::Scope);
        }
        #[cfg(test)]
        ANCHOR_READS.set(ANCHOR_READS.get() + 1);
        let anchor = node.read_on(snapshot, Select::Height(anchor_height))?;
        if anchor.at().block_id != request.anchor {
            return Err(Error::Scope);
        }
        Ok((head, anchor, next))
    })();
    let (head, anchor, next) = match pins {
        Ok(pins) => pins,
        Err(error) => {
            if let Some(allowance) = allowance {
                allowance.charge(base_cost)?;
            }
            return Err(error);
        }
    };
    let snapshot = head.snapshot();
    let additional_reads = if request.start == next {
        0
    } else {
        ACCOUNT_SCRATCH
    };
    let cost = Allowance {
        work: base_cost
            .work
            .saturating_add(additional_reads)
            .saturating_add(head.prospective_training_work(next)),
        ..base_cost
    };
    let _reservation = if let Some(allowance) = allowance {
        allowance.charge(cost)?;
        None
    } else if cost.host_bytes() > base_cost.host_bytes() {
        // Renew on the same account before the prospective read if its work
        // exceeds the initial reservation. One operation holds one slot.
        drop(reservation.take());
        cost.admit(budget, None)?
    } else {
        reservation
    };

    // The prospective opening read also refuses a pending transition or split
    // at the next carrying height. That height cannot enroll an older start.
    let prospective = head.training_wire(next)?;
    let (wire, deadlines) = if request.start == next {
        // A founding anchor records a founding table: its own projection.
        let calendar = OrderParameters::from_checked(anchor.parameters())?;
        // Only use the calendar for deadlines. The attempt already contains
        // the branch's checked trial number, including its last reset.
        (prospective, OrderHeights::new(&calendar, 0, request.start)?)
    } else {
        let trial = head.trial(request.start)?;
        (head.training_wire(request.start)?, trial.heights)
    };
    let attempt = wire.attempt;
    if attempt.anchor != request.anchor
        || attempt.start != request.start
        || attempt.trial != request.trial
        || attempt.net.network_id() != head.at().network
        || attempt.net.fork_id() != head.at().fork
    {
        return Err(Error::Scope);
    }
    if !deadlines.registers(next) {
        return Err(Error::Closed);
    }
    let settlement =
        SettlementParameters::from_checked_table(&anchor.parameters().encode_to_vec())?;
    if !settlement
        .commitment
        .work_only(attempt.start, attempt.trial)
        .map_err(|_| nacre_codec::Error::InvalidValue("training fee parameters"))?
    {
        return Err(Error::Paid);
    }

    if !matches!(&initial, AuthRule::Single(key) if matches!(**key, PublicKey::Hybrid { .. }))
        || h(HashContext::Account, &initial.encode_to_vec()) != request.author
    {
        return Err(Error::Initial);
    }
    wire.authority.validate_rule(&initial)?;
    require_uninstalled(anchor.ledger().ledger(), request.author)?;
    require_uninstalled(head.ledger().ledger(), request.author)?;
    if request.start < next {
        let opened = node.read_on(snapshot, Select::Height(request.start))?;
        require_uninstalled(opened.ledger().ledger(), request.author)?;
    }

    checked_delegate_wire(&initial, &request.delegate, wire.authority)?;
    // The trial's checked rules select the grant's record version: 8 on a
    // founding network, the training version elsewhere.
    let context = AccountSigningContext::from_training_delegation(
        attempt,
        request.author,
        &request.delegate,
        wire.authority,
    )?;
    let grant_bytes = single_witness_len(&initial)?;
    Ok(Review {
        snapshot,
        attempt,
        deadlines: TrialHeights {
            start: deadlines.a,
            close: deadlines.c,
            draw_input: deadlines.s,
            buried: deadlines.f - 1,
            first_use: deadlines.f,
            landing: deadlines.b,
        },
        author: request.author,
        delegate: request.delegate,
        initial,
        context,
        sig_bytes: wire.authority.caps.sig_bytes,
        grant_bytes,
    })
}

fn require_uninstalled(ledger: &Ledger, author: Hash) -> Result<(), Error> {
    if ledger
        .account(author)?
        .is_some_and(|account| account.auth.is_some())
    {
        return Err(Error::Initial);
    }
    Ok(())
}

/// Check that the selected keys fit the complete delegated authority before
/// asking for confirmation or signing. Return the counted key for the grant.
pub(super) fn checked_delegate_wire(
    initial: &AuthRule,
    delegate: &Key,
    policy: AuthorityPolicy,
) -> Result<Vec<u8>, Error> {
    let caps = policy.caps;
    let key_bytes = delegate_key_len(delegate);
    let grant_bytes = single_witness_len(initial)?;
    let proof_bytes = single_witness_len(&AuthRule::Single(Box::new(
        delegate.as_public_key().clone(),
    )))?;
    // AuthorityContent v1, tag 3, counted Key and Sig, Some initial,
    // initial rule, and the delegate's one-element proof.
    let authority_bytes =
        5 + counted(key_bytes) + counted(grant_bytes) + initial.encoded_len() + proof_bytes;
    for (field, length, max) in [
        (ByteLimit::Key, key_bytes, caps.key_bytes),
        (ByteLimit::Signature, grant_bytes, caps.sig_bytes),
        (ByteLimit::Authority, authority_bytes, caps.authority_bytes),
        (
            ByteLimit::Reveal,
            RevealCore::BYTES + counted(authority_bytes),
            policy.reveal_bytes,
        ),
    ] {
        if length > max {
            return Err(Error::Bytes { field, length, max });
        }
    }

    Ok(delegate.to_nbe(caps.key_bytes)?)
}

fn delegate_key_len(delegate: &Key) -> usize {
    match delegate.as_public_key() {
        PublicKey::Hybrid { ml_dsa_65, ed25519 } => 1 + ml_dsa_65.len() + ed25519.len(),
        PublicKey::HybridSlh {
            slh_dsa_shake_128s,
            ed25519,
        } => 1 + slh_dsa_shake_128s.len() + ed25519.len(),
        PublicKey::Passkey { p256 } => 1 + p256.len(),
    }
}

fn single_witness_len(rule: &AuthRule) -> Result<usize, Error> {
    // Remove the initial rule, AuthorityContent framing and proof count from
    // the ledger owner's single-key Master size.
    Ok(rule.maximum_master_authority_len()? - rule.encoded_len() - 5)
}

fn counted(length: usize) -> usize {
    length + (usize::BITS - length.leading_zeros()).max(1).div_ceil(7) as usize
}

/// Run only from a protected human interaction. Confirmation is for the exact
/// review, and delivery receives the reviewed holder and only the public
/// Wire<Sig> payload. The isolated signer handles the primary key.
#[allow(
    dead_code,
    reason = "The standalone grant and session fixtures use typed errors"
)]
pub(crate) fn issue<S: CatalogSource, D: Clone>(
    node: &Coordinator<S, D>,
    review: Review,
    allowance: Option<&mut Allowance>,
    confirm: impl FnOnce(&Review) -> Result<(), Error>,
    cancelled: impl Fn() -> bool,
    sign: impl FnOnce(&nacre_crypto::SigningMessage) -> Result<Witness, Error>,
    deliver: impl FnOnce(&Key, String) -> Result<(), Error>,
) -> Result<(), Error> {
    issue_with(node, review, allowance, confirm, cancelled, sign, deliver)
}

pub(crate) fn issue_with<S: CatalogSource, D: Clone, T, E: From<Error>>(
    node: &Coordinator<S, D>,
    review: Review,
    allowance: Option<&mut Allowance>,
    confirm: impl FnOnce(&Review) -> Result<(), E>,
    cancelled: impl Fn() -> bool,
    sign: impl FnOnce(&nacre_crypto::SigningMessage) -> Result<Witness, E>,
    deliver: impl FnOnce(&Key, String) -> Result<T, E>,
) -> Result<T, E> {
    let _reservation = issue_cost(&review).admit(node.mining_work_budget(), allowance)?;
    // The checked publication requires an exclusive node borrow to change.
    // Keep this read pinned through confirmation, signature and delivery.
    #[cfg(test)]
    HEAD_READS.set(HEAD_READS.get() + 1);
    let head = node.read(Select::Head).map_err(Error::from)?;
    if head.snapshot() != review.snapshot {
        return Err(Error::Changed.into());
    }
    if cancelled() {
        return Err(Error::Cancelled.into());
    }
    confirm(&review)?;
    if cancelled() {
        return Err(Error::Cancelled.into());
    }
    let witness = sign(review.context.message())?;
    let proof = Proof::new(vec![witness]).map_err(Error::from)?;
    review
        .context
        .verify_rule_slots(
            head.ledger().ledger(),
            &Signer::Master,
            Some(&review.initial),
            &proof,
        )
        .map_err(Error::from)?;
    let grant = Sig::new(proof.as_slice()[0].clone(), review.sig_bytes).map_err(Error::from)?;
    let wire = URL_SAFE_NO_PAD.encode(grant.to_nbe(review.sig_bytes).map_err(Error::from)?);
    if cancelled() {
        return Err(Error::Cancelled.into());
    }
    deliver(&review.delegate, wire)
}
