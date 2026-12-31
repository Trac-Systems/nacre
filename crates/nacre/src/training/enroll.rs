//! Durable delivery state for a signed training commitment.

use std::sync::Arc;

use nacre_codec::{Hash, HashContext, h};
use nacre_ledger::VerifiedCommitment;
use nacre_order::node::{Failure, ReadPin, TrainingResult};
use nacre_rules::{admission::CommitmentCore, trials::TrialHeights};
use serde::{Deserialize, Serialize};

use super::commit;

#[derive(Debug)]
pub(crate) enum Error {
    Storage,
    Capacity,
    Mismatch,
    Window,
    History(Failure),
    IncompleteHistory,
    Included,
    Duplicate,
    Pending,
    Occupied,
}

/// The scoped Ref owner verifies framing and authority against the checked
/// trial before constructing a relay. A local record comes from the
/// preparation's protected handoff, which must be durable before its first
/// admission.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct Signed {
    terms: Terms,
    bytes: Arc<[u8]>,
    local: bool,
}

/// The public metadata needed for recovery. A checked history lookup need
/// only read this indexed row, even when the signed record is large.
#[derive(Clone, Copy, Eq, PartialEq, Deserialize, Serialize)]
pub(crate) struct Terms {
    id: Hash,
    core_id: Hash,
    author: Hash,
    payer: Hash,
    fee: u128,
    start: u64,
    close: u64,
    landing: u64,
}

impl Terms {
    pub(crate) fn id(self) -> Hash {
        self.id
    }

    pub(crate) fn closes(self) -> u64 {
        self.close
    }

    pub(crate) fn starts(self) -> u64 {
        self.start
    }

    pub(crate) fn author(self) -> Hash {
        self.author
    }

    pub(crate) fn payer(self) -> Hash {
        self.payer
    }

    pub(crate) fn fee(self) -> u128 {
        self.fee
    }

    fn registers(self, height: u64) -> bool {
        (self.start..=self.close).contains(&height)
    }
}

impl Signed {
    pub(crate) fn relay(
        verified: &VerifiedCommitment,
        bytes: Arc<[u8]>,
        core: CommitmentCore<'_>,
        heights: TrialHeights,
    ) -> Result<Self, Error> {
        let attempt = verified.attempt();
        if (
            core.context.net,
            core.context.anchor,
            core.context.start,
            core.context.trial,
        ) != (
            (attempt.net.network_id(), attempt.net.fork_id()),
            attempt.anchor,
            attempt.start,
            attempt.trial,
        ) || (core.author, core.payer, core.fee)
            != (verified.author(), verified.payer(), verified.fee())
        {
            return Err(Error::Mismatch);
        }
        Self::new(verified.id(), bytes, core, heights)
    }

    /// The ordinary producer already replayed these exact bytes and selected
    /// the signed ID on the same head.
    pub(crate) fn selected(
        bytes: Arc<[u8]>,
        core: CommitmentCore<'_>,
        heights: TrialHeights,
    ) -> Result<Self, Error> {
        Self::new(h(HashContext::Commit, &bytes), bytes, core, heights)
    }

    fn new(
        id: Hash,
        bytes: Arc<[u8]>,
        core: CommitmentCore<'_>,
        heights: TrialHeights,
    ) -> Result<Self, Error> {
        // The caller checked the claimed version against the trial's rules.
        let wire = super::core_wire(&bytes, &core).ok_or(Error::Mismatch)?;
        if core.context.start != heights.start
            || core.context.start > heights.close
            || heights.close >= heights.landing
            || bytes.len() <= wire.len()
            || !bytes.starts_with(&wire)
            || h(HashContext::Commit, &bytes) != id
        {
            return Err(Error::Mismatch);
        }
        Ok(Self {
            terms: Terms {
                id,
                core_id: h(HashContext::CommitCore, &wire),
                author: core.author,
                payer: core.payer,
                fee: core.fee,
                start: heights.start,
                close: heights.close,
                landing: heights.landing,
            },
            bytes,
            local: false,
        })
    }

    pub(crate) fn prepared<C>(record: &commit::PrivateRecord<'_, C>) -> Result<Self, Error> {
        let mut signed = Self::new(
            record.id,
            Arc::from(record.signed),
            record.approved.core,
            record.approved.start.heights,
        )?;
        signed.local = true;
        Ok(signed)
    }

    pub(crate) fn id(&self) -> Hash {
        self.terms.id
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) fn fee(&self) -> u128 {
        self.terms.fee
    }

    pub(crate) fn burn_review(&self) -> commit::BurnReview {
        commit::BurnReview::new(self.terms.fee)
    }

    pub(crate) fn landing(&self) -> u64 {
        self.terms.landing
    }

    pub(crate) fn terms(&self) -> Terms {
        self.terms
    }

    pub(crate) fn needs_opening(&self) -> bool {
        self.local
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub(crate) enum Inclusion {
    /// No successful enrollment appears in the index. Skips are unindexed.
    Unindexed,
    /// The checked owner accounts for all possible carrying blocks so far.
    Absent,
    Skipped {
        block: Hash,
        height: u64,
    },
    Registered {
        block: Hash,
        height: u64,
        burn: u128,
        occupied: bool,
    },
}

impl Inclusion {
    pub(crate) fn burn(self, review: commit::BurnReview) -> Option<u128> {
        match self {
            Self::Registered { burn, .. } => Some(burn),
            Self::Skipped { .. } => Some(review.if_skipped),
            Self::Absent => Some(0),
            Self::Unindexed => None,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Checked {
    pub(crate) head: Hash,
    pub(crate) signed_id: Hash,
    pub(crate) next: u64,
    pub(crate) inclusion: Inclusion,
    pub(crate) author_occupied: bool,
}

impl Checked {
    /// The positive index uses the checked branch and the full signed ID.
    /// An absent index entry alone cannot authorize an uncertain resend.
    pub(crate) fn read<D>(
        pin: &ReadPin<'_, D>,
        terms: Terms,
        prior: Option<Inclusion>,
        lookups: &mut u64,
    ) -> Result<Self, Error> {
        let next = pin.at().height.checked_add(1).ok_or(Error::Window)?;
        let inclusion = match pin.registration(terms.id, lookups) {
            Ok(status) => {
                let reg = status.registration;
                if (
                    reg.id,
                    reg.core_id,
                    reg.author,
                    reg.payer,
                    reg.fee,
                    reg.start,
                    reg.landing,
                ) != (
                    terms.id,
                    terms.core_id,
                    terms.author,
                    terms.payer,
                    terms.fee,
                    terms.start,
                    terms.landing,
                ) || !terms.registers(reg.height)
                    || reg.height != status.registered_at.point.height
                {
                    return Err(Error::Mismatch);
                }
                Inclusion::Registered {
                    block: status.registered_at.block_id,
                    height: reg.height,
                    burn: reg.fee,
                    occupied: next <= reg.landing && status.attempt != TrainingResult::Cancelled,
                }
            }
            Err(Failure::NotFound) if next <= terms.start => Inclusion::Absent,
            Err(Failure::NotFound) => match prior {
                Some(skipped @ Inclusion::Skipped { block, height }) if height < next => {
                    *lookups = lookups
                        .checked_sub(1)
                        .ok_or(Error::History(Failure::RateLimited))?;
                    if pin.ancestor(height).map_err(Error::History)?.block_id == block {
                        skipped
                    } else {
                        Inclusion::Unindexed
                    }
                }
                _ => Inclusion::Unindexed,
            },
            Err(error) => return Err(Error::History(error)),
        };
        Ok(Self {
            head: pin.at().block_id,
            signed_id: terms.id,
            next,
            inclusion,
            author_occupied: pin.training_turn_occupied(&terms.author),
        })
    }

    /// An exact carrying record can be skipped without appearing in the
    /// registration index. Read the selected bodies before treating it as absent.
    pub(crate) fn complete_carrying<D>(
        &mut self,
        pin: &ReadPin<'_, D>,
        terms: Terms,
        bytes: &mut u64,
    ) -> Result<(), Error> {
        if self.head != pin.at().block_id || self.signed_id != terms.id {
            return Err(Error::Mismatch);
        }
        if self.inclusion == Inclusion::Unindexed {
            self.inclusion = pin
                .carried_training_registration(terms.start, terms.close, terms.id, bytes)
                .map_err(Error::History)?
                .map_or(Inclusion::Absent, |at| Inclusion::Skipped {
                    block: at.block_id,
                    height: at.height,
                });
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub(crate) struct Intent {
    pub(crate) attempt: Hash,
    pub(crate) grant: Hash,
    pub(crate) job: Hash,
    pub(crate) parent: Hash,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub(crate) enum Delivery {
    Intent,
    Uncertain,
    TimedOut,
    Acknowledged,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub(crate) struct Progress {
    pub(crate) intent: Intent,
    pub(crate) delivery: Delivery,
    pub(crate) exposed: bool,
    pub(crate) inclusion: Inclusion,
    pub(crate) ever_included: bool,
    #[serde(default)]
    pub(crate) resend_started: bool,
}

impl Progress {
    pub(crate) fn occupies(self, terms: Terms, next: u64) -> bool {
        match self.inclusion {
            Inclusion::Registered { occupied: true, .. } => next <= terms.landing,
            Inclusion::Registered {
                occupied: false, ..
            }
            | Inclusion::Skipped { .. } => {
                // A stored observation may be from a detached block. Public
                // bytes can still be carried while their window is open.
                next <= terms.close
            }
            Inclusion::Unindexed | Inclusion::Absent => {
                if self.exposed || self.ever_included {
                    next <= terms.landing
                } else {
                    self.delivery == Delivery::Intent && next <= terms.close
                }
            }
        }
    }
}

/// One serialized owner. Writes are atomic and durable before returning.
/// Stores index progress by signed ID and attempts by (grant, attempt).
/// Beginning an attempt retains prior attempts and the exact signed bytes.
/// Updates retain observations of enrollment, burn and exposure across reorgs.
/// A local ID requires its existing protected opening. The journal must never
/// replace, read out or delete that opening during delivery or reconciliation.
pub(crate) trait Journal {
    fn state(&self, id: Hash) -> Result<Option<(Terms, Progress)>, Error>;

    /// Look up other potentially live rows for this author in this journal's
    /// domain, including unresolved transmissions from before a restart.
    fn other_turn(&self, author: Hash, except: Hash, next: u64) -> Result<bool, Error>;

    fn begin(&mut self, signed: &Signed, progress: Progress) -> Result<(), Error>;

    fn update(&mut self, id: Hash, progress: Progress) -> Result<(), Error>;
}

fn observed(terms: Terms, checked: Checked, progress: &mut Progress) -> Result<(), Error> {
    if terms.id != checked.signed_id {
        return Err(Error::Mismatch);
    }
    let (included, height) = match checked.inclusion {
        Inclusion::Registered {
            height,
            burn,
            occupied,
            ..
        } => {
            if burn != terms.fee || (occupied && checked.next > terms.landing) {
                return Err(Error::Mismatch);
            }
            (true, height)
        }
        Inclusion::Skipped { height, .. } => (true, height),
        Inclusion::Unindexed | Inclusion::Absent => (false, 0),
    };
    if included && (!terms.registers(height) || height >= checked.next) {
        return Err(Error::Mismatch);
    }
    progress.inclusion = checked.inclusion;
    progress.ever_included |= included;
    Ok(())
}

fn record_observation(
    journal: &mut dyn Journal,
    terms: Terms,
    checked: Checked,
    prior: Progress,
) -> Result<Progress, Error> {
    let mut progress = prior;
    observed(terms, checked, &mut progress)?;
    if progress != prior {
        journal.update(terms.id, progress)?;
    }
    Ok(progress)
}

pub(crate) fn reconcile(
    journal: &mut dyn Journal,
    terms: Terms,
    checked: Checked,
) -> Result<Option<Progress>, Error> {
    let Some((saved, prior)) = journal.state(terms.id)? else {
        return Ok(None);
    };
    if saved != terms {
        return Err(Error::Mismatch);
    }
    record_observation(journal, terms, checked, prior).map(Some)
}

/// Recover from a checked pin using only the public journal key and metadata.
/// No signing handle, opening, transport or in-memory permit is needed.
pub(crate) fn recover<D>(
    journal: &mut dyn Journal,
    id: Hash,
    pin: &ReadPin<'_, D>,
    lookups: &mut u64,
) -> Result<Option<Progress>, Error> {
    let Some((terms, prior)) = journal.state(id)? else {
        return Ok(None);
    };
    if terms.id != id {
        return Err(Error::Mismatch);
    }
    let checked = Checked::read(pin, terms, Some(prior.inclusion), lookups)?;
    record_observation(journal, terms, checked, prior).map(Some)
}

/// Run after the scoped policy check and before admission reserves the
/// attempt. Reentering an intent with the same ID only reaches admission
/// again. Admission refuses any already-reserved attempt, including one
/// interrupted by a crash.
pub(crate) fn begin(
    journal: &mut dyn Journal,
    signed: &Signed,
    intent: Intent,
    checked: Checked,
) -> Result<(), Error> {
    if intent.parent != checked.head {
        return Err(Error::Mismatch);
    }
    let prior = reconcile(journal, signed.terms(), checked)?;
    let mut progress = Progress {
        intent,
        delivery: Delivery::Intent,
        exposed: prior.is_some_and(|prior| prior.exposed),
        inclusion: Inclusion::Unindexed,
        ever_included: prior.is_some_and(|prior| prior.ever_included),
        resend_started: prior.is_some_and(|prior| prior.resend_started || prior.exposed),
    };
    observed(signed.terms(), checked, &mut progress)?;
    if progress.ever_included {
        if prior.is_none() {
            journal.begin(signed, progress)?;
        }
        return Err(Error::Included);
    }
    if !signed.terms.registers(checked.next) {
        return Err(Error::Window);
    }
    check_turn(journal, signed.terms(), checked)?;
    // At a there has been no carrying block. Later, absence from only
    // the successful-enrollment index leaves a possible checked skip.
    if checked.next > signed.terms.start && checked.inclusion != Inclusion::Absent {
        return Err(Error::IncompleteHistory);
    }
    if let Some(prior) = prior {
        if prior.intent == intent && prior.delivery == Delivery::Intent {
            return Ok(());
        }
        if prior.intent.grant != intent.grant || prior.intent.job != intent.job {
            return Err(Error::Mismatch);
        }
        if prior.intent.attempt == intent.attempt {
            return Err(Error::Duplicate);
        }
        if prior.delivery != Delivery::TimedOut {
            return Err(Error::Pending);
        }
        if checked.inclusion != Inclusion::Absent {
            return Err(Error::IncompleteHistory);
        }
    }
    journal.begin(signed, progress)
}

fn current(journal: &dyn Journal, id: Hash, intent: Intent) -> Result<(Terms, Progress), Error> {
    journal
        .state(id)?
        .filter(|(terms, progress)| terms.id == id && progress.intent == intent)
        .ok_or(Error::Mismatch)
}

fn pending(journal: &dyn Journal, terms: Terms, intent: Intent) -> Result<Progress, Error> {
    let (saved, progress) = current(journal, terms.id, intent)?;
    if saved != terms {
        return Err(Error::Mismatch);
    }
    if progress.ever_included {
        return Err(Error::Included);
    }
    if progress.delivery != Delivery::Intent {
        return Err(Error::Duplicate);
    }
    Ok(progress)
}

/// Check the exact intent again under the single-use admission commit lock.
pub(crate) fn check_start(
    journal: &dyn Journal,
    terms: Terms,
    intent: Intent,
    checked: Checked,
) -> Result<(), Error> {
    pending(journal, terms, intent)?;
    check_turn(journal, terms, checked)
}

fn check_turn(journal: &dyn Journal, terms: Terms, checked: Checked) -> Result<(), Error> {
    if checked.author_occupied || journal.other_turn(terms.author(), terms.id, checked.next)? {
        return Err(Error::Occupied);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Acknowledgment {
    Unobserved,
    Observed,
}

/// Start only inside the live permit. The sink owns packet retransmission
/// within this invocation. It receives public bytes, and never an opening.
pub(crate) fn send(
    journal: &mut dyn Journal,
    signed: &Signed,
    intent: Intent,
    sink: impl FnOnce(Hash, Hash, &[u8]) -> Result<Acknowledgment, Error>,
) -> Result<(), Error> {
    let id = signed.id();
    let mut progress = pending(journal, signed.terms(), intent)?;
    progress.delivery = Delivery::Uncertain;
    progress.exposed = true;
    journal.update(id, progress)?;
    if sink(id, intent.attempt, signed.bytes())? == Acknowledgment::Observed {
        acknowledge(journal, id, intent)?;
    }
    Ok(())
}

pub(crate) fn acknowledge(
    journal: &mut dyn Journal,
    id: Hash,
    intent: Intent,
) -> Result<(), Error> {
    let (_, mut progress) = current(journal, id, intent)?;
    match progress.delivery {
        Delivery::Intent => Err(Error::Mismatch),
        Delivery::Acknowledged => Ok(()),
        Delivery::Uncertain | Delivery::TimedOut => {
            progress.delivery = Delivery::Acknowledged;
            journal.update(id, progress)
        }
    }
}

/// Apply an explicit timeout observation. This never initiates a delivery.
/// An interrupted reservation can time out even if no packet ever escaped.
pub(crate) fn timeout(journal: &mut dyn Journal, id: Hash, intent: Intent) -> Result<(), Error> {
    let (_, mut progress) = current(journal, id, intent)?;
    match progress.delivery {
        Delivery::Acknowledged => Err(Error::Pending),
        Delivery::TimedOut => Ok(()),
        Delivery::Intent | Delivery::Uncertain => {
            progress.delivery = Delivery::TimedOut;
            journal.update(id, progress)
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{
        collections::{BTreeMap, BTreeSet},
        fs::{self, File},
        io::{Read, Write},
        path::{Path, PathBuf},
    };

    use nacre_codec::{Decode, Encode, Network, Reader};
    use nacre_crypto::{HybridSecretKey, Net, SigningMessage, SigningPurpose};
    use nacre_edit::{Declaration, EditPayload, Kind, Limits, Op, Origin, Recipe, Region, Span};
    use nacre_exam::{CatalogSource, ObjectKey};
    use nacre_ledger::{
        Account, AuthRule, AuthorityContent, AuthorityPolicy, Ledger, LedgerKey, LedgerLeaf, Proof,
        Signer, TrainingAttempt, verify_commitment,
    };
    use nacre_model::Profile;
    use nacre_order::{
        BlockHeader, OrderParameters, TrialHeights as OrderHeights,
        node::{Coordinator, Select},
    };
    use nacre_replay::{TraceFile, fixture_genesis_objects, live_documents, parse_hash};
    use nacre_rules::{GenesisBundle, ParameterTable, PoolCommitments};
    use nacre_rules::{
        admission::{
            AdmissionError, EnrollmentContext, LiveRegistrations, RegistrationCandidate,
            RegistrationLedger, RegistrationParameters, RegistrationStart,
            check_registration_groups, enroll_block,
        },
        capacity::Exponents,
        trials::{TrainingContext, TrialParameters},
    };
    use nacre_store::{Point, Release};

    use super::*;

    pub(crate) const NET: (u32, u32) = (7, 42);
    const A: u64 = 10;
    const ACCOUNT_BALANCE: u128 = 100;

    /// Owner-only test fixture directories and files on both platforms.
    pub(crate) mod private {
        use std::{fs, io, path::Path};

        /// A new owner-only (0700) directory.
        #[cfg(unix)]
        pub(crate) fn dir(path: &Path) -> io::Result<()> {
            use std::os::unix::fs::DirBuilderExt;

            fs::DirBuilder::new().mode(0o700).create(path)
        }

        /// A new owner-only directory: a private child of its parent.
        #[cfg(windows)]
        pub(crate) fn dir(path: &Path) -> io::Result<()> {
            use nacre_host::windows::files::{Directory, Name};

            let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
                return Err(io::ErrorKind::InvalidInput.into());
            };
            Directory::open(parent)?.create_private_child(&Name::native(name)?)?;
            Ok(())
        }

        /// A new owner-only (0600) file for writing. A Windows file inherits
        /// its private parent's owner-only access.
        pub(crate) fn file(path: &Path) -> io::Result<fs::File> {
            let mut options = fs::OpenOptions::new();
            options.create_new(true).write(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            options.open(path)
        }

        /// Make a fixture directory's entries durable. NTFS journals its
        /// metadata, and a Windows directory handle is not flushed.
        pub(crate) fn sync_dir(path: &Path) -> io::Result<()> {
            #[cfg(unix)]
            fs::File::open(path)?.sync_all()?;
            #[cfg(windows)]
            let _ = path;
            Ok(())
        }
    }

    /// A private scratch directory. A Windows one is created owner-only
    /// under the profile (or `NACRE_TEST_ACCOUNT_ROOT`), as the Windows root
    /// fixtures are, so approved roots inside it pass the ancestor checks.
    pub(crate) struct Scratch(pub(crate) PathBuf);

    impl Scratch {
        pub(crate) fn new() -> Self {
            #[cfg(unix)]
            let parent = std::env::temp_dir().canonicalize().unwrap();
            #[cfg(windows)]
            let parent = std::env::var_os("NACRE_TEST_ACCOUNT_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    nacre_host::windows::security::profile_dir().expect("query Windows profile")
                });
            let path = parent.join(format!(
                "nacre-enrollment-{}-{:016x}",
                std::process::id(),
                getrandom::u64().unwrap()
            ));
            private::dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            #[cfg(unix)]
            let path = self.0.clone();
            // The extended form removes paths past MAX_PATH.
            #[cfg(windows)]
            let path = {
                let mut extended = std::ffi::OsString::from(r"\\?\");
                extended.push(&self.0);
                PathBuf::from(extended)
            };
            fs::remove_dir_all(path).unwrap();
        }
    }

    /// Test-only atomic snapshots for one signed record at a time. The
    /// opening file is private fixture material and is never read by delivery.
    pub(crate) struct Disk {
        root: PathBuf,
        fail_ack: bool,
        pub(crate) fail_send: bool,
        prepared: Option<Signed>,
    }

    #[derive(Deserialize, Serialize)]
    struct Record {
        terms: Terms,
        signed: Vec<u8>,
        observations: Vec<Progress>,
    }

    impl Disk {
        pub(crate) fn open(root: &Path) -> Self {
            Self {
                root: root.into(),
                fail_ack: false,
                fail_send: false,
                prepared: None,
            }
        }

        fn path(&self, id: Hash, kind: &str) -> PathBuf {
            self.root.join(format!("{}.{kind}", blake3::Hash::from(id)))
        }

        fn install(&self, id: Hash, kind: &str, write: impl FnOnce(&mut File)) {
            let staged = self.path(id, "next");
            let mut file = private::file(&staged).unwrap();
            write(&mut file);
            file.sync_all().unwrap();
            fs::rename(staged, self.path(id, kind)).unwrap();
            private::sync_dir(&self.root).unwrap();
        }

        fn read(&self, id: Hash) -> Option<Record> {
            match File::open(self.path(id, "delivery")) {
                Ok(file) => Some(serde_json::from_reader(file).unwrap()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => panic!("open delivery fixture: {error}"),
            }
        }

        pub(crate) fn opening_terms(&self, id: Hash) -> Option<(u64, u32, u64)> {
            let mut file = File::open(self.path(id, "opening")).ok()?;
            let mut raw = [0; 20];
            file.read_exact(&mut raw).unwrap();
            Some((
                u64::from_le_bytes(raw[..8].try_into().unwrap()),
                u32::from_le_bytes(raw[8..12].try_into().unwrap()),
                u64::from_le_bytes(raw[12..].try_into().unwrap()),
            ))
        }

        pub(crate) fn progress(&self, id: Hash) -> Result<Option<Progress>, Error> {
            Ok(self.state(id)?.map(|(_, progress)| progress))
        }

        pub(crate) fn persisted_bytes(&self, id: Hash) -> Option<Vec<u8>> {
            self.read(id).map(|row| row.signed)
        }

        fn install_delivery(&self, id: Hash, record: &Record) {
            self.install(id, "delivery", |file| {
                serde_json::to_writer(file, record).unwrap();
            });
        }
    }

    impl Journal for Disk {
        fn state(&self, id: Hash) -> Result<Option<(Terms, Progress)>, Error> {
            Ok(self.read(id).and_then(|row| {
                row.observations
                    .last()
                    .map(|progress| (row.terms, *progress))
            }))
        }

        fn other_turn(&self, author: Hash, except: Hash, next: u64) -> Result<bool, Error> {
            for entry in fs::read_dir(&self.root).map_err(|_| Error::Storage)? {
                let path = entry.map_err(|_| Error::Storage)?.path();
                if path.extension().is_none_or(|ext| ext != "delivery") {
                    continue;
                }
                let row: Record =
                    serde_json::from_reader(File::open(path).map_err(|_| Error::Storage)?)
                        .map_err(|_| Error::Storage)?;
                if row.terms.id != except
                    && row.terms.author() == author
                    && row
                        .observations
                        .last()
                        .is_some_and(|p| p.occupies(row.terms, next))
                {
                    return Ok(true);
                }
            }
            Ok(false)
        }

        fn begin(&mut self, signed: &Signed, progress: Progress) -> Result<(), Error> {
            let id = signed.id();
            if signed.needs_opening() && !self.path(id, "opening").is_file() {
                return Err(Error::Mismatch);
            }
            let mut row = self.read(id).unwrap_or_else(|| Record {
                terms: signed.terms(),
                signed: signed.bytes().to_vec(),
                observations: Vec::new(),
            });
            if row.terms != signed.terms() || row.signed != signed.bytes() {
                return Err(Error::Mismatch);
            }
            if row.observations.iter().any(|past| {
                past.intent.grant == progress.intent.grant
                    && past.intent.attempt == progress.intent.attempt
            }) {
                return Err(Error::Duplicate);
            }
            row.observations.push(progress);
            self.install_delivery(id, &row);
            Ok(())
        }

        fn update(&mut self, id: Hash, progress: Progress) -> Result<(), Error> {
            if (self.fail_ack && progress.delivery == Delivery::Acknowledged)
                || (self.fail_send && progress.delivery == Delivery::Uncertain)
            {
                return Err(Error::Storage);
            }
            let mut row = self.read(id).ok_or(Error::Mismatch)?;
            row.observations.push(progress);
            self.install_delivery(id, &row);
            Ok(())
        }
    }

    struct OpeningCost {
        requests: u32,
        device_millis: u64,
    }

    impl commit::ProtectedJournal<OpeningCost> for Disk {
        fn persist(
            &mut self,
            record: commit::PrivateRecord<'_, OpeningCost>,
        ) -> Result<(), commit::Error> {
            let signed = Signed::prepared(&record).unwrap();
            assert!(!self.path(signed.id(), "opening").exists());
            self.install(signed.id(), "opening", |file| {
                let cost = &record.approved.opening.cost;
                file.write_all(&signed.landing().to_le_bytes()).unwrap();
                file.write_all(&cost.requests.to_le_bytes()).unwrap();
                file.write_all(&cost.device_millis.to_le_bytes()).unwrap();
                record.write_opening(file).unwrap();
            });
            self.prepared = Some(signed);
            Ok(())
        }
    }

    pub(crate) struct Fixture {
        key: HybridSecretKey,
        pub(crate) author: Hash,
        ledger: Ledger,
        pub(crate) prepared: Signed,
        pub(crate) store: Scratch,
    }

    impl Fixture {
        pub(crate) fn new() -> Self {
            Self::with_parameters(parameters(), ACCOUNT_BALANCE)
        }

        pub(crate) fn with_parameters(parameters: RegistrationParameters, balance: u128) -> Self {
            let key = HybridSecretKey::from_seeds(&[32; 32], &[33; 32]).unwrap();
            let initial = AuthRule::Single(Box::new(key.public_key().unwrap()));
            let author = h(HashContext::Account, &initial.encode_to_vec());
            let mut ledger = Ledger::default();
            ledger
                .insert(
                    LedgerKey::Account(author),
                    LedgerLeaf::Account(Box::new(Account {
                        balance,
                        auth: Some(initial.clone()),
                        ..Account::default()
                    })),
                )
                .unwrap();
            let store = Scratch::new();
            let checked = commit::Checked {
                anchor: Release::new(
                    NET.0,
                    NET.1,
                    [1; 32],
                    Point {
                        height: A - 1,
                        model: [2; 32],
                    },
                )
                .unwrap(),
                start: start(A),
                carrying_height: A,
                rules: [3; 32],
                pool: [4; 32],
                parameters,
                edit: &Limits::default(),
                authority: AuthorityPolicy::default(),
                opening_ledger: &ledger,
                carrying_ledger: &ledger,
                group: &[],
            };
            let mut disk = Disk::open(&store.0);
            let mut allowance = commit::Allowance {
                input: 20_000,
                stamps: 1,
                deadline: None,
            };
            let ready = commit::prepare(
                &checked,
                commit::Proposal::new(author),
                &payload().encode(checked.edit).unwrap(),
                commit::OpeningPlan {
                    expiry: checked.start.heights.landing + 1,
                    cost: OpeningCost {
                        requests: 2,
                        device_millis: 100,
                    },
                },
                &mut allowance,
                |_, review| {
                    let burn = review.burn();
                    assert_eq!(burn.if_registered, review.core.fee);
                    assert_eq!((burn.if_skipped, burn.refund_on_omission), (0, 0));
                    true
                },
                |review| Ok(sign(&key, None, review.core_bytes, checked.authority).0),
                &mut disk,
            )
            .unwrap();
            let prepared = disk.prepared.take().unwrap();
            assert_eq!(ready.signed_id, prepared.id());
            Self {
                key,
                author,
                ledger,
                prepared,
                store,
            }
        }

        pub(crate) fn relay_prepared_core(&self) -> Signed {
            self.relay(candidate(&self.prepared).core)
        }

        pub(crate) fn check_burn_outcomes(&self, params: RegistrationParameters, balance: u128) {
            let core = candidate(&self.prepared).core;
            let alternate = self.relay_prepared_core();
            let other = self.relay(CommitmentCore {
                context: start(A + 1).context,
                ..core
            });
            check_branch(
                &self.prepared,
                &alternate,
                &other,
                &mut Disk::open(&self.store.0),
                params,
                balance,
            );
        }

        fn relay(&self, core: CommitmentCore<'_>) -> Signed {
            let context = core.context;
            let attempt = TrainingAttempt {
                net: Net::new(NET.0, NET.1).unwrap(),
                anchor: context.anchor,
                start: context.start,
                trial: context.trial,
            };
            let policy = AuthorityPolicy::default();
            let wire = core.wire();
            let (raw, authority) = sign(&self.key, None, &wire, policy);
            let checked =
                verify_commitment(&self.ledger, attempt, &wire, &authority, None, policy).unwrap();
            Signed::relay(&checked, raw.into(), core, start(context.start).heights).unwrap()
        }
    }

    fn sign(
        key: &HybridSecretKey,
        initial: Option<AuthRule>,
        core: &[u8],
        policy: AuthorityPolicy,
    ) -> (Vec<u8>, AuthorityContent) {
        let msg = SigningMessage::from_core(
            Net::new(NET.0, NET.1).unwrap(),
            SigningPurpose::CommitSign,
            core,
        )
        .unwrap();
        let authority = AuthorityContent {
            signer: Signer::Master,
            initial,
            proof: Proof::new(vec![key.sign(&msg).unwrap()]).unwrap(),
        };
        let mut wire = core.to_vec();
        wire.extend(authority.to_nbe(policy.caps).unwrap());
        false.encode(&mut wire);
        (wire, authority)
    }

    fn payload() -> EditPayload {
        EditPayload {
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
                method: "enrollment-fixture".into(),
                optimizer: "none".into(),
                settings: vec![],
                seed: [0; 32],
                contributor: Origin::Script {
                    builder_id: "enrollment-fixture".into(),
                },
                probes: vec![],
                data: vec![],
            },
        }
    }

    fn start(height: u64) -> RegistrationStart {
        RegistrationStart {
            context: TrainingContext {
                net: NET,
                anchor: [u8::try_from(height - A + 1).unwrap(); 32],
                start: height,
                trial: height - A,
            },
            heights: TrialParameters::default().opening(height).unwrap(),
            frozen: Exponents::default(),
        }
    }

    fn parameters() -> RegistrationParameters {
        RegistrationParameters {
            maturity: 4,
            free_trial: 3,
            commit_base: 7,
            commit_use: 3,
            commit_structure: 11,
            stamp_bits: 0,
            structure_bits: 0,
            free_bits: 0,
            ..RegistrationParameters::default()
        }
    }

    fn candidate(signed: &Signed) -> RegistrationCandidate<'_> {
        let mut reader = Reader::new(signed.bytes());
        let limits = Limits::default();
        let core = CommitmentCore::decode_prefix(&mut reader, |r| {
            Declaration::decode_registration_from(r, &limits).map(|_| ())
        })
        .unwrap();
        RegistrationCandidate {
            signed: signed.bytes(),
            core,
            uses: 1,
            structural: false,
        }
    }

    pub(crate) fn intent(attempt: u8) -> Intent {
        Intent {
            attempt: [attempt; 32],
            grant: [1; 32],
            job: [2; 32],
            parent: [3; 32],
        }
    }

    pub(crate) fn observation(signed: &Signed, next: u64, inclusion: Inclusion) -> Checked {
        Checked {
            head: intent(0).parent,
            signed_id: signed.id(),
            next,
            inclusion,
            author_occupied: false,
        }
    }

    #[derive(Clone)]
    struct Balance(u128);

    impl RegistrationLedger for Balance {
        fn try_burn(
            &mut self,
            _: &RegistrationCandidate<'_>,
            fee: u128,
        ) -> Result<bool, AdmissionError> {
            let Some(left) = self.0.checked_sub(fee) else {
                return Ok(false);
            };
            self.0 = left;
            Ok(true)
        }
    }

    fn registration_bounds(first: &Signed, second: &Signed) {
        let starts = BTreeMap::from([(A, start(A)), (A + 1, start(A + 1))]);
        let mut group = [candidate(first), candidate(second)];
        group.sort_by_key(|row| row.signed);
        let params = parameters();
        let check = |params, body: &[RegistrationCandidate<'_>]| {
            check_registration_groups(params, A + 1, &starts, body)
        };
        let record_bytes = group
            .iter()
            .map(|row| row.signed.len() as u128)
            .max()
            .unwrap();
        for available in [record_bytes - 1, record_bytes, record_bytes + 1] {
            let bounded = RegistrationParameters {
                record_bytes: available,
                ..params
            };
            assert_eq!(
                check(bounded, &group),
                if available < record_bytes {
                    Err(AdmissionError::Bounds)
                } else {
                    Ok(())
                }
            );
        }
        for available in [record_bytes, record_bytes + 1, record_bytes + 2] {
            let bounded = RegistrationParameters {
                group_bytes: available,
                ..params
            };
            assert_eq!(
                check(bounded, &group),
                if available <= record_bytes {
                    Err(AdmissionError::Bounds)
                } else {
                    Ok(())
                }
            );
        }
        for available in [0, 1, 2] {
            let bounded = RegistrationParameters {
                registrations: available,
                ..params
            };
            assert_eq!(
                check(bounded, &group),
                if available == 0 {
                    Err(AdmissionError::Bounds)
                } else {
                    Ok(())
                }
            );
        }
        assert_eq!(
            check(params, &[group[0], group[0]]),
            Err(AdmissionError::Order)
        );
    }

    fn check_branch(
        signed: &Signed,
        alternate: &Signed,
        other: &Signed,
        disk: &mut Disk,
        params: RegistrationParameters,
        balance: u128,
    ) {
        let pending = LiveRegistrations::default();
        let balance = Balance(balance);
        let starts = BTreeMap::from([(A, start(A)), (A + 1, start(A + 1))]);
        let height = A + 1;
        let context = || EnrollmentContext {
            height,
            last_transition: 0,
            starts: &starts,
        };
        let checked = |_: &RegistrationCandidate<'_>, _: &RegistrationStart| Ok(true);
        let enrolled = enroll_block(
            params,
            context(),
            &[candidate(signed)],
            &pending,
            &balance,
            checked,
        )
        .unwrap();
        let [row] = enrolled.registered.as_slice() else {
            panic!("one enrollment")
        };
        assert_eq!(row.id, signed.id());
        assert_eq!(
            (enrolled.burned, enrolled.ledger.0),
            (signed.fee(), balance.0 - signed.fee())
        );
        let mut competing = [candidate(alternate), candidate(other)];
        competing.sort_by_key(|row| row.signed);
        let skipped = enroll_block(
            params,
            context(),
            &competing,
            &enrolled.live,
            &enrolled.ledger,
            checked,
        )
        .unwrap();
        assert!(skipped.registered.is_empty());
        assert_eq!((skipped.burned, skipped.ledger.0), (0, enrolled.ledger.0));
        let mut competing = [candidate(alternate), candidate(signed)];
        competing.sort_by_key(|row| row.signed);
        let pair =
            enroll_block(params, context(), &competing, &pending, &balance, checked).unwrap();
        assert_eq!(pair.registered.len(), 1);
        assert_eq!(
            pair.registered[0].id,
            h(HashContext::Commit, competing[0].signed)
        );
        assert_eq!(pair.registered[0].core_id, signed.terms.core_id);
        assert_eq!(pair.burned, signed.fee());

        let b = signed.landing();
        for next in [b - 1, b, b + 1] {
            let mut live = enrolled.live.clone();
            // Checked history is at next-1. Omission or an early local
            // cancellation does not release the turn or refund the burn.
            let forfeits = live.finish_height(next - 1, false, &BTreeSet::new());
            if next > b {
                assert_eq!(forfeits, [signed.id()]);
            }
            let occupied = live.get(&signed.id()).is_some();
            assert_eq!(occupied, next <= b);
            let inclusion = Inclusion::Registered {
                block: [70; 32],
                height,
                burn: enrolled.burned,
                occupied,
            };
            let state = reconcile(disk, signed.terms(), observation(signed, next, inclusion))
                .unwrap()
                .unwrap();
            assert_eq!(state.inclusion, inclusion);
            assert_eq!(
                state.inclusion.burn(signed.burn_review()),
                Some(signed.fee())
            );
            assert!(state.ever_included && state.exposed);
        }
        let skip = Inclusion::Skipped {
            block: [70; 32],
            height,
        };
        assert_eq!(skip.burn(alternate.burn_review()), Some(skipped.burned));
        assert!(matches!(
            begin(
                disk,
                alternate,
                intent(6),
                observation(alternate, A + 2, skip)
            ),
            Err(Error::Included)
        ));
        assert!(matches!(
            begin(
                disk,
                alternate,
                intent(7),
                observation(alternate, A + 2, Inclusion::Absent)
            ),
            Err(Error::Included)
        ));

        let rollback = enroll_block(params, context(), &[], &pending, &balance, checked).unwrap();
        assert_eq!((rollback.burned, rollback.ledger.0), (0, balance.0));
        assert!(rollback.live.get(&signed.id()).is_none());
        let state = reconcile(
            disk,
            signed.terms(),
            observation(signed, A + 2, Inclusion::Unindexed),
        )
        .unwrap()
        .unwrap();
        assert_eq!(state.inclusion, Inclusion::Unindexed);
        assert!(state.ever_included && state.exposed);
        assert!(matches!(
            begin(
                disk,
                signed,
                intent(9),
                observation(signed, A + 2, Inclusion::Absent)
            ),
            Err(Error::Included)
        ));
    }

    #[derive(Clone, Copy)]
    struct Source<'a>(&'a TraceFile);

    impl CatalogSource for Source<'_> {
        fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
            Ok(self.0.get(key.kind.name(), &key.id).map(|record| {
                assert!(record.wire().len() <= max);
                record.wire().to_vec()
            }))
        }
    }

    fn checked_publication() {
        const TIME: u64 = 1_800_000_000_000;
        let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
        let objects = fixture_genesis_objects(root).unwrap();
        let object = |kind, summary| {
            let id = parse_hash(objects.summary(summary).unwrap().as_str().unwrap()).unwrap();
            objects.get(kind, &id).unwrap().wire()
        };
        let table = ParameterTable::private_tiny();
        let genesis = GenesisBundle::build(
            Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap(),
            TIME,
            Profile::NacreTiny,
            &live_documents(root).unwrap(),
            &table,
            PoolCommitments::from_raw(object("Pool", "pool"), object("Suites", "guards")).unwrap(),
        )
        .unwrap()
        .genesis;
        let archive = Scratch::new();
        let journal = Scratch::new();
        let mut node =
            Coordinator::fixture(&archive.0, &genesis, &table, Source(&objects), vec![]).unwrap();
        let pin = node.read(Select::Head).unwrap();
        let origin = pin.at().block_id;
        let wire = pin.training_wire(1).unwrap();
        let attempt = wire.attempt;
        let dates = OrderHeights::new(
            &OrderParameters::from_table(&table).unwrap(),
            attempt.trial,
            1,
        )
        .unwrap();
        let heights = TrialHeights {
            start: dates.a,
            close: dates.c,
            draw_input: dates.s,
            buried: dates.f - 1,
            first_use: dates.f,
            landing: dates.b,
        };
        let core = TrainingContext {
            net: (attempt.net.network_id(), attempt.net.fork_id()),
            anchor: attempt.anchor,
            start: attempt.start,
            trial: attempt.trial,
        };
        let secret = HybridSecretKey::from_seeds(&[60; 32], &[61; 32]).unwrap();
        let initial = AuthRule::Single(Box::new(secret.public_key().unwrap()));
        let author = h(HashContext::Account, &initial.encode_to_vec());
        let declaration = payload()
            .declaration(0, &wire.edit)
            .unwrap()
            .encode(&wire.edit)
            .unwrap();
        let mut core = CommitmentCore {
            context: core,
            author,
            payer: author,
            rules: genesis.rules,
            pool: genesis.pool,
            hidden: [45; 32],
            bounty: None,
            expected: None,
            declaration: &declaration,
            fee: 0,
            stamp: 0,
        };
        let bits = u32::try_from(
            table.value(6, "StampBits").unwrap() + table.value(6, "FreeBits").unwrap(),
        )
        .unwrap();
        let raw_core = loop {
            let raw = core.wire();
            if nacre_rules::admission::stamp_passes(&raw, bits) {
                break raw;
            }
            core.stamp = core.stamp.checked_add(1).unwrap();
        };
        let msg =
            SigningMessage::from_core(attempt.net, SigningPurpose::CommitSign, &raw_core).unwrap();
        let proof = |initial: AuthRule| AuthorityContent {
            signer: Signer::Master,
            initial: Some(initial),
            proof: Proof::new(vec![secret.sign(&msg).unwrap()]).unwrap(),
        };
        let relay = |authority: AuthorityContent| {
            let checked = verify_commitment(
                pin.ledger().ledger(),
                attempt,
                &raw_core,
                &authority,
                None,
                wire.authority,
            )
            .unwrap();
            let mut raw = raw_core.clone();
            raw.extend(authority.to_nbe(wire.authority.caps).unwrap());
            false.encode(&mut raw);
            Signed::relay(&checked, raw.into(), core, heights).unwrap()
        };
        let signed = relay(proof(initial.clone()));
        let alternate = relay(proof(initial));
        assert_ne!(alternate.id(), signed.id());
        drop(secret);
        let mut disk = Disk::open(&journal.0);
        let intent = Intent {
            parent: origin,
            ..intent(1)
        };
        let checked = Checked::read(&pin, signed.terms(), None, &mut 1).unwrap();
        assert_eq!(checked.inclusion, Inclusion::Absent);
        begin(&mut disk, &signed, intent, checked).unwrap();
        send(&mut disk, &signed, intent, |_, _, _| {
            Ok(Acknowledgment::Unobserved)
        })
        .unwrap();
        let (mut block, _, key, enrolled) = node
            .prepare_registration_block_with_budget(
                pin.snapshot(),
                [77; 32],
                TIME + 600_000,
                [signed.bytes()],
                1,
                signed.bytes().len(),
            )
            .unwrap();
        let id = signed.id();
        assert_eq!(enrolled, [id]);
        drop(signed);
        let mut header = BlockHeader::decode_exact(&block.header).unwrap();
        loop {
            match header.verify_work(&key) {
                Ok(()) => break,
                Err(nacre_codec::Error::InvalidValue("block puzzle")) => header.nonce += 1,
                Err(error) => panic!("fixture work: {error}"),
            }
        }
        block.header = header.encode_to_vec();
        let registered_at = node.stage(block).unwrap();
        node.follow([]).unwrap();

        // The chain enrolled the commitment during the interrupted send.
        drop(disk);
        let mut disk = Disk::open(&journal.0);
        let pin = node.read(Select::Head).unwrap();
        assert_eq!(pin.at().block_id, registered_at);
        let want = Inclusion::Registered {
            block: registered_at,
            height: 1,
            burn: 0,
            occupied: true,
        };
        for available in [0, 1, 2] {
            let mut left = available;
            let progress = recover(&mut disk, id, &pin, &mut left);
            if available == 0 {
                assert!(matches!(
                    progress,
                    Err(Error::History(Failure::RateLimited))
                ));
            } else {
                assert_eq!(left, available - 1);
                let progress = progress.unwrap().unwrap();
                assert_eq!(progress.inclusion, want);
                assert_eq!(progress.delivery, Delivery::Uncertain);
            }
        }
        let checked = Checked::read(&pin, alternate.terms(), None, &mut 1).unwrap();
        assert_eq!(checked.inclusion, Inclusion::Unindexed);
        let fresh = Scratch::new();
        assert!(matches!(
            begin(
                &mut Disk::open(&fresh.0),
                &alternate,
                Intent {
                    parent: registered_at,
                    ..intent
                },
                checked
            ),
            Err(Error::Occupied)
        ));
        let sibling = node.stage_fixture_payment(origin, [78; 32]).unwrap();
        let child = node.stage_fixture_payment(sibling, [78; 32]).unwrap();
        node.follow([]).unwrap();
        let pin = node.read(Select::Head).unwrap();
        assert_eq!(pin.at().block_id, child);
        let progress = recover(&mut disk, id, &pin, &mut 1).unwrap().unwrap();
        assert_eq!(progress.inclusion, Inclusion::Unindexed);
        assert_eq!(progress.delivery, Delivery::Uncertain);
        assert!(progress.ever_included && progress.exposed);
    }

    #[test]
    fn pilot_obligation_enrollment_restart() {
        let fixture = Fixture::new();
        let signed = fixture.prepared.clone();
        let mut disk = Disk::open(&fixture.store.0);
        let opening_path = disk.path(signed.id(), "opening");
        let original_opening = fs::read(&opening_path).unwrap();
        let core = candidate(&signed).core;
        let alternate = fixture.relay_prepared_core();
        assert_ne!(alternate.id(), signed.id());
        assert_eq!(alternate.terms.core_id, signed.terms.core_id);
        let other = fixture.relay(CommitmentCore {
            context: start(A + 1).context,
            ..core
        });
        registration_bounds(&signed, &other);
        let store = fixture.store.0.clone();
        // Drop the signing key. All restart and delivery paths use signed bytes.
        drop(fixture.key);
        let first = intent(1);
        let checked = observation(&signed, A, Inclusion::Absent);
        assert!(disk.progress(signed.id()).unwrap().is_none());
        begin(&mut disk, &signed, first, checked).unwrap();
        // Reopen before reserve, then simulate a crash after a reserved permit
        // is lost. The binary owner case checks the durable filing reservation.
        drop(disk);
        let mut disk = Disk::open(&store);
        begin(&mut disk, &signed, first, checked).unwrap();
        assert_eq!(disk.read(signed.id()).unwrap().signed, signed.bytes());
        drop(disk);
        let mut disk = Disk::open(&store);
        assert_eq!(
            disk.progress(signed.id()).unwrap().unwrap().delivery,
            Delivery::Intent
        );
        assert!(matches!(
            begin(&mut disk, &signed, intent(2), checked),
            Err(Error::Pending)
        ));
        timeout(&mut disk, signed.id(), first).unwrap();
        let second = intent(2);
        begin(&mut disk, &signed, second, checked).unwrap();
        disk.fail_ack = true;
        let mut packets = 0;
        assert!(matches!(
            send(&mut disk, &signed, second, |id, attempt, bytes| {
                // One transport-native repeat uses the same ID and exact bytes.
                for _ in 0..2 {
                    assert_eq!(
                        (id, attempt, bytes),
                        (signed.id(), second.attempt, signed.bytes())
                    );
                    packets += 1;
                }
                Ok(Acknowledgment::Observed)
            }),
            Err(Error::Storage)
        ));
        assert_eq!(packets, 2);
        drop(disk);
        let mut disk = Disk::open(&store);
        let progress = disk.progress(signed.id()).unwrap().unwrap();
        assert_eq!(progress.delivery, Delivery::Uncertain);
        assert!(progress.exposed);
        assert!(!progress.resend_started);
        assert!(matches!(
            send(&mut disk, &signed, second, |_, _, _| panic!("blind resend")),
            Err(Error::Duplicate)
        ));
        timeout(&mut disk, signed.id(), second).unwrap();
        assert!(matches!(
            begin(
                &mut disk,
                &signed,
                intent(3),
                observation(&signed, A + 1, Inclusion::Unindexed)
            ),
            Err(Error::IncompleteHistory)
        ));
        let third = intent(3);
        begin(
            &mut disk,
            &signed,
            third,
            observation(&signed, A + 1, Inclusion::Absent),
        )
        .unwrap();
        send(&mut disk, &signed, third, |_, _, _| {
            Ok(Acknowledgment::Unobserved)
        })
        .unwrap();
        assert_eq!(
            disk.progress(signed.id()).unwrap().unwrap().delivery,
            Delivery::Uncertain
        );
        for _ in 0..2 {
            acknowledge(&mut disk, signed.id(), third).unwrap();
            let progress = disk.progress(signed.id()).unwrap().unwrap();
            assert_eq!(progress.delivery, Delivery::Acknowledged);
            assert_eq!(progress.inclusion, Inclusion::Absent);
            assert!(progress.resend_started);
        }
        assert_eq!(
            disk.read(signed.id())
                .unwrap()
                .observations
                .iter()
                .filter(|row| row.delivery == Delivery::Acknowledged)
                .count(),
            1
        );
        assert!(matches!(
            timeout(&mut disk, signed.id(), third),
            Err(Error::Pending)
        ));

        assert!(!disk.path(alternate.id(), "opening").exists());
        for height in [
            A - 1,
            A,
            A + 1,
            alternate.terms.close - 1,
            alternate.terms.close,
            alternate.terms.close + 1,
        ] {
            let fresh = Scratch::new();
            let mut relay_disk = Disk::open(&fresh.0);
            let prepared = begin(
                &mut relay_disk,
                &alternate,
                intent(4),
                observation(&alternate, height, Inclusion::Absent),
            );
            assert_eq!(prepared.is_ok(), alternate.terms.registers(height));
            if prepared.is_ok() {
                send(&mut relay_disk, &alternate, intent(4), |id, _, bytes| {
                    assert_eq!(id, h(HashContext::Commit, bytes));
                    Ok(Acknowledgment::Observed)
                })
                .unwrap();
                assert!(!relay_disk.path(alternate.id(), "opening").exists());
            }
        }
        check_branch(
            &signed,
            &alternate,
            &other,
            &mut disk,
            parameters(),
            ACCOUNT_BALANCE,
        );
        drop(disk);
        let disk = Disk::open(&store);
        let row = disk.read(signed.id()).unwrap();
        assert!(row.observations.iter().any(|row| matches!(
            row.inclusion,
            Inclusion::Registered {
                burn: 10,
                occupied: true,
                ..
            }
        )));
        assert_eq!(
            row.observations.last().unwrap().delivery,
            Delivery::Acknowledged
        );
        assert_eq!(fs::read(opening_path).unwrap(), original_opening);
        checked_publication();
    }
}
