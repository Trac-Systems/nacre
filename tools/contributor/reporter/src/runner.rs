//! The reporter's commands, shared by every program that hosts them.
//!
//! Each command takes only the protected state directory. `Runner` holds
//! what `check` proves available (settings, the running executable's
//! digest, the installed key and the journal) and runs one cycle on a
//! checked head that its host supplies. The host owns the chain: it opens
//! the reporter's own data root, follows peers and relays what the
//! reporter publishes. Nothing here accepts a trigger, proof, transaction
//! or message to sign.

use std::{
    num::NonZeroU32,
    path::{Path, PathBuf},
};

use nacre_order::node::ReadPin;

use crate::{
    Error, Hash, Result,
    accounting::Accounts,
    cycle::{Cycle, Inputs, cycle},
    filing::{Publish, Reporter},
    journal::Journal,
    scan::PinChain,
    settings::{Settings, executable_digest},
    signer::{Binding, MasterSigner},
    spool::Spool,
    status, store,
};

/// The sealed key handle inside the state directory.
pub const SEALED_KEY: &str = "master.sealed";
/// The protected outbox of published items inside the state directory.
pub const OUTBOX: &str = "outbox";
const SEALED_BYTES: u64 = 16 * 1024;

/// The names of the reporter's commands. Every other name is refused.
pub const COMMANDS: [&str; 5] = ["install-key", "check", "status", "stop", "run"];

/// The signer binding the settings define.
pub fn binding(settings: &Settings) -> Result<Binding> {
    use nacre_ledger::AuthorityPolicy;
    let net = nacre_crypto::Net::new(settings.network, settings.fork)
        .map_err(|_| Error::Invalid("network"))?;
    Ok(Binding {
        net,
        lane: settings.authority.lane,
        expiry: settings.authority.expiry,
        policy: AuthorityPolicy {
            safety: true,
            training_version: nacre_rules::trials::TrainingVersion::Active,
            ..AuthorityPolicy::default()
        },
        max_base_fee: settings.fee_terms.max_base_fee,
        tip: settings.fee_terms.tip,
        commit_units: settings.fee_terms.commit_units,
        open_units: settings.fee_terms.open_units,
    })
}

/// Generate the reporter's Master key inside the OS custody store and keep
/// only its sealed handle. Returns the public account ID for the grant.
pub fn install_key(state: &Path) -> Result<Hash> {
    let settings = Settings::load(state)?;
    let path = state.join(SEALED_KEY);
    if std::fs::symlink_metadata(&path).is_ok() {
        return Err(Error::Refused("a key is already installed"));
    }
    let custody = nacre_host::custody::system()?;
    let (sealed, account) =
        MasterSigner::install(custody, &settings.key_name, binding(&settings)?)?;
    store::replace_durable(state, SEALED_KEY, &sealed)?;
    Ok(account)
}

/// The redacted status rows.
pub fn status(state: &Path) -> Result<Vec<String>> {
    let settings = Settings::load(state)?;
    let journal = Journal::open(state)?;
    let usage = Accounts {
        state,
        settings: &settings,
    }
    .usage()?;
    Ok(
        status::rows(settings.network, settings.fork, &journal, &usage)?
            .into_iter()
            .map(|row| row.to_string())
            .collect(),
    )
}

/// Set the service stop control. A running reporter makes no new
/// reservation, signature or send afterwards.
pub fn stop(state: &Path) -> Result<()> {
    let settings = Settings::load(state)?;
    let path = &settings.stop;
    let dir = path.parent().ok_or(Error::Invalid("stop path"))?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(Error::Invalid("stop path"))?;
    store::replace_durable(dir, name, b"stop\n")
}

/// The operator node's data root, when the policy is its
/// `training/policy.json`.
fn operator_root(policy: &Path) -> Option<PathBuf> {
    let training = policy.parent()?;
    if policy.file_name()? != "policy.json" || training.file_name()? != "training" {
        return None;
    }
    Some(training.parent()?.to_path_buf())
}

fn canonical(path: &Path) -> Result<PathBuf> {
    path.canonicalize().map_err(Error::Storage)
}

/// The reporter's chain root is its own: never the operator node's data
/// root, never inside it and never holding it.
pub fn check_separate_root(settings: &Settings) -> Result<()> {
    let data = canonical(&settings.data_root)?;
    let policy = canonical(&settings.policy)?;
    if let Some(operator) = operator_root(&policy)
        && (data.starts_with(&operator) || operator.starts_with(&data))
    {
        return Err(Error::Unauthorized(
            "the reporter shares the operator node's data root",
        ));
    }
    if policy.starts_with(&data) {
        return Err(Error::Unauthorized(
            "the training policy lies inside the reporter's data root",
        ));
    }
    Ok(())
}

/// Everything one checked cycle needs, opened and checked once.
pub struct Runner {
    state: PathBuf,
    settings: Settings,
    executable: Hash,
    signer: MasterSigner,
    journal: Journal,
}

impl std::fmt::Debug for Runner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Runner")
            .field("account", &crate::hex(&self.signer.account()))
            .finish_non_exhaustive()
    }
}

impl Runner {
    /// The `check` command: the standing authority binds this executable,
    /// the installed key controls the reporter account, and the journal
    /// and usage counters are readable.
    pub fn open(state: &Path) -> Result<Self> {
        let settings = Settings::load(state)?;
        let grant = settings.grant_authority()?;
        let executable = executable_digest()?;
        settings.bind(&grant, &executable, 0)?;
        let sealed = store::read_private(&state.join(SEALED_KEY), SEALED_BYTES)?
            .ok_or(Error::Unauthorized("no installed key"))?;
        let custody = nacre_host::custody::system()?;
        let signer = MasterSigner::open(
            custody,
            &settings.key_name,
            &sealed,
            settings.authority.account,
            binding(&settings)?,
        )?;
        Self::with_signer(state, settings, executable, signer)
    }

    /// As [`Runner::open`] with an already opened signer and digest, for
    /// hosts that hold a disposable key.
    pub fn with_signer(
        state: &Path,
        settings: Settings,
        executable: Hash,
        signer: MasterSigner,
    ) -> Result<Self> {
        if signer.account() != settings.authority.account {
            return Err(Error::Unauthorized(
                "installed key controls another account",
            ));
        }
        let journal = Journal::open(state)?;
        Accounts {
            state,
            settings: &settings,
        }
        .usage()?;
        Ok(Self {
            state: state.to_path_buf(),
            settings,
            executable,
            signer,
            journal,
        })
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    pub fn state(&self) -> &Path {
        &self.state
    }

    /// The protected outbox of this reporter.
    pub fn outbox(&self) -> Result<Spool> {
        Spool::open(&self.state.join(OUTBOX))
    }

    /// Whether the service stop control is set.
    pub fn stopped(&self) -> bool {
        Accounts {
            state: &self.state,
            settings: &self.settings,
        }
        .stopped()
    }

    /// Require that `pin` is on the reporter's own network, fork and
    /// genesis.
    pub fn check_branch<D>(&self, pin: &ReadPin<'_, D>) -> Result<()> {
        let at = pin.at();
        if at.network != self.settings.network
            || at.fork != self.settings.fork
            || pin.genesis().hash() != self.settings.genesis
        {
            return Err(Error::Unauthorized(
                "the checked chain is not the reporter's network",
            ));
        }
        Ok(())
    }

    /// One cycle on a checked head. The grant is read again each time, so
    /// a revoked or changed authority stops new work at once. Without an
    /// authority the cycle still reconciles every signed ID and refreshes
    /// the status rows, then reports the refusal.
    pub fn cycle<D, P: Publish>(&mut self, pin: &ReadPin<'_, D>, publish: &mut P) -> Result<Cycle> {
        self.check_branch(pin)?;
        let settings = &self.settings;
        let state = self.state.as_path();
        let grant = match settings.grant_authority() {
            Ok(grant) => grant,
            Err(refused) => {
                let chain = PinChain(pin);
                Reporter {
                    settings,
                    accounts: Accounts { state, settings },
                    signer: &self.signer,
                    journal: &mut self.journal,
                    chain: &chain,
                    publish,
                }
                .reconcile()?;
                let usage = Accounts { state, settings }.usage()?;
                let rows = status::rows(settings.network, settings.fork, &self.journal, &usage)?;
                status::write(state, &rows)?;
                return Err(refused);
            }
        };
        let scan = settings.scan;
        cycle(
            pin,
            Inputs {
                state,
                settings,
                grant: &grant,
                executable: &self.executable,
                signer: &self.signer,
                journal: &mut self.journal,
                publish,
                from: scan.from,
                rounds: NonZeroU32::new(scan.rounds).ok_or(Error::Invalid("scan rounds"))?,
                steps: usize::try_from(scan.steps).map_err(|_| Error::Invalid("scan steps"))?,
            },
        )
    }
}
