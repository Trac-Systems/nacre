//! Standing authority and the sender's protected settings.
//!
//! The operator's dedicated training grant carries the closed `reporter`
//! object. The sender's own protected settings repeat the same authority
//! and bind it to the funded account, its installed key, the data root,
//! genesis, network, fork, resource limits and explicit permission to
//! publish synthetic evidence. Neither file contains a key. Every field
//! must match before any reservation, signature or send.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{Error, Hash, Result, store};

/// The settings file inside the protected state directory.
pub const SETTINGS_FILE: &str = "reporter.json";
const SETTINGS_BYTES: u64 = 64 * 1024;
const POLICY_BYTES: u64 = 1024 * 1024;

/// The closed `reporter` object of the dedicated grant. Hashes use the
/// grant's format, an array of 32 byte values.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    /// The reporting allowance ID. A new ID needs the operator's approval.
    pub id: Hash,
    /// The dedicated reporter account, distinct from the node wallet.
    pub account: Hash,
    /// SHA-256 of the approved reporter executable.
    pub executable: Hash,
    pub lane: u16,
    /// The last height at which new or pending work may be signed.
    pub expiry: u64,
    /// Lifetime transaction requests, two per pair.
    pub requests: u32,
    /// Lifetime maximum fees in base units.
    pub fees: u128,
    /// Lifetime gross `ReporterPrincipal` in base units.
    pub principal_limit: u128,
}

/// Limits on the checking work the scanner may consume.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Resources {
    /// Block lookups per scan step.
    pub lookups: u64,
    /// Lifetime cold checking work.
    pub work: u128,
}

/// Fee terms for each of the two transactions.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FeeTerms {
    pub max_base_fee: u128,
    pub tip: u128,
    pub commit_units: u64,
    pub open_units: u64,
}

/// Where the first scan starts and how much one cycle does. Only the
/// first cursor reads `from` and `rounds`; the journal keeps the cursor
/// afterwards, so a restart resumes from the last saved position.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Scan {
    /// The last fully scanned height at setup.
    pub from: u64,
    /// Scenario rounds per landing.
    pub rounds: u32,
    /// Scanner steps per checked head.
    pub steps: u32,
}

impl Default for Scan {
    fn default() -> Self {
        Self {
            from: 0,
            rounds: 1,
            steps: 4,
        }
    }
}

/// The sender's protected settings.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub version: u16,
    pub authority: Authority,
    pub network: u32,
    pub fork: u32,
    pub genesis: Hash,
    /// The reporter's own checked chain root.
    pub data_root: PathBuf,
    /// The operator's training policy that carries the grant.
    pub policy: PathBuf,
    /// The node wallet account. The reporter account must differ.
    pub node_account: Hash,
    /// The custody name of the installed Master key.
    pub key_name: Hash,
    /// The durable lock shared with the training service budget.
    pub budget_lock: PathBuf,
    /// The common allowance file updated only under `budget_lock`.
    pub common_allowance: PathBuf,
    /// The service stop control. Its presence stops new reservations,
    /// signatures and sends.
    pub stop: PathBuf,
    /// Explicit standing permission to publish synthetic evidence.
    pub publish_synthetic_evidence: bool,
    pub resources: Resources,
    pub fee_terms: FeeTerms,
    /// Scan pacing. Absent means the defaults.
    #[serde(default)]
    pub scan: Scan,
}

impl Settings {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let settings: Self =
            serde_json::from_slice(bytes).map_err(|_| Error::Invalid("reporter settings"))?;
        if settings.version != 1 {
            return Err(Error::Invalid("reporter settings version"));
        }
        if settings.network == 0 {
            return Err(Error::Invalid("reporter network"));
        }
        if settings.authority.account == settings.node_account {
            return Err(Error::Unauthorized("reporter account is the node wallet"));
        }
        if !settings.publish_synthetic_evidence {
            return Err(Error::Unauthorized("synthetic evidence publication"));
        }
        if usize::from(settings.authority.lane) >= nacre_ledger::Account::default().lanes.len() {
            return Err(Error::Invalid("reporter lane"));
        }
        if settings.authority.requests < 2 {
            return Err(Error::Limit("reporter requests"));
        }
        if settings.scan.rounds == 0 || settings.scan.steps == 0 {
            return Err(Error::Invalid("reporter scan pacing"));
        }
        Ok(settings)
    }

    /// Load the protected settings from an owner-only state directory.
    pub fn load(state: &Path) -> Result<Self> {
        store::private_dir(state)?;
        let bytes = store::read_private(&state.join(SETTINGS_FILE), SETTINGS_BYTES)?
            .ok_or(Error::Invalid("reporter settings missing"))?;
        Self::parse(&bytes)
    }

    /// Find the grant's `reporter` object with this allowance ID and require
    /// the exact same authority. Only that object is parsed, and closed.
    pub fn grant_authority(&self) -> Result<Authority> {
        let bytes = store::read_private(&self.policy, POLICY_BYTES)?
            .ok_or(Error::Unauthorized("training policy missing"))?;
        authority_in_policy(&bytes, self.authority.id)
    }

    /// Check the standing authority for new or pending work at `height`.
    pub fn bind(&self, grant: &Authority, executable: &Hash, height: u64) -> Result<()> {
        if *grant != self.authority {
            return Err(Error::Unauthorized("grant and sender authority differ"));
        }
        if *executable != self.authority.executable {
            return Err(Error::Unauthorized("executable digest"));
        }
        if height > self.authority.expiry {
            return Err(Error::Unauthorized("authority expired"));
        }
        Ok(())
    }
}

/// The `reporter` object of the one grant naming `id`.
pub fn authority_in_policy(policy: &[u8], id: Hash) -> Result<Authority> {
    let value: serde_json::Value =
        serde_json::from_slice(policy).map_err(|_| Error::Invalid("training policy"))?;
    let grants = value
        .get("grants")
        .and_then(serde_json::Value::as_array)
        .ok_or(Error::Invalid("training policy grants"))?;
    let mut found = None;
    for grant in grants {
        let Some(object) = grant.get("reporter").filter(|value| !value.is_null()) else {
            continue;
        };
        let authority: Authority = serde_json::from_value(object.clone())
            .map_err(|_| Error::Invalid("grant reporter object"))?;
        if authority.id == id {
            if found.is_some() {
                return Err(Error::Unauthorized("reused reporter ID"));
            }
            found = Some(authority);
        }
    }
    found.ok_or(Error::Unauthorized("no matching reporter authority"))
}

/// SHA-256 of the running executable.
pub fn executable_digest() -> Result<Hash> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let path = std::env::current_exe()?;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 16];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher.finalize().into())
}
