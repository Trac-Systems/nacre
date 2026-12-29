//! Human CLI for the H rows wallet/mining-grant (42) and wallet/mining-close
//! (43). RPC and MCP keep returning human-action-required for both.
//!
//! The command runs while no miner runs on this host; a running node keeps
//! following and serving. It reads the checked head (13 §3), reviews the
//! exact action on the private terminal once, signs with the wallet Master,
//! keeps the signed bytes in the mining host directory and queues them for
//! the node's producer. A confirmed setup binds its Tx ID as the host's
//! configured grant and records the key so it is never enrolled again. The
//! command reports the Tx ID only once the running node's chain includes it.
//! The host signer is not opened here.

use std::{collections::BTreeMap, io, path::Path, process::ExitCode};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Decode, Hash};
use nacre_crypto::Net;
use serde::{Deserialize, Serialize};

use super::{
    Failure, Value, WALLET_FILE, human_terminal, wallet_allowance, wallet_custody, wallet_failure,
    with_wallet_archive,
};
use crate::local::{
    host_state::publish::Publisher, launcher::RootKind, manifest::schema::Code, private,
    roots::Root,
};
use crate::mining::grant::{GrantRefusal, KEY_BYTES, Kind, Review, Terms, fingerprint};

pub(super) const SETUP: &str = "wallet/mining-grant";
pub(super) const CLOSE: &str = "wallet/mining-close";

use crate::mining::signer::IDENTITY;
const ENROLLED: &str = "enrolled-v1.json";
const MAX_ENROLLED: usize = 256;

/// Keys this host enrolled, by fingerprint, in setup order.
#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Enrolled {
    keys: Vec<String>,
}

/// One decoded 42 or 43 action.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum Action {
    Setup { key: Vec<u8>, limit: u128 },
    Close { grant: Hash },
}

impl From<GrantRefusal> for Failure {
    fn from(refusal: GrantRefusal) -> Self {
        Failure::Interface(match refusal {
            GrantRefusal::NotFresh | GrantRefusal::KeyReuse | GrantRefusal::Invalid => {
                Code::InvalidArgument
            }
            GrantRefusal::Refill => Code::LimitExceeded,
            GrantRefusal::NoGrant => Code::NotFound,
            GrantRefusal::Pending => Code::Busy,
            GrantRefusal::Funds => Code::InsufficientFunds,
            GrantRefusal::Stale => Code::StaleReference,
        })
    }
}

/// Decode the row's Wire<Action> for its own tag only.
pub(super) fn action(operation: &str, fields: &BTreeMap<String, Value>) -> Result<Action, Failure> {
    let invalid = || Failure::from(GrantRefusal::Invalid);
    let wire = fields
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(invalid)?;
    let bytes = URL_SAFE_NO_PAD.decode(wire).map_err(|_| invalid())?;
    let (&tag, rest) = bytes.split_first().ok_or_else(invalid)?;
    match (operation, tag) {
        (SETUP, 42) if rest.len() == KEY_BYTES + 16 => {
            let (key, limit) = rest.split_at(KEY_BYTES);
            Ok(Action::Setup {
                key: key.to_vec(),
                limit: u128::decode_exact(limit).map_err(|_| invalid())?,
            })
        }
        (CLOSE, 43) => Ok(Action::Close {
            grant: Hash::decode_exact(rest).map_err(|_| invalid())?,
        }),
        _ => Err(invalid()),
    }
}

struct Submit {
    at: nacre_order::node::At,
    sender: Hash,
    lane: u16,
    nonce: u64,
    max_base_fee: u128,
    tip: u128,
    unit_limit: u64,
    valid_until: u64,
}

fn submit(fields: &BTreeMap<String, Value>) -> Result<Submit, Failure> {
    fn text(value: Option<&Value>) -> Result<&str, Failure> {
        value
            .and_then(Value::as_str)
            .ok_or(Failure::Interface(Code::InvalidArgument))
    }
    let invalid = || Failure::from(GrantRefusal::Invalid);
    let submit = fields.get("submit").ok_or_else(invalid)?;
    let number = |field: &str| -> Result<u128, Failure> {
        text(submit.get(field))?.parse().map_err(|_| invalid())
    };
    let hash = |value: Option<&Value>| -> Result<Hash, Failure> {
        blake3::Hash::from_hex(text(value)?)
            .map(|hash| *hash.as_bytes())
            .map_err(|_| invalid())
    };
    // Grants carry no sponsor, payer proof or memo.
    let empty_memo = submit
        .get("memo")
        .and_then(Value::as_str)
        .is_some_and(str::is_empty);
    if !matches!(submit.get("sponsor"), Some(Value::Null))
        || !matches!(submit.get("payer_proof"), Some(Value::Null))
        || !empty_memo
    {
        return Err(invalid());
    }
    let at = submit.get("at").ok_or_else(invalid)?;
    let small = |value: Option<&Value>| match value {
        Some(Value::Integer(value)) => u32::try_from(*value).map_err(|_| invalid()),
        _ => Err(invalid()),
    };
    let narrow = |value: u128| u64::try_from(value).map_err(|_| invalid());
    Ok(Submit {
        at: nacre_order::node::At {
            network: small(at.get("network"))?,
            fork: small(at.get("fork"))?,
            height: text(at.get("height"))?.parse().map_err(|_| invalid())?,
            block_id: hash(at.get("block_id"))?,
        },
        sender: hash(submit.get("sender"))?,
        lane: match submit.get("lane") {
            Some(Value::Integer(lane)) => u16::try_from(*lane).map_err(|_| invalid())?,
            _ => return Err(invalid()),
        },
        nonce: narrow(number("nonce")?)?,
        max_base_fee: number("max_base_fee")?,
        tip: number("tip")?,
        unit_limit: narrow(number("unit_limit")?)?,
        valid_until: narrow(number("valid_until")?)?,
    })
}

fn host_key(dir: &Root) -> Result<[u8; KEY_BYTES], Failure> {
    let file = private::open(dir, IDENTITY).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            // Run `mining key-create` on this host first.
            Failure::from(GrantRefusal::NotFresh)
        } else {
            Failure::startup_io(error, Failure::DataRootDenied)
        }
    })?;
    let identity =
        crate::mining::signer::LockedIdentity::read_locked(file).map_err(Failure::input_io)?;
    Ok(*identity.public_key())
}

fn enrolled(dir: &Root) -> Result<Enrolled, Failure> {
    match private::open(dir, ENROLLED) {
        Ok(file) => {
            let enrolled: Enrolled = serde_json::from_reader(io::Read::take(file, 64 * 1024))
                .map_err(|_| Failure::Interface(Code::Unverified))?;
            if enrolled.keys.len() > MAX_ENROLLED {
                return Err(Code::Unverified.into());
            }
            Ok(enrolled)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Enrolled::default()),
        Err(error) => Err(Failure::startup_io(error, Failure::DataRootDenied)),
    }
}

fn hex(bytes: &[u8]) -> String {
    blake3::Hash::from_slice(bytes)
        .map(|hash| hash.to_hex().to_string())
        .unwrap_or_default()
}

/// Review, confirm once, sign and record one grant action.
pub(super) fn command(
    data: Option<&Path>,
    operation: &str,
    fields: &BTreeMap<String, Value>,
    json: bool,
) -> Result<ExitCode, Failure> {
    use nacre_ledger::{AuthRule, SettlementParameters};
    use nacre_order::node::Select;

    use crate::{failure, local::daemon::startup_failure, wallet};

    let action = action(operation, fields)?;
    let request = submit(fields)?;
    let mut terminal = human_terminal()?;
    let launcher = crate::local::launcher::approved(data)?;
    let root = launcher.root(RootKind::Data)?;
    let denied = |error| Failure::startup_io(error, Failure::DataRootDenied);
    let host = root.mining_host(true).map_err(denied)?;
    // The publisher's exclusive lock refuses while a miner runs here.
    let mut publisher = Publisher::open(root).map_err(|error| {
        if error.kind() == io::ErrorKind::WouldBlock {
            Code::Busy.into()
        } else {
            denied(error)
        }
    })?;
    let mut record = enrolled(&host)?;
    let known: Vec<Hash> = record
        .keys
        .iter()
        .filter_map(|key| blake3::Hash::from_hex(key).ok().map(|key| *key.as_bytes()))
        .collect();
    let (id, wire, kind) = with_wallet_archive(&launcher, |node, same_archive| {
        let pin = node.read(Select::Head).map_err(startup_failure)?;
        let at = pin.at();
        if at != request.at {
            return Err(Code::StaleReference.into());
        }
        let net = Net::new(at.network, at.fork).map_err(|_| Code::Unverified)?;
        let settlement = SettlementParameters::from_checked_table(
            &nacre_codec::Encode::encode_to_vec(pin.parameters()),
        )
        .map_err(|_| Code::Unverified)?;
        let terms = Terms {
            net,
            height: at.height.checked_add(1).ok_or(Code::Unverified)?,
            owner: request.sender,
            lane: request.lane,
            nonce: request.nonce,
            max_base_fee: request.max_base_fee,
            tip: request.tip,
            unit_limit: request.unit_limit,
            valid_until: request.valid_until,
        };
        let ledger = pin.ledger().ledger();
        let review = match &action {
            Action::Setup { key, limit } => Review::setup(
                ledger,
                &settlement,
                terms,
                &host_key(&host)?,
                key,
                *limit,
                &known,
            )?,
            Action::Close { grant } => Review::close(ledger, &settlement, terms, *grant)?,
        };
        let kind = review.kind();
        let custody = wallet_custody(root, false)?;
        let locked =
            wallet::LockedWallet::open_at(&custody, WALLET_FILE).map_err(wallet_failure)?;
        let mut available = wallet_allowance(&mut terminal)?;
        let account = wallet::Account {
            net,
            id: request.sender,
        };
        let signed = locked
            .with_grant_primary(
                account,
                super::signing_net(root)?,
                &mut available,
                &mut terminal,
                |primary, terminal| {
                    let master =
                        AuthRule::Single(Box::new(primary.public_key().map_err(wallet_failure)?));
                    let owner = nacre_codec::h(
                        nacre_codec::HashContext::Account,
                        &nacre_codec::Encode::encode_to_vec(&master),
                    );
                    if owner != request.sender {
                        return Err(Code::WrongBranch.into());
                    }
                    same_archive()?;
                    let confirmed = review.confirm(|text| {
                        terminal.approve(text).map_err(wallet_failure)?;
                        terminal.check_foreground().map_err(wallet_failure)
                    })?;
                    same_archive()?;
                    let id = confirmed.id();
                    let witness = primary
                        .sign_tx(&confirmed.message()?)
                        .map_err(wallet_failure)?;
                    Ok::<_, Failure>((id, confirmed.finish(witness)?))
                },
            )
            .map_err(wallet_failure)??;
        Ok((signed.0, signed.1, kind))
    })?;
    terminal.check_foreground().map_err(wallet_failure)?;
    // Keep the exact signed bytes beside the host and queue them for the
    // producer, as the reviewed human submission path does.
    private::replace(&host, &format!("grant-tx-{}.nbe", hex(&id)), &wire).map_err(denied)?;
    crate::local::human_tx::enqueue(root, id, &wire, || {
        terminal.check_foreground().map_err(wallet_failure)
    })?;
    if let (Action::Setup { key, .. }, Kind::Setup { .. }) = (&action, kind) {
        record.keys.push(hex(&fingerprint(key)));
        let bytes = serde_json::to_vec(&record).map_err(|_| Code::Internal)?;
        private::replace(&host, ENROLLED, &bytes).map_err(denied)?;
        // Bind the confirmed Tx ID. A grant is never selected by payout alone.
        publisher
            .configure(request.sender, Some(id))
            .map_err(denied)?;
    }
    #[cfg(unix)]
    host.launcher_dir().sync_all().map_err(denied)?;
    #[cfg(windows)]
    private::sync(&host).map_err(denied)?;
    // A miner the page starts now may include it: release the host.
    drop(publisher);
    let _ = crate::wallet::PrivateTerminal::warn(
        &mut terminal,
        &format!(
            "Queued transaction {}. Waiting until this node's chain includes it.",
            hex(&id)
        ),
    );
    confirm(&super::endpoint(&launcher), id, request.valid_until, || {
        std::thread::sleep(INCLUSION_POLL)
    })?;
    let id = hex(&id);
    if json {
        Ok(failure::success_json(failure::JsonString(&id)))
    } else {
        Ok(failure::success(&format!("{id}\n"), false))
    }
}

/// How often the command asks the running node about inclusion.
const INCLUSION_POLL: std::time::Duration = std::time::Duration::from_secs(2);

/// Wait until the running node's chain includes `id`. The only bound is the
/// Tx's own `valid_until`: once the head reaches it the Tx can no longer
/// land. Without a running node the queued Tx stays unconfirmed.
fn confirm(
    node: &dyn super::RunningNode,
    id: Hash,
    valid_until: u64,
    mut wait: impl FnMut(),
) -> Result<(), Failure> {
    loop {
        let Some(head) = node.head()? else {
            return Err(Code::FilingUnconfirmed.into());
        };
        if node.includes(id)? {
            return Ok(());
        }
        if head.height >= valid_until {
            return Err(Code::Expired.into());
        }
        wait();
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use nacre_order::node::At;

    use super::*;

    /// A node whose head rises by one per poll and that includes the Tx
    /// from `included` on.
    struct Chain {
        height: Cell<u64>,
        included: Option<u64>,
        running: bool,
    }

    impl super::super::RunningNode for Chain {
        fn head(&self) -> Result<Option<At>, Failure> {
            Ok(self.running.then(|| At {
                network: 1,
                fork: 0,
                height: self.height.get(),
                block_id: [0; 32],
            }))
        }

        fn serves(&self, _: At) -> Result<bool, Failure> {
            Ok(true)
        }

        fn includes(&self, _: Hash) -> Result<bool, Failure> {
            Ok(self
                .included
                .is_some_and(|height| self.height.get() >= height))
        }
    }

    /// The command reports success only after inclusion, refuses once the
    /// Tx's own `valid_until` passed, and stays unconfirmed without a node.
    #[test]
    fn grant_success_waits_for_inclusion() {
        let chain = |included, running| Chain {
            height: Cell::new(10),
            included,
            running,
        };
        let code = |result: Result<(), Failure>| result.err().map(|error| error.details().1);
        let landing = chain(Some(13), true);
        let mut polls = 0;
        let waited = confirm(&landing, [1; 32], 20, || {
            polls += 1;
            landing.height.set(landing.height.get() + 1);
        });
        assert!(waited.is_ok());
        assert_eq!(polls, 3, "no success before the including block");
        let never = chain(None, true);
        let expired = confirm(&never, [1; 32], 12, || {
            never.height.set(never.height.get() + 1);
        });
        assert_eq!(code(expired), Some(Code::Expired));
        assert_eq!(
            code(confirm(&chain(Some(0), false), [1; 32], 20, || {})),
            Some(Code::FilingUnconfirmed)
        );
    }

    fn fields(action: &[u8]) -> BTreeMap<String, Value> {
        BTreeMap::from([(
            "action".to_owned(),
            Value::String(URL_SAFE_NO_PAD.encode(action)),
        )])
    }

    #[test]
    fn grant_rows_decode_only_their_own_tag() {
        let mut setup = vec![42];
        setup.extend([0; KEY_BYTES]);
        setup.extend(7u128.to_le_bytes());
        assert_eq!(
            action(SETUP, &fields(&setup)).unwrap(),
            Action::Setup {
                key: vec![0; KEY_BYTES],
                limit: 7
            }
        );
        for len in [setup.len() - 1, setup.len() + 1] {
            let mut probe = setup.clone();
            probe.resize(len, 0);
            assert!(action(SETUP, &fields(&probe)).is_err());
        }
        assert!(action(CLOSE, &fields(&setup)).is_err());
        let mut close = vec![43];
        close.extend([9; 32]);
        assert_eq!(
            action(CLOSE, &fields(&close)).unwrap(),
            Action::Close { grant: [9; 32] }
        );
        assert!(action(SETUP, &fields(&close)).is_err());
        assert!(action(CLOSE, &fields(&close[..32])).is_err());
    }
}
