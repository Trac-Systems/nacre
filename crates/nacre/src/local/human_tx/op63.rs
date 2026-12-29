//! Human posting of a staged proposal on a stopped foreground node.

use std::{collections::BTreeMap, path::Path, process::ExitCode};

use nacre_codec::Hash;
use nacre_order::node::Select;

use super::hex;
use crate::{
    failure::Failure,
    local::{
        branch,
        cli::{
            WALLET_FILE, human_terminal, wallet_allowance, wallet_custody, wallet_failure,
            with_wallet_archive,
        },
        codec::Value,
        daemon::startup_failure,
        launcher::{self, RootKind},
        manifest::schema::Code,
        upgrades::{self, Governance},
    },
};

/// Reviewed Master submission terms for one tag 50 action. Only the fields
/// a human proposer supplies are accepted. Sponsors, payer proofs and memos
/// have no human posting path here.
struct Submission {
    at: nacre_order::node::At,
    sender: Hash,
    lane: u16,
    nonce: u64,
    max_base_fee: u128,
    tip: u128,
    unit_limit: u64,
    valid_until: u64,
}

fn number<T: std::str::FromStr>(submit: &Value, name: &str) -> Result<T, Failure> {
    submit
        .get(name)
        .and_then(Value::as_str)
        .and_then(|text| text.parse().ok())
        .ok_or_else(|| Code::InvalidArgument.into())
}

impl Submission {
    fn parse(submit: &Value) -> Result<Self, Failure> {
        let empty_memo = matches!(submit.get("memo").and_then(Value::as_str), None | Some(""));
        if !matches!(submit.get("sponsor"), None | Some(Value::Null))
            || !matches!(submit.get("payer_proof"), None | Some(Value::Null))
            || !empty_memo
        {
            return Err(Code::Unsupported.into());
        }
        let lane = match submit.get("lane") {
            Some(Value::Integer(lane)) => {
                u16::try_from(*lane).map_err(|_| Code::InvalidArgument)?
            }
            _ => return Err(Code::InvalidArgument.into()),
        };
        let sender = submit
            .get("sender")
            .and_then(Value::as_str)
            .and_then(|text| blake3::Hash::from_hex(text).ok())
            .ok_or(Code::InvalidArgument)?;
        Ok(Self {
            at: branch::at(submit.get("at").ok_or(Code::InvalidArgument)?)?,
            sender: *sender.as_bytes(),
            lane,
            nonce: number(submit, "nonce")?,
            max_base_fee: number(submit, "max_base_fee")?,
            tip: number(submit, "tip")?,
            unit_limit: number(submit, "unit_limit")?,
            valid_until: number(submit, "valid_until")?,
        })
    }

    /// The canonical 08 Tx core with one action and no sponsor or memo.
    fn core(
        &self,
        net: nacre_crypto::Net,
        policy: nacre_ledger::AuthorityPolicy,
        action: &[u8],
    ) -> Result<Vec<u8>, Failure> {
        use nacre_codec::{Encode, VarU64};

        let mut core = policy.transaction_version().encode_to_vec();
        net.network_id().encode(&mut core);
        net.fork_id().encode(&mut core);
        nacre_ledger::TxSender {
            participant: nacre_ledger::TxParticipant {
                account: self.sender,
                lane: self.lane,
                nonce: self.nonce,
                initial: None,
            },
            signer: nacre_ledger::Signer::Master,
        }
        .encode_with_caps(policy.caps, &mut core)
        .map_err(|_| Code::InvalidArgument)?;
        self.max_base_fee.encode(&mut core);
        self.tip.encode(&mut core);
        self.unit_limit.encode(&mut core);
        self.valid_until.encode(&mut core);
        core.push(0);
        VarU64(1).encode(&mut core);
        core.extend_from_slice(action);
        core.push(0);
        Ok(core)
    }
}

/// Decode `Wire<Action>` as exactly one tag 50 Proposal.
fn proposal_action(
    fields: &BTreeMap<String, Value>,
) -> Result<(Vec<u8>, nacre_rules::Proposal), Failure> {
    use base64::Engine as _;
    use nacre_codec::Decode;

    let text = fields
        .get("action")
        .and_then(Value::as_str)
        .ok_or(Code::InvalidArgument)?;
    let action = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| Code::InvalidArgument)?;
    let (&tag, body) = action.split_first().ok_or(Code::InvalidArgument)?;
    if tag != 50 {
        return Err(Code::InvalidArgument.into());
    }
    let proposal = nacre_rules::Proposal::decode_exact(body).map_err(|_| Code::InvalidArgument)?;
    Ok((action, proposal))
}

/// `upgrade propose --submit <Submit> --action <Wire<Action>>`: check the
/// staged closure, first appearance and principal on the checked head,
/// review the exact terms on the private terminal, sign under Master and
/// queue the complete SignedTx for the local producer.
pub(in crate::local) fn propose(
    data: Option<&Path>,
    fields: &BTreeMap<String, Value>,
    json: bool,
) -> Result<ExitCode, Failure> {
    use nacre_codec::{Encode, HashContext, h};

    let submit = Submission::parse(fields.get("submit").ok_or(Code::InvalidArgument)?)?;
    let (action, proposal) = proposal_action(fields)?;
    let mut terminal = human_terminal()?;
    let launcher = launcher::approved(data)?;
    let root = launcher.root(RootKind::Data)?;
    let governance = Governance::open(root)?;
    let id = with_wallet_archive(&launcher, |node, same_archive| {
        let pin = node.read(Select::Head).map_err(startup_failure)?;
        let head = pin.at();
        if head != submit.at {
            return Err(Code::StaleReference.into());
        }
        let staged = node
            .check_proposal_staging(&proposal, submit.sender)
            .map_err(|error| Failure::Interface(upgrades::stage_code(&error)))?;
        let net = nacre_crypto::Net::new(head.network, head.fork).map_err(|_| Code::Unverified)?;
        let policy = nacre_ledger::AuthorityPolicy::from_table(pin.parameters())
            .map_err(|_| Code::Unverified)?;
        let version = policy.transaction_version();
        let core = submit.core(net, policy, &action)?;
        nacre_ledger::decode_tx(&core, policy).map_err(|_| Code::InvalidArgument)?;
        let id = h(HashContext::Tx, &core);
        let message = nacre_crypto::SigningMessage::from_core_version(
            net,
            nacre_crypto::SigningPurpose::Tx,
            version,
            &core,
        )
        .map_err(|_| Code::Unverified)?;
        let fee = submit
            .max_base_fee
            .checked_mul(submit.unit_limit.into())
            .and_then(|fee| fee.checked_add(submit.tip))
            .ok_or(Code::LimitExceeded)?;
        let review = format!(
            "Post {kind:?} upgrade proposal {proposal_id} on bit {bit}.\n\
             Title: {title}\nSuccessor rules {successor}, artifact {artifact}.\n\
             Votes from {start} until timeout {timeout}, activation one window after lock.\n\
             Staged closure: {objects} objects, {bytes} bytes. This software {support} every selected parameter.\n\
             Principal {principal} plus storage deposit and fees up to {fee} from {sender}.\n\
             Transaction {tx} at height {height}.",
            kind = proposal.kind,
            proposal_id = hex(staged.id),
            bit = proposal.bit,
            title = proposal.title.as_str(),
            successor = hex(proposal.successor),
            artifact = proposal.artifact.map_or_else(|| "none".to_owned(), hex),
            start = proposal.start,
            timeout = proposal.timeout,
            objects = staged.objects,
            bytes = staged.bytes,
            support = if staged.supported {
                "supports"
            } else {
                "does not support"
            },
            principal = nacre_rules::PROPOSAL_PRINCIPAL,
            sender = hex(submit.sender),
            tx = hex(id),
            height = head.height,
        );
        let custody = wallet_custody(root, false)?;
        let locked =
            crate::wallet::LockedWallet::open_at(&custody, WALLET_FILE).map_err(wallet_failure)?;
        let mut available = wallet_allowance(&mut terminal)?;
        let account = crate::wallet::Account {
            net,
            id: submit.sender,
        };
        let witness = locked
            .with_transaction_primary(
                account,
                crate::local::cli::signing_net(root)?,
                &mut available,
                &mut terminal,
                |primary, terminal| {
                    same_archive()?;
                    terminal.approve(&review).map_err(wallet_failure)?;
                    terminal.check_foreground().map_err(wallet_failure)?;
                    same_archive()?;
                    primary.sign(&message).map_err(wallet_failure)
                },
            )
            .map_err(wallet_failure)??;
        let proof = nacre_ledger::Proof::new(vec![witness]).map_err(|_| Code::Unverified)?;
        let mut wire = version.encode_to_vec();
        wire.extend_from_slice(&core);
        proof.encode(&mut wire);
        wire.push(0);
        terminal.check_foreground().map_err(wallet_failure)?;
        same_archive()?;
        // Queue while the node's writer lock is still held.
        governance.queue(id, &wire)?;
        Ok(id)
    })?;
    if json {
        let data = format!(r#"{{"id":"{}"}}"#, hex(id));
        Ok(crate::failure::success_json(data.as_str()))
    } else {
        Ok(crate::failure::success(&format!("{}\n", hex(id)), false))
    }
}
