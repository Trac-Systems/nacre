//! Private approval, signing and submission of a paid score filing.

use nacre_codec::BoundedBytes;
use nacre_ledger::TxSender;
use nacre_order::node::FilingReview;

use super::*;
use crate::local::{branch, filing};

/// The two tag-55 forms. The leading version selects only the
/// framing. The checked rules of the filing height select the form.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Form {
    /// Policy 0: the public ItemDispute 2.
    Legacy,
    /// Policy 1: the 08 §6.5 compact Filing 1.
    Compact,
}

impl Form {
    fn of(action: &[u8]) -> Result<Self, Code> {
        match action {
            [55, 1, 0, ..] => {
                nacre_ledger::CompactFiling::decode_exact(&action[1..])
                    .map_err(fees::quote_error)?;
                Ok(Self::Compact)
            }
            _ => {
                crate::proofs::filing_proof(action).map_err(fees::quote_error)?;
                Ok(Self::Legacy)
            }
        }
    }

    fn checked(self, policy: AuthorityPolicy) -> Result<(), Code> {
        let expected = match policy.training_version {
            nacre_rules::trials::TrainingVersion::Prepared => Self::Legacy,
            nacre_rules::trials::TrainingVersion::Active => Self::Compact,
        };
        if self != expected {
            return Err(Code::InvalidArgument);
        }
        Ok(())
    }
}

struct Submission {
    at: At,
    sender: TxParticipant,
    sponsor: Option<TxParticipant>,
    payer_proof: Option<Proof>,
    action: Vec<u8>,
    form: Form,
    memo: Vec<u8>,
    max_base_fee: u128,
    unit_limit: u64,
    valid_until: u64,
    fee_cap: u128,
    spend_cap: u128,
}

fn number<T: std::str::FromStr>(input: &Value, field: &str) -> Result<T, Code> {
    input
        .get(field)
        .and_then(Value::as_str)
        .and_then(|value| value.parse().ok())
        .ok_or(Code::InvalidArgument)
}

fn account(input: &Value, field: &str) -> Result<Hash, Code> {
    blake3::Hash::from_hex(
        input
            .get(field)
            .and_then(Value::as_str)
            .ok_or(Code::InvalidArgument)?,
    )
    .map(|hash| *hash.as_bytes())
    .map_err(|_| Code::InvalidArgument)
}

impl Submission {
    fn new(input: &Value) -> Result<Self, Code> {
        let invalid = Code::InvalidArgument;
        let action = filing::wire_bytes(input.get("action").ok_or(invalid)?)?;
        // Frame either form here. The checked parent picks one.
        let form = Form::of(&action)?;
        let submit = input.get("submit").ok_or(invalid)?;
        let at = branch::at(submit.get("at").ok_or(invalid)?)?;
        let lane = submit.get("lane").and_then(Value::as_u32).ok_or(invalid)?;
        let valid_until = number(submit, "valid_until")?;
        if at.height.checked_add(1) != Some(valid_until) {
            return Err(Code::Expired);
        }
        if number::<u128>(submit, "tip")? != 0
            || lane >= super::super::manifest::schema::SUBMIT_LANES as u32
        {
            return Err(invalid);
        }
        let sender = TxParticipant {
            account: account(submit, "sender")?,
            lane: lane as u16,
            nonce: number(submit, "nonce")?,
            initial: None,
        };
        let sponsor = match submit.get("sponsor").ok_or(invalid)? {
            Value::Null => None,
            value => Some(filing::decode_wire::<TxParticipant>(value)?),
        };
        let payer_proof = filing::payer_proof(submit.get("payer_proof"))?;
        if sponsor.is_some() != payer_proof.is_some()
            || sponsor
                .as_ref()
                .is_some_and(|party| party.account == sender.account)
        {
            return Err(invalid);
        }
        let budget = submit.get("budget").ok_or(invalid)?;
        if account(budget, "account")? != sender.account
            || budget.get("key_id").and_then(Value::as_u32) != Some(0)
            || budget.get("requests").and_then(Value::as_u32).unwrap_or(0) == 0
        {
            return Err(invalid);
        }
        if number::<u64>(budget, "expiry")? < valid_until {
            return Err(Code::Expired);
        }
        Ok(Self {
            at,
            sender,
            sponsor,
            payer_proof,
            action,
            form,
            memo: filing::wire_bytes(submit.get("memo").ok_or(invalid)?)?,
            max_base_fee: number(submit, "max_base_fee")?,
            unit_limit: number(submit, "unit_limit")?,
            valid_until,
            fee_cap: number(budget, "fee_cap")?,
            spend_cap: number(budget, "spend_cap")?,
        })
    }

    fn core(&self, sender: TxParticipant, policy: AuthorityPolicy) -> Result<Vec<u8>, Code> {
        let mut core = policy.transaction_version().encode_to_vec();
        self.at.network.encode(&mut core);
        self.at.fork.encode(&mut core);
        TxSender {
            participant: sender,
            signer: Signer::Master,
        }
        .encode_with_caps(policy.caps, &mut core)
        .map_err(fees::quote_error)?;
        self.max_base_fee.encode(&mut core);
        0u128.encode(&mut core);
        self.unit_limit.encode(&mut core);
        self.valid_until.encode(&mut core);
        self.sponsor.encode(&mut core);
        1u8.encode(&mut core); // one action
        core.extend_from_slice(&self.action);
        BoundedBytes::<256>::new(self.memo.clone())
            .map_err(fees::quote_error)?
            .encode(&mut core);
        Ok(core)
    }

    fn describe(&self, principal: &str, id: Hash, review: FilingReview) -> String {
        let fee = review.fee;
        let terms = review.terms;
        let mut text = format!(
            "Sign and queue a first-position paid score filing\nPrincipal {principal}\nTransaction {}\n             Network {}, fork {}, checked parent {} at height {}\n             Target {}, producer {}, grant {}\n             Comparison {}, position {}, flat index {}\n             Public proof {} bytes, tagged action {} bytes\n             Sender and reporter {} lane {} nonce {}\n             Fee payer {}, asset Z ({})\n             Base rate {}, maximum {}, tip 0, unit limit {}, fee reserve {}\n             First-use authority deposits {}, separate ScoreDeposit {}\n             Equality fee {} and loss of ScoreDeposit\n             Mismatch fee {}, ScoreDeposit returned, bond debit {}, principal burned {}, reporter credit {}",
            hex(id),
            self.at.network,
            self.at.fork,
            hex(self.at.block_id),
            self.at.height,
            hex(review.target),
            hex(review.producer),
            hex(terms.grant),
            review.comparison,
            review.position,
            review.index,
            review.proof_bytes,
            self.action.len(),
            hex(self.sender.account),
            self.sender.lane,
            self.sender.nonce,
            hex(fee.payer),
            hex([0; 32]),
            fee.base_rate,
            self.max_base_fee,
            self.unit_limit,
            fee.reserve,
            fee.deposits,
            terms.deposit,
            nacre_ledger::base_fee(fee.base_rate, terms.equal_units).unwrap_or(u128::MAX),
            nacre_ledger::base_fee(fee.base_rate, terms.mismatch_units).unwrap_or(u128::MAX),
            review.bond,
            terms.principal_burn,
            terms.reporter_credit,
        );
        if let Some(unlock) = terms.reporter_unlock {
            let _ = write!(text, " immature until {unlock}");
        }
        let _ = write!(
            text,
            "\nFiling deadline height {}, origin finality window {} descendants\n{}",
            self.valid_until,
            review.origin_window,
            filing::RISK,
        );
        if let Some(sponsor) = &self.sponsor {
            let _ = write!(
                text,
                "\nSponsor lane {} nonce {}",
                sponsor.lane, sponsor.nonce
            );
        }
        if !self.memo.is_empty() {
            let _ = write!(
                text,
                "\nMemo bytes (base64url) {}",
                URL_SAFE_NO_PAD.encode(&self.memo)
            );
        }
        text
    }
}

pub(in crate::local) fn run(
    data: Option<&Path>,
    input: &Value,
    json: bool,
) -> Result<ExitCode, Failure> {
    let submission = Submission::new(input)?;
    let mut terminal = human_terminal()?;
    let launcher = approved(data)?;
    let root = launcher.root(RootKind::Data)?;
    let subject = crate::local::grants::access::prepare(&launcher, &mut terminal)?;
    let id = with_wallet_archive(&launcher, |node, same_archive| {
        let pin = node.read(Select::Head).map_err(startup_failure)?;
        if pin.at() != submission.at {
            return Err(Code::StaleReference.into());
        }
        let net = Net::new(pin.at().network, pin.at().fork).map_err(|_| Code::Unverified)?;
        if net != subject.net {
            return Err(Code::WrongBranch.into());
        }
        check_filing_slot(root, &pin)?;
        let policy = AuthorityPolicy::from_table(pin.parameters()).map_err(fees::quote_error)?;
        submission.form.checked(policy)?;
        let (opening, height) = pin
            .ledger()
            .transaction_opening()
            .map_err(fees::quote_error)?;
        let account = Account {
            id: submission.sender.account,
            net,
        };
        let custody = wallet_custody(root, false)?;
        let locked = LockedWallet::open_at(&custody, WALLET_FILE).map_err(wallet_failure)?;
        let mut available = wallet_allowance(&mut terminal)?;
        locked
            .with_transaction_primary(
                account,
                crate::local::cli::signing_net(root)?,
                &mut available,
                &mut terminal,
                |primary, terminal| {
                    let key = primary.public_key().map_err(wallet_failure)?;
                    let mut sender = submission.sender.clone();
                    let body = opening
                        .account(account.id)
                        .map_err(fees::quote_error)?
                        .ok_or(Code::InsufficientFunds)?;
                    if body.auth.is_none() {
                        sender.initial = Some(AuthRule::Single(Box::new(key.clone())));
                    }
                    if signing_key(&pin, &sender, &Signer::Master)? != key {
                        return Err(Code::PermissionDenied.into());
                    }
                    let core = submission.core(sender, policy)?;
                    let tx = UnsignedTx::read(&core, policy).map_err(fees::quote_error)?;
                    let review = node
                        .review_filing(pin.at(), &tx, submission.payer_proof.as_ref())
                        .map_err(|error| filing::review_error(&error))?;
                    let spending = review
                        .terms
                        .deposit
                        .checked_add(review.fee.deposits)
                        .ok_or(Code::LimitExceeded)?;
                    if review.fee.reserve > submission.fee_cap || spending > submission.spend_cap {
                        return Err(Code::LimitExceeded.into());
                    }

                    let id = h(HashContext::Tx, &core);
                    same_archive()?;
                    terminal
                        .approve(&submission.describe(&subject.principal, id, review))
                        .map_err(wallet_failure)?;
                    terminal.check_foreground().map_err(wallet_failure)?;
                    same_archive()?;
                    check_filing_slot(root, &pin)?;

                    let version = policy.transaction_version();
                    let message =
                        SigningMessage::from_core_version(net, SigningPurpose::Tx, version, &core)
                            .map_err(|_| Code::Unverified)?;
                    let witness = primary.sign(&message).map_err(wallet_failure)?;
                    let proof = Proof::new(vec![witness]).map_err(fees::quote_error)?;
                    let mut wire = version.encode_to_vec();
                    wire.extend_from_slice(&core);
                    proof.encode(&mut wire);
                    submission.payer_proof.encode(&mut wire);
                    let signed = signed_tx(&wire, policy)?;
                    signed
                        .request(net, review.fee.base_rate)
                        .prepare_inclusion(&opening, height, policy)
                        .map_err(fees::quote_error)?;
                    same_archive()?;
                    enqueue(root, id, &wire, || {
                        terminal.check_foreground().map_err(wallet_failure)
                    })
                },
            )
            .map_err(wallet_failure)?
    })?;
    let id = hex(id);
    if json {
        Ok(failure::success_json(format!(r#"{{"id":"{id}"}}"#)))
    } else {
        Ok(failure::success(&format!("{id}\n"), false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local::codec::OperationCodec;

    /// 08 §6.5: Filing 1 of the first of 2104 rows, a 12-sibling path.
    fn compact(siblings: u8) -> Vec<u8> {
        let mut raw = vec![55, 1, 0];
        raw.extend([0xb1; 32]);
        raw.extend([0xe5; 32]);
        raw.extend([1, 0]);
        raw.extend(0u64.to_le_bytes());
        raw.extend(2104u64.to_le_bytes());
        raw.push(siblings);
        raw.extend(std::iter::repeat_n(0x51, 32 * usize::from(siblings)));
        raw
    }

    /// The policy-0 ItemDispute 2 of a kind-0 row, a one-leaf path.
    fn legacy() -> Vec<u8> {
        let mut raw = vec![55, 2, 0];
        raw.extend([0xb1; 32]);
        raw.extend(1u64.to_le_bytes());
        raw.extend(9u16.to_le_bytes());
        raw.push(0);
        raw.extend(9u32.to_le_bytes());
        for _ in 0..2 {
            raw.extend(0u64.to_le_bytes());
            raw.push(0);
        }
        raw.extend([1, 0]);
        raw.extend(0u64.to_le_bytes());
        raw.extend(1u64.to_le_bytes());
        raw.push(0);
        raw
    }

    /// The request as the shared chain/dispute schema decodes it.
    fn input(action: &[u8]) -> Value {
        let hash = "44".repeat(32);
        let at = format!(
            r#"{{"network":5526606,"fork":0,"height":"750","block_id":"{}"}}"#,
            "bb".repeat(32)
        );
        let body = format!(
            r#"{{"submit":{{"at":{at},"sender":"{hash}","lane":0,"nonce":"0","max_base_fee":"1","tip":"0","unit_limit":"500000","valid_until":"751","sponsor":null,"payer_proof":null,"memo":"","budget":{{"account":"{hash}","key_id":0,"fee_cap":"1","spend_cap":"0","expiry":"752","requests":1}}}},"action":"{}"}}"#,
            URL_SAFE_NO_PAD.encode(action)
        );
        OperationCodec::new("chain/dispute")
            .unwrap()
            .decode_request(body.as_bytes())
            .unwrap()
    }

    #[test]
    fn policy_one_filing_is_framed_and_its_form_follows_the_checked_rules() {
        // The human CLI took every tag 55 as ItemDispute 2.
        let filing = compact(12);
        assert_eq!((filing.len() - 1, filing.len()), (469, 470));
        let submission = Submission::new(&input(&filing)).unwrap();
        assert_eq!(submission.form, Form::Compact);
        assert_eq!(submission.action, filing);
        let submission = Submission::new(&input(&legacy())).unwrap();
        assert_eq!(submission.form, Form::Legacy);

        let prepared = AuthorityPolicy::default();
        let active = AuthorityPolicy {
            training_version: nacre_rules::trials::TrainingVersion::Active,
            ..prepared
        };
        assert_eq!(Form::Legacy.checked(prepared), Ok(()));
        assert_eq!(Form::Compact.checked(active), Ok(()));
        assert_eq!(Form::Compact.checked(prepared), Err(Code::InvalidArgument));
        assert_eq!(Form::Legacy.checked(active), Err(Code::InvalidArgument));

        // Framing stays exact on both forms.
        assert_eq!(Form::of(&compact(0)), Ok(Form::Compact));
        assert_eq!(Form::of(&compact(64)), Ok(Form::Compact));
        let mut path = compact(12);
        path[67] = 2;
        for bad in [
            compact(65),
            path,
            [&compact(12)[..], &[0]].concat(),
            compact(12)[..469].to_vec(),
            [&[55, 3, 0][..], &compact(12)[3..]].concat(),
            [&[54][..], &compact(12)[1..]].concat(),
        ] {
            assert!(Form::of(&bad).is_err(), "{:?}", &bad[..4]);
        }
    }
}
