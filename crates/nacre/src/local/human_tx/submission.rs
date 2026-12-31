use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Decode, Encode, Hash, VarU64};
use nacre_crypto::{Net, SigningPurpose};
use nacre_ledger::{
    AccountSigningContext, AuthRule, AuthorityPolicy, Ledger, Proof, Signer, TxParticipant,
    TxSender, UnsignedTx,
};
use nacre_order::node::At;

use crate::local::{
    branch, codec::Value, fees::quote_error, manifest::schema::Code, wallet_reads::hash,
};

pub(in crate::local) fn wire(input: &Value, name: &str) -> Result<Vec<u8>, Code> {
    URL_SAFE_NO_PAD
        .decode(
            input
                .get(name)
                .and_then(Value::as_str)
                .ok_or(Code::InvalidArgument)?,
        )
        .map_err(|_| Code::InvalidArgument)
}

pub(in crate::local) struct Submission {
    pub at: At,
    pub account: Hash,
    pub max_base_fee: u128,
    pub tip: u128,
    pub unit_limit: u64,
    pub action: Vec<u8>,
    lane: u16,
    nonce: u64,
    valid_until: u64,
    sponsor: Option<TxParticipant>,
    payer_proof: Option<Proof>,
    memo: Vec<u8>,
}

impl Submission {
    pub(in crate::local) fn with_memo(mut self, digest: Option<Hash>) -> Self {
        self.memo = digest.map_or_else(Vec::new, |hash| hash.to_vec());
        self
    }

    pub fn valid_until(&self) -> u64 {
        self.valid_until
    }

    pub fn read(input: &Value) -> Result<Self, Code> {
        Self::with_action(input, wire(input, "action")?)
    }

    pub fn with_action(input: &Value, action: Vec<u8>) -> Result<Self, Code> {
        let mut submission = Self::fields(input, None)?;
        submission.action = action;
        Ok(submission)
    }

    pub(super) fn fields(input: &Value, default_work: Option<u64>) -> Result<Self, Code> {
        let submit = input.get("submit").ok_or(Code::InvalidArgument)?;
        let number = |name| {
            submit
                .get(name)
                .and_then(Value::as_str)
                .ok_or(Code::InvalidArgument)
        };
        let optional = |name| match submit.get(name) {
            Some(Value::Null) => Ok(None),
            _ => wire(submit, name).map(Some),
        };
        let sponsor = optional("sponsor")?
            .map(|raw| TxParticipant::decode_exact(&raw))
            .transpose()
            .map_err(quote_error)?;
        let payer_proof = optional("payer_proof")?
            .map(|raw| Proof::decode_exact(&raw))
            .transpose()
            .map_err(quote_error)?;
        if sponsor.is_some() != payer_proof.is_some() {
            return Err(Code::InvalidArgument);
        }
        let unit_limit = match submit.get("unit_limit") {
            Some(_) => number("unit_limit")?
                .parse()
                .map_err(|_| Code::InvalidArgument)?,
            None if sponsor.is_none() => default_work.ok_or(Code::InvalidArgument)?,
            None => return Err(Code::InvalidArgument),
        };
        let lane = submit
            .get("lane")
            .and_then(Value::as_u32)
            .filter(|lane| *lane < 16)
            .ok_or(Code::InvalidArgument)? as u16;
        Ok(Self {
            at: branch::at(submit.get("at").ok_or(Code::InvalidArgument)?)?,
            account: hash(submit, "sender")?,
            lane,
            nonce: number("nonce")?
                .parse()
                .map_err(|_| Code::InvalidArgument)?,
            max_base_fee: number("max_base_fee")?
                .parse()
                .map_err(|_| Code::InvalidArgument)?,
            tip: number("tip")?.parse().map_err(|_| Code::InvalidArgument)?,
            unit_limit,
            valid_until: number("valid_until")?
                .parse()
                .map_err(|_| Code::InvalidArgument)?,
            sponsor,
            payer_proof,
            memo: wire(submit, "memo")?,
            action: Vec::new(),
        })
    }

    /// One action from `account` on `lane` with no sponsor, no tip and an
    /// empty memo.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::local) fn sole(
        at: At,
        account: Hash,
        lane: u16,
        nonce: u64,
        max_base_fee: u128,
        unit_limit: u64,
        valid_until: u64,
        action: Vec<u8>,
    ) -> Self {
        Self {
            at,
            account,
            max_base_fee,
            tip: 0,
            unit_limit,
            action,
            lane,
            nonce,
            valid_until,
            sponsor: None,
            payer_proof: None,
            memo: Vec::new(),
        }
    }

    pub(super) fn opening(
        parent: &UnsignedTx<'_>,
        at: At,
        action: Vec<u8>,
        valid_until: u64,
    ) -> Result<Self, Code> {
        let participant = &parent.sender().participant;
        Ok(Self {
            at,
            account: participant.account,
            action,
            max_base_fee: parent.max_base_fee(),
            tip: parent.tip(),
            unit_limit: parent.unit_limit(),
            lane: participant.lane,
            nonce: participant
                .nonce
                .checked_add(1)
                .ok_or(Code::LimitExceeded)?,
            valid_until,
            sponsor: None,
            payer_proof: None,
            memo: Vec::new(),
        })
    }

    pub fn core(
        &self,
        net: Net,
        signer: Signer,
        initial: Option<AuthRule>,
        policy: AuthorityPolicy,
    ) -> Result<Vec<u8>, Code> {
        self.core_with_actions(net, signer, initial, policy, &[self.action.as_slice()])
    }

    pub(super) fn core_with_actions(
        &self,
        net: Net,
        signer: Signer,
        initial: Option<AuthRule>,
        policy: AuthorityPolicy,
        actions: &[impl AsRef<[u8]>],
    ) -> Result<Vec<u8>, Code> {
        let mut core = policy.transaction_version().encode_to_vec();
        net.network_id().encode(&mut core);
        net.fork_id().encode(&mut core);
        TxSender {
            participant: TxParticipant {
                account: self.account,
                lane: self.lane,
                nonce: self.nonce,
                initial,
            },
            signer,
        }
        .encode_with_caps(policy.caps, &mut core)
        .map_err(quote_error)?;
        self.max_base_fee.encode(&mut core);
        self.tip.encode(&mut core);
        self.unit_limit.encode(&mut core);
        self.valid_until.encode(&mut core);
        self.sponsor.encode(&mut core);
        VarU64(actions.len() as u64).encode(&mut core);
        for action in actions {
            core.extend_from_slice(action.as_ref());
        }
        VarU64(self.memo.len() as u64).encode(&mut core);
        core.extend_from_slice(&self.memo);
        Ok(core)
    }

    pub fn signed(
        &self,
        core: &[u8],
        proof: &[u8],
        policy: AuthorityPolicy,
    ) -> Result<Vec<u8>, Code> {
        let mut raw = policy.transaction_version().encode_to_vec();
        raw.extend_from_slice(core);
        Proof::decode_exact(proof)
            .map_err(quote_error)?
            .encode(&mut raw);
        self.payer_proof.encode(&mut raw);
        Ok(raw)
    }

    pub(super) fn verify_sponsor(
        &self,
        opening: &Ledger,
        net: Net,
        core: &[u8],
        policy: AuthorityPolicy,
    ) -> Result<(), Code> {
        if let Some((sponsor, proof)) = self.sponsor.as_ref().zip(self.payer_proof.as_ref()) {
            let purpose = SigningPurpose::TxSponsor;
            AccountSigningContext::from_transaction_core(
                net,
                purpose,
                purpose.signer_role(),
                sponsor.account,
                core,
                policy,
            )
            .and_then(|context| {
                context.verify_rule_slots(opening, &Signer::Master, sponsor.initial.as_ref(), proof)
            })
            .map_err(|_| Code::Unverified)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use nacre_crypto::{SigningMessage, SigningPurpose};
    use nacre_ledger::SignedTx;
    use nacre_rules::ParameterTable;

    use super::*;
    use crate::local::service_fixture::key;

    #[test]
    fn submit_serializes_the_selected_transaction_version() {
        let net = Net::new(1, 0).unwrap();
        let mut action = vec![0];
        [2u8; 32].encode(&mut action);
        [0u8; 32].encode(&mut action);
        10u128.encode(&mut action);
        let submission = Submission {
            at: At {
                network: net.network_id(),
                fork: net.fork_id(),
                height: 1,
                block_id: [3; 32],
            },
            account: [1; 32],
            action,
            max_base_fee: 1,
            tip: 0,
            unit_limit: 500_000,
            lane: 0,
            nonce: 0,
            valid_until: 2,
            sponsor: None,
            payer_proof: None,
            memo: vec![],
        };
        for table in [ParameterTable::active(), ParameterTable::default()] {
            let policy = AuthorityPolicy::from_table(&table).unwrap();
            let version = policy.transaction_version();
            let core = submission
                .core(net, Signer::Session { key_id: 0 }, None, policy)
                .unwrap();
            assert_eq!(core[..2], version.to_le_bytes());
            let message =
                SigningMessage::from_core_version(net, SigningPurpose::Tx, version, &core).unwrap();
            let proof = Proof::new(vec![key(9).sign(&message).unwrap()]).unwrap();
            let wire = submission
                .signed(&core, &proof.encode_to_vec(), policy)
                .unwrap();
            assert_eq!(wire[..2], version.to_le_bytes());
            let signed = SignedTx::read(&mut nacre_codec::Reader::new(&wire), policy).unwrap();
            assert_eq!(signed.core, core);
        }
    }
}
