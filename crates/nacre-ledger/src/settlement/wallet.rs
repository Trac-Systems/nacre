//! Public accounting events derived from successful settlement.

use nacre_codec::{Error, Hash};

use crate::{Ledger, LedgerKey};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WalletKind {
    BlockPay,
    ProducerCut,
    Tips,
    Author,
    Reporter,
    ExamReturn,
    PendingSeal,
    Fee,
    TransferIn,
    TransferOut,
    Deposit,
    DepositReturn,
    TabOpen,
    TabTopUp,
    StreamOpen,
    ScheduleOpen,
    GrantFund,
    GrantLock,
    GrantRelease,
    GrantReturn,
    GrantLoss,
    /// An author lot: the whole award or repair payment, paid in parts.
    AuthorLot,
    /// One ordinary lot installment credited to spendable at its due height.
    Installment,
    /// One repair lot installment credited to spendable at its due height.
    RepairInstallment,
    Pledge,
    PledgeReturn,
    /// A reporter principal held by a reservation.
    Principal,
    PrincipalReturn,
    /// Seized unpaid lot parts and pledge, or a burned reporter principal.
    Forfeit,
}

impl WalletKind {
    pub fn earning(self) -> bool {
        matches!(
            self,
            Self::BlockPay
                | Self::ProducerCut
                | Self::Tips
                | Self::Author
                | Self::Reporter
                | Self::Installment
                | Self::RepairInstallment
        )
    }

    /// Events that carry an ordinary space 17 credit at their unlock height.
    /// Lots are held in space 27 and pay installments directly.
    pub fn immature_credit(self) -> bool {
        matches!(
            self,
            Self::BlockPay
                | Self::ProducerCut
                | Self::Tips
                | Self::Author
                | Self::Reporter
                | Self::ExamReturn
        )
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::BlockPay => "block-pay",
            Self::ProducerCut => "producer-cut",
            Self::Tips => "tips",
            Self::Author => "author",
            Self::Reporter => "reporter",
            Self::ExamReturn => "exam-return",
            Self::PendingSeal => "pending-seal",
            Self::Fee => "fee",
            Self::TransferIn => "transfer-in",
            Self::TransferOut => "transfer-out",
            Self::Deposit => "deposit",
            Self::DepositReturn => "deposit-return",
            Self::TabOpen => "tab-open",
            Self::TabTopUp => "tab-top-up",
            Self::StreamOpen => "stream-open",
            Self::ScheduleOpen => "schedule-open",
            Self::GrantFund => "grant-fund",
            Self::GrantLock => "grant-lock",
            Self::GrantRelease => "grant-release",
            Self::GrantReturn => "grant-return",
            Self::GrantLoss => "grant-loss",
            Self::AuthorLot => "author-lot",
            Self::Installment => "author-vested",
            Self::RepairInstallment => "repair-vested",
            Self::Pledge => "pledge",
            Self::PledgeReturn => "pledge-return",
            Self::Principal => "principal",
            Self::PrincipalReturn => "principal-return",
            Self::Forfeit => "forfeit",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WalletEvent {
    /// None identifies the containing checked block.
    pub id: Option<Hash>,
    pub kind: WalletKind,
    pub account: Hash,
    pub asset: Hash,
    pub amount: u128,
    pub unlock: Option<u64>,
}

impl WalletEvent {
    pub(crate) fn native(
        kind: WalletKind,
        id: Option<Hash>,
        account: Hash,
        amount: u128,
        unlock: Option<u64>,
    ) -> Self {
        Self {
            id,
            kind,
            account,
            asset: [0; 32],
            amount,
            unlock,
        }
    }
}

pub(super) fn deposits(
    before: &Ledger,
    after: &Ledger,
    keys: &[LedgerKey],
    id: Hash,
    events: &mut Vec<WalletEvent>,
) -> Result<(), Error> {
    let mut accounts: Vec<_> = keys
        .iter()
        .filter_map(|key| match key {
            LedgerKey::Account(id) => Some(*id),
            _ => None,
        })
        .collect();
    accounts.sort_unstable();
    accounts.dedup();
    for account in accounts {
        let previous = before.account(account)?.map_or(0, |row| row.locked_deposit);
        let current = after.account(account)?.map_or(0, |row| row.locked_deposit);
        if current == previous {
            continue;
        }
        let kind = if current > previous {
            WalletKind::Deposit
        } else {
            WalletKind::DepositReturn
        };
        events.push(WalletEvent::native(
            kind,
            Some(id),
            account,
            current.abs_diff(previous),
            None,
        ));
    }
    Ok(())
}
