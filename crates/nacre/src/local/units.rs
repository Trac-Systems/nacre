//! Exact units used at the local interface and spending boundary.

use nacre_codec::Hash;

macro_rules! unit {
    ($name:ident, $raw:ty) => {
        #[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
        pub(crate) struct $name($raw);

        impl $name {
            pub(crate) const fn new(value: $raw) -> Self {
                Self(value)
            }

            pub(crate) const fn get(self) -> $raw {
                self.0
            }
        }
    };
}

macro_rules! checked_arithmetic {
    ($($name:ident),+) => {
        $(
            impl $name {
                pub(crate) fn checked_add(self, other: Self) -> Option<Self> {
                    self.0.checked_add(other.0).map(Self)
                }

                pub(crate) fn checked_sub(self, other: Self) -> Option<Self> {
                    self.0.checked_sub(other.0).map(Self)
                }
            }
        )+
    };
}

unit!(WorkHeight, u64);
unit!(Seconds, u64);
unit!(UnixSeconds, u64);
unit!(UnixMillis, u64);
unit!(FeeUnits, u64);
unit!(BaseAmount, u128);
unit!(RawTicks, u64);
unit!(BaseRate, u128);
unit!(PricePerMillionIds, u128);

checked_arithmetic!(Seconds, FeeUnits, BaseAmount, RawTicks);

impl WorkHeight {
    pub(crate) fn checked_advance(self, blocks: u64) -> Option<Self> {
        self.0.checked_add(blocks).map(Self)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BudgetExpiry(pub(crate) WorkHeight);

impl BudgetExpiry {
    pub(crate) fn permits(self, at: WorkHeight) -> bool {
        at < self.0
    }
}

macro_rules! valid_until {
    ($name:ident) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub(crate) struct $name(pub(crate) WorkHeight);

        impl $name {
            pub(crate) fn permits(self, at: WorkHeight) -> bool {
                at <= self.0
            }
        }
    };
}

valid_until!(PaymentValidUntil);
valid_until!(SubmitValidUntil);

impl UnixMillis {
    pub(crate) fn checked_after(self, duration: Seconds) -> Option<Self> {
        self.0.checked_add(duration.0.checked_mul(1_000)?).map(Self)
    }
}

impl BaseRate {
    /// Reserve at the base rate for the full unit limit, with one total tip.
    pub(crate) fn checked_reserve(self, units: FeeUnits, tip: BaseAmount) -> Option<BaseAmount> {
        BaseAmount(nacre_ledger::base_fee(self.0, units.0).ok()?).checked_add(tip)
    }
}

/// Non-NACRE asset ID. The zero ID uses the separate base-amount counters.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct AssetId(Hash);

impl AssetId {
    pub(crate) fn new(id: Hash) -> Option<Self> {
        (id != [0; 32]).then_some(Self(id))
    }

    pub(crate) const fn get(self) -> Hash {
        self.0
    }

    pub(crate) const fn amount(self, units: u128) -> AssetAmount {
        AssetAmount { asset: self, units }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AssetAmount {
    asset: AssetId,
    units: u128,
}

impl AssetAmount {
    pub(crate) const fn asset(self) -> AssetId {
        self.asset
    }

    pub(crate) const fn units(self) -> u128 {
        self.units
    }

    pub(crate) fn checked_add(self, other: Self) -> Option<Self> {
        if self.asset != other.asset {
            return None;
        }
        Some(self.asset.amount(self.units.checked_add(other.units)?))
    }

    pub(crate) fn checked_sub(self, other: Self) -> Option<Self> {
        if self.asset != other.asset {
            return None;
        }
        Some(self.asset.amount(self.units.checked_sub(other.units)?))
    }
}

impl PricePerMillionIds {
    /// Section 14's combined input/output charge, rounded upward once.
    pub(crate) fn checked_charge(
        self,
        input_ids: u64,
        output_price: Self,
        output_ids: u64,
    ) -> Option<BaseAmount> {
        const MILLION: u128 = 1_000_000;
        let input_ids = u128::from(input_ids);
        let output_ids = u128::from(output_ids);
        let whole_in = (self.0 / MILLION).checked_mul(input_ids)?;
        let whole_out = (output_price.0 / MILLION).checked_mul(output_ids)?;
        // Each remainder is below one million and each count fits in u64.
        let remainder = (self.0 % MILLION) * input_ids + (output_price.0 % MILLION) * output_ids;
        BaseAmount(whole_in)
            .checked_add(BaseAmount(whole_out))?
            .checked_add(BaseAmount(remainder.div_ceil(MILLION)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_excludes_height_twenty_and_both_valid_until_fields_include_it() {
        let deadline = WorkHeight::new(20);
        for (height, budget, valid_until) in
            [(19, true, true), (20, false, true), (21, false, false)]
        {
            let at = WorkHeight::new(height);
            assert_eq!(BudgetExpiry(deadline).permits(at), budget);
            assert_eq!(PaymentValidUntil(deadline).permits(at), valid_until);
            assert_eq!(SubmitValidUntil(deadline).permits(at), valid_until);
        }
    }

    #[test]
    fn duration_seconds_convert_to_unix_milliseconds_once() {
        let now = UnixMillis::new(1_000);
        let expiry = now.checked_after(Seconds::new(60)).unwrap();
        assert_eq!(expiry.get(), 61_000);
        assert!(UnixMillis::new(60_999) < expiry);
        assert!(UnixMillis::new(61_000) >= expiry);
        assert_eq!(now.checked_after(Seconds::new(120)).unwrap().get(), 121_000);
        assert_eq!(now.checked_after(Seconds::new(u64::MAX)), None);
        assert_eq!(
            UnixMillis::new(u64::MAX).checked_after(Seconds::new(1)),
            None
        );
    }

    #[test]
    fn fee_reserve_adds_the_total_tip_once_and_checks_overflow() {
        // ceil(B x limit / 1000000) + tip, rounded once over the limit.
        assert_eq!(
            BaseRate::new(5).checked_reserve(FeeUnits::new(7), BaseAmount::new(2)),
            Some(BaseAmount::new(3))
        );
        assert_eq!(
            BaseRate::new(1).checked_reserve(FeeUnits::new(400_000), BaseAmount::new(11)),
            Some(BaseAmount::new(12))
        );
        assert_eq!(
            BaseRate::new(3).checked_reserve(FeeUnits::new(400_000), BaseAmount::new(11)),
            Some(BaseAmount::new(13))
        );
        let max = BaseRate::new(u128::MAX);
        assert_eq!(
            max.checked_reserve(FeeUnits::new(1), BaseAmount::new(1)),
            Some(BaseAmount::new(u128::MAX / 1_000_000 + 2))
        );
        assert_eq!(
            max.checked_reserve(FeeUnits::new(1), BaseAmount::new(u128::MAX)),
            None
        );
        assert_eq!(
            max.checked_reserve(FeeUnits::new(2), BaseAmount::new(0)),
            None
        );
    }

    #[test]
    fn typed_arithmetic_rejects_overflow_and_cross_asset_arithmetic() {
        let asset = AssetId::new([1; 32]).unwrap();
        let other = AssetId::new([2; 32]).unwrap();
        assert_eq!(AssetId::new([0; 32]), None);
        assert_eq!(
            asset.amount(2).checked_add(asset.amount(3)),
            Some(asset.amount(5))
        );
        assert_eq!(asset.amount(2).checked_add(other.amount(2)), None);
        assert_eq!(asset.amount(2).checked_sub(other.amount(2)), None);
        assert_eq!(asset.amount(2).checked_sub(asset.amount(3)), None);
        assert_eq!(asset.amount(u128::MAX).checked_add(asset.amount(1)), None);
        assert_eq!(RawTicks::new(u64::MAX).checked_add(RawTicks::new(1)), None);
        assert_eq!(WorkHeight::new(u64::MAX).checked_advance(1), None);
        assert_eq!(FeeUnits::new(0).checked_sub(FeeUnits::new(1)), None);
    }

    #[test]
    fn service_price_rounds_the_combined_charge_and_checks_the_final_amount() {
        let one = PricePerMillionIds::new(1);
        let max = PricePerMillionIds::new(u128::MAX);
        assert_eq!(one.checked_charge(1, one, 1), Some(BaseAmount::new(1)));
        assert_eq!(
            max.checked_charge(500_000, max, 500_000),
            Some(BaseAmount::new(u128::MAX))
        );
        assert_eq!(max.checked_charge(1_000_000, one, 1), None);
    }
}
