use super::SettlementParameters;
use nacre_codec::Encode;
use nacre_rules::ParameterTable;

/// Derive test settlement terms from the launch table and the named overrides.
pub fn parameters(overrides: &[(u8, &str, u128)]) -> SettlementParameters {
    let table = ParameterTable::default().with_values(overrides).unwrap();
    SettlementParameters::from_checked_table(&table.encode_to_vec()).unwrap()
}
