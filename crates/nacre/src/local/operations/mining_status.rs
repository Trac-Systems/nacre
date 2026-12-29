use super::Registration;

pub(super) const OWNER: Registration =
    Registration::new("work/mining-status", crate::local::mining_reads::status);
