//! Scoring admission in a binary that keeps Rust's default global allocator.
use nacre_host::alloc;
use nacre_order::node::ScoreAllowance;
use nacre_scorer::{
    Error,
    allowance::{Cause, Phase, Placement, ResourceKind},
};

#[test]
fn pilot_order_scoring_requires_counting_allocator() {
    assert!(!alloc::installed());
    let result = ScoreAllowance::check_live_accounting(Phase::Bind, Placement::Cpu);
    if alloc::SUPPORTED {
        assert!(
            matches!(result, Err(Error::Resource(resource))
                if resource.kind == ResourceKind::HostBytes
                    && resource.cause == Cause::Measurement
                    && resource.phase == Phase::Bind
                    && resource.placement == Placement::Cpu),
            "{result:?}"
        );
    } else {
        // Targets without native usable sizes keep the logical plan only.
        assert!(result.is_ok());
    }
}
