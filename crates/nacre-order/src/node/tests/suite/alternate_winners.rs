mod alternate_winners {
    #[test]
    fn sibling_intake_keeps_one_full_copy_live() {
        super::super::spill::sibling_intake();
    }

    #[test]
    fn filing_capacity_waits_then_retries_with_a_pinned_reader() {
        super::super::spill::filing_retry();
    }
}
