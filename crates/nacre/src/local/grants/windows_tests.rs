use super::*;
use crate::local::roots::tests::TestTree;

#[test]
fn win_policy_reload_after_memory_pressure() {
    const APPROVED: &[u8] = br#"{"version":1,"grants":[{"principal":"operator","client":"cli","network":7,"fork":42,"operations":["node/status"]}]}"#;
    const WITHDRAWN: &[u8] = br#"{"version":1,"grants":[]}"#;

    let tree = TestTree::new();
    let config = tree.root();
    let subject = Subject {
        principal: "operator".into(),
        client: Client::Cli,
        net: Net::new(7, 42).unwrap(),
    };
    let scope = Scope(vec![
        OPERATIONS
            .iter()
            .find(|row| row.name == "node/status")
            .unwrap(),
    ]);
    private::replace(&config, POLICY_FILE, APPROVED).unwrap();

    let sample = |available| {
        policy_budget_with(&config, || Ok(available))
            .map(PolicyBudget::Measured)
            .unwrap()
    };
    let threshold = APPROVED.len() as u64 * 8;
    assert_eq!(
        check_policy_with_budget(&config, &subject, &scope, sample(threshold - 1)),
        Err(Code::LimitExceeded),
    );
    assert_eq!(
        check_policy_with_budget(&config, &subject, &scope, sample(threshold)),
        Ok(()),
    );
    assert_eq!(
        check_policy_with_budget(&config, &subject, &scope, sample(threshold + 1)),
        Ok(()),
    );
    let absent = policy_budget_with(&config, || Err(io::Error::from_raw_os_error(5))).unwrap_err();
    assert_eq!(absent.details().1, Code::Unavailable);

    private::replace(&config, POLICY_FILE, WITHDRAWN).unwrap();
    assert_eq!(
        check_policy_with_budget(&config, &subject, &scope, sample(threshold)),
        Err(Code::PermissionDenied),
    );
    private::replace(&config, POLICY_FILE, APPROVED).unwrap();
    assert_eq!(check_policy(&config, &subject, &scope), Ok(()));
}
