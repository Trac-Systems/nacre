use std::fmt::Write;

use super::*;
use crate::local::{manifest::schema::JSON_BYTES, roots::tests::TestTree};

fn reader() -> (Subject, Scope) {
    let subject = Subject {
        principal: "p0000".into(),
        client: Client::Cli,
        net: Net::new(7, 42).unwrap(),
    };
    let scope = Scope(vec![
        OPERATIONS
            .iter()
            .find(|row| row.name == "node/status")
            .unwrap(),
    ]);
    (subject, scope)
}

fn operations(escaped: bool) -> String {
    let mut names: Vec<_> = OPERATIONS.iter().map(|row| row.name).collect();
    names.sort_unstable();
    let mut json = String::new();
    for (index, name) in names.into_iter().enumerate() {
        if index != 0 {
            json.push(',');
        }
        json.push('"');
        if escaped {
            for byte in name.bytes() {
                write!(json, r"\u{byte:04x}").unwrap();
            }
        } else {
            json.push_str(name);
        }
        json.push('"');
    }
    json
}

fn policy(principals: impl IntoIterator<Item = usize>, operations: &str) -> String {
    let mut json = String::from(r#"{"version":1,"grants":["#);
    for (index, principal) in principals.into_iter().enumerate() {
        if index != 0 {
            json.push(',');
        }
        write!(
            json,
            r#"{{"principal":"p{principal:04}","client":"cli","network":7,"fork":42,"operations":[{operations}]}}"#
        )
        .unwrap();
    }
    json.push_str("]}");
    json
}

#[test]
fn policy_accepts_both_sides_of_the_former_row_and_byte_limits() {
    // Derive the row and byte counts from the operation list. The escaped
    // policies still straddle the former 8 MiB byte cap.
    const FORMER_ROWS: usize = 1024;
    const FORMER_BYTES: usize = 8 << 20;
    // Rows joined by commas inside `{"version":1,"grants":[...]}`. Every row has the same
    // width while the principals have four digits.
    let envelope = r#"{"version":1,"grants":[]}"#.len() - 1;
    let row = |names: &str| {
        r#"{"principal":"p0000","client":"cli","network":7,"fork":42,"operations":[]},"#.len()
            + names.len()
    };
    let bytes = |rows: usize, names: &str| envelope + rows * row(names);
    let tree = TestTree::new();
    let config = Root::test_approved(&tree.0);
    let (subject, scope) = reader();
    let status = r#""node/status""#;
    let literal = operations(false);
    let escaped = operations(true);
    let below = (FORMER_BYTES - envelope) / row(&escaped);
    let above = below + 1;
    assert!(bytes(below, &escaped) <= FORMER_BYTES && bytes(above, &escaped) > FORMER_BYTES);
    assert!(bytes(above, &literal) <= FORMER_BYTES && above < FORMER_ROWS);
    assert_eq!(bytes(FORMER_ROWS, status), 90_136);
    for (rows, names) in [
        (FORMER_ROWS, status),
        (FORMER_ROWS + 1, status),
        (below, escaped.as_str()),
        (above, literal.as_str()),
        (above, escaped.as_str()),
    ] {
        let json = policy(0..rows, names);
        assert_eq!(json.len(), bytes(rows, names));
        private::replace(&config, POLICY_FILE, json.as_bytes()).unwrap();
        assert_eq!(check_policy(&config, &subject, &scope), Ok(()));
    }
}

#[test]
fn policy_larger_than_one_wire_frame_checks_duplicates_through_the_last_row() {
    let tree = TestTree::new();
    let config = Root::test_approved(&tree.0);
    let (subject, scope) = reader();
    let names = operations(true);
    let rows = JSON_BYTES / names.len() + 1;
    for (last, expected) in [(rows, Ok(())), (0, Err(Code::Internal))] {
        let json = policy((0..rows).chain([last]), &names);
        assert!(json.len() - names.len() > JSON_BYTES);
        private::replace(&config, POLICY_FILE, json.as_bytes()).unwrap();
        assert_eq!(check_policy(&config, &subject, &scope), expected);
    }
}

#[test]
fn a_policy_over_the_host_byte_budget_returns_too_large() {
    let tree = TestTree::new();
    let config = Root::test_approved(&tree.0);
    let (subject, scope) = reader();
    let json = policy([0], r#""node/status""#);
    private::replace(&config, POLICY_FILE, json.as_bytes()).unwrap();
    let size = json.len() as u64;
    assert_eq!(
        check_policy_with_budget(&config, &subject, &scope, size),
        Ok(())
    );
    assert_eq!(
        check_policy_with_budget(&config, &subject, &scope, size - 1),
        Err(Code::TooLarge)
    );
}

#[test]
fn measured_policy_shortage_is_distinct_from_document_and_authorization_errors() {
    let tree = TestTree::new();
    let config = Root::test_approved(&tree.0);
    let (subject, scope) = reader();
    let measured = PolicyBudget::Measured;
    let json = policy([0], r#""node/status""#);
    private::replace(&config, POLICY_FILE, json.as_bytes()).unwrap();
    let size = json.len() as u64;
    let shortage = visit_policy(&config, measured(size - 1), |_, _| unreachable!()).unwrap_err();
    assert_eq!(shortage.details(), Failure::CapacityShort.details());
    for budget in [size, size + 1] {
        assert_eq!(
            check_policy_with_budget(&config, &subject, &scope, measured(budget)),
            Ok(())
        );
    }
    let other = Subject {
        principal: "different".into(),
        ..subject
    };
    assert_eq!(
        check_policy_with_budget(&config, &other, &scope, measured(size)),
        Err(Code::PermissionDenied)
    );
    // Exceed the bound on an individual field with ample memory for the file.
    let json = json.replace("p0000", &"p".repeat(4096));
    private::replace(&config, POLICY_FILE, json.as_bytes()).unwrap();
    assert_eq!(
        visit_policy(&config, measured(json.len() as u64), |_, _| unreachable!())
            .unwrap_err()
            .details()
            .1,
        Code::TooLarge
    );
}
