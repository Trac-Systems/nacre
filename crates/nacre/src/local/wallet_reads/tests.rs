use nacre_codec::Network;
use nacre_ledger::Stored;

use super::*;

#[test]
fn watch_receive() {
    let cleanup = crate::local::roots::tests::TestTree::new();
    // Wallet reads run on the data root; Windows keeps its custody directory
    // under the data root's storage names.
    let open = || Root::approve_data(cleanup.0.to_str().unwrap()).unwrap();
    let net = Net::new(4, 0).unwrap();
    let id = [1; 32];
    assert!(roster(&open(), "local", net).unwrap().is_empty());
    let account = watch_change(&open(), "local", net, id, Some("incoming")).unwrap();
    assert_eq!(
        account.get("address").and_then(Value::as_str),
        Some(
            nacre_codec::AccountId(id)
                .to_address(Network::from_id(4).unwrap())
                .unwrap()
                .as_str()
        )
    );
    let watched = roster(&open(), "local", net).unwrap();
    assert_eq!(watched, vec![public_account(net, id, "incoming".into())]);
    assert!(roster(&open(), "other", net).unwrap().is_empty());
    assert!(
        roster(&open(), "local", Net::new(4, 1).unwrap())
            .unwrap()
            .is_empty()
    );
    assert_eq!(watch_change(&open(), "local", net, id, None), Ok(ack(true)));
    assert_eq!(
        watch_change(&open(), "local", net, id, None),
        Ok(ack(false))
    );
    assert!(roster(&open(), "local", net).unwrap().is_empty());

    let name = BoundedString::new("incoming".into()).unwrap();
    let entry = |target, expiry| {
        Some(LedgerLeaf::Name(Box::new(Stored {
            depositor: id,
            rate: 1,
            deposit: 200,
            body: NameEntry {
                name: name.clone(),
                owner: id,
                target,
                expiry,
            },
        })))
    };
    assert_eq!(resolve_entry(entry(id, 11), &name, 10), Ok(id));
    assert_eq!(resolve_entry(entry(id, 11), &name, 11), Err(Code::Expired));
    assert_eq!(resolve_entry(entry([2; 32], 11), &name, 10), Ok([2; 32]));
    assert_eq!(
        resolve_name(&Ledger::new(), 10, "Incoming"),
        Err(Code::InvalidArgument)
    );
}
