use bech32::{Bech32, Bech32m, Fe32, Fe32IterExt, Hrp};
use nacre_codec::{AccountId, AddressError, Decode, Encode, Error, Network};
use proptest::prelude::*;

const NETWORKS: [Network; 3] = [Network::Mainnet, Network::Testnet, Network::Devnet];

#[test]
fn address_and_nbe_round_trips() {
    let id = AccountId([0xff; 32]);
    assert_eq!(id.encode_to_vec(), [0xff; 32]);
    assert_eq!(AccountId::decode_exact(&id.0).unwrap(), id);
    assert!(matches!(
        AccountId::decode_exact(&id.0[..31]),
        Err(Error::UnexpectedEof { .. })
    ));
    for (network, hrp, network_id) in [
        (Network::Mainnet, "nacre", 1),
        (Network::Testnet, "tnacre", 2),
        (Network::Devnet, "dnacre", 3),
    ] {
        assert_eq!(network.hrp(), hrp);
        assert_eq!(network.id(), network_id);
        let address = id.to_address(network).unwrap();
        assert!(address.starts_with(&format!("{hrp}1")));
        assert_eq!(AccountId::from_address(&address, network).unwrap(), id);
        assert_eq!(
            AccountId::from_address(&address.to_ascii_uppercase(), network).unwrap(),
            id
        );
        for other in NETWORKS {
            if other != network {
                assert_eq!(
                    AccountId::from_address(&address, other),
                    Err(AddressError::WrongHrp)
                );
            }
        }
    }
}

#[test]
fn invalid_addresses() {
    let network = Network::Mainnet;
    let hrp = Hrp::parse(network.hrp()).unwrap();
    let id = AccountId([0; 32]);
    let valid = id.to_address(network).unwrap();
    let mut mixed = valid.clone();
    mixed[..1].make_ascii_uppercase();
    assert_eq!(
        AccountId::from_address(&mixed, network),
        Err(AddressError::InvalidBech32m)
    );

    let mut corrupted = valid;
    corrupted.pop();
    corrupted.push('q');
    // Change the final character even if it originally was q.
    if corrupted == id.to_address(network).unwrap() {
        corrupted.pop();
        corrupted.push('p');
    }
    assert_eq!(
        AccountId::from_address(&corrupted, network),
        Err(AddressError::InvalidBech32m)
    );

    let old_checksum = bech32::encode::<Bech32>(hrp, &id.0).unwrap();
    assert_eq!(
        AccountId::from_address(&old_checksum, network),
        Err(AddressError::InvalidBech32m)
    );

    for bytes in [vec![], vec![0; 31], vec![0; 33]] {
        let encoded = bech32::encode::<Bech32m>(hrp, &bytes).unwrap();
        assert_eq!(
            AccountId::from_address(&encoded, network),
            Err(AddressError::WrongLength)
        );
    }
    let unknown = bech32::encode::<Bech32m>(Hrp::parse("other").unwrap(), &id.0).unwrap();
    assert_eq!(
        AccountId::from_address(&unknown, network),
        Err(AddressError::WrongHrp)
    );

    // Correct checksum, but a nonzero bit in the padding of the 52nd symbol.
    let mut symbols = [Fe32::Q; 52];
    symbols[51] = Fe32::P;
    let padded: String = symbols
        .into_iter()
        .with_checksum::<Bech32m>(&hrp)
        .chars()
        .collect();
    assert_eq!(
        AccountId::from_address(&padded, network),
        Err(AddressError::NonZeroPadding)
    );

    // An extra zero symbol would be silently discarded by a permissive
    // five-bit to eight-bit conversion, even with a valid checksum.
    let extra: String = [Fe32::Q; 53]
        .into_iter()
        .with_checksum::<Bech32m>(&hrp)
        .chars()
        .collect();
    assert_eq!(
        AccountId::from_address(&extra, network),
        Err(AddressError::WrongLength)
    );
    assert!(AccountId::from_address("", network).is_err());
    assert!(AccountId::from_address("nacre1💎", network).is_err());
    assert_eq!(
        AccountId::from_address(&"q".repeat(1000), network),
        Err(AddressError::WrongLength)
    );
}

proptest! {
    #[test]
    fn account_round_trips(bytes in any::<[u8; 32]>()) {
        let id = AccountId(bytes);
        prop_assert_eq!(AccountId::decode_exact(&id.encode_to_vec()).unwrap(), id);
        for network in NETWORKS {
            let encoded = id.to_address(network).unwrap();
            prop_assert_eq!(AccountId::from_address(&encoded, network).unwrap(), id);
        }
    }

    #[test]
    fn arbitrary_address_input(text in ".{0,100}") {
        for network in NETWORKS {
            if let Ok(id) = AccountId::from_address(&text, network) {
                prop_assert!(text.eq_ignore_ascii_case(&id.to_address(network).unwrap()));
            }
        }
    }
}

#[test]
fn private_networks_use_pnacre_without_the_id() {
    use nacre_codec::PrivateNetworkId;
    assert_eq!(Network::from_id(0), None);
    assert_eq!(Network::from_id(3), Some(Network::Devnet));
    assert!(PrivateNetworkId::new(3).is_none());
    let a = Network::from_id(4).unwrap();
    let b = Network::from_id(0x0031_544e).unwrap();
    assert_eq!((a.hrp(), a.id(), b.id()), ("pnacre", 4, 0x0031_544e));
    let id = AccountId::from_initial_rule(&7u8);
    let text = id.to_address(a).unwrap();
    assert!(text.starts_with("pnacre1"));
    // The ID is not in the address: any private network decodes it.
    assert_eq!(AccountId::from_address(&text, b).unwrap(), id);
    assert!(AccountId::from_address(&text, Network::Devnet).is_err());
}

#[test]
fn python_reference_addresses() {
    let id = AccountId(std::array::from_fn(|i| i as u8));
    // Python reference crypto.address(bytes(range(32)), crypto.network_hrp(network)).
    let words = "qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0s";
    for (number, hrp, checksum) in [
        (1, "nacre", "yd4yda"),
        (2, "tnacre", "eh89rk"),
        (3, "dnacre", "x7rwl7"),
        (4, "pnacre", "qlxey5"),
        (u32::MAX, "pnacre", "qlxey5"),
    ] {
        let network = Network::from_id(number).unwrap();
        assert_eq!(network.hrp(), hrp);
        let expected = format!("{hrp}1{words}{checksum}");
        assert_eq!(id.to_address(network).unwrap(), expected);
        assert_eq!(AccountId::from_address(&expected, network).unwrap(), id);
        assert_eq!(
            AccountId::from_address(&expected.to_ascii_uppercase(), network).unwrap(),
            id
        );
    }
    let private = Network::from_id(4).unwrap();
    for bad in [
        format!("pnacre1{}3afjvex", &words[..words.len() - 1]),
        format!("pnacre1q{words}02za0w"),
    ] {
        assert!(AccountId::from_address(&bad, private).is_err());
    }
}
